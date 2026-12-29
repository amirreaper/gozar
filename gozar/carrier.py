"""Via-carrier mode (2.7.6): find ONE good node, then test/find the rest
THROUGH it.

The premise (field request, 2026-11-14): on a filtered line most servers
cannot even be dialled directly, so a direct discover starves — sources
unreachable, candidates dropped by the TCP probe. A fast, lightly-filtered
node in a good country changes the geometry: dialled FROM the carrier, the
same servers answer. Depth is capped at ONE carrier on purpose — the
chain experiment measured depth 2 at the same recall as depth 1 (12/13)
with throughput collapsed to the weakest hop (3346 -> 398 KB/s on the fast
test node). One hop buys the reachability; a second buys only latency.

Everything through a carrier is stamped by isolation, not by trust:
carrier-mode verdicts live in state-tun2.json and publish tun2.txt /
tun2bak.txt (proved through the carrier, latency <= carrier_max_ms, NO
gen list — a thin node is useless here, the carrier itself is the gen
node). Main state/best/bak/ok.txt are never touched by a carrier run.

Dependency risk is explicit: if the carrier dies, verdicts earned through
it stop meaning anything. Mitigations shipped here: a health watchdog
before every tier (discover aborts the cascade instead of mass-producing
false-dead verdicts), a carrier that must itself carry a FULL page +
payload proof before it is trusted, and SS/hy2/tuic preference because
vless/reality carriers were measured breaking nested-TLS transports
(every vmess/vless/trojan target behind them judged dead while SS/hy2
passed — a path artifact, but it would poison a whole run).
"""
from __future__ import annotations

import asyncio
import json
import logging
import tempfile
import time
from pathlib import Path

from . import parser as gparser
from . import runner
from . import store as store
from .config import DEFAULTS

log = logging.getLogger("gozar.carrier")

#: outbound types measured safe to carry nested TLS traffic (2026-11-14 bench)
SAFE_CARRIER_TYPES = {"shadowsocks", "hysteria2", "tuic"}
_TYPE_PRIORITY = {"shadowsocks": 0, "hysteria2": 1, "tuic": 2,
                  "vmess": 3, "vless": 3, "trojan": 3, "anytls": 3}

UA = runner.DEFAULT_UA


class CarrierError(RuntimeError):
    """No usable carrier: explicit file invalid, or pool+hunt exhausted."""


def _lat_of(rec: dict) -> float:
    return float(rec.get("avg_latency") or rec.get("latency") or 99999)


def _proved(res: dict) -> bool:
    from .discover import _proved_result
    return bool(_proved_result(res))


async def validate_candidate(cfgd: dict, cfg: dict, max_ms: float,
                             carrier_cfg: dict | None = None) -> tuple[bool, dict, str]:
    """Probe one node (optionally THROUGH a carrier) with the full proof.
    Returns (ok, meta, reason). ok = list-grade proved + latency <= max_ms."""
    targets = [t for t in (cfg.get("targets") or DEFAULTS.get("targets") or []) if t]
    res = await runner.test_config(
        cfgd,
        echo_url=cfg.get("echo_url") or DEFAULTS.get("echo_url", ""),
        target_url=targets,
        timeout=float(cfg.get("timeout") or 10),
        target_timeout=float(cfg.get("target_timeout") or 18),
        ua=UA, verify_ssl=True,
        exit_urls=None, own_ip=cfg.get("_own_ip"), verify_exit=False,
        page_urls=list(cfg.get("page_probe_urls") or DEFAULTS.get("page_probe_urls") or []),
        load_proof=True,
        load_deadline=float(cfg.get("_load_deadline")
                            or cfg.get("load_deadline_sec") or 25),
        load_min_bytes=int(cfg.get("load_min_bytes") or DEFAULTS.get("load_min_bytes", 100000)),
        load_probe_url=cfg.get("load_probe_url") or DEFAULTS.get("load_probe_url", "https://www.google.com/"),
        line_params=cfg.get("_line_params"),
        carrier_cfg=carrier_cfg,
    )
    lat = res.get("latency")
    meta = {"latency_ms": round(lat) if lat else None,
            "load_ms": res.get("load_ms"), "page_ms": res.get("page_ms"),
            "exit_ip": res.get("exit_ip"),
            "type": cfgd.get("type"), "server": cfgd.get("server"),
            "server_port": cfgd.get("server_port")}
    if not _proved(res):
        return False, meta, (res.get("load_reason")
                             or res.get("error") or res.get("security") or "not proved")
    if lat is not None and lat > max_ms:
        return False, meta, f"latency {lat:.0f}ms > carrier ceiling {max_ms:.0f}ms"
    return True, meta, "ok"


def pool_candidates(state: dict) -> list[tuple[dict, dict]]:
    """(cfg_dict, rec) for proved plain-outbound nodes, safest/fastest first."""
    out = []
    for rec in (state or {}).values():
        raw = rec.get("raw")
        if not raw or not rec.get("alive_now") or not store.proved_now(rec):
            continue
        cfgd = gparser.parse(raw)
        if not cfgd or runner.uses_endpoint(cfgd):
            continue
        out.append((cfgd, rec))
    out.sort(key=lambda cr: (_TYPE_PRIORITY.get(cr[0].get("type"), 9),
                             _lat_of(cr[1])))
    return out


def file_candidates(path) -> list[dict]:
    """Parse a user carrier file: one link per line (a gozar list file works).
    Endpoints (wireguard) cannot carry detour traffic as an outbound in our
    builder, so they are skipped with a note instead of failing obscurely."""
    from .discover import _extract_links
    text = Path(path).read_text(encoding="utf-8", errors="ignore")
    out = []
    for link in _extract_links(text):
        cfgd = gparser.parse(link)
        if not cfgd:
            continue
        if runner.uses_endpoint(cfgd):
            log.warning("carrier file: skipping endpoint node %s:%s "
                        "(wireguard cannot detour other nodes)",
                        cfgd.get("server"), cfgd.get("server_port"))
            continue
        out.append(cfgd)
    return out


async def _tls_canary(carrier_cfgd, cfg, state, max_ms) -> bool | None:
    """Can a TLS-transport node (vmess/vless/trojan) be proved THROUGH this
    carrier? None = no canary available in the pool."""
    from . import store as _store
    canary = None
    for cfgd, rec in pool_candidates(state):
        if cfgd.get("type") in ("vmess", "vless", "trojan") \
                and _store.ident(cfgd) != _store.ident(carrier_cfgd):
            canary = cfgd
            break
    if canary is None:
        return None
    ok, _meta, _why = await validate_candidate(canary, cfg, max_ms,
                                               carrier_cfg=carrier_cfgd)
    return ok


def deadline_bump_sec(meta: dict) -> float:
    """Extra deadline budget for the carrier hop, from its measured latency.
    The direct-line profile knows nothing about the extra path."""
    lat = (meta or {}).get("latency_ms") or 0
    return round(min(10.0, 4.0 * lat / 1000.0), 1) if lat else 0.0


async def find_carrier(cfg: dict, state: dict, carrier_file=None,
                       max_ms: float = 3000, hunt: bool = True):
    """Pick THE carrier. Order: explicit file > stored pool > fresh hunt.

    Returns (carrier_cfg_dict, meta). Raises CarrierError with a human
    reason when nothing qualifies (explicit file that fails validation is
    an error, never a silent substitution)."""
    explicit = carrier_file is not None
    tried: set[str] = set()

    async def _try(cands, source):
        for cfgd in cands:
            ident = store.ident(cfgd)
            if ident in tried:
                continue
            tried.add(ident)
            ok, meta, why = await validate_candidate(cfgd, cfg, max_ms)
            log.info("carrier candidate %s (%s:%s): %s",
                     source, cfgd.get("server"), cfgd.get("server_port"),
                     f"OK {meta.get('latency_ms')}ms" if ok else f"rejected ({why})")
            if ok:
                meta = dict(meta, source=source)
                return cfgd, meta
        return None, None

    if explicit:
        cands = file_candidates(carrier_file)
        if not cands:
            raise CarrierError(f"carrier file {carrier_file} holds no usable "
                               "plain-outbound node link")
        got, meta = await _try(cands, "file")
        if got is None:
            raise CarrierError(f"carrier file node(s) failed validation "
                               f"({carrier_file}) — the file is explicit, so "
                               "nothing was substituted. Fix the file or "
                               "drop --carrier-file to hunt in the pool.")
        return await _finish(got, meta, cfg, state, max_ms)

    got, meta = await _try([c for c, _r in pool_candidates(state)[:5]], "pool")
    if got is not None:
        return await _finish(got, meta, cfg, state, max_ms)

    if hunt:
        log.info("no carrier in the stored pool — hunting a fresh one with a "
                 "short discover (stops at the first proved fast node)...")
        hunted = await _hunt(cfg)
        if hunted:
            got, meta = await _try([c for c, _r in hunted], "hunt")
            if got is not None:
                return await _finish(got, meta, cfg, state, max_ms)
    raise CarrierError("no usable carrier found (pool exhausted"
                       + (", fresh hunt found none" if hunt else "")
                       + f"). A carrier must carry a full Google page + payload "
                         f"proof at <= {max_ms:.0f}ms. Run a normal discover "
                         "first, or pass --carrier-file.")


async def _finish(cfgd, meta, cfg, state, max_ms):
    if cfgd.get("type") not in SAFE_CARRIER_TYPES:
        tls_ok = await _tls_canary(cfgd, cfg, state, max_ms)
        meta["tls_ok"] = tls_ok
        if tls_ok is False:
            log.warning("carrier %s is %s: TLS-transport nodes could NOT be "
                        "proved through it (measured artifact) — carrier mode "
                        "will restrict targets to shadowsocks/hysteria2/tuic",
                        cfgd.get("server"), cfgd.get("type"))
            meta["restrict_types"] = sorted(SAFE_CARRIER_TYPES)
        elif tls_ok is None:
            log.warning("carrier %s is %s and no TLS canary was available to "
                        "validate nested-TLS through it — watch the first "
                        "tier's vmess/vless results", cfgd.get("server"),
                        cfgd.get("type"))
    log.info("carrier: %s %s:%s · %sms · load %sms · source=%s",
             meta.get("type"), meta.get("server"), meta.get("server_port"),
             meta.get("latency_ms"), meta.get("load_ms"), meta.get("source"))
    return cfgd, meta


async def _hunt(cfg: dict):
    """Short sub-discover into a scratch state; returns its proved plain
    candidates. The main cfg/state are untouched."""
    from . import discover as _disc
    data_dir = Path(cfg.get("_data_dir") or ".")
    work = data_dir / "carrier-hunt"
    work.mkdir(parents=True, exist_ok=True)
    sub = dict(cfg)
    sub.pop("_carrier_cfg", None); sub.pop("_carrier_server", None)
    sub.pop("_via_carrier", None); sub.pop("_view", None); sub["_hunt"] = True
    sub["fast_n"] = 1; sub["best_n"] = 1; sub["bak_n"] = 0; sub["conn_n"] = 1
    sub["tier_max"] = 400
    sp = work / "state.json"
    tstate = store.load(sp) if sp.exists() else {}
    _disc.data_dir_hint[0] = str(data_dir)
    await _disc.discover(sub, tstate, sp)
    return pool_candidates(tstate)


class CarrierServer:
    """Long-lived sing-box exposing the carrier as a local mixed proxy —
    used to fetch sources through the carrier while per-node tests detour
    through the same outbound in their own batch processes."""

    def __init__(self, carrier_cfgd: dict):
        self.cfgd = carrier_cfgd
        self.port = 0
        self.proc = None
        self._cfg_file = None

    async def start(self) -> int:
        from .runner import build_outbound, free_port, singbox_path, _wait_port_ready
        self.port = free_port()
        conf = {
            "log": {"disabled": True, "timestamp": False},
            "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1",
                          "listen_port": self.port}],
            "outbounds": [build_outbound(self.cfgd, "carrier"),
                          {"type": "direct", "tag": "direct"}],
            "route": {"final": "carrier"},
        }
        work = Path(tempfile.gettempdir()) / "sbcarrier"
        work.mkdir(parents=True, exist_ok=True)
        self._cfg_file = work / f"carrier-{self.port}.json"
        self._cfg_file.write_text(json.dumps(conf), encoding="utf-8")
        self.proc = await asyncio.create_subprocess_exec(
            str(singbox_path()), "run", "-c", str(self._cfg_file),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        if not await _wait_port_ready(self.port, self.proc, max_wait=4.0):
            await self.stop()
            raise CarrierError("carrier sing-box did not open its port")
        return self.port

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def health(self, timeout: float = 10.0) -> bool:
        if not self.port or self.proc is None or self.proc.returncode is not None:
            return False
        try:
            st, _bd, _hd = await asyncio.wait_for(
                runner._test_via_socks(self.port,
                                       "https://www.google.com/generate_204",
                                       timeout, UA, True),
                timeout=timeout + 2)
            return st == 204
        except Exception:                                # noqa: BLE001
            return False

    async def stop(self):
        if self.proc is not None and self.proc.returncode is None:
            self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(), timeout=3)
            except asyncio.TimeoutError:
                self.proc.kill()
        self.proc = None
        if self._cfg_file is not None:
            try:
                self._cfg_file.unlink(missing_ok=True)
            except Exception:                            # noqa: BLE001
                pass




def tun2_lists(state: dict, max_ms: float, n_best: int, n_bak: int):
    """tun2 selection (pure): proved-through-carrier nodes at <= max_ms,
    fastest first. Returns (best_recs, bak_recs). No gen, by design."""
    recs = []
    for rec in (state or {}).values():
        if not rec.get("raw") or rec.get("alive_now") is False:
            continue
        if not store.proved_now(rec):
            continue
        lat = rec.get("avg_latency") or rec.get("latency")
        if lat is None or lat > max_ms:
            continue
        recs.append(rec)
    recs.sort(key=lambda r: (r.get("avg_latency") or r.get("latency") or 99999))
    best = recs[:max(0, n_best)]
    bak = recs[max(0, n_best):max(0, n_best) + max(0, n_bak)]
    return best, bak
