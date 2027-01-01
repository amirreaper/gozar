"""Via-carrier mode (2.7.6+, refined 2.7.7): find ONE good node, then
test/find the rest THROUGH it.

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
it stop meaning anything. Mitigations: a health watchdog before every tier
(discover aborts the cascade instead of mass-producing false-dead
verdicts), a carrier that must itself carry a FULL page + payload proof
before it is trusted, SS/hy2/tuic preference because vless/reality
carriers were measured breaking nested-TLS transports, and PINNING
(2.7.7): a tun2 pool stays bound to the carrier that earned its verdicts.
Re-runs re-validate and reuse that carrier; it is replaced only when it
fails validation (or --repick-carrier says so), and every record carries
`via_carrier` = the carrier ident that earned it, so a change is visible
per node instead of silently rewriting history.
"""
from __future__ import annotations

import asyncio
import json
import logging
import tempfile
import time
from pathlib import Path

from .. import parser as gparser
from .. import runner
from .. import store as store
from ..config import DEFAULTS

log = logging.getLogger("gozar.carrier")

#: outbound types measured safe to carry nested TLS traffic (2026-11-14 bench)
SAFE_CARRIER_TYPES = {"shadowsocks", "hysteria2", "tuic"}
_TYPE_PRIORITY = {"shadowsocks": 0, "hysteria2": 1, "tuic": 2,
                  "vmess": 3, "vless": 3, "trojan": 3, "anytls": 3}
#: a carrier under this payload throughput makes every proof crawl; such a
#: candidate is kept only as a fallback when nothing better exists.
CARRIER_MIN_KBPS = 100

UA = runner.DEFAULT_UA


class CarrierError(RuntimeError):
    """No usable carrier: explicit file invalid, or pool+hunt exhausted."""


def _lat_of(rec: dict) -> float:
    return float(rec.get("avg_latency") or rec.get("latency") or 99999)


def _proved(res: dict) -> bool:
    from ..discover import _proved_result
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
    load_ms = res.get("load_ms") or 0
    load_bytes = res.get("load_bytes") or 0
    meta = {"latency_ms": round(lat) if lat else None,
            "load_ms": res.get("load_ms"), "page_ms": res.get("page_ms"),
            "load_bytes": load_bytes,
            "load_kbps": round(load_bytes / 1024.0 / max(load_ms / 1000.0, 0.01), 1)
            if load_bytes and load_ms else None,
            "exit_ip": res.get("exit_ip"),
            "type": cfgd.get("type"), "server": cfgd.get("server"),
            "server_port": cfgd.get("server_port"),
            "ident": store.ident(cfgd)}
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


def file_candidates(path) -> list[tuple[dict, str]]:
    """Parse a user carrier file: one link per line (a gozar list file works).
    Endpoints (wireguard) cannot carry detour traffic as an outbound in our
    builder, so they are skipped with a note instead of failing obscurely.
    Returns (cfg_dict, raw_link) pairs — the raw link is what pick/connect
    need later to rebuild the same carrier."""
    from ..discover import _extract_links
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
        out.append((cfgd, link))
    return out


async def _tls_canary(carrier_cfgd, cfg, state, max_ms) -> bool | None:
    """Can a TLS-transport node (vmess/vless/trojan) be proved THROUGH this
    carrier? None = no canary available in the pool."""
    canary = None
    for cfgd, rec in pool_candidates(state):
        if cfgd.get("type") in ("vmess", "vless", "trojan") \
                and store.ident(cfgd) != store.ident(carrier_cfgd):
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


async def _try(pairs, source, cfg, max_ms, want, tried, probe_cap,
               take_event=None, on_best=None):
    """Validate candidates sequentially. Returns (found, fallback):
    found = passing with decent throughput (up to `want`), fallback = first
    passing-but-slow candidate kept in case nothing better exists.

    2.9.7: `take_event` (asyncio.Event) makes the search interruptible —
    once set (hop's Ctrl+T) and at least one candidate qualifies, the loop
    stops and returns the best-so-far. `on_best(cfgd, meta, is_fallback)`
    fires for every qualifying candidate so callers can show it live."""
    found, fallback, probes = [], None, 0
    for cfgd, raw in pairs:
        if len(found) >= want or probes >= probe_cap:
            break
        if (take_event is not None and take_event.is_set()
                and (found or fallback is not None)):
            break
        ident = store.ident(cfgd)
        if ident in tried:
            continue
        tried.add(ident)
        probes += 1
        ok, meta, why = await validate_candidate(cfgd, cfg, max_ms)
        kbps = meta.get("load_kbps") or 0
        log.info("carrier candidate %s (%s:%s): %s",
                 source, cfgd.get("server"), cfgd.get("server_port"),
                 f"OK {meta.get('latency_ms')}ms @{kbps:.0f}KB/s" if ok
                 else f"rejected ({why})")
        if not ok:
            continue
        meta = dict(meta, source=source, raw=raw)
        _floor = float(cfg.get("_carrier_min_kbps") or CARRIER_MIN_KBPS)
        if kbps >= _floor:
            found.append((cfgd, meta))
            if on_best is not None:
                try:
                    on_best(cfgd, meta, False)
                except Exception:                    # noqa: BLE001
                    pass
        elif fallback is None:
            fallback = (cfgd, meta)
            if on_best is not None:
                try:
                    on_best(cfgd, meta, True)
                except Exception:                    # noqa: BLE001
                    pass
            log.info("carrier candidate %s:%s passes but is slow "
                     "(%.0fKB/s < %.0fKB/s floor) — kept as fallback only",
                     cfgd.get("server"), cfgd.get("server_port"), kbps,
                     _floor)
    return found, fallback


def _choose(found, fallback):
    if found:
        return min(found, key=lambda cm: (cm[1].get("latency_ms") or 99999))
    return fallback


async def find_carrier(cfg: dict, state: dict, carrier_file=None,
                       max_ms: float = 3000, hunt: bool = True,
                       pin: dict | None = None, repick: bool = False,
                       find_n: int = 1, take_event=None, on_best=None):
    """Pick THE carrier. Order: explicit file > pinned carrier > stored
    pool > fresh hunt. First-fit by default (start working as soon as a
    GOOD carrier passes: latency <= ceiling AND throughput >= floor);
    `find_n > 1` (--carrier-find N) validates up to N good candidates and
    picks the fastest — the "find me 3 good ones" mode.

    A pin (previous meta-tun2 carrier block) is re-validated and reused
    as-is: tun2 verdicts stay comparable across runs until the pinned
    carrier actually fails (or --repick-carrier overrides). Returns
    (carrier_cfg_dict, meta); meta always carries raw + ident so the same
    carrier can be rebuilt at pick/connect time. Raises CarrierError.

    2.9.7: `take_event` + `on_best` (see _try) make the search
    interruptible from the keyboard — hop's Ctrl+T takes the best-so-far
    carrier instead of waiting for the full candidate list."""
    explicit = carrier_file is not None
    want = max(1, int(find_n or 1))
    tried: set[str] = set()
    probe_cap = max(5, want * 3)
    collected, fallback = [], None

    def _absorb(f, fb):
        nonlocal fallback
        collected.extend(f)
        if fallback is None and fb is not None:
            fallback = fb

    if explicit:
        pairs = file_candidates(carrier_file)
        if not pairs:
            raise CarrierError(f"carrier file {carrier_file} holds no usable "
                               "plain-outbound node link")
        f, fb = await _try(pairs, "file", cfg, max_ms, want, tried,
                           probe_cap, take_event=take_event, on_best=on_best)
        _absorb(f, fb)
        got = _choose(collected, fallback)
        if got is None:
            raise CarrierError(f"carrier file node(s) failed validation "
                               f"({carrier_file}) — the file is explicit, so "
                               "nothing was substituted. Fix the file or "
                               "drop --carrier-file to hunt in the pool.")
        return await _finish(got[0], got[1], cfg, state, max_ms)

    if pin and pin.get("raw") and not repick:
        pcfg = gparser.parse(pin["raw"])
        if pcfg and not runner.uses_endpoint(pcfg):
            f, fb = await _try([(pcfg, pin["raw"])], "pin", cfg, max_ms, 1,
                               tried, 1, take_event=take_event, on_best=on_best)
            _absorb(f, fb)
            if collected and (len(collected) >= want
                                or (take_event is not None and take_event.is_set())):
                log.info("carrier pinned from the last tun2 run "
                         "(%s:%s) — reusing it so verdicts stay comparable",
                         pcfg.get("server"), pcfg.get("server_port"))
                return await _finish(collected[0][0], collected[0][1],
                                     cfg, state, max_ms)
            if collected:
                # --carrier-find N: the pin is candidate #1, but the user
                # asked for a best-of-N comparison — keep searching.
                log.info("carrier pinned (%s:%s) counts as candidate 1 of "
                         "%d — validating more for a fastest-of comparison",
                         pcfg.get("server"), pcfg.get("server_port"), want)
            if not collected:
                log.warning("pinned carrier %s:%s no longer validates — "
                            "falling back to pool/hunt; old tun2 verdicts were "
                            "earned through it (see via_carrier stamps)",
                            pcfg.get("server"), pcfg.get("server_port"))

    pool_pairs = [(c, r.get("raw") or "") for c, r in pool_candidates(state)]
    f, fb = await _try(pool_pairs, "pool", cfg, max_ms,
                       want - len(collected), tried, probe_cap,
                       take_event=take_event, on_best=on_best)
    _absorb(f, fb)
    _taken = (take_event is not None and take_event.is_set()
              and (collected or fallback is not None))
    if len(collected) < want and hunt and not _taken:
        log.info("no good carrier yet — hunting fresh node(s) with a short "
                 "discover (stops at %d proved fast node(s))...", want)
        hunted = await _hunt(cfg, want=want)
        f, fb = await _try([(c, r.get("raw") or "") for c, r in hunted],
                           "hunt", cfg, max_ms, want - len(collected),
                           tried, probe_cap, take_event=take_event,
                           on_best=on_best)
        _absorb(f, fb)
    got = _choose(collected, fallback)
    if got is None:
        raise CarrierError("no usable carrier found (pool exhausted"
                           + (", fresh hunt found none" if hunt else "")
                           + f"). A carrier must carry a full Google page + "
                             f"payload proof at <= {max_ms:.0f}ms. Run a "
                             "normal discover first, or pass --carrier-file.")
    return await _finish(got[0], got[1], cfg, state, max_ms)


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
    log.info("carrier: %s %s:%s · %sms · load %sms · %sKB/s · source=%s",
             meta.get("type"), meta.get("server"), meta.get("server_port"),
             meta.get("latency_ms"), meta.get("load_ms"),
             meta.get("load_kbps"), meta.get("source"))
    return cfgd, meta


async def _hunt(cfg: dict, want: int = 1):
    """Short sub-discover into a scratch state; returns its proved plain
    candidates. The main cfg/state are untouched."""
    from .. import discover as _disc
    data_dir = Path(cfg.get("_data_dir") or ".")
    work = data_dir / "carrier-hunt"
    work.mkdir(parents=True, exist_ok=True)
    sub = dict(cfg)
    sub.pop("_carrier_cfg", None); sub.pop("_carrier_server", None)
    sub.pop("_via_carrier", None); sub.pop("_view", None); sub["_hunt"] = True
    want = max(1, int(want or 1))
    sub["fast_n"] = want; sub["best_n"] = want; sub["bak_n"] = 0
    sub["conn_n"] = want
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
        self._workdir = None

    async def start(self) -> int:
        from ..runner import build_outbound, free_port, launch_singbox, _wait_port_ready, _rm_workdir
        self.port = free_port()
        conf = {
            "log": {"disabled": True, "timestamp": False},
            "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1",
                          "listen_port": self.port}],
            "outbounds": [build_outbound(self.cfgd, "carrier"),
                          {"type": "direct", "tag": "direct"}],
            "route": {"final": "carrier"},
        }
        if self._workdir is not None:      # re-start without stop(): tidy first
            _rm_workdir(self._workdir)
        self._workdir = Path(tempfile.mkdtemp(prefix="gozar-carrier-"))
        self._cfg_file = self._workdir / f"carrier-{self.port}.json"
        self._cfg_file.write_text(json.dumps(conf), encoding="utf-8")
        self.proc = await launch_singbox(self._cfg_file, quiet=True)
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
        if self._workdir is not None:
            from ..runner import _rm_workdir
            _rm_workdir(self._workdir)
            self._workdir = None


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


def write_tun2_outputs(data_dir, tstate: dict, meta: dict, max_ms: float,
                       cfg: dict, summary: dict | None = None):
    """Publish tun2.txt/tun2bak.txt + meta-tun2.json from a tun2 state.
    Shared by discover --via-carrier, check --via-carrier and pick, so the
    three can never drift on what tun2 means."""
    data = Path(data_dir)
    n_best = int(cfg.get("best_n") or 30)
    n_bak = int(cfg.get("bak_n") or 60)
    best, bak = tun2_lists(tstate, max_ms, n_best, n_bak)
    store.ensure_private_dir(data)
    for fname, recs in (("tun2.txt", best), ("tun2bak.txt", bak)):
        store.write_private_text(
            data / fname, "".join(r["raw"].rstrip() + "\n" for r in recs))
    summary = summary or {}
    store.write_private_text(data / "meta-tun2.json", json.dumps(
        {"ts": int(time.time()), "mode": "tun2", "carrier": meta,
         "carrier_max_ms": max_ms, "tun2": len(best), "tun2bak": len(bak),
         "alive": summary.get("alive"), "proved": summary.get("target_ok"),
         "tested": summary.get("tested")},
        ensure_ascii=False, indent=1))
    return best, bak
