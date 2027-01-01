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
#: source-infrastructure canaries a carrier must reach (2.9.13): hop runs
#: fetch node sources THROUGH the carrier, so a tunnel that cannot open
#: GitHub is useless as a carrier no matter how fast it is.
CANARY_URLS = ("https://github.com/", "https://raw.githubusercontent.com/")

UA = runner.DEFAULT_UA


class CarrierError(RuntimeError):
    """No usable carrier: explicit file invalid, or pool+hunt exhausted."""


def _lat_of(rec: dict) -> float:
    return float(rec.get("avg_latency") or rec.get("latency") or 99999)


def _proved(res: dict) -> bool:
    from ..discover import _proved_result
    return bool(_proved_result(res))


async def validate_candidate(cfgd: dict, cfg: dict, max_ms: float,
                             carrier_cfg: dict | None = None,
                             require_targets: bool = True) -> tuple[bool, dict, str]:
    """Probe one node (optionally THROUGH a carrier) with the full proof.
    Returns (ok, meta, reason).

    require_targets=True (end nodes): list-grade proof — alive + ALL targets
    + page + load (via _proved_result). require_targets=False (the carrier
    ITSELF, 2.9.13): the user's targets are NOT required — what a carrier
    must prove is a REAL tunnel (echo alive, no leak), a real page, the
    payload proof, and that source infrastructure is reachable through it
    (CANARY_URLS: GitHub must open, because hop runs fetch sources through
    the carrier). target_ok is still measured and recorded in meta as a
    preference signal, never as a gate."""
    targets = [t for t in (cfg.get("targets") or DEFAULTS.get("targets") or []) if t]
    if not require_targets:
        for _u in CANARY_URLS:
            if _u not in targets:
                targets.append(_u)
    _min_bytes = int(cfg.get("load_min_bytes") or DEFAULTS.get("load_min_bytes", 100000))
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
        load_min_bytes=_min_bytes,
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
            "ident": store.ident(cfgd),
            "target_ok": res.get("target_ok"),
            # 2.9.16: tunnel-alive classification for soft-pin handling —
            # echo+page OK but payload/canary incomplete is a WORKING tunnel
            # on a weak line, not a dead node (see _try soft fallback).
            "alive": bool(res.get("alive")), "page_ok": bool(res.get("page_ok")),
            "leak": bool(res.get("leak"))}
    if require_targets:
        if not _proved(res):
            return False, meta, (res.get("load_reason")
                                 or res.get("error") or res.get("security") or "not proved")
    else:
        _canary_ok = any((rec.get("reached") or rec.get("ok"))
                         for _u, rec in (res.get("targets") or {}).items()
                         if _u in CANARY_URLS)
        meta["canary_ok"] = _canary_ok
        if res.get("leak"):
            return False, meta, "leak (exit IP equals own IP \u2014 tunnel not carrying)"
        if not res.get("alive"):
            return False, meta, (res.get("load_reason") or res.get("error")
                                 or res.get("security") or "not alive (echo failed)")
        if not res.get("page_ok"):
            return False, meta, "no real page through the tunnel"
        if not (res.get("load_ok") and load_bytes >= _min_bytes):
            return False, meta, (res.get("load_reason") or res.get("error")
                                 or "payload proof failed")
        if not _canary_ok:
            return False, meta, ("source canary unreachable through the tunnel "
                                 "(github/raw.githubusercontent must open \u2014 "
                                 "hop fetches sources through the carrier)")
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
    found = passing with decent throughput (up to `want`), fallback = fastest
    passing-but-slow candidate kept in case nothing better exists.

    2.9.7: `take_event` (asyncio.Event) makes the search interruptible —
    once set (hop's Ctrl+T) and at least one candidate qualifies, the loop
    stops and returns the best-so-far. `on_best(cfgd, meta, is_fallback)`
    fires for every qualifying candidate so callers can show it live."""
    found, fallback, soft, probes = [], None, None, 0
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
        ok, meta, why = await validate_candidate(cfgd, cfg, max_ms,
                                                     require_targets=False)
        kbps = meta.get("load_kbps") or 0
        log.info("carrier candidate %s (%s:%s): %s",
                 source, cfgd.get("server"), cfgd.get("server_port"),
                 f"OK {meta.get('latency_ms')}ms @{kbps:.0f}KB/s" if ok
                 else f"rejected ({why})")
        if not ok:
            # 2.9.16 soft candidate: the tunnel demonstrably carries echo +
            # a real page but the payload proof (or canary/latency) failed —
            # on a weak line that is a working node measured at a bad
            # moment, not a corpse. Kept (tagged soft) as the last-resort
            # fallback so a pin like this is ASKED about, never silently
            # discarded; never fires on_best (Ctrl+T must not take it
            # silently) and never beats a proved candidate.
            if meta.get("alive") and meta.get("page_ok") and not meta.get("leak"):
                _sm = dict(meta, source=source, raw=raw, soft=True, why=why)
                if (soft is None
                        or (_sm.get("load_bytes") or 0)
                        > (soft[1].get("load_bytes") or 0)):
                    soft = (cfgd, _sm)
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
        elif fallback is None or kbps > (fallback[1].get("load_kbps") or 0):
            _first_fb = fallback is None
            fallback = (cfgd, meta)
            if on_best is not None:
                try:
                    on_best(cfgd, meta, True)
                except Exception:                    # noqa: BLE001
                    pass
            if _first_fb:
                log.info("carrier candidate %s:%s passes but is slow "
                         "(%.0fKB/s < %.0fKB/s floor) — kept as fallback only",
                         cfgd.get("server"), cfgd.get("server_port"), kbps,
                         _floor)
    return found, (fallback if fallback is not None else soft)


def _choose(found, fallback):
    # fastest-of-N means FASTEST (payload throughput), latency as tiebreak \u2014
    # the carrier ceiling already bounds latency (2.9.13; was min-latency).
    if found:
        return min(found, key=lambda cm: (-(cm[1].get("load_kbps") or 0),
                                         cm[1].get("latency_ms") or 99999))
    return fallback


async def find_carrier(cfg: dict, state: dict, carrier_file=None,
                       max_ms: float = 3000, hunt: bool = True,
                       pin: dict | None = None, repick: bool = False,
                       find_n: int = 1, take_event=None, on_best=None,
                       slow_pin_choice=None):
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
    carrier instead of waiting for the full candidate list.

    2.9.13: proof for the carrier itself no longer requires the user's
    targets (see validate_candidate); the hunt grades candidates LIVE as
    the sub-discover proves them (Ctrl+T / best-so-far work during the
    gather, not only after it); and a pin that proves but is slow is
    never silently discarded — `slow_pin_choice(meta)` decides:
    "keep" / "find" / "abort" (default "find" when no callback given).
    A dead pin still falls through automatically."""
    explicit = carrier_file is not None
    want = max(1, int(find_n or 1))
    tried: set[str] = set()
    probe_cap = max(12, want * 3)   # 2.9.16: re-check the live list properly before hunting
    collected, fallback = [], None

    def _absorb(f, fb):
        nonlocal fallback
        collected.extend(f)
        if fb is None:
            return
        if fallback is None:
            fallback = fb
        elif fallback[1].get("soft") and not fb[1].get("soft"):
            fallback = fb   # 2.9.16: proved slow beats soft, always

    if explicit:
        pairs = file_candidates(carrier_file)
        if not pairs:
            raise CarrierError(f"carrier file {carrier_file} holds no usable "
                               "plain-outbound node link")
        f, fb = await _try(pairs, "file", cfg, max_ms, want, tried,
                           probe_cap, take_event=take_event, on_best=on_best)
        _absorb(f, fb)
        got = _choose(collected, fallback)
        if got is not None and got[1].get("soft"):
            got = None   # 2.9.16: an explicit file must PROVE, not almost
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
            elif fb is not None:
                # Pin PROVED but slow (2.9.13) \u2014 or SOFT (2.9.16: echo+page
                # OK, payload proof incomplete on a weak line): a working
                # carrier is never silently discarded \u2014 the caller decides
                # (interactive y/f/n prompt; --hard / non-tty keep it).
                # A dead pin (fb is None) still falls through automatically.
                _kbps = fb[1].get("load_kbps") or 0
                _soft = bool(fb[1].get("soft"))
                _desc = (f"payload proof incomplete ({fb[1].get('why')})"
                         if _soft else f"slow ({_kbps:.0f}KB/s)")
                if take_event is not None and take_event.is_set():
                    log.info("Ctrl+T \u2014 keeping the %s pinned carrier "
                             "(%s:%s) instead of searching",
                             _desc, pcfg.get("server"), pcfg.get("server_port"))
                    return await _finish(fb[0], fb[1], cfg, state, max_ms)
                log.info("pinned carrier %s:%s is alive but %s "
                         "(%.0fKB/s < %.0fKB/s floor)",
                         pcfg.get("server"), pcfg.get("server_port"), _desc,
                         _kbps,
                         float(cfg.get("_carrier_min_kbps") or CARRIER_MIN_KBPS))
                _choice = slow_pin_choice(fb[1]) if slow_pin_choice else "find"
                if _choice == "keep":
                    log.info("keeping the pinned carrier \u2014 verdicts "
                             "stay comparable; --repick-carrier searches "
                             "for a better one")
                    return await _finish(fb[0], fb[1], cfg, state, max_ms)
                if _choice == "abort":
                    raise CarrierError(
                        f"pinned carrier {pcfg.get('server')}:"
                        f"{pcfg.get('server_port')} is {_desc} "
                        "and you chose not to continue with it. Re-run to "
                        "search for a better carrier, or keep this pin.")
                log.info("searching for a better carrier (the pinned one "
                         "stays as fallback)...")
            else:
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
                 "discover (stops at the first carrier-grade node; "
                 "Ctrl+T takes the best so far)...")
        hunted = await _hunt(cfg, want=want, max_ms=max_ms,
                             take_event=take_event, on_best=on_best)
        f, fb = await _try([(c, r.get("raw") or "") for c, r in hunted],
                           "hunt", cfg, max_ms, want - len(collected),
                           tried, probe_cap, take_event=take_event,
                           on_best=on_best)
        _absorb(f, fb)
    got = _choose(collected, fallback)
    if got is not None and got[1].get("soft"):
        log.warning("using %s:%s as a LAST-RESORT carrier \u2014 echo+page OK "
                    "but payload proof incomplete (%s); verdicts earned "
                    "through it this run are provisional",
                    got[0].get("server"), got[0].get("server_port"),
                    got[1].get("why"))
    if got is None:
        raise CarrierError("no usable carrier found (pool exhausted"
                           + (", fresh hunt found none" if hunt else "")
                           + f"). A carrier must carry a real page + "
                             f"payload proof + source canaries (github) at "
                             f"<= {max_ms:.0f}ms. Run a normal discover first, "
                             "pass --carrier-file, or pin one from your "
                             "current pool with `hop find --from-pool`.")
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


async def _hunt(cfg: dict, want: int = 1, max_ms: float = 3000,
                take_event=None, on_best=None):
    """Short sub-discover into a scratch state; returns carrier candidates
    as (cfg_dict, raw) pairs. The main cfg/state are untouched.

    2.9.13: candidates are graded LIVE as the sub-discover proves them
    (on_live hook — real tunnel + page + payload + GitHub canary, from
    the result the discover already paid for; no extra probing), so
    on_best/[best so far] and Ctrl+T work DURING the gather instead of
    only after it. The sub-discover stops at the first carrier-grade
    node (first-fit) or when Ctrl+T has something to take. Scratch
    targets are the canaries only: the scratch verdicts are throwaway,
    and _try re-validates every returned candidate properly anyway."""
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
    sub["targets"] = list(CANARY_URLS)
    sub.pop("target_url", None)
    # >=24 concurrency keeps the tester's speculative payload proof on, so
    # even canary-marginal nodes carry load numbers for grading (2.7.5).
    sub["test_concurrency"] = max(24, int(cfg.get("test_concurrency") or 0))
    sp = work / "state.json"
    tstate = store.load(sp) if sp.exists() else {}
    _disc.data_dir_hint[0] = str(data_dir)
    _floor = float(cfg.get("_carrier_min_kbps") or CARRIER_MIN_KBPS)
    _min_bytes = int(cfg.get("load_min_bytes")
                     or DEFAULTS.get("load_min_bytes", 100000))
    graded = []        # (cfgd, meta, is_fallback)
    _seen: set = set()
    stop = asyncio.Event()

    def _grade(c, r):
        if runner.uses_endpoint(c):
            return
        ident = store.ident(c)
        if ident in _seen:
            return
        _seen.add(ident)
        if r.get("leak") or not r.get("alive") or not r.get("page_ok"):
            return
        _lb = r.get("load_bytes") or 0
        _lm = r.get("load_ms") or 0
        if not (r.get("load_ok") and _lb >= _min_bytes and _lm):
            return
        if not any((rec.get("reached") or rec.get("ok"))
                   for _u, rec in (r.get("targets") or {}).items()
                   if _u in CANARY_URLS):
            return
        _lat = r.get("latency")
        if _lat is not None and _lat > max_ms:
            return
        _kbps = round(_lb / 1024.0 / max(_lm / 1000.0, 0.01), 1)
        meta = {"latency_ms": round(_lat) if _lat else None,
                "load_ms": _lm, "page_ms": r.get("page_ms"),
                "load_bytes": _lb, "load_kbps": _kbps,
                "exit_ip": r.get("exit_ip"),
                "type": c.get("type"), "server": c.get("server"),
                "server_port": c.get("server_port"),
                "ident": ident, "target_ok": r.get("target_ok"),
                "canary_ok": True, "source": "hunt"}
        _is_fb = _kbps < _floor
        graded.append((c, meta, _is_fb))
        if on_best is not None:
            try:
                on_best(c, meta, _is_fb)
            except Exception:                    # noqa: BLE001
                pass
        _good = sum(1 for _c, _m, _f in graded if not _f)
        if _good >= want or (take_event is not None and take_event.is_set()):
            stop.set()

    def _hook(c, r):
        try:
            _grade(c, r)
        except Exception:                        # noqa: BLE001
            log.debug("hunt carrier grading failed", exc_info=True)

    await _disc.discover(sub, tstate, sp, on_live=_hook, stop_event=stop)
    # graded candidates first (already carrier-grade from live results),
    # then the scratch pool's proved records; raw links via the scratch
    # records (keyed by their parsed-config ident, D18-safe map).
    by_ident = {}
    for _k, _rec in tstate.items():
        by_ident[_k] = _rec
        _raw = _rec.get("raw") or ""
        if _raw:
            _pc = gparser.parse(_raw)
            if _pc:
                by_ident.setdefault(store.ident(_pc), _rec)
    pairs, have = [], set()
    for _cfgd, _meta, _fb in graded:
        _ident = store.ident(_cfgd)
        if _ident in have:
            continue
        have.add(_ident)
        _rec = by_ident.get(_ident) or {}
        pairs.append((_cfgd, _rec.get("raw") or ""))
    for _cfgd, _rec in pool_candidates(tstate):
        _ident = store.ident(_cfgd)
        if _ident not in have:
            have.add(_ident)
            pairs.append((_cfgd, _rec.get("raw") or ""))
    return pairs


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
