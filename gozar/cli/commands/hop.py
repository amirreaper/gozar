"""cli.commands — hop commands (2.9.3 split of cli.py)."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import textwrap
import time
from pathlib import Path

from ... import connect, live, output, store as store
from ... import discover as ct
from ... import doctor
from ...config import load_config, apply_preset, HARD_MODE, resolve_data_dir
from ...display import _print_run_table

log = logging.getLogger("bot")
from .hunt import cmd_check_carrier, cmd_discover_carrier

from ..shared import (DEFAULT_CONFIG, PROTO_ALIASES, _paths,
                         _prune_archive, _require_engine, _speed_filtered,
                         _tun2_pin, _tun2_warn_change, _write_outputs,
                         cfg_for_test, find_carrier_keyed,
                         find_carrier_keyed_sync, load_or_reset_state)


def _hop_ask(prompt: str) -> bool:
    """Interactive yes/no for the bare `gozar hop` offer. Non-tty (scripts)
    proceeds without asking — a prompt in a pipe would hang forever."""
    if not sys.stdin.isatty():
        return True
    try:
        ans = input(prompt).strip().lower()
    except EOFError:
        return False
    return ans in ("", "y", "yes")
def _hop_save_pin(data, tstate, tsp, meta, max_ms, cfg, old_pin):
    """Persist a chosen carrier as THE hop pin (meta-tun2.json) + warn on
    change. Shared by `hop find` and `hop find --from-pool` (2.9.13)."""
    from ... import carrier as carrier_mod
    _tun2_warn_change(old_pin, meta)
    if tsp.exists():
        carrier_mod.write_tun2_outputs(data, tstate, meta, max_ms, cfg)
    else:
        store.write_private_text(data / "meta-tun2.json", json.dumps(
            {"ts": int(time.time()), "mode": "tun2", "carrier": meta,
             "carrier_max_ms": max_ms, "tun2": 0, "tun2bak": 0},
            ensure_ascii=False, indent=1))
    log.info("hop default carrier pinned: %s:%s (%sms, %sKB/s, source=%s) "
             "\u2014 saved in meta-tun2.json",
             meta.get("server"), meta.get("server_port"),
             meta.get("latency_ms"), round(meta.get("load_kbps") or 0),
             meta.get("source"))
    if tstate:
        log.info("Existing tun2 verdicts were earned through the previous "
                 "carrier (per-record via_carrier stamps). Refresh with "
                 "`gozar hop discover` or `gozar hop check`.")


def _hop_find_from_pool(cfg, tc, pool, tstate, tsp, data, max_ms, old_pin,
                        spec):
    """`hop find --from-pool [N]` (2.9.13): pin a carrier picked from the
    CURRENT pool instead of hunting. Candidates are the proved
    plain-outbound records (pool_candidates order: safest type, then
    fastest). Interactive number pick, or `spec` = 1-based index for
    scripts. The chosen node is validated as a carrier (real tunnel +
    page + payload + source canary) before anything is pinned."""
    from ... import carrier as carrier_mod
    cands = carrier_mod.pool_candidates(pool)
    if not cands:
        log.error("no proved plain-outbound carrier candidates in the "
                  "current pool \u2014 run a normal discover first")
        return 2
    print("  carrier candidates from the current pool (proved, safest first):")
    for _i, (_cfgd, _rec) in enumerate(cands, 1):
        _kb = _rec.get("load_kbps")
        _lat = _rec.get("avg_latency") or _rec.get("latency")
        print(f"    {_i:>3}. {_cfgd.get('type'):<13} "
              f"{_cfgd.get('server')}:{_cfgd.get('server_port')}  "
              f"lat {_lat if _lat is not None else '?'}ms  "
              f"load {_kb if _kb is not None else '?'}KB/s")
    idx = None
    if spec != "pick":
        try:
            idx = int(spec)
        except (TypeError, ValueError):
            log.error("--from-pool expects a number (or no value for the "
                      "interactive pick)")
            return 2
    else:
        if not sys.stdin.isatty():
            log.error("--from-pool needs a number from scripts (e.g. "
                      "--from-pool 2) \u2014 the list above is that order")
            return 2
        while idx is None:
            try:
                ans = input("  pick a number (q = cancel): ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                return 1
            if ans in ("q", "quit"):
                log.info("hop find --from-pool: cancelled, nothing pinned")
                return 1
            try:
                _v = int(ans)
                if not 1 <= _v <= len(cands):
                    raise ValueError
                idx = _v
            except ValueError:
                print(f"  enter a number 1..{len(cands)} or q")
    if not 1 <= idx <= len(cands):
        log.error("--from-pool %d: out of range (1..%d)", idx, len(cands))
        return 2
    cfgd, rec = cands[idx - 1]
    raw = rec.get("raw") or ""
    print(f"  validating {cfgd.get('server')}:{cfgd.get('server_port')} "
          "as carrier ...", flush=True)

    async def _validate_and_finish():
        _ok, _meta, _why = await carrier_mod.validate_candidate(
            cfgd, tc, max_ms, require_targets=False)
        if not _ok:
            return False, _meta, _why
        _meta = dict(_meta, source="pool", raw=raw)
        _c, _meta = await carrier_mod._finish(cfgd, _meta, tc, pool, max_ms)
        return True, _meta, "ok"

    _ok, meta, _why = asyncio.run(_validate_and_finish())
    if not _ok:
        log.error("chosen node does not validate as a carrier (%s) \u2014 "
                  "nothing pinned", _why)
        return 2
    _floor = float(tc.get("_carrier_min_kbps") or carrier_mod.CARRIER_MIN_KBPS)
    if (meta.get("load_kbps") or 0) < _floor:
        log.warning("chosen carrier is slow (%.0fKB/s < %.0fKB/s floor) \u2014 "
                    "pinning it anyway (your pick); `hop find` hunts a "
                    "faster one", meta.get("load_kbps") or 0, _floor)
    _hop_save_pin(data, tstate, tsp, meta, max_ms, cfg, old_pin)
    return 0


def cmd_hop_find(cfg) -> int:
    """`gozar hop find`: validate a fresh carrier and pin it as THE hop
    default (meta-tun2.json). First good carrier wins unless --carrier-find
    N asks for fastest-of-N. `--from-pool [N]` instead pins a carrier
    picked from the current pool's proved nodes. Existing tun2 verdicts
    keep their via_carrier stamps; refresh them with
    `gozar hop discover` / `hop check`."""
    from ... import carrier as carrier_mod
    _require_engine()
    data, sp = _paths(cfg)
    ct.data_dir_hint[0] = data
    max_ms = float(cfg.get("carrier_max_ms") or 3000)
    find_n = int(cfg.get("carrier_find_n") or 1)
    old_pin = _tun2_pin(data)
    tsp = Path(data) / "tun2-work" / "state-tun2.json"
    tstate = store.load(tsp) if tsp.exists() else {}
    pool = dict(store.load(sp))
    pool.update(tstate)
    tc = cfg_for_test(cfg)
    tc["_data_dir"] = str(data)
    if cfg.get("_hop_strict"):
        # strict carrier: same 100KB proof (the Google document is not much
        # bigger — 2.8.0 first cut at 300KB rejected every carrier), but a
        # 250KB/s throughput floor (`_carrier_min_kbps` in carrier._try)
        tc["_carrier_min_kbps"] = 250
    if cfg.get("_carrier_from_pool") is not None:
        return _hop_find_from_pool(cfg, tc, pool, tstate, tsp, data,
                                   max_ms, old_pin,
                                   cfg.get("_carrier_from_pool"))
    try:
        # 2.9.7: interactive hunt — Ctrl+T takes the best-so-far carrier
        _ccfg, meta = find_carrier_keyed_sync(
            tc, pool, carrier_file=cfg.get("_carrier_file"),
            max_ms=max_ms, pin=None, repick=True, find_n=find_n)
    except carrier_mod.CarrierError as e:
        log.error("%s", e)
        return 2
    _hop_save_pin(data, tstate, tsp, meta, max_ms, cfg, old_pin)
    return 0
def cmd_hop_autoconnect(cfg, mode=None, port=None, fast_n=None,
                        conn_n=None) -> int:
    """Bare `gozar hop`: connect to the best node proved through the pinned
    carrier. No working pin / no tun2 nodes -> offer to find a carrier and
    hunt a small tun2 batch first. The chosen node is live-verified THROUGH
    the carrier before connecting; refusals persist and the next best is
    tried."""
    from ... import carrier as carrier_mod
    from ... import parser as gparser
    _require_engine()
    data, sp = _paths(cfg)
    ct.data_dir_hint[0] = data
    max_ms = float(cfg.get("carrier_max_ms") or 3000)
    n_best = int(cfg.get("best_n") or 30)
    n_bak = int(cfg.get("bak_n") or 60)
    tsp = Path(data) / "tun2-work" / "state-tun2.json"

    def _load():
        ts = store.load(tsp) if tsp.exists() else {}
        md = {}
        mp = Path(data) / "meta-tun2.json"
        if mp.exists():
            try:
                md = json.loads(mp.read_text(encoding="utf-8")) or {}
            except Exception:                            # noqa: BLE001
                md = {}
        b, k = (carrier_mod.tun2_lists(ts, max_ms, n_best, n_bak)
                if ts else ([], []))
        return ts, md, b, k

    tstate, meta_doc, best, bak = _load()
    pin = (meta_doc or {}).get("carrier")
    carrier_cfgd = None
    _pin_sink: list = []
    _carrier_meta_box: dict = {}   # 2.9.17: meta for Ctrl+F tun2 finds
    _pin_rejected = False
    if pin and (best or bak):
        pool = dict(store.load(sp))
        pool.update(tstate)
        tc = cfg_for_test(cfg)
        tc["_data_dir"] = str(data)
        try:
            # 2.9.16: keyed pin attempt — Ctrl+T takes the best-so-far pool
            # candidate while it probes, and a slow/soft pin prompts
            # y/f/n here (it used to be silently discarded, hunt and all).
            carrier_cfgd, _cm = asyncio.run(find_carrier_keyed(
                tc, pool, max_ms=max_ms, pin=pin, hunt=False, find_n=1,
                pin_choice_sink=_pin_sink))
            _carrier_meta_box["meta"] = _cm
        except carrier_mod.CarrierError:
            carrier_cfgd = None
            _pin_rejected = True
    if _pin_sink and _pin_sink[-1] == "abort":
        log.info("hop: cancelled at the pinned-carrier prompt.")
        return 1
    if carrier_cfgd is None:
        if not _hop_ask("No working pinned carrier / proven tun2 node. "
                        "Find a suitable carrier and hunt tun2 nodes now? "
                        "[Y/n] "):
            log.info("Aborted. `gozar hop find` pins a carrier when ready; "
                     "`gozar hop discover` hunts through it.")
            return 2
        small = dict(cfg)
        # bare-hop populate defaults (2.8.0): 9 fast + 12 connected — enough
        # choice to pick a reliable one without a 50-node marathon; -nf/-nt
        # on `gozar hop` override.
        small["fast_n"] = int(fast_n or 9)
        small["connected_n"] = int(conn_n or 12)
        _pre_ident = (pin or {}).get("ident")
        cmd_discover_carrier(small)
        tstate, meta_doc, best, bak = _load()
        pin = (meta_doc or {}).get("carrier")
        craw = (pin or {}).get("raw")
        carrier_cfgd = gparser.parse(craw) if craw else None
        if (carrier_cfgd is not None and _pre_ident
                and (pin or {}).get("ident") == _pre_ident and _pin_rejected):
            # 2.9.16: the hunt pinned nothing new (same ident as the pin
            # rejected minutes ago) — never reuse it blind. One fresh
            # keyed validation decides: a flaky line may pass now (and a
            # slow/soft pin prompts again); if it still fails, stop here
            # instead of connecting through a carrier we just rejected.
            _pool2 = dict(store.load(sp))
            _pool2.update(tstate)
            _tc2 = cfg_for_test(cfg)
            _tc2["_data_dir"] = str(data)
            try:
                carrier_cfgd, _cm2 = asyncio.run(find_carrier_keyed(
                    _tc2, _pool2, max_ms=max_ms, pin=pin, hunt=False,
                    find_n=1, pin_choice_sink=_pin_sink))
                _carrier_meta_box["meta"] = _cm2
            except carrier_mod.CarrierError:
                if _pin_sink and _pin_sink[-1] == "abort":
                    log.info("hop: cancelled at the pinned-carrier prompt.")
                    return 1
                log.error("hop: no new carrier was pinned and the old "
                          "pinned carrier (%s:%s) still does not validate "
                          "\u2014 not connecting through it. Run "
                          "`gozar hop find` to pin a working carrier.",
                          pin.get("server"), pin.get("server_port"))
                return 2
    if carrier_cfgd is None or not (best or bak):
        log.error("hop: nothing proved through a carrier. Run "
                  "`gozar hop find`, then `gozar hop discover`.")
        return 2

    from ... import connect as connect_mod
    from ... import runner as runner_mod
    from ... import ui_pick as _up
    from ...checker import compute_fast_threshold as _cft
    port = port or cfg.get("connect", {}).get("port", 2080)
    mode = mode or cfg.get("connect", {}).get("mode", "proxy")
    try:
        own_ip, own_loc = asyncio.run(_up._own_ip_for_verify(cfg))
    except Exception:                                    # noqa: BLE001
        own_ip = own_loc = None
    _fthr = _cft(None, cfg)
    _strict = bool(cfg.get("_hop_strict"))
    _load_min = (150000 if _strict
                 else int(cfg.get("load_min_bytes", 100000) or 100000))
    def _verify_through(rec):
        """Verify one tun2 candidate THROUGH the carrier (2.9.15: extracted
        so the session walk re-verifies each next node with the exact same
        proof). Returns ("pass"|"refuse", rec, res); refusals/deads are
        persisted to the tun2 state before returning."""
        parsed = gparser.parse(rec.get("raw", ""))
        if not parsed:
            return ("refuse", rec, None)
        log.info("Verifying %s:%s through the carrier before hop-connect...",
                 rec.get("server"), rec.get("server_port"))
        res = asyncio.run(runner_mod.test_config(
            parsed,
            echo_url=cfg.get("echo_url"),
            target_url=cfg.get("targets") or [],
            timeout=cfg.get("timeout", 8),
            target_timeout=cfg.get("target_timeout", 12),
            startup=cfg.get("startup_delay", 0.8),
            verify_ssl=cfg.get("verify_ssl", False),
            exit_urls=cfg.get("exit_probe_urls"),
            own_ip=own_ip,
            verify_exit=cfg.get("verify_exit_ip", True),
            page_urls=[u for u in (cfg.get("page_probe_urls") or []) if u],
            load_proof=bool(cfg.get("load_proof", False)),
            load_deadline=float(cfg.get("load_deadline_sec", 20) or 20),
            load_min_bytes=_load_min,
            load_probe_url=cfg.get("load_probe_url")
            or "https://www.google.com/",
            page_require_body=bool(cfg.get("page_require_body", False)),
            retry_once=True,
            carrier_cfg=carrier_cfgd,
        ))
        if res is None:
            log.warning("%s:%s unparsable on verify — skipping",
                        rec.get("server"), rec.get("server_port"))
            return ("refuse", rec, None)
        res.setdefault("line_ip", own_ip)
        res.setdefault("line_loc", own_loc)
        res.setdefault("via_carrier", (pin or {}).get("ident"))
        _k = next((kk for kk, vv in tstate.items()
                   if vv.get("raw") == rec.get("raw")),
                  store.ident(parsed))
        ct._update_state(tstate, [(parsed, res)], _fthr,
                         cfg.get("backup_max_ms", 4000),
                         cfg.get("latency_basis", "echo"),
                         key_of=lambda _c, _kk=_k: _kk,
                         fail_threshold=cfg.get("fail_demote_after"))
        store.save(tsp, tstate)
        try:
            carrier_mod.write_tun2_outputs(data, tstate, pin or {},
                                           max_ms, cfg)
        except Exception:                                # noqa: BLE001
            pass
        rec = tstate.get(_k) or rec
        if res.get("alive") is False:
            log.warning("REFUSED %s:%s — dead through the carrier; trying "
                        "the next tun2 node", rec.get("server"),
                        rec.get("server_port"))
            return ("refuse", rec, res)
        if res.get("load_ok") is False:
            log.warning("REFUSED %s:%s — handshake ok but load proof failed "
                        "(%s, %sB); trying the next tun2 node",
                        rec.get("server"), rec.get("server_port"),
                        res.get("load_reason") or "load",
                        res.get("load_bytes") or 0)
            return ("refuse", rec, res)
        if _strict:
            _kbps = res.get("load_kbps") or (
                (res.get("load_bytes") or 0) / 1024.0
                / max((res.get("load_ms") or 0) / 1000.0, 0.01))
            if _kbps < 150:
                log.warning("REFUSED %s:%s — strict throughput floor "
                            "(%.0fKB/s < 150KB/s); trying the next",
                            rec.get("server"), rec.get("server_port"), _kbps)
                return ("refuse", rec, res)
        return ("pass", rec, res)

    def _hop_connect(rec):
        """One hop session on `rec` (2.9.15 session keys): Ctrl+N -> next,
        Ctrl+P -> previous, Ctrl+D -> delete this node then advance,
        Ctrl+C -> disconnect. Returns ("stop", rc) to end the session or
        ("advance"|"delete", +/-1)."""
        rc = asyncio.run(connect_mod.run_connect(
            data, mode=mode, port=port, pin_index=0, source="best",
            recs=[rec], quic_block=bool(cfg.get("quic_block", False)),
            carrier_cfg=carrier_cfgd,
            # 2.9.17 Ctrl+F: hunt replacements THROUGH this carrier while
            # connected (tun2 state; the walk refreshes its queue below)
            bgfind={"cfg": cfg_for_test(cfg), "kind": "tun2",
                    "carrier_cfg": carrier_cfgd,
                    "meta": _carrier_meta_box.get("meta")}))
        if rc == 3:
            log.info("hop: %s:%s deleted from the pool — advancing to the "
                     "next node (Ctrl+C disconnects)...",
                     rec.get("server"), rec.get("server_port"))
            return ("delete", 1)
        if rc == 10:
            return ("advance", 1)
        if rc == 11:
            return ("advance", -1)
        return ("stop", rc)

    def _session_walk(first, extra=()):
        """Stay in the session across nodes (2.9.15): advance verifies each
        next candidate through the carrier before connecting; when the
        candidate list runs out (e.g. after a Ctrl+D delete), offer a fresh
        hunt instead of dropping the user out. Ctrl+C ends with rc 0."""
        nonlocal tstate, meta_doc, best, bak, pin, carrier_cfgd
        tried = {first.get("raw")}
        queue = [r for r in extra if r.get("raw") not in tried]
        queue += [r for r in (best + bak) if r.get("raw") not in tried]
        hist = [first]
        cur = first

        def _next_candidate():
            while queue:
                cand = queue.pop(0)
                if cand.get("raw") in tried:
                    continue
                tried.add(cand.get("raw"))
                _st2, cand2, _res2 = _verify_through(cand)
                if _st2 == "refuse":
                    continue
                return cand2
            return None

        while True:
            act, arg = _hop_connect(cur)
            if act == "stop":
                return arg
            if act == "delete":
                if hist and hist[-1].get("raw") == cur.get("raw"):
                    hist.pop()
            elif arg < 0:
                if len(hist) > 1:
                    hist.pop()
                    cur = hist[-1]
                    log.info("hop: previous node %s:%s",
                             cur.get("server"), cur.get("server_port"))
                    continue
                log.info("hop: no previous node — staying on %s:%s",
                         cur.get("server"), cur.get("server_port"))
                continue
            nxt = _next_candidate()
            if nxt is None:
                # 2.9.17: a Ctrl+F background find may have landed new
                # candidates in the tun2 pool meanwhile \u2014 refresh first.
                tstate, meta_doc, best, bak = _load()
                queue.extend(r for r in (best + bak)
                             if r.get("raw") not in tried)
                nxt = _next_candidate()
            if nxt is None:
                if not _hop_ask("hop: no next tun2 node left. Search for "
                                "one now? [Y/n] "):
                    log.info("hop: session ended — Ctrl+C disconnects; "
                             "`gozar hop` reconnects.")
                    return 0
                small = dict(cfg)
                small["fast_n"] = int(fast_n or 9)
                small["connected_n"] = int(conn_n or 12)
                cmd_discover_carrier(small)
                tstate, meta_doc, best, bak = _load()
                pin = (meta_doc or {}).get("carrier")
                craw = (pin or {}).get("raw")
                if craw:
                    _nc = gparser.parse(craw)
                    if _nc:
                        carrier_cfgd = _nc
                queue.extend(r for r in (best + bak)
                             if r.get("raw") not in tried)
                nxt = _next_candidate()
                if nxt is None:
                    log.error("hop: the search found no new tun2 node. "
                              "Run `gozar hop discover` for a bigger hunt.")
                    return 3
            hist.append(nxt)
            cur = nxt

    _passed: list = []
    for rec in (best + bak)[:5]:
        _status, rec, res = _verify_through(rec)
        if _status == "refuse":
            continue
        if not _strict:
            log.info("Hop-connecting THROUGH pinned carrier %s:%s to "
                     "%s:%s (%s)...",
                     (pin or {}).get("server"),
                     (pin or {}).get("server_port"),
                     rec.get("server"), rec.get("server_port"),
                     rec.get("type"))
            return _session_walk(rec)
        # strict: collect passing candidates, connect the fastest of them
        _passed.append((res.get("latency") or 99999, rec))
        if len(_passed) >= 3:
            break
    if _passed:
        _passed.sort(key=lambda t: t[0])
        rec = _passed[0][1]
        log.info("Hop-connecting (strict: fastest of %d verified) THROUGH "
                 "pinned carrier %s:%s to %s:%s (%s)...",
                 len(_passed),
                 (pin or {}).get("server"), (pin or {}).get("server_port"),
                 rec.get("server"), rec.get("server_port"),
                 rec.get("type"))
        return _session_walk(rec, extra=[r for _l, r in _passed[1:]])
    log.error("hop: no tun2 node verified through the carrier this time. "
              "Run `gozar hop check` to refresh the pool.")
    return 3
def cmd_hop_forget(cfg) -> int:
    """`gozar hop forget`: unpin the current carrier. Tun2 lists/records are
    kept (their via_carrier stamps remain as history); the next hop run
    will offer to find and pin a fresh carrier."""
    data, _sp = _paths(cfg)
    _require_engine()
    mp = Path(data) / "meta-tun2.json"
    if not mp.exists():
        log.info("hop: no pinned carrier (meta-tun2.json absent).")
        return 0
    try:
        doc = json.loads(mp.read_text(encoding="utf-8")) or {}
    except Exception:                                    # noqa: BLE001
        doc = {}
    pin = doc.pop("carrier", None)
    if not pin:
        log.info("hop: no carrier was pinned; nothing to forget.")
        return 0
    mp.write_text(json.dumps(doc, ensure_ascii=False, indent=1),
                  encoding="utf-8")
    log.info("hop carrier forgotten: %s:%s was %s. Tun2 verdicts keep "
             "their via_carrier stamps; run `gozar hop` or `gozar hop find` "
             "to pin a new one.",
             pin.get("server"), pin.get("server_port"), pin.get("source"))
    return 0
def cmd_hop(cfg, args) -> int:
    """`gozar hop [discover|check|pick|find]` — the tun2 mode as a command
    instead of the --via-carrier flag (which stays as a legacy alias)."""
    sub = getattr(args, "hop_cmd", None)
    if sub == "discover":
        cfg["_via_carrier"] = True
        cmd_discover_carrier(cfg)
        return 0
    if sub == "check":
        cfg["_via_carrier"] = True
        cmd_check_carrier(cfg, drop_dead=getattr(args, "drop_dead", False))
        return 0
    if sub == "pick":
        cfg["_via_carrier"] = True
        from ... import ui_pick
        return ui_pick.cmd_pick(
            cfg, port=getattr(args, "port", None),
            mode=getattr(args, "mode", None),
            start_from=getattr(args, "pick_from", "tun2"))
    if sub == "find":
        return cmd_hop_find(cfg)
    if sub == "forget":
        return cmd_hop_forget(cfg)
    return cmd_hop_autoconnect(cfg, mode=getattr(args, "mode", None),
                               port=getattr(args, "port", None),
                               fast_n=getattr(args, "fast_n", None),
                               conn_n=getattr(args, "conn_n", None))
