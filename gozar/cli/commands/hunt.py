"""cli.commands — discover/check/loop/run commands (2.9.3 split of cli.py)."""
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

from ..shared import (DEFAULT_CONFIG, PROTO_ALIASES, _paths,
                         _prune_archive, _require_engine, _speed_filtered,
                         _tun2_pin, _tun2_warn_change, _write_outputs,
                         cfg_for_test, find_carrier_keyed,
                         load_or_reset_state)


def cmd_discover(cfg):
    if cfg.get("_via_carrier"):
        return cmd_discover_carrier(cfg)
    _require_engine()
    data, sp = _paths(cfg)
    ct.data_dir_hint[0] = data            # breakers + source stats live here
    state = load_or_reset_state(cfg, sp)
    try:
        summary = asyncio.run(ct.discover(cfg_for_test(cfg), state, sp))
    except KeyboardInterrupt:
        # Same contract as `check`: Ctrl+C is a normal way to stop a long run,
        # and whatever was found must survive it. The old code let the
        # KeyboardInterrupt escape as a traceback and wrote nothing.
        store.save(sp, state)
        log.warning("Interrupted. Partial state saved to %s — writing the lists "
                    "from what was found so far.", sp.name)
        summary = {"interrupted": True}
    state = _prune_archive(cfg, state)
    store.save(sp, state)
    best, bak = _write_outputs(cfg, state, {"ts": int(time.time()),
                                            "mode": "discover", **summary})
    used = {store.ident(r) for r in best} | {store.ident(r) for r in bak}
    gen = live.live_recs(state, 0, exclude=used)
    n_ok = sum(1 for r in best + bak if store.proved_now(r))
    if n_ok and n_ok < len(best) + len(bak):
        log.info("%d of %d listed nodes are proved (full payload carried); the "
                 "rest are alive but not proved (thin body or missed target) -- "
                 "best/bak rank proved first and data/ok.txt holds only proved "
                 "nodes.",
                 n_ok, len(best) + len(bak))
    if not best and not bak:
        if gen:
            log.warning("Nothing survived the gates; %d node(s) are only in the live "
                        "pool (%s/gen.txt).", len(gen), data)
        else:
            log.warning("No suitable nodes found. Try relaxing target/speed thresholds.")
    _print_run_table(
        summary, kind="discover",
        lists={"best": len(best), "bak": len(bak), "gen": len(gen),
               "ok": n_ok, "dir": data},
        interrupted=bool(summary.get("interrupted")))
    return best, bak
def cmd_discover_carrier(cfg):
    """--via-carrier: pick ONE fast, lightly-filtered node as carrier, then
    hunt THROUGH it (sources fetched via its socks, candidates detoured
    through its outbound). Publishes tun2.txt/tun2bak.txt — proved through
    the carrier at <= carrier_max_ms, NO gen list (a thin node is useless
    here; the carrier itself is the gen node) — and never touches the main
    state/best/bak/ok.txt. Depth is capped at one carrier: bench measured
    depth 2 at the same recall with throughput collapsed to the weakest hop.
    The carrier is PINNED across runs (meta-tun2.json): re-validated and
    reused until it fails or --repick-carrier; --carrier-find N validates
    up to N good carriers and keeps the fastest (default 1 = first good
    carrier wins and the hunt starts immediately)."""
    from ... import carrier as carrier_mod
    _require_engine()
    data, sp = _paths(cfg)
    ct.data_dir_hint[0] = data            # breakers + source stats live here
    main_state = load_or_reset_state(cfg, sp)
    max_ms = float(cfg.get("carrier_max_ms") or 3000)
    find_n = int(cfg.get("carrier_find_n") or 1)
    pin = _tun2_pin(data)
    tc = cfg_for_test(cfg)
    tc["_data_dir"] = str(data)
    if cfg.get("_hop_strict"):
        tc["load_min_bytes"] = max(int(tc.get("load_min_bytes") or 100000),
                                   150000)

    async def _run():
        # 2.9.7: Ctrl+T takes the best-so-far carrier during the hunt
        carrier_cfg, meta = await find_carrier_keyed(
            tc, main_state, carrier_file=cfg.get("_carrier_file"),
            max_ms=max_ms, pin=pin, repick=bool(cfg.get("_repick_carrier")),
            find_n=find_n)
        server = carrier_mod.CarrierServer(carrier_cfg)
        await server.start()
        tc["_via_carrier"] = True
        tc["_carrier_cfg"] = carrier_cfg
        tc["_carrier_meta"] = meta
        tc["_carrier_server"] = server
        tc["_carrier_ident"] = meta.get("ident")
        tc["_carrier_bump_sec"] = carrier_mod.deadline_bump_sec(meta)
        ct._fetch_proxy[0] = server.proxy_url
        work = Path(data) / "tun2-work"
        work.mkdir(parents=True, exist_ok=True)
        tsp = work / "state-tun2.json"
        tstate = store.load(tsp) if tsp.exists() else {}
        try:
            summary = await ct.discover(tc, tstate, tsp)
        except (KeyboardInterrupt, asyncio.CancelledError):
            store.save(tsp, tstate)
            log.warning("Interrupted. Partial tun2 state saved to %s.", tsp)
            summary = {"interrupted": True}
        finally:
            ct._fetch_proxy[0] = None
            await server.stop()
        return summary, tstate, tsp, meta

    try:
        summary, tstate, tsp, meta = asyncio.run(_run())
    except carrier_mod.CarrierError as e:
        log.error("%s", e)
        return [], []
    _tun2_warn_change(pin, meta)
    # 2.9.16: via-carrier deaths archive into tun2-work/trash, never the
    # main pool's dead list (path-specific verdicts, see _prune_archive).
    tstate = _prune_archive(cfg, tstate, root=Path(data) / "tun2-work")
    store.save(tsp, tstate)
    best, bak = carrier_mod.write_tun2_outputs(data, tstate, meta, max_ms,
                                               cfg, summary)
    if not best and not bak:
        log.warning("tun2 empty: nothing proved through the carrier at "
                    "<= %.0fms this run.", max_ms)
    _print_run_table(
        summary, kind="tun2",
        lists={"tun2": len(best), "tun2bak": len(bak), "dir": data},
        interrupted=bool(summary.get("interrupted")))
    return best, bak
def cmd_check_carrier(cfg, drop_dead=False):
    """check --via-carrier: re-check the tun2 pool THROUGH its pinned
    carrier (re-picked only when it fails validation or --repick-carrier).
    Same carrier = comparable verdicts; a change is logged loudly."""
    from ... import carrier as carrier_mod
    _require_engine()
    data, sp = _paths(cfg)
    ct.data_dir_hint[0] = data
    max_ms = float(cfg.get("carrier_max_ms") or 3000)
    find_n = int(cfg.get("carrier_find_n") or 1)
    pin = _tun2_pin(data)
    work = Path(data) / "tun2-work"
    tsp = work / "state-tun2.json"
    if not tsp.exists():
        log.error("No tun2 state. Run `gozar hop discover` first.")
        return [], []
    main_state = store.load(sp)
    pool_src = dict(main_state)
    tstate = store.load(tsp)
    pool_src.update(tstate)
    tc = cfg_for_test(cfg)
    tc["_data_dir"] = str(data)
    if cfg.get("_hop_strict"):
        tc["load_min_bytes"] = max(int(tc.get("load_min_bytes") or 100000),
                                   150000)
    if drop_dead:
        tc["drop_dead_now"] = True

    async def _run():
        # 2.9.16: keyed (Ctrl+T best-so-far + slow/soft pin prompt), same
        # as discover --via-carrier \u2014 a check should not stall silently.
        carrier_cfg, meta = await find_carrier_keyed(
            tc, pool_src, carrier_file=cfg.get("_carrier_file"),
            max_ms=max_ms, pin=pin, repick=bool(cfg.get("_repick_carrier")),
            find_n=find_n)
        server = carrier_mod.CarrierServer(carrier_cfg)
        await server.start()
        tc["_via_carrier"] = True
        tc["_carrier_cfg"] = carrier_cfg
        tc["_carrier_meta"] = meta
        tc["_carrier_server"] = server
        tc["_carrier_ident"] = meta.get("ident")
        tc["_carrier_bump_sec"] = carrier_mod.deadline_bump_sec(meta)
        try:
            summary = await ct.check(tc, tstate, tsp)
        except (KeyboardInterrupt, asyncio.CancelledError):
            store.save(tsp, tstate)
            log.warning("Interrupted. Partial tun2 state saved.")
            summary = {"interrupted": True}
        finally:
            await server.stop()
        return summary, meta

    try:
        summary, meta = asyncio.run(_run())
    except carrier_mod.CarrierError as e:
        log.error("%s", e)
        return [], []
    _tun2_warn_change(pin, meta)
    tstate = _prune_archive(cfg, tstate, root=work)   # 2.9.16: tun2-trash
    store.save(tsp, tstate)
    best, bak = carrier_mod.write_tun2_outputs(data, tstate, meta, max_ms,
                                               cfg, summary)
    _print_run_table(
        summary, kind="tun2check",
        lists={"tun2": len(best), "tun2bak": len(bak), "dir": data},
        interrupted=bool(summary.get("interrupted")))
    return best, bak
def cmd_check(cfg, drop_dead=False):
    if cfg.get("_via_carrier"):
        return cmd_check_carrier(cfg, drop_dead=drop_dead)
    _require_engine()
    data, sp = _paths(cfg)
    ct.data_dir_hint[0] = data            # check-phase breakers are journaled too
    state = store.load(sp)
    if not state:
        log.error("No stored nodes. Run discover first — for a fresh link "
                  "file: gozar discover -i FILE.")
        raise SystemExit(1)
    tc = cfg_for_test(cfg)
    if drop_dead:
        tc["drop_dead_now"] = True   # failing this round deletes immediately (user request)
    try:
        summary = asyncio.run(ct.check(tc, state, sp))
    except KeyboardInterrupt:
        store.save(sp, state)
        log.warning("Interrupted. Partial state saved.")
        summary = {"interrupted": True}
    state = _prune_archive(cfg, state)
    store.save(sp, state)
    best, bak = _write_outputs(cfg, state, {"ts": int(time.time()),
                                            "mode": "check", **summary})
    used = {store.ident(r) for r in best} | {store.ident(r) for r in bak}
    gen = live.live_recs(state, 0, exclude=used)
    counts = store.tier_counts(state)
    ndead = counts.get("dead", 0)
    if ndead:
        log.info("%d node(s) failed this check and left the pool — confirmed dead "
                 "are archived to trash/ (revive: `gozar revive`); suspects stay "
                 "in state.json only, out of every list. `check --drop-dead` "
                 "deletes on death instead of archiving.", ndead)
    log.info("To prove a node really tunnels (not just answers), run: "
             "gozar verify -n 10 --from all")
    _print_run_table(
        summary, kind="check",
        lists={"best": len(best), "bak": len(bak), "gen": len(gen),
               "dir": data},
        interrupted=bool(summary.get("interrupted")))
    return best, bak
def cmd_loop(cfg):
    """Continuous loop: initial discover then periodic check."""
    data, sp = _paths(cfg)
    require_target = bool(cfg.get("targets"))

    async def arun():
        state = store.load(sp)
        last_disc = 0
        while True:
            now = time.time()
            current_best = store.best(state, cfg["best_n"], require_target=require_target)
            if (now - last_disc > cfg.get("discover_interval", 21600)
                    or len(current_best) < max(5, cfg["best_n"] // 3)):
                summary = await ct.discover(cfg_for_test(cfg), state, sp)
                last_disc = time.time()
            else:
                summary = await ct.check(cfg_for_test(cfg), state, sp)
            state = _prune_archive(cfg, state)
            store.save(sp, state)
            best, bak = _write_outputs(
                cfg, state, {"ts": int(time.time()), "mode": "loop", **summary})
            log.info("Loop: best=%d bak=%d | sleeping %ds",
                     len(best), len(bak), cfg["check_interval"])
            await asyncio.sleep(cfg["check_interval"])
    asyncio.run(arun())
def cmd_run(cfg, n, mode, port, force):
    """Find at least N good nodes, verify them, then connect."""
    _require_engine()
    data, sp = _paths(cfg)
    state = store.load(sp)
    require_target = bool(cfg.get("targets"))
    best = store.best(state, n, require_target=require_target)

    if force or len(best) < n:
        log.info("Need %d good nodes, have %d. Running discover...", n, len(best))
        run_cfg = dict(cfg)
        run_cfg["best_n"] = max(n, cfg.get("best_n", 50))
        state = store.load(sp)
        summary = asyncio.run(ct.discover(cfg_for_test(run_cfg), state, sp))
        state = _prune_archive(cfg, state)
        store.save(sp, state)
        best = store.best(state, n, require_target=require_target)
        _write_outputs(cfg, state, {"ts": int(time.time()), "mode": "run", **summary})

    if not best:
        log.error("No working nodes found. Adjust targets or min-speed.")
        return 2

    best = best[:n]
    log.info("%d good nodes ready. Running verification against targets...", len(best))

    test_cfg = cfg_for_test(cfg)
    test_cfg["timeout"] = max(cfg.get("timeout", 8), 10)
    test_cfg["target_timeout"] = max(cfg.get("target_timeout", 12), 15)

    async def verify():
        from ... import parser as parser
        from ...runner import test_config
        # Parallel verification with a small cap: each test spawns a sing-box
        # process (~1s startup), so serial checks waste 20-40s of real time.
        # Cap of 5 keeps CPU/RAM and the uplink sane on weak links (D4).
        sem = asyncio.Semaphore(min(5, cfg.get("test_concurrency", 14)))
        max_acc = cfg.get("max_acceptable_ms")
        min_kbps = cfg.get("min_kbps")

        async def one(rec):
            async with sem:
                c = parser.parse(rec.get("raw", ""))
                if not c:
                    return None
                r = await test_config(
                    c,
                    echo_url=cfg["echo_url"],
                    target_url=cfg.get("targets", []),
                    timeout=test_cfg["timeout"],
                    target_timeout=test_cfg["target_timeout"],
                    startup=cfg.get("startup_delay", 1.0),
                    verify_ssl=cfg.get("verify_ssl", False),
                    page_urls=(cfg.get("page_probe_urls") or [])
                    if cfg.get("load_proof") else None,
                    load_proof=bool(cfg.get("load_proof", False)),
                    load_deadline=float(cfg.get("load_deadline_sec", 20) or 20),
                    load_min_bytes=int(cfg.get("load_min_bytes", 100000) or 100000),
                    load_probe_url=cfg.get("load_probe_url")
                    or "https://www.google.com/",
                    page_require_body=bool(cfg.get("page_require_body", False)),
                    retry_once=True)
                ok = r.get("alive") and (not require_target or r.get("target_ok")) \
                    and r.get("load_ok") is not False
                if ok and max_acc and (r.get("latency") or 99999) > max_acc:
                    ok = False
                # real throughput floor, measured on the load proof (2.9.6:
                # page_kbps degenerates to cap/deadline on small pages): a
                # node that answers everything but trickles is not usable
                _kb = r.get("load_kbps")
                if _kb is None:
                    _kb = r.get("page_kbps")
                if ok and min_kbps and _kb is not None and float(_kb) < float(min_kbps):
                    ok = False
                mark = "OK" if ok else "FAIL"
                log.info("  [%s] %-11s %6sms  %s", mark, rec["type"],
                         r.get("latency", "-"), rec["server"])
                if ok:
                    rec["_verified_latency"] = r.get("latency")
                    return rec
                return None

        results = await asyncio.gather(*(one(rec) for rec in best))
        return [r for r in results if r is not None]

    verified = asyncio.run(verify())
    if not verified:
        log.error("None of the nodes passed verification. Use --force or re-run discover.")
        return 3
    log.info("%d/%d nodes verified.", len(verified), len(best))

    # Interactive chooser on a terminal — pick one node by number, Enter for
    # the auto urltest group, or 'q' to abort. Over pipes/scripts it skips.
    if sys.stdin.isatty() and sys.stdout.isatty():
        try:
            print("\n 0) auto group (urltest) - best nodes together [default]")
            for i, rec in enumerate(verified, 1):
                lat = rec.get("_verified_latency")
                print(f" {i}) {rec.get('type','?'):<12} {lat if lat is not None else '-':>6}ms"
                      f"  {rec.get('server')}:{rec.get('server_port')}  "
                      f"{(rec.get('tag') or '')[:30]}")
            sel = input(" which? (Enter=group, number=single node, q=abort) -> ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 1
        if sel == "q":
            log.info("Aborted.")
            return 1
        if sel.isdigit():
            i = int(sel)
            if 1 <= i <= len(verified):
                chosen = verified[i - 1]
                log.info("single node selected: %s:%s (%s)",
                         chosen["server"], chosen["server_port"], chosen["type"])
                verified = [chosen]
            else:
                log.error("invalid number - continuing with the auto group.")
    log.info("Connecting...")

    conn_dir = data
    output.write_files(conn_dir, {}, 0, 0,
                            require_target=require_target,
                            meta={"ts": int(time.time()), "mode": "run"})
    output.write_records(conn_dir, verified, [], {},
                              {"ts": int(time.time()), "mode": "run"})
    return asyncio.run(connect.run_connect(
        conn_dir, mode=mode, port=port, pin_index=None, source="best", recs=verified,
        quic_block=bool(cfg.get("quic_block", False)), nav_keys=False))
