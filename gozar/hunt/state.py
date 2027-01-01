"""hunt.state \u2014 applying results to the pool: state updates, mid-run flush, signal handling (2.9.4)."""
from __future__ import annotations

import asyncio
import logging
import random
import re
import sys
import time
from collections import defaultdict
from pathlib import Path

import aiohttp

from .. import display, output, parser, runner, store
from ..checker import (measure_baseline, compute_fast_threshold,
                       measure_line_profile, apply_line_params,
                       describe_baseline, baseline_label, tcp_ping,
                       udp_quic_ping, is_cloudflare, port_is_safe,
                       sni_is_open, load_open_sni, measure_own_ip,
                       EXIT_PROBE_URLS)
from ..config import DEFAULTS, resolve_data_dir
from ..sources import (PROTOCOL_SOURCES, mirrors_for, tiers_with,
                       rank_sources, update_source_stats,
                       update_source_yield, load_source_stats,
                       source_yield_bucket)
from . import context
from .context import (POOLS, PROBE_MODE, RUN_TASK, _fetch_proxy, _pool,
                      data_dir_hint)

log = logging.getLogger("core.test")

def _proved_result(r: dict) -> bool:
    """List-grade result, fresh: alive + targets passed + real page + the
    full-payload proof did not fail. This is the ONE counting rule for goals,
    tallies and source yield since 2.7.3 — a headers-only target_ok must
    never satisfy a goal or fill best (field report: listed nodes that
    carried no real data)."""
    return bool(r.get("alive") and r.get("target_ok")
                and r.get("load_ok") is not False
                and r.get("page_ok") is not False)
def _verdict_category(r: dict) -> str:
    """One-word outcome of one test result, for run tallies (round 14).

    The final summary must say HOW nodes were rejected, not only how many
    were tested: dead (no answer), target timeout (headers never came),
    no-page (the liveness gate), refused/shell (answered but not served),
    leak, connected-only, thin_body (answered, could not carry a full
    payload), or target_ok.
    """
    if r.get("leak"):
        return "leak"
    if not r.get("alive"):
        return "no_page" if r.get("security") == "no_page" else "dead"
    if r.get("target_ok") and r.get("load_ok") is False:
        return "thin_body"
    if _proved_result(r):
        return "target_ok"
    tg = r.get("targets") or {}
    if any(isinstance(v, dict) and v.get("security") == "error"
           for v in tg.values()):
        return "target_timeout"
    if r.get("target_reached"):
        return "refused_or_shell"
    return "connected"
def ui_progress(tag, best_n, echo_every=12.0):
    """Progress callback with two skins, chosen by stderr TTY-ness:
      - TTY  : single live status line rewritten in place (\r), throttled to
               ~4 fps; completion breaks the line so history stays clean.
      - pipe : heartbeat line every 25 done OR every `echo_every` seconds OR
               on completion (nothing ever stays silent)."""
    t0 = time.monotonic()
    last = [t0]
    tty = sys.stderr.isatty()

    if tty:
        def cb(d, t, a, tok, bf, cf):  # noqa: F811
            now = time.monotonic()
            if now - last[0] >= 0.25 or d == t:
                last[0] = now
                line = display.fancy_progress(tag, d, t, a, cf, best_n,
                                              now - t0, tok=tok)
                sys.stderr.write("\r" + line)
                sys.stderr.flush()
                if d == t and t:
                    # final: end the line, persist it as a log line too
                    sys.stderr.write("\r" + " " * 90 + "\r")
                    sys.stderr.flush()
                    log.info("  %s%d/%d | alive=%d proved=%d | batch_fast=%d | "
                             "fast=%d/%d | +%ds",
                             tag, d, t, a, tok, bf, cf, best_n, int(now - t0))
    else:
        def cb(d, t, a, tok, bf, cf):  # noqa: F811
            now = time.monotonic()
            if d % 25 == 0 or now - last[0] >= echo_every or d == t:
                last[0] = now
                log.info("  %s%d/%d | alive=%d proved=%d | batch_fast=%d | "
                         "fast=%d/%d | +%ds",
                         tag, d, t, a, tok, bf, cf, best_n, int(now - t0))
    return cb
def _update_state(state, results, fast_thr, backup_max, latency_basis="echo",
                  key_of=None, fail_threshold=None):
    alive = 0
    target_ok = 0
    for c, r in results:
        # With latency_basis=target, rank by target download time (closest to
        # the real browsing experience) instead of the light echo ping.
        if latency_basis == "target" and r.get("alive"):
            tl = r.get("target_latency")
            if tl is not None:
                r = {**r, "latency": tl}
        store.upsert(state, c, r, fast_thr, backup_max,
                     key=(key_of(c) if key_of else None),
                     fail_threshold=fail_threshold)
        if r.get("alive"):
            alive += 1
            if _proved_result(r):
                target_ok += 1
    return alive, target_ok
def _archive_root(cfg, state_path) -> Path:
    """Where trash/ lives for this run: trash/ is SHARED at the data root
    (2.9.1) for MAIN-pool states — but 2.9.16: tun2-work states archive
    into tun2-work/trash (their own dir). Via-carrier deaths are verdicts
    about ONE path (our line + that carrier + that node), not about the
    node on our direct internet, so they must never enter the main dead
    list (and a main-pool death must not kill a tun2 record either).

    2.9.6 (debug F1): the root comes from layout (the one path owner), not
    from guessing at directory names — the old `parent.name == "profiles"`
    heuristic climbed one level too far whenever the data dir itself ended
    in profiles/<name> (e.g. `-o profiles/b4`), landing the archive in the
    cwd where `revive` never looks. The name heuristic survives only as a
    fallback for exotic state locations layout does not own."""
    sp = Path(state_path)
    try:
        from ..core.layout import data_root, profile_dir
        root = data_root(cfg or {})
        prof = profile_dir(cfg or {})
        sph = sp.resolve().parent
        if sph == prof.resolve() or sph == root.resolve():
            return root
    except Exception:                                    # noqa: BLE001
        pass
    p = sp.parent
    if p.parent.name == "profiles":
        return p.parent.parent
    if p.name == "tun2-work":
        return p            # 2.9.16: tun2 verdicts die in tun2-work/trash
    return p
def _flush_state_and_outputs(cfg: dict, state: dict, state_path: Path,
                             baseline=None, fast_thr=None) -> None:
    """Atomically persist state.json AND best/bak/gen output files so that
    found servers are always on disk in real time (even mid-run or on Ctrl+C)."""
    try:
        # 2.9.1: confirmed-dead records leave state for trash/ as they die,
        # even mid-run — the lists written below come from the swept state
        # and can never resurrect a corpse.
        try:
            from .. import archive as _archive
            _kept, _moved = _archive.sweep_dead(
                _archive_root(cfg, state_path), state, cfg)
            if _moved:
                state.clear()
                state.update(_kept)
        except Exception:                                # noqa: BLE001
            pass
        store.save(state_path, state)
        out_dir = state_path.parent
        # Same rule as the final write: alive+usable, target-OK ranked first.
        # This is the file you read when a run is interrupted, so it must not
        # disagree with the one written at the end (it used to be strict here
        # and lenient there).
        from .. import live
        # 2.9.2: the SAME selection as the final write (live.choose_lists) \
        # \u2014 mid-run files can no longer disagree with the end-of-run ones.
        _sel = live.choose_lists(state, cfg)
        best_recs, bak_recs, _gen = _sel["best"], _sel["bak"], _sel["gen"]
        output.write_records(
            out_dir, best_recs, bak_recs, state,
            {
                "ts": int(time.time()),
                "baseline_ms": baseline,
                "fast_threshold_ms": fast_thr,
                "total_state": len(state),
            },
            gen_recs=_gen,
        )
    except Exception as e:  # noqa: BLE001
        log.debug("incremental flush error: %s", e)
def _install_sigint(stop_event: asyncio.Event, force_save=None) -> None:
    """Ctrl+C -> graceful stop: set stop_event instead of relying on
    exception propagation inside asyncio.run (which was flaky for users and
    burned partial saves). test/probe loops check stop_event themselves.

    First  Ctrl+C: stop cooperatively, keep everything found so far.
    Second Ctrl+C: flush state/outputs one last time and hard-exit(130) — an
    in-flight batch on a hung line must never trap the user.
    """
    import os
    import signal

    def _on_sigint():
        if stop_event.is_set():
            log.warning("Ctrl+C again — forcing exit now (everything found so "
                        "far is already saved)")
            if force_save is not None:
                try:
                    force_save()
                except Exception as e:  # noqa: BLE001
                    log.debug("force_save failed: %s", e)
            try:
                sys.stderr.flush()
                sys.stdout.flush()
            except Exception:  # noqa: BLE001
                pass
            os._exit(130)
        stop_event.set()
        # The cooperative stop only lands when the CURRENT await returns, and a
        # batch on a bad line can sit in it for minutes: sing-box startup plus
        # target_timeout per node. The user pressed Ctrl+C to stop now, so
        # cancel the run's own task — `finally` blocks still flush and save.
        # Feedback goes out BEFORE the cancel, or the cancelled task exits
        # silently and the terminal looks dead.
        log.warning("Ctrl+C received — stopping now, saving every node found so "
                    "far... (press again to force-quit)")
        try:
            sys.stderr.flush()
        except Exception:  # noqa: BLE001
            pass
        task = RUN_TASK[0]
        if task is not None and not task.done():
            task.cancel()

    try:
        loop = asyncio.get_running_loop()
        loop.add_signal_handler(signal.SIGINT, _on_sigint)
        loop.add_signal_handler(signal.SIGTERM, _on_sigint)
    except (NotImplementedError, RuntimeError) as e:
        log.debug("loop signal handler unavailable (%s); falling back to "
                  "signal.signal", e)
        try:
            signal.signal(signal.SIGINT, lambda *_: _on_sigint())
            signal.signal(signal.SIGTERM, lambda *_: _on_sigint())
        except Exception:  # noqa: BLE001
            pass
def _collect_run_rows(results, run_rows):
    for c, r in results:
        if r.get("alive"):
            run_rows.append({
                "type": c.get("type"), "server": c.get("server"),
                "server_port": c.get("server_port"),
                "latency": r.get("latency"), "target_ok": r.get("target_ok"),
                "load_ok": r.get("load_ok"), "page_ok": r.get("page_ok"),
                "probe_ms": r.get("probe_ms"),
                })
    return run_rows
def _make_view(cfg, tier_names=()) -> display.RunView:
    return display.RunView(
        targets=cfg.get("targets") or [],
        fast_goal=cfg.get("fast_n") or cfg.get("best_n") or 50,
        # "connected" = everything that works. `-nt` states it; without -nt the
        # hunt stops at the fast goal. It used to add bak_n here, so `-n 10`
        # silently became "find 110 connected" and the cascade never stopped on
        # a hard target (reported 2026-11-14).
        conn_goal=int(cfg.get("conn_n") or 0)
                  or int(cfg.get("fast_n") or cfg.get("best_n") or 50),
        engine=cfg.get("_engine_label", ""),
        tier_order=tier_names)
