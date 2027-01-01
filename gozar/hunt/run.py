"""hunt.run \u2014 the two orchestrators: discover() and check() (2.9.4). Thin by design: gather -> pipeline -> state, wired together here."""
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
from .gather import (_dedup_endpoints, _drop_quarantined, _short_source,
                      _sort_and_interleave, collect_user_configs,
                      gather_configs_cascade, load_import_files, node_quality,
                      transport_class)
from .pipeline import (LEAK_STATS, _condition_filter, prepare_exit_proof,
                       probe, test_cfgs)
from .state import (_archive_root, _collect_run_rows,
                    _flush_state_and_outputs,
                    _install_sigint, _make_view, _proved_result,
                    _update_state, _verdict_category)


INTERRUPTED = False
INTERRUPTED = False
async def discover(cfg, state, state_path: Path, on_live=None, stop_event=None,
               pause_event=None, manage_signals: bool = True):
    """Tiered cascade discover. Tests each tier's new configs before fetching
    the next tier. Stops early when best_n fast nodes found. Persists every
    found node incrementally in real time and saves cleanly on Ctrl+C."""
    global INTERRUPTED
    INTERRUPTED = False
    POOLS.clear()
    run_rows = []  # every node alive in THIS run — for the final table

    baseline = cfg.get("baseline_ms_override")
    _baseline_info = None
    if baseline:
        log.info("Baseline ping from config: %sms", baseline)
    else:
        bi = await measure_baseline(cfg["baseline_hosts"])
        _baseline_info = bi
        baseline = bi["baseline_ms"]
    fast_thr = compute_fast_threshold(baseline, cfg)
    cfg["_fast_thr"] = fast_thr
    _profile = await measure_line_profile(cfg, _baseline_info)
    _derived = apply_line_params(cfg, _profile, DEFAULTS)
    _kb = _profile.get("kbps")
    if cfg.get("_via_carrier"):
        # The direct-line profile knows nothing about the extra carrier hop:
        # widen every deadline by the carrier's measured path cost so honest
        # nodes are not executed for the carrier's latency (2.7.6).
        _bump = float(cfg.get("_carrier_bump_sec") or 0)
        if _bump:
            for _k in ("target_deadline_heavy", "target_deadline_light",
                       "page_deadline", "proof_deadline"):
                if _derived.get(_k):
                    _derived[_k] = round(float(_derived[_k]) + _bump, 1)
            cfg["load_deadline_sec"] = _derived.get(
                "proof_deadline", cfg.get("load_deadline_sec"))
            log.info("via-carrier: deadlines widened by +%.1fs for the "
                     "carrier hop", _bump)


    # One startup block instead of five log lines spread over the first seconds:
    # what engine, which targets, which goals, which tiers, and what "fast" means
    # on THIS line. The old opening said "Your ping: 0ms" (true but useless) and
    # then went quiet about the actual plan.
    cfg["_view"] = cfg.get("_view") or _make_view(cfg, list(__import__(
        "gozar.sources", fromlist=["TIERS"]).TIERS))
    _goal_fast = cfg.get("fast_n") or cfg.get("best_n") or 50
    _tiers_map = tiers_with(cfg.get("domestic_sources"),
                            cfg.get("domestic_only", False))
    _n_src = sum(len(v) for v in _tiers_map.values())
    _meas_urls = set(_tiers_map.get("measured", []))
    for _pn in ("hysteria2", "wireguard", "tuic"):
        if _pn in (cfg.get("protocols") or []):
            _n_src += sum(1 for u in PROTOCOL_SOURCES.get(_pn, [])
                          if u not in _meas_urls)
    _tgts = ", ".join(t.replace("https://", "").replace("http://", "")
                      .rstrip("/") for t in (cfg.get("targets") or [])[:3]) \
        or "none — liveness only"
    # 2.7.4: the opening is a short table — measured line, the thresholds
    # and timeouts derived from it, and what this run expects — instead of
    # two 200-character log lines that had to be read like prose.
    _rows = display.opening_rows(
        ping_s=baseline_label(baseline),
        jitter_ms=_profile.get("jitter_ms"),
        kbps=_kb, dl_source=_profile.get("source") or "-",
        fast_thr=fast_thr, keep_ms=cfg.get("backup_max_ms", 4000),
        heavy_deadline=_derived.get("target_deadline_heavy"),
        light_deadline=_derived.get("target_deadline_light"),
        proof_deadline=_derived.get("proof_deadline")
        or cfg.get("load_deadline_sec"),
        concurrency=_derived.get("test_concurrency"),
        batch=_derived.get("batch_size"),
        cap_heavy_kb=_derived["target_body_cap_heavy"] // 1024,
        cap_light_kb=_derived["target_body_cap_light"] // 1024,
        expectations=(f"goal {_goal_fast} fast"
                      + (f" + {cfg['conn_n']} connected"
                         if cfg.get("conn_n") else "")
                      + f" · targets {_tgts}"
                      + (" · lists tun2 (proved only, no gen)"
                         if cfg.get("_via_carrier") else "")),
        sources_text=f"{_n_src} planned · {len(_tiers_map)} tiers",
        carrier_text=(f"{(cfg.get('_carrier_meta') or {}).get('type')} "
                      f"{(cfg.get('_carrier_meta') or {}).get('server')}:"
                      f"{(cfg.get('_carrier_meta') or {}).get('server_port')}"
                      f" · {(cfg.get('_carrier_meta') or {}).get('latency_ms')}ms"
                      f" · 1 hop · watchdog on"
                      if cfg.get("_via_carrier") and cfg.get("_carrier_meta")
                      else None))
    cfg["_n_src_planned"] = _n_src
    cfg["_plan"] = dict(_rows)
    cfg["_view"].plan = cfg["_plan"]
    if sys.stderr.isatty():
        cfg["_view"].paint(force=True)
    else:
        for _lab, _val in _rows:
            log.info("%s: %s", _lab, _val)
    cfg["_fast_thr"] = fast_thr
    await prepare_exit_proof(cfg)

    # Re-check known good nodes first (cheap, no fetch)
    # Deduped by parsed identity, and mapped back to the STORED key: a raw
    # link that re-parses into a slightly different config (parser gained a
    # field, provider changed SNI) used to be upserted under a NEW identity
    # here, leaving the old record alive forever as a ghost that pick showed
    # while discover had just failed it. check() already did this mapping;
    # discover now does too, for every stored record (not just known ones),
    # so tier-phase duplicates land on the record the pool actually holds.
    known = []
    known_key: dict[str, str] = {}
    _known_seen: set[str] = set()
    for _k, r in state.items():
        if not r.get("raw"):
            continue
        _c = parser.parse(r["raw"])
        if not _c:
            continue
        _ck = store.ident(_c)
        known_key.setdefault(_ck, _k)
        # 2.8.1: dead-tier corpses are not retested every run; everything
        # else stored gets a FULL verdict below (no probe prefilter).
        if (r.get("successes", 0) > 0 and _c["type"] in cfg["protocols"]
                and r.get("tier") != "dead" and _ck not in _known_seen):
            _known_seen.add(_ck)
            known.append(_c)

    best_n = cfg.get("fast_n") or cfg.get("best_n", 50)
    fast_goal = int(best_n)
    conn_goal = int(cfg.get("conn_n") or 0) or fast_goal
    alive_ids: set[str] = set()
    tally: dict[str, int] = {}
    tally_seen: set[str] = set()
    per_src: dict[str, dict] = {}
    sampled_n = [0]
    # `fast_total` is only assigned when a batch ENDS (test_cfgs returns it), so a
    # goal check in the middle of a batch read 0 forever and `-nf 5 -nt 12` ran
    # through the whole 1500-candidate tier. These sets are updated per result,
    # which is the only time the goal can become true.
    fast_ids: set[str] = set()
    tok_ids: set[str] = set()   # unique target-OK nodes THIS run (counting)

    def _conn_count() -> int:
        return len(alive_ids)

    def _fast_count() -> int:
        return max(len(fast_ids), fast_total)

    def _goals_met() -> bool:
        """Done when BOTH goals are satisfied — not just the fast one.

        `-nf 10 -nt 40` means "10 quick ones AND 40 working ones". Stopping at
        10 was the bug the user hit: a hard target produced few fast nodes and
        the run either stopped too early or (with bak_n folded in) never stopped.
        """
        if cfg.get("_hunt"):
            # 2.9.16: the carrier hunt's sub-discover wants exactly one
            # carrier-grade node; discover's own fast/connected goals
            # (meetable from stale known records) must never stop it
            # early \u2014 only the carrier stop_event ends this run.
            return stop_event is not None and stop_event.is_set()
        return _fast_count() >= fast_goal and _conn_count() >= conn_goal

    def _stop_reason() -> str:
        if _fast_count() >= fast_goal and _conn_count() >= conn_goal:
            return f"both goals met (fast {_fast_count()}/{fast_goal}, connected " \
                   f"{_conn_count()}/{conn_goal})"
        if _fast_count() >= fast_goal:
            return (f"fast goal met ({fast_total}/{fast_goal}); still short of " \
                    f"connected {_conn_count()}/{conn_goal}")
        return (f"tiers exhausted (fast {_fast_count()}/{fast_goal}, connected " \
                f"{_conn_count()}/{conn_goal})")

    if stop_event is None:
        stop_event = asyncio.Event()
    if manage_signals:
        # 2.9.17: embedded discovers (Ctrl+F background find inside a live
        # connect session) pass manage_signals=False \u2014 the SESSION owns
        # SIGINT/SIGTERM there; installing ours would replace its handler
        # (loop.add_signal_handler overwrites) and never restore it, so a
        # later Ctrl+C exited 130 through the wrong handler. Cancellation
        # of the find task is the stop mechanism in that mode.
        RUN_TASK[0] = asyncio.current_task()
        _install_sigint(stop_event,
                        force_save=lambda: _flush_state_and_outputs(
                            cfg, state, state_path, baseline, fast_thr))
    total_alive = 0
    total_target_ok = 0
    total_tested = 0
    fast_total = 0  # cumulative fast count across all batches
    tier_stats = {}
    last_save_ts = [time.monotonic()]
    view = cfg.get("_view") or _make_view(cfg)
    cfg["_view"] = view
    plan = cfg.get("_plan") or {}
    view.plan = plan
    phase = ["measured"]
    # Normal log lines must not land on top of the live panel: the guard erases,
    # writes, redraws. Only on a TTY — a pipe has no panel to protect.
    if sys.stderr.isatty():
        view.install_log_guard()

    def _progress(tag, n):
        """Live, cumulative progress. Never prints a number that starts at 0."""
        def cb(d, t, a, tok, bf, cf):  # noqa: F811
            view._tag = tag
            if sys.stderr.isatty():
                view.phase = f"{tag.strip()[:20]} {d}/{t}"
                view.paint()
            else:
                # piped: one compact line per % step, so a log stays greppable
                step = max(5, t // 10)
                if d % step == 0 or d == t:
                    print(display.compact_progress(
                        tag, d, t, a, cf, best_n, time.monotonic() - view.t0,
                        tok=tok, run=view.totals()), flush=True)
        return cb

    def _on_live_result(c: dict, r: dict):
        nonlocal total_alive, total_target_ok, total_tested
        # ONE node, counted ONCE per run. The old counters added per RESULT,
        # so a node re-checked in the known phase and met again in a tier
        # counted twice — the panel said "alive 30" while pick (unique
        # stored records) showed fewer. Identity = the stored record's key.
        _ukey = known_key.get(store.ident(c), store.ident(c))
        _new_alive = bool(r.get("alive")) and _ukey not in alive_ids
        _new_tok = bool(_proved_result(r)) and _ukey not in tok_ids
        _new_fast = bool(_new_tok and (r.get("latency") or 1e9) <= fast_thr)
        if r.get("alive"):
            alive_ids.add(_ukey)
            if _proved_result(r):
                tok_ids.add(_ukey)
            if _proved_result(r) and (r.get("latency") or 1e9) <= fast_thr:
                fast_ids.add(_ukey)
            if r.get("latency"):
                view.spark.append(r["latency"])
        try:
            view.on_result(None, _new_alive, _new_tok, _new_fast)
        except Exception:                                # noqa: BLE001
            pass
        _update_state(state, [(c, r)], fast_thr, cfg["backup_max_ms"],
                      cfg.get("latency_basis", "echo"),
                      key_of=lambda _cc: known_key.get(store.ident(_cc)),
                      fail_threshold=cfg.get("fail_demote_after"))
        if on_live is not None:
            # external live-result hook (carrier hunt grading, 2.9.13):
            # fires AFTER the state update, sync and cheap by contract.
            try:
                on_live(c, r)
            except Exception:                                # noqa: BLE001
                log.debug("on_live hook failed", exc_info=True)
        total_tested += 1
        total_alive += int(_new_alive)
        total_target_ok += int(_new_tok)
        if _ukey not in tally_seen:
            tally_seen.add(_ukey)
            _cat = _verdict_category(r)
            tally[_cat] = tally.get(_cat, 0) + 1
            _srcn = c.get("_src_url") or c.get("_src")
            if _srcn:
                _ps = per_src.setdefault(
                    _srcn, {"tested": 0, "alive": 0, "tok": 0})
                _ps["tested"] += 1
                _ps["alive"] += int(bool(r.get("alive")))
                _ps["tok"] += int(bool(_proved_result(r)))
        if r.get("alive"):
            run_rows.append({
                "type": c.get("type"), "server": c.get("server"),
                "server_port": c.get("server_port"),
                "latency": r.get("latency"), "target_ok": r.get("target_ok"),
                "load_ok": r.get("load_ok"), "page_ok": r.get("page_ok"),
                "probe_ms": r.get("probe_ms"),
                })
        now = time.monotonic()
        # Flush immediately when an alive node is found, or every 3 seconds
        if r.get("alive") or (now - last_save_ts[0] >= 3.0):
            last_save_ts[0] = now
            _flush_state_and_outputs(cfg, state, state_path, baseline, fast_thr)

    try:
        # 0) user-imported / custom links FIRST — hand-picked, never dropped by TCP probe
        user_cfgs, skipped = collect_user_configs(cfg)
        if user_cfgs or skipped:
            log.info("User configs: %d valid links (%d skipped/invalid) — "
                     "testing FIRST", len(user_cfgs), skipped)
            await probe(user_cfgs, cfg.get("probe_concurrency", 400),
                        cfg.get("probe_timeout", 3.5),
                        pace_ms=cfg.get("probe_pace_ms", 0),
                        breaker_window=cfg.get("probe_breaker_window", 0),
                        breaker_pause_s=cfg.get("probe_breaker_pause_s", 20),
                        stop_event=stop_event,
                        retries=int(cfg.get("probe_retries", 1)))
            ucfgs = _condition_filter(user_cfgs, cfg)
            sampled_n[0] += len(ucfgs)
            ucfgs.sort(key=lambda c: c.get("_probe_ms") or 9999)
            view.begin_batch("user", len(ucfgs))
            view.row("user")["parsed"] = len(user_cfgs)
            results, nfast = await test_cfgs(
                ucfgs, cfg, start_fast=0,
                on_progress=_progress("[user] ", best_n),
                stop_event=stop_event, on_result=_on_live_result,
                retry_failed_once=True, pause_event=pause_event)
            for uc, ur in results:
                if ur.get("alive"):
                    log.info("  [user ✓] %-10s %s:%s | echo=%sms target_ok=%s (%s)",
                             uc["type"], uc["server"], uc["server_port"],
                             ur.get("latency"), ur.get("target_ok"),
                             ur.get("security") or "ok")
                else:
                    log.info("  [user ✗] %-10s %s:%s | probe=%s err=%s",
                             uc["type"], uc["server"], uc["server_port"],
                             ur.get("probe_ms"), ur.get("error") or "dead")
            a = sum(1 for _, r in results if r.get("alive"))
            t = sum(1 for _, r in results if r.get("alive") and r.get("target_ok"))
            fast_total = nfast
            _flush_state_and_outputs(cfg, state, state_path, baseline, fast_thr)
            log.info("User import done: alive=%d target_ok=%d | fast=%d/%d",
                     a, t, fast_total, best_n)

        if known and (fast_total < best_n or cfg.get("_hunt")) \
                and not stop_event.is_set():
            log.info("Re-checking %d known good nodes first...", len(known))
            # 2.8.1 (user field report): stored nodes get a FULL test, no
            # cheap TCP-probe prefilter. The probe used to silently drop
            # knowns on filtered lines before the real test ran, so their
            # stale good verdict (and tier, even in best.txt) survived week
            # after week. Full verdicts now: slowed -> demoted this run,
            # disconnected -> out of the lists this run, and any goal gap
            # is hunted fresh by the cascade below in the same run.
            kcfgs = _condition_filter(list(known), cfg)
            kcfgs = _sort_and_interleave(kcfgs, cfg["protocols"],
                                         load_open_sni(resolve_data_dir(cfg)))
            sampled_n[0] += len(kcfgs)
            view.begin_batch("known", len(kcfgs))
            view.row("known")["parsed"] = len(known)
            results, nfast = await test_cfgs(
                kcfgs, cfg, start_fast=fast_total,
                early_stop_fast=0,
                on_progress=_progress("[known] ", best_n),
                stop_event=stop_event, on_result=_on_live_result,
                retry_failed_once=True, pause_event=pause_event,
                goal_reached=_goals_met, goal_reason=_stop_reason)
            a = sum(1 for _, r in results if r.get("alive"))
            t = sum(1 for _, r in results if _proved_result(r))
            fast_total = nfast
            _flush_state_and_outputs(cfg, state, state_path, baseline, fast_thr)
            log.info("Known nodes: alive=%d target_ok=%d (fast total=%d/%d)",
                     a, t, fast_total, best_n)

        if _goals_met():
            log.info("Goals met from the user/known pool — skipping the cascade "
                     "(%s).", _stop_reason())
        elif not stop_event.is_set():
            def _on_tier(name, n_sources):
                phase[0] = name
                view.set_sources(name, [None] * n_sources)
                view.note_line(f"fetching {n_sources} source(s) from tier '{name}' "
                               f"— parsed links appear below as each file lands")

            def _on_source(tier, url, parsed, reachable):
                parts = url.split("/")
                view.source_done(tier, url, parsed, parsed, reachable)
                if sys.stderr.isatty():
                    view.paint()
                if reachable:
                    log.info("✓ source %s: %d links", _short_source(url), parsed)
                log.debug("source %s %s parsed=%d", tier, parts[-1], parsed)

            async for tier_name, new_cfgs in gather_configs_cascade(
                    cfg["protocols"], cfg.get("max_per_proto", 0), stop_event=stop_event,
                    domestic=cfg.get("domestic_sources"),
                    domestic_only=cfg.get("domestic_only", False),
                    tier_max=cfg.get("tier_max", 0),
                    on_source=_on_source, on_tier=_on_tier):
                if not new_cfgs:
                    continue
                if stop_event.is_set() or _goals_met():
                    break
                _csrv = cfg.get("_carrier_server")
                if cfg.get("_via_carrier") and _csrv is not None:
                    # watchdog: a dead carrier must stop the cascade NOW, not
                    # mass-produce false-dead verdicts through a corpse (2.7.6)
                    if not await _csrv.health():
                        await asyncio.sleep(2)
                        if not await _csrv.health():
                            _cm = cfg.get("_carrier_meta") or {}
                            log.error("carrier %s %s:%s died mid-run — stopping "
                                      "the cascade. Verdicts earned through it "
                                      "stay in the tun2 state; everything after "
                                      "its death was NOT judged. Re-run "
                                      "--via-carrier to continue.",
                                      _cm.get("type"), _cm.get("server"),
                                      _cm.get("server_port"))
                            break
                _restrict = (cfg.get("_carrier_meta") or {}).get("restrict_types")
                if _restrict:
                    _before = len(new_cfgs)
                    new_cfgs = [c for c in new_cfgs if c.get("type") in _restrict]
                    if len(new_cfgs) != _before:
                        log.info("carrier cannot carry nested TLS — testing only "
                                 "%s this run (%d candidate(s) skipped)",
                                 "/".join(_restrict), _before - len(new_cfgs))
                    if not new_cfgs:
                        continue
                sampled_n[0] += len(new_cfgs)
                deduped_cfgs = _dedup_endpoints(
                    new_cfgs, cfg.get("max_per_endpoint", 3),
                    max_per_subnet=cfg.get("max_per_subnet", 0),
                    subnet_prefix=cfg.get("subnet_prefix", 24))
                deduped_cfgs, _qdrop = _drop_quarantined(
                    deduped_cfgs, state, cfg.get("_own_ip"),
                    int(cfg.get("endpoint_quarantine_sec", 0) or 0))
                if _qdrop:
                    log.info("Tier '%s': skipped %d quarantined endpoint(s) "
                             "blackholed on this line recently",
                             tier_name, _qdrop)
                _pool(tier_name, links=len(new_cfgs), tested=len(deduped_cfgs))
                if cfg.get("_via_carrier"):
                    # the direct TCP probe would drop exactly the servers this
                    # mode exists to reach — through the carrier is the judge
                    log.info("Tier '%s': via-carrier — skipping the direct probe "
                             "(%d candidates judged through the carrier)",
                             tier_name, len(deduped_cfgs))
                    cfgs = deduped_cfgs
                else:
                    log.info("Tier '%s': probing %d candidates (%d raw, fast total=%d/%d)...",
                             tier_name, len(deduped_cfgs), len(new_cfgs), fast_total, best_n)
                    cfgs = await probe(deduped_cfgs, cfg.get("probe_concurrency", 400),
                                   cfg.get("probe_timeout", 3.5),
                                   pace_ms=cfg.get("probe_pace_ms", 0),
                                   breaker_window=cfg.get("probe_breaker_window", 0),
                                   breaker_pause_s=cfg.get("probe_breaker_pause_s", 20),
                                   stop_event=stop_event,
                                   retries=int(cfg.get("probe_retries", 1)))
                if stop_event.is_set():
                    break
                cfgs = _condition_filter(cfgs, cfg)
                cfgs = _sort_and_interleave(cfgs, cfg["protocols"],
                                            load_open_sni(resolve_data_dir(cfg)))
                POOLS.setdefault(tier_name, {}).setdefault("parsed", len(new_cfgs))
                POOLS[tier_name]["reachable"] = len(cfgs)
                log.info("Tier '%s': %d reachable, testing (fast total=%d/%d)...",
                         tier_name, len(cfgs), fast_total, best_n)
                t0 = time.time()
                # the batch owns its row: created here, filled by every result,
                # finalised by end_batch. Without this the results landed in the
                # row of whatever batch ran before.
                view.begin_batch(tier_name, len(cfgs))
                results, nfast = await test_cfgs(
                    cfgs, cfg, start_fast=fast_total, early_stop_fast=0,
                    on_progress=_progress(f"[{tier_name}] ", best_n),
                    stop_event=stop_event, on_result=_on_live_result,
                    pause_event=pause_event,
                    goal_reached=_goals_met, goal_reason=_stop_reason)
                a = sum(1 for _, r in results if r.get("alive"))
                tk = sum(1 for _, r in results if _proved_result(r))
                fast_total = nfast
                tier_stats[tier_name] = {"tested": len(results), "alive": a,
                                         "target_ok": tk, "fast_total": fast_total,
                                         "fetched": len(new_cfgs),
                                         "reachable": len(cfgs)}
                view.end_batch(tier_name, time.time() - t0,
                               parsed=len(new_cfgs), sampled=len(deduped_cfgs),
                               reachable=len(cfgs), tested=len(results),
                               alive=a, tok=tk)
                top = next((r for _, r in results if r.get("alive")), None)
                if top and not sys.stderr.isatty():
                    view.note_line(f"tier {tier_name}: best node "
                                   f"{(top.get('latency') or 0):.0f}ms "
                                   f"target {'ok' if top.get('target_ok') else 'no'}")
                _flush_state_and_outputs(cfg, state, state_path, baseline, fast_thr)
                if sys.stderr.isatty():
                    view.paint(force=True)
                else:
                    t = view.totals()
                    log.info("tier '%s' done in %.1fs | this tier: alive=%d proved=%d | "
                             "RUN TOTAL: alive=%d proved=%d fast=%d/%d tested=%d",
                             tier_name, time.time() - t0, a, tk,
                             t["alive"], t["tok"], t["fast"], best_n, t["tested"])

                if per_src:
                    _top_src = sorted(per_src.items(),
                                      key=lambda kv: (-kv[1]["tok"],
                                                      -kv[1]["alive"],
                                                      -kv[1]["tested"]))
                    for _sn, _sv in _top_src[:10]:
                        log.info("    · %s: tested %d · alive %d · proved %d",
                                 _short_source(_sn) if _sn.startswith("http") else _sn,
                                 _sv["tested"], _sv["alive"], _sv["tok"])
                    if len(_top_src) > 10:
                        log.info("    · … and %d more sources", len(_top_src) - 10)
                    # persist this tier's yield by URL: future runs on this
                    # line sample proven sources first (round 16)
                    update_source_yield(data_dir_hint[0], dict(per_src))
                    per_src.clear()
                if _goals_met():
                    log.info("Stopping the cascade: %s — %d candidate(s) were "
                             "left untested on purpose.", _stop_reason(),
                             max(0, len(cfgs) - len(results)))
                    break
                if fast_total >= fast_goal:
                    log.info("Fast goal met (%d/%d) — continuing for connected "
                             "nodes (%d/%d requested with -nt).",
                             fast_total, fast_goal, _conn_count(), conn_goal)

    except (KeyboardInterrupt, asyncio.CancelledError):
        INTERRUPTED = True
    finally:
        view.remove_log_guard()
        if stop_event.is_set():
            INTERRUPTED = True
        _flush_state_and_outputs(cfg, state, state_path, baseline, fast_thr)
        if INTERRUPTED and not cfg.get("_hunt"):
            log.warning("Ctrl+C / stop received — saved %d tested nodes (%d alive, "
                        "%d proved, %d not-proved) to %s.",
                        total_tested, total_alive, total_target_ok,
                        max(0, total_alive - total_target_ok),
                        state_path.parent)

    try:
        view.erase()                     # the panel becomes one final block
        if not cfg.get("_hunt"):         # 2.9.16: carrier-hunt scratch runs end quietly
            if sys.stderr.isatty():
                sys.stderr.write(display.RunView.finish(view) + "\n")
                sys.stderr.flush()
            else:
                t = view.totals()
                log.info("run total: alive=%d proved=%d fast=%d/%d tested=%d "
                         "across %d phase(s)", t["alive"], t["tok"], t["fast"],
                         best_n, t["tested"], len(view.tier_rows))
    except Exception:                                    # noqa: BLE001
        pass
    # The run counters above count THIS run, once per node. The pool line
    # counts the STORED pool (including nodes not retested this run and
    # slow/suspect ones) — printing both, labelled, is what stops the
    # "discover said 5 target-ok, pick shows something else" confusion:
    # pick's default view is fast+bak target-OK, so tok nodes that are slow
    # on this line or suspect after one failed attempt explain the gap.
    _counts = store.tier_counts(state)
    if not cfg.get("_hunt"):             # 2.9.16: scratch-pool counts are noise
        log.info("Pool now: %d usable = %d fast + %d bak + %d gen (incl %d slow) "
                 "| suspect=%d dead=%d | this run: alive=%d proved=%d (unique nodes)",
                 _counts.get("usable", 0), _counts.get("fast", 0),
                 _counts.get("backup", 0), _counts.get("general", 0),
                 _counts.get("slow", 0), _counts.get("suspect", 0),
                 _counts.get("dead", 0), total_alive, total_target_ok)
    run_rows.sort(key=lambda r: (not (r.get("target_ok")
                                      and r.get("load_ok") is not False
                                      and r.get("page_ok") is not False),
                                 r.get("latency") or 99999))
    if LEAK_STATS["leak"]:
        log.warning("[tunnel-proof] %d node(s) rejected as LEAKED — their exit IP "
                    "was your own line IP, so the traffic never went through the "
                    "node (they would have shown up as fake 'alive' results).",
                    LEAK_STATS["leak"])
    if LEAK_STATS["unverified"]:
        log.warning("[tunnel-proof] %d alive node(s) could not be exit-IP verified "
                    "(probe unreachable) — kept, but flagged as unverified.",
                    LEAK_STATS["unverified"])
    return {
        "alive": total_alive, "target_ok": total_target_ok,
        "baseline_ms": baseline, "fast_threshold_ms": fast_thr,
        "tested": total_tested, "tiers": tier_stats,
        "interrupted": INTERRUPTED,
        "run_nodes": run_rows,
        "counts": _counts,
        "leaked": LEAK_STATS["leak"], "unverified": LEAK_STATS["unverified"],
        "tally": dict(tally), "sampled": sampled_n[0],
        "sources": {"planned": cfg.get("_n_src_planned")
                    or view.src_total_all,
                    "done": view.src_done_all, "dead": view.src_dead},
        "line_profile": cfg.get("_line_profile"),
        "derived": {k: (cfg.get("_line_params") or {}).get(k)
                    for k in ("test_concurrency", "batch_size",
                              "target_body_cap_heavy",
                              "target_deadline_heavy")},
        "own_ip": cfg.get("_own_ip"),
    }
async def check(cfg, state, state_path: Path, only_idents=None):
    """Re-check stored nodes and drop dead ones.

    Nodes with >= N consecutive failures are deleted (N comes from
    cfg[prune_failures] or the --drop-dead flag). Golden-pinned nodes are
    always re-checked but NEVER auto-removed — they stay until the user
    unpins/deletes them in `bot pick`.

    `only_idents` (2.9.12, used by `revive`): test ONLY these state keys
    (the archived links just seeded) — the rest of the pool is not
    re-tested, so reviving a handful of dead nodes stays fast instead of
    becoming a full-pool check over thousands of corpses."""
    global INTERRUPTED
    INTERRUPTED = False
    baseline = cfg.get("baseline_ms_override")
    _baseline_info = None
    if not baseline:
        bi = await measure_baseline(cfg["baseline_hosts"])
        _baseline_info = bi
        baseline = bi["baseline_ms"]
    fast_thr = compute_fast_threshold(baseline, cfg)
    cfg["_fast_thr"] = fast_thr
    _profile = await measure_line_profile(cfg, _baseline_info)
    _derived = apply_line_params(cfg, _profile, DEFAULTS)
    _kb = _profile.get("kbps")
    _tgts_c0 = ", ".join(t.replace("https://", "").replace("http://", "")
                         .rstrip("/") for t in (cfg.get("targets") or [])[:3]) \
        or "none — liveness only"
    _rows = display.opening_rows(
        ping_s=baseline_label(baseline),
        jitter_ms=_profile.get("jitter_ms"),
        kbps=_kb, dl_source=_profile.get("source") or "-",
        fast_thr=fast_thr, keep_ms=cfg.get("backup_max_ms", 4000),
        heavy_deadline=_derived.get("target_deadline_heavy"),
        light_deadline=_derived.get("target_deadline_light"),
        proof_deadline=_derived.get("proof_deadline")
        or cfg.get("load_deadline_sec"),
        concurrency=_derived.get("test_concurrency"),
        batch=_derived.get("batch_size"),
        cap_heavy_kb=_derived["target_body_cap_heavy"] // 1024,
        cap_light_kb=_derived["target_body_cap_light"] // 1024,
        expectations=f"re-check stored pool · targets {_tgts_c0}")
    if not sys.stderr.isatty():
        for _lab, _val in _rows:
            log.info("%s: %s", _lab, _val)

    await prepare_exit_proof(cfg)

    # Re-check every usable node across all 3 categories (fast, backup, general)
    # PLUS the ones that failed last time — they get another chance to come back.
    recs = store.all_alive(state, require_target=False, include_dead=True)
    n_dead_in = sum(1 for r in recs
                    if r.get("alive_now") is False or r.get("tier") == "dead")
    if n_dead_in:
        log.info("  (including %d node(s) that failed their last check — "
                 "retrying them for revival)", n_dead_in)
    have = {store.ident(r) for r in recs}
    for r in state.values():
        if r.get("golden") and store.ident(r) not in have and r.get("raw"):
            recs.append(r)
    # 2.9.6 (debug F6): all_alive requires successes>=1, so a node that
    # failed its FIRST-EVER test (one transient glitch during a long
    # discover) stayed invisible to check forever — only a full rediscover
    # could retry it. Recent, lightly-failed never-proved records get a
    # second chance here; deep corpses (cf>2) and month-old rows stay out
    # so the test path does not slow down re-probing the long dead.
    _have_ids = {id(r) for r in recs}
    _unproved = []
    for r in state.values():
        if id(r) in _have_ids or r.get("golden") or not r.get("raw"):
            continue
        if int(r.get("successes", 0) or 0) >= 1:
            continue
        if int(r.get("consecutive_fails", 0) or 0) > 2:
            continue
        _ts = r.get("last_seen") or r.get("first_seen") or 0
        if isinstance(_ts, (int, float)) and _ts and _ts < time.time() - 30 * 86400:
            continue
        _unproved.append(r)
    if _unproved:
        recs.extend(_unproved)
        log.info("  (including %d never-proved node(s) that failed lightly "
                 "last time — second chance)", len(_unproved))
    if only_idents:
        # scope the re-test (revive): keep only the requested records,
        # matched by identity of the dict objects in `state` (state keys
        # themselves are the parsed-config idents — rec-derived idents
        # are NOT interchangeable, D18). Identity-pool integrity below
        # (dup ghosts) still runs state-wide: instant dict work, no tests.
        _keep_obj = {id(state[k]) for k in only_idents if k in state}
        recs = [r for r in recs if id(r) in _keep_obj]
        log.info("  (scoped re-check: %d node(s) only — the rest of the "
                 "pool is not re-tested)", len(recs))
    _usable_in = sum(1 for r in recs
                     if not (r.get("alive_now") is False or r.get("tier") == "dead"))
    log.info("Re-checking %d stored nodes (%d usable + %d previously dead, "
             "retrying them for revival)...", len(recs), _usable_in,
             len(recs) - _usable_in)
    # Snapshot the pool BEFORE anything is mutated. It covers the whole state,
    # not just `recs`: nodes whose raw link no longer parses are not re-tested
    # this round, but the summary must still account for them.
    before = {k: (r.get("tier"), r.get("alive_now"), r.get("successes", 0))
              for k, r in state.items()}
    all_cfgs = []
    parse_loss = 0
    # remember which stored record each config came from: the result must land
    # on the record the pool actually holds, not on whatever identity a fresh
    # parse produces today (see store.upsert / docs/DEFECTS.md D18)
    cfg_key: dict[str, str] = {}
    stale_keys: set[str] = set()
    dup_groups: dict[str, list[str]] = {}
    # alive records win the mapping: a stale/duplicate record with the same raw
    # must not decide where the fresh result is written
    for k, r in sorted(state.items(),
                       key=lambda kv: (kv[1].get("alive_now") is False,
                                       -int(kv[1].get("successes", 0) or 0))):
        if not r.get("raw"):
            continue
        c = parser.parse(r.get("raw", ""))
        if not c:
            continue
        ck = store.ident(c)
        cfg_key.setdefault(ck, k)
        dup_groups.setdefault(ck, []).append(k)
        if ck != k and (r.get("alive_now") is not False and r.get("tier") != "dead"):
            stale_keys.add(k)
    # Two records that resolve to the SAME node are an integrity bug, not a pool
    # (the sabotaged-node test left 29 records for 9 nodes: the old record stayed
    # "alive" while a second record under the new identity was tested as dead).
    # Keep the survivor and delete the ghosts, or the pool grows forever.
    ghosts = 0
    for ck, keys in dup_groups.items():
        if len(keys) < 2:
            continue
        keep = cfg_key[ck]
        best_succ = max(int(state[k].get("successes", 0) or 0) for k in keys)
        for k in keys:
            if k == keep:
                continue
            keep_succ = int(state[keep].get("successes", 0) or 0)
            if int(state[k].get("successes", 0) or 0) > keep_succ and best_succ > keep_succ:
                state[keep] = state[k]      # adopt the richer history
            state.pop(k, None)
            ghosts += 1
        cfg_key[ck] = keep
    if ghosts:
        log.info("  merged %d duplicate record(s) that pointed at a node already "
                 "in the pool (same raw, different key)", ghosts)
    for r in recs:
        c = parser.parse(r.get("raw", ""))
        if c:
            all_cfgs.append(c)
        else:
            parse_loss += 1
    if stale_keys:
        log.info("  %d stored node(s) do not resolve to their stored key — their "
                 "fresh result is written to the record the pool actually holds",
                 len(stale_keys))
    if parse_loss:
        log.warning("note: %d stored nodes failed to parse (raw may be "
                    "stale/corrupted — use `bot drop` to clean)", parse_loss)
    if not all_cfgs:
        log.info("No nodes to check. Run discover first.")
        return {"alive": 0, "target_ok": 0, "tested": 0, "interrupted": False}

    stop_event = asyncio.Event()
    RUN_TASK[0] = asyncio.current_task()
    _install_sigint(stop_event,
                    force_save=lambda: _flush_state_and_outputs(
                        cfg, state, state_path, baseline, fast_thr))

    cfgs = await probe(all_cfgs, cfg.get("probe_concurrency", 300),
                       cfg.get("probe_timeout", 3.5),
                       pace_ms=cfg.get("probe_pace_ms", 0),
                       breaker_window=cfg.get("probe_breaker_window", 0),
                       breaker_pause_s=cfg.get("probe_breaker_pause_s", 20),
                       stop_event=stop_event,
                       retries=int(cfg.get("probe_retries", 1)))
    cfgs = _condition_filter(cfgs, cfg)
    cfgs.sort(key=lambda c: c.get("_probe_ms") or 9999)

    alive = 0
    tok = 0
    tested_n = 0
    last_save_ts = [time.monotonic()]

    # `check` used to keep its counters in one log line per 25 nodes; the live
    # panel is the same object discover uses, so a re-check now shows what it is
    # doing, what it has lost so far and how much is left (reported 2026-11-14:
    # "the check windows were never fixed, only one command got the new look").
    view = cfg.get("_view") or display.RunView(
        targets=cfg.get("targets") or [],
        # a re-check has ONE goal — re-test the stored pool — so it must not
        # inherit discover's "fast x/50 · connected y/50": that header claimed
        # a 12-node re-check had failed 38 nodes it never looked at, and the
        # finished block printed "fast 10/50" for a run with no such goal.
        fast_goal=0, conn_goal=0,
        title="gozar check", fast_label="fast", conn_label="alive")
    view.plan = dict(_rows)
    view.plan["expectations"] = (f"re-check {len(recs)} stored node(s) "
                                 f"· targets {_tgts_c0}")
    cfg["_view"] = view
    view.begin_batch("recheck", len(cfgs))
    view.row("recheck")["parsed"] = len(recs)
    if sys.stderr.isatty():
        view.install_log_guard()

    check_tally: dict[str, int] = {}

    def _on_check_result(c: dict, r: dict):
        nonlocal alive, tok, tested_n
        try:
            _pv = _proved_result(r)
            view.on_result(None, bool(r.get("alive")), _pv,
                           bool(_pv and (r.get("latency") or 1e9) <= fast_thr))
            if r.get("alive") and r.get("latency"):
                view.spark.append(r["latency"])
            if sys.stderr.isatty():
                view.paint()
        except Exception:                                # noqa: BLE001
            pass
        a, t = _update_state(state, [(c, r)], fast_thr, cfg["backup_max_ms"],
                             cfg.get("latency_basis", "echo"),
                             key_of=lambda _c: cfg_key.get(store.ident(_c)),
                             fail_threshold=cfg.get("fail_demote_after"))
        tested_n += 1
        alive += a
        tok += t
        _cat = _verdict_category(r)
        check_tally[_cat] = check_tally.get(_cat, 0) + 1
        now = time.monotonic()
        if r.get("alive") or (now - last_save_ts[0] >= 3.0):
            last_save_ts[0] = now
            _flush_state_and_outputs(cfg, state, state_path, baseline, fast_thr)

    results = []
    try:
        def _check_progress(d, t, a, tk, bf, cf):  # noqa: F811
            step = getattr(view, "paint_step", 1) or 1
            if d % step == 0 or d == t:
                if sys.stderr.isatty():
                    view.paint()
                else:
                    print(display.compact_progress(
                        "[check] ", d, t, a, cf, max(t, 1),
                        time.monotonic() - view.t0, tok=tk,
                        run=view.totals()), flush=True)

        results, _ = await test_cfgs(
            cfgs, cfg, early_stop_fast=0, stop_event=stop_event,
            on_progress=_check_progress,
            on_result=_on_check_result, retry_failed_once=True)

        # Only penalize probe-failed nodes if the run was NOT interrupted early
        if not stop_event.is_set():
            # Map through cfg_key: ident(config) is not necessarily the stored
            # key (the D18 ghost shape), and marking the ident directly either
            # hit nothing or hit the wrong record while the real one stayed
            # "alive". A probe miss is also the weakest evidence there is, so
            # it takes the soft-fail path (suspect now, dead at threshold).
            reachable_keys = {cfg_key.get(store.ident(c), store.ident(c))
                              for c in cfgs}
            probed_keys = {cfg_key.get(store.ident(c), store.ident(c))
                           for c in all_cfgs}
            for k in probed_keys - reachable_keys:
                r = state.get(k)
                if r and r.get("successes", 0) > 0:
                    store.mark_failed(
                        state, k, "probe: no TCP/UDP answer",
                        result_code="probe_dead",
                        fail_threshold=cfg.get("fail_demote_after"),
                        line_ip=cfg.get("_own_ip"), line_loc=cfg.get("_own_loc"))
    except (KeyboardInterrupt, asyncio.CancelledError):
        INTERRUPTED = True
    finally:
        view.remove_log_guard()
        if stop_event.is_set():
            INTERRUPTED = True
        # --drop-dead removes nodes this check proved DEAD. A suspect (one
        # failed attempt inside its demote window) is explicitly NOT removed:
        # deleting it here would undo the whole soft-fail policy at the exact
        # moment (new/noisy line) it exists for.
        pf = 1 if cfg.get("drop_dead_now") else cfg.get("prune_failures", 6)
        dead = [k for k, r in state.items()
                if r.get("consecutive_fails", 0) >= pf and r.get("successes", 0) > 0
                and not r.get("golden") and not r.get("suspect")
                and (r.get("alive_now") is False or r.get("tier") == "dead")]
        if dead and not INTERRUPTED:
            log.info("Removing %d dead nodes (consecutive_fails >= %d)...", len(dead), pf)
            try:
                from .. import archive as _archive
                _archive.append_dead(_archive_root(cfg, state_path),
                                     [state[k].get("raw") for k in dead
                                      if state[k].get("raw")], cfg)
            except Exception:                            # noqa: BLE001
                log.warning("dead-node archive failed (removal continues)",
                            exc_info=True)
            for k in dead:
                state.pop(k, None)
        else:
            dead = []
        _flush_state_and_outputs(cfg, state, state_path, baseline, fast_thr)
        if INTERRUPTED:
            log.warning("Ctrl+C / stop during check — saved %d checked nodes "
                        "(%d alive, %d proved) cleanly.", tested_n, alive, tok)

    try:
        # close the batch so the summary has a duration and no row claims to
        # still be running (`finish` alone left `›` and "0s" on the tier row)
        view.end_batch("recheck", time.monotonic() - view.t0)
        view.erase()
        if sys.stderr.isatty():
            sys.stderr.write(display.RunView.finish(view) + "\n")
            sys.stderr.flush()
        else:
            _t = view.totals()
            log.info("re-check total: checked=%d alive=%d proved=%d",
                     _t["tested"], _t["alive"], _t["tok"])
    except Exception:                                    # noqa: BLE001
        pass

    # ── what did this re-check actually change? ──
    counts = store.tier_counts(state)
    died, revived, promoted, demoted = [], [], 0, 0
    removed_keys = []
    for k, snap in before.items():
        old_tier, old_alive, old_succ = snap
        r = state.get(k)
        if r is None:
            removed_keys.append(k)       # pruned/deleted during this run
            continue
        if old_succ < 1 and r.get("successes", 0) < 1:
            continue                     # never worked — not a loss to report
        now_dead = r.get("alive_now") is False or r.get("tier") == "dead"
        was_dead = (old_alive is False) or (old_tier == "dead")
        if now_dead and not was_dead:
            died.append((k, r.get("last_result") or "dead"))
        elif was_dead and not now_dead:
            revived.append(k)
        elif not now_dead and old_tier in ("fast", "backup", "general"):
            new_tier = r.get("tier")
            if old_tier != new_tier:
                if new_tier == "fast":
                    promoted += 1
                elif old_tier == "fast":
                    demoted += 1
    log.info("Check results: alive=%d proved=%d not_proved=%d (removed=%d), nodes now:%d",
             alive, tok, max(0, alive - tok), len(dead), len(state))
    log.info("Pool after check: %d usable = %d fast + %d bak + %d gen | dead=%d "
             "(%d died now, %d revived, %d promoted, %d demoted) | slow=%d (in gen) "
             "| suspect=%d (failed once, state/pick only — out of every list)",
             counts.get("usable", 0), counts.get("fast", 0), counts.get("backup", 0),
             counts.get("general", 0), counts.get("dead", 0), len(died),
             len(revived), promoted, demoted, counts.get("slow", 0),
             counts.get("suspect", 0))
    if died:
        # only nodes that were USABLE before this check count as "died now";
        # never-successful leftovers are reported separately, not as a loss
        real_died = [(k, w) for k, w in died
                     if state.get(k, {}).get("successes", 0) > 0 and w != "removed"]
        ghost = len(died) - len(real_died)
        show = real_died[:8]
        for k, why in show:
            r = state.get(k) or {}
            log.info("  ☓ %-11s %s:%s — %s (%s)", str(r.get("type") or "?"),
                     r.get("server") or "?", r.get("server_port") or "?",
                     why, r.get("last_error") or "no answer")
        if len(real_died) > len(show):
            log.info("  ☓ ... and %d more (see `bot pick` → f → dead)",
                     len(real_died) - len(show))
        if ghost:
            log.info("  (+%d node(s) that never passed a check are also marked dead)",
                     ghost)
        if removed_keys:
            log.info("  (%d node(s) left state entirely during this run)",
                     len(removed_keys))
        died = real_died
        log.info("  dead nodes left the pool; they stay in state and come back "
                 "automatically if they pass a later check (`bot drop` deletes "
                 "them for good).")
    if LEAK_STATS["leak"]:
        log.warning("[tunnel-proof] %d node(s) rejected as LEAKED (exit IP == your "
                    "own line IP) during this check.", LEAK_STATS["leak"])
    return {"alive": alive, "target_ok": tok, "baseline_ms": baseline,
            "fast_threshold_ms": fast_thr, "tested": tested_n,
            "removed": len(dead), "interrupted": INTERRUPTED,
            "leaked": LEAK_STATS["leak"], "unverified": LEAK_STATS["unverified"],
            "own_ip": cfg.get("_own_ip"),
            "died": len(died), "revived": len(revived),
            "promoted": promoted, "demoted": demoted, "counts": counts,
            "pools": {k: dict(v) for k, v in POOLS.items()},
            "tally": dict(check_tally), "line_profile": cfg.get("_line_profile")}
