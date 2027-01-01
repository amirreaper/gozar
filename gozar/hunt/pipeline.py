"""hunt.pipeline \u2014 probe prefilter + sing-box test pipeline (2.9.4)."""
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
from .state import _proved_result

PROBE_ENABLED = [True]
UDP_PROTOCOLS = {"hysteria2", "tuic", "wireguard"}
async def probe(cfgs, concurrency=400, timeout=3.5, pace_ms=0,
                breaker_window=0, breaker_pause_s=0,
                stop_event: asyncio.Event | None = None, retries: int = 1):
    """TCP-ping + QUIC-UDP-ping 海选 candidates in bounded chunks so large tiers
    stay responsive to Ctrl+C and low on memory.

    A failed ping is retried `retries` EXTRA times (short jittered pause)
    before the candidate is dropped: on a lossy mobile/CGNAT line a single
    dropped SYN used to eliminate nodes that a browser connects to fine,
    and in `check` it marked proven nodes dead without any real test.
    """
    retries = max(0, int(retries))
    mode = PROBE_MODE[0]
    if mode == "auto" and len(cfgs) > 400:
        # Decide from a representative sample whether the pre-filter is worth it.
        # Open line  -> almost every port answers, so probing only costs seconds
        #               and sing-box has to judge them anyway.
        # Filtered line -> most ports are dead, so probing saves dozens of
        #               useless sing-box starts (the expensive part).
        import random as _rnd
        sample = _rnd.sample(cfgs, min(250, len(cfgs)))
        pairs = await asyncio.gather(
            *(tcp_ping(c["server"], int(c["server_port"]), min(timeout, 2.0))
              for c in sample), return_exceptions=True)
        reach = sum(1 for r in pairs if isinstance(r, float))
        ratio = reach / max(1, len(sample))
        log.info("pre-filter sample: %d/%d ports answered (%.0f%%) — %s",
                 reach, len(sample), 100 * ratio,
                 "skipping probe (line looks open)" if ratio >= 0.80
                 else "probing everything (line looks filtered)")
        if ratio >= 0.80:
            mode = "off"
    if mode == "off":
        # skip the pre-filter entirely: sing-box will decide (and reject) instead
        for c in cfgs:
            c["_probe_ms"] = 0.0
        log.info("pre-filter disabled — sing-box will judge all %d candidates",
                 len(cfgs))
        return list(cfgs)
    import random as _rnd
    sem = asyncio.Semaphore(concurrency)
    from collections import deque
    recent = deque(maxlen=max(1, breaker_window)) if breaker_window else None
    paused_until = [0.0]

    async def one(c):
        if stop_event is not None and stop_event.is_set():
            return c
        if pace_ms:
            await asyncio.sleep(_rnd.uniform(0, pace_ms / 1000.0))
        while True:
            now = time.monotonic()
            if now >= paused_until[0]:
                break
            await asyncio.sleep(0.5)
        async with sem:
            if stop_event is not None and stop_event.is_set():
                return c
            if c.get("type") in UDP_PROTOCOLS:
                ms = None
                for _try in range(retries + 1):
                    ms = await udp_quic_ping(c["server"], c["server_port"], min(timeout, 1.8))
                    if ms is not None:
                        break
                    if _try < retries:
                        await asyncio.sleep(_rnd.uniform(0.1, 0.4))
                if ms is None:
                    # Try TCP fallback or keep with low priority so NAT/strict-SNI QUIC hosts still get tested
                    ms = await tcp_ping(c["server"], c["server_port"], min(timeout, 1.5))
                c["_probe_ms"] = ms
            else:
                ms = None
                for _try in range(retries + 1):
                    ms = await tcp_ping(c["server"], c["server_port"], timeout)
                    if ms is not None:
                        break
                    if _try < retries:
                        await asyncio.sleep(_rnd.uniform(0.1, 0.4))
                c["_probe_ms"] = ms
        if recent is not None and c.get("type") not in UDP_PROTOCOLS:
            recent.append(c["_probe_ms"] is not None)
            if len(recent) == recent.maxlen and not any(recent):
                paused_until[0] = time.monotonic() + breaker_pause_s
                recent.clear()
                log.warning(
                    "probe breaker: %d consecutive failures — pausing %ds "
                    "(line likely rate-limited)",
                    recent.maxlen or breaker_window, breaker_pause_s)
        return c

    chunk_size = 1500
    for i in range(0, len(cfgs), chunk_size):
        if stop_event is not None and stop_event.is_set():
            break
        await asyncio.gather(*(one(c) for c in cfgs[i:i + chunk_size]), return_exceptions=True)

    kept = []
    for c in cfgs:
        if c.get("_probe_ms") is not None:
            kept.append(c)
        elif c.get("type") in UDP_PROTOCOLS and (stop_event is None or not stop_event.is_set()):
            # Survive with a low sort priority instead of dying on the probe.
            c["_probe_ms"] = 9000.0
            kept.append(c)
    return kept
LEAK_STATS = {"leak": 0, "unverified": 0}
_LAST_PROGRESS = [-1]
_MAX_LEAK_LOGS = 5
async def prepare_exit_proof(cfg: dict) -> None:
    """Measure this machine's own public IP (direct, no proxy) once per run.

    It becomes the tunnel-proof baseline: any node whose observed exit IP equals
    it is NOT carrying traffic (transparent interception / direct leak) and gets
    rejected instead of being reported as a healthy fast node.
    """
    LEAK_STATS["leak"] = 0
    LEAK_STATS["unverified"] = 0
    # page proof URLs travel with the config; empty list disables the gate
    cfg["_page_urls"] = [u for u in (cfg.get("page_probe_urls") or []) if u]
    cfg["_load_proof"] = bool(cfg.get("load_proof", False))
    cfg["_load_deadline"] = float(cfg.get("load_deadline_sec", 20) or 20)
    cfg["_load_min_bytes"] = int(cfg.get("load_min_bytes", 100000) or 100000)
    cfg["_load_probe_url"] = (cfg.get("load_probe_url")
                              or "https://www.google.com/")
    cfg["_page_require_body"] = bool(cfg.get("page_require_body", False))
    if not cfg.get("verify_exit_ip", True):
        cfg["_own_ip"] = None
        cfg["_own_loc"] = None
        cfg["_exit_urls"] = []
        return
    urls = list(cfg.get("exit_probe_urls") or EXIT_PROBE_URLS)
    cfg["_exit_urls"] = urls
    own_ip, own_loc = await measure_own_ip(urls, timeout=8.0,
                                           ua=cfg.get("user_agent"))
    cfg["_own_ip"] = own_ip
    cfg["_own_loc"] = own_loc
    if own_ip:
        log.info("Tunnel-proof baseline: your own line IP = %s%s — any node "
                 "exiting from this IP is rejected as a leak",
                 own_ip, f" ({own_loc})" if own_loc else "")
    else:
        log.warning("Could not determine your own public IP — exit-IP leak "
                    "verification is DISABLED for this run (nodes are still "
                    "tested, but 'alive' is not proof of tunneling)")
async def _wait_hold(pause_event, stop_event=None):
    """2.9.17: while `pause_event` is set (background find yielding to the
    user's own traffic), workers wait BEFORE pulling the next chunk —
    in-flight tests finish, nothing new starts. A set stop_event always
    releases the wait so the run can end."""
    while pause_event is not None and pause_event.is_set():
        if stop_event is not None and stop_event.is_set():
            return
        await asyncio.sleep(1.0)


async def test_cfgs(cfgs, cfg_set, on_progress=None, early_stop_fast=0,
                    stop_event: asyncio.Event | None = None, start_fast: int = 0,
                    on_result=None, goal_reached=None, goal_reason=None,
                    retry_failed_once: bool = False,
                    pause_event: asyncio.Event | None = None):
    """Test configs with sing-box, batching many nodes per process.
    Calls `on_result(cfg, res)` immediately as each individual node completes so
    state & outputs are persisted incrementally in real time.

    `retry_failed_once` is for STORED nodes (check / known re-check): their
    transport failures get one in-tunnel retry (see runner). New
    discover candidates do not pay that cost — a false negative there simply
    reappears from a source next run, while a false negative in check used
    to erase proven pool members."""
    if not cfgs:
        return [], start_fast
    _LAST_PROGRESS[0] = -1
    concurrency = max(1, int(cfg_set.get("test_concurrency", 12)))
    batch_size = max(1, min(6, int(cfg_set.get("batch_size", 6))))
    worker_n = concurrency if batch_size == 1 else max(1, (concurrency + batch_size - 1) // batch_size)
    sem = asyncio.Semaphore(worker_n)
    results = []
    done = 0
    alive_n = 0
    tok_n = 0
    batch_fast = 0          # fast found inside this batch
    cumulative = start_fast  # fast across all batches so far
    lock = asyncio.Lock()
    queue: asyncio.Queue = asyncio.Queue()
    for c in cfgs:
        queue.put_nowait(c)

    pace_ms = cfg_set.get("test_pace_ms", 0)
    breaker_streak = cfg_set.get("test_breaker_streak", 0)
    batch_stop = asyncio.Event()

    def _should_stop() -> bool:
        if batch_stop.is_set() or (stop_event is not None and stop_event.is_set()):
            return True
        # `-nf 10 -nt 40`: the goal is both numbers, and it can be reached in the
        # MIDDLE of a 1500-candidate batch. Checking only between batches made a
        # `-nt 40` run chew through 1134 nodes (user report, 2026-11-14).
        if goal_reached is not None:
            try:
                if goal_reached():
                    batch_stop.set()
                    return True
            except Exception:                            # noqa: BLE001
                pass
        return False

    async def _record_one(c: dict, r: dict):
        nonlocal done, alive_n, tok_n, batch_fast, cumulative
        r["probe_ms"] = c.get("_probe_ms")
        # stamp WHICH line produced this verdict (own egress IP/country):
        # store keeps it as last_line_ip / ok_lines so "proven on ADSL,
        # failing on this SIM right now" is sayable instead of mysterious
        if cfg_set.get("_own_ip"):
            r.setdefault("line_ip", cfg_set.get("_own_ip"))
            r.setdefault("line_loc", cfg_set.get("_own_loc"))
        if cfg_set.get("_carrier_ident"):
            # which carrier earned this verdict (2.7.7 pinning): tun2 history
            # stays attributable per node even after the carrier changes
            r.setdefault("via_carrier", cfg_set.get("_carrier_ident"))
        if r.get("leak"):
            LEAK_STATS["leak"] += 1
            if LEAK_STATS["leak"] <= _MAX_LEAK_LOGS:
                log.warning("[LEAK] %s — exit IP %s is your own line: traffic "
                            "never entered the tunnel (rejected)",
                            str(c.get("tag") or c.get("server"))[:40],
                            r.get("exit_ip"))
        elif r.get("alive") and cfg_set.get("verify_exit_ip", True) \
                and cfg_set.get("_own_ip") and not r.get("exit_verified"):
            LEAK_STATS["unverified"] += 1
            if cfg_set.get("strict_exit_proof"):
                # cannot prove the traffic crossed the node -> refuse to publish it
                r["alive"] = False
                r["target_ok"] = False
                r["security"] = "unverified"
                r["error"] = ("exit IP could not be read through this node "
                              "(strict_exit_proof: rejected)")
                if LEAK_STATS["unverified"] <= _MAX_LEAK_LOGS:
                    log.warning("[strict] %s — no exit-IP proof, rejected",
                                str(c.get("tag") or c.get("server"))[:40])
        if cfg_set.get("latency_basis") == "target" and r.get("alive"):
            tl = r.get("target_latency")
            if tl is not None:
                r["echo_latency"] = r.get("latency")
                r["latency"] = tl
        is_fast = (r.get("alive")
                   and r.get("latency") is not None
                   and (not cfg_set.get("target_url") or _proved_result(r))
                   and r["latency"] <= cfg_set.get("_fast_thr", 99999))
        async with lock:
            results.append((c, r))
            done += 1
            if r.get("alive"):
                alive_n += 1
                if _proved_result(r):
                    tok_n += 1
            if is_fast:
                batch_fast += 1
                cumulative += 1
            if on_result is not None:
                try:
                    on_result(c, r)
                except Exception as e:  # noqa: BLE001
                    log.debug("on_result error: %s", e)
            if on_progress and (done % 10 == 0 or r.get("alive") or done == len(cfgs)):
                # the final node used to print the same line twice (once because
                # it was alive, once because it was last); print each count once
                if done != _LAST_PROGRESS[0]:
                    _LAST_PROGRESS[0] = done
                    on_progress(done, len(cfgs), alive_n, tok_n,
                                batch_fast, cumulative)
            if early_stop_fast and cumulative >= early_stop_fast:
                batch_stop.set()
            if goal_reached is not None and not batch_stop.is_set():
                # A result just landed: this is the only moment the goal can
                # become true. Checking it in the worker loop instead meant a
                # 1500-candidate batch kept testing long after `-nf 10 -nt 40`
                # was satisfied (each worker is inside sing-box for seconds).
                try:
                    if goal_reached():
                        batch_stop.set()
                        # `goal_reason` lives in the caller's scope (it owns the
                        # counters); building the sentence here would need half
                        # of `discover`'s locals and would silently log nothing.
                        log.info("goal reached mid-batch — stopping this test "
                                 "batch early (%s)",
                                 goal_reason() if goal_reason else "goal met")
                except Exception as e:                   # noqa: BLE001
                    log.debug("goal check failed: %s", e)

    async def worker():
        fails_streak = 0
        while True:
            if _should_stop():
                return
            await _wait_hold(pause_event, stop_event)   # 2.9.17 bgfind yield
            chunk = []
            for _ in range(batch_size):
                try:
                    chunk.append(queue.get_nowait())
                except asyncio.QueueEmpty:
                    break
            if not chunk:
                return
            if pace_ms:
                await asyncio.sleep(random.uniform(0, pace_ms / 1000.0))
            async with sem:
                if _should_stop():
                    return
                if batch_size == 1 or len(chunk) == 1:
                    c = chunk[0]
                    try:
                        r = await runner.test_config(
                            c,
                            echo_url=cfg_set["echo_url"],
                            target_url=cfg_set.get("target_url", ""),
                            timeout=cfg_set.get("timeout", 8),
                            target_timeout=cfg_set.get("target_timeout", 12),
                            startup=cfg_set.get("startup_delay", 0.8),
                            verify_ssl=cfg_set.get("verify_ssl", False),
                            exit_urls=cfg_set.get("_exit_urls"),
                            own_ip=cfg_set.get("_own_ip"),
                            verify_exit=cfg_set.get("verify_exit_ip", True),
                            page_urls=cfg_set.get("_page_urls"),
                            shell_target_ok=cfg_set.get("shell_target_ok", True),
                            retry_once=retry_failed_once,
                            load_proof=cfg_set.get("_load_proof", False),
                            load_deadline=cfg_set.get("_load_deadline", 20.0),
                            load_min_bytes=cfg_set.get("_load_min_bytes", 100000),
                            load_probe_url=cfg_set.get(
                                "_load_probe_url",
                                "https://www.google.com/"),
                            page_require_body=cfg_set.get(
                                "_page_require_body", False),
                            line_params=cfg_set.get("_line_params"),
                            hy2_up_mbps=cfg_set.get("hy2_up_mbps"),
                            hy2_down_mbps=cfg_set.get("hy2_down_mbps"),
                            carrier_cfg=cfg_set.get("_carrier_cfg"),
                        )
                    except asyncio.CancelledError:
                        raise
                    except Exception as e:  # noqa: BLE001
                        r = {"alive": False, "error": f"test error: {e}"}
                    await _record_one(c, r)
                    batch_pairs = [(c, r)]
                else:
                    try:
                        batch_pairs = await runner.test_configs_batch(
                            chunk,
                            echo_url=cfg_set["echo_url"],
                            target_url=cfg_set.get("target_url", ""),
                            timeout=cfg_set.get("timeout", 8),
                            target_timeout=cfg_set.get("target_timeout", 12),
                            startup=cfg_set.get("startup_delay", 0.8),
                            verify_ssl=cfg_set.get("verify_ssl", False),
                            on_one_done=_record_one,
                            stop_check=_should_stop,
                            exit_urls=cfg_set.get("_exit_urls"),
                            own_ip=cfg_set.get("_own_ip"),
                            verify_exit=cfg_set.get("verify_exit_ip", True),
                            page_urls=cfg_set.get("_page_urls"),
                            shell_target_ok=cfg_set.get("shell_target_ok", True),
                            retry_once=retry_failed_once,
                            load_proof=cfg_set.get("_load_proof", False),
                            load_deadline=cfg_set.get("_load_deadline", 20.0),
                            load_min_bytes=cfg_set.get("_load_min_bytes", 100000),
                            load_probe_url=cfg_set.get(
                                "_load_probe_url",
                                "https://www.google.com/"),
                            page_require_body=cfg_set.get(
                                "_page_require_body", False),
                            line_params=cfg_set.get("_line_params"),
                            hy2_up_mbps=cfg_set.get("hy2_up_mbps"),
                            hy2_down_mbps=cfg_set.get("hy2_down_mbps"),
                            carrier_cfg=cfg_set.get("_carrier_cfg"),
                        )
                    except asyncio.CancelledError:
                        raise
                    except Exception as e:  # noqa: BLE001
                        log.debug("batch test error: %s", e)
                        batch_pairs = []

                if breaker_streak and batch_pairs:
                    if any(r.get("alive") for _, r in batch_pairs):
                        fails_streak = 0
                    else:
                        fails_streak += len(batch_pairs)
                        if fails_streak >= breaker_streak:
                            pause = min(30.0, 2.0 * (fails_streak / breaker_streak))
                            if (fails_streak >= breaker_streak
                                    and (fails_streak - len(batch_pairs)) < breaker_streak):
                                log.warning(
                                    "test breaker: %d consecutive failures — "
                                    "backing off %.1fs (line likely rate-limited)",
                                    fails_streak, pause)
                            await asyncio.sleep(pause)

    workers = [asyncio.create_task(worker()) for _ in range(worker_n)]
    try:
        await asyncio.gather(*workers, return_exceptions=True)
    except asyncio.CancelledError:
        if stop_event is not None:
            stop_event.set()
        for w in workers:
            if not w.done():
                w.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        raise
    if on_progress and done != _LAST_PROGRESS[0]:
        # only if the last worker did not already announce this exact count
        _LAST_PROGRESS[0] = done
        on_progress(done, len(cfgs), alive_n, tok_n, batch_fast, cumulative)
    return results, cumulative
def _condition_filter(cfgs, cfg) -> list:
    """Apply the '#-flag' harsh-phase filters, each logged with its keep rate:
      cdn_only   — only Cloudflare-fronted IPs
      safe_ports — only ports the filter is known to leave alone (443/8443/80/2083)
      open_sni   — only nodes whose SNI is in today's open corridor set
    All three default OFF; general behaviour stays broad."""
    out = cfgs
    if cfg.get("cdn_only"):
        out = [c for c in out if is_cloudflare(c.get("server", ""))]
        log.info("filter[cdn]: kept %d/%d (Cloudflare-fronted)", len(out), len(cfgs))
    if cfg.get("safe_ports"):
        n0 = len(out)
        out = [c for c in out if port_is_safe(c)]
        log.info("filter[safe-ports]: kept %d/%d (443/8443/80/2083)", len(out), n0)
    if cfg.get("open_sni"):
        n0 = len(out)
        allow = load_open_sni(resolve_data_dir(cfg))
        out = [c for c in out if sni_is_open(c, allow)]
        log.info("filter[open-sni]: kept %d/%d (SNI in today's open set)",
                 len(out), n0)
    return out
