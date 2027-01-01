"""doctor — `gozar doctor`: is this install able to do anything?

The command itself is small on purpose. The checks live in doctor_checks.py,
the wording lives in ui.py, and this file is only the running order:

    1. the static checks        (python, packages, engine, limits, data, root)
    2. the live checks          (sources, baseline ping, one end-to-end sample,
                                 own public IP, targets without a proxy)
    3. the report               (last run: where the candidates went)
    4. the verdict              (ui.Ledger -> exit code)

`engine` is a gate. If it is missing, steps 2's tunnel work is meaningless, so
it is skipped with one line instead of a traceback or a misleading "0 alive".
"""
from __future__ import annotations

from ..config import resolve_data_dir

import asyncio
import json
import sys
from pathlib import Path

from .. import ui as U
from ..ui import FAIL, OK, WARN
from ..doctor_checks import last_run_report, registry, report, explain_failure

# kept as a module-level name so `gozar doctor` output and the live checks below
# stay readable; the actual implementations are near the bottom of the file


async def _check_sources(timeout=8):
    """How many source URLs answer, per tier. Names the ones being cut."""
    import aiohttp
    from ..sources import TIERS
    headers = {"User-Agent": "Mozilla/5.0"}
    to = aiohttp.ClientTimeout(total=timeout)
    results = {}
    async with aiohttp.ClientSession(headers=headers, timeout=to) as s:
        for tier, urls in TIERS.items():
            async def head(u):
                try:
                    async with s.get(u) as r:
                        return (r.status == 200, u)
                except Exception:                        # noqa: BLE001
                    return (False, u)
            checks = await asyncio.gather(*(head(u) for u in urls))
            good_n = sum(1 for good, _ in checks if good)
            down = [u for good, u in checks if not good]
            results[tier] = (good_n, len(urls), down)
    return results


async def _sample_test(cfg: dict | None = None):
    """Try a handful of configs from trusted sources until one connects.

    Two rules this function learned the hard way:

    * it must call the runner the way the runner is defined. It used to pass a
      bare `test_config(cfg)` and every doctor run on a clean install printed
      `TypeError: test_config() missing 2 required positional arguments:
      'echo_url' and 'target_url'` — a self-diagnostic tool reporting its own
      bug as a network warning (reported 2026-12-01);
    * it must pass the SAME settings `discover` passes, especially the target,
      the exit-IP proof and the user agent. Otherwise doctor says "a sample
      failed" while `discover` on the same line finds ten nodes.
    """
    import aiohttp
    from .. import runner as runner  # noqa: PLC0415 — imported where used
    from ..parser import parse as parse_link
    from ..sources import TRUSTED_SOURCES
    cfg = cfg or {}
    headers = {"User-Agent": runner.DEFAULT_UA}
    to = aiohttp.ClientTimeout(total=15)
    candidates = []
    async with aiohttp.ClientSession(headers=headers, timeout=to) as s:
        for url in TRUSTED_SOURCES[:3]:
            try:
                async with s.get(url) as r:
                    text = await r.text(errors="ignore")
            except Exception:                            # noqa: BLE001
                continue
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parsed = parse_link(line)
                if parsed:
                    candidates.append(parsed)
                if len(candidates) >= 5:
                    break
            if len(candidates) >= 5:
                break
    if not candidates:
        return None, {"error": "no parseable link in the first 3 sources",
                      "tried": 0, "errors": []}

    # the same knobs `discover` uses, taken from the loaded config
    targets = cfg.get("targets") or []
    echo_url = cfg.get("echo_url") or "https://www.gstatic.com/generate_204"
    target_url = targets[:1] if targets else ""
    kwargs = dict(
        echo_url=echo_url,
        target_url=target_url,
        timeout=cfg.get("timeout", 8),
        target_timeout=cfg.get("target_timeout", 12),
        startup=cfg.get("startup_delay", 1.0),
        verify_ssl=bool(cfg.get("verify_ssl", False)),
        verify_exit=bool(cfg.get("verify_exit_ip", True)),
        shell_target_ok=bool(cfg.get("shell_target_ok", True)),
    )
    tried, errors = 0, []
    last = None
    for cand in candidates[:5]:
        tried += 1
        try:
            res = await runner.test_config(cand, **kwargs)
        except Exception as e:                           # noqa: BLE001
            errors.append(f"{type(e).__name__}: {e}")
            continue
        if res.get("alive"):
            return cand, res
        last = res
        errors.append(str(res.get("error") or res.get("last_error") or "not alive"))
    if last is not None:
        last["tried"] = tried
        last["errors"] = errors
        return None, last
    return None, {"error": errors[-1] if errors else "no candidate ran",
                  "tried": tried, "errors": errors}


def _usable_count(cfg: dict) -> int:
    """How many nodes this machine already has PROVED (2.7.3 rule): targets
    passed AND the full-payload proof did not fail."""
    try:
        from .. import store as store
        data = Path(resolve_data_dir(cfg))
        state = store.load(data / "state.json")
        return sum(1 for r in state.values()
                   if r.get("successes", 0) >= 1 and not store.is_dead(r)
                   and store.proved_now(r))
    except Exception:                                    # noqa: BLE001
        return 0


def _engine_present(cfg: dict) -> bool:
    from ..engines import find_binary
    return bool(find_binary("sing-box"))


def run_doctor(cfg: dict, only: str | None = None) -> int:
    """Entry point. `only` limits the run to one registered check, by name."""
    print("\n=== gozar doctor ===")
    ledger = U.Ledger()

    checks = registry()
    if only:
        # a live check is a single named step too, so --only works on both kinds
        live = {"sources": lambda l: _live_sources(cfg, l),
                "baseline": lambda l: _live_baseline(cfg, l),
                "sample": lambda l: _live_sample(cfg, l, _engine_present(cfg)),
                "own_ip": lambda l: _live_own_ip(cfg, l),
                "targets": lambda l: _live_targets(cfg, l)}
        if only in live:
            live[only](ledger)
            return ledger.summary("Check passed.", "issue(s) found.")
        checks = [c for c in checks if c[0] == only]
        if not checks:
            U.say(FAIL, f"no check called {only!r}")
            U.bullet("available: " + ", ".join(
                [n for n, _t, _f in registry()] + list(live)))
            return U.EXIT_CANNOT_RUN

    # 1. the static checks
    statuses: dict[str, str] = {}
    for name, title, _fn in checks:
        if name in ("sources", "sample", "own_ip", "targets"):
            continue
        statuses[name] = report(name, cfg, ledger)
        if statuses[name] == FAIL:
            explain_failure(name)

    engine_ok = statuses.get("engine", OK) != FAIL
    if only:
        return ledger.summary("All checks passed.", "issue(s) found.")

    # 2. the live checks
    live: dict[str, str] = {}
    live["sources"] = _live_sources(cfg, ledger)
    live["baseline"] = _live_baseline(cfg, ledger)
    live["sample"] = _live_sample(cfg, ledger, engine_ok)
    _live_own_ip(cfg, ledger)
    _live_targets(cfg, ledger)

    # 3. the report
    try:
        last_run_report(cfg)
    except Exception as e:                               # noqa: BLE001
        U.say(WARN, f"could not read the last run: {e}")

    # 3b. a first-run sample is advice, not a defect.
    # Five random links from three sources failing proves very little: on
    # 2026-12-01 doctor reported "5 attempts failed — General SOCKS server
    # failure" on a line where `discover` found 6 nodes and `verify` proved
    # 4/4 tunneled. Calling that a problem — and printing "Fix them above" —
    # made a healthy install look broken. It becomes an issue only if the
    # pool ALSO has nothing usable, which is a fact we can check.
    if live.get("sample") == FAIL and engine_ok:
        usable = _usable_count(cfg)
        if usable == 0:
            U.say(WARN, "the sample and the stored pool are both empty — run "
                        "`gozar discover -n 20` to test real candidates, then "
                        "`gozar verify`")
        else:
            U.say(OK, f"sample: the 5 probed links did not come alive, but the "
                      f"pool has {usable} usable node(s) — that is the pool "
                      "that matters (`gozar verify`)")
            ledger.fail = max(0, ledger.fail - 1)

    # 4. the verdict
    rc = ledger.summary(
        "All checks passed. Ready to run `gozar discover`.",
        "issue(s) found. Fix them above and re-run doctor.")
    if rc != U.EXIT_OK and not engine_ok:
        print(f"  {U.bold('Nothing can be tested until the engine exists. One line:')}")
        print("      gozar engine install    (or: pip install sing-box-bin)\n")
    return rc


# ── the live checks ─────────────────────────────────────────────────────────

def _live_sources(cfg, ledger) -> str:
    U.note("Checking source reachability...")
    try:
        results = asyncio.run(_check_sources())
    except Exception as e:                               # noqa: BLE001
        return ledger.check(WARN, f"could not check sources: {e}")
    for tier, (good, total, down) in results.items():
        if good == total:
            ledger.check(OK, f"sources [{tier}]: {good}/{total} reachable")
        elif good >= total // 2:
            ledger.check(WARN, f"sources [{tier}]: {good}/{total} reachable "
                               "(partially filtered, ok)")
        else:
            ledger.check(FAIL, f"sources [{tier}]: only {good}/{total} reachable")
        # the same list can be reachable via two URLs (raw + jsdelivr mirror) —
        # printing the identical line twice looks like two broken sources.
        seen_down = {}
        for u in down:
            host = u.split("/")[2] if "/" in u else u
            repo = "/".join(u.split("/")[3:5])
            seen_down[f"{host}/{repo}"] = seen_down.get(f"{host}/{repo}", 0) + 1
        for name, n in seen_down.items():
            times = f"  (x{n} URLs)" if n > 1 else ""
            print(f"      {U.dim(f'✗ filtered/down: {name}{times}')}")
    worst = [s for s in (OK, WARN, FAIL) if any(
        (g < t and s == FAIL and g < t // 2) or (g < t and s == WARN and g >= t // 2)
        for g, t, _ in results.values())]
    return worst[0] if worst else OK


def _live_baseline(cfg, ledger) -> str:
    U.note("Measuring baseline ping...")
    try:
        from ..checker import measure_baseline, describe_baseline
        bi = asyncio.run(measure_baseline(
            cfg.get("baseline_hosts", ["1.1.1.1:443", "8.8.8.8:443"])))
    except Exception as e:                               # noqa: BLE001
        return ledger.check(WARN, f"could not measure baseline ping: {e}")
    if bi.get("baseline_ms") is not None:
        return ledger.check(OK, describe_baseline(bi["baseline_ms"], cfg))
    return ledger.check(WARN, "could not measure baseline ping (offline?); "
                              "using lenient threshold")


def _live_sample(cfg, ledger, engine_ok: bool) -> str:
    if not engine_ok:
        # No engine means no tunnel. Running the sample anyway produced a
        # traceback from deep inside aiohttp (2026-11-27) — a missing binary is
        # a first-class answer, not a crash.
        U.note("Skipping the end-to-end test: no engine to drive it.")
        return OK
    U.note("Running one end-to-end test (may take ~15s)...")
    try:
        scfg, res = asyncio.run(_sample_test(cfg))
    except Exception as e:                               # noqa: BLE001
        return ledger.check(WARN, f"sample test crashed: {type(e).__name__}: {e}")
    if scfg and res and res.get("alive"):
        proof = ""
        if res.get("exit_verified"):
            proof = (f" exit={res.get('exit_ip')}"
                     + (f" ({res.get('exit_loc')})" if res.get("exit_loc") else "")
                     + " — tunnel PROVEN")
        elif res.get("leak"):
            proof = " LEAK: exit IP == your own line!"
        else:
            proof = " exit=unverified (no exit-IP proof)"
        return ledger.check(OK, f"sample config works: {scfg['type']} "
                                f"{scfg['server']} latency={res.get('latency')}ms "
                                f"target_ok={res.get('target_ok')}{proof}")
    if res and "error" in res:
        # "the install is broken" vs "the free pool is flaky": if every attempt
        # failed the SAME way it is the line or the engine; if they differ it is
        # just a bad sample.
        tried = res.get("tried") or 0
        errs = res.get("errors") or []
        same = len({e[:40] for e in errs}) == 1 if errs else False
        status = ledger.check(WARN, f"sample test: {tried} random link(s) did not "
                                    f"come alive — {res['error']}")
        # One shared failure mode across 5 random public nodes is the NORM on a
        # filtered line and on a healthy one; it says nothing about this install.
        _hint = ('a random sample proves little either way — '
                 '`gozar discover` tests thousands and `gozar verify` '
                 'proves them')
        print(f"      {U.dim(_hint)}")
        return status
    return ledger.check(WARN, "no working sample found in the first 3 measured "
                              "sources (can still work; run discover to test more)")


def _live_own_ip(cfg, ledger) -> None:
    U.note("Reading your own public IP (tunnel-proof baseline)...")
    try:
        from ..checker import measure_own_ip, EXIT_PROBE_URLS
        own, loc = asyncio.run(measure_own_ip(
            list(cfg.get("exit_probe_urls") or EXIT_PROBE_URLS)))
    except Exception as e:                               # noqa: BLE001
        ledger.check(WARN, f"tunnel-proof baseline failed: {e}")
        return
    if not own:
        ledger.check(WARN, "could not read your own public IP — leak detection "
                           "will be disabled (all exit-IP probes unreachable?)")
        return
    if cfg.get("verify_exit_ip", True):
        ledger.check(OK, f"your line IP = {own}" + (f" ({loc})" if loc else "")
                         + " — nodes exiting from this IP are rejected as leaks")
    else:
        ledger.check(WARN, f"your line IP = {own}, but verify_exit_ip is OFF: a 2xx "
                           "answer no longer proves traffic crossed the node")


def _live_targets(cfg, ledger) -> None:
    """Probe the targets with NO proxy: how filtered does this line look?"""
    targets = cfg.get("targets") or []
    if not targets:
        return
    U.note("Checking targets directly (no proxy)...")
    try:
        import aiohttp
        import time as _t
        from ..runner import DEFAULT_UA
    except Exception as e:                               # noqa: BLE001
        ledger.check(WARN, f"could not probe targets: {e}")
        return

    async def probe_all():
        hdrs = {"User-Agent": DEFAULT_UA,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9"}
        async with aiohttp.ClientSession(headers=hdrs) as s:
            for u in targets:
                t0 = _t.monotonic()
                try:
                    async with s.get(u, timeout=aiohttp.ClientTimeout(total=10),
                                     allow_redirects=True) as r:
                        dt = int((_t.monotonic() - t0) * 1000)
                        if r.status < 400:
                            ledger.check(OK, f"target {u} → HTTP {r.status} in {dt}ms")
                            if r.headers.get("server", "").lower() == "cloudflare":
                                # prove the point users keep tripping on: the SAME
                                # url answers 403 to a bare curl
                                try:
                                    async with s.get(
                                            u, timeout=aiohttp.ClientTimeout(total=10),
                                            headers={"User-Agent": "curl/8.5.0"},
                                            allow_redirects=True) as r2:
                                        if r2.status >= 400:
                                            _note = (f'[note] behind Cloudflare: the same URL answers '
                                                     f'HTTP {r2.status} to a bare '
                                                     f'curl. That is a bot rule on the '
                                                     f'User-Agent, NOT a broken node.')
                                            print(f"      {U.dim(_note)}")
                                except Exception:        # noqa: BLE001
                                    pass
                        else:
                            ledger.check(WARN, f"target {u} → HTTP {r.status} "
                                               "without a proxy (filtered?)")
                except Exception as e:                   # noqa: BLE001
                    ledger.check(WARN, f"target {u} unreachable directly: "
                                       f"{type(e).__name__}")

    asyncio.run(probe_all())
