"""Connect mode: launch sing-box using best nodes."""
from __future__ import annotations
import asyncio
import json
import logging
import os
import signal
import sys
import threading
import time
import urllib.request
from pathlib import Path

from .. import output as out
from .. import parser as parser
from .. import runner as runner
from .. import display as _display
from .. import store as store

log = logging.getLogger("core.connect")


async def _prepare_nodes(recs, data_dir):
    """Nodes are used exactly as measured. The DPI frag-relay layer is gone
    (v1.9.0): it rewrote a node's server to 127.0.0.1 so sing-box dialled a
    local relay first, which narrowed real throughput and produced nodes that
    passed tests but struggled in a browser. A node that cannot carry traffic
    on its own is now simply not kept."""
    return list(recs), []


def _human_bytes(n) -> str:
    """Compact byte counts for the session traffic line (2.9.17)."""
    try:
        _n = float(n or 0)
    except (TypeError, ValueError):
        _n = 0.0
    if _n < 1024:
        return f"{int(_n)} B"
    for _unit in ("KB", "MB", "GB", "TB"):
        _n /= 1024.0
        if _n < 1024:
            return f"{_n:.1f} {_unit}"
    return f"{_n:.1f} PB"


def _parse_find_goals(text) -> tuple[int, int]:
    """Ctrl+F prompt answer -> (fast_goal, target-ok_goal): defaults 9/13,
    one number sets fast (target-ok follows at >= fast), junk falls back
    per slot, everything clamped to sane bounds (2.9.17)."""
    _fast, _conn = 9, 13
    _toks = []
    for _t in str(text or "").replace(",", " ").split():
        try:
            _toks.append(int(_t))
        except ValueError:
            _toks.append(None)
    if _toks and _toks[0] is not None and _toks[0] > 0:
        _fast = max(1, min(50, _toks[0]))
    if len(_toks) > 1 and _toks[1] is not None and _toks[1] > 0:
        _conn = max(1, min(200, _toks[1]))
    return _fast, max(_conn, _fast)


def _clash_totals(port) -> tuple[int, int] | None:
    """(downloadTotal, uploadTotal) from sing-box's local Clash API, or
    None when unreachable. Cumulative since sing-box started \u2014 the
    session meter (2.9.17) and the activity signal for background finds.
    Cost: one localhost GET (a few hundred bytes), polled every few
    seconds \u2014 effectively free, no extra processes."""
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/connections", timeout=2) as _r:
            _d = json.loads(_r.read().decode("utf-8", "ignore") or "{}")
        return (int(_d.get("downloadTotal") or 0),
                int(_d.get("uploadTotal") or 0))
    except Exception:  # noqa: BLE001
        return None


def _free_port(port: int, tries: int = 50) -> int:
    """Step past busy ports from `port` (2.8.0) \u2014 canonical body in
    runner.free_port_at since 2.9.2; this name stays for callers/tests."""
    return runner.free_port_at(port, tries)


async def run_connect(data_dir: Path, mode: str = "proxy", port: int = 2080,
                      pin_index: int | None = None, source: str = "best",
                      recs=None, allow_no_target: bool = False,
                      quic_block: bool = False, carrier_cfg=None,
                      nav_keys: bool = True, bgfind=None):
    if mode != "tun":
        _want = _free_port(port)
        if _want != port:
            log.warning("port %s is busy — using %s instead (pass --port %s "
                        "to choose another start)", port, _want, _want)
            port = _want
    if recs is None:
        state_path = data_dir / "state.json"
        state = store.load(state_path)
        best_r = store.best(state, 200, require_target=True)
        best_ids = {store.ident(r) for r in best_r}
        bak_r = store.backup(state, 200, require_target=True, exclude=best_ids)
        gen_r = store.general(state, 200, exclude=best_ids | {store.ident(r) for r in bak_r})
        if source == "bak":
            recs = bak_r or gen_r
        elif source == "gen":
            recs = gen_r
        elif source == "all":
            recs = list(best_r) + list(bak_r) + list(gen_r)
        else:
            recs = best_r or bak_r
            if not recs and gen_r:
                # A silent fallback here was a bug report of its own: the user
                # ended up connected to a node that had NOT passed the targets
                # and saw "connected but no site opens". Ask, don't assume.
                if allow_no_target:
                    log.warning("No target-OK nodes available — falling back to "
                                "'gen' (%d alive nodes that did NOT pass the targets; "
                                "good for general use only).", len(gen_r))
                    recs = gen_r
                else:
                    log.error("No target-OK nodes available (%d 'gen' nodes exist but "
                              "they did not pass your targets).",
                              len(gen_r))
                    log.info("Options: run `gozar check` / `gozar discover`, "
                             "or connect to the gen pool explicitly with "
                             "`gozar connect --from gen` (or pass --allow-no-target).")
                    return 4
    if not recs:
        log.error("No working nodes available. Run discover first.")
        return 2

    if pin_index is not None:
        if pin_index < 0 or pin_index >= len(recs):
            log.error("Index %d out of range (0 to %d)", pin_index, len(recs) - 1)
            return 2
        recs = [recs[pin_index]]

    recs, relays = await _prepare_nodes(recs, data_dir)

    try:
        if pin_index is not None or len(recs) == 1:
            chosen = recs[0]
            cfg = parser.parse(chosen["raw"])
            if not cfg:
                log.error("Invalid config")
                return 2
            if runner.uses_endpoint(cfg):
                _pin_out = runner.build_endpoint(cfg, "proxy")
                _pin_eps = [_pin_out]
                _pin_outs = []
            else:
                _pin_out = runner.build_outbound(cfg, "proxy")
                _pin_eps = []
                _pin_outs = [_pin_out]
            if carrier_cfg is not None:
                _pin_out["detour"] = "carrier"
                _pin_outs.append(runner.build_outbound(carrier_cfg, "carrier"))
            sb_cfg = {
                "log": {"level": "warn", "timestamp": True},
                "inbounds": _inbounds(mode, port),
                **({"endpoints": _pin_eps} if _pin_eps else {}),
                "outbounds": _pin_outs + [{"type": "direct", "tag": "direct"}],
                "route": {"final": "proxy", "auto_detect_interface": True},
            }
            if quic_block and mode == "tun":
                sb_cfg["route"]["rules"] = [{"inbound": ["tun-in"],
                                              "protocol": "udp", "port": 443,
                                              "outbound": "block"}]
            label = f"{cfg['type']} {chosen['server']}:{chosen['server_port']} " \
                    f"({chosen.get('latency')}ms) — {(chosen.get('tag') or '')[:40]}"
        else:
            sb_cfg = out.build_singbox_config(recs, mixed_port=port if mode != "tun" else None,
                                              tun=(mode == "tun"), quic_block=quic_block,
                                              carrier_cfg=carrier_cfg)
            label = f"Auto group with {len(recs)} nodes (urltest)"

        if sb_cfg is None:
            log.error("Failed to build sing-box config")
            return 2

        # 2.9.17: local Clash API for the session traffic meter + the
        # Ctrl+F activity watcher. Absent/failing port = meter silently off.
        try:
            _clash_port = runner.free_port_at(19090, 20) or None
        except Exception:  # noqa: BLE001
            _clash_port = None
        if _clash_port:
            sb_cfg.setdefault("experimental", {})["clash_api"] = {
                "external_controller": f"127.0.0.1:{_clash_port}"}

        cfg_path = data_dir / "connect.json"
        cfg_path.write_text(json.dumps(sb_cfg, ensure_ascii=False, indent=1), encoding="utf-8")

        if mode == "tun" and os.geteuid() != 0:
            log.warning("TUN mode requires root: sudo -E gozar connect --mode tun")

        # 2.9.7/2.9.15: single-node sessions get live keys — Ctrl+N/P ask
        # for navigation (rc 10/11; the CALLER owns the list: hop session
        # loop, cmd_connect pin walk, swap), Ctrl+D deletes this node from
        # the pool (rc 3). The reader starts BEFORE the banner so its hints
        # render inside it (2.9.15: they used to print detached, after the
        # closing rule, in a one-off format).
        stop = asyncio.Event()
        _deleted: list = []
        _nav: list = []
        _reader = None
        _reader_started = False
        _poll_task = None
        _chosen_rec = locals().get("chosen")
        # 2.9.17: session traffic meter (Clash API totals, polled lightly \u2014
        # localhost GETs only) + Ctrl+F background find. The find yields to
        # the user's own traffic: the watcher sets _find_state["pause"]
        # while bytes are flowing and discover's workers wait before
        # pulling new test chunks (_wait_hold in hunt/pipeline).
        _traffic = {"dl": 0, "ul": 0, "seen": False}
        _find_state: dict = {"task": None, "pause": asyncio.Event()}

        async def _poll_traffic():
            while not stop.is_set():
                if _clash_port:
                    _t = await asyncio.get_running_loop().run_in_executor(
                        None, _clash_totals, _clash_port)
                    if _t is not None:
                        _traffic["dl"], _traffic["ul"] = _t
                        _traffic["seen"] = True
                await asyncio.sleep(3)

        async def _watch_activity():
            _pause = _find_state["pause"]
            _ema = 0.0
            _prev = None
            _idle = 0
            while True:
                _t = await asyncio.get_running_loop().run_in_executor(
                    None, _clash_totals, _clash_port)
                if _t is not None:
                    _tot = _t[0] + _t[1]
                    _now = time.monotonic()
                    if _prev is not None:
                        _dt = max(_now - _prev[1], 0.1)
                        _rate = max(0.0, (_tot - _prev[0]) / _dt)
                        _ema = _rate if _ema == 0 else 0.6 * _ema + 0.4 * _rate
                        if _ema > 25000:
                            if not _pause.is_set():
                                _pause.set()
                                print("  background find paused \u2014 your "
                                      "traffic is flowing", flush=True)
                            _idle = 0
                        elif _ema < 8000:
                            _idle += 1
                            if _pause.is_set() and _idle >= 2:
                                _pause.clear()
                                print("  background find resumed", flush=True)
                        else:
                            _idle = 0
                    _prev = (_tot, _now)
                await asyncio.sleep(2)

        async def _bgfind_run(_fg, _cg):
            from .. import discover as _ct
            _kind = (bgfind or {}).get("kind", "main")
            _tc = dict((bgfind or {}).get("cfg") or {})
            _tc["test_concurrency"] = 3      # polite \u2014 the line is busy living
            _tc["fast_n"] = _fg
            _tc["connected_n"] = _cg
            _tc["best_n"] = _fg
            _tc["bak_n"] = max(0, _cg - _fg)
            _tc["_data_dir"] = str(data_dir)
            _ct.data_dir_hint[0] = str(data_dir)
            _found = {"proved": 0}

            def _on_live(c, r):
                try:
                    if (r.get("alive") and r.get("target_ok")
                            and r.get("load_ok") is not False
                            and r.get("page_ok") is not False):
                        _found["proved"] += 1
                        print(f"  [+find] {c.get('server')}:"
                              f"{c.get('server_port')} ({c.get('type')}) "
                              f"{r.get('latency')}ms \u2014 proved "
                              f"{_found['proved']} (goals fast {_fg} \u00b7 "
                              f"target-ok {_cg})", flush=True)
                except Exception:  # noqa: BLE001
                    pass

            _watch = None
            _server = None
            try:
                if _clash_port:
                    _watch = asyncio.ensure_future(_watch_activity())
                print(f"  Ctrl+F \u2014 background find started (fast {_fg} "
                      f"\u00b7 target-ok {_cg}, concurrency 3"
                      + ("; pauses while your own traffic flows"
                         if _clash_port else "")
                      + ") \u2014 Ctrl+F again stops it", flush=True)
                if _kind == "tun2":
                    from .. import carrier as _carrier_mod
                    _ccfg = (bgfind or {}).get("carrier_cfg")
                    _meta = (bgfind or {}).get("meta") or {}
                    _server = _carrier_mod.CarrierServer(_ccfg)
                    await _server.start()
                    _tc["_via_carrier"] = True
                    _tc["_carrier_cfg"] = _ccfg
                    _tc["_carrier_meta"] = _meta
                    _tc["_carrier_server"] = _server
                    _tc["_carrier_ident"] = (_meta.get("ident")
                                             or store.ident(_ccfg))
                    try:
                        _tc["_carrier_bump_sec"] = (
                            _carrier_mod.deadline_bump_sec(_meta))
                    except Exception:  # noqa: BLE001
                        _tc["_carrier_bump_sec"] = 0
                    _ct._fetch_proxy[0] = _server.proxy_url
                    _work = Path(data_dir) / "tun2-work"
                    _work.mkdir(parents=True, exist_ok=True)
                    _tsp = _work / "state-tun2.json"
                    _tstate = store.load(_tsp) if _tsp.exists() else {}
                    try:
                        _summary = await _ct.discover(
                            _tc, _tstate, _tsp, on_live=_on_live,
                            pause_event=_find_state["pause"],
                            manage_signals=False)
                    finally:
                        _ct._fetch_proxy[0] = None
                        await _server.stop()
                        _server = None
                else:
                    _sp = Path(data_dir) / "state.json"
                    _state = store.load(_sp)
                    _summary = await _ct.discover(
                        _tc, _state, _sp, on_live=_on_live,
                        pause_event=_find_state["pause"],
                        manage_signals=False)
                if (_summary or {}).get("interrupted"):
                    print(f"  Ctrl+F \u2014 background find stopped "
                          f"({_found['proved']} proved seen so far)",
                          flush=True)
                else:
                    print(f"  Ctrl+F \u2014 background find done: "
                          f"{_found['proved']} proved node(s) seen (goals fast "
                          f"{_fg} \u00b7 target-ok {_cg}) \u2014 pool updated",
                          flush=True)
            except asyncio.CancelledError:
                print("  Ctrl+F \u2014 background find stopped", flush=True)
                raise
            except Exception as _e:  # noqa: BLE001
                print(f"  Ctrl+F \u2014 background find failed: {_e}",
                      flush=True)
            finally:
                if _watch is not None:
                    _watch.cancel()
                if _server is not None:
                    try:
                        await _server.stop()
                    except Exception:  # noqa: BLE001
                        pass

        async def _toggle_find():
            _task = _find_state["task"]
            if _task is not None and not _task.done():
                _task.cancel()
                print("  Ctrl+F \u2014 stopping background find\u2026",
                      flush=True)
                return
            if _reader is not None:
                _reader.stop()
            # Prompt from a DAEMON thread: input() there can never wedge
            # session exit (the default executor is joined at loop
            # shutdown \u2014 a blocked prompt thread hung Ctrl+C in the
            # first PTY smoke). Ctrl+C while prompting ends the session
            # via _signal; the orphaned daemon thread dies with the
            # process / on stdin EOF.
            _loop = asyncio.get_running_loop()
            _line_q: asyncio.Queue = asyncio.Queue()

            def _prompt_thread():
                try:
                    _line = input(
                        "  background find \u2014 fast [9] \u00b7 target-ok "
                        "[13] (Enter = defaults): ")
                except Exception:  # noqa: BLE001 (EOF on closed stdin)
                    _line = None
                try:
                    _loop.call_soon_threadsafe(_line_q.put_nowait, _line)
                except RuntimeError:
                    pass        # loop already closed \u2014 session over

            try:
                threading.Thread(target=_prompt_thread, daemon=True).start()
                _ans = await _line_q.get()
            finally:
                if _reader is not None:
                    _reader.start()
            if _ans is None:
                return
            _fg, _cg = _parse_find_goals(_ans or "")
            _find_state["pause"].clear()
            _find_state["task"] = asyncio.ensure_future(
                _bgfind_run(_fg, _cg))

        if _chosen_rec is not None or bgfind:
            from ..ui.keys import KeyReader as _KeyReader

            async def _do_delete():
                if _chosen_rec is None:
                    return
                from .swap import delete_from_pool as _del
                _cfgd = parser.parse(_chosen_rec.get("raw", ""))
                _ident = store.ident(_cfgd) if _cfgd else store.ident(_chosen_rec)
                await asyncio.get_running_loop().run_in_executor(
                    None, _del, data_dir, _ident, _chosen_rec.get("raw"))
                _deleted.append(_ident)
                print(f"  deleted {_chosen_rec.get('server')}:"
                      f"{_chosen_rec.get('server_port')} from the pool",
                      flush=True)
                stop.set()

            def _connect_key(k):
                if k == "ctrl+d" and _chosen_rec is not None:
                    asyncio.ensure_future(_do_delete())
                elif k == "ctrl+n" and nav_keys and _chosen_rec is not None:
                    print("  Ctrl+N \u2014 next node", flush=True)
                    _nav.append("next")
                    stop.set()
                elif k == "ctrl+p" and nav_keys and _chosen_rec is not None:
                    print("  Ctrl+P \u2014 previous node", flush=True)
                    _nav.append("prev")
                    stop.set()
                elif k == "ctrl+f" and bgfind:
                    asyncio.ensure_future(_toggle_find())

            _reader = _KeyReader(asyncio.get_running_loop(), _connect_key)
            _reader_started = bool(_reader.start())

        _keys = []
        if _reader_started:
            if _chosen_rec is not None:
                if nav_keys:
                    _keys += [("Ctrl+N", "next"), ("Ctrl+P", "previous")]
                _keys.append(("Ctrl+D", "delete this node"))
            if bgfind:
                _keys.append(("Ctrl+F", "background find"))
        _keys.append(("Ctrl+C", "stop"))
        print("=" * 64)
        print(f"  Connecting: {label}")
        if mode == "proxy":
            print(f"  Local proxy: socks5://127.0.0.1:{port}  /  http://127.0.0.1:{port}")
        else:
            print("  TUN mode: all system traffic is routed through the tunnel")
        print(f"  Config: {cfg_path}")
        print(_display.key_hints(_keys))
        print("=" * 64)

        proc = await runner.launch_singbox(cfg_path, merge_stderr=True)

        if _clash_port:
            _poll_task = asyncio.ensure_future(_poll_traffic())

        _sigint_seen = []

        def _signal(*_):
            # First Ctrl+C: shut sing-box down politely.
            # Second Ctrl+C: stop negotiating with a stuck child process and go.
            # Without this, a sing-box that ignores SIGTERM (TUN, or a wedged
            # socket) kept the terminal captive with no way out but -9.
            if _sigint_seen:
                for rel in relays:
                    try:
                        rel.close()
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    if proc.returncode is None:
                        proc.kill()
                except Exception:  # noqa: BLE001
                    pass
                os._exit(130)
            _sigint_seen.append(1)
            stop.set()
        if sys.platform != "win32":
            loop = asyncio.get_running_loop()
            for sig in (signal.SIGINT, signal.SIGTERM):
                loop.add_signal_handler(sig, _signal)

        async def pump():
            assert proc.stdout is not None
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                sys.stdout.write("[sing-box] " + line.decode("utf-8", "ignore"))

        pump_task = asyncio.create_task(pump())
        wait_task = asyncio.create_task(proc.wait())
        stop_task = asyncio.create_task(stop.wait())

        done, pending = await asyncio.wait(
            {wait_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)
        if stop_task in done and proc.returncode is None:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                # sing-box ignores SIGTERM while a TUN device is up, and then
                # `await proc.wait()` never returns: Ctrl+C looked like a hang.
                proc.kill()
        for t in pending:
            t.cancel()
        # The stdout pump is cancelled with everything else; awaiting it without
        # a bound is how the CLI sat at a dead prompt after Ctrl+C. Bound it and
        # never let a cleanup failure mask the exit.
        try:
            await asyncio.wait_for(pump_task, timeout=2)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            pump_task.cancel()
        if _reader is not None:
            _reader.stop()
        _ftask = _find_state.get("task")
        if _ftask is not None and not _ftask.done():
            _ftask.cancel()
        if _poll_task is not None:
            _poll_task.cancel()
        if _traffic.get("seen"):
            print(f"  traffic this session: \u2193 {_human_bytes(_traffic['dl'])}"
                  f" \u00b7 \u2191 {_human_bytes(_traffic['ul'])}", flush=True)
        if _deleted:
            return 3
        if _nav:
            return 10 if _nav[0] == "next" else 11
        return 0
    finally:
        for rel in relays:
            try:
                rel.close()
            except Exception:  # noqa: BLE001
                pass


def _inbounds(mode, port):
    if mode == "tun":
        return [{
            "type": "tun", "tag": "tun-in",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "mtu": 9000, "auto_route": True, "strict_route": True,
            "stack": "system",
        }]
    return [{
        "type": "mixed", "tag": "mixed-in",
        "listen": "127.0.0.1", "listen_port": port,
    }]
