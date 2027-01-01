"""Connect mode: launch sing-box using best nodes."""
from __future__ import annotations
import asyncio
import json
import logging
import os
import signal
import sys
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


def _free_port(port: int, tries: int = 50) -> int:
    """Step past busy ports from `port` (2.8.0) \u2014 canonical body in
    runner.free_port_at since 2.9.2; this name stays for callers/tests."""
    return runner.free_port_at(port, tries)


async def run_connect(data_dir: Path, mode: str = "proxy", port: int = 2080,
                      pin_index: int | None = None, source: str = "best",
                      recs=None, allow_no_target: bool = False,
                      quic_block: bool = False, carrier_cfg=None,
                      nav_keys: bool = True):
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
        _chosen_rec = locals().get("chosen")
        if _chosen_rec is not None:
            from ..ui.keys import KeyReader as _KeyReader

            async def _do_delete():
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
                if k == "ctrl+d":
                    asyncio.ensure_future(_do_delete())
                elif k == "ctrl+n" and nav_keys:
                    print("  Ctrl+N \u2014 next node", flush=True)
                    _nav.append("next")
                    stop.set()
                elif k == "ctrl+p" and nav_keys:
                    print("  Ctrl+P \u2014 previous node", flush=True)
                    _nav.append("prev")
                    stop.set()

            _reader = _KeyReader(asyncio.get_running_loop(), _connect_key)
            _reader_started = bool(_reader.start())

        _keys = []
        if _reader_started:
            if nav_keys:
                _keys += [("Ctrl+N", "next"), ("Ctrl+P", "previous")]
            _keys.append(("Ctrl+D", "delete this node"))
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
