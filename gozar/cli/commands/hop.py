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
                         cfg_for_test, find_carrier_keyed_sync,
                         load_or_reset_state)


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
def cmd_hop_find(cfg) -> int:
    """`gozar hop find`: validate a fresh carrier and pin it as THE hop
    default (meta-tun2.json). First good carrier wins unless --carrier-find
    N asks for fastest-of-N. Existing tun2 verdicts keep their via_carrier
    stamps; refresh them with `gozar hop discover` / `hop check`."""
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
    try:
        # 2.9.7: interactive hunt — Ctrl+T takes the best-so-far carrier
        _ccfg, meta = find_carrier_keyed_sync(
            tc, pool, carrier_file=cfg.get("_carrier_file"),
            max_ms=max_ms, pin=None, repick=True, find_n=find_n)
    except carrier_mod.CarrierError as e:
        log.error("%s", e)
        return 2
    _tun2_warn_change(old_pin, meta)
    if tsp.exists():
        carrier_mod.write_tun2_outputs(data, tstate, meta, max_ms, cfg)
    else:
        store.write_private_text(data / "meta-tun2.json", json.dumps(
            {"ts": int(time.time()), "mode": "tun2", "carrier": meta,
             "carrier_max_ms": max_ms, "tun2": 0, "tun2bak": 0},
            ensure_ascii=False, indent=1))
    log.info("hop default carrier pinned: %s:%s (%sms, %sKB/s, source=%s) "
             "— saved in meta-tun2.json",
             meta.get("server"), meta.get("server_port"),
             meta.get("latency_ms"), round(meta.get("load_kbps") or 0),
             meta.get("source"))
    if tstate:
        log.info("Existing tun2 verdicts were earned through the previous "
                 "carrier (per-record via_carrier stamps). Refresh with "
                 "`gozar hop discover` or `gozar hop check`.")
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
    if pin and (best or bak):
        pool = dict(store.load(sp))
        pool.update(tstate)
        tc = cfg_for_test(cfg)
        tc["_data_dir"] = str(data)
        try:
            carrier_cfgd, _cm = asyncio.run(carrier_mod.find_carrier(
                tc, pool, max_ms=max_ms, pin=pin, hunt=False, find_n=1))
        except carrier_mod.CarrierError:
            carrier_cfgd = None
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
        cmd_discover_carrier(small)
        tstate, meta_doc, best, bak = _load()
        pin = (meta_doc or {}).get("carrier")
        craw = (pin or {}).get("raw")
        carrier_cfgd = gparser.parse(craw) if craw else None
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
    _passed: list = []
    for rec in (best + bak)[:5]:
        parsed = gparser.parse(rec.get("raw", ""))
        if not parsed:
            continue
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
            continue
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
            continue
        if res.get("load_ok") is False:
            log.warning("REFUSED %s:%s — handshake ok but load proof failed "
                        "(%s, %sB); trying the next tun2 node",
                        rec.get("server"), rec.get("server_port"),
                        res.get("load_reason") or "load",
                        res.get("load_bytes") or 0)
            continue
        if _strict:
            _kbps = res.get("load_kbps") or (
                (res.get("load_bytes") or 0) / 1024.0
                / max((res.get("load_ms") or 0) / 1000.0, 0.01))
            if _kbps < 150:
                log.warning("REFUSED %s:%s — strict throughput floor "
                            "(%.0fKB/s < 150KB/s); trying the next",
                            rec.get("server"), rec.get("server_port"), _kbps)
                continue
        if not _strict:
            log.info("Hop-connecting THROUGH pinned carrier %s:%s to "
                     "%s:%s (%s)...",
                     (pin or {}).get("server"),
                     (pin or {}).get("server_port"),
                     rec.get("server"), rec.get("server_port"),
                     rec.get("type"))
            return asyncio.run(connect_mod.run_connect(
                data, mode=mode, port=port, pin_index=0, source="best",
                recs=[rec], quic_block=bool(cfg.get("quic_block", False)),
                carrier_cfg=carrier_cfgd))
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
        return asyncio.run(connect_mod.run_connect(
            data, mode=mode, port=port, pin_index=0, source="best",
            recs=[rec], quic_block=bool(cfg.get("quic_block", False)),
            carrier_cfg=carrier_cfgd))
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
