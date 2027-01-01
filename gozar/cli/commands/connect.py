"""cli.commands — connect command (2.9.3 split of cli.py)."""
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
                         cfg_for_test, load_or_reset_state)


def cmd_connect(cfg, mode, port, pin, source, pretest=True,
                allow_no_target=False):
    _require_engine()
    # short fuse: if the node list is untested in this session, run a quick
    # probe against the candidates so a dead node never reaches urltest
    if pretest:
        data, sp = _paths(cfg)
        state = store.load(sp)
        st = store.all_alive(state, require_target=False, allow_recent_fails=0)
        if not st:
            log.warning("no node survived the pre-test (0 consecutive fails) "
                        "— run `gozar discover` or `gozar check` first")
            return None
        best_recs, bak_recs = _write_outputs(cfg, state,
                                             {"ts": int(time.time()),
                                              "mode": "connect-pretest"})
        used = {store.ident(r) for r in best_recs} | {store.ident(r) for r in bak_recs}
        gen_recs = live.live_recs(state, 0, exclude=used)
        log.info("pre-test: %d usable node(s) (%d best, %d bak, %d gen) — connecting",
                 len(best_recs) + len(bak_recs) + len(gen_recs),
                 len(best_recs), len(bak_recs), len(gen_recs))
    data, _ = _paths(cfg)
    # 2.9.17: Ctrl+F background find into the main pool (pauses while the
    # user's own traffic flows); the session also meters its traffic.
    _bgfind = {"cfg": cfg_for_test(cfg), "kind": "main"}
    rc = asyncio.run(connect.run_connect(
        data, mode=mode, port=port, pin_index=pin, source=source,
        allow_no_target=allow_no_target,
        quic_block=bool(cfg.get("quic_block", False)), bgfind=_bgfind))
    # 2.9.15: session keys on the default path too. Ctrl+N/Ctrl+P walk the
    # candidate list; Ctrl+D deletes the node (already gone from the fresh
    # list, so the same index now points at the next one) and advances.
    # Ctrl+C (rc 0) is the disconnect. Only single-node sessions produce
    # these codes — the urltest group has no key reader and never enters.
    _idx = pin
    _guard = 0
    while rc in (3, 10, 11) and _guard < 200:
        _guard += 1
        _st = store.load(data / "state.json")
        _br = store.best(_st, 200, require_target=True)
        _bids = {store.ident(r) for r in _br}
        _kr = store.backup(_st, 200, require_target=True, exclude=_bids)
        _gr = store.general(_st, 200, exclude=_bids
                            | {store.ident(r) for r in _kr})
        if source == "bak":
            _cands = _kr or _gr
        elif source == "gen":
            _cands = _gr
        elif source == "all":
            _cands = list(_br) + list(_kr) + list(_gr)
        else:
            _cands = _br or _kr or (_gr if allow_no_target else [])
        if _idx is None:
            _idx = 0
        if rc == 10:
            _idx += 1
        elif rc == 11:
            _idx -= 1
        if _idx < 0:
            log.info("connect: no previous node — staying on the first one")
            _idx = 0
        if not _cands or _idx >= len(_cands):
            log.info("connect: no next node in the pool — session ended. "
                     "Ctrl+C disconnects; run `gozar discover` / `check` "
                     "for more nodes, or `gozar swap` to switch live.")
            rc = 0
            break
        _nx = _cands[_idx]
        log.info("connect: %s \u2192 %s:%s (%s)...",
                 "previous node" if rc == 11 else "next node",
                 _nx.get("server"), _nx.get("server_port"), _nx.get("type"))
        rc = asyncio.run(connect.run_connect(
            data, mode=mode, port=port, pin_index=_idx, source=source,
            allow_no_target=allow_no_target,
            quic_block=bool(cfg.get("quic_block", False)), bgfind=_bgfind))
    if rc in (3, 10, 11):
        log.info("connect: session ended")
        rc = 0
    return rc
