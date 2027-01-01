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
    rc = asyncio.run(connect.run_connect(
        data, mode=mode, port=port, pin_index=pin, source=source,
        allow_no_target=allow_no_target,
        quic_block=bool(cfg.get("quic_block", False))))
    if rc == 3:
        log.info("the connected node was deleted from the pool (Ctrl+D) — "
                 "reconnecting picks the next best; `gozar swap` switches "
                 "and deletes without restarting")
    return rc
