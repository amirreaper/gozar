"""cli.app — entry point: config loading, dispatch, main() (2.9.3 split of cli.py). gozar.cli:main stays the public door via the package shim."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import textwrap
import time
from pathlib import Path

from .. import connect, live, output, store as store
from .. import discover as ct
from .. import doctor
from ..config import load_config, apply_preset, HARD_MODE, resolve_data_dir
from ..display import _print_run_table

log = logging.getLogger("bot")
from .parser import build_parser, help_text
from .shared import DEFAULT_CONFIG, _paths, _flag, apply_overrides, load_bot_config
from .commands.hunt import (cmd_check, cmd_check_carrier,
                            cmd_discover, cmd_discover_carrier,
                            cmd_loop, cmd_run)
from .commands.hop import cmd_hop
from .commands.connect import cmd_connect
from .commands.pool import (cmd_calibrate, cmd_export,
                            cmd_forget, cmd_list, cmd_profile, cmd_revive, cmd_status)
from .commands.diag import (cmd_completion, cmd_config,
                            cmd_diag, cmd_engine, cmd_sources,
                            cmd_sources_list, cmd_verify)


def _help_text() -> str:
    """Bytes, not str: avoids the cp1252 crash on a Windows console."""
    return build_parser().format_help()
def _show_help_friendly() -> int:
    """Bare `gozar` should rarely be a bare traceback.

    Two real cases from 2026-11-27:
      * pip refuses to install a SECOND top-level command called `cli`
        (the dev launcher was named that), so one path died before main();
      * a fresh user types `gozar` and gets usage text with exit 2, which reads
        like an error. Terse help + 0 here, full help behind -h.
    """
    out = [
        "gozar — find, test and connect through public proxy nodes",
        "",
        "  gozar selfcheck             is this install intact? (run me first)",
        "  gozar engine install        get the sing-box binary (do this once)",
        "  gozar discover -n 20 -t https://example.com/",
        "  gozar verify                prove the stored nodes really tunnel",
        "  gozar connect               local proxy on :2080",
        "",
        "  gozar -h                    every command, every flag",
        "",
    ]
    from .. import APP_NAME, __version__
    out.append(f"  {APP_NAME} {__version__}")
    sys.stdout.write("\n".join(out) + "\n")
    return 0
def _adopt_old_pool(cfg):
    """Migrate a pre-2.1.6 "./data" pool into the new per-user location, once.

    The old default was the current directory, so anyone who ran gozar from a
    checkout has a pool in ./data. Changing the default without this would make
    their nodes disappear. One-time, copy (never move — the old dir may be a
    checkout that is about to be deleted), and never over an existing pool.
    """
    from ..config import resolve_data_dir
    try:
        data = Path(resolve_data_dir(cfg)).expanduser()
        if cfg.get("data_dir") not in (None, "", "auto"):
            return
        if (data / "state.json").exists():
            return
        old = Path.cwd() / "data"
        if not (old / "state.json").exists():
            return
        import shutil as _sh
        data.mkdir(parents=True, exist_ok=True)
        kept = 0
        for f in list(old.glob("*.json")) + list(old.glob("*.txt")):
            _sh.copy2(f, data / f.name)
            kept += 1
        print(f"  Moved your pool from {old}\n"
              f"            to {data}  ({kept} file(s), copied, old copy left alone)\n"
              f"  Pool location is now one place for every directory. "
              f"Override with GOZAR_DATA_DIR or `gozar config --set data_dir=PATH`.")
    except Exception:
        pass  # a migration must never be able to break a run
def main(argv=None):
    # The fancy --help screen contains —/·/●; on a non-UTF-8 console
    # (LANG=C, cp1252, ...) writing it used to crash with
    # UnicodeEncodeError before printing anything (2.8.0). Degrade to
    # backslash-escapes instead of dying: help must never be the error.
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(errors="backslashreplace")
        except Exception:                                # noqa: BLE001
            pass
    import sys as _s
    _argv = list(argv) if argv is not None else _s.argv[1:]
    # -q works ANYWHERE (before or after the subcommand); argparse placement
    # rules would otherwise silently drop it when written before the command
    _quiet = any(a in ("-q", "--quiet") for a in _argv)
    if _quiet:
        _argv = [a for a in _argv if a not in ("-q", "--quiet")]
    # --hard is a preset, not a per-command flag: strip it wherever it appears
    # and apply the whole bundle before config.json / explicit flags.
    _hard = "--hard" in _argv
    if _hard:
        _argv = [a for a in _argv if a != "--hard"]
    # --reset is a pool-level intent, not a per-command flag: accept it before
    # the subcommand too, so `gozar --reset discover` and `gozar discover --reset`
    # mean the same thing (one was silently rejected).
    _reset = "--reset" in _argv
    if _reset:
        _argv = [a for a in _argv if a != "--reset"]
    args = build_parser().parse_args(_argv)
    args.quiet = _quiet or getattr(args, "quiet", False)
    args.hard = _hard or getattr(args, "hard", False)
    args.reset = _reset or getattr(args, "reset", False)
    # --profile NAME: select a named pool profile (2.9.9). Applied via the
    # env so every cfg-less resolve honors it too; cfg["_profile"] is set
    # below once the real cfg exists. calibrate's --profile presets use a
    # different dest, so they never land here.
    _pool_profile = getattr(args, "pool_profile", None)
    if _pool_profile:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", _pool_profile):
            print(f"error: bad profile name {_pool_profile!r} "
                  "(letters, digits, '.', '_' and '-' only; no paths)",
                  file=sys.stderr)
            return 2
        os.environ["GOZAR_PROFILE"] = _pool_profile
    if getattr(args, "version", False):
        from .. import APP_NAME, __version__
        print(f"{APP_NAME} {__version__}")
        return 0
    if not getattr(args, "cmd", None):
        return _show_help_friendly()
    _level = (logging.DEBUG if args.verbose
              else (logging.WARNING if getattr(args, "quiet", False)
                    else logging.INFO))
    logging.basicConfig(
        level=_level,
        format="%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    # Config resolution, in order: -c PATH, then the per-user location a pip
    # install can actually own (~/.config/gozar/config.json), then ./config.json
    # from a checkout. Before this, a pip install silently ran on defaults and
    # every `config --set` seemed to vanish.
    _config_arg = getattr(args, "config", None)
    if _config_arg:
        _cfg_path = Path(_config_arg)
    else:
        _user_cfg = (Path(os.environ.get("XDG_CONFIG_HOME")
                          or Path.home() / ".config") / "gozar" / "config.json")
        _cfg_path = _user_cfg if _user_cfg.exists() else Path(DEFAULT_CONFIG)
    cfg = load_bot_config(str(_cfg_path))
    cfg = apply_overrides(cfg, args)
    if _pool_profile:
        cfg["_profile"] = _pool_profile
    _adopt_old_pool(cfg)

    if args.cmd == "diag":
        return cmd_diag(cfg)

    if args.cmd == "completion":
        return cmd_completion(args.shell, getattr(args, "install", None))

    if args.cmd == "discover":
        cmd_discover(cfg)
    elif args.cmd == "check":
        cmd_check(cfg, drop_dead=getattr(args, "drop_dead", False))
    elif args.cmd == "loop":
        cmd_loop(cfg)
    elif args.cmd == "connect":
        mode = args.mode or cfg.get("connect", {}).get("mode", "proxy")
        port = args.port or cfg.get("connect", {}).get("port", 2080)
        source = getattr(args, "connect_from", "best")
        return cmd_connect(cfg, mode, port, args.pin, source,
                           pretest=not getattr(args, "no_pretest", False),
                           allow_no_target=getattr(args, "allow_no_target", False))
    elif args.cmd == "swap":
        from .. import swap
        mode = args.mode or cfg.get("connect", {}).get("mode", "proxy")
        port = args.port or cfg.get("connect", {}).get("port", 2080)
        want = getattr(args, "best_n", None) or getattr(args, "fast_n", None) \
            or cfg.get("fast_n") or cfg.get("best_n") or 3
        standby = getattr(args, "swap_standby", None) or min(3, max(1, want))
        ceiling = getattr(args, "swap_min_ms", None)
        if ceiling is None:
            ceiling = cfg.get("swap", {}).get("min_ms", 1500)
        data, _ = _paths(cfg)
        return asyncio.run(swap.run_swap(
            data, mode=mode, port=port,
            selected=standby, max_ms=int(ceiling),
            quic_block=bool(cfg.get("quic_block", False)),
            auto_failover=not getattr(args, "swap_no_failover", False),
            keys=not getattr(args, "swap_no_keys", False),
            probe_every=float(getattr(args, "swap_probe_every", None) or 5.0),
            fail_streak=int(getattr(args, "swap_fail_streak", None) or 2),
            source=getattr(args, "connect_from", "best"),
            allow_no_target=getattr(args, "allow_no_target", False)))
    elif args.cmd == "run":
        mode = args.mode or cfg.get("connect", {}).get("mode", "proxy")
        port = args.port or cfg.get("connect", {}).get("port", 2080)
        if getattr(args, "best_n", None) is None:
            cfg["best_n"] = args.count_run
        return cmd_run(cfg, args.count_run, mode, port, args.force)
    elif args.cmd == "pick":
        from .. import ui_pick
        return ui_pick.cmd_pick(cfg, port=args.port, mode=args.mode,
                                start_from=getattr(args, "pick_from", "all"))
    elif args.cmd == "hop":
        return cmd_hop(cfg, args)
    elif args.cmd == "drop":
        from .. import ui_pick
        return ui_pick.cmd_drop(cfg, args.node_id)
    elif args.cmd == "list":
        cmd_list(cfg, pin=getattr(args, "pin", ()),
                 drop=getattr(args, "drop", ()),
                 recheck=getattr(args, "recheck", False),
                 fast_n=getattr(args, "fast_n", None),
                 conn_n=getattr(args, "conn_n", None))
    elif args.cmd == "export":
        return cmd_export(cfg, frm=getattr(args, "export_from", "best"),
                          redact=bool(getattr(args, "redact", False)))
    elif args.cmd == "revive":
        return cmd_revive(cfg, getattr(args, "file", None))
    elif args.cmd == "forget":
        return cmd_forget(cfg, getattr(args, "patterns", []),
                          dry_run=bool(getattr(args, "dry_run", False)),
                          yes=bool(getattr(args, "yes", False)))
    elif args.cmd == "profile":
        return cmd_profile(cfg, args)
    elif args.cmd == "status":
        cmd_status(cfg)
    elif args.cmd == "verify":
        return cmd_verify(cfg, port=getattr(args, "port", None),
                          source=getattr(args, "verify_from", "best"),
                          count=getattr(args, "verify_count", 10),
                          targets=getattr(args, "verify_targets", None))
    elif args.cmd == "calibrate":
        return cmd_calibrate(cfg, write=getattr(args, "write", False),
                             config_path=getattr(args, "config_out", "config.json"),
                             profile=getattr(args, "profile", None))
    elif args.cmd == "sources":
        if getattr(args, "list_sources", False):
            return cmd_sources_list(cfg)
        return cmd_sources(cfg, per_source=getattr(args, "per_source", 20),
                           top=getattr(args, "top", 15),
                           target=getattr(args, "targets", None),
                           show_rank=getattr(args, "propose", False))
    elif args.cmd == "config":
        from ..config import DEFAULT_CONFIG as _DC
        return cmd_config(cfg,
                          show=getattr(args, "show", False),
                          get_key=getattr(args, "cfg_get", None),
                          set_kv=getattr(args, "cfg_set", None),
                          unset_key=getattr(args, "cfg_unset", None),
                          # the file this run loads (-c), unless --config-out says
                          # otherwise: writing to config.json while -c pointed at
                          # another file is how a "saved" change vanishes.
                          config_path=(getattr(args, "cfg_out", None)
                                       or getattr(args, "config", None) or _DC),
                          doctor_hint=bool(getattr(args, "cfg_doctor", False)))
    elif args.cmd == "engine":
        cfg["_engine_yes"] = bool(getattr(args, "engine_yes", False))
        cfg["_engine_force"] = bool(getattr(args, "engine_force", False))
        return cmd_engine(cfg, action=args.engine_action,
                          target=getattr(args, "engine_dir", None),
                          # -q silences; --yes only answers the prompt
                          quiet=bool(getattr(args, "quiet", False)))
    elif args.cmd == "selfcheck":
        from ..selfcheck import run_selfcheck
        return run_selfcheck(cfg, fix=getattr(args, "fix", False))
    elif args.cmd == "doctor":
        if getattr(args, "list_checks", False):
            from ..doctor_checks import registry
            for name, title, _fn in registry():
                print(f"  {name:<10} {title}")
            return 0
        return doctor.run_doctor(cfg, only=getattr(args, "only", None))
    return 0
def cli(argv=None):
    """Console-script entry point (`gozar`): identical to _run_main."""
    return _run_main(argv)
def _run_main(argv=None):
    """`main` with Ctrl+C treated as a normal ending, not a crash.

    Ctrl+C is how a user stops a long discover/check/sources run. It used to
    escape as a KeyboardInterrupt traceback (and, with a second Ctrl+C during
    shutdown, could leave the process looking stuck). One handler here covers
    every command; individual commands that can save partial work do so first.
    """
    try:
        return main(argv)
    except KeyboardInterrupt:
        print("\n\033[33minterrupted — partial results were saved where the "
              "command could save them\033[0m", file=sys.stderr)
        return 130
    except BrokenPipeError:
        # `gozar list | head` must not traceback
        try:
            sys.stderr.close()
        except Exception:  # noqa: BLE001
            pass
        return 0
if __name__ == "__main__":
    sys.exit(_run_main())
