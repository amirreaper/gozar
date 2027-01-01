"""gozar.cli \u2014 the command-line package (2.9.3 split of the old cli.py).

This shim is the compatibility door: `gozar.cli:main`, `build_parser`,
`_EXAMPLES` and every `cmd_*` keep their old import path, while the
implementation lives in focused files next door:

    app.py       entry point, config loading, dispatch
    parser.py    build_parser + help rendering (flags live here ONLY)
    shared.py    paths / output writing / prune+archive / engine gate
    commands/    one file per command group
"""

from .app import _adopt_old_pool, _flag, _help_text, _run_main, _show_help_friendly
from .app import apply_overrides, cli, load_bot_config, main
from .commands.connect import cmd_connect
from .commands.diag import cmd_completion, cmd_config, cmd_diag
from .commands.diag import cmd_engine, cmd_sources, cmd_sources_list, cmd_verify
from .commands.hop import cmd_hop
from .commands.hunt import cmd_check, cmd_check_carrier, cmd_discover
from .commands.hunt import cmd_discover_carrier, cmd_loop, cmd_run
from .commands.pool import cmd_calibrate, cmd_export, cmd_list
from .commands.pool import cmd_revive, cmd_status
from .parser import EPILOG, _COMMAND_GROUPS, _DIAGNOSTICS
from .parser import _EXAMPLES, build_parser, help_text
from ..display import _print_run_table
from .shared import _paths, _prune_archive, _require_engine, _speed_filtered
from .shared import _tun2_pin, _tun2_warn_change, _write_outputs
from .shared import cfg_for_test, load_or_reset_state

__all__ = [
    "main", "cli", "build_parser", "help_text", "_EXAMPLES", "EPILOG",
    "load_bot_config", "apply_overrides", "cfg_for_test",
    "cmd_discover", "cmd_discover_carrier", "cmd_check", "cmd_check_carrier",
    "cmd_loop", "cmd_run", "cmd_hop", "cmd_connect", "cmd_list",
    "cmd_status", "cmd_export", "cmd_revive", "cmd_calibrate", "cmd_diag",
    "cmd_sources", "cmd_sources_list", "cmd_config", "cmd_completion",
    "cmd_verify", "cmd_engine",
]
