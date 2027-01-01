"""runner \u2014 compatibility shim (2.9.4).

The implementation moved to gozar.probe (engine = process/config
builders, tester = test policy). This module re-exports the exact
names the rest of the codebase imports as `runner.*`, so no caller
changes. New code should import from gozar.probe directly.
"""

from .engines import find_binary
from .probe.engine import DEFAULT_UA, _mk_workdir, _rm_workdir, _prefix
from .probe.engine import _wait_port_ready, build_batch_config, build_config
from .probe.engine import build_endpoint, build_outbound, free_port
from .probe.engine import free_port_at, launch_singbox, singbox_path
from .probe.engine import uses_endpoint
from .probe.tester import _SHELL_TARGETS, TARGET_READ_CAP, _fetch_timed
from .probe.tester import _is_light_target, _normalize_targets
from .probe.tester import _probe_exit_ip, _probe_socks_port, _read_prefix
from .probe.tester import _target_verdict_ok, _test_via_socks, target_is_shell
from .probe.tester import test_config, test_configs_batch

__all__ = [
    "find_binary", "singbox_path", "free_port", "free_port_at",
    "launch_singbox", "build_endpoint", "build_outbound", "build_config",
    "build_batch_config", "uses_endpoint", "target_is_shell",
    "test_config", "test_configs_batch", "DEFAULT_UA",
    "_mk_workdir", "_rm_workdir", "_wait_port_ready", "_prefix",
    "_test_via_socks", "_read_prefix", "_fetch_timed", "_normalize_targets",
    "_target_verdict_ok", "_is_light_target", "_probe_exit_ip",
    "_probe_socks_port",
]
