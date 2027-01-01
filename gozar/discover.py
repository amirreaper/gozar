"""discover \u2014 compatibility shim (2.9.4).

Implementation lives in gozar.hunt (context/gather/pipeline/state/run).
This module re-exports the exact names the rest of the codebase uses
as `discover.*` / `ct.*` \u2014 including the shared mutable lists
(data_dir_hint, _fetch_proxy, PROBE_MODE, POOLS) that cli/carrier
set by index. New code should import from gozar.hunt directly.
"""

from .checker import EXIT_PROBE_URLS, apply_line_params, baseline_label
from .checker import compute_fast_threshold, describe_baseline, is_cloudflare
from .checker import load_open_sni, measure_baseline, measure_line_profile
from .checker import measure_own_ip, port_is_safe, sni_is_open, tcp_ping
from .checker import udp_quic_ping
from .config import DEFAULTS, resolve_data_dir
from .sources import PROTOCOL_SOURCES, mirrors_for, rank_sources, tiers_with
from .sources import source_yield_bucket, update_source_stats, update_source_yield
from .hunt.context import POOLS, PROBE_MODE, RUN_TASK, _fetch_proxy
from .hunt.context import _pool, data_dir_hint
from .hunt.gather import _dedup_endpoints, _drop_quarantined, _extract_links
from .hunt.gather import _short_source, _sort_and_interleave, _subnet_key
from .hunt.gather import collect_user_configs, gather_configs_cascade
from .hunt.gather import load_import_files, node_quality, transport_class
from .hunt.pipeline import prepare_exit_proof, probe, test_cfgs
from .hunt.run import check, discover
from .hunt.state import _flush_state_and_outputs, _proved_result
from .hunt.state import _update_state, _verdict_category, ui_progress

__all__ = [
    "discover", "check", "test_cfgs", "probe", "prepare_exit_proof",
    "gather_configs_cascade", "collect_user_configs", "load_import_files",
    "transport_class", "node_quality", "_extract_links", "_update_state",
    "_flush_state_and_outputs", "ui_progress",
    "data_dir_hint", "_fetch_proxy", "PROBE_MODE", "POOLS", "RUN_TASK",
    "_pool",
]
