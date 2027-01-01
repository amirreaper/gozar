"""output.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.pool.output. Kept so every existing `from .output import ...` / `gozar.output` path keeps working during the transition.
"""

from .pool.output import (
    _write,
    write_target_list,
    pool_sizes,
    pool_tiers,
    refresh_pool,
    write_records,
    write_files,
    URLTEST_URL,
    urltest_outbound,
    build_singbox_config,
)
