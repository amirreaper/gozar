"""config.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.core.config. Kept so every existing `from .config import ...` / `gozar.config` path keeps working during the transition.
"""

from .core.config import (
    DEFAULTS,
    HARD_MODE,
    PRESETS,
    apply_preset,
    resolve_data_dir,
    load_config,
    CONFIG_GROUPS,
    CONFIG_NOTES,
    DEFAULT_CONFIG,
    describe_config,
    _fmt_val,
    read_config_file,
    _COERCE_LIST,
    coerce_value,
    write_config_key,
)
