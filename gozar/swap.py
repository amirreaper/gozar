"""swap.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.connect.swap. Kept so every existing `from .swap import ...` / `gozar.swap` path keeps working during the transition.
"""

from .connect.swap import (
    log,
    DEFAULT_PROBE_URL,
    SELECTOR_TAG,
    build_swap_config,
    ClashApi,
    pick_api_port,
    KeyReader,
    SwapPool,
    run_swap,
)
