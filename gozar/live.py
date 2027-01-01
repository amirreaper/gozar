"""live.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.pool.live. Kept so every existing `from .live import ...` / `gozar.live` path keeps working during the transition.
"""

from .pool.live import (
    _MAX_FAILS,
    verdict,
    is_usable,
    _sort_key,
    live_recs,
    split_lists,
    speed_filtered,
    choose_lists,
    mix,
)
