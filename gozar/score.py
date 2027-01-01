"""score.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.hunt.score. Kept so every existing `from .score import ...` / `gozar.score` path keeps working during the transition.
"""

from .hunt.score import (
    FETCH_TIMEOUT,
    _fetch,
    _extract,
    LAST_ROWS,
    score_sources,
    rank,
    summarise,
    write,
)
