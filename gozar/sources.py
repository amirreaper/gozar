"""sources.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.hunt.sources. Kept so every existing `from .sources import ...` / `gozar.sources` path keeps working during the transition.
"""

from .hunt.sources import (
    log,
    UA,
    TRUSTED_SOURCES,
    GOOD_SOURCES,
    MEDIUM_SOURCES,
    TIERS,
    PROVENANCE,
    ordered,
    TIER_ALIASES,
    tiers_with,
    PROTOCOL_SOURCES,
    ALL_TIER_SOURCES,
    _stats_path,
    load_source_stats,
    update_source_stats,
    update_source_yield,
    source_yield_bucket,
    rank_sources,
    mirrors_for,
    fetch_plain,
)
