"""thresholds.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.core.thresholds. Kept so every existing `from .thresholds import ...` / `gozar.thresholds` path keeps working during the transition.
"""

from .core.thresholds import (
    _pct,
    measure_sample,
    node_latencies,
    build_recommendation,
    PROFILES,
    apply_profile,
    render,
    calibrate,
)
