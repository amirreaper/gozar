"""doctor.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.diag.doctor. Kept so every existing `from .doctor import ...` / `gozar.doctor` path keeps working during the transition.
"""

from .diag.doctor import (
    _check_sources,
    _sample_test,
    _usable_count,
    _engine_present,
    run_doctor,
    _live_sources,
    _live_baseline,
    _live_sample,
    _live_own_ip,
    _live_targets,
)
