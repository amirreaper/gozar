"""doctor_checks.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.diag.doctor_checks. Kept so every existing `from .doctor_checks import ...` / `gozar.doctor_checks` path keeps working during the transition.
"""

from .diag.doctor_checks import (
    _REGISTRY,
    rec_proved,
    ok,
    warn,
    fail,
    check,
    registry,
    names,
    run,
    python_check,
    packages_check,
    engine_check,
    limits_check,
    data_check,
    root_check,
    report,
    explain_failure,
    last_run_report,
    classify_error,
)
