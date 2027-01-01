"""selfcheck.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.diag.selfcheck. Kept so every existing `from .selfcheck import ...` / `gozar.selfcheck` path keeps working during the transition.
"""

from .diag.selfcheck import (
    _EXPECTED,
    _pkg_dir,
    _in_archive,
    _read_shebang,
    find_launchers,
    _interpreter_facts,
    _import_probe,
    run_selfcheck,
    _what_works,
    _explain,
    _pip_landing,
    _how_to_repair,
)
