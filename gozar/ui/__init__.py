"""ui \u2014 compatibility shim (2.9.5).

Display/words implementation lives in gozar.ui.display and
gozar.ui.ui; this package re-exports the old gozar.ui names
(OK/WARN/FAIL & friends) so existing imports keep working.
"""

from .ui import (
    OK,
    WARN,
    FAIL,
    _TAG,
    EXIT_OK,
    EXIT_CANNOT_RUN,
    EXIT_NOTHING,
    EXIT_CANCELLED,
    tag,
    line,
    say,
    bullet,
    dim,
    bold,
    note,
    rule,
    Ledger,
    width,
    wrap,
    indent_of,
    hints,
    first_line,
    plural,
    truncate,
    table,
    is_tty,
)
