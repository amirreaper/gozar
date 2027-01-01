"""redact.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.links.redact. Kept so every existing `from .redact import ...` / `gozar.redact` path keeps working during the transition.
"""

from .links.redact import (
    MASK,
    _redact_vmess,
    redact_line,
    redact_lines,
)
