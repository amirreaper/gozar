"""layout.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.core.layout. Kept so every existing `from .layout import ...` / `gozar.layout` path keeps working during the transition.
"""

from .core.layout import (
    data_root,
    profile_name,
    profile_dir,
    state_path,
    trash_dir,
)
