"""archive.py \u2014 compatibility shim (2.9.5).

Implementation: gozar.pool.archive. Kept so every existing `from .archive import ...` / `gozar.archive` path keeps working during the transition.
"""

from .pool.archive import (
    _SEQ_RE,
    _max_lines,
    trash_root,
    _seq,
    trash_files,
    load_lines,
    latest_trash,
    _open_append,
    append_dead,
    _trashable,
    sweep_dead,
    list_archive,
)
