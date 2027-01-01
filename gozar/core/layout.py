"""On-disk layout — the one owner of where things live (2.9.1).

Before 2.9.1 the answer to "where is the pool" was computed in several
places (config.resolve_data_dir, cli._paths, scattered Path(data)/"..."
joins). This module owns it now:

    <root>/state.json            default profile (locations UNCHANGED)
    <root>/profiles/<name>/      named profiles (CLI surface in 2.9.4;
                                  resolution already works via cfg/env)
    <root>/trash/                dead-node archive, SHARED by all profiles

The default profile has NO subdir on purpose: existing installs keep
working byte-for-byte, no migration. A profile is selected by
cfg["_profile"] or $GOZAR_PROFILE; without either, everything behaves
exactly as before 2.9.1.
"""
from __future__ import annotations

import os
from pathlib import Path


def data_root(cfg=None) -> Path:
    """The data root: $GOZAR_DATA_DIR -> cfg["data_dir"] -> per-user dir."""
    from ..config import resolve_data_dir
    return Path(resolve_data_dir(cfg or {})).expanduser()


def profile_name(cfg=None) -> str | None:
    cfg = cfg or {}
    name = str(cfg.get("_profile") or cfg.get("profile")
               or os.environ.get("GOZAR_PROFILE") or "").strip()
    return name or None


def profile_dir(cfg=None) -> Path:
    """Where this profile's state/pool files live (root for default)."""
    root = data_root(cfg)
    name = profile_name(cfg)
    return root if not name else root / "profiles" / name


def state_path(cfg=None) -> Path:
    return profile_dir(cfg) / "state.json"


def trash_dir(cfg=None) -> Path:
    """The shared dead-node archive (one history for every profile)."""
    return data_root(cfg) / "trash"
