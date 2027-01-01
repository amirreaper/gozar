"""Dead-node archive ("trash") — where confirmed-dead nodes go (2.9.1).

Policy (user decision): a node that was once proved (successes>=1) and is
now confirmed dead LEAVES state.json the same run and lands here, one raw
link per line, ready to feed back with `gozar revive` when the line
recovers — instead of haunting state.json as a tier=dead corpse or, worse,
masquerading in best.txt after one noisy failure. Never-proved records
are NOT archived (store.prune owns them); suspects are NOT archived
either (still inside their demote window, they stay in state.json — but
out of every pool list since 2.9.1).

Layout: <root>/trash/dead-0001.txt, rotated every `dead_archive_max`
links (default 1000, configurable). The trash is shared by all profiles
on purpose: one history, no scattering.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path

from .. import store as _store

_SEQ_RE = re.compile(r"dead-(\d+)\.txt$")


def _max_lines(cfg) -> int:
    try:
        return max(1, int((cfg or {}).get("dead_archive_max") or 1000))
    except (TypeError, ValueError):
        return 1000


def trash_root(root) -> Path:
    return Path(root) / "trash"


def _seq(path: Path) -> int:
    m = _SEQ_RE.match(path.name)
    return int(m.group(1)) if m else -1


def trash_files(root) -> list[Path]:
    """All archive files under <root>/trash, oldest first."""
    td = trash_root(root)
    if not td.exists():
        return []
    return sorted((p for p in td.glob("dead-*.txt") if _seq(p) >= 0),
                  key=_seq)


def load_lines(path) -> list[str]:
    """The raw links in one archive file (comments/blanks skipped)."""
    try:
        return [l.strip() for l in
                Path(path).read_text(encoding="utf-8", errors="ignore").splitlines()
                if l.strip() and not l.lstrip().startswith("#")]
    except OSError:
        return []


def latest_trash(root) -> Path | None:
    files = trash_files(root)
    return files[-1] if files else None


def _open_append(path: Path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    return os.fdopen(fd, "a", encoding="utf-8")


def append_dead(root, raws, cfg=None) -> int:
    """Append raw links to the archive, rotating at `dead_archive_max`.

    Duplicates already present in the CURRENT file are skipped, as are
    duplicates inside the batch itself. Returns lines actually written.
    The current file is read back for the dedupe set (<= max lines), so
    this stays cheap enough to call at every flush.
    """
    fresh: list[str] = []
    seen_batch: set[str] = set()
    for r in raws or []:
        s = (r or "").strip()
        if s and s not in seen_batch:
            seen_batch.add(s)
            fresh.append(s)
    if not fresh:
        return 0
    td = _store.ensure_private_dir(trash_root(root))
    max_lines = _max_lines(cfg)
    files = trash_files(root)
    cur = files[-1] if files else None
    cur_lines = load_lines(cur) if cur else []
    known = set(cur_lines)
    seq = (_seq(cur) + 1) if cur else 1
    written = 0
    idx = 0
    while idx < len(fresh):
        if cur is None or len(cur_lines) >= max_lines:
            cur = td / f"dead-{seq:04d}.txt"
            seq += 1
            _store.write_private_text(
                cur,
                "# gozar dead archive · created "
                f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} · "
                f"revive with: gozar revive {cur.name}\n")
            cur_lines = []
            known = set()
        room = max_lines - len(cur_lines)
        take, out_lines = 0, []
        while idx < len(fresh) and take < room:
            s = fresh[idx]
            idx += 1
            if s in known:
                continue
            out_lines.append(s)
            known.add(s)
            take += 1
        if out_lines:
            with _open_append(cur) as f:
                f.write("".join(l + "\n" for l in out_lines))
            written += take
            cur_lines.extend(out_lines)
    return written


def _trashable(r: dict) -> bool:
    return (r.get("successes", 0) >= 1 and bool(r.get("raw"))
            and not r.get("golden") and not r.get("suspect")
            and _store.is_dead(r))


def sweep_dead(root, state: dict, cfg=None) -> tuple[dict, list[str]]:
    """Move confirmed-dead, once-proved records out of `state` into trash.

    Returns (kept_state, moved_raws). Golden pins and suspects (still in
    their demote window) always stay; never-proved records stay too —
    prune owns those. Idempotent: a second sweep moves nothing.
    """
    moved = [r["raw"] for r in state.values() if _trashable(r)]
    if not moved:
        return state, []
    kept = {k: r for k, r in state.items() if not _trashable(r)}
    append_dead(root, moved, cfg)
    return kept, moved


def list_archive(root) -> list[tuple[Path, int, int]]:
    """(path, link_count, size_bytes) per archive file, oldest first."""
    out = []
    for p in trash_files(root):
        try:
            size = p.stat().st_size
        except OSError:
            size = 0
        out.append((p, len(load_lines(p)), size))
    return out
