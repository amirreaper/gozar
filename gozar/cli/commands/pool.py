"""cli.commands — list/status/export/revive/calibrate commands (2.9.3 split of cli.py)."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import textwrap
import time
from pathlib import Path

from ... import connect, live, output, store as store
from ... import discover as ct
from ... import doctor
from ...config import load_config, apply_preset, HARD_MODE, resolve_data_dir
from ...display import _print_run_table

log = logging.getLogger("bot")

from ..shared import (DEFAULT_CONFIG, PROTO_ALIASES, _paths, confirm_purge,
                         _prune_archive, _require_engine, _speed_filtered,
                         _tun2_pin, _tun2_warn_change, _write_outputs,
                         cfg_for_test, load_or_reset_state)


def cmd_calibrate(cfg, write=False, config_path="config.json", profile=None):
    """Measure this line and propose fast/keep thresholds + counts.

    Numbers that fit YOUR line instead of a hard-coded guess: the "fast" ceiling
    is the 75th percentile of the latencies that actually work here, the "keep"
    ceiling the 90th percentile (outliers only). `--write` saves them.
    """
    from ... import thresholds as th
    from ... import store as store
    data, sp = _paths(cfg)
    state = store.load(sp)
    rec = asyncio.run(th.calibrate(state, cfg))
    if profile and profile != "standard":
        rec = dict(rec)
        rec["recommended"] = th.apply_profile(rec["recommended"], profile)
        print(f"\n  profile: {profile} (measured numbers scaled, not invented)")
    print(th.render(rec, cfg))
    if write:
        p = Path(config_path)
        try:
            user = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        except Exception:                                     # noqa: BLE001
            user = {}
        user.update(rec["recommended"])
        p.write_text(json.dumps(user, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"\n  [ok] written to {p} — picked up automatically from now on.")
    return 0
def cmd_export(cfg, frm="best", redact=False):
    """Print share links from the pool files, one per line (2.9.0).

    `best` is the classic list; `all` is best+bak+gen concatenated. With
    --redact the credentials (UUID/password/key) are masked, which makes
    the output safe to paste into a bug report or screenshot — unlike the
    pool files themselves, which stay real (clients need them)."""
    data, _sp = _paths(cfg)
    names = {"best": ["best.txt"], "bak": ["bak.txt"], "gen": ["gen.txt"],
             "all": ["best.txt", "bak.txt", "gen.txt"]}[frm]
    lines: list[str] = []
    for _name in names:
        _p = data / _name
        if _p.exists():
            lines += [l for l in _p.read_text(encoding="utf-8").splitlines()
                      if l.strip()]
    if not lines:
        print(f"no {frm} links in {data} — run `gozar discover` first.",
              file=sys.stderr)
        return 1
    if redact:
        from ... import redact as _redact
        lines = _redact.redact_lines(lines)
    for _l in lines:
        print(_l)
    return 0
def cmd_revive(cfg, file=None):
    """`gozar revive [FILE]`: re-test an archived dead file (2.9.1).

    Default target is the NEWEST trash file — after an outage you re-test
    a handful of recent nodes instead of re-hunting thousands. Only the
    archived links are tested (like `discover -i`): since 2.9.12 the
    re-check is scoped to them via check(only_idents=...), so revive
    never degrades into a full-pool check over every corpse. Archived
    links enter as one-failure suspects (seeded successes=1): a pass
    clears suspicion and re-proves them; a fail demotes (and a later
    revive round sends them back to trash, deduped there). Nothing fake
    can reach the pool lists meanwhile: suspects are out of best/bak/gen
    since 2.9.1."""
    data, sp = _paths(cfg)
    from ... import archive as _archive
    from ... import layout as _layout
    from ... import parser as _parser
    root = _layout.data_root(cfg)
    if file:
        # `gozar revive trash/dead-0003.txt` must mean the archive in the
        # DATA dir, not a same-named path under the cwd (2.9.1 field bug)
        path = Path(file).expanduser()
        if not path.exists():
            for _cand in (root / path, _archive.trash_root(root) / path.name):
                if _cand.exists():
                    path = _cand
                    break
        if not path.exists():
            log.error("archive file not found: %s (looked in %s and %s)",
                      file, root, _archive.trash_root(root))
            return 1
    else:
        path = _archive.latest_trash(root)
        if path is None:
            log.error("no dead archive to revive in %s \u2014 run check/discover first "
                      "so confirmed-dead nodes get archived",
                      _archive.trash_root(root))
            return 1
    raws = _archive.load_lines(path)
    if not raws:
        log.error("%s holds no links — nothing to revive", path)
        return 1
    _require_engine()
    state = store.load(sp)
    now = int(time.time())
    seeded = skipped = 0
    seeded_ids = []
    for raw in raws:
        c = _parser.parse(raw)
        if not c:
            skipped += 1
            continue
        k = store.ident(c)
        ex = state.get(k)
        if ex is not None and not store.is_dead(ex) and not ex.get("suspect"):
            skipped += 1
            continue
        if ex is None:
            ex = {
                "raw": raw, "type": c.get("type"),
                "server": c.get("server"), "server_port": c.get("server_port"),
                "tag": c.get("tag") or "",
                "successes": 1, "checks": 1, "consecutive_fails": 1,
                "tier": "fast", "alive_now": True,
                "target_ok_now": True, "load_ok_now": True,
                "suspect": True, "suspect_since": now,
                "first_seen": now, "last_ok": now, "last_check": now,
                "latency": None, "avg_latency": None,
                "revived_from": str(path),
            }
            state[k] = ex
            seeded_ids.append(k)
        else:
            ex.update({"suspect": True, "suspect_since": now,
                       "consecutive_fails": 1, "alive_now": True,
                       "target_ok_now": True, "tier": "fast",
                       "revived_from": str(path)})
            ex["successes"] = max(1, int(ex.get("successes") or 0))
            seeded_ids.append(k)
        seeded += 1
    if not seeded:
        log.info("revive: all %d link(s) in %s are already in the pool",
                 len(raws), path)
        return 0
    tc = cfg_for_test(cfg)
    tc["_data_dir"] = str(data)
    log.info("reviving %d archived node(s) from %s (archive links "
             "only) ...", seeded, path)
    try:
        summary = asyncio.run(ct.check(tc, state, sp,
                                       only_idents=set(seeded_ids)))
    except KeyboardInterrupt:
        store.save(sp, state)
        log.warning("Interrupted. Partial state saved.")
        summary = {"interrupted": True}
    # Scope the ending too (2.9.12): only the just-tested revived records
    # are pruned/archived back to trash; untested pool records keep their
    # lifecycle (a scoped revive must not age-prune nodes it never tested).
    _scope = set(seeded_ids)
    _sub = {k: r for k, r in state.items() if k in _scope}
    _sub = _prune_archive(cfg, _sub)
    state = {k: r for k, r in state.items() if k not in _scope}
    state.update(_sub)
    store.save(sp, state)
    best, bak = _write_outputs(cfg, state, {"ts": int(time.time()),
                                             "mode": "revive", **summary})
    log.info("revive done from %s: %d re-tested (%d already pooled/skipped)",
             path, seeded, skipped)
    return 0
def cmd_list(cfg, pin=(), drop=(), recheck=False, fast_n=None, conn_n=None):
    data, sp = _paths(cfg)
    best = json.loads((data / "best.json").read_text("utf-8")) if (data / "best.json").exists() else []
    bak = json.loads((data / "bak.json").read_text("utf-8")) if (data / "bak.json").exists() else []
    gen = json.loads((data / "gen.json").read_text("utf-8")) if (data / "gen.json").exists() else []

    def _sid(r):
        """Short stable id (same as `pick`/`drop`) from the raw config."""
        try:
            from ... import parser as _p
            c = _p.parse(r.get("raw", ""))
            return store.ident(c)[:8] if c else "?"
        except Exception:  # noqa: BLE001
            return "?"

    from ... import display as D
    # -nf/-nt shape how much is SHOWN, not what is stored: asking "how many do I
    # have that are merely connected" must not require a new discover run.
    show_fast = 25 if fast_n is None else int(fast_n)
    show_bak = 12
    if conn_n is not None:
        show_bak = max(0, int(conn_n) - min(show_fast, len(best)))
    print(f"\n{D.c(D.BOLD, 'BEST (Fast + Target OK)')} ({len(best)}):" + "  " + "-" * 38)
    fast_thr = cfg.get("fast_threshold_ms") or 1200
    for i, r in enumerate(best[:show_fast], 0):
        print(D.list_row(i, _sid(r), r, fast_ms=fast_thr))
    if len(best) > show_fast:
        print(f"    ... and {len(best) - show_fast} more")
    print(f"\n{D.c(D.BOLD, 'BAK (Connected + Target OK, Slower)')} ({len(bak)}):" + "  " + "-" * 26)
    offset1 = len(best[:show_fast])
    for i, r in enumerate(bak[:show_bak], offset1):
        print(D.list_row(i, _sid(r), r, fast_ms=fast_thr))
    if len(bak) > show_bak:
        print(f"    ... and {len(bak) - show_bak} more")
    print(f"\n{D.c(D.BOLD, 'GEN (Connected, Target Not Reached)')} ({len(gen)}):" + "  " + "-" * 24)
    offset2 = offset1 + len(bak[:show_bak])
    for i, r in enumerate(gen[:12], offset2):
        print(D.list_row(i, _sid(r), r, fast_ms=fast_thr))
    if len(gen) > 12:
        print(f"    ... and {len(gen) - 12} more")
    print("  marks: ★=fast ●=backup ◆=general(no-target) ☓=dead  ⭐/F/B/G=tier  stab=stability")
    try:
        _st = store.load(sp)
        _cnt = store.tier_counts(_st)
        if _cnt.get("dead"):
            _lc = max((r.get("last_check") or 0) for r in _st.values())
            _nd = _cnt["dead"]
            _ago = D.age_str(_lc) if _lc else "—"
            print("  " + D.c(D.GRY,
                  f"note: {_nd} node(s) failed their last check ({_ago} ago) and are "
                  f"hidden here —\n        see them with `gozar pick` then f → dead, "
                  f"or re-test with `gozar check`."))
    except Exception:  # noqa: BLE001
        pass

    # ── actions: --pin / --drop / --recheck operate on the displayed rows ──
    def _rows():
        return [r for r in best] + [r for r in bak] + [r for r in gen]

    def _ident_of(r):
        try:
            from ... import parser as _p
            c = _p.parse(r.get("raw", ""))
            return store.ident(c) if c else None
        except Exception:  # noqa: BLE001
            return None

    if pin or drop or recheck:
        state = store.load(sp)
        all_rows = _rows()
        changed = 0
        for n in pin:
            r = all_rows[n - 1] if 0 < n <= len(all_rows) else None
            i = _ident_of(r) if r else None
            if i and store.set_golden(state, i, True):
                changed += 1
                log.info("pinned: row %d now in the golden pool ⭐", n)
        for n in drop:
            r = all_rows[n - 1] if 0 < n <= len(all_rows) else None
            i = _ident_of(r) if r else None
            if i and i in state:
                state.pop(i)
                changed += 1
                log.info("dropped: row %d removed from the pool", n)
        if changed:
            store.save(sp, state)
            _write_outputs(cfg, state, {"ts": int(time.time()),
                                        "mode": "list-actions"})
            print(f"\033[32m✓ {changed} action(s) applied\033[0m"
                  " — best/bak/gen files refreshed")
        if recheck:
            log.info("recheck: testing all stored nodes now...")
            st = store.load(sp)
            ct.data_dir_hint[0] = data
            summary = asyncio.run(ct.check(cfg_for_test(cfg), st, sp))
            store.save(sp, st)
            best2, bak2 = _write_outputs(cfg, st, {"ts": int(time.time()),
                                                   "mode": "recheck",
                                                   **summary})
            log.info("recheck done: best=%d bak=%d", len(best2), len(bak2))
    print()
def cmd_status(cfg):
    from ... import display as D
    data, sp = _paths(cfg)
    state = store.load(sp)
    from collections import Counter
    c = Counter(r.get("tier") for r in state.values() if r.get("successes", 0) > 0)
    proto = Counter(r.get("type") for r in state.values() if r.get("successes", 0) > 0)
    meta = json.loads((data / "meta.json").read_text("utf-8")) if (data / "meta.json").exists() else {}
    if D.tty():
        prot = " · ".join(f"{k} {v}" for k, v in proto.most_common(8))
        ng = sum(1 for r in state.values() if r.get("golden"))
        alive_t = sum(c.values())
        counts = store.tier_counts(state)
        last_chk = max((r.get("last_check") or 0) for r in state.values()) if state else 0
        rows = [
            ("pool", f"{len(state)} seen · {counts.get('usable',0)} usable · "
                     f"{counts.get('dead',0)} dead"),
            ("tiers", f"fast={counts.get('fast',0)}  bak={counts.get('backup',0)}"
                      f"  gen={counts.get('general',0)} (incl slow={counts.get('slow',0)})"
                      + (f"  gold={ng}" if ng else "")
                      + (f"  suspect={counts.get('suspect',0)}"
                         if counts.get("suspect") else "")),
            ("freshness", f"last check {D.age_str(last_chk)} ago"
                          + (f" · died={meta.get('died','—')} revived={meta.get('revived','—')}"
                             if meta.get("died") is not None else "")),
            ("pool dir", str(data)),
            ("targets", (", ".join(cfg.get("targets", []))[:50] or "—")),
            ("last run", f"{meta.get('mode','—')} ({meta.get('ts','—')})"
                         f"  alive={meta.get('alive','—')} tested={meta.get('tested','—')}"),
        ]
        print(D.card(rows))
        if prot:
            print(" " * 2 + D.c(D.GRY, prot))
        return
    counts = store.tier_counts(state)
    _from_cfg = (cfg.get("data_dir") not in (None, "", "auto"))
    _src = ("$GOZAR_DATA_DIR" if os.environ.get("GOZAR_DATA_DIR")
            else ("config.json" if _from_cfg else "default"))
    from ... import layout as _layout2
    _prof = _layout2.profile_name(cfg)
    _prof_s = f"; profile={_prof}" if _prof else ""
    print(f"  Pool dir: {data}  (from {_src}{_prof_s}; "
          f"`gozar config --set data_dir=PATH` to change)")
    print(f"  Total nodes seen: {len(state)}")
    print(f"  Usable: {counts.get('usable',0)}  | fast={counts.get('fast',0)} "
          f"bak={counts.get('backup',0)} gen={counts.get('general',0)} "
          f"slow(in gen)={counts.get('slow',0)}  suspect={counts.get('suspect',0)}  dead={counts.get('dead',0)}")
    from ... import display as _D
    _lc = max((r.get("last_check") or 0) for r in state.values()) if state else 0
    if _lc:
        print(f"  Last check: {_D.age_str(_lc)} ago"
              + (f"  (died={meta.get('died')} revived={meta.get('revived')})"
                 if meta.get("died") is not None else ""))
    ngold = sum(1 for r in state.values() if r.get("golden"))
    if ngold:
        print(f"  Golden pinned: {ngold} (immune to pruning, listed first in pick)")
    print(f"  Protocols: {dict(proto)}")
    if meta:
        print(f"  Last run: {meta.get('mode')}  baseline={meta.get('baseline_ms')}ms  "
              f"threshold={meta.get('fast_threshold_ms')}ms  "
              f"target_ok={meta.get('target_ok', '-')}")
    targets = cfg.get("targets", [])
    if targets:
        print(f"  Targets: {', '.join(targets[:3])}" + (" ..." if len(targets) > 3 else ""))
    if cfg.get("min_kbps"):
        print(f"  Min throughput: {cfg['min_kbps']} KB/s (measured on the proof page)")
    if cfg.get("hard") or cfg.get("preset") == "hard":
        print("  Mode: HARD (filtered/throttled line preset)")
    print("-" * 60)


def cmd_forget(cfg, patterns, dry_run=False, yes=False):
    """`gozar forget <pattern>...` — total amnesia for matching nodes.

    Unlike `drop` (by list index, pool only), forget matches by pattern
    (substring of the ident, server or raw link; min 4 chars so a stray
    "1" can't nuke the pool) and erases EVERY trace: the state.json
    entry, any line in the shared trash archive, and a pinned tun2
    carrier if it matches. It is a complete purge, so it ALWAYS asks
    first (2.9.11): --dry-run only reports; --yes skips the prompt;
    without a tty and without --yes it refuses (rc=2). Exit 1 if any
    pattern matched nothing (the rest are still forgotten) or if the
    user declines the prompt.
    """
    patterns = [str(x).strip() for x in (patterns or []) if str(x).strip()]
    if not patterns:
        print("forget: give at least one pattern (ident fragment, server "
              "or raw-link substring, min 4 chars)", file=sys.stderr)
        return 2
    for pat in patterns:
        if len(pat) < 4:
            print(f"forget: pattern {pat!r} is too short (min 4 chars) — "
                  "refusing to guess", file=sys.stderr)
            return 2
    data, sp = _paths(cfg)
    state = store.load(sp)
    from ... import layout as _layout
    from ... import parser as _parser
    matched = {}          # ident -> rec (pool hits)
    trash_hits = 0        # trash lines to purge
    trash_plan = {}       # path -> kept lines
    misses = []
    pat_hit = {}
    for pat in patterns:
        pl = pat.lower()
        hit = False
        for ident, rec in state.items():
            if (pl in ident.lower() or pl in str(rec.get("server", "")).lower()
                    or pl in str(rec.get("raw", "")).lower()):
                matched[ident] = rec
                hit = True
        # trash archive lines (raw links; match by substring or parsed ident)
        tdir = _layout.trash_dir(cfg)
        if tdir.exists():
            for tf in sorted(tdir.glob("*.txt")):
                try:
                    lines = tf.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                kept, dropped = [], 0
                for ln in lines:
                    if not ln.strip():
                        continue
                    _id = None
                    try:
                        _cfgd = _parser.parse(ln.strip())
                        _id = store.ident(_cfgd) if _cfgd else None
                    except Exception:                    # noqa: BLE001
                        _id = None
                    if (_id and _id in matched) or pl in ln.lower():
                        dropped += 1
                        hit = True
                    else:
                        kept.append(ln)
                if dropped:
                    trash_hits += dropped
                    if tf in trash_plan:
                        # second pattern on same file: plan from prior kept set
                        prev = trash_plan[tf]
                        trash_plan[tf] = [x for x in prev
                                          if x in kept or pl not in x.lower()]
                    else:
                        trash_plan[tf] = kept
        pat_hit[pat] = hit
        if not hit:
            misses.append(pat)
    # pinned carrier?
    mp = Path(data) / "meta-tun2.json"
    pin = {}
    if mp.exists():
        try:
            pin = (json.loads(mp.read_text(encoding="utf-8")) or {}).get("carrier") or {}
        except Exception:                                # noqa: BLE001
            pin = {}
    pin_hit = bool(pin) and (
        pin.get("ident") in matched
        or any(pat.lower() in str(pin.get("server", "")).lower()
               or pat.lower() in str(pin.get("ident", "")).lower()
               for pat in patterns))
    nothing = not matched and not trash_hits and not pin_hit

    def _report(verb_pool, verb_trash, verb_pin):
        for pat in patterns:
            print(f"  {verb_pool} pattern {pat!r}: "
                  + ("matched" if pat_hit[pat] else "NO MATCH"))
        for ident, rec in sorted(matched.items()):
            print(f"  {verb_pool} {rec.get('server')}:"
                  f"{rec.get('server_port')} [{rec.get('type')}] "
                  f"({ident[:8]}\u2026) [pool]")
        if trash_hits:
            print(f"  {verb_trash} {trash_hits} line(s) from the "
                  f"trash archive")
        if pin_hit:
            print(f"  {verb_pin} carrier {pin.get('server')}:"
                  f"{pin.get('server_port')}")

    if dry_run:
        _report("would forget", "would purge", "would unpin")
        if misses:
            print(f"forget: no match for: {', '.join(misses)}", file=sys.stderr)
        return 1 if misses else 0
    if nothing:
        _report("forgot", "purged", "unpinned")
        if misses:
            print(f"forget: no match for: {', '.join(misses)}", file=sys.stderr)
        return 1 if misses else 0
    # complete purge => confirmation (2.9.11)
    if not yes:
        if not sys.stdin.isatty():
            print("forget: refusing to purge without confirmation in a "
                  "non-interactive terminal \u2014 re-run with --yes to "
                  "skip the prompt, or --dry-run to preview first.",
                  file=sys.stderr)
            return 2
        print("  about to forget, everywhere, with no undo:")
        _report("forget", "purge", "unpin")
        q = (f"Purge {len(matched)} pool node(s), {trash_hits} trash "
             f"line(s)" + (" and unpin the carrier" if pin_hit else "")
             + "? [y/N] ")
        if not confirm_purge(q):
            print("forget: aborted \u2014 nothing forgotten.")
            return 1
    _report("forgot", "purged", "unpinned")
    if misses:
        print(f"forget: no match for: {', '.join(misses)}", file=sys.stderr)
    for ident in matched:
        state.pop(ident, None)
    if matched:
        store.save(sp, state)
        output.refresh_pool(Path(data), state, cfg)
    for tf, kept in trash_plan.items():
        if kept:
            store.write_private_text(tf, "\n".join(kept) + "\n")
        else:
            try:
                tf.unlink()
            except OSError:
                pass
    if pin_hit:
        try:
            doc = json.loads(mp.read_text(encoding="utf-8")) or {}
        except Exception:                                # noqa: BLE001
            doc = {}
        doc.pop("carrier", None)
        mp.write_text(json.dumps(doc, ensure_ascii=False, indent=1),
                      encoding="utf-8")
    return 1 if misses else 0


_PROFILE_RE = r"[A-Za-z0-9][A-Za-z0-9._-]*"


def cmd_profile(cfg, args):
    """`gozar profile list|new|rm` — pool-profile lifecycle (2.9.11).

    Creation is implicit in normal use (first `--profile NAME` run makes
    the dir), but `new` creates it explicitly; `rm` deletes the profile
    directory after confirmation (a complete purge \u2014 the shared
    trash/ archive at the root is NOT touched). The default profile is
    the data root itself and cannot be removed here.
    """
    import re as _re
    import shutil as _shutil
    from ... import layout as _layout
    sub = getattr(args, "profile_cmd", None) or "list"
    root = _layout.data_root(cfg)
    prof_root = root / "profiles"
    if sub == "list":
        def _count(_d):
            try:
                return len(store.load(_d / "state.json"))
            except Exception:                            # noqa: BLE001
                return 0
        print(f"  profiles under {prof_root} (default = the data root itself):")
        print(f"    {'default':<14} {_count(root):>4} node(s)   {root}")
        if prof_root.exists():
            for d in sorted(x for x in prof_root.iterdir() if x.is_dir()):
                print(f"    {d.name:<14} {_count(d):>4} node(s)   {d}")
        else:
            print("    (no named profiles yet \u2014 create one with "
                  "`gozar profile new NAME` or any `--profile NAME` run)")
        return 0
    name = (getattr(args, "name", "") or "").strip()
    if not name or not _re.fullmatch(_PROFILE_RE, name):
        print(f"profile: bad profile name {name!r} (letters, digits, "
              "'.', '_' and '-' only; no paths)", file=sys.stderr)
        return 2
    pdir = prof_root / name
    if sub == "new":
        if name == "default":
            print("profile: 'default' is the data root itself \u2014 it "
                  "always exists; nothing to create.", file=sys.stderr)
            return 2
        store.ensure_private_dir(pdir)
        print(f"  profile '{name}' ready at {pdir}")
        print(f"  use it with:  gozar --profile {name} discover"
              f"   (or GOZAR_PROFILE={name})")
        return 0
    if sub == "rm":
        if name == "default":
            print("profile: refusing to remove 'default' \u2014 that is "
                  "the data root itself (" + str(root) + "). Remove the "
                  "whole data dir deliberately with -o pointed elsewhere "
                  "if that is really what you want.", file=sys.stderr)
            return 2
        if not pdir.exists():
            print(f"profile: no such profile {name!r} ({pdir})",
                  file=sys.stderr)
            return 1
        n = len(store.load(pdir / "state.json"))
        if not getattr(args, "yes", False):
            if not sys.stdin.isatty():
                print("profile rm: refusing to delete without "
                      "confirmation in a non-interactive terminal \u2014 "
                      "re-run with --yes to skip the prompt.",
                      file=sys.stderr)
                return 2
            q = (f"Delete profile '{name}' ({pdir}, {n} node(s)) "
                 f"entirely? The shared trash/ archive is kept. [y/N] ")
            if not confirm_purge(q):
                print("profile rm: aborted \u2014 profile kept.")
                return 1
        _shutil.rmtree(pdir)
        print(f"  removed profile '{name}' ({pdir}); the shared "
              f"trash/ archive was kept.")
        return 0
    print(f"profile: unknown action {sub!r}", file=sys.stderr)
    return 2
