"""cli.shared — what every command shares: paths, output writing, prune+archive, engine gate (2.9.3 split of cli.py)."""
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

from .. import connect, live, output, store as store
from .. import discover as ct
from .. import doctor
from ..config import load_config, apply_preset, HARD_MODE, resolve_data_dir
from ..display import _print_run_table

log = logging.getLogger("bot")



DEFAULT_CONFIG = "config.json"
PROTO_ALIASES = {"ss": "shadowsocks", "hy2": "hysteria2"}
def cfg_for_test(cfg: dict) -> dict:
    """Convert the CLI config into the format discover expects."""
    from .. import discover as _ct
    _ct.PROBE_MODE[0] = cfg.get("probe_mode", "auto")
    c = dict(cfg)
    targets = c.get("targets", []) or []
    c["target_url"] = list(targets)
    return c
def _paths(cfg):
    """The one place a command learns where the pool lives.

    Before this, "data_dir" was a literal "data" — the pool followed you into
    whatever directory you ran gozar from, and `gozar discover` in /work wrote
    there while `gozar list` in ~ read somewhere else. Now the answer comes from
    config.resolve_data_dir(): $GOZAR_DATA_DIR -> cfg["data_dir"] -> the
    per-user data dir.
    """
    from .. import layout as _layout
    data = store.ensure_private_dir(_layout.profile_dir(cfg))
    return data, _layout.state_path(cfg)
def confirm_purge(question: str) -> bool:
    """Yes/no gate for irreversible purges (`forget`, `profile rm`, 2.9.11).

    Interactive terminal: ask, default No. Non-interactive stdin: False —
    scripts must pass --yes explicitly; a prompt in a pipe would hang or,
    worse, consume piped data as consent. The caller prints the refusal.
    """
    if not sys.stdin.isatty():
        return False
    try:
        ans = input(question).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans in ("y", "yes")


_speed_filtered = live.speed_filtered  # canonical home: live.py (2.9.2)
def _write_outputs(cfg, state, meta):
    """Select and write best/bak/gen under the DEFAULT rule: alive and usable.

    Order of authority:
      1. the measurement (alive_now, page_ok, exit proof) — never negotiable
      2. the targets — target-OK nodes rank first and `.ok.txt` holds only them
      3. speed — orders two nodes that both earned their place, decides nothing

    The old code called `write_files(require_target=bool(cfg["targets"]))`, so a
    line where the target was blocked produced EMPTY best/bak while 8 nodes were
    demonstrably alive (the 2026-11-15 report). Now a node that carries traffic
    is never thrown away for missing one URL; it is simply ranked lower, and the
    strict list is one flag away (`require_target=True` / `--strict-target`).
    """
    from .. import live
    data, _ = _paths(cfg)
    # 2.9.6 (debug F7): an incidental rewrite (pick exit, hop-adjacent
    # writes) must not silently shrink a pool built with a bigger quota
    # than the default. Unless the user explicitly set a quota this run
    # (flag or config file), never write FEWER best/bak lines than the
    # files already on disk hold.
    if not cfg.get("_quota_explicit"):
        for _gk, _fn in (("best_n", "best.txt"), ("bak_n", "bak.txt")):
            try:
                _existing = sum(
                    1 for _ln in (data / _fn).read_text(
                        encoding="utf-8", errors="ignore").splitlines()
                    if _ln.strip() and not _ln.startswith("#"))
            except Exception:                            # noqa: BLE001
                _existing = 0
            if _existing > int(cfg.get(_gk) or 0):
                cfg[_gk] = _existing
    # 2.9.2: selection lives in ONE place now (live.choose_lists) \u2014 the
    # mid-run flush in discover used to carry a drifting copy of this block.
    sel = live.choose_lists(state, cfg)
    best_recs, bak_recs = sel["best"], sel["bak"]
    # gen before strict/speed filtering: only for explaining an empty best
    # in the warnings below (the file gets sel["gen"], computed after them).
    gen_recs = sel["gen_pre"]
    degraded = sel["degraded"]

    if degraded:
        log.warning("No node passed every target — best/bak were filled from the "
                    "live pool because list_fallback is on. Treat them as "
                    "unproven.")
    elif not best_recs and not bak_recs and gen_recs:
        _tally: dict[str, int] = {}
        for _r in gen_recs:
            for _u, _v in (_r.get("targets_now") or {}).items():
                if isinstance(_v, dict) and not _v.get("ok"):
                    _host = _u.split("/")[2] if "://" in _u else _u
                    _why = _v.get("security") or (
                        f"http_{_v.get('status')}" if _v.get("status") else "error/timeout")
                    _tally[f"{_host} ({_why})"] = _tally.get(f"{_host} ({_why})", 0) + 1
        _top = "; ".join(f"{k} x{n}" for k, n in
                         sorted(_tally.items(), key=lambda kv: -kv[1])[:3])
        log.warning("0 of %d alive nodes passed every target, so best/bak are "
                    "EMPTY by design: the alive pool is in %s/gen.txt "
                    "(connect with `--from gen`). Top target failures: %s. "
                    "Check whether the target itself is blocked on your line: "
                    "`gozar doctor`, or `gozar config --doctor`.",
                    len(gen_recs), data, _top or "no per-target detail recorded")
    elif not best_recs and not bak_recs:
        log.warning("No node survived this run: 0 passed a target and 0 are "
                    "usable alive nodes. Nothing was written over your previous "
                    "list unless the run says so. Try `gozar doctor` or "
                    "`gozar calibrate`.")
    meta = dict(meta or {})
    if degraded:
        meta["best_degraded"] = True
    output.write_records(data, best_recs, bak_recs, state, meta,
                         gen_recs=sel["gen"])
    output.write_target_list(data, [r for r in (best_recs + bak_recs)
                                    if store.proved_now(r)])
    return best_recs, bak_recs
def load_or_reset_state(cfg, state_path):
    """Load the pool, or start a fresh one when the user asked for that.

    `discover` on an existing pool is a REFRESH (the old behaviour), but once a
    pool has accumulated dead ghosts it is useful to start over without deleting
    files by hand: `--reset` ARCHIVES the old state instead of destroying it,
    because golden pins and the run history live in it.
    """
    if cfg.get("_reset_requested"):
        old = store.load(state_path)
        if old:
            stamp = time.strftime("%Y%m%d-%H%M%S")
            arch = state_path.with_name(f"state-archived-{stamp}.json")
            try:
                state_path.replace(arch)
                log.warning("--reset: moved %d stored node(s) to %s",
                            len(old), arch.name)
            except Exception as e:  # noqa: BLE001
                log.warning("--reset: could not archive state (%s)", e)
        return {}
    return store.load(state_path)
def _require_engine():
    """Fail before a run starts, not after 1,400 nodes were probed.

    Without this, a machine with no sing-box spent minutes fetching and probing
    candidates and then reported "0 nodes alive" — the tool blaming the pool for
    a missing dependency. Exit code 2 = "cannot run", distinct from 3 = "ran,
    nothing passed" and 0 = "good".
    """
    from .. import engines as E
    found = E.find_binary("sing-box")
    if found is not None:
        return found
    log.error("the testing engine (sing-box) is not installed — nothing can be tested")
    print("\n" + E.INSTALL_HINTS + "\n", file=sys.stderr)
    raise SystemExit(2)
def _tun2_pin(data):
    """The carrier block pinned by the last tun2 run (meta-tun2.json), or
    None. Reused across runs so tun2 verdicts stay comparable until the
    carrier actually fails validation (2.7.7)."""
    mp = Path(data) / "meta-tun2.json"
    if not mp.exists():
        return None
    try:
        return (json.loads(mp.read_text(encoding="utf-8")) or {}).get("carrier")
    except Exception:                                    # noqa: BLE001
        return None
def _tun2_warn_change(pin, meta):
    if pin and meta and pin.get("ident") and meta.get("ident") \
            and pin["ident"] != meta["ident"]:
        log.warning("carrier CHANGED: pinned %s:%s -> %s:%s. Old tun2 "
                    "verdicts were earned through the pinned carrier "
                    "(per-record via_carrier stamps); new ones will be "
                    "earned through the new path.",
                    pin.get("server"), pin.get("server_port"),
                    meta.get("server"), meta.get("server_port"))
def _prune_archive(cfg, state, root=None):
    """prune + archive confirmed dead into trash/ (2.9.1).

    The one ending every mutating command shares: corpses leave
    state.json the same run they die and land in the revive-able
    archive instead of lingering as tier=dead records.

    2.9.16: `root` overrides the archive root — tun2 (via-carrier) states
    pass their tun2-work dir so path-specific deaths archive into
    tun2-work/trash and NEVER into the main pool's dead list: a node that
    fails THROUGH one carrier may be perfectly alive on our direct line
    (and vice versa), so the verdict is not the node's to carry."""
    from .. import archive as _archive
    from .. import layout as _layout
    root = Path(root) if root else _layout.data_root(cfg)
    # Sweep BEFORE prune: prune silently drops fails>=N & successes<=2 (and
    # aged-out records) — a once-proved raw link must reach trash/ first,
    # never vanish unarchived. Trash trouble must never break a run.
    try:
        state, moved = _archive.sweep_dead(root, state, cfg)
        if moved:
            log.info("archived %d dead node(s) to %s — revive them later with "
                     "`gozar revive`", len(moved), _archive.trash_root(root))
    except Exception:                                # noqa: BLE001
        log.warning("dead-node archive failed (run continues)", exc_info=True)
    state = store.prune(state, cfg.get("prune_failures", 6))
    return state


async def find_carrier_keyed(cfg, state, **kw):
    """find_carrier with live terminal keys (2.9.7): during the hunt the
    best-so-far carrier is printed as it improves, and Ctrl+T stops the
    search and takes it. Non-TTY runs are plain find_carrier (the key
    reader simply never starts)."""
    from .. import carrier as _carrier_mod
    from ..ui.keys import KeyReader
    _sink = kw.pop("pin_choice_sink", None)   # 2.9.16: caller-visible choice log
    take = asyncio.Event()
    best = {"meta": None}

    def _on_best(cfgd, meta, is_fallback):
        cur = best["meta"]

        def _key(_m, _fb):
            # good beats slow fallback; then fastest payload; target_ok as
            # a preference signal; latency last (2.9.13)
            return (1 if _fb else 0, -(float(_m.get("load_kbps") or 0)),
                    0 if _m.get("target_ok") else 1,
                    _m.get("latency_ms") or 99999)
        if cur is None or _key(meta, is_fallback) < _key(cur, cur.get("_fallback")):
            best["meta"] = dict(meta, _fallback=is_fallback)
            print(f"  [best so far] {meta.get('server')}:{meta.get('server_port')} "
                  f"{meta.get('latency_ms')}ms "
                  f"@{round(meta.get('load_kbps') or 0)}KB/s"
                  + (" (slow fallback)" if is_fallback else "")
                  + " — Ctrl+T to take it now", flush=True)

    def _on_key(k):
        if k == "ctrl+t":
            if best["meta"] is None:
                print("  Ctrl+T: no qualifying carrier yet — keep waiting",
                      flush=True)
            else:
                print("  Ctrl+T — taking the best-so-far, stopping the search",
                      flush=True)
                take.set()

    reader = KeyReader(asyncio.get_running_loop(), _on_key)
    started = reader.start()

    def _slow_pin_choice(meta):
        # 2.9.13: a proved-but-slow pin is the user's call in a terminal
        # (y keep / f find / n abort); --hard or a pipe keeps it with a
        # warning \u2014 a carrier that demonstrably carries the connection is
        # never silently thrown away for speed on a weak line.
        # 2.9.16: SOFT pins (echo+page OK, payload proof incomplete) take
        # the same path with honest wording \u2014 they are working tunnels
        # measured at a bad moment, not slow proved ones.
        def _done(_c):
            if _sink is not None:
                _sink.append(_c)
            return _c
        _srv = f"{meta.get('server')}:{meta.get('server_port')}"
        _kbps = round(float(meta.get("load_kbps") or 0))
        _desc = (f"payload proof incomplete ({meta.get('why')})"
                 if meta.get("soft") else f"slow ({_kbps}KB/s)")
        if cfg.get("hard") or cfg.get("preset") == "hard":
            print(f"  pinned carrier {_srv} is {_desc} \u2014 hard "
                  "mode: keeping it (search with --repick-carrier)", flush=True)
            return _done("keep")
        if not sys.stdin.isatty():
            print(f"  pinned carrier {_srv} is {_desc} \u2014 keeping "
                  "it; use --repick-carrier to search for a better one",
                  flush=True)
            return _done("keep")
        while True:
            if started:
                reader.stop()
            try:
                ans = input(
                    f"  pinned carrier {_srv} works but is {_desc}.\n"
                    "  [y] keep it and continue \u00b7 [f] find a better one "
                    "\u00b7 [n] abort: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                ans = "n"
            finally:
                if started:
                    reader.start()
            if ans in ("y", "yes", ""):
                return _done("keep")
            if ans in ("f", "find"):
                return _done("find")
            if ans in ("n", "no"):
                return _done("abort")
            print("  please answer y, f or n", flush=True)

    kw.setdefault("slow_pin_choice", _slow_pin_choice)
    try:
        return await _carrier_mod.find_carrier(
            cfg, state, take_event=take, on_best=_on_best, **kw)
    finally:
        if started:
            reader.stop()


def find_carrier_keyed_sync(cfg, state, **kw):
    """Sync wrapper for one-shot commands (hop find): asyncio.run(...)."""
    return asyncio.run(find_carrier_keyed(cfg, state, **kw))


def load_bot_config(path: str, preset: str | None = None) -> dict:
    cfg = load_config(path, preset=preset)
    # Normalize protocol aliases so filtering matches parser type names
    cfg["protocols"] = [PROTO_ALIASES.get(p, p) for p in
                        (cfg.get("protocols") or [])]
    # Normalize target_url / targets into a list
    targets = cfg.get("targets") or []
    if isinstance(targets, str):
        targets = [targets]
    if cfg.get("target_url") and cfg["target_url"] not in targets:
        targets.insert(0, cfg["target_url"])
    cfg["targets"] = [t for t in targets if t and str(t).strip()]
    # mode is explicit so every command can print it: target vs liveness-only
    cfg.setdefault("target_mode", "target" if cfg["targets"] else "liveness")
    # 2.9.6 (debug F7): remember whether the USER set a list quota in their
    # config file — _write_outputs preserves on-disk list sizes otherwise.
    _raw = {}
    try:
        _raw = json.loads(Path(path).read_text(encoding="utf-8")) if path else {}
        if not isinstance(_raw, dict):
            _raw = {}
    except Exception:                                    # noqa: BLE001
        _raw = {}
    cfg["_quota_explicit"] = any(
        k in _raw for k in ("best_n", "fast_n", "bak_n", "backup_n"))
    return cfg


def apply_overrides(cfg: dict, args) -> dict:
    """Apply command-line options on top of config file values.

    Order: defaults -> config.json -> preset (--hard) -> explicit flags.
    A preset is a bundle, so it must beat config.json (which is often a
    `calibrate --write` dump); an explicit flag must beat the bundle.
    """
    def g(name, default=None):
        return getattr(args, name, default)

    if g("hard", False):
        _replaced = {k: (cfg.get(k), v) for k, v in HARD_MODE.items()
                     if k != "profiles" and cfg.get(k) != v}
        cfg = dict(cfg)
        cfg.update({k: v for k, v in HARD_MODE.items() if k != "profiles"})
        cfg["preset"] = "hard"
        log.warning("HARD MODE — filtered/throttled line preset applied "
                    "(concurrency=%s, batch=%s, probe=%s, timeouts=%s/%ss)",
                    cfg["test_concurrency"], cfg["batch_size"],
                    cfg["probe_mode"], cfg["timeout"], cfg["target_timeout"])
        for k, (was, now) in _replaced.items():
            log.warning("  %s: %s -> %s (was in config.json)", k, was, now)
    if getattr(args, "no_target", False):
        # explicit liveness-only mode: ignore the config's targets entirely
        cfg["targets"] = []
        cfg["target_mode"] = "liveness"
    elif g("targets"):
        # -t is repeatable AND accepts comma-separated lists; no artificial cap
        flat: list[str] = []
        for item in g("targets"):
            for part in str(item).replace(",", " ").split():
                part = part.strip()
                if part:
                    flat.append(part)
        if flat:
            cfg["targets"] = flat
            cfg["target_mode"] = "target"
        else:
            # `-t ''` -> liveness-only, same as --no-target
            cfg["targets"] = []
            cfg["target_mode"] = "liveness"
    if g("best_n") is not None:
        cfg["best_n"] = g("best_n")
        cfg["fast_n"] = g("best_n")        # -n is the fast target
    if g("fast_n") is not None:
        cfg["fast_n"] = g("fast_n")
    if g("best_n") is not None or g("fast_n") is not None or g("bak_n") is not None:
        cfg["_quota_explicit"] = True
    if g("conn_n") is not None:
        cfg["conn_n"] = g("conn_n")
    if g("bak_n") is not None:
        cfg["bak_n"] = g("bak_n")
    if g("protocols"):
        cfg["protocols"] = [PROTO_ALIASES.get(p.strip(), p.strip()) for p in
                            g("protocols").split(",") if p.strip()]
    if g("baseline_ms") is not None:
        cfg["baseline_ms_override"] = g("baseline_ms")
    if g("fast_max_ms") is not None:
        cfg["fast_max_ms"] = g("fast_max_ms")
    if g("via_carrier"):
        cfg["_via_carrier"] = True
    if g("carrier_file"):
        cfg["_carrier_file"] = g("carrier_file")
    if g("carrier_max_ms") is not None:
        cfg["carrier_max_ms"] = g("carrier_max_ms")
    if g("carrier_find") is not None:
        cfg["carrier_find_n"] = g("carrier_find")
    if g("repick_carrier"):
        cfg["_repick_carrier"] = True
    if g("strict"):
        cfg["_hop_strict"] = True
    if g("carrier_from_pool") is not None:
        cfg["_carrier_from_pool"] = g("carrier_from_pool")
    if g("fast_factor") is not None:
        cfg["fast_factor"] = g("fast_factor")
    if g("min_speed_ms") is not None:
        # --min-speed is a REAL throughput floor in KB/s (measured on the proof
        # page). It used to write a latency ceiling here, which is a different
        # thing: latency has its own flags (--fast-max / --bak-max).
        cfg["min_kbps"] = g("min_speed_ms")
    if g("backup_max_ms") is not None:
        cfg["backup_max_ms"] = g("backup_max_ms")
    if g("test_concurrency") is not None:
        cfg["test_concurrency"] = g("test_concurrency")
    if g("probe_concurrency") is not None:
        cfg["probe_concurrency"] = g("probe_concurrency")
    if g("max_per_proto") is not None:
        cfg["max_per_proto"] = g("max_per_proto")
    if g("max_per_subnet") is not None:
        cfg["max_per_subnet"] = g("max_per_subnet")
    if g("require_target"):
        cfg["require_target"] = True
    if g("list_mode"):
        cfg["list_mode"] = g("list_mode")
    if g("reset"):
        cfg["_reset_requested"] = True
    if g("timeout") is not None:
        cfg["timeout"] = g("timeout")
    if g("target_timeout") is not None:
        cfg["target_timeout"] = g("target_timeout")
    if g("startup_delay") is not None:
        cfg["startup_delay"] = g("startup_delay")
    if g("verify_ssl"):
        cfg["verify_ssl"] = True
    if g("no_verify_ssl"):
        cfg["verify_ssl"] = False
    if g("no_exit_proof"):
        cfg["verify_exit_ip"] = False
    if g("strict_exit"):
        cfg["verify_exit_ip"] = True
        cfg["strict_exit_proof"] = True
    if g("data_dir"):
        cfg["data_dir"] = g("data_dir")
    # anti rate-limit:
    if g("pace_ms") is not None:
        cfg["test_pace_ms"] = g("pace_ms")
        cfg["probe_pace_ms"] = g("pace_ms")
    if getattr(args, "no_probe", False):
        cfg["probe_mode"] = "off"
    if g("probe_mode"):
        cfg["probe_mode"] = g("probe_mode")
    if g("breaker_on"):
        # The breaker is ON by default (test_breaker_streak / probe_breaker_window
        # in config.py). The flag is kept so old scripts do not break, but it no
        # longer forces a different, undocumented threshold.
        cfg["breaker_ack"] = True
    if g("cdn_only"):
        cfg["cdn_only"] = True
    if g("open_sni"):
        cfg["open_sni"] = True
    if g("safe_ports"):
        cfg["safe_ports"] = True
    if g("import_files"):
        cfg["import_files"] = list(g("import_files"))
    if g("domestic_only"):
        cfg["domestic_only"] = True
    if g("latency_basis"):
        cfg["latency_basis"] = g("latency_basis")
    if g("prune_failures") is not None:
        cfg["prune_failures"] = g("prune_failures")
    if g("check_interval") is not None:
        cfg["check_interval"] = g("check_interval")
    if g("discover_interval") is not None:
        cfg["discover_interval"] = g("discover_interval")
    return cfg


def _flag(cfg, name, default=False):
    """Read a private run-flag (`_engine_force`, `_reset_requested`, ...).

    cfg is a dict everywhere in gozar, but a couple of code paths and older
    call sites hand in an object. Reading the dict key *or* the attribute in one
    place means a flag can never be silently dropped again — which is exactly
    how `--reinstall` ended up doing nothing on 2026-11-27.
    """
    if cfg is None:
        return default
    try:
        if name in cfg:
            return cfg[name]
    except TypeError:                       # not a mapping
        pass
    return getattr(cfg, name, default)
