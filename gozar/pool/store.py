"""Persistent state for modern-protocol configs.

Freshness contract (added after the "check shows a stale pool" report):
every record carries `last_check` + `alive_now` + `last_result`, so the UI can
always tell "connected right now" from "this is an old number".

RESILIENCE (2026-11-14, the "changed SIM, pool vanished" report): a verdict is
measured on ONE line at ONE moment, and lines differ wildly (CGNAT bursts, DPI
reset storms, lossy radio). One failed attempt on a new line is therefore
evidence, not a verdict: a PROVEN node (successes>=1) that fails below
`fail_demote_after` consecutive times becomes `suspect` — it keeps its last-good
tier/latency/target verdict, visibly marked `?`, and stays connectable (pick
re-verifies before connecting). Only at the threshold does it become `dead`.
Records also remember on which line(s) they were proven (`ok_lines`), so
"works on ADSL, fails on this SIM right now" is a statement the UI can make
instead of a mystery. Hard failures (leak) still demote immediately.
"""
from __future__ import annotations
import contextlib
import hashlib
import json
import logging

log = logging.getLogger(__name__)
import os
import sys
import time
from collections import Counter
from pathlib import Path


def ident(cfg: dict) -> str:
    """Stable unique key for a config (independent of label/order)."""
    key = "|".join(str(cfg.get(k, "")) for k in (
        "type", "server", "server_port", "uuid", "password", "method", "flow"))
    # Connection-relevant parameters
    tls = cfg.get("tls") or {}
    key += f"|{tls.get('server_name','')}|{bool(tls.get('reality'))}"
    tr = cfg.get("transport") or {}
    key += f"|{tr.get('type','')}|{tr.get('path','')}"
    return hashlib.sha1(key.encode()).hexdigest()[:16]


def ensure_private_dir(d) -> Path:
    """mkdir the data dir private (0700) when we create it (2.9.0).

    Only a directory WE create gets chmodded: an existing directory the
    user pointed us at (e.g. `.` via GOZAR_DATA_DIR=.) keeps its own perms.
    The files inside are 0600 via write_private_text regardless."""
    d = Path(d)
    existed = d.exists()
    d.mkdir(parents=True, exist_ok=True)
    if not existed:
        try:
            d.chmod(0o700)
        except OSError:
            pass
    return d


def write_private_text(path, text: str) -> None:
    """Write a credential-bearing file 0600 regardless of umask (2.9.0)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def _copy_private(src, dst) -> None:
    data = Path(src).read_bytes()
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


@contextlib.contextmanager
def _write_lock(path: Path):
    """Exclusive flock around ONE save (2.9.0): two gozar processes saving
    the pool at the same moment must not interleave tmp->replace and lose
    a save. The lock lives only for the write (milliseconds) and the OS
    releases it if the holder dies, so it can never go stale. Non-POSIX
    builds degrade to no lock instead of failing."""
    try:
        import fcntl
    except ImportError:
        yield
        return
    try:
        fd = os.open(path.with_suffix(".lock"), os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        yield
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _load_one(path: Path) -> dict | None:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except Exception:                                # noqa: BLE001
        return None
    return d if isinstance(d, dict) else None


def load(path: Path) -> dict:
    """Load the pool. A corrupt main file falls back to the `.bak` every
    save keeps (2.9.0) — loudly, instead of the old silent `{}` that made
    a torn write look like an empty pool. Nothing on disk is touched."""
    path = Path(path)
    d = _load_one(path) if path.exists() else None
    if d is not None:
        return d
    bak = path.with_suffix(".bak")
    if bak.exists():
        d = _load_one(bak)
        if d is not None:
            log.warning("%s is missing or corrupt — restored the pool "
                        "from its backup (%s). The next save rebuilds the "
                        "main file.", path, bak)
            return d
    if path.exists():
        log.warning("%s is corrupt and no usable backup exists — "
                    "starting with an empty pool.", path)
    return {}


def save(path: Path, state: dict) -> None:
    """Atomically replace the pool file, keeping the previous contents as
    `state.bak` (0600) so a torn/corrupt main file stays recoverable
    (2.9.0)."""
    path = Path(path)
    ensure_private_dir(path.parent)
    with _write_lock(path):
        tmp = path.with_suffix(".tmp")
        write_private_text(tmp, json.dumps(state, ensure_ascii=False, indent=1))
        if path.exists():
            try:
                _copy_private(path, path.with_suffix(".bak"))
            except OSError:
                pass
        tmp.replace(path)


def tier_for(latency: float | None, fast_thr: float, backup_max: float,
             target_ok: bool | None = None, total_target_ok: int = 0) -> str:
    if latency is None:
        return "unknown"
    if latency > backup_max:
        return "slow"
    # Category 3: Alive and within acceptable latency, but target check failed
    if target_ok is False and total_target_ok < 1:
        return "general"
    if latency <= fast_thr:
        return "fast"
    return "backup"


def is_dead(r: dict) -> bool:
    """True when the node failed its most recent check (golden pins exempt)."""
    if r.get("golden"):
        return False
    return r.get("alive_now") is False or r.get("tier") == "dead"


def target_ok_count(rec: dict) -> int:
    """How many target passes this record has accumulated (any time in its life)."""
    v = rec.get("target_ok")
    if isinstance(v, bool):
        return 1 if v else 0
    return int(v or 0)


def target_now(rec: dict) -> bool:
    """Did the node pass the configured targets in its MOST RECENT check?

    This is the only value selection may use. `target_ok` is a lifetime
    counter for statistics; a single pass months ago must never keep a node in
    `best` after today's target check failed (report: "not target-driven").
    Records written before the freshness contract are treated honestly:
    - explicit `target_ok_now` wins,
    - otherwise a dead record has no live proof,
    - otherwise fall back to the lifetime count (legacy behaviour).
    """
    if "target_ok_now" in rec:
        if rec.get("target_ok_now") is None:
            # liveness-only record: there is no target verdict to honour, so a
            # target-requiring selection must NOT treat it as passing.
            return False
        return bool(rec.get("target_ok_now"))
    if rec.get("alive_now") is False or rec.get("tier") == "dead":
        return False
    return target_ok_count(rec) >= 1


def load_now(rec: dict) -> bool | None:
    """Did the load proof pass in the node's MOST RECENT check?
    None = the proof did not run (unknown, not failed) — selection treats
    it as neutral, exactly like a liveness-only target verdict."""
    return rec.get("load_ok_now")


def proved_now(rec: dict) -> bool:
    """List-grade proof, FRESH: targets passed AND no thin-body/load failure.

    `target_now` alone is the headers-and-prefix verdict; since 2.7.3 a node
    only earns best/bak/ok.txt when it also carried a full payload to EOF
    (`load_ok_now is not False`) and opened a real page. A load proof that
    never ran (None, e.g. load_proof disabled) stays neutral — the evidence
    gate simply cannot convict it.
    """
    # 2.9.1: a suspect's proof is by definition NOT fresh (its last check
    # failed), so it leaves every pool list until it re-proves — it stays
    # in state.json (and visible in `pick`, marked ?) but never in
    # best/bak/gen. Golden pins are exempt: the user pinned them knowingly.
    return bool(target_now(rec)
                and rec.get("load_ok_now") is not False
                and rec.get("page_ok") is not False
                and (not rec.get("suspect") or rec.get("golden")))


def quarantined_on(rec: dict, line_ip: str | None, now: int | None = None,
                   window_sec: int = 0) -> bool:
    """True when this record hard-failed on THIS line inside the quarantine
    window (the silent-blackhole pattern): re-testing it there only spends
    the line's patience. `fail_lines` maps line IP -> last hard-fail ts."""
    if not line_ip or not window_sec:
        return False
    ts = (rec.get("fail_lines") or {}).get(line_ip)
    if not ts:
        return False
    return (int(time.time()) if now is None else now) - ts < window_sec


#: consecutive failures before a proven node is demoted to `dead`
#: (config `fail_demote_after` overrides; 1 = the pre-2026-11-14 behaviour).
FAIL_DEMOTE_AFTER = 2
#: failure codes that are never "one bad moment" — evidence is decisive now.
_HARD_FAIL_CODES = frozenset({"leak", "invalid_config", "singbox_start"})


def _demote_threshold(rec: dict, fail_threshold: int | None) -> int:
    if fail_threshold is not None:
        return max(1, int(fail_threshold))
    return FAIL_DEMOTE_AFTER


def _apply_fail(rec: dict, reason: str, leak: bool = False,
                result_code: str | None = None,
                fail_threshold: int | None = None,
                line_ip: str | None = None, line_loc: str | None = None) -> None:
    """Shared bookkeeping for a failed check (real test or probe).

    Soft-fail first (see module docstring): a proven node below the demote
    threshold keeps its last-good tier/latency/target verdict and is marked
    `suspect`, so a single noisy attempt — a dropped SYN burst on mobile, a
    DPI reset storm right after a SIM change — cannot erase a node that
    connects fine. At the threshold (or immediately for a never-proven record
    or a hard failure like a leak) the old hard behaviour applies unchanged.
    """
    now = int(time.time())
    rec["checks"] = rec.get("checks", 0) + 1
    rec["consecutive_fails"] = rec.get("consecutive_fails", 0) + 1
    rec["last_check"] = now
    rec["last_fail"] = now
    rec["last_result"] = result_code or "dead"
    rec["last_error"] = (reason or "no answer")[:120]
    if line_ip:
        rec["last_fail_line"] = line_ip
        if line_loc:
            rec["last_fail_line_loc"] = line_loc
        # per-line failure memory (mirror of ok_lines): the quarantine uses
        # this to stop re-burning endpoints this line already blackholed.
        _fl = dict(rec.get("fail_lines") or {})
        _fl[line_ip] = now
        rec["fail_lines"] = dict(
            sorted(_fl.items(), key=lambda kv: -kv[1])[:8])
    if leak:
        rec["leak"] = True
        rec["leak_seen"] = now
    proven = rec.get("successes", 0) >= 1
    hard = leak or (result_code in _HARD_FAIL_CODES)
    if (proven and not hard
            and rec["consecutive_fails"] < _demote_threshold(rec, fail_threshold)):
        # SUSPECT, not dead: keep the last-good evidence (tier, latency,
        # target_ok_now, exit proof) exactly as it was, mark the doubt.
        if not rec.get("suspect"):
            rec["suspect_since"] = now
        rec["suspect"] = True
        return
    rec.pop("suspect", None)
    rec.pop("suspect_since", None)
    rec["alive_now"] = False
    if "target_ok_now" in rec or rec.get("target_ok"):
        rec["target_ok_now"] = False
    # A dead node must never present its old latency as a current measurement.
    rec["latency"] = None
    if rec.get("tier") != "dead":
        rec["last_tier"] = rec.get("tier")
    rec["tier"] = "dead"
    rec["exit_verified"] = False


def mark_failed(state: dict, key: str, reason: str, leak: bool = False,
                result_code: str | None = None,
                fail_threshold: int | None = None,
                line_ip: str | None = None, line_loc: str | None = None) -> dict | None:
    """Mark a stored record as failed without re-running a test (used for nodes
    the probe phase never even reached). A probe failure is the WEAKEST
    evidence there is (one SYN, possibly one poisoned DNS answer), so it goes
    through the same soft-fail path: suspect first, dead only at threshold."""
    rec = state.get(key)
    if rec is None:
        return None
    _apply_fail(rec, reason, leak=leak, result_code=result_code,
                fail_threshold=fail_threshold, line_ip=line_ip, line_loc=line_loc)
    rec["stability"] = (round(rec.get("successes", 0) / rec["checks"], 3)
                        if rec.get("checks") else 0)
    rec["score"] = _score(rec)
    return rec


def upsert(state: dict, cfg: dict, result: dict, fast_thr: float,
           backup_max: float, key: str | None = None,
           fail_threshold: int | None = None) -> dict:
    """Merge one test result into state.

    `key` overrides the derived identity. `check` passes the key the record is
    ALREADY stored under, because a stored record whose raw link re-parses into a
    slightly different config (a parser gaining a field, a hand-edited link, a
    provider changing SNI) would otherwise be written under a NEW identity and
    leave the old record sitting there as "alive" forever, re-tested by nothing.
    That is how two sabotaged nodes stayed in best after a full check.
    """
    i = key or ident(cfg)
    rec = state.get(i, {})
    now = int(time.time())
    rec.setdefault("checks", 0)
    rec.setdefault("successes", 0)
    rec.setdefault("target_ok", 0)
    rec.setdefault("consecutive_fails", 0)
    rec.setdefault("first_seen", now)
    rec["last_seen"] = now
    rec["last_check"] = now
    rec["type"] = cfg["type"]
    rec["server"] = cfg["server"]
    rec["server_port"] = cfg["server_port"]
    rec["tag"] = cfg.get("tag", "")
    rec["raw"] = cfg.get("raw", "")
    rec["probe_ms"] = result.get("probe_ms")
    if result.get("alive"):
        was_dead = rec.get("alive_now") is False or rec.get("tier") == "dead"
        prev_tier = rec.get("tier")
        rec["checks"] += 1
        rec["successes"] += 1
        rec["consecutive_fails"] = 0
        rec["last_ok"] = now
        rec["alive_now"] = True
        rec.pop("suspect", None)
        rec.pop("suspect_since", None)
        # WHICH line proved this node: the same node can be solid on ADSL and
        # unreachable from a mobile CGNAT right now, and the verdict must be
        # able to say so instead of collapsing both lines into one word.
        if result.get("line_ip"):
            lip = result["line_ip"]
            rec["last_line_ip"] = lip
            if result.get("line_loc"):
                rec["last_line_loc"] = result["line_loc"]
            lines = [x for x in (rec.get("ok_lines") or []) if x != lip]
            lines.insert(0, lip)
            rec["ok_lines"] = lines[:6]
        rec["latency"] = result.get("latency")
        rec["last_latency"] = result.get("latency")
        if result.get("echo_latency") is not None:
            rec["echo_latency"] = result.get("echo_latency")
        rec["security"] = result.get("security")
        rec["exit_ip"] = result.get("exit_ip") or rec.get("exit_ip")
        rec["exit_loc"] = result.get("exit_loc") or rec.get("exit_loc")
        rec["exit_verified"] = bool(result.get("exit_verified"))
        # keep the evidence, not just the verdict: the user must be able to see
        # WHY a node is in gen ("echo ok but the page came back 204/0B").
        for k in ("page_ok", "page_status", "page_bytes", "page_url",
                  "page_ms", "page_kbps", "page_throttled", "page_security",
                  "target_reached", "target_throttled", "http_reached",
                  "target_shell", "target_bytes", "shell_expected",
                  "via_carrier"):
            if k in result:
                rec[k] = result[k]
        rec.pop("leak", None)
        rec.pop("last_error", None)
        rec.pop("last_fail", None)
        sec = result.get("security")
        if result.get("target_ok") and result.get("load_ok") is False:
            # answered everything sequentially, then failed to carry a full
            # payload: the honest one-word verdict is thin_body, not "ok"
            rec["last_result"] = "thin_body"
        else:
            rec["last_result"] = sec if sec and sec != "ok" else (
                "ok" if result.get("target_ok") else "no_target")
        if result.get("target_ok"):
            rec["target_ok"] += 1
        # freshness contract: what happened NOW, not in the lifetime counter.
        # None = the run had no targets at all (liveness-only mode) — that is a
        # different statement from "failed the target".
        rec["target_ok_now"] = (None if result.get("target_ok") is None
                                else bool(result.get("target_ok")))
        # per-target verdicts, fresh like target_ok_now. Without this the UI
        # could only say "0 target-ok" — nobody could tell a dead node from
        # a refused exit or a timed-out body (round 10 field report: 96
        # nodes in gen, display said none passed, manually they all did).
        _tg = result.get("targets") or {}
        if _tg:
            rec["targets_now"] = {
                u: {"ok": bool(v.get("ok")), "status": v.get("status"),
                    "security": v.get("security"), "ms": v.get("latency"),
                    "bytes": v.get("bytes"), "complete": v.get("complete"),
                    "timed_out": v.get("timed_out")}
                for u, v in _tg.items() if isinstance(v, dict)}
        # load-proof freshness, same contract as target_ok_now
        rec["load_ok_now"] = result.get("load_ok")
        if result.get("load_ok") is not None:
            rec["load_reason"] = result.get("load_reason")
            rec["load_bytes"] = result.get("load_bytes") or 0
            rec["load_ms"] = result.get("load_ms")
            rec["load_kbps"] = result.get("load_kbps")
            rec["load_parallel_ok"] = result.get("load_parallel_ok")
            rec["load_status"] = result.get("load_status")
        rec["tier"] = tier_for(
            result.get("latency"), fast_thr, backup_max,
            target_ok=result.get("target_ok"),
            total_target_ok=rec["target_ok"],
        )
        # The tunnel answers but cannot carry a browser on this line
        # (measured on MCI): alive in the general pool, never best/bak.
        if result.get("load_ok") is False and rec.get("tier") in ("fast", "backup"):
            rec["tier"] = "general"
        if was_dead:
            rec["revived_ts"] = now
        if prev_tier and prev_tier != "dead" and prev_tier != rec["tier"]:
            rec["tier_changed_ts"] = now
            rec["prev_tier"] = prev_tier
        # FIRST measurement seeds the running average (stable display value);
        # later checks weight it 60/40 toward the new result
        prev = rec.get("avg_latency")
        cur = result.get("latency") or 0
        rec["avg_latency"] = round(cur if prev is None else prev * 0.6 + cur * 0.4, 1)
    else:
        _apply_fail(rec, result.get("error") or "no answer",
                    leak=bool(result.get("leak")),
                    result_code=("leak" if result.get("leak")
                                 else (result.get("security") or "dead")),
                    fail_threshold=fail_threshold,
                    line_ip=result.get("line_ip"), line_loc=result.get("line_loc"))
    rec["stability"] = round(rec["successes"] / rec["checks"], 3) if rec["checks"] else 0
    rec["score"] = _score(rec)
    state[i] = rec
    return rec


def _score(rec: dict) -> float:
    stab = rec.get("stability", 0)
    succ = rec.get("successes", 0)
    # rank by the smoothed average — one good run should not buy/charge the
    # position of a node that averaged slower (and vice versa)
    lat = rec.get("avg_latency") or rec.get("latency") or 9999
    target_ratio = 0.0
    if rec.get("checks"):
        target_ratio = rec.get("target_ok", 0) / rec["checks"]
    s = stab * 50 + target_ratio * 30 + min(succ, 10) * 2
    s += max(0.0, (2000 - min(lat, 2000)) / 2000.0) * 20
    if rec.get("alive_now") is False or rec.get("tier") == "dead":
        s -= 50          # sink below every usable node, whatever its history
    return round(s, 2)


def prune(state: dict, max_fails: int = 6, max_age_days: int = 10) -> dict:
    now = int(time.time())
    out = {}
    for k, r in state.items():
        # Golden nodes are immune to any automatic pruning — they are kept
        # until the user removes them manually (g/d in `bot pick`).
        if r.get("golden"):
            out[k] = r
            continue
        # a suspect is inside its demote window on purpose: pruning it here
        # would resurrect the "one bad moment on one line erases the pool" bug
        if r.get("suspect"):
            out[k] = r
            continue
        if r.get("consecutive_fails", 0) >= max_fails and r.get("successes", 0) <= 2:
            continue
        # Age is measured from the last SUCCESS — a good node must survive a
        # quiet weekend of manual use; only nodes with no recent success rot
        # away (D6).
        anchor = r.get("last_ok") or r.get("first_seen", 0)
        # 2.9.6 (debug F4): a corrupt/hand-edited non-numeric timestamp must
        # never crash prune — treat it as "just seen" (fails still prune).
        if isinstance(anchor, (int, float)) and now - anchor > max_age_days * 86400:
            continue
        out[k] = r
    return out


def tier_counts(state: dict) -> dict:
    """Counts that MUST add up: fast + bak + gen == usable, dead excluded.

    The categories are derived from the same rule the selectors use
    (`target_now`), so the numbers printed after a check are exactly what
    best/bak/gen contain. Previously a node with tier "fast" but a failed
    target was counted as fast while also being excluded from best — the log
    and the files disagreed (28 alive vs 21 stored).
    """
    c = Counter()
    for r in state.values():
        if r.get("successes", 0) < 1:
            continue
        if r.get("golden"):
            c["golden"] += 1
        if is_dead(r):
            c["dead"] += 1
            continue
        if r.get("suspect") and not r.get("golden"):
            # 2.9.1: suspects are in NO pool file, so they are counted only
            # here — the counts must keep equalling the files.
            c["suspect"] += 1
            continue
        tier = r.get("tier") or "unknown"
        if r.get("target_ok_now") is None and tier in ("fast", "backup"):
            # liveness-only run: no target verdict exists, the node is simply alive
            c[tier] += 1
        elif proved_now(r) and tier in ("fast", "backup"):
            c[tier] += 1
        elif tier == "slow":
            c["slow"] += 1
            # A slow-but-alive node used to vanish from EVERY count and file
            # (usable=0 while discover had just counted it alive+target-ok —
            # the "discover says 5, pick shows 2" report). It now lives in
            # gen: unusable for best/bak, never invisible.
            if not r.get("leak") and (r.get("page_ok") is not False
                                      or r.get("page_throttled")):
                c["general"] += 1
        else:
            # alive, but did not pass the targets in its last check
            c["general"] += 1
    c["usable"] = c["fast"] + c["backup"] + c["general"]
    c["pool"] = sum(1 for r in state.values() if r.get("successes", 0) >= 1)
    return dict(c)


# Tiers in the order they matter. `fast` and `backup` are both "connected AND
# target-OK" — they differ only in latency. `general` is connected but never
# passed the target. Anything else is not usable.
PASSING_TIERS = ("fast", "backup")
ANY_TIER = ("fast", "backup", "general")


def _select(state, tier, n, require_target, allow_recent_fails=2):
    """Select from ONE tier; "passing" = fast+backup, "any" = + general."""
    items = []
    for r in state.values():
        if r.get("successes", 0) < 1:
            continue
        if is_dead(r):
            continue
        if (r.get("consecutive_fails", 0) > allow_recent_fails
                and not r.get("golden") and not r.get("suspect")):
            continue
        if require_target and not proved_now(r):
            continue
        if tier == "any":
            if r.get("tier") not in ANY_TIER:
                continue
        elif tier == "passing":
            if r.get("tier") not in PASSING_TIERS:
                continue
        elif r.get("tier") != tier:
            continue
        items.append(r)
    items.sort(key=lambda r: (r.get("score", 0), -(r.get("avg_latency") or r.get("latency") or 9999)), reverse=True)
    return items[:n]


def best(state, n, require_target=True, tiers="fast"):
    """Category 1 — "best": the fastest connected nodes.

    `tiers` decides which pool it draws from:
      "fast"    (default) fast tier only — classic behaviour
      "passing" fast + backup: anything connected and target-OK, best first
      "any"     fast + backup + general: connected at all
    `require_target=False` is what "target_ok=0 no longer means excluded" needs:
    a node that connected but never passed the target still beats no node.
    """
    return _select(state, tiers, n, require_target)


def backup(state, n, require_target=True, exclude=None, tiers="passing"):
    """Category 2 — "bak": connected nodes beyond the best ones.

    `tiers` same meanings as best(); default keeps the old fast+backup union.
    """
    exclude = exclude or set()
    out = []
    candidates = (
        _select(state, "passing" if tiers != "fast" else "fast",
                n + len(exclude), require_target)
    )
    if require_target:
        candidates = [r for r in candidates if proved_now(r)]
    seen = set(exclude)
    for r in candidates:
        k = ident(r)
        if k in seen:
            continue
        seen.add(k)
        out.append(r)
        if len(out) >= n:
            break
    return out


def general(state, n=100, exclude=None, allow_recent_fails=2):
    """Category 3: Connected, healthy nodes that did NOT pass target check
    (target_ok == 0) — kept so the user never stays without a node and can
    still connect to general web."""
    exclude = exclude or set()
    items = []
    for r in state.values():
        if r.get("successes", 0) < 1:
            continue
        if is_dead(r):
            continue
        if (r.get("consecutive_fails", 0) > allow_recent_fails
                and not r.get("golden") and not r.get("suspect")):
            continue
        # same evidence gates live applies, so gen.txt cannot contain a
        # node the live pool would reject (and counts stay == files)
        if r.get("leak"):
            continue
        if r.get("page_ok") is False and not r.get("page_throttled"):
            continue
        k = ident(r)
        if k in exclude:
            continue
        # slow-but-alive is gen material: above the backup ceiling it must
        # not enter best/bak, but vanishing from every file was the bug.
        # A thin-body (load-proof failed) node is gen material for the same
        # reason, whatever tier string a legacy record still carries.
        if (not target_now(r) or r.get("load_ok_now") is False
                or r.get("tier") in ("general", "slow")):
            items.append(r)
    items.sort(key=lambda r: (r.get("score", 0), -(r.get("avg_latency") or r.get("latency") or 9999)), reverse=True)
    return items[:n]


def dead_nodes(state: dict):
    """Records that failed their most recent check (for `pick` → f → dead)."""
    return [r for r in state.values()
            if r.get("successes", 0) >= 1 and (r.get("alive_now") is False
                                               or r.get("tier") == "dead")]


def all_alive(state, require_target=True, allow_recent_fails=2,
              include_dead: bool = False):
    """Currently usable nodes.

    `include_dead=True` is for the re-check phase ONLY: nodes that failed their
    last check must be re-tested too, otherwise a single bad round would shrink
    the pool forever and nothing could ever be revived.
    """
    items = []
    for r in state.values():
        if r.get("successes", 0) < 1:
            continue
        if not include_dead and is_dead(r):
            continue
        if require_target and not proved_now(r):
            continue
        # stale nodes: 3+ consecutive failures drops them out of outputs
        # (they stay in state until prune and can rise again — the state
        # file is memory; best/bak/connect want CURRENTLY useful nodes).
        # Golden pins still pass by design: the user chose them.
        if (r.get("consecutive_fails", 0) > allow_recent_fails
                and not r.get("golden") and not r.get("suspect")):
            continue
        items.append(r)
    tier_order = {"fast": 0, "backup": 1, "general": 2, "slow": 3, "dead": 9}
    items.sort(key=lambda r: (tier_order.get(r.get("tier"), 4), -r.get("score", 0)))
    return items


# ───────────────────────── golden list ─────────────────────────

def set_golden(state: dict, ident: str, on: bool = True) -> dict | None:
    """Pin/unpin a node as golden. Returns the record or None."""
    r = state.get(ident)
    if r is None:
        return None
    if on:
        r["golden"] = True
        r["golden_ts"] = int(time.time())
    else:
        r.pop("golden", None)
        r.pop("golden_ts", None)
    return r


def golden(state: dict) -> list[tuple[str, dict]]:
    """[(ident, rec)] pinned golden, newest pin first — may include currently
    dead nodes on purpose (they might come back after a few days)."""
    items = [(k, r) for k, r in state.items() if r.get("golden")]
    items.sort(key=lambda it: it[1].get("golden_ts", 0), reverse=True)
    return items
