"""The default mode: keep what is ALIVE and USABLE, not what passed a URL.

The old behaviour forced a choice between two bad defaults:
  * `targets` set  -> a node that carries traffic but cannot open the one URL
                      you happened to name is treated as garbage (on a filtered
                      line that is most nodes, and the report looks like a
                      total washout);
  * `targets` empty -> liveness-only, and nothing proves the node carries
                      anything but a 204.

The honest middle is one question, asked of every node:
    did it carry real HTTP both ways, prove a different exit IP, and pass the
    target list IF a target list exists?
That is "alive and usable". It is what `gen.txt` was always for, and it is what
best/bak need to be built from — speed only ranks a node AFTER this question.

This module owns that rule so the files, the counts, the display and the
tests cannot drift apart:

  verdict(rec)  -> ususable | no_target | no_page | leak | dead
  live_recs()   -> the usable set (golden always included), fastest first
  mix()         -> target-OK nodes first, then the live ones that missed a
                   target, so best/bak always have something in them

Nothing here invents measurement. Every field it reads is written by the tester.
"""
from __future__ import annotations

from . import store as store

# a node may be listed while it still has an untouched failure, because
# consecutive_fails is reviewed by the next `check`; anything beyond this is
# already on its way out (prune_failures decides the final exit).
_MAX_FAILS = 2


def verdict(rec: dict) -> str:
    """Why this node is (or is not) usable. One word, no guessing."""
    if not rec:
        return "dead"
    if rec.get("golden"):
        # pinned by the user: exempt from removal, and exempt from my opinion
        return "usable"
    if rec.get("leak"):
        return "leak"
    if rec.get("alive_now") is False or rec.get("tier") == "dead":
        return "dead"
    if rec.get("successes", 0) < 1:
        return "dead"
    # A page that came back 429/503 is a THROTTLE, not a dead node: the tunnel
    # carried the request and the host refused this exit IP. Treating it as
    # "no_page" buried healthy nodes (Google rate-limits datacenter ranges).
    if rec.get("page_ok") is False and not rec.get("page_throttled"):
        return "no_page"
    # 2xx + 94KB, but the body was a JavaScript bootstrap document: the tunnel
    # carried the request and the host answered, and still no page was served.
    # Calling that "usable" is what made a walled node look healthy.
    # only a shell the target does NOT serve to everyone (Google's wall) is
    # evidence against the node; a single-page-app target serves it to all.
    if (rec.get("target_shell") and not rec.get("shell_expected")
            and not rec.get("target_ok_now")):
        return "no_target"
    if rec.get("target_ok_now") is False:
        return "no_target"
    # Since 2.7.3 the thin verdict travels with the record (answer without a
    # full payload): it is live material only, never "usable" list material.
    # The field report showed headers-passing nodes that carried no real data.
    if rec.get("last_result") == "thin_body" or rec.get("load_ok_now") is False:
        return "no_target"
    return "usable"


def is_usable(rec: dict, allow_recent_fails: bool = True,
              allow_slow: bool = False) -> bool:
    """Alive and usable: carried HTTP and proved its exit.

    `allow_slow=False` (default) honours the backup ceiling for best/bak.
    The live/gen pool passes `allow_slow=True`: a node that is alive and
    target-OK but measured 5.2s on THIS noisy line must not vanish from every
    file (discover counted it, pick showed nothing — the reported mismatch).
    It is gen material, ranked last, never best/bak material.
    """
    # 2.9.1: a suspect is in NO pool list (state.json + pick only; golden exempt)
    if rec.get("suspect") and not rec.get("golden"):
        return False
    v = verdict(rec)
    if v not in ("usable", "no_target"):
        return False
    if rec.get("tier") == "slow" and not allow_slow:
        return False
    if allow_recent_fails and not rec.get("golden") and not rec.get("suspect"):
        if rec.get("consecutive_fails", 0) > _MAX_FAILS:
            return False
    return True


def _sort_key(rec: dict):
    """Proved first, then fastest. Speed NEVER decides the verdict, only
    the order of two nodes that both earned their place."""
    lat = rec.get("avg_latency") or rec.get("latency") or 99999
    return (0 if store.proved_now(rec) else 1, lat, -(rec.get("score") or 0))


def live_recs(state: dict, n: int = 200, exclude=None,
              require_target: bool = False, include_slow: bool = True) -> list[dict]:
    """The live pool, best-first.

    `require_target=True` = strict mode (only nodes that passed every target).
    `require_target=False` = the DEFAULT: every alive+usable node, target-OK
    ones ranked first but the rest kept instead of thrown away.
    """
    exclude = exclude or set()
    out = []
    for r in state.values():
        if store.ident(r) in exclude:
            continue
        if not is_usable(r, allow_slow=include_slow):
            continue
        if require_target and not store.target_now(r):
            continue
        out.append(r)
    out.sort(key=_sort_key)
    return out[:n] if n else out


def split_lists(state: dict, n_best: int, n_bak: int, exclude=None,
                live_fallback: bool = False, soften: bool = False,
                max_per_subnet: int = 0):
    """(best, bak, live_only) under the rule the user asked for by name:

        a node that misses a target does NOT belong in the list, but it must
        not die either — it stays in the live pool (gen.txt) and can still be
        connected to (`--from gen`).

    best  = target-OK, fastest first (<= n_best)
    bak   = the remaining target-OK nodes (<= n_bak + n_best)
    gen   = everything usable that is not above (rest + ok overflow)
    live  = alive and usable but short of a target: listed nowhere, still kept

    `live_fallback` (off by default) is the escape hatch: if NOT ONE node passed
    the targets, the live pool fills best/bak instead and the caller is told.
    Empty lists are the honest default — what was missing in the 2026-11-15 run
    was not a filled list, it was an EXPLANATION, and that is what the caller
    prints (`bot list` / the end-of-run warning both name the reason).
    """
    live = live_recs(state, n=0, exclude=exclude)
    # slow-but-target-OK is NOT list material (ceiling honoured) and NOT
    # invisible either: it joins `rest`, i.e. the gen/live pool. A node whose
    # load proof FAILED is in the same boat: it answered (targets passed on a
    # sequential probe) but cannot carry a browser on this line — gen
    # material with the reason recorded, never best/bak.
    ok = [r for r in live if store.proved_now(r) and r.get("tier") != "slow"]
    _ok_ids = {id(r) for r in ok}
    rest = [r for r in live if id(r) not in _ok_ids]
    if max_per_subnet and max_per_subnet > 0:
        # One hosting cluster must not fill best with copies of itself
        # (measured: three "different" ss nodes were one /24). Overflow
        # stays in the ok pool for bak, in the same order.
        def _bucket(rec):
            srv = str(rec.get("server", ""))
            parts = srv.split(".")
            if len(parts) == 4 and parts[0].isdigit():
                return ".".join(parts[:3])
            return srv
        best, _remain, _counts = [], [], {}
        for r in ok:
            bk = _bucket(r)
            if len(best) < n_best and _counts.get(bk, 0) < max_per_subnet:
                best.append(r)
                _counts[bk] = _counts.get(bk, 0) + 1
            else:
                _remain.append(r)
        bak = _remain[:n_bak + n_best]
        # target-OK overflow past best+bak belongs in gen (ahead of the
        # no-target rest) — never nowhere (the 2026-12-25 leak).
        rest = _remain[n_bak + n_best:] + rest
    else:
        best = ok[:n_best]
        bak = ok[n_best:n_best + n_best + n_bak]
        rest = ok[n_best + n_best + n_bak:] + rest
    if soften:
        # `-nt` was asked for: the user said how many CONNECTED nodes they need.
        # A node that connected but missed the target still belongs in the list
        # (ranked after the target-OK ones, marked unproven) — otherwise a target
        # with very few working nodes leaves the list empty while usable nodes
        # sit right there. This is the "-nt 40 on a hard site" case.
        short_best = max(0, n_best - len(best))
        short_bak = max(0, n_bak - len(bak))
        if short_best:
            best += rest[:short_best]
            rest = rest[short_best:]
        if short_bak:
            bak += rest[:short_bak]
            rest = rest[short_bak:]
    degraded = False
    if not best and not bak and live and live_fallback:
        best, bak = live[:n_best], live[n_best:n_best + n_best + n_bak]
        degraded = True
        rest = live[n_best + n_best + n_bak:]
    return best, bak, rest, degraded


def mix(state: dict, n: int, exclude=None):
    """Split the live pool into (best, bak), target-OK ALWAYS ahead of the rest.

    One ordered list, split sequentially:
        [target-OK, fastest first] ++ [alive but missed a target, fastest first]
    first `n` -> best, remainder -> bak.

    The earlier version interleaved them (rest was appended inside best), so the
    two nodes that FAILED their target with 2.3s and 12.3s landed in best while
    three target-OK nodes at 299-435ms fell to bak. Ordering is the whole point
    of this function: a proven node is never behind an unproven one.
    """
    # n=0 -> the whole live pool: capping here would starve bak of exactly the
    # nodes best did not take (a 9-node pool with n=4 used to give bak=0).
    live = live_recs(state, n=0, exclude=exclude)
    ok = [r for r in live if store.proved_now(r) and r.get("tier") != "slow"]
    _ok_ids = {id(r) for r in ok}
    rest = [r for r in live if id(r) not in _ok_ids]
    ordered = ok + rest
    best = ordered[:n]
    bak = ordered[n:]
    return best, bak
