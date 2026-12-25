"""Write best/bak files and sing-box configs."""
from __future__ import annotations
import json
import time
from pathlib import Path

from . import core_runner as runner
from . import core_store as store


def _write(out_dir: Path, best_recs, bak_recs, state: dict, meta: dict,
           gen_recs=None):
    out_dir.mkdir(parents=True, exist_ok=True)
    if gen_recs is None:
        used = {store.ident(r) for r in best_recs} | {store.ident(r) for r in bak_recs}
        gen_recs = ([r for r in store.general(state, 100, exclude=used)
                     if not r.get("mode2")] if state else [])

    # Raw links (ready for any client — trailing newline ensures POSIX tools like cat work cleanly)
    def _join_raw(recs):
        lines = [r["raw"] for r in recs if r.get("raw")]
        return ("\n".join(lines) + "\n") if lines else ""

    (out_dir / "best.txt").write_text(_join_raw(best_recs), encoding="utf-8")
    (out_dir / "bak.txt").write_text(_join_raw(bak_recs), encoding="utf-8")
    (out_dir / "gen.txt").write_text(_join_raw(gen_recs), encoding="utf-8")

    (out_dir / "best.json").write_text(
        json.dumps(best_recs, ensure_ascii=False, indent=1), encoding="utf-8")
    (out_dir / "bak.json").write_text(
        json.dumps(bak_recs, ensure_ascii=False, indent=1), encoding="utf-8")
    (out_dir / "gen.json").write_text(
        json.dumps(gen_recs, ensure_ascii=False, indent=1), encoding="utf-8")

    def fmt(rows, label):
        lines = [f"# {label} - {len(rows)} nodes"]
        for r in rows:
            # exit proof: the public IP the traffic really left from, and whether
            # it was verified to differ from the user's own line
            ex = r.get("exit_ip") or "-"
            if r.get("exit_loc"):
                ex += f"({r['exit_loc']})"
            if r.get("leak"):
                ex += " LEAK!"
            elif r.get("exit_verified") is False and r.get("exit_ip") is None:
                ex += " unverified"
            _via = f" via={r['via']}" if r.get("via") else ""
            lines.append(
                f"{r['type']:<11} {(r.get('latency') or 0):>7}ms  "
                f"probe={(r.get('probe_ms') or 0):>6}ms  score={r.get('score',0):<6} "
                f"stab={r.get('stability',0):<4} {r['server']}:{r['server_port']}  "
                f"exit={ex:<24} {(r.get('tag') or '')[:36]}{_via}")
        return "\n".join(lines)

    (out_dir / "best.summary.txt").write_text(
        fmt(best_recs, "BEST (alive + usable, target-OK first)"), encoding="utf-8")
    (out_dir / "bak.summary.txt").write_text(
        fmt(bak_recs, "BACKUP (rest of the live pool)"), encoding="utf-8")
    (out_dir / "gen.summary.txt").write_text(
        fmt(gen_recs, "LIVE overflow (alive, not listed in best/bak)"), encoding="utf-8")

    sb_path = out_dir / "singbox-best.json"
    sb_recs = best_recs or bak_recs or gen_recs
    sb_conf = build_singbox_config(sb_recs, mixed_port=None, tun=False)
    if sb_conf is not None:
        sb_path.write_text(json.dumps(sb_conf, ensure_ascii=False, indent=1), encoding="utf-8")

    (out_dir / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    return best_recs, bak_recs


def write_mode2_list(out_dir: Path, recs) -> int:
    """`mode2.txt` — node-in-node finds (۲ حالته), round 12.

    These nodes were proven ONLY through a carrier node: direct from this
    line they failed (dead, suspect, or target-less), but through the
    carrier they carried traffic and passed the targets. They are usable
    only with their carrier as upstream/detour, so they live in their own
    list — never mixed into best/bak/gen, where they would silently break
    the moment the carrier dies. Always written, even when empty.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = [r for r in (recs or []) if r.get("mode2") and r.get("raw")]
    rows.sort(key=lambda r: (not store.target_now(r),
                             r.get("latency") or 1e9))

    def _join_raw(rs):
        lines = [r["raw"] for r in rs if r.get("raw")]
        return ("\n".join(lines) + "\n") if lines else ""

    (out_dir / "mode2.txt").write_text(_join_raw(rows), encoding="utf-8")
    (out_dir / "mode2.json").write_text(
        json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")

    def fmt2(rs):
        lines = [f"# MODE2 NODE-IN-NODE (۲ حالته) - {len(rs)} nodes",
                 "# proven THROUGH a carrier only — use the carrier as"
                 " upstream/detour"]
        for r in rs:
            lines.append(
                f"{(r.get('type') or ''):<11} {(r.get('latency') or 0):>7}ms  "
                f"{r.get('server')}:{r.get('server_port')}  "
                f"target_ok={bool(store.target_now(r))}  "
                f"via={r.get('via') or '-'}  {(r.get('tag') or '')[:36]}")
        return "\n".join(lines)

    (out_dir / "mode2.summary.txt").write_text(fmt2(rows), encoding="utf-8")
    return len(rows)


def write_target_list(out_dir: Path, ok_recs) -> int:
    """`ok.txt` — only the nodes that passed EVERY target.

    best/bak are the default list (alive and usable, target-OK ranked first).
    This file is the strict subset, so the two questions -- "what works" and
    "what is proven against the filter" -- have two answers instead of one
    blurred one. It is always written, even when empty: a missing file is an
    error, an empty file is a measurement.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    lines = [r["raw"] for r in (ok_recs or []) if r.get("raw")]
    (out_dir / "ok.txt").write_text(("\n".join(lines) + "\n") if lines else "",
                                    encoding="utf-8")
    return len(lines)


def pool_sizes(cfg: dict) -> tuple[int, int, int]:
    """(best, bak, gen) from the config, with the fast/connected split applied.

    `-n 50` means "50 fast". A filtered line often cannot produce 50 fast nodes
    but can produce 50 *connected* ones, and a hard target the other way round.
    So: fast_n decides `best`, conn_n decides `best + bak`, and bak gets the
    difference. Both default to the old single number, so existing configs
    behave exactly as before.
    """
    cfg = cfg or {}
    n_fast = int(cfg.get("fast_n") or cfg.get("best_n") or 50)
    n_conn = int(cfg.get("conn_n") or 0) or (n_fast + int(cfg.get("bak_n") or 100))
    n_bak = max(0, n_conn - n_fast)
    n_gen = int(cfg.get("gen_n") or 100)
    return n_fast, n_bak, n_gen


def pool_tiers(cfg: dict) -> tuple[str, str, bool]:
    """(best tiers, bak tiers, require_target) — what `-nf`/`-nt` asked for.

    - Default (no -nt): classic. best = fast tier, bak = fast+backup, and
      target-OK is REQUIRED whenever targets are configured.
    - `-nt N` (connected count): the question is "how many simply WORK here".
      Requiring target-proof would answer a different question, so best/bak may
      fall back to connected-but-unproven nodes (they are still ranked after the
      proven ones — see core_live.split_lists). This is what a site-specific
      target needs: very few nodes pass it, but plenty still tunnel.
    - `-nf N` (fast count) keeps best on the fast tier: speed is the point.
    """
    cfg = cfg or {}
    require_target = bool(cfg.get("targets")) and \
        (cfg.get("list_mode", "target") == "target")
    if cfg.get("conn_n"):
        best_t = "fast" if cfg.get("fast_n") else "any"
        return best_t, "any", False
    if not require_target:
        return "any", "any", False
    return "fast", "passing", True


def refresh_pool(out_dir: Path, state: dict, cfg: dict | None = None) -> int:
    """Rewrite best/bak/gen/ok from state. Use after a deletion.

    `drop` edited state.json and nothing else, so `list` printed the node that
    had just been deleted and `connect` would happily use it — the pool files
    were stale until the next discover (reported 2026-11-30). Every command
    that mutates the pool calls this, so there is ONE definition of what the
    pool files mean.
    """
    cfg = cfg or {}
    n_best, n_bak, n_gen = pool_sizes(cfg)
    meta = {}
    meta_p = out_dir / "meta.json"
    if meta_p.exists():
        try:
            import json as _json
            meta = _json.loads(meta_p.read_text(encoding="utf-8"))
        except Exception:                                # noqa: BLE001
            meta = {}
    best_t, bak_t, require_target = pool_tiers(cfg)
    # -nt means "I want N connected ones, target-proof is a ranking not a gate"
    require_target = require_target and not cfg.get("conn_n")
    # default keeps target-OK first; with -nt the lists may be topped up from
    # the connected-but-unproven pool (see core_live.split_lists)
    res = write_files(out_dir, state, n_best, n_bak, require_target, meta,
                      n_gen=n_gen, best_tiers=best_t, bak_tiers=bak_t)
    # ok.txt is the strict subset: nodes that passed every target
    try:
        ok = [r for r in state.values() if store.target_now(r)]
        write_target_list(out_dir, ok)
    except Exception:                                    # noqa: BLE001
        pass
    return res


def write_records(out_dir: Path, best_recs, bak_recs, state: dict, meta: dict,
                  gen_recs=None):
    """Write files from pre-selected records (no re-selection)."""
    return _write(out_dir, list(best_recs), list(bak_recs), state, meta,
                  gen_recs=list(gen_recs) if gen_recs is not None else None)


def write_files(out_dir: Path, state: dict, n_best: int, n_bak: int,
                require_target: bool, meta: dict, n_gen: int = 100,
                best_tiers: str = "fast", bak_tiers: str = "passing"):
    """Select best/bak/gen from state and write.

    `best_tiers` / `bak_tiers` are the store's tier scopes ("fast", "passing",
    "any") — see pool_tiers(). Defaults reproduce the classic behaviour.
    """
    best_recs = store.best(state, n_best, require_target=require_target,
                           tiers=best_tiers)
    best_ids = {store.ident(r) for r in best_recs}
    bak_recs = store.backup(state, n_bak, require_target=require_target,
                            exclude=best_ids, tiers=bak_tiers)
    used_ids = best_ids | {store.ident(r) for r in bak_recs}
    # gen holds EVERY remaining usable node — n_gen no longer caps the
    # file (an alive node dropped for a size knob was the 2026-12-25 bug).
    from . import core_live as _live_mod
    gen_recs = _live_mod.live_recs(state, 0, exclude=used_ids)
    return _write(out_dir, best_recs, bak_recs, state, meta, gen_recs=gen_recs)


# urltest picks the member to use, so it should measure THROUGHPUT, not just
# reachability — a node that answers a tiny request fast can still be slow at
# real downloads (docs/PERF.md).
#
# Size matters: 256KB made the selector the bottleneck (its own probe downloads
# 256KB before routing), which showed up as +75ms on first byte. 128KB is the
# compromise: enough to separate a slow node from a fast one, small enough that
# the check finishes in ~90ms on a healthy line.
URLTEST_URL = "https://speed.cloudflare.com/__down?bytes=131072"


def urltest_outbound(tags: list[str], url: str | None = None) -> dict:
    """The `auto` selector used by connect and by singbox-best.json."""
    return {
        "type": "urltest", "tag": "auto",
        "outbounds": list(tags),
        "url": url or URLTEST_URL,
        "interval": "3m", "tolerance": 80,
        # a bandwidth-based check every few minutes would otherwise tear down
        # the connection carrying it: keep live traffic on its member, and let
        # an idle server stop measuring.
        "interrupt_exist_connections": False,
        "idle_timeout": "30m",
    }


def build_singbox_config(recs, mixed_port=2080, tun=False, quic_block=False):
    """Build a sing-box config with urltest over all nodes.
    If mixed_port is None, no inbound is added (group-only build)."""
    outbounds = []
    tags = []
    for i, r in enumerate(recs):
        if not r.get("raw"):
            continue
        from . import core_parser as parser
        cfg = parser.parse(r["raw"])
        if not cfg:
            continue
        tag = f"n{i}"
        ob = runner.build_outbound(cfg, tag)
        outbounds.append(ob)
        tags.append(tag)
    if not tags:
        return None
    outbounds.append(urltest_outbound(tags))
    outbounds.append({"type": "direct", "tag": "direct"})
    outbounds.append({"type": "block", "tag": "block"})

    inbounds = []
    route_final = "auto"
    if tun:
        inbounds.append({
            "type": "tun", "tag": "tun-in",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "mtu": 9000, "auto_route": True, "strict_route": True,
            "stack": "system",
        })
    if mixed_port is not None:
        inbounds.append({
            "type": "mixed", "tag": "mixed-in",
            "listen": "127.0.0.1", "listen_port": mixed_port,
        })
    route = {
        "auto_detect_interface": True,
        "default_domain_resolver": "remote",
        "final": route_final,
    }
    if quic_block and tun:
        # QUIC dies silently on filtered lines; make browsers fail fast to TCP.
        route["rules"] = [{"inbound": ["tun-in"], "protocol": "udp",
                           "port": 443, "outbound": "block"}]
    return {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {"tag": "remote", "type": "https",
                 "server": "1.1.1.1", "detour": "auto"},
                {"tag": "local", "type": "local"},
            ],
            "final": "remote",
            "strategy": "prefer_ipv4",
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route,
        "experimental": {"cache_file": {"enabled": True}},
    }
