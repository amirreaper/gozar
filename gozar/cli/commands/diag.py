"""cli.commands — diag/sources/config/verify/engine commands (2.9.3 split of cli.py)."""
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

from ..shared import (DEFAULT_CONFIG, PROTO_ALIASES, _flag, _paths,
                         _prune_archive, _require_engine, _speed_filtered,
                         _tun2_pin, _tun2_warn_change, _write_outputs,
                         cfg_for_test, load_bot_config, load_or_reset_state)
from ..parser import _diagnostics_block, _width


def cmd_diag(cfg):
    """`gozar diag` — the three diagnostics in the order they make sense.

    They existed as three separate verbs and the user could not tell which one
    answered their question (asked directly, 2026-11-14). This prints WHAT each
    one answers, then runs them cheap-to-expensive: install, machine, nodes.
    Nothing new is measured here — that would be a fourth definition.
    """
    from ... import selfcheck as _sc
    print("\n  === the three questions ===")
    print(_diagnostics_block())
    print("\n  === 1/3 install (selfcheck) ===")
    try:
        rc1 = _sc.run_selfcheck(cfg) or 0
    except Exception as e:                               # noqa: BLE001
        print(f"  selfcheck could not run: {type(e).__name__}: {e}")
        rc1 = 1
    print("\n  === 2/3 machine (doctor) ===")
    from ... import doctor as _dr
    try:
        rc2 = _dr.run_doctor(cfg) or 0
    except Exception as e:                               # noqa: BLE001
        print(f"  doctor could not run: {type(e).__name__}: {e}")
        rc2 = 1
    print("\n  === 3/3 nodes (verify) ===")
    data, _sp = _paths(cfg)
    try:
        import json as _json
        n_best = len(_json.loads((data / "best.json").read_text("utf-8"))) \
            if (data / "best.json").exists() else 0
    except Exception:                                    # noqa: BLE001
        n_best = 0
    if not n_best:
        print("  skipped: the pool is empty — run `gozar discover` first, then "
              "`gozar verify`")
        rc3 = 0
    else:
        print(f"  verifying up to {min(5, n_best)} stored node(s) "
              f"(the full list: `gozar verify -n {n_best}`)")
        try:
            rc3 = cmd_verify(cfg, count=min(5, n_best)) or 0
        except Exception as e:                           # noqa: BLE001
            print(f"  verify could not run: {type(e).__name__}: {e}")
            rc3 = 1
    bad = [n for n, rc in (("install", rc1), ("machine", rc2), ("nodes", rc3)) if rc]
    print("\n  === diag summary ===")
    print("  " + ("All three answered cleanly." if not bad else
                  "Something needs attention: " + ", ".join(bad)))
    return 0 if not bad else 1
def cmd_sources_list(cfg):
    """`gozar sources --list` — what we carry, how it was earned, what it yielded.

    `gozar sources -t URL` costs ~7 minutes and measures ONE target on ONE day.
    The question "what are our sources and which are good" is mostly answerable
    from the inventory itself, so it gets a free, offline answer: tier order,
    provenance (does the maintainer measure its links, or did we add it because
    it delivered once), and the last measured yield, if a score file exists.
    """
    import json as _json
    from ...sources import TIERS, PROVENANCE
    data, _ = _paths(cfg)
    last = {}
    score_p = data / "source-score.json"
    if score_p.exists():
        try:
            blob = _json.loads(score_p.read_text("utf-8"))
            for r in blob.get("rows", blob if isinstance(blob, list) else []):
                if isinstance(r, dict) and r.get("url"):
                    last[r["url"]] = r
        except Exception:                                # noqa: BLE001
            last = {}
    prov_names = {0: "self-measured", 1: "delivered once", 2: "bulk"}
    tier_default_prov = {"measured": "self-measured", "tested": "community-tested",
                         "bulk": "bulk"}
    total = 0
    print("\n  === source inventory (offline) ===")
    print("  tiers in cascade order — earlier tiers are fetched first and are the")
    print("  ones the cascade actually gets to use. 'prov' = why the source is here.")
    for tier, urls in TIERS.items():
        print(f"\n  {tier}  ({len(urls)} source(s))")
        for u in urls:
            total += 1
            prov = (prov_names[PROVENANCE[u]] if u in PROVENANCE
                    else tier_default_prov.get(tier, "bulk"))
            row = last.get(u)
            parts = u.split("/")
            name = "/".join(parts[3:5]) if len(parts) > 5 else u
            tail = parts[-1][:26]          # the FILE, not the branch
            meas = ""
            if row and row.get("sampled"):
                meas = (f"   last: {row.get('target_ok', 0)}/{row['sampled']} ok"
                        f" ({(row.get('ok_rate') or 0) * 100:.0f}%)")
            elif row is not None:
                meas = "   last: UNREACHABLE"
            print(f"    {name[:38]:38} {tail[:26]:26} {prov:13}{meas}")
    print(f"\n  {total} source(s). Measured yield from the last `sources -t …` run: "
          f"{'yes' if last else 'none yet — run `gozar sources -t URL` once'}")
    print("  Ordering rule: how much the MAINTAINER proves about each link "
          "(self-measured > community-tested > bulk), not which target scored best today.")
    print("  Add your own: `gozar config --set custom_configs='<url or file>'` "
          "or pass links with `-i FILE`.")
    return 0
def cmd_sources(cfg, *, per_source=20, top=None, target=None,
                write=False, show_rank=False, cached=False, list_only=False):
    """`gozar sources score` — rank the sources by what they deliver for ONE target.

    The tier order is otherwise a judgement about a FILE (how well maintained it
    looks). This measures it: for every source, a bounded random sample of its
    nodes is tested against the target the user actually cares about, and the
    ones that produce working nodes move to the front.
    """
    from ... import score
    from ...sources import TIERS
    data, _ = _paths(cfg)
    tgt = [u for u in (target or cfg.get("targets") or []) if u]
    if not tgt:
        log.error("no target: pass -t URL (or set targets in config)")
        return 2
    # A target that is not a URL cannot be dialled through a tunnel, and the
    # silent failure looked like "every source is dead": 43 sources, 0 samples,
    # exit code 0. Fail loudly instead.
    bad = [u for u in tgt if not str(u).lower().startswith(("http://", "https://"))]
    if bad:
        log.error("target must start with http:// or https:// — got: %s", bad[0])
        return 2
    if per_source < 1:
        log.error("--per-source must be at least 1 (0 tests nothing and prints "
                  "an empty table that looks like a dead internet)")
        return 2
    log.info("scoring %d sources against: %s", sum(len(v) for v in TIERS.values()),
             ", ".join(tgt)[:90])
    log.info("sample per source: %d nodes (bounded so a 10k bundle cannot drown a "
             "300-line one)", per_source)

    def _on(row):
        if row["reachable"]:
            log.info("  %-9s %-52s parsed=%-5d tested=%-3d tcp=%-3d proved=%-3d "
                     "(%d%%) %s", row["tier"], row["url"].split("/")[-1][:50],
                     row["parsed"], row["sampled"], row["tcp_ok"], row["target_ok"],
                     round(100 * row["ok_rate"]),
                     f"{row['kbps']}KB/s" if row.get("kbps") else "")
        else:
            log.warning("  %-9s %-52s UNREACHABLE", row["tier"],
                        row["url"].split("/")[-1][:50])

    try:
        rows = asyncio.run(score.score_sources(
            cfg_for_test(cfg), tgt, per_source=per_source, on_source=_on))
    except KeyboardInterrupt:
        # Ctrl+C during a 40-minute sweep must still leave the numbers that
        # were collected. The rows are accumulated inside the coroutine, so
        # they are read back from the module-level buffer the scorer fills.
        rows = score.LAST_ROWS[0] if score.LAST_ROWS else []
        if not rows:
            print("\n  interrupted before any source finished — nothing saved")
            return 130
        print(f"\n  interrupted: saving the {len(rows)} source(s) that finished")
    ranked = score.rank(rows)
    tiers = score.summarise(rows)
    score.write(data, rows, tgt)

    print("\n  === per tier ===")
    print(f"  {'tier':10} {'src':>4} {'empty':>5} {'parsed':>7} {'tested':>6} "
          f"{'reached':>7} {'ok':>4} {'render':>6} {'rate':>5} {'per1k':>6}  protocols")
    for name, t in sorted(tiers.items(), key=lambda kv: -kv[1]["target_ok"]):
        mix = " ".join(f"{k[:4]}={v}" for k, v in list(t["proto_mix"].items())[:4])
        print(f"  {name:10} {t['sources']:4} {t['empty_urls']:5} {t['parsed']:7} "
              f"{t['sampled']:6} {t['reached']:7} {t['target_ok']:4} "
              f"{t['render_ok']:6} {t['ok_rate']*100:4.0f}% {t['per_1k_parsed']:6}  {mix}")

    print("\n  === sources that actually deliver this target ===")
    print(f"  {'#':>3} {'tier':9} {'ok/tested':>10} {'rate':>5} "
          f"{'body':>7} {'wall':>4} {'KB/s':>6}  source")
    shown = 0
    for i, r in enumerate(ranked, 1):
        if top and shown >= top:
            break
        if not r["sampled"]:
            continue
        # a github file URL is .../githubusercontent.com/<user>/<repo>/<branch>/<path>
        parts = r["url"].split("/")
        name = "/".join(parts[3:5] + [parts[6][:16]]) if len(parts) > 6 else r["url"]
        body = f"{(r['bytes'] or 0)//1024}KB" if r["bytes"] else "-"
        print(f"  {i:3} {r['tier']:9} {r['target_ok']:3}/{r['sampled']:<4} "
              f"{r['ok_rate']*100:4.0f}% {body:>7} {r['shell']:4} "
              f"{(r['kbps'] or 0):6.0f}  {name[:54]}")
        shown += 1

    # The metric that answers "how productive is this tier per link we paid
    # for". target_ok is 0 whenever the target itself is JS-walled, so the
    # per-tier story must be told with `reached` too.
    print(f"\n  === yield per 1000 parsed links ===")
    for name, tt in sorted(tiers.items(), key=lambda kv: -kv[1]["per_1k_reached"]):
        print(f"  {name:10} parsed={tt['parsed']:6}  reached={tt['reached']:4}  "
              f"=> {tt['per_1k_reached']:5} reached / 1000 parsed   "
              f"(ok={tt['target_ok']})")

    # print each unreachable source ONCE: the same repo appears in more than
    # one tier, and a duplicated list reads like a bigger failure than it is.
    dead = {}
    for r in rows:
        if not r["reachable"]:
            dead.setdefault(r["url"], r["tier"])
    if dead:
        print(f"\n  {len(dead)} source(s) unreachable this run (filtered or gone):")
        for url, tier in list(dead.items())[:8]:
            parts = url.split("/")
            name = "/".join(parts[3:5]) if len(parts) > 5 else url
            print(f"    {tier:9} {name}")

    print(f"\n  written: {data}/source-score.json")
    if show_rank:
        print("\n  === proposed TIERS order ===")
        by_tier = {}
        for r in ranked:
            by_tier.setdefault(r["tier"], []).append(r["url"])
        order = sorted(by_tier, key=lambda n: -tiers[n]["per_1k_reached"])
        vals = [tiers[n]["per_1k_reached"] for n in order]
        for n in order:
            print(f"  {n}: {len(by_tier[n])} source(s), "
                  f"{tiers[n]['per_1k_reached']} reached / 1000 parsed")
        if len(vals) > 1 and vals[0] - vals[1] < 0.5 * max(vals[0], 0.01):
            print("  note: the top two tiers are within noise of each other — "
                  "order them by size, not by this margin, and re-run before "
                  "changing the code.")
    return 0
def cmd_config(cfg, *, show=False, get_key=None, set_kv=None, unset_key=None,
               config_path=DEFAULT_CONFIG, doctor_hint=True):
    """`gozar config` — look at, and change, the settings that decide everything.

    Four jobs, one command, because they are the same job:
      (no args)      the whole effective config, grouped, with the SOURCE of
                     each value (default / config.json / overridden)
      --set k=v      change one key in config.json, type-checked against the
                     defaults (a string where a list belongs is a silent bug)
      --unset k      drop the key so the shipped default wins again
      --get k        print just that value, script-friendly
      --doctor       flag the keys that are stale or inconsistent
    """
    from ... import config as C
    if not config_path:
        config_path = DEFAULT_CONFIG
    # Changing data_dir is a MOVE, not a preference: the old pool would be
    # silently abandoned and the next `list` would show an empty one. Copy it
    # across (never delete — the old dir may be a checkout about to be removed).
    _mv = None
    for _item in (set_kv or []):
        if str(_item).strip().startswith("data_dir="):
            _mv = str(_item).split("=", 1)[1].strip()
    # Re-resolve from ONE path: the table, --get, --set and --unset must all
    # talk about the same file, or --set writes to A while --get reads B and the
    # user is told the change never happened.
    cfg = load_bot_config(config_path)
    file_cfg = C.read_config_file(config_path)

    if _mv:
        _old = Path(C.resolve_data_dir(cfg)).expanduser()
        _newp = Path(C.resolve_data_dir({"data_dir": _mv})).expanduser()
        print(f"  pool: {_old}\n     -> {_newp}")
        if (_old / "state.json").exists() and _old != _newp:
            import sys as _sys
            ans = "y"
            if _sys.stdin.isatty():
                try:
                    ans = input("  copy the existing pool there? [Y/n] ").strip().lower()
                except (EOFError, KeyboardInterrupt):
                    ans = "n"
            else:
                print("  non-interactive: copying the existing pool "
                      "(the old one stays where it is)")
            if ans in ("", "y", "yes"):
                import shutil as _sh
                _newp.mkdir(parents=True, exist_ok=True)
                n = 0
                for f in list(_old.glob("*.json")) + list(_old.glob("*.txt")):
                    _sh.copy2(f, _newp / f.name)
                    n += 1
                print(f"  copied {n} file(s) to {_newp}")
            else:
                print("  left it alone — the new location starts empty")

    def _emit(key):
        val = cfg.get(key)
        if isinstance(val, (list, tuple)):
            print("\n".join(str(x) for x in val))
        elif isinstance(val, dict):
            print(json.dumps(val, ensure_ascii=False))
        else:
            print(_cfg_fmt(val))

    changed = None
    if set_kv:
        changed = []
        for item in set_kv:
            if "=" not in item:
                log.error("--set needs key=value, got %r", item)
                return 2
            k, v = item.split("=", 1)
            k = k.strip()
            try:
                value = C.coerce_value(k, v)
            except ValueError as e:
                log.error("%s: %s", k, e)
                return 2
            old = file_cfg.get(k, C.DEFAULTS.get(k))
            C.write_config_key(config_path, k, value)
            changed.append((k, old, value))
        file_cfg = C.read_config_file(config_path)
        # re-resolve so --set twice in one call still lies to nobody
        cfg = load_bot_config(config_path)
    if unset_key:
        for k in unset_key:
            C.write_config_key(config_path, k, None)
        file_cfg = C.read_config_file(config_path)
        cfg = load_bot_config(config_path)
        changed = changed or []

    if get_key:
        # after --set/--unset, so `--unset k --get k` shows what the next run
        # will actually do instead of what the file said a moment ago
        _emit(get_key)
        return 0

    if changed:
        for k, old, new in changed:
            print(f"  {k}: {_cfg_fmt(old)} -> {_cfg_fmt(new)}")
        print(f"  saved to {config_path}")

    problems = _config_problems(cfg, file_cfg)
    if show or not (changed or get_key or doctor_hint):
        _print_config_table(cfg, file_cfg, config_path)
    if problems:
        print("\n  --- worth a look ---")
        for msg in problems:
            print(f"  ! {msg}")
    elif doctor_hint and not (show or changed or get_key):
        print("\n  no stale or inconsistent keys found")
    return 0
def _cfg_fmt(v) -> str:
    from ...config import _fmt_val
    return _fmt_val(v)
def _print_config_table(cfg, file_cfg, config_path):
    from ... import config as C
    from ... import display as D
    print(f"\n  config: {config_path}"
          + ("" if file_cfg else "  (does not exist — everything below is the default)"))
    print("  source: default = shipped | config.json = the file sets it | "
          "overridden = it differs from the shipped default")
    group = None
    for g, k, val, src, note in C.describe_config(cfg, config_path, file_cfg):
        if g != group:
            print(f"\n  [{g}]")
            group = g
        colour = {"default": D.GRY, "config.json": D.CYN, "overridden": D.YEL}[src]
        mark = "" if src == "default" else "*"
        line = f"  {mark}{k:<22} {D.c(colour, _cfg_fmt(val))}"
        if note:
            line += f"   {D.c(D.GRY, note)}"
        print(line)
def _config_problems(cfg, file_cfg) -> list[str]:
    """The inconsistencies that actually cost nodes, in plain words."""
    from ... import config as C
    out = []
    tg = cfg.get("targets") or []
    if not tg:
        out.append("targets is EMPTY - nodes are only checked for liveness, so a "
                   "node that answers but cannot browse still gets in. "
                   "Fix: gozar config --unset targets  (restores the 3 defaults)")
    blocked = [t for t in tg if any(d in str(t) for d in
               ("youtube.com", "twitter.com", "x.com", "instagram.com",
                "facebook.com"))]
    if blocked:
        out.append("targets include a site that is usually SNI-blocked on Iranian "
                   f"lines ({', '.join(blocked)}) - nodes will look 'failed' "
                   "while working fine. Use gstatic/wikipedia/telegram instead")
    if file_cfg.get("protocols") and "wireguard" not in (file_cfg.get("protocols") or []):
        fname = file_cfg.get("_path") or "config.json"
        out.append(f"{fname} pins a protocol list WITHOUT wireguard - the shipped "
                   "default includes it, and the file silently wins. "
                   f"Fix: gozar config --unset protocols")
    if cfg.get("min_kbps") and not (cfg.get("page_probe_urls") or []):
        out.append("min_kbps is set but page_probe_urls is empty - the speed "
                   "floor can never be measured, so it silently does nothing")
    if cfg.get("strict_exit_proof") and not cfg.get("verify_exit_ip"):
        out.append("strict_exit_proof is on while verify_exit_ip is off - "
                   "strict proof is dead code in that combination")
    pages = cfg.get("page_probe_urls") or []
    if pages and all(("generate_204" in str(u)) for u in pages):
        out.append("page_probe_urls holds ONLY generate_204 endpoints - that is "
                   "an echo check, not page proof. Add a real page, e.g. "
                   "https://en.wikipedia.org/wiki/Main_Page")
    tm = cfg.get("tier_max")
    if isinstance(tm, int) and 0 < tm < 300:
        out.append(f"tier_max={tm} tests only a slice of each tier - on a line "
                   "that can afford more, set it to 0")
    return out
def cmd_completion(shell: str, install=None):
    """`gozar completion` — hand the shell its own completion file.

    The files are generated from argparse and shipped inside the package, so
    this works from an installed gozar in any directory: print to stdout
    (>> to wherever you keep completions), or --install to put it in the place
    that shell actually reads.
    """
    from pathlib import Path as _P
    import pkgutil
    files = {"fish": "gozar.fish", "bash": "gozar.bash", "zsh": "_gozar"}
    if shell not in files:
        print(f"  unknown shell {shell!r} — pick one of: "
              + ", ".join(files), file=sys.stderr)
        return 2
    # Package data, not a file path: the single-file gozar.pyz has no real
    # directories inside it, so Path(__file__).parent/completions does not
    # exist there. pkgutil.get_data reads from a wheel and a zipapp alike.
    raw = pkgutil.get_data("gozar", f"completions/{files[shell]}")
    if raw is None:                           # a source checkout without a build
        print("  completion files are missing from this install; "
              "run `python3 tools/gen-completions.py` in a checkout",
              file=sys.stderr)
        return 3
    body = raw.decode("utf-8")
    # `--install` alone means "the right place"; `--install PATH` means that
    # exact file. (`""` is the const, so `if not install` would print instead.)
    if install is None:
        sys.stdout.write(body)
        return 0
    if install:                                # explicit path: exactly there
        dest = _P(install).expanduser()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(body)
        print(f"  installed: {dest}")
        return 0
    # Default install (2.8.1): honor XDG dirs — with XDG_CONFIG_HOME set,
    # fish reads $XDG_CONFIG_HOME/fish/completions, so hardcoding ~/.config
    # installed the new file where fish never looks and the stale copy won.
    # Also sweep every other user-writable spot fish/bash actually read: an
    # old gozar.fish there shadows the fresh one, so update it in place.
    home = _P.home()
    xdg_config = _P(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
    xdg_data = _P(os.environ.get("XDG_DATA_HOME") or home / ".local" / "share")
    if shell == "fish":
        candidates = [
            xdg_config / "fish" / "completions" / "gozar.fish",
            home / ".config" / "fish" / "completions" / "gozar.fish",
            xdg_data / "fish" / "vendor_completions.d" / "gozar.fish",
            home / ".local" / "share" / "fish" / "vendor_completions.d" / "gozar.fish",
        ]
    elif shell == "bash":
        candidates = [
            xdg_data / "bash-completion" / "completions" / "gozar",
            home / ".local" / "share" / "bash-completion" / "completions" / "gozar",
        ]
    else:
        candidates = [home / ".zfunc" / "_gozar"]
    written, seen = [], set()
    for dest in candidates:
        if dest in seen:
            continue
        seen.add(dest)
        if dest.exists():
            try:
                head = dest.read_text(encoding="utf-8", errors="ignore")[:300]
            except OSError:
                head = ""
            if "gozar" not in head:
                print(f"  skipped {dest} (exists, but is not a gozar completion)")
                continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(body)
        written.append(dest)
        print(f"  installed: {dest}")
    if len(written) > 1:
        print(f"  ({len(written)} locations updated — the shell reads the "
              "first one on its completion path)")
    if shell == "bash":
        print("  bash reads that path when bash-completion is loaded "
              "(`source /usr/share/bash-completion/bash_completion`, or just "
              "open a new shell)")
    elif shell == "zsh":
        print("  add once to ~/.zshrc:  fpath+=(~/.zfunc); autoload -Uz compinit; compinit")
    else:
        print("  fish picks it up automatically (new shell)")
    return 0
def cmd_verify(cfg, port=None, source="best", count=10, targets=None):
    if port is None:
        # verifying an already-running proxy does not need the engine
        _require_engine()
    """Prove whether nodes REALLY tunnel traffic (exit-IP proof).

    Two modes:
      --port N   verify an already-running local proxy (e.g. `gozar connect`'s 2080)
      default    verify stored nodes one by one through their own sing-box

    A 2xx/204 answer alone proves nothing: on interfered or transparent lines
    the request can be answered WITHOUT crossing the node. Comparing the
    observed exit IP against this machine's own public IP is the only reliable
    proof, so that is exactly what this command reports.
    """
    import asyncio as _a
    from ... import display as D
    from ...checker import (measure_own_ip, EXIT_PROBE_URLS, classify_body,
                          decode_body, browser_headers)
    from ... import runner as runner

    tgts = list(targets or cfg.get("targets") or [])
    exit_urls = list(cfg.get("exit_probe_urls") or EXIT_PROBE_URLS)
    ua = cfg.get("user_agent") or runner.DEFAULT_UA
    verify_ssl = cfg.get("verify_ssl", False)

    own_ip, own_loc = _a.run(measure_own_ip(exit_urls, ua=ua))
    if own_ip:
        print(f"  your own line IP : {own_ip}" + (f" ({own_loc})" if own_loc else "")
              + "   ← anything exiting here is NOT tunneled")
    else:
        print(D.c(D.RED, "  could not determine your own public IP — "
                         "leak detection unavailable"))

    async def _probe(p, label):
        out = {"label": label}
        try:
            st, body, hdrs = await runner._test_via_socks(
                p, exit_urls[0], 8, ua, verify_ssl)
            from ...checker import parse_exit_info
            ip, loc, colo = parse_exit_info(decode_body(body))
            if not ip:  # fall back to the other probes
                for u in exit_urls[1:]:
                    try:
                        st, body, hdrs = await runner._test_via_socks(
                            p, u, 8, ua, verify_ssl)
                        ip, loc, colo = parse_exit_info(decode_body(body))
                        if ip:
                            break
                    except Exception:  # noqa: BLE001
                        continue
            out.update(exit_ip=ip, exit_loc=loc, colo=colo, exit_status=st)
        except Exception as e:  # noqa: BLE001
            out.update(exit_ip=None, error=str(e)[:90])
        out["leak"] = bool(own_ip and out.get("exit_ip") == own_ip)
        out["target"] = {}
        for t in tgts:
            try:
                st, body, hdrs = await runner._test_via_socks(
                    p, t, 12, ua, verify_ssl)
                out["target"][t] = {"status": st,
                                    "sec": classify_body(st, body, hdrs)}
            except Exception as e:  # noqa: BLE001
                out["target"][t] = {"status": None, "sec": f"error:{str(e)[:40]}"}
        # curl-style UA: Cloudflare bot rules answer 403 to bare clients, which
        # users routinely misread as "the node is broken"
        if tgts:
            try:
                st, body, hdrs = await runner._test_via_socks(
                    p, tgts[0], 12, "curl/8.5.0", verify_ssl)
                out["curl_ua"] = {"status": st,
                                  "sec": classify_body(st, body, hdrs)}
            except Exception as e:  # noqa: BLE001
                out["curl_ua"] = {"status": None, "sec": f"error:{str(e)[:40]}"}
        return out

    def _verdict(o):
        if o.get("leak"):
            return D.c(D.RED, "LEAK ✗") + " (exit = your own line)"
        if not o.get("exit_ip"):
            return D.c(D.YEL, "UNVERIFIED ?") + f" ({o.get('error', 'no exit IP')})"
        secs = [v.get("sec") for v in o.get("target", {}).values()]
        if secs and all(s == "ok" for s in secs):
            return D.c(D.GRN, "TUNNELED ✓ target OK")
        if secs and any(s in ("cf_challenge", "cf_block") for s in secs):
            return D.c(D.YEL, "TUNNELED ✓ target CF-blocked")
        return D.c(D.GRN, "TUNNELED ✓")

    print()
    if port:
        # ── Mode A: verify a live local proxy port ──
        print(D.c(D.CYN, f"== verifying live local proxy on port {port} =="))
        o = _a.run(_probe(int(port), f"port {port}"))
        rows = [
            ("exit IP", f"{o.get('exit_ip') or '—'}"
                        + (f" ({o.get('exit_loc')})" if o.get("exit_loc") else "")
                        + (f" via {o.get('colo')}" if o.get("colo") else "")),
            ("own line IP", f"{own_ip or '—'}"),
            ("verdict", _verdict(o)),
        ]
        for t, v in o.get("target", {}).items():
            rows.append((f"target (browser)", f"{t[:40]} → HTTP {v.get('status')} [{v.get('sec')}]"))
        if o.get("curl_ua"):
            rows.append(("target (curl UA)",
                         f"HTTP {o['curl_ua'].get('status')} [{o['curl_ua'].get('sec')}]"))
        print(D.card(rows, title="tunnel proof"))
        if o.get("curl_ua") and o["curl_ua"].get("sec") in ("cf_challenge", "cf_block"):
            print("  " + D.c(D.YEL,
                  "note: the 403 you see with `curl` is Cloudflare rejecting curl's "
                  "User-Agent,\n        not a broken tunnel — the browser UA above "
                  "gets a different answer on the same proxy."))
        _print_curl_hint(port, tgts, ua)
        return 0

    # ── Mode B: verify stored nodes individually ──
    data, sp = _paths(cfg)
    state = store.load(sp)
    recs = []
    if source in ("best", "all"):
        recs += store.best(state, count if source == "best" else count * 3)
    if source in ("bak", "all"):
        recs += store.backup(state, count if source == "bak" else count * 3,
                             exclude={store.ident(r) for r in recs})
    if source in ("gen", "all"):
        recs += store.general(state, count if source == "gen" else count * 3,
                              exclude={store.ident(r) for r in recs})
    seen, uniq = set(), []
    for r in recs:
        k = store.ident(r)
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    uniq = uniq[:max(1, count)]
    if not uniq:
        print(D.c(D.YEL, f"  no stored '{source}' nodes to verify — run `gozar discover` first."))
        return 1

    from ... import parser as parser
    cfgs = []
    for r in uniq:
        c = parser.parse(r.get("raw", ""))
        if c:
            cfgs.append(c)
    print(D.c(D.CYN, f"== verifying {len(cfgs)} stored '{source}' node(s) with exit-IP proof =="))
    results = _a.run(runner.test_configs_batch(
        cfgs, echo_url=cfg.get("echo_url", "https://www.google.com/generate_204"),
        target_url=tgts, timeout=cfg.get("timeout", 8),
        target_timeout=cfg.get("target_timeout", 12),
        startup=cfg.get("startup_delay", 0.8), ua=ua, verify_ssl=verify_ssl,
        exit_urls=exit_urls, own_ip=own_ip, verify_exit=True,
        page_urls=(cfg.get("page_probe_urls") or [])
        if cfg.get("load_proof") else None,
        load_proof=bool(cfg.get("load_proof", False)),
        load_deadline=float(cfg.get("load_deadline_sec", 20) or 20),
        load_min_bytes=int(cfg.get("load_min_bytes", 100000) or 100000),
        load_probe_url=cfg.get("load_probe_url")
        or "https://www.google.com/",
        page_require_body=bool(cfg.get("page_require_body", False)),
        retry_once=True,
        hy2_up_mbps=cfg.get("hy2_up_mbps"),
        hy2_down_mbps=cfg.get("hy2_down_mbps")))

    by_ident = {}
    for c, r in results:
        by_ident[store.ident(c)] = (c, r)
    n_ok = n_leak = n_unver = n_dead = 0
    print()
    for c in cfgs:
        pair = by_ident.get(store.ident(c))
        r = pair[1] if pair else {"alive": False, "error": "not tested"}
        tag = str(c.get("tag") or c.get("server"))[:26]
        if r.get("leak"):
            plain, colour, n_leak = "LEAK ✗", D.RED, n_leak + 1
        elif not r.get("alive"):
            plain, colour, n_dead = "DEAD ✗", D.RED, n_dead + 1
        elif not r.get("exit_verified"):
            plain, colour, n_unver = "UNVERIFIED ?", D.YEL, n_unver + 1
        else:
            plain, colour, n_ok = "TUNNELED ✓", D.GRN, n_ok + 1
        mark = D.c(colour, plain.ljust(13))
        lat = r.get("latency")
        ex = r.get("exit_ip") or "—"
        loc = f" {r['exit_loc']}" if r.get("exit_loc") else ""
        tsec = r.get("security") or "—"
        # Say what the verdict actually is. A shell that the target serves to
        # every client (single-page app) is a PASS for that target, and
        # printing a bare "js_shell" next to "TUNNELED" made a working node look
        # broken — the exact confusion this round started with.
        if tsec == "js_shell":
            tsec = ("js_shell (target is an SPA → counted as OK)"
                    if r.get("target_ok") else "js_shell (no page)")
        elif tsec == "ok" and r.get("target_ok"):
            tsec = "ok"
        print(f"  {mark} {tag:28} {c.get('type','?'):11} "
              f"{(f'{lat:7.0f}ms' if lat is not None else '      — ')}  "
              f"exit={ex}{loc:4} target={tsec}")
        if r.get("error") and not r.get("alive"):
            print(f"      {D.c(D.GRY, str(r['error'])[:100])}")
    print()
    print(f"  summary: {D.c(D.GRN, f'tunneled={n_ok}')}  "
          f"{D.c(D.RED, f'leaked={n_leak}')}  "
          f"{D.c(D.YEL, f'unverified={n_unver}')}  "
          f"{D.c(D.RED, f'dead={n_dead}')}")
    if n_leak:
        print("  " + D.c(D.YEL,
              "leaked = the answer came from your own line, not through the node. "
              "These are\n           rejected automatically by discover/check too "
              "(verify_exit_ip)."))
    if n_unver:
        print("  " + D.c(D.GRY,
              "unverified = exit-IP probe unreachable through that node; the node "
              "may still work."))
    _print_curl_hint(cfg.get("connect", {}).get("port", 2080), tgts, ua)
    return 0
def _print_curl_hint(port, tgts, ua):
    from ... import display as D
    if not tgts:
        return
    print()
    print("  " + D.c(D.GRY, "reproduce it yourself (note the browser -A; bare curl gets "
                            "Cloudflare-challenged):"))
    print("    " + D.c(D.CYN,
          f"curl -x socks5h://127.0.0.1:{port} -A \"{ua}\" -I {tgts[0]}"))
    print("    " + D.c(D.GRY,
          f"# without -A you get HTTP 403 + cf-mitigated: challenge — that is "
          f"Cloudflare\n    # blocking curl, NOT a broken node. Compare:"))
    print("    " + D.c(D.CYN, f"curl -x socks5h://127.0.0.1:{port} -I {tgts[0]}"))
def cmd_engine(cfg, action="status", target=None, quiet=False):
    """`gozar engine status|install` — find or fetch the sing-box binary.

    A clone of this repo carries no binary (engines/ is git-ignored: it is 40MB).
    So "I cloned it, what now" has to be one command, and it has to tell the
    user exactly which of the four ways to get an engine they are using.
    """
    from ... import engines as E

    found = E.find_binary("sing-box")
    if action == "status":
        if found is None:
            print("  engine : not found")
            print()
            print(E.INSTALL_HINTS)
            return 2
        print(f"  engine : {found}")
        print(f"  source : {E.source_of(found)}")
        v = None
        try:
            import subprocess
            out = subprocess.run([str(found), "version"], capture_output=True,
                                 text=True, timeout=10).stdout.splitlines()
            v = out[0] if out else None
        except Exception:                                    # noqa: BLE001
            pass
        print(f"  version: {v or 'could not run it'}")
        return 0 if v else 2
    if action == "install":
        dest = Path(target) if target else E.ENGINE_DIR
        # An engine found *outside* our own dir (PATH, pip package, $GOZAR_SINGBOX)
        # is somebody else's install: replacing it belongs to that tool, not to us.
        ours = found is not None and Path(found).parent == Path(dest)
        if ours and not _flag(cfg, "_engine_force"):
            print(f"  already installed: {found}")
            print("  nothing to do (use --reinstall to replace it)")
            return 0
        if found is not None and not ours:
            print(f"  found another engine: {found} ({E.source_of(found)})")
            print(f"  it is already usable — gozar prefers it. Installing a copy in {dest}")
            print("  is only needed if you want gozar to be self-contained.")
        if ours:
            print(f"  replacing the copy in {dest}")
        print(f"  target : {dest}")
        # --yes means "stop asking", NOT "stop talking": the download, the
        # verification and the final binary path must still be visible.
        assume_yes = _flag(cfg, "_engine_yes") or quiet
        if not E.confirm_install(assume_yes=assume_yes):
            print("  cancelled — nothing downloaded. The engine above still works.")
            return 2
        try:
            E.install_official(dest, quiet=quiet)
        except SystemExit as e:
            print(e)
            return 2
        return 0
        return 0
    log.error("unknown engine action: %s (use status or install)", action)
    return 2
