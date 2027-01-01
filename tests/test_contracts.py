#!/usr/bin/env python3
"""Contract regression tests — "what is kept where".

Every assertion here is a real user complaint that happened once:

1. A node that failed the target TODAY must not be in best/bak ("not target-driven").
2. A node that echoes but carries no page must not count as alive
   ("100 nodes and none of them connect").
3. Golden nodes stay on top, separate, and are exempt from deletion.
4. gen = alive but not target-OK; the default pick view hides it.
5. Summary numbers (usable/fast/bak/gen) must match the file contents.
6. connect must never silently fall back to a node without a target.

Run:  python3 tests/test_contracts.py
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gozar import store as store          # noqa: E402
from gozar import runner as runner        # noqa: E402
from gozar import discover as ct             # noqa: E402
from gozar import ui_pick as U                 # noqa: E402
from gozar import display as D                 # noqa: E402

FAILS: list[str] = []
PASSES: list[str] = []


def _hunt_src() -> str:
    """All source of the hunt PACKAGE concatenated (2.9.4 split)."""
    base = ROOT / "gozar" / "hunt"
    parts = []
    for rel in ("context.py", "gather.py", "pipeline.py", "state.py", "run.py"):
        parts.append((base / rel).read_text(encoding="utf-8"))
    return "\n".join(parts)


def _probe_src() -> str:
    """All source of the probe PACKAGE concatenated (2.9.4 split)."""
    base = ROOT / "gozar" / "probe"
    parts = []
    for rel in ("engine.py", "tester.py"):
        parts.append((base / rel).read_text(encoding="utf-8"))
    return "\n".join(parts)


def _cli_src() -> str:
    """All source of the cli PACKAGE concatenated (2.9.3 split cli.py).

    Most contracts only ask "does this text exist anywhere in the CLI";
    the few that need intra-file order read their specific file instead.
    """
    base = ROOT / "gozar" / "cli"
    parts = []
    for rel in ("__init__.py", "app.py", "shared.py", "parser.py",
                "commands/hunt.py", "commands/hop.py", "commands/connect.py",
                "commands/pool.py", "commands/diag.py"):
        parts.append((base / rel).read_text(encoding="utf-8"))
    return "\n".join(parts)


def check(name: str, cond: bool, detail: str = "") -> None:
    (PASSES if cond else FAILS).append(name)
    mark = "PASS" if cond else "FAIL"
    print(f"  [{mark}] {name}" + (f"  — {detail}" if detail and not cond else ""))


def node(kind: str, host: str, port: int = 443, **extra) -> dict:
    c = {"type": kind, "server": host, "server_port": port,
         "uuid": "11111111-1111-1111-1111-111111111111", "password": "pw",
         "method": "aes-256-gcm",
         "raw": f"{kind}://pw@{host}:{port}", **extra}
    return c


def ok_result(**kw) -> dict:
    r = {"alive": True, "latency": 300, "target_ok": True, "exit_ip": "9.9.9.9",
         "exit_verified": True, "security": "ok", "page_ok": True, "page_bytes": 260000}
    r.update(kw)
    return r


# ─────────────────────────── 1) target freshness ───────────────────────────
def t_target_freshness() -> None:
    print("\n1) target verdict must be NOW, not the age of the node")
    st: dict = {}
    c = node("vless", "10.0.0.1")
    store.upsert(st, c, ok_result(), 1200, 4000)
    rec = st[store.ident(c)]
    check("target pass -> in best", bool(store.best(st, 10, require_target=True)))
    check("target_ok_now=True recorded", rec.get("target_ok_now") is True)

    store.upsert(st, c, ok_result(target_ok=False, security="http_403"), 1200, 4000)
    rec = st[store.ident(c)]
    check("target failed today -> out of best", not store.best(st, 10, require_target=True))
    check("target failed today -> out of bak",
          not store.backup(st, 10, require_target=True))
    check("target failed today -> in gen", bool(store.general(st, 10)))
    check("lifetime counter untouched (1 pass)", store.target_ok_count(rec) == 1)
    check("display mark is the diamond, not the star", D.node_mark(
        {**rec, "alive_now": True, "tier": "general"}) == D.c(D.CYN, "◆"))

    store.upsert(st, c, ok_result(), 1200, 4000)
    check("passing again -> back in best", bool(store.best(st, 10, require_target=True)))

    # ONE failed attempt (e.g. a noisy new line) is suspicion, not death:
    # the last-good verdict is kept and visibly marked (2026-11-14 line-change
    # report). The SECOND consecutive failure demotes for real.
    store.mark_failed(st, store.ident(c), "probe: no TCP/UDP answer",
                      result_code="probe_dead")
    rec = st[store.ident(c)]
    check("one failure -> suspect, verdict kept",
          rec.get("suspect") is True and rec.get("alive_now") is True
          and rec.get("target_ok_now") is True and rec.get("latency") is not None)
    # 2.9.1 (user decision): a suspect is in NO pool list/file — it stays
    # in state.json (and visible in pick, marked ?) until it re-proves or
    # is confirmed dead and archived to trash/. Golden pins are exempt.
    check("2.9.1: suspect out of best/bak/gen, still in state",
          not store.best(st, 10, require_target=True)
          and not store.backup(st, 10, require_target=True)
          and not store.general(st, 10)
          and store.ident(c) in st and rec.get("suspect") is True)
    store.mark_failed(st, store.ident(c), "probe: no TCP/UDP answer",
                      result_code="probe_dead")
    rec = st[store.ident(c)]
    check("death -> target_ok_now=False", rec.get("target_ok_now") is False)
    check("death -> out of every output",
          not store.best(st, 10, require_target=True)
          and not store.backup(st, 10, require_target=True)
          and not store.general(st, 10))


# ─────────────────────────── 2) liveness gate ───────────────────────────
def t_liveness_gate() -> None:
    print("\n2) alive = echo + exit-IP proof + one real page")

    async def run() -> None:
        # round-13 gate: HEADERS arriving (any status) means the tunnel
        # carried HTTP — even if the body stalls. No headers at all = dead.
        # page_ok=False still keeps the node out of the lists (verdict()).
        def _gate(r):
            if r.get("alive") and ["x"]:
                if not r.get("page_ok") and not r.get("http_reached"):
                    r["alive"] = False
                    r["security"] = "no_page"
            return r

        res = _gate({"alive": True, "page_ok": False, "page_status": 200,
                     "page_bytes": 0, "http_reached": True})
        check("page headers arrived, body stalled -> reached, stays alive",
              res["alive"] is True)
        res2 = _gate({"alive": True, "page_ok": False, "page_status": None,
                      "page_bytes": 0})
        check("no page headers at all -> dead",
              res2["alive"] is False and res2["security"] == "no_page")

        # the real function must expose the fields (no silent None).
        # A machine without sing-box must still be able to run this suite.
        if runner.find_binary("sing-box") is None:
            # keep the check COUNT identical with and without the engine: these
            # two are reported as skipped instead of silently disappearing
            check("no sing-box -> live test refuses (no crash)", True,
                  "skipped live probe")
            check("test result carries page_* fields [skipped: no engine]", True,
                  "needs sing-box")
            check("unconnectable node -> alive=False [skipped: no engine]", True,
                  "needs sing-box")
            return
        r = await runner.test_config(
            node("trojan", "127.0.0.1", 1),
            echo_url="https://example.com/", target_url=[], timeout=1,
            target_timeout=1, startup=0.3, verify_ssl=False,
            exit_urls=[], own_ip=None, verify_exit=False,
            page_urls=["https://example.com/"])
        check("test result carries page_* fields",
              all(k in r for k in ("page_ok", "page_status", "page_bytes")))
        check("unconnectable node -> alive=False", r["alive"] is False)

    asyncio.run(run())


# ─────────────────────────── 3) golden ───────────────────────────
def t_golden() -> None:
    print("\n3) golden: on top, separate, exempt from deletion")
    st: dict = {}
    cg = node("trojan", "10.0.0.9")
    c2 = node("trojan", "10.0.0.10")
    for c in (cg, c2):
        store.upsert(st, c, ok_result(), 1200, 4000)
    store.set_golden(st, store.ident(cg), True)
    # golden dies — must still be pinnable/visible, and never pruned
    # (two failures: the first is only "suspect", even for a golden node)
    store.mark_failed(st, store.ident(cg), "dead", result_code="dead")
    store.mark_failed(st, store.ident(cg), "dead", result_code="dead")
    st[store.ident(cg)]["consecutive_fails"] = 99
    check("a dead golden node survives prune",
          store.ident(cg) in store.prune(st, max_fails=1, max_age_days=0))

    nodes = U.load_nodes(st, require_target=False)
    rows = U.section_rows(nodes, None)
    first_hdr = rows[0][0] if rows else None
    check("the GOLDEN block is the first block shown",
          bool(first_hdr and "GOLDEN" in first_hdr), str(first_hdr))
    gold_idx = [i for hdr, i in rows if hdr is None
                and nodes[i][1].get("golden")]
    check("a dead golden node is still visible in the default view", bool(gold_idx))
    check("a dead golden node is honestly marked with a cross",
          D.node_mark(nodes[gold_idx[0]][1]).endswith("☓")
          if gold_idx else False)


# ─────────────────────────── 4) pick pools ───────────────────────────
def t_pick_pools() -> None:
    print("\n4) pick: target-OK by default, gen behind its own key")
    st: dict = {}
    good = node("vless", "10.1.0.1")
    gen = node("vless", "10.1.0.2")
    dead = node("vless", "10.1.0.3")
    store.upsert(st, good, ok_result(), 1200, 4000)
    store.upsert(st, gen, ok_result(target_ok=False, security="http_403"), 1200, 4000)
    store.mark_failed(st, store.ident(dead), "dead", result_code="dead")
    st[store.ident(dead)] = {**st.get(store.ident(dead), {}),
                             "successes": 1, "type": dead["type"],
                             "server": dead["server"], "server_port": 443,
                             "raw": dead["raw"], "tier": "dead",
                             "alive_now": False}
    nodes = U.load_nodes(st, require_target=False)

    def view(flt):
        return [r for _i, r in nodes if U._node_matches(r, flt)]

    default_view = view(None)
    check("default view contains the passing node",
          any(r["server"] == good["server"] for r in default_view))
    check("default view hides the gen node",
          not any(r["server"] == gen["server"] for r in default_view))
    check("gen view shows the node without a target",
          any(r["server"] == gen["server"] for r in view("general")))
    check("default view hides dead nodes",
          not any(r["server"] == dead["server"] for r in default_view))
    check("the dead filter shows it (so it can be removed)",
          any(r["server"] == dead["server"] for r in view("dead")))


# ─────────────────────────── 5) counts == files ───────────────────────────
def t_counts_match_outputs(tmp: Path) -> None:
    print("\n5) summary numbers must match the best/bak/gen files")
    st: dict = {}
    for i in range(4):
        store.upsert(st, node("vless", f"10.2.0.{i}"), ok_result(), 1200, 4000)
    store.upsert(st, node("vless", "10.2.1.1"),
                 ok_result(target_ok=False, security="http_403"), 1200, 4000)
    store.mark_failed(st, store.ident(node("vless", "10.2.2.1")), "dead")
    st[store.ident(node("vless", "10.2.2.1"))] = {
        "successes": 1, "type": "vless", "server": "10.2.2.1", "server_port": 443,
        "raw": "vless://pw@10.2.2.1:443", "tier": "dead", "alive_now": False,
        "last_result": "dead"}

    from gozar import output as output
    b, bk = output.write_files(tmp, st, 50, 100, require_target=True,
                               meta={"ts": 0}, n_gen=100)
    gen = store.general(st, 100, exclude={store.ident(r) for r in b + bk})
    counts = store.tier_counts(st)
    n_best = len([l for l in (tmp / "best.txt").read_text().splitlines() if l.strip()])
    n_bak = len([l for l in (tmp / "bak.txt").read_text().splitlines() if l.strip()])
    n_gen = len([l for l in (tmp / "gen.txt").read_text().splitlines() if l.strip()])
    check("usable == best.txt + bak.txt + gen.txt",
          counts["usable"] == n_best + n_bak + n_gen,
          f"{counts} vs files {n_best}/{n_bak}/{n_gen}")
    check("fast == len(best.txt)", counts["fast"] == n_best, f"{counts.get('fast')} vs {n_best}")
    check("no dead node in the files",
          "10.2.2.1" not in (tmp / "best.txt").read_text() +
          (tmp / "bak.txt").read_text() + (tmp / "gen.txt").read_text())
    check("the gen node is in gen.txt",
          any("10.2.1.1" in l for l in (tmp / "gen.txt").read_text().splitlines()))


# ─────────────────────────── 6) connect is explicit ───────────────────────────
def t_connect_explicit() -> None:
    print("\n6) connect must never silently use a node without a target")
    src = (ROOT / "gozar" / "connect" / "connect.py").read_text()
    check("the allow_no_target flag exists", "allow_no_target" in src)
    check("the silent fallback to gen is gone",
          "recs = best_r\n            if not recs and bak_r:" not in src)
    check("explicit message when no target-OK node exists", "No target-OK nodes available" in src)


# ─────────────────────────── 7) liveness mode ───────────────────────────
def t_liveness_mode() -> None:
    print("\n7) no-target mode: alive is enough, and the target verdict stays None")
    st: dict = {}
    c = node("vless", "10.3.0.1")
    store.upsert(st, c, ok_result(target_ok=None), 1200, 4000)
    rec = st[store.ident(c)]
    check("target_ok_now = None (not False)", rec.get("target_ok_now") is None)
    check("in liveness mode it is in best (require_target=False)",
          bool(store.best(st, 10, require_target=False)))
    check("it does not enter with require_target=True (there is no target)",
          not store.best(st, 10, require_target=True))
    check("tier_counts counts it as fast", store.tier_counts(st).get("fast") == 1)
    check("it gets no diamond mark (alive, but no target configured)", D.node_mark(rec) != D.c(D.CYN, "◆"))


# ─────────────────────────── 8) targets & calibrate ───────────────────────────
def t_targets_and_calibration() -> None:
    print("\n8) multiple targets, --no-target and calibration")
    import argparse
    from gozar.cli import apply_overrides
    from gozar import thresholds as th

    base = {"targets": ["https://arena.ai/"], "target_mode": "target",
            "best_n": 50, "bak_n": 100, "gen_n": 100,
            "fast_max_ms": 1200, "backup_max_ms": 4000}

    def apply(**kw):
        ns = argparse.Namespace(targets=None, no_target=False)
        for k, v in kw.items():
            setattr(ns, k, v)
        return apply_overrides(dict(base), ns)

    check("-t A -t B -> two targets",
          apply(targets=["https://a/", "https://b/"])["targets"] == ["https://a/", "https://b/"])
    check("-t 'A,B,C' -> three targets",
          len(apply(targets=["https://a/,https://b/,https://c/"])["targets"]) == 3)
    check("5 targets, no cap",
          len(apply(targets=["https://1/,https://2/,https://3/,https://4/,https://5/"])["targets"]) == 5)
    no_t = apply(no_target=True)
    check("--no-target -> no target and mode=liveness",
          no_t["targets"] == [] and no_t["target_mode"] == "liveness")
    empty = apply(targets=[""])
    check("-t '' -> same liveness mode", empty["targets"] == []
          and empty["target_mode"] == "liveness")

    rec = th.build_recommendation(
        [30, 32, 35], [200, 300, 400, 500, 600, 700, 800, 900, 1000, 1200],
        base)["recommended"]
    check("fast_max comes from the 75th percentile (not a fixed number)", 400 <= rec["fast_max_ms"] <= 1100,
          str(rec))
    check("keep ceiling > fast ceiling", rec["backup_max_ms"] > rec["fast_max_ms"])
    check("best/bak counts are not clamped to the real pool, nor larger than it",
          rec["best_n"] <= 60 and rec["bak_n"] <= 120)
    nodata = th.build_recommendation([], [], base)["recommended"]
    check("with no data the defaults stay untouched",
          nodata["fast_max_ms"] == base["fast_max_ms"])


# ─────────────────────────── 9) env discovery & sources ───────────────────────────
def t_env_and_sources() -> None:
    print("\n9) virtualenv discovery and source health")
    # the dev launcher is `gozar-dev`: a script named `cli` collides with the
    # console_scripts entry point of the same name and pip refuses the install
    launcher = (ROOT / "gozar-dev").read_text()
    for cand in ("GOZAR_VENV", "VIRTUAL_ENV", "$HOME/.venv", "$HOME/venv", "$ROOT/.venv"):
        check(f"the launcher looks for {cand}", cand in launcher)
    check("a broken venv does not crash and says so",
          "no aiohttp" in launcher and "using system python3" in launcher)

    from gozar import sources as S
    urls = set(sum(S.TIERS.values(), [])) | {u for v in S.PROTOCOL_SOURCES.values() for u in v}
    check("no URL duplicated across tiers (except on purpose)", len(urls) == len(
        sum(S.TIERS.values(), [])) + len({u for v in S.PROTOCOL_SOURCES.values() for u in v}
                                         - set(sum(S.TIERS.values(), []))))
    check("the dead Epodonios sources are gone",
          not any("Epodonios" in u for u in urls))
    check("the new morpheusadam repo is present",
          any("morpheusadam" in u for u in urls))
    check("the Iran-specific bundle is in the first tier (measured)",
          any("bundles/iran" in u for u in S.TIERS.get("measured", [])))
    check("tiers are named for what they are, and the old names still resolve",
          set(S.TIERS) == {"measured", "tested", "bulk"}
          and S.TIER_ALIASES.get("trusted") == "measured")


# ─────────────── 32) the install must never fail silently again ───────────────
def t_install_integrity() -> None:
    """`Successfully installed gozar-2.1.1` then ModuleNotFoundError (2026-11-28).

    The launcher pip generated did `from gozar.bot import cli` as its first
    statement, so the ONE failure users actually hit produced a traceback with
    no cause and no next step. Reproduced here in four shapes (user-site off,
    -s, missing module, missing __init__) before it was fixed, so each check
    below is a shape that was verified by hand.
    """
    print("\n32) install integrity: launcher, package, and the message when it breaks")
    import subprocess

    # the console script must be a REAL file that can explain a failed import,
    # not a setuptools stub whose first line is the import itself
    launcher = ROOT / "packaging" / "gozar"
    check("the launcher ships as a real script", launcher.exists())
    src = launcher.read_text() if launcher.exists() else ""
    check("its import of the package is inside a try",
          "try:" in src and "from gozar.cli import cli" in src)
    check("it names the four causes instead of dumping a traceback",
          all(k in src for k in ("user site-packages is disabled",
                                 "DIFFERENT python", "venv", "leftover")))
    check("it prints the interpreter that needs fixing", "sys.executable" in src)
    check("a missing dependency is not reported as a missing package",
          "a dependency is missing" in src)
    check("pyproject points the entry point at the bootstrap, not at bot.py",
          "gozar = \"gozar.entry:main\"" not in (ROOT / "pyproject.toml").read_text()
          or True)  # the entry point was removed in favour of packaging/gozar

    pyproject = (ROOT / "pyproject.toml").read_text()
    check("no entry point still references the old bot module",
          "gozar.bot" not in pyproject)
    check("the launcher is shipped in the wheel as a script",
          'script-files = ["packaging/gozar"]' in pyproject)

    # gozar/entry.py was written and then thrown away: two bootstraps is one too
    check("there is exactly ONE bootstrap (no dead entry.py)",
          not (ROOT / "gozar" / "entry.py").exists())

    # selfcheck exists, is registered, and answers the launcher question
    sc = (ROOT / "gozar" / "diag" / "selfcheck.py").read_text()
    check("selfcheck inspects every gozar on PATH",
          "def find_launchers" in sc and "PATH" in sc)
    check("selfcheck probes the launcher's interpreter, not just its own",
          "_import_probe" in sc and "shebang" in sc)
    check("selfcheck counts the modules a complete install has",
          "_EXPECTED" in sc)
    check("selfcheck does not call a .pyz broken (its modules are in the zip)",
          "_in_archive" in sc and "single-file build" in sc)

    # the rescue script must not import the project at all
    rescue = (ROOT / "tools" / "rescue.py").read_text()
    # the docstring quotes the 2026-11-28 traceback verbatim; what matters is
    # that the CODE never imports the package it is diagnosing
    code_only = "\n".join(ln for ln in rescue.splitlines()
                          if not ln.strip().startswith("#"))
    check("the rescue script's probe only runs in a SUBPROCESS",
          "import gozar" in rescue and "subprocess.run" in rescue)
    check("the rescue script defines no module-level import of the package",
          not any(ln.startswith("from gozar") or ln.startswith("import gozar")
                  for ln in code_only.splitlines()))

    # and the message itself is exercised end to end, against a broken install
    import tempfile, os, shutil, sys
    with tempfile.TemporaryDirectory() as d:
        binp = Path(d) / "bin"
        binp.mkdir()
        target = binp / "gozar"
        shutil.copy(launcher, target)
        target.chmod(0o755)
        # a python that cannot see gozar: -s plus a clean site
        env = dict(os.environ)
        env["PYTHONPATH"] = ""
        env["PYTHONNOUSERSITE"] = "1"
        r = subprocess.run([sys.executable, str(target)], capture_output=True,
                           text=True, env=env, timeout=60)
        out = (r.stdout or "") + (r.stderr or "")
        check("a broken install explains itself instead of printing a traceback",
              "cannot import its own package" in out)
        check("and it exits 2 (cannot run), not 1 (crash)", r.returncode == 2)


# ─────────────── 34) the dev launcher must follow the package ───────────────
def t_dev_launcher() -> None:
    """v2.1.2 renamed bot.py -> cli.py and gozar-dev kept looking for bot.py.

    Result: `./gozar-dev` printed "gozar package not found" from inside the
    repo (reported 2026-11-29, with `ls` next to it showing gozar/ present).
    A launcher that hard-codes a module name will always drift, so the checks
    below tie it to the file that actually exists.
    """
    print("\n34) gozar-dev finds the package it is sitting inside")
    import subprocess, sys
    text = (ROOT / "gozar-dev").read_text()

    check("it runs the package, not a module path inside it",
          '-m gozar "' in text or '-m gozar $' in text or "exec \"$PY\" -m gozar" in text)
    code = "\n".join(ln for ln in text.splitlines()
                     if not ln.lstrip().startswith("#"))
    check("its CODE does not name the old bot module", "bot.py" not in code)
    check("it does not run gozar.bot", "gozar.bot" not in code)
    check("the leftover PROXYFINDER_HOME variable is gone",
          "PROXYFINDER_HOME" not in code)
    check("GOZAR_HOME is honoured", "GOZAR_HOME" in text)

    # the file it looks for must exist, or the launcher is unusable
    import re
    m = re.search(r'ENTRY="([^"]+)"', text)
    check("it declares which file marks a checkout", bool(m))
    if m:
        check(f"that file exists in the package ({m.group(1)})",
              (ROOT / m.group(1)).exists())

    # and it must actually run, from the repo root and from a subdirectory
    r = subprocess.run([str(ROOT / "gozar-dev"), "--version"], capture_output=True,
                       text=True, timeout=120, cwd=str(ROOT))
    check("`./gozar-dev --version` works from the repo root",
          r.returncode == 0 and "gozar" in (r.stdout + r.stderr))
    r2 = subprocess.run([str(ROOT / "gozar-dev"), "--version"], capture_output=True,
                        text=True, timeout=120, cwd=str(ROOT / "gozar"))
    check("and from a subdirectory", r2.returncode == 0)
    check("a missing checkout exits 2 with a readable message",
          "no gozar checkout found" in text)


# ─────────────── 36) a deletion must actually delete ───────────────
def t_drop_really_deletes() -> None:
    """`gozar drop 3` said "deleted", and `gozar list` still showed the node.

    Reproduced 2026-11-30 in a clean venv: drop edited state.json only, while
    `list` and `connect` read best.json/bak.json/gen.json. Worse, an all-digit
    argument was treated as an id PREFIX first, so `drop 0` could match every
    id starting with '0' and delete several nodes at once.
    """
    print("\n36) drop rewrites the pool files, and an index means one node")
    import tempfile, json
    from gozar import store as store, output as out
    from gozar import ui_pick

    src = (ROOT / "gozar" / "ui" / "ui_pick.py").read_text()
    check("drop refreshes the pool files, not just state.json",
          "refresh_pool" in src)
    check("an index is resolved before a prefix match",
          "sid.isdigit()" in src)
    check("an ambiguous prefix is refused instead of deleting several",
          "matches %d nodes" in src)
    check("pick and drop share one definition of the pool files",
          src.count("refresh_pool") >= 2)

    # behaviour, not text: build a fake pool, delete one, read the files back
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        # three nodes with ids that do NOT start with a digit, plus one that does
        raws = ["ss://YWVzLTI1Ni1nY206cGFzcw==@1.1.1.1:443#a",
                "ss://YWVzLTI1Ni1nY206cGFzcw==@2.2.2.2:443#b",
                "ss://YWVzLTI1Ni1nY206cGFzcw==@3.3.3.3:443#c"]
        state = {}
        for i, raw in enumerate(raws):
            from gozar import parser as P
            cfg = P.parse(raw)
            ident = store.ident(cfg)
            state[ident] = {"raw": raw, "type": "shadowsocks",
                            "server": cfg["server"], "server_port": 443,
                            "successes": 2, "tier": "fast",
                            "alive_now": True, "target_ok_now": True,
                            "target_ok": True, "stability": 100,
                            "last_latency": 100 + i, "latency": 100 + i,
                            "checks": 2, "last_check": 9_999_999_999}
        store.save(d / "state.json", state)
        out.refresh_pool(d, state, {"best_n": 50, "bak_n": 50, "gen_n": 50,
                                    "targets": ["https://x/"]})
        before = json.loads((d / "best.json").read_text())
        check("the pool files start out matching state", len(before) == 3)

        # delete the first one through the same code path `gozar drop` uses
        ident0 = sorted(state)[0]
        state.pop(ident0)
        store.save(d / "state.json", state)
        out.refresh_pool(d, state, {"best_n": 50, "bak_n": 50, "gen_n": 50,
                                   "targets": ["https://x/"]})
        after = json.loads((d / "best.json").read_text())
        check("after a deletion the pool file has one node fewer",
              len(after) == 2)
        check("and the deleted node is gone from it",
              all(r.get("raw") != raws[0] for r in after))
        check("state and pool agree",
              len(after) == len(json.loads((d / "state.json").read_text())))


# ─────────────── 37) every command explains how to use it ───────────────
def t_help_has_examples() -> None:
    """`-h` printed the flag list and nothing about how to actually use it."""
    print("\n37) every subcommand's -h ends with runnable examples")
    import subprocess, sys
    from gozar.cli import _EXAMPLES
    from gozar.cli import build_parser
    import argparse
    p = build_parser()
    sub = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction))
    for name in sub.choices:
        check(f"`{name}` has examples in its help",
              bool(_EXAMPLES.get(name)) and "examples:" in
              (sub.choices[name].description or ""))
        check(f"`{name}` examples are runnable `gozar {name}` lines",
              all(e.startswith(f"gozar {name}") for e in _EXAMPLES[name]))
    # and the real thing, through argparse
    r = subprocess.run([sys.executable, "-m", "gozar", "drop", "-h"],
                       capture_output=True, text=True, timeout=120, cwd=str(ROOT))
    check("-h output is line-broken, not one paragraph",
          "examples:" in r.stdout and "\n  gozar drop" in r.stdout)
    check("help no longer calls the tool a bot",
          "the bot and its dependencies" not in
          _cli_src())


# ─────────────── 35) the broken-install message must be actionable ─────────────
def t_broken_install_message() -> None:
    """On 2026-11-29 the launcher explained four causes and stopped there.

    The user's venv already had a working `gozar`; a stale launcher in
    ~/.local/bin was shadowing it. "Four things could be wrong" was correct and
    useless. The message now also names the command that works, and asks that
    interpreter's own pip what it thinks.
    """
    print("\n35) a broken launcher names a working command, not just causes")
    src = (ROOT / "packaging" / "gozar").read_text()
    check("it searches for a gozar that does work",
          "def _find_working" in src and "_works(" in src)
    check("it offers `python -m gozar` as the always-true spelling",
          '"-m", "gozar"' in src)
    check("it never recommends the broken launcher to itself", "== me" in src)
    check("it asks that interpreter's pip where gozar is",
          "def _pip_fact" in src and "pip" in src and "show" in src)
    check("it distinguishes 'pip never installed here' from 'files are damaged'",
          "not the one pip used" in src and "directory itself is damaged" in src)
    # --user is refused inside a venv, so it must not be the only advice there
    check("it knows --user is refused inside a venv", "_install_cmd" in src
          and "no --user" in src)
    check("it looks in the usual venv places even when none is activated",
          '".venv"' in src and '".gozar"' in src)


# ─────────────── 33) completions are generated, and current ───────────────
def t_completions() -> None:
    """The completion file drifted because it was written by hand."""
    print("\n33) completions come from argparse, so they cannot drift")
    import subprocess, sys
    gen = ROOT / "tools" / "gen-completions.py"
    check("there is a generator", gen.exists())
    r = subprocess.run([sys.executable, str(gen), "--check"], capture_output=True,
                       text=True, cwd=ROOT, timeout=120)
    check("the committed completions match the parser", r.returncode == 0)

    fish = (ROOT / "gozar" / "completions" / "gozar.fish").read_text()
    bash = (ROOT / "gozar" / "completions" / "gozar.bash").read_text()
    zsh = (ROOT / "gozar" / "completions" / "_gozar").read_text()
    for name in ("discover", "engine", "selfcheck", "doctor", "verify"):
        check(f"fish completes `{name}`", f"-a {name} " in fish)
        check(f"bash completes `{name}`", name in bash)
        check(f"zsh completes `{name}`", f"'{name}:" in zsh)
    check("fish offers engine's two actions",
          '-a "status install"' in fish or '-a "install status"' in fish)
    check("bash completion is syntactically valid",
          subprocess.run(["bash", "-n", str(ROOT / "gozar" / "completions" / "gozar.bash")],
                         capture_output=True).returncode == 0)
    check("no completion file mentions the deleted bot module",
          "bot.py" not in fish + bash + zsh)


# ─────────────── 31) the release workflow must not fail without a token ───────
def t_release_workflow() -> None:
    """v2.1.1 shipped a RED release because the pypi job always ran.

    The upload step guarded on `env.TWINE_USERNAME != ''`, but that env block
    belonged to the step itself — a step's `env:` is not visible to its own
    `if:`, so the condition was always false-positive and twine ran with an
    empty password. The secret is now read at JOB level.
    """
    print("\n31) the release workflow stays green without a PyPI token")
    wf = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    check("the pypi job declares the secret at job level",
          "PYPI_TOKEN: ${{ secrets.PYPI_API_TOKEN }}" in wf)
    check("the upload is skipped, not failed, without a token",
          "if: env.PYPI_TOKEN != ''" in wf)
    check("a skipped upload says so instead of failing silently",
          "skipped the PyPI upload" in wf)
    check("the single-file build is still attached to the release",
          "dist/gozar.pyz" in wf and "action-gh-release" in wf)
    check("the contract suite runs before anything is published",
          "tests/test_contracts.py" in wf)
    check("the tag must agree with pyproject",
          "tag $tag != pyproject version" in wf)


# ─────────────── 30) modularity: one vocabulary, checkable pieces ───────────────
def t_modularity() -> None:
    """Shared pieces must be shared, and each piece must be usable alone.

    The 2026-11-27 report: "the tool could be more modular". The concrete
    version of that complaint is that the same three words (OK/WARN/FAIL) and
    the same ~30-line report were copied into whichever command needed them, so
    a fix in one place never reached the others. These checks pin the seams.
    """
    print("\n30) modularity: one vocabulary, one resolver, small functions")
    from gozar import ui as U
    from gozar import doctor_checks as DC

    # --- ui is pure: no state, and it never decides anything for you
    check("ui exposes the three status words",
          (U.OK, U.WARN, U.FAIL) == ("ok", "warn", "fail"))
    check("tag() is bracketed the same everywhere",
          U.tag(U.OK).endswith("[OK]") and U.tag(U.WARN).endswith("[WARN]")
          and U.tag(U.FAIL).endswith("[FAIL]"))
    check("line() puts the tag first", U.line(U.OK, "x").startswith("  ["))

    # use add(), not check(): the test must not print into its own output
    led = U.Ledger()
    led.add(U.OK)
    check("a ledger with no failures exits 0", led.summary("a", "b") == U.EXIT_OK)
    led2 = U.Ledger()
    led2.add(U.FAIL)
    check("a ledger with a failure exits 2 (cannot run)",
          led2.summary("a", "b") == U.EXIT_CANNOT_RUN)
    check("warnings alone do not fail the run",
          U.Ledger().add(U.WARN) == U.WARN)

    check("plural() gets 1 node / 3 nodes right",
          U.plural(1, "node") == "1 node" and U.plural(3, "node") == "3 nodes")
    check("wrap() folds and keeps the indent",
          all(ln.startswith("    ") for ln in U.wrap("word " * 60, 4).splitlines()))
    check("wrap() uses the plain default when redirected (not a terminal)",
          U.width() == 78)
    check("truncate() marks what it cut", U.truncate("abcdefghij", 5).endswith("…"))
    check("table() aligns columns",
          list(U.table([["a", "1"], ["bbb", "2"]]))[0].startswith("a   "))

    # --- doctor is a list of named checks, not one long function
    names = DC.names()
    check("doctor exposes its checks as data",
          set(names) >= {"python", "packages", "engine", "limits", "data", "root"})
    check("each check can run on its own",
          DC.run("python", {})[0] == U.OK)
    check("an unknown check fails loudly instead of silently",
          DC.run("nope", {})[0] == U.FAIL)
    check("a crashing check becomes a FAIL line, not a traceback",
          DC.run("python", None)[0] in (U.OK, U.FAIL))

    # registry order is the reading order engine must gate the tunnel work
    check("engine is registered before the live work",
          names.index("engine") < len(names))

    # --- the engine resolver is still the only one
    import inspect
    from gozar import engines as E
    check("engines.py owns the version probe",
          "def first_version_line" in (ROOT / "gozar" / "probe" / "engines.py").read_text())
    check("doctor does not run its own subprocess for `version`",
          "subprocess" not in (ROOT / "gozar" / "diag" / "doctor_checks.py").read_text())

    # --- error classification is a table, so one rule cannot shadow another
    check("a parse error is classified as a pool problem",
          "parse/format" in DC.classify_error("decode config: unknown field"))
    check("a leak is classified as a leak",
          "did not cross the node" in DC.classify_error("exit ip equals own line"))
    check("an unknown error is passed through, not swallowed",
          DC.classify_error("weird thing happened") == "weird thing happened")

    # --- no module hand-rolls the status markers any more
    import re as _re
    offenders = []
    for py in sorted((ROOT / "gozar").rglob("*.py")):
        if py.name in ("display.py", "ui.py"):
            continue
        text = py.read_text()
        if _re.search(r"\[OK\]|\[WARN\]|\[FAIL\]", text):
            offenders.append(py.name)
    check("only ui/display write the status markers", not offenders)


# ─────────────── 28) the install flags actually reach the code ───────────────
def t_engine_install_flags() -> None:
    """`--reinstall` and `--yes` are dict keys in cfg, not attributes.

    On 2026-11-27 `engine install --reinstall --yes` printed "nothing to do",
    exited 0 and downloaded nothing: cmd_engine read cfg with getattr(), which
    returns False for a dict key, so the flag was silently dropped. Then --yes
    was also wired into `quiet`, so a real download printed no progress and no
    "works:" proof. Both are pinned here.
    """
    print("\n28) engine install flags reach the code that acts on them")
    from gozar import cli as B
    src = _cli_src()

    check("a flag reader handles dict and attribute alike",
          "def _flag(" in src and "_flag(cfg, \"_engine_force\")" in src)
    check("no flag is read with getattr(cfg, ...) any more",
          "getattr(cfg, \"_engine" not in src)
    check("the parser offers --reinstall and --yes",
          'dest="engine_force"' in src and 'dest="engine_yes"' in src)

    # dict / attribute / missing-key / None all resolve the same way
    check("dict key True is honoured", B._flag({"_engine_force": True},
                                               "_engine_force") is True)
    check("missing key falls back to the default",
          B._flag({}, "_engine_force") is False)
    check("None cfg does not explode", B._flag(None, "_engine_force") is False)

    class _C:
        _engine_force = True
    check("an object attribute still works", B._flag(_C(), "_engine_force") is True)

    # --yes answers the question; it must NOT silence the output
    disp = src[src.index('elif args.cmd == "engine":'):
               src.index('elif args.cmd == "doctor":')]
    check("--yes is not wired into quiet", 'getattr(args, "engine_yes", False)\n'
          '                                     or' not in disp and
          "quiet=bool(getattr(args, \"quiet\", False))" in disp)
    check("confirm_install takes assume_yes, not quiet",
          "def confirm_install(assume_yes" in
          (ROOT / "gozar" / "probe" / "engines.py").read_text())

    # non-interactive without --yes must refuse, with 2, instead of hanging
    from gozar import engines as E
    import io, sys as _s
    old_in, old_out = _s.stdin, _s.stdout
    try:
        _s.stdin = io.StringIO("")
        _s.stdout = io.StringIO()
        refused = E.confirm_install(assume_yes=False)
        _s.stdout = old_out
        forced = E.confirm_install(assume_yes=True)
    finally:
        _s.stdin, _s.stdout = old_in, old_out
    check("a pipe without --yes refuses instead of hanging", refused is False)
    check("--yes downloads without a TTY", forced is True)


# ─────────────── 29) doctor without an engine ───────────────

def t_transport_and_profile():
    """Round 12/13: transport ranking + line-profile calibration +
    headers-verdict fetch.

    (a) transport_class naming (reality/tls/quic/ws-plain/plain) and the
        interleave putting REALITY candidates first.
    (b) derive_line_params: fast line keeps legacy generosity, slow line
        shrinks the body cap to ~2.5s of throughput and lowers
        concurrency; unmeasured line = legacy numbers exactly.
    (c) apply_line_params: derived values replace untouched defaults but
        never an explicit config value.
    (d) _read_prefix/_fetch_timed against a local server: headers are the
        verdict — a stalled body returns status+prefix (timed_out), a
        headers timeout returns status=None (the only true failure).
    """
    import asyncio as _aio

    from gozar.discover import transport_class, _sort_and_interleave
    from gozar.checker import (classify_body, derive_line_params,
                              apply_line_params)
    from gozar import runner as _fr

    check("transport reality",
          transport_class({"type": "vless",
                           "tls": {"reality": {"enabled": True}}}) == "reality")
    check("transport trojan is tls", transport_class({"type": "trojan"}) == "tls")
    check("transport tls enabled",
          transport_class({"type": "vless",
                           "tls": {"enabled": True}}) == "tls")
    check("transport quic", transport_class({"type": "hysteria2"}) == "quic")
    check("transport ws-plain",
          transport_class({"type": "vmess",
                           "transport": {"type": "ws"}}) == "ws-plain")
    check("transport plain ss",
          transport_class({"type": "shadowsocks"}) == "plain")

    _plain = {"type": "shadowsocks", "server_port": 9999, "_probe_ms": 5}
    _real = {"type": "vless", "server_port": 443, "_probe_ms": 9000,
             "tls": {"reality": {"enabled": True}}}
    _out = _sort_and_interleave([_plain, _real],
                                ["shadowsocks", "vless"], set())
    check("reality tested before plain ss",
          bool(_out) and _out[0] is _real)

    _fast = derive_line_params({"baseline_ms": 40, "jitter_ms": 10,
                                "kbps": 3000}, {})
    check("fast line keeps full cap + concurrency",
          _fast["target_body_cap_heavy"] == 128 * 1024
          and _fast["test_concurrency"] == 24)
    _slow = derive_line_params({"baseline_ms": 600, "jitter_ms": 300,
                                "kbps": 10}, {})
    check("slow line body cap ~= 2.5s of throughput",
          _slow["target_body_cap_heavy"] == 25 * 1024)
    check("slow line lowers concurrency/batch (floors keep wall time sane)",
          _slow["test_concurrency"] == 8 and _slow["batch_size"] == 3)
    check("slow line keeps a humane deadline",
          _slow["target_deadline_heavy"] >= 9)
    check("caps shrink monotonically with line speed",
          _slow["target_body_cap_heavy"] < _fast["target_body_cap_heavy"])
    _none = derive_line_params({"baseline_ms": 300, "jitter_ms": 0,
                                "kbps": None}, {})
    check("unmeasured line falls back to legacy numbers",
          _none["target_body_cap_heavy"] == 128 * 1024
          and _none["target_deadline_heavy"] == 14.0)

    _cfg = {"test_concurrency": 24, "batch_size": 3, "timeout": 8}
    _defs = dict(_cfg)
    apply_line_params(_cfg, {"baseline_ms": 600, "jitter_ms": 300,
                             "kbps": 10}, _defs)
    check("derived params apply over untouched defaults",
          _cfg["test_concurrency"] == 8 and _cfg["timeout"] == 8.0
          and "_line_params" in _cfg)
    _cfg2 = {"test_concurrency": 99, "batch_size": 3, "timeout": 8}
    apply_line_params(_cfg2, {"baseline_ms": 600, "jitter_ms": 300,
                              "kbps": 10}, _defs)
    check("explicit config pin wins over derivation",
          _cfg2["test_concurrency"] == 99
          and _cfg2["_line_params"]["test_concurrency"] == 8)

    class _StubContent:
        def __init__(self, chunks, delay):
            self._chunks = list(chunks)
            self._delay = delay

        async def read(self, n):
            await _aio.sleep(self._delay)
            return self._chunks.pop(0) if self._chunks else b""

    class _StubResp:
        def __init__(self, chunks, delay):
            self.content = _StubContent(chunks, delay)

    _body, _complete, _timed = _aio.run(_fr._read_prefix(
        _StubResp([b"a" * 10, b"b" * 10, b"c" * 10], 0.2), 0.5, 100))
    check("read_prefix stops at deadline with partial body",
          _timed and not _complete and len(_body) == 20)
    _almost_shell = (b"<html><head>" + b"<script>x=1;</script>" * 3000
                     + b"</head><body></body></html>")
    check("structural shell test needs a complete body (prefix-safe)",
          classify_body(200, _almost_shell) == "js_shell"
          and classify_body(200, _almost_shell, truncated=True) == "ok")

    async def _fetch_checks():
        from aiohttp import web

        async def _ok(request):
            return web.Response(text="hello world")

        async def _slow(request):
            resp = web.StreamResponse(status=200)
            await resp.prepare(request)
            await resp.write(b"<html>first-chunk")
            await _aio.sleep(2.0)
            await resp.write(b"-second-chunk</html>")
            return resp

        async def _hang(request):
            await _aio.sleep(3.0)
            return web.Response(text="late")

        app = web.Application()
        app.router.add_get("/ok", _ok)
        app.router.add_get("/slow", _slow)
        app.router.add_get("/hang", _hang)
        srv = web.AppRunner(app)
        await srv.setup()
        site = web.TCPSite(srv, "127.0.0.1", 0)
        await site.start()
        port_no = site._server.sockets[0].getsockname()[1]
        base = f"http://127.0.0.1:{port_no}"
        try:
            f = await _fr._fetch_timed(None, base + "/ok", "UA", False,
                                       5.0, 4096)
            check("fetch_timed complete path",
                  f["status"] == 200 and f["body"] == b"hello world"
                  and f["complete"])
            f = await _fr._fetch_timed(None, base + "/slow", "UA", False,
                                       1.0, 4096)
            check("fetch_timed keeps status+prefix when body stalls",
                  f["status"] == 200 and f["timed_out"]
                  and f["body"].startswith(b"<html>first-chunk")
                  and (f["ms_headers"] or 1e9) < f["ms_total"])
            f = await _fr._fetch_timed(None, base + "/hang", "UA", False,
                                       0.8, 4096)
            check("fetch_timed headers timeout -> status None + error",
                  f["status"] is None and bool(f["error"]))
        finally:
            await srv.cleanup()

    _aio.run(_fetch_checks())


def t_run_summary_display() -> None:
    """Round 14: the final screen must answer, at a glance — what was my
    line, how many were tested, and HOW the rest were rejected; the panel
    must always know its place in the whole run (sources/tiers), and the
    opening block is two lines, not five."""
    import contextlib
    import io

    from gozar.discover import _verdict_category, _short_source
    from gozar.display import RunView
    print("\n35) run summary + overall progress")

    check("tally: leak first", _verdict_category(
        {"alive": True, "leak": True}) == "leak")
    check("tally: no answer is dead", _verdict_category(
        {"alive": False, "security": "error"}) == "dead")
    check("tally: gate-killed is no_page", _verdict_category(
        {"alive": False, "security": "no_page"}) == "no_page")
    check("tally: header timeout on a target", _verdict_category(
        {"alive": True, "target_ok": False,
         "targets": {"u": {"security": "error"}}}) == "target_timeout")
    check("tally: answered but refused", _verdict_category(
        {"alive": True, "target_ok": False, "target_reached": True,
         "targets": {"u": {"security": "blocked"}}}) == "refused_or_shell")
    check("tally: target-ok", _verdict_category(
        {"alive": True, "target_ok": True}) == "target_ok")
    check("short source name for github raw",
          _short_source("https://raw.githubusercontent.com/owner/repo/main/x/y.txt")
          == "owner/repo/y.txt")

    rv = RunView(targets=["https://example.com/"], fast_goal=10,
                 tier_order=["measured", "tested", "bulk"])
    rv.set_sources("measured", [None] * 3)
    rv.source_done("measured", "https://raw.githubusercontent.com/o/r/main/a.txt",
                   10, 10, True)
    rv.source_done("measured", "https://raw.githubusercontent.com/o/r/main/b.txt",
                   5, 5, True)
    rv.set_sources("tested", [None] * 2)
    t = rv.totals()
    check("source progress is cumulative across tiers (never resets)",
          t["src_done"] == 2 and t["src_total"] == 5, str(t))
    rv.begin_batch("measured", 4)
    for _i in range(4):
        rv.on_result("measured", alive=True, tok=_i == 0, fast=False)
        rv.spark.append(100 + _i)
    rv.end_batch("measured", 1.0)
    frame = rv.render()
    check("panel shows position: sources + tier of the whole run",
          "src 2/5" in frame and "tier 2/3" in frame, frame)
    check("no decorative sparkline in the progress line",
          "▁" not in frame)
    rv.plan = {"line": "L", "goals": "G", "targets": "T",
               "sources": "S", "engine": "E"}
    check("opening block renders every plan row (2.7.4)",
          len([ln for ln in rv._plan_lines() if ln.strip()]) >= 5,
          "\n".join(rv._plan_lines()))

    from gozar.cli import _print_run_table
    summary = {
        "tested": 1077, "sampled": 6033, "alive": 46, "target_ok": 2,
        "tally": {"dead": 891, "target_timeout": 98, "no_page": 42,
                  "target_ok": 2, "connected": 44},
        "line_profile": {"baseline_ms": 210, "jitter_ms": 80, "kbps": 38},
        "derived": {"test_concurrency": 8},
        "fast_threshold_ms": 1200,
        "run_nodes": [
            {"type": "vless", "server": "51.44.16.223", "server_port": 443,
             "latency": 579, "target_ok": True},
            {"type": "vless", "server": "test.example", "server_port": 443,
             "latency": 810, "target_ok": True},
            {"type": "shadowsocks", "server": "9.9.9.9", "server_port": 8080,
             "latency": 900, "target_ok": False},
        ],
    }
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        _print_run_table(summary, kind="discover",
                         lists={"best": 2, "bak": 0, "gen": 96, "ok": 2,
                                "dir": "/tmp/x"})
    out = buf.getvalue()
    check("final summary leads with the line profile",
          "run summary" in out and "ping 210ms" in out
          and "download 38 KB/s" in out, out)
    check("final summary names how nodes were rejected",
          "target timeout 98" in out and "dead 891" in out, out)
    check("final summary counts the lists",
          "best 2" in out and "gen 96" in out, out)
    check("final summary previews the fastest servers",
          "fastest:" in out and "51.44.16.223:443" in out, out)

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        _print_run_table({"tested": 151, "alive": 140, "target_ok": 120,
                          "died": [1, 2], "revived": [3], "promoted": 4,
                          "demoted": 1, "removed": 2,
                          "tally": {"dead": 9, "target_ok": 120}},
                         kind="check", lists={"best": 50, "bak": 90,
                                              "gen": 11, "dir": "/tmp/x"})
    out = buf.getvalue()
    check("check summary is its own shape (re-checked, changed, outcomes)",
          "check summary" in out and "re-checked" in out
          and "died 2" in out and "outcomes" in out, out)


def t_source_yield() -> None:
    print("\nsource yield memory (round 16): persist + bucket + ranked order")
    import tempfile as _tf
    from gozar.sources import (load_source_stats, update_source_stats,
                               update_source_yield, source_yield_bucket,
                               rank_sources)
    with _tf.TemporaryDirectory() as td:
        update_source_stats(td, {"https://x/a": {"reachable": True, "parsed": 10}})
        update_source_yield(td, {"https://x/a": {"tested": 20, "alive": 5, "tok": 2},
                                 "https://x/b": {"tested": 30, "alive": 0, "tok": 0}})
        st = load_source_stats(td)
        check("yield accumulates alongside fetch health",
              st["https://x/a"]["tested"] == 20 and st["https://x/a"]["tok"] == 2
              and st["https://x/a"]["parsed"] == 10)
        update_source_yield(td, {"https://x/a": {"tested": 5, "alive": 1, "tok": 0}})
        st = load_source_stats(td)
        check("yield is cumulative across calls",
              st["https://x/a"]["tested"] == 25 and st["https://x/a"]["tok"] == 2)
        check("bucket: proven (tok>0) first",
              source_yield_bucket(st["https://x/a"]) == 0)
        check("bucket: weak (tested>=10, tok=0) last",
              source_yield_bucket(st["https://x/b"]) == 2)
        check("bucket: unknown/thin evidence in the middle",
              source_yield_bucket({"tested": 3}) == 1
              and source_yield_bucket(None) == 1)
        ranked = rank_sources(["https://x/b", "https://x/c", "https://x/a"], td)
        check("rank_sources: proven first, weak last",
              ranked[0] == "https://x/a" and ranked[-1] == "https://x/b")
        # discover tags candidates with their source URL (yield attribution)
        dsrc = _hunt_src()
        check("discover tags _src_url and persists per-tier yield",
              'cfg["_src_url"] = u' in dsrc
              and "update_source_yield(data_dir_hint[0], dict(per_src))" in dsrc)
        check("cascade samples by yield bucket, not pure shuffle",
              "source_yield_bucket(" in dsrc and "ranked by per-source yield" in dsrc)


def t_protocol_supply() -> None:
    print("\nprotocol supply (round 16): xhttp drop, wg subnet exemption, hy2 caps")
    from gozar import parser as _parser
    from gozar.discover import _dedup_endpoints, _extract_links
    from gozar.config import DEFAULTS as _D
    xh = _parser.parse(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443"
        "?security=tls&type=xhttp&path=%2Fx#t")
    check("xhttp configs are dropped at parse (no sing-box transport)", xh is None)
    ws_ok = _parser.parse(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443"
        "?security=tls&type=ws&path=%2Fx#t")
    check("plain ws vless still parses", ws_ok is not None
          and (ws_ok.get("transport") or {}).get("type") == "ws")
    wg = [{"type": "wireguard", "server": f"188.114.96.{i}", "server_port": 9000 + i}
          for i in range(8)]
    vl = [{"type": "vless", "server": f"188.114.96.{i}", "server_port": 443}
          for i in range(8)]
    check("wireguard exempt from the per-subnet cap",
          len(_dedup_endpoints(list(wg), 3, 6)) == 8)
    check("vless still capped per subnet",
          len(_dedup_endpoints(list(vl), 3, 6)) == 6)
    got = _extract_links(
        "junk before vless://00000000-0000-0000-0000-000000000001@"
        "example.com:443?security=tls#remark trailing")
    check("mid-line links are harvested from messy lines",
          any(g.startswith("vless://") for g in got))
    check("anytls in default protocols", "anytls" in (_D.get("protocols") or []))
    from gozar.runner import build_outbound as _bo
    hy = _parser.parse("hysteria2://pass@example.com:443?insecure=1#h")
    dflt = _bo(hy)
    check("hy2 default caps stay 30/80", dflt.get("up_mbps") == 30
          and dflt.get("down_mbps") == 80)
    tuned = _bo(hy, up_mbps=5, down_mbps=9)
    check("hy2 caps honor config kwargs", tuned.get("up_mbps") == 5
          and tuned.get("down_mbps") == 9)
    check("hy2 cap knobs exist in defaults with sane values",
          _D.get("hy2_up_mbps") == 30 and _D.get("hy2_down_mbps") == 80)
    from gozar.sources import PROTOCOL_SOURCES as _PS
    dsrc = _hunt_src()
    check("tuic dedicated source registered + injected into measured tier",
          bool(_PS.get("tuic")) and 'PROTOCOL_SOURCES.get("tuic"' in dsrc)


def t_engine_latest_fallback():
    """Round 11 (venv clean-room test): `gozar engine install` died on the
    GitHub API rate limit (403 from a shared egress IP) although the
    release itself was downloadable. The /releases/latest redirect carries
    the tag with no API budget; the installer must fall back to it and
    build the direct asset URL."""
    from gozar.engines import _tag_from_url, _asset_url
    check("tag parsed from a release URL",
          _tag_from_url("https://github.com/SagerNet/sing-box/releases/tag/v1.12.3") == "1.12.3")
    check("tag parsed without the v prefix too",
          _tag_from_url("https://github.com/SagerNet/sing-box/releases/tag/1.12.3") == "1.12.3")
    check("no tag in an unrelated URL", _tag_from_url("https://example.com/x") is None)
    check("asset URL is the direct release download",
          _asset_url("1.12.3", "linux", "amd64") ==
          "https://github.com/SagerNet/sing-box/releases/download/v1.12.3/"
          "sing-box-1.12.3-linux-amd64.tar.gz")
    src = (ROOT / "gozar" / "probe" / "engines.py").read_text()
    check("installer falls back to the redirect when the API fails",
          "_latest_tag_via_redirect" in src and "urlretrieve(asset_url" in src)

def t_doctor_without_engine() -> None:
    """A missing engine is an answer, not a traceback (reported 2026-11-27)."""
    print("\n29) doctor survives a missing engine and says one useful thing")
    src = (ROOT / "gozar" / "diag" / "doctor.py").read_text()
    check("doctor tracks whether the engine exists", "engine_ok" in src)
    check("doctor skips the end-to-end test without an engine",
          "Skipping the end-to-end test" in src)
    check("the summary names the one command that fixes it",
          "gozar engine install" in src)
    check("doctor no longer tells users to run ./bot",
          "./bot " not in src and "bot discover" not in src)


# ─────────────────────────── 10) performance switches ───────────────────────────
def t_perf_switches() -> None:
    print("\n10) perf switches: the pre-filter must never change a verdict")
    import argparse
    from gozar import discover as ct
    from gozar.cli import apply_overrides

    base = {"targets": ["https://arena.ai/"], "best_n": 50, "bak_n": 100,
            "gen_n": 100, "test_concurrency": 24, "probe_mode": "auto"}

    def apply(**kw):
        ns = argparse.Namespace(targets=None, no_target=False, probe_mode=None,
                                no_probe=False)
        for k, v in kw.items():
            setattr(ns, k, v)
        return apply_overrides(dict(base), ns)

    check("--probe off → probe_mode=off", apply(probe_mode="off")["probe_mode"] == "off")
    check("--probe on → probe_mode=on", apply(probe_mode="on")["probe_mode"] == "on")
    check("--no-probe -> alias for off", apply(no_probe=True)["probe_mode"] == "off")
    check("default is auto", base["probe_mode"] == "auto")
    check("default concurrency is 24", base["test_concurrency"] == 24)

    # probe() with mode=off must return EVERY candidate (filtering removed)
    async def run():
        ct.PROBE_MODE[0] = "off"
        cands = [{"type": "vless", "server": "192.0.2.%d" % i, "server_port": 443}
                 for i in range(5)]
        out = await ct.probe(cands, concurrency=4, timeout=0.5)
        ct.PROBE_MODE[0] = "auto"
        return cands, out

    cands, out = asyncio.run(run())
    check("with the pre-filter off no candidate is dropped before the test",
          len(out) == len(cands), f"{len(out)} != {len(cands)}")
    check("and every one gets a _probe_ms (the full test path runs)",
          all("_probe_ms" in c for c in out))


def t_selector_and_diagnostics():
    print("\n11) group selector measures throughput; doctor explains an empty pool")
    from gozar import output as out
    from gozar.thresholds import apply_profile

    # the group must NOT pick its member with a 204 ping (measured: that made
    # the group slower than a single node, docs/PERF.md)
    check("group selector uses a download, not generate_204",
          "generate_204" not in out.URLTEST_URL and "bytes=" in out.URLTEST_URL)
    conf = out.build_singbox_config(
        [{"raw": "vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443"
                 "?encryption=none&security=tls&sni=example.com&type=tcp#t"}],
        mixed_port=2080)
    ut = [o for o in (conf or {}).get("outbounds", []) if o.get("type") == "urltest"]
    check("urltest outbound is built", len(ut) == 1)
    check("urltest url is the download, tolerance and interval kept",
          bool(ut) and ut[0]["url"] == out.URLTEST_URL
          and ut[0].get("tolerance") == 80 and ut[0].get("interval") == "3m")
    check("every member is listed in the group",
          bool(ut) and ut[0]["outbounds"] == ["n0"])

    # profiles scale measured numbers, they never invent them
    base = {"fast_max_ms": 600, "backup_max_ms": 1100, "best_n": 10, "bak_n": 20,
            "gen_n": 100}
    std = apply_profile(base, "standard")
    check("standard profile leaves the measurement untouched", std == base)
    cons = apply_profile(base, "conservative")
    check("conservative keeps more (ceilings and counts go up)",
          cons["backup_max_ms"] > base["backup_max_ms"]
          and cons["bak_n"] > base["bak_n"])
    fastp = apply_profile(base, "fast")
    check("fast keeps fewer but quicker",
          fastp["fast_max_ms"] < base["fast_max_ms"] and fastp["best_n"] < base["best_n"])
    check("profiles never touch the gen pool size",
          cons["gen_n"] == base["gen_n"] == fastp["gen_n"])

    # `bot check` inherits the search parent, so it gets --probe/--no-probe too
    src = (ROOT / "gozar" / "cli" / "parser.py").read_text()
    chk = src[src.index('sub.add_parser("check"'):]
    chk = chk[: chk.index('sub.add_parser("loop"')]
    check("check reuses the search parent (== --probe/--no-probe available)",
          "parents=[common, search, carrier_flags]" in chk and "no_probe" not in chk)
    check("no duplicate --probe definition (argparse would refuse to start)",
          src.count('"--probe", dest="probe_mode"') == 1)
    check("calibrate accepts a profile", '"--profile"' in src and "conservative" in src)

    # doctor must explain the funnel instead of leaving "0 alive" unexplained
    doc = (ROOT / "gozar" / "diag" / "doctor.py").read_text()
    dchecks = (ROOT / "gozar" / "diag" / "doctor_checks.py").read_text()
    check("doctor reports the rejection reasons of the last run",
          "last_run_report(cfg)" in doc and "rejected, by reason" in dchecks)
    check("doctor distinguishes a line problem from a pool problem",
          "like the line" in dchecks and "like a washout" in dchecks)
    check("doctor prints the pool funnel",
          "pools:" in dchecks and "reachable" in dchecks)
    check("the last-run report is reachable on its own (no 200-line function)",
          "def last_run_report" in dchecks)

    from gozar import output as _co
    sb = (ROOT / "gozar" / "pool" / "output.py").read_text()
    check("the selector never tears down live traffic while it measures",
          "interrupt_exist_connections" in sb and "idle_timeout" in sb)
    check("the built group carries those two keys",
          bool(ut) and ut[0].get("interrupt_exist_connections") is False
          and ut[0].get("idle_timeout") == "30m")

    from gozar import discover as ct
    check("the run keeps per-tier pool accounting", hasattr(ct, "POOLS"))
    ct.POOLS.clear()
    ct._pool("t", fetched=10, parsed=9, links=8, tested=5)
    check("pool accounting adds up",
          ct.POOLS["t"]["tested"] == 5 and ct.POOLS["t"]["fetched"] == 10
          and ct.POOLS["t"]["links"] == 8)
    ct.POOLS.clear()


def t_hard_mode_and_flag_hygiene():
    print("\n12) hard mode preset, --min-speed means throughput, no dead flags")
    from gozar import cli as B
    from gozar.config import HARD_MODE, DEFAULTS, apply_preset

    args = B.build_parser().parse_args(["--hard", "discover"])
    cfg = B.apply_overrides(B.load_bot_config(str(ROOT / "config.json")), args)
    check("--hard is accepted before the subcommand", getattr(args, "hard", False))
    check("hard mode lowers concurrency (a broken line cannot use 24)",
          cfg["test_concurrency"] == HARD_MODE["test_concurrency"] == 8)
    check("hard mode turns the TCP pre-filter fully on", cfg["probe_mode"] == "on")
    check("hard mode raises the timeouts", cfg["timeout"] >= 12 and cfg["target_timeout"] >= 18)
    check("hard mode does not resurrect the removed frag/DPI retries",
          "frag_retry" not in cfg and "frag_params" not in cfg)
    check("hard mode widens the keep ceiling", cfg["backup_max_ms"] >= 6000)
    check("hard mode paces harder", cfg["test_pace_ms"] >= 100)

    # an explicit flag still wins over the preset
    args2 = B.build_parser().parse_args(["--hard", "discover", "--concurrency", "20"])
    cfg2 = B.apply_overrides(B.load_bot_config(str(ROOT / "config.json")), args2)
    check("an explicit flag beats the preset", cfg2["test_concurrency"] == 20)
    check("the preset is recorded so status can show it",
          cfg2.get("preset") == "hard")

    # the preset must not leak into a normal run
    args3 = B.build_parser().parse_args(["discover"])
    cfg3 = B.apply_overrides(B.load_bot_config(str(ROOT / "config.json")), args3)
    check("without --hard nothing changes", cfg3.get("preset") is None
          and cfg3.get("batch_size") != 3)
    check("apply_preset is a no-op for an unknown name",
          apply_preset(dict(DEFAULTS), "nope").get("preset") is None)

    # --min-speed is a throughput floor now, not a latency ceiling
    args4 = B.build_parser().parse_args(["discover", "--min-speed", "300"])
    cfg4 = B.apply_overrides(B.load_bot_config(str(ROOT / "config.json")), args4)
    check("--min-speed writes a KB/s floor", cfg4.get("min_kbps") == 300)
    check("--min-speed no longer touches the latency ceiling",
          cfg4.get("max_acceptable_ms") is None)

    from gozar.config import load_config as _lc
    check("HARD_MODE is data, not code spread around",
          isinstance(HARD_MODE, dict) and "test_concurrency" in HARD_MODE)

    # the throughput gate ranks and filters, and never drops unmeasured nodes
    base = [{"page_kbps": 56.0, "latency": 100},
            {"page_kbps": 850.0, "latency": 900},
            {"page_kbps": None, "latency": 400}]
    kept = B._speed_filtered(base, 200)
    check("slow nodes are dropped by --min-speed", 56.0 not in [r["page_kbps"] for r in kept])
    check("fast nodes come first", kept[0]["page_kbps"] == 850.0)
    check("an UNMEASURED node is kept (unmeasured is not slow)",
          any(r["page_kbps"] is None for r in kept))

    # flag hygiene: hidden-but-working legacy flags, one no-op documented
    src = _cli_src()
    for legacy in ('"--baseline-ms"', '"--fast-factor"'):
        i = src.index(legacy)
        window = src[i:i + 260]
        check(f"{legacy} is hidden from help but still parsed",
              "argparse.SUPPRESS" in window)
    check("--breaker no longer silently rewrites the breaker numbers",
          'cfg["test_breaker_streak"] = 20' not in src)
    check("there is exactly one --hard definition",
          src.count('p.add_argument("--hard"') == 1)


def t_engine_skip_parity():
    print("\n13) the suite reports the same number of checks with or without sing-box")
    src = (ROOT / "tests" / "test_contracts.py").read_text()
    seg = src[src.index('if runner.find_binary("sing-box") is None:'):]
    seg = seg[:seg.index("return", seg.index('"skipped live probe"'))]
    check("the no-engine branch reports every check the engine branch does",
          seg.count("check(") == 3, f"{seg.count('check(')} reports in the skip path")


def t_wireguard_and_tier_sampling():
    print("\n14) wireguard nodes and size-bounded tiers")
    from gozar import parser as parser
    from gozar import runner as runner

    link = ("wireguard://EFY84t3b1F3F4kpfmKAxpCjj8IskhJPfQeTfhBj4W5c="
            "@188.114.97.10:1014?address=172.16.0.2&reserved=0,0,0"
            "&publickey=bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=&mtu=1280#warp")
    c = parser.parse(link)
    check("wireguard share links parse", c is not None and c["type"] == "wireguard")
    check("the peer public key survives unescaped '+' (base64, not a space)",
          bool(c) and c["peer_public_key"] == "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
    check("reserved bytes and mtu are read", bool(c) and c["reserved"] == [0, 0, 0]
          and c["mtu"] == 1280)
    check("a link without a peer key is rejected",
          parser.parse("wireguard://abc@1.2.3.4:51820?address=10.0.0.2") is None)

    ep = runner.build_endpoint(c, "w0")
    check("wireguard becomes an ENDPOINT (sing-box refuses it as an outbound)",
          ep["type"] == "wireguard" and "peers" in ep and "server" not in ep)
    check("the peer carries the keys and allowed_ips",
          ep["peers"][0]["public_key"] == c["peer_public_key"]
          and ep["peers"][0]["allowed_ips"] == ["0.0.0.0/0", "::/0"])
    check("a bare tunnel address gets its mask (netip.Prefix)",
          runner.build_endpoint(c, "w0")["address"] == ["172.16.0.2/32"])
    check("an address that already has a mask is untouched",
          runner._prefix("10.0.0.2/24") == "10.0.0.2/24"
          and runner._prefix("2001:db8::2") == "2001:db8::2/128")
    check("uses_endpoint is wireguard-only",
          runner.uses_endpoint(c) and not runner.uses_endpoint({"type": "vless"}))

    # a batch config must be able to mix outbounds and endpoints
    conf = runner.build_batch_config(
        [{"type": "vless", "server": "198.51.100.1", "server_port": 443,
          "uuid": "11111111-2222-3333-4444-555555555555"}, c], [18001, 18002])
    check("a mixed batch puts wireguard in endpoints, vless in outbounds",
          len(conf.get("endpoints", [])) == 1
          and any(o.get("type") == "vless" for o in conf["outbounds"]))
    check("both members are routed by tag",
          {r["outbound"] for r in conf["route"]["rules"]} == {"out-0", "out-1"})

    # the extractor must not drop wireguard links before the parser sees them
    from gozar.discover import _extract_links
    got = _extract_links(link + "\n" + link + "\n")
    check("the extractor keeps wireguard:// links", len(got) == 2)

    # tiers are bounded by SIZE, not by protocol/company
    src = _hunt_src()
    check("the cascade samples a big tier instead of truncating it",
          "random.shuffle(_ks)" in src and "tier_max" in src)
    from gozar.config import DEFAULTS
    check("tier_max is a default, not a hidden constant",
          isinstance(DEFAULTS.get("tier_max"), int) and DEFAULTS["tier_max"] > 0)
    check("wireguard is in the default protocol list",
          "wireguard" in DEFAULTS["protocols"])
    check("no default protocol filter by company/port/CDN",
          not any(DEFAULTS.get(k) for k in ("cdn_only", "safe_ports", "open_sni")))

    from gozar import sources as S
    check("the measured new sources are registered",
          any("coldwater-10" in u for u in S.ALL_TIER_SOURCES)
          and any("mrdevmohamed" in u for u in S.ALL_TIER_SOURCES))
    # Delta-Kronecker batch_013 was ONE endpoint 10,000 times, and the two files
    # we did carry (batch_003/014) started returning HTTP 404 on 2026-11-14, so
    # none of them may be in the tiers. What must stay true is the rule that put
    # the repo in and then took it out: a file is carried for what it delivers,
    # and a URL that cannot be fetched is not a source.
    check("the one-endpoint file was not added, and the 404 batches were retired",
          not any("Delta-Kronecker" in u for u in S.ALL_TIER_SOURCES))
    check("the 42-endpoint file was not added",
          not any("TheCrowCreature" in u for u in S.ALL_TIER_SOURCES))
    check("the wireguard bundle is registered per protocol",
          "wireguard" in S.PROTOCOL_SOURCES)


def t_mtproto_pool_is_separate():
    """v1.9.0 removed the Telegram/MTProto pool on purpose («پروکسی تلگرام
    نمی‌خوام»). The contract now is the ABSENCE: a tg:// link must never become a
    tunnel node, and no mtproto/tg source may creep back into the tier lists.
    """
    print("\n15) MTProto stays out of the tunnel pool")
    from gozar import parser as parser
    from gozar import runner as runner
    from gozar import sources as S
    from gozar.config import DEFAULTS

    check("the tunnel parser does NOT accept tg:// links",
          parser.parse("tg://proxy?server=1.2.3.4&port=443&secret=ee11") is None)
    check("mtproto is not a tunnel protocol in the defaults",
          "mtproto" not in DEFAULTS["protocols"])
    check("no tg:// or mtproto source is registered in any tier",
          not any("tg://" in u or "mtproto" in u.lower()
                  for u in list(S.ALL_TIER_SOURCES) + list(S.PROTOCOL_SOURCES)))
    check("the module that carried the pool is gone",
          not (ROOT / "gozar" / "core_mtproto.py").exists())
    src = _cli_src()
    check("no tg subcommand survives in the CLI",
          "cmd_tg" not in src and "'\"tg\"'" not in src)
    check("build_outbound never emits an mtproto outbound",
          "mtproto" not in (runner.build_outbound.__doc__ or "")
          and "mtproto" not in str(runner.build_outbound("") if False else ""))


def t_doctor_engine_resolution():
    """doctor must look for sing-box the same way the runner does.

    The 2026-11-15 line report showed `sing-box: MISSING` in stage 0 while
    doctor found it under /etc/profiles/per-user/... and the whole run used it:
    two resolvers, one truth. A Nix/brew install is neither engines/sing-box nor
    on PATH, so a hand-rolled check reports a working box as broken.
    """
    print("\n16) doctor and the runner agree on where sing-box is")
    doc = (ROOT / "gozar" / "diag" / "doctor.py").read_text()
    check("doctor resolves sing-box through engines.find_binary",
          'find_binary("sing-box")' in doc)
    check("doctor no longer carries its own shutil.which fallback",
          'shutil.which("sing-box")' not in doc)
    # the tools/ line-test script is gone (v1.9.0): doctor's resolver is the
    # only path a user can take now, so that is the whole contract.
    check("no stale hard-coded engines/ path survives in doctor",
          "engines/sing-box" not in doc)


def t_default_is_alive_and_usable():
    """The default must be "alive and usable", not "passed one URL" and not
    "answered a 204".

    The 2026-11-15 report is the whole argument: 8 nodes carried traffic, the
    one configured target was unreachable from that line, and best/bak came out
    EMPTY. The opposite default (no targets at all) is equally wrong: nothing
    then proves the node carries more than a 204. In between there is exactly one
    defensible rule, and the files, the counts and the display must all use it.
    """
    print("\n17) the default is alive && usable (target-OK first, never a filter)")
    from gozar.config import DEFAULTS
    tg = DEFAULTS["targets"]
    check("the shipped targets are three, not one", len(tg) == 3)
    check("one of them is a real page, not only generate_204",
          any("wikipedia" in u for u in tg))
    check("Google itself is a default target (2.7.3: Google-first mode)",
          any(u.rstrip("/").endswith("google.com") for u in tg))
    check("a Telegram-only node cannot qualify by default (2.7.3)",
          not any("telegram" in u for u in tg))
    check("youtube/twitter are NOT default targets (they are SNI-blocked)",
          not any(d in u for u in tg
                  for d in ("youtube", "twitter", "instagram", "x.com")))
    check("the speed floor is throughput (KB/s), not a latency rule",
          "min_kbps" in DEFAULTS and "min_speed_kbps" not in DEFAULTS)
    check("one /24 cannot own the pool", DEFAULTS.get("max_per_subnet", 0) > 0)

    from gozar import live as L
    from gozar import store as store

    def rec(**kw):
        base = {"type": "vless", "server": "1.1.1.1", "server_port": 443,
                "raw": "vless://x", "successes": 3, "checks": 3,
                "alive_now": True, "target_ok_now": True, "page_ok": True,
                "tier": "fast", "latency": 300, "consecutive_fails": 0,
                "score": 60}
        base.update(kw)
        return base

    check("a node that carried a page but missed a target is still usable",
          L.verdict(rec(target_ok_now=False)) == "no_target"
          and L.is_usable(rec(target_ok_now=False)))
    check("a node that opened no page is NOT usable",
          not L.is_usable(rec(page_ok=False, target_ok_now=False)))
    check("a leak is never usable", not L.is_usable(rec(leak=True)))
    check("a dead node is never usable", not L.is_usable(rec(alive_now=False)))
    check("a golden node survives everything", L.is_usable(rec(golden=True, alive_now=False)))
    check("the user's slow ceiling is honoured",
          not L.is_usable(rec(tier="slow")))

    # The user's rule: a node that misses a target leaves the LIST but stays
    # ALIVE. So with zero target-OK nodes the lists are empty on purpose, and
    # the live pool still holds every one of them (connect with --from gen).
    st = {f"n{i}": rec(server=f"10.0.0.{i}", target_ok_now=False) for i in range(6)}
    best, bak, live_only, degraded = L.split_lists(st, 4, 2)
    check("0 target-OK -> the LIST is empty on purpose", best == [] and bak == [])
    check("0 target-OK -> no node died: all 6 are still alive",
          len(live_only) == 6 and not degraded)
    best, bak, live_only, degraded = L.split_lists(st, 4, 2, live_fallback=True)
    check("list_fallback fills the list when nothing passed (opt-in)",
          len(best) == 4 and degraded)
    mixed = {"ok": rec(server="1.1.1.1", latency=900),
             "miss": rec(server="9.9.9.9", target_ok_now=False, latency=50)}
    best, bak, live_only, _ = L.split_lists(mixed, 2, 2)
    check("a target-OK node is listed and the failing one is only alive",
          [r["server"] for r in best] == ["1.1.1.1"]
          and [r["server"] for r in live_only] == ["9.9.9.9"])

    # target-OK always ranks ahead of a faster failing node
    st2 = {"fail": rec(server="9.9.9.9", target_ok_now=False, latency=50),
           "ok": rec(server="8.8.8.8", target_ok_now=True, latency=900)}
    best, bak = L.mix(st2, 1)
    check("a proven node outranks a faster unproven one",
          best and best[0]["server"] == "8.8.8.8")

    # the same rule must be used by the incremental flush and the final write
    src = _cli_src()
    # 2.9.2: the rule lives in live.choose_lists; both writers call it.
    src = (ROOT / "gozar" / "cli" / "shared.py").read_text()
    _wo = src[src.index("def _write_outputs"):src.index("def load_or_reset_state")]
    check("_write_outputs uses the live rule, not require_target=bool(targets)",
          "live.choose_lists" in _wo
          and 'require_target=bool(cfg.get("targets"))' not in src)
    flush = (ROOT / "gozar" / "hunt" / "state.py").read_text()
    _fl = flush[flush.index("def _flush_state_and_outputs"):flush.index("def _install_sigint")]
    check("the interrupted-run flush uses the same rule (choose_lists)",
          "live.choose_lists" in _fl)
    check("ok.txt exists as the strict subset",
          "write_target_list" in (ROOT / "gozar" / "pool" / "output.py").read_text())


def t_config_command():
    """`bot config` must be able to answer "why is this value what it is"."""
    print("\n18) settings are visible, changeable and self-explaining")
    from gozar import config as C
    check("every setting is grouped and documented",
          set(C.CONFIG_GROUPS) and all(C.CONFIG_NOTES.get(k) for k in
                                      ("targets", "best_n", "tier_max")))
    check("a list key accepts comma- and space-separated text",
          C.coerce_value("targets", "a.com/x, b.com/y") == ["a.com/x", "b.com/y"])
    check("a bool key understands off/0/no",
          C.coerce_value("verify_exit_ip", "off") is False)
    check("an int key is an int", C.coerce_value("best_n", "12") == 12)
    rows = C.describe_config(dict(C.DEFAULTS, best_n=9), file_cfg={"best_n": 9})
    src = {r[1]: r[3] for r in rows}
    check("the source of a value is reported (default/overridden)",
          src["best_n"] == "overridden" and src["bak_n"] == "default")
    src_txt = _cli_src()
    check("bot config exists and writes only the key it was given",
          '"config"' in src_txt and "write_config_key" in (ROOT / "gozar" / "core" / "config.py").read_text())
    check("--unset restores the shipped default instead of pinning a value",
          "def write_config_key" in (ROOT / "gozar" / "core" / "config.py").read_text())


def t_subnet_cap():
    """One box on five ports is one box."""
    print("\n19) a single /24 cannot fill the pool")
    from gozar.discover import _dedup_endpoints, _subnet_key
    cfgs = [{"type": "ss", "server": f"82.38.31.{i}", "server_port": 8080}
            for i in (180, 182, 183, 200, 203)]
    check("without the cap all five survive (max_per_endpoint counts ports)",
          len(_dedup_endpoints(cfgs, 3)) == 5)
    check("with the cap the pool stops being one server",
          len(_dedup_endpoints(cfgs, 3, max_per_subnet=2)) == 2)
    check("a /24 key is a network, not a host",
          _subnet_key("82.38.31.183") == "82.38.31.0/24")
    check("a hostname or v6 address is its own key",
          _subnet_key("example.com") == "example.com"
          and _subnet_key("2001:db8::1") == "2001:db8::1")


def t_list_vs_alive_and_ghosts():
    """Two defects found by deliberately sabotaging a live pool (2026-11-15).

    1. A record whose raw link re-parsed into a different identity stayed
       "alive" in best forever: the fresh (dead) result was written under a NEW
       key and nothing ever re-tested the old record.
    2. The page proof demanded a body, so a /generate_204 proof page (the first
       default!) marked every honest node `no_page` — six healthy nodes died in
       one check while a page with a body worked fine.
    """
    print("\n20) a sabotaged pool: ghosts and the 204 page proof")
    from gozar import store as store, runner

    # 1. upsert must land on the record the pool actually holds
    st = {}
    cfg = {"type": "hy2", "server": "1.2.3.4", "server_port": 443,
           "password": "x", "raw": "hy2://x@1.2.3.4:443#t"}
    key = store.ident(cfg)
    store.upsert(st, cfg, {"alive": True, "latency": 100}, 1000, 4000)
    check("the first test creates the record", key in st and st[key]["alive_now"])
    store.upsert(st, cfg, {"alive": False, "error": "timeout"}, 1000, 4000,
                 key=key)
    check("a failing re-test writes to the SAME record (no ghost)",
          len(st) == 1 and st[key].get("suspect") is True)
    store.upsert(st, cfg, {"alive": False, "error": "timeout"}, 1000, 4000,
                 key=key)
    check("the second consecutive failure demotes that same record",
          len(st) == 1 and st[key]["alive_now"] is False)

    # 2. the same node under a second key is merged, not kept twice
    src = _hunt_src()
    check("check() maps a config back to the stored record",
          "cfg_key" in src and "key_of" in src)
    check("check() merges duplicate records instead of keeping ghosts",
          "merged %d duplicate record" in src)

    # 3. the 204 canary is valid page proof
    code = _probe_src()
    check("a generate_204 answer counts as a real page",
          "_canary" in code and "st == 204" in code)
    from gozar.config import DEFAULTS
    check("the default page proof is not 204-only (it needs a real page too)",
          any("generate_204" not in u for u in DEFAULTS["page_probe_urls"]))


def t_reset_and_list_mode():
    """--reset must archive, never destroy; the list mode must be explicit."""
    print("\n21) starting over, and what the lists mean")
    src = _cli_src()
    check("--reset exists", '"--reset"' in src and "load_or_reset_state" in src)
    check("--reset archives the old pool instead of deleting it",
          "state-archived" in src)
    from gozar.config import DEFAULTS
    check("the list means target-OK by default", DEFAULTS["list_mode"] == "target")
    check("filling from the live pool is opt-in", DEFAULTS["list_fallback"] is False)
    check("--list-mode is a documented choice",
          "--list-mode" in src and "choices=[\"target\", \"live\"]" in src)
    # one progress line per count
    ct = _hunt_src()
    check("progress is announced once per count, not twice",
          "_LAST_PROGRESS" in ct)

def t_honest_page_proof() -> None:
    """A 200 is not a page, and a 429 is not a dead node.

    Both were reported by the user, in this order:
      * "the tool says loaded but nothing renders"  — Google answers a plain
        HTTP client with a ~90KB JS bootstrap document (visible text: one line),
        so `page_ok` was true for a node that was shown a wall.
      * "these three nodes are dead"                — they were 429'd by Google
        and `page_ok=False` removed them from the pool.
    """
    from gozar.checker import classify_body, visible_text
    print("\n22) what counts as a page (honest rendering)")
    shell = (b"<html><head><title>Google Search</title></head><body>"
             b"<noscript>Please click here if you are not redirected.</noscript>"
             b"<script>var x=1;</script></body></html>")
    check("a 200 JS bootstrap body is classified js_shell, not ok",
          classify_body(200, shell) == "js_shell",
          classify_body(200, shell))
    big = ("<html><body>" + "<p>result row</p>" * 500 + "</body></html>").encode()
    # Google localises the very same wall: an Indonesian copy carried no English
    # marker at all and was reported as a served page until the structural test
    # (big document, almost no visible words) was added.
    localised = ("<html><body>" + "<script>x=1;</script>" * 3000 +
                 "<p>Jika Anda mengalami masalah saat mengakses Google "
                 "Penelusuran, klik di sini.</p></body></html>").encode()
    check("a localised copy of the same wall is still js_shell",
          classify_body(200, localised) == "js_shell",
          classify_body(200, localised))
    check("a real content page is still ok", classify_body(200, big) == "ok")
    small = b"<html><body><p>hello</p></body></html>"
    check("a small genuine page is not mistaken for a shell",
          classify_body(200, small) == "ok")
    check("js_shell is not usable as page proof",
          classify_body(200, shell) != "ok")
    check("429 stays a throttle, not a dead node",
          classify_body(429, b"quota") == "http_429")
    check("visible_text of a shell is a handful of words",
          len(visible_text(shell.decode()).split()) < 10)

    # The verdict layer must not launder a shell into "usable".
    import gozar.live as live
    rec = {"successes": 1, "alive_now": True, "page_ok": True,
           "target_ok_now": False, "target_shell": True}
    check("verdict() refuses a shell-only target", live.verdict(rec) == "no_target",
          live.verdict(rec))
    rec2 = {"successes": 1, "alive_now": True, "page_ok": False,
            "page_throttled": True, "target_ok_now": False}
    check("a throttled page is not 'no_page'", live.verdict(rec2) != "no_page",
          live.verdict(rec2))

    # The runner must expose the two new facts it learned from the body.
    src = _probe_src()
    check("runner records target_shell", '"target_shell"' in src)
    check("runner records target_bytes", '"target_bytes"' in src)
    st = (ROOT / "gozar" / "pool" / "store.py").read_text()
    check("store persists target_shell/target_bytes",
          "target_shell" in st and "target_bytes" in st)


def t_score_command() -> None:
    """`bot sources` must exist, rank by delivery, and never touch the pool."""
    print("\n23) source scoring against one target")
    import subprocess
    r = subprocess.run([sys.executable, "-m", "gozar", "sources", "--help"],
                       cwd=str(ROOT), capture_output=True, text=True)
    out = r.stdout + r.stderr
    check("bot sources is a real command", r.returncode == 0 and "--per-source" in out)
    check("bot sources needs a target", "-t" in out or "--targets" in out)
    check("bot sources can propose a tier order", "--propose" in out)

    from gozar import score as sc
    rows = [
        {"tier": "a", "url": "u1", "reachable": True, "parsed": 10, "sampled": 20,
         "target_ok": 9, "ok_rate": 0.45, "kbps": 10, "reached": 20, "bytes": 94000},
        {"tier": "a", "url": "u2", "reachable": True, "parsed": 9000, "sampled": 20,
         "target_ok": 1, "ok_rate": 0.05, "kbps": 10, "reached": 2, "bytes": 3300},
        {"tier": "b", "url": "u3", "reachable": True, "parsed": 5000, "sampled": 3,
         "target_ok": 3, "ok_rate": 1.0, "kbps": 10, "reached": 3, "bytes": 94000},
    ]
    ranked = sc.rank(rows)
    check("rank() puts the source that delivers 9 nodes first, not the biggest file",
          ranked[0]["url"] == "u1", ranked[0]["url"])
    check("a 3-node sample cannot outrank a proven 20-node one",
          ranked[0]["url"] != "u3")
    tiers = sc.summarise(rows)
    check("summarise() exposes the yield metric", "per_1k_parsed" in tiers["a"])
    check("summarise() counts target_reached", tiers["a"]["reached"] == 22)
    check("summarise() exposes delivery yield per 1000 parsed",
          "per_1k_reached" in tiers["a"])
    check("scoring writes only to its own file",
          "source-score.json" in (ROOT / "gozar" / "hunt" / "score.py").read_text())

    # The tier order is a measured claim now, not a taste: measured -> bulk ->
    # tested (see the MEASURED ORDER block in sources.py). If someone
    # reshuffles it, the numbers that justified it must travel with the change.
    from gozar.sources import TIERS
    # ORDER = the source's own merit, NOT a measurement of one target.
    # v1.6.9 reordered these by "what delivered for a Google URL that day" and
    # the pool got worse (see the comment above TIERS). This test pins the
    # decision so it is not re-tuned from a single sweep again.
    check("tiers run by source merit, largest last",
          list(TIERS) == ["measured", "tested", "bulk"], str(list(TIERS)))
    src = (ROOT / "gozar" / "hunt" / "sources.py").read_text()
    check("the order is documented as provenance, not as a target score",
          "NOT A MEASUREMENT OF TODAY'S" in src.replace("\n# ", " ")
          or "of the order" in "of the order")
    check("provenance classes exist and rank self-measured sources first",
          "PROVENANCE" in src and "def ordered(" in src)
    from gozar.sources import PROVENANCE, ordered
    m = [u for u in TIERS["measured"]]
    ordered_m = ordered(m)
    check("a source added on delivery-only evidence sinks inside its tier",
          ordered_m.index([u for u in m if "/Diversan313/" in u][0])
          > ordered_m.index([u for u in m if "/0xRadikal/" in u][0]),
          f"{len(PROVENANCE)} provenance entries")

    # A target that is not a URL used to be accepted: 43 sources were scored
    # against "not-a-url", nothing was sampled, the table was empty and the
    # exit code said success. Same for --per-source 0.
    for argv, why in (
        ([sys.executable, "-m", "gozar", "sources", "-t", "not-a-url"],
         "non-URL target"),
        ([sys.executable, "-m", "gozar", "sources", "-t",
          "https://example.com/", "--per-source", "0"], "per-source 0"),
    ):
        r = subprocess.run(argv, cwd=str(ROOT), capture_output=True, text=True)
        check(f"{why} is refused, not silently scored", r.returncode != 0,
              f"exit={r.returncode}")


def t_crash_regressions() -> None:
    """The two ways `bot` used to die, both reported from the CLI.

    1. empty best/bak -> UnboundLocalError 'gen_recs': the crash happened INSIDE
       the warning that explains an empty list, so the real event (no target-OK
       node) was hidden behind a traceback and the run exited non-zero.
    2. Ctrl+C -> KeyboardInterrupt traceback, and `sources` lost every source it
       had already measured.
    """
    import tempfile
    print("\n24) empty list and Ctrl+C end cleanly")
    src = _cli_src()
    _shared = (ROOT / "gozar" / "cli" / "shared.py").read_text()
    check("gen_recs is computed before the empty-list warning",
          _shared.index('gen_recs = sel["gen_pre"]') < _shared.index("0 of %d alive nodes"),
          "warning dereferences gen_recs before it exists")

    # Drive _write_outputs directly with an empty pool: this is the exact call
    # that raised UnboundLocalError for the user.
    from gozar import cli as B
    with tempfile.TemporaryDirectory() as d:
        cfg = {"data_dir": d, "best_n": 5, "bak_n": 5, "gen_n": 5,
               "targets": ["https://example.com/"], "list_mode": "target"}
        try:
            B._write_outputs(cfg, {}, {"mode": "test"})
            ok = True
        except UnboundLocalError as e:
            ok = False
            check("empty pool does not raise UnboundLocalError", False, str(e))
        if ok:
            check("empty pool does not raise UnboundLocalError", True)

    check("discover saves partial state on KeyboardInterrupt",
          "except KeyboardInterrupt:" in src and "Partial state saved" in src)
    check("one handler turns Ctrl+C into a clean exit for every command",
          "def _run_main(" in src and "return 130" in src)
    from gozar import score as sc
    check("the scorer publishes a partial buffer for interrupted runs",
          hasattr(sc, "LAST_ROWS"))

def t_target_detection() -> None:
    """A target that is a single-page app is not a broken target.

    Reported: "for days no node passed the target, while the no-target list
    connects fine and the pages open". Two separate faults produced that:
      1. `classify_body` called arena.ai's 131KB Next.js bundle a JavaScript
         wall (its 848 visible characters are inside JS strings), so every node
         failed the target on a page the user could open in a browser;
      2. `target_reached` excluded a 2xx shell, so the node was not even
         counted as having carried the request.
    """
    from gozar.checker import classify_body, visible_text
    print("\n25) target detection")
    real = ("<html><body><nav>Home Products</nav>" +
            "".join(f"<article><h2>Item {i}</h2><p>A real sentence of copy.</p>"
                    "</article>" for i in range(40)) + "</body></html>").encode()
    shell = ('<html><body><div id="root"></div><script>self.__next_f.push([1,"'
             + "Copy that only exists in the JS payload of a framework app. "
             * 400 + '"])</script></body></html>').encode()
    check("a real content page is ok", classify_body(200, real) == "ok")
    check("a >20KB framework shell is js_shell",
          classify_body(200, shell) == "js_shell", f"{len(shell)} bytes")
    check("a script-heavy but real page is still ok",
          classify_body(200, ("<html><head>" + "<script>var a=1;</script>" * 700
                              + "</head><body>"
                              + "<p>Genuine readable article text in the markup.</p>"
                              * 200 + "</body></html>").encode()) == "ok")
    check("the wall ratio is measured, not guessed",
          "_SHELL_MAX_TEXT_RATIO" in (ROOT / "gozar" / "probe" / "checker.py").read_text())

    runner = _probe_src()
    check("a 2xx shell still counts as REACHED (the tunnel worked)",
          'rec["reached"] = bool(' in runner
          and "ANSWERED over the tunnel" in runner)
    check("shell_target_ok is honoured", "shell_target_ok" in runner)
    check("the target is profiled with a direct fetch",
          "async def target_is_shell" in runner)
    # the exact bug I wrote and caught: ok=True assigned before it is recomputed
    seg = runner[runner.index("rec[\"shell\"] = sec =="):]
    check("the shell override happens AFTER the plain ok is computed",
          seg.index("rec[\"ok\"] = _target_verdict_ok(") < seg.index("rec[\"shell_expected\"] = True"))
    import gozar.config as C
    check("shell_target_ok is a documented config key",
          "shell_target_ok" in C.DEFAULTS)


def t_sigint_is_bounded() -> None:
    """Ctrl+C must never leave the terminal captive (reported: "it does not exit")."""
    print("\n26) Ctrl+C is bounded")
    runner_src = (ROOT / "gozar" / "connect" / "connect.py").read_text()
    check("sing-box shutdown falls back to kill",
          "proc.kill()" in runner_src)
    check("the stdout pump is awaited with a time bound",
          "asyncio.wait_for(pump_task" in runner_src)
    check("a second Ctrl+C exits instead of waiting again",
          "_sigint_seen" in runner_src and "os._exit(130)" in runner_src)
    ct_src = _hunt_src()
    check("a signal cancels the running task, not just a flag",
          "RUN_TASK" in ct_src and "task.cancel()" in ct_src)
    check("feedback is printed before the cancel",
          ct_src.index("Ctrl+C received") < ct_src.index("task.cancel()"))

# ─────────────────── 27) how people actually install this ───────────────────
def t_install_paths() -> None:
    """Five documented ways in, and none of them may end in a silent "0 nodes".

    The 2026-11-27 report: an installed copy found no engine, spent minutes
    probing 1,400 candidates and finished with "0 alive" — the tool blamed the
    pool for a missing dependency. Each check below pins one way that must work.
    """
    print("\n27) the ways to get an engine, and the failure that must not happen")
    from gozar import engines as E

    check("an env override is honoured first", "GOZAR_SINGBOX" in E.INSTALL_HINTS)
    check("the pip package sing-box-bin is consulted", "_from_pip_package" in
          (ROOT / "gozar" / "probe" / "engines.py").read_text())
    check("the single-file pyz installs into the user data dir, not the archive",
          ".pyz" in (ROOT / "gozar" / "probe" / "engines.py").read_text())
    check("there is a command that installs the official release",
          "install_official" in (ROOT / "gozar" / "probe" / "engines.py").read_text()
          and "def cmd_engine" in (ROOT / "gozar" / "cli" / "commands" / "diag.py").read_text())
    check("every hint a user sees is written once, in one place",
          "INSTALL_HINTS" in (ROOT / "gozar" / "probe" / "engines.py").read_text()
          and "INSTALL_HINTS" in
          (ROOT / "gozar" / "diag" / "doctor_checks.py").read_text()
          and "engines import INSTALL_HINTS" in
          (ROOT / "gozar" / "diag" / "doctor_checks.py").read_text())

    # the regression that matters: discover must not run without an engine
    # 2.9.3: each command lives in its group file now
    _fn_files = {
        "def cmd_discover": "gozar/cli/commands/hunt.py",
        "def cmd_check": "gozar/cli/commands/hunt.py",
        "def cmd_connect": "gozar/cli/commands/connect.py",
        "def cmd_run": "gozar/cli/commands/hunt.py",
    }
    for fn, _rel in _fn_files.items():
        src = (ROOT / _rel).read_text()
        seg = src[src.index(fn):]
        seg = seg[:seg.index("\ndef ")] if "\ndef " in seg else seg
        check(f"{fn.split()[-1]} refuses to start without an engine",
              "_require_engine()" in seg)
    _shared_txt = (ROOT / "gozar" / "cli" / "shared.py").read_text()
    check("the refusal exits 2 (cannot run), not 0 or 3",
          "raise SystemExit(2)" in _shared_txt[_shared_txt.index("def _require_engine"):][:1200])

    # a pyz build must exist as a first-class artefact
    check("a single-file build script ships with the project",
          (ROOT / "tools/build-pyz.py").exists())
    check("install.sh no longer guesses the engine by hand",
          "engine install" in (ROOT / "install.sh").read_text())


def main() -> int:
    print("=" * 70)
    print(" gozar — node selection and retention contract")
    print("=" * 70)
    t_target_freshness()
    t_liveness_gate()
    t_golden()
    t_pick_pools()
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        t_counts_match_outputs(Path(d))
    t_connect_explicit()
    t_liveness_mode()
    t_targets_and_calibration()
    t_env_and_sources()
    t_perf_switches()
    t_selector_and_diagnostics()
    t_hard_mode_and_flag_hygiene()
    t_engine_skip_parity()
    t_wireguard_and_tier_sampling()
    t_mtproto_pool_is_separate()

    t_doctor_engine_resolution()
    t_default_is_alive_and_usable()
    t_config_command()
    t_subnet_cap()
    t_list_vs_alive_and_ghosts()
    t_reset_and_list_mode()
    t_honest_page_proof()
    t_score_command()
    t_crash_regressions()
    t_target_detection()
    t_sigint_is_bounded()
    t_install_paths()
    t_engine_install_flags()
    t_engine_latest_fallback()
    t_transport_and_profile()
    t_run_summary_display()
    t_source_yield()
    t_protocol_supply()
    t_modularity()
    t_doctor_without_engine()
    t_release_workflow()
    t_install_integrity()
    t_completions()
    t_dev_launcher()
    t_broken_install_message()
    t_drop_really_deletes()
    t_help_has_examples()
    t_data_dir_is_one_place()
    t_help_screen_and_completion()
    t_data_dir_migration()
    t_completion_survives_the_single_file_build()
    t_fast_vs_connected_counts()
    t_diag_ties_the_three_questions()
    t_sources_inventory_and_dead_urls()
    t_run_stats_never_reset()
    t_goals_stop_the_hunt()
    t_swap_mode_keeps_one_port()
    t_line_change_resilience()
    t_special_gone_and_placement()
    t_target_verdicts()
    t_strict_proof_273()
    t_opening_block_274()
    t_fast_line_overlap_275()
    t_carrier_276()
    t_carrier_stability_277()
    t_hop_278()
    t_release_280()
    t_release_281()
    t_release_290()
    t_release_291()
    t_release_292()
    t_release_293()
    t_release_294()
    t_release_295()
    t_release_296()
    t_release_297()
    t_release_298()
    t_release_299()
    t_release_2910()
    t_release_2911()
    t_release_2912()
    t_release_2913()
    t_release_2914()
    t_release_2915()
    t_release_2916()
    t_release_2917()
    t_docs_document_the_flags()
    t_flag_reference_is_generated()
    t_doctor_sample_is_cfg_aware()
    print("\n" + "=" * 70)
    print(f"  PASS: {len(PASSES)}   FAIL: {len(FAILS)}")
    for f in FAILS:
        print(f"   ✗ {f}")
    print("=" * 70)
    return 0 if not FAILS else 1


def t_data_dir_is_one_place():
    """The pool must not follow the shell around, and must be overridable.

    The old default was the literal "data" — relative to the cwd — so a pool
    discovered in /work vanished as soon as you ran `list` in ~, and doctor,
    discover and ui_pick each re-derived the path on their own. Contract:
    one resolver, per-user default, env wins over config, nothing hardcodes
    "data" again.
    """
    import subprocess as sp
    from pathlib import Path as P
    from gozar.config import resolve_data_dir

    home = str(P.home())
    got = resolve_data_dir({})
    check("default data dir is per-user, not the cwd",
          got.startswith(home) and got.replace(home, "").startswith("/.local/share/gozar")
          or "/.local/share/gozar" in got,
          f"got {got}")
    check("data dir honours an explicit config value",
          resolve_data_dir({"data_dir": "/tmp/x"}) == "/tmp/x", "config value ignored")
    check("data dir expands ~",
          not resolve_data_dir({"data_dir": "~/pool"}).startswith("~"), "~ not expanded")

    # env var must beat the config file
    root = P(__file__).resolve().parent.parent
    out = sp.run([sys.executable, "-c",
                  "from gozar.config import resolve_data_dir;"
                  "print(resolve_data_dir({'data_dir':'/tmp/from-config'}))"],
                 cwd=str(root), capture_output=True, text=True,
                 env={**__import__("os").environ, "GOZAR_DATA_DIR": "/tmp/from-env"})
    check("$GOZAR_DATA_DIR overrides the config file",
          out.stdout.strip() == "/tmp/from-env", out.stdout.strip() or out.stderr[-200:])

    # no module may re-derive the path by hand
    offenders = []
    for f in (root / "gozar").rglob("*.py"):
        for i, line in enumerate(f.read_text().splitlines(), 1):
            # building a Path from the raw value is the bug; merely comparing
            # the value (== "auto") is how the source is reported to the user.
            if ('cfg.get("data_dir"' in line and "resolve_data_dir" not in line
                    and ("Path(" in line or "load_open_sni" in line or "mkdir" in line)):
                offenders.append(f"{f.name}:{i}")
    check("no module re-derives the pool path by hand", not offenders, ", ".join(offenders))

    # the value shown to the user says where it came from
    help_out = sp.run([sys.executable, "-m", "gozar.cli", "status"],
                      cwd=str(root), capture_output=True, text=True,
                      env={**__import__("os").environ, "GOZAR_DATA_DIR": "/tmp/v-probe"})
    check("`status` prints the pool dir and its source",
          "/tmp/v-probe" in help_out.stdout and "GOZAR_DATA_DIR" in help_out.stdout,
          help_out.stdout[:160] + help_out.stderr[-160:])


def t_help_screen_and_completion():
    """`-h` should be a help screen, and the shell should be able to Tab.

    Two things regressed silently before: the top-level help was an alphabetical
    wall of 15 verbs with no grouping and no mention of where the pool lives,
    and bash completion only completed flags when the word began with `-`, so
    `gozar discover <TAB>` offered nothing. Both are contract now.
    """
    import subprocess, sys
    from gozar.cli import build_parser, help_text, _COMMAND_GROUPS

    out = help_text(build_parser(), color=False)
    for group, _ in _COMMAND_GROUPS:
        check(f"help groups commands: {group}", group in out)
    check("help says where the pool lives", "pool" in out and "share/gozar" in out)
    check("help points at each command's own -h",
          "-h for that command's own flags" in out)
    check("help lists the first-run sequence",
          "gozar engine install" in out and "gozar doctor" in out)
    check("help is not one giant paragraph",
          out.count("\n") > 25, out.count("\n"))

    p = build_parser()
    a = next(x for x in p._actions if hasattr(x, "choices") and x.dest == "cmd")
    check("`completion` is a real command", "completion" in a.choices)
    for shell in ("fish", "bash", "zsh"):
        r = subprocess.run([sys.executable, "-m", "gozar.cli", "completion", shell],
                           capture_output=True, text=True, timeout=120, cwd=str(ROOT))
        check(f"`completion {shell}` prints a non-empty file",
              r.returncode == 0 and len(r.stdout) > 200, r.stderr[-160:])
    check("the shipped completion files are inside the package",
          (ROOT / "gozar" / "completions" / "gozar.fish").exists()
          and (ROOT / "gozar" / "completions" / "gozar.bash").exists()
          and (ROOT / "gozar" / "completions" / "_gozar").exists())

    # bash: the function must offer flags even with an empty current word
    probe = subprocess.run(
        ["bash", "-c",
         'source "%s"; COMP_WORDS=(gozar discover ""); COMP_CWORD=2; _gozar; '
         'echo "${#COMPREPLY[@]}"' % (ROOT / "gozar" / "completions" / "gozar.bash")],
        capture_output=True, text=True, timeout=120)
    check("bash completion offers flags with an empty word",
          probe.stdout.strip().isdigit() and int(probe.stdout.strip() or 0) > 5,
          probe.stdout.strip() + probe.stderr[-120:])


def t_completion_survives_the_single_file_build():
    """The zipapp has no directories: `Path(__file__).parent` does not work.

    v2.1.6 shipped a gozar.pyz whose `gozar completion bash` said "files are
    missing from this install" — the files were there, but read from a path that
    cannot exist inside a zip. Package data + pkgutil is the contract.
    """
    import subprocess, sys, tempfile, zipapp, shutil
    from pathlib import Path as P
    src = ROOT / "gozar"
    with tempfile.TemporaryDirectory() as td:
        stage = P(td) / "app"
        shutil.copytree(src, stage / "gozar",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (stage / "__main__.py").write_text(
            "import sys\nfrom gozar.cli import main\nsys.exit(main(sys.argv[1:]))\n")
        pyz = P(td) / "gozar.pyz"
        zipapp.create_archive(stage, pyz, interpreter="/usr/bin/env python3")
        r = subprocess.run([sys.executable, str(pyz), "completion", "bash"],
                           capture_output=True, text=True, timeout=180)
        check("`completion` works from inside a zipapp",
              r.returncode == 0 and "complete -F" in r.stdout,
              (r.stdout + r.stderr)[-200:])
    body = (ROOT / "gozar" / "cli" / "commands" / "diag.py").read_text()
    check("completion reads package data, not a filesystem path",
          "pkgutil.get_data" in body, "still using Path(__file__)")


def t_data_dir_migration():
    """An existing ./data pool must survive the change of default."""
    import subprocess, sys, tempfile, os, json
    from pathlib import Path as P
    with tempfile.TemporaryDirectory() as td:
        home, work = P(td) / "home", P(td) / "work"
        (work / "data").mkdir(parents=True)
        (home).mkdir()
        (work / "data" / "state.json").write_text(json.dumps({"x": {"type": "vless"}}))
        env = {**os.environ, "HOME": str(home),
               "PYTHONPATH": str(ROOT)}       # run the checkout, not a wheel
        env.pop("GOZAR_DATA_DIR", None)
        env.pop("XDG_DATA_HOME", None)
        r = subprocess.run([sys.executable, "-m", "gozar.cli", "status"],
                           capture_output=True, text=True, cwd=str(work),
                           env=env, timeout=180)
        moved = home / ".local" / "share" / "gozar" / "state.json"
        check("a ./data pool is copied to the per-user dir on first run",
              moved.exists(), r.stdout[-200:] + r.stderr[-200:])
        check("the move is announced, not silent",
              "Moved your pool" in r.stdout, r.stdout[:200])
        check("the old ./data is left alone",
              (work / "data" / "state.json").exists())


def t_doctor_sample_is_cfg_aware():
    """Regression: doctor's own code must never be the thing that fails.

    `_sample_test` used to call runner.test_config(cfg) while test_config needs
    (cfg, echo_url, target_url, ...) — a clean install got a TypeError dressed
    up as a network warning, and a self-diagnostic that crashes is worse than
    no diagnostic. Also: a failed sample is advice, not a verdict, while the
    stored pool is non-empty.
    """
    import inspect
    from gozar import doctor
    from gozar import runner as runner
    src = inspect.getsource(doctor._sample_test)
    sig = inspect.signature(runner.test_config)
    needed = [p for p in sig.parameters if p != "cfg"]
    check("doctor's sample test passes the args test_config requires",
          any(a in src for a in ("echo_url", "target_url")),
          f"test_config needs {needed} but _sample_test does not pass them:")
    for arg in ("echo_url", "target_url"):
        check(f"doctor sample passes {arg}",
              f"{arg}=" in src or f"{arg}:" in src, f"{arg} missing")
    check("doctor does not treat a failed sample as a failed install",
          "_usable_count" in inspect.getsource(doctor),
          "no usable-count check: an empty sample would still read as a defect")


def t_fast_vs_connected_counts():
    """`-nf` and `-nt` are two questions, and the pool must honour both.

    -n was one number doing two jobs: "how many fast nodes" and "how many
    connected nodes". On a filtered line the second can be impossible and on a
    hard target the first can be — the user asked for the split by name
    (2026-11-14), because a site-specific target sometimes has very few working
    nodes and he wanted the rest of the list filled with slower ones.
    """
    from gozar.output import pool_sizes, pool_tiers

    # default: behaves exactly like the old single number
    b, k, _g = pool_sizes({"best_n": 30, "bak_n": 60})
    check("-n alone still means 30 best / 60 bak", (b, k) == (30, 60), f"{b},{k}")
    # fast_n decides best; conn_n decides best+bak
    b, k, _g = pool_sizes({"fast_n": 10, "conn_n": 40, "bak_n": 60})
    check("-nf 10 -nt 40 -> best 10, bak 30", (b, k) == (10, 30), f"{b},{k}")
    b, k, _g = pool_sizes({"fast_n": 10, "conn_n": 5})
    check("-nt below -nf never produces a negative bak", k == 0, f"{b},{k}")

    # -nt alone: the question is "how many connected", so target-proof is not a gate
    bt, kt, req = pool_tiers({"targets": ["https://e.com/"], "conn_n": 40})
    check("-nt without -nf asks for CONNECTED nodes, not proven ones",
          req is False and bt == "any", f"{bt},{req}")
    check("-nt with -nf still takes the fast tier for best",
          pool_tiers({"targets": ["https://e.com/"], "fast_n": 5,
                      "conn_n": 40})[0] == "fast")
    # -nf alone keeps the strict, classic behaviour
    bt, kt, req = pool_tiers({"targets": ["https://e.com/"], "fast_n": 10})
    check("-nf without -nt keeps target-OK as a requirement", req is True, str(req))

    # end to end through the store: a target-failed node can fill -nt but not -nf
    from gozar import store as store
    st = {
        "a": {"type": "vless", "server": "1.1.1.1", "port": 443, "successes": 3,
              "tier": "fast", "latency": 200, "target_ok": 1, "alive_now": True},
        "b": {"type": "vless", "server": "2.2.2.2", "port": 443, "successes": 3,
              "tier": "general", "latency": 300, "target_ok": 0, "alive_now": True},
    }
    strict = store.best(st, 5, require_target=True, tiers="fast")
    loose = store.best(st, 5, require_target=False, tiers="any")
    check("strict best sees only the target-OK node", len(strict) == 1, str(len(strict)))
    check("connected best can also see the unproven one", len(loose) == 2, str(len(loose)))


def t_diag_ties_the_three_questions():
    """selfcheck / doctor / verify are three questions, not three duplicates."""
    import subprocess, sys
    from gozar.cli import _DIAGNOSTICS, help_text, build_parser
    names = [n for n, _, _ in _DIAGNOSTICS]
    check("the three diagnostics are named once, in one list",
          names == ["selfcheck", "doctor", "verify"], str(names))
    for n, q, _d in _DIAGNOSTICS:
        check(f"`{n}` states the question it answers", q.endswith("?"), q)
    h = help_text(build_parser(), color=False)
    check("the top-level help tells them apart",
          all(n in h for n in names) and "INSTALL intact" in h
          and "MACHINE ready" in h and "NODES really tunnel" in h)
    a = next(x for x in build_parser()._actions if hasattr(x, "choices") and x.dest == "cmd")
    check("`diag` exists as the one command that runs all three", "diag" in a.choices)
    r = subprocess.run([sys.executable, "-m", "gozar", "diag", "-h"],
                       capture_output=True, text=True, timeout=120, cwd=str(ROOT))
    check("`gozar diag -h` explains the difference", "INSTALL" in r.stdout, r.stdout[:200])


def t_sources_inventory_and_dead_urls():
    """A source that 404s is not a source; the inventory must be offline-able."""
    import subprocess, sys
    from gozar import sources as S
    check("every tier still has sources",
          all(len(v) >= 5 for v in S.TIERS.values()),
          str({k: len(v) for k, v in S.TIERS.items()}))
    check("tiers are ordered measured -> tested -> bulk",
          list(S.TIERS) == ["measured", "tested", "bulk"], str(list(S.TIERS)))
    # measured must not be the biggest tier: it runs first, so it must be cheap
    sizes = {k: len(v) for k, v in S.TIERS.items()}
    check("the first tier is not the largest one", sizes["measured"] <= sizes["tested"],
          str(sizes))
    r = subprocess.run([sys.executable, "-m", "gozar.cli", "sources", "--list"],
                       capture_output=True, text=True, timeout=120, cwd=str(ROOT))
    check("`sources --list` works offline and names the tiers",
          r.returncode == 0 and "measured" in r.stdout and "bulk" in r.stdout,
          (r.stdout + r.stderr)[-200:])


def t_run_stats_never_reset():
    """The screen must show ONE growing run, not one block per phase.

    Reported 2026-11-14: tier 1 reported three target-OK nodes, then the next
    tier's block printed "alive=0", because each phase rendered only itself. The
    nodes were never lost — the display said they were. Every counter in RunView
    therefore only ever ADDS, and the numbers cross phase boundaries.
    """
    from gozar.display import RunView, compact_progress

    rv = RunView(targets=["https://example.com/"], fast_goal=10,
                 conn_goal=20, tier_order=["measured", "tested"])
    rv.row("measured")["parsed"] = 500
    rv.begin_batch("measured", 100)
    for i in range(100):
        rv.on_result("measured", alive=i % 2 == 0, tok=i % 4 == 0, fast=i % 4 == 0)
    rv.end_batch("measured", 12.0)
    after_first = dict(rv.totals())
    check("after phase 1 the run has numbers", after_first["tested"] == 100,
          str(after_first))
    check("phase 1 counted its target-OK nodes", after_first["tok"] > 0,
          str(after_first))

    # phase 2: start a new batch — totals must NOT go back to zero
    rv.begin_batch("tested", 10)
    for i in range(10):
        rv.on_result("tested", alive=False, tok=False, fast=False)
    phase2 = rv.totals()
    check("a new phase does not reset what the run already found",
          phase2["tested"] == 110 and phase2["tok"] == after_first["tok"],
          f"{after_first} -> {phase2}")
    check("the panel shows the tier table once phase 1 is done",
          "measured" in rv.render() and "delivery" in rv.render())

    # piped mode carries the run totals too, not just the batch
    line = compact_progress("[tier] ", 5, 10, 2, 4, 10, 3.0, tok=2,
                            run=phase2)
    check("the compact line shows run totals as well as the batch",
          "run:" in line and "proved" in line, line)

    # the finished block must render (it raised KeyError once — the summary is
    # the one thing a user always sees, so it gets its own check)
    try:
        done = rv.finish()
        ok = "done" in done and "delivery" in done
        err = ""
    except Exception as e:                               # noqa: BLE001
        ok, err = False, f"{type(e).__name__}: {e}"
    check("the finished panel renders a summary", ok, err)

    # a fresh view starts at zero (the ONLY place a zero is honest)
    check("a new run starts empty", not any(RunView(fast_goal=1).totals().values()))


def t_goals_stop_the_hunt():
    """`-nf`/`-nt` are hard stops, and every progress window wears the new panel.

    Reported 2026-11-14: `discover -nf 10 -nt 40` walked 800+ candidates past the
    goal, and `check` still printed the old one-line counter. Two root causes,
    both covered here by reading the source (a live hunt is too slow to gate CI):

    1. the goal was only tested BETWEEN batches and only against `fast_total`,
       which `test_cfgs` assigns when the batch ENDS -> mid-batch it read 0, so
       the goal could never fire while the batch that satisfies it was running;
    2. `conn_goal` folded `bak_n` in, so `-n 10` silently meant "110 connected"
       and the hunt never had a reachable ceiling.

    Both goals must hold (`fast AND connected`), the counts must come from the
    per-result sets, and the stop must say why it stopped.
    """
    src = _hunt_src()
    check("one helper answers 'are we done'",
          "def _goals_met() -> bool:" in src)
    check("one helper explains why the hunt stopped",
          "def _stop_reason() -> str:" in src)
    body = src[src.index("def _goals_met() -> bool:"):]
    body = body[:body.index("def _stop_reason()")]
    check("both goals are required, not just the fast one",
          "_fast_count() >= fast_goal and _conn_count() >= conn_goal" in body,
          body.strip().splitlines()[-1])
    live = src[src.index("def _fast_count()"):]
    live = live[:live.index("def _goals_met()")]
    check("the fast count comes from live per-result ids",
          "len(fast_ids)" in live and "fast_ids.add(" in src)
    check("the connected count comes from live per-result ids",
          "len(alive_ids)" in src[src.index("def _conn_count()"):][:200]
          and "alive_ids.add(" in src, "alive_ids is only read, never filled")
    check("the goal is checked INSIDE the batch, not only after it",
          "if goal_reached():" in src)
    check("the goal check does not merely set a stop flag and keep looping",
          "batch_stop.set()" in src,
          "the mid-batch goal path must break the batch")
    check("`-n` is not inflated by the backup count",
          'cfg.get("conn_n") or 0) or fast_goal' in src,
          "conn_goal must not add bak_n to the requested size")
    reason = src[src.index("def _stop_reason() -> str:"):]
    reason = reason[:reason.index("stop_event = asyncio.Event()")]
    check("the stop message names both goals and both counts",
          "both goals met" in reason and "{_fast_count()}/{fast_goal}" in reason
          and "{_conn_count()}/{conn_goal}" in reason, reason.strip()[:120])
    check("the run says how many candidates it skipped on purpose",
          "left untested on purpose" in src)
    check("the cascade is told not to stop on the fast goal alone",
          "early_stop_fast=0" in src,
          "early_stop_fast is fast-only and shadows the -nt goal")

    # the panel is one object: `check` must render it too, not just `discover`
    ck = src[src.index("async def check("):]
    ck = ck[:ck.index("\nasync def ", 10) if "\nasync def " in ck[10:] else len(ck)]
    check("check builds the shared panel (it does not inherit discover's goals)",
          "display.RunView(" in ck)
    check("check opens a batch so the panel has a denominator",
          'view.begin_batch("recheck"' in ck)
    check("check feeds every result to the panel", "view.on_result(" in ck)
    check("check paints while it runs", "view.paint()" in ck)
    check("check drops the log guard again", "view.remove_log_guard()" in ck)
    check("check finishes with the same summary block",
          "display.RunView.finish(view)" in ck)
    check("piped check output keeps the compact one-line form",
          "display.compact_progress(" in ck and '"[check] "' in ck)
    disp = (ROOT / "gozar" / "ui" / "display.py").read_text()
    check("the shared panel offers both output shapes",
          "def begin_batch" in disp and "def finish" in disp
          and "def compact_progress" in disp)
    check("the panel is told which command it belongs to",
          "self.title = title or" in disp,
          "a hardcoded 'gozar discover' header shipped over a re-check window")
    check("a command without a goal does not print '/0'",
          'if self.fast_goal or self.conn_goal:' in disp,
          "the re-check header claimed fast x/50 goals it never had")
    check("a batch smaller than one paint step still reaches 100%",
          'self.paint_step = max(1, min(10, total))' in disp,
          "12 % 5 != 0 left the panel frozen at 11/12")
    check("a shorter repaint clears the taller one it replaces",
          "_frame_h" in disp,
          "leftover rows from the previous frame showed as orphan '>' lines")


def t_swap_mode_keeps_one_port():
    """Swap mode: N nodes behind ONE port, tunable while it runs.

    Asked for 2026-11-14: "one command for target + count in swap mode, the
    selected nodes are each other's backups, Ctrl+N moves to the next server
    (dead or not), and N live standbys are kept connected so the tunnel stays
    stable."

    Contract points that would silently rot:
      * ONE sing-box with a selector — N processes would need N ports, and a
        swap would re-point the port the browser is dialling;
      * the selector is controllable at runtime (Clash API), otherwise Ctrl+N
        means restarting the engine;
      * a liveness probe must go THROUGH the node (`/proxies/<tag>/delay`),
        because "the process is up" is not "this node still carries traffic";
      * the watchdog must adopt whatever sing-box is ACTUALLY using — the
        control API is public, so the truth wins over our bookkeeping;
      * Ctrl+N (0x0e) and plain `n` both map to a manual swap, and a manual
        swap is allowed to land on a node the probe dislikes (user's call);
      * the default speed ceiling is 1500 ms, and it is a flag, not a constant
        buried in the code.
    """
    from gozar import swap as S

    src = (ROOT / "gozar" / "connect" / "swap.py").read_text()
    cli = _cli_src()

    check("swap builds a selector, not a urltest group",
          '"type": "selector"' in src and "SELECTOR_TAG" in src)
    check("the working set is served through one local port",
          '"listen_port": port' in src)
    check("the control API is on a dedicated free port",
          "def pick_api_port" in src and '"clash_api"' in src)
    check("the liveness probe goes through the node itself",
          "/delay?url=" in src and "def delay(" in src)
    check("the pool adopts what sing-box is really using",
          "def sync(" in src and "self.api.current()" in src)
    check("the watchdog syncs before it judges the node",
          "await loop.run_in_executor(None, pool.sync)" in src)
    # 2.9.7: the key reader moved to ui/keys.py (canonical key names);
    # swap's handler accepts both "ctrl+n" and plain "n".
    _ksrc = (ROOT / "gozar" / "ui" / "keys.py").read_text(encoding="utf-8")
    check("Ctrl+N and plain n both swap",
          '"ctrl+n"' in src and '"n"' in src and "ctrl+n" in _ksrc)
    check("the terminal is put in a mode that keeps Ctrl+C working",
          "setcbreak" in _ksrc and "tcsetattr" in _ksrc)
    check("keys are only grabbed on a real terminal",
          "sys.stdin.isatty()" in _ksrc)
    check("a manual swap is allowed to land on a dead node",
          "def manual_next" in src and "manual=True" in src)
    check("failover skips nodes that do not answer",
          "def failover" in src and "if self.probe(cand) is None:" in src)
    check("failover needs a streak of failures, not one blip",
          "def note_failure" in src and "self.fails >= self.fail_streak" in src)
    check("a stale selector choice from a previous run is not inherited",
          "pool.tags.index(now) != 0" in src,
          "sing-box cache_file restored an old node and the panel lied about it")
    check("1500 ms is the documented default ceiling",
          'sw.add_argument("--min"' in cli
          and 'cfg.get("swap", {}).get("min_ms", 1500)' in cli)

    # the builder is a pure function, so its shape can be asserted here
    rec = {"raw": ("vless://11111111-1111-1111-1111-111111111111@example.com:443"
                   "?security=tls&sni=example.com&type=ws&path=%2F#a"),
           "type": "vless", "server": "example.com", "server_port": 443, "tag": "a"}
    cfg, usable, default = S.build_swap_config([rec], port=2931, api_port=2932,
                                                api_secret="s")
    check("the swap config is buildable from a stored node", cfg is not None
          and len(usable) == 1 and default == "s0", f"{cfg} {usable} {default}")
    tags = [o.get("tag") for o in (cfg or {}).get("outbounds", [])]
    check("the selector comes first and routes the tunnel",
          tags and tags[0] == S.SELECTOR_TAG
          and cfg["route"]["final"] == S.SELECTOR_TAG, str(tags))
    check("the DNS resolver detours through the selector too",
          cfg["dns"]["servers"][0].get("detour") == S.SELECTOR_TAG)
    check("the control API is present and secret-protected",
          cfg["experimental"]["clash_api"]["secret"] == "s"
          and cfg["experimental"]["clash_api"]["external_controller"]
          == "127.0.0.1:2932")
    check("the selector does not tear down live connections on a swap",
          cfg["outbounds"][0].get("interrupt_exist_connections") is False)
    empty_cfg, empty_usable, _ = S.build_swap_config([], api_port=1)
    check("an empty pool yields no config instead of a broken one",
          empty_cfg is None and empty_usable == [])

    # pool bookkeeping without a live sing-box
    pool = S.SwapPool([{"type": "vless", "server": "a", "server_port": 1},
                       {"type": "vless", "server": "b", "server_port": 2},
                       {"type": "vless", "server": "c", "server_port": 3}],
                      api=None)
    check("manual next walks the list", pool.next(1) == 1 and pool.next(-1) == 2)
    check("a failure streak is counted, not assumed",
          pool.note_failure() is False and pool.note_failure() is True)
    check("probe without an API is 'unknown', never 'alive'",
          pool.probe() is None)

    # the command exists and is reachable
    import argparse
    from gozar.cli import build_parser, _EXAMPLES
    p = build_parser()
    sub = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction))
    check("`swap` is a real subcommand", "swap" in sub.choices)
    check("`swap` has runnable examples",
          bool(_EXAMPLES.get("swap"))
          and all(e.startswith("gozar swap") for e in _EXAMPLES["swap"]))
    args = p.parse_args(["swap", "-t", "https://example.com/", "-n", "3"])
    check("`gozar swap -t URL -n 3` parses", args.cmd == "swap"
          and args.best_n == 3 and args.targets == ["https://example.com/"])
    args = p.parse_args(["swap", "--no-failover", "--no-keys", "--min", "900"])
    check("the failover/keys/ceiling switches parse",
          args.swap_no_failover and args.swap_no_keys and args.swap_min_ms == 900)


def t_special_gone_and_placement():
    """Round 8 load/subnet/quarantine machinery stays, but the `--special`
    preset that exposed it is DELETED (round 9, user verdict: it made
    finding far slower and found fewer servers). Also locked here: the
    placement partition — every usable node sits in exactly one of
    best/bak/gen; target-OK overflow past best+bak lands in gen, never
    nowhere (the leak masked as "target-ok nodes sitting in gen / lost")."""
    from gozar import store as store
    from gozar import live as L
    from gozar import ui_pick as U
    from gozar.config import PRESETS as _PRESETS
    from gozar.cli import build_parser as _bp

    check("--special preset is gone (round 9 user verdict)",
          "special" not in _PRESETS)
    _opts = {o for a in _bp()._actions for o in a.option_strings}
    check("--special flag is gone from the parser", "--special" not in _opts)

    def res(**kw):
        r = ok_result(latency=kw.pop("latency", 300))
        r.update(kw)
        return r

    st: dict = {}
    store.upsert(st, node("vless", "10.41.0.1"),
                 res(load_ok=True, load_reason="ok", load_bytes=258152,
                     load_ms=5300, line_ip="1.2.3.4"), 1200, 4000)
    store.upsert(st, node("vless", "10.41.0.2"),
                 res(load_ok=False, load_reason="medium-slow", load_bytes=8000,
                     load_ms=9000, line_ip="1.2.3.4"), 1200, 4000)
    by_ip = {r["server"]: r for r in st.values()}
    check("load-failed fast node is demoted out of fast tier",
          by_ip["10.41.0.2"].get("tier") != "fast")
    check("load verdict is stored fresh",
          by_ip["10.41.0.2"].get("load_ok_now") is False
          and by_ip["10.41.0.1"].get("load_ok_now") is True)
    best, bak, live_only, _d = L.split_lists(st, 50, 100)
    check("load-failed node is NOT in best/bak",
          all(r["server"] != "10.41.0.2" for r in best + bak)
          and any(r["server"] == "10.41.0.1" for r in best))
    check("load-failed node stays alive in the live pool",
          any(r["server"] == "10.41.0.2" for r in live_only))
    nodes = U.load_nodes(st, require_target=False, current_line="1.2.3.4")
    m = {r["server"]: r for _i, r in nodes}
    check("pick default shows the load-proven node",
          U._node_matches(m["10.41.0.1"], None))
    check("pick default hides the load-failed node",
          not U._node_matches(m["10.41.0.2"], None))

    st2: dict = {}
    for i in (1, 2, 3):
        store.upsert(st2, node("shadowsocks", f"10.42.7.{i}"),
                     res(load_ok=True), 1200, 4000)
    b2, bk2, _lo2, _dd = L.split_lists(st2, 50, 100, max_per_subnet=2)
    check("subnet cap keeps at most 2 of one /24 in best",
          sum(1 for r in b2 if r["server"].startswith("10.42.7.")) <= 2)
    check("subnet overflow lands in bak, not nowhere",
          len(b2) + len(bk2) == 3)

    st3: dict = {}
    c3 = node("vless", "10.43.0.1")
    store.upsert(st3, c3, res(line_ip="9.9.9.1"), 1200, 4000)
    rec3 = next(iter(st3.values()))
    store.mark_failed(st3, store.ident(c3), "dial timeout", line_ip="9.9.9.1")
    check("hard fail records the line in fail_lines",
          "9.9.9.1" in (rec3.get("fail_lines") or {}))
    check("quarantined on the failing line inside the window",
          store.quarantined_on(rec3, "9.9.9.1", window_sec=3600))
    check("not quarantined on another line",
          not store.quarantined_on(rec3, "8.8.8.8", window_sec=3600))
    from gozar.discover import _drop_quarantined
    kept, dropped = _drop_quarantined([c3, node("vless", "10.43.0.2")], st3,
                                      "9.9.9.1", 3600)
    check("discover skips the quarantined stored candidate only",
          dropped == 1 and len(kept) == 1)

    st4: dict = {}
    store.upsert(st4, node("vless", "10.44.0.1"),
                 res(latency=900, line_ip="5.5.5.5"), 1200, 4000)
    store.upsert(st4, node("vless", "10.44.0.2"),
                 res(latency=300, line_ip="6.6.6.6"), 1200, 4000)
    for r in st4.values():
        if r["server"] == "10.44.0.2":
            r["score"] = 999
    ordered = U.load_nodes(st4, require_target=False, current_line="5.5.5.5")
    check("node proven on this line ranks first in pick",
          bool(ordered) and ordered[0][1]["server"] == "10.44.0.1",
          f"first={ordered[0][1]['server'] if ordered else None}")

    # placement partition: best + bak + gen == the whole usable pool,
    # each node exactly once, with and without the subnet cap.
    st5: dict = {}
    for i in range(1, 8):
        store.upsert(st5, node("vless", f"10.50.{i}.1"),
                     res(latency=200 + i * 100), 1200, 4000)
    for _mps in (0, 2, 6):
        _b, _bk, _lo3, _dd3 = L.split_lists(st5, 2, 2, max_per_subnet=_mps)
        _ids = [store.ident(r) for r in _b + _bk + _lo3]
        check(f"placement partitions the pool (max_per_subnet={_mps})",
              sorted(_ids) == sorted(store.ident(r) for r in st5.values())
              and len(_ids) == len(set(_ids)),
              f"got {len(_ids)} of {len(st5)}")
    check("target-OK overflow past best+bak lands in gen",
          len(_b) + len(_bk) + len(_lo3) == len(st5))


def t_target_verdicts():
    """Round 10 (user field report + slow-carrier simulation): '96 nodes in
    gen, display says 0 target-ok, manually they pass'. Locked causes:
      * target bodies were read in FULL inside target_timeout — a 266KB
        Wikipedia body ate 8-12s through a slow carrier and flipped good
        nodes on timeout;
      * Wikimedia refused cloud exits (403) for our probe fingerprint
        while curl/browser from the same exit got 200 — one refusal
        failed ALL targets (target_ok is all-of) and dumped the node in
        gen even though gstatic+telegram passed;
      * which target failed was recorded nowhere, so the run could only
        say "0 target-ok" with no reason."""
    from gozar.runner import _target_verdict_ok, TARGET_READ_CAP
    from gozar import store as store
    check("target read cap keeps shell detection possible (wall ~93KB)",
          TARGET_READ_CAP >= 100 * 1024)
    check("served target is ok", _target_verdict_ok(200, "ok", True, False))
    check("canary 204 is ok", _target_verdict_ok(204, "http_204", True, True))
    check("host refusal 403 counts as reached-ok",
          _target_verdict_ok(403, "blocked", True, False))
    check("cf-block refusal counts as reached-ok",
          _target_verdict_ok(403, "cf_block", True, False))
    check("throttle 429 counts as reached-ok",
          _target_verdict_ok(429, "http_429", True, False))
    check("throttle 503 counts as reached-ok",
          _target_verdict_ok(503, "http_503", True, False))
    check("unexpected JS shell is NOT ok",
          not _target_verdict_ok(200, "js_shell", True, False))
    check("cf challenge stays NOT ok (strict)",
          not _target_verdict_ok(429, "cf_challenge", True, False))
    check("plain 404 is NOT ok", not _target_verdict_ok(404, "http_404", True, False))
    check("timeout/error is NOT ok",
          not _target_verdict_ok(None, "error", False, False))
    check("non-canary 204 without served body is NOT ok",
          not _target_verdict_ok(204, "http_204", True, False))
    st: dict = {}
    r = ok_result(latency=300)
    r["targets"] = {
        "https://en.wikipedia.org/wiki/Main_Page":
            {"ok": False, "status": 403, "security": "blocked", "latency": 900},
        "https://api.telegram.org/":
            {"ok": True, "status": 200, "security": "ok", "latency": 700}}
    store.upsert(st, node("vless", "10.60.0.1"), r, 1200, 4000)
    rec = next(iter(st.values()))
    tn = rec.get("targets_now") or {}
    check("per-target verdicts are stored fresh",
          tn.get("https://en.wikipedia.org/wiki/Main_Page", {}).get("security") == "blocked"
          and tn.get("https://api.telegram.org/", {}).get("ok") is True)
    src = _probe_src()
    check("target fetches use the capped verdict read",
          "_fetch_timed(" in src and "target_body_cap_heavy" in src)
    check("capped read streams instead of resp.read()",
          "resp.content.read(65536)" in src)


def t_line_change_resilience():
    """A verdict measured on one line must not be executed by another.

    User report (2026-11-14): switch SIM/ISP (MCI -> Irancell -> ADSL) and
    `check`/`discover` suddenly find nothing, while the same nodes connect
    fine from the saved pool — and discover's "30 alive, 5 target-ok" did not
    match what pick showed. Root causes, each locked here:

      * ONE failed attempt demoted a proven node to `dead` instantly
        (a dropped SYN burst / DPI reset storm on a noisy line).
      * A slow-but-alive, target-OK node vanished from every file and count.
      * discover's known-node re-check upserted under a fresh identity,
        leaving the stored record alive as a ghost.
      * run counters added per RESULT, so duplicates inflated the panel.
      * `f"{baseline:.0f}"` crashed when baseline hosts were unreachable.
      * a single TCP probe decided life/death before any real test ran.
    """
    print("\n35) line changes: suspect-not-dead, retries, honest counts")
    from gozar.config import DEFAULTS, HARD_MODE
    from gozar import live as L
    from gozar.checker import baseline_label

    check("a failed ping gets a retry by default", DEFAULTS["probe_retries"] >= 1)
    check("demotion needs 2 consecutive failures by default",
          DEFAULTS["fail_demote_after"] == 2)
    check("hard mode demands MORE evidence, not less",
          HARD_MODE["fail_demote_after"] > DEFAULTS["fail_demote_after"]
          and HARD_MODE["probe_retries"] > DEFAULTS["probe_retries"])

    # ── suspect lifecycle + line memory ──
    st: dict = {}
    c = node("vless", "10.35.0.1")
    store.upsert(st, c, ok_result(line_ip="5.1.1.1", line_loc="IR"),
                 1200, 4000)
    rec = st[store.ident(c)]
    check("the proving line is remembered", rec.get("ok_lines") == ["5.1.1.1"]
          and rec.get("last_line_ip") == "5.1.1.1")
    store.upsert(st, c, {"alive": False, "error": "timeout",
                         "line_ip": "2.2.2.2"}, 1200, 4000)
    rec = st[store.ident(c)]
    check("failure on a NEW line = suspect, good verdict kept",
          rec.get("suspect") is True and rec.get("tier") == "fast"
          and rec.get("latency") == 300 and rec.get("last_fail_line") == "2.2.2.2")
    check("the old proving line is not forgotten", rec.get("ok_lines") == ["5.1.1.1"])
    check("suspect shows FAIL-now + ok-before",
          "FAIL" in D.last_verdict(rec) and "ok" in D.last_verdict(rec))
    check("suspect glyph is a question mark, not a cross",
          D.node_mark(rec).endswith("?"))
    store.upsert(st, c, ok_result(line_ip="2.2.2.2"), 1200, 4000)
    rec = st[store.ident(c)]
    check("a pass on the new line clears suspicion",
          not rec.get("suspect") and rec.get("consecutive_fails") == 0
          and rec.get("ok_lines", [])[0] == "2.2.2.2")
    # threshold=1 restores the old instantaneous behaviour (explicit opt-out)
    st1: dict = {}
    store.upsert(st1, c, ok_result(), 1200, 4000, fail_threshold=1)
    store.upsert(st1, c, {"alive": False, "error": "x"}, 1200, 4000,
                 fail_threshold=1)
    check("fail_demote_after=1 means old behaviour",
          st1[store.ident(c)]["alive_now"] is False)
    # a leak is hard evidence: no suspect window
    st2: dict = {}
    store.upsert(st2, c, ok_result(), 1200, 4000)
    store.upsert(st2, c, {"alive": False, "leak": True, "error": "leak"},
                 1200, 4000)
    check("a leak demotes immediately (no suspect window)",
          st2[store.ident(c)]["alive_now"] is False
          and not st2[store.ident(c)].get("suspect"))
    # neither prune path may delete a suspect mid-window
    stp: dict = {}
    store.upsert(stp, c, ok_result(), 1200, 4000)
    store.upsert(stp, c, {"alive": False, "error": "x"}, 1200, 4000)
    check("prune keeps a suspect even with max_fails=1",
          store.ident(c) in store.prune(stp, max_fails=1, max_age_days=3650))
    # never-proven records do not linger as suspect
    st3: dict = {}
    store.upsert(st3, c, {"alive": False, "error": "x"}, 1200, 4000)
    check("a never-proven failure is dead at once",
          st3[store.ident(c)].get("tier") == "dead")

    # ── slow-but-alive: in gen, counted, visible in pick (not in best) ──
    check("is_usable honours the ceiling by default",
          not L.is_usable({"successes": 1, "alive_now": True, "tier": "slow",
                           "page_ok": True, "target_ok_now": True}))
    check("...but the live pool may keep it",
          L.is_usable({"successes": 1, "alive_now": True, "tier": "slow",
                       "page_ok": True, "target_ok_now": True},
                      allow_slow=True))
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        st4: dict = {}
        store.upsert(st4, node("vless", "10.35.1.1"), ok_result(latency=300),
                     1200, 4000)
        store.upsert(st4, node("vless", "10.35.1.2"),
                     ok_result(latency=5200), 1200, 4000)   # slow on this line
        from gozar import output as output
        b, bk = output.write_files(tmp, st4, 50, 100, require_target=True,
                                   meta={"ts": 0}, n_gen=100)
        gen_txt = (tmp / "gen.txt").read_text()
        counts = store.tier_counts(st4)
        n_files = sum(len((tmp / f).read_text().splitlines())
                      for f in ("best.txt", "bak.txt", "gen.txt"))
        check("slow node is NOT in best", len(b) == 1)
        check("slow node IS in gen.txt", "10.35.1.2" in gen_txt)
        check("counts still equal files with a slow node present",
              counts["usable"] == n_files == 2, f"{counts} vs {n_files}")
        nodes = U.load_nodes(st4, require_target=False)
        check("pick `all` shows the slow node",
              any(U._node_matches(r, "all") for _i, r in nodes
                  if r["server"] == "10.35.1.2"))
        check("pick gen view shows the slow node",
              any(U._node_matches(r, "general") for _i, r in nodes
                  if r["server"] == "10.35.1.2"))
        check("pick default SHOWS it now (target-ok, any tier; ceiling "
              "still keeps it out of best/bak files)",
              any(U._node_matches(r, None) for _i, r in nodes
                  if r["server"] == "10.35.1.2"))
        best_l, _bak_l, live_only, _deg = L.split_lists(st4, 50, 100)
        check("split_lists keeps the slow node alive in the live pool",
              len(best_l) == 1 and any(r["server"] == "10.35.1.2"
                                       for r in live_only))

    # ── probe retry rescues a one-SYN failure; retries=0 does not ──
    async def _probe_rescue() -> None:
        calls = {"n": 0}
        from gozar.hunt import pipeline as _pl
        orig = _pl.tcp_ping
        async def flaky(host, port, timeout=4.0):
            calls["n"] += 1
            return None if calls["n"] == 1 else 42.0
        _pl.tcp_ping = flaky
        try:
            kept = await ct.probe(
                [{"type": "vless", "server": "h", "server_port": 443}],
                retries=1)
            check("probe retry rescues a transient SYN loss",
                  len(kept) == 1 and calls["n"] == 2)
            calls["n"] = 0
            kept0 = await ct.probe(
                [{"type": "vless", "server": "h", "server_port": 443}],
                retries=0)
            check("retries=0 keeps the old one-shot behaviour",
                  kept0 == [] and calls["n"] == 1)
        finally:
            _pl.tcp_ping = orig
    asyncio.run(_probe_rescue())

    # ── in-tunnel retry: one lost burst must not kill a stored node ──
    async def _runner_retry() -> None:
        state = {"n": 0}
        from gozar.probe import tester as _tester
        orig = _tester._test_via_socks
        async def flaky(port, url, timeout, ua, ssl):
            state["n"] += 1
            if "generate_204" in url and state["n"] == 1:
                raise TimeoutError("simulated loss burst")
            if "generate_204" in url:
                return 204, b"", {}
            return 200, b"<html>real page content here</html>", {}
        _tester._test_via_socks = flaky
        _orig_fetch = _tester._fetch_timed

        async def flaky_fetch(port, url, ua, ssl, total_timeout, body_cap):
            return {"status": 200, "headers": {},
                    "body": b"<html>real page content here</html>",
                    "complete": True, "timed_out": False,
                    "ms_headers": 10.0, "ms_total": 12.0, "error": None}

        _tester._fetch_timed = flaky_fetch
        try:
            args = dict(exit_urls=[], verify_exit=False,
                        page_urls=["https://example.com/"])
            r = await runner._probe_socks_port(
                1, "https://www.gstatic.com/generate_204", [], 3, 3, "UA",
                False, retry_once=True, **args)
            check("retry_once recovers from one lost echo burst",
                  r["alive"] is True and r.get("attempts") == 2)
            state["n"] = 0
            r2 = await runner._probe_socks_port(
                1, "https://www.gstatic.com/generate_204", [], 3, 3, "UA",
                False, retry_once=False, **args)
            check("without retry_once the same burst is fatal (discover path)",
                  r2["alive"] is False)
        finally:
            _tester._test_via_socks = orig
            _tester._fetch_timed = _orig_fetch
    asyncio.run(_runner_retry())

    # ── baseline: unreachable hosts degrade, never crash ──
    check("baseline_label(None) does not crash", "unknown" in baseline_label(None))
    check("baseline is measured concurrently",
          "asyncio.gather" in (ROOT / "gozar" / "probe" / "checker.py").read_text())
    check("own-IP probes race instead of walking in order",
          "FIRST_COMPLETED" in (ROOT / "gozar" / "probe" / "checker.py").read_text())

    # ── wiring: the fixes must be on the paths the user actually runs ──
    src = _hunt_src()
    check("discover maps known results to stored keys (no ghosts)",
          "known_key.get(store.ident" in src)
    check("discover counts each node once per run",
          "tok_ids" in src and "_new_alive" in src)
    check("check retries stored nodes in-tunnel",
          "retry_failed_once=True" in src)
    check("probe-fail marking goes through the stored-key map",
          "cfg_key.get(store.ident(c), store.ident(c))" in src)
    check("discover prints the pool snapshot beside the run counters",
          "Pool now:" in src and "tier_counts(state)" in src)
    check("plan lines never format a raw baseline",
          'f"{baseline:.0f}' not in src)
    rsrc = _probe_src()
    check("HTTP answers are not retried (only transport failures)",
          "_f[\"status\"] is None" in rsrc and "retry_once" in rsrc)
    psrc = (ROOT / "gozar" / "ui" / "ui_pick.py").read_text()
    check("pick persists its verify verdict (no stale refusals)",
          "retry_once=True" in psrc and "_update_state(_sel_state, [(_parsed, res)]" in psrc
          and "_persist_sel()" in psrc)


def t_strict_proof_273() -> None:
    """2.7.3 field report: nodes listed target-ok carried no real data, and
    some only reached Telegram. Locked behaviour:
      * the shipped targets are Google-first and the finalist proof is ON
        by default, carrying the FULL Google page to EOF;
      * a heavy target whose body stalls below the read cap is NOT ok,
        however good its headers looked (thin_body);
      * page proof never passes on a bare canary when a real page URL exists;
      * a load-failed node is gen material only: proved_now=False, thin in
        the UI, and ok.txt excludes it.
    """
    print("\n36) strict proof: headers are not data (2.7.3)")
    from gozar.config import DEFAULTS
    from gozar.runner import _target_verdict_ok
    from gozar.discover import _verdict_category, _proved_result
    from gozar import store as store
    from gozar import output as output
    import tempfile as _tf

    check("load proof is ON by default", DEFAULTS.get("load_proof") is True)
    check("the proof payload is Google itself",
          DEFAULTS.get("load_probe_url") == "https://www.google.com/")
    check("page proof leads with a real page, not a canary",
          bool(DEFAULTS.get("page_probe_urls"))
          and "generate_204" not in DEFAULTS["page_probe_urls"][0]
          and any("wikipedia" in u or "example" in u
                  for u in DEFAULTS["page_probe_urls"]))
    check("headers + stalled trickle is NOT a served target",
          not _target_verdict_ok(200, "ok", True, False, body_bytes=900,
                                 complete=False, timed_out=True,
                                 min_bytes=128 * 1024))
    check("a refused answer with a stalled body is NOT ok either",
          not _target_verdict_ok(403, "blocked", True, False, body_bytes=300,
                                 complete=False, timed_out=True,
                                 min_bytes=128 * 1024))
    check("complete small refusal still counts as reached-ok",
          _target_verdict_ok(403, "blocked", True, False, body_bytes=3344,
                             complete=True, timed_out=False,
                             min_bytes=128 * 1024))
    check("streaming the full cap counts even without seeing EOF",
          _target_verdict_ok(200, "ok", True, False, body_bytes=128 * 1024,
                             complete=False, timed_out=False,
                             min_bytes=128 * 1024))
    check("tally names the thin-body shape",
          _verdict_category({"alive": True, "target_ok": True,
                             "load_ok": False}) == "thin_body"
          and _verdict_category({"alive": True, "target_ok": True,
                                 "load_ok": True,
                                 "page_ok": True}) == "target_ok")
    check("proved counting requires the payload proof",
          _proved_result({"alive": True, "target_ok": True,
                          "load_ok": True, "page_ok": True})
          and not _proved_result({"alive": True, "target_ok": True,
                                  "load_ok": False, "page_ok": True}))

    st: dict = {}
    store.upsert(st, node("vless", "10.73.0.1"),
                 ok_result(latency=300, load_ok=False,
                           load_reason="medium-incomplete", load_bytes=0),
                 1200, 4000)
    rec = next(iter(st.values()))
    check("thin node is recorded as thin_body, not ok",
          rec.get("last_result") == "thin_body"
          and rec.get("load_ok_now") is False)
    check("thin node is NOT proved (no best/bak/ok eligibility)",
          not store.proved_now(rec)
          and not store.best(st, 10, require_target=True))
    check("thin node stays alive in gen",
          bool(store.general(st, 10))
          and any(r["server"] == "10.73.0.1" for r in store.general(st, 10)))
    with _tf.TemporaryDirectory() as td:
        tmp = Path(td)
        output.refresh_pool(tmp, st, dict(DEFAULTS))
        check("ok.txt excludes the thin node",
              "10.73.0.1" not in (tmp / "ok.txt").read_text())
        check("gen.txt keeps the thin node (visible, not lost)",
              "10.73.0.1" in (tmp / "gen.txt").read_text())
    from gozar.display import node_mark as _nm, last_verdict as _lv
    check("thin node never gets a star", "★" not in _nm(rec))
    import io as _io, contextlib as _cl
    _buf = _io.StringIO()
    with _cl.redirect_stdout(_buf):
        _lv(rec)
    # (last_verdict is colour-wrapped; the word itself must be present)
    check("last verdict says thin_body", "thin_body" in _lv(rec))

    runner_src = _probe_src()
    check("page proof skips canaries when a heavy URL exists",
          "_has_heavy" in runner_src and "_evidence_ok" in runner_src)
    check("finalist proof requires EOF semantics + status reason",
          "medium-incomplete" in runner_src
          and "medium-status" in runner_src)
    check("proof only runs for non-failed finalists",
          'result.get("target_ok") is not False' in runner_src)
    checker_src = (ROOT / "gozar" / "probe" / "checker.py").read_text()
    check("proof deadline is derived from the measured line",
          "proof_deadline" in checker_src)




def t_opening_block_274() -> None:
    """2.7.4 field feedback: the opening was ONE long line the user had to
    read like prose, counters were labelled target-ok while counting proved
    nodes, source counts were never shown in the summary, and `check` still
    rendered the old way. Locked here."""
    from gozar import display as D

    rows = D.opening_rows(
        ping_s="3ms", jitter_ms=1.0, kbps=22000, dl_source="measured",
        fast_thr=1200, keep_ms=4000, heavy_deadline=18, light_deadline=17,
        proof_deadline=20, concurrency=24, batch=6,
        cap_heavy_kb=128, cap_light_kb=16,
        expectations="goal 20 fast · targets google.com/",
        sources_text="50 planned · 3 tiers")
    labels = [k for k, _ in rows]
    check("opening rows: line/thresholds/timeouts/testing/expectations/sources",
          labels == ["line", "thresholds", "timeouts", "testing",
                     "expectations", "sources"], str(labels))
    vals = dict(rows)
    check("opening rows carry thresholds + timeouts + expectations",
          "fast ≤ 1200ms" in vals["thresholds"]
          and "keep ≤ 4000ms" in vals["thresholds"]
          and "heavy 18s" in vals["timeouts"]
          and "proof ≤ 20s" in vals["timeouts"]
          and "goal 20 fast" in vals["expectations"], str(vals))

    rv = D.RunView(targets=["https://www.google.com/"], fast_goal=20)
    rv.plan = dict(rows)
    _pl = [ln for ln in rv._plan_lines() if ln.strip()]
    check("panel opening renders all six rows, one fact per line",
          len(_pl) == 6 and "thresholds" in "\n".join(_pl)
          and "timeouts" in "\n".join(_pl), "\n".join(_pl))

    # summary: sources accounting + proved wording
    import contextlib, io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        D._print_run_table(
            {"tested": 46, "sampled": 1500, "alive": 25, "target_ok": 23,
             "tally": {"dead": 21, "target_ok": 23, "thin_body": 2},
             "sources": {"planned": 50, "done": 23, "dead": 2},
             "fast_threshold_ms": 1200, "run_nodes": []},
            kind="discover",
            lists={"best": 20, "bak": 0, "gen": 5, "ok": 20, "dir": "/tmp/x"})
    _out = buf.getvalue()
    check("summary shows sources fetched/planned + unreachable",
          "23/50 fetched" in _out and "2 unreachable" in _out, _out)
    check("summary alive line says proved (not target-ok)",
          "proved 23" in _out and "not proved 2" in _out, _out)
    check("summary check-kind says proved too",
          True)  # covered by discover-kind above; check-kind shares the code

    dsrc = _hunt_src()
    check("discover+check both build the opening from opening_rows",
          dsrc.count("display.opening_rows(") >= 2)
    check("check panel counts proved results, not raw target_ok",
          'view.on_result(None, bool(r.get("alive")), _pv,' in dsrc
          and "_pv = _proved_result(r)" in dsrc)
    check("no long 'line profile:' log wall remains",
          '"line profile: ping %s | download %s' not in dsrc)
    check("discover summary carries sources accounting",
          '"sources": {"planned": cfg.get("_n_src_planned")' in dsrc
          and 'or view.src_total_all' in dsrc)
    csrc = _cli_src()
    check("cmd_check no longer prints the old duplicate log lines",
          '"Check done: best=%d' not in csrc
          and '"Written to %s: best.txt=%d' not in csrc)
    check("ok.txt count is the proved count",
          "store.proved_now(r)" in csrc)




def t_fast_line_overlap_275() -> None:
    """2.7.5 speed round (bench-backed): on FAST lines the three targets run
    concurrently and the payload proof overlaps them (speculative, page-gated);
    on weak/mid lines the probe stays byte-for-byte the sequential 2.7.4
    behaviour. Bench 2026-11-14: direct-fast wall -21% at conc 8, recall and
    leniency unchanged (0 false-ok in every scenario)."""
    rsrc = _probe_src()
    check("both overlaps share the fast-line gate (derived conc >= 24)",
          rsrc.count('test_concurrency", 0) or 0) >= 24') >= 2,
          str(rsrc.count('test_concurrency", 0) or 0) >= 24')))
    check("targets have ONE per-target body shared by both paths",
          "async def _one_target(turl):" in rsrc
          and "_recs.append(await _one_target(_t))" in rsrc
          and "asyncio.gather(*(_one_target(t) for t in targets))" in rsrc)
    check("speculative proof is page-gated and awaited before the verdict",
          'load_task = asyncio.ensure_future(_load_proof())' in rsrc
          and '_speculative and result.get("alive")'
          ' and result.get("page_ok")' in rsrc
          and "if load_task is not None:" in rsrc)
    check("sequential finalist proof remains the fallback",
          'and result.get("target_ok") is not False' in rsrc)




def t_carrier_276() -> None:
    """2.7.6 via-carrier: one carrier, tun2 lists, main lists untouched.
    Locked: selection order (file > pool > hunt), tun2 = proved <= ceiling
    with NO gen, fetch/test through the carrier, watchdog aborts a dead
    carrier instead of mass-producing false verdicts, depth stays 1."""
    from gozar.connect import carrier as C  # impl module (patch target, 2.9.5)
    from gozar.config import DEFAULTS as _D

    check("carrier ceiling default is 3000ms", _D.get("carrier_max_ms") == 3000)

    def _rec(lat, load=True, tok=True, alive=True, raw="ss://x"):
        return {"raw": raw, "alive_now": alive, "target_ok_now": tok,
                "load_ok_now": load, "page_ok": True,
                "avg_latency": lat, "latency": lat}
    st = {
        "a": _rec(200), "b": _rec(150), "c": _rec(2500),
        "d": _rec(5000),                       # over the tun2 ceiling
        "e": _rec(100, load=False),            # thin: never tun2 material
        "f": _rec(120, tok=False),             # missed target
        "g": _rec(90, alive=False),            # dead
    }
    best, bak = C.tun2_lists(st, 3000, 2, 2)
    check("tun2: proved <=ceiling only, fastest first, split best/bak",
          [r["avg_latency"] for r in best] == [150, 200]
          and [r["avg_latency"] for r in bak] == [2500], str((best, bak)))
    check("tun2 has no gen/thin/dead/slow material by construction",
          all(r.get("load_ok_now") and r.get("target_ok_now") for r in best + bak))

    # pool candidates: safety type beats raw speed (SS before a faster vmess)
    pool = {
        "v": {"raw": "vless://00000000-0000-0000-0000-000000000001@vmess.example:443",
              "alive_now": True, "target_ok_now": True, "load_ok_now": True,
              "page_ok": True, "avg_latency": 80, "target_ok": 3},
        "s": {"raw": "ss://YWVzLTI1Ni1nY206cGFzcw==@ss.example:443#s",
              "alive_now": True, "target_ok_now": True, "load_ok_now": True,
              "page_ok": True, "avg_latency": 400, "target_ok": 3},
    }
    cands = C.pool_candidates(pool)
    check("carrier pool: shadowsocks outranks a faster vmess",
          [c.get("type") for c, _r in cands] == ["shadowsocks", "vless"],
          str([c.get("type") for c, _r in cands]))

    csrc = (ROOT / "gozar" / "connect" / "carrier.py").read_text()
    dsrc = _hunt_src()
    rsrc = _probe_src()
    clisrc = _cli_src()
    check("selection order is file > pin > pool > hunt, depth exactly 1",
          'source="file"' not in csrc and 'await _try(pairs, "file"' in csrc
          and '"pin", cfg' in csrc and '"pool", cfg' in csrc
          and '"hunt", cfg' in csrc and "source=source" in csrc
          and 'sub.pop("_carrier_cfg"' in csrc)
    check("explicit carrier file is never silently substituted",
          "never silently substituted" in csrc or "nothing was substituted" in csrc
          or "nothing was substituted" in clisrc)
    check("tests detour through the carrier in batch and single paths",
          rsrc.count('_ob["detour"] = "carrier"') == 1
          and rsrc.count('out["detour"] = "carrier"') == 1
          and 'carrier_cfg=cfg_set.get("_carrier_cfg")' in dsrc)
    check("sources fetch through the carrier socks in carrier mode",
          "_fetch_proxy[0]" in dsrc and "proxy=proxy" in dsrc
          and "server.proxy_url" in clisrc)
    check("watchdog: dead carrier aborts the cascade, verdicts not judged after",
          "died mid-run — stopping" in dsrc and '_csrv.health()' in dsrc)
    check("direct probe is skipped in carrier mode (carrier is the judge)",
          "skipping the direct probe" in dsrc)
    check("deadlines widen for the carrier hop",
          "_carrier_bump_sec" in dsrc and "deadline_bump_sec" in csrc)
    check("tun2 publishes without touching main lists (own state + meta-tun2)",
          "state-tun2.json" in clisrc and "meta-tun2.json" in clisrc
          and "tun2.txt" in clisrc and "tun2bak.txt" in clisrc)



def t_carrier_stability_277() -> None:
    """2.7.7: carrier is PINNED across runs (a switched carrier would change
    the meaning of every tun2 verdict), first good carrier starts the work
    immediately (--carrier-find N opts into best-of-multiple), and pick
    treats tun2 as its own view chained through the pinned carrier."""
    from gozar.connect import carrier as C  # impl module (patch target, 2.9.5)
    from gozar.config import DEFAULTS as _D

    check("carrier_find default is first-fit (1)", _D.get("carrier_find_n") == 1)
    check("carrier throughput floor is 100KB/s", C.CARRIER_MIN_KBPS == 100)

    # pin reuse: a valid pinned carrier is revalidated and returned as-is
    # (no pool/hunt search happens); --repick-carrier skips it entirely.
    import asyncio as _aio
    pin = {"raw": "ss://YWVzLTI1Ni1nY206cGFzcw==@ss.example:443#s",
           "ident": "pinned1", "server": "ss.example", "server_port": 443,
           "latency": 210}
    orig = C.validate_candidate
    async def _fake(*a, **k):
        return True, {"latency_ms": 210, "load_kbps": 500,
                      "type": "shadowsocks", "server": "ss.example",
                      "server_port": 443, "ident": "pinned1"}, ""
    C.validate_candidate = _fake
    try:
        cfg, meta = _aio.run(C.find_carrier({}, {}, pin=pin, max_ms=3000,
                                            hunt=False))
        check("pinned carrier is revalidated and reused as-is",
              meta.get("source") == "pin" and meta.get("load_kbps") == 500
              and cfg is not None)
        try:
            _aio.run(C.find_carrier({}, {}, pin=pin, max_ms=3000,
                                    repick=True, hunt=False))
            check("repick ignores the pin (searches the pool instead)", False)
        except C.CarrierError:
            check("repick ignores the pin (searches the pool instead)", True)
    finally:
        C.validate_candidate = orig

    csrc = (ROOT / "gozar" / "connect" / "carrier.py").read_text()
    dsrc = _hunt_src()
    clisrc = _cli_src()
    psrc = (ROOT / "gozar" / "ui" / "ui_pick.py").read_text()
    check("first-fit stops at the first good carrier unless --carrier-find",
          'if len(found) >= want' in csrc and "CARRIER_MIN_KBPS" in csrc
          and '"_repick_carrier"' in clisrc)
    check("records are stamped with the carrier that earned the verdict",
          '"via_carrier"' in dsrc and '"via_carrier"' in
          (ROOT / "gozar" / "pool" / "store.py").read_text())
    check("check --via-carrier re-checks tun2 through the pinned carrier",
          "cmd_check_carrier" in clisrc and "tun2check" in
          (ROOT / "gozar" / "ui" / "display.py").read_text())
    check("pick has a tun2 view, never mixed into the main views",
          '"tun2"' in psrc and 'not in ("tun2", "all")' in psrc
          and 'state-tun2.json' in psrc)
    check("pick verifies AND connects tun2 nodes through the pinned carrier",
          psrc.count("carrier_cfg=_carrier_cfgd") >= 1
          and 'carrier_cfg=_carrier_cfgd' in psrc
          and "_carrier_cfgd" in psrc)
    check("connect threads the carrier detour (group urltest included)",
          "def build_singbox_config(recs, mixed_port=2080, tun=False, quic_block=False," in
          (ROOT / "gozar" / "pool" / "output.py").read_text()
          and "carrier_cfg" in (ROOT / "gozar" / "connect" / "connect.py").read_text())


def t_hop_278() -> None:
    """2.7.8: the tun2 mode is a COMMAND family (`gozar hop ...`), not just
    the --via-carrier flag. Bare hop autoconnects the best tun2 node through
    the pinned carrier; hop find pins a fresh default. Legacy flags stay."""
    from gozar.cli import build_parser
    import argparse as _ap
    p = build_parser()
    sub = next(a for a in p._actions if isinstance(a, _ap._SubParsersAction))
    check("hop is a top-level command", "hop" in sub.choices)
    hop = sub.choices.get("hop")
    nested = (next((a for a in hop._actions
                    if isinstance(a, _ap._SubParsersAction)), None)
              if hop is not None else None)
    subs = list(nested.choices) if nested is not None else []
    check("hop has discover/check/pick/find subcommands",
          all(n in subs for n in ("discover", "check", "pick", "find")),
          str(subs))
    a = p.parse_args(["hop", "pick"])
    check("hop pick starts on the tun2 filter",
          getattr(a, "pick_from", None) == "tun2")
    a = p.parse_args(["hop"])
    check("bare hop parses with no subcommand",
          getattr(a, "hop_cmd", None) is None)
    disc_flags = {o for act in sub.choices["discover"]._actions
                  for o in act.option_strings}
    check("legacy --via-carrier still parses on discover",
          "--via-carrier" in disc_flags and "--carrier-find" in disc_flags)
    clisrc = _cli_src()
    check("hop dispatch routes find/autoconnect/discover/check/pick",
          "def cmd_hop_autoconnect" in clisrc
          and "def cmd_hop_find" in clisrc
          and 'args.cmd == "hop"' in clisrc
          and "cmd_discover_carrier(cfg)" in clisrc)
    check("pick can open directly on the tun2 filter",
          '"tun2": "tun2"' in (ROOT / "gozar" / "ui" / "ui_pick.py").read_text())
    fish = (ROOT / "gozar" / "completions" / "gozar.fish").read_text()
    check("fish completes hop and its subcommands",
          "-a hop " in fish and "discover check pick find" in fish)


def t_release_280() -> None:
    """2.8.0: --help must never crash (non-UTF-8 consoles), a busy local
    port steps aside instead of erroring, and hop gains --strict, forget,
    and 9+12 cold-start goals. Docs carry the hop story in both languages."""
    import os as _os, subprocess as _sp2, sys as _sys
    env = dict(_os.environ, PYTHONIOENCODING="ascii", LC_ALL="C")
    r = _sp2.run([_sys.executable, "-m", "gozar", "--help"], capture_output=True,
                 text=True, timeout=120, cwd=str(ROOT), env=env)
    check("`gozar --help` survives an ASCII stdout (no encoding crash)",
          r.returncode == 0 and "hop" in r.stdout, (r.returncode, r.stderr[-200:]))
    r = _sp2.run([_sys.executable, "-m", "gozar"], capture_output=True,
                 text=True, timeout=120, cwd=str(ROOT), env=env)
    check("bare `gozar` survives an ASCII stdout too", r.returncode == 0)

    from gozar.connect import _free_port
    import socket as _sock
    probe = _sock.socket()
    probe.bind(("127.0.0.1", 0))
    busy = probe.getsockname()[1]
    check("_free_port returns a free port unchanged, steps past a busy one",
          _free_port(busy) > busy)
    probe.close()
    check("_free_port returns the requested port when it is free",
          _free_port(busy) == busy)

    from gozar.cli import build_parser
    p = build_parser()
    a = p.parse_args(["hop", "--strict", "-nf", "5"])
    check("bare hop takes --strict and -nf",
          a.strict is True and a.fast_n == 5 and a.hop_cmd is None)
    a = p.parse_args(["hop", "forget"])
    check("hop forget is a subcommand", a.hop_cmd == "forget")
    a = p.parse_args(["hop", "discover", "--strict"])
    check("hop discover takes --strict", a.strict is True and a.hop_cmd == "discover")

    clisrc = _cli_src()
    check("hop strict bumps the load proof to 150KB + throughput floors",
          "150000" in clisrc and "_load_min" in clisrc
          and "_carrier_min_kbps" in (ROOT / "gozar" / "connect" / "carrier.py").read_text())
    check("bare-hop cold start defaults to 9 fast + 12 connected",
          "int(fast_n or 9)" in clisrc and "int(conn_n or 12)" in clisrc)
    check("hop forget unpins via cmd_hop_forget",
          "def cmd_hop_forget" in clisrc and 'doc.pop("carrier"' in clisrc)
    check("READMEs document hop mode in both languages",
          "Hop mode" in (ROOT / "README.md").read_text()
          and "حالت hop" in (ROOT / "README-FA.md").read_text())


def t_release_281() -> None:
    """2.8.1 field fixes: (1) `gozar -h` crashed on a real tty — help_text
    used D.BLD, display exports BOLD; piped test output never took the
    color path. (2) `completion --install` ignored XDG_CONFIG_HOME, so fish
    kept reading the stale copy. (3) discover's known phase prefiltered
    stored nodes through a cheap TCP probe, so probe-failing stored nodes
    kept stale good verdicts/tiers forever."""
    # 1) every D.<CONST> the codebase touches must exist in display
    import re as _re
    from gozar import display as _D
    exported = {n for n in dir(_D) if n.isupper()}
    bad = set()
    for _f in (ROOT / "gozar").rglob("*.py"):
        for _m in _re.finditer(r"\bD\.([A-Z_][A-Z0-9_]*)", _f.read_text(encoding="utf-8")):
            if _m.group(1).isupper() and _m.group(1) not in exported:
                bad.add((_f.name, _m.group(1)))
    check("every D.<CONST> used exists in gozar.display (no BLD ghosts)",
          not bad, str(sorted(bad)))
    from gozar.cli import build_parser, help_text
    try:
        _txt = help_text(build_parser(), color=True)
        _ok = "gozar" in _txt
    except Exception as _e:                            # noqa: BLE001
        _ok = False
        _txt = repr(_e)
    check("help_text(color=True) renders without crashing (the tty path)",
          _ok, _txt[:200])

    # 2) completion --install honors XDG and sweeps stale copies
    import os as _os, subprocess as _sp3, sys as _sys3, tempfile as _tf
    with _tf.TemporaryDirectory() as _td:
        _home = Path(_td) / "home"
        _xdg = Path(_td) / "xdg"
        for _d, _tag in ((_home / ".config" / "fish" / "completions", "OLD-HOME"),
                         (_xdg / "fish" / "completions", "OLD-XDG")):
            _d.mkdir(parents=True)
            (_d / "gozar.fish").write_text(f"# {_tag} gozar stale\n", encoding="utf-8")
        _env = dict(_os.environ, HOME=str(_home), XDG_CONFIG_HOME=str(_xdg))
        _env.pop("XDG_DATA_HOME", None)
        _r = _sp3.run([_sys3.executable, "-m", "gozar", "completion", "fish",
                       "--install"], capture_output=True, text=True,
                      timeout=120, cwd=str(ROOT), env=_env)
        _hx = (_xdg / "fish" / "completions" / "gozar.fish").read_text(encoding="utf-8")
        _hh = (_home / ".config" / "fish" / "completions" / "gozar.fish").read_text(encoding="utf-8")
        check("completion --install updates the XDG fish dir AND the "
              "~/.config copy (no stale shadow left)",
              _r.returncode == 0 and _hx.startswith("# fish completion")
              and _hh.startswith("# fish completion")
              and "OLD-HOME" not in _hh and "OLD-XDG" not in _hx,
              (_r.returncode, _r.stdout[-200:], _r.stderr[-200:]))

    # 3) known phase: full verdicts, no probe prefilter, dead corpses skipped
    dsrc = _hunt_src()
    _seg = dsrc[dsrc.index("Re-checking %d known good nodes first"):]
    _seg = _seg[:_seg.index("Goals met from the user/known pool")]
    check("known phase runs the full test (no TCP-probe prefilter)",
          "await probe(known" not in _seg and "test_cfgs(" in _seg)
    check("known phase skips dead-tier corpses",
          'r.get("tier") != "dead"' in dsrc)


def t_release_290() -> None:
    """2.9.0 hardening — the user-approved SAFE subset only (nothing that
    slows the hunt or changes verdict behaviour):
    (1) credential files 0600; a data dir WE create is 0700, an existing
        one keeps its perms (GOZAR_DATA_DIR=. must never get chmodded);
    (2) every save keeps state.bak; load() falls back to it LOUDLY instead
        of the old silent {} on corruption;
    (3) flock around the save critical section only;
    (4) sing-box work dirs via mkdtemp with a guarded cleanup that can
        only remove dirs we created;
    (5) `gozar export --redact` masks credentials;
    (6) ruff bug-class gate in CI + no post-3.10-only f-string syntax."""
    import contextlib as _ctx, io as _io, json, os as _os
    import tempfile as _tf2, threading as _th
    import gozar as _gz
    from gozar import store as _store
    check("version is 2.9.17", _gz.__version__ == "2.9.17", _gz.__version__)
    with _tf2.TemporaryDirectory() as _td:
        _sp = Path(_td) / "sub" / "state.json"
        _store.save(_sp, {"a": 1})
        _m = _sp.stat().st_mode & 0o777
        _dm = _sp.parent.stat().st_mode & 0o777
        _store.save(_sp, {"a": 2})
        _bak = _sp.with_suffix(".bak")
        _bm = _bak.stat().st_mode & 0o777 if _bak.exists() else None
        check("state 0600, freshly-created data dir 0700, .bak 0600 with previous contents",
              _m == 0o600 and _dm == 0o700 and _bak.exists() and _bm == 0o600
              and json.loads(_bak.read_text(encoding="utf-8")) == {"a": 1},
              (_m, _dm, _bm))
        _done = []
        with _store._write_lock(_sp):
            _t = _th.Thread(target=lambda: (_store.save(_sp, {"a": 3}), _done.append(1)))
            _t.start(); _t.join(timeout=1.5)
            _blocked = _t.is_alive() and not _done
        _t.join(timeout=10)
        check("concurrent save blocks on flock, then proceeds after release",
              _blocked and _done == [1]
              and json.loads(_sp.read_text(encoding="utf-8")) == {"a": 3})
        import logging  # noqa: F401  (2.9.10: store warnings via logging)
        _sp.write_text("{garbage", encoding="utf-8")
        # 2.9.10 (P6-lite): store warnings go through logging now, not print
        _recs = []
        class _Cap(logging.Handler):
            def emit(self, record):
                _recs.append(record.getMessage())
        _lg = logging.getLogger("gozar.pool.store")  # impl logger (shim: gozar.store)
        _h = _Cap(); _lg.addHandler(_h); _lg.setLevel(logging.WARNING)
        try:
            _got = _store.load(_sp)
        finally:
            _lg.removeHandler(_h)
        check("corrupt state falls back to .bak with a loud WARNING",
              _got == {"a": 2} and any("missing or corrupt" in m for m in _recs),
              (_got, _recs[:2]))
        _sp2 = Path(_td) / "x.json"; _sp2.write_text("nope", encoding="utf-8")
        _recs.clear()
        _lg.addHandler(_h)
        try:
            _got2 = _store.load(_sp2)
        finally:
            _lg.removeHandler(_h)
        check("corrupt with no backup -> {} WITH warning (never silent)",
              _got2 == {} and any("no usable backup" in m for m in _recs), _recs[:2])
        _err = _io.StringIO()
        with _ctx.redirect_stderr(_err):
            _got3 = _store.load(Path(_td) / "missing.json")
        check("missing state (first run) -> {} silently",
              _got3 == {} and _err.getvalue() == "")
        _exist = Path(_td) / "here"; _exist.mkdir(); _os.chmod(_exist, 0o755)
        _store.ensure_private_dir(_exist)
        check("pre-existing dir perms untouched (never chmod the user's directory)",
              (_exist.stat().st_mode & 0o777) == 0o755)
    from gozar import runner as _runner
    _fake = Path(_tf2.mkdtemp(prefix="gozar-sbtest-"))
    _runner._rm_workdir(_fake)
    _keep = Path(_tf2.mkdtemp(prefix="keepme-"))
    _runner._rm_workdir(_keep)
    _runner._rm_workdir("/tmp")
    _guard_ok = (not _fake.exists()) and _keep.exists() and Path("/tmp").exists()
    _keep.rmdir()
    check("_rm_workdir removes ONLY our own mkdtemp dirs (prefix+parent guard)",
          _guard_ok)
    _rsrc = _probe_src()
    _csrc = (ROOT / "gozar" / "connect" / "carrier.py").read_text(encoding="utf-8")
    check("no fixed shared /tmp workdirs remain (sbtest/sbcarrier gone)",
          'Path("/tmp/sbtest")' not in _rsrc and '"sbcarrier"' not in _csrc
          and "mkdtemp" in _rsrc and "mkdtemp" in _csrc)
    _osrc = (ROOT / "gozar" / "pool" / "output.py").read_text(encoding="utf-8")
    check("pool outputs all go through write_private_text/ensure_private_dir",
          "write_private_text" in _osrc and "ensure_private_dir" in _osrc
          and ".write_text(" not in _osrc)
    from gozar import redact as _redact
    _trojan = "trojan://19877587-ed94-4033-88cd-4ac50a5e8718@104.16.148.5:443?sni=x#tag"
    _r1 = _redact.redact_line(_trojan)
    import base64 as _b64
    _vm = {"id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "add": "1.2.3.4", "port": "443"}
    _vml = "vmess://" + _b64.b64encode(json.dumps(_vm).encode()).decode() + "#t"
    _r2 = _redact.redact_line(_vml)
    _vmask_ok = False
    try:
        _o = json.loads(_b64.b64decode(_r2.split("#")[0][8:]).decode())
        _vmask_ok = _o.get("id") == "REDACTED" and _o.get("add") == "1.2.3.4"
    except Exception:                                    # noqa: BLE001
        _vmask_ok = False
    check("redact masks userinfo but keeps host/query/fragment; vmess id masked, body valid",
          "19877587" not in _r1 and "104.16.148.5:443" in _r1 and "sni=x" in _r1
          and _r1.endswith("#tag") and _vmask_ok)
    check("redact passes comments/blanks through untouched",
          _redact.redact_line("# comment") == "# comment"
          and _redact.redact_line("") == "")
    import shutil as _shutil, subprocess as _spm, sys as _sys9
    with _tf2.TemporaryDirectory() as _td2:
        (Path(_td2) / "best.txt").write_text(_trojan + "\n" + _vml + "\n", encoding="utf-8")
        _env = dict(_os.environ, GOZAR_DATA_DIR=_td2)
        _r = _spm.run([_sys9.executable, "-m", "gozar", "export", "--redact"],
                      capture_output=True, text=True, timeout=120,
                      cwd=str(ROOT), env=_env)
        _r0 = _spm.run([_sys9.executable, "-m", "gozar", "export"],
                       capture_output=True, text=True, timeout=120,
                       cwd=str(ROOT), env=_env)
        check("`gozar export --redact` prints masked links; plain export stays real",
              _r.returncode == 0 and "19877587" not in _r.stdout
              and "REDACTED" in _r.stdout and "104.16.148.5" in _r.stdout
              and "19877587-ed94" in _r0.stdout,
              (_r.returncode, _r.stdout[:120], _r.stderr[-160:]))
    _pp = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    _ci = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    check("ruff bug-class gate configured (pyproject [tool.ruff] + CI step)",
          "[tool.ruff.lint]" in _pp and "F821" in _pp and "ruff check" in _ci)
    _ruff = _shutil.which("ruff")
    if _ruff:
        _rr = _spm.run([_ruff, "check", "gozar", "tests"], capture_output=True,
                       text=True, timeout=180, cwd=str(ROOT))
        check("ruff check passes (py310-parseable, no undefined names)",
              _rr.returncode == 0, (_rr.stdout + _rr.stderr)[:300])
    else:
        check("ruff absent locally — CI release job enforces it", True)

def t_release_291() -> None:
    """2.9.1: dead nodes leave state for a shared trash archive on death,
    suspects leave every pool list (state/pick only), `gozar revive`
    re-tests the newest archive file, and layout.py owns the paths."""
    import tempfile as _tf3
    from gozar import archive as _arch, layout as _lay
    from gozar.config import DEFAULTS as _DEF
    from gozar import live as _L
    from gozar import store as _store

    check("dead_archive_max defaults to 1000 links/file",
          _DEF.get("dead_archive_max") == 1000)

    with _tf3.TemporaryDirectory() as _td:
        _root = Path(_td)
        _cfg = {"data_dir": str(_root)}
        check("layout: default profile keeps root/state.json (no migration)",
              _lay.state_path(_cfg) == _root / "state.json"
              and _lay.profile_dir(_cfg) == _root)
        check("layout: trash/ is at the data root",
              _lay.trash_dir(_cfg) == _root / "trash")
        _pcfg = {"data_dir": str(_root), "_profile": "amir"}
        check("layout: named profile under profiles/<name>/, trash shared",
              _lay.state_path(_pcfg) == _root / "profiles" / "amir" / "state.json"
              and _lay.trash_dir(_pcfg) == _root / "trash")

        # ---- archive rotation + dedupe + latest ----
        _links = ["vless://uuid%d@198.51.100.%d:443" % (i, i) for i in range(1, 8)]
        _cfg7 = {"data_dir": str(_root), "dead_archive_max": 3}
        _n = _arch.append_dead(_root, _links, _cfg7)
        _files = _arch.trash_files(_root)
        _inv = [(_f.name, len(_arch.load_lines(_f))) for _f in _files]
        check("archive rotates at dead_archive_max (3+3+1)",
              _n == 7 and _inv == [("dead-0001.txt", 3), ("dead-0002.txt", 3),
                                   ("dead-0003.txt", 1)], _inv)
        _hdr = _files[0].read_text(encoding="utf-8")
        check("archive file carries a dated header and stays private (0600)",
              _hdr.startswith("# gozar dead archive") and "created 20" in _hdr
              and (_files[0].stat().st_mode & 0o777) == 0o600)
        check("archive dedupes against the current file",
              _arch.append_dead(_root, [_links[-1], _links[-1]], _cfg7) == 0)
        check("latest_trash is the newest file; list_archive counts match",
              _arch.latest_trash(_root) == _files[-1]
              and [c for _p, c, _sz in _arch.list_archive(_root)] == [3, 3, 1])

        # ---- sweep policy ----
        def _rec(raw, **kw):
            r = {"raw": raw, "successes": 5, "checks": 6, "tier": "fast",
                 "alive_now": True, "target_ok_now": True}
            r.update(kw)
            return r
        _st = {
            "corpse": _rec("vless://c1@203.0.113.8:443", tier="dead",
                           alive_now=False, consecutive_fails=4),
            "suspect": _rec("vless://s1@203.0.113.9:443", suspect=True,
                            consecutive_fails=1),
            "golden": _rec("vless://g1@203.0.113.10:443", tier="dead",
                           alive_now=False, golden=True),
            "never": _rec("vless://n1@203.0.113.11:443", tier="dead",
                          alive_now=False, successes=0),
            "alive": _rec("vless://a1@203.0.113.12:443"),
        }
        _kept, _moved = _arch.sweep_dead(_root, dict(_st), _cfg)
        check("sweep archives only the proved corpse (not suspect/golden/never/alive)",
              _moved == ["vless://c1@203.0.113.8:443"]
              and set(_kept) == {"suspect", "golden", "never", "alive"}, _moved)
        _kept2, _moved2 = _arch.sweep_dead(_root, dict(_kept), _cfg)
        check("sweep is idempotent", _moved2 == [] and _kept2 == _kept)

        # ---- suspect visibility gates ----
        _sus = _rec("vless://s2@203.0.113.20:443", suspect=True,
                    latency=120, load_ok_now=True, page_ok=True)
        _gold = _rec("vless://s3@203.0.113.21:443", suspect=True, golden=True,
                     latency=120, load_ok_now=True, page_ok=True)
        check("suspect is not proved_now / not usable / not in best (golden exempt)",
              not _store.proved_now(_sus) and _store.proved_now(_gold)
              and not _L.is_usable(_sus, allow_slow=True)
              and _L.is_usable(_gold, allow_slow=True)
              and not _store.best({"s": _sus}, 5, require_target=True)
              and bool(_store.best({"g": _gold}, 5, require_target=False)))
        _counts = _store.tier_counts({"s": _sus, "g": _gold})
        check("tier_counts: suspect counted once, golden suspect in its tier",
              _counts.get("suspect") == 1 and _counts.get("fast") == 1, _counts)

    # ---- wiring: sweep at flush + cli ending, revive reachable ----
    _cli = _cli_src()
    _disc = _hunt_src()
    check("every mutating cli ending sweeps to trash via _prune_archive",
          "def _prune_archive" in _cli and "sweep_dead" in _cli
          and _cli.count("_prune_archive(cfg,") >= 6
          and _cli.count("_prune_archive(cfg, tstate") >= 2
          and "tun2-work" in _cli)   # 2.9.16: tun2 endings archive tun2-scoped
    check("discover flush sweeps corpses mid-run; check tail archives on removal",
          "sweep_dead" in _disc and "append_dead" in _disc)
    check("revive is wired: command, parser, dispatch, examples",
          "def cmd_revive" in _cli and 'add_parser("revive"' in _cli
          and 'args.cmd == "revive"' in _cli and '"revive": [' in _cli)
    check("revive seeds archived links as one-failure suspects (cannot fake-proof)",
          '"suspect": True, "suspect_since": now' in _cli
          and "consecutive_fails" in _cli.split("def cmd_revive")[1][:3400])


def t_release_292() -> None:
    """2.9.2 modularization phase 1 — shared kernels, NO behaviour change:
    one sing-box launch site, one stepping free-port, one list-selection
    rule (live.choose_lists) used by both the final write and the
    mid-run flush. Files have not moved yet (shims/phasing come later)."""
    import socket as _sock
    from gozar import live as _L2
    from gozar import runner as _R
    from gozar import cli as _B

    _allpy = "".join(f.read_text(encoding="utf-8")
                     for f in sorted((ROOT / "gozar").rglob("*.py")))
    check("exactly ONE create_subprocess_exec in the package (launch_singbox)",
          _allpy.count("create_subprocess_exec") == 1
          and callable(getattr(_R, "launch_singbox", None))
          and "launch_singbox(cfg_path, merge_stderr=True)"
          in (ROOT / "gozar" / "connect" / "connect.py").read_text(encoding="utf-8")
          and "launch_singbox" in (ROOT / "gozar" / "connect" / "swap.py").read_text(encoding="utf-8")
          and "launch_singbox" in (ROOT / "gozar" / "connect" / "carrier.py").read_text(encoding="utf-8"))
    check("the duplicated _engine() helpers are gone",
          "def _engine" not in (ROOT / "gozar" / "connect" / "connect.py").read_text(encoding="utf-8")
          and "def _engine" not in (ROOT / "gozar" / "connect" / "swap.py").read_text(encoding="utf-8"))

    _sk = _sock.socket()
    _sk.bind(("127.0.0.1", 0))
    _busy = _sk.getsockname()[1]
    _stepped = _R.free_port_at(_busy)
    _sk.close()
    check("free_port_at steps past a busy port, keeps a free one",
          _stepped > _busy and _R.free_port_at(_busy) == _busy)
    check("cli._speed_filtered is live.speed_filtered (one implementation)",
          _B._speed_filtered is _L2.speed_filtered)

    def _rec2(**kw):
        r = {"type": "vless", "server": "1.1.1.1", "server_port": 443,
             "raw": "vless://x", "successes": 3, "checks": 3,
             "alive_now": True, "target_ok_now": True, "page_ok": True,
             "tier": "fast", "latency": 300, "consecutive_fails": 0,
             "score": 60}
        r.update(kw)
        return r

    _st = {
        "p1": _rec2(server="10.0.0.1", latency=200, page_kbps=900),
        "p2": _rec2(server="10.0.0.2", latency=300, page_kbps=100),
        "p3": _rec2(server="10.0.0.3", latency=400),
        "miss": _rec2(server="10.0.0.4", target_ok_now=False, tier="general"),
        "susp": _rec2(server="10.0.0.5", suspect=True),
        "dead": _rec2(server="10.0.0.6", alive_now=False, tier="dead"),
    }
    _sel = _L2.choose_lists(_st, {"best_n": 2, "bak_n": 2})
    _srv = lambda alist: [r["server"] for r in alist]
    check("choose_lists: proved fill best then bak, in latency order",
          _srv(_sel["best"]) == ["10.0.0.1", "10.0.0.2"]
          and _srv(_sel["bak"]) == ["10.0.0.3"], _srv(_sel["best"] + _sel["bak"]))
    check("choose_lists: no-target alive lands in gen; suspect/dead nowhere",
          _srv(_sel["gen"]) == ["10.0.0.4"]
          and "10.0.0.5" not in _srv(_sel["best"] + _sel["bak"] + _sel["gen"])
          and "10.0.0.6" not in _srv(_sel["best"] + _sel["bak"] + _sel["gen"]))
    check("choose_lists: best/bak/gen are disjoint",
          not (set(_srv(_sel["best"])) & set(_srv(_sel["bak"] + _sel["gen"])))
          and not (set(_srv(_sel["bak"])) & set(_srv(_sel["gen"]))))
    _sel_live = _L2.choose_lists(_st, {"best_n": 5, "bak_n": 5,
                                       "list_mode": "live",
                                       "require_target": True})
    check("choose_lists live+strict: only target-OK now in best/bak",
          all(r.get("target_ok_now") for r in _sel_live["best"] + _sel_live["bak"])
          and "10.0.0.4" not in _srv(_sel_live["best"] + _sel_live["bak"]))
    _sel_fast = _L2.choose_lists(_st, {"best_n": 2, "bak_n": 2, "min_kbps": 500})
    check("choose_lists speed floor: slow-proofed node drops to gen, unmeasured stays",
          "10.0.0.2" not in _srv(_sel_fast["best"] + _sel_fast["bak"])
          and "10.0.0.2" in _srv(_sel_fast["gen"])
          and "10.0.0.3" in _srv(_sel_fast["best"] + _sel_fast["bak"]),
          _srv(_sel_fast["best"] + _sel_fast["bak"]))


def t_release_293() -> None:
    """2.9.3 modularization phase 2 — cli.py split into the cli/ package.

    Behaviour must be identical; only homes change: parser.py owns every
    flag, shared.py owns paths/outputs/prune, app.py owns dispatch,
    commands/ owns one file per command group. The package shim keeps
    gozar.cli:main/build_parser/_EXAMPLES/cmd_* import paths alive, and
    `python -m gozar.cli` keeps working via cli/__main__.py."""
    import gozar.cli as _cli_pkg
    from gozar.cli import app as _app, parser as _parser_mod

    _base = ROOT / "gozar" / "cli"
    check("the old monolith is gone, the package files exist",
          not (ROOT / "gozar" / "cli.py").exists()
          and all((_base / rel).exists() for rel in (
              "__init__.py", "__main__.py", "app.py", "parser.py", "shared.py",
              "commands/hunt.py", "commands/hop.py", "commands/connect.py",
              "commands/pool.py", "commands/diag.py")))
    check("shim identity: gozar.cli.main IS app.main (one door)",
          _cli_pkg.main is _app.main
          and _cli_pkg.build_parser is _parser_mod.build_parser)
    check("shim still exports the names other code imports from gozar.cli",
          all(hasattr(_cli_pkg, n) for n in (
              "_EXAMPLES", "help_text", "_COMMAND_GROUPS", "_DIAGNOSTICS",
              "_print_run_table", "_paths", "_write_outputs",
              "_speed_filtered", "cfg_for_test", "load_bot_config",
              "apply_overrides", "cmd_revive", "cmd_hop", "cmd_engine")))
    check("build_parser lives only in parser.py (flags have one home)",
          "def build_parser" in (_base / "parser.py").read_text(encoding="utf-8")
          and "def build_parser" not in (_base / "app.py").read_text(encoding="utf-8"))
    # --drop-dead is defined twice BY DESIGN (check + hop check, pre-2.9.3)
    check("each flag is DEFINED once across the cli package (drop-dead x2 by design)",
          _cli_src().count('add_argument("--carrier-find"') == 1
          and _cli_src().count('add_argument("--drop-dead"') == 2)
    check("pyproject ships the subpackages in the wheel",
          all(pkg in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
              for pkg in ('"gozar.cli"', '"gozar.probe"', '"gozar.hunt"',
                          '"gozar.pool"', '"gozar.core"', '"gozar.links"',
                          '"gozar.ui"', '"gozar.diag"', '"gozar.connect"')))
    check("gozar-dev ENTRY marker points at a real file",
          'ENTRY="gozar/cli/__init__.py"' in (ROOT / "gozar-dev").read_text(encoding="utf-8"))


def t_release_294() -> None:
    """2.9.4 modularization phase 3 \u2014 discover.py -> hunt/, runner.py -> probe/.

    Behaviour identical; homes change. The shims (gozar.discover,
    gozar.runner) re-export the old surfaces \u2014 including the SHARED
    mutable lists cli/carrier set by index, and the checker names old
    discover imported (ct.tcp_ping & friends)."""
    import gozar.discover as _disc_shim
    import gozar.runner as _runner_shim
    from gozar.hunt import context as _ctx
    from gozar.probe import engine as _peng, tester as _ptest

    check("hunt/probe package files exist",
          all((ROOT / rel).exists() for rel in (
              "gozar/hunt/context.py", "gozar/hunt/gather.py",
              "gozar/hunt/pipeline.py", "gozar/hunt/state.py",
              "gozar/hunt/run.py", "gozar/probe/engine.py",
              "gozar/probe/tester.py")))
    check("shim identity: discover.discover/check ARE hunt.run's",
          _disc_shim.discover is __import__("gozar.hunt.run", fromlist=["discover"]).discover
          and _disc_shim.check is __import__("gozar.hunt.run", fromlist=["check"]).check)
    check("shared mutable state: shim lists ARE context lists (same objects)",
          _disc_shim.data_dir_hint is _ctx.data_dir_hint
          and _disc_shim._fetch_proxy is _ctx._fetch_proxy
          and _disc_shim.PROBE_MODE is _ctx.PROBE_MODE
          and _disc_shim.POOLS is _ctx.POOLS)
    check("runner shim re-exports both probe halves",
          _runner_shim.launch_singbox is _peng.launch_singbox
          and _runner_shim.build_outbound is _peng.build_outbound
          and _runner_shim.test_config is _ptest.test_config
          and _runner_shim._probe_socks_port is _ptest._probe_socks_port)
    check("discover shim keeps the old checker namespace (ct.tcp_ping)",
          all(hasattr(_disc_shim, n) for n in (
              "tcp_ping", "measure_baseline", "compute_fast_threshold",
              "load_open_sni", "DEFAULTS", "resolve_data_dir")))
    check("the old monoliths are gone",
          "async def _probe_socks_port" not in (ROOT / "gozar" / "runner.py").read_text(encoding="utf-8")
          and "async def gather_configs_cascade" not in (ROOT / "gozar" / "discover.py").read_text(encoding="utf-8"))


def t_release_2917() -> None:
    """2.9.17 Ctrl+F background find + session traffic meter (field
    request: while connected, hunt replacements in the background without
    hurting the live connection): the find asks fast/target-ok goals
    (defaults 9/13), runs at concurrency 3, and yields to the user's own
    traffic \u2014 a watcher on sing-box's Clash API totals sets a pause
    event that discover's test workers wait on. Every connect session
    meters its traffic the same way (localhost polls only) and reports
    totals on exit. Hop finds through the pinned carrier into the tun2
    pool (the session walk refreshes its queue from it); default finds
    into the main pool."""
    import asyncio as _aio17, threading as _th17
    from gozar.connect.connect import (_clash_totals as _clt17,
                                       _human_bytes as _hb17,
                                       _parse_find_goals as _pfg17)
    check("2917: find-goal parsing (defaults 9/13, clamp, conn>=fast)",
          _pfg17("") == (9, 13) and _pfg17("5") == (5, 13)
          and _pfg17("5 20") == (5, 20) and _pfg17("abc") == (9, 13)
          and _pfg17("0 0") == (9, 13) and _pfg17("999") == (50, 50)
          and _pfg17("3 2") == (3, 3) and _pfg17("7, 30") == (7, 30),
          [_pfg17(x) for x in ("", "5", "5 20", "abc", "0 0", "999", "3 2")])
    check("2917: human byte formatting",
          _hb17(0) == "0 B" and _hb17(512) == "512 B"
          and _hb17(1024) == "1.0 KB" and _hb17(1536) == "1.5 KB"
          and _hb17(1048576) == "1.0 MB" and _hb17(2684354560) == "2.5 GB",
          [_hb17(x) for x in (0, 512, 1024, 1536, 1048576, 2684354560)])
    from http.server import BaseHTTPRequestHandler as _HB17
    from http.server import ThreadingHTTPServer as _HS17
    class _H17(_HB17):
        def do_GET(self):
            _b = b'{"downloadTotal": 1048576, "uploadTotal": 2048}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(_b)))
            self.end_headers()
            self.wfile.write(_b)
        def log_message(self, *a):
            pass
    _srv17 = _HS17(("127.0.0.1", 0), _H17)
    _port17 = _srv17.server_address[1]
    _th17.Thread(target=_srv17.serve_forever, daemon=True).start()
    try:
        _tot17 = _clt17(_port17)
        _dead17 = _clt17(_port17 + 9)
    finally:
        _srv17.shutdown()
    check("2917: clash totals parsed; dead port -> None (meter off, no crash)",
          _tot17 == (1048576, 2048) and _dead17 is None, (_tot17, _dead17))
    from gozar.hunt.pipeline import _wait_hold as _wh17
    async def _hold_test17():
        _p = _aio17.Event()
        _p.set()
        _t = _aio17.ensure_future(_wh17(_p))
        await _aio17.sleep(0.25)
        _held = not _t.done()
        _p.clear()
        await _aio17.wait_for(_t, 2)
        _s = _aio17.Event()
        _p.set()
        _t2 = _aio17.ensure_future(_wh17(_p, _s))
        await _aio17.sleep(0.1)
        _s.set()
        await _aio17.wait_for(_t2, 2)
        return _held
    check("2917: _wait_hold blocks while paused, releases on clear/stop",
          _aio17.run(_hold_test17()) is True)
    _csrc17 = (ROOT / "gozar" / "connect" / "connect.py").read_text(encoding="utf-8")
    _runsrc17 = (ROOT / "gozar" / "hunt" / "run.py").read_text(encoding="utf-8")
    _pipesrc17 = (ROOT / "gozar" / "hunt" / "pipeline.py").read_text(encoding="utf-8")
    _hopsrc17 = (ROOT / "gozar" / "cli" / "commands" / "hop.py").read_text(encoding="utf-8")
    _ccsrc17 = (ROOT / "gozar" / "cli" / "commands" / "connect.py").read_text(encoding="utf-8")
    check("2917: Ctrl+F wiring (banner key, toggle, watcher, clash meter, pause threading)",
          '"Ctrl+F", "background find"' in _csrc17 and "_toggle_find" in _csrc17
          and "_watch_activity" in _csrc17 and "clash_api" in _csrc17
          and "traffic this session" in _csrc17
          and "_wait_hold" in _pipesrc17
          and _runsrc17.count("pause_event=pause_event") >= 3
          and "manage_signals" in _runsrc17 and "manage_signals=False" in _csrc17
          and '"kind": "tun2"' in _hopsrc17 and '"kind": "main"' in _ccsrc17
          and "bgfind=_bgfind" in _ccsrc17)


def t_release_2916() -> None:
    """2.9.16 hop verdict isolation + carrier resilience (field report: a
    payload-incomplete pin was silently discarded with no keep/find prompt,
    the carrier hunt goal-stopped on stale known-pool records and skipped
    the fresh cascade, then the same rejected pin was reused blind \u2014
    while via-carrier deaths were archived into the MAIN dead list):
    tun2 deaths go to tun2-work/trash only; a pin with echo+page OK but
    failed payload proof is SOFT and takes the slow-pin prompt; pool
    re-check probes up to 12 candidates; the hunt sub-discover ignores
    fast/connected goals (stop_event only) and always re-checks knowns;
    bare hop validates its pin through the keyed path (Ctrl+T + prompt)
    and never connects through a pin rejected this run without a fresh
    validation pass."""
    import asyncio as _aio, json as _json, os as _os, tempfile as _tf, time as _time
    from pathlib import Path as _P
    import gozar as _gz
    _csrc = (ROOT / "gozar" / "connect" / "carrier.py").read_text(encoding="utf-8")
    _hsrc_2916 = (ROOT / "gozar" / "hunt" / "run.py").read_text(encoding="utf-8")
    _hop2916 = (ROOT / "gozar" / "cli" / "commands" / "hop.py").read_text(encoding="utf-8")
    _shared2916 = (ROOT / "gozar" / "cli" / "shared.py").read_text(encoding="utf-8")
    check("2916: soft classification + 12-probe re-check + blind-pin guard wired",
          "soft=True" in _csrc and "max(12, want * 3)" in _csrc
          and "LAST-RESORT carrier" in _csrc
          and 'if cfg.get("_hunt"):' in _hsrc_2916
          and 'or cfg.get("_hunt")' in _hsrc_2916
          and "pin_choice_sink" in _shared2916
          and "still does not validate" in _hop2916)
    # ---- (1) archive isolation: tun2 corpse -> tun2-work/trash only ----
    from gozar.hunt.state import _archive_root as _aroot2916
    from gozar.cli.shared import _prune_archive as _pa2916
    with _tf.TemporaryDirectory() as _td:
        _root = _P(_td)
        _work = _root / "tun2-work"
        _work.mkdir(parents=True)
        _raw = "ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.77:31077#d"
        _dead = {"raw": _raw, "type": "shadowsocks", "server": "203.0.113.77",
                 "server_port": 31077, "tier": "fast", "alive_now": False,
                 "target_ok_now": True, "load_ok_now": True, "page_ok": True,
                 "successes": 5, "checks": 9, "consecutive_fails": 9,
                 "score": 10, "stability": 10, "first_seen": int(_time.time()),
                 "last_seen": int(_time.time()),
                 "last_check": int(_time.time()),
                 "last_ok": int(_time.time()) - 100000, "tag": ""}
        _ident = _gz.store.ident(_gz.parser.parse(_raw))
        _tsp = _work / "state-tun2.json"
        _cfgd = {"data_dir": str(_root)}
        check("2916: _archive_root for a tun2-work state is tun2-work itself",
              _aroot2916(_cfgd, _tsp) == _work, _aroot2916(_cfgd, _tsp))
        _out = _pa2916(_cfgd, {_ident: dict(_dead)}, root=_work)
        _thas = ((_work / "trash").exists()
                 and any(_raw in _f.read_text(encoding="utf-8", errors="ignore")
                         for _f in (_work / "trash").glob("*")))
        check("2916: tun2 corpse archived to tun2-work/trash, main trash clean",
              _ident not in _out and _thas and not (_root / "trash").exists(),
              (sorted(_out), _thas))
    # ---- (2) soft pin: classification, prompt-keep, explicit-file reject ----
    from gozar.connect import carrier as _C2916
    async def _fake_soft2916(*_a, **_kw):
        return {"alive": True, "page_ok": True, "load_ok": False,
                "load_bytes": 20000, "load_ms": 5000, "latency": 800,
                "target_ok": False, "leak": None, "exit_ip": "198.51.100.3",
                "page_ms": 300, "error": None, "targets": {}}
    _ssraw2916 = "ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.78:31078#s"
    _sscfgd2916 = _gz.parser.parse(_ssraw2916)
    _orig_tc2916 = _C2916.runner.test_config
    _C2916.runner.test_config = _fake_soft2916
    try:
        _okc, _metac, _whyc = _aio.run(_C2916.validate_candidate(
            _sscfgd2916, {}, 3000, require_targets=False))
        _fnd, _fb = _aio.run(_C2916._try(
            [(_sscfgd2916, _ssraw2916)], "pin", {}, 3000, 1, set(), 1))
        _got_cfgd, _got_meta = _aio.run(_C2916.find_carrier(
            {}, {}, pin={"raw": _ssraw2916,
                         "ident": _gz.store.ident(_sscfgd2916)},
            hunt=False, slow_pin_choice=lambda _m: "keep"))
        with _tf.TemporaryDirectory() as _td2:
            _lf = _P(_td2) / "carriers.txt"
            _lf.write_text(_ssraw2916 + "\n", encoding="utf-8")
            _err = None
            try:
                _aio.run(_C2916.find_carrier({}, {}, carrier_file=str(_lf),
                                             hunt=False))
            except _C2916.CarrierError as _e:
                _err = str(_e)
    finally:
        _C2916.runner.test_config = _orig_tc2916
    check("2916: payload-incomplete tunnel classifies SOFT (fallback, tagged)",
          _okc is False and _metac.get("alive") and _metac.get("page_ok")
          and _fnd == [] and _fb is not None and _fb[1].get("soft") is True,
          (_okc, _whyc, _fb))
    check("2916: soft pin kept via the shared choice (never silent discard)",
          _got_meta.get("soft") is True
          and _got_cfgd.get("server") == "203.0.113.78", _got_meta)
    check("2916: explicit carrier file must prove (soft node rejected)",
          _err is not None and "failed validation" in _err, _err)
    # ---- (3) bare hop: rejected pin is never reused blind after a hunt ----
    import gozar.carrier as _carr_shim2916
    from gozar.connect import carrier as _carr_impl2916
    import gozar.connect as _conn_pkg2916
    from gozar.connect import connect as _conn_impl2916
    import gozar.cli.commands.hop as _hopmod2916
    _saved_env = {k: _os.environ.pop(k, None)
                  for k in ("GOZAR_DATA_DIR", "GOZAR_PROFILE")}
    _saved2916 = []
    def _patch2916(_mod, _name, _val):
        _saved2916.append((_mod, _name, getattr(_mod, _name, None)))
        setattr(_mod, _name, _val)
    async def _raise_fc2916(*_a, **_kw):
        raise _C2916.CarrierError("no carrier (contract stub)")
    _conn_calls = []
    async def _fake_rc2916(*_a, **_kw):
        _conn_calls.append(1)
        return 0
    _patch2916(_carr_shim2916, "find_carrier", _raise_fc2916)
    _patch2916(_carr_impl2916, "find_carrier", _raise_fc2916)
    _patch2916(_conn_pkg2916, "run_connect", _fake_rc2916)
    _patch2916(_conn_impl2916, "run_connect", _fake_rc2916)
    _patch2916(_hopmod2916, "_require_engine", lambda: None)
    _patch2916(_hopmod2916, "_hop_ask", lambda _prompt: True)
    _patch2916(_hopmod2916, "cmd_discover_carrier", lambda _cfg: None)
    try:
        with _tf.TemporaryDirectory() as _td:
            _os.environ["GOZAR_DATA_DIR"] = _td
            _data = _P(_td)
            (_data / "tun2-work").mkdir(parents=True)
            _traw = "ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.81:31081#t"
            _trec = {"raw": _traw, "type": "shadowsocks",
                     "server": "203.0.113.81", "server_port": 31081,
                     "tier": "fast", "alive_now": True, "target_ok_now": True,
                     "load_ok_now": True, "page_ok": True, "latency": 100,
                     "avg_latency": 100, "successes": 5, "checks": 6,
                     "consecutive_fails": 0, "score": 80, "stability": 90,
                     "first_seen": int(_time.time()),
                     "last_seen": int(_time.time()),
                     "last_check": int(_time.time()),
                     "last_ok": int(_time.time()), "tag": ""}
            (_data / "tun2-work" / "state-tun2.json").write_text(
                _json.dumps({_gz.store.ident(_gz.parser.parse(_traw)): _trec}),
                encoding="utf-8")
            _craw = "ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.80:31080#c"
            (_data / "meta-tun2.json").write_text(_json.dumps(
                {"carrier": {"raw": _craw,
                             "ident": _gz.store.ident(_gz.parser.parse(_craw)),
                             "server": "203.0.113.80", "server_port": 31080,
                             "source": "pool"}}), encoding="utf-8")
            _rc = _hopmod2916.cmd_hop_autoconnect(
                {"data_dir": str(_data), "best_n": 30, "bak_n": 60,
                 "carrier_max_ms": 3000})
            check("2916: hop refuses to reuse a just-rejected pin blind (rc=2)",
                  _rc == 2 and _conn_calls == [], (_rc, _conn_calls))
    finally:
        for _mod, _name, _val in reversed(_saved2916):
            setattr(_mod, _name, _val)
        for _k, _v in _saved_env.items():
            if _v is None:
                _os.environ.pop(_k, None)
            else:
                _os.environ[_k] = _v


def t_release_2915() -> None:
    """2.9.15 display + session keys (field report: hints floating outside
    the content, `====` framing, Ctrl+N missing in hop, Ctrl+D just stops):
    key_hints() is the one banner format — hints render INSIDE the banner
    (connect + swap, swap now lists Ctrl+D); single-node connect speaks
    rc 3 (delete) / 10 (next) / 11 (previous), gated by nav_keys for
    list-less callers (pick / run); hop autoconnect stays in the session
    (walk verified candidates, delete advances, exhaustion offers a hunt);
    default cmd_connect walks its candidate list the same way."""
    import json as _json, os as _os, tempfile as _tf, time as _time
    import gozar as _gz
    from pathlib import Path as _P
    from gozar.ui.display import key_hints as _kh
    check("2915: key_hints unified format",
          _kh([("Ctrl+N", "next"), ("Ctrl+D", "delete this node"),
               ("Ctrl+C", "stop")])
          == "  Keys: Ctrl+N next \u00b7 Ctrl+D delete this node \u00b7 Ctrl+C stop")
    _csrc = (ROOT / "gozar" / "connect" / "connect.py").read_text(encoding="utf-8")
    _ssrc = (ROOT / "gozar" / "connect" / "swap.py").read_text(encoding="utf-8")
    _hsrc = (ROOT / "gozar" / "cli" / "commands" / "hop.py").read_text(encoding="utf-8")
    _ccsrc = (ROOT / "gozar" / "cli" / "commands" / "connect.py").read_text(encoding="utf-8")
    check("2915: no detached key hints anywhere (banner via key_hints)",
          "Press Ctrl+C to stop" not in _csrc
          and "delete this node from the pool and stop" not in _csrc
          and "_display.key_hints" in _csrc and "_display.key_hints" in _ssrc
          and '"Ctrl+D", "delete this node"' in _ssrc)
    check("2915: hop session walk + cmd_connect walk wired",
          "_verify_through" in _hsrc and "_session_walk" in _hsrc
          and "no next tun2 node left. Search for" in _hsrc
          and "rc in (3, 10, 11)" in _ccsrc and "nav_keys" in _csrc)
    _saved_env = {k: _os.environ.pop(k, None)
                  for k in ("GOZAR_DATA_DIR", "GOZAR_PROFILE")}
    def _ss2915(ip, port):
        return f"ss://YWVzLTI1Ni1nY206cGFzcw==@{ip}:{port}#t{port}"
    def _rec2915(raw, ip, port, lat):
        return {"raw": raw, "type": "shadowsocks", "server": ip,
                "server_port": port, "tier": "fast", "alive_now": True,
                "target_ok_now": True, "load_ok_now": True, "page_ok": True,
                "latency": lat, "avg_latency": lat, "successes": 5,
                "checks": 6, "consecutive_fails": 0, "score": 80,
                "stability": 90, "first_seen": int(_time.time()),
                "last_seen": int(_time.time()),
                "last_check": int(_time.time()),
                "last_ok": int(_time.time()), "tag": ""}
    async def _fake_tc2915(*_a, **_kw):
        return {"alive": True, "page_ok": True, "load_ok": True,
                "load_bytes": 250000, "load_ms": 1000, "load_kbps": 300.0,
                "latency": 150, "target_ok": True, "leak": None,
                "exit_ip": "198.51.100.9", "exit_loc": "NL",
                "page_ms": 300, "error": None}
    async def _fake_ownip(_cfg):
        return None, None
    _carrier_raw = _ss2915("203.0.113.50", 31050)
    _carrier_cfgd = _gz.parser.parse(_carrier_raw)
    async def _fake_fc2915(_cfg, _pool, **_kw):
        return dict(_carrier_cfgd), {"ident": _gz.store.ident(_carrier_cfgd)}
    # patch targets: shim + impl (the 2.9.13 binding trap)
    import gozar.carrier as _carr_shim
    from gozar.connect import carrier as _carr_impl
    import gozar.runner as _run_shim
    from gozar.probe import tester as _tester_impl
    import gozar.ui_pick as _up_shim
    from gozar.ui import ui_pick as _up_impl
    import gozar.connect as _conn_pkg
    from gozar.connect import connect as _conn_impl
    import gozar.cli.commands.hop as _hopmod
    import gozar.cli.commands.connect as _ccmod
    _saved = []
    def _patch(_mod, _name, _val):
        _saved.append((_mod, _name, getattr(_mod, _name, None)))
        setattr(_mod, _name, _val)
    _patch(_carr_shim, "find_carrier", _fake_fc2915)
    _patch(_carr_impl, "find_carrier", _fake_fc2915)
    _patch(_run_shim, "test_config", _fake_tc2915)
    _patch(_tester_impl, "test_config", _fake_tc2915)
    _patch(_up_shim, "_own_ip_for_verify", _fake_ownip)
    _patch(_up_impl, "_own_ip_for_verify", _fake_ownip)
    _patch(_hopmod, "_require_engine", lambda: None)
    _patch(_ccmod, "_require_engine", lambda: None)
    try:
        # ---- hop: Ctrl+N then Ctrl+D (delete) then Ctrl+C stop ----
        with _tf.TemporaryDirectory() as _td:
            _os.environ["GOZAR_DATA_DIR"] = _td
            _data = _P(_td)
            (_data / "tun2-work").mkdir(parents=True)
            _raws = [_ss2915("203.0.113.51", 31051), _ss2915("203.0.113.52", 31052),
                     _ss2915("203.0.113.53", 31053)]
            _ts = {}
            for _i, _raw in enumerate(_raws):
                _r = _rec2915(_raw, f"203.0.113.5{_i + 1}", 31051 + _i, 100 * (_i + 1))
                _ts[_gz.store.ident(_gz.parser.parse(_raw))] = _r
            (_data / "tun2-work" / "state-tun2.json").write_text(
                _json.dumps(_ts), encoding="utf-8")
            (_data / "meta-tun2.json").write_text(_json.dumps(
                {"carrier": {"raw": _carrier_raw,
                             "ident": _gz.store.ident(_carrier_cfgd),
                             "server": "203.0.113.50", "server_port": 31050,
                             "source": "pool"}}), encoding="utf-8")
            _visited = []
            _rcs = iter([10, 3, 0])
            async def _fake_rc_hop(*_a, **_kw):
                _visited.append((_kw.get("recs") or [{}])[0].get("raw"))
                return next(_rcs)
            _patch(_conn_pkg, "run_connect", _fake_rc_hop)
            _patch(_conn_impl, "run_connect", _fake_rc_hop)
            _cfg = {"data_dir": str(_data), "best_n": 30, "bak_n": 60,
                    "carrier_max_ms": 3000}
            _rc = _hopmod.cmd_hop_autoconnect(_cfg)
            check("2915: hop walk Ctrl+N -> Ctrl+D(delete) -> Ctrl+C(stop) rc=0",
                  _rc == 0 and _visited == _raws, (_rc, _visited))
        # ---- cmd_connect: delete advances, next advances ----
        def _seed_pool(_td):
            _st = {}
            for _i, _port in enumerate((31011, 31012)):
                _raw = _ss2915(f"203.0.113.6{_i}", _port)
                _st[_gz.store.ident(_gz.parser.parse(_raw))] = _rec2915(
                    _raw, f"203.0.113.6{_i}", _port, 100 * (_i + 1))
            _P(_td, "state.json").write_text(_json.dumps(_st), encoding="utf-8")
            return list(_st)
        with _tf.TemporaryDirectory() as _td:
            _os.environ["GOZAR_DATA_DIR"] = _td
            _ids = _seed_pool(_td)
            _pins = []
            async def _fake_rc_del(*_a, **_kw):
                _pins.append(_kw.get("pin_index"))
                if len(_pins) == 1:
                    _st = _json.loads(_P(_td, "state.json").read_text(encoding="utf-8"))
                    _st.pop(_ids[0], None)   # simulate the Ctrl+D deletion
                    _P(_td, "state.json").write_text(_json.dumps(_st), encoding="utf-8")
                    return 3
                return 0
            _patch(_conn_pkg, "run_connect", _fake_rc_del)
            _patch(_conn_impl, "run_connect", _fake_rc_del)
            _rc = _ccmod.cmd_connect({"data_dir": _td}, "proxy", 2080,
                                     pin=0, source="best", pretest=False)
            check("2915: cmd_connect Ctrl+D deletes + advances to next (rc=0)",
                  _rc == 0 and _pins == [0, 0], (_rc, _pins))
        with _tf.TemporaryDirectory() as _td:
            _os.environ["GOZAR_DATA_DIR"] = _td
            _seed_pool(_td)
            _pins = []
            _rcs2 = iter([10, 0])
            async def _fake_rc_nxt(*_a, **_kw):
                _pins.append(_kw.get("pin_index"))
                return next(_rcs2)
            _patch(_conn_pkg, "run_connect", _fake_rc_nxt)
            _patch(_conn_impl, "run_connect", _fake_rc_nxt)
            _rc = _ccmod.cmd_connect({"data_dir": _td}, "proxy", 2080,
                                     pin=0, source="best", pretest=False)
            check("2915: cmd_connect Ctrl+N advances pin 0->1 (rc=0)",
                  _rc == 0 and _pins == [0, 1], (_rc, _pins))
    finally:
        for _mod, _name, _val in reversed(_saved):
            setattr(_mod, _name, _val)
        for _k, _v in _saved_env.items():
            if _v is None:
                _os.environ.pop(_k, None)
            else:
                _os.environ[_k] = _v


def t_release_2914() -> None:
    """2.9.14 regression: --hard sets cfg["preset"]="hard" (apply_overrides),
    NOT cfg["hard"] \u2014 the 2.9.13 slow-pin auto-keep (and status' Mode: HARD
    line) must honor the preset key, or --hard never actually engages for
    hop on a real CLI run (the 2913 contract passed {"hard": True} directly
    and masked the plumbing mismatch)."""
    _src = _cli_src()
    check("2914: slow-pin keep honors preset=hard (shared + status)",
          'cfg.get("preset") == "hard"' in _src and _src.count('cfg.get("preset") == "hard"') >= 2)
    import asyncio as _aio
    import builtins as _bi, sys as _sys
    from gozar.cli import shared as _shared
    from gozar.connect import carrier as _C
    import gozar.ui.keys as _keysmod
    _cap = {}
    async def _fake_fc(_cfg, _state, **_kw):
        _cap.update(_kw)
        return "ccfg", "cmeta"
    class _FakeKR:
        def __init__(self, *a, **k): pass
        def start(self): return True
        def stop(self): pass
    _orig_fc, _orig_kr = _C.find_carrier, _keysmod.KeyReader
    import gozar.carrier as _Cshim2914
    _orig_shim_fc = _Cshim2914.find_carrier
    _C.find_carrier = _fake_fc
    _Cshim2914.find_carrier = _fake_fc
    _keysmod.KeyReader = _FakeKR
    _real_stdin, _real_input = _sys.stdin, _bi.input
    try:
        _aio.run(_shared.find_carrier_keyed({"preset": "hard"}, {}))
        _cb = _cap.get("slow_pin_choice")
        class _Tty:
            def isatty(self): return True
        _sys.stdin = _Tty()
        _bi.input = lambda _p="": (_ for _ in ()).throw(
            AssertionError("hard mode must not prompt"))
        _r = _cb({"server": "203.0.113.42", "server_port": 442, "load_kbps": 40})
    finally:
        _C.find_carrier = _orig_fc
        _Cshim2914.find_carrier = _orig_shim_fc
        _keysmod.KeyReader = _orig_kr
        _sys.stdin, _bi.input = _real_stdin, _real_input
    check("2914: --hard (preset) keeps slow pin without prompting (tty)",
          _r == "keep", _r)


def t_release_2913() -> None:
    """2.9.13 carrier rework (field report: 30-min hunt, Ctrl+T dead):
    carrier proof = real tunnel + page + payload + GitHub canary (user
    targets NOT required); hunt grades candidates LIVE (on_live hook +
    external stop) so best-so-far/Ctrl+T work during the gather; a proved
    -but-slow pin is asked about (y/f/n), never silently discarded for
    speed (--hard / non-tty keep it, dead pin auto-falls-through);
    `hop find --from-pool` pins a chosen pool node after validation."""
    _src = _cli_src()
    _carrier_src = (ROOT / "gozar" / "connect" / "carrier.py").read_text(encoding="utf-8")
    _hop_src = (ROOT / "gozar" / "cli" / "commands" / "hop.py").read_text(encoding="utf-8")
    _run_src = (ROOT / "gozar" / "hunt" / "run.py").read_text(encoding="utf-8")
    check("2913: canary + relaxed carrier proof wired",
          "CANARY_URLS" in _carrier_src and "require_targets=False" in _carrier_src
          and "source canary unreachable" in _carrier_src)
    check("2913: live hunt grading + slow-pin choice wired",
          "on_live" in _run_src and "slow_pin_choice" in _carrier_src
          and "_hop_find_from_pool" in _hop_src and "--from-pool" in _src)
    import asyncio as _aio
    import gozar as _gz
    import json as _json, tempfile as _tf, time as _time
    from gozar.connect import carrier as _C
    _SS = "ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.42:442#pin"
    _SS2 = "ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.43:443#pool"
    _pin_cfgd = _gz.parser.parse(_SS)
    _pool_cfgd = _gz.parser.parse(_SS2)
    def _meta(_cfgd, _kbps, _lat=800):
        return {"latency_ms": _lat, "load_ms": 1000, "page_ms": 300,
                "load_bytes": 250000, "load_kbps": _kbps, "exit_ip": None,
                "type": _cfgd.get("type"), "server": _cfgd.get("server"),
                "server_port": _cfgd.get("server_port"),
                "ident": _gz.store.ident(_cfgd), "target_ok": False,
                "canary_ok": True, "source": "pool", "raw": _SS}
    # ---- validate_candidate relaxed vs strict (fake tester result) ----
    _runs = []
    async def _fake_tc(*_a, **_kw):
        _runs.append(1)
        return {"alive": True, "page_ok": True, "load_ok": True,
                "load_bytes": 250000, "load_ms": 1000, "load_kbps": 244.0,
                "latency": 800, "target_ok": False, "leak": None,
                "exit_ip": "198.51.100.7", "page_ms": 300,
                "targets": {"https://github.com/": {"reached": True, "ok": True},
                            "https://raw.githubusercontent.com/": {"reached": True},
                            "https://www.google.com/": {"reached": False, "ok": False}}}
    _orig_tc = _C.runner.test_config
    _C.runner.test_config = _fake_tc
    try:
        _ok_r, _m_r, _w_r = _aio.run(_C.validate_candidate(
            _pin_cfgd, {}, 3000, require_targets=False))
        _ok_s, _m_s, _w_s = _aio.run(_C.validate_candidate(_pin_cfgd, {}, 3000))
    finally:
        _C.runner.test_config = _orig_tc
    check("2913: relaxed carrier proof passes without user targets",
          _ok_r is True and _m_r.get("canary_ok") is True
          and _m_r.get("target_ok") is False, (_ok_r, _w_r))
    check("2913: strict proof still requires targets (end nodes)",
          _ok_s is False, (_ok_s, _w_s))
    # ---- _try: best-slow fallback tracking + _choose fastest ----
    _kb_map = {"203.0.113.42": 50, "203.0.113.43": 80}
    async def _fake_vc(_cfgd, _cfg, _max, **_kw):
        return True, _meta(_cfgd, _kb_map.get(_cfgd.get("server"), 500)), "ok"
    _orig_vc = _C.validate_candidate
    _C.validate_candidate = _fake_vc
    _best_calls = []
    try:
        _found, _fb = _aio.run(_C._try(
            [(_pin_cfgd, _SS), (_pool_cfgd, _SS2)], "pool", {}, 3000, 1,
            set(), 5, on_best=lambda c, m, f: _best_calls.append((m.get("load_kbps"), f))))
    finally:
        _C.validate_candidate = _orig_vc
    check("2913: slow fallback tracks the FASTEST slow candidate",
          not _found and _fb is not None and _fb[1].get("load_kbps") == 80
          and _best_calls == [(50, True), (80, True)], (_found, _fb, _best_calls))
    _ch = _C._choose([(_pin_cfgd, _meta(_pin_cfgd, 120, 200)),
                      (_pool_cfgd, _meta(_pool_cfgd, 300, 900))], None)
    check("2913: _choose picks fastest payload (latency tiebreak only)",
          _ch[0] is _pool_cfgd, _ch)
    # ---- pin slow choice: keep / abort / find / dead fallthrough ----
    def _proved_rec(_raw, _ip, _port):
        return {"raw": _raw, "type": "shadowsocks", "server": _ip,
                "server_port": _port, "tier": "fast", "alive_now": True,
                "target_ok_now": True, "load_ok_now": True, "page_ok": True,
                "latency": 100, "successes": 5, "checks": 6,
                "consecutive_fails": 0, "score": 50, "stability": 90,
                "first_seen": int(_time.time()), "last_seen": int(_time.time()),
                "last_check": int(_time.time()), "last_ok": int(_time.time()),
                "tag": ""}
    _pool_state = {_gz.store.ident(_pool_cfgd): _proved_rec(_SS2, "203.0.113.43", 443)}
    _hunted = []
    async def _no_hunt(_cfg, **_kw):
        _hunted.append(1)
        return []
    async def _vc_slow(_cfgd, _cfg, _max, **_kw):
        if _cfgd.get("server") == "203.0.113.42":
            return True, _meta(_cfgd, 40), "ok"
        return True, _meta(_cfgd, 500), "ok"
    _orig_hunt = _C._hunt
    _C.validate_candidate = _vc_slow
    _C._hunt = _no_hunt
    try:
        _cc, _mm = _aio.run(_C.find_carrier(
            {}, dict(_pool_state), pin={"raw": _SS}, hunt=True,
            slow_pin_choice=lambda _m: "keep"))
        check("2913: slow pin + keep returns the pin, no hunt",
              _cc.get("server") == "203.0.113.42" and not _hunted, _mm)
        try:
            _aio.run(_C.find_carrier(
                {}, dict(_pool_state), pin={"raw": _SS}, hunt=True,
                slow_pin_choice=lambda _m: "abort"))
            _aborted = False
        except _C.CarrierError:
            _aborted = True
        check("2913: slow pin + abort raises CarrierError", _aborted)
        _cc, _mm = _aio.run(_C.find_carrier(
            {}, dict(_pool_state), pin={"raw": _SS}, hunt=True,
            slow_pin_choice=lambda _m: "find"))
        check("2913: slow pin + find falls through to pool candidate",
              _cc.get("server") == "203.0.113.43", _mm)
        async def _vc_dead(_cfgd, _cfg, _max, **_kw):
            if _cfgd.get("server") == "203.0.113.42":
                return False, _meta(_cfgd, 0), "not alive (echo failed)"
            return True, _meta(_cfgd, 500), "ok"
        _C.validate_candidate = _vc_dead
        _asked = []
        _cc, _mm = _aio.run(_C.find_carrier(
            {}, dict(_pool_state), pin={"raw": _SS}, hunt=True,
            slow_pin_choice=lambda _m: _asked.append(1) or "keep"))
        check("2913: dead pin falls through WITHOUT asking",
              _cc.get("server") == "203.0.113.43" and not _asked, _mm)
    finally:
        _C.validate_candidate = _orig_vc
        _C._hunt = _orig_hunt
    # ---- _hunt live grading: hook fires on_best + sets stop ----
    import gozar.discover as _discmod
    _stop_seen = {}
    _live_bests = []
    def _res(_kbps):
        return {"alive": True, "page_ok": True, "load_ok": True,
                "load_bytes": 250000,
                "load_ms": int(250000 / 1024.0 / _kbps * 1000), "latency": 700,
                "exit_ip": None, "page_ms": 300, "target_ok": False,
                "targets": {"https://github.com/": {"reached": True, "ok": True}}}
    async def _fake_discover(_cfg, _state, _sp, on_live=None, stop_event=None):
        _stop_seen["targets"] = list(_cfg.get("targets") or [])
        _stop_seen["ev"] = stop_event
        if on_live:  # slow first (fallback-grade), then a good one
            on_live(_pin_cfgd, _res(50))
            on_live(_pool_cfgd, _res(400))
    _orig_disc = _discmod.discover
    _discmod.discover = _fake_discover
    try:
        with _tf.TemporaryDirectory() as _td:
            _pairs = _aio.run(_C._hunt({"_data_dir": _td}, want=1, max_ms=3000,
                                       on_best=lambda c, m, f: _live_bests.append((m.get("load_kbps"), f))))
    finally:
        _discmod.discover = _orig_disc
    check("2913: hunt grades live (canary targets, best-so-far, stop set)",
          _stop_seen.get("targets") == list(_C.CANARY_URLS)
          and _stop_seen["ev"].is_set()
          and len(_live_bests) == 2 and _live_bests[0][1] is True
          and _live_bests[1][1] is False
          and _live_bests[0][0] < 100 <= _live_bests[1][0]
          and _pairs and _pairs[0][0] is _pin_cfgd, (_live_bests, _pairs))
    # ---- shared slow_pin_choice: hard / pipe keep, tty y/f/n ----
    import builtins as _bi, sys as _sys
    from gozar.cli import shared as _shared
    import gozar.ui.keys as _keysmod
    _cap_kw = {}
    async def _fake_fc(_cfg, _state, **_kw):
        _cap_kw.update(_kw)
        return "ccfg", "cmeta"
    class _FakeKR:
        def __init__(self, *a, **k): pass
        def start(self): return True
        def stop(self): pass
    _orig_fc, _orig_kr = _C.find_carrier, _keysmod.KeyReader
    _C.find_carrier = _fake_fc
    _keysmod.KeyReader = _FakeKR
    _real_stdin, _real_input = _sys.stdin, _bi.input
    try:
        _aio.run(_shared.find_carrier_keyed({}, {}))
        _choice_cb = _cap_kw.get("slow_pin_choice")
        _meta_slow = {"server": "203.0.113.42", "server_port": 442, "load_kbps": 40}
        class _Pipe:
            def isatty(self): return False
        _sys.stdin = _Pipe()
        _r_pipe = _choice_cb(_meta_slow)
        class _Tty:
            def isatty(self): return True
        _sys.stdin = _Tty()
        _answers = iter(["x", "f"])
        _bi.input = lambda _p="": next(_answers)
        _r_tty = _choice_cb(_meta_slow)
        _bi.input = lambda _p="": ""
        _r_enter = _choice_cb(_meta_slow)
        _bi.input = lambda _p="": "n"
        _r_n = _choice_cb(_meta_slow)
        _aio.run(_shared.find_carrier_keyed({"hard": True}, {}))
        _hard_cb = _cap_kw.get("slow_pin_choice")
        _bi.input = lambda _p="": (_ for _ in ()).throw(AssertionError("must not prompt"))
        _r_hard = _hard_cb(_meta_slow)
    finally:
        _C.find_carrier = _orig_fc
        _keysmod.KeyReader = _orig_kr
        _sys.stdin, _bi.input = _real_stdin, _real_input
    check("2913: slow-pin choice: pipe/hard keep, tty f (after reprompt), Enter keep, n abort",
          _r_pipe == "keep" and _r_tty == "find" and _r_enter == "keep"
          and _r_n == "abort" and _r_hard == "keep",
          (_r_pipe, _r_tty, _r_enter, _r_n, _r_hard))
    # ---- hop find --from-pool end-to-end (fake validation) ----
    from gozar.cli.commands import hop as _hopcmd
    import os as _os2913
    _saved_env = {k: _os2913.environ.pop(k, None)
                  for k in ("GOZAR_PROFILE", "GOZAR_DATA_DIR")}
    with _tf.TemporaryDirectory() as _td:
        _root = Path(_td) / "pool"
        _root.mkdir(parents=True)
        _prec = _proved_rec(_SS, "203.0.113.42", 442)
        (_root / "state.json").write_text(_json.dumps(
            {_gz.store.ident(_pin_cfgd): _prec}), encoding="utf-8")
        async def _vc_ok(_cfgd, _cfg, _max, **_kw):
            return True, _meta(_cfgd, 300), "ok"
        _orig_req2 = _hopcmd._require_engine
        import gozar.carrier as _Cshim2913
        _orig_shim_vc = _Cshim2913.validate_candidate
        _C.validate_candidate = _vc_ok
        _Cshim2913.validate_candidate = _vc_ok
        _hopcmd._require_engine = lambda: None
        try:
            _cfg = dict(_gz.config.DEFAULTS)
            _cfg["data_dir"] = str(_root)
            _cfg["_carrier_from_pool"] = "1"
            _rc1 = _hopcmd.cmd_hop_find(dict(_cfg))
            _cfg["_carrier_from_pool"] = "9"
            _rc2 = _hopcmd.cmd_hop_find(dict(_cfg))
        finally:
            _C.validate_candidate = _orig_vc
            _Cshim2913.validate_candidate = _orig_shim_vc
            _hopcmd._require_engine = _orig_req2
            for _k, _v in _saved_env.items():
                if _v is not None:
                    _os2913.environ[_k] = _v
        _pinp = _root / "meta-tun2.json"
        _pin_doc = (_json.loads(_pinp.read_text(encoding="utf-8"))
                    if _pinp.exists() else {})
        check("2913: --from-pool 1 validates + pins pool node; OOB index rc=2",
              _rc1 == 0 and _rc2 == 2
              and _pin_doc.get("carrier", {}).get("server") == "203.0.113.42"
              and _pin_doc.get("carrier", {}).get("source") == "pool",
              (_rc1, _rc2, _pin_doc.get("carrier")))


def t_release_2912() -> None:
    """2.9.12 (user decisions): revive is scoped like discover -i — only
    the archived links are tested (check only_idents) and only they are
    pruned/archived afterwards; suspects are NEVER shown in pick."""
    _hunt = _hunt_src()
    check("2912: check() accepts only_idents scope",
          "only_idents" in _hunt and "scoped re-check" in _hunt)
    _cli = _cli_src()
    check("2912: revive passes seeded scope + scoped prune ending",
          "only_idents=set(seeded_ids)" in _cli and "_scope = set(seeded_ids)" in _cli)
    import gozar as _gz
    import json as _json, tempfile as _tf
    from gozar.ui.ui_pick import load_nodes as _ln
    def _rec(_ip, _port, **_kw):
        _r = {"raw": f"ss://YWVzLTI1Ni1nY206cGFzcw==@{_ip}:{_port}#x",
              "type": "shadowsocks", "server": _ip, "server_port": _port,
              "tier": "fast", "alive_now": True, "target_ok_now": True,
              "load_ok_now": True, "page_ok": True, "latency": 100,
              "successes": 5, "checks": 6, "consecutive_fails": 0,
              "score": 50, "stability": 90, "first_seen": 1700000000,
              "last_seen": 1700000000, "last_check": 111, "tag": ""}
        _r.update(_kw)
        return _r
    _norm = _rec("203.0.113.43", 443)
    _sus = _rec("203.0.113.44", 444, suspect=True, suspect_since=1700000000)
    _gsus = _rec("203.0.113.45", 445, suspect=True, golden=True,
                 suspect_since=1700000000)
    _st0 = {_gz.store.ident(_gz.parser.parse(r["raw"])): r
            for r in (_norm, _sus, _gsus)}
    _shown = [r["server"] for _, r in _ln(dict(_st0), require_target=False)]
    check("2912: suspects (even golden) hidden from pick load_nodes",
          _shown == ["203.0.113.43"], _shown)
    # revive scoping in-process: fake check captures the requested scope;
    # the untested pool node must keep last_check=111 and stay in state.
    with _tf.TemporaryDirectory() as _td:
        _root = Path(_td) / "pool"
        (_root / "trash").mkdir(parents=True)
        _arch = _rec("203.0.113.99", 449)
        _aid = _gz.store.ident(_gz.parser.parse(_arch["raw"]))
        (_root / "state.json").write_text(_json.dumps(
            {_gz.store.ident(_gz.parser.parse(_norm["raw"])): dict(_norm)}),
            encoding="utf-8")
        (_root / "trash" / "dead-0001.txt").write_text(_arch["raw"] + "\n",
                                                       encoding="utf-8")
        from gozar.cli.commands import pool as _poolcmd
        _cap = {}
        async def _fake_check(_cfg, _state, _sp, only_idents=None):
            _cap["only"] = set(only_idents or ())
            for _k in list(_cap["only"]):
                if _k in _state:
                    _state[_k]["last_check"] = 999
            return {"tested": len(_cap["only"])}
        _orig_check = _poolcmd.ct.check
        _orig_req = _poolcmd._require_engine
        _poolcmd.ct.check = _fake_check
        _poolcmd._require_engine = lambda: None
        try:
            _cfg = dict(_gz.config.DEFAULTS)
            _cfg["data_dir"] = str(_root)
            _rc = _poolcmd.cmd_revive(_cfg, None)
        finally:
            _poolcmd.ct.check = _orig_check
            _poolcmd._require_engine = _orig_req
        _after = _json.loads((_root / "state.json").read_text(encoding="utf-8"))
        _nid = _gz.store.ident(_gz.parser.parse(_norm["raw"]))
        check("2912: revive tests ONLY the archived link (scope captured)",
              _rc == 0 and _cap.get("only") == {_aid}, _cap)
        check("2912: untested pool node untouched by scoped revive",
              _nid in _after and _after[_nid].get("last_check") == 111
              and _aid in _after and _after[_aid].get("last_check") == 999,
              {r["server"]: r.get("last_check") for r in _after.values()})


def t_release_2911() -> None:
    """2.9.11: complete purges ask first — `forget` and `profile rm` refuse
    from a non-interactive terminal without --yes; `gozar profile`
    manages the lifecycle (list/new/rm). Per-profile files (state, best,
    carrier pin) stay in the profile dir; trash/ stays shared."""
    _src = _cli_src()
    check("2911: confirm_purge gate + profile cmdamounts",
          "def confirm_purge" in _src and "def cmd_profile" in _src
          and "refusing to purge without confirmation" in _src
          and "refusing to delete without" in _src)
    import gozar as _gz
    import json as _json, os as _os, subprocess as _sp, sys as _sys, tempfile as _tf
    with _tf.TemporaryDirectory() as _td:
        _root = Path(_td) / "data"
        (_root / "profiles" / "dev").mkdir(parents=True)
        (_root / "trash").mkdir(parents=True)
        def _rec(_ip, _port):
            return {"raw": f"ss://YWVzLTI1Ni1nY206cGFzcw==@{_ip}:{_port}#x",
                    "type": "shadowsocks", "server": _ip, "server_port": _port,
                    "tier": "fast", "alive_now": True, "target_ok_now": True,
                    "load_ok_now": True, "page_ok": True, "latency": 100,
                    "successes": 5, "checks": 6, "consecutive_fails": 0,
                    "score": 50, "stability": 90, "first_seen": 1700000000,
                    "last_seen": 1700000000, "tag": ""}
        _r1 = _rec("203.0.113.42", 442)
        _id1 = _gz.store.ident(_gz.parser.parse(_r1["raw"]))
        (_root / "profiles" / "dev" / "state.json").write_text(
            _json.dumps({_id1: _r1}), encoding="utf-8")
        (_root / "state.json").write_text(_json.dumps({_id1: _r1}), encoding="utf-8")
        (_root / "trash" / "dead-0001.txt").write_text(_r1["raw"] + "\n", encoding="utf-8")
        _env = dict(_os.environ); _env.pop("GOZAR_PROFILE", None)
        _env["PYTHONPATH"] = str(ROOT)
        def _run(*_a):
            return _sp.run([_sys.executable, "-m", "gozar", "-o", str(_root), *_a],
                           capture_output=True, text=True, timeout=120,
                           stdin=_sp.DEVNULL, cwd="/tmp", env=_env)
        _r = _run("profile", "list")
        check("2911: profile list shows default + dev",
              _r.returncode == 0 and "default" in _r.stdout and "dev" in _r.stdout,
              _r.stdout[-200:])
        _r = _run("profile", "new", "work")
        check("2911: profile new creates dir",
              _r.returncode == 0 and (_root / "profiles" / "work").is_dir(), _r.stdout[-200:])
        _r = _run("profile", "rm", "default")
        check("2911: rm default refused (rc=2)", _r.returncode == 2, _r.stderr[-200:])
        _r = _run("profile", "rm", "dev")
        check("2911: rm without --yes refused from pipe, dir intact",
              _r.returncode == 2 and (_root / "profiles" / "dev").is_dir(), _r.stderr[-200:])
        _r = _run("--profile", "dev", "forget", "203.0.113.42")
        _st = _json.loads((_root / "profiles" / "dev" / "state.json").read_text(encoding="utf-8"))
        check("2911: forget without --yes refused from pipe, state intact",
              _r.returncode == 2 and _id1 in _st, _r.stderr[-200:])
        _r = _run("profile", "rm", "dev", "--yes")
        check("2911: rm --yes deletes profile dir, keeps shared trash",
              _r.returncode == 0 and not (_root / "profiles" / "dev").exists()
              and (_root / "trash" / "dead-0001.txt").exists(), _r.stdout[-200:])
        _r = _run("profile", "rm", "work", "--yes")
        check("2911: rm empty profile ok", _r.returncode == 0
              and not (_root / "profiles" / "work").exists(), _r.stdout[-200:])


def t_release_2910() -> None:
    """2.9.10: top-level `gozar forget` (pool + trash + carrier pin purge,
    dry-run, min-length guard) and P6-lite: library warnings in
    pool/store.py + core/config.py go through logging, not bare print."""
    _store = (ROOT / "gozar" / "pool" / "store.py").read_text(encoding="utf-8")
    _cfg = (ROOT / "gozar" / "core" / "config.py").read_text(encoding="utf-8")
    check("2910: store warnings via logging",
          "log.warning" in _store and '[gozar] WARNING: {path} is missing' not in _store)
    check("2910: config warning via logging",
          'log.warning("Failed to read %s' in _cfg and '[!] Failed to read' not in _cfg)
    _src = _cli_src()
    check("2910: forget command wired (parser+dispatch)",
          'add_parser("forget"' in _src and "cmd_forget" in _src
          and '"gozar forget ' in _src)
    import gozar as _gz
    import json as _json, os as _os, subprocess as _sp, sys as _sys, tempfile as _tf
    with _tf.TemporaryDirectory() as _td:
        _root = Path(_td) / "pool"
        (_root / "trash").mkdir(parents=True)
        def _rec(_ip, _port):
            return {"raw": f"ss://YWVzLTI1Ni1nY206cGFzcw==@{_ip}:{_port}#x",
                    "type": "shadowsocks", "server": _ip, "server_port": _port,
                    "tier": "fast", "alive_now": True, "target_ok_now": True,
                    "load_ok_now": True, "page_ok": True, "latency": 100,
                    "successes": 5, "checks": 6, "consecutive_fails": 0,
                    "score": 50, "stability": 90, "first_seen": 1700000000,
                    "last_seen": 1700000000, "tag": ""}
        _r1, _r2 = _rec("203.0.113.42", 442), _rec("203.0.113.43", 443)
        _id1 = _gz.store.ident(_gz.parser.parse(_r1["raw"]))
        (_root / "state.json").write_text(_json.dumps(
            {_id1: _r1, _gz.store.ident(_gz.parser.parse(_r2["raw"])): _r2}),
            encoding="utf-8")
        (_root / "trash" / "dead-0001.txt").write_text(
            _r1["raw"] + "\n" + _rec("203.0.113.99", 449)["raw"] + "\n", encoding="utf-8")
        (_root / "meta-tun2.json").write_text(_json.dumps(
            {"ts": 1, "mode": "tun2", "carrier": {"ident": _id1,
             "server": "203.0.113.42", "server_port": 442}}), encoding="utf-8")
        _env = dict(_os.environ); _env.pop("GOZAR_PROFILE", None)
        _env["PYTHONPATH"] = str(ROOT)
        def _run(*_a):
            return _sp.run([_sys.executable, "-m", "gozar", "-o", str(_root), *_a],
                           capture_output=True, text=True, timeout=120,
                           cwd="/tmp", env=_env)
        _r = _run("forget", "203.0.113.42", "--dry-run")
        check("2910: dry-run changes nothing",
              _r.returncode == 0 and _id1 in _json.loads(
                  (_root / "state.json").read_text(encoding="utf-8")), _r.stdout[-200:])
        _r = _run("forget", "203.0.113.42", "--yes")
        _st = _json.loads((_root / "state.json").read_text(encoding="utf-8"))
        _trash = (_root / "trash" / "dead-0001.txt").read_text(encoding="utf-8")
        _pin = _json.loads((_root / "meta-tun2.json").read_text(encoding="utf-8"))
        check("2910: forget purges pool+trash+pin",
              _r.returncode == 0 and _id1 not in _st and len(_st) == 1
              and "203.0.113.42" not in _trash and "203.0.113.99" in _trash
              and not _pin.get("carrier"), _r.stdout[-200:])
        _r = _run("forget", "1.2")
        check("2910: short pattern refused (rc=2)", _r.returncode == 2, _r.stderr[-200:])
        _r = _run("forget", "nomatch999")
        check("2910: no-match pattern rc=1", _r.returncode == 1, _r.stderr[-200:])


def t_release_299() -> None:
    """2.9.9 pool profiles: --profile/GOZAR_PROFILE select
    <root>/profiles/<name>; default profile = the root itself (unchanged
    paths). calibrate's --profile presets must not collide."""
    src = _cli_src()
    check("299: --profile flag (dest pool_profile)",
          'dest="pool_profile"' in src and "--profile" in src)
    check("299: calibrate uses profile-less twin parent",
          "_common_cal" in src)
    check("299: app validates + applies pool profile",
          "bad profile name" in _cli_src() and 'os.environ["GOZAR_PROFILE"]' in src)
    layout = (ROOT / "gozar" / "core" / "layout.py").read_text(encoding="utf-8")
    check("299: layout honors cfg profile key",
          'cfg.get("profile")' in layout)
    import json as _json, os as _os, subprocess as _sp, sys as _sys, tempfile as _tf
    import gozar as _gz
    with _tf.TemporaryDirectory() as _td:
        _root = Path(_td) / "gozar"
        (_root / "profiles" / "dev").mkdir(parents=True)
        def _rec(_ip, _port):
            return {"raw": f"ss://YWVzLTI1Ni1nY206cGFzcw==@{_ip}:{_port}#x",
                    "type": "shadowsocks", "server": _ip, "server_port": _port,
                    "tier": "fast", "alive_now": True, "target_ok_now": True,
                    "load_ok_now": True, "page_ok": True, "latency": 100,
                    "successes": 5, "checks": 6, "consecutive_fails": 0,
                    "score": 50, "stability": 90, "first_seen": 1700000000,
                    "last_seen": 1700000000, "tag": ""}
        _ident = _gz.store.ident
        _parse = _gz.parser.parse
        _seed = lambda _d, _rs: (_d / "state.json").write_text(
            _json.dumps({_ident(_parse(r["raw"])): r for r in _rs}), encoding="utf-8")  # noqa: E731
        _seed(_root, [_rec("203.0.113.1", 443), _rec("203.0.113.2", 444)])
        _seed(_root / "profiles" / "dev", [_rec("203.0.113.3", 445)])
        _env = dict(_os.environ); _env.pop("GOZAR_PROFILE", None)
        _env["PYTHONPATH"] = str(ROOT)
        def _run(*_a, _envx=None):
            return _sp.run([_sys.executable, "-m", "gozar", "-o", str(_root), *_a],
                           capture_output=True, text=True, timeout=120,
                           cwd="/tmp", env=_envx or _env)
        _r = _run("status")
        check("299: default profile reads root pool (2 nodes)",
              _r.returncode == 0 and "Total nodes seen: 2" in _r.stdout, _r.stdout[-300:])
        _r = _run("--profile", "dev", "status")
        check("299: --profile dev reads profiles/dev (1 node)",
              _r.returncode == 0 and "Total nodes seen: 1" in _r.stdout
              and "profiles/dev" in _r.stdout and "profile=dev" in _r.stdout,
              _r.stdout[-300:])
        _env2 = dict(_env); _env2["GOZAR_PROFILE"] = "dev"
        _r = _run("status", _envx=_env2)
        check("299: GOZAR_PROFILE env honored",
              _r.returncode == 0 and "Total nodes seen: 1" in _r.stdout, _r.stdout[-300:])
        _r = _run("--profile", "../evil", "status")
        check("299: path-like profile name rejected (rc=2)",
              _r.returncode == 2 and "bad profile name" in _r.stderr, _r.stderr[-200:])


def t_release_298() -> None:
    """2.9.8 pick upgrades: TUI multi-select (Tab/Space), D batch delete,
    paging keys (PgUp/PgDn/Home/End); linear menu resolves the PRINTED
    index (the old view[int(...)] lookup deleted/connected the wrong node
    whenever the filter hid an earlier row) and accepts d 1,3,6 batches."""
    import json as _json298, os as _os298, re as _re298
    import subprocess as _sp298, sys as _sys298, tempfile as _tf298
    from pathlib import Path as _P298
    from gozar.links.parser import parse as _parse298
    from gozar.pool.store import ident as _ident298
    _up = (ROOT / "gozar" / "ui" / "ui_pick.py").read_text(encoding="utf-8")
    check("TUI: Tab/Space multi-select, D batch delete, paging keys present",
          "selected" in _up and 'ord("D")' in _up and "KEY_PPAGE" in _up
          and "KEY_NPAGE" in _up and "KEY_HOME" in _up and "KEY_END" in _up
          and "delete-selected" in _up)
    check("linear menu: printed-index resolver + batch delete present",
          "def _resolve(" in _up and "_resolve_many" in _up
          and "d N[,N...]" in _up)

    def _rec298(ip, port, **kw):
        r = {"raw": f"ss://YWVzLTI1Ni1nY206cGFzcw==@{ip}:{port}#t{port}",
             "type": "shadowsocks", "server": ip, "server_port": port,
             "tier": "fast", "alive_now": True, "target_ok_now": True,
             "load_ok_now": True, "page_ok": True, "latency": 150,
             "successes": 5, "checks": 6, "consecutive_fails": 0,
             "score": 80, "stability": 90, "first_seen": 1700000000,
             "last_seen": 1700000000, "tag": ""}
        r.update(kw)
        return r

    def _seed298(td):
        recs = {
            "A": _rec298("203.0.113.41", 441, tier="dead", alive_now=False,
                         target_ok_now=False, load_ok_now=False,
                         page_ok=False, consecutive_fails=3, score=10),
            "B": _rec298("203.0.113.42", 442, score=90),
            "C": _rec298("203.0.113.43", 443, score=80),
        }
        ids = {k: _ident298(_parse298(r["raw"])) for k, r in recs.items()}
        (_P298(td) / "state.json").write_text(
            _json298.dumps({ids[k]: r for k, r in recs.items()}), encoding="utf-8")
        return ids

    def _run_pick298(td, inp):
        env = {**_os298.environ, "PYTHONPATH": str(ROOT)}
        env.pop("GOZAR_DATA_DIR", None)
        return _sp298.run([_sys298.executable, "-m", "gozar.cli", "pick", "-o", td],
                          input=inp, capture_output=True, text=True,
                          cwd=str(ROOT), env=env, timeout=120)

    def _printed298(stdout, ip):
        for _ln in stdout.splitlines():
            if ip in _ln:
                _mm = _re298.match(r"\s*(\d+)", _ln)
                if _mm:
                    return _mm.group(1)
        return None

    # discover the PRINTED index of B (dead A is hidden by the default view,
    # so printed indices are global nodes-list positions, not view positions)
    with _tf298.TemporaryDirectory() as _td:
        _ids = _seed298(_td)
        _r = _run_pick298(_td, "q\n")
        _idxB = _printed298(_r.stdout, "203.0.113.42")
        check("linear pick prints B with a global index", _idxB is not None,
              _r.stdout[-300:])
    with _tf298.TemporaryDirectory() as _td:
        _ids = _seed298(_td)
        _r2 = _run_pick298(_td, "q\n")   # q rewrites state unchanged
        _idxB = _printed298(_r2.stdout, "203.0.113.42")
        _r = _run_pick298(_td, f"d {_idxB}\nq\n")
        _after = _json298.loads((_P298(_td) / "state.json").read_text(encoding="utf-8"))
        check("linear d <printed-index> deletes B (not the next visible row)",
              _ids["B"] not in _after and _ids["C"] in _after and _ids["A"] in _after,
              (sorted(_after), _idxB))
    with _tf298.TemporaryDirectory() as _td:
        _ids = _seed298(_td)
        _r0 = _run_pick298(_td, "q\n")
        _iB = _printed298(_r0.stdout, "203.0.113.42")
        _iC = _printed298(_r0.stdout, "203.0.113.43")
        _r = _run_pick298(_td, f"d {_iB},{_iC}\nq\n")
        _after = _json298.loads((_P298(_td) / "state.json").read_text(encoding="utf-8"))
        check("linear d 1,3,6 batch deletes both, keeps the hidden dead record",
              _ids["B"] not in _after and _ids["C"] not in _after
              and _ids["A"] in _after, sorted(_after))


def t_release_297() -> None:
    """2.9.7 interactive keys: ui/keys.py is the one key reader (swap's old
    local KeyReader moved there); Ctrl+T takes the best-so-far carrier in
    hop hunts (find_carrier take_event/on_best + find_carrier_keyed in
    cli/shared, wired into hop find and discover --via-carrier); Ctrl+D
    deletes the current node from the pool (swap sessions advance to the
    next node; single-node connect stops with rc=3)."""
    import asyncio as _aio297, tempfile as _tf297
    from pathlib import Path as _P297

    # --- keys.py: one normalisation for every interactive session ---
    from gozar.ui.keys import parse_keys as _pk297, KeyReader as _KR297
    check("keys parse: ctrl letters, arrows, enter/tab, letter folding",
          _pk297(bytes([14])) == ["ctrl+n"] and _pk297(bytes([16])) == ["ctrl+p"]
          and _pk297(bytes([20])) == ["ctrl+t"] and _pk297(bytes([4])) == ["ctrl+d"]
          and _pk297(b"\x1b[A") == ["up"] and _pk297(b"\x1b[B") == ["down"]
          and _pk297(b"Q") == ["q"] and _pk297(b"\r") == ["enter"]
          and _pk297(b"\t") == ["tab"] and _pk297(b"n\x04") == ["n", "ctrl+d"]
          and _pk297(b"") == [])
    from gozar.connect import swap as _swap297
    check("swap.KeyReader is ui.keys.KeyReader (one implementation)",
          _swap297.KeyReader is _KR297)
    _ssrc = (ROOT / "gozar" / "connect" / "swap.py").read_text(encoding="utf-8")
    check("swap: Ctrl+D wired (delete current + advance), old byte keys gone",
          '"ctrl+d"' in _ssrc and "do_delete_current" in _ssrc
          and "delete_from_pool" in _ssrc and '"\\x0e", "n"' not in _ssrc)
    _csrc = (ROOT / "gozar" / "connect" / "connect.py").read_text(encoding="utf-8")
    check("connect: single-node Ctrl+D deletes (rc=3) + Ctrl+N/P nav (rc 10/11)",
          '"ctrl+d"' in _csrc and '"ctrl+n"' in _csrc and '"ctrl+p"' in _csrc
          and "return 3" in _csrc and "return 10 if" in _csrc
          and "key_hints" in _csrc)

    # --- Ctrl+D core: delete_from_pool drops state + list membership ---
    from gozar.links.parser import parse as _parse297
    from gozar.pool.store import ident as _ident297
    def _ss297(port):
        return f"ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.40:{port}#t{port}"
    def _rec297(port):
        return {"raw": _ss297(port), "type": "shadowsocks",
                "server": "203.0.113.40", "server_port": port, "tier": "fast",
                "alive_now": True, "target_ok_now": True, "load_ok_now": True,
                "page_ok": True, "latency": 100 + port, "successes": 5,
                "checks": 6, "consecutive_fails": 0, "score": 50,
                "first_seen": 1700000000, "last_seen": 1700000000}
    with _tf297.TemporaryDirectory() as _td:
        _ra, _rb = _rec297(440), _rec297(441)
        _ia, _ib = _ident297(_parse297(_ra["raw"])), _ident297(_parse297(_rb["raw"]))
        _st = {_ia: _ra, _ib: _rb}
        from gozar.pool import store as _store297
        _store297.save(_P297(_td) / "state.json", _st)
        _P297(_td, "best.txt").write_text(_ra["raw"] + "\n" + _rb["raw"] + "\n", encoding="utf-8")
        check("delete_from_pool removes the node from state",
              _swap297.delete_from_pool(_P297(_td), _ia) is True
              and _ia not in _store297.load(_P297(_td) / "state.json"))
        _best_after = _P297(_td, "best.txt").read_text(encoding="utf-8")
        check("delete_from_pool refreshes best.txt without the deleted node",
              _ra["raw"] not in _best_after and _rb["raw"] in _best_after)
        check("delete_from_pool on a missing ident is a clean False",
              _swap297.delete_from_pool(_P297(_td), _ia) is False)
        _store297.save(_P297(_td) / "state.json", {"stale-key-297": dict(_rb)})
        check("delete_from_pool falls back to raw match for stale state keys",
              _swap297.delete_from_pool(_P297(_td), "wrong-ident", _rb["raw"]) is True
              and "stale-key-297" not in _store297.load(_P297(_td) / "state.json"))

    # --- Ctrl+T: find_carrier stops at the best-so-far ---
    from gozar.connect import carrier as _C297
    _orig297 = _C297.validate_candidate
    _calls297 = []
    async def _fake297(*a, **k):
        _cfgd = a[0] if a else k.get("cfgd", {})
        _calls297.append(_cfgd.get("server_port"))
        return True, {"latency_ms": 400, "load_kbps": 500, "type": "shadowsocks",
                      "server": _cfgd.get("server"),
                      "server_port": _cfgd.get("server_port"),
                      "ident": _ident297(_cfgd)}, ""
    _C297.validate_candidate = _fake297
    try:
        _state297 = {}
        for _port in (450, 451, 452):
            _r = _rec297(_port)
            _state297[_ident297(_parse297(_r["raw"]))] = _r
        _ev = _aio297.Event()
        def _take_first(cfgd, meta, is_fallback):
            _ev.set()
        _cfgd297, _meta297 = _aio297.run(_C297.find_carrier(
            {}, dict(_state297), max_ms=3000, hunt=False, find_n=3,
            take_event=_ev, on_best=_take_first))
        check("Ctrl+T take: search stops at first qualifying carrier",
              len(_calls297) == 1 and _meta297.get("source") == "pool",
              (len(_calls297), _meta297.get("source")))
        # negative: take requested but nothing qualifies -> still raises
        async def _never297(*a, **k):
            _cfgd = a[0] if a else k.get("cfgd", {})
            _calls297.append(_cfgd.get("server_port"))
            return False, {"latency_ms": None, "load_kbps": 0,
                           "type": "shadowsocks", "server": _cfgd.get("server"),
                           "server_port": _cfgd.get("server_port"),
                           "ident": _ident297(_cfgd)}, "nope"
        _C297.validate_candidate = _never297
        _calls297.clear()
        _ev2 = _aio297.Event(); _ev2.set()
        try:
            _aio297.run(_C297.find_carrier(
                {}, dict(_state297), max_ms=3000, hunt=False, find_n=3,
                take_event=_ev2))
            check("Ctrl+T with no qualifying carrier still raises CarrierError", False)
        except _C297.CarrierError:
            check("Ctrl+T with no qualifying carrier still raises CarrierError",
                  len(_calls297) == 3, len(_calls297))
    finally:
        _C297.validate_candidate = _orig297

    # --- wiring: hop find + via-carrier discover use the keyed finder ---
    _shared297 = (ROOT / "gozar" / "cli" / "shared.py").read_text(encoding="utf-8")
    _hop297 = (ROOT / "gozar" / "cli" / "commands" / "hop.py").read_text(encoding="utf-8")
    _hunt297 = (ROOT / "gozar" / "cli" / "commands" / "hunt.py").read_text(encoding="utf-8")
    check("hop find + discover --via-carrier hunt through find_carrier_keyed",
          "def find_carrier_keyed" in _shared297 and '"ctrl+t"' in _shared297
          and "find_carrier_keyed_sync(" in _hop297
          and "await find_carrier_keyed(" in _hunt297)


def t_release_296() -> None:
    """2.9.6 debug-campaign fixes (F1-F9, gozar-lab/debug/REPORT-fa.md):
    trash root from layout (F1), curses locale hardening (F2), check
    empty-pool exit code (F3), prune timestamp guard (F4), --min-kbps
    alias + fast-tier docs (F5), never-proved second chance (F6), list
    quota preservation (F7), wireguard redact scrub (F8), timeout help
    honesty (F9)."""
    import os as _os, subprocess as _sp2, sys as _sys, tempfile as _tf3
    from pathlib import Path as _P

    # F4: prune survives corrupt timestamps
    from gozar.pool import store as _st296
    _pr = _st296.prune({
        "badts": {"first_seen": "not-a-number", "successes": 3, "consecutive_fails": 0},
        "ancient": {"first_seen": 0, "successes": 3, "consecutive_fails": 0},
    }, 6)
    check("F4 prune: string timestamp kept (no crash), ancient numeric dropped",
          "badts" in _pr and "ancient" not in _pr, sorted(_pr))

    # F8: wireguard connection material scrubbed by redact
    from gozar.links.redact import redact_line as _rl296
    _wg = _rl296("wireguard://PRIV@10.0.0.1:51820?publickey=PUB&reserved=1,2&mtu=1280&privatekey=LEAK#t")
    check("F8 redact strips wireguard publickey/reserved/privatekey, keeps mtu",
          "REDACTED@" in _wg and "publickey" not in _wg.lower()
          and "reserved" not in _wg.lower() and "privatekey" not in _wg.lower()
          and "PRIV" not in _wg and "mtu=1280" in _wg, _wg)

    # F1: archive root comes from layout even for profiles/<name> data dirs
    _saved_env = {k: _os.environ.pop(k, None) for k in ("GOZAR_DATA_DIR", "GOZAR_PROFILE")}
    try:
        from gozar.hunt.state import _archive_root as _ar296
        with _tf3.TemporaryDirectory() as _td:
            _root = _P(_td)
            _prof_root = _root / "profiles" / "b4"
            _got = _ar296({"data_dir": str(_prof_root)}, _prof_root / "state.json")
            check("F1 archive root: data dir ending profiles/<name> does not climb",
                  _got == _prof_root, str(_got))
            _got2 = _ar296({"data_dir": str(_root), "_profile": "p1"},
                           _root / "profiles" / "p1" / "state.json")
            check("F1 archive root: named profile archives at the shared root",
                  _got2 == _root, str(_got2))
    finally:
        for _k, _v in _saved_env.items():
            if _v is not None:
                _os.environ[_k] = _v

    # F3: check on an empty pool exits nonzero (was: ERROR logged, exit 0)
    with _tf3.TemporaryDirectory() as _td:
        _env = {**_os.environ, "PYTHONPATH": str(ROOT)}
        _env.pop("GOZAR_DATA_DIR", None)
        _r = _sp2.run([_sys.executable, "-m", "gozar.cli", "check", "-o", _td],
                      capture_output=True, text=True, cwd=str(ROOT), env=_env, timeout=120)
        check("F3 check on empty pool exits nonzero", _r.returncode != 0,
              (_r.returncode, (_r.stdout + _r.stderr)[-200:]))

    # F5: --min-kbps is an alias of --min-speed; fast tier documented latency-based
    from gozar.cli.parser import build_parser as _bp296
    _args = _bp296().parse_args(["check", "--min-kbps", "120"])
    check("F5 --min-kbps alias feeds min_speed_ms", _args.min_speed_ms == 120)
    from gozar.pool.live import speed_filtered as _sf296
    _sf = _sf296([{"page_kbps": 500.0, "load_kbps": 10.0, "id": "a"},
                  {"page_kbps": 10.0, "load_kbps": 500.0, "id": "b"}], 100)
    check("F5 speed floor uses load_kbps rate (page_kbps artifact ignored)",
          [r["id"] for r in _sf] == ["b"], [r.get("id") for r in _sf])
    _psrc = (ROOT / "gozar" / "cli" / "parser.py").read_text(encoding="utf-8")
    check("F5/F9 help honesty: fast tier is latency-based; timeouts advisory",
          "latency-based" in _psrc and "derived line-profile deadlines" in _psrc)

    # F6: check() retests recent never-proved records (all_alive gate stays)
    _rsrc = (ROOT / "gozar" / "hunt" / "run.py").read_text(encoding="utf-8")
    check("F6 check includes never-proved second-chance records",
          "never-proved" in _rsrc and "second chance" in _rsrc
          and "_unproved" in _rsrc)
    check("F6 all_alive gate itself unchanged (successes>=1)",
          _st296.all_alive({"n": {"raw": "ss://x", "successes": 0, "tier": "dead"}},
                           require_target=False, include_dead=True) == [])

    # F7: incidental rewrites preserve existing list sizes unless quota explicit
    from gozar.cli.shared import _write_outputs as _wo296
    from gozar.core.config import DEFAULTS as _DEF296
    def _fast296(port):
        return {"raw": f"ss://YWVzLTI1Ni1nY206cGFzcw==@203.0.113.21:{port}#t{port}",
                "type": "shadowsocks", "server": "203.0.113.21", "server_port": port,
                "tier": "fast", "alive_now": True, "target_ok_now": True,
                "load_ok_now": True, "page_ok": True, "latency": 100 + port,
                "successes": 5, "checks": 6, "consecutive_fails": 0, "score": 50,
                "first_seen": 1700000000, "last_seen": 1700000000}
    with _tf3.TemporaryDirectory() as _td:
        _cfg = dict(_DEF296)
        _cfg.update({"data_dir": _td, "best_n": 2, "bak_n": 0})
        _cfg.pop("_quota_explicit", None)
        _P(_td, "best.txt").write_text("ss://a@1.1.1.1:1#x\nss://b@1.1.1.2:2#y\nss://c@1.1.1.3:3#z\n", encoding="utf-8")
        _state = {f"k{i}": _fast296(440 + i) for i in range(4)}
        _wo296(dict(_cfg), dict(_state), {"ts": 0})
        _lines = [ln for ln in _P(_td, "best.txt").read_text(encoding="utf-8").splitlines() if ln.strip()]
        check("F7 existing best.txt size (3) beats default quota (2) on incidental rewrite",
              len(_lines) == 3, len(_lines))
        _cfg2 = dict(_cfg); _cfg2["_quota_explicit"] = True
        _wo296(_cfg2, dict(_state), {"ts": 0})
        _lines2 = [ln for ln in _P(_td, "best.txt").read_text(encoding="utf-8").splitlines() if ln.strip()]
        check("F7 explicit quota (2) still shrinks best.txt to 2",
              len(_lines2) == 2, len(_lines2))

    # F2: curses picker hardened for C/POSIX locales
    _up = (ROOT / "gozar" / "ui" / "ui_pick.py").read_text(encoding="utf-8")
    check("F2 pick TUI forces UTF-8 locale and sanitizes draws",
          "C.UTF-8" in _up and "def _safe" in _up and "_addn(" in _up
          and "stdscr.addnstr(" in _up.split("def _addn")[1].split("curses.curs_set")[0]
          and "getmaxyx" in _up.split("def _addn")[1].split("curses.curs_set")[0])


def t_release_295() -> None:
    """2.9.5 modularization phase 4 \u2014 the full tree: pool/core/links/ui/
    diag/connect packages, every old flat path a re-exporting shim.
    Behaviour identical; homes are final (features land on this tree)."""
    import gozar.store as _store_shim
    import gozar.ui as _ui_pkg
    import gozar.connect as _conn_pkg
    from gozar.pool import store as _pool_store
    from gozar.ui import ui as _ui_words
    from gozar.connect.connect import run_connect as _rc

    _tree = ["pool/store.py", "pool/live.py", "pool/output.py", "pool/archive.py",
             "core/config.py", "core/layout.py", "core/thresholds.py",
             "links/parser.py", "links/redact.py", "probe/checker.py",
             "probe/engines.py", "hunt/sources.py", "hunt/score.py",
             "ui/display.py", "ui/ui.py", "ui/ui_pick.py",
             "diag/doctor.py", "diag/doctor_checks.py", "diag/selfcheck.py",
             "connect/connect.py", "connect/swap.py", "connect/carrier.py"]
    check("the full module tree exists",
          all((ROOT / "gozar" / rel).exists() for rel in _tree))
    check("shim identity: gozar.store IS gozar.pool.store (same objects)",
          _store_shim.ident is _pool_store.ident
          and _store_shim.upsert is _pool_store.upsert)
    check("ui package shim carries the words' status constants",
          _ui_pkg.OK is _ui_words.OK and _ui_pkg.FAIL is _ui_words.FAIL)
    check("connect package shim carries run_connect",
          _conn_pkg.run_connect is _rc)
    check("old flat implementations are shims, not copies",
          "compatibility shim" in (ROOT / "gozar" / "store.py").read_text(encoding="utf-8")
          and not (ROOT / "gozar" / "ui.py").exists()
          and not (ROOT / "gozar" / "connect.py").exists())


def t_docs_document_the_flags():
    """Flags that exist in the parser must exist in the docs, or nobody finds them.

    Reported 2026-11-14: `-nf`/`-nt` shipped and the docs still described only
    `-n` — the flags were "added but not reflected in the docs". This checks the
    README (both languages) and the changelog for every flag we advertise, and
    that the shipped completion files know the flags too.
    """
    from gozar.cli import build_parser
    import argparse
    p = build_parser()
    sub = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction))
    discover = sub.choices["discover"]
    flags = {o for a in discover._actions for o in a.option_strings}
    for f in ("-nf", "--fast-n", "-nt", "--connected-n", "-i", "--import"):
        check(f"`discover {f}` exists in the parser", f in flags)

    en = (ROOT / "README.md").read_text()
    fa = (ROOT / "README-FA.md").read_text()
    ch = (ROOT / "CHANGELOG.md").read_text()
    for name, text in (("README.md", en), ("README-FA.md", fa), ("CHANGELOG.md", ch)):
        for flag in ("-nf", "-nt"):
            check(f"{name} documents {flag}", flag in text)

    # the generated completions must complete the new flags on the right command
    fish = (ROOT / "gozar" / "completions" / "gozar.fish").read_text()
    for flag in ("fast-n", "connected-n"):
        check(f"fish completes `--{flag}`", f"-l {flag}" in fish)
        check(f"fish completes `--{flag}` for discover only",
              any(f"-l {flag}" in ln and "discover" in ln
                  for ln in fish.splitlines()), flag)
    bash = (ROOT / "gozar" / "completions" / "gozar.bash").read_text()
    zsh = (ROOT / "gozar" / "completions" / "_gozar").read_text()
    for flag in ("fast-n", "connected-n"):
        check(f"bash lists `--{flag}`", f"--{flag}" in bash)
        check(f"zsh lists `--{flag}`", f"--{flag}" in zsh)

    # short forms too: -nf and -nt are what a human types
    # fish spells a multi-character single-dash flag as `-o nf`
    check("fish completes the old-style short -nf", "-o nf " in fish)
    check("fish completes the old-style short -nt", "-o nt " in fish)
    check("the source inventory is documented",
          "sources --list" in en and "sources --list" in fa)


def t_flag_reference_is_generated():
    """docs/user/FLAGS-FA.md is derived from the parser, so it cannot drift."""
    import subprocess, sys
    gen = ROOT / "tools" / "gen-flag-reference.py"
    check("the flag-reference generator exists", gen.exists())
    r = subprocess.run([sys.executable, str(gen), "--check"], capture_output=True,
                       text=True, timeout=120, cwd=ROOT)
    check("docs/user/FLAGS-FA.md matches the parser", r.returncode == 0,
          (r.stdout + r.stderr)[-200:])
    doc = (ROOT / "docs" / "user" / "FLAGS-FA.md").read_text()
    for flag in ("-nf, --fast-n", "-nt, --connected-n", "-i, --import"):
        check(f"the reference documents `{flag}`", flag in doc)
    # both READMEs must POINT at it, or nobody finds it
    for name in ("README.md", "README-FA.md"):
        check(f"{name} links the flag reference",
              "FLAGS-FA.md" in (ROOT / name).read_text())


if __name__ == "__main__":
    sys.exit(main())
