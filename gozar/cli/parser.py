"""cli.parser — build_parser + help rendering. Changing a flag touches only this file (2.9.3)."""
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


EPILOG = """\
Examples:
  # Gather up to 50 nodes that can open example.com, fastest first
  gozar discover -t https://example.com/ -n 50

  # Re-check stored nodes
  gozar check

  # Test multiple target sites at once
  gozar discover -t https://example.com/ -t https://en.wikipedia.org/ -n 30

  # Run continuously in the background
  gozar loop --check-interval 900 -n 50

  # Connect (local proxy on port 2080, auto urltest over best nodes)
  gozar connect

  # Full system tunnel (needs root)
  sudo -E gozar connect --mode tun

  # Interactive picker over stored nodes — Enter connects, d deletes
  gozar pick
  gozar drop 26e0e391

  # One command: find 10 good nodes, verify, then pick by number
  gozar run 10 --min-speed 700
"""
_EXAMPLES = {
    "diag": [
        "gozar diag",
        "gozar diag --quick",
    ],
    "completion": [
        "gozar completion fish --install        # put it where fish reads it",
        "gozar completion bash > ~/.gozar.bash",
        "gozar completion zsh                    # print it, redirect it yourself",
    ],
    "discover": [
        "gozar discover -t https://example.com/ -n 20",
        "gozar discover -n 30 --cdn            # Cloudflare-fronted only",
        "gozar discover --reset                # archive the old pool first",
    ],
    "check": [
        "gozar check                           # re-test what is stored",
        "gozar check -t https://example.com/ --drop-dead",
    ],
    "loop": ["gozar loop --check-interval 900  # keep the pool fresh forever"],
    "connect": [
        "gozar connect                         # mixed proxy on 127.0.0.1:2080",
        "gozar connect --port 3000 --from all",
        "gozar connect --pin 3                 # one node, by list index",
    ],
    "run": [
        "gozar run 5                           # find 5, verify, pick, connect",
        "gozar run 3 --force                   # ignore the stored pool",
    ],
    "swap": [
        "gozar swap -t https://example.com/ -n 3   # 3 nodes live, one port",
        "gozar swap -n 5 --min 1500            # 5-node working set, ≤1500 ms each",
        "gozar swap --no-failover              # manual swaps only (Ctrl+N)",
    ],
    "pick": [
        "gozar pick                            # interactive table, Enter = connect",
        "gozar pick --from gen                 # start on the general pool",
    ],
    "hop": [
        "gozar hop                             # best tun2 node via pinned carrier",
        "gozar hop find                        # pin a good carrier as default",
        "gozar hop discover -n 10              # hunt through the carrier",
        "gozar hop check                       # re-check tun2 through the pin",
        "gozar hop pick                        # choose a tun2 node yourself",
        "gozar hop --strict                    # most reliable tun2 node wins",
        "gozar hop forget                      # unpin the current carrier",
    ],
    "list": [
        "gozar list",
        "gozar list --pin 2 --drop 5",
        "gozar list --recheck                  # re-test the shown rows now",
    ],
    "export": [
        "gozar export",
        "gozar export --from all",
        "gozar export --redact                 # masked credentials — safe to share",
    ],
    "revive": [
        "gozar revive                        # newest trash/dead-NNNN.txt",
        "gozar revive trash/dead-0003.txt    # a specific archive file",
    ],
    "forget": [
        "gozar forget 203.0.113.42             # erase a node everywhere (pool+trash)",
        "gozar forget ab12cd --dry-run         # preview only",
        "gozar forget 203.0.113.42 --yes       # skip the confirmation prompt",
    ],
    "profile": [
        "gozar profile list                    # default + named profiles with node counts",
        "gozar profile new dev                 # create profiles/dev",
        "gozar profile rm dev                  # delete a profile (asks first; --yes skips)",
    ],
    "drop": [
        "gozar drop 3                          # by list index (see `gozar list`)",
        "gozar drop a8dc9680                   # by short id",
    ],
    "status": ["gozar status"],
    "verify": [
        "gozar verify                          # prove the best 10 really tunnel",
        "gozar verify -n 20 --from all",
        "gozar verify --port 2080              # test an already running proxy",
    ],
    "calibrate": [
        "gozar calibrate                       # measure the line, propose ceilings",
        "gozar calibrate --write                # save the proposal",
    ],
    "sources": [
        "gozar sources -t https://example.com/",
        "gozar sources --top 10 --propose",
    ],
    "config": [
        "gozar config --show",
        "gozar config --get fast_max_ms",
        "gozar config --set fast_max_ms=1500",
        "gozar config --unset fast_max_ms      # back to the shipped default",
    ],
    "selfcheck": [
        "gozar selfcheck                       # is this install intact?",
        "gozar selfcheck --fix                 # print the repair commands",
    ],
    "doctor": [
        "gozar doctor                          # every check, then a live test",
        "gozar doctor --list-checks",
        "gozar doctor --only engine",
    ],
    "engine": [
        "gozar engine status",
        "gozar engine install                  # download sing-box (~32MB)",
        "gozar engine install --reinstall --yes",
    ],
}
_FMT = argparse.RawDescriptionHelpFormatter
def _with_examples(sub, name: str):
    """Append an Examples section to a subcommand's help, once."""
    ex = _EXAMPLES.get(name)
    if not ex:
        return sub
    block = "\n\nexamples:\n" + "\n".join("  " + e for e in ex)
    base = sub.description or (sub.epilog or "")
    if "examples:" not in base:
        sub.description = (base.rstrip() + block).strip()
    return sub
_COMMAND_GROUPS = [
    ("gather", ["discover", "sources", "calibrate"]),
    ("keep alive", ["check", "loop"]),
    ("use", ["list", "pick", "connect", "run", "swap", "verify", "drop"]),
    ("inspect & fix", ["status", "config", "diag", "doctor", "selfcheck", "engine"]),
    ("shell", ["completion"]),
]
_GROUP_BLURB = {
    "gather": "fill the pool from public sources",
    "keep alive": "re-test what you have, on a schedule",
    "use": "read, pick, connect",
    "inspect & fix": "what is going on, and where the pool lives",
    "shell": "tab-completion for your shell",
}
def _grouped_commands(parser):
    """The command list, grouped, with a real description per command."""
    ga = parser._subparsers._group_actions[0]              # noqa: SLF001
    # one short line per command: the `help=` given to add_parser, not the
    # multi-sentence description (that belongs in `gozar <cmd> -h`)
    by_name = {a.dest: (a.help or "") for a in ga._choices_actions}  # noqa: SLF001
    for name, sp in ga.choices.items():                   # noqa: SLF001
        if not by_name.get(name) and sp.description:
            by_name[name] = sp.description.strip().splitlines()[0]
    rows = []
    for group, names in _COMMAND_GROUPS:
        rows.append((group, _GROUP_BLURB[group], [
            (n, by_name.get(n, "")) for n in names if n in by_name]))
    listed = {n for _, _, items in rows for n, _ in items}
    rest = [(n, d) for n, d in by_name.items() if n not in listed]
    if rest:
        rows.append(("other", "", rest))
    return rows
def _indent_block(text: str, prefix: str) -> str:
    return "\n".join(prefix + line if line.strip() else "" for line in text.splitlines())
def _width() -> int:
    import shutil
    try:
        return max(60, min(140, shutil.get_terminal_size((96, 24)).columns))
    except Exception:                                     # noqa: BLE001
        return 96
def help_text(parser, color: bool | None = None) -> str:
    """A help screen that is worth reading: grouped, aligned, and coloured."""
    from .. import display as D
    if color is None:
        color = D.tty()
    b = (lambda t: D.c(D.BOLD, t)) if color else (lambda t: t)
    dim = (lambda t: D.c(D.GRY, t)) if color else (lambda t: t)
    acc = (lambda t: D.c(D.CYN, t)) if color else (lambda t: t)

    w = max((len(n) for _, _, items in _grouped_commands(parser) for n, _ in items),
            default=10)
    out = [
        "",
        "  " + b("gozar") + dim("  —  gather, test and keep public nodes; survive "
                                "filtering and shutdowns"),
        "",
        "  " + b("usage") + "  gozar <command> [options]   "
        + dim("·  gozar <command> -h for that command's own flags"),
        "",
    ]
    for group, blurb, items in _grouped_commands(parser):
        head = group + (dim("  — " + blurb) if blurb else "")
        out.append("  " + acc(head))
        for name, desc in items:
            # wrap long lines under the description column instead of letting
            # the terminal fold them back to column 0
            _head = f"    {name.ljust(w)}   "
            _avail = max(28, _width() - len(_head) - 1)
            for i, chunk in enumerate(textwrap.wrap(desc, _avail) or [""]):
                out.append((_head if i == 0 else " " * len(_head)) + chunk)
        out.append("")
    out += [
        "  " + acc("where things live"),
        "    pool      " + dim("~/.local/share/gozar") +
        "  " + dim("($GOZAR_DATA_DIR, or `gozar config --set data_dir=PATH`)"),
        "    config    " + dim("~/.config/gozar/config.json") + "  " + dim("(`gozar config`)"),
        "    engine    " + dim("sing-box, in the pool dir  (`gozar engine install`)"),
        "",
        "  " + acc("global options"),
        "    -h, --help        this screen            --version    name and version",
        "    -c, --config P    config file path       -v           verbose logging",
        "    -o, --data-dir D  override the pool dir  -q           warnings and results only",
        "    --hard            filtered/throttled line preset (any explicit flag still wins)",
        "",
        "  " + acc("three questions, three commands"),
        _diagnostics_block(),
        "",
        "  " + acc("first run"),
        "    gozar engine install && gozar doctor && gozar discover -t https://example.com/ -n 30",
        "",
    ]
    return "\n".join(out)
def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-c", "--config", default=argparse.SUPPRESS,
                        help="Config file path (default: config.json)")
    common.add_argument("-v", "--verbose", action="store_true", help="Verbose logging")
    common.add_argument("-q", "--quiet", action="store_true",
                        help="Warnings and results only (less log noise)")
    common.add_argument("--version", action="store_true",
                        help="Show app name and version")

    search = argparse.ArgumentParser(add_help=False)
    search.add_argument("-t", "--target", dest="targets", action="append", metavar="URL",
                        help="Target URL to test — repeatable (-t A -t B) or comma-separated "
                             "(-t 'A,B,C'); there is no limit on how many. "
                             "Leave it empty to run in liveness-only mode.")
    search.add_argument("--no-target", dest="no_target", action="store_true",
                        default=argparse.SUPPRESS,
                        help="liveness-only mode: ignore targets from config.json and keep "
                             "every node that is really ALIVE (echo + page + exit proof). "
                             "Same as -t '' .")
    search.add_argument("-n", "--count", dest="best_n", type=int, metavar="N",
                        help="How many FAST nodes you want (same as -nf). This is "
                             "the speed question: 'give me N quick ones'.")
    search.add_argument("-nf", "--fast-n", dest="fast_n", type=int, metavar="N",
                        help="Fast-node target: how many nodes must be BOTH "
                             "connected and quick. Wins over -n.")
    search.add_argument("-nt", "--connected-n", dest="conn_n", type=int, metavar="N",
                        help="Connected target: how many nodes need to be merely "
                             "connected and working, speed aside. Set it above -nf "
                             "and the extra slot into bak; useful on targets that "
                             "simply have very few working nodes.")
    search.add_argument("--bak", dest="bak_n", type=int, metavar="N",
                        help="Extra backup slots on top of -nf (only used when "
                             "-nt is not given)")
    search.add_argument("-p", "--protocols", metavar="LIST",
                        help="Protocols, comma-separated: hysteria2,vless,trojan,...")
    search.add_argument("--baseline-ms", type=int, metavar="MS",
                        help=argparse.SUPPRESS)
    search.add_argument("--fast-factor", type=float, metavar="F",
                        help=argparse.SUPPRESS)
    search.add_argument("--fast-max", dest="fast_max_ms", type=int, metavar="MS",
                        help="Max latency for 'fast' tier (default 500)")
    search.add_argument("--min-speed", "--min-kbps", dest="min_speed_ms", type=int, metavar="KBPS",
                        help="Minimum REAL throughput in KB/s (measured on the 100KB load "
                             "page); slower nodes never enter best/bak. Latency has "
                             "its own flags: --fast-max / --bak-max. Note the 'fast' "
                             "tier itself is latency-based; this adds a throughput "
                             "floor on top.")
    search.add_argument("--bak-max", dest="backup_max_ms", type=int, metavar="MS",
                        help="Latencies above this are not stored at all")
    search.add_argument("--max-per-proto", type=int, metavar="N",
                        help="Max initial samples per protocol (0 = unlimited)")
    search.add_argument("--max-per-subnet", dest="max_per_subnet", type=int,
                        metavar="N",
                        help="Max candidates from one /24 so a single host cannot "
                             "fill the pool (default 6, 0 = off)")
    search.add_argument("--reset", dest="reset", action="store_true",
                        help="start from an EMPTY pool (the old state.json is "
                             "archived, not deleted)")
    search.add_argument("--list-mode", dest="list_mode",
                        choices=["target", "live"],
                        help="target (default): best/bak = passed every target, "
                             "the rest stay alive in gen; live: list every alive "
                             "node, target-OK first")
    search.add_argument("--strict-target", dest="require_target",
                        action="store_true",
                        help="OLD strict behaviour: list ONLY nodes that passed "
                             "every target (default: alive+usable, target-OK first)")
    search.add_argument("--concurrency", dest="test_concurrency", type=int, metavar="N",
                        help="Concurrent sing-box tests (default 14)")
    search.add_argument("--probe-concurrency", dest="probe_concurrency", type=int, metavar="N",
                        help="Concurrent TCP probes (default 400)")
    search.add_argument("--probe", dest="probe_mode", choices=["auto", "on", "off"],
                        default=argparse.SUPPRESS,
                        help="TCP/QUIC pre-filter: auto (default — decides per run by "
                             "sampling whether the line looks open), on (always), off "
                             "(never). It only changes how many candidates sing-box "
                             "starts for, never which ones PASS the real test.")
    search.add_argument("--no-probe", dest="no_probe", action="store_true",
                        default=argparse.SUPPRESS,
                        help="alias for --probe off")
    search.add_argument("--timeout", type=int, metavar="SEC",
                        help="Echo timeout (advisory: on a healthy line the "
                             "derived line-profile deadlines dominate)")
    search.add_argument("--target-timeout", type=int, metavar="SEC",
                        help="Per-target timeout (advisory: see --timeout)")
    search.add_argument("--startup-delay", type=float, metavar="SEC",
                        help="sing-box startup delay per test")
    search.add_argument("--verify-ssl", action="store_true",
                        help="Enforce strict TLS verification")
    search.add_argument("--no-exit-proof", dest="no_exit_proof", action="store_true",
                        default=argparse.SUPPRESS,
                        help="disable the exit-IP tunnel proof (faster, but a 2xx "
                             "no longer proves traffic crossed the node)")
    search.add_argument("--strict-exit", dest="strict_exit", action="store_true",
                        default=argparse.SUPPRESS,
                        help="reject nodes whose exit IP cannot be read (paranoid "
                             "mode for interfered/transparent lines)")
    search.add_argument("--no-verify-ssl", action="store_true",
                        help="Disable TLS verification")
    search.add_argument("--pace", dest="pace_ms", type=int, metavar="MS",
                        default=argparse.SUPPRESS,
                        help="spread test/probe starts (random jitter 0..MS) — "
                             "anti rate-limit for lines that die after ~200 nodes")
    search.add_argument("--breaker", dest="breaker_on", action="store_true",
                        default=argparse.SUPPRESS,
                        help="accepted for compatibility: the circuit breaker is "
                             "always on (see test_breaker_streak / "
                             "probe_breaker_window in config.py)")
    search.add_argument("--latency-basis", dest="latency_basis",
                        choices=["echo", "target"], default=argparse.SUPPRESS,
                        help="latency ranking basis: echo (default) or target "
                             "(download time of the target site — closest to real UX)")
    common.add_argument("-o", "--data-dir", metavar="DIR",
                        default=argparse.SUPPRESS,
                        help="Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR)")
    common.add_argument("--profile", dest="pool_profile", metavar="NAME",
                        default=argparse.SUPPRESS,
                        help="pool profile: use <data-dir>/profiles/NAME instead of the "
                             "default pool (the data dir itself). Profiles are fully "
                             "separate pools (state/lists), sharing only the trash/ "
                             "archive. Env: GOZAR_PROFILE. (calibrate's own --profile "
                             "speed presets are unaffected.)")
    search.add_argument("--cdn", dest="cdn_only", action="store_true",
                        default=argparse.SUPPRESS,
                        help="test ONLY Cloudflare-fronted nodes (CF ranges) — "
                             "the nodes that survive 'national internet' phases")
    search.add_argument("-i", "--import", dest="import_files", action="append",
                        metavar="FILE", default=argparse.SUPPRESS,
                        help="local file with raw node links (mixed lines or "
                             "base64 sub content); parsed+deduped links are "
                             "tested FIRST, before known nodes and tiers "
                             "(repeatable)")
    search.add_argument("--open-sni", dest="open_sni", action="store_true",
                        default=argparse.SUPPRESS,
                        help="keep ONLY nodes whose SNI is in today's open "
                             "corridor set (*.ir always passes; foreign hosts "
                             "from a saved shutdown profile + built-in safe list)")
    search.add_argument("--safe-ports", dest="safe_ports", action="store_true",
                        default=argparse.SUPPRESS,
                        help="keep ONLY nodes on filter-friendly ports "
                             "(443, 8443, 80, 2083)")
    search.add_argument("--domestic", dest="domestic_only", action="store_true",
                        default=argparse.SUPPRESS,
                        help="use ONLY domestic (.ir) sources from config "
                             "[domestic_sources] — for a full internet shutdown")

    p = argparse.ArgumentParser(
        prog="gozar",
        description="gozar - gather, test, maintain and connect "
                    "public nodes; survive filtering and shutdowns",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=EPILOG,
        parents=[common])
    # --hard works anywhere on the command line (like -q), so both
    # `gozar --hard discover` and `gozar discover --hard` are accepted.
    p.add_argument("--hard", action="store_true",
                   help="hard mode preset: the line is filtered/throttled. Full TCP "
                        "pre-filter, smaller batches, longer timeouts, keeps going past "
                        "dead spells, wider 'keep' ceiling. Any explicit flag or "
                        "config value still overrides it.")
    sub = p.add_subparsers(dest="cmd", metavar="<command>", required=False)


    carrier_flags = argparse.ArgumentParser(add_help=False)
    carrier_flags.add_argument("--via-carrier", dest="via_carrier",
                    action="store_true",
                    help="hunt THROUGH one fast carrier node: pick it (explicit "
                         "--carrier-file first, then the stored pool, then a short "
                         "hunt), fetch sources and test candidates through it, and "
                         "publish tun2.txt/tun2bak.txt (proved only, no gen). "
                         "Main lists/state are untouched. Depth is 1 carrier. "
                         "(Legacy spelling of `gozar hop ...`.)")
    carrier_flags.add_argument("--carrier-file", dest="carrier_file",
                    metavar="FILE",
                    help="carrier node file (one node link, or a gozar list file); "
                         "checked FIRST and never silently substituted")
    carrier_flags.add_argument("--carrier-max-ms", dest="carrier_max_ms",
                    type=int, metavar="MS",
                    help="carrier ceiling + tun2 latency ceiling in ms "
                         "(default 3000)")
    carrier_flags.add_argument("--carrier-find", dest="carrier_find",
                    type=int, metavar="N",
                    help="validate up to N good carriers and keep the fastest "
                         "(default 1: first good carrier wins, work starts now). "
                         "Interactive TTY hunts: Ctrl+T takes the best-so-far")
    carrier_flags.add_argument("--repick-carrier", dest="repick_carrier",
                    action="store_true",
                    help="ignore the carrier pinned by the last tun2 run and "
                         "pick fresh (old verdicts stay stamped via_carrier)")

    dv = sub.add_parser("discover", parents=[common, search, carrier_flags],
                        help="Broadly gather and test until best is full",
                        description="Fetches configs from public sources, runs TCP probes, "
                                    "and tests with sing-box until enough good nodes are found.")
    sp = sub.add_parser("check", parents=[common, search, carrier_flags],
                        help="Re-check stored nodes and drop dead ones",
                        description="Re-checks currently stored best/bak nodes, "
                                    "drops dead ones, and re-tiers fast/slow.")
    sp.add_argument("--prune-failures", type=int, metavar="N",
                    help="Drop node after N consecutive failures")
    sp.add_argument("--drop-dead", dest="drop_dead", action="store_true",
                    help="immediately delete nodes failing THIS check (skip prune_failures wait)")

    sp = sub.add_parser("loop", parents=[common, search],
                        help="Run continuously: discover + periodic check",
                        description="Runs an initial discover then re-checks every "
                                    "check-interval seconds; re-discovers when best runs low.")
    sp.add_argument("--check-interval", type=int, metavar="SEC",
                    help="Seconds between checks (default 1800)")
    sp.add_argument("--discover-interval", type=int, metavar="SEC",
                    help="Min seconds between forced discovers")

    cn = sub.add_parser("connect", parents=[common],
                        help="Start sing-box with best nodes",
                        description="Brings up a local mixed proxy (SOCKS5+HTTP) or a "
                                    "full TUN tunnel using the auto urltest group. "
                                    "Single-node sessions (--pin, or one-node pools) "
                                    "support session keys: Ctrl+N next \u00b7 Ctrl+P previous "
                                    "\u00b7 Ctrl+D delete this node and advance \u00b7 "
                                    "Ctrl+C stop. Ctrl+F starts a background find for "
                                    "replacements (fast + target-ok goals; it pauses "
                                    "while your own traffic flows); every session "
                                    "meters its traffic and reports it on exit.")
    cn.add_argument("--no-pretest", action="store_true",
                    help="skip the connect pre-test (connect may then pick a dead node)")
    cn.add_argument("--mode", choices=["proxy", "tun"], default=None,
                    help="Connection mode (default from config: proxy)")
    cn.add_argument("--port", type=int, default=None, help="Local mixed proxy port")
    cn.add_argument("--from", dest="connect_from", choices=["best", "bak", "gen", "all"],
                    default="best", help="Which list to use (best/bak/gen/all, default: best)")
    cn.add_argument("--allow-no-target", dest="allow_no_target", action="store_true",
                    help="allow falling back to the gen pool (alive nodes that did "
                         "NOT pass the targets) when no proved node exists")
    cn.add_argument("--pin", type=int, default=None, metavar="IDX",
                    help="Connect with a single pinned node by index (see `gozar list`) "
                         "instead of the urltest auto group")
    sw = sub.add_parser("swap", parents=[common, search],
                        help="Keep N nodes live behind one port; swap with Ctrl+N",
                        description="Serves the tunnel through ONE sing-box with "
                                    "N nodes wired into a selector, so the local "
                                    "port never changes. Ctrl+N switches to the "
                                    "next node (alive or not), Ctrl+P back, "
                                    "Ctrl+D deletes the current node and moves to "
                                    "the next, and "
                                    "an automatic failover promotes the next node "
                                    "that really answers when the live one dies.")
    sw.add_argument("--mode", choices=["proxy", "tun"], default=None,
                    help="Connection mode (default from config: proxy)")
    sw.add_argument("--port", type=int, default=None, help="Local mixed proxy port")
    sw.add_argument("--from", dest="connect_from",
                    choices=["best", "bak", "gen", "all"], default="best",
                    help="Which list to serve from (default: best)")
    sw.add_argument("--allow-no-target", dest="allow_no_target",
                    action="store_true",
                    help="allow falling back to the gen pool when no proved "
                         "node exists")
    sw.add_argument("--standby", dest="swap_standby", type=int, default=None,
                    metavar="K",
                    help="size of the live working set (default: -n, min 1): "
                         "the active node plus K-1 standbys kept ready")
    sw.add_argument("--min", dest="swap_min_ms", type=int, default=None,
                    metavar="MS",
                    help="speed ceiling for a node to enter the working set "
                         "(default 1500 ms; slower nodes stay as last resort)")
    sw.add_argument("--probe-every", dest="swap_probe_every", type=float,
                    default=None, metavar="SEC",
                    help="seconds between liveness probes of the live node "
                         "(default 5)")
    sw.add_argument("--fail-streak", dest="swap_fail_streak", type=int,
                    default=None, metavar="N",
                    help="failed probes in a row before an automatic failover "
                         "(default 2)")
    sw.add_argument("--no-failover", dest="swap_no_failover",
                    action="store_true",
                    help="disable the automatic failover; only Ctrl+N swaps")
    sw.add_argument("--no-keys", dest="swap_no_keys", action="store_true",
                    help="do not grab the keyboard (run headless / from a script)")

    rn = sub.add_parser("run", parents=[common, search],
                        help="Find N good nodes, verify, then connect",
                        description="All-in-one: discovers if needed, verifies each node "
                                    "against targets, then connects.")
    rn.add_argument("count_run", type=int, metavar="N", nargs="?", default=10,
                    help="Number of good nodes to connect with (default 10)")
    rn.add_argument("--mode", choices=["proxy", "tun"], default=None)
    rn.add_argument("--port", type=int, default=None)
    rn.add_argument("--force", action="store_true",
                    help="Force a fresh discover even if best is full")

    pk = sub.add_parser("pick", parents=[common],
                        help="Interactively pick a node and connect",
                        description="Opens an interactive picker (curses TUI on a "
                                    "terminal, numbered menu otherwise); golden-pinned "
                                    "nodes are listed first and never auto-pruned. "
                                    "Keys: Enter=connect g=golden d=delete.")
    pk.add_argument("--mode", choices=["proxy", "tun"], default=None)
    pk.add_argument("--port", type=int, default=None)
    pk.add_argument("--from", dest="pick_from", choices=["best", "bak", "gen", "all"],
                    default="best",
                    help="which pool to show first: best (proved, the default), "
                         "gen (alive but target NOT passed), all (everything). "
                         "Inside pick: f cycles filters, G toggles the gen pool.")

    hop = sub.add_parser("hop", parents=[common, carrier_flags],
                         help="Through ONE pinned carrier node (hop mode)",
                         description="One good node becomes the carrier; sources "
                                     "are fetched and candidates tested THROUGH "
                                     "it (depth is exactly 1). Bare `gozar hop` "
                                     "connects the best tun2 node through the "
                                     "pinned carrier.")
    hop.add_argument("--mode", choices=["proxy", "tun"], default=None,
                     help="connect mode for bare `gozar hop` (default: config)")
    hop.add_argument("--port", type=int, default=None,
                     help="local proxy port for bare `gozar hop` (default: config)")
    hop.add_argument("--strict", action="store_true",
                     help="stricter hop: bigger load proof (150KB real data) and, "
                          "for bare `gozar hop`, the fastest of the top tun2 "
                          "nodes that pass — reliability over speed")
    hop.add_argument("-nf", "--fast-n", dest="fast_n", type=int, metavar="N",
                     default=argparse.SUPPRESS,
                     help="for bare `gozar hop`: hunt this many fast tun2 nodes "
                          "first (default 9)")
    hop.add_argument("-nt", "--connected-n", dest="conn_n", type=int,
                     metavar="N", default=argparse.SUPPRESS,
                     help="for bare `gozar hop`: connected tun2 goal (default 12)")
    hsub = hop.add_subparsers(dest="hop_cmd", metavar="<subcommand>")
    _hd = hsub.add_parser("discover", parents=[common, search, carrier_flags],
                    help="Hunt through the pinned carrier; publish tun2 lists",
                    description="Same engine as `discover --via-carrier`: "
                                "carrier pinned in meta-tun2.json, tun2/tun2bak "
                                "published, main lists untouched.")
    _hd.add_argument("--strict", action="store_true",
                     help="require a bigger load proof (150KB real data) per node")
    _hc = hsub.add_parser("check", parents=[common, search, carrier_flags],
                          help="Re-check the tun2 pool through the pinned carrier")
    _hc.add_argument("--drop-dead", dest="drop_dead", action="store_true",
                     help="immediately delete nodes failing THIS check "
                          "(skip prune_failures wait)")
    _hc.add_argument("--strict", action="store_true",
                     help="require a bigger load proof (150KB real data) per node")
    _hp = hsub.add_parser("pick", parents=[common, carrier_flags],
                          help="Pick a tun2 node and connect through the carrier",
                          description="Opens the picker on the tun2 filter; the "
                                      "chosen node is verified and connected "
                                      "THROUGH the pinned carrier.")
    _hp.add_argument("--mode", choices=["proxy", "tun"],
                     default=argparse.SUPPRESS)
    _hp.add_argument("--port", type=int, default=argparse.SUPPRESS)
    _hp.add_argument("--from", dest="pick_from",
                     choices=["best", "bak", "gen", "all", "tun2"],
                     default="tun2",
                     help="starting filter (default tun2 under hop)")
    _hf = hsub.add_parser("find", parents=[common, carrier_flags],
                    help="Find a good carrier node and pin it as the hop default",
                    description="Validates a fresh carrier (first good wins, "
                                "or --carrier-find N fastest-of) and pins it "
                                "in meta-tun2.json for later `gozar hop ...` runs.")
    _hf.add_argument("--strict", action="store_true",
                     help="carrier must sustain 250KB/s on its proof load")
    _hf.add_argument("--from-pool", dest="carrier_from_pool", nargs="?",
                     const="pick", default=None, metavar="[N]",
                     help="pin a carrier chosen from the CURRENT pool (proved "
                          "plain-outbound nodes, safest first) instead of "
                          "hunting: interactive pick, or --from-pool N "
                          "(1-based, as listed) for scripts. The chosen node "
                          "is validated as a carrier before pinning.")
    hsub.add_parser("forget", parents=[common],
                    help="Remove the pinned hop carrier (next hop run finds a fresh one)",
                    description="Deletes the carrier block from meta-tun2.json. "
                                "Tun2 verdicts keep their via_carrier stamps "
                                "(history); the next `gozar hop` will offer to "
                                "find and pin a new carrier.")

    dr = sub.add_parser("drop", parents=[common],
                        help="Delete a node from state by id or index",
                        description="Removes one node from the stored state. Accepts the "
                                    "short id shown by 'gozar pick'/'gozar list' or a list index.")
    dr.add_argument("node_id", metavar="ID", help="Short id (from pick/list) or index")

    # [WARP removed per user decision — nodes engine only]
    li = sub.add_parser("list", parents=[common], help="Show best and backup nodes",
                        description="Prints the best/backup pools. Actions:\n"
                                    "  --pin N...   mark row(s) golden (never auto-pruned)\n"
                                    "  --drop N...  delete row(s) from the pool\n"
                                    "  --recheck    re-test the shown pool now",
                        formatter_class=argparse.RawDescriptionHelpFormatter)
    li.add_argument("--pin", nargs="+", type=int, default=(), metavar="N",
                    help="row number(s) to pin into the golden pool ⭐")
    li.add_argument("--drop", nargs="+", type=int, default=(), metavar="N",
                    help="row number(s) to delete from the pool")
    li.add_argument("--recheck", action="store_true",
                    help="re-test all stored nodes now")
    # how many to show, without re-running discover: same two questions as -nf/-nt
    li.add_argument("-nf", "--fast-n", dest="fast_n", type=int, metavar="N",
                    help="how many FAST rows to show (default: config fast_n / best_n)")
    li.add_argument("-nt", "--connected-n", dest="conn_n", type=int, metavar="N",
                    help="how many CONNECTED rows to show in total (best+bak); "
                         "the extra ones are the slower/unproven-but-working nodes")
    ex = sub.add_parser("export", parents=[common],
                        help="Print share links from the pool (best/bak/gen)",
                        description="Prints raw share links from the pool files, "
                                    "one per line — ready to paste into a client "
                                    "or a subscription. --redact masks the "
                                    "credentials for screenshots/logs (2.9.0).")
    ex.add_argument("--from", dest="export_from",
                    choices=["best", "bak", "gen", "all"], default="best",
                    help="Which list to export (default: best)")
    ex.add_argument("--redact", action="store_true",
                    help="mask credentials (UUID/password/key) in the printed links")
    rv = sub.add_parser("revive", parents=[common, search],
                        help="Re-test the dead-node archive (trash/)",
                        description="Re-tests ONLY the raw links in a trash "
                                    "archive file (default: the newest), like "
                                    "discover -i — the rest of the pool is "
                                    "not re-checked (2.9.12) — and puts back "
                                    "whatever lives again. Confirmed-dead nodes "
                                    "are archived to trash/dead-NNNN.txt as "
                                    "they die (2.9.1) instead of lingering in "
                                    "state.json; suspects stay in state.json "
                                    "only, out of every pool list.")
    rv.add_argument("file", nargs="?", default=None,
                    help="archive file to revive (default: newest in trash/)")
    prof = sub.add_parser("profile", parents=[common],
                            help="Manage pool profiles: list / new / rm. A profile "
                                 "is a fully separate pool under "
                                 "<data-dir>/profiles/<name>/ (own state, best/bak/gen "
                                 "and hop carrier pin); only trash/ stays shared. "
                                 "Select one with --profile NAME / GOZAR_PROFILE.")
    _psub = prof.add_subparsers(dest="profile_cmd", metavar="<action>")
    _psub.add_parser("list", parents=[common],
                     help="list the default and named profiles with node counts")
    _pn = _psub.add_parser("new", parents=[common],
                           help="create a named profile directory")
    _pn.add_argument("name", metavar="NAME", help="profile name")
    _pr = _psub.add_parser("rm", parents=[common],
                           help="delete a profile directory entirely (asks first)")
    _pr.add_argument("name", metavar="NAME", help="profile name to delete")
    _pr.add_argument("--yes", "-y", action="store_true",
                     help="skip the confirmation prompt (required from scripts/pipes)")
    fg = sub.add_parser("forget", parents=[common],
                          help="Erase nodes everywhere by pattern (ident/server/raw "
                               "substring): pool + trash archive + carrier pin. "
                               "Unlike drop (by index), forget leaves no trace. "
                               "Min 4 chars per pattern; --dry-run previews.")
    fg.add_argument("patterns", nargs="+", metavar="PATTERN",
                    help="ident fragment, server or raw-link substring (repeatable)")
    fg.add_argument("--dry-run", action="store_true",
                    help="report what would be forgotten, change nothing")
    fg.add_argument("--yes", "-y", action="store_true",
                    help="skip the confirmation prompt (required from scripts/pipes)")
    sub.add_parser("status", parents=[common], help="Overall stats and active config",
                   description="Shows node counts, tier distribution, protocols and targets.")
    vf = sub.add_parser("verify", parents=[common],
                        help="Do the NODES really tunnel? (exit-IP proof)",
                        description="Question 3 of 3 (see `gozar diag`). "
                                    "Answers 'is it actually connected?' with evidence:\n"
                                    "  • reads the public exit IP through the tunnel and\n"
                                    "    compares it with your own line IP (LEAK detection)\n"
                                    "  • shows the target's real HTTP verdict (ok / cf_challenge)\n"
                                    "  • shows why bare `curl` gets 403 while a browser works\n"
                                    "With --port N it verifies an already-running local proxy\n"
                                    "(e.g. the 2080 that `gozar connect` opens).\n"
                                    "Without it, stored nodes are verified one by one.",
                        formatter_class=argparse.RawDescriptionHelpFormatter)
    vf.add_argument("--port", type=int, default=None, metavar="N",
                    help="verify a live local proxy port instead of stored nodes")
    vf.add_argument("--from", dest="verify_from", choices=["best", "bak", "gen", "all"],
                    default="best", help="which stored list to verify (default: best)")
    vf.add_argument("-n", "--count", dest="verify_count", type=int, default=10,
                    metavar="N", help="how many stored nodes to verify (default: 10)")
    vf.add_argument("-t", "--target", dest="verify_targets", action="append", default=[],
                    metavar="URL", help="target URL(s) to verify (default: config targets)")
    # calibrate owns --profile (speed presets conservative/standard/fast):
    # it gets a profile-less twin of `common` so the pool --profile added
    # to `common` (2.9.9) doesn't collide at parser-build time.
    _common_cal = argparse.ArgumentParser(add_help=False)
    _common_cal.add_argument("-c", "--config", default=argparse.SUPPRESS,
                             help="Config file path (default: config.json)")
    _common_cal.add_argument("-v", "--verbose", action="store_true", help="Verbose logging")
    _common_cal.add_argument("-q", "--quiet", action="store_true",
                             help="Warnings and results only (less log noise)")
    _common_cal.add_argument("-o", "--data-dir", metavar="DIR",
                             default=argparse.SUPPRESS,
                             help="Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR)")

    cal = sub.add_parser("calibrate", parents=[_common_cal],
                         help="Measure YOUR line and propose fast/keep ping ceilings "
                              "and best/bak/gen counts instead of hard-coded guesses",
                         description="Samples the line RTT and the latencies of the nodes "
                                     "already tested on this machine, then prints a config "
                                     "block; --write saves it to config.json.")
    cal.add_argument("--write", action="store_true",
                     help="write the recommended numbers into config.json")
    cal.add_argument("--profile", choices=["conservative", "standard", "fast"],
                     default="standard",
                     help="conservative = keep more nodes (fewer dead ends), "
                          "fast = fewer but quicker nodes (default: standard = "
                          "use the measured numbers as-is)")
    cal.add_argument("--config-out", dest="config_out", default="config.json",
                     metavar="FILE", help="file to update with --write (default config.json)")

    src = sub.add_parser("sources", parents=[common, search],
                         help="Score the sources against ONE target and rank them "
                              "by what they actually deliver",
                         description="Tests a bounded random sample from every "
                                     "source against the target you pass, then "
                                     "prints: per-tier totals, a ranked list of "
                                     "sources, and the unreachable ones. It never "
                                     "changes your pool; the result goes to "
                                     "data/source-score.json.",
                         epilog="example:\n"
                                "  bot sources -t '<your target url>' --per-source 20\n",
                         formatter_class=argparse.RawDescriptionHelpFormatter)
    src.add_argument("--list", dest="list_sources", action="store_true",
                     help="print the source inventory (tier, provenance, last "
                          "measured yield) and exit — no network, no engine")
    src.add_argument("--per-source", type=int, default=20, metavar="N",
                     help="nodes to sample per source (default 20)")
    src.add_argument("--top", type=int, default=15, metavar="N",
                     help="how many ranked sources to print (default 15)")
    src.add_argument("--propose", action="store_true",
                     help="also print the proposed tier order")

    cf = sub.add_parser("config", parents=[common],
                        help="See and change the settings that decide every run "
                             "(grouped, with the source and reason of each value)",
                        description="Without arguments it prints the effective "
                                    "config, grouped, marking each value as "
                                    "default / config.json / overridden, with a "
                                    "one-line reason. --set writes ONE key without "
                                    "hand-editing JSON (type-checked against the "
                                    "defaults), --unset drops a key so the shipped "
                                    "default wins again, --doctor lists the "
                                    "combinations that silently cost nodes.",
                        epilog="examples:\n"
                               "  bot config\n"
                               "  bot config --set best_n=20 --set targets='"
                               "https://www.gstatic.com/generate_204,"
                               "https://api.telegram.org/'\n"
                               "  bot config --unset targets      # back to the defaults\n"
                               "  bot config --get targets\n"
                               "  bot config --doctor\n",
                        formatter_class=argparse.RawDescriptionHelpFormatter)
    cf.add_argument("--show", action="store_true", help="print the table (default)")
    cf.add_argument("--get", dest="cfg_get", metavar="KEY",
                    help="print one effective value, nothing else")
    cf.add_argument("--set", dest="cfg_set", action="append", metavar="KEY=VALUE",
                    help="set one key in config.json (repeatable); lists accept "
                         "comma or space separated values")
    cf.add_argument("--unset", dest="cfg_unset", action="append", metavar="KEY",
                    help="remove a key from config.json (shipped default wins)")
    cf.add_argument("--doctor", dest="cfg_doctor", action="store_true",
                    help="only report the keys that are stale or inconsistent")
    cf.add_argument("--config-out", dest="cfg_out", default=None,
                    metavar="FILE", help="file to read/write (default: the -c "
                                         "config this run uses)")

    sc = sub.add_parser("selfcheck", parents=[common],
                        help="Is the INSTALL intact? (launcher, interpreter, files)",
                        description="Question 1 of 3 (see `gozar diag`). "
                                    "Answers the traceback `ModuleNotFoundError: "
                                    "No module named 'gozar'`: which interpreter "
                                    "your launcher uses, what that interpreter can "
                                    "import, where pip actually put the package, "
                                    "and whether two copies are fighting over PATH. "
                                    "`doctor` is the other half — it answers whether "
                                    "gozar can reach anything.")
    sc.add_argument("--fix", action="store_true",
                    help="print the exact repair commands for what was found")

    dg = sub.add_parser("diag", parents=[common],
                        help="All three diagnostics in order: install, machine, nodes",
                        description="selfcheck asks whether the INSTALL is intact, "
                                    "doctor whether the MACHINE is ready, verify "
                                    "whether the NODES really tunnel. They are three "
                                    "questions, not three versions of one — this runs "
                                    "them cheap-to-expensive and prints which is which.")
    dg.add_argument("--quick", action="store_true",
                    help="same run; says so out loud instead of pretending to be "
                         "a different mode")

    doc = sub.add_parser("doctor", parents=[common],
                         help="Is the MACHINE ready? (engine, packages, sources, sample)",
                         description="Question 2 of 3 (see `gozar diag`): is this "
                                     "machine able to run gozar — sing-box, packages, "
                                     "ulimits, a writable data dir, your own IP, the "
                                     "targets, and one end-to-end sample test.\n"
                                     "Not the same as `selfcheck` (is the install "
                                     "intact) or `verify` (do the stored nodes really "
                                     "tunnel). Every check has a name; `--only` runs "
                                     "just one.")
    doc.add_argument("--only", metavar="CHECK", default=None,
                     help="run a single check (python, packages, engine, limits, "
                          "data, root, sources, sample, own_ip, targets)")
    doc.add_argument("--list-checks", dest="list_checks", action="store_true",
                     help="print the check names and exit")

    cmp_p = sub.add_parser(
        "completion", parents=[common],
        help="Print or install shell completion (fish, bash, zsh)",
        description="Completion is generated from this parser, so it always "
                    "knows every command and flag. Print it to stdout, or let "
                    "gozar put it where your shell reads it.")
    cmp_p.add_argument("shell", nargs="?", default="fish",
                       choices=["fish", "bash", "zsh"],
                       help="which shell (default: fish)")
    cmp_p.add_argument("--install", nargs="?", const="", default=None,
                       metavar="PATH", help="write it to your shell's completion "
                                            "dir (or to PATH) instead of stdout")

    eng = sub.add_parser("engine", parents=[common],
                         help="Check or install the sing-box binary",
                         description="Where the testing engine comes from, and how to "
                                     "get it if it is missing. `install` downloads "
                                     "the official release into the gozar data dir.")
    eng.add_argument("engine_action", nargs="?", default="status",
                     choices=["status", "install"], help="status (default) or install")
    eng.add_argument("--to", dest="engine_dir", metavar="DIR",
                     help="install into DIR instead of the default data dir")
    eng.add_argument("--yes", dest="engine_yes", action="store_true",
                     help="do not ask before downloading")
    eng.add_argument("--reinstall", dest="engine_force", action="store_true",
                     help="replace an engine that is already present")

    for _name, _sp in sub.choices.items():
        # raw formatting per subcommand, otherwise argparse re-wraps the whole
        # description into one paragraph and the examples become unreadable
        _sp.formatter_class = argparse.RawDescriptionHelpFormatter
        _with_examples(_sp, _name)

    # The top-level -h is ours, not argparse's: grouped, aligned, and it says
    # where the pool and the config actually live. `gozar <cmd> -h` stays
    # argparse's own screen (with its Flags table and examples).
    _orig_h = p.format_help
    p.format_help = lambda: help_text(p)  # noqa: ARG005
    p._orig_format_help = _orig_h          # noqa: SLF001
    return p


_DIAGNOSTICS = [
    ("selfcheck", "Is the INSTALL intact?",
     "which interpreter runs gozar, whether two launchers fight over PATH, "
     "whether the files are there (no network)"),
    ("doctor", "Is the MACHINE ready?",
     "sing-box, packages, ulimits, a writable pool, your own IP, the targets, "
     "one end-to-end sample test"),
    ("verify", "Do the NODES really tunnel?",
     "per-node exit-IP and real-page proof — the only command that answers "
     "'is my traffic actually going through'"),
]


def _diagnostics_block() -> str:
    """Three questions, one line each — not two blocks of the same thing."""
    w = max(len(n) for n, _, _ in _DIAGNOSTICS)
    out = []
    for n, q, d in _DIAGNOSTICS:
        head = f"    {n.ljust(w)}   {q} "
        avail = max(32, _width() - len(head) - 2)
        chunks = textwrap.wrap(d, avail) or [""]
        out.append(head + _dim(chunks[0]))
        for c in chunks[1:]:
            out.append(" " * len(head) + _dim(c))
    return "\n".join(out)


def _dim(t: str) -> str:
    from .. import display as D
    return D.c(D.GRY, t) if D.tty() else t
