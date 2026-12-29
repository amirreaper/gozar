#!/usr/bin/env python3
"""Generate docs/user/FLAGS-FA.md from argparse — never from memory.

The flags existed in code and were described nowhere (`-nf`/`-nt` shipped that
way, reported 2026-11-14). A hand-written reference would drift within a week,
so this one is derived: it walks the real parser and prints what it finds.

    python3 tools/gen-flag-reference.py          # rewrite the file
    python3 tools/gen-flag-reference.py --check   # exit 1 if it is stale
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "user" / "FLAGS-FA.md"
VERSION = (ROOT / "gozar" / "__init__.py").read_text().split('"')[1]

ORDER = ["discover", "check", "loop", "connect", "run", "list", "pick", "hop", "drop",
         "verify", "status", "config", "calibrate", "sources", "diag",
         "selfcheck", "doctor", "engine", "completion"]


def _rows(sp):
    rows = []
    for a in sp._actions:
        if isinstance(a, argparse._HelpAction) or not a.option_strings:
            continue
        forms = ", ".join(a.option_strings)
        takes = ""
        if not isinstance(a, (argparse._StoreTrueAction, argparse._StoreFalseAction,
                              argparse._CountAction)) and getattr(a, "nargs", None) != 0:
            takes = " VALUE"
        help_text = (a.help or "").replace("|", "\\|")
        if help_text == "==SUPPRESS==" or not help_text:
            help_text = "_(internal)_"
        rows.append(f"| `{forms}{takes}` | {help_text} |")
    return rows


def build() -> str:
    sys.path.insert(0, str(ROOT))
    from gozar.cli import build_parser, _EXAMPLES
    p = build_parser()
    sub = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction))

    out = ["# مرجع پرچم‌ها — هر دستور، همهٔ پرچم‌هایش", "",
           "> این فایل **از خود پارسر تولید می‌شود** "
           "(`tools/gen-flag-reference.py`)، پس نمی‌تواند از کد عقب بماند.",
           "> اگر پرچمی این‌جا نیست، وجود ندارد؛ اگر این‌جاست، همان توضیحی را دارد "
           "که `gozar <cmd> -h` می‌دهد.", ">",
           f"> نسخه: v{VERSION} · هر دستور `-h` مستقل خودش را هم دارد.", "",
           "## فهرست", ""]
    for name in ORDER:
        if name in sub.choices:
            out.append(f"- [`gozar {name}`](#gozar-{name})")
    out += ["", "---", ""]
    for name in ORDER:
        sp = sub.choices.get(name)
        if not sp:
            continue
        desc = (sp.description or "").strip().splitlines()
        out.append(f"## `gozar {name}`")
        out.append("")
        if desc:
            out.append(desc[0])
            out.append("")
        rows = _rows(sp)
        if rows:
            out += ["| پرچم | کارش |", "|---|---|"] + rows + [""]
        nested = next((a for a in sp._actions
                       if isinstance(a, argparse._SubParsersAction)), None)
        if nested:
            for sname, ssp in nested.choices.items():
                out.append(f"### `gozar {name} {sname}`")
                out.append("")
                sdesc = (ssp.description or "").strip().splitlines()
                if sdesc:
                    out.append(sdesc[0])
                    out.append("")
                srows = _rows(ssp)
                if srows:
                    out += ["| پرچم | کارش |", "|---|---|"] + srows + [""]
        if _EXAMPLES.get(name):
            out.append("```bash")
            out += list(_EXAMPLES[name])
            out += ["```", ""]
    return "\n".join(out).rstrip() + "\n"


def main() -> int:
    text = build()
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            print("docs/user/FLAGS-FA.md is OUT OF DATE — run "
                  "python3 tools/gen-flag-reference.py")
            return 1
        print("flag reference is in sync with argparse")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)} ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
