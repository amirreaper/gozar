"""display — TTY-aware paint layer.

All decorative output lives here. Rules:
  - TTY gets color/bars/cards; pipes get plain text (auto-detected)
  - nothing in the data paths touches this; it is cosmetics only
"""
from __future__ import annotations

import sys

DIM = "\x1b[2m"; BOLD = "\x1b[1m"; RST = "\x1b[0m"
GRN = "\x1b[32m"; YEL = "\x1b[33m"; BLU = "\x1b[34m"; CYN = "\x1b[36m"
RED = "\x1b[31m"; GRY = "\x1b[90m"


def tty() -> bool:
    return sys.stderr.isatty() or sys.stdout.isatty()


def c(colour: str, text: str) -> str:
    return f"{colour}{text}{RST}" if tty() and text else text


def bar_ms(ms, max_ms=2200, width=8) -> str:
    """Latency bar: ▮ filled by time ratio; · when unknown."""
    if ms is None:
        return c(GRY, "·" * width)
    fill = round(width * min(max_ms, float(ms)) / max_ms)
    full = "▮" * fill
    rest = "▯" * (width - fill)
    return c(GRY, full + rest) if not tty() else f"{GRY}{full}{RST}{DIM}{rest}{RST}"


def age_str(ts, now: int | None = None) -> str:
    """Human age of a timestamp: 12s / 3m / 2h / 4d / —."""
    if not ts:
        return "—"
    import time as _t
    d = max(0, int((now or _t.time()) - int(ts)))
    if d < 60:
        return f"{d}s"
    if d < 3600:
        return f"{d // 60}m"
    if d < 86400:
        return f"{d // 3600}h"
    return f"{d // 86400}d"


def last_verdict(r: dict, now: int | None = None) -> str:
    """What the MOST RECENT check said, with its age: 'ok·2m', 'FAIL·5m (dead)'.

    Without this a re-check looks like it changed nothing: the latency column
    still shows the last good number and nothing says the node is gone.
    """
    age = age_str(r.get("last_check") or r.get("last_seen"), now)
    if r.get("alive_now") is False or r.get("tier") == "dead":
        why = r.get("last_result") or "dead"
        return c(RED, f"FAIL·{age}") + c(GRY, f" ({why})")
    if r.get("suspect"):
        # failed its LAST attempt but still inside its demote window: say both
        # halves — what just failed, and when it last actually worked
        why = r.get("last_result") or "dead"
        good = age_str(r.get("last_ok"), now)
        return (c(YEL, f"FAIL·{age}") + c(GRY, f" ({why})")
                + c(GRN, f" · ok·{good}"))
    res = r.get("last_result") or ("ok" if r.get("successes") else "—")
    # a node can be alive (carries a page) yet fail the target: say so plainly
    # instead of printing a generic "error" that looks like a dead node.
    from ..store import target_now
    if r.get("alive_now") and r.get("target_ok_now") is not None and not target_now(r):
        # alive but target failed: the honest label is "no_target" (or "no_page"
        # when it could not even open a page), never a bare "error".
        res = "no_page" if r.get("page_ok") is False else "no_target"
    elif r.get("alive_now") and r.get("load_ok_now") is False:
        # targets answered, full payload did not come through: thin_body,
        # never a green "ok" (2.7.3 field report)
        res = "thin_body"
    col = GRN if res == "ok" else (CYN if res == "no_target" else YEL)
    return c(col, f"{res}·{age}")


def is_stale(r: dict, max_age_s: int = 7200, now: int | None = None) -> bool:
    """True when the displayed numbers are old enough to be untrustworthy."""
    import time as _t
    ts = r.get("last_check") or r.get("last_ok") or r.get("last_seen")
    if not ts:
        return True
    return ((now or _t.time()) - int(ts)) > max_age_s


def node_mark(r: dict, fast_ms=1200) -> str:
    """One-glyph verdict for a result row (Style A).

    Order matters: a node that FAILED its last check is ☓ no matter what its
    stored latency or history says — otherwise a dead node keeps showing the
    ★/● it earned before it died.
    """
    if r.get("alive_now") is False or r.get("tier") == "dead":
        return c(RED, "☓")
    if r.get("leak"):
        return c(RED, "⚠")
    if r.get("suspect"):
        # last attempt failed, demote window not exhausted: a question mark,
        # not a cross — the node is still connectable and pick re-verifies it
        return c(YEL, "?")
    lat = r.get("latency")
    if not r.get("alive", True):
        return c(GRY, "☓")
    # "◆" = alive but NOT target-passing *right now*. The lifetime counter
    # (target_ok) must not be used here: a node that passed a target last month
    # and failed today is a gen node, not a best one.
    from ..store import target_now
    if r.get("target_ok_now") is None:
        # liveness-only run (no targets configured): the node is alive and that
        # is all we claim — show the speed glyph, not the "no-target" diamond.
        if lat is not None and lat <= fast_ms:
            return c(GRN, "★")
        return c(YEL, "●")
    if r.get("load_ok_now") is False:
        # answered but could not carry a full payload: gen material, ◆
        return c(CYN, "◆")
    if r.get("tier") == "general" or not target_now(r):
        # ◆ = alive and usable (it IS listed in best/bak now), but it did not
        # clear every target on its last check: that is a rank, not a rejection.
        return c(CYN, "◆")
    if lat is not None and lat <= fast_ms:
        return c(GRN, "★")
    return c(YEL, "●")


def signal_dot(ms) -> str:
    if ms is None:
        return c(GRY, "●")
    if ms < 400:
        return c(GRN, "●")
    if ms < 1300:
        return c(YEL, "●")
    return c(RED, "●")


def fmt_ms(ms, fallback="    —") -> str:
    return f"{float(ms):>7.0f}ms".rstrip() if ms is not None else fallback


def progress_bar(done, total, width=14) -> str:
    frac = (done / total) if total else 0
    fill = round(width * frac)
    return "█" * fill + "░" * (width - fill)


def fancy_progress(tag, done, total, alive, fast, best_n, elapsed_s, tok=None) -> str:
    """Style C1 — the selected live status line."""
    tok_val = alive if tok is None else tok
    return (f"  {tag} {progress_bar(done, total)} {done}/{total}"
            f" | alive:{c(GRN, str(alive))}"
            f" | fast:{c(YEL, f'{fast}/{best_n}')}"
            f" | proved:{tok_val}"
            f" | {_dur(elapsed_s)}")


def _dur(s) -> str:
    s = int(s)
    return f"{s // 60}m{s % 60:02d}s" if s >= 60 else f"{s}s"


def key_hints(items: list[tuple[str, str]], prefix: str = "  Keys: ") -> str:
    """One-line keyboard hints in the shared banner format (2.9.15):
    [('Ctrl+N', 'next'), ('Ctrl+D', 'delete'), ('Ctrl+C', 'stop')] ->
    '  Keys: Ctrl+N next · Ctrl+D delete · Ctrl+C stop'.
    Every interactive surface (connect / swap / hop sessions) renders its
    keys through this so hints always sit INSIDE the banner content."""
    return prefix + " \u00b7 ".join(f"{k} {v}" for k, v in items)


def card(lines: list[tuple[str, str]], width=72, title: str = "summary") -> str:
    """Style B — boxed summary card. `lines` = [(label, value)].
    The label column auto-sizes so long labels (e.g. `gozar verify`) stay aligned."""
    out = []
    hdr = f"╭{'─'} {BOLD}{title}{RST} " if tty() else f"-- {title} "
    out.append(c(CYN, hdr) if tty() else hdr)
    lab_w = max([9] + [len(str(l)) for l, _ in lines])
    for label, value in lines:
        lab = c(GRY, str(label).rjust(lab_w))
        out.append(f"  {lab}  {value}")
    out.append(c(CYN, "╰" + "─" * min(width - 14, 58)))
    return "\n".join(out)

def list_row(idx: int, sid: str, r: dict, fast_ms: int = 1200) -> str:
    """Styled row for `bot list` (Style A): verdict glyph + protocol +
    server + latency bar + smoothed latency + short id + tag.

    The latency is greyed once it is stale, and `last:` always states what the
    most recent check actually decided, so an old number can never pass for a
    current measurement."""
    lab = node_mark(r, fast_ms)
    lat = r.get("avg_latency") or r.get("latency")
    lat_s = f"{lat:.0f}" if lat else "—"
    dead = r.get("alive_now") is False or r.get("tier") == "dead"
    stale = dead or is_stale(r)
    # "~" = this is the LAST KNOWN number, not a current measurement
    lat_cell = c(GRY, f"{'~' if dead else ''}{lat_s:>4}ms") if stale else f"{lat_s:>4}ms"
    proto = c(BLU, str(r.get("type", "?")).ljust(10))
    srv = f"{r.get('server', '?')}:{r.get('server_port', '?')}"
    stab = int(r.get("stability", 0) * 100)
    tg = f"{r.get('target_ok', 0)}/{r.get('checks', 0)}"
    ex = r.get("exit_loc") or ""
    ex_s = c(GRY, f" exit:{ex}") if ex else ""
    tag = (r.get("tag") or "").strip()[:26]
    return (f"  {lab} {GRN if tty() else ''}{idx:>2}{RST if tty() else ''} "
            f"[{sid}] {proto} {srv:<27} {bar_ms(lat)} {lat_cell}"
            f"  stab:{stab:>3}%  tgt:{tg:<5} last:{last_verdict(r)}{ex_s} {c(GRY, tag)}")

# ─────────────────────────── run view (live, cumulative) ───────────────────────
#
# The numbers used to reset per phase: "Tier 'measured' done: alive=60" was
# followed by "Tier 'tested' ... fast total=0/50", so the screen said the first
# tier had found nothing (user report, 2026-11-14). Nothing was lost in the state
# — only on the screen. This class IS the fix: every phase adds to the same
# ledger, and the panel re-renders the whole run, not one slice of it.
#
# Layout, narrow to wide, with a TTY: 12 live rows redrawn in place. Piped output
# never gets cursor games: it gets one compact line per phase instead.

_ANSI = __import__("re").compile(r"\x1b\[[0-9;]*m")


def _vislen(text: str) -> int:
    return len(_ANSI.sub("", text))


def _fit(text: str, width: int) -> str:
    """Pad/truncate to a visible width, colour codes preserved at the front."""
    vis = _vislen(text)
    if vis == width:
        return text
    if vis < width:
        return text + " " * (width - vis)
    # truncate: rebuild from the plain text, keep it readable rather than exact
    plain = _ANSI.sub("", text)
    return plain[: max(0, width - 1)] + "…"


def _k(n) -> str:
    """1180 -> 1.2k, 1457 -> 1457, 25863 -> 25.9k (width matters in a table)."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        return str(n)
    if n < 10000:
        return str(n)
    return f"{n / 1000:.1f}k"


def _bar(frac: float, width: int = 10, colour: str = GRN) -> str:
    frac = 0.0 if frac < 0 else (1.0 if frac > 1 else frac)
    fill = round(width * frac)
    return c(colour, "█" * fill) + c(GRY, "░" * (width - fill))


def opening_rows(*, ping_s="", jitter_ms=None, kbps=None, dl_source=None,
               fast_thr=None, keep_ms=None, heavy_deadline=None,
               light_deadline=None, proof_deadline=None, concurrency=None,
               batch=None, cap_heavy_kb=None, cap_light_kb=None,
               expectations="", sources_text=None, carrier_text=None):
    """The opening block as short (label, value) rows — one fact per line.

    The old opening was two ~200-character log lines ("line profile: ping …
    | download … -> caps …, deadlines …, concurrency …") that had to be read
    like prose before anything happened (user report, 2.7.3 field test).
    The panel and the piped log both render THESE rows, so what the line
    measured, what thresholds/timeouts were derived from it, and what this
    run is expected to achieve are each visible at a glance.
    """
    line_parts = []
    if ping_s:
        line_parts.append(f"ping {ping_s}")
    if jitter_ms:
        line_parts.append(f"jitter {jitter_ms:.0f}ms")
    if kbps:
        line_parts.append(f"download {kbps:.0f} KB/s"
                          + (f" ({dl_source})" if dl_source else ""))
    elif dl_source:
        line_parts.append(f"download unmeasured ({dl_source})")
    rows = []
    if line_parts:
        rows.append(("line", " · ".join(line_parts)))
    if carrier_text:
        rows.append(("carrier", carrier_text))
    thr = []
    if fast_thr:
        thr.append(f"fast ≤ {fast_thr:.0f}ms")
    if keep_ms:
        thr.append(f"keep ≤ {keep_ms:.0f}ms")
    if thr:
        rows.append(("thresholds", " · ".join(thr)))
    tmo = []
    if heavy_deadline:
        tmo.append(f"targets heavy {heavy_deadline:.0f}s")
    if light_deadline:
        tmo.append(f"light {light_deadline:.0f}s")
    if proof_deadline:
        tmo.append(f"payload proof ≤ {proof_deadline:.0f}s")
    if tmo:
        rows.append(("timeouts", " · ".join(tmo)))
    tst = []
    if concurrency:
        tst.append(f"concurrency {concurrency}")
    if batch:
        tst.append(f"batch {batch}")
    if cap_heavy_kb:
        tst.append(f"body caps {cap_heavy_kb}KB/{cap_light_kb or 0}KB")
    if tst:
        rows.append(("testing", " · ".join(tst)))
    if expectations:
        rows.append(("expectations", expectations))
    if sources_text:
        rows.append(("sources", sources_text))
    return rows


class RunView:
    """Cumulative, colour-coded view of one discover/check run.

    The user's three complaints, in code:
      1. stats must never restart (every counter here only ever adds);
      2. the first seconds must say what is HAPPENING, not print prose logs;
      3. per-source detail must not cost a screen — it goes in the same table,
         one row per SOURCE with the bar showing its own delivery.

    Piped output is a different renderer on purpose: a redrawn screen in a log
    file is 400 lines of cursor escapes.
    """

    def __init__(self, targets=(), fast_goal=50, conn_goal=None, engine="",
                 tier_order=(), title="", fast_label="", conn_label=""):
        self.t0 = _t0 = __import__("time").monotonic()
        self.targets = [t for t in (targets or []) if t]
        self.fast_goal = int(fast_goal or 0)
        # goal 0 = "this command has no such goal" (a re-check), NOT "0 needed"
        self.conn_goal = int(conn_goal or 0)
        self.engine = engine
        self.phase = "starting"
        self.sources_total = 0
        self.tiers_total = len(tier_order) if tier_order else 0
        self._tier_names = list(tier_order or [])
        self.src_total_all = 0
        self.src_done_all = 0
        # the panel is shared by every command with a progress window, so the
        # command names itself and its own goal labels instead of inheriting
        # "gozar discover / fast / connected" (the re-check window lied about
        # goals it never had).
        self.title = title or "gozar discover"
        self.fast_label = fast_label or "fast"
        self.conn_label = conn_label or "connected"
        self.tier_rows = {}          # tier -> dict
        self.src_rows = {}           # url  -> dict
        self.src_order = []
        self.src_done = 0
        self.src_total = 0
        self.src_current = ""
        self.src_dead = 0
        self.current_tier = "user"
        self.batch_done = self.batch_total = 0
        self.batch_started = 0.0
        self.note = ""
        self.lines_drawn = 0
        self._frame_h = 0       # tallest frame since the last erase
        self._order = list(tier_order or [])
        self._last_paint = 0.0
        self._guard = None
        self.spark = []              # last latencies, for the ▁▂▃ strip

    # ── which tier are we in ──
    def tier_index(self, name: str) -> int:
        if name not in self._order:
            self._order.append(name)
        return self._order.index(name) + 1

    def row(self, tier: str) -> dict:
        if tier not in self._order:
            self._order.append(tier)
        d = self.tier_rows.setdefault(tier, {
            "parsed": 0, "sampled": 0, "reachable": 0, "tested": 0,
            "alive": 0, "tok": 0, "fast": 0, "secs": 0.0, "done": False,
        })
        return d

    # ── phase boundaries: every one of these ADDS, never resets ──
    def begin_batch(self, tier: str, total: int):
        self.phase = f"testing {tier}"
        # 12 nodes with a `step = max(5, t//10)` painter drew 11/12 and then
        # STOPPED: 12 % 5 != 0, so the last node was never painted and the panel
        # froze one short of full (seen on a 12-node re-check).
        self.paint_step = max(1, min(10, total))
        self.current_tier = tier
        self.batch_done, self.batch_total = 0, max(0, int(total))
        self.batch_started = __import__("time").monotonic()
        r = self.row(tier)              # the row exists from the first result on
        r["sampled"] += int(total)
        self.note = ""

    def on_result(self, tier: str | None, alive: bool, tok: bool, fast: bool):
        self.batch_done += 1
        r = self.row(tier or self.current_tier)
        r["tested"] += 1
        r["alive"] += int(alive)
        r["tok"] += int(tok)
        r["fast"] += int(fast)

    def end_batch(self, tier: str, secs: float, **final):
        r = self.row(tier)
        r["done"] = True
        r["secs"] += round(secs, 1)
        self.phase = f"tier {tier} done"
        self.batch_total = 0          # no ETA for a batch that is over
        # the real numbers (tested/alive/tok) belong to the row that did the work
        for k in ("parsed", "sampled", "reachable", "tested", "alive", "tok"):
            if k in final and final[k] is not None:
                r[k] = int(final[k])

    def set_sources(self, tier: str, urls):
        self.sources_total += len(urls)
        self.src_total += len(urls)
        self.src_total_all += len(urls)
        # src_done/src_dead are CUMULATIVE across tiers (round 14): the
        # panel must always answer "how many sources in total, how many
        # done" — resetting per tier made the run's position unknowable.
        self.phase = f"fetching {tier}"

    def source_done(self, tier: str, url: str, parsed: int, sampled: int,
                    reachable: bool, tested: int = 0, alive: int = 0,
                    tok: int = 0):
        if url not in self.src_rows:
            self.src_order.append(url)
        self.src_rows[url] = {
            "tier": tier, "parsed": parsed, "sampled": sampled,
            "reachable": reachable, "tested": tested, "alive": alive,
            "tok": tok,
        }
        self.src_done += 1
        self.src_done_all += 1
        if not reachable:
            self.src_dead += 1
        parts = url.split("/")
        # user/repo/file — the three parts that identify a source to a human
        self.src_current = "/".join(parts[3:5] + parts[-1:]) if len(parts) > 5 else url

    def note_line(self, text: str):
        self.note = text

    def totals(self) -> dict:
        t = {"parsed": 0, "sampled": 0, "tested": 0, "alive": 0, "tok": 0,
             "fast": 0}
        for r in self.tier_rows.values():
            for k in t:
                t[k] += r.get(k, 0)
        t["src_done"] = self.src_done_all
        t["src_total"] = self.src_total_all
        t["tier_done"] = sum(1 for n in self._tier_names
                             if self.tier_rows.get(n, {}).get("done"))
        t["tier_total"] = len(self._tier_names)
        return t

    # ── rendering ──
    def _header(self) -> str:
        elapsed = __import__("time").monotonic() - self.t0
        tgt = self.targets[0] if self.targets else ""
        tgt = tgt.replace("https://", "").replace("http://", "").rstrip("/")
        extra = f" +{len(self.targets) - 1}" if len(self.targets) > 1 else ""
        when = __import__("time").strftime("%H:%M:%S")
        t = self.totals()
        # A re-check has no fast CONNECTED goal — it re-tests what is stored.
        # Printing "fast 10/50 · connected 12/50" over a 12-node re-check told the
        # user it had failed 38 nodes it never looked at (seen in the live run,
        # 2026-11-14). Each command names its own goals.
        goals = ""
        if self.fast_goal or self.conn_goal:
            _fast_n = t["fast"]
            _alive_n = t["alive"]
            goals = (f"{c(GRY, '·')} {c(YEL, f'{self.fast_label} ')}"
                     f"{c(YEL, f'{_fast_n}/{self.fast_goal}')} "
                     f"{c(GRY, '·')} {c(GRN, f'{self.conn_label} ')}"
                     f"{c(GRN, f'{_alive_n}/{self.conn_goal}')} ")
        _td = sum(1 for n in self._tier_names
                  if self.tier_rows.get(n, {}).get("done"))
        _tier_s = (f"{c(GRY, '·')} {c(CYN, f'tier {min(_td + 1, len(self._tier_names))}/{len(self._tier_names)}')} "
                   if self._tier_names else "")
        return (f"  {BOLD}{self.title}{RST} "
                f"{goals}{_tier_s}"
                f"{c(GRY, '·')} {c(GRY, when)} "
                f"{c(GRY, f'· {_dur(elapsed)}')} "
                f"{c(GRY, f'· {tgt}{extra}')}")

    @staticmethod
    def _sparkline(values, width=18):
        """▁▂▃▄▅▆▇█ of the last latencies — the shape of the pool at a glance."""
        if not values:
            return ""
        vals = [v for v in values[-width:] if v]
        if not vals:
            return ""
        lo, hi = min(vals), max(vals)
        ramp = "▁▂▃▄▅▆▇█"
        if hi <= lo:
            return c(GRN, ramp[0] * len(vals))
        out = []
        for v in vals:
            idx = int((v - lo) / (hi - lo) * (len(ramp) - 1))
            out.append(ramp[idx])
        return (c(GRN, "".join(out[: len(out) // 2]))
                + c(YEL, "".join(out[len(out) // 2:])))

    def _progress_line(self) -> str:
        t = self.totals()
        # A command can have no fast goal at all (a re-check). Then the bar
        # tracks the BATCH — how much of what we said we would test is done —
        # and no "/0" is printed anywhere.
        if self.fast_goal:
            frac, bar_col = t["fast"] / self.fast_goal, YEL
        elif self.batch_total:
            frac, bar_col = self.batch_done / self.batch_total, CYN
        else:
            frac, bar_col = 0, YEL
        fast = (c(YEL, str(t["fast"])) + c(GRY, f"/{self.fast_goal}")) \
            if self.fast_goal else c(YEL, str(t["fast"]))
        # Round 14: position in the WHOLE run (sources fetched/total, tier
        # done/total) + tested rate. The latency sparkline is gone — it
        # looked alive but carried no decision-grade information.
        el = __import__("time").monotonic() - self.t0
        rate = (t["tested"] / el * 60.0) if el > 5 and t["tested"] else 0.0
        pos = ""
        if self.src_total_all:
            pos += f"src {self.src_done_all}/{self.src_total_all} · "
        if self._tier_names:
            _ci = (self._tier_names.index(self.current_tier) + 1
                   if self.current_tier in self._tier_names
                   else t.get('tier_done', 0))
            pos += f"tier {_ci}/{len(self._tier_names)}"
        rate_s = f" · {rate:.0f}/min" if rate else ""
        return (f"  {c(GRY, self.phase.ljust(20))} "
                f"{_bar(frac, 12, bar_col)}  "
                f"fast {fast}  "
                f"alive {c(GRN, str(t['alive']))}  "
                f"proved {c(GRN, str(t['tok']))}  "
                f"tested {c(GRY, _k(t['tested']))}"
                + (f"  {c(GRY, '· ' + pos + rate_s)}" if pos or rate_s else ""))

    def _tier_table(self, compact: bool = False) -> list[str]:
        if not any(self.tier_rows.values()):
            return []
        head = (f"  {c(GRY, 'tier'.ljust(10))}{c(GRY, 'parsed'.rjust(9))}"
                f"{c(GRY, 'sampled'.rjust(9))}{c(GRY, 'tested'.rjust(8))}"
                f"{c(GRY, 'alive'.rjust(7))}{c(GRY, 'proved'.rjust(6))}"
                f"{c(GRY, 'fast'.rjust(6))}  {c(GRY, 'delivery'.ljust(12))}"
                f"{c(GRY, 'time'.rjust(7))}")
        out = ["", head]
        for name in self._order:
            r = self.tier_rows.get(name)
            if not r:
                continue
            rate = (r["tok"] / r["tested"] * 100) if r["tested"] else 0
            colour = GRN if rate >= 40 else (YEL if rate >= 15 else RED)
            # `›` marks the tier working RIGHT NOW. It used to mean "not done
            # yet", which kept printing it long after the phase ended.
            active = (name == self.current_tier and not r["done"]
                      and self.batch_total > 0)
            tail = (("  " + c(GRY, _dur(r["secs"]))) if r["secs"] else "")
            tail += c(GRY, " ›") if active else ""
            if compact:
                # the finished block gets ONE line per tier: a four-tier run
                # used to leave a four-row table under the summary
                out.append(
                    f"  {c(CYN, name.ljust(10))}{_bar(rate / 100, 10, colour)} "
                    f"{str(round(rate)).rjust(3)}%  "
                    f"{c(GRN, str(r['alive']))} alive · {c(GRN, str(r['tok']))}"
                    f" proved · {r['fast']} fast  "
                    f"{c(GRY, 'of ' + _k(r['tested']) + ' tested')}{tail}")
                continue
            out.append(
                f"  {c(CYN, name.ljust(10))}{_k(r['parsed']).rjust(9)}"
                f"{_k(r['sampled']).rjust(9)}{_k(r['tested']).rjust(8)}"
                f"{_k(r['alive']).rjust(7)}{_k(r['tok']).rjust(6)}"
                f"{str(r['fast']).rjust(6)}  "
                f"{_bar(rate / 100, 8, colour)} {str(round(rate)).rjust(3)}%"
                f"{tail}")
        return out

    def _live_line(self) -> str:
        if not self.batch_total:
            return ""
        frac = self.batch_done / self.batch_total
        speed = 0.0
        el = __import__("time").monotonic() - self.batch_started
        if el > 1 and self.batch_done:
            speed = self.batch_done / el
        eta = (self.batch_total - self.batch_done) / speed if speed else 0
        return (f"  {c(GRY, 'batch')} {_bar(frac, 16, CYN)} "
                f"{self.batch_done}/{self.batch_total} "
                f"{c(GRY, f'· {speed:.1f}/s · eta {_dur(eta)}')}")

    def _sources_line(self) -> str:
        if not self.src_total_all:
            return ""
        frac = self.src_done_all / self.src_total_all
        parsed_now = sum(r["parsed"] for r in self.src_rows.values())
        dead = f"  {c(RED, f'{self.src_dead} dead')}" if self.src_dead else ""
        cur = self.src_current[:44]
        return (f"  {c(GRY, 'sources')} {_bar(frac, 14, CYN)} "
                f"{self.src_done_all}/{self.src_total_all}"
                f"  {c(GRY, _k(parsed_now) + ' links')} "
                f"{c(GRY, '· ' + cur) if cur else ''}{dead}")

    def _plan_lines(self) -> list[str]:
        # 2.7.4: the opening block is a short table — line measured,
        # thresholds and timeouts derived from it, what this run expects.
        # (Round 14 squeezed it to two lines; they became two 200-char
        # walls of text the user had to read before anything happened.)
        plan = getattr(self, "plan", None) or {}
        if not plan:
            return []
        out = []
        for label in ("line", "carrier", "thresholds", "timeouts", "testing",
                      "expectations", "sources", "goals", "targets",
                      "engine"):
            if plan.get(label):
                out.append(f"  {c(GRY, label.rjust(12))}  {plan[label]}")
        return out + [""] if out else []

    def render(self) -> str:
        rows = [self._header(), ""] + self._plan_lines() + [self._progress_line()]
        src = self._sources_line()
        if src:
            rows.append(src)
        if self.batch_total:
            rows.append(self._live_line())
        rows += self._tier_table()
        if self.note:
            rows += ["", f"  {c(GRY, self.note)}"]
        rows.append("")
        return "\n".join(rows)

    def erase(self):
        """Remove the panel from the screen so a log line can be written above it."""
        if not sys.stderr.isatty() or not self.lines_drawn:
            return
        # clear the tallest frame we have actually written, then come back to
        # its first line — a later, shorter frame must not leave the tail of the
        # old one on screen
        self._frame_h = max(self._frame_h, self.lines_drawn)
        sys.stderr.write(f"\x1b[{self.lines_drawn}A")
        for _ in range(self.lines_drawn):
            sys.stderr.write("\x1b[2K\n")
        sys.stderr.write(f"\x1b[{self.lines_drawn}A")
        sys.stderr.flush()
        self.lines_drawn = 0

    def install_log_guard(self):
        """Keep the panel at the bottom while normal log lines scroll above it.

        Without this, every `log.info` in the middle of a run was written ON TOP
        of the live panel and the screen turned into a ladder (seen in the first
        real run). The guard takes over the root handlers: erase panel -> write
        the line -> redraw panel.
        """
        import logging as _logging
        root = _logging.getLogger()
        others = [h for h in root.handlers]
        for h in others:
            root.removeHandler(h)

        view = self

        class _Guard(_logging.Handler):
            def emit(self, record):
                try:
                    view.erase()
                    for other in others:
                        other.handle(record)
                    view.paint(force=True)
                except Exception:                        # noqa: BLE001
                    pass

        guard = _Guard()
        root.addHandler(guard)
        self._guard = (root, guard, others)
        return guard

    def remove_log_guard(self):
        import logging as _logging
        if not self._guard:
            return
        root, guard, others = self._guard
        root.removeHandler(guard)
        for h in others:
            root.addHandler(h)
        self._guard = None

    def paint(self, force: bool = False):
        """Redraw in place on a TTY; append a compact line when piped."""
        if not sys.stderr.isatty():
            return
        import time as _t
        now = _t.monotonic()
        if not force and now - self._last_paint < 0.25:
            return
        self._last_paint = now
        frame = self.render()
        lines = frame.splitlines()
        n = len(lines)
        buf = []
        if self.lines_drawn:
            buf.append(f"\x1b[{self.lines_drawn}A")
        for line in lines:
            buf.append("\x1b[2K" + line + "\n")
        # pad to the tallest frame written since the last erase: the panel gets
        # SHORTER when a phase ends (eta row, batch row, note) and the leftovers
        # showed up as orphan lines with a stray `›` at the bottom (2026-11-14)
        pad = max(0, max(self._frame_h, n) - n)
        for _ in range(pad):
            buf.append("\x1b[2K\n")
        total = n + pad
        if total > n:
            buf.append(f"\x1b[{total - n}A")
        sys.stderr.write("".join(buf))
        sys.stderr.flush()
        self.lines_drawn = total
        self._frame_h = n

    def finish(self) -> str:
        """Final, non-redrawn block: what the run actually achieved."""
        # nothing is running any more: a `›` here would claim a tier is still
        # working (it survived into the summary when a caller forgot end_batch)
        for _r in self.tier_rows.values():
            _r["done"] = True
        self.batch_total = 0
        t = self.totals()
        rows = self._tier_table(compact=True)
        self.phase = "done"
        _fast_n = t["fast"]
        _alive_n = t["alive"]
        _tok_n = t["tok"]
        _tested_n = _k(t["tested"])
        _sampled_n = _k(t["sampled"])
        _elapsed = _dur(__import__("time").monotonic() - self.t0)
        fast_txt = (f"{c(YEL, f'{self.fast_label} {_fast_n}/{self.fast_goal}')}  "
                    if self.fast_goal else "")
        head = (f"  {BOLD}done{RST}  "
                f"{c(GRN, f'alive {_alive_n}')}  "
                f"{c(GRN, f'proved {_tok_n}')}  "
                f"{fast_txt}"
                f"{c(GRY, f'tested {_tested_n} of {_sampled_n} sampled')}  "
                f"{c(GRY, f'· {_elapsed}')}")
        if t.get("src_total"):
            head += (f"  {c(GRY, '·')} sources {t['src_done']}/{t['src_total']}"
                     f" · tiers {t.get('tier_done', 0)}/{t.get('tier_total', 0)}")
        body = "\n".join(rows)
        return head + ("\n" + body if body else "")


def compact_progress(tag, done, total, alive, fast, best_n, elapsed_s, tok=None,
                     run=None) -> str:
    """One-line, log-friendly progress — same numbers, no cursor games.

    `run` (the cumulative totals dict) is what makes it honest: the batch numbers
    are in brackets, the run numbers are the ones that only ever grow.
    """
    frac = (done / total) if total else 0
    tail = ""
    if run:
        tail = (f"  | run: alive {run.get('alive', 0)} proved {run.get('tok', 0)} "
                f"fast {run.get('fast', 0)}/{best_n}")
        if run.get("src_total"):
            tail += f" src {run.get('src_done', 0)}/{run.get('src_total', 0)}"
        if run.get("tier_total"):
            tail += f" tier {run.get('tier_done', 0)}/{run.get('tier_total', 0)}" 
    return (f"  {c(CYN, tag.strip()[:12].ljust(12))} {_bar(frac, 10, CYN)} "
            f"{done:>4}/{total:<4} alive {alive:<3} proved {(tok or 0):<3}"
            f"{tail} {c(GRY, _dur(elapsed_s))}")


def _tally_text(tally: dict) -> str:
    """Rejection taxonomy as one summary line (round 14)."""
    parts = []
    for key, label in (("dead", "dead"), ("target_timeout", "target timeout"),
                       ("no_page", "no-page"),
                       ("refused_or_shell", "refused/shell"),
                       ("leak", "leak"), ("connected", "connected-only"),
                       ("thin_body", "thin-body"),
                       ("target_ok", "proved")):
        if tally.get(key):
            parts.append(f"{label} {tally[key]}")
    return " · ".join(parts) or "—"


def _print_run_table(summary, kind="discover", profile=None, lists=None,
                     interrupted=False):
    """End-of-run report (round 14): the line first, then what was tested
    and how nodes were rejected, then the lists produced, then the alive
    groups and the fastest few. before this, the final screen showed only
    alive nodes — a finished run and an interrupted one looked the same,
    and nobody could tell dead from timeout from refused at a glance.
    """
    summary = summary or {}
    prof = profile or summary.get("line_profile") or {}
    derived = summary.get("derived") or {}
    tally = summary.get("tally") or {}
    lines = []
    _vals = []
    if prof.get("baseline_ms"):
        _vals.append(f"ping {prof['baseline_ms']:.0f}ms")
    if prof.get("jitter_ms"):
        _vals.append(f"jitter {prof['jitter_ms']:.0f}ms")
    if prof.get("kbps"):
        _vals.append(f"download {prof['kbps']:.0f} KB/s")
    if derived.get("test_concurrency"):
        _vals.append(f"concurrency {derived['test_concurrency']}")
    if _vals:
        lines.append(("line", " · ".join(_vals)))
    if kind in ("check", "tun2check"):
        if summary.get("tested"):
            lines.append(("re-checked",
                          f"{summary['tested']} stored node(s)"))
        _alive = summary.get("alive", 0)
        _tok = summary.get("target_ok", 0)
        if _alive or _tok:
            lines.append(("alive",
                          f"{_alive}  ·  proved {_tok}"
                          f"  ·  not proved {max(0, _alive - _tok)}"))
        _chg = []
        for _k, _lab in (("died", "died"), ("revived", "revived")):
            _v = summary.get(_k)
            _n = len(_v) if isinstance(_v, (list, tuple, set)) else _v
            if _n:
                _chg.append(f"{_lab} {_n}")
        for _k, _lab in (("promoted", "promoted"), ("demoted", "demoted"),
                         ("removed", "removed")):
            if summary.get(_k):
                _chg.append(f"{_lab} {summary[_k]}")
        if _chg:
            lines.append(("changed", " · ".join(_chg)))
        if tally:
            lines.append(("outcomes", _tally_text(tally)))
    else:
        _tested = summary.get("tested", 0)
        _sampled = summary.get("sampled", 0)
        if _tested or _sampled:
            lines.append(("tested",
                          f"{_tested} tested"
                          + (f" of {_sampled} sampled" if _sampled else "")))
        if tally:
            lines.append(("outcomes", _tally_text(tally)))
        _alive = summary.get("alive", 0)
        _tok = summary.get("target_ok", 0)
        if _alive or _tested:
            lines.append(("alive",
                          f"{_alive}  (proved {_tok}"
                          f" · not proved {_alive - _tok})"))
        _srcs = summary.get("sources") or {}
        if _srcs.get("planned"):
            lines.append(("sources",
                          f"{_srcs.get('done', 0)}/{_srcs['planned']} fetched"
                          f" · {_srcs.get('dead', 0)} unreachable"))
    if lists:
        if "tun2" in lists:
            _lp = (f"tun2 {lists.get('tun2', 0)}"
                   f" · tun2bak {lists.get('tun2bak', 0)}")
        else:
            _lp = " · ".join(f"{k} {lists[k]}"
                             for k in ("best", "bak", "gen", "ok") if k in lists)
        if _lp:
            lines.append(("lists", _lp
                          + (f"   → {lists['dir']}" if lists.get("dir") else "")))
    if lines:
        _title = ("check summary" if kind == "check"
                  else "tun2 check summary" if kind == "tun2check"
                  else "tun2 summary" if kind == "tun2" else "run summary")
        if interrupted:
            _title += " — interrupted, partial"
        print(card(lines, title=_title))
    rows = summary.get("run_nodes") or []
    if not rows:
        return
    fast_thr = summary.get("fast_threshold_ms") or 1200

    def _proved(r):
        return bool(r.get("target_ok") and r.get("load_ok") is not False
                    and r.get("page_ok") is not False)

    _tun2 = kind in ("tun2", "tun2check")
    groups = [
        ("fast  · tun2" if _tun2 else "fast  · best",
         [r for r in rows if _proved(r)
          and (r.get("latency") or 1e9) <= fast_thr], "★"),
        ("slower · tun2bak" if _tun2 else "slower · bak",
         [r for r in rows if _proved(r)
          and (r.get("latency") or 1e9) > fast_thr], "●"),
        ("connected · not proved", [r for r in rows if not _proved(r)], "◆"),
    ]
    total = len(rows)
    print(f"\n  {c(BOLD, 'alive in this run')} "
          f"{c(GRY, f'· {total} node(s) · fast ≤ {fast_thr:.0f} ms')}")
    shown = 0
    for title, items, mark in groups:
        if not items:
            continue
        items.sort(key=lambda r: r.get("latency") or 1e9)
        print(f"\n  {c(CYN, title)} {c(GRY, f'({len(items)})')}")
        cap = 12 if shown < 24 else 4          # first groups get the room
        for r in items[:cap]:
            lat = r.get("latency")
            lat_s = f"{lat:.0f}ms" if lat else "—"
            srv = f"{str(r['server'])}:{r['server_port']}"
            # the glyph must agree with the GROUP: a fast-but-target-failed node
            # is ◆ here, never ★ (the run table said both, which is worse than
            # saying neither)
            mark = "◆" if not _proved(r) else (
                "★" if (r.get("latency") or 1e9) <= fast_thr else "●")
            print(f"    {c(GRY if not _proved(r) else '', mark)} "
                  f"{c(BLU, str(r['type']).ljust(10))} {srv:<30}"
                  f" {bar_ms(lat)} {lat_s:>7}")
            shown += 1
        if len(items) > cap:
            print(c(GRY, f"    … and {len(items) - cap} more "
                             f"(see `gozar list`)"))
    _fast5 = sorted([r for r in rows if _proved(r)],
                    key=lambda r: r.get("latency") or 1e9)[:5]
    if _fast5:
        print(c(GRY, "\n  fastest:  ")
              + " · ".join(f"{c(YEL, '★')} {r['type']} "
                           f"{r['server']}:{r['server_port']} "
                           f"{(r.get('latency') or 0):.0f}ms" for r in _fast5))
    if kind in ("tun2", "tun2check"):
        print(c(GRY, "\n  ★ fast  ● slower-but-working  ◆ connected, not proved (thin/no-target)"
                         "   · lists: tun2.txt / tun2bak.txt (proved through the carrier)"))
    else:
        print(c(GRY, "\n  ★ fast  ● slower-but-working  ◆ connected, not proved (thin/no-target)"
                         "   · full lists: gozar list"))
