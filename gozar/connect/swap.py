"""Swap mode: one sing-box process, N nodes wired into a `selector`.

Why not N processes
-------------------
The obvious way to "hold N nodes connected" is one sing-box per node behind N
local ports. That costs N processes (N × ~25 MB and N × a tun/mixed inbound),
and switching means re-pointing the port the user's browser dials — every open
tab dies.

Instead there is ONE sing-box with N node outbounds and a `selector` outbound in
front of them. Traffic always leaves through the same local port, so a swap is
invisible to the browser: the selector's `default` changes and the next
connection takes the new node. Because the selector has a Clash-compatible
control API, the running tunnel can be re-pointed WITHOUT restarting sing-box.

Proving liveness
----------------
`/proxies/<tag>/delay` makes sing-box itself fetch a URL *through that node*.
That is the difference between "the process is up" and "this node still carries
traffic": the API answer comes from inside the tunnel, not from gozar's own
socket. Two consecutive failures on the active node → fail over (the standby
pool is already resident, so the swap costs one HTTP call, not a re-discovery).

Keys (TTY only)
---------------
* Ctrl+N / `n` — next node (alive or not, as the user asked: a manual swap is a
  decision, not a guess).
* Ctrl+P / `p` — previous node.   `s` — show status.   `Ctrl+C` — quit.
* Ctrl+D — delete the live node from the pool (state.json + lists) and move
  on to the next one. An explicit user decision, like pick's `d`.

Keys are read by ui/keys.py (cbreak mode, ISIG kept). `Ctrl+N` itself cannot
be read without putting the terminal in raw mode, which would break
`input()` and line editing for anything else; the reader there maps
`\x0e` (Ctrl+N) and `n`, so both work.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .. import display as _display
from .. import output as out
from .. import parser as parser
from .. import runner as runner
from .. import store as store
from ..ui.keys import KeyReader  # 2.9.7: the one key reader (re-exported)

log = logging.getLogger("core.swap")

DEFAULT_PROBE_URL = "https://www.gstatic.com/generate_204"
SELECTOR_TAG = "swap"


# ────────────────────────── config ──────────────────────────
def build_swap_config(recs, port: int = 2080, mode: str = "proxy",
                      api_port: int = 0, api_secret: str = "",
                      default: str = "", quic_block: bool = False) -> tuple[dict | None, list[dict], str]:
    """(sing-box config, usable recs, selector default).

    The same builder is used by the tests and by the live path, so the shape of
    the config cannot drift between "what we test" and "what we run".
    """
    outbounds: list[dict] = []
    tags: list[str] = []
    usable: list[dict] = []
    for r in recs:
        if not r.get("raw"):
            continue
        cfg = parser.parse(r["raw"])
        if not cfg:
            continue
        tag = f"s{len(tags)}"
        ob = runner.build_outbound(cfg, tag)
        if not ob:
            continue
        outbounds.append(ob)
        tags.append(tag)
        usable.append(r)
    if not tags:
        return None, [], ""

    default = default if default in tags else tags[0]
    outbounds.insert(0, {
        "type": "selector", "tag": SELECTOR_TAG,
        "outbounds": list(tags), "default": default,
        "interrupt_exist_connections": False,
    })
    outbounds.append({"type": "direct", "tag": "direct"})
    outbounds.append({"type": "block", "tag": "block"})

    inbounds = []
    if mode == "tun":
        inbounds.append({
            "type": "tun", "tag": "tun-in",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "mtu": 9000, "auto_route": True, "strict_route": True,
            "stack": "system",
        })
    else:
        inbounds.append({
            "type": "mixed", "tag": "mixed-in",
            "listen": "127.0.0.1", "listen_port": port,
        })

    api = {"external_controller": f"127.0.0.1:{api_port}" if api_port else ""}
    if api_port:
        api["secret"] = api_secret
    cfg = {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {"tag": "remote", "type": "https", "server": "1.1.1.1",
                 "detour": SELECTOR_TAG},
                {"tag": "local", "type": "local"},
            ],
            "final": "remote",
            "strategy": "prefer_ipv4",
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "remote",
            "final": SELECTOR_TAG,
        },
        "experimental": {"cache_file": {"enabled": True}},
    }
    if quic_block and mode == "tun":
        # QUIC (UDP/443) is silently dropped on filtered lines: browsers hang
        # on the attempt instead of failing fast to TCP. Block it in TUN.
        cfg["route"]["rules"] = [{"inbound": ["tun-in"], "protocol": "udp",
                                  "port": 443, "outbound": "block"}]
    if api_port:
        cfg["experimental"]["clash_api"] = api
    return cfg, usable, default


# ────────────────────────── clash API ──────────────────────────
class ClashApi:
    """The tiny slice of sing-box's Clash API that swap mode needs.

    Uses urllib in a thread: the calls take a few ms and the alternative (an
    aiohttp dependency or hand-rolled HTTP over asyncio streams) buys nothing.
    """

    def __init__(self, port: int, secret: str = "", timeout: float = 6.0):
        self.base = f"http://127.0.0.1:{port}"
        self.secret = secret
        self.timeout = timeout

    def _req(self, path: str, method: str = "GET", body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if self.secret:
            req.add_header("Authorization", f"Bearer {self.secret}")
        if data:
            req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read()
        return json.loads(raw) if raw else {}

    def ready(self, tries: int = 40, pause: float = 0.15) -> bool:
        for _ in range(tries):
            try:
                self._req("/version")
                return True
            except Exception:                            # noqa: BLE001
                time.sleep(pause)
        return False

    def current(self, tag: str = SELECTOR_TAG) -> str:
        return self._req(f"/proxies/{tag}").get("now") or ""

    def members(self, tag: str = SELECTOR_TAG) -> list[str]:
        return list(self._req(f"/proxies/{tag}").get("all") or [])

    def select(self, member: str, tag: str = SELECTOR_TAG) -> bool:
        try:
            self._req(f"/proxies/{tag}", "PUT", {"name": member})
            return True
        except Exception as e:                           # noqa: BLE001
            log.debug("selector switch to %s failed: %s", member, e)
            return False

    def delay(self, member: str, url: str = DEFAULT_PROBE_URL,
              timeout_ms: int = 4000) -> int | None:
        """Latency in ms as measured THROUGH that node, or None if it is dead."""
        q = urllib.parse.quote(url, safe="")
        try:
            j = self._req(f"/proxies/{member}/delay?url={q}"
                          f"&timeout={timeout_ms}")
            return int(j.get("delay")) if j.get("delay") else None
        except Exception:                                # noqa: BLE001
            return None


def pick_api_port(port: int = 2080) -> int:
    """A free local port for the control API, prefixed off the proxy port.

    Deterministic (2080 → 2081, then 2082 …) so a user can curl it by hand, and
    probed with a real bind so two gozar instances don't fight over it.
    """
    import socket
    base = max(1, int(port) + 1)
    for off in range(0, 40):
        cand = base + off
        if cand > 65535:
            break
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", cand))
                return cand
            except OSError:
                continue
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ────────────────────────── terminal keys ──────────────────────────
# ────────────────────────── the pool ──────────────────────────
class SwapPool:
    """Which node is live, what else works, and how to move between them.

    Holds `recs` (every candidate, current first) and `active` index. Failover
    walks forward; if a candidate is dead it is skipped rather than promoted, so
    an automatic switch never lands on another dead node and calls it done.
    """

    def __init__(self, recs: list[dict], api: ClashApi | None = None,
                 tags: list[str] | None = None, probe_url: str = DEFAULT_PROBE_URL,
                 fail_streak: int = 2, probe_timeout_ms: int = 4000):
        self.recs = list(recs)
        self.tags = list(tags or [f"s{i}" for i in range(len(recs))])
        self.api = api
        self.probe_url = probe_url
        self.fail_streak = max(1, int(fail_streak))
        self.probe_timeout_ms = int(probe_timeout_ms)
        self.active = 0
        self.initial = 0
        self.fails = 0
        self.swaps = 0
        self.failovers = 0
        self.latency: dict[int, int | None] = {}
        self.started = time.monotonic()

    # ── description ──
    def label(self, i: int) -> str:
        r = self.recs[i] if 0 <= i < len(self.recs) else {}
        lat = self.latency.get(i)
        tag = (r.get("tag") or "").strip()
        return (f"#{i + 1} {r.get('type', '?')} {r.get('server', '?')}:"
                f"{r.get('server_port', '?')}"
                + (f" ({lat}ms)" if lat else "")
                + (f" {tag[:28]}" if tag else ""))

    def tag(self, i: int | None = None) -> str:
        i = self.active if i is None else i
        return self.tags[i] if 0 <= i < len(self.tags) else ""

    # ── switching ──
    def go(self, i: int, manual: bool = True) -> bool:
        """Make node `i` the live one. Manual swaps ignore liveness by design."""
        if not (0 <= i < len(self.recs)) or not self.tags:
            return False
        target = self.tags[i]
        if self.api is not None and not self.api.select(target):
            return False
        self.active = i
        self.fails = 0
        self.swaps += 1
        if not manual:
            self.failovers += 1
        return True

    def next(self, step: int = 1) -> int:
        return (self.active + step) % max(1, len(self.recs))

    def manual_next(self) -> int | None:
        """Any node, dead or not — that is what the user asked Ctrl+N to do."""
        self.sync()
        if len(self.recs) < 2:
            return self.active if self.recs else None
        nxt = self.next(1)
        return nxt if self.go(nxt, manual=True) else None

    def manual_prev(self) -> int | None:
        self.sync()
        if len(self.recs) < 2:
            return self.active if self.recs else None
        prv = self.next(-1)
        return prv if self.go(prv, manual=True) else None

    def sync(self) -> int:
        """Adopt whatever node sing-box is actually using right now.

        Without this the panel was a claim, not a fact: after the selector was
        changed from outside (the control API is documented, so people will), the
        watchdog kept probing the node IT thought was live and reported "all
        good" for a tunnel that had moved. The API is the source of truth.
        """
        if self.api is None or not self.tags:
            return self.active
        try:
            now = self.api.current()
        except Exception:                                # noqa: BLE001
            return self.active
        if now in self.tags:
            i = self.tags.index(now)
            if i != self.active:
                # an outside change is not a gozar swap; don't count it as one
                self.active = i
                self.fails = 0
        return self.active

    # ── liveness ──
    def probe(self, i: int | None = None) -> int | None:
        """Latency through node `i` (default: the live one); None = dead."""
        i = self.active if i is None else i
        if not (0 <= i < len(self.tags)):
            return None
        if self.api is None or not self.tags[i]:
            return None
        ms = self.api.delay(self.tags[i], self.probe_url, self.probe_timeout_ms)
        self.latency[i] = ms
        return ms

    def note_failure(self) -> bool:
        self.fails += 1
        return self.fails >= self.fail_streak

    def failover(self) -> int | None:
        """Promote the next node that actually answers. None if none does."""
        self.sync()
        n = len(self.recs)
        for off in range(1, n):
            cand = (self.active + off) % n
            if self.probe(cand) is None:
                continue
            if self.go(cand, manual=False):
                return cand
        return None

    # ── display ──
    def status_line(self) -> str:
        from .. import display as D
        live = self.label(self.active) if self.recs else "no node"
        # the node that was live when the session began is worth naming: a
        # automatic failover while the user was away should be visible, not
        # inferred from a counter
        began = getattr(self, "initial", self.active)
        if began != self.active and self.recs:
            live += "   " + D.c(D.GRY, f"(was {began + 1}/{len(self.recs)})")
        up = D._dur(time.monotonic() - self.started)
        return (f"  {D.c(D.GRN, '●')} {live}   "
                f"{D.c(D.GRY, f'{self.active + 1}/{len(self.recs)}')}  "
                + (D.c(D.GRY, f"swap {self.swaps} · failover {self.failovers} · ")
                   if (self.swaps or self.failovers) else "")
                + D.c(D.GRY, f"up {up}"))


# ────────────────────────── runtime ──────────────────────────
def delete_from_pool(data_dir, ident=None, raw=None) -> bool:
    """Remove one node from state.json + the pool lists (2.9.7, Ctrl+D).

    An explicit user decision — mirrors pick's `d` (golden included: this is
    the user expelling a node, not automation pruning). Lists refresh with
    their current sizes preserved so one deletion cannot shrink a big pool
    to the default quota. Returns True if the node was pooled.

    Matching: state keys are ident(parse(raw)) from discovery time, while a
    live record dict has no uuid/password fields to re-derive that hash
    from (the D18 stale-key trap) — so `raw` is the reliable join: pass
    both, ident first, raw as the fallback that always lands.
    """
    sp = Path(data_dir) / "state.json"
    state = store.load(sp)
    key = ident if ident in state else None
    if key is None and raw:
        key = next((k for k, r in state.items() if r.get("raw") == raw), None)
    if key is None:
        return False
    del state[key]
    store.save(sp, state)
    cfgq: dict = {}
    for _gk, _fn in (("best_n", "best.txt"), ("bak_n", "bak.txt")):
        try:
            _n = sum(1 for _ln in (Path(data_dir) / _fn).read_text(
                encoding="utf-8", errors="ignore").splitlines()
                if _ln.strip() and not _ln.startswith("#"))
        except Exception:                            # noqa: BLE001
            _n = 0
        if _n:
            cfgq[_gk] = _n
    out.refresh_pool(Path(data_dir), state, cfgq)
    return True


async def run_swap(data_dir: Path, mode: str = "proxy", port: int = 2080,
                   recs=None, selected: int = 3, max_ms: int = 1500,
                   auto_failover: bool = True, keys: bool = True,
                   probe_every: float = 5.0, fail_streak: int = 2,
                   source: str = "best", allow_no_target: bool = False,
                   quic_block: bool = False):
    """One tun = N live nodes behind a selector, tunable while it runs.

    `recs` may be given (the caller already picked); otherwise the pool is read
    from the data dir with the same rules `connect` uses.

    Layout: `selected` nodes (default 3) form the working set — the one carrying
    traffic plus the standbys kept ready. Every standby answers a real request
    through its own outbound before it is allowed to become the active node, so
    the pool is *connected* standbys, not a list of hopes.
    """
    if recs is None:
        state = store.load(data_dir / "state.json")
        best_r = store.best(state, 200, require_target=True)
        best_ids = {store.ident(r) for r in best_r}
        bak_r = store.backup(state, 200, require_target=True, exclude=best_ids)
        gen_r = store.general(state, 200,
                              exclude=best_ids | {store.ident(r) for r in bak_r})
        if source == "bak":
            recs = bak_r or gen_r
        elif source == "gen":
            recs = gen_r
        elif source == "all":
            recs = list(best_r) + list(bak_r) + list(gen_r)
        else:
            recs = best_r or bak_r
            if not recs and gen_r:
                if allow_no_target:
                    log.warning("No target-OK nodes — falling back to 'gen' "
                                "(%d alive nodes that did NOT pass the targets).",
                                len(gen_r))
                    recs = gen_r
                else:
                    log.error("No target-OK nodes available (%d 'gen' nodes exist "
                              "but they did not pass your targets).", len(gen_r))
                    log.info("Run `gozar check` / `gozar discover`, or connect "
                             "with `gozar swap --from gen`.")
                    return 4
    if not recs:
        log.error("No working nodes available. Run `gozar discover` first.")
        return 2

    # the ceiling: a node slower than `max_ms` is not a candidate for the live
    # slot, but the list keeps it as a last resort so a slow line still connects
    ranked = sorted(recs, key=lambda r: (r.get("latency") or 99999))
    fast_pool = [r for r in ranked
                 if (r.get("latency") or 99999) <= max_ms] or ranked[:1]
    keep_n = max(1, int(selected or 1))
    work_set = fast_pool[:keep_n]
    rest = [r for r in ranked if r not in work_set]
    recs = work_set + rest

    api_port = pick_api_port(port)
    api_secret = os.urandom(8).hex()
    sb_cfg, usable, default = build_swap_config(
        recs, port=port, mode=mode, api_port=api_port, api_secret=api_secret,
        quic_block=quic_block)
    if sb_cfg is None or not usable:
        log.error("Could not build a swap config from the stored nodes.")
        return 2

    cfg_path = data_dir / "swap.json"
    cfg_path.write_text(json.dumps(sb_cfg, ensure_ascii=False, indent=1),
                        encoding="utf-8")
    api = ClashApi(api_port, api_secret)
    pool = SwapPool(usable, api=api, tags=[f"s{i}" for i in range(len(usable))],
                    fail_streak=fail_streak)

    if mode == "tun" and os.geteuid() != 0:
        log.warning("TUN mode requires root: sudo -E gozar swap --mode tun")

    print("=" * 64)
    print(f"  swap mode · {len(usable)} node(s) behind one port · "
          f"{len(work_set)} kept ready")
    if mode == "proxy":
        print(f"  Local proxy: socks5://127.0.0.1:{port}  /  http://127.0.0.1:{port}")
    else:
        print("  TUN mode: all system traffic is routed through the tunnel")
    print(f"  Config: {cfg_path}   ·   control API: 127.0.0.1:{api_port}")
    print(_display.key_hints([("Ctrl+N", "next"), ("Ctrl+P", "previous"),
                                ("Ctrl+D", "delete this node"),
                                ("s", "status"), ("Ctrl+C", "quit")]))
    if auto_failover:
        print(f"  Auto-failover: {fail_streak} failed probes in a row → next live node")
    print("=" * 64)

    proc = await runner.launch_singbox(cfg_path, merge_stderr=True)

    stop = asyncio.Event()
    _sigint_seen: list[int] = []

    def _signal(*_):
        if _sigint_seen:
            try:
                if proc.returncode is None:
                    proc.kill()
            except Exception:                            # noqa: BLE001
                pass
            os._exit(130)
        _sigint_seen.append(1)
        stop.set()

    if sys.platform != "win32":
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, _signal)

    async def pump():
        assert proc.stdout is not None
        while True:
            line = await proc.stdout.readline()
            if not line:
                break
            sys.stdout.write("[sing-box] " + line.decode("utf-8", "ignore"))

    pump_task = asyncio.create_task(pump())

    # the control API is up a beat after the process starts
    ready = await asyncio.get_running_loop().run_in_executor(None, api.ready)
    if not ready:
        log.warning("control API did not answer on 127.0.0.1:%s — swap keys "
                    "and auto-failover are unavailable for this run", api_port)
        pool.api = None
    else:
        # sing-box persists the selector choice in its cache_file, so a new
        # session can silently start on the node picked LAST time (seen live:
        # `default: s0` yet the pool came up on #6). Nothing here should inherit
        # a decision from a previous run: select the best node explicitly, and
        # never report a stale one as if the run had chosen it.
        try:
            loop = asyncio.get_running_loop()
            now = await loop.run_in_executor(None, api.current)
            if now in pool.tags and pool.tags.index(now) != 0:
                await loop.run_in_executor(None, api.select, pool.tags[0])
            pool.active = 0
            pool.initial = 0
        except Exception:                                # noqa: BLE001
            pass
        print(pool.status_line(), flush=True)

    async def do_swap(step: int = 1, manual: bool = True):
        target = (pool.manual_next() if step > 0 else pool.manual_prev()) \
            if manual else pool.failover()
        if target is None:
            log.warning("no other node could be promoted — staying on %s",
                        pool.label(pool.active))
            return
        tag = "manual" if manual else "failover"
        print(f"  {tag} → {pool.label(pool.active)}", flush=True)
        print(pool.status_line(), flush=True)

    async def do_delete_current():
        """Ctrl+D: expel the live node from the pool, land on the next."""
        if not pool.recs:
            return
        pool.sync()
        i = pool.active
        label = pool.label(i)
        _rec = pool.recs[i]
        _cfgd = parser.parse(_rec.get("raw", ""))
        ident = store.ident(_cfgd) if _cfgd else store.ident(_rec)
        loop = asyncio.get_running_loop()
        removed = await loop.run_in_executor(
            None, delete_from_pool, data_dir, ident, _rec.get("raw"))
        if not removed:
            print(f"  {label} is not in state.json (ephemeral rec) — "
                  f"cannot delete it from the pool", flush=True)
            return
        del pool.recs[i]
        if i < len(pool.tags):
            del pool.tags[i]
        pool.latency.clear()          # indices shifted; watchdog re-probes
        print(f"  deleted {label} from the pool", flush=True)
        if not pool.recs:
            print("  pool empty — ending session", flush=True)
            stop.set()
            return
        target = i if i < len(pool.recs) else 0
        if not pool.go(target, manual=True):
            if pool.failover() is None:
                pool.active = target
                print("  no node could be activated — Ctrl+N/Ctrl+P to move, "
                      "or Ctrl+C to quit", flush=True)
        print(pool.status_line(), flush=True)

    def on_key(k: str):                              # ui/keys.py key names
        if k in ("ctrl+n", "n"):
            asyncio.ensure_future(do_swap(1))
        elif k in ("ctrl+p", "p"):
            asyncio.ensure_future(do_swap(-1))
        elif k == "ctrl+d":                          # 2.9.7: delete + next
            asyncio.ensure_future(do_delete_current())
        elif k in ("s", " ", "enter"):
            print(pool.status_line(), flush=True)
        elif k == "ctrl+c":
            stop.set()

    reader = KeyReader(asyncio.get_running_loop(), on_key)
    if keys and not reader.start():
        if sys.stdin.isatty():
            log.info("keys unavailable on this platform — swap with "
                     "`gozar status` from another terminal")

    async def watchdog():
        """The live node is re-proved through the tunnel, not by a ping."""
        loop = asyncio.get_running_loop()
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=probe_every)
                break
            except asyncio.TimeoutError:
                pass
            if pool.api is None:
                continue
            await loop.run_in_executor(None, pool.sync)
            ms = await loop.run_in_executor(None, pool.probe)
            if ms is not None:
                pool.fails = 0
                continue
            if auto_failover and pool.note_failure():
                print(f"  probe failed {pool.fails}× on {pool.label(pool.active)}"
                      f" → looking for a live node", flush=True)
                cand = await loop.run_in_executor(None, pool.failover)
                if cand is None:
                    print("  no live node answered — keeping the current one "
                          "and retrying", flush=True)
                else:
                    print(pool.status_line(), flush=True)

    wd_task = asyncio.create_task(watchdog())

    wait_task = asyncio.create_task(proc.wait())
    stop_task = asyncio.create_task(stop.wait())
    done, pending = await asyncio.wait(
        {wait_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)

    reader.stop()
    wd_task.cancel()
    if stop_task in done and proc.returncode is None:
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=5)
        except asyncio.TimeoutError:
            proc.kill()
    for t in pending:
        t.cancel()
    try:
        await asyncio.wait_for(pump_task, timeout=2)
    except (asyncio.TimeoutError, asyncio.CancelledError):
        pump_task.cancel()
    print(f"  swap session ended · {pool.swaps} swap(s), "
          f"{pool.failovers} failover(s) · live node: {pool.label(pool.active)}")
    return 0

