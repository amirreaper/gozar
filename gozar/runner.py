"""Build and run a temporary sing-box instance to test one config."""
# (English-only; kept for clarity)
from __future__ import annotations
import asyncio
import json
import logging
import shutil
import socket
import tempfile
import time
from pathlib import Path
from typing import Optional

from .engines import find_binary

log = logging.getLogger("gozar.core")


def _mk_workdir(prefix: str) -> Path:
    """Private per-call sing-box work dir (2.9.0). tempfile.mkdtemp is
    0700 + uniquely named — unlike the old shared /tmp/sbtest, whose
    config files (outbound UUIDs/passwords) sat world-readable under a
    predictable name and collided between concurrent runs."""
    return Path(tempfile.mkdtemp(prefix=prefix))


def _rm_workdir(d) -> None:
    """Remove a dir _mk_workdir created — and provably only such a dir:
    the parent must be the temp dir and the name must carry our prefix,
    so a programming error here can never delete an unrelated path."""
    try:
        pth = Path(d)
    except Exception:                                # noqa: BLE001
        return
    if (pth.parent == Path(tempfile.gettempdir())
            and pth.name.startswith(("gozar-sbtest-", "gozar-carrier-"))):
        shutil.rmtree(pth, ignore_errors=True)

# Resolved lazily; resolved at first use so that `--help` and list/status
# still work without sing-box installed.
_SINGBOX_PATH: Path | None = None


def singbox_path() -> Path:
    global _SINGBOX_PATH
    if _SINGBOX_PATH is None:
        found = find_binary("sing-box")
        if found is None:
            raise FileNotFoundError(
                "sing-box binary not found. Install it with `bash install.sh`, "
                "place it in ./engines/, or install it system-wide."
            )
        _SINGBOX_PATH = found
    return _SINGBOX_PATH


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def free_port_at(start: int, tries: int = 50) -> int:
    """First bindable loopback port at/after `start` (2.9.2 canonical).

    A busy 2080 (leftover browser proxy, a second gozar, anything) must
    never be a hard error: step 2080 -> 2081 -> ... and say so (2.8.0).
    Distinct from free_port() above, which returns a random ephemeral
    port for one-off test instances: this one starts where the USER
    asked and only moves when that port is taken.
    """
    for cand in range(int(start), int(start) + tries):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", cand))
            return cand
        except OSError:
            continue
        finally:
            s.close()
    return int(start)


async def launch_singbox(config_path, *, quiet: bool = False,
                         merge_stderr: bool = False):
    """Spawn `sing-box run -c <config>` \u2014 the ONE launch site (2.9.2).

    Before this, five places built the same subprocess call by hand
    (test batch, single test, connect, swap, carrier) and each had to
    remember its own stdout/stderr wiring:
      quiet=True        -> DEVNULL/DEVNULL   (carrier: silent server)
      merge_stderr=True -> PIPE/STDOUT       (connect/swap: pump the log)
      default           -> PIPE/PIPE         (tests: read stderr on failure)
    """
    if quiet:
        out = err = asyncio.subprocess.DEVNULL
    elif merge_stderr:
        out, err = asyncio.subprocess.PIPE, asyncio.subprocess.STDOUT
    else:
        out = err = asyncio.subprocess.PIPE
    return await asyncio.create_subprocess_exec(
        str(singbox_path()), "run", "-c", str(config_path),
        stdout=out, stderr=err)


DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


def _prefix(addr: str) -> str:
    """sing-box wants a netip.Prefix: `172.16.0.2` must become `172.16.0.2/32`.

    Share links ship the bare address; without the mask the engine refuses the
    whole config ("cannot unmarshal array into ... netip.Prefix"), which would
    look like a dead node.
    """
    a = str(addr).strip()
    if not a or "/" in a:
        return a
    return a + ("/128" if ":" in a else "/32")


def build_endpoint(cfg: dict, tag: str = "proxy") -> dict:
    """Sing-box ENDPOINT form (used by wireguard, which is not an outbound).

    Verified against sing-box 1.14: a `wireguard` object inside `outbounds` is
    rejected ("unknown field server"); it must live in `endpoints` with the peer
    described as a list. `local_address` is the tunnel IP the pool handed us.
    """
    peers = [{
        "address": cfg["server"],
        "port": int(cfg["server_port"]),
        "public_key": cfg["peer_public_key"],
        "allowed_ips": ["0.0.0.0/0", "::/0"],
    }]
    if cfg.get("reserved"):
        peers[0]["reserved"] = list(cfg["reserved"])
    if cfg.get("keepalive"):
        peers[0]["persistent_keepalive_interval"] = int(cfg["keepalive"])
    return {
        "type": "wireguard", "tag": tag,
        "address": [_prefix(a) for a in (cfg.get("local_address") or ["172.16.0.2/32"])],
        "private_key": cfg["private_key"],
        "peers": peers,
        "mtu": int(cfg.get("mtu") or 1280),
    }


def uses_endpoint(cfg: dict) -> bool:
    """True for protocols that sing-box models as an endpoint, not an outbound."""
    return cfg.get("type") == "wireguard"


def build_outbound(cfg: dict, tag: str = "proxy", up_mbps=None, down_mbps=None) -> dict:
    """Build a sing-box outbound from a standard config dict."""
    from .parser import VALID_UTLS_FP
    t = cfg["type"]
    out: dict = {
        "type": t, "tag": tag,
        "server": cfg["server"], "server_port": int(cfg["server_port"]),
    }
    if t == "vless":
        out["uuid"] = cfg["uuid"]
        if cfg.get("flow"):
            out["flow"] = cfg["flow"]
    elif t == "vmess":
        out["uuid"] = cfg["uuid"]
        out["security"] = cfg.get("security", "auto")
        out["alter_id"] = int(cfg.get("alter_id", 0) or 0)
    elif t == "trojan":
        out["password"] = cfg["password"]
    elif t == "hysteria2":
        out["password"] = cfg.get("password", "")
        out["up_mbps"] = 30 if up_mbps is None else up_mbps
        out["down_mbps"] = 80 if down_mbps is None else down_mbps
        if cfg.get("obfs"):
            out["obfs"] = cfg["obfs"]
    elif t == "tuic":
        out["uuid"] = cfg["uuid"]
        out["password"] = cfg.get("password", "")
        if cfg.get("congestion_control"):
            out["congestion_control"] = cfg["congestion_control"]
        if cfg.get("udp_relay_mode"):
            out["udp_relay_mode"] = cfg["udp_relay_mode"]
    elif t == "shadowsocks":
        out["method"] = cfg["method"]
        out["password"] = cfg["password"]
    elif t == "anytls":
        out["password"] = cfg["password"]
    if cfg.get("tls"):
        tls = dict(cfg["tls"])
        if t in ("hysteria2", "tuic"):
            # QUIC protocols in sing-box do not support uTLS
            tls.pop("utls", None)
        elif isinstance(tls.get("utls"), dict):
            fp = tls["utls"].get("fingerprint", "chrome")
            if fp not in VALID_UTLS_FP:
                tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
                if fp == "unsafe":
                    tls["insecure"] = True
        out["tls"] = tls
    if cfg.get("transport"):
        out["transport"] = cfg["transport"]
    return out


def build_config(cfg: dict, local_port: int, up_mbps=None, down_mbps=None,
                 carrier_cfg: dict | None = None) -> dict:
    """Full sing-box config for testing a single entry (`carrier_cfg` detours
    the node's outbound through the carrier, as in build_batch_config)."""
    inbound = {"type": "mixed", "tag": "in",
               "listen": "127.0.0.1", "listen_port": local_port}
    _carrier_out = ([build_outbound(carrier_cfg, "carrier")]
                    if carrier_cfg is not None else [])
    if uses_endpoint(cfg):
        _ep = build_endpoint(cfg, "target")
        if carrier_cfg is not None:
            _ep["detour"] = "carrier"
        return {
            "log": {"disabled": True, "timestamp": False},
            "inbounds": [inbound],
            "endpoints": [_ep],
            "outbounds": _carrier_out + [{"type": "direct", "tag": "direct"}],
            "route": {"final": "target"},
        }
    out = build_outbound(cfg, "target", up_mbps=up_mbps, down_mbps=down_mbps)
    if carrier_cfg is not None:
        out["detour"] = "carrier"
    return {
        "log": {"disabled": True, "timestamp": False},
        "inbounds": [inbound],
        "outbounds": [out] + _carrier_out + [{"type": "direct", "tag": "direct"}],
        "route": {"final": "target"},
    }


async def _wait_port_ready(port: int, proc, max_wait: float = 1.2) -> bool:
    """Wait until sing-box binds 127.0.0.1:port or exits early."""
    deadline = time.monotonic() + max(0.3, max_wait)
    while time.monotonic() < deadline:
        if proc.returncode is not None:
            return False
        try:
            _, w = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port), timeout=0.15)
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass
            return True
        except Exception:
            await asyncio.sleep(0.04)
    return proc.returncode is None


# Does the TARGET itself serve a JavaScript shell even when fetched directly,
# with no tunnel involved? Cached per process. This is the difference between
# "the node was shown a wall" (the node's problem, or Google's throttling) and
# "everyone is shown a wall" (single-page-app targets: arena.ai, most React
# dashboards). In the second case no HTTP-only client can prove rendering, so
# the honest criterion is that the host ANSWERED — and target_ok must not be
# permanently false for every node in the pool, which is what made a working
# line look like it had no working node at all.
_SHELL_TARGETS: dict[str, bool] = {}


async def target_is_shell(url: str, ua: str, verify_ssl: bool) -> bool:
    if not url:
        return False
    if url in _SHELL_TARGETS:
        return _SHELL_TARGETS[url]
    from .checker import classify_body
    verdict = False
    try:
        import aiohttp
        timeout = aiohttp.ClientTimeout(total=12)
        async with aiohttp.ClientSession(timeout=timeout) as s:
            async with s.get(url, headers={"User-Agent": ua},
                             ssl=(None if verify_ssl else False)) as r:
                body = await r.read()
                verdict = classify_body(r.status, body, dict(r.headers)) == "js_shell"
    except Exception as e:  # noqa: BLE001
        log.debug("target profile failed for %s (%s) — assuming a normal page", url, e)
        return False          # not cached: a transient failure must not stick
    _SHELL_TARGETS[url] = verdict
    if verdict:
        log.warning("Target %s serves a JavaScript shell on a DIRECT fetch too — "
                    "it is a single-page app, so no HTTP-only client can prove "
                    "the page rendered. For this target, target-ok means the "
                    "host answered over the tunnel (set shell_target_ok=false "
                    "in config to demand a rendered page anyway).", url)
    return verdict


async def _test_via_socks(local_port: int, url: str, timeout: float,
                          ua: str, verify_ssl: bool,
                          max_body: int | None = None) -> tuple[int, bytes, dict]:
    import aiohttp
    from .checker import browser_headers
    eff_ua = DEFAULT_UA if (not ua or ua == "Mozilla/5.0") else ua
    timeout_obj = aiohttp.ClientTimeout(total=timeout)
    headers = browser_headers(eff_ua)
    try:
        from aiohttp_socks import ProxyConnector
        connector = ProxyConnector.from_url(
            f"socks5://127.0.0.1:{local_port}", rdns=True, ssl=verify_ssl, limit=2)
        proxy_url = None
    except ImportError:
        # sing-box inbound is "mixed" (accepts both SOCKS5 and HTTP CONNECT proxy),
        # so native aiohttp HTTP proxy works with zero extra dependencies!
        connector = aiohttp.TCPConnector(ssl=verify_ssl, limit=2)
        proxy_url = f"http://127.0.0.1:{local_port}"
    try:
        async with aiohttp.ClientSession(connector=connector, timeout=timeout_obj,
                                         headers=headers) as s:
            async with s.get(url, proxy=proxy_url, allow_redirects=True) as resp:
                if max_body:
                    # capped read: stop after max_body bytes instead of
                    # waiting for the WHOLE body inside the total timeout
                    # (a browser needs headers + first bytes; see
                    # TARGET_READ_CAP). Abandoning the stream early is fine:
                    # the verdict never needed the tail.
                    _chunks, _total = [], 0
                    while _total < max_body:
                        _chunk = await resp.content.read(65536)
                        if not _chunk:
                            break
                        _chunks.append(_chunk)
                        _total += len(_chunk)
                    body = b"".join(_chunks)[:max_body]
                else:
                    body = await resp.read()
                return resp.status, body, dict(resp.headers)
    finally:
        await connector.close()


async def _read_prefix(resp, deadline_s: float, cap: int):
    """Read up to `cap` bytes from a response whose HEADERS have arrived.

    Returns (body_prefix, complete_eof, timed_out). A stall mid-body is
    NOT an exception: the caller already owns the status, and '200 +
    partial body' is exactly what a slow line delivers for a healthy
    tunnel (round 13 — the old resp.read() inside one total timeout
    discarded the status and reported a dead target)."""
    chunks: list[bytes] = []
    total = 0
    complete = False
    timed = False
    cap = max(0, int(cap))
    loop = asyncio.get_running_loop()
    end = loop.time() + max(0.0, float(deadline_s))
    try:
        while total < cap:
            remain = end - loop.time()
            if remain <= 0:
                timed = True
                break
            try:
                chunk = await asyncio.wait_for(
                    resp.content.read(65536), timeout=remain)
            except (asyncio.TimeoutError, TimeoutError):
                timed = True
                break
            if not chunk:
                complete = True
                break
            chunks.append(chunk)
            total += len(chunk)
    except Exception:  # noqa: BLE001 — reset mid-body is still partial evidence
        timed = True
    return b"".join(chunks)[:cap], complete, timed


async def _fetch_timed(port, url, ua, verify_ssl, total_timeout, body_cap):
    """Verdict fetch through the local SOCKS port (port falsy = direct).

    Returns dict(status, headers, body, complete, timed_out, ms_headers,
    ms_total, error). status is not None iff the HEADERS arrived — that,
    not a finished body, is what a target/page verdict is made of. The
    body is read with a cap inside the same total deadline; running out
    of deadline during the body returns the prefix with timed_out=True
    instead of raising (see _read_prefix)."""
    import aiohttp
    from .checker import browser_headers
    eff_ua = DEFAULT_UA if (not ua or ua == "Mozilla/5.0") else ua
    start = time.monotonic()
    out = {"status": None, "headers": {}, "body": b"", "complete": False,
           "timed_out": False, "ms_headers": None, "ms_total": 0.0,
           "error": None}
    if port:
        try:
            from aiohttp_socks import ProxyConnector
            connector = ProxyConnector.from_url(
                f"socks5://127.0.0.1:{int(port)}", rdns=True,
                ssl=verify_ssl, limit=2)
            proxy_url = None
        except ImportError:
            # sing-box inbound is "mixed": native HTTP proxy works too.
            connector = aiohttp.TCPConnector(ssl=verify_ssl, limit=2)
            proxy_url = f"http://127.0.0.1:{int(port)}"
    else:
        connector = aiohttp.TCPConnector(ssl=verify_ssl, limit=2)
        proxy_url = None
    total_timeout = max(0.5, float(total_timeout))
    try:
        to = aiohttp.ClientTimeout(total=total_timeout)
        async with aiohttp.ClientSession(
                connector=connector, timeout=to,
                headers=browser_headers(eff_ua)) as s:
            async with s.get(url, proxy=proxy_url,
                             allow_redirects=True) as resp:
                out["status"] = resp.status
                out["headers"] = dict(resp.headers)
                out["ms_headers"] = (time.monotonic() - start) * 1000.0
                remain = total_timeout - (time.monotonic() - start)
                body, complete, timed = await _read_prefix(
                    resp, max(0.05, remain), int(body_cap))
                out["body"] = body
                out["complete"] = complete
                out["timed_out"] = timed
    except asyncio.CancelledError:
        raise
    except Exception as e:  # noqa: BLE001
        if out["status"] is None:
            out["error"] = str(e)[:160] or type(e).__name__
        else:
            out["timed_out"] = True
    finally:
        out["ms_total"] = (time.monotonic() - start) * 1000.0
        try:
            await connector.close()
        except Exception:  # noqa: BLE001
            pass
    return out


def _normalize_targets(target_url) -> list[str]:
    if target_url is None:
        return []
    if isinstance(target_url, str):
        return [target_url] if target_url.strip() else []
    return [u for u in target_url if u and str(u).strip()]


# How much of a target body the verdict needs. The OLD probe read the FULL
# body inside target_timeout: through a slow/filtered path (measured via
# three slow carrier nodes chained in front of the candidates, round 10) a
# 266KB Wikipedia body alone ate 8-12s and flipped good nodes to
# target-fail on timeout, while a browser renders from the first bytes.
# 128KB keeps shell classification honest (Google's JS wall is ~93KB).
TARGET_READ_CAP = 128 * 1024


def _target_verdict_ok(status, sec, reached, canary, body_bytes=0,
                       complete=False, timed_out=False, min_bytes=0) -> bool:
    """One target's verdict.

    ok = the target REALLY answered over the tunnel with a usable response:
    a served page (2xx/3xx, sec "ok"), a canary 204, or a HOST REFUSAL
    (403/429/503 with a real server answer). A refusal is not a tunnel
    failure: measured round 10, Wikimedia Varnish 403s cloud exits for our
    probe's TLS fingerprint while curl/a real browser from the SAME exit
    gets 200 — counting that as node failure failed every target at once
    and dumped browsing-fine nodes in gen ("0 target-ok" while they pass
    manually). Timeouts/errors and unexpected JS shells still fail.

    Body evidence (2.7.3): HEADERS alone are no longer a verdict. When the
    caller supplies `min_bytes` (the line-derived read cap), a served/refused
    answer only counts if the body reached EOF or streamed at least
    `min_bytes` inside the deadline — a headers-then-stall/reset answer is
    exactly the "target-ok but nothing renders" shape from the field report.
    Old callers that pass no evidence keep the legacy status-only reading.
    """
    if canary and status == 204:
        basic = True
    elif reached and sec == "ok":
        basic = True
    else:
        basic = bool(reached and status in (403, 429, 503)
                     and sec in ("blocked", "cf_block", "http_429", "http_503"))
    if not basic:
        return False
    if min_bytes and not (complete or (body_bytes or 0) >= min_bytes):
        return False
    return True


def _is_light_target(url: str) -> bool:
    """Canary/light targets carry no meaningful body: 204 or nothing.
    Their verdict is the status line alone, so they get a small body cap
    and a short deadline; everything else is a 'heavy' target whose body
    prefix is evidence (page content), read under the derived cap."""
    u = url or ""
    return ("generate_204" in u) or u.rstrip("/").endswith("/204")


async def _probe_exit_ip(port: int, exit_urls, timeout: float, ua: str,
                         verify_ssl: bool) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """Fetch the observed public exit IP through the tunnel. Returns (ip, loc, colo).

    Probes race instead of walking in order: sequentially, a node whose first
    six exit services are unreachable burned ~6 x timeout inside every single
    test before giving up (and the page/target verdicts waited behind it).
    First success wins; the rest are cancelled.
    """
    from .checker import parse_exit_info, decode_body
    urls = [u for u in (exit_urls or []) if u]
    if not urls:
        return None, None, None

    async def _one(u):
        try:
            status, body, _ = await asyncio.wait_for(
                _test_via_socks(port, u, timeout, ua, verify_ssl), timeout=timeout + 2)
            if not (200 <= status < 400):
                return None, None, None
            return parse_exit_info(decode_body(body))
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            return None, None, None

    tasks = [asyncio.ensure_future(_one(u)) for u in urls]
    try:
        pending = set(tasks)
        while pending:
            done, pending = await asyncio.wait(
                pending, timeout=timeout + 2,
                return_when=asyncio.FIRST_COMPLETED)
            if not done:
                break
            for t in done:
                try:
                    ip, loc, colo = t.result()
                except Exception:  # noqa: BLE001
                    ip, loc, colo = None, None, None
                if ip:
                    return ip, loc, colo
        return None, None, None
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()


async def _probe_socks_port(port: int, echo_url: str, targets: list[str],
                            timeout: float, target_timeout: float,
                            ua: str, verify_ssl: bool,
                            exit_urls=None, own_ip: str | None = None,
                            verify_exit: bool = True, page_urls=None,
                            shell_target_ok: bool = True,
                            retry_once: bool = False,
                            load_proof: bool = False,
                            load_deadline: float = 20.0,
                            load_min_bytes: int = 100000,
                            load_probe_url: str = "https://www.google.com/",
                            page_require_body: bool = False,
                            line_params=None) -> dict:
    """Run Echo + Exit-IP-proof + Page-proof + Target HTTP checks over a live
    local SOCKS5 port.

    The page proof exists because a `generate_204`-style answer can come from a
    transparent interceptor while the node itself carries nothing: such a node
    passed the old tester and then showed nothing in a browser.

    `retry_once` (stored-node paths only: check, known re-check, pick verify):
    a TRANSPORT failure (timeout/reset/DNS) of the echo, page or a target
    fetch is retried once, briefly, inside the same tunnel. One dropped burst
    on a noisy line made a working node fail every stage at once while a
    browser — which retries constantly — connected fine. HTTP ANSWERS are
    never retried: a 429/403 is a verdict about that exit, not about packet
    loss, and re-asking the same exit changes nothing.
    """
    from .checker import _parse_ip, classify_body, decode_body
    _lp = line_params or {}
    result = {"alive": False, "exit_ip": None, "latency": None,
              "target_ok": None, "targets": {}, "target_status": None,
              "security": None, "error": None, "leak": False,
              "exit_verified": False, "exit_loc": None,
              # page proof: a 204 from a transparent interceptor says nothing.
              # We require one REAL page (headers + body) through the tunnel.
              "page_ok": None, "page_status": None, "page_bytes": 0,
              "page_url": None, "page_ms": None, "page_kbps": None,
              "load_ok": None, "load_reason": None, "load_bytes": 0,
              "load_ms": None, "load_kbps": None, "load_parallel_ok": None}
    start = time.monotonic()
    _echo_attempts = 2 if retry_once else 1
    result["attempts"] = 1
    for _attempt in range(_echo_attempts):
        result["attempts"] = _attempt + 1
        _t0 = time.monotonic()
        try:
            status, body, _ = await asyncio.wait_for(
                _test_via_socks(port, echo_url, timeout, ua, verify_ssl),
                timeout=timeout + 2)
            if 200 <= status < 400:
                result["alive"] = True
                result["error"] = None
                result["latency"] = round((time.monotonic() - _t0) * 1000, 1)
                ip = _parse_ip(decode_body(body))
                if ip:
                    result["exit_ip"] = ip
                break
            result["error"] = f"echo status {status}"
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            result["error"] = str(e)[:160]
        if _attempt + 1 < _echo_attempts:
            await asyncio.sleep(0.5)
    result["echo_attempts"] = result["attempts"]
    if result["attempts"] > 1 and result["alive"]:
        result["echo_retried"] = True

    if not result["alive"]:
        return result

    # Exit-IP proof and target checks run concurrently so verification adds
    # ~0 wall-clock time.
    exit_task = None
    if verify_exit and exit_urls:
        exit_task = asyncio.ensure_future(
            _probe_exit_ip(port, exit_urls, timeout, ua, verify_ssl))

    async def _page():
        """Open one real page through the tunnel (browser UA): verdict on
        HEADERS + first bytes (round 13), body prefix capped by the line
        profile. A page whose headers arrive but whose body crawls past
        the deadline is REACHED with a partial body — it records
        page_ok=False (no list membership) but does not execute the node.

        Also records the page's own throughput estimate (bytes / time).
        With `retry_once` the whole URL list gets a second pass: on a
        lossy line the first pass can die on timeouts alone.
        """
        nonlocal result
        _cap = int(_lp.get("page_body_cap", 256 * 1024))
        _dead = float(_lp.get("page_deadline", target_timeout + 2))
        _urls = list(page_urls or [])
        # 2.7.3: a canary proves nothing about pages. When the list carries any
        # heavy URL, light canaries are skipped entirely — the old default led
        # with generate_204, so "page proof" passed on an empty 204 and never
        # fetched a real page. An all-canary list keeps the legacy reading
        # (doctor already warns that such a config is an echo check).
        _has_heavy = any(not _is_light_target(u) for u in _urls)
        for _pass in range(2 if retry_once else 1):
            for purl in _urls:
                _canary = _is_light_target(purl)
                if _canary and _has_heavy:
                    continue
                _f = await _fetch_timed(port, purl, ua, verify_ssl,
                                        _dead, _cap)
                if _f["status"] is None:
                    continue
                st = _f["status"]
                size = len(_f["body"] or b"")
                result["page_ms"] = round(_f["ms_total"], 1)
                result["page_kbps"] = round(
                    (size / 1024.0) / max((_f["ms_total"] or 1) / 1000.0, 0.05), 1)
                result["page_status"] = st
                result["page_bytes"] = size
                result["page_url"] = purl
                _sec = classify_body(st, _f["body"] or b"", _f["headers"],
                                     truncated=not _f["complete"])
                result["page_security"] = _sec
                # Body evidence: EOF, or a streamed prefix at the cap. Headers
                # + a stalled trickle is `http_reached`, not a loaded page.
                _evidence_ok = bool(_f["complete"] or size >= _cap)
                if _canary:
                    _loaded = bool(st == 204 and _f["complete"])
                else:
                    _loaded = bool(200 <= st < 400 and _sec == "ok"
                                   and size > 0 and _evidence_ok)
                if page_require_body and size == 0:
                    _loaded = False
                result["http_reached"] = True
                result["page_ok"] = _loaded
                if _loaded:
                    return
            if _pass == 0 and retry_once:
                result["page_retried"] = True
                await asyncio.sleep(0.5)
        result["page_ok"] = False

    async def _targets():
        # Round 13: the verdict starts from HEADERS (+ a capped body prefix
        # for classification), never a finished body download. Since 2.7.3 the
        # prefix itself is evidence: a heavy target only counts when its body
        # reached EOF or streamed the full line-derived cap inside the
        # deadline (see _target_verdict_ok). Per-target caps/deadlines come
        # from the line profile when present (light canaries vs heavy pages
        # get different budgets); without a profile the legacy fixed numbers
        # apply. `latency` per target is ms-to-headers (TTFB) — what a browser
        # feels first; `body_ms` keeps the prefix-read time as evidence.
        _parallel_targets = int(_lp.get("test_concurrency", 0) or 0) >= 24
        all_ok = True
        all_reached = True          # did ANY answer come back (2xx..4xx)?
        throttled_any = False
        async def _one_target(turl):
            rec = {"status": None, "security": None, "ok": False}
            _light = _is_light_target(turl)
            _cap = int(_lp.get("target_body_cap_light" if _light
                               else "target_body_cap_heavy", TARGET_READ_CAP))
            _dead = float(_lp.get("target_deadline_light" if _light
                                  else "target_deadline_heavy",
                                  target_timeout + 2))
            _f = await _fetch_timed(port, turl, ua, verify_ssl, _dead, _cap)
            for _attempt in range(1, 2 if retry_once else 1):
                if _f["status"] is not None:
                    break
                await asyncio.sleep(0.5)
                _f = await _fetch_timed(port, turl, ua, verify_ssl,
                                        _dead, _cap)
            if _f["status"] is None:
                # headers never arrived: connect/TLS/timeout before the
                # first byte of answer. THAT is a target failure.
                rec["security"] = "error"
                rec["error"] = _f["error"] or "no answer"
                rec["latency"] = round(_f["ms_total"], 1)
                return rec
            status = _f["status"]
            body = _f["body"] or b""
            sec = classify_body(status, body, _f["headers"],
                                truncated=not _f["complete"])
            rec["status"] = status
            rec["security"] = sec
            rec["latency"] = round(_f["ms_headers"] or 0.0, 1)
            rec["body_ms"] = round(_f["ms_total"], 1)
            rec["bytes"] = len(body)
            rec["complete"] = bool(_f["complete"])
            rec["timed_out"] = bool(_f["timed_out"])
            # `reached` = the host ANSWERED over the tunnel (headers in
            # hand). What the answer MEANS is `sec` (ok / js_shell /
            # http_429 / blocked); whether the tunnel worked is this flag.
            rec["reached"] = bool(
                status is not None and (
                    (200 <= status < 400) or (400 <= status < 500)
                    or status == 503))
            rec["throttled"] = status in (429, 503)
            # a 2xx whose body prefix is a JavaScript bootstrap document:
            # the node reached the host, but the page did not "load" for a
            # plain HTTP client. Evidence, not a byte count.
            rec["shell"] = sec == "js_shell"
            # sustained-body evidence: EOF, or the whole line-derived cap
            # streamed. Headers + stall/reset below the cap = thin, not ok.
            _evidence_ok = bool(_f["complete"] or len(body) >= _cap)
            rec["evidence_ok"] = _evidence_ok
            rec["ok"] = _target_verdict_ok(status, sec, rec["reached"],
                                           _light, body_bytes=len(body),
                                           complete=bool(_f["complete"]),
                                           timed_out=bool(_f["timed_out"]),
                                           min_bytes=0 if _light else _cap)
            rec["refused"] = bool(rec["ok"] and sec != "ok")
            if rec["shell"] and 200 <= (status or 0) < 300 and shell_target_ok:
                # Google's homepage IS a JS shell to every plain HTTP client,
                # and on a filtered line the direct (no-tunnel) baseline fetch
                # cannot prove it — google.com is exactly what is blocked.
                # For google.com a streamed shell + the finalist full-body
                # proof is the honest evidence; other shells still need the
                # direct-fetch baseline (target_is_shell).
                from urllib.parse import urlparse as _urlparse
                _known_shell_host = ((_urlparse(turl).hostname or "")
                                     in ("www.google.com", "google.com"))
                if _evidence_ok and (_known_shell_host
                                     or await target_is_shell(turl, ua,
                                                              verify_ssl)):
                    rec["shell_expected"] = True
                    rec["ok"] = True
            if not _evidence_ok and sec in ("ok", "blocked", "cf_block",
                                            "http_429", "http_503", "js_shell"):
                rec["thin_body"] = not rec["ok"]
            return rec

        # 2.7.5: on FAST lines (derived concurrency >= 24, i.e. kbps >= 400)
        # the targets run concurrently — three sequential header waits were
        # pure latency there. Weak/mid lines keep the sequential order:
        # three heavy fetches at once through a 60KB/s tunnel would push
        # each past its deadline and manufacture thin verdicts.
        if _parallel_targets:
            _recs = await asyncio.gather(*(_one_target(t) for t in targets))
        else:
            _recs = []
            for _t in targets:
                _recs.append(await _one_target(_t))
        for turl, rec in zip(targets, _recs):
            result["targets"][turl] = rec
            if not rec.get("ok"):
                all_ok = False
            if not rec.get("reached"):
                all_reached = False
            if rec.get("throttled"):
                throttled_any = True
        if result["targets"]:
            first = result["targets"][targets[0]]
            result["target_status"] = first["status"]
            result["security"] = first["security"]
            result["target_ok"] = all_ok
            # "usable": the target answered, even if it said 429/403. Kept
            # separate from target_ok so the list can be strict while the
            # live pool is not (that distinction is the whole point of
            # list_mode).
            result["target_reached"] = all_reached
            result["target_throttled"] = throttled_any
            _t0 = result["targets"][targets[0]]
            result["target_shell"] = bool(_t0.get("shell"))
            result["target_bytes"] = _t0.get("bytes")
            ok_lat = [v.get("latency") for v in result["targets"].values()
                      if v.get("ok") and v.get("latency") is not None]
            result["target_latency"] = min(ok_lat) if ok_lat else None

    async def _load_proof():
        """Browser-shape proof for finalists: one REAL payload read TO EOF
        inside a deadline + several parallel small requests. Sequential
        headers-only probes pass on lines where browsers hang (measured
        2026-12-24: on MCI tunnel bodies never complete within 20s; on TCI
        the same node carries 258KB in ~5s). `_test_via_socks` returns only
        on EOF (an exception mid-body loses the bytes), so a pass here means
        the tunnel sustained a full page transfer — the 2.7.3 field report
        ("target-ok, but no real data crossed") is exactly this gate.
        Runs only for alive + page-ok finalists, so its seconds never tax
        the flood."""
        nonlocal result
        med_ok = False
        med_bytes = 0
        med_ms = None
        med_reason = "medium-incomplete"
        med_status = None
        _t = time.monotonic()
        try:
            _st, _bd, _hd = await asyncio.wait_for(
                _test_via_socks(port, load_probe_url, load_deadline, ua, verify_ssl),
                timeout=load_deadline + 2)
            med_status = _st
            med_bytes = len(_bd or b"")
            med_ms = round((time.monotonic() - _t) * 1000)
            _sec = classify_body(_st, _bd or b"", _hd or {})
            _shell_ok = False
            if _sec == "js_shell" and shell_target_ok:
                from urllib.parse import urlparse as _urlparse
                _known_shell_host = ((_urlparse(load_probe_url).hostname or "")
                                     in ("www.google.com", "google.com"))
                _shell_ok = bool(_known_shell_host or await target_is_shell(
                    load_probe_url, ua, verify_ssl))
            med_ok = bool(200 <= _st < 400
                          and (_sec in ("ok",) or _shell_ok)
                          and med_bytes >= load_min_bytes
                          and med_ms <= load_deadline * 1000)
            if not med_ok:
                if not (200 <= _st < 400):
                    med_reason = "medium-status"
                elif _sec == "js_shell" and not _shell_ok:
                    med_reason = "medium-shell"
                elif med_bytes < load_min_bytes:
                    med_reason = "medium-small"
                else:
                    med_reason = "medium-slow"
        except Exception:  # noqa: BLE001 — reset/stall mid-body: incomplete, not ok
            med_ms = round((time.monotonic() - _t) * 1000)
            med_ok = False
            med_reason = "medium-incomplete"

        async def _small(u):
            try:
                _lim = min(load_deadline, 15.0)
                _st, _bd, _hd = await asyncio.wait_for(
                    _test_via_socks(port, u, _lim, ua, verify_ssl),
                    timeout=_lim + 2)
                return bool(200 <= _st < 400
                            and (_bd or _is_light_target(u)))
            except Exception:  # noqa: BLE001
                return False

        _par_urls = ["https://www.gstatic.com/generate_204",
                     "https://example.com/",
                     echo_url or "https://www.google.com/generate_204",
                     "https://en.wikipedia.org/wiki/Main_Page"]
        _res = await asyncio.gather(*(_small(u) for u in _par_urls))
        par_ok = sum(1 for x in _res if x)
        result["load_ms"] = med_ms
        result["load_bytes"] = med_bytes
        result["load_status"] = med_status
        result["load_parallel_ok"] = par_ok
        result["load_kbps"] = round(med_bytes / 1024.0
                                     / max((med_ms or 1) / 1000.0, 0.05), 1)
        if med_ok and par_ok >= 3:
            result["load_ok"] = True
            result["load_reason"] = "ok"
        elif not med_ok:
            result["load_ok"] = False
            result["load_reason"] = med_reason
        else:
            result["load_ok"] = False
            result["load_reason"] = "parallel-low"

    tgt_task = asyncio.ensure_future(_targets()) if targets else None
    page_task = asyncio.ensure_future(_page()) if page_urls else None
    load_task = None
    # 2.7.5: on fast lines the payload proof starts as soon as the page
    # proof lands, overlapped with the targets instead of serialized after
    # them. The VERDICT is unchanged (listing still requires target_ok);
    # only the waiting moves. Weak lines keep the sequential finalist-only
    # proof — speculative payloads there would steal the very bandwidth the
    # targets need to answer in time.
    _speculative = bool(load_proof
                        and int((_lp or {}).get("test_concurrency", 0) or 0) >= 24)
    try:
        if exit_task is not None:
            eip, eloc, _colo = await exit_task
            result["exit_ip"] = eip or result["exit_ip"]
            result["exit_loc"] = eloc
            result["exit_verified"] = bool(eip)
        if page_task is not None:
            await page_task
        if (_speculative and result.get("alive") and result.get("page_ok")):
            load_task = asyncio.ensure_future(_load_proof())
        if tgt_task is not None:
            await tgt_task
    except asyncio.CancelledError:
        for t in (exit_task, tgt_task, page_task, load_task):
            if t is not None and not t.done():
                t.cancel()
        raise

    # ── load proof: browser-shape check for finalists only ──
    # Finalist = alive + real page + targets not failed. A target-failed node
    # never pays for the payload proof (it cannot enter the lists anyway);
    # a target-ok node ALWAYS pays for it when load_proof is on.
    if load_task is not None:
        await load_task
    elif (load_proof and result.get("alive") and result.get("page_ok")
            and result.get("target_ok") is not False):
        await _load_proof()

    # ── tunnel proof verdict ──
    # Exit IP identical to this machine's own public IP means the traffic never
    # crossed the node (transparent interception / direct leak): reject it, or a
    # dead node gets reported as "alive and fast".
    # ── liveness gate: echo alone is not proof of a working tunnel ──
    # A node counts as ALIVE (eligible for gen) only when it really carried
    # HTTP both ways. Without this, `bot pick` offered nodes that answered a
    # 204 but opened no page — exactly the "100 nodes, none of them connect" report.
    if result.get("alive") and page_urls:
        if not result.get("page_ok"):
            st = result.get("page_status")
            # Distinguish three different failures; they used to share one
            # message, which is why a 429 from a rate-limiting host looked like a
            # dead node:
            #   429 / 503   the host is throttling this exit IP (datacenter
            #               ranges are refused) — the node is FINE for the web,
            #               it just cannot pass THIS url. Let the targets decide.
            #   403         a plain block/challenge (Cloudflare). Traffic did
            #               arrive; keep it as evidence, not as proof.
            #   none        the request produced nothing at all -> dead.
            #   round 13: HEADERS arrived (any status) = the tunnel carried
            #   HTTP both ways, even if the body then stalled past the
            #   deadline. The old gate executed such nodes as "dead" on
            #   slow lines; now page_ok=False keeps them out of the lists
            #   (verdict() = no_page) while alive stays honest.
            _throttled = st in (429, 503)
            result["page_throttled"] = bool(_throttled)
            if not result.get("http_reached"):
                result["alive"] = False
                result["target_ok"] = False
                result["security"] = "no_page"
            _what = "a throttled" if _throttled else "no real"
            _why = (" (the host is rate-limiting this exit IP, not a dead node)"
                    if _throttled else "")
            result["error"] = (result.get("error") or
                               f"page proof failed (status={st}, "
                               f"{result.get('page_bytes')}B) — node answered but "
                               f"carried {_what} page{_why}")
    if verify_exit and own_ip and result.get("exit_verified"):
        if result["exit_ip"] == own_ip:
            result["leak"] = True
            result["alive"] = False
            result["target_ok"] = False
            result["security"] = "leak"
            result["error"] = (f"exit IP {result['exit_ip']} == own line IP "
                               f"(traffic never entered the tunnel)")
    return result


def build_batch_config(cfgs: list[dict], ports: list[int], up_mbps=None, down_mbps=None,
                       carrier_cfg: dict | None = None) -> dict:
    """Build a single multi-inbound sing-box config to test N nodes in one process.

    `carrier_cfg` (2.7.6 via-carrier mode): every node's outbound detours
    through the carrier — the node server is reached FROM the carrier, so
    servers this line cannot dial directly become testable. The verdict is
    then earned on the carrier+node path, never stored as a direct truth."""
    inbounds = []
    outbounds = []
    endpoints = []
    rules = []
    for i, (cfg, port) in enumerate(zip(cfgs, ports)):
        in_tag = f"in-{i}"
        out_tag = f"out-{i}"
        inbounds.append({
            "type": "mixed", "tag": in_tag,
            "listen": "127.0.0.1", "listen_port": port,
        })
        # wireguard is an endpoint, everything else an outbound; both can be
        # routed to by tag, so a batch may mix them freely
        if uses_endpoint(cfg):
            _ep = build_endpoint(cfg, out_tag)
            if carrier_cfg is not None:
                _ep["detour"] = "carrier"
            endpoints.append(_ep)
        else:
            _ob = build_outbound(cfg, out_tag, up_mbps=up_mbps, down_mbps=down_mbps)
            if carrier_cfg is not None:
                _ob["detour"] = "carrier"
            outbounds.append(_ob)
        rules.append({"inbound": [in_tag], "outbound": out_tag})
    if carrier_cfg is not None:
        outbounds.append(build_outbound(carrier_cfg, "carrier"))
    outbounds.append({"type": "direct", "tag": "direct"})
    conf = {
        "log": {"disabled": True, "timestamp": False},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "direct"},
    }
    if endpoints:
        conf["endpoints"] = endpoints
    return conf


async def test_configs_batch(
    cfgs: list[dict],
    echo_url: str,
    target_url,
    timeout: float = 8,
    target_timeout: float = 12,
    startup: float = 0.8,
    ua: str = DEFAULT_UA,
    verify_ssl: bool = False,
    on_one_done=None,
    stop_check=None,
    exit_urls=None,
    own_ip: Optional[str] = None,
    verify_exit: bool = True,
    page_urls=None,
    shell_target_ok: bool = True,
    retry_once: bool = False,
    load_proof: bool = False,
    load_deadline: float = 20.0,
    load_min_bytes: int = 100000,
    load_probe_url: str = "https://www.google.com/",
    page_require_body: bool = False,
    line_params=None,
    hy2_up_mbps=None,
    hy2_down_mbps=None,
    carrier_cfg: dict | None = None,
) -> list[tuple[dict, dict]]:
    """Test a batch of configs concurrently inside ONE sing-box process.
    Calls `await on_one_done(cfg, res)` as each individual config completes so
    state can be saved incrementally in real time and early-stop can trigger
    immediately."""
    if not cfgs:
        return []
    targets = _normalize_targets(target_url)
    workdir = _mk_workdir("gozar-sbtest-")
    ports: list[int] = []
    cfg_file: Path | None = None
    proc = None
    started = False

    for attempt in range(2):
        used_ports: set[int] = set()
        ports = []
        for _ in cfgs:
            p = free_port()
            while p in used_ports:
                p = free_port()
            used_ports.add(p)
            ports.append(p)
        sb_cfg = build_batch_config(cfgs, ports, up_mbps=hy2_up_mbps,
                                    down_mbps=hy2_down_mbps,
                                    carrier_cfg=carrier_cfg)
        cfg_file = workdir / f"batch-{ports[0]}-{len(cfgs)}.json"
        cfg_file.write_text(json.dumps(sb_cfg), encoding="utf-8")
        proc = await launch_singbox(cfg_file)
        ready = await _wait_port_ready(ports[0], proc, max_wait=max(0.8, startup * 1.5))
        if ready and proc.returncode is None:
            started = True
            break
        err = (await proc.stderr.read()).decode("utf-8", "ignore")[:160]
        try:
            cfg_file.unlink(missing_ok=True)
        except Exception:
            pass
        if attempt == 0 and ("bind" in err.lower() or "address already in use" in err.lower()):
            continue
        break

    if not started:
        # Fallback: one malformed config in the batch — test individually so
        # valid nodes in the batch are not lost.
        out_pairs = []

        async def _fb_one(c):
            if stop_check and stop_check():
                return
            r = await test_config(
                c, echo_url=echo_url, target_url=targets,
                timeout=timeout, target_timeout=target_timeout,
                startup=startup, ua=ua, verify_ssl=verify_ssl,
                exit_urls=exit_urls, own_ip=own_ip, verify_exit=verify_exit,
                page_urls=page_urls, retry_once=retry_once,
                load_proof=load_proof, load_deadline=load_deadline,
                load_min_bytes=load_min_bytes, load_probe_url=load_probe_url,
                page_require_body=page_require_body,
                line_params=line_params,
            )
            out_pairs.append((c, r))
            if on_one_done:
                await on_one_done(c, r)

        await asyncio.gather(*(_fb_one(c) for c in cfgs), return_exceptions=True)
        _rm_workdir(workdir)
        return out_pairs

    out_pairs: list[tuple[dict, dict]] = []
    tasks: list[asyncio.Task] = []

    async def _run_idx(c: dict, port: int):
        if stop_check and stop_check():
            return
        try:
            r = await _probe_socks_port(
                port, echo_url, targets, timeout, target_timeout, ua, verify_ssl,
                exit_urls=exit_urls, own_ip=own_ip, verify_exit=verify_exit,
                page_urls=page_urls,
                shell_target_ok=shell_target_ok, retry_once=retry_once,
                load_proof=load_proof, load_deadline=load_deadline,
                load_min_bytes=load_min_bytes, load_probe_url=load_probe_url,
                page_require_body=page_require_body,
                line_params=line_params)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            r = {"alive": False, "exit_ip": None, "latency": None,
                 "target_ok": None, "targets": {}, "target_status": None,
                 "security": None, "error": str(e)[:160]}
        out_pairs.append((c, r))
        if on_one_done:
            await on_one_done(c, r)
        if stop_check and stop_check():
            for t in tasks:
                if not t.done() and t is not asyncio.current_task():
                    t.cancel()

    try:
        tasks = [asyncio.create_task(_run_idx(c, p)) for c, p in zip(cfgs, ports)]
        await asyncio.gather(*tasks, return_exceptions=True)
        return out_pairs
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
        if proc is not None and proc.returncode is None:
            proc.kill()
            try:
                await asyncio.wait_for(proc.wait(), timeout=3)
            except asyncio.TimeoutError:
                pass
        if cfg_file is not None:
            try:
                cfg_file.unlink(missing_ok=True)
            except Exception:  # noqa: BLE001
                pass
        _rm_workdir(workdir)


async def test_config(cfg: dict, echo_url: str, target_url,
                      timeout: float = 10, target_timeout: float = 12,
                      startup: float = 1.0, ua: str = DEFAULT_UA,
                      verify_ssl: bool = False,
                      exit_urls=None, own_ip: Optional[str] = None,
                      verify_exit: bool = True, page_urls=None,
                      shell_target_ok: bool = True,
                      retry_once: bool = False,
                      load_proof: bool = False,
                      load_deadline: float = 20.0,
                      load_min_bytes: int = 100000,
                      load_probe_url: str = "https://www.google.com/",
                      page_require_body: bool = False,
                      line_params=None,
                      hy2_up_mbps=None, hy2_down_mbps=None,
                      carrier_cfg: dict | None = None) -> dict:
    """Run and test one config via sing-box."""
    targets = _normalize_targets(target_url)
    result = {"alive": False, "exit_ip": None, "latency": None,
              "target_ok": None, "targets": {}, "target_status": None,
              "security": None, "error": None, "leak": False,
              "exit_verified": False, "exit_loc": None}
    if not singbox_path().exists():
        result["error"] = "sing-box not found"
        return result

    port = 0
    cfg_file = None
    proc = None
    workdir = _mk_workdir("gozar-sbtest-")
    eff_cfg = cfg
    for attempt in range(2):
        port = free_port()
        sb_cfg = build_config(eff_cfg, port, up_mbps=hy2_up_mbps,
                              down_mbps=hy2_down_mbps,
                              carrier_cfg=carrier_cfg)
        cfg_file = workdir / f"cfg-{port}.json"
        cfg_file.write_text(json.dumps(sb_cfg), encoding="utf-8")

        proc = await launch_singbox(cfg_file)
        ready = await _wait_port_ready(port, proc, max_wait=max(0.8, startup * 1.5))
        if ready and proc.returncode is None:
            break  # bound ok
        err = (await proc.stderr.read()).decode("utf-8", "ignore")[:160]
        try:
            cfg_file.unlink(missing_ok=True)
        except Exception:
            pass
        if attempt == 0 and ("bind" in err.lower() or "address already in use" in err.lower()):
            log.debug("Port %d taken, retrying with a fresh one", port)
            continue
        _rm_workdir(workdir)
        return {"alive": False, "exit_ip": None, "latency": None,
                "target_ok": None, "targets": {}, "target_status": None,
                "security": None, "error": err or "sing-box failed to start",
                "leak": False, "exit_verified": False, "exit_loc": None}
    try:
        if proc.returncode is not None:
            err = await proc.stderr.read()
            result["error"] = err.decode("utf-8", "ignore")[:160]
            return result
        return await _probe_socks_port(
            port, echo_url, targets, timeout, target_timeout, ua, verify_ssl,
            exit_urls=exit_urls, own_ip=own_ip, verify_exit=verify_exit,
            page_urls=page_urls, shell_target_ok=shell_target_ok,
            retry_once=retry_once, load_proof=load_proof,
            load_deadline=load_deadline, load_min_bytes=load_min_bytes,
            load_probe_url=load_probe_url,
            page_require_body=page_require_body,
            line_params=line_params)
    finally:
        if proc is not None and proc.returncode is None:
            proc.kill()
            try:
                await asyncio.wait_for(proc.wait(), timeout=3)
            except asyncio.TimeoutError:
                pass
        try:
            cfg_file.unlink(missing_ok=True)
        except Exception:  # noqa: BLE001
            pass
        _rm_workdir(workdir)
