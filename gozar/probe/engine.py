"""probe.engine \u2014 sing-box process + config builders (2.9.4 split).

The ONE place that knows how a sing-box process is spawned
(launch_singbox) and how node configs become sing-box outbounds.
Pure builders + process plumbing; no testing policy here.
"""
from __future__ import annotations

import asyncio
import logging
import shutil
import socket
import tempfile
import time
from pathlib import Path
from typing import Optional

from ..engines import find_binary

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
    from ..parser import VALID_UTLS_FP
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
