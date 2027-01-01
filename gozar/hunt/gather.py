"""hunt.gather \u2014 candidate collection: fetch sources,  harvest links, dedupe, rank (2.9.4)."""
from __future__ import annotations

import asyncio
import logging
import random
import re
import sys
import time
from collections import defaultdict
from pathlib import Path

import aiohttp

from .. import display, output, parser, runner, store
from ..checker import (measure_baseline, compute_fast_threshold,
                       measure_line_profile, apply_line_params,
                       describe_baseline, baseline_label, tcp_ping,
                       udp_quic_ping, is_cloudflare, port_is_safe,
                       sni_is_open, load_open_sni, measure_own_ip,
                       EXIT_PROBE_URLS)
from ..config import DEFAULTS, resolve_data_dir
from ..sources import (PROTOCOL_SOURCES, mirrors_for, tiers_with,
                       rank_sources, update_source_stats,
                       update_source_yield, load_source_stats,
                       source_yield_bucket)
from . import context
from .context import (POOLS, PROBE_MODE, RUN_TASK, _fetch_proxy, _pool,
                      data_dir_hint)

log = logging.getLogger("core.test")

async def _fetch_text(session, url, proxy=None):
    """Fetch one URL, trying GitHub mirrors if the primary fails.

    An unreachable source is NOT an error — it is a normal condition in a
    censored network. We report it quietly and move on (skip, never crash).
    Chain: plain fetch -> jsdelivr/ghfast mirrors of the same file. If every
    candidate fails the source is simply skipped; nothing else is tried.
    """
    last_err = None
    for idx, candidate in enumerate(mirrors_for(url)):
        try:
            async with session.get(candidate, proxy=proxy) as r:
                if r.status == 200:
                    return await r.text(errors="ignore")
                last_err = f"HTTP {r.status}"
                if idx == 0 and r.status == 404:
                    # Deleted repo/file on GitHub — don't waste time on mirrors
                    return ""
        except Exception as e:  # noqa: BLE001
            last_err = str(e)[:80]
            continue
    if last_err:
        log.debug("source unreachable after mirrors: %s (%s)", url[:70], last_err)
    return ""
_VALID_SCHEMES = (
    "vless://", "vmess://", "trojan://", "ss://",
    "hy2://", "hysteria2://", "tuic://", "anytls://",
    # WARP pools ship WireGuard share links; the parser and the engine both
    # handle them, but the extractor used to drop them before they got there.
    "wireguard://", "wg://",
)
_LINK_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic|anytls|wireguard|wg)://[^\s\"'<>]+")
def _extract_links(text: str) -> list[str]:
    if not text:
        return []
    import base64
    out: list[str] = []
    b64_chunks: list[str] = []

    def _flush_b64():
        if not b64_chunks:
            return
        joined = "".join(b64_chunks).strip().replace("-", "+").replace("_", "/")
        b64_chunks.clear()
        if not joined:
            return
        try:
            dec = base64.b64decode(joined + "=" * (-len(joined) % 4), validate=False)
            for dl in dec.decode("utf-8", "ignore").splitlines():
                dl = dl.strip()
                if dl.lower().startswith(_VALID_SCHEMES):
                    out.append(dl)
        except Exception:
            pass

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            _flush_b64()
            continue
        if line.lower().startswith(_VALID_SCHEMES):
            _flush_b64()
            out.append(line)
        elif "://" not in line:
            # Try single-line base64 first; if it doesn't yield links, accumulate for multi-line base64
            try:
                s = line.replace("-", "+").replace("_", "/")
                dec = base64.b64decode(s + "=" * (-len(s) % 4), validate=False).decode("utf-8", "ignore")
                found_in_line = [dl.strip() for dl in dec.splitlines()
                                 if dl.strip().lower().startswith(_VALID_SCHEMES)]
                if found_in_line:
                    _flush_b64()
                    out.extend(found_in_line)
                    continue
            except Exception:
                pass
            b64_chunks.append(line)
        else:
            _flush_b64()
            # messy aggregator lines bury links mid-line; harvest them
            for _m in _LINK_RE.findall(line):
                out.append(_m.rstrip("\"'',)"))
    _flush_b64()
    return out
def load_import_files(paths, protocols) -> tuple[list[dict], int]:
    """Read user-provided link files or direct link strings: mixed raw lines
    and/or base64 sub content. Returns (deduped configs, skipped/garbage count)."""
    cfgs, seen, skipped = [], set(), 0
    for item in paths or []:
        if not item or not str(item).strip():
            continue
        s = str(item).strip()
        if s.lower().startswith(_VALID_SCHEMES):
            links = [s]
        else:
            p = Path(s)
            if p.exists() and p.is_file():
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                    links = _extract_links(text)
                except Exception as e:  # noqa: BLE001
                    log.warning("import: cannot read %s: %s", s, e)
                    continue
            else:
                links = _extract_links(s)
                if not links:
                    log.warning("import: '%s' is neither a valid link nor an existing file", s[:80])
                    skipped += 1
                    continue
        for link in links:
            c = parser.parse(link)
            if not c or c["type"] not in protocols:
                skipped += 1
                continue
            k = store.ident(c)
            if k in seen:
                continue
            seen.add(k)
            cfgs.append(c)
    return cfgs, skipped
def collect_user_configs(cfg: dict) -> tuple[list[dict], int]:
    """Gather all user-supplied configs from custom_configs, import_files,
    and any non-HTTP entries placed in domestic_sources."""
    items = []
    for key in ("custom_configs", "import_files", "import-files"):
        val = cfg.get(key)
        if isinstance(val, str):
            items.append(val)
        elif isinstance(val, list):
            items.extend(val)
    for d in cfg.get("domestic_sources") or []:
        if isinstance(d, str) and d.strip() and not d.strip().lower().startswith(("http://", "https://")):
            items.append(d.strip())
    if not items:
        return [], 0
    return load_import_files(items, cfg["protocols"])
def _subnet_key(server: str, prefix: int = 24) -> str:
    """The /24 an IPv4 address belongs to, or the address itself for a v6/name.

    max_per_endpoint counts IP:port pairs, so five ports on ONE host all pass and
    the pool looks diverse while it is a single machine (2026-11-15: 5 of 8
    alive nodes were 82.38.31.180-203:8080). Counting the /24 too is the
    difference between "five nodes" and "one server with five doors".
    """
    s = str(server or "").strip()
    try:
        import ipaddress as _ip
        a = _ip.ip_address(s)
    except ValueError:
        return s.lower()
    if a.version == 4 and prefix < 32:
        net = _ip.ip_network(f"{s}/{prefix}", strict=False)
        return str(net)
    return str(a)
def _dedup_endpoints(cfgs: list[dict], max_per_endpoint: int = 3,
                     max_per_subnet: int = 0, subnet_prefix: int = 24) -> list[dict]:
    """Cap duplicate configs pointing to the exact same (server, server_port, type)
    so spammy public aggregators with 50 copies of the same dead IP:port do not
    choke probing or sing-box testing.

    `max_per_subnet` (0 = off) additionally caps how many candidates one /24 may
    contribute, so a single hosting box cannot fill the pool.
    """
    if (not max_per_endpoint or max_per_endpoint <= 0) and not max_per_subnet:
        return cfgs
    counts: dict[tuple, int] = defaultdict(int)
    subnets: dict[str, int] = defaultdict(int)
    out: list[dict] = []
    for c in cfgs:
        ep = (c.get("type", ""), str(c.get("server", "")).lower(), int(c.get("server_port") or 0))
        if max_per_endpoint and max_per_endpoint > 0 and counts[ep] >= max_per_endpoint:
            continue
        # WireGuard pools (WARP & friends) cluster thousands of independent
        # tunnels into a few /24s; the subnet cap exists to stop ONE operator
        # filling the pool, which is not what these are — exempt them.
        _sb = bool(max_per_subnet) and c.get("type") != "wireguard"
        sk = _subnet_key(c.get("server"), subnet_prefix) if _sb else ""
        if _sb and subnets[sk] >= max_per_subnet:
            continue
        counts[ep] += 1
        if _sb:
            subnets[sk] += 1
        out.append(c)
    return out
def _drop_quarantined(cfgs, state, own_ip, window_sec):
    """Drop stored candidates quarantined on this line (hard-failed there
    inside the window — the silent-blackhole pattern measured on MCI).
    Fresh source configs have no record yet and are always tested once."""
    if not window_sec or not own_ip or not state:
        return cfgs, 0
    out, dropped = [], 0
    for c in cfgs:
        rec = state.get(store.ident(c))
        if rec is not None and store.quarantined_on(
                rec, own_ip, window_sec=window_sec):
            dropped += 1
            continue
        out.append(c)
    return out, dropped
UDP_PROTO_NAMES = {"hysteria2", "tuic", "wireguard"}
def _short_source(url: str) -> str:
    """Human name of a source for log lines (owner/repo/file, else tail):
    the full raw.githubusercontent URL says nothing at a glance."""
    parts = (url or "").split("/")
    if len(parts) > 5:
        return "/".join(parts[3:5] + parts[-1:])
    return parts[-1] if parts else (url or "")
def transport_class(c: dict) -> str:
    """How the candidate's first hop LOOKS on the wire (round 12 diagnosis).

    reality — REALITY-wrapped (TLS-shaped, strongest survivor class)
    tls     — TLS/TCP (trojan, TLS vless/vmess: looks like HTTPS)
    quic    — UDP transports carrying their own crypto (hysteria2/tuic/...)
    ws-plain— WebSocket/gRPC without TLS (handshake is visible as WS)
    plain   — everything else, notably plain shadowsocks on odd ports,
              the class a DPI filter fingerprints in one packet

    Used for candidate ordering and for naming what survived in the logs.
    """
    t = c.get("type")
    tls = c.get("tls") or {}
    if tls.get("reality"):
        return "reality"
    if tls.get("enabled") or t == "trojan":
        return "tls"
    if t in UDP_PROTO_NAMES:
        return "quic"
    tr = c.get("transport") or {}
    if tr.get("type") in ("ws", "grpc", "httpupgrade", "splithttp", "xhttp"):
        return "ws-plain"
    return "plain"
def node_quality(c: dict, open_sni: set | None = None) -> float:
    """A cheap prior score used only to decide WHICH candidates get tested first.

    It cannot know whether a node works — that is what the real test is for —
    but it can stop a 6000-node vmess flood from consuming the whole test
    budget before one REALITY/TLS node is even tried. Measured facts that feed
    it (measured on real filtered lines):
      • TLS/REALITY on TCP:443 completes under aggressive filtering
      • plain TCP without TLS is trivially fingerprinted
      • non-standard ports get reset
      • plain VMess is the most often blocked family
    """
    score = 0.0
    t = c.get("type")
    tls = c.get("tls") or {}
    tr = c.get("transport") or {}
    if tls.get("reality"):
        score += 40
    elif tls.get("enabled"):
        score += 25
    elif t == "trojan" or t in UDP_PROTO_NAMES:
        score += 15        # trojan is TLS by definition; QUIC carries its own
    try:
        port = int(c.get("server_port") or 0)
    except (TypeError, ValueError):
        port = 0
    if port == 443:
        score += 12
    elif port in (8443, 2083, 2053, 2096):
        score += 6
    elif port in (80, 8080):
        score += 2
    sni = str(tls.get("server_name") or (tr.get("headers") or {}).get("Host") or "")
    if sni:
        score += 5
        if open_sni and sni.lower() in open_sni:
            score += 8
        if sni.lower().endswith(".ir"):
            score += 6
    if tr.get("type") in ("ws", "grpc", "httpupgrade", "http"):
        score += 4
    if t == "vmess":
        score -= 12        # biggest, noisiest, and the most commonly blocked pool
    if t == "shadowsocks":
        score -= 4
    if c.get("flow") == "xtls-rprx-vision":
        score += 6
    if tls.get("insecure"):
        score -= 2
    return score
def _sort_and_interleave(cfgs: list[dict], protocols: list[str],
                         open_sni: set | None = None) -> list[dict]:
    """Test cheap+likely-to-survive candidates FIRST, then interleave protocols.

    Order inside a protocol: (1) node_quality prior, (2) probe_ms. Reason: the
    cascade stops as soon as `best_n` fast nodes are found, so a flood of plain
    VMess on random ports could fill the whole budget while every REALITY node
    stayed untested at the tail of the queue.
    """
    if not cfgs:
        return []
    by_proto: dict[str, list[dict]] = defaultdict(list)
    for c in cfgs:
        by_proto[c.get("type", "")].append(c)
    for lst in by_proto.values():
        lst.sort(key=lambda c: (-node_quality(c, open_sni),
                                c.get("_probe_ms") or 9999))
    order = [p for p in protocols if p in by_proto]
    for p in by_proto:
        if p not in order:
            order.append(p)
    # Round 12 (measured on a filtered mobile line): the only fast
    # target-OK nodes were TLS-shaped on :443, while the interleave spent
    # its early rounds on plain shadowsocks. Protocols CARRYING high-quality
    # (REALITY/TLS) candidates go first in the round-robin — stable, so
    # config order still breaks ties.
    order.sort(key=lambda p: -max((node_quality(c, open_sni)
                                   for c in by_proto[p]), default=0.0))
    out: list[dict] = []
    idx = 0
    while True:
        added = False
        for p in order:
            lst = by_proto[p]
            if idx < len(lst):
                out.append(lst[idx])
                added = True
        if not added:
            break
        idx += 1
    return out
async def _fetch_sources(session, urls, protocols, on_source=None):
    """Fetch one list of URLs (bounded concurrency=6), parse, return {ident: cfg}.

    `on_source(url, parsed, reachable)` lets the caller show per-source detail
    WITHOUT a fetch-per-source pass: everything is still fetched together (that
    is why a tier takes seconds, not minutes), and the reporting happens as the
    parse of each file finishes.
    """
    found = {}
    sem = asyncio.Semaphore(6)
    ordered_urls = rank_sources(urls, data_dir_hint[0])

    async def _bounded_fetch(u):
        async with sem:
            return await _fetch_text(session, u, proxy=_fetch_proxy[0])

    texts = await asyncio.gather(*(_bounded_fetch(u) for u in ordered_urls))
    url_stats = {}
    for u, t in zip(ordered_urls, texts):
        if not t:
            host = u.split("/")[2] if "/" in u else u
            log.info("    ✗ source unreachable (filtered/down), skipped: %s", host + "/" + "/".join(u.split("/")[3:5]))
            url_stats[u] = {"reachable": False, "parsed": 0}
    per_proto = defaultdict(int)
    for u, text in zip(ordered_urls, texts):
        if not text:
            continue
        parsed_here = 0
        for link in _extract_links(text):
            cfg = parser.parse(link)
            if not cfg or cfg["type"] not in protocols:
                continue
            parsed_here += 1
            k = store.ident(cfg)
            if k not in found:
                cfg["_src"] = _short_source(u)
                cfg["_src_url"] = u
                found[k] = cfg
                per_proto[cfg["type"]] += 1
        url_stats[u] = {"reachable": True, "parsed": parsed_here}
        if on_source:
            try:
                on_source(u, parsed_here, True)
            except Exception:                            # noqa: BLE001
                pass
    for u, st in url_stats.items():
        if not st.get("reachable") and on_source:
            try:
                on_source(u, 0, False)
            except Exception:                            # noqa: BLE001
                pass
    update_source_stats(data_dir_hint[0], url_stats)
    return found, dict(per_proto)
async def gather_configs_cascade(protocols, max_per_proto=0, on_progress=None,
                                 stop_event: asyncio.Event | None = None,
                                 domestic=None, domestic_only: bool = False,
                                 tier_max: int = 0, on_source=None,
                                 on_tier=None):
    """Fetch tiers one by one. Yields batches of new configs per tier.

    Caller decides whether to continue after testing each batch. Domestic
    (.ir) sources come first when supplied — they are meant to stay up
    during a full international shutdown.

    `tier_max` > 0 samples that many candidates per tier (randomly, so the tail
    of a huge bundle is not starved). The pool is no longer filtered by
    protocol/company/port: a huge tier is bounded by SIZE, and the real test
    alone decides what lives.
    """
    headers = {"User-Agent": "Mozilla/5.0"}
    timeout = aiohttp.ClientTimeout(total=25)
    seen: dict[str, dict] = {}
    tiers = tiers_with(domestic, domestic_only)
    async with aiohttp.ClientSession(headers=headers, timeout=timeout) as s:
        for tier_name, urls in tiers.items():
            if stop_event is not None and stop_event.is_set():
                break
            eff_urls = list(urls)
            if tier_name in ("trusted", "measured") and "hysteria2" in protocols:
                for hu in PROTOCOL_SOURCES.get("hysteria2", []):
                    if hu not in eff_urls:
                        eff_urls.append(hu)
            # WARP pools publish wireguard share links and nothing else, so the
            # bundle must be fetched explicitly — the tiers only carry what
            # their own pipelines chose to publish.
            if tier_name in ("trusted", "measured") and "wireguard" in protocols:
                for wu in PROTOCOL_SOURCES.get("wireguard", []):
                    if wu not in eff_urls:
                        eff_urls.append(wu)
            if tier_name in ("trusted", "measured") and "tuic" in protocols:
                for tu in PROTOCOL_SOURCES.get("tuic", []):
                    if tu not in eff_urls:
                        eff_urls.append(tu)
            if on_tier:
                try:
                    on_tier(tier_name, len(eff_urls))
                except Exception:                        # noqa: BLE001
                    pass
            else:
                log.info("Fetching tier '%s' (%d sources)...", tier_name, len(eff_urls))
            batch, per_proto = await _fetch_sources(
                s, eff_urls, protocols,
                on_source=(lambda u, parsed, ok, _t=tier_name:
                           on_source(_t, u, parsed, ok)) if on_source else None)
            new = {k: v for k, v in batch.items() if k not in seen}
            _pool(tier_name, fetched=len(batch), parsed=len(new))
            for k, v in new.items():
                seen[k] = v
            if not on_tier:
                log.info("  tier '%s': %d new configs (%s)",
                         tier_name, len(new), per_proto)
            if on_progress:
                on_progress(tier_name, len(new), len(seen))
            if tier_max and len(new) > tier_max:
                # Sample, do not truncate: GitHub raw serves the file in a stable
                # order, so "the first 1500" would be the same 1500 every run and
                # the tail of the pool would never be tested.
                # Ranked sample (round 16): candidates from sources with a
                # proven yield on THIS line fill the cap first, unknown next,
                # weak (tested plenty, produced nothing) last. Shuffled within
                # each bucket, so it stays a sample — never a fixed prefix.
                _ystats = load_source_stats(data_dir_hint[0]) if data_dir_hint else {}
                _buckets = {0: [], 1: [], 2: []}
                for _k, _c in new.items():
                    _buckets[source_yield_bucket(
                        _ystats.get(_c.get("_src_url") or ""))].append(_k)
                kept = {}
                for _b in (0, 1, 2):
                    _ks = _buckets[_b]
                    random.shuffle(_ks)
                    for _k in _ks:
                        if len(kept) >= tier_max:
                            break
                        kept[_k] = new[_k]
                    if len(kept) >= tier_max:
                        break
                log.info("  tier '%s': sampled %d of %d candidates "
                         "(tier_max=%d%s; raise it or set 0 for everything)",
                         tier_name, len(kept), len(new), tier_max,
                         "; ranked by per-source yield"
                         if any((r.get("tested") or 0) > 0
                                for r in _ystats.values()) else "")
                _pool(tier_name, skipped=len(new) - len(kept))
                new = kept
            if max_per_proto:
                by_proto = defaultdict(list)
                for c in new.values():
                    by_proto[c["type"]].append(c)
                capped = {}
                for proto, lst in by_proto.items():
                    random.shuffle(lst)
                    for c in lst[:max_per_proto]:
                        capped[store.ident(c)] = c
                yield tier_name, list(capped.values())
            else:
                yield tier_name, list(new.values())
        if stop_event is None or not stop_event.is_set():
            extra, per_proto = await _fetch_sources(
                s, [u for urls in (PROTOCOL_SOURCES.get(p, []) for p in protocols) for u in urls],
                protocols)
            new = {k: v for k, v in extra.items() if k not in seen}
            if new:
                log.info("Dedicated per-protocol sources: %d new (%s)",
                         len(new), per_proto)
                yield "dedicated", list(new.values())
