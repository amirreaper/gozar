"""Bot config defaults + config.json reader.

The HTTP/SOCKS generation is gone; DEFAULTS is exactly what the modern
(vless/hysteria2/anytls) bot uses. config.json (optional) overrides any key
given a non-None value.
"""

import json
import logging
from pathlib import Path

log = logging.getLogger(__name__)

DEFAULTS = {
    # all parser-supported protocols — universal by default; narrow with
    # -p vless,hysteria2 (aliases accepted: ss/shadowsocks, hy2/hysteria2)
    # protocol that had no source or parser yet only produced a
    # misleading green light in the defaults; anytls joined once
    # parser+outbound existed (links are tested whenever a
    # subscription actually carries them).
    "protocols": ["hysteria2", "vless", "trojan", "tuic", "vmess",
                  "shadowsocks", "wireguard", "anytls"],

    # Real-world check targets (list of URLs; empty = liveness-only mode).
    #
    # 2.7.3 field report: nodes were listed target-ok while carrying no real
    # data, and others only reached Telegram. The list gate is now Google-
    # first, because that is the mode the pool is kept for:
    #
    #   google/generate_204   the cheap Google canary (complete, empty body).
    #   google.com/           Google itself. A plain HTTP client gets the JS
    #                         shell a browser renders; the finalist proof
    #                         below requires that FULL body to EOF, so a
    #                         headers-only answer cannot pass.
    #   wikipedia.org         an independent REAL page (headers + body) — a
    #                         second host family, so one site's throttle page
    #                         is not the whole verdict (a host REFUSAL with a
    #                         complete body still counts as reached).
    #
    # Telegram is deliberately no longer a DEFAULT target: a Telegram-only
    # node must not qualify as Google-good. Add it back with -t if you want it.
    # Deliberately NOT here: youtube/twitter/instagram — they are blocked by SNI
    # on the line itself, so a node that "fails" them may still be perfect. Put
    # the targets you actually care about with -t; they are your call, not mine.
    "targets": [
        "https://www.google.com/generate_204",
        "https://www.google.com/",
        "https://en.wikipedia.org/wiki/Main_Page",
    ],
    "echo_url": "https://www.google.com/generate_204",

    # Speed floor for best/bak (KB/s, measured on the proof page). A node that
    # trickles 3KB/s passes every target and is still useless in a browser.
    # 0 = off. This is a THROUGHPUT floor, never a latency one: more speed must
    # never change a verdict, it only removes nodes that cannot carry a page.
    "min_kbps": 0,

    # Load proof ("really carries a browser"): after the page/target proofs, a
    # finalist node must also carry ONE real payload (the full Google page by
    # default, ~190-300KB decoded) TO EOF inside a deadline AND answer several
    # parallel small requests — the two shapes a browser actually produces and
    # a sequential probe never tests. Measured 2026-12-24 on MCI vs TCI: nodes
    # that passed every target hung mid-page in the browser on MCI (body never
    # completed), while on TCI the same shape passed at ~48KB/s. ON by default
    # since 2.7.3 (the field report: headers-only target-ok nodes that carried
    # nothing). It costs a few seconds per finalist, never per candidate.
    # A proof failure is NOT death: the node stays alive in gen with
    # load_ok_now=False and the reason recorded, but it cannot enter
    # best/bak/ok.txt. Set load_proof=false only to accept that risk.
    "load_proof": True,
    "load_deadline_sec": 20,
    "load_min_bytes": 100000,
    # via-carrier mode (2.7.6): tun2 keeps only proved nodes at/under this
    # measured latency — deeper chains and slow paths are not list material.
    "carrier_max_ms": 3000,
    # --carrier-find N (2.7.7): validate up to N good carriers and keep the
    # fastest. Default 1 = first good carrier wins, work starts immediately.
    "carrier_find_n": 1,
    "load_probe_url": "https://www.google.com/",
    # page proof must carry a body (a bare 204 never counts as "page opened")
    "page_require_body": False,
    # TUN configs: block outbound UDP/443 (QUIC) so browsers fail fast to TCP
    # instead of hanging on a silently-dropped QUIC attempt
    "quic_block": False,
    # seconds a stored endpoint stays quarantined on a line where it hard-
    # failed (silent blackhole pattern); 0 = off.
    "endpoint_quarantine_sec": 0,

    # What the LISTS mean.
    #   "target" (default) = best/bak hold only nodes that passed every target;
    #                        a node that missed one is not listed, but it is NOT
    #                        dropped — it stays alive in gen.txt and can still be
    #                        used with `--from gen`.
    #   "live"             = best/bak hold every alive+usable node, target-OK
    #                        ranked first (the v1.6.7 behaviour).
    # Safety valve in both modes: if nothing passed the targets, best/bak are
    # filled from the live pool and the run says so, instead of writing empty
    # files and looking like a washout.
    "list_mode": "target",

    # A target that is a single-page app serves a JavaScript shell to every
    # client, so an HTTP-only test can never prove it rendered (arena.ai).
    # true  = for such a target, "the host answered over the tunnel" IS success
    #         (the shell was fetched directly, without a tunnel, to detect it)
    # false = demand a rendered page even then (strict; expect an empty list)
    "shell_target_ok": True,
    # When NOT ONE node passes the targets, an empty best/bak is the honest
    # answer (the user asked for exactly that: "let a blocked site keep nodes
    # out of the list but alive"). The bot says so loudly and leaves the live
    # pool in gen.txt. Set this to true to fill the list from the live pool
    # instead, and treat it as unproven.
    "list_fallback": False,

    # Page proof ("really alive"): a generate_204 answer can come from a
    # transparent interceptor while the node carries nothing. Every node must
    # also open ONE real page (headers + body) through the tunnel, otherwise it
    # is not allowed into the live pool (gen). Cheap: runs in parallel with the
    # target check, so it adds ~0 wall-clock time. Canaries are NOT page proof
    # (2.7.3: the old list led with generate_204, so the proof "passed" on an
    # empty 204 and never fetched a real page at all).
    "page_probe_urls": [
        "https://example.com/",
        "https://en.wikipedia.org/wiki/Main_Page",
    ],

    # tunnel proof: require the observed exit IP to differ from this machine's
    # own public IP. Without it a 204 from a transparent interceptor makes a
    # dead node look "alive and fast" (see docs/DEFECTS.md D17).
    "verify_exit_ip": True,
    # when true, a node whose exit IP cannot be read is rejected instead of kept
    "strict_exit_proof": False,
    "exit_probe_urls": [
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://api.ipify.org?format=text",
        "https://api.ip.sb/ip",
        "https://icanhazip.com/",
        "https://checkip.amazonaws.com/",
        "https://ipinfo.io/ip",
        "https://ifconfig.me/ip",
    ],

    # how many candidates each tier may contribute per run. 0 = no cap (the
    # pre-v1.6.4 behaviour, when tiers were trusted to be small and clean).
    # Measured 2026-11-14: the "trusted" tier now carries real bundles of tens
    # of thousands of links, and testing 10-15k candidates x 8s is hours of work
    # for a marginally better pool — the alive rate is flat past ~1,500/tier.
    "tier_max": 1500,
    # skip a tier entirely once this many nodes are already proven alive

    # storage caps
    # -n is kept as the general knob, but the two questions are different:
    # fast_n  = how many FAST nodes you want        (-nf)
    # conn_n  = how many CONNECTED-and-working      (-nt), may sit below fast_n
    # On a heavily filtered line extra fast nodes can be impossible to find;
    # on a site-specific target extra connected nodes can be the only thing
    # that exists. One number could not express both.
    "best_n": 50,
    "bak_n": 100,
    "fast_n": None,      # None = follow best_n
    "conn_n": None,      # None = fast_n + bak_n
    "gen_n": 100,
    "max_per_proto": 0,
    "max_per_endpoint": 3,
    # max_per_endpoint counts IP:port, so one host on five ports passes five
    # times. 6 per /24 keeps a genuine hosting cluster in, but stops one box
    # from owning the pool (2026-11-15: 5 of 8 alive nodes were one /24).
    # 0 = off.
    "max_per_subnet": 6,
    "subnet_prefix": 24,

    # baseline ping & thresholds
    "baseline_hosts": ["1.1.1.1:443", "1.0.0.1:443", "8.8.8.8:443", "9.9.9.9:443"],
    "baseline_ms_override": None,
    "fast_factor": 1.2,
    "fast_min_ms": 150,
    "fast_max_ms": 1200,       # user preference: a fast node stays under 1200ms
    "backup_max_ms": 4000,     # backup nodes are acceptable up to 4000ms
    "fast_tier_low": 1500,
    "fast_tier_mid": 2500,
    "fast_tier_high": 4000,
    "max_acceptable_ms": None,

    # probe phase (TCP ping)
    # "auto" = decide per run by sampling whether the line looks open
    # (>=80% of ports answering => the pre-filter costs more than it saves).
    # "on"/"off" force it. It never changes WHICH nodes pass the real test.
    "probe_mode": "auto",
    "probe_concurrency": 400,
    "probe_timeout": 3.5,
    # anti rate-limit (on by default — safe and useful for everyone):
    # 0..15ms jitter per probe start; 400 consecutive dead probes -> 20s pause
    "probe_pace_ms": 15,
    "probe_breaker_window": 400,
    "probe_breaker_pause_s": 20,
    # a failed TCP/QUIC probe is retried this many EXTRA times before the
    # candidate/node is judged. One dropped SYN on a noisy mobile line used
    # to be a death sentence even for nodes that connect fine in a browser.
    "probe_retries": 1,

    # real sing-box test phase
    # measured on 2026-11-14: 14 / 40 / 80 concurrency produced IDENTICAL
    # verdicts for the same pool (docs/PERF.md). 24 is the sweet spot: faster
    # than 14 without pinning a weak CPU.
    "test_concurrency": 24,
    # hysteria2 bandwidth caps (Mbps) handed to sing-box; the caps shape
    # congestion estimates, and a hard cap on a fast line understates nodes.
    "hy2_up_mbps": 30,
    "hy2_down_mbps": 80,
    "timeout": 8,
    "target_timeout": 12,
    "startup_delay": 0.8,
    "verify_ssl": False,
    # anti rate-limit (on by default): 0..50ms jitter per test start;
    # 25 consecutive failures on one worker -> exponential backoff up to 30s
    "test_pace_ms": 50,
    "test_breaker_streak": 25,

    # line-profile calibration (round 13): at the start of discover/check
    # the tool measures ping+jitter (the baseline) plus a few seconds of
    # DIRECT download throughput, then DERIVES body caps, per-target
    # deadlines, concurrency and batch size from the measured line —
    # clamped to sane ranges, falling back to the fixed numbers above when
    # the probe cannot measure. Explicit config values always win.
    "profile_probe_urls": [
        "https://speed.cloudflare.com/__down?bytes=3000000",
        "https://proof.ovh.net/files/10Mb.dat",
    ],
    "profile_probe_seconds": 4,
    # pin the download measurement (KB/s) instead of probing; 0 = auto.
    # Useful on lines where the probe endpoints themselves are filtered.
    "throughput_kbps_override": 0,

    # latency basis for ranking (default target): download time of the first
    # successful target — closest to real UX; falls back to echo when no
    # target is configured.
    "latency_basis": "target",

    # domestic (.ir / self-hosted) config sources — fetched FIRST so they
    # still work during a full international shutdown; see `discover
    # --domestic` for the offline-only mode. Example entries:
    # "https://ir1.example.net/sub.txt", "https://backup.example.ir/nodes"
    "domestic_sources": [],

    # user-supplied raw links or local subscription files — always tested FIRST
    "custom_configs": [],
    "import_files": [],

    # cycles & upkeep
    # Consecutive FULL-test failures before a PROVEN node (successes>=1) is
    # demoted from its tier to `dead`. Below this it is only `suspect`: it
    # keeps its last-good tier/latency/target verdict, visibly marked, so one
    # bad moment on one line (new SIM, CGNAT burst, DPI reset storm) cannot
    # wipe a pool that connects fine minutes later. 1 = the old behaviour.
    "fail_demote_after": 2,
    "prune_failures": 6,
    "dead_archive_max": 1000,
    "check_interval": 1800,
    "discover_interval": 21600,

    # paths
    #   "auto" = the per-user data dir (~/.local/share/gozar), so the pool does
    #   not follow you into every directory you cd into and does not get lost
    #   when you upgrade in place. Any other value is used as written:
    #   `gozar config --set data_dir=~/my-gozar`. GOZAR_DATA_DIR overrides both.
    "data_dir": "auto",
    # pool profile name; "" = the default profile (the data dir itself).
    # CLI: --profile NAME; env: GOZAR_PROFILE. Named profiles live in
    # <data-dir>/profiles/<name>/ (see core.layout).
    "profile": "",

    # connect
    "connect": {"mode": "proxy", "port": 2080},
}

# ─────────────────────────── presets ───────────────────────────
# A preset is a named bundle of settings for one situation. It is applied
# BEFORE explicit config/CLI values, so anything you type still wins.
#
# "hard" = hard mode: the line is filtered or throttled and every test is
# expensive, so land on real targets instead of failing everywhere:
#   * full TCP pre-filter (no sampling): it is the cheapest way to skip
#     endpoints the filter already killed, and auto would turn it off
#   * smaller batches and lower concurrency: on a broken line every process
#     waits for timeouts, and waiting on 24 of them at once mostly wastes the
#     line's bandwidth — 8 keeps the CPU/RAM and the uplink sane
#   * longer timeouts and slower pacing: reset-heavy lines need the extra
#     second, and pacing avoids tripping per-IP rate limits
#   * keep going past dead spells instead of stopping after a few fails
#   * accept nodes up to 6s and keep more of them (targets still decide best)
#   * conservative profile for calibrate --write
HARD_MODE = {
    "probe_mode": "on",
    # a hard/noisy line needs MORE evidence before a verdict, not less
    "probe_retries": 2,
    "fail_demote_after": 3,
    "test_concurrency": 8,
    "batch_size": 3,
    "startup_delay": 1.2,
    "timeout": 12,
    "target_timeout": 18,
    "test_pace_ms": 120,
    "probe_pace_ms": 30,
    "test_breaker_streak": 40,
    "probe_breaker_window": 600,
    "backup_max_ms": 6000,
    "best_n": 30,
    "bak_n": 60,
    "load_proof": True,
    "load_deadline_sec": 20,
    "strict_exit_proof": False,
    # A filtered line blackholes most public exit-IP probes, so exit proof
    # cannot be obtained for many nodes that ARE tunneling — with
    # strict_exit_proof on, hard mode would reject them all and report zero
    # nodes. Proof stays on where it works; `--strict-exit` still restores it.
    "page_probe_urls": ["https://example.com/",
                        "https://en.wikipedia.org/wiki/Main_Page"],
    "profiles": {"calibrate": "conservative"},
}

PRESETS = {"hard": HARD_MODE}


def apply_preset(cfg: dict, name: str) -> dict:
    """Overlay a preset on top of the defaults (config.json/CLI still win)."""
    preset = PRESETS.get(name)
    if not preset:
        return cfg
    out = dict(cfg)
    out.update({k: v for k, v in preset.items() if k != "profiles"})
    out["preset"] = name
    return out


def resolve_data_dir(cfg: dict | None = None) -> str:
    """Where state.json, best/bak/gen and meta.json live. One answer, one place.

    Order: $GOZAR_DATA_DIR -> cfg["data_dir"] -> "auto" -> ~/.local/share/gozar.
    Relative values stay relative (a checkout may deliberately keep the pool
    beside itself); "auto" and "~" expand to the per-user data dir and $HOME.
    """
    import os
    from pathlib import Path as _P
    cfg = cfg or {}
    raw = (os.environ.get("GOZAR_DATA_DIR") or cfg.get("data_dir") or "auto").strip()
    if raw in ("", "auto"):
        base = os.environ.get("XDG_DATA_HOME") or str(_P.home() / ".local" / "share")
        return str(_P(base) / "gozar")
    return str(_P(raw).expanduser())


def load_config(path: str = "config.json", preset: str | None = None) -> dict:
    """Defaults -> preset -> config.json. Later wins; CLI overrides come after."""
    cfg = dict(DEFAULTS)
    if preset:
        cfg = apply_preset(cfg, preset)
    p = Path(path)
    if p.exists():
        try:
            user = json.loads(p.read_text(encoding="utf-8"))
            for k, v in user.items():
                if v is not None:
                    cfg[k] = v
        except Exception as e:  # noqa: BLE001
            log.warning("Failed to read %s, using defaults: %s", path, e)
    return cfg

# ─────────────────────────── config management ───────────────────────────
# A config that "is managed correctly" means three things the bot could not do
# before: you can see WHY a value is what it is, you can change ONE key without
# hand-editing JSON, and you can tell whether your config.json has drifted from
# the defaults (a stale config silently overrides every improvement: v1.6.5
# shipped better sources while config.json still pinned an old protocol list).
#
# Every key carries the group it belongs to and a one-line reason. The reason is
# the point: a value without a reason is a value nobody dares change.
CONFIG_GROUPS = {
    "what to test": ["targets", "echo_url", "page_probe_urls", "protocols",
                     "target_timeout", "verify_ssl"],
    "proof": ["verify_exit_ip", "strict_exit_proof", "exit_probe_urls",
              "min_kbps", "latency_basis", "load_proof", "load_deadline_sec",
              "load_min_bytes", "load_probe_url", "page_require_body"],
    "speed": ["fast_max_ms", "fast_factor", "fast_min_ms", "backup_max_ms",
              "baseline_ms_override", "max_acceptable_ms"],
    "how many": ["best_n", "bak_n", "gen_n", "max_per_endpoint", "max_per_proto"],
    "how hard": ["test_concurrency", "probe_concurrency", "batch_size",
                 "timeout", "startup_delay", "test_pace_ms", "probe_pace_ms",
                 "quic_block", "endpoint_quarantine_sec",
                 "probe_mode", "probe_timeout", "probe_retries",
                 "test_breaker_streak", "probe_breaker_window"],
    "pool size": ["tier_max", "prune_failures", "dead_archive_max",
                  "fail_demote_after",
                  "check_interval", "discover_interval"],
    "sources": ["domestic_sources", "custom_configs", "import_files"],
    "paths/connect": ["data_dir", "connect", "baseline_hosts"],
}

CONFIG_NOTES = {
    "targets": "what a node must reach to count as good; a host-refusal "
                 "answered over the tunnel (403/429/503) counts as reached; "
                 "empty = liveness only",
    "echo_url": "the cheap canary every test starts with (204, no body)",
    "page_probe_urls": "one REAL page must open, or the node is not 'alive'",
    "protocols": "which schemes are parsed and tested at all",
    "verify_exit_ip": "reject a node whose exit IP is your own line (leak)",
    "strict_exit_proof": "reject a node when its exit IP cannot be read at all",
    "min_kbps": "throughput floor in KB/s; 0 = off (never a latency rule)",
    "fast_max_ms": "the 'fast' ceiling before calibration overrides it",
    "backup_max_ms": "slower than this is not stored at all",
    "best_n": "how many nodes best.txt holds",
    "bak_n": "how many nodes bak.txt holds",
    "gen_n": "legacy size knob; gen.txt ALWAYS holds the whole remaining "
                 "live pool — no alive node is dropped for a cap",
    "max_per_endpoint": "max nodes per IP:port (one port cannot own best)",
    "max_per_proto": "max samples per protocol in the first pass (0 = all)",
    "test_concurrency": "parallel sing-box tests; lower it on a fragile line",
    "probe_concurrency": "parallel TCP probes; the cheapest filter there is",
    "batch_size": "nodes per sing-box process (blank = pick from concurrency)",
    "timeout": "seconds each node gets to start + answer the canary",
    "target_timeout": "seconds a node gets for the real target",
    "startup_delay": "wait after starting sing-box before the first request",
    "test_pace_ms": "random 0..N ms before each test start (anti rate-limit)",
    "probe_pace_ms": "random 0..N ms before each TCP probe",
    "probe_mode": "auto|on|off — TCP pre-filter before the expensive test",
    "probe_timeout": "seconds a TCP probe waits for a connect",
    "test_breaker_streak": "consecutive test fails before the breaker backs off",
    "profile_probe_urls": "direct-download endpoints for the line-profile probe",
    "profile_probe_seconds": "how long the throughput probe measures (seconds)",
    "throughput_kbps_override": "pin the measured download speed (KB/s); 0 = auto-probe",
    "probe_breaker_window": "dead probes in a row before a pause",
    "probe_breaker_pause_s": "how long that pause lasts",
    "verify_exit_ip": "reject a node whose exit IP is your own line (a leak)",
    "strict_exit_proof": "reject a node when its exit IP cannot be read at all",
    "min_kbps": "throughput floor in KB/s; 0 = off (never a latency rule)",
    "page_probe_urls": "one REAL page must open, or the node is not 'alive'",
    "shell_target_ok": "an SPA/JS-shell target still counts as reached (true)",
    "list_mode": "target = only target-passing nodes in best/bak; live = all alive",
    "list_fallback": "fill the list from alive nodes when none passed a target",
    "max_per_subnet": "max nodes per /24 (0 = off)",
    "subnet_prefix": "subnet size used by max_per_subnet",
    "fast_max_ms": "the 'fast' ceiling before calibration overrides it",
    "backup_max_ms": "slower than this is not stored at all",
    "check_interval": "seconds between checks in `loop`",
    "discover_interval": "seconds between discovers in `loop`",
    "tier_max": "sample size per tier; 0 = test everything (slow but thorough)",
    "prune_failures": "consecutive failures before a node is deleted for good",
    "dead_archive_max": "links per trash/dead-NNNN.txt archive file (rotation; revive feeds them back)",
    "probe_retries": "extra probe attempts after a failed ping before judging (0=one try)",
    "fail_demote_after": "consecutive full-test failures before a proven node leaves its tier (below = suspect only)",
    "load_proof": "finalists must carry one full payload to EOF + parallel requests (browser shape); failure = gen only, never best/bak/ok",
    "load_deadline_sec": "seconds the load-proof payload may take",
    "load_min_bytes": "minimum payload bytes the load proof must move",
    "load_probe_url": "the payload URL for the load proof",
    "page_require_body": "page proof needs a real body; a bare 204 does not count",
    "quic_block": "block UDP/443 (QUIC) in TUN configs so browsers fail fast to TCP",
    "endpoint_quarantine_sec": "seconds a hard-failed endpoint stays skipped on that line (0 = off)",
    "data_dir": "where state.json and best/bak/gen live — \"auto\" = "
                "~/.local/share/gozar ($XDG_DATA_HOME); $GOZAR_DATA_DIR wins",
}

DEFAULT_CONFIG = "config.json"


def describe_config(cfg: dict, path: str | None = None,
                    file_cfg: dict | None = None) -> list[tuple]:
    """Return [(group, key, value, source, note)] for every known setting.

    `source` is the honest answer to "why is this value what it is":
      default      nothing set it, this is the shipped value
      config.json  the file set it (and it may be stale)
      overridden   the file set it AND it differs from the shipped default
    """
    rows: list[tuple] = []
    file_cfg = file_cfg if file_cfg is not None else {}
    seen = set()
    for group, keys in CONFIG_GROUPS.items():
        for k in keys:
            if k in seen:
                continue
            seen.add(k)
            val = cfg.get(k)
            if k in file_cfg and file_cfg.get(k) is not None:
                src = ("overridden" if val != DEFAULTS.get(k) else "config.json")
            else:
                src = "default"
            rows.append((group, k, val, src, CONFIG_NOTES.get(k, "")))
    for k in sorted(set(DEFAULTS) - seen):
        if k.startswith("_"):
            continue
        src = "config.json" if k in file_cfg and file_cfg.get(k) is not None else "default"
        rows.append(("other", k, cfg.get(k), src, CONFIG_NOTES.get(k, "")))
    return rows


def _fmt_val(v) -> str:
    if isinstance(v, (list, tuple)):
        if not v:
            return "[]"
        if len(v) == 1:
            return str(v[0])
        return f"{str(v[0])} (+{len(v) - 1})"
    if isinstance(v, dict):
        return "{" + ", ".join(f"{a}={b}" for a, b in list(v.items())[:3]) + "}"
    if isinstance(v, bool):
        return "on" if v else "off"
    if v is None:
        return "—"
    return str(v)


def read_config_file(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        return {}
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except Exception:                                   # noqa: BLE001
        return {}


_COERCE_LIST = ("targets", "protocols", "page_probe_urls", "exit_probe_urls",
                "domestic_sources", "custom_configs", "import_files",
                "baseline_hosts")


def coerce_value(key: str, text: str):
    """Turn a command-line string into the type DEFAULTS says this key has.

    Deliberately strict about types and forgiving about shape: `targets` may be
    written as one URL, several spaces, or comma separated, because that is how
    people actually type it.
    """
    base = DEFAULTS.get(key)
    if key in _COERCE_LIST:
        parts = [x.strip() for x in str(text).replace(",", " ").split() if x.strip()]
        return parts
    if isinstance(base, bool):
        return str(text).strip().lower() in ("1", "true", "yes", "on", "y")
    if isinstance(base, int) and not isinstance(base, bool):
        return int(str(text).strip())
    if isinstance(base, float):
        return float(str(text).strip())
    if base is None:                       # accept a typed literal for unknown keys
        s = str(text).strip()
        if s.lower() in ("null", "none", "off", "-"):
            return None
        try:
            return json.loads(s)
        except Exception:                                # noqa: BLE001
            return s
    return str(text)


def write_config_key(path: str, key: str, value) -> dict:
    """Set ONE key in config.json, keeping everything else byte-identical."""
    p = Path(path)
    data = read_config_file(path)
    if value is None:
        data.pop(key, None)
    else:
        data[key] = value
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                 encoding="utf-8")
    return data
