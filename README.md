# gozar — public-open-proxy finder, verifier, personal gateway

Finds free public configs (vless/hy2/tuic/trojan/vmess/ss) from **tiered,
pre-tested GitHub sources**, verifies them **against YOUR real targets**
through sing-box, ranks them in a persistent state, and connects you via a
local proxy or a full TUN.

Built for weak / censored lines: cheap TCP probes before every
expensive sing-box test, per-tier cascade (stop early when enough), adaptive
latency thresholds derived from *your* baseline ping.

**How it was built:** entirely by *vibe coding* with an AI agent — the whole
repository, tests included, was written in conversation, then measured against
the real world (that is where every number in this README comes from). The code
is short, heavily commented, and every non-obvious decision records the failure
that taught it.

**Where your nodes live** is a real setting, not a hidden default:
`~/.local/share/gozar` unless you say otherwise — `$GOZAR_DATA_DIR`,
`gozar config --set data_dir=PATH`, or `gozar -o DIR`. See
[Where the pool lives](#where-the-pool-lives).

> Older HTTP/SOCKS4/SOCKS5 "proxy list" generation was removed in fd99e6f →
> a62cfed (see git history).

## Layout

```
gozar/
├── gozar-dev               # bash launcher (ulimit, venv, exec) — `./gozar-dev <command>`
│                           # named gozar-dev because a script called `cli` collides
│                           # with pip's own entry point of the same name
├── install.sh              # installs sing-box + venv (arch-detect)
├── config.json             # user overrides (defaults live in gozar/config.py)
├── requirements.txt        # aiohttp + aiohttp-socks (vendored under vendor/)
├── tools/                  # dev tools (not shipped in the wheel)
│   ├── gen-completions.py  # rewrites gozar/completions/ from the parser
│   ├── gen-flag-reference.py # rewrites docs/user/FLAGS-FA.md from the parser
│   ├── build-pyz.py        # writes dist/gozar.pyz (single-file build)
│   └── rescue.py           # standalone diagnosis, imports nothing from the project
├── packaging/
│   └── gozar         # the installed `gozar` command (explains a broken import)
├── gozar/completions/      # GENERATED from argparse (tools/gen-completions.py)
└── gozar/                  # the python package
    ├── cli.py              # CLI: argument parsing, command dispatch, cmd_* functions
    │
    ├── ui.py          # ⊙ shared vocabulary: OK/WARN/FAIL, say(), Ledger, wrap, table
    ├── doctor_checks.py    # ⊙ every doctor check as its own function + a registry
    ├── engines.py          # ⊙ the ONE resolver for the sing-box binary + version probe
    │
    ├── config.py           # DEFAULTS + load_config
    ├── sources.py     # measured/tested/bulk tiers + protocol sources
    ├── parser.py      # link → config dict (vless/vmess/trojan/ss/hy2/tuic/anytls)
    ├── runner.py      # sing-box instance(s) + real fetch + exit-IP tunnel proof
    ├── discover.py        # cascade discover + check, adaptive thresholds
    ├── store.py       # state.json: upsert/score/prune + selectors + freshness
    ├── output.py      # best/bak/gen .txt+.json+.summary.txt + sing-box group build
    ├── connect.py     # urltest group connect (nodes engine)
    ├── live.py        # live status board for a running tunnel
    ├── score.py       # source scoring against one target
    ├── thresholds.py       # adaptive fast/keep ceilings from your baseline
    ├── ui_pick.py          # interactive picker — curses TUI / stdin menu fallback
    ├── doctor.py           # ⊙ the running ORDER: static checks → live checks → verdict
    ├── selfcheck.py        # ⊙ did the install land intact? launcher → interpreter → files
    ├── checker.py          # tcp_ping, udp_quic_ping, baseline, classify, exit-IP proof
    └── display.py          # ⊙ colour/bar/card paint layer (cosmetics only)
```

`⊙` marks the shared pieces. The rule is one sentence: **wording lives in
`ui`, decisions live in the module that owns the fact, and `cli.py` only
routes.** A command never invents its own `[WARN]` or its own exit code any more.

### The three seams, with the code

```python
# 1. one vocabulary — every command speaks it
from .ui import OK, WARN, FAIL, say, Ledger
ledger = Ledger()
ledger.check(OK, "python 3.13")
ledger.check(FAIL, "sing-box not found")
return ledger.summary("All checks passed.", "issue(s) found.")   # 0 or 2

# 2. doctor is a list of functions, not a 250-line one
from .doctor_checks import registry, run
run("engine", cfg)        # -> ("ok", "sing-box (gozar engines dir): … [1.14.5]")
names()                   # -> ['python', 'packages', 'engine', 'limits', 'data', 'root']

# 3. one engine resolver, one version probe
from .engines import find_binary, source_of, first_version_line
first_version_line(find_binary("sing-box"))   # -> 'sing-box version 1.14.5'
```

Both are reachable from the command line, which is how you can tell they are
real seams and not just nicer file names:

```bash
gozar doctor --list-checks      # name + title of every check
gozar doctor --only engine      # run exactly one (exit 2 when it fails)
```

## Install — three ways while the package is not on PyPI yet

| # | for whom | command |
|---|---|---|
| 1 | **just try it, one file** | `curl -LO https://github.com/amirreaper/gozar/releases/latest/download/gozar.pyz` → `chmod +x gozar.pyz` → `./gozar.pyz engine install` |
| 2 | **from git, user-wide** | `pip install --user "gozar[engine] @ git+https://github.com/amirreaper/gozar.git"` |
| 3 | **developer checkout** | `git clone https://github.com/amirreaper/gozar.git && cd gozar && bash install.sh --venv` → `./gozar-dev` |

### `gozar: ModuleNotFoundError: No module named 'gozar'` — read this once

You will see this after a successful `pip install`. It is never one problem;
it is one of four, and they need different fixes. In order of frequency:

| # | cause | how you know | fix |
|---|---|---|---|
| 1 | **user site-packages is off** for the python the launcher uses (`PYTHONNOUSERSITE=1`, or `python -s`, common in managed shells) | `python3 -c "import site;print(site.ENABLE_USER_SITE)"` → `False` | `unset PYTHONNOUSERSITE`, or install into a venv (below) |
| 2 | **two pythons**: `pip` installed into one, the script runs the other (`/usr/bin/python3` vs `/usr/local/bin/python3`) | `head -1 $(command -v gozar)` shows a python that `pip --version` does not mention | use one interpreter for both, by full path |
| 3 | **venv without `--system-site-packages`** and the package went to `--user` | `python3 -c "import sys;print(sys.prefix)"` differs from the launcher's | install *inside* the venv, no `--user` |
| 4 | a leftover **`gozar/` directory without `__init__.py`** shadows the real package | `python3 -c "import importlib.util as u;print(u.find_spec('gozar'))"` → `origin=None` | delete that directory |

Two commands settle it, and neither needs the package to import:

```bash
gozar selfcheck          # if gozar runs at all: launcher → interpreter → files
python3 tools/rescue.py    # if it does not: standalone, imports nothing
```

The fix that avoids all four, and the one to recommend to anyone who is not
debugging:

```bash
python3 -m venv ~/.gozar
~/.gozar/bin/pip install "git+https://github.com/amirreaper/gozar.git"
~/.gozar/bin/gozar doctor
```

Since v2.1.2 the installed `gozar` command is a real script instead of a
setuptools stub, so a broken import prints those four causes and the exact
interpreter to reinstall with, then exits 2.

### Where the pool lives

`state.json`, `best/bak/gen` and `meta.json` live in **one** place, not in
whatever directory you happened to run from:

```
$GOZAR_DATA_DIR  >  data_dir in config.json  >  ~/.local/share/gozar   (XDG respected)
```

```bash
gozar status                          # prints the dir and where that choice came from
gozar config --set data_dir=~/my-pool # change it; an existing pool is copied over
gozar -o /tmp/pool discover           # one run only
```

Upgrading from 2.1.5 or older? The first run copies an existing `./data` pool
into the new location and says so (a copy — the old directory is left alone).

### Completions

```bash
gozar completion fish --install     # ~/.config/fish/completions/gozar.fish
gozar completion bash --install     # ~/.local/share/bash-completion/completions/
gozar completion zsh  --install     # ~/.zfunc/_gozar (+ one line in .zshrc)
gozar completion bash               # or just print it and redirect it yourself
```

They are generated from `argparse`, not written by hand:

```bash
python3 tools/gen-completions.py           # regenerate all three
python3 tools/gen-completions.py --check   # fails if they drifted
```

> `pip install gozar` will work once the package is on PyPI. Until then it is
> **not** published, and every doc here says so on purpose — a README that
> tells you to run a command that fails is worse than a longer one.

Whichever you pick, the first command is the same check:

```bash
gozar engine status        # or ./gozar-dev engine status in a checkout
```

`gozar` (pronounced *gozar*, "the passage") tests nodes with **sing-box**, a Go
binary. It is the one thing pip cannot carry, so `gozar engine install` fetches
the official release into `~/.local/share/gozar/engines/` (~40MB, no root,
checked when you run it — never in the middle of a test).

If you already have sing-box somewhere: `export GOZAR_SINGBOX=/path/to/sing-box`.
If you want pip to carry it: `pip install sing-box-bin` (a third-party repackage
of the official binaries — convenient, and `gozar engine status` tells you which
source it picked).

**Exit codes:** `0` good · `2` cannot run (no engine, bad usage) · `3` ran, nothing
passed · `130` stopped with Ctrl+C.

## Install & prerequisites

```bash
bash install.sh              # engine only: downloads sing-box into ./engines
bash install.sh --venv       # + a local .venv with aiohttp/aiohttp-socks
./gozar-dev doctor                 # proves engine + deps + a live test
```

NixOS / anything with nix:

```bash
nix-shell -p python3 python3Packages.aiohttp python3Packages.aiohttp-socks curl
# sing-box is auto-detected from ./engines, ~/.local/bin, or PATH:
#   nix-shell -p sing-box   (or: bash install.sh pulls the release binary)
```

**sing-box compatibility:** the bot auto-detects the sing-box version and
emits the config shape it needs (`endpoints` for ≥1.13, legacy `outbounds`
form for older builds like nixpkgs-stable), with a validate-and-fallback
pass. No sudo is needed in proxy mode on any version; `--mode tun` is the
only path that wants root.

## Quick start

```bash
gozar selfcheck                       # first: did the install land intact?
gozar doctor                          # env + sources + baseline + targets
gozar discover -t https://example.com/ -t https://www.gstatic.com/generate_204 -n 30
gozar run 5                           # find 5, verify, interactive picker, connect
gozar pick                            # live table: id, proto, latency, stability
                                      #   Enter=connect  d=drop  r=re-ping
                                      #   c=mass re-check + resort  f=list filter (all/fast/backup)  q=quit
gozar pick --from best                # start with only the best list visible
gozar drop 26e0e391                   # delete node by short id or list index
gozar check --drop-dead               # live re-check, purge nodes proven dead (suspect kept)
gozar revive                            # re-test newest trash/dead-NNNN.txt (dead nodes archive there as they die; suspects stay in state only)
gozar connect                         # urltest group over best nodes (proxy on :2080)
gozar hop                             # hop mode: best tun2 node via the pinned carrier
gozar hop find                        # pin a good carrier as the hop default
gozar swap -n 3                       # 3 nodes live behind ONE port; Ctrl+N swaps
gozar status                          # stats & current config summary
gozar list                            # best/bak/gen with short ids
gozar export                          # raw share links, one per line
gozar export --redact                 # same, credentials masked (safe to share)
gozar verify -n 10 --from all         # PROOF: did traffic really cross the node?
gozar verify --port 2080              # verify the live local proxy (connect mode)
```

### Multi-target

`-t URL` is repeatable; a node only counts as `target_ok` when **all** targets
pass (latency + real fetch + CF/poson detection). Config file equivalent:

```json
"targets": ["https://example.com/", "https://www.gstatic.com/generate_204"]
```

## Hop mode — one good carrier, everything through it

On a badly filtered line most nodes cannot even be dialed directly, and a
plain hunt starves. Hop mode flips the order: **first** find ONE good node —
fast, lightly filtered, real throughput — pin it as the carrier, then fetch
sources and test every candidate *through* it. Depth is exactly 1 (measured:
a second hop added no recall and collapsed throughput to the weakest link).

```bash
gozar hop                # connect the best tun2 node through the pinned carrier
gozar hop find           # find a good carrier and pin it as the default
gozar hop discover       # hunt through the carrier -> tun2.txt / tun2bak.txt
gozar hop check          # re-check the tun2 pool through the same pin
gozar hop pick           # choose a tun2 node yourself (starts on the tun2 filter)
gozar hop forget         # unpin the current carrier
gozar hop --strict       # 150KB load proof + throughput floor; fastest of top-3 verified wins
gozar hop -nf 20 -nt 30  # bare-hop cold start goals (defaults: 9 fast + 12 connected)
```

How the carrier is chosen and kept:

- **First good wins** by default: latency ≤ `--carrier-max-ms` (3000) and a
  full Google page + payload proof at ≥100 KB/s. `--carrier-find N` validates
  up to N good carriers and keeps the fastest instead.
- **Sticky pin**: the carrier is stored in `meta-tun2.json` and revalidated
  (not re-chosen) on the next run, so tun2 verdicts stay comparable. It is
  replaced only when it stops validating, with `--repick-carrier`, or by
  `hop find` / `hop forget`. Every tun2 record is stamped `via_carrier` with
  the ident that earned the verdict.
- **Bare `gozar hop`** live-verifies the best tun2 node *through* the carrier
  before connecting (refusal → verdict saved, next node tried). With no
  working pin it offers to find one (prompt on a tty, automatic in a pipe),
  hunts a small batch, then connects.
- Output is isolated: `tun2.txt`/`tun2bak.txt` (proved through the carrier,
  **no gen list** — a thin node is useless here, the carrier is the gen node)
  and `tun2-work/state-tun2.json`. Main `best/bak/gen/ok` are never touched.
- The legacy spellings `discover --via-carrier` / `check --via-carrier` keep
  working.

One more connect comfort (all modes): if the local port is busy (2080 taken
by a leftover proxy, say), gozar steps to the next free port — 2081, 2082… —
and tells you, instead of erroring. `--port` sets the starting point.

## Swap mode — N nodes behind one port, Ctrl+N to change

`gozar connect` hands your browser a urltest group: when a node dies, sing-box
picks another after a few minutes of failed requests. `gozar swap` is the
hands-on version:

```bash
gozar swap -t https://example.com/ -n 3
```

```
  swap mode · 12 node(s) behind one port · 3 kept ready
  Local proxy: socks5://127.0.0.1:2080  /  http://127.0.0.1:2080
  Config: ~/.local/share/gozar/swap.json   ·   control API: 127.0.0.1:2081
  Keys: Ctrl+N / n = next   Ctrl+P / p = previous   s = status   Ctrl+C = quit
  Auto-failover: 2 failed probes in a row → next live node
  ● #1 vless 207.244.243.12:443 (134ms) US  1/12  up 41s

  manual → #2 shadowsocks 82.38.31.35:8080 (407ms) NL
  ● #2 shadowsocks 82.38.31.35:8080 (407ms) NL  2/12  swap 1 · failover 0 · up 48s
```

How it is built, and why:

* **ONE sing-box, N outbounds, a `selector` in front.** The alternative — one
  process per node on `2080..2080+N-1` — needs N processes and, worse, means a
  swap re-points the port your browser is dialling: every open tab dies. Here the
  local port never changes, so a swap is invisible to the browser.
* **The switch is an API call, not a restart.** The engine exposes a Clash-style
  control API on `127.0.0.1:<port+1>`; `PUT /proxies/swap {"name":"s3"}` moves
  traffic. No restart, no dropped tunnel, nothing to wait for.
* **The probe goes THROUGH the node** (`/proxies/<tag>/delay`), so "alive" means
  sing-box actually fetched a URL through it — not that the local process is up.
* **The pool is the backups.** `-n N` (or `--standby K`) is the working set: the
  active node plus N−1 standbys held ready in the same process, so a failover is
  one HTTP call rather than a new discovery.
* **Ctrl+N moves to the next node, dead or not** — your call, not a guess.
  `Ctrl+P` goes back, `s` re-prints status. `Ctrl+C` still quits (the terminal
  is put in cbreak mode, not raw, so SIGINT is untouched).
* **Automatic failover, default ON.** Two failed probes in a row and gozar
  promotes the next node that actually answers. A manual swap is never undone by
  the watchdog, and a node you picked yourself is never "corrected" on a hunch.
* **`--min MS` (default 1500) is the ceiling** for a node to enter the working
  set; slower nodes stay in the list as a last resort, so a slow line still
  connects.

Switches: `--standby K`, `--min MS`, `--probe-every SEC`, `--fail-streak N`,
`--no-failover` (manual swaps only), `--no-keys` (headless), `--port`,
`--from best|bak|gen|all`. Full reference: [`docs/user/FLAGS-FA.md`](docs/user/FLAGS-FA.md).

## Line changes & noisy lines — a verdict is measured on ONE line, at ONE moment

Switching SIM/ISP (MCI → Irancell → ADSL) used to look like the pool had died:
`check`/`discover` found nothing, while the same nodes connected fine from the
saved list, and discover's "30 alive, 5 target-ok" did not match `pick`. The
lines really are different machines — DNS filtering, SNI/DPI resets, CGNAT
bursts and lossy radio are per-ISP and per-minute — so the tester now behaves
like it knows that:

* **One failed attempt is `suspect` (`?`), not death.** A proven node keeps its
  last-good tier/latency/target verdict until `fail_demote_after` (default **2**,
  hard mode 3) *consecutive* failures. `pick` re-verifies before connecting, so
  a suspect node that is truly gone is still refused at connect time — but a
  node that failed once during a reset storm is not erased. Recovery is
  automatic: the next pass clears the mark. A **leak** (exit IP == your own)
  still demotes immediately; it is evidence, not noise.
* **Stored nodes get one in-tunnel retry** (check, known re-check, pick verify):
  a lost echo/page/target *transport* burst is re-asked once. HTTP answers
  (403/429) are never retried — that is a verdict about the exit, not packet
  loss. New discover candidates stay cheap (no retry): a false negative there
  reappears from a source next run.
* **Failed TCP/QUIC probes are retried** (`probe_retries`, default 1, hard mode
  2) before a candidate is dropped or a stored node is even marked.
* **Slow-but-alive is gen, never invisible.** A target-OK node measured at
  5.2s on this line does not enter best/bak (your ceiling is honoured), but it
  lands in `gen.txt` and in the counts — previously it vanished from every
  file while discover had just counted it, which is exactly the
  "discover says 5, pick shows 2" report.
* **The numbers now reconcile.** Run counters count *unique* nodes once;
  every run ends with a `Pool now:` line (usable = fast+bak+gen, slow ⊂ gen,
  suspect, dead) that is exactly what `pick` shows. Pick's default view shows
  every target-ok node (any tier); load-proof failures
  (only recorded when the `load_proof` knob is on) are hidden there and
  explained in gen instead. A target that *refuses* the probe (403/429/503
  answered over the tunnel — e.g. Wikimedia refusing cloud exits for our
  probe fingerprint while a browser gets 200) counts as reached: the
  tunnel carried the request. The run summary names the top failing
  target instead of a bare "0 target-ok".
* **Which line proved a node is remembered** (`ok_lines`, `last_fail_line`):
  "solid on ADSL, unreachable from this SIM right now" is a state the UI can
  express instead of a mystery. Baseline and own-IP probes also race in
  parallel now, and a run no longer crashes when every baseline host is
  unreachable on a filtered line.

Knobs (config.json): `fail_demote_after`, `probe_retries`. Set
`fail_demote_after: 1` to restore the old instantaneous behaviour.

## Weak lines: knobs, not modes (the `--special` preset is deleted)

v2.4.0 shipped a `--special` preset for lines where the filter itself kills
sustained flows. Field testing showed it made discovery far slower and found
fewer servers (its 2-way test concurrency alone starved the hunt), so v2.4.1
**deleted the flag and the preset entirely** — by explicit user verdict.
The underlying knobs remain in `config.json` for manual tuning, all off by
default, speed first: `load_proof`, `load_deadline_sec`, `load_min_bytes`,
`load_probe_url`, `page_require_body`, `quic_block`,
`endpoint_quarantine_sec`, `min_kbps`, `max_per_subnet`.

Guarantee: **no live server is ever lost to a list-size knob.** Every usable
node sits in exactly one of `best.txt` / `bak.txt` / `gen.txt`; target-OK
overflow past best+bak lands in gen (v2.4.0 silently dropped it), and gen is
never capped. Connected ⇒ top lists first; alive ⇒ at least gen.

## Sources: what we carry and why

```bash
gozar sources --list             # the inventory, offline: tier, provenance, last yield
gozar sources -t https://example.com/   # measure every source against YOUR target (~7 min)
```

Three tiers, fetched in this order: **measured** (the maintainer proves each
link before publishing) → **tested** (community lists with real test results) →
**bulk** (everything else). Re-measured 2026-11-14 over 264 samples:

| tier | parsed | reached target | yield per 1000 parsed |
|---|---|---|---|
| measured | 9,283 | 40 | **4.31** |
| tested | 25,863 | 42 | 1.62 |
| bulk | 16,119 | 10 | 0.62 |

The order is about how much the source proves about itself, not which target
scored best on one day — a target measurement is a measurement of the target
too. Two dead sources (HTTP 404) were retired in the same sweep.

### Your own links: three ways in

```bash
# 1. one-off file or link, tested FIRST, before any tier is fetched
gozar discover -i ~/my-nodes.txt -t https://example.com/
gozar discover -i "vless://..." -i "ss://..."

# 2. keep it in the config, applied to every run
gozar config --set custom_configs="$HOME/my-nodes.txt"
gozar config --set import_files="$HOME/more-links.txt"

# 3. a URL of your own (any http(s) subscription, base64 or raw)
gozar config --set custom_configs="https://example.com/my-sub"
```

Accepted input: raw `vless/vmess/trojan/ss/hysteria2/tuic/wireguard://` lines,
base64 subscription content, or a mixed file — every line is parsed, deduped by
endpoint, and tested before anything from the public tiers. `-i` is repeatable.

## How it decides (6 stages)

1. **fetch** — tier-by-tier (trusted → good → medium), stops early once enough
2. **probe** — TCP ping per candidate (400-way); QUIC/UDP protos get a real RFC 9000
   Version-Negotiation probe instead of being killed by a TCP-only check
3. **sing-box test** — real echo through the candidate, up to 6 nodes per process
4. **tunnel proof** — the public exit IP is read *through* the tunnel and compared
   with your own line IP; equal ⇒ `leak` ⇒ node rejected
5. **target check** — real fetch of *your* target(s) with full browser headers;
   CF-block/challenge filtered
6. **persist & rank** — state.json with success/fail/success-rate/avg latency and
   per-check freshness (`last_check`, `alive_now`, `last_result`), adaptive
   fast/bak thresholds from *your* baseline ping

## Architecture guarantees

- **a 2xx answer is never trusted as proof of tunneling** — exit-IP verification is on
  by default (`--strict-exit` to also reject nodes whose exit IP cannot be read)
- atomic state writes (tmp + rename) plus **incremental real-time persistence**: every
  node is written to `state.json` / `best.txt` / `bak.txt` / `gen.txt` the moment it is
  tested, and Ctrl+C saves everything found so far (second Ctrl+C force-quits)
- prune on consecutive failures / last-ok age
- unreachable sources are **named**, never fatal (filtered networks reality)
- third-party passthrough proxies intentionally excluded (mirror injection)
- CLI exit codes: 0 ok, 2 usage/no-data, 3 verification failed

## Daily workflow (3 short rituals)

```bash
gozar discover -t https://example.com/ -n 20   # 1) hunt + test (2-4 min)
gozar check                                    # 2) re-check the pool, prune dead
gozar connect                                  # 3) local proxy on your best nodes :2080
```
Pool dry (`best < 5`)? Re-hunt, or ask what your line can actually do:
```bash
gozar discover -t https://example.com/ -n 30 --hard
gozar calibrate                # measure your line, propose the ceilings
```

## Golden nodes ⭐ — the manual "might come back" pool

Good public nodes usually die within hours, but some are real keys that
revive after a few days. `gozar pick` lets you pin them:

- press `g` on any row (text menu: `g 3`) — the row shows `*` and is always
  listed FIRST in pick.
- golden nodes are NEVER auto-pruned (not by `prune_failures`, not by
  `--drop-dead`); only you remove them (`g` again or `d`).
- `gozar check` still re-tests them every round — if one revives it flows
  back into the fast tier automatically.
- `gozar status` counts them; `gozar list` marks them with `*`.

## Display & list actions (v1.3.1)

- per-run node table with latency bars and stars (★ fast, ● backup, ☓ dead)
- live progress bar line on TTY (Style C1), heartbeat when piped
- boxed summary card after every tier
- `gozar list --pin N...` / `--drop N...` / `--recheck`

## The 3 categories: best / bak / gen

Every node you can actually use lands in exactly one of three lists, written to
`data/` as `.txt` (raw links), `.json` (records) and `.summary.txt` (human table):

| list | file | what it means | glyph |
|---|---|---|---|
| **best** | `best.txt` | fast **and** opens your target(s) | ★ |
| **bak**  | `bak.txt`  | connected, opens your target(s), higher latency (or overflow of `best_n`) | ● |
| **gen**  | `gen.txt`  | connected & healthy but **did not** open your target — still fine for Telegram / general web | ◆ |

So a day when your target is unreachable everywhere does not leave you with zero
nodes: `gen.txt` still has working exits.

### How many do you want — and how many *kinds*

`-n` answers one question ("how many fast nodes"). The two questions it was
doing at once are now separate, because they have different answers on a
filtered line:

| flag | question | what it fills |
|---|---|---|
| `-nf N` (or `-n N`) | how many nodes are **connected AND quick** | `best` |
| `-nt N` | how many nodes are **merely connected and working** | `best` + `bak` |

```bash
gozar discover -nf 20 -nt 60 -t https://example.com/
#   20 quick ones in best, and 40 more connected ones in bak
gozar list -nf 5 -nt 40        # same question, against the pool you already have
```

`-nt` is the answer to "this site only has a handful of working nodes": it lets
slower — and, when the target itself is walled, even target-unproven — nodes
fill the rest of the list instead of leaving it half empty. Without `-nt`,
nothing changes: `-n 30` still means "30 best, and target-OK is required".

```bash
gozar connect                 # best (auto-falls back to bak, then gen)
gozar connect --from bak      # explicit
gozar connect --from gen      # general/Telegram pool
gozar list                    # all three lists
gozar pick                    # f cycles: usable / fast / backup / general / slow / dead
```

## What `discover` shows you

One live panel, from the first second to the last, and **every number only ever
grows** (each phase used to render itself, so tier 1 could report 3 target-OK
nodes and tier 2 immediately print alive=0 — the nodes were never lost, only
the display):

```
  gozar discover · fast 12/40 · connected 18/80 · 17:24:55 · 0m41s · example.com
       line  0 ms baseline → fast ≤ 1200 ms, keep ≤ 4000 ms
      goals  fast 40  connected 80
   sources  44 across measured → tested → bulk
  sources ████████████░░░░ 12/15  9.0k links · Au1rxx/free-vpn-subscriptions 1 dead
  fetching measured    ████░░░░░░░░  fast 12/40  alive 18  target-ok 17  tested 140 ▁▁▂▃▅
  batch ███████░░░░░░░░░ 140/1450 · 6.2/s · eta 3m31s

  tier         parsed  sampled  tested  alive  t-ok  fast  delivery       time
  known            62       62      40     18    17    12  ███████░  42%  0m21s
  measured       6535     1450     140     18    17    12  ████░░░░  38% ›
```

* **sources** answers "how many are left and which one am I on" in one line —
  not one line per source, and not a silent wait.
* **delivery** is the per-tier yield as a bar, so a tier that returns 0 while
  another returns 60% is visible without arithmetic.
* **▁▂▃▅** is the latency shape of what has been found so far.
* Piped output (`| tee`, CI, `nohup`) gets one compact line per 10% instead —
  no cursor escapes in a log file.

At the end the panel becomes a single `done` block, and the found nodes are
grouped the way the pool is: **fast · best**, **slower · bak**, **connected ·
no target** — capped, with the full lists one `gozar list` away.

## Every flag, in one place

`gozar <cmd> -h` is the source of truth for one command; **`docs/user/FLAGS-FA.md`**
is the generated reference for all of them (every command, every flag, Persian
one-liners). It is produced from the parser by `tools/gen-flag-reference.py`,
and a contract fails if it is out of date — that is the only way a reference
stays true.

## Three diagnostics, three different questions

| command | question | cost |
|---|---|---|
| `gozar selfcheck` | is the **install** intact? (which interpreter, two launchers on PATH, files) | instant, offline |
| `gozar doctor` | is the **machine** ready? (sing-box, packages, ulimits, pool, own IP, targets, one sample) | ~30 s |
| `gozar verify` | do the **nodes** really tunnel? (per-node exit-IP + page proof, leak detection) | ~1 s per node |

`gozar diag` runs the three in that order (cheap → expensive) and says which
one found a problem. They are not three versions of the same thing: a broken
install makes `doctor` meaningless, and a failed sample in `doctor` says nothing
about the nodes you already stored.

## Tunnel proof — a 2xx is not evidence

`echo_url` defaults to `generate_204`, whose body is **empty**. Before v1.5.0 that
meant the bot only knew "some 2xx came back" — on an interfered or transparent line
the answer can arrive **without ever crossing the node**, so dead nodes were reported
as alive and fast.

Now every run:

1. reads **your own public IP directly** (no proxy) — the proof baseline, printed as
   `Tunnel-proof baseline: your own line IP = ...`
2. reads the **exit IP through the tunnel** (`cdn-cgi/trace` gives `ip=` + country +
   colo, with 6 fallback services; IPv4 **and** IPv6)
3. if `exit IP == your own line IP` ⇒ **`leak`** ⇒ the node is rejected, marked in
   `state.json` and reported as `[LEAK] ...`

The probe runs **concurrently** with the target check, so it costs ~0 extra time.

```bash
gozar verify -n 10 --from all     # per node: TUNNELED ✓ / LEAK ✗ / UNVERIFIED ? / DEAD ✗
gozar verify --port 2080          # verify the proxy `gozar connect` is serving right now
gozar discover --strict-exit      # also reject nodes whose exit IP cannot be read
gozar discover --no-exit-proof    # turn the proof off (not recommended)
```

`UNVERIFIED ?` means the exit-IP services were unreachable through that node — it may
still work, it just could not be proven.

### "curl says 403 but the bot says it works" — both are right

Targets behind Cloudflare (example.com included) apply a **bot rule on User-Agent**.
Measured live through the *same* proxy in the *same* second:

```bash
curl -x socks5h://127.0.0.1:2080 -I https://example.com/
# HTTP/2 403 + cf-mitigated: challenge + "Just a moment..."   <- curl's own UA

curl -x socks5h://127.0.0.1:2080 -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) \
  AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" -I https://example.com/
# HTTP/2 200 + cf-ray: ...-DFW                                <- same node, browser UA
```

Receiving that 403 *from Cloudflare's edge* is itself proof the tunnel worked.
`gozar verify --port 2080` prints both answers side by side so you never have to guess.
Also note `socks5h://` (remote DNS) vs `socks5://` (local DNS) — on a poisoned line the
latter can fail even with a perfect node.

## Check & re-check: reading the numbers

`gozar check` re-tests the pool and the display now always tells you **how fresh** each
number is:

```
Pool after check: 17 usable = 3 fast + 10 bak + 4 gen | dead=5 (5 died now, 0 revived, 0 promoted, 1 demoted)
  ☓ trojan      141.193.213.172:443 — dead (no answer)
  dead nodes left the pool; they stay in state and come back automatically if they pass a later check
```

The contract:

- every record carries `last_check`, `alive_now`, `last_result` (`ok` / `no_target` /
  `cf_challenge` / `cf_block` / `leak` / `dead` / `probe_dead`) and `last_error`
- a node that fails a check moves to `tier=dead`: it **leaves** `best/bak/gen`, the
  output files and the default picker view immediately
- dead nodes are **retried on every later check** and revive automatically when they
  pass again (`revived=N` in the summary) — the pool never shrinks permanently
- a stale latency is shown greyed with a `~` prefix (`~452ms` = last known, not current),
  and every row ends with `last:FAIL·25s (dead)` or `last:ok·2m`
- `gozar pick` → `f` → `dead` lists them so you can bulk-delete with `d`;
  `gozar list` prints a note saying how many are hidden
- `gozar status` shows `usable / dead` and how long ago the last check ran

## Version history

* **v2.3.1** — line-change resilience: one failed attempt = suspect (`?`),
  not death; in-tunnel retry for stored nodes; probe retries; slow nodes
  land in gen instead of vanishing; run/pool/pick counts reconciled.
* **v2.3.0** — `gozar swap`: N nodes behind one port, Ctrl+N/Ctrl+P to switch,
  auto-failover, Clash-API control.
* **v2.2.2** — `-nt` is a hard stop (goal measured per result, not per batch);
  `check` wears the shared panel.

Every change, bug and the reason behind each decision lives in `CHANGELOG.md`; it is not duplicated here.

## Tests

The contract suite lives in `tests/test_contracts.py` (424 checks, no
network needed) and pins the decisions that are easy to undo by accident:
what "usable" means, the three pools, the shell-target verdict, Ctrl+C bounds.

```bash
python3 tests/test_contracts.py     # PASS/FAIL table, exit 1 on any FAIL
```

Live runs use a throwaway data dir, so they never touch your pool:

```bash
gozar -o /tmp/try discover -t https://example.com/ -n 5
```

## Harsh-phase flags: --open-sni & --safe-ports

Measured on a real filtered line (Oct 2026): exotic node SNIs get
TLS-reset at handshake, uncommon ports get killed, but `*.ir` plus a few
big hosts always complete TLS.

```bash
bot discover --open-sni                 # node SNI must be in today's open set
bot discover --safe-ports               # only ports 443/8443/80/2083
bot discover --cdn --open-sni --safe-ports -i links.txt   # full-shutdown combo
```

All flags are off by default — default behaviour stays broad/global.

## National-internet mode (--cdn) — Cloudflare-fronted only

During "national internet" phases almost every server dies but the
Cloudflare edge usually stays reachable (domestic services use it too).
`--cdn` keeps only nodes whose server IP sits in the official CF IPv4
ranges (15 ranges pinned in code):

```bash
bot discover --cdn
bot discover --cdn -i links.txt --domestic   # full-shutdown combo
```

## Import your own links (-i FILE) — tested first

Got a bunch of node links from a Telegram channel or a free sub? Drop them
into a file (mixed raw links, `#` comments, base64 sub blocks — all fine):

```bash
bot discover -i links.txt          # your links are tested BEFORE the tiers
bot discover -i a.txt -i b.txt     # repeatable
```

The full parser extracts every valid vless/hy2/trojan/vmess/ss/tuic/anytls
link, dedupes them, counts and drops garbage
(`3 valid links (1 skipped as garbage)`). Since they are hand-picked, they
get the real sing-box test before known nodes and before the source tiers.
Survivors land in state like everything else.

## Shutdown mode — domestic sources (--domestic)

When international internet is fully cut, GitHub sources do not load.
Add Iranian-hosted subscription URLs to `config.json`:

```json
"domestic_sources": ["https://sub.example.ir/nodes.txt"]
```

- normal mode: domestic sources are fetched FIRST (cheap if offline)
- full shutdown: `gozar discover --domestic` reads ONLY these and still hunts
  for working nodes

## Tips for harsh lines

```bash
gozar discover --probe-concurrency 200 --concurrency 6 --max-per-proto 150 -n 30
gozar loop --check-interval 1800 -n 20            # self-maintaining in background

# pacing + circuit breaker + target-based latency are ON BY DEFAULT
# (probe jitter 15ms / test jitter 50ms / breaker 25-fails backoff).
# Tune only if your line is harsher than usual:
gozar discover --pace 200        # raise pacing; set 0 to disable

# be boring about it: fewer parallel tests, longer timeouts, keep going
gozar discover --hard -n 30

# find out whether the pool or the line is the problem
gozar doctor

# rank by echo ping instead of target download time (opposite of default):
gozar discover --latency-basis echo
```

## Safe defaults (always on)

- probe/test pacing jitter (15/50ms) — avoids port-scan-looking bursts
- circuit breakers — 25 consecutive test fails → exponential backoff; 400 dead probes in a row → 20s pause
- `latency_basis=target` — ranking uses real target download time when targets are configured

Manual/confirm-only: `--drop-dead`, `--verify-ssl`.
