# مرجع پرچم‌ها — هر دستور، همهٔ پرچم‌هایش

> این فایل **از خود پارسر تولید می‌شود** (`tools/gen-flag-reference.py`)، پس نمی‌تواند از کد عقب بماند.
> اگر پرچمی این‌جا نیست، وجود ندارد؛ اگر این‌جاست، همان توضیحی را دارد که `gozar <cmd> -h` می‌دهد.
>
> نسخه: v · هر دستور `-h` مستقل خودش را هم دارد.

## فهرست

- [`gozar discover`](#gozar-discover)
- [`gozar check`](#gozar-check)
- [`gozar loop`](#gozar-loop)
- [`gozar connect`](#gozar-connect)
- [`gozar run`](#gozar-run)
- [`gozar list`](#gozar-list)
- [`gozar pick`](#gozar-pick)
- [`gozar hop`](#gozar-hop)
- [`gozar drop`](#gozar-drop)
- [`gozar verify`](#gozar-verify)
- [`gozar status`](#gozar-status)
- [`gozar config`](#gozar-config)
- [`gozar calibrate`](#gozar-calibrate)
- [`gozar sources`](#gozar-sources)
- [`gozar diag`](#gozar-diag)
- [`gozar selfcheck`](#gozar-selfcheck)
- [`gozar doctor`](#gozar-doctor)
- [`gozar engine`](#gozar-engine)
- [`gozar completion`](#gozar-completion)

---

## `gozar discover`

Fetches configs from public sources, runs TCP probes, and tests with sing-box until enough good nodes are found.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `-t, --target VALUE` | Target URL to test — repeatable (-t A -t B) or comma-separated (-t 'A,B,C'); there is no limit on how many. Leave it empty to run in liveness-only mode. |
| `--no-target` | liveness-only mode: ignore targets from config.json and keep every node that is really ALIVE (echo + page + exit proof). Same as -t '' . |
| `-n, --count VALUE` | How many FAST nodes you want (same as -nf). This is the speed question: 'give me N quick ones'. |
| `-nf, --fast-n VALUE` | Fast-node target: how many nodes must be BOTH connected and quick. Wins over -n. |
| `-nt, --connected-n VALUE` | Connected target: how many nodes need to be merely connected and working, speed aside. Set it above -nf and the extra slot into bak; useful on targets that simply have very few working nodes. |
| `--bak VALUE` | Extra backup slots on top of -nf (only used when -nt is not given) |
| `-p, --protocols VALUE` | Protocols, comma-separated: hysteria2,vless,trojan,... |
| `--baseline-ms VALUE` | _(internal)_ |
| `--fast-factor VALUE` | _(internal)_ |
| `--fast-max VALUE` | Max latency for 'fast' tier (default 500) |
| `--min-speed, --min-kbps VALUE` | Minimum REAL throughput in KB/s (measured on the 100KB load page); slower nodes never enter best/bak. Latency has its own flags: --fast-max / --bak-max. Note the 'fast' tier itself is latency-based; this adds a throughput floor on top. |
| `--bak-max VALUE` | Latencies above this are not stored at all |
| `--max-per-proto VALUE` | Max initial samples per protocol (0 = unlimited) |
| `--max-per-subnet VALUE` | Max candidates from one /24 so a single host cannot fill the pool (default 6, 0 = off) |
| `--reset` | start from an EMPTY pool (the old state.json is archived, not deleted) |
| `--list-mode VALUE` | target (default): best/bak = passed every target, the rest stay alive in gen; live: list every alive node, target-OK first |
| `--strict-target` | OLD strict behaviour: list ONLY nodes that passed every target (default: alive+usable, target-OK first) |
| `--concurrency VALUE` | Concurrent sing-box tests (default 14) |
| `--probe-concurrency VALUE` | Concurrent TCP probes (default 400) |
| `--probe VALUE` | TCP/QUIC pre-filter: auto (default — decides per run by sampling whether the line looks open), on (always), off (never). It only changes how many candidates sing-box starts for, never which ones PASS the real test. |
| `--no-probe` | alias for --probe off |
| `--timeout VALUE` | Echo timeout (advisory: on a healthy line the derived line-profile deadlines dominate) |
| `--target-timeout VALUE` | Per-target timeout (advisory: see --timeout) |
| `--startup-delay VALUE` | sing-box startup delay per test |
| `--verify-ssl` | Enforce strict TLS verification |
| `--no-exit-proof` | disable the exit-IP tunnel proof (faster, but a 2xx no longer proves traffic crossed the node) |
| `--strict-exit` | reject nodes whose exit IP cannot be read (paranoid mode for interfered/transparent lines) |
| `--no-verify-ssl` | Disable TLS verification |
| `--pace VALUE` | spread test/probe starts (random jitter 0..MS) — anti rate-limit for lines that die after ~200 nodes |
| `--breaker` | accepted for compatibility: the circuit breaker is always on (see test_breaker_streak / probe_breaker_window in config.py) |
| `--latency-basis VALUE` | latency ranking basis: echo (default) or target (download time of the target site — closest to real UX) |
| `--cdn` | test ONLY Cloudflare-fronted nodes (CF ranges) — the nodes that survive 'national internet' phases |
| `-i, --import VALUE` | local file with raw node links (mixed lines or base64 sub content); parsed+deduped links are tested FIRST, before known nodes and tiers (repeatable) |
| `--open-sni` | keep ONLY nodes whose SNI is in today's open corridor set (*.ir always passes; foreign hosts from a saved shutdown profile + built-in safe list) |
| `--safe-ports` | keep ONLY nodes on filter-friendly ports (443, 8443, 80, 2083) |
| `--domestic` | use ONLY domestic (.ir) sources from config [domestic_sources] — for a full internet shutdown |
| `--via-carrier` | hunt THROUGH one fast carrier node: pick it (explicit --carrier-file first, then the stored pool, then a short hunt), fetch sources and test candidates through it, and publish tun2.txt/tun2bak.txt (proved only, no gen). Main lists/state are untouched. Depth is 1 carrier. (Legacy spelling of `gozar hop ...`.) |
| `--carrier-file VALUE` | carrier node file (one node link, or a gozar list file); checked FIRST and never silently substituted |
| `--carrier-max-ms VALUE` | carrier ceiling + tun2 latency ceiling in ms (default 3000) |
| `--carrier-find VALUE` | validate up to N good carriers and keep the fastest (default 1: first good carrier wins, work starts now). Interactive TTY hunts: Ctrl+T takes the best-so-far |
| `--repick-carrier` | ignore the carrier pinned by the last tun2 run and pick fresh (old verdicts stay stamped via_carrier) |

```bash
gozar discover -t https://example.com/ -n 20
gozar discover -n 30 --cdn            # Cloudflare-fronted only
gozar discover --reset                # archive the old pool first
```

## `gozar check`

Re-checks currently stored best/bak nodes, drops dead ones, and re-tiers fast/slow.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `-t, --target VALUE` | Target URL to test — repeatable (-t A -t B) or comma-separated (-t 'A,B,C'); there is no limit on how many. Leave it empty to run in liveness-only mode. |
| `--no-target` | liveness-only mode: ignore targets from config.json and keep every node that is really ALIVE (echo + page + exit proof). Same as -t '' . |
| `-n, --count VALUE` | How many FAST nodes you want (same as -nf). This is the speed question: 'give me N quick ones'. |
| `-nf, --fast-n VALUE` | Fast-node target: how many nodes must be BOTH connected and quick. Wins over -n. |
| `-nt, --connected-n VALUE` | Connected target: how many nodes need to be merely connected and working, speed aside. Set it above -nf and the extra slot into bak; useful on targets that simply have very few working nodes. |
| `--bak VALUE` | Extra backup slots on top of -nf (only used when -nt is not given) |
| `-p, --protocols VALUE` | Protocols, comma-separated: hysteria2,vless,trojan,... |
| `--baseline-ms VALUE` | _(internal)_ |
| `--fast-factor VALUE` | _(internal)_ |
| `--fast-max VALUE` | Max latency for 'fast' tier (default 500) |
| `--min-speed, --min-kbps VALUE` | Minimum REAL throughput in KB/s (measured on the 100KB load page); slower nodes never enter best/bak. Latency has its own flags: --fast-max / --bak-max. Note the 'fast' tier itself is latency-based; this adds a throughput floor on top. |
| `--bak-max VALUE` | Latencies above this are not stored at all |
| `--max-per-proto VALUE` | Max initial samples per protocol (0 = unlimited) |
| `--max-per-subnet VALUE` | Max candidates from one /24 so a single host cannot fill the pool (default 6, 0 = off) |
| `--reset` | start from an EMPTY pool (the old state.json is archived, not deleted) |
| `--list-mode VALUE` | target (default): best/bak = passed every target, the rest stay alive in gen; live: list every alive node, target-OK first |
| `--strict-target` | OLD strict behaviour: list ONLY nodes that passed every target (default: alive+usable, target-OK first) |
| `--concurrency VALUE` | Concurrent sing-box tests (default 14) |
| `--probe-concurrency VALUE` | Concurrent TCP probes (default 400) |
| `--probe VALUE` | TCP/QUIC pre-filter: auto (default — decides per run by sampling whether the line looks open), on (always), off (never). It only changes how many candidates sing-box starts for, never which ones PASS the real test. |
| `--no-probe` | alias for --probe off |
| `--timeout VALUE` | Echo timeout (advisory: on a healthy line the derived line-profile deadlines dominate) |
| `--target-timeout VALUE` | Per-target timeout (advisory: see --timeout) |
| `--startup-delay VALUE` | sing-box startup delay per test |
| `--verify-ssl` | Enforce strict TLS verification |
| `--no-exit-proof` | disable the exit-IP tunnel proof (faster, but a 2xx no longer proves traffic crossed the node) |
| `--strict-exit` | reject nodes whose exit IP cannot be read (paranoid mode for interfered/transparent lines) |
| `--no-verify-ssl` | Disable TLS verification |
| `--pace VALUE` | spread test/probe starts (random jitter 0..MS) — anti rate-limit for lines that die after ~200 nodes |
| `--breaker` | accepted for compatibility: the circuit breaker is always on (see test_breaker_streak / probe_breaker_window in config.py) |
| `--latency-basis VALUE` | latency ranking basis: echo (default) or target (download time of the target site — closest to real UX) |
| `--cdn` | test ONLY Cloudflare-fronted nodes (CF ranges) — the nodes that survive 'national internet' phases |
| `-i, --import VALUE` | local file with raw node links (mixed lines or base64 sub content); parsed+deduped links are tested FIRST, before known nodes and tiers (repeatable) |
| `--open-sni` | keep ONLY nodes whose SNI is in today's open corridor set (*.ir always passes; foreign hosts from a saved shutdown profile + built-in safe list) |
| `--safe-ports` | keep ONLY nodes on filter-friendly ports (443, 8443, 80, 2083) |
| `--domestic` | use ONLY domestic (.ir) sources from config [domestic_sources] — for a full internet shutdown |
| `--via-carrier` | hunt THROUGH one fast carrier node: pick it (explicit --carrier-file first, then the stored pool, then a short hunt), fetch sources and test candidates through it, and publish tun2.txt/tun2bak.txt (proved only, no gen). Main lists/state are untouched. Depth is 1 carrier. (Legacy spelling of `gozar hop ...`.) |
| `--carrier-file VALUE` | carrier node file (one node link, or a gozar list file); checked FIRST and never silently substituted |
| `--carrier-max-ms VALUE` | carrier ceiling + tun2 latency ceiling in ms (default 3000) |
| `--carrier-find VALUE` | validate up to N good carriers and keep the fastest (default 1: first good carrier wins, work starts now). Interactive TTY hunts: Ctrl+T takes the best-so-far |
| `--repick-carrier` | ignore the carrier pinned by the last tun2 run and pick fresh (old verdicts stay stamped via_carrier) |
| `--prune-failures VALUE` | Drop node after N consecutive failures |
| `--drop-dead` | immediately delete nodes failing THIS check (skip prune_failures wait) |

```bash
gozar check                           # re-test what is stored
gozar check -t https://example.com/ --drop-dead
```

## `gozar loop`

Runs an initial discover then re-checks every check-interval seconds; re-discovers when best runs low.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `-t, --target VALUE` | Target URL to test — repeatable (-t A -t B) or comma-separated (-t 'A,B,C'); there is no limit on how many. Leave it empty to run in liveness-only mode. |
| `--no-target` | liveness-only mode: ignore targets from config.json and keep every node that is really ALIVE (echo + page + exit proof). Same as -t '' . |
| `-n, --count VALUE` | How many FAST nodes you want (same as -nf). This is the speed question: 'give me N quick ones'. |
| `-nf, --fast-n VALUE` | Fast-node target: how many nodes must be BOTH connected and quick. Wins over -n. |
| `-nt, --connected-n VALUE` | Connected target: how many nodes need to be merely connected and working, speed aside. Set it above -nf and the extra slot into bak; useful on targets that simply have very few working nodes. |
| `--bak VALUE` | Extra backup slots on top of -nf (only used when -nt is not given) |
| `-p, --protocols VALUE` | Protocols, comma-separated: hysteria2,vless,trojan,... |
| `--baseline-ms VALUE` | _(internal)_ |
| `--fast-factor VALUE` | _(internal)_ |
| `--fast-max VALUE` | Max latency for 'fast' tier (default 500) |
| `--min-speed, --min-kbps VALUE` | Minimum REAL throughput in KB/s (measured on the 100KB load page); slower nodes never enter best/bak. Latency has its own flags: --fast-max / --bak-max. Note the 'fast' tier itself is latency-based; this adds a throughput floor on top. |
| `--bak-max VALUE` | Latencies above this are not stored at all |
| `--max-per-proto VALUE` | Max initial samples per protocol (0 = unlimited) |
| `--max-per-subnet VALUE` | Max candidates from one /24 so a single host cannot fill the pool (default 6, 0 = off) |
| `--reset` | start from an EMPTY pool (the old state.json is archived, not deleted) |
| `--list-mode VALUE` | target (default): best/bak = passed every target, the rest stay alive in gen; live: list every alive node, target-OK first |
| `--strict-target` | OLD strict behaviour: list ONLY nodes that passed every target (default: alive+usable, target-OK first) |
| `--concurrency VALUE` | Concurrent sing-box tests (default 14) |
| `--probe-concurrency VALUE` | Concurrent TCP probes (default 400) |
| `--probe VALUE` | TCP/QUIC pre-filter: auto (default — decides per run by sampling whether the line looks open), on (always), off (never). It only changes how many candidates sing-box starts for, never which ones PASS the real test. |
| `--no-probe` | alias for --probe off |
| `--timeout VALUE` | Echo timeout (advisory: on a healthy line the derived line-profile deadlines dominate) |
| `--target-timeout VALUE` | Per-target timeout (advisory: see --timeout) |
| `--startup-delay VALUE` | sing-box startup delay per test |
| `--verify-ssl` | Enforce strict TLS verification |
| `--no-exit-proof` | disable the exit-IP tunnel proof (faster, but a 2xx no longer proves traffic crossed the node) |
| `--strict-exit` | reject nodes whose exit IP cannot be read (paranoid mode for interfered/transparent lines) |
| `--no-verify-ssl` | Disable TLS verification |
| `--pace VALUE` | spread test/probe starts (random jitter 0..MS) — anti rate-limit for lines that die after ~200 nodes |
| `--breaker` | accepted for compatibility: the circuit breaker is always on (see test_breaker_streak / probe_breaker_window in config.py) |
| `--latency-basis VALUE` | latency ranking basis: echo (default) or target (download time of the target site — closest to real UX) |
| `--cdn` | test ONLY Cloudflare-fronted nodes (CF ranges) — the nodes that survive 'national internet' phases |
| `-i, --import VALUE` | local file with raw node links (mixed lines or base64 sub content); parsed+deduped links are tested FIRST, before known nodes and tiers (repeatable) |
| `--open-sni` | keep ONLY nodes whose SNI is in today's open corridor set (*.ir always passes; foreign hosts from a saved shutdown profile + built-in safe list) |
| `--safe-ports` | keep ONLY nodes on filter-friendly ports (443, 8443, 80, 2083) |
| `--domestic` | use ONLY domestic (.ir) sources from config [domestic_sources] — for a full internet shutdown |
| `--check-interval VALUE` | Seconds between checks (default 1800) |
| `--discover-interval VALUE` | Min seconds between forced discovers |

```bash
gozar loop --check-interval 900  # keep the pool fresh forever
```

## `gozar connect`

Brings up a local mixed proxy (SOCKS5+HTTP) or a full TUN tunnel using the auto urltest group. Single-node sessions (--pin, or one-node pools) support session keys: Ctrl+N next · Ctrl+P previous · Ctrl+D delete this node and advance · Ctrl+C stop. Ctrl+F starts a background find for replacements (fast + target-ok goals; it pauses while your own traffic flows); every session meters its traffic and reports it on exit.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--no-pretest` | skip the connect pre-test (connect may then pick a dead node) |
| `--mode VALUE` | Connection mode (default from config: proxy) |
| `--port VALUE` | Local mixed proxy port |
| `--from VALUE` | Which list to use (best/bak/gen/all, default: best) |
| `--allow-no-target` | allow falling back to the gen pool (alive nodes that did NOT pass the targets) when no proved node exists |
| `--pin VALUE` | Connect with a single pinned node by index (see `gozar list`) instead of the urltest auto group |

```bash
gozar connect                         # mixed proxy on 127.0.0.1:2080
gozar connect --port 3000 --from all
gozar connect --pin 3                 # one node, by list index
```

## `gozar run`

All-in-one: discovers if needed, verifies each node against targets, then connects.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `-t, --target VALUE` | Target URL to test — repeatable (-t A -t B) or comma-separated (-t 'A,B,C'); there is no limit on how many. Leave it empty to run in liveness-only mode. |
| `--no-target` | liveness-only mode: ignore targets from config.json and keep every node that is really ALIVE (echo + page + exit proof). Same as -t '' . |
| `-n, --count VALUE` | How many FAST nodes you want (same as -nf). This is the speed question: 'give me N quick ones'. |
| `-nf, --fast-n VALUE` | Fast-node target: how many nodes must be BOTH connected and quick. Wins over -n. |
| `-nt, --connected-n VALUE` | Connected target: how many nodes need to be merely connected and working, speed aside. Set it above -nf and the extra slot into bak; useful on targets that simply have very few working nodes. |
| `--bak VALUE` | Extra backup slots on top of -nf (only used when -nt is not given) |
| `-p, --protocols VALUE` | Protocols, comma-separated: hysteria2,vless,trojan,... |
| `--baseline-ms VALUE` | _(internal)_ |
| `--fast-factor VALUE` | _(internal)_ |
| `--fast-max VALUE` | Max latency for 'fast' tier (default 500) |
| `--min-speed, --min-kbps VALUE` | Minimum REAL throughput in KB/s (measured on the 100KB load page); slower nodes never enter best/bak. Latency has its own flags: --fast-max / --bak-max. Note the 'fast' tier itself is latency-based; this adds a throughput floor on top. |
| `--bak-max VALUE` | Latencies above this are not stored at all |
| `--max-per-proto VALUE` | Max initial samples per protocol (0 = unlimited) |
| `--max-per-subnet VALUE` | Max candidates from one /24 so a single host cannot fill the pool (default 6, 0 = off) |
| `--reset` | start from an EMPTY pool (the old state.json is archived, not deleted) |
| `--list-mode VALUE` | target (default): best/bak = passed every target, the rest stay alive in gen; live: list every alive node, target-OK first |
| `--strict-target` | OLD strict behaviour: list ONLY nodes that passed every target (default: alive+usable, target-OK first) |
| `--concurrency VALUE` | Concurrent sing-box tests (default 14) |
| `--probe-concurrency VALUE` | Concurrent TCP probes (default 400) |
| `--probe VALUE` | TCP/QUIC pre-filter: auto (default — decides per run by sampling whether the line looks open), on (always), off (never). It only changes how many candidates sing-box starts for, never which ones PASS the real test. |
| `--no-probe` | alias for --probe off |
| `--timeout VALUE` | Echo timeout (advisory: on a healthy line the derived line-profile deadlines dominate) |
| `--target-timeout VALUE` | Per-target timeout (advisory: see --timeout) |
| `--startup-delay VALUE` | sing-box startup delay per test |
| `--verify-ssl` | Enforce strict TLS verification |
| `--no-exit-proof` | disable the exit-IP tunnel proof (faster, but a 2xx no longer proves traffic crossed the node) |
| `--strict-exit` | reject nodes whose exit IP cannot be read (paranoid mode for interfered/transparent lines) |
| `--no-verify-ssl` | Disable TLS verification |
| `--pace VALUE` | spread test/probe starts (random jitter 0..MS) — anti rate-limit for lines that die after ~200 nodes |
| `--breaker` | accepted for compatibility: the circuit breaker is always on (see test_breaker_streak / probe_breaker_window in config.py) |
| `--latency-basis VALUE` | latency ranking basis: echo (default) or target (download time of the target site — closest to real UX) |
| `--cdn` | test ONLY Cloudflare-fronted nodes (CF ranges) — the nodes that survive 'national internet' phases |
| `-i, --import VALUE` | local file with raw node links (mixed lines or base64 sub content); parsed+deduped links are tested FIRST, before known nodes and tiers (repeatable) |
| `--open-sni` | keep ONLY nodes whose SNI is in today's open corridor set (*.ir always passes; foreign hosts from a saved shutdown profile + built-in safe list) |
| `--safe-ports` | keep ONLY nodes on filter-friendly ports (443, 8443, 80, 2083) |
| `--domestic` | use ONLY domestic (.ir) sources from config [domestic_sources] — for a full internet shutdown |
| `--mode VALUE` | _(internal)_ |
| `--port VALUE` | _(internal)_ |
| `--force` | Force a fresh discover even if best is full |

```bash
gozar run 5                           # find 5, verify, pick, connect
gozar run 3 --force                   # ignore the stored pool
```

## `gozar list`

Prints the best/backup pools. Actions:

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--pin VALUE` | row number(s) to pin into the golden pool ⭐ |
| `--drop VALUE` | row number(s) to delete from the pool |
| `--recheck` | re-test all stored nodes now |
| `-nf, --fast-n VALUE` | how many FAST rows to show (default: config fast_n / best_n) |
| `-nt, --connected-n VALUE` | how many CONNECTED rows to show in total (best+bak); the extra ones are the slower/unproven-but-working nodes |

```bash
gozar list
gozar list --pin 2 --drop 5
gozar list --recheck                  # re-test the shown rows now
```

## `gozar pick`

Opens an interactive picker (curses TUI on a terminal, numbered menu otherwise); golden-pinned nodes are listed first and never auto-pruned. Keys: Enter=connect g=golden d=delete.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--mode VALUE` | _(internal)_ |
| `--port VALUE` | _(internal)_ |
| `--from VALUE` | which pool to show first: best (proved, the default), gen (alive but target NOT passed), all (everything). Inside pick: f cycles filters, G toggles the gen pool. |

```bash
gozar pick                            # interactive table, Enter = connect
gozar pick --from gen                 # start on the general pool
```

## `gozar hop`

One good node becomes the carrier; sources are fetched and candidates tested THROUGH it (depth is exactly 1). Bare `gozar hop` connects the best tun2 node through the pinned carrier.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--via-carrier` | hunt THROUGH one fast carrier node: pick it (explicit --carrier-file first, then the stored pool, then a short hunt), fetch sources and test candidates through it, and publish tun2.txt/tun2bak.txt (proved only, no gen). Main lists/state are untouched. Depth is 1 carrier. (Legacy spelling of `gozar hop ...`.) |
| `--carrier-file VALUE` | carrier node file (one node link, or a gozar list file); checked FIRST and never silently substituted |
| `--carrier-max-ms VALUE` | carrier ceiling + tun2 latency ceiling in ms (default 3000) |
| `--carrier-find VALUE` | validate up to N good carriers and keep the fastest (default 1: first good carrier wins, work starts now). Interactive TTY hunts: Ctrl+T takes the best-so-far |
| `--repick-carrier` | ignore the carrier pinned by the last tun2 run and pick fresh (old verdicts stay stamped via_carrier) |
| `--mode VALUE` | connect mode for bare `gozar hop` (default: config) |
| `--port VALUE` | local proxy port for bare `gozar hop` (default: config) |
| `--strict` | stricter hop: bigger load proof (150KB real data) and, for bare `gozar hop`, the fastest of the top tun2 nodes that pass — reliability over speed |
| `-nf, --fast-n VALUE` | for bare `gozar hop`: hunt this many fast tun2 nodes first (default 9) |
| `-nt, --connected-n VALUE` | for bare `gozar hop`: connected tun2 goal (default 12) |

### `gozar hop discover`

Same engine as `discover --via-carrier`: carrier pinned in meta-tun2.json, tun2/tun2bak published, main lists untouched.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `-t, --target VALUE` | Target URL to test — repeatable (-t A -t B) or comma-separated (-t 'A,B,C'); there is no limit on how many. Leave it empty to run in liveness-only mode. |
| `--no-target` | liveness-only mode: ignore targets from config.json and keep every node that is really ALIVE (echo + page + exit proof). Same as -t '' . |
| `-n, --count VALUE` | How many FAST nodes you want (same as -nf). This is the speed question: 'give me N quick ones'. |
| `-nf, --fast-n VALUE` | Fast-node target: how many nodes must be BOTH connected and quick. Wins over -n. |
| `-nt, --connected-n VALUE` | Connected target: how many nodes need to be merely connected and working, speed aside. Set it above -nf and the extra slot into bak; useful on targets that simply have very few working nodes. |
| `--bak VALUE` | Extra backup slots on top of -nf (only used when -nt is not given) |
| `-p, --protocols VALUE` | Protocols, comma-separated: hysteria2,vless,trojan,... |
| `--baseline-ms VALUE` | _(internal)_ |
| `--fast-factor VALUE` | _(internal)_ |
| `--fast-max VALUE` | Max latency for 'fast' tier (default 500) |
| `--min-speed, --min-kbps VALUE` | Minimum REAL throughput in KB/s (measured on the 100KB load page); slower nodes never enter best/bak. Latency has its own flags: --fast-max / --bak-max. Note the 'fast' tier itself is latency-based; this adds a throughput floor on top. |
| `--bak-max VALUE` | Latencies above this are not stored at all |
| `--max-per-proto VALUE` | Max initial samples per protocol (0 = unlimited) |
| `--max-per-subnet VALUE` | Max candidates from one /24 so a single host cannot fill the pool (default 6, 0 = off) |
| `--reset` | start from an EMPTY pool (the old state.json is archived, not deleted) |
| `--list-mode VALUE` | target (default): best/bak = passed every target, the rest stay alive in gen; live: list every alive node, target-OK first |
| `--strict-target` | OLD strict behaviour: list ONLY nodes that passed every target (default: alive+usable, target-OK first) |
| `--concurrency VALUE` | Concurrent sing-box tests (default 14) |
| `--probe-concurrency VALUE` | Concurrent TCP probes (default 400) |
| `--probe VALUE` | TCP/QUIC pre-filter: auto (default — decides per run by sampling whether the line looks open), on (always), off (never). It only changes how many candidates sing-box starts for, never which ones PASS the real test. |
| `--no-probe` | alias for --probe off |
| `--timeout VALUE` | Echo timeout (advisory: on a healthy line the derived line-profile deadlines dominate) |
| `--target-timeout VALUE` | Per-target timeout (advisory: see --timeout) |
| `--startup-delay VALUE` | sing-box startup delay per test |
| `--verify-ssl` | Enforce strict TLS verification |
| `--no-exit-proof` | disable the exit-IP tunnel proof (faster, but a 2xx no longer proves traffic crossed the node) |
| `--strict-exit` | reject nodes whose exit IP cannot be read (paranoid mode for interfered/transparent lines) |
| `--no-verify-ssl` | Disable TLS verification |
| `--pace VALUE` | spread test/probe starts (random jitter 0..MS) — anti rate-limit for lines that die after ~200 nodes |
| `--breaker` | accepted for compatibility: the circuit breaker is always on (see test_breaker_streak / probe_breaker_window in config.py) |
| `--latency-basis VALUE` | latency ranking basis: echo (default) or target (download time of the target site — closest to real UX) |
| `--cdn` | test ONLY Cloudflare-fronted nodes (CF ranges) — the nodes that survive 'national internet' phases |
| `-i, --import VALUE` | local file with raw node links (mixed lines or base64 sub content); parsed+deduped links are tested FIRST, before known nodes and tiers (repeatable) |
| `--open-sni` | keep ONLY nodes whose SNI is in today's open corridor set (*.ir always passes; foreign hosts from a saved shutdown profile + built-in safe list) |
| `--safe-ports` | keep ONLY nodes on filter-friendly ports (443, 8443, 80, 2083) |
| `--domestic` | use ONLY domestic (.ir) sources from config [domestic_sources] — for a full internet shutdown |
| `--via-carrier` | hunt THROUGH one fast carrier node: pick it (explicit --carrier-file first, then the stored pool, then a short hunt), fetch sources and test candidates through it, and publish tun2.txt/tun2bak.txt (proved only, no gen). Main lists/state are untouched. Depth is 1 carrier. (Legacy spelling of `gozar hop ...`.) |
| `--carrier-file VALUE` | carrier node file (one node link, or a gozar list file); checked FIRST and never silently substituted |
| `--carrier-max-ms VALUE` | carrier ceiling + tun2 latency ceiling in ms (default 3000) |
| `--carrier-find VALUE` | validate up to N good carriers and keep the fastest (default 1: first good carrier wins, work starts now). Interactive TTY hunts: Ctrl+T takes the best-so-far |
| `--repick-carrier` | ignore the carrier pinned by the last tun2 run and pick fresh (old verdicts stay stamped via_carrier) |
| `--strict` | require a bigger load proof (150KB real data) per node |

### `gozar hop check`

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `-t, --target VALUE` | Target URL to test — repeatable (-t A -t B) or comma-separated (-t 'A,B,C'); there is no limit on how many. Leave it empty to run in liveness-only mode. |
| `--no-target` | liveness-only mode: ignore targets from config.json and keep every node that is really ALIVE (echo + page + exit proof). Same as -t '' . |
| `-n, --count VALUE` | How many FAST nodes you want (same as -nf). This is the speed question: 'give me N quick ones'. |
| `-nf, --fast-n VALUE` | Fast-node target: how many nodes must be BOTH connected and quick. Wins over -n. |
| `-nt, --connected-n VALUE` | Connected target: how many nodes need to be merely connected and working, speed aside. Set it above -nf and the extra slot into bak; useful on targets that simply have very few working nodes. |
| `--bak VALUE` | Extra backup slots on top of -nf (only used when -nt is not given) |
| `-p, --protocols VALUE` | Protocols, comma-separated: hysteria2,vless,trojan,... |
| `--baseline-ms VALUE` | _(internal)_ |
| `--fast-factor VALUE` | _(internal)_ |
| `--fast-max VALUE` | Max latency for 'fast' tier (default 500) |
| `--min-speed, --min-kbps VALUE` | Minimum REAL throughput in KB/s (measured on the 100KB load page); slower nodes never enter best/bak. Latency has its own flags: --fast-max / --bak-max. Note the 'fast' tier itself is latency-based; this adds a throughput floor on top. |
| `--bak-max VALUE` | Latencies above this are not stored at all |
| `--max-per-proto VALUE` | Max initial samples per protocol (0 = unlimited) |
| `--max-per-subnet VALUE` | Max candidates from one /24 so a single host cannot fill the pool (default 6, 0 = off) |
| `--reset` | start from an EMPTY pool (the old state.json is archived, not deleted) |
| `--list-mode VALUE` | target (default): best/bak = passed every target, the rest stay alive in gen; live: list every alive node, target-OK first |
| `--strict-target` | OLD strict behaviour: list ONLY nodes that passed every target (default: alive+usable, target-OK first) |
| `--concurrency VALUE` | Concurrent sing-box tests (default 14) |
| `--probe-concurrency VALUE` | Concurrent TCP probes (default 400) |
| `--probe VALUE` | TCP/QUIC pre-filter: auto (default — decides per run by sampling whether the line looks open), on (always), off (never). It only changes how many candidates sing-box starts for, never which ones PASS the real test. |
| `--no-probe` | alias for --probe off |
| `--timeout VALUE` | Echo timeout (advisory: on a healthy line the derived line-profile deadlines dominate) |
| `--target-timeout VALUE` | Per-target timeout (advisory: see --timeout) |
| `--startup-delay VALUE` | sing-box startup delay per test |
| `--verify-ssl` | Enforce strict TLS verification |
| `--no-exit-proof` | disable the exit-IP tunnel proof (faster, but a 2xx no longer proves traffic crossed the node) |
| `--strict-exit` | reject nodes whose exit IP cannot be read (paranoid mode for interfered/transparent lines) |
| `--no-verify-ssl` | Disable TLS verification |
| `--pace VALUE` | spread test/probe starts (random jitter 0..MS) — anti rate-limit for lines that die after ~200 nodes |
| `--breaker` | accepted for compatibility: the circuit breaker is always on (see test_breaker_streak / probe_breaker_window in config.py) |
| `--latency-basis VALUE` | latency ranking basis: echo (default) or target (download time of the target site — closest to real UX) |
| `--cdn` | test ONLY Cloudflare-fronted nodes (CF ranges) — the nodes that survive 'national internet' phases |
| `-i, --import VALUE` | local file with raw node links (mixed lines or base64 sub content); parsed+deduped links are tested FIRST, before known nodes and tiers (repeatable) |
| `--open-sni` | keep ONLY nodes whose SNI is in today's open corridor set (*.ir always passes; foreign hosts from a saved shutdown profile + built-in safe list) |
| `--safe-ports` | keep ONLY nodes on filter-friendly ports (443, 8443, 80, 2083) |
| `--domestic` | use ONLY domestic (.ir) sources from config [domestic_sources] — for a full internet shutdown |
| `--via-carrier` | hunt THROUGH one fast carrier node: pick it (explicit --carrier-file first, then the stored pool, then a short hunt), fetch sources and test candidates through it, and publish tun2.txt/tun2bak.txt (proved only, no gen). Main lists/state are untouched. Depth is 1 carrier. (Legacy spelling of `gozar hop ...`.) |
| `--carrier-file VALUE` | carrier node file (one node link, or a gozar list file); checked FIRST and never silently substituted |
| `--carrier-max-ms VALUE` | carrier ceiling + tun2 latency ceiling in ms (default 3000) |
| `--carrier-find VALUE` | validate up to N good carriers and keep the fastest (default 1: first good carrier wins, work starts now). Interactive TTY hunts: Ctrl+T takes the best-so-far |
| `--repick-carrier` | ignore the carrier pinned by the last tun2 run and pick fresh (old verdicts stay stamped via_carrier) |
| `--drop-dead` | immediately delete nodes failing THIS check (skip prune_failures wait) |
| `--strict` | require a bigger load proof (150KB real data) per node |

### `gozar hop pick`

Opens the picker on the tun2 filter; the chosen node is verified and connected THROUGH the pinned carrier.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--via-carrier` | hunt THROUGH one fast carrier node: pick it (explicit --carrier-file first, then the stored pool, then a short hunt), fetch sources and test candidates through it, and publish tun2.txt/tun2bak.txt (proved only, no gen). Main lists/state are untouched. Depth is 1 carrier. (Legacy spelling of `gozar hop ...`.) |
| `--carrier-file VALUE` | carrier node file (one node link, or a gozar list file); checked FIRST and never silently substituted |
| `--carrier-max-ms VALUE` | carrier ceiling + tun2 latency ceiling in ms (default 3000) |
| `--carrier-find VALUE` | validate up to N good carriers and keep the fastest (default 1: first good carrier wins, work starts now). Interactive TTY hunts: Ctrl+T takes the best-so-far |
| `--repick-carrier` | ignore the carrier pinned by the last tun2 run and pick fresh (old verdicts stay stamped via_carrier) |
| `--mode VALUE` | _(internal)_ |
| `--port VALUE` | _(internal)_ |
| `--from VALUE` | starting filter (default tun2 under hop) |

### `gozar hop find`

Validates a fresh carrier (first good wins, or --carrier-find N fastest-of) and pins it in meta-tun2.json for later `gozar hop ...` runs.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--via-carrier` | hunt THROUGH one fast carrier node: pick it (explicit --carrier-file first, then the stored pool, then a short hunt), fetch sources and test candidates through it, and publish tun2.txt/tun2bak.txt (proved only, no gen). Main lists/state are untouched. Depth is 1 carrier. (Legacy spelling of `gozar hop ...`.) |
| `--carrier-file VALUE` | carrier node file (one node link, or a gozar list file); checked FIRST and never silently substituted |
| `--carrier-max-ms VALUE` | carrier ceiling + tun2 latency ceiling in ms (default 3000) |
| `--carrier-find VALUE` | validate up to N good carriers and keep the fastest (default 1: first good carrier wins, work starts now). Interactive TTY hunts: Ctrl+T takes the best-so-far |
| `--repick-carrier` | ignore the carrier pinned by the last tun2 run and pick fresh (old verdicts stay stamped via_carrier) |
| `--strict` | carrier must sustain 250KB/s on its proof load |
| `--from-pool VALUE` | pin a carrier chosen from the CURRENT pool (proved plain-outbound nodes, safest first) instead of hunting: interactive pick, or --from-pool N (1-based, as listed) for scripts. The chosen node is validated as a carrier before pinning. |

### `gozar hop forget`

Deletes the carrier block from meta-tun2.json. Tun2 verdicts keep their via_carrier stamps (history); the next `gozar hop` will offer to find and pin a new carrier.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |

```bash
gozar hop                             # best tun2 node via pinned carrier
gozar hop find                        # pin a good carrier as default
gozar hop discover -n 10              # hunt through the carrier
gozar hop check                       # re-check tun2 through the pin
gozar hop pick                        # choose a tun2 node yourself
gozar hop --strict                    # most reliable tun2 node wins
gozar hop forget                      # unpin the current carrier
```

## `gozar drop`

Removes one node from the stored state. Accepts the short id shown by 'gozar pick'/'gozar list' or a list index.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |

```bash
gozar drop 3                          # by list index (see `gozar list`)
gozar drop a8dc9680                   # by short id
```

## `gozar verify`

Question 3 of 3 (see `gozar diag`). Answers 'is it actually connected?' with evidence:

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--port VALUE` | verify a live local proxy port instead of stored nodes |
| `--from VALUE` | which stored list to verify (default: best) |
| `-n, --count VALUE` | how many stored nodes to verify (default: 10) |
| `-t, --target VALUE` | target URL(s) to verify (default: config targets) |

```bash
gozar verify                          # prove the best 10 really tunnel
gozar verify -n 20 --from all
gozar verify --port 2080              # test an already running proxy
```

## `gozar status`

Shows node counts, tier distribution, protocols and targets.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |

```bash
gozar status
```

## `gozar config`

Without arguments it prints the effective config, grouped, marking each value as default / config.json / overridden, with a one-line reason. --set writes ONE key without hand-editing JSON (type-checked against the defaults), --unset drops a key so the shipped default wins again, --doctor lists the combinations that silently cost nodes.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--show` | print the table (default) |
| `--get VALUE` | print one effective value, nothing else |
| `--set VALUE` | set one key in config.json (repeatable); lists accept comma or space separated values |
| `--unset VALUE` | remove a key from config.json (shipped default wins) |
| `--doctor` | only report the keys that are stale or inconsistent |
| `--config-out VALUE` | file to read/write (default: the -c config this run uses) |

```bash
gozar config --show
gozar config --get fast_max_ms
gozar config --set fast_max_ms=1500
gozar config --unset fast_max_ms      # back to the shipped default
```

## `gozar calibrate`

Samples the line RTT and the latencies of the nodes already tested on this machine, then prints a config block; --write saves it to config.json.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--write` | write the recommended numbers into config.json |
| `--profile VALUE` | conservative = keep more nodes (fewer dead ends), fast = fewer but quicker nodes (default: standard = use the measured numbers as-is) |
| `--config-out VALUE` | file to update with --write (default config.json) |

```bash
gozar calibrate                       # measure the line, propose ceilings
gozar calibrate --write                # save the proposal
```

## `gozar sources`

Tests a bounded random sample from every source against the target you pass, then prints: per-tier totals, a ranked list of sources, and the unreachable ones. It never changes your pool; the result goes to data/source-score.json.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `-t, --target VALUE` | Target URL to test — repeatable (-t A -t B) or comma-separated (-t 'A,B,C'); there is no limit on how many. Leave it empty to run in liveness-only mode. |
| `--no-target` | liveness-only mode: ignore targets from config.json and keep every node that is really ALIVE (echo + page + exit proof). Same as -t '' . |
| `-n, --count VALUE` | How many FAST nodes you want (same as -nf). This is the speed question: 'give me N quick ones'. |
| `-nf, --fast-n VALUE` | Fast-node target: how many nodes must be BOTH connected and quick. Wins over -n. |
| `-nt, --connected-n VALUE` | Connected target: how many nodes need to be merely connected and working, speed aside. Set it above -nf and the extra slot into bak; useful on targets that simply have very few working nodes. |
| `--bak VALUE` | Extra backup slots on top of -nf (only used when -nt is not given) |
| `-p, --protocols VALUE` | Protocols, comma-separated: hysteria2,vless,trojan,... |
| `--baseline-ms VALUE` | _(internal)_ |
| `--fast-factor VALUE` | _(internal)_ |
| `--fast-max VALUE` | Max latency for 'fast' tier (default 500) |
| `--min-speed, --min-kbps VALUE` | Minimum REAL throughput in KB/s (measured on the 100KB load page); slower nodes never enter best/bak. Latency has its own flags: --fast-max / --bak-max. Note the 'fast' tier itself is latency-based; this adds a throughput floor on top. |
| `--bak-max VALUE` | Latencies above this are not stored at all |
| `--max-per-proto VALUE` | Max initial samples per protocol (0 = unlimited) |
| `--max-per-subnet VALUE` | Max candidates from one /24 so a single host cannot fill the pool (default 6, 0 = off) |
| `--reset` | start from an EMPTY pool (the old state.json is archived, not deleted) |
| `--list-mode VALUE` | target (default): best/bak = passed every target, the rest stay alive in gen; live: list every alive node, target-OK first |
| `--strict-target` | OLD strict behaviour: list ONLY nodes that passed every target (default: alive+usable, target-OK first) |
| `--concurrency VALUE` | Concurrent sing-box tests (default 14) |
| `--probe-concurrency VALUE` | Concurrent TCP probes (default 400) |
| `--probe VALUE` | TCP/QUIC pre-filter: auto (default — decides per run by sampling whether the line looks open), on (always), off (never). It only changes how many candidates sing-box starts for, never which ones PASS the real test. |
| `--no-probe` | alias for --probe off |
| `--timeout VALUE` | Echo timeout (advisory: on a healthy line the derived line-profile deadlines dominate) |
| `--target-timeout VALUE` | Per-target timeout (advisory: see --timeout) |
| `--startup-delay VALUE` | sing-box startup delay per test |
| `--verify-ssl` | Enforce strict TLS verification |
| `--no-exit-proof` | disable the exit-IP tunnel proof (faster, but a 2xx no longer proves traffic crossed the node) |
| `--strict-exit` | reject nodes whose exit IP cannot be read (paranoid mode for interfered/transparent lines) |
| `--no-verify-ssl` | Disable TLS verification |
| `--pace VALUE` | spread test/probe starts (random jitter 0..MS) — anti rate-limit for lines that die after ~200 nodes |
| `--breaker` | accepted for compatibility: the circuit breaker is always on (see test_breaker_streak / probe_breaker_window in config.py) |
| `--latency-basis VALUE` | latency ranking basis: echo (default) or target (download time of the target site — closest to real UX) |
| `--cdn` | test ONLY Cloudflare-fronted nodes (CF ranges) — the nodes that survive 'national internet' phases |
| `-i, --import VALUE` | local file with raw node links (mixed lines or base64 sub content); parsed+deduped links are tested FIRST, before known nodes and tiers (repeatable) |
| `--open-sni` | keep ONLY nodes whose SNI is in today's open corridor set (*.ir always passes; foreign hosts from a saved shutdown profile + built-in safe list) |
| `--safe-ports` | keep ONLY nodes on filter-friendly ports (443, 8443, 80, 2083) |
| `--domestic` | use ONLY domestic (.ir) sources from config [domestic_sources] — for a full internet shutdown |
| `--list` | print the source inventory (tier, provenance, last measured yield) and exit — no network, no engine |
| `--per-source VALUE` | nodes to sample per source (default 20) |
| `--top VALUE` | how many ranked sources to print (default 15) |
| `--propose` | also print the proposed tier order |

```bash
gozar sources -t https://example.com/
gozar sources --top 10 --propose
```

## `gozar diag`

selfcheck asks whether the INSTALL is intact, doctor whether the MACHINE is ready, verify whether the NODES really tunnel. They are three questions, not three versions of one — this runs them cheap-to-expensive and prints which is which.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--quick` | same run; says so out loud instead of pretending to be a different mode |

```bash
gozar diag
gozar diag --quick
```

## `gozar selfcheck`

Question 1 of 3 (see `gozar diag`). Answers the traceback `ModuleNotFoundError: No module named 'gozar'`: which interpreter your launcher uses, what that interpreter can import, where pip actually put the package, and whether two copies are fighting over PATH. `doctor` is the other half — it answers whether gozar can reach anything.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--fix` | print the exact repair commands for what was found |

```bash
gozar selfcheck                       # is this install intact?
gozar selfcheck --fix                 # print the repair commands
```

## `gozar doctor`

Question 2 of 3 (see `gozar diag`): is this machine able to run gozar — sing-box, packages, ulimits, a writable data dir, your own IP, the targets, and one end-to-end sample test.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--only VALUE` | run a single check (python, packages, engine, limits, data, root, sources, sample, own_ip, targets) |
| `--list-checks` | print the check names and exit |

```bash
gozar doctor                          # every check, then a live test
gozar doctor --list-checks
gozar doctor --only engine
```

## `gozar engine`

Where the testing engine comes from, and how to get it if it is missing. `install` downloads the official release into the gozar data dir.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--to VALUE` | install into DIR instead of the default data dir |
| `--yes` | do not ask before downloading |
| `--reinstall` | replace an engine that is already present |

```bash
gozar engine status
gozar engine install                  # download sing-box (~32MB)
gozar engine install --reinstall --yes
```

## `gozar completion`

Completion is generated from this parser, so it always knows every command and flag. Print it to stdout, or let gozar put it where your shell reads it.

| پرچم | کارش |
|---|---|
| `-c, --config VALUE` | Config file path (default: config.json) |
| `-v, --verbose` | Verbose logging |
| `-q, --quiet` | Warnings and results only (less log noise) |
| `--version` | Show app name and version |
| `-o, --data-dir VALUE` | Output and state dir (default: ~/.local/share/gozar; also $GOZAR_DATA_DIR) |
| `--profile VALUE` | pool profile: use <data-dir>/profiles/NAME instead of the default pool (the data dir itself). Profiles are fully separate pools (state/lists), sharing only the trash/ archive. Env: GOZAR_PROFILE. (calibrate's own --profile speed presets are unaffected.) |
| `--install VALUE` | write it to your shell's completion dir (or to PATH) instead of stdout |

```bash
gozar completion fish --install        # put it where fish reads it
gozar completion bash > ~/.gozar.bash
gozar completion zsh                    # print it, redirect it yourself
```
