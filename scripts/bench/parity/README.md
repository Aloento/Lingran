# Tsubasa v1 parity benchmark

Reproducible, measured evidence for whether our tunnel matches the pinned upstream
on the same workload and impaired paths, without a throughput/CPU regression. This
directory is a standalone benchmark harness: it does not touch product code, docs,
existing CI or release workflows, and it never copies upstream source into this repo.

* Upstream reference (read-only, PolyForm Noncommercial - reference/interoperate only):
  `https://github.com/AFK-in-RL/tsubasa` at
  `0fcb1e03fa8871aedeba6797a397129bd3f711ff` (upstream 312.25 plus its following performance fixes).
* Upstream proxy reference: yamabiko `https://github.com/AFK-in-RL/yamabiko` at
  `f1d997df287856a0b1fd35ba2fb879c212d7e290` (built against that pinned tsubasa server).
* Harness: Python 3 standard library only. `workload.py` is copied nowhere and has no
  product dependencies; `parity_bench.py` is the only entry point.
* The harness **does not encode pass/fail thresholds**. It writes machine-readable
  per-round metrics, aggregates, and descriptive noise-aware comparisons. Final
  judgement (parity, regression, acceptable variance) is for the reviewer/root agent.

## What the netem suite exercises now

* Default adapters `upstream-tun,our-tun`: both are Linux TUN adapters in fresh
  network namespaces under `tc netem`. `upstream-tun` runs the pinned upstream
  `tsubasa-tun -mode server/client` with explicit non-default flags. `our-tun` runs the
  **current production CLI**: `serve --config <v3 JSON>` (latest transport server + latest
  Layer 3 gateway/NAT in userspace) paired with `tun --profile <client-profile JSON>` (latest
  `RawIpTunnelHost` + raw IPv4 packets over the latest transport client). Both are
  declared for `udp`, `fake-tcp` and `auto` carriers. A generated config/profile pair is
  created for every profile × carrier; `serve` takes its carrier from the server JSON and
  `tun` gets the matching explicit `--transport udp|faketcp|auto`.
* `our-tun` now covers `carrier-udp-block-auto` (auto starts on UDP then switches when
  UDP forwarding is blocked) and the new explicit `carrier-faketcp-adaptive` scenario.
  On Linux fake-TCP/auto need raw sockets and CAP_NET_RAW/CAP_NET_ADMIN; the CLI's
  capability probe also manages scoped RST suppression through iptables/nftables.
* Optional `our-socks5`: current production CLI `relay` in the server namespace plus
  `socks5 --protocol socks5` in the client namespace, both with matching explicit
  `--carrier udp|fake-tcp|auto`. It is a proxy-mode candidate for SOCKS5 CONNECT
  (`proxy-tcp-*`) and RFC 1928 UDP ASSOCIATE (`proxy-udp-*`) across all three
  carriers. Plain `auto` starts on UDP and adds a measured fake-TCP fallback carrier
  when raw support is available; `fake-tcp` selects raw fake-TCP. The compatible
  pinned reference adapters `upstream-yamabiko` / `upstream-yamabiko-udp` and
  `our-socks5` are opt-in; they are not in the default netem pair (the full-matrix
  command is below). Yamabiko stays UDP-only, so the fake-TCP/auto proxy scenarios are
  current-CLI-only coverage.
* `our-direct` is gone: the old direct `client`/`server` commands were removed from
  the CLI, so the previous built-in could not run. There is no legacy-CLI fallback.
* `upstream-direct` remains a built-in **reference-only** loopback adapter (default
  for `--suite loopback`); the current CLI has no direct mode, so it is not part of
  the netem default list.
* Profiles are only **`base`** and **`adaptive`**. `base` turns FEC, HARQ and reorder off
  on TUN adapters; `adaptive` uses each side's own adaptive controller and is not a
  fixed-repair profile. The stream proxy (`our-socks5`) has no outer FEC/HARQ/reorder:
  its only label is `adaptive`, its generated client-profile FEC fields are required but
  ignored with a warning, and it is a proxy-path comparison, not a matched-FEC result.
* CPU is reported in two layers: server+client **process-tree tunnel CPU**, and Linux
  whole-host **`/proc/stat` busy CPU** sampled over the same markers. The latter is
  whole-host context, not per-netns and not attributable to an adapter; exact accounting
  caveats are in [Metrics and comparison semantics](#metrics-and-comparison-semantics).

## Files

| File | Role |
|---|---|
| `parity_bench.py` | CLI: `run`, `compare`, `preflight`, `scenarios`, `adapters`, `build-upstream`, `build-yamabiko` |
| `benchlib.py` | adapter schema/registry, generated v3/profiles/TOML, scenario matrix (23 netem + 2 loopback), statistics, comparisons, Markdown report |
| `linux_env.py` | fresh 3-namespace topology (client / router / server), veth, netem, forwarding counters and UDP block |
| `runner.py` | process lifecycle, readiness, process-tree + whole-host CPU sampling, faults, aggregation, summaries, run-to-run compare |
| `workload.py` | UDP echo, TCP length-prefixed echo, deterministic load generator, SOCKS5 TCP/UDP client, writes the measurement report |
| `netns_etc_guard.py` | Linux-only harness helper that runs the our-tun client in a private mount namespace with a private `/etc` (see our-tun notes) |
| `tests/` | unit tests (`test_benchlib.py`, `test_runner.py`, `test_linux_env.py`, `test_workload.py`, `test_netns_etc_guard.py`) |
| `examples/our-tun.adapter.json` | exported copy of the built-in `our-tun` adapter for inspection/customization; the built-in is used by default |
| `workflows/parity-bench-manual.yml` | inactive manual-only GitHub Actions template; copy to `.github/workflows/` on a temporary branch to dispatch |
| `results/` | immutable evidence: `2026-12-26-windows-loopback/` (legacy direct), `2026-12-26-linux-netem-v3-baseline/` (pre-fairness, see caveats) and `2026-12-27-linux-netem-v4-fair/` (measured fair-flag TUN pair; summary below) |

## Host requirements

* **Loopback suite** (`--suite loopback`): Linux/macOS/Windows host; no root needed.
  Needs a .NET SDK matching `global.json` and a way to build the pinned upstream
  binaries (Go 1.27.5 for upstream's and yamabiko's `go.mod`). Loopback runs only
  `upstream-direct` in this tree and is a no-impairment host throughput/CPU reference,
  **not** cross-network weak-network evidence.
* **Netem suite** (`--suite netem`): Linux, root (or `sudo`), `ip`/`tc` (iproute2),
  `iptables` (for forwarding counters / the UDP-block carrier fault), `sysctl`,
  working network namespaces, and the `sch_netem` kernel module/qdisc. TUN adapters
  additionally need `/dev/net/tun` and CAP_NET_ADMIN. `fake-tcp`/`auto` TUN carriers
  need raw IPv4 sockets (CAP_NET_RAW) and permission to manage the CLI's scoped
  RST-suppression rules (CAP_NET_ADMIN; iptables/nftables on Linux). `our-socks5` is
  proxy-mode: it needs netns root but no `/dev/net/tun`; its `fake-tcp`/`auto`
  carriers use the same raw-socket/RST-rule capabilities (Windows non-admin must use
  `udp`, or `auto` falls back to UDP). The manual workflow installs
  `iproute2 iptables kmod`, loads `sch_netem`, ensures `/dev/net/tun` exists (in a
  container `mknod` fallback) and runs netem preflight as root. Preflight checks TUN
  availability but cannot prove in advance that the kernel permits fake-TCP raw
  sockets; such cases fail loudly if the carrier cannot start.
* `build-upstream` and `build-yamabiko` verify that the source checkout's HEAD is the
  pin above and that it is clean before building. `--upstream-src` and
  `build-upstream --src` default to `TSUBASA_UPSTREAM_SRC`; `build-yamabiko --src`
  defaults to `TSUBASA_YAMABIKO_SRC`. There is no machine-specific default path.
* The committed Windows baseline was produced with Windows 10 x64, Python 3.14.7,
  .NET SDK 11.0.101, Go 1.27.3. The measured Linux v4 run below came from a
  root-dispatched GitHub runner. The carrier/proxy extensions in this revision were
  validated only locally on Windows so far and await a fresh root Linux dispatch.

## Measured Linux netem results (v4, immutable artifact)

The root-dispatched GitHub Actions run in `results/2026-12-27-linux-netem-v4-fair/`
(`report.md`, `summary.json`) is real Linux netem evidence for the **default TUN pair**
with the fair explicit flags. It is immutable; do not edit it when adapting the harness.

* Host Linux 7.0.0-1024-azure x86_64, 4 vCPU AMD EPYC 7763, 3 rounds; report generated
  2026-12-26T23:45:50Z. Adapters: `upstream-tun` and `our-tun` (UDP only at that time);
  matrix 18 scenarios, 93 ok, 15 skipped (our-tun lacked auto; TUN adapters lacked proxy apps).
* **Clean throughput gap remains** (windowed, 100% delivery both): base ours 314.80 Mbps
  [310.05, 316.69] vs upstream 399.04 [394.59, 400.75] (~21% lower); adaptive ours
  278.81 [277.21, 281.21] vs upstream 349.04 [346.00, 349.22] (~20% lower).
* **CPU cost gap remains in the userspace-scope metric**: clean adaptive tunnel process
  CPU 244.4% vs 237.2%; CPU/MiB delivered 73,522.9 vs 56,987.6 (~29% more). Clean base
  was 240.5% vs 231.7% and 63,699.6 vs 48,664.5 (~31% more). On paced impaired scenarios
  ours was typically ~31-35% of a core vs upstream ~21-24%, and ~275k-313k vs
  ~185k-212k CPU µs/MiB. This process tree includes our userspace gateway/NAT and excludes
  upstream kernel TUN/NAT/softirq work (see scope caveat), so it is not a total-system
  CPU verdict; whole-host busy CPU (unscored, noisy) was about equal on clean runs
  (adaptive 331.6% vs 330.0%; base 337.7% vs 338.4%).
* **Delivery/latency strengths under impairment**: at 20% loss ours delivered 9.60 Mbps
  and 100.00% vs upstream 9.55 Mbps and 99.46%; p50 128.80 vs 129.36 ms, p95 137.33 vs
  168.64 ms, p99 141.09 vs 290.60 ms. At 5%/10% loss our p99 was 141.68/140.38 ms vs
  162.08/160.09 ms (p50 was slightly higher: 121.90/126.47 vs 120.83/124.40 ms). Loss-01
  and loss-00 were effectively equal (loss-00 p50 120.45 vs 120.42 ms, both 9.60 Mbps/100%).
  RTT/jitter/reorder sweeps delivered 100% on both and had essentially equal p50 (e.g.
  rtt-200 ~200.45 ms both, jitter-40 ~222 ms both, reorder-25 ~44.7 vs ~44.8 ms).
* **Recovery follows the same pattern**: 1 s/3 s blackout runs had overall delivery 91.43%
  vs 91.67% and 78.40% vs 78.56%, delivered 4.39 vs 4.40 Mbps and 3.76 vs 3.77 Mbps,
  recovery ms 130.6 [130.4, 141.1] vs 123.1 [121.8, 123.3] and 131.3 [129.7, 138.3] vs
  122.1 [121.2, 122.3]. `carrier-udp-block-auto` ran upstream only in v4: 3.69 Mbps,
  96.07% delivery, 1083.2 ms recovery; our auto path is newly declared in this revision
  and has no v4 measurement.

The v4 matrix predates this revision's `carrier-faketcp-adaptive` scenario, the
`our-tun` fake-TCP/auto and `our-socks5` proxy adapters, and the extended six-scenario
proxy matrix (23 netem scenarios now). Do not read v4 as evidence for those new paths; a
fresh run in a new result directory is required. Reports are variance-sensitive
descriptive signals, not significance tests or gates.

## Historical baseline evidence (immutable; Windows and v3 artifacts are not fair comparisons)

`results/2026-12-26-windows-loopback/` (summary.json, report.md, commands.txt) is
a full 3-round local loopback run against the pre-change tree at base `a95d58f`:
18/18 cases ok, three settings x two adapters x three rounds on Windows 10 with
**no qdisc, no loss, no reorder, no RTT/jitter and no fault**. It is **before-change
loopback baseline/smoke evidence only**: it neither demonstrates nor disproves
weak-network resilience parity, and it used legacy `client`/`server` direct adapters
that no longer exist in the current CLI or in `builtin_adapters()` (do not replay
its adapter ids; keep it only as historical context). No weak-network numbers are
claimed from the harness in this change.

`results/2026-12-26-linux-netem-v3-baseline/` is the previous Linux netem run. Its files
are kept byte-for-byte unchanged as history, but **it predates the fairness fixes and is
not a valid like-for-like baseline for new results**:

* Its `upstream-tun` argv omitted the explicit `server_common`/`client_common` flags, so
  upstream's default window shaping, calibration, PMTU, paths, CC/obfs/look settings were
  still enabled contrary to the README of that revision. Its `our-tun` processes ran the
  full userspace Layer 3 gateway/NAT, while process-tree CPU missed upstream's kernel TUN/NAT
  work. It had no whole-host CPU numbers.
* Its `fec` rows were **FEC-on adaptive-equivalent** rows on both sides. Our side always
  used its adaptive controller (repairs opened at 1); upstream used `-fec-min 0` adaptive
  FEC. They were never a fixed-repair treatment and **must not be cited as a fixed-FEC
  comparison or as a fixed-FEC regression**. Its duplicate `fec`/`adaptive` rows also had
  no independent adaptive treatment on either side.
* New runs use only `base` and `adaptive` and renamed FEC-suffixed scenario ids to
  `-adaptive`. The v4 artifact above is also immutable. Keep any new result in a new
  directory (for example `results/<date>-linux-netem-v5-carriers-proxy/`); never
  overwrite the Windows, v3 or v4 directories.

## Quick start: loopback reference (any host)

User-specific paths are shown as placeholders; replace `<USERPROFILE>`, `<REPO>`,
`<UPSTREAM_SRC>` and `<YAMABIKO_SRC>` with your checkouts and toolchains.

```bash
# 1. Build the current CLI (framework-dependent; keep bin/Release/net11.0/* near the DLL)
<USERPROFILE>/.dotnet/dotnet.exe build src/TsubasaSharp.Cli/TsubasaSharp.Cli.csproj -c Release --nologo

# 2. Build the pinned upstream binaries from clean checkouts at the pins.
GOTOOLCHAIN=local python scripts/bench/parity/parity_bench.py build-upstream \
  --src <UPSTREAM_SRC> \
  --out <OUT>/upstream-bin \
  --go <GO>
python scripts/bench/parity/parity_bench.py build-yamabiko \
  --src <YAMABIKO_SRC> --out <OUT>/upstream-bin --go <GO>

# 3. Loopback: only upstream-direct (reference); no ours adapter runs in this suite.
python scripts/bench/parity/parity_bench.py run \
  --suite loopback --out <OUT>/runs/loopback-reference \
  --rounds 3 --settings base,adaptive \
  --dotnet <DOTNET> --cli src/TsubasaSharp.Cli/bin/Release/net11.0/TsubasaSharp.Cli.dll \
  --upstream-bin <OUT>/upstream-bin --upstream-src <UPSTREAM_SRC>
```

Each run creates `<out>/run-<UTC>/` with `summary.json` (`tsubasa-parity-run/1`),
`report.md`, and `cases/<scenario>__<adapter>__r<N>/` holding `load-report.json`,
server/client/load/echo logs, rendered adapter files, and `failure.txt` on a failed
case. The CLI prints `RESULT_SUMMARY`, `RESULT_REPORT`, `RUN_DIR`, and exits non-zero
if any case failed or no case produced results. Cases that are capability gaps or
unmet host requirements are recorded as `skipped` with a reason (never silently
dropped and never scored as zero).

Note for cross-built upstream binaries: `build-upstream` and `build-yamabiko` append
the host suffix (`.exe` on Windows) to target names. If you cross-compile Linux ELF
binaries on Windows (GOOS=linux CGO_ENABLED=0), rename the outputs to
`tsubasa-server`, `tsubasa-client`, `tsubasa-tun`, `yamabiko` before shipping them to
the Linux host.

## Linux netem run

### GitHub Actions (manual, temporary branch)

`workflows/parity-bench-manual.yml` is **inactive** where it sits. On a temporary
branch, copy it into `.github/workflows/` and dispatch it. It never modifies an
existing CI/release workflow. The template checks out the repo, sets up .NET from
`global.json`, Python 3.12 and **Go 1.27.5**, installs `iproute2 iptables kmod`,
loads `sch_netem` and ensures `/dev/net/tun`, builds the current CLI in Release,
clones and builds **both** pinned references (`tsubasa` and `yamabiko`) from clean
detached checkouts into `$RUNNER_TEMP/upstream-bin` (recording pins + sha256), runs
the harness unit tests, proves netem preflight as root, runs the benchmark under
`sudo env PATH=...`, appends `report.md` to the job summary, and uploads the run
directory + parity log + preflight + pin manifest as an artifact even on failure.

```bash
git switch -c tmp/parity-bench-workflow
cp scripts/bench/parity/workflows/parity-bench-manual.yml .github/workflows/parity-bench-manual.yml
git add .github/workflows/parity-bench-manual.yml
git commit -m 'ci: temporary manual parity bench workflow'
git push -u origin tmp/parity-bench-workflow

# Full netem matrix; adapters empty selects the suite default: upstream-tun,our-tun.
gh workflow run parity-bench-manual.yml --ref tmp/parity-bench-workflow \
  -f suite=netem -f rounds=3
gh run list --workflow parity-bench-manual.yml --branch tmp/parity-bench-workflow --limit 1
gh run watch <run-id> --exit-status
gh run download <run-id> -n "parity-netem-<run-id>" -D parity-netem-artifacts
```

Useful narrower dispatches while developing:

```bash
# One loss sweep only (same default TUN pair):
gh workflow run parity-bench-manual.yml --ref tmp/parity-bench-workflow \
  -f suite=netem -f filter='^loss-' -f rounds=2 -f duration=4

# Proxy coverage: upstream-yamabiko serves TCP CONNECT over UDP, upstream-yamabiko-udp
# serves UDP ASSOCIATE over UDP, and current-CLI our-socks5 serves all six proxy
# scenarios across udp/fake-tcp/auto.
gh workflow run parity-bench-manual.yml --ref tmp/parity-bench-workflow \
  -f suite=netem -f rounds=3 -f settings=adaptive \
  -f adapters=upstream-yamabiko,upstream-yamabiko-udp,our-socks5 -f filter='^proxy-'

# Full matrix: default TUN pair (now all three carriers) plus both pinned yamabiko
# proxy references and our-socks5.
gh workflow run parity-bench-manual.yml --ref tmp/parity-bench-workflow \
  -f suite=netem -f rounds=3 -f settings=base,adaptive \
  -f adapters=upstream-tun,our-tun,upstream-yamabiko,upstream-yamabiko-udp,our-socks5
```

The workflow's `adapters` input is a comma-separated id list; empty means the suite
default (`upstream-tun,our-tun` for netem, `upstream-direct` for loopback). The
default netem pair now exercises our auto/fake-TCP carriers without an adapter override,
but proxy scenarios still require selecting the opt-in proxy adapters shown above.
`adapter_files` is a comma-separated list of repo-relative JSON files passed as
repeated `--adapter-file`. `duration`/`warmup`/`drain` inputs are optional overrides;
empty means per-scenario defaults. `filter` is a regex over scenario ids. `fail_fast`
stops at the first failed case. Delete the temporary branch/workflow after collecting
the artifact; nothing in the default branch changes.

### Directly on any Linux host with netem

```bash
# Build CLI Release, pinned upstream and yamabiko (see Quick start step 2).
# Preflight prints JSON; exit 0 requires root + Linux netns/netem + iptables.
# Check BOTH "netem_available": true and "tun_device": true in its output.
sudo env "PATH=$PATH" python3 scripts/bench/parity/parity_bench.py preflight

sudo env "PATH=$PATH" python3 scripts/bench/parity/parity_bench.py run \
  --suite netem --out <OUT>/runs/netem-latest --rounds 3 --settings base,adaptive \
  --dotnet "$(command -v dotnet)" \
  --cli "$(find src/TsubasaSharp.Cli/bin/Release -name TsubasaSharp.Cli.dll -not -path '*/ref/*' | head -n 1)" \
  --upstream-bin <OUT>/upstream-bin --upstream-src <UPSTREAM_SRC>

# Optional proxy pair coverage (pinned yamabiko references + current-CLI our-socks5):
sudo env "PATH=$PATH" python3 scripts/bench/parity/parity_bench.py run \
  --suite netem --out <OUT>/runs/netem-proxy --rounds 3 --settings adaptive \
  --adapters upstream-yamabiko,upstream-yamabiko-udp,our-socks5 --filter '^proxy-' \
  --dotnet "$(command -v dotnet)" \
  --cli "$(find src/TsubasaSharp.Cli/bin/Release -name TsubasaSharp.Cli.dll -not -path '*/ref/*' | head -n 1)" \
  --upstream-bin <OUT>/upstream-bin --upstream-src <UPSTREAM_SRC>

# Full matrix in one run directory: TUN carriers + proxy pairs.
# --adapters upstream-tun,our-tun,upstream-yamabiko,upstream-yamabiko-udp,our-socks5
# --settings base,adaptive --rounds 3

```

`--upstream-src` must be a clean checkout at the pinned commit (or pass
`--upstream-commit <pin>` when only binaries are available; a different commit is
rejected unless `--allow-other-upstream`, which is for intentional experiments and
is recorded in `summary.json`). `PATH` must include `dotnet` under sudo; the
workflow passes `sudo env "PATH=$PATH"` for exactly this reason. `--upstream-bin`
must contain `tsubasa-server`, `tsubasa-client`, `tsubasa-tun` and `yamabiko`; a
selected adapter whose binary is missing fails before any case starts.

### Local Windows validation (authoring host; not Linux netem evidence)

Validation for this revision used the current CLI Release built with 0 warnings/0
errors from worktree HEAD rebased onto origin/main `f7f36da` (which includes the relay
automatic/fake-TCP carrier work and removal of the retired `upstreamStreams` profile
field); only `scripts/bench/parity/**` changed afterwards.

* Rendered `our-socks5` server/client commands and profile from `builtin_adapters()`
  (not hand-typed flags) and launched them against the latest CLI `relay` and `socks5`
  on Windows host loopback. For `--carrier udp`, both `load --socks-protocol tcp`
  (via `tcp-echo`) and `load --socks-protocol udp` (via `echo`, 1024-byte payload)
  sent/echoed about 600 measurement packets at 200 pps: delivery ratio 1.0, no
  send/recv/invalid errors, p50 RTT about 1.1 ms TCP / 1.0 ms UDP, proxy report
  protocol `tcp`/`udp`. The updated relay banner regex matched the new
  `carrier-mode=udp` line. This validates generated argv/profile/readiness only; no
  netem or netns.
* The same loopback smoke with `--carrier auto` passed TCP and UDP for
  `our-socks5` (delivery 1.0, about 600 echoes each, no packet errors). On this non-admin
  Windows host the relay logged `carrier auto: fake-TCP unavailable (... WinDivertOpen
  ... Win32 error 5 ...); serving UDP only`, so this validates the UDP fallback, not
  fake-TCP data transport. Explicit `relay --carrier fake-tcp` failed loudly with
  `fake-TCP relay ingress is unavailable: WinDivertOpen ... access denied`; that is
  the expected privilege limit and not Linux evidence. No fake-TCP proxy data was sent
  on this host.
* Rendered `our-tun` server configs and client profiles for both settings × all three
  carriers. On Windows, `serve --config` accepted the `udp`, `faketcp` and `auto` JSON
  formats; the `udp` configs reached the readiness line for both settings. `faketcp`
  and `auto` failed at listener startup with `E_SERVE_LISTEN_FAILED ... WinDivertOpen
  ... Win32 error 5 (access denied)` because this host is not elevated and lacks
  WinDivert driver permission. That is an environment limitation and does not prove or
  disprove Linux raw-socket behavior; the Linux workflow runs as root and uses the
  CLI's Linux raw-socket path.
* `python -m unittest discover -s scripts/bench/parity/tests -t scripts/bench/parity`:
  76 tests OK, 1 Linux-only test skipped.
* Not run here: Linux netns/netem for the newly declared `fake-tcp`/`auto` carriers
  (TUN or proxy); `netns_etc_guard.py` mount calls; yamabiko build. The committed v4
  numbers cover the earlier TUN pair and the upstream-only auto block case;
  `our-tun` was UDP-only in v4 and no proxy adapter ran.

## Adapters

An adapter is a JSON document (`tsubasa-parity-adapter/1`) describing `mode`
(`direct` | `tun` | `proxy`), server and client argv templates, per-setting and
per-transport argv fragments, readiness regexes, optional env, optional files to
materialize per case, declared `carriers`/`settings`, `apps` (workloads it can run;
default `["udp-echo"]`) and optional `needs_server_echo_alias` (userspace servers: the
`our-tun` Layer 3 gateway or the `our-socks5` relay). Unknown
adapters can be loaded with `--adapter-file FILE` (one object or
`{"adapters": [...]}`); a loaded file overrides or adds by `id`. Run `adapters` to
validate and list:

```bash
python scripts/bench/parity/parity_bench.py adapters \
  --adapter-file scripts/bench/parity/examples/our-tun.adapter.json
python scripts/bench/parity/parity_bench.py scenarios --suite netem
```

Built-ins (`builtin_adapters()`):

| id | mode | carriers | settings | apps | notes |
|---|---|---|---|---|---|
| `upstream-direct` | direct | udp, fake-tcp, auto | base, adaptive | udp-echo | pinned `tsubasa-server`/`tsubasa-client`; loopback reference only (current CLI has no direct mode) |
| `upstream-tun` | tun | udp, fake-tcp, auto | base, adaptive | udp-echo | `tsubasa-tun -mode server/client` in fresh netns; TUN `pbtuns`/`pbtunc`, 10.252.0.1/2, MTU 1380 |
| `our-tun` | tun | udp, fake-tcp, auto | base, adaptive | udp-echo | current CLI: `serve --config` latest Layer 3 gateway + `tun --profile` raw-IP TUN via `RawIpTunnelHost` over Udp/FakeTcp/auto carrier; Linux, root, `/dev/net/tun`, raw-socket privileges for fake-TCP |
| `upstream-yamabiko` | proxy | udp | adaptive | socks5-tcp | yamabiko f1d997d SOCKS5/HTTP proxy + pinned `tsubasa-tun -streams`; `[streams] tcp=true udp=false` |
| `upstream-yamabiko-udp` | proxy | udp | adaptive | socks5-udp | same, with `[streams] udp=true`: SOCKS5 UDP ASSOCIATE datagrams on streams |
| `our-socks5` | proxy | udp, fake-tcp, auto | adaptive label only | socks5-tcp, socks5-udp | current CLI `relay --carrier udp|fake-tcp|auto` + `socks5 --protocol socks5 --carrier ...`; plain auto can add measured fake-TCP fallback; stream path ignores FEC/HARQ/reorder; root/netns, no `/dev/net/tun`, raw-socket/RST privilege for fake/auto |

### Profiles and exact flags

Only two profiles exist and no built-in adapter offers a fixed-FEC treatment:

| Adapter / side | `base` | `adaptive` |
|---|---|---|
| `upstream-direct`, `upstream-tun` server+client | `-fec=false -harq=false -reorder=false` | `-fec=true -harq=true -fec-gen 16 -fec-min 0 -fec-target 0.001 -reorder=true` |
| `our-tun` generated server JSON + client JSON | `fecGeneration: 16, fecRepairs: 0, harq: false, reorder: false` | `fecGeneration: 16, fecRepairs: 1, harq: true, reorder: true` |
| `upstream-yamabiko`/`-udp` (upstream server and yamabiko) | not offered | `[fec] enabled true, gen 16, min 0, target 0.001, harq true`; reorder true, window none |
| `our-socks5` (`relay` + `socks5`) | not offered | only the `adaptive` scenario label; profile FEC/HARQ/reorder fields are required schema fields but ignored by the stream proxy with one warning; explicit `--carrier` applies to both processes |

Every upstream TUN/TOML process also explicitly disables or matches features the v1 target
does not claim: `-window none` (no extra IPv4-total-length transport window shaping;
the workload's own window, 256 packets for clean runs / 128 for loopback, applies to both
sides), `-cc=false`, `-obfs=false`, `-look ''`, and client-only `-calibrate=false`,
`-pmtu=false`, `-paths 1`; upstream transport is always explicit as `-transport
udp|faketcp|auto` (matching the scenario carrier; `upstream-tun` declares all three). Proxy
server argv adds `-streams`; yamabiko TOML has `streams.tcp/udp` as applicable, `udp` transport,
`window = "none"`, `[cc] enabled = false`, `[obfs] enabled = false`, `look = "none"`,
flat keys `calibrate = false`, `pmtu = false`, `paths = 1`. Encodings are in
`benchlib.py` (`upstream_server_common`, `upstream_client_common`, `upstream_settings`,
`our_tun_profile_knobs`, `yamabiko_proxy_config`); the upstream server and client flag
sets differ (`-calibrate`, `-pmtu`, `-paths` exist only on the client).

For `our-tun`, each setting × carrier renders its own server config and client profile:
`our-server-{setting}-{transport}.json` / `our-tun-{setting}-{transport}.json`. The
server JSON spells carriers `transport: "udp"|"faketcp"|"auto"`; the client profile uses
`carrier: "udp"|"fake-tcp"|"auto"`, and the client argv also passes
`--transport udp|faketcp|auto`. `{transport_args}` for the TUN client expands to
`["--transport", value]` and `--carrier` value for proxy is `udp`, `fake-tcp` or `auto` (`["--carrier", value]`), with explicit flags overriding the profile's `carrier: "udp"`.

**Why no fixed-FEC mode:** current `TunCommand` rejects `--fec-mode fixed` as unsupported.
When FEC is enabled our CLI always runs its `AdaptiveFecController`; `fecRepairs` is only
the opening repair count (1 in `adaptive`, because HARQ requires nonzero), not a per-block
fixed count. Upstream's `-fec-min` is also a lower bound, not a fixed count: `0` leaves
its calm/rest policy enabled, while a positive value prevents it sending fewer than N
repairs but still allows upward adaptation. Upstream has no FEC-disabled adaptive profile
here, and our CLI exposes neither `MinRedundancy` nor `ResidualTarget` as a profile/flag.
Therefore a fixed-count comparison is not available without changing product code;
`base` vs `adaptive` tests the adaptive controllers as shipped and must not be described
as a fixed-repair experiment. Passing the removed `fec` setting is rejected with an
explanation rather than silently mapping it to another profile.

### `our-tun`: latest production raw-IP TUN path

For each profile × carrier, adapter `files` materialize two rendered files into the case
directory:

* `our-server-{setting}-{transport}.json` — schema `tsubasa-sharp.server.config`,
  `version: 3`, `mode: gateway`, `transport: "udp"|"faketcp"|"auto"` (the server spelling
  of the fake-TCP carrier is `faketcp`), `peers: []`, listen/advertise server IP:wire
  port, shared fresh password, FEC/HARQ/reorder fields, `gateway.allowedNetworks
  ["0.0.0.0/0"]`, `clientNetworks ["10.111.222.0/24"]`, `localAddresses
  ["10.111.222.2"]`, DNS upstream and limits.
* `our-tun-{setting}-{transport}.json` — schema `tsubasa-sharp.client-profile`,
  `version: 1` envelope with `serverHost`/`serverPort`,
  `passwordEnvironmentVariable`, FEC/HARQ/reorder fields, `obfsPrefix: off`, explicit
  `carrier: "udp"|"fake-tcp"|"auto"`. The retired `upstreamStreams` profile field is not
  emitted (the latest strict profile no longer accepts it).

`{wire_port}` is rendered as a JSON number; the fresh password (>= 32 UTF-8 bytes) is
substituted in the server config and passed to `tun --password` via argv (recorded argv
is redacted). The server is `serve --config ... --state-file ...`; `serve` has no
`--transport` flag, it reads the carrier from the JSON. The client is:

```text
python netns_etc_guard.py -- dotnet TsubasaSharp.Cli.dll tun --profile ... \
  --password <password> --interface pbtunc --mtu 1380 --address 10.111.222.1 \
  --ipv6 off --linux-dns-backend resolvconf --journal ... --transport <udp|faketcp|auto> --control
```

Settings: `base` = `fecGeneration 16, fecRepairs 0, harq false, reorder false`;
`adaptive` = `fecGeneration 16, fecRepairs 1, harq true, reorder true`. Both generated
JSON files carry these fields. The latest client enables its `AdaptiveFecController`
whenever FEC is enabled (there is no separate fixed-vs-adaptive switch in the profile or
TUN flags), and `fecRepairs` only seeds the opening count; the controller may send fewer
or more repairs. There is no fixed-FEC profile.

Carrier choices (the same three labels exist on `upstream-tun`):

* `udp`: server JSON `transport: "udp"`, client profile `carrier: "udp"` and argv
  `--transport udp`.
* `fake-tcp`: server JSON `transport: "faketcp"`, client profile
  `carrier: "fake-tcp"` and argv `--transport faketcp`. The latest CLI attaches its
  fake-TCP raw-IP carrier; explicit unsupported availability fails before opening the TUN
  device or installing routes.
* `auto`: server JSON `transport: "auto"`, client profile `carrier: "auto"` and argv
  `--transport auto`. On the server the CLI starts UDP and adds fake-TCP when its
  platform probe succeeds; the client tries UDP and can attach fake-TCP as a fallback.
  `carrier-udp-block-auto` drops only forwarded UDP of the wire port from t=6 s, so
  delivery must continue through fake-TCP. On Linux this relies on raw sockets
  (CAP_NET_RAW) and the CLI's scoped RST-suppression rules (CAP_NET_ADMIN;
  iptables/nftables). The harness does not fake availability: a carrier that cannot
  start fails the case. Server readiness matches
  `transport=(?:udp|faketcp|auto)`; the client readiness is the tun control JSON ready
  event.

`--ipv6 off` is required because the netem namespaces have no IPv6 default route and
the CLI rejects `--ipv6 auto` without one.

Two harness-only network adaptations make this path measurable and are gated by
adapter flags (never production defaults):

* `needs_server_echo_alias: true` - before workloads start the harness adds
  `10.252.0.1/32 dev lo` in the **server** netns. The Layer 3 gateway and the `our-socks5`
  relay are userspace (no kernel TUN on the server) and forward/dial the echo target
  10.252.0.1; that address must be local in the server namespace. Not applied for
  upstream-tun or yamabiko.
* The client runs under `netns_etc_guard.py`: on Linux as root it `unshare(CLONE_NEWNS)`,
  remounts `/` slave, mounts a private tmpfs on `/etc`, bind-mounts the original `/etc`
  entries into it and writes a private copy of `resolv.conf` before `exec`ing the CLI.
  Reason: the production Linux TUN DNS backend (`--linux-dns-backend resolvconf`) updates
  `/etc/resolv.conf` with atomic rename; inside `ip netns exec` that would edit the host
  file (or fail EBUSY if `/etc/netns/<ns>` makes `/etc` a bind mount). The wrapper keeps
  host `/etc` untouched. It refuses non-Linux/non-root and is a no-op otherwise.

The v4 measured matrix exercised `our-tun` on UDP only. The fake-TCP and auto paths now
declared here are source/tests + local config validation only until a fresh Linux
dispatch runs them.

### `upstream-yamabiko` / `upstream-yamabiko-udp`: proxy reference

Each runs yamabiko f1d997d in proxy mode (`mode = "proxy"`, `socks-listen` on the
client-ns app port, UDP transport, `tun-addr = "10.252.0.2/24"`, matching adaptive FEC settings,
`[streams] tcp = true`, `udp = false|true`) against the pinned upstream
`tsubasa-tun` server started with `-streams` and the matching adaptive profile flags
(`-fec=true -harq=true -fec-gen 16 -fec-min 0 -fec-target 0.001 -reorder=true`,
`-window none -cc=false -obfs=false -look ''`). Those are upstream's **adaptive**
controller flags, not a fixed-repair treatment: `-fec-min 0` leaves its calm/rest policy
enabled and is not a fixed count. The workload in the client ns talks
to the yamabiko SOCKS5 listener (`--socks-proxy`, `--socks-protocol tcp|udp`): TCP
uses CONNECT and a 4-byte big-endian length prefix per echo frame; UDP uses
ASSOCIATE and wraps each datagram in the RFC 1928 UDP request header. The workload
pins its UDP socket source IP to the TCP control peer's IP, as yamabiko requires.
yamabiko bind-mounts no TUN (`requires_root: false`; the netem suite is still root);
the upstream server does use its TUN `pbtuns`. Readiness requires the upstream tun
server banner and both yamabiko lines: `SOCKS5/HTTP inbound on` and
`the exit takes streams`. These adapters declare only `settings: {adaptive}`, carrier
`udp`, and the one application scenario matching their exit stream mode
(`proxy-tcp-adaptive` for `upstream-yamabiko`, `proxy-udp-adaptive` for
`upstream-yamabiko-udp`). Other applications or the fake-TCP/auto carriers are recorded
as explicit skips. The current-CLI `our-socks5` adapter below runs all six proxy
scenarios (TCP/UDP × udp/fake-tcp/auto), so the UDP two remain directly pairable with the
pinned yamabiko references; the four fake-TCP/auto scenarios are ours-only coverage.

### `our-socks5`: latest relay + SOCKS5 stream proxy

`our-socks5` is a `mode: proxy` candidate for the pinned-vs-current proxy path. Both
processes receive the same explicit carrier choice through `{transport_args}`:

* **Server namespace:** `dotnet TsubasaSharp.Cli.dll relay --listen {server_wire_addr}
  --password {password} --carrier <udp|fake-tcp|auto>`. This is the latest authenticated
  relay transport with CapStream/CapDatagram and upstream streams
  (`streams=upstream udp=stream`), not a TUN path. Plain carriers on the latest CLI
  (origin/main `a6f5ac0`, included in the `f7f36da` rebase base) are:
  * `udp`: listen on UDP only; ready log has `carriers=udp carrier-mode=udp`.
  * `fake-tcp`: listen on plain raw-TCP fake-TCP only (no TLS look front is needed or
    configured here); ready log has `carriers=udp,fake-tcp carrier-mode=fake-tcp`.
    Raw fake-TCP support is required (Linux raw sockets/RST suppression or Windows
    WinDivert as Administrator); otherwise the relay exits at startup, it does not
    silently fall back.
  * `auto`: serve UDP and add plain fake-TCP on the same endpoint when the raw support
    probe succeeds; ready log has `carriers=udp,fake-tcp carrier-mode=auto`. Without
    raw support it logs `serving UDP only` and reports `carriers=udp carrier-mode=auto`.
* **Client namespace:** `dotnet TsubasaSharp.Cli.dll socks5 --profile
  {run_dir}/our-proxy-profile.json --password {password} --listen {app_listen} --protocol
  socks5 --carrier <udp|fake-tcp|auto> --control`. The generated
  `our-proxy-profile.json` is the v1 client-profile envelope with `carrier: "udp"`;
  the explicit matching `--carrier` overrides it. Its required FEC/HARQ/reorder fields
  are set like `adaptive`, but the stream proxy ignores them with one stderr warning.
  Only the `adaptive` scenario label is exposed; this is a proxy-path comparison, not
  a matched outer-FEC treatment. `auto` starts on UDP and, for a plain session with raw
  support, adds a measured fake-TCP carrier for switching/fallback; look/obfuscation are
  not used here.
* **Readiness:** server line `tsubasa-sharp relay: ready listen=... carriers=<udp|udp,
  fake-tcp> carrier-mode=<udp|fake-tcp|auto> capabilities=0x... streams=upstream
  udp=stream` (the regex requires the `carrier-mode` field introduced by `a6f5ac0`;
  pre-update relay logs without it are not accepted). Client control JSON
  `{"v":1,"event":"ready","command":"socks5","listen":"...","server":"..."}` (the regex
  requires `"event":"ready","command":"socks5"`).
* **Workloads and scenarios:** `socks5-tcp` (CONNECT to `echo_target`, then the 4-byte
  big-endian length-prefixed echo frames) and `socks5-udp` (RFC 1928 UDP ASSOCIATE and
  per-datagram header). The matrix has six proxy scenarios: `proxy-tcp-adaptive`,
  `proxy-tcp-faketcp-adaptive`, `proxy-tcp-auto-adaptive`, `proxy-udp-adaptive`,
  `proxy-udp-faketcp-adaptive` and `proxy-udp-auto-adaptive` (UDP carrier, explicit
  fake-TCP, auto respectively). The latest relay caps datagram-stream payloads at
  1136 bytes for 1200-byte stream packets (`MaxDatagramSize = MaxPacketSize - 64`),
  so all three `proxy-udp-*` scenarios use a 1024-byte payload for every adapter.
  The proxy `auto` scenarios have no UDP-block fault: they exercise carrier
  startup/fallback plumbing and traffic under impairment, not a forced measured switch
  (the TUN `carrier-udp-block-auto` scenario is the fault-forced auto case). Pinned
  yamabiko adapters are UDP-only and support no fake-TCP/auto carrier or matching
  baseline; those four proxy scenarios are current-CLI-only coverage.
* **Namespace/root:** the relay dials `echo_target` 10.252.0.1 in the server namespace,
  so `needs_server_echo_alias: true` makes it local on server `lo`. Both processes run
  in the netem namespaces and need root; no `/dev/net/tun` device is needed. The adapter
  sets `requires_root: false` (no extra TUN requirement); mode `proxy` still gets the
  netem suite's root preflight. Fake-TCP/auto also need the raw-socket and RST-rule
  capabilities listed under Host requirements; absent them an explicit fake-TCP case
  fails, while auto may legitimately use its UDP fallback.
* **Evidence status:** rendered argv/profile against the latest `relay`+`socks5`
  passed local Windows loopback workloads for TCP and UDP with carrier `udp`, and with
  carrier `auto` through its non-admin UDP fallback (see Local Windows validation).
  Explicit fake-TCP failed locally with WinDivert access denied. Linux netem proxy
  results for `our-socks5` over any carrier have not been measured yet; the pinned
  yamabiko adapters are the only proxy modes with evidence in committed artifacts so far.

### Template placeholders and files

Whole-token `{setting_args}` / `{transport_args}` expand to argv lists; other
`{name}` placeholders are substituted inside tokens and unknown names are an error:
`{dotnet}`, `{cli_dll}`, `{upstream_server}`, `{upstream_client}`, `{upstream_tun}`,
`{upstream_yamabiko}`, `{server_wire_addr}`, `{server_ip}`, `{server_port}`/`{wire_port}`,
`{app_listen}`, `{app_port}`, `{client_ip}`, `{echo_addr}`,
`{echo_target}`/`{load_target}`, `{echo_port}`, `{password}`, `{run_dir}`,
`{tun_server_name}`, `{tun_client_name}`, `{tun_server_addr}`, `{tun_client_addr}`,
`{tun_server_ip}`, `{tun_client_ip}`, `{transport}`, `{setting}`, `{python}`,
`{workload_py}`, `{netns_etc_guard_py}`. `server_argv`, `client_argv` and any
`files[].path/content` go through the same renderer; adapter `files` are written
under the case directory (or at an absolute rendered path) before start.
`ready_regex_server`/`ready_regex_client` are matched against each process's
stdout+stderr as readiness.

`examples/our-tun.adapter.json` is an export of the built-in `our-tun` adapter
(useful as a starting point for an experimental override loaded with
`--adapter-file`; loading it under the same id replaces the built-in). The old
`our-final-*.adapter.json` templates were removed: they targeted legacy CLI modes.

## Suites and scenarios (`scenarios --suite ...`)

`loopback` (2 scenarios, no qdisc; windowed 128-packet window, 8 s measurement,
1.5 s warmup, 1.2 s drain, 1200-byte payload):
`loopback-throughput-base`, `loopback-throughput-adaptive`.
No configured loss; at saturation some adapters can still drop at their own socket
buffers, so `delivery_ratio` is reported rather than assumed to be 1.0. Default
adapter: `upstream-direct` only.

`netem` (23 scenarios; fresh 3-namespace topology per case; netem on both router
egress links; 1200-byte payload unless noted):

| Scenario id | Profile | Transport | Impairment / fault |
|---|---|---|---|
| `throughput-clean-{base,adaptive}` (2) | each | udp | no qdisc, windowed 256 packets, 8 s + 1.5 s warmup + 1.2 s drain |
| `loss-{00,01,05,10,20}-adaptive` (5) | adaptive | udp | `delay 60ms [loss P%] rate 100mbit limit 20000`; 1000 pps, 8 s + 1.5 s + 1.2 s |
| `reorder-25-adaptive` | adaptive | udp | `delay 20ms 5ms reorder 25% 50% rate 100mbit limit 20000`; 1000 pps, 6 s + defaults |
| `rtt-20-adaptive`, `rtt-100-adaptive`, `rtt-200-adaptive` | adaptive | udp | `delay 10ms`/`50ms`/`100ms`, `rate 100mbit limit 20000`; 1000 pps, 6 s |
| `jitter-20-adaptive`, `jitter-40-adaptive` | adaptive | udp | `delay 60ms 20ms` / `delay 80ms 40ms`, `rate 100mbit limit 20000`; 1000 pps, 6 s |
| `recovery-blackout-1s-adaptive`, `recovery-blackout-3s-adaptive` (2) | adaptive | udp | `delay 20ms rate 100mbit limit 20000`; 500 pps; qdisc loss 100% from t=3.5 s for 1.0 s / 3.0 s, then restore; duration 12 s / 14 s + 1.5 s + 2.0 s |
| `carrier-faketcp-adaptive` | adaptive | fake-tcp | explicit fake-TCP carrier from the start; `delay 20ms rate 100mbit limit 20000`; 400 pps, 8 s + 1.5 s + 2.0 s; exercises raw-IP fake-TCP without waiting for a fault |
| `carrier-udp-block-auto` | adaptive | auto | `delay 20ms rate 100mbit limit 20000`; 400 pps; at t=6.0 s iptables mangle FORWARD drops forwarded UDP of the wire port (both directions) and stays blocked; auto carrier must deliver through fake-TCP; duration 26 s + 1.5 s + 2.0 s |
| `proxy-{tcp,udp}-adaptive` (2) | adaptive | udp | SOCKS5 TCP CONNECT / UDP ASSOCIATE over exit-side streams on the UDP carrier (yamabiko references or `our-socks5`); `delay 20ms rate 100mbit limit 20000`; 200 pps, 8 s + 1.5 s + 2.0 s; apps `socks5-tcp` / `socks5-udp` |
| `proxy-{tcp,udp}-faketcp-adaptive` (2) | adaptive | fake-tcp | same SOCKS5 workloads/impairment/timing over the latest relay's **plain fake-TCP carrier** from the start; `our-socks5` only (pinned yamabiko lacks this carrier); TCP frames 1200-byte payload, UDP **1024-byte payload** |
| `proxy-{tcp,udp}-auto-adaptive` (2) | adaptive | auto | same SOCKS5 workloads/impairment/timing over the latest relay/socks5 **auto carrier** (UDP plus measured fake-TCP fallback where raw support exists; UDP fallback otherwise); no UDP-block fault in these two; `our-socks5` only; UDP **1024-byte payload** |

Paced loss/RTT/jitter scenarios send at a fixed offered rate (1000 pps ~ 9.6 Mbit/s)
so delivery is comparable across adapters. Throughput scenarios are windowed
(`--pps 0`) to find each adapter's achievable rate. The measurement window is
between the workload's `PHASE measurement_begin` and `measurement_end` markers;
`warmup` precedes and `drain` follows for each case. Ports are freshly allocated
per case; the shared password is a fresh 33-char throwaway per case and is replaced
by `<password>` in recorded argv. `scenarios --suite netem [--filter REGEX]` prints
the authoritative list; scenario defaults can be overridden with `--duration`,
`--warmup`, `--drain` (for smoke runs only - final evidence should use defaults
and at least 3 rounds).

Capability gating in the default pair `upstream-tun,our-tun`: both declare apps
`udp-echo` and carriers `udp`, `fake-tcp`, `auto`, so both run all 17 non-proxy
scenarios, including `carrier-faketcp-adaptive` and `carrier-udp-block-auto`. A deeper
case that fails before readiness is recorded as a failure, not a skip. The six
`proxy-*` scenarios (two apps × three carriers) are skipped for both default TUN
adapters because they declare only udp-echo; add
`upstream-yamabiko,upstream-yamabiko-udp,our-socks5` (optionally filter `^proxy-`) for
proxy comparisons. `our-socks5` needs no TUN device and declares all three carriers plus
both SOCKS5 apps; `upstream-yamabiko` and `upstream-yamabiko-udp` declare UDP carrier and
adaptive only, each with the one matching SOCKS5 app. No HTTP proxy workload is exposed.

## Metrics and comparison semantics

From `workload.py`'s report (unique received echoes/sent during measurement):

* `sent`, `echoes_unique`, `duplicates`, `delivery_ratio` (echoes_unique/sent),
  `offered_mbps`, `delivered_mbps` (unique echoed payload bytes over the measurement
  wall time), `bytes_echoed`, RTT stats in ms (`rtt_p50_ms`, `rtt_p95_ms`,
  `rtt_p99_ms`, `rtt_max_ms`, plus min/mean inside `detail`), and 500 ms buckets.
  A `proxy` object records the SOCKS5 address/protocol and dropped malformed datagrams
  for proxied runs. TCP echo frames are 4-byte length-prefixed packets; SOCKS5 framing
  and UDP headers are not counted as payload.
* `tunnel_cpu_seconds`: server + client CPU time (process-tree on Linux via `/proc`,
  sum of descendants; on Windows own-process time via `GetProcessTimes` - the
  managed CLI is one process) sampled at the load generator's measurement markers,
  so it covers the measurement window only. `tunnel_cpu_pct = CPU seconds /
  measurement wall seconds * 100` (100 = one full core; >100 is possible).
  `cpu_us_per_mib_delivered = tunnel CPU seconds * 1e6 / MiB echoed` - lower is
  better for the same delivered work. **Scope differs by implementation:** for
  `our-tun` this includes the userspace Layer 3 gateway, UDP NAT and return path in `serve`,
  plus the TUN client and .NET runtime; for `upstream-tun` the process tree captures
  neither kernel TUN forwarding/NAT nor veth/softirq work. It is therefore not a total
  CPU-cost comparison across implementations by itself (the same caveat is recorded in
  `detail.cpu.basis`). `loadgen_cpu_pct`/`echo_cpu_pct` are recorded separately as
  workload-side context and are not part of tunnel cost.
* `host_cpu_busy_seconds`, `host_cpu_busy_pct`, `host_cpu_us_per_mib_delivered`:
  whole-host Linux `/proc/stat` busy CPU sampled at the same measurement begin/end
  markers. Busy is the aggregate `cpu` line's user+nice+system+irq+softirq+steal
  (guest is already included); idle+iowait are excluded. Busy seconds =
  Δbusy ticks / `SC_CLK_TCK`; busy pct = busy seconds / measurement wall seconds * 100
  across all CPUs (can exceed 100); µs/MiB = busy seconds * 1e6 / MiB delivered.
  This is **whole-host context, not per-netns CPU accounting**: it includes netem,
  kernel networking, the userspace gateway, echo, load generator and unrelated host
  work, and cannot be attributed to one adapter. It is direction-neutral and reported
  only as a context table (not scored). Samples are `null` off Linux or on sampling
  failure; Linux logs a warning. Compare only within the same host/run.
* Fault metrics: `recovery_ms`, `outage_echoes`, `fault_duration_ms`,
  `post_fault_delivery_ratio`, `echoes_after_fault`, plus counter deltas for the
  UDP block (`tcp_forwarded_packets`, `tcp_forwarded_bytes`,
  `udp_dropped_packets_after_fault`).

Fault definitions:

* **Blackout** (qdisc loss 100%): recovery reference is the wall time qdiscs were
  restored. The first echo whose *send* time (receive wall time - RTT from the
  echo header timeline) is at/after the restore timestamp gives `recovery_ms ==
  first_echo_recv - restore_wall`. Echoes arriving 50 ms..restore after the fault
  started are counted as `outage_echoes` but are not recovery evidence.
  `post_fault_delivery_ratio` sums workload 500 ms buckets whose bucket start is
  at/after the reference and leaves a 1 s tail guard before measurement end.
* **UDP block** (persistent): reference is the time the iptables FORWARD jump was
  inserted. Only echoes whose send time is at least 250 ms after the block count
  for recovery, so stale in-flight UDP echoes cannot masquerade as delivered
  traffic. Recovery is first eligible echo receive - block time; TCP forwarded
  packet/byte deltas and dropped-UDP counts come from iptables mangle chain
  counters (dport or sport == wire port). `post_fault_delivery_ratio` uses the same
  bucket rule starting at the block time.
* If no echo qualifies, `recovery_ms` and/or `post_fault_delivery_ratio` are
  `null` (never 0), and the case still reports the rest of its metrics.

Comparison: every metric's aggregate across rounds is `{n, median, mean, min,
max}`. A candidate is flagged only when its whole round range lies above/below the
baseline's whole round range (`above_baseline_range` / `below_baseline_range`),
then labelled `improvement_signal` or `regression_signal` according to
`METRIC_DIRECTIONS`; overlapping ranges are `within_variance`; directionless
metrics are `not_scored`. This is a variance-sensitive descriptive signal, **not a
significance test and not a gate**; fewer than 2 rounds per side sets
`single_round_caveat=true` in each comparison. No fixed thresholds are applied.
Per-run comparisons are embedded in `summary.json`/`report.md` (upstream→our pairs
auto-matched by mode, or explicit `--pair`). Use `compare` for two saved runs:

```bash
python scripts/bench/parity/parity_bench.py compare \
  --baseline runs/baseline/summary.json --candidate runs/candidate/summary.json \
  --pair upstream-tun:our-tun --out comparison.json
```

## Final rerun checklist

1. Build the current CLI Release from the target commit; confirm the built CLI exposes
   `tun --profile ... --transport udp|faketcp|auto`, `serve --config` (v3 `peers: []`
   gateway configs with `transport` udp/faketcp/auto), `relay --carrier
   udp|fake-tcp|auto`, and `socks5 --profile ... --protocol socks5 --carrier
   udp|fake-tcp|auto --control` with the ready lines used by the regexes (including the
   latest relay's `carriers=... carrier-mode=...` fields). The workflow also builds the
   pinned upstream binaries.
2. Copy `workflows/parity-bench-manual.yml` to `.github/workflows/` on a temporary
   branch; dispatch with `suite=netem`, `rounds=3`, `settings=base,adaptive`, adapters
   input empty (defaults `upstream-tun,our-tun`). Download the artifact and record it
   under a **new** directory (e.g. `results/<date>-linux-netem-v5-carriers-proxy/`).
   Never write into the immutable v3 baseline or the measured v4 artifact.
3. In the artifact check `parity-pins.txt` (tsubasa pin 0fcb1e0, yamabiko pin
   f1d997d, Go 1.27.5, binary sha256) and `preflight.json` shows `netem_available:
   true`, `tun_device: true`, tools resolved. The workflow installs iproute2, iptables,
   kmod and ensures `/dev/net/tun`; fake-TCP/auto need raw-socket and RST-rule
   privileges (root on Linux), which the run step has. An auto/fake carrier that cannot
   initialize is a failed case, not a skip.
4. With both settings, 3 rounds and the default TUN pair, arithmetic for an all-healthy
   run is 150 outcomes = 114 `ok` + 36 explicit skips. There are 23 netem scenarios;
   the two `throughput-clean-{base,adaptive}` cases expand the `base`/`adaptive`
   settings (4 runs per adapter per round), the other 21 scenarios are adaptive-only,
   giving 25 runs per adapter per round. Each adapter skips the six `proxy-*` scenarios
   (6 × 2 adapters × 3 rounds = 36 skips), leaving 150 − 36 = 114 executed cases.
   `carrier-faketcp-adaptive` and `carrier-udp-block-auto` must now run for both
   default adapters; inspect failures instead of accepting a "skipped: no auto carrier"
   line. Read `report.md`/`summary.json`:
   delivery at each loss/reorder/RTT/jitter point, delivered Mbps in matched
   `base`/`adaptive` profiles, recovery and post-fault delivery for blackout, carrier
   block recovery/forwarded counters, and the range signals. Read both CPU layers:
   process-tree tunnel CPU (with the gateway-vs-kernel scope caveat) and the unscored
   whole-host context table. Record raw artifacts as evidence.
5. For proxy comparisons dispatch with
   `adapters=upstream-yamabiko,upstream-yamabiko-udp,our-socks5`, `settings=adaptive`,
   `filter=^proxy-`, `rounds=2+`. All six `proxy-{tcp,udp}-{udp,fake-tcp,auto}`
   scenarios run on `our-socks5`. The pinned yamabiko references run only their UDP
   carrier and matching app: `upstream-yamabiko` on `proxy-tcp-adaptive` (udp carrier),
   `upstream-yamabiko-udp` on `proxy-udp-adaptive`; their other five scenarios per
   adapter per round are explicit skips. At `rounds=2` an all-healthy proxy run is 36
   outcomes = 16 `ok` + 20 skips (12 our-socks5 runs + 4 yamabiko runs). Only the UDP pair
   has an upstream baseline; fake-TCP/auto proxy runs are ours-only coverage. `our-socks5`
   is a proxy-path measurement (stream profile fields ignored), not an outer-FEC parity
   result.

## Known limitations / non-goals

* Measured Linux evidence currently stops at the immutable v4 artifact: it covers the
  TUN pair on `udp` (`our-tun` UDP only; the upstream `auto` block case is present)
  and does not contain `our-socks5`, a current-CLI `our-tun` fake-TCP/auto run, or any
  non-UDP proxy measurement. The new declarations, generated files and local loopback
  smoke for `our-socks5` are not weak-network measurement.
  The root-dispatched Linux run must prove the new paths; do not present them as
  measured parity until it does. The v3 baseline and Windows loopback artifacts remain
  historical, non-comparable evidence.
* The committed `results/2026-12-27-linux-netem-v4-fair` artifact is immutable measured
  evidence for its recorded matrices only (18 scenarios then; `our-tun` UDP only).
  Scenario/config additions in this harness change the matrix, not that history.
* No true fixed-FEC profile or knob exists in either pinned TUN CLI. Our side always
  uses its adaptive controller when FEC is on and `fecRepairs` only sets the opening
  count; upstream `-fec-min` is a floor and `0` leaves its calm/rest policy enabled.
  Only `base` and `adaptive` are exposed; do not interpret `base` vs `adaptive` as a
  fixed-FEC comparison or claim a fixed-FEC regression from the old v3 rows.
* `our-socks5` runs the latest relay and SOCKS5 stream proxy with explicit UDP,
  fake-TCP, or auto carrier. Profile FEC/HARQ/reorder fields are required but ignored by
  the stream path (one warning); only the `adaptive` label is offered, and its
  SOCKS5-UDP datagrams are capped at 1136 bytes (scenario payload 1024 for both sides).
  In auto mode the relay/socks5 process measures the carriers and may fall back to UDP
  (including legitimately when raw support is unavailable); these proxy-auto scenarios
  add no UDP-block fault to force a switch, so their result must be read as the auto-mode
  policy/fallback path, not proof that fake-TCP carried the traffic. No HTTP proxy
  workload or relay TLS/QUIC look front is implemented. The pinned yamabiko proxy
  adapters remain the other SOCKS5 reference and support only adaptive/UDP.
* No pure-transport (gateway-disabled) comparison exists: server config requires
  `mode: gateway` and there is no separate raw transport CLI. The harness does not
  simulate one; it measures the production gateway path and reports the CPU scope
  caveat above. Whole-host CPU is not per-netns and is unscored context.
* `netns_etc_guard.py` needs Linux, root, mount-namespace permission and a writable
  tmpfs `/etc`; it was reviewed and unit-tested only on Windows. If it cannot unshare
  `/etc`, the our-tun client case fails loudly (it never silently edits host `/etc`).
* yamabiko is built only from the pinned checkout in the workflow (Go 1.27.5 +
  module download needed); that build was not run on the authoring host. Its proxy
  mode requires `-streams` on the upstream server (encoded for the proxy adapters).
  It is pinned reference coverage, not candidate parity.
* Upstream has many features beyond the selected profile (obfs, QUIC look, PQ, CC,
  multipath paths, relay streams). This harness disables or matches the ones our v1
  tunnel does not claim and tests the raw-IP TUN datagram path, the auto/fake-TCP
  carriers where declared, and the SOCKS5 proxy reference. Capability parity for those
  excluded features is not measured.
* `carrier-udp-block-auto` is one block point (t=6 s) with one rate/impairment
  profile, for the auto carrier's UDP-to-fake-TCP switch. It is not a proof for all
  NATs/hostile network stacks; the blackouts cover abrupt outage/restoration.
* Paced scenarios use one offered rate (e.g. 1000 pps / 200 pps for proxy), not an
  adaptive rate sweep. The loopback and clean netem scenarios are windowed
  saturation tests; at saturation, application/socket drops are part of the reported
  delivery ratio.
* Windows CPU sampling covers the CLI process itself; Linux samples the process
  tree. Under GitHub's 2-4 vCPU runners, CPU% >100 can mean the workload and tunnel
  compete for the same cores; compare within the same run/host and keep the
  per-side rounds.
* Network namespaces and `tc netem`, `sysctl`, `iptables` require root; TUN also
  needs `/dev/net/tun`. On non-admin Windows the UDP TUN server can start but
  fake-TCP/auto initialization fails in WinDivert with access denied; that is an
  authoring-environment limit, not Linux netem evidence. Non-Linux hosts can only run
  `loopback` and unit tests.
