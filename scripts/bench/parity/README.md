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
  `tsubasa-tun -mode server/client`. `our-tun` runs the **current production CLI**:
  `serve --config <v3 JSON>` (latest `UdpTransportServer` + latest L3 gateway in
  userspace) paired with `tun --profile <client-profile JSON>` (latest
  `RawIpTunnelHost` + raw IPv4 packets over `UdpTransportClient`).
* `our-direct` is gone: the old direct `client`/`server` commands were removed from
  the CLI, so the previous built-in could not run. There is no legacy-CLI fallback.
* `upstream-direct` remains a built-in **reference-only** loopback adapter (default
  for `--suite loopback`); the current CLI has no direct mode, so it is not part of
  the netem default list.
* Optional `upstream-yamabiko,upstream-yamabiko-udp`: pinned yamabiko in SOCKS5 proxy
  mode (in the client netns) against the pinned upstream `tsubasa-tun -streams` server.
  They run only the selectable `proxy-tcp-adaptive` / `proxy-udp-adaptive` scenarios; they are
  reference proxy-path coverage, not a comparison against a current-CLI proxy.
* Profiles are deliberately only **`base`** and **`adaptive`**. `base` turns FEC, HARQ
  and reorder off on both sides. `adaptive` turns FEC/HARQ/reorder on for each side's
  own adaptive controller; it is not a fixed-repair profile. Neither pinned TUN CLI
  exposes a true fixed-FEC mode (see [Profiles and exact flags](#profiles-and-exact-flags)).
* CPU is reported in two separate layers: server+client **process-tree tunnel CPU**,
  and Linux whole-host **`/proc/stat` busy CPU** sampled over the same markers. The
  latter is whole-host context, not per-netns and not attributable to an adapter;
  exact accounting caveats are in [Metrics and comparison semantics](#metrics-and-comparison-semantics).

## Files

| File | Role |
|---|---|
| `parity_bench.py` | CLI: `run`, `compare`, `preflight`, `scenarios`, `adapters`, `build-upstream`, `build-yamabiko` |
| `benchlib.py` | adapter schema/registry, generated v3/profiles/TOML, scenario matrix (18 netem + 2 loopback), statistics, comparisons, Markdown report |
| `linux_env.py` | fresh 3-namespace topology (client / router / server), veth, netem, forwarding counters and UDP block |
| `runner.py` | process lifecycle, readiness, process-tree + whole-host CPU sampling, faults, aggregation, summaries, run-to-run compare |
| `workload.py` | UDP echo, TCP length-prefixed echo, deterministic load generator, SOCKS5 TCP/UDP client, writes the measurement report |
| `netns_etc_guard.py` | Linux-only harness helper that runs the our-tun client in a private mount namespace with a private `/etc` (see our-tun notes) |
| `tests/` | unit tests (`test_benchlib.py`, `test_runner.py`, `test_linux_env.py`, `test_workload.py`) |
| `examples/our-tun.adapter.json` | exported copy of the built-in `our-tun` adapter for inspection/customization; the built-in is used by default |
| `workflows/parity-bench-manual.yml` | inactive manual-only GitHub Actions template; copy to `.github/workflows/` on a temporary branch to dispatch |
| `results/` | immutable historical evidence: `2026-12-26-windows-loopback/` (legacy direct) and `2026-12-26-linux-netem-v3-baseline/` (pre-fairness, see caveats) |

## Host requirements

* **Loopback suite** (`--suite loopback`): Linux/macOS/Windows host; no root needed.
  Needs a .NET SDK matching `global.json` and a way to build the pinned upstream
  binaries (Go 1.27.5 for upstream's and yamabiko's `go.mod`). Loopback runs only
  `upstream-direct` in this tree and is a no-impairment host throughput/CPU reference,
  **not** cross-network weak-network evidence.
* **Netem suite** (`--suite netem`): Linux, root (or `sudo`), `ip`/`tc` (iproute2),
  `iptables` (for forwarding counters / the UDP-block carrier fault), `sysctl`,
  working network namespaces, and the `sch_netem` kernel module/qdisc. TUN adapters
  additionally need `/dev/net/tun` and CAP_NET_ADMIN. The manual workflow installs
  `iproute2 iptables kmod`, loads `sch_netem`, ensures `/dev/net/tun` exists (in a
  container `mknod` fallback) and runs netem preflight as root.
* `build-upstream` and `build-yamabiko` verify that the source checkout's HEAD is the
  pin above and that it is clean before building. `--upstream-src` and
  `build-upstream --src` default to `TSUBASA_UPSTREAM_SRC`; `build-yamabiko --src`
  defaults to `TSUBASA_YAMABIKO_SRC`. There is no machine-specific default path.
* The committed Windows baseline was produced with Windows 10 x64, Python 3.14.7,
  .NET SDK 11.0.101, Go 1.27.3. **This parity-latest change was not run on Linux
  netem/TUN from the authoring host** (Windows): only unit tests and CLI/config
  smoke checks were possible there (see Validation below).

## Historical baseline evidence (immutable; do not cite as fair comparison)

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
  full userspace L3 gateway/NAT, while process-tree CPU missed upstream's kernel TUN/NAT
  work. It had no whole-host CPU numbers.
* Its `fec` rows were **FEC-on adaptive-equivalent** rows on both sides. Our side always
  used its adaptive controller (repairs opened at 1); upstream used `-fec-min 0` adaptive
  FEC. They were never a fixed-repair treatment and **must not be cited as a fixed-FEC
  comparison or as a fixed-FEC regression**. Its duplicate `fec`/`adaptive` rows also had
  no independent adaptive treatment on either side.
* New runs use only `base` and `adaptive` and renamed FEC-suffixed scenario ids to
  `-adaptive`. Keep any new result in a new directory (for example
  `results/<date>-linux-netem-v4-fair-flags/`); never overwrite either historical directory.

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

# yamabiko reference proxy path (TCP CONNECT + UDP ASSOCIATE datagrams); selectable, not default:
gh workflow run parity-bench-manual.yml --ref tmp/parity-bench-workflow \
  -f suite=netem -f rounds=2 -f settings=adaptive \
  -f adapters=upstream-yamabiko,upstream-yamabiko-udp -f filter='^proxy-'
```

The workflow's `adapters` input is a comma-separated id list; empty means the suite
default (`upstream-tun,our-tun` for netem, `upstream-direct` for loopback).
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

# Optional proxy reference scenarios:
sudo env "PATH=$PATH" python3 scripts/bench/parity/parity_bench.py run \
  --suite netem --out <OUT>/runs/netem-yamabiko --rounds 2 --settings adaptive \
  --adapters upstream-yamabiko,upstream-yamabiko-udp \
  --dotnet "$(command -v dotnet)" \
  --cli "$(find src/TsubasaSharp.Cli/bin/Release -name TsubasaSharp.Cli.dll -not -path '*/ref/*' | head -n 1)" \
  --upstream-bin <OUT>/upstream-bin --upstream-src <UPSTREAM_SRC>
```

`--upstream-src` must be a clean checkout at the pinned commit (or pass
`--upstream-commit <pin>` when only binaries are available; a different commit is
rejected unless `--allow-other-upstream`, which is for intentional experiments and
is recorded in `summary.json`). `PATH` must include `dotnet` under sudo; the
workflow passes `sudo env "PATH=$PATH"` for exactly this reason. `--upstream-bin`
must contain `tsubasa-server`, `tsubasa-client`, `tsubasa-tun` and `yamabiko`; a
selected adapter whose binary is missing fails before any case starts.

### Local Windows validation (authoring host; not Linux netem evidence)

* .NET Release build of `TsubasaSharp.Cli` succeeded (0 warnings/errors).
* Rendered `our-server-base.json` and `our-server-adaptive.json` (v3, `peers: []`, fresh 33-char
  throwaway password) were accepted by `serve --config`; the readiness regex
  matched `tsubasa-sharp serve: running protocol=latest-l3 transport=udp listen=...`.
* Rendered `our-tun-base.json` and `our-tun-adaptive.json` (client profile v1) and invoked
  the CLI directly on Windows with the same profile, password, interface, MTU, address,
  IPv6, journal, transport and control flags (omitting only the Linux-only
  `netns_etc_guard.py` wrapper and `--linux-dns-backend resolvconf`, both of which the
  CLI refuses on Windows before starting a tunnel). Against a closed port each run
  failed with the expected `E_TUN_CONNECT_FAILED` timeout before TUN creation. This
  proves flag/schema acceptance only, not Linux client startup.
* `python -m unittest discover -s scripts/bench/parity/tests -t scripts/bench/parity`:
  74 tests ran, 1 skipped (Linux-only `netns_etc_guard` non-root test), 0 failures.
* Not run here: Linux netns/netem/TUN execution, `netns_etc_guard.py` mount calls,
  the pinned yamabiko build, and any proxy end-to-end path. No parity numbers from
  the new adapters are claimed by this change.

## Adapters

An adapter is a JSON document (`tsubasa-parity-adapter/1`) describing `mode`
(`direct` | `tun` | `proxy`), server and client argv templates, per-setting and
per-transport argv fragments, readiness regexes, optional env, optional files to
materialize per case, declared `carriers`/`settings`, `apps` (workloads it can run;
default `["udp-echo"]`) and, for `tun` mode, `needs_server_echo_alias`. Unknown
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
| `our-tun` | tun | udp | base, adaptive | udp-echo | current CLI: `serve --config` v3 gateway + `tun --profile` raw-IP TUN via `RawIpTunnelHost`/`UdpTransportClient`; Linux, root, `/dev/net/tun` |
| `upstream-yamabiko` | proxy | udp | adaptive | socks5-tcp | yamabiko f1d997d SOCKS5/HTTP proxy + pinned `tsubasa-tun -streams`; `[streams] tcp=true udp=false` |
| `upstream-yamabiko-udp` | proxy | udp | adaptive | socks5-udp | same, with `[streams] udp=true`: SOCKS5 UDP ASSOCIATE datagrams on streams |

### Profiles and exact flags

Only two profiles exist and no built-in adapter offers a fixed-FEC treatment:

| Adapter / side | `base` | `adaptive` |
|---|---|---|
| `upstream-direct`, `upstream-tun` server+client | `-fec=false -harq=false -reorder=false` | `-fec=true -harq=true -fec-gen 16 -fec-min 0 -fec-target 0.001 -reorder=true` |
| `our-tun` generated server JSON + client JSON | `fecGeneration: 16, fecRepairs: 0, harq: false, reorder: false` | `fecGeneration: 16, fecRepairs: 1, harq: true, reorder: true` |
| `upstream-yamabiko`/`-udp` (upstream server and yamabiko) | not offered | `[fec] enabled true, gen 16, min 0, target 0.001, harq true`; reorder true, window none |

Every upstream TUN/TOML process also explicitly disables or matches features the v1 target
does not claim: `-window none` (no extra IPv4-total-length transport window shaping;
the workload's own window, 256 packets for clean runs / 128 for loopback, applies to both
sides), `-cc=false`, `-obfs=false`, `-look ''`, and client-only `-calibrate=false`,
`-pmtu=false`, `-paths 1`; transport is explicitly `-transport udp`. Proxy server argv
adds `-streams`; yamabiko TOML has `streams.tcp/udp` as applicable, `udp` transport,
`window = "none"`, `[cc] enabled = false`, `[obfs] enabled = false`, `look = "none"`,
flat keys `calibrate = false`, `pmtu = false`, `paths = 1`. Encodings are in
`benchlib.py` (`upstream_server_common`, `upstream_client_common`, `upstream_settings`,
`our_tun_profile_knobs`, `yamabiko_proxy_config`); the upstream server and client flag
sets differ (`-calibrate`, `-pmtu`, `-paths` exist only on the client).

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

Per setting, adapter `files` materialize two rendered files into the case directory:
`our-server-{setting}.json` (schema `tsubasa-sharp.server.config`, `version: 3`,
`mode: gateway`, `transport: udp`, `peers: []`, listen/advertise server IP:wire port,
shared fresh password, FEC/HARQ/reorder fields, `gateway.allowedNetworks ["0.0.0.0/0"]`,
`clientNetworks ["10.111.222.0/24"]`, `localAddresses ["10.111.222.2"]`, DNS upstream
and limits) and `our-tun-{setting}.json` (schema `tsubasa-sharp.client-profile`,
`version: 1` envelope with `serverHost`/`serverPort`, `passwordEnvironmentVariable`,
FEC/HARQ/reorder fields, `obfsPrefix: off`, `carrier: udp`, `upstreamStreams: false`).
`{wire_port}` is rendered as a JSON number, the fresh password (>= 32 UTF-8 bytes) is
substituted in the server config and passed to `tun --password` via argv; recorded
argv is redacted. The server is `serve --config ... --state-file ...`; the client is

```text
python netns_etc_guard.py -- dotnet TsubasaSharp.Cli.dll tun --profile ... \
  --password <password> --interface pbtunc --mtu 1380 --address 10.111.222.1 \
  --ipv6 off --linux-dns-backend resolvconf --journal ... --transport udp --control
```

Settings: `base` = `fecGeneration 16, fecRepairs 0, harq false, reorder false`;
`adaptive` = `fecGeneration 16, fecRepairs 1, harq true, reorder true`. Both generated
JSON files carry these fields. The latest client enables its `AdaptiveFecController`
whenever FEC is enabled (there is no separate fixed-vs-adaptive switch in the profile or
TUN flags), and `fecRepairs` only seeds the opening count; the controller may send fewer
or more repairs. There is no fixed-FEC profile. `--transport udp` and the profile's
`carrier: udp` are explicit. Current `TunCommand` does accept `--transport faketcp|auto`,
but this harness declares and exercises only the `udp` carrier for `our-tun`; fake-TCP
and auto-switch TUN parity are **not measured** on our side by this matrix.
`--ipv6 off` is required because the netem namespaces have no IPv6 default route and
the CLI rejects `--ipv6 auto` without one.

Two harness-only network adaptations make this path measurable and are gated by
adapter flags (never production defaults):

* `needs_server_echo_alias: true` - before workloads start the harness adds
  `10.252.0.1/32 dev lo` in the **server** netns. The L3 gateway is userspace (no
  kernel TUN on the server) and forwards to the echo target 10.252.0.1; that address
  must be local in the server namespace. Not applied for upstream-tun or yamabiko.
* The client runs under `netns_etc_guard.py`: on Linux as root it `unshare(CLONE_NEWNS)`,
  remounts `/` slave, mounts a private tmpfs on `/etc`, bind-mounts the original `/etc`
  entries into it and writes a private copy of `resolv.conf` before `exec`ing the CLI.
  Reason: the production Linux TUN DNS backend (`--linux-dns-backend resolvconf`) updates
  `/etc/resolv.conf` with atomic rename; inside `ip netns exec` that would edit the host
  file (or fail EBUSY if `/etc/netns/<ns>` makes `/etc` a bind mount). The wrapper keeps
  host `/etc` untouched. It refuses non-Linux/non-root and is a no-op otherwise.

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
`the exit takes streams`. These adapters declare only `settings: {adaptive}` and carrier
`udp`, and only the matching `proxy-*-adaptive` application scenario; other adapters record
those scenarios as skipped (`adapter ... provides no workload for application mode`).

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

`netem` (18 scenarios; fresh 3-namespace topology per case; netem on both router
egress links; 1200-byte payload):

| Scenario id | Profile | Transport | Impairment / fault |
|---|---|---|---|
| `throughput-clean-{base,adaptive}` (2) | each | udp | no qdisc, windowed 256 packets, 8 s + 1.5 s warmup + 1.2 s drain |
| `loss-{00,01,05,10,20}-adaptive` (5) | adaptive | udp | `delay 60ms [loss P%] rate 100mbit limit 20000`; 1000 pps, 8 s + 1.5 s + 1.2 s |
| `reorder-25-adaptive` | adaptive | udp | `delay 20ms 5ms reorder 25% 50% rate 100mbit limit 20000`; 1000 pps, 6 s + defaults |
| `rtt-20-adaptive`, `rtt-100-adaptive`, `rtt-200-adaptive` | adaptive | udp | `delay 10ms`/`50ms`/`100ms`, `rate 100mbit limit 20000`; 1000 pps, 6 s |
| `jitter-20-adaptive`, `jitter-40-adaptive` | adaptive | udp | `delay 60ms 20ms` / `delay 80ms 40ms`, `rate 100mbit limit 20000`; 1000 pps, 6 s |
| `recovery-blackout-1s-adaptive`, `recovery-blackout-3s-adaptive` (2) | adaptive | udp | `delay 20ms rate 100mbit limit 20000`; 500 pps; qdisc loss 100% from t=3.5 s for 1.0 s / 3.0 s, then restore; duration 12 s / 14 s + 1.5 s + 2.0 s |
| `carrier-udp-block-auto` | adaptive | auto | `delay 20ms rate 100mbit limit 20000`; 400 pps; at t=6.0 s iptables mangle FORWARD drops forwarded UDP of the wire port (both directions) and stays blocked; auto carrier must deliver through fake-TCP; duration 26 s + 1.5 s + 2.0 s |
| `proxy-tcp-adaptive` | adaptive | udp | yamabiko SOCKS5 TCP CONNECT via exit-side streams; `delay 20ms rate 100mbit limit 20000`; 200 pps, 8 s + 1.5 s + 2.0 s; app `socks5-tcp` |
| `proxy-udp-adaptive` | adaptive | udp | yamabiko SOCKS5 UDP ASSOCIATE datagrams on streams; same impairment/timing; app `socks5-udp` |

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

Capability gating in the default pair: `upstream-tun` (apps udp-echo; carriers
udp/fake-tcp/auto) runs all non-proxy netem scenarios; `our-tun` (apps udp-echo;
carrier udp only) runs all non-proxy scenarios except `carrier-udp-block-auto`, which
is recorded as an explicit carrier skip for it. The two `proxy-*` scenarios are
skipped for both default adapters (they declare only udp-echo). Run the yamabiko
adapters explicitly to exercise those scenarios. There is currently no current-CLI
fake-TCP/faketcp carrier parity exercised by this harness.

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
  `our-tun` this includes the userspace L3 gateway, UDP NAT and return path in `serve`,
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

1. Build the current CLI Release from the target commit; confirm the merged CLI
   still has `serve --config` (v3 `peers: []` configs), `tun --profile` with
   `--transport udp`, and the ready lines used by the regexes.
2. Copy `workflows/parity-bench-manual.yml` to `.github/workflows/` on a temporary
   branch; dispatch with `suite=netem`, `rounds=3`, settings `base,adaptive`,
   adapters input empty (defaults `upstream-tun,our-tun`). Download the artifact.
   Record this run under a **new** directory (e.g.
   `results/<date>-linux-netem-v4-fair-flags/`), never the immutable v3 baseline.
3. In the artifact check `parity-pins.txt` (tsubasa pin 0fcb1e0, yamabiko pin
   f1d997d, Go 1.27.5, binary sha256), and `preflight.json` shows
   `netem_available: true`, `tun_device: true`, tools resolved.
4. Confirm no case failed and read explicit `skipped` reasons: `our-tun` skips
   `carrier-udp-block-auto` (UDP-only); both default adapters skip `proxy-*`
   (udp-echo only). These skips are capability facts, not measured zeros.
5. Read `report.md`/`summary.json`: delivery at each loss/reorder/RTT/jitter point,
   delivered Mbps in matched `base`/`adaptive` profiles, recovery and post-fault
   delivery for blackout, and the range signals. Read both CPU layers: process-tree
   tunnel CPU (with the gateway-vs-kernel scope caveat) and the unscored whole-host
   context table. Record raw artifacts as evidence; do not reduce the gate to a single
   threshold.
6. For yamabiko reference coverage, dispatch with
   `adapters=upstream-yamabiko,upstream-yamabiko-udp`, `settings=adaptive`, `filter=^proxy-`
   and `rounds=2+`; expect `proxy-tcp-adaptive` for the first and `proxy-udp-adaptive` for the
   second, with app-mismatch skips for the other combinations.

## Known limitations / non-goals

* No Linux netem/TUN run of the new `upstream-tun,our-tun` pair or the yamabiko
  adapters has been executed in this change's authoring environment (Windows).
  Everything weak-network-related here is dispatch-ready harness code and must be
  proven by the root-dispatched Linux run; do not present it as measured parity.
* The committed loopback baseline is historical legacy-direct evidence only, not a
  current adapter baseline and not weak-network evidence.
* The current CLI accepts `--transport udp|faketcp|auto`, but `our-tun` in this
  harness declares and runs only `udp`; fake-TCP/auto-switch TUN coverage is not
  claimed for our side, and `carrier-udp-block-auto` is skipped for `our-tun`
  (it still runs for `upstream-tun` as an upstream reference).
* There is no true fixed-FEC profile or knob in either pinned TUN CLI. Our side always
  uses its adaptive controller when FEC is on and `fecRepairs` only sets the opening
  count; upstream `-fec-min` is a floor and `0` leaves its calm/rest policy enabled.
  Only `base` and `adaptive` are exposed; do not interpret `base` vs `adaptive` as a
  fixed-FEC comparison or claim a fixed-FEC regression from the old v3 rows.
* No pure-transport (gateway-disabled) comparison exists: server config requires
  `mode: gateway` and there is no separate raw transport CLI. The harness does not
  simulate one; it measures the production gateway path and reports the CPU scope
  caveat above. Whole-host CPU is not per-netns and is unscored context.
* `netns_etc_guard.py` needs Linux, root, mount-namespace permission and a writable
  tmpfs `/etc`; it was reviewed and unit-tested only on Windows. If it cannot unshare
  `/etc`, the our-tun client case fails loudly (it never silently edits host `/etc`).
* yamabiko is built only from the pinned checkout in the workflow (Go 1.27.5 +
  module download needed); the build was not run on the authoring host. Its proxy
  mode requires `-streams` on the upstream server (encoded), has no current-CLI
  equivalent here, supports only `adaptive` setting and udp carrier, and is reference
  coverage rather than candidate parity.
* Upstream has many features beyond the selected profile (obfs, QUIC look, PQ, CC,
  multipath paths, relay streams). This harness disables or matches the ones our v1
  tunnel does not claim and tests the raw-IP TUN datagram path plus the yamabiko
  proxy reference. Capability parity for those excluded features is not measured.
* `carrier-udp-block-auto` is one block point (t=6 s) with one rate/impairment
  profile, for the auto carrier's UDP->fake-TCP switch (reference upstream-tun only).
  It is not a proof for all NATs/hostile network stacks; the blackouts cover abrupt
  outage/restoration.
* Paced scenarios use one offered rate (e.g. 1000 pps / 200 pps for proxy), not an
  adaptive rate sweep. The loopback and clean netem scenarios are windowed
  saturation tests; at saturation, application/socket drops are part of the reported
  delivery ratio.
* Windows CPU sampling covers the CLI process itself; Linux samples the process
  tree. Under GitHub's 2-4 vCPU runners, CPU% >100 can mean the workload and tunnel
  compete for the same cores; compare within the same run/host and keep the
  per-side rounds.
* Network namespaces and `tc netem`, `sysctl`, `iptables` require root; TUN also
  needs `/dev/net/tun`. Non-Linux hosts can only run `loopback` and unit tests.
