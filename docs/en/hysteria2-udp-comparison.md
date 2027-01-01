# Hysteria2 UDP comparison on local Windows loopback

This page records an offline, reproducible comparison made on 2027-01-01 on a single Windows 10 amd64 host. The recorded runs used base commit `0744870c`; this page is carried forward on the main line that includes the C# FairBench product-runner fixtures (`8a5d86b6`) and the unified StreamCore rate-control API (`195121f4`/`d2fe45be`). It compares the official precompiled Hysteria2 v2.14.1 black box with Lingran's thin-QUIC (`LegacyV0`) product stack and attempts the StreamCoreV1 product stack under one user-space UDP shaper. The evidence is local loopback only: there is no A1, public-network or VLESS/REALITY measurement here, and the user's hard gate (reproducibly strictly faster in the same setting than Hysteria2 UDP and VLESS/REALITY TCP) is **not met** by these results. Equal or slower is not accepted as a win.

## Scope, versions and configurations

- **Hysteria2 v2.14.1 (black box)**: official `hysteria-windows-amd64.exe`, 25,834,496 bytes, SHA-256 `e7548e893a8af8e50126595795641201433ba820907ba63e8fd931899b39b84a`, BuildType release, Toolchain go1.27.5, CommitHash `9e099131c474a699d2c310bab676d0d717c497f0`, Libraries quic-go `v0.65.1-0.20261109005002-2895f039137a`. No Hysteria source was read. The runner used a generated self-signed certificate, password authentication (`{credential}` substituted by FairBench), client `tls.insecure: true`, SOCKS5 listener and `bandwidth.up`/`bandwidth.down` set to `{mbps} mbps` (100Mbps each); update checks were disabled. Client logs reported `udpEnabled=true`, `ech=false` and `tx=12500000 bytes/s`.
- **Lingran thin-QUIC / `LegacyV0` (full product stack)**: self-contained published `Lingran.ServerHost` and `Lingran.Cli` with the pinned MsQuic 2.6.5 native DLL (`msquic.dll`, 4,196,136 bytes, SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`). Publishing alone still placed the 540,456-byte runtime DLL in the output (framework-dependent resolution picked it first and the server failed with `host.quic_stream_runtime_unavailable`), so the pinned DLL was copied over both publish outputs after publishing. Server used a synthetic `localhost` certificate in `manualPem` mode, explicit TCP allow rule, token store and `QUIC-STREAM/1` TLS 1.3; client used `--trust-root`, a bearer credential, SOCKS5 and explicit route policy. The path is CLI SOCKS5 → TLS/QUIC-STREAM/1 → ServerHost TCP exit. The recorded matrix ran at base `0744870c`, where LegacyV0's default congestion control was CUBIC; CUBIC and BBR were explicitly selected in the comparison configurations. Mainline `8d06f180` later changed the LegacyV0 default to BBR, so the tracked runner examples set `congestionControl` explicitly. Default tuning was stream receive window 16MiB, stream receive buffer 64KiB, connection flow-control window 64MiB; the wide variant used 16MiB / 256KiB / 64MiB and the small variant 1MiB / 64KiB / 8MiB. The recorded runs used manual synthetic PKI and environment credential `LINGRAN_BENCH_TOKEN`; latest main's tracked C# examples (`tests/Lingran.FairBench/examples/thin-quic.product.runner.json`) generate per-run PKI and bearer-token fixtures and select a non-loopback `{exitHost}` target, while keeping the same product path and explicit CUBIC setting.
- **Lingran StreamCoreV1 (full product stack attempt, not measurable here)**: profile `streamCoreV1`, TLS 1.3, ALPN `ts1-streamcore/1`, TS1Q bearer and per-flow StreamCore. The server listener started, but every client TCP flow failed with `IOException: SOCKS5 CONNECT failed, code=3` after an attempted TLS handshake. Because StreamCoreV1 opens a fresh UDP socket per TCP flow, a local diagnostic harness addition mapped distinct client UDP source endpoints to separate server-facing sockets; even with that mapping the shaper observed only 9 forward packets / 468 bytes and 16 reverse packets / 844 bytes, with no random losses or queue drops. Platform `SslStream` requires TLS 1.3 here and Windows 10 Schannel does not provide it; the existing TLS 1.3 tests carry a platform skip for this host. The client log `exit: edge-a state=Connected carrier=StreamCoreV1 health=Healthy` is misleading for readiness: `StreamCoreExitSession.StartAsync` only resolves DNS and validates credentials; the first flow opens a new UDP socket and TLS/StreamCore session. No goodput was measured for this full product stack; a TLS-1.3-capable Linux/A1 host is required. The tracked thin-QUIC product runner example covers thin-QUIC only; a StreamCoreV1 product runner needs multi-endpoint support and a TLS 1.3 host.
- **Raw StreamCore engine (diagnostic only)**: FairBench `--arm streamcore` runs raw StreamCore peers over UDP without TLS 1.3, TS1Q, SOCKS5 or a TCP exit. It is useful to test engine rate control only and is not comparable to the full product stacks or eligible for the hard gate. The tracked C# arm exposes `--initial-rate-mbps` and `--floor-mbps`; the recorded fixed-rate diagnostic used a local, uncommitted hook setting the fixed rate, while main now exposes the unified API `RateControlMode` (`Fate` default, `Brutal`, `Bbr`) with `BrutalRateMbps` (Brutal requires `(0, 100000]`; `fixedMode` is only an internal Fate test seam). Tracked raw FairBench `--rate-control`/`--brutal-rate` options remain in the backlog.

## Measurement method and accounting

- The shared C# FairBench harness now lives under `tests/Lingran.FairBench` on main (product-runner fixtures and a thin-QUIC example landed in `8a5d86b6`); the recorded runs used the shared `speed-fair-matrix` snapshot with two local additions: `--target-host` for a non-loopback IPv4 exit target, because Lingran's policy rejects loopback exits, and `--multi-endpoint` for the per-flow socket experiments. Thin-QUIC uses one UDP endpoint, so it does not require multi-endpoint. Latest main's runner spec adds `targetHost: "{exitHost}"`, per-run synthetic PKI and 30-minute bearer-token fixtures, and readiness `readyLogs`; Hysteria2 and thin-QUIC reproduction below uses these tracked C# examples and the same shaper, workload and accounting.
- Workload per run: 32MiB application payload, 8MiB warmup, 64KiB chunks, seed 1, 100Mbps shaper cap, 1024KiB queue. The shaper adds half the configured RTT of propagation delay in each direction, byte-paces the bidirectional cap, applies deterministic random forward loss and bounds the serialization queue at 1024KiB. The harness runs SOCKS5 → proxy → TCP sink, verifies SHA-256 of the received payload, and reports goodput, p50/p95 chunk latency, process CPU seconds per GiB (endpoint, shaper, harness and total), and shaper packet/byte counters.
- Conditions:

| Id | Configured RTT | Forward random loss | Reverse random loss |
| :--- | ---: | ---: | ---: |
| A | 20 ms | 0% | 0% |
| B | 120 ms | 0% | 0% |
| C | 20 ms | 1% | 0% |

- All reported main-matrix runs were valid and matched the SHA-256 digest. Three repetitions were run per arm and condition. CPU values are noisy on a shared single-host setup and are reported as medians alongside goodput and p95; they are not a controlled CPU benchmark. Byte accounting is from the shaper: forward bytes include protocol headers, retransmissions and FEC/parity plus handshake traffic, while reverse bytes include ACKs and control traffic.

## Matched product-stack matrix (three repetitions)

| Condition | Arm | Goodput Mbps median (r1/r2/r3) | p95 ms median | Total CPU s/GiB median | Endpoint CPU s/GiB median |
| :--- | :--- | :--- | ---: | ---: | ---: |
| A | Hysteria2 | 77.15 (77.15/76.28/77.73) | 780.6 | 50.67 | 30.67 |
| A | thin-QUIC CUBIC | 79.00 (80.61/76.82/79.00) | 995.6 | 29.33 | 12.67 |
| A | thin-QUIC BBR | 80.32 (80.36/80.32/80.15) | 812.6 | 29.33 | 16.00 |
| B | Hysteria2 | 75.11 (75.11/75.31/71.44) | 632.7 | 58.00 | 35.33 |
| B | thin-QUIC CUBIC | 77.60 (77.18/79.60/77.60) | 1247.3 | 32.00 | 19.33 |
| B | thin-QUIC BBR | 54.44 (55.14/54.44/45.68) | 1817.2 | 32.00 | 17.33 |
| C | Hysteria2 | 75.26 (73.40/76.22/75.26) | 611.7 | 46.00 | 32.67 |
| C | thin-QUIC CUBIC | 4.72 (2.93/5.08/4.72) | 13683.1 | 55.33 | 31.33 |
| C | thin-QUIC BBR | 48.64 (48.64/54.16/43.65) | 1390.4 | 21.33 | 15.33 |

Median shaper byte accounting (forward / reverse): A Hysteria2 34,281,596 / 154,571; A thin CUBIC 36,295,266 / 42,622; A thin BBR 34,459,456 / 44,547; B Hysteria2 34,297,016 / 153,518; B thin CUBIC 38,138,086 / 47,415; B thin BBR 49,886,292 / 76,884; C Hysteria2 34,610,533 / 181,509; C thin CUBIC 34,922,246 / 290,446; C thin BBR 34,852,262 / 64,499.

- **Gate verdict**: not met. Hysteria2 has lower p95 chunk latency in all three conditions and near-flat goodput under loss. Thin-QUIC goodput is slightly higher at A (CUBIC about +2.4%, BBR about +4.1%) and CUBIC at B (about +3.3%), but those are not strict reproducible wins and do not offset tail latency or C's collapse.
- **Loss weakness**: thin-QUIC CUBIC collapses to 2.93–5.08Mbps with p95 13–26s at 1% forward loss; thin-QUIC BBR holds 43.65–54.16Mbps but is about 28% below Hysteria2 at B and 35% below at C, with p95 around 1.4–1.8s. Hysteria2 stays at 73.4–76.2Mbps and p95 555–853ms in C. Because mainline `8d06f180` now defaults LegacyV0 to BBR, these explicit CUBIC/BBR cells show that neither choice closes the loss/RTT gate gap.
- **CPU observation**: total CPU in this matrix is lower for thin-QUIC (29.33–32.00 s/GiB) than Hysteria2 (46.00–58.00 s/GiB), so the observed thin-QUIC deficit is not explained by total CPU saturation. This is a shared-host observation, not a hardware-efficiency claim.

## Tuning screen (one repetition)

| Variant | A goodput Mbps / p95 ms | B goodput Mbps / p95 ms | C goodput Mbps / p95 ms |
| :--- | ---: | ---: | ---: |
| wide CUBIC | 77.575 / 996.08 | 79.016 / 1239.86 | 4.838 / 12867.02 |
| wide BBR | 81.184 / 812.04 | 49.908 / 1638.47 | 49.956 / 1356.19 |
| small CUBIC | 76.458 / 1015.92 | 78.038 / 1243.92 | 4.922 / 12700.04 |

All tuning-screen runs were valid. Enlarging the stream receive buffer to 256KiB or shrinking windows did not fix loss collapse or the p95 gap. Wide BBR at B was slower than default BBR, so no configuration win is claimed. StreamCoreV1 has no `streamBufferSize` configuration surface; further StreamCore tuning was not tested through the product stack.

## Raw StreamCore fixed-rate diagnostic and unified rate-control API

| Condition | Adaptive raw goodput / p95 ms | Fixed-100 raw goodput / p95 ms | Fixed total CPU s/GiB | Hysteria2 median goodput / p95 ms |
| :--- | ---: | ---: | ---: | ---: |
| A | 4.375 / 44533.35 | 75.725 / 454.35 | 127.33 | 77.15 / 780.6 |
| B | not measured | 75.100 / 500.06 | 126.67 | 75.11 / 632.7 |
| C | not measured | 75.514 / 444.83 | 137.33 | 75.26 / 611.7 |

- All four raw runs were valid and matched SHA-256. Fixed A shaper accounting was 37,102,448 forward bytes / 26,004 packets and 17,412 reverse bytes / 242 packets with zero random loss and zero queue drops; CPU breakdown was client 92.00, server 13.33 and shaper 22.00 s/GiB. Adaptive A reported 66.67 s/GiB total.
- This raw diagnostic supports fixed-rate pacing as the leading explanation for Hysteria2's loss stability: the same raw Lingran engine goes from 4.375Mbps / 44.5s p95 (adaptive) to 75.725Mbps / 454ms p95 at A, and holds 75.1–75.5Mbps at B/C with fixed 100Mbps pacing. However, it is raw engine only (no TLS 1.3/TS1Q/SOCKS5/TCP exit), CPU is 127.33–137.33 s/GiB versus 29–32 s/GiB for thin-QUIC and 46–58 s/GiB for Hysteria2, and forward shaper bytes at A are 37.1MB for about 33.55MB of app payload plus warmup accounting. It cannot be counted as a product-stack or gate win.
- Implementation on main (`195121f4`/`d2fe45be`): the public rate-control API is `RateControlMode { Fate (default), Brutal, Bbr }` with `ProtocolConfig.BrutalRateMbps` as the only fixed-rate property (required in `(0, 100000]` for Brutal, ignored by other modes); `FateRateController`'s `fixedMode` remains only an internal test seam. Lingran CLI (`run`/`check-config`) and ServerHost (`serve`/`check-config`) expose `--streamcore-rate-control fate|brutal|bbr` and `--streamcore-rate-mbps <n>`; Brutal requires the rate flag and non-Brutal modes reject it; they configure `streamCoreV1` sessions (the client CLI rejects them unless the configured profile is `streamCoreV1`). Tests `RateControlTests` and `BrutalSessionRateTests` cover Fate/Brutal/BBR validation, feedback behavior and a Brutal DuplexSession at the configured rate; `Lingran.StreamCore.Tests` contains 82 tests on main. The recorded fixed-rate raw run used a local temporary hook that is not in the repository; tracked raw FairBench `--rate-control`/`--brutal-rate` options remain backlog, so those historical raw numbers are diagnostic only and are not a product-stack result.

## Hysteria2 advantage decomposition and public-mechanism comparison

- **Rate control is the dominant observed factor**: Hysteria2's public documentation describes its Brutal congestion control as targeting the configured bandwidth and compensating loss to keep the configured rate; our black-box run set `bandwidth.up/down` to 100Mbps, client logged `tx=12500000 bytes/s`, and goodput stayed 75.1–77.2Mbps across 0–1% loss and 20–120ms RTT. The raw Lingran fixed-rate test reproduces this goodput stability while adaptive StreamCore and thin-QUIC CUBIC/BBR do not. Only public docs and observable logs/config were used; no Hysteria source was inspected.
- **UDP and QUIC stack maturity**: Hysteria2 v2.14.1 reports quic-go v0.65.1 and uses QUIC over UDP; thin-QUIC uses MsQuic 2.6.5 with CUBIC/BBR over UDP. The observed Hysteria latency and loss-recovery behavior is consistent with a mature connection stack combined with target-rate control, but this experiment did not isolate ACK/timer/retransmit internals and makes no source-level claim.
- **Auth, crypto and overhead are not the limiting factor at 100Mbps here**: both paths use TLS 1.3; Hysteria2's forward wire bytes were lower (about 34.3–34.6MB in median accounting) than thin-QUIC (34.5–49.9MB), while its reverse ACK/control bytes were much higher (about 153–182KB versus 42–77KB). The large latency differences and the raw fixed-rate test make crypto overhead an unlikely primary explanation; no ECH was active (`ech=false`).
- **Batching, FEC and optional features were not isolated**: the Hysteria2 runner enabled only basic TLS, password auth, SOCKS5 and bandwidth caps; no obfuscation/FEC tuning was enabled or verified, and Hysteria2 v2.14.1 was treated strictly as an external black box. Public Hysteria2 material describes UDP transport and configurable rate control; optional FEC is a separate public mechanism to evaluate later, not something claimed as measured here. Windows loopback cannot attribute CPU differences to GSO/GRO or a Go runtime helper, and no such helper was added.
- **Our stack's evidence gap**: thin-QUIC's CUBIC is fragile to 1% forward loss and BBR is fragile at 120ms RTT under this shaper; the unified API now exposes `Fate`/`Brutal`/`Bbr` to the product CLI and ServerHost via `--streamcore-rate-control`/`--streamcore-rate-mbps`, but full product-stack Brutal/BBR validation on a TLS-1.3 host is still missing and the recorded raw fixed-rate diagnostic had high CPU. No claim of Tsubasa parity is made; the user's requested best effort against Tsubasa's UDP and fakeTCP transports remains future work under the real-standard-stack constraint.

## Gap backlog

1. **P0 — Full-stack StreamCoreV1 is unmeasured on this host**: Windows 10 Schannel lacks TLS 1.3, so the product stack fails before any data transfer. Run the same harness on a TLS-1.3-capable Linux/A1 host with TLS/AEAD parity, add multi-endpoint support for StreamCore's per-flow UDP sockets, and validate product-level rate control (`--streamcore-rate-control fate|brutal|bbr`, with `--streamcore-rate-mbps <n>` for Brutal in `(0, 100000]`; flags configure `streamCoreV1` sessions and Brutal requires the rate flag) on both Lingran CLI and ServerHost before claiming a win. A teammate's separate A1 raw-peer observation (handshake completes but server reads 0 bytes) was not reproduced or verified in this task; a possible association with startup/rate-control behavior should be checked on A1, not treated as established here.
2. **P0 — Thin-QUIC loss and RTT robustness**: replace or supplement CUBIC's loss response and investigate why BBR loses throughput at 120ms RTT; evidence is C CUBIC 4.72Mbps versus BBR 48.64 versus Hysteria2 75.26, and B BBR 54.44 versus Hysteria2 75.11. Add regression scenarios for 1% forward loss and 120ms RTT with tail-latency budgets.
3. **P0 — Product Brutal/BBR validation and StreamCore CPU/overhead**: the unified API and CLI/ServerHost flags exist, but there are no full product-stack A/B/C cells for Brutal/BBR on a TLS-1.3 host; raw fixed-rate is 127–137 s/GiB, dominated by about 92 s/GiB in the client process, and sends 37.1MB forward for the A workload. Validate product Brutal/BBR rate control (`--streamcore-rate-control brutal --streamcore-rate-mbps 100`, `--streamcore-rate-control bbr`) and profile sender pacing/timer spin, batching and parity overhead before enabling a default; target thin-QUIC-like CPU or better without losing loss stability.
4. **P1 — Tail latency and buffering**: thin-QUIC p95 is 995.6–1247.3ms at A/B (Hysteria2 632.7–780.6ms) and 13.7–26.4s at C CUBIC; queueing/send pacing and standing queue must be reduced rather than hidden by larger buffers.
5. **P1 — Fairness and multi-flow evidence**: this matrix uses a single bulk TCP flow per run. Add competing-flow fairness tests, different seeds, multiple TCP flows and both directions simultaneously; compare with Hysteria2 bandwidth caps set to the same target, and on real Linux network namespaces with CPU pinning.
6. **P1 — Optional FEC and feature parity**: Hysteria2 mechanisms mentioned publicly (optional FEC, obfuscation) and Lingran's QUIC-FEC are not compared here. Define matched configurations and measure whether FEC helps at 1% loss without inflating bytes or tail latency.
7. **P2 — Harness coverage and readiness honesty**: the C# FairBench project and thin-QUIC runner fixtures are now tracked on main; remaining work is to add per-flow/multi-endpoint StreamCoreV1 product coverage and tracked raw FairBench `--rate-control`/`--brutal-rate` options, and to add a transport readiness probe so StreamCoreV1 logs cannot report `Connected`/`Healthy` before a real session is usable.
8. **P2 — Windows host and reproducibility limits**: Windows loopback with one host shares CPU and timer behavior across shaper, endpoints and harness; observed CPU medians varied. Linux A1 runs with same-process CPU accounting and captured raw JSON are required before public or gate claims.

## Reproducible run instructions

The commands below use PowerShell 7 on the Windows test host and the tracked C# FairBench project; no generated scripts are needed. All binaries, PKI fixtures, tokens and result JSON stay under ignored `tmp/`; never commit them or a real token. Documentation-range addresses and `{exitHost}` placeholders are not real committed host data.

```powershell
$wt = 'C:/work/Lingran-wt/speed-udp-luc'
$dotnet = 'C:/path/to/dotnet.exe'
Set-Location $wt
New-Item -ItemType Directory -Force 'tmp/fair/upstream', 'tmp/fair/product', 'tmp/fair/hysteria-compare' | Out-Null
& $dotnet build tests/Lingran.FairBench/Lingran.FairBench.csproj -c Release
```

```powershell
# Official Hysteria2 v2.14.1 release asset, ignored tmp only; never commit or package it.
curl.exe -L -o 'tmp/fair/upstream/hysteria-windows-amd64.exe' 'https://github.com/HyNetworks/hysteria/releases/download/app/v2.14.1/hysteria-windows-amd64.exe'
(Get-FileHash 'tmp/fair/upstream/hysteria-windows-amd64.exe' -Algorithm SHA256).Hash
# Expected SHA-256: E7548E893A8AF8E50126595795641201433BA820907BA63E8FD931899B39B84A
```

```powershell
& $dotnet publish src/Lingran.Cli/Lingran.Cli.csproj -c Release -r win-x64 --self-contained true -p:PublishReadyToRun=false -o tmp/fair/product/cli
& $dotnet publish src/Lingran.ServerHost/Lingran.ServerHost.csproj -c Release -r win-x64 --self-contained true -p:PublishReadyToRun=false -o tmp/fair/product/server
# Stage the official MsQuic 2.6.5 OpenSSL DLL into tmp/msquic-native/msquic.dll first (SHA-256 7AAC9F083547518625A0838A0F6D5D8A5719696D8D0B000B127490EEAECE2CC9), then overwrite the published copy.
Copy-Item -Force tmp/msquic-native/msquic.dll tmp/fair/product/cli/msquic.dll
Copy-Item -Force tmp/msquic-native/msquic.dll tmp/fair/product/server/msquic.dll
```

```powershell
$fair = 'tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll'
$conditions = [ordered]@{ A = @(20, 0); B = @(120, 0); C = @(20, 1) }
$arms = @(
  @{ Name = 'hysteria2'; Runner = 'tests/Lingran.FairBench/examples/hysteria2.runner.json'; Upstream = 'tmp/fair/upstream' },
  @{ Name = 'thin-quic-cubic'; Runner = 'tests/Lingran.FairBench/examples/thin-quic.product.runner.json'; Upstream = 'tmp/fair/product' },
  @{ Name = 'thin-quic-bbr'; Runner = 'tests/Lingran.FairBench/examples/thin-quic.product.bbr.runner.json'; Upstream = 'tmp/fair/product' }
)
foreach ($arm in $arms) {
  foreach ($name in $conditions.Keys) {
    foreach ($rep in 1..3) {
      $rtt, $loss = $conditions[$name]
      $label = "m1-$($arm.Name)-$name-r$rep"
      & $dotnet $fair run --arm proxy --runner $arm.Runner --upstream-dir $arm.Upstream --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 --rtt-ms $rtt --loss-pct $loss --mbps 100 --queue-kib 1024 --label $label --out "tmp/fair/hysteria-compare/$label.json" --run-dir "tmp/fair/hysteria-compare/runs/$label"
    }
  }
}
```

```powershell
$tuningRunners = 'thin-quic.product.wide-cubic.runner.json', 'thin-quic.product.wide-bbr.runner.json', 'thin-quic.product.small-cubic.runner.json'
foreach ($runnerName in $tuningRunners) {
  foreach ($name in $conditions.Keys) {
    $rtt, $loss = $conditions[$name]
    $label = "t1-$runnerName-$name-r1"
    & $dotnet $fair run --arm proxy --runner "tests/Lingran.FairBench/examples/$runnerName" --upstream-dir 'tmp/fair/product' --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 --rtt-ms $rtt --loss-pct $loss --mbps 100 --queue-kib 1024 --label $label --out "tmp/fair/hysteria-compare/$label.json" --run-dir "tmp/fair/hysteria-compare/runs/$label"
  }
}
```

```powershell
# Adaptive raw StreamCore engine (diagnostic only; no TLS/TS1Q/SOCKS5/TCP exit):
& $dotnet $fair run --arm streamcore --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 --rtt-ms 20 --loss-pct 0 --mbps 100 --queue-kib 1024 --initial-rate-mbps 50 --floor-mbps 1 --label t-sc-adapt-A-r1 --out 'tmp/fair/hysteria-compare/t-sc-adapt-A-r1.json' --run-dir 'tmp/fair/hysteria-compare/runs/t-sc-adapt-A-r1'
# For B/C replace --rtt-ms/--loss-pct with 120/0 and 20/1. The recorded fixed-100 records used a local temporary hook absent from tracked raw FairBench; tracked raw --rate-control/--brutal-rate options remain backlog. The unified public API is RateControlMode=Brutal with BrutalRateMbps in (0, 100000].
```

```powershell
& $dotnet test tests/Lingran.StreamCore.Tests/Lingran.StreamCore.Tests.csproj -c Release --nologo -v:minimal
& $dotnet test tests/Lingran.FairBench.Tests/Lingran.FairBench.Tests.csproj -c Release --nologo -v:minimal
python scripts/ci/check-docs.py
python scripts/ci/test_check_docs.py
```

Reproducibility limits: the runner examples are C# FairBench specs on latest main (thin-QUIC CUBIC is the existing tracked example; BBR and tuning variants are checked-in example JSON files under `tests/Lingran.FairBench/examples/`). Our recorded runs used base `0744870c`, manual synthetic PKI/token fixtures and the local harness additions described above, so reruns with the tracked examples are expected to be comparable but not byte-identical. Raw result JSON is intentionally not committed, and no helper script or patch is shipped for this comparison. Tracked raw FairBench `--rate-control`/`--brutal-rate` options remain backlog; current verification is the unified API and its tests `RateControlTests` and `BrutalSessionRateTests` (`Lingran.StreamCore.Tests` contains 82 tests on main), while product-stack Brutal/BBR validation still requires a TLS-1.3 host and the CLI flags above. This page is local diagnostic evidence only; the full gate requires StreamCoreV1 on a TLS-1.3-capable host plus equally reproducible wins against Hysteria2 UDP and VLESS/REALITY TCP.
