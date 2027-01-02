# Lingran.FairBench (experimental C# fairness measurement harness)

Status: **measurement prototype for the v1.0.0 performance investigation, not a product component and not a gate result.**

> **Historical note (2027-01-02):** sections that describe the thin-QUIC/`QUIC-STREAM/1` product stack record the pre-convergence tree. That profile and its settings were removed in `bc0d059e`; current main defaults to StreamCoreV1 with T1/TLS-TCP fallback. Those runner descriptions and measurements are not current v1.0.0 release-gate evidence and must not be cited as product defaults or release results.

It is C#-only, lives under `tests/Lingran.FairBench`, and is registered in `Lingran.slnx` / `Lingran.Core.slnf`.
No upstream protocol source was read, copied, translated or modified; official Hysteria2 binaries are used only as unmodified
black-box peers from ignored `tmp/` and are never referenced by any product or build project.

> **Phase 2 update (section 9):** the harness can now drive a complete Lingran thin-QUIC product stack
> (`lingran run` -> SOCKS5 -> TLS 1.3/TS1Q -> QUIC-STREAM/1 -> `Lingran.ServerHost` -> TcpExit -> echo) as a `--arm proxy`
> runner, with benchmark-only PKI and bearer-token fixtures generated per run. Sections 1-8 are the round-1 record and
> keep their original numbers; statements there about missing product-stack glue describe round 1 only.

## 1. Scope and non-claims (read before using any number)

This round validates the harness and produces reproducible shaped-network measurements on Windows 10 and on an
operator-provided Ubuntu 26.04 arm64 host. **It does not establish that Lingran is faster than Hysteria2, VLESS, Tsubasa
or any other protocol.** In particular:

- `--arm proxy` drives a **complete upstream SOCKS5 proxy stack** (official Hysteria2 v2.14.1 client + server binaries:
  TLS 1.3, authentication, QUIC/UDP, SOCKS5 ingress and TCP exit are all inside the upstream binaries).
  This is the only arm in this README whose scope matches a complete proxy implementation.
- `--arm streamcore` drives the **raw StreamCore engine** (`StreamCoreDuplexSession`) in two peer processes. It has
  **no TLS 1.3/TS1Q security layer, no SOCKS5 ingress and no TcpExit host path** and is therefore **not same-scope**
  with the Hysteria2 arm. Its numbers are internal diagnostics of rate control/pacing/FEC under the shaper and must
  never be placed in a comparison table or used to claim superiority.
- `--arm direct` is an unshaped loopback sanity floor for the harness itself.
- **Not implemented in round 1 (sections 1-8):** a complete Lingran product-stack arm (`ClientHost` SOCKS5 -> TLS 1.3/TS1Q
  admission -> StreamCore carrier -> `ServerHost` shared UDP listener -> `Exit` TcpExit -> local TCP echo), thin-QUIC
  (MsQuic), LUC/1, Xray-core VLESS/REALITY, T1, Tsubasa (official public v314.72 unmodified black-box assets under PolyForm Noncommercial 1.0.0; only outside the repo under ignored tmp/ after verifying official SHA-256; Windows/Linux arm64 runners are being added and no result is recorded yet),
  and any TCP impairment shaping. The shaper is UDP-only. The workload is a single-direction upload; reverse
  traffic is transport/ACK/control only, so bidirectional workloads are also pending. Phase 2 adds the thin-QUIC
  product-stack runner (section 9); the other items remain pending.

### Why the complete Lingran UDP stack was not measured this round

- FairBench has **no glue** for the product stack: there is no mode that composes `Lingran.ClientHost`, TLS 1.3/TS1Q
  admission (`Lingran.StreamCore.Security`), `Lingran.StreamCore.Carrier` and `Lingran.ServerHost`/`Exit`; no product
  client/server configuration, trust root, bearer-token/TS1Q fixture or TcpExit echo target was created for a
  FairBench run. Consequently **no full-stack product command was executed, so there is no product error text to
  quote**; the blocker is this missing integration plus the platform constraint below.
- Windows 10 Enterprise 19045 Schannel has no TLS 1.3. Existing repository documentation and tests record that the
  positive StreamCoreV1 TLS 1.3 host-path tests are skipped on Windows 10; only Linux (OpenSSL TLS 1.3) is known to
  pass them. A full product UDP comparison therefore needs the operator-provided A1 Linux host.
- On A1 Linux the raw StreamCore peer arm (above) currently stalls after a successful handshake: the client logs
  `SC_CLIENT_HANDSHAKEN` and `SC_CLIENT_UPLOAD_DONE` (0.720 s for 16 MiB), while the server logs `SC_SERVER_HANDSHAKEN`
  but never `SC_SERVER_RECEIVED`; shared state stays at zero received bytes. The same arm works on Windows, and UDP
  echo/probe plus Hysteria2 work through the same shaper on A1. Raw JSON and peer logs from the A1 failure were handed
  to the StreamCore owner for follow-up. This must be resolved (or bypassed by a product-stack driver) before a
  Linux complete-stack run is attempted.
- thin-QUIC/MsQuic and SOCKS5/TcpExit product configs were not attempted at all this round.

## 2. Metrics and accounting

- **Payload:** deterministic SplitMix64 byte stream from `--seed`; chunk size `--chunk-kib` (default 64 KiB);
  `--bytes-mib` total bytes, of which the first `--warmup-mib` are warm-up and excluded from throughput/latency.
- **Correctness:** receiver hashes all bytes with SHA-256; the generator's expected hash and a canonical regeneration
  by the orchestrator are both compared; received byte count must equal the configured total. `valid=true` requires
  exact bytes, matching SHA-256s, no state error and completed warm-up/measurement.
- **Goodput (Mbps):** measured bytes * 8 / wall seconds, where the window starts at the QPC timestamp when the
  application issues the write for the first measured chunk and ends when the receiver completes the final chunk.
  Warm-up backlog ahead of the first measured chunk stays inside the window, so steady-state queue occupancy is not
  double-counted as throughput. Handshake, warm-up bytes and teardown are outside goodput.
- **Chunk latency / p95:** per measured chunk, completion timestamp (receiver read loop first reaches the chunk
  boundary) minus submission timestamp (application write start). It includes protocol queueing, shaper delay and
  queueing, socket and proxy buffering. p50/p95/p99 use nearest-rank over measured chunks. It is not a pure network
  RTT and includes TCP/QUIC send buffering of the workload.
- **CPU-s/GB (GiB = 2^30 B):** OS per-process user+kernel CPU delta (`Process.TotalProcessorTime`; Windows
  GetProcessTimes, Linux procfs ticks) between the warm-up-boundary snapshot and the final-chunk snapshot, divided by
  measured GiB. Reported per process, with endpoint, shaper and harness subtotals and a **total that always includes
  the shaper and the harness**; nothing is hidden. The benchmark harness/generator/target and the software network
  emulator are conservative overhead; loopback kernel work is included in process CPU. Windows per-process CPU
  counters have coarse (~15.6 ms) granularity, so short windows are quantised.
- **Shaper counters:** UDP payload bytes/datagrams offered and delivered, random-loss drops and queue-overflow drops.
  They exclude IP/UDP headers and are not interface L3 byte counters.
- **Delivery rate:** `bytesExact && sha256Match` per run (all final matrix runs below delivered 100%).

## 3. Software WAN shaper

`shaper` is a single-process C# UDP relay placed between client and server. Client connects to `--listen`, server
listens on `--server`, and the shaper forwards from a socket bound to `--bind` so that a server using a connected
UDP socket works through the relay. It pins the **first** client UDP endpoint seen (a new client process = a new
source port and must restart the shaper; probe `ping` and `flood` therefore run in the same probe process).

- RTT is split equally (`RTT/2`) as propagation delay on each direction.
- Random loss applies to client->server (forward) only unless `--reverse-loss-pct` is set; independent SplitMix64
  streams are seeded from `--seed`.
- Bandwidth is a byte-serialisation FIFO at `--mbps` in each direction; delivery time is serialisation finish plus
  propagation delay. `--queue-kib` bounds only bytes awaiting serialisation (propagation-delayed packets are not
  counted); overflow drops are reported separately from random loss.
- The shaper runs as its own process. Its CPU is snapshotted during the same window and is included in
  `totalCpuSecondsPerGiB` (`shaperCpuSecondsPerGiB` separately).
- Linux uses the same C# shaper (no `tc` qdisc or netns is created by this harness); on A1 `tc qdisc show dev lo`
  stayed `noqueue` before and after.

Path validation uses `udp-echo` + `probe` and is **probe-only**, not application goodput: sequential ping reports
received count, loss fraction and RTT; optional flood reports offered payload rate, echoed packets/bytes, and
`echoGoodputMbps` between the first and last echoed datagram within the flood window. Flood packets are fixed-size
echo payloads and the echo server reflects every non-lost datagram; these figures validate the shaper only.

## 4. Upstream Hysteria2 black box (provenance and configuration)

- Release: `app/v2.14.1`, commit `9e099131c474a699d2c310bab676d0d717c497f0`, build date 2026-12-16, quic-go
  `v0.65.1-0.0.20261109005002-2895f039137a`, license MIT (GitHub license API).
- Windows x64: https://github.com/HyNetworks/hysteria/releases/download/app/v2.14.1/hysteria-windows-amd64.exe
  (25,834,496 bytes, SHA-256 `E7548E893A8AF8E50126595795641201433BA820907BA63E8FD931899B39B84A`).
- Linux arm64: https://github.com/HyNetworks/hysteria/releases/download/app/v2.14.1/hysteria-linux-arm64
  (23,396,512 bytes, SHA-256 `01DC94B66FBE0B59E8CCFCC9884BF86436F705AA85D5AD91B41E4392EDC2AC18`).
- Binaries live only under ignored `tmp/`; they are never added to git, build or product outputs.
- Runner config (`examples/hysteria2.runner.json`, `examples/hysteria2.linux-arm64.runner.json`): server and client
  run as unmodified upstream binaries; a self-signed certificate is generated per run with `hysteria cert`; client
  uses `tls.insecure: true` on loopback; the auth credential is random per run; client sets
  `bandwidth.up` and `bandwidth.down` to the shaper link rate (Hysteria2's standard configurable-bandwidth Brutal
  controller, i.e. an explicit bandwidth declaration equal to the bottleneck, not an unconfigured default).
  The server keeps its defaults. The comparison against Hysteria2 with other controllers/declared rates and against
  `streamCoreV1`/thin-QUIC defaults remains future work; no tuned-vs-default asymmetry is claimed as a win here.
- Workload through Hysteria2: FairBench opens a no-auth SOCKS5 connection to the upstream client, asks it to reach
  a local TCP sink on loopback, writes the deterministic byte stream and verifies SHA-256 in-process at the sink.
  So the measured Hysteria2 arm includes its complete client/server stack and TLS/auth/QUIC/SOCKS5/TCP-exit.

## 5. Building and running

Use the repository's normal .NET SDK 11 (`dotnet` on PATH, or the absolute dotnet path in this environment).

```powershell
dotnet build tests/Lingran.FairBench/Lingran.FairBench.csproj -c Release
dotnet test tests/Lingran.FairBench.Tests/Lingran.FairBench.Tests.csproj -c Release
```

Place the pinned Hysteria2 Windows binary at `tmp/fair/upstream/hysteria-windows-amd64.exe`, then run one shaped
complete-stack Hysteria2 cell (values shown are the ones used for the tables below):

```powershell
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy `
  --runner tests/Lingran.FairBench/examples/hysteria2.runner.json `
  --upstream-dir tmp/fair/upstream `
  --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 `
  --rtt-ms 120 --loss-pct 5 --mbps 100 --queue-kib 1024 `
  --timeout-seconds 360 --label C-100-120-5-proxy-r1 `
  --out tmp/fair/matrix/C-100-120-5-proxy-r1.json
```

Linux arm64 uses the same command with `examples/hysteria2.linux-arm64.runner.json` and a directory containing the
Linux arm64 binary; the A1 build used `-p:NuGetAudit=false` for targeted restore/build to avoid unrelated NuGet
restores. Raw diagnostic StreamCore engine run (NOT comparable to Hysteria2):

```powershell
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm streamcore `
  --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 `
  --rtt-ms 120 --loss-pct 0 --mbps 100 --queue-kib 1024 `
  --timeout-seconds 300 --label B-streamcore-diagnostic --out tmp/fair/streamcore-diagnostic.json
```

Shaper path validation (probe only): start `udp-echo --listen 127.0.0.1:P3` and `shaper --listen 127.0.0.1:P1 --bind 127.0.0.1:P2 --server 127.0.0.1:P3 --rtt-ms 40 --loss-pct 5 --mbps 100 --seed 11 --queue-kib 1024 --stats tmp/fair/probe-shaper.json`, then `probe --target 127.0.0.1:P1 --count 20 --interval-ms 10 --size 64 --timeout-ms 500 --flood-seconds 2 --flood-size 1200 --flood-offer-mbps 100 --out tmp/fair/probe.json` (both ping and flood in the same probe invocation). Send `stop` to the shaper's stdin to flush its JSON stats.

## 6. Measured data — 2027-01-01 (all times Europe/Paris)

Raw JSON is kept in ignored `tmp/fair/` (not committed): `tmp/fair/matrix/` (Windows), `tmp/fair/a1/` (Linux arm64),
`tmp/fair/probes/`, `tmp/fair/smoke/`. Every run used a fixed seed (seed = repetition number for multi-rep cells),
alternating arm order on successive repetitions, 3 repetitions per cell (2 for the optional E sensitivity cell).
All final runs reported `valid=true`, exact bytes and matching SHA-256.

### 6.1 Windows 10 x64 — complete-stack Hysteria2 proxy arm

Host shared with other work, not CPU-pinned; 32 logical CPUs, .NET 11.0.101. Each row is median [min..max] over
3 repetitions; payload 32 MiB total / 8 MiB warm-up (128 / 32 MiB for the 500 Mbps cell); 64 KiB chunks.

| Cell | RTT ms / fwd loss % / link Mbps / queue KiB / total+warmup MiB | Reps valid | Goodput Mbps median [min..max] | p95 chunk ms median [min..max] | Total CPU-s/GiB median [min..max] | endpoint / shaper / harness median CPU-s/GiB | Forward random-loss pkts / queue-drop pkts per rep | Exact bytes + SHA-256 |
|---|---|---:|---:|---:|---:|---:|---|---|
| A-100-20-0 | 20 / 0 / 100 / 1024 / 32+8 | 3 | 77.87 [75.70..78.54] | 572.0 [567.7..770.1] | 43.33 [40.00..56.67] | 26.7/5.3/13.3 | 0/0/0 / 0/0/0 | 3/3 |
| B-100-120-0 | 120 / 0 / 100 / 1024 / 32+8 | 3 | 76.10 [74.82..76.96] | 626.7 [596.9..634.1] | 49.33 [40.00..67.33] | 29.3/8.0/12.0 | 0/0/0 / 0/0/0 | 3/3 |
| C-100-120-5 | 120 / 5 / 100 / 1024 / 32+8 | 3 | 70.33 [69.84..70.97] | 907.3 [896.8..927.5] | 36.00 [27.33..43.33] | 26.0/7.3/3.3 | 1321/1346/1397 / 0/0/0 | 3/3 |
| D-500-20-0 | 20 / 0 / 500 / 1024 / 128+32 | 3 | 440.26 [425.93..447.54] | 165.1 [154.7..179.8] | 63.33 [52.17..67.50] | 37.2/12.5/13.7 | 0/0/0 / 602/2183/0 | 3/3 |
| E-100-120-0-q64M | 120 / 0 / 100 / 65536 / 32+8 | 2 | 76.71 [76.16..77.25] | 705.4 [585.5..825.3] | 56.33 [33.33..79.33] | 34.0/7.3/15.0 | 0/0 / 0/0 | 2/2 |

### 6.2 A1 Ubuntu 26.04 arm64 (4 vCPU) — complete-stack Hysteria2 proxy arm

Same harness, runner and shaper; 3 repetitions per cell (2 for E). A1 raw files are in `tmp/fair/a1/runs-a1/`.

| Cell | RTT ms / fwd loss % / link Mbps / queue KiB / total+warmup MiB | Reps valid | Goodput Mbps median [min..max] | p95 chunk ms median [min..max] | Total CPU-s/GiB median [min..max] | endpoint / shaper / harness median CPU-s/GiB | Forward random-loss pkts / queue-drop pkts per rep | Exact bytes + SHA-256 |
|---|---|---:|---:|---:|---:|---:|---|---|
| A1-A-100-20-0 | 20 / 0 / 100 / 1024 / 32+8 | 3 | 86.81 [86.77..86.89] | 372.0 [369.9..372.4] | 228.86 [225.44..231.61] | 98.1/77.2/53.9 | 0/0/0 / 0/0/0 | 3/3 |
| A1-B-100-120-0 | 120 / 0 / 100 / 1024 / 32+8 | 3 | 81.63 [80.66..81.68] | 428.4 [423.8..452.5] | 228.51 [228.28..230.98] | 96.0/77.7/54.9 | 0/0/0 / 0/0/0 | 3/3 |
| A1-C-100-120-5 | 120 / 5 / 100 / 1024 / 32+8 | 3 | 74.73 [74.72..75.49] | 731.1 [722.6..756.9] | 190.47 [177.47..190.67] | 100.3/81.5/7.9 | 1326/1349/1338 / 0/0/0 | 3/3 |
| A1-D-500-20-0 | 20 / 0 / 500 / 1024 / 128+32 | 3 | 456.65 [446.81..461.13] | 171.0 [160.3..184.4] | 50.91 [50.91..51.62] | 27.5/15.3/8.3 | 0/0/0 / 2778/4107/4660 | 3/3 |
| A1-E-100-120-0-q64M | 120 / 0 / 100 / 65536 / 32+8 | 2 | 81.30 [81.28..81.33] | 470.1 [468.0..472.2] | 226.12 [222.56..229.68] | 93.9/77.4/54.8 | 0/0 / 0/0 | 2/2 |

### 6.3 Windows 10 x64 — raw StreamCore engine arm (DIAGNOSTIC ONLY, NOT COMPARABLE)

This arm omits TLS 1.3/TS1Q, SOCKS5 and TcpExit. It is shown only to document harness behaviour and the observed
rate-control/pacing collapse under a shallow bottleneck queue; do not compare it with section 6.1 or 6.2 or cite
it as a protocol speed result. Payload settings are the same as section 6.1, `--initial-rate-mbps 50 --floor-mbps 1`
(raw `ProtocolConfig` defaults minus Linux batch enablement on Windows). Shaper forward counters are listed only for repetitions where the shaper flushed its stats: they are missing for B r1, C r3 and E r1/r2 (see reproduction notes); application metrics and CPU are complete for all repetitions.

| Cell | RTT ms / fwd loss % / link Mbps / queue KiB / total+warmup MiB | Reps valid | Goodput Mbps median [min..max] | p95 chunk ms median [min..max] | Total CPU-s/GiB median [min..max] | endpoint / shaper / harness median CPU-s/GiB | Forward random-loss pkts / queue-drop pkts per rep | Exact bytes + SHA-256 |
|---|---|---:|---:|---:|---:|---:|---|---|
| A-100-20-0 | 20 / 0 / 100 / 1024 / 32+8 | 3 | 5.09 [4.68..5.26] | 37684.5 [36900.1..41772.4] | 54.00 [37.33..62.00] | 50.0/4.0/0.0 | 0/0/0 / 15750/15568/15889 | 3/3 |
| B-100-120-0 | 120 / 0 / 100 / 1024 / 32+8 | 3 | 2.30 [1.90..3.38] | 83735.0 [55301.1..104657.2] | 120.00 [84.00..170.67] | 109.3/10.0/0.7 | 0/0 / 20553/20571 | 3/3 |
| C-100-120-5 | 120 / 5 / 100 / 1024 / 32+8 | 3 | 2.33 [2.14..2.53] | 83425.5 [74463.0..89849.3] | 110.67 [105.33..117.33] | 97.3/11.3/0.7 | 2959/3083 / 18327/20254 | 3/3 |
| D-500-20-0 | 20 / 0 / 500 / 1024 / 128+32 | 3 | 6.03 [5.06..8.42] | 65847.9 [65161.2..89024.3] | 71.17 [71.00..87.83] | 62.5/8.7/0.3 | 0/0/0 / 31759/35983/28372 | 3/3 |
| E-100-120-0-q64M | 120 / 0 / 100 / 65536 / 32+8 | 2 | 73.03 [72.57..73.49] | 1951.2 [1833.6..2068.9] | 39.00 [24.67..53.33] | 35.3/3.3/0.3 | n/a / n/a | 2/2 |

### 6.4 Shaper/path validation probes (probe-only, not application goodput)

| Host | Shaper config | Ping received/sent (loss) | RTT mean / p95 ms | Flood (echo packets, echoGoodputMbps, loss) |
|---|---|---|---|---|
| Windows 10 x64 | 100 Mbps / 120 ms / 5% fwd / 1024 KiB queue / seed 1 | 40/40 (loss 0.0000) | 122.09 / 125.13 | not run |
| Windows 10 x64 | 100 Mbps / 40 ms / 5% fwd / 1024 KiB queue / seed 11 | 58/60 (loss 0.0333) | 41.74 / 47.81 | not run |
| A1 Linux arm64 | 100 Mbps / 40 ms / 5% fwd / 1024 KiB queue / seed 11 (same probe process) | 19/20 (loss 0.0500) | 41.68 / 59.11 | 19377/20410 echoes, echoGoodput 93.047 Mbps, loss 0.0506 |

### 6.5 Observations and limitations

- The raw StreamCore engine (diagnostic arm) collapsed on 100 Mbps shaped paths with a 1 MiB bottleneck queue
  (about 1.8-8.4 Mbps across cells, with ten-thousands of queue-overflow drops and ~37-171 CPU-s/GiB inclusive).
  Raising the queue to 64 MiB let both deep-buffer repetitions (E) reach ~72.6-73.5 Mbps, but with ~1.83-2.07 s p95
  chunk latency (versus ~0.57-0.63 s for the Hysteria2 arm under the same 64 MiB queue). This is consistent with
  startup overshoot filling a shallow buffer followed by slow rate recovery; it is diagnostic evidence for the next
  rate-controller/pacing iteration, not a same-scope comparison.
- The complete-stack Hysteria2 arm delivered ~70-78 Mbps measured application goodput at a 100 Mbps shaper cap
  on Windows (86-87 Mbps at 100 Mbps and ~447-461 Mbps at 500 Mbps on the slower 4-vCPU A1 VM), with zero random
  loss and zero queue drops on lossless cells. At 120 ms RTT / 5% forward loss it delivered ~70 Mbps (Windows)
  and ~74.7-75.5 Mbps (A1), and p95 chunk latency grew to ~0.9 s on Windows / ~0.73 s on A1, reflecting large
  application/proxy-side buffering in addition to the 1 MiB shaper queue. At 500 Mbps shaper queue drops appeared
  in some Windows repetitions (0-2183 packets), so those runs were not fully loss-free.
- CPU-s/GiB is **inclusive total** and dominated on A1 by the 4-vCPU VM's slow per-process execution, the C#
  user-space shaper and the bench harness (e.g. ~225-232 s/GiB total for 100 Mbps cells: endpoint ~95-99, shaper
  ~76-78, harness ~53-56). Windows event counters are coarse; treat CPU figures as conservative harness-included
  measurements, not protocol-only cost. The container/host was shared and not isolated; no PIN/IRQ tuning was done.
- A1 raw StreamCore failure: handshake completes on both peers, client upload finishes (0.720 s for 16 MiB),
  server stays without `SC_SERVER_RECEIVED`/bytes; state.bin zero. Raw logs/JSONs were returned to the StreamCore
  owner. Hysteria2 and shaper probes are unaffected on the same host.
- Probe numbers are path-validation only: the 5% loss probe (seed 11) observed 1 lost of 20 pings (loss 0.05) and
  RTT mean 41.7 ms vs configured 40 ms RTT (one extra 1 ms timer tick per direction plus scheduling). Flood
  echo goodput ~93 Mbps at a 100 Mbps cap with 5% forward loss; not application goodput.
- No full-product Lingran stack, thin-QUIC, LUC/1, VLESS/REALITY, T1, Tsubasa, TCP shaping or bidirectional
  workload was measured. No speed-superiority claim is made for Lingran.

## 7. Reproduction notes for the results above

- Windows matrix runner was a local PowerShell loop (ignored, not committed) invoking the CLI per run with
  `--bytes-mib/--warmup-mib/--chunk-kib/--seed/--rtt-ms/--loss-pct/--mbps/--queue-kib/--timeout-seconds/--label/--out`.
- Cells: A = 100 Mbps, 20 ms, 0% loss; B = 100 Mbps, 120 ms, 0% loss; C = 100 Mbps, 120 ms, 5% forward loss;
  D = 500 Mbps, 20 ms, 0% loss; E = 100 Mbps, 120 ms, 0% loss with 64 MiB queue (sensitivity).
- A1: repository subset copied to a private `/tmp` directory with the Linux arm64 Hysteria2 binary. The A1 run
  recorded environment/version/hash/`tc qdisc show dev lo`/disk facts in its console header and was cleaned up
  afterwards: own processes stopped, own temporary directory removed, loopback qdisc remained `noqueue`, no
  network namespaces were created. A1 is not accessed by this repository or its tests.
- Harness defects found during the matrix: (1) the shaper receive loop could spin on a pending ICMP
  `ConnectionReset` after a peer exited; its receive loop now breaks out on socket errors instead of spinning, and
  StreamCore-arm CPU snapshots now come from an independent 20 ms sampler aligned to receiver QPC ticks (which fixed
  the earlier 0.00 CPU result and the 39 vs 73 Mbps spread in E). (2) The shaper's JSON stats are still missing for
  four StreamCore-arm runs (B r1, C r3, E r1/r2): the shaper process does not exit within 20 s after "stop" when
  the StreamCore peers have been terminated, so it is killed before flushing `shaper.json`. Those runs have valid
  application bytes/SHA-256, throughput, p95 and shaper CPU (from the sampler), but their shaper packet/drop counters
  are shown as n/a. The four runs were repeated after the first fixes with identical configuration; repeated raw
  JSONs and the earlier versions remain in ignored tmp for audit.

## 8. Next phase (required before any performance gate)

1. Add a **complete product-stack UDP arm** (thin-QUIC/default profile first, then StreamCoreV1) using the shipped
   `ClientHost` SOCKS5 ingress, TLS 1.3/TS1Q admission, carrier and `ServerHost`/`Exit` TcpExit, on a Linux host
   with TLS 1.3 (A1); compare same host/shaper/workload against complete Hysteria2, including unidirectional and
   bidirectional traffic, Hysteria2 default vs declared-rate variants, and Lingran default vs tuned configs.
2. Add **real TCP shaping** (e.g. A1 `tc netem` + qdisc on a dedicated netns/veth with recorded/restored state),
   fetch Xray-core VLESS/REALITY as an unmodified black-box peer, and measure T1 (complete SOCKS5 -> TLS 1.3 ->
   TCP exit) and VLESS/REALITY under the same conditions with CPU/throughput/p95/delivery and raw data.
3. Resolve the A1 raw StreamCore peer RX stall with the StreamCore owner and add deterministic CPU sampling on
   Linux; consider larger measurement windows to reduce counter quantisation.
4. Do not present raw-engine diagnostics as a gate result; any gate needs full-stack, same-scope, alternating-order
   repetitions and an explicit default/tuned configuration matrix.

## 9. Phase 2 — complete thin-QUIC product stack through the same UDP shaper

FairBench now has enough runner plumbing to launch the shipped Lingran CLI and ServerHost as unmodified external
processes under `--arm proxy`, with the same shaper, workload generator, exact-byte/SHA-256 validation and CPU
accounting used for Hysteria2. The runner spec (`tests/Lingran.FairBench/examples/thin-quic.product.runner.json`)
describes the complete product path:

`lingran run` local SOCKS5 -> TLS 1.3 / TS1Q admission (synthetic root passed with `--trust-root`) -> QUIC-STREAM/1
(MsQuic, app-local official 2.6.5 OpenSSL) -> shaper UDP relay -> `Lingran.ServerHost serve` shared listener ->
TcpExit -> TCP echo target on an active non-loopback IPv4 address of this host.

New runner-spec fields (all optional; existing Hysteria2 specs are unchanged):

- `targetHost`: address requested through SOCKS5 and bound by the bench TCP listener; supports `{exitHost}`.
  `{exitHost}` resolves to the first active non-loopback IPv4 interface (same selection rule as the CLI thin-QUIC
  end-to-end test; on the Windows host used here that was its active overlay interface address). This keeps the exit target off loopback, as the
  product policy protection requires.
- New placeholders: `{exitHost}`, `{coverPort}`, `{listenerPort}` (all allocated per run alongside the existing ports).
- `fixtures.pki`: generates a synthetic self-signed root CA and a serverAuth leaf with the listed
  `subjectAlternativeNames` (DNS names and IP addresses), writing root, leaf+root chain and PKCS#8 private key PEM files.
  These files are benchmark fixtures only, never a production trust anchor. On Windows each PEM is restricted to the
  current user, SYSTEM and Administrators; on Unix the mode is 0600.
- `fixtures.bearerTokenStore`: issues a fresh 30-minute token through `Lingran.Auth.BearerTokenService` with
  `JsonFileBearerTokenStore` in that directory. Its secret replaces `{credential}` in file contents and environment
  values. The store creates the dedicated directory itself (with its protected ACL); the report records only fixture
  paths and environment variable names, never secret values.
- `server.env` / `client.env`: extra environment variables (values support placeholders). When FairBench itself is
  launched through a non-default `dotnet` host, it adds `DOTNET_ROOT` for framework-dependent apphosts unless set.
- `readyLogs`: an array of log substrings that must all appear before readiness (checked together with `readyLog`).

### Staging the product binaries (ignored tmp, not committed)

The framework-dependent project output cannot use the app-local MsQuic DLL: `Meziantou.Framework.MsQuic` tries the
shared runtime's `msquic.dll` (Schannel) before the application directory. Publish self-contained instead, then place
the official MsQuic 2.6.5 OpenSSL DLL beside the executable (overwriting the runtime's copy):

```powershell
dotnet publish src/Lingran.Cli/Lingran.Cli.csproj -c Release -r win-x64 --self-contained true -p:PublishReadyToRun=false -o tmp/fair/product/cli
dotnet publish src/Lingran.ServerHost/Lingran.ServerHost.csproj -c Release -r win-x64 --self-contained true -p:PublishReadyToRun=false -o tmp/fair/product/server
# path to the operator-staged official MsQuic 2.6.5 OpenSSL DLL:
Copy-Item -Force $env:MSQUIC_DLL tmp/fair/product/cli/msquic.dll
Copy-Item -Force $env:MSQUIC_DLL tmp/fair/product/server/msquic.dll
```

MsQuic 2.6.5 OpenSSL (win-x64) staged DLL SHA-256: `7AAC9F083547518625A0838A0F6D5D8A5719696D8D0B000B127490EEAECE2CC9`
(NuGet package `Microsoft.Native.Quic.MsQuic.OpenSSL` 2.6.5, package SHA-256 `60b524e059bd6be05838171866f3da9f8b16746fbb4d07688836ee113415c20a`,
MIT AND Apache-2.0; never committed). The ServerHost runner deliberately omits `--ephemeral-ports-for-testing` so the
listener binds the configured `quicStream.port`, which is the shaper's forward target; the CLI test flag would make the
server pick an unrelated ephemeral port.

### Running one shaped complete-stack thin-QUIC cell

```powershell
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy `
  --runner tests/Lingran.FairBench/examples/thin-quic.product.runner.json `
  --upstream-dir tmp/fair/product `
  --bytes-mib 8 --warmup-mib 2 --chunk-kib 64 --seed 1 `
  --rtt-ms 20 --loss-pct 0 --mbps 100 --queue-kib 1024 `
  --timeout-seconds 90 --label thin-quic-smoke `
  --out tmp/fair/product-matrix/thin-quic-smoke.json
```

Product configuration in that example follows the repository's thin-QUIC CLI end-to-end test recipe: QUIC cubic,
stream receive window 16 MiB, stream buffer 64 KiB, connection window 64 MiB, explicit route for the echo target,
ServerHost welcome cover, 30-minute issued token. It is a valid complete-stack configuration, not a tuned default
profile; both product and Hysteria2 settings must be reported with any comparison. The bench TCP generator and echo
target remain part of the harness CPU bucket, as for Hysteria2.

First valid shaped smoke on Windows 10 x64 (2027-01-01, ignored raw JSON under `tmp/fair/product-matrix/`):
100 Mbps / 20 ms RTT / 0% forward loss / 1 MiB queue, seed 1, 8 MiB total (2 MiB warm-up), 64 KiB chunks:
**63.622 Mbps measured goodput, p95 chunk latency 530.41 ms, total CPU 93.33 s/GiB, valid=true with exact bytes and
SHA-256**. This is a single harness-validation smoke; multi-repetition A/B/C cells and Hysteria2 re-runs under the same
binary must be read from the raw JSON, not from this sentence.

## 10. Phase 2 — Linux tcp-netem transport shaping and Xray VLESS/REALITY runner

`run --arm proxy` accepts `--transport-shape udp|tcp-netem|none` (default `udp`) and an optional
`--netem-address A.B.C.D`.

- **`udp`** — the existing userspace FairBench UDP shaper (Hysteria2, and the thin-QUIC product runner in section 9).
- **`none`** — no transport shaper; `{proxyPort}` equals `{serverPort}`. Intended only to validate a black-box runner
  and its configuration end-to-end on loopback. Its JSON reports `shaped=false`; never cite it as a WAN result.
- **`tcp-netem`** — Linux-only, root-required kernel packet shaping for TCP transports such as T1 and VLESS/REALITY.
  `{proxyPort}` equals `{serverPort}`; no FairBench UDP shaper process is started.

### Mechanism (isolated namespace)

1. The outer FairBench process creates a fresh network namespace `lfair-xxxxxxxx` with `ip netns add`, brings up its
   loopback at MTU 1500, and re-executes itself inside the namespace with `ip netns exec` (inheriting stdout/stderr so
   `FAIRBENCH_RESULT` and the exit code propagate). With `--netem-address`, it also creates a dummy interface
   `lfair0` with that /32 IPv4 address inside the namespace for runners whose exit policy requires a non-loopback
   `{exitHost}`; the namespace is deleted in `finally`.
2. The inner process runs the normal proxy arm (runner files, fixtures, server/client, SOCKS5 workload, SHA-256
   validation, p95 and CPU snapshots) but first applies tc rules on the namespace loopback:
   - root `prio` qdisc, 3 bands; band 1 is the unshaped default;
   - `netem` on band 2 (forward, matched by TCP destination port = proxy server port):
     `delay RTT/2 rate <mbps>mbit limit <packets> loss <loss>%` (loss omitted when 0);
   - `netem` on band 3 (reverse, matched by TCP source port = proxy server port):
     `delay RTT/2 rate <mbps>mbit limit <packets>` (reverse loss only if `--reverse-loss-pct` > 0);
   - two `u32` filters (`match ip dport` / `match ip sport`, mask `0xffff`, `flowid 1:2` / `1:3`), so SOCKS5
     ingress and the exit-target TCP connection are **not** shaped. Everything uses IPv4 loopback inside the namespace.
3. `limit` is a netem **packet** count: `ceil(queue-kib * 1024 / 1500)`, minimum 16 (the default 1024 KiB queue is
   700 packets). This is not the byte-serialization queue of the UDP shaper; ACK packets also consume packet slots.
4. On teardown, the inner process deletes the root qdisc and records `tc qdisc show dev lo`; the outer process then
   deletes the namespace. The report gains a `netem` object with netns name, port, RTT/loss/rate/limit, every tc argv
   line, its output, qdisc/filter listings before and after apply, and after teardown; `netem.log` and the two process
   logs are named under `artifacts`. `shaperStats` is null in this mode.

### CPU, determinism and fairness caveats (must accompany any number)

- **CPU:** no userspace shaper process exists in `tcp-netem` mode, but tc/netem executes in **kernel softirq context**,
  which `Process.TotalProcessorTime` does not attribute to the endpoint or harness processes. The reported totals include
  endpoint proxy processes and bench harness only and therefore **exclude kernel qdisc CPU**. This is stated in the JSON
  `cpu.accounting` and `netem.limitation` fields. TCP-netem totals are comparable between TCP protocols measured the
  same way; comparing them directly with Hysteria2 runs (whose userspace shaper CPU *is* included) is not apples-to-apples
  on absolute CPU. Measuring softirq/ksoftirqd CPU for a future column is pending.
- **Random loss:** tc netem uses the kernel PRNG; `--seed` controls the deterministic application byte stream and the
  UDP shaper's loss stream, but **not** netem's loss draws. TCP retransmits lost packets, so valid runs must still end
  with exact bytes and matching SHA-256; packet-level retransmission statistics are not extracted yet.
- **Loopback MTU 1500** is configured inside the private namespace so TCP segments are Ethernet-sized, not 64 KiB
  loopback-sized; the namespace's loopback is still a software path (no physical NIC, no NIC offload/IRQ variability).
- **No WAN test yet:** the Linux tcp-netem path has unit-tested command construction and was compiled, but has **not**
  been executed on A1 or any Linux host in this session (A1 was being used by other work). No T1/VLESS/REALITY shaped
  result exists yet.

### Xray-core VLESS/REALITY black box (provenance)

- Release: **v26.12.31** (published 2026-12-31), Windows binary reports `Xray 26.12.31 (Xray, Penetrates Everything.)
  b1ed35b (go1.27.5 windows/amd64)`. Extracted LICENSE: Mozilla Public License 2.0.
- Linux arm64 archive: https://github.com/XTLS/Xray-core/releases/download/v26.12.31/Xray-linux-arm64-v8a.zip
  — 15,645,047 bytes, SHA-256 `4ec39fc76592cc756f213157852600e2b973721367f84cae63015ddffa8b3b03`; extracted
  `linux-arm64/xray` 34,406,524 bytes, SHA-256 `baa3c10832fd2c53b7a0c113c7130c3db373b7b1b9804bef9f82159cd9e76673`.
- Windows amd64 archive: https://github.com/XTLS/Xray-core/releases/download/v26.12.31/Xray-windows-64.zip
  — 17,187,063 bytes, SHA-256 `541f954e95784443e84a0fe5fd09d636d139e155273b095cd810adc008bcd4b3`; extracted
  `windows-64/xray.exe` 36,475,392 bytes, SHA-256 `c23874c287c218c3371bb115a9e95d30fa722725899b7e1e11b3fcf3006b9a40`.
- Both archives' downloaded `.dgst` files list `SHA2-256` equal to the computed archive hashes above. Binaries and
  archives live only in ignored `tmp/fair/upstream/xray-v26.12.31/`; nothing is committed, built or referenced by product
  projects. Only the unmodified official executables are used; no Xray source is read or copied.

### Runner and configuration (examples/xray-vless-reality.{linux-arm64,windows-amd64}.runner.json)

- Server: VLESS inbound on `127.0.0.1:{serverPort}`, flow `xtls-rprx-vision`, REALITY with
  `dest`/`serverNames` = the public Microsoft www TLS/443 host written in the runner JSON (the host needs outbound
  TLS/443 access to that REALITY target; change both sides of the runner if the operator prefers another benchmark target). Client: SOCKS5 no-auth inbound on
  `127.0.0.1:{socksPort}`, VLESS outbound to `127.0.0.1:{proxyPort}`, same flow/REALITY server name with fingerprint
  `chrome`.
- Xray v26.12.31 specifics discovered while validating: the old `settings.vnext` VLESS outbound shape is rejected
  ("has been removed and migrated to flat settings"); the runner uses flat `settings` (`address`, `port`, `id`,
  `encryption`, `flow`). The legacy `freedom` outbound is now `direct` and applies a default firewall that blocks
  private/loopback targets for proxy inbounds; the runner's server outbound therefore carries an explicit allow rule
  limited to `tcp` on `127.0.0.1` port `{targetPort}` (the bench sink only).
- Fixture `"x25519KeyPair": true`: FairBench generates a fresh X25519 key pair per run using BouncyCastle
  (already pinned in `Directory.Packages.props`), exposing `{realityPrivateKey}` / `{realityPublicKey}` only as
  placeholders in generated configs. The private key is never written to the report or logs and changes every run.
  `{uuid}` and `{shortId}` are also fresh per run. The server has no readiness log substring configured, so the
  runner uses the 400 ms fallback; client readiness is checked by TCP connect to its SOCKS5 port.
- Run on Linux with a root window (not yet executed on A1):

```bash
sudo dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy \
  --transport-shape tcp-netem \
  --runner tests/Lingran.FairBench/examples/xray-vless-reality.linux-arm64.runner.json \
  --upstream-dir tmp/fair/upstream/xray-v26.12.31 \
  --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 \
  --rtt-ms 120 --loss-pct 5 --mbps 100 --queue-kib 1024 --timeout-seconds 360 \
  --label vless-reality-tcpnetem-120-5-100-r1 \
  --out tmp/fair/tcp-matrix/vless-reality-tcpnetem-120-5-100-r1.json
```

### Validation completed so far (Windows, unshaped loopback only)

`--transport-shape none` with the Windows Xray runner, 8 MiB total / 2 MiB warm-up, 64 KiB chunks, seed 1, no shaping:
**974.145 Mbps measured goodput, p95 chunk latency 4.05 ms, total CPU 18.67 s/GiB, valid=true with exact bytes and
SHA-256**. This proves the runner/fixture/config/SOCKS/TcpExit/SHA path and REALITY handshake against the real Xray
v26.12.31 binary on loopback; it is **not** a shaped or WAN result and must not be compared with any Hysteria2 number.
Raw JSON: ignored `tmp/fair/product-matrix/xray-loopback.json`.

## 11. Phase 2 — independent thin-QUIC complete-stack cross-check (Windows 10, 2027-01-01)

After the runner backup, the thin-QUIC product runner (section 9) and the Hysteria2 runner were re-run in the same
FairBench process model and UDP shaper on the same Windows host (32 logical CPUs, Windows 10.0.19045, .NET 11.0.1),
with 3 repetitions per cell, seed = repetition number, alternating arm order. Workload: 32 MiB total / 8 MiB warm-up,
64 KiB chunks, 1 MiB shaper queue, 100 Mbps bidirectional shaper cap. Cells: A = 20 ms RTT / 0% forward loss,
B = 120 ms RTT / 0% forward loss, C = 20 ms RTT / 1% forward loss. Product runner .NET self-contained binaries
were published from the branch worktree after commit `2dcfed0d` (product projects unchanged from base `2beaf5b5`);
the runner/report commit is `04ac8f0d`. `Lingran.ServerHost.exe` SHA-256 `6b1de02e22b47ff15d04539a66232e6c0a87184d68c9fa1058e7f61be9eb441c`,
`lingran.exe` SHA-256 `c2c0130d6d84a0d052aff9d97e406e67bcccc6f7a9f5ab225aaf9694ab3eb9d9`; Hysteria2 v2.14.1 Windows
binary SHA-256 `e7548e893a8af8e50126595795641201433ba820907ba63e8fd931899b39b84a`. Thin-QUIC exit target is the active
overlay IPv4 of this host (policy protection forbids loopback); Hysteria2 exit target is loopback. Both targets are
local TCP sinks in the bench harness.

Configurations: thin-QUIC follows the CLI E2E recipe in section 9 (cubic congestion control, stream receive window
16 MiB, stream receive buffer 64 KiB, connection flow-control window 64 MiB, explicit route for the exit target,
welcome cover). Hysteria2 client declares `bandwidth.up/down = 100 mbps` (equal to the link cap) and keeps server
defaults. No tuned profile is claimed for either side; the BBR thin-QUIC variant was not run here (it is not the
committed example config).

| Cell (100 Mbps, 32+8 MiB) | Reps valid | Arm | Goodput Mbps median [min..max] | p95 chunk ms median [min..max] | Total CPU-s/GiB median [min..max] | endpoint / shaper / harness median | Forward random-loss pkts / queue-drop pkts per rep | Exact bytes + SHA-256 |
|---|---:|---|---:|---:|---:|---:|---|---|
| A 20 ms / 0% | 3 | thin-QUIC cubic | 76.77 [76.70..76.86] | 998.2 [998.0..999.7] | 28.00 [26.67..40.00] | 20.0 / 2.7 / 7.3 | 0 / 1251, 1257, 1230 | 3/3 |
| A 20 ms / 0% | 3 | Hysteria2 | 78.74 [78.04..78.93] | 566.4 [553.8..765.2] | 38.00 [30.67..48.67] | 17.3 / 4.7 / 16.0 | 0 / 0, 0, 0 | 3/3 |
| B 120 ms / 0% | 3 | thin-QUIC cubic | 77.63 [77.06..78.20] | 1252.2 [1233.3..1258.1] | 30.00 [19.33..32.00] | 20.0 / 4.0 / 6.7 | 0 / 2502, 2508, 2635 | 3/3 |
| B 120 ms / 0% | 3 | Hysteria2 | 75.37 [72.68..76.97] | 844.3 [589.3..912.5] | 52.67 [48.67..59.33] | 29.3 / 10.0 / 16.0 | 0 / 0, 0, 0 | 3/3 |
| C 20 ms / 1% | 3 | thin-QUIC cubic | 4.60 [4.53..4.80] | 13838.6 [12938.4..14824.4] | 59.33 [46.00..61.33] | 30.7 / 7.3 / 21.3 | 225, 242, 255 / 0, 0, 0 | 3/3 |
| C 20 ms / 1% | 3 | Hysteria2 | 79.22 [73.46..79.62] | 578.3 [567.9..590.4] | 32.67 [24.67..33.33] | 18.7 / 6.7 / 5.3 | 237, 252, 264 / 0, 0, 0 | 3/3 |

Raw JSON per run: ignored `tmp/fair/product-matrix/thin-vs-hy-*.json`, aggregate `summary.json`, console log
`console.log`, local (uncommitted) driver `tmp/fair/run-product-matrix.ps1`. Every run reported `valid=true`,
`bytesExact=true`, matching receiver/sender/canonical SHA-256, and 0 failure. Sender-side canonical SHA-256 for seed 1,
2, 3 were identical across both arms and all cells (canonical full-stream hashes recorded in each JSON).

### What this shows (no gate pass)

- **Lossless cells are near parity, not a strict win.** At 20 ms / 0% Hysteria2's median (78.74 Mbps) was higher than
  thin-QUIC cubic (76.77 Mbps); both stayed below the 100 Mbps cap. At 120 ms / 0% the medians reversed
  (thin-QUIC 77.63 vs Hysteria2 75.37 Mbps) but Hysteria2's range was wide (72.68-76.97) and the sample is 3 runs on
  a shared, non-isolated host. Neither cell establishes a reproducible strict-superiority margin.
- **Thin-QUIC cubic collapses under 1% forward loss.** All three C repetitions delivered only 4.53-4.80 Mbps with p95
  chunk latency 12.9-14.8 s, while Hysteria2 delivered 73.5-79.6 Mbps with p95 0.57-0.59 s. This independently
  reproduces the ~4.7 Mbps thin-Cubic C-cell result reported by the parallel speed-udp-luc runner and is a clear
  gate failure for the current thin-QUIC cubic profile.
- **Latency/buffering:** thin-QUIC p95 is ~1.0 s (A), ~1.25 s (B) and ~14 s (C), worse than Hysteria2 in every cell.
  At A/B the shaper reports 1251-2635 forward queue-overflow drops per run for thin-QUIC but zero for Hysteria2:
  the large stream/connection windows (16/64 MiB) and startup backlog overshoot the 1 MiB bottleneck queue, lose
  packets, and then recover slowly (severely under random loss). Hysteria2's declared-bandwidth pacing avoids queue
  drops at A/B/C.
- **CPU:** reported totals include endpoint + userspace shaper + bench harness. Thin-QUIC totals are lower at B/C
  (28-30 vs 38-53 s/GiB at A/B and 59 vs 33 at collapsed C), but Windows per-process CPU counters are coarse
  (~15.6 ms) and windows are 3-5 s, so totals move in large quanta (e.g. 0.625 s => 26.67 s/GiB). Treat these as
  coarse inclusive values, not protocol-only cost.
- **Comparison with the parallel runner:** speed-udp-luc reported (100 Mbps, same 32/8 MiB workload) A
  Hysteria2 77.15 / thin-Cubic 79.00 / thin-BBR 80.32, B 75.11 / 77.60 / 54.44, C (20 ms, 1%) 75.26 / 4.72 / 48.64.
  This independent run agrees on the C cubic collapse and the absence of a robust A/B margin, but A/B ordering and
  exact Mbps differ (our A has Hysteria2 ahead), consistent with host load, runner differences and small sample
  count. Cite both raw sets; neither shows thin-QUIC cubic passing the strict gate. BBR's numbers also do not beat
  Hysteria2 at B/C in that runner's data and would need its own same-harness re-run with the tuned/default
  distinction made explicit.

### Next-round parameter/architecture targets (from the measurements)

1. Eliminate the startup overshoot and lossless queue drops: smaller initial stream/connection windows or
   application-level pacing tied to the shaper/declared link rate; consider growing the receive window only after
   the first RTT without loss. Target: zero shaper queue drops at A/B and p95 near Hysteria2's.
2. Add a loss-resilient congestion/pacing profile (e.g. BBR-style rate model with loss-aware recovery) and test it
   in this same FairBench runner; the current cubic 1% loss collapse (4.6 Mbps, ~14 s p95) is dominated by
   timeout/retransmission behavior, not raw link capacity.
3. Re-run on an isolated Linux host with the complete product stack (thin-QUIC first, then StreamCoreV1 when its
   product path is fixed) and the same default/tuned matrix, including bidirectional workload and reverse loss.
4. Keep raw-engine StreamCore diagnostics out of every comparison table; no TCP/VLESS/T1 shaped numbers exist yet
   (section 10 code is ready, awaiting a Linux root window).

## 12. Phase 2 — T1/TLS-TCP complete-stack product runner (Windows unshaped validation)

T1 (profile `tlsTcpV1`, carrier `T1/TLS-TCP`) is Lingran's real-TCP + TLS 1.3 fallback carrier: ALPN
`ts1-tls-tcp/1`, TS1Q bearer admission inside TLS, and a length-framed credit-windowed mux of TCP exit flows with
the existing allow-list/connector. It carries TCP exit flows only (UDP exit/FEC/DATAGRAM and QUIC window or
congestion tuning are rejected fail-closed; kernel TCP owns reliability and congestion control). The committed runner
examples mirror that configuration surface:

- `examples/t1.product.windows-amd64.runner.json` (exes `cli/lingran.exe`, `server/Lingran.ServerHost.exe`) and
  `examples/t1.product.linux-arm64.runner.json` (exes `cli/lingran`, `server/Lingran.ServerHost`).
- Fixtures: synthetic PKI (root trust anchor, leaf chain, owner-only private key) and a bearer-token store; the Auth
  store creates its own protected directory (T1 requires that directory to exist before the server starts).
- Server config: `quicStream.profile = tlsTcpV1`, bind `127.0.0.1:{serverPort}`, allow only `{exitHost}/32` port
  `{targetPort}`, real cover certificate/welcome. QUIC-only fields (windows, congestion control, FEC, datagram, UDP exit)
  are omitted, so defaults apply. Server readiness waits for `serve: listening`, `carrier: T1/TLS-TCP`,
  `profile: tlsTcpV1`, `tls-tcp:`. The server is started without `--ephemeral-ports-for-testing` so the configured
  TCP port is the one shaped by `tcp-netem`.
- Client config: minimal `quicStream: {profile: tlsTcpV1}`, node endpoint
  `https://127.0.0.1:{proxyPort}/` (so the same runner works with `--transport-shape none` and `tcp-netem`, where
  `{proxyPort}` = `{serverPort}`; it is not a UDP-shaper runner), explicit route to `{exitHost}/32` port `{targetPort}`,
  `targetHost = {exitHost}` (a local non-loopback IPv4 echo listener; T1 policy protects loopback exits), readiness
  waits for `run: listening on 127.0.0.1:` and `carrier: T1/TLS-TCP`.
- T1 uses the portable TLS 1.3 backend on both platforms and needs no MsQuic native library. Publish the T1-capable
  product sources self-contained into ignored `tmp` (for example `dotnet publish src/Lingran.Cli/Lingran.Cli.csproj
  -c Release -r win-x64 --self-contained true -p:NuGetAudit=false -p:PublishReadyToRun=false -p:DebugType=none
  -o tmp/fair/t1-product/cli`, and the same for `src/Lingran.ServerHost` into `tmp/fair/t1-product/server`). The T1
  product source is not on this branch at `04ac8f0d`; staging must use a commit that contains T1 (e.g. main `5deac5f4`).

### Validation completed so far (Windows, unshaped loopback only)

On 2027-01-01, T1 product binaries were published from main commit `5deac5f4` (`Lingran.ServerHost.exe` SHA-256
`1472a8ace1cb75a4b58891dcfb7652d2f70b140c67b1a4c8f9875f48b8b78700`, `lingran.exe` SHA-256
`dbb59a53b9d5aaeddc4fcbc0af2139cdd626a3b4ebfe6b99ef15a59bcc2c873f`) and run through
`--transport-shape none` with the Windows T1 runner, 8 MiB total / 2 MiB warm-up, 64 KiB chunks, seed 1, 100 Mbps
settings ignored because no shaper/netem was applied (`shaped=false`, `netem=null`, `shaperStats` null):
**valid=true, 357.156 Mbps measured goodput, p95 chunk latency 96.81 ms, total CPU 50.67 s/GiB** (endpoint 45.33 +
harness 5.33; no shaper process). Server log showed `carrier: T1/TLS-TCP`, `profile: tlsTcpV1`, `tls: TLS 1.3`, and the
client connected with `carrier=T1/TLS-TCP`; bytes and SHA-256 matched exactly (8,388,608 bytes). Raw JSON: ignored
`tmp/fair/product-matrix/t1-loopback-smoke.json`. This validates the runner/config/PKI/token/SOCKS/TcpExit/SHA path and
the portable TLS 1.3 T1 stack on Windows, but it is **unshaped loopback and must not be compared** with any Hysteria2,
VLESS/REALITY or shaped result.

### Linux shaped command (pending A1 root window; not yet executed)

```bash
sudo dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy \
  --transport-shape tcp-netem --netem-address <non-loopback-ipv4> \
  --runner tests/Lingran.FairBench/examples/t1.product.linux-arm64.runner.json \
  --upstream-dir tmp/fair/t1-product \
  --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 \
  --rtt-ms 120 --loss-pct 5 --mbps 100 --queue-kib 1024 --timeout-seconds 360 \
  --label t1-tcpnetem-120-5-100-r1 \
  --out tmp/fair/tcp-matrix/t1-tcpnetem-120-5-100-r1.json
```

`--netem-address` creates a dummy `lfair0` with that /32 IPv4 inside the private namespace so `{exitHost}` resolves to
a reachable non-loopback target; the shaping `prio`/`u32` filters apply to loopback TCP ports of the proxy server only,
not to the SOCKS5 ingress or exit-target dummy link. Kernel softirq/netem CPU remains excluded from totals and netem
loss is not seed-controlled (section 10). Compare T1 only against Xray VLESS/REALITY measured with the same
`tcp-netem` mode and the same rules; no shaped T1 or VLESS/REALITY result exists yet.

## 13. StreamCoreV1 complete-stack runner preparation: multi-endpoint UDP shaper and rate-control flags

StreamCoreV1 is a UDP carrier that opens a new client UDP socket per proxied TCP flow and uses one shared server
listener. The original FairBench UDP shaper pinned the first client UDP source endpoint to one server-facing socket,
which cannot carry that per-flow model. The tracked C# implementation now supports it:

- `shaper --multi-endpoint`: the first distinct client source endpoint keeps using the configured `--bind` port
  (preserving the historical single-endpoint wire and raw-peer behavior); every additional distinct client endpoint
  gets its own server-facing UDP socket bound to an ephemeral loopback port. Forward packets for that flow leave from
  that socket and replies from the configured server endpoint arrive on it; the shaper forwards them back to the exact
  client source endpoint through the listen socket. In default (non-multi) mode the shaper still pins the first client
  endpoint and ignores others.
- Mapping boundaries: mappings are keyed by the full client UDP endpoint (address + port) and live for the shaper
  process lifetime (no idle expiry); there is no hard-coded endpoint count, so the practical bound is OS file
  descriptors/socket memory (one extra UDP socket per additional client endpoint). The receive loop is single-threaded;
  `Socket.Select` watches the listen socket plus every relay socket. Bandwidth serialization, the configured queue limit,
  RTT/2 delay and the forward/reverse loss streams are **global** across endpoints, so per-flow sockets share one shaped
  link rather than each getting an independent budget. Each forwarded datagram is still copied once; pending packets
  share the same per-direction `PriorityQueue`. Packets from unknown/non-server endpoints are ignored; the relay
  sockets are disposed after the queue drains and stats are written. Stats JSON gains `config.multiEndpoint`,
  `config.clientEndpointCount`, and a `clientEndpoints[{client,serverFacing}]` map; byte/packet/loss/drop counters remain
  aggregate for the link.
- Runner field `multiEndpoint: true` (e.g. `examples/streamcore-v1.product.linux-arm64.runner.json`) makes
  `run --arm proxy` pass `--multi-endpoint` to the shaper and records `config.multiEndpoint=true`. The example uses
  synthetic PKI + bearer-token fixtures, `targetHost: {exitHost}`, server and client configs with
  `quicStream.profile=streamCoreV1`, server allow-list `{exitHost}/32:{targetPort}`, minimal client
  `quicStream: {profile: streamCoreV1}`, trust root `{runDir}/fixtures/root.pem`, and node endpoint
  `https://127.0.0.1:{proxyPort}/` (`{proxyPort}` is the shaper listen port under `--transport-shape udp`, and the
  proxy port under `none`). Server readiness waits for `serve: listening`, `carrier: StreamCoreV1`,
  `profile: streamCoreV1`, `streamcore:`; client readiness waits for `run: listening on 127.0.0.1:` and
  `carrier: StreamCoreV1`. Server and client executable names are `server/Lingran.ServerHost` and `cli/lingran`
  (Linux arm64 build of a StreamCoreV1-capable commit, published into ignored `tmp`).
- StreamCoreV1 rate-control flags: `run --arm proxy` now accepts `--streamcore-rate-control fate|brutal|bbr` and
  `--streamcore-rate-mbps <n>`. The runner's server and client args contain the token `{streamcoreRateArgs}`; it
  expands to zero arguments when neither option is given (product default `fate`), to `--streamcore-rate-control
  <mode>` when a mode is given, and additionally `--streamcore-rate-mbps <n>` for `brutal` (required, finite,
  `0 < n <= 100000`). `--streamcore-rate-mbps` with any other mode and rate options on a runner without the token are
  rejected. The expanded argv is recorded in `upstream.serverArgs`/`clientArgs` so tuned runs are auditable. Both proxy
  ends receive the same rate-control flags; product-side StreamCoreV1 rate control must be validated before claiming a
  tuned win. OS-level `--transport-shape udp` is the intended shaping mode for this UDP carrier; `tcp-netem` shapes
  TCP-filtered ports only and is not a valid way to shape StreamCoreV1.

### Tests and what is not yet measured

- `Shaper_MultiEndpoint_RelaysDistinctClientSocketsThroughDistinctServerFacingPorts` launches the real shaper child with
  two client UDP sockets against a local echo server and asserts both payloads round-trip, the server observes exactly
  two distinct source endpoints, and stats report `multiEndpoint`, two endpoints, distinct relay ports and four
  forwarded/reverse packets. `CommittedStreamCoreV1Runner_UsesMultiEndpointAndRateArgsToken` validates the committed
  Linux runner JSON. `dotnet test tests/Lingran.FairBench.Tests -c Release` passes **12/12**.
- **No complete-stack StreamCoreV1 product result exists yet.** Windows 10 Schannel cannot provide TLS 1.3 for the
  current StreamCore `SslStream` path (a parallel portable-TLS backend is being wired for StreamCore); A1 remains
  reserved for T1 until the lead gives a window. The runner's product path and `{streamcoreRateArgs}` expansion have
  not yet been executed end-to-end against the StreamCoreV1 product binaries. The existing raw `--arm streamcore`
  diagnostics remain raw-engine-only and must never be placed in a comparison table.

### Planned A1 run order (only after the lead signals the A1 window)

1. Stage ignored binaries on A1: official Xray-core `linux-arm64/xray` (SHA-256 in section 10), T1 product binaries
   from a T1-capable main commit, and StreamCoreV1-capable product binaries built for `linux-arm64`; record commits and
   executable SHA-256s per run. Use `--transport-shape tcp-netem --netem-address <non-loopback-ipv4>` for TCP runners.
2. Xray VLESS/REALITY black-box baseline first under `tcp-netem` (cells such as 100 Mbps / 20 ms / 0%, 120 ms / 0%,
   120 ms / 5%; default and tuned server/client configurations where applicable; 3 reps, seed = rep, alternating arm
   order; keep raw JSON and `netem.log`). Unshaped loopback Xray validation in section 10 is not a baseline result.
3. T1 product stack under the same `tcp-netem` rules and configurations, then compare complete stack vs complete stack.
   Report kernel-softirq CPU exclusion explicitly; never compare tcp-netem totals directly against userspace-shaper
   Hysteria2 totals without that caveat.
4. StreamCoreV1 product stack vs Hysteria2 under the same FairBench UDP shaper (`--multi-endpoint`, 32/8 MiB, 64 KiB,
   seed = rep, alternating order), default/fate and tuned rate-control profiles (e.g. `--streamcore-rate-control bbr`;
   `brutal` only with a declared fixed rate inside the cap), plus Hysteria2 default/declared-bandwidth configurations.
   Record goodput, p95, exact bytes/SHA-256, endpoint+shaper+harness CPU, shaper loss/drop counters, versions, seeds
   and runner argv. StreamCoreV1 first needs a real valid product run (exact bytes + SHA) on A1; a hang, TLS failure
   or non-exact delivery is reported as a failure, not a throughput number.

## 14. BBR inflight guard product-stack matrix (2027-01-01, pre-screen)

For the `speed-thinquic-regression` branch, the tracked example `examples/thin-quic.product.bbr.runner.json` now sets `bbrInflightGain: 1.5` explicitly in both generated configurations; omitting the field still resolves to 1.5 automatically for LegacyV0 + BBR. The complete-stack matrix compared three runners under the same FairBench `--arm proxy` shaper and workload: guard-on (LegacyV0, BBR, omitted gain), guard-off (same configs with `bbrInflightGain: 0` on both sides), and the unmodified Hysteria2 v2.14.1 Windows amd64 peer. Each cell had three interleaved repetitions of 32 MiB measured plus 8 MiB warm-up, 64 KiB chunks, seed 1, 100 Mbit/s, 1024 KiB queue, forward-only `--loss-pct` random loss and the operator's non-loopback lab echo target (not committed). Full method, per-round ranges, CPU s/GiB, queue-drop counts, binary/native hashes and limitations are in [the thin-QUIC native audit](../../docs/en/thin-quic-native-audit.md) section 4.8 (the Chinese audit is at `../../docs/zh-CN/thin-quic-native-audit.md`).

| Condition | Guard on median Mbit/s | Guard off median Mbit/s | Hysteria2 median Mbit/s | Guard on p95 ms | Guard off p95 ms | Hysteria2 p95 ms |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 20 ms RTT; 0% loss | 82.89 | 80.87 | 75.70 | 808.30 | 805.54 | 549.19 |
| 120 ms RTT; 0% loss | 76.41 | 47.27 | 75.71 | 860.45 | 1819.18 | 590.61 |
| 20 ms RTT; 1% forward loss | 47.35 | 50.27 | 76.41 | 1389.38 | 1330.01 | 564.32 |
| 120 ms RTT; 1% forward loss | 41.96 | 41.70 | 72.34 | 1757.18 | 2070.57 | 749.44 |

All 36 final runs were valid, byte-exact and SHA-256 matched (33,554,432 bytes per run); the forward queue drops for guard-on/off were 0/0 at 20 ms clean, 0/6,122–38,523 at 120 ms clean, 0/0 at 20 ms loss and 897–2,206/13,212–19,514 at 120 ms loss. The guard removes queue drops at 120 ms clean and reduces them under loss, but gives no loss-throughput win and is below Hysteria2 in both loss cells; the hard gate is not met. This is a shared-host, single-flow, userspace-shaper pre-screen with forward-only loss and a temporary copy of the harness, not a two-host WAN, AQM, mixed-CUBIC/BBR or VLESS/REALITY result. Raw JSON/logs remain in ignored `tmp/` and are not committed.

## 15. Phase 2 — Tsubasa v314.72 black-box runners and Windows UDP-relay reference matrix

Status: **relay-only reference data and non-executed full-stack runner templates; not a hard-gate result.** Tsubasa v314.72
`tsubasa-client`/`tsubasa-server` are official packet-relay programs. They carry UDP (or TCP packets) of one application
to a fixed UDP upstream, but they are **not** a SOCKS5/TCP proxy: the release itself warns that TCP is in packet mode, not
streams. The complete Tsubasa product path for SOCKS5/TCP needs the companion `yamabiko` client in proxy mode plus a
`tsubasa-tun -mode server -streams` TUN server; that path needs root (Linux) or Administrator (Windows) and has **not** been
run by FairBench yet. Relay-only results below are kept separate from the complete-stack comparisons of sections 9-14.

### 15.1 Provenance, hashes and licence

- Tsubasa v314.72 official release: `https://github.com/AFK-in-RL/tsubasa/releases/download/v314.72/`.
  Archives were downloaded only into ignored `tmp/fair/upstream/tsubasa-v314.72/`, together with `SHA256SUMS-314.72`
  (SHA-256 `2f0ce4dc2e2e2c3730e9e21f0decc8350fb4caa6d89e3e30766c7325220255cf`) and its `.sig` (89 B, SHA-256
  `a7c7aca234437b8502093555a6555e5eb21d52436fb3924eeffde870aa7ecb8b`). Both archive SHA-256s match the official
  checksum list: Windows amd64 `tsubasa-314.72-windows-amd64.zip` = `eb0ef70122cd933d50c5b0cb2842e5908983f69d4b2e58b896f64eef8ad4a0c8`;
  Linux arm64 `tsubasa-314.72-linux-arm64.tar.gz` = `e8f24b5ca67adb77c8077b4b294d94bb2d01314bb66eb0179b3b001b8f555644`.
  The `.sig` signature was **not** cryptographically verified (no pinned release public key was established); this is a
  checksum-match provenance record, not a signature attestation.
- `-version` outputs recorded inside each raw JSON: server `tsubasa-server 314.72 (wire protocol 2; go1.27.5 windows/amd64; fec gfni512)`;
  client `tsubasa-client 314.72 (wire protocol 2; go1.27.5 windows/amd64; fec gfni512)`.
- Executable SHA-256 recorded per run: `tsubasa-server.exe` = `f56ff35050a7662eb02e4bcb5232a10fed3e53be02b4adbf7d4df2b70738e113`;
  `tsubasa-client.exe` = `87d42f2582e705328c4b026598afbd36743e9c8c2bcef96e8e46a495f9f39033`.
- Licence: PolyForm Noncommercial 1.0.0 (`LICENSE` in the archive; commercial use, including inside a company, requires a
  separate licence from the author). Binaries are never added to git, product output or build inputs.
- Companion yamabiko v314.72 (used only as a client runner template): archives
  `yamabiko-314.72-windows-amd64.zip` = `5af3308f866bdae6a5c760253429dae1eee78e6c4e99807dea748faea7c6c39a` and
  `yamabiko-314.72-linux-arm64.tar.gz` = `13d13a96c6b879ccbab84dce8f98aded84dadc0ee79b3508d263e830f412185a`, both
  matching its official `SHA256SUMS-314.72` (list SHA-256 `d43be86ca7dade9f04401843cf176bebca5ac38195839fa0b7e1487168c39cbb`).
  Same PolyForm Noncommercial 1.0.0 licence. Signature verification has the same limitation as above.
- Hysteria2 reference in this section is the same official v2.14.1 binary used earlier (SHA-256
  `e7548e893a8af8e50126595795641201433ba820907ba63e8fd931899b39b84a`, MIT licence), run through the existing
  `examples/hysteria2.runner.json` complete-stack SOCKS5/TLS/QUIC/TCP-exit path. No upstream source was read or copied.

### 15.2 `--arm udp-relay` workload (C# only)

`tests/Lingran.FairBench/UdpRelayCommand.cs` adds a runner-driven UDP echo-relay arm. A runner must set `"udpRelay": true`;
its `server` and `client` processes are started with `TSUBASA_PASSWORD={credential}` (a fresh random per-run value through
environment variables, never recorded in report argv) and readiness substrings from stderr logs. FairBench binds a UDP
echo target on `targetHost:targetPort`, starts the shaper when `--transport-shape udp`, and sends deterministic datagrams to
the client relay listen port. The echo target is part of the bench harness (its CPU is in `bench`).

- Datagram wire format (12-byte header + payload): magic `TSTUB` encoded as little-endian `0x54535542`, 32-bit datagram
  sequence, 16-bit payload length, 16-bit reserved zero. Payload bytes are generated from `--seed` by the shared SplitMix64
  `PayloadGenerator`. Datagrams are 1200 payload bytes in this matrix (header included on the wire inside the relay).
- Receiver accepts each sequence at most once, checks the full payload against a separately generated expected buffer, and
  reassembles `receivedPayload`; `canonicalSha256` is SHA-256 of the full seeded expected buffer. `valid=true` requires all
  datagrams sent, zero corrupt/unknown packets, all datagrams delivered, exact payload bytes and `receiverSha256 == canonicalSha256`.
  For incomplete runs `sha256Match=false` and `receiverSha256` is the hash of the slot buffer with missing slots unfilled; partial
  goodput/delivery numbers are diagnostic only, never valid throughput.
- `goodputMbps` = delivered unique measured payload bytes * 8 / seconds from just before the first measured datagram send to
  the later of the last measured send and the last measured echo receive. p95 is nearest-rank over per-datagram echo RTT
  (send timestamp before socket send to receive timestamp after echo receive); it is a datagram RTT, not TCP chunk latency.
- `--send-rate-mbps N` applies application-payload pacing (bytes * 8 / N seconds from the first warmup datagram); wired
  bytes also include relay protocol, UDP/IP and FEC repair overhead, so the wire rate is higher. `0`/omitted means unpaced.
  Tsubasa relay has no built-in application rate flag; pacing is a workload parameter and is recorded in every report.
- CPU snapshots are `Process.TotalProcessorTime` deltas between the first measured send and the end of delivery/drain for
  relay server+client (`endpoint`), FairBench shaper (`shaper`) and the bench process (`harness`: generator, receiver, echo
  target, pacing and orchestration), normalized by delivered measured payload GiB. Windows counters are coarse (~15.6 ms) and
  these windows are short (~2-3 s), so CPU-s/GiB values are quantized; totals are workload-inclusive, not pure protocol CPU.
  The harness CPU is visibly larger for this per-datagram echo workload than for the bulk TCP download workload of Hysteria2.

### 15.3 Windows 10 matrix (2027-01-01, host 32 logical CPUs, .NET 11.0.1)

The raw matrix ran the tool code tree from original branch commit `ee97c364` (cherry-picked into this branch line as `16a81d89`); raw JSON in ignored `tmp/fair/tsubasa-matrix/`; driver `tmp/fair/run-tsubasa-matrix.ps1` plus
`tmp/fair/run-tsubasa-tuned.ps1`; parsed `summary.json`; console `console.log`. Cells: **A** 100 Mbps / 20 ms / 0% forward loss;
**B** 100 Mbps / 120 ms / 0%; **C** 100 Mbps / 120 ms / 5%. Every run: 32 MiB total / 8 MiB warmup, seed = rep (1,2,3),
100 Mbps shaper cap each direction, 1 MiB shaper queue, 1200-byte UDP payload, relay-only Tsubasa or Hysteria2 complete
stack as labelled. Main matrix repetition order alternates: odd reps `[tsubasa-default, tsubasa-fec, hysteria2]`, even
`[hysteria2, tsubasa-fec, tsubasa-default]`. The `tsubasa-fec-pace80` rows are a subsequent tuned block (all cells, 3 reps,
80 Mbps application pacing, FEC on both ends), not interleaved with Hysteria2; treat its comparison as indicative only.
`tsubasa-default` uses both binaries' default transport settings (UDP, FEC off); `tsubasa-fec` adds `-fec` to both; no
other Tsubasa tuning flags were passed. Hysteria2 uses the existing complete-stack runner (client declares 100 mbps up/down,
server defaults, 64 KiB chunks).

**Table 15a — Tsubasa relay-only vs Hysteria2 complete-stack reference (median [min..max] over 3 reps; goodput Mbps, p95 ms, valid count, exact delivery, SHA-256 match, forward shaper random losses and queue drops)**

| Cell / arm | Valid | Goodput Mbps | p95 ms | Exact bytes & SHA | Delivery | Fwd random loss pkts | Fwd queue drops |
|---|---:|---:|---:|---|---:|---:|---:|
| A tsubasa-default (pace 90, FEC off) | 3/3 | 89.042 [87.809..89.058] | 40.18 [34.89..54.64] | 3/3 yes | 100% | 0/0/0 | 0/0/0 |
| A tsubasa-fec (pace 90) | 3/3 | 88.927 [88.760..89.053] | 49.33 [45.62..54.93] | 3/3 yes | 100% | 0/0/0 | 0/0/0 |
| A tsubasa-fec-pace80 (tuned) | 3/3 | 79.268 [78.958..79.316] | 35.41 [34.94..42.34] | 3/3 yes | 100% | 0/0/0 | 0/0/0 |
| A hysteria2 complete stack (reference) | 3/3 | 76.914 [76.490..79.943] | 542.48 [540.30..594.94] | 3/3 yes | 100% | 0/0/0 | 0/0/0 |
| B tsubasa-default (pace 90, FEC off) | 3/3 | 85.234 [85.113..85.293] | 140.68 [135.23..145.91] | 3/3 yes | 100% | 0/0/0 | 0/0/0 |
| B tsubasa-fec (pace 90) | 3/3 | 85.045 [84.735..85.324] | 163.90 [150.22..170.76] | 3/3 yes | 100% | 0/0/0 | 0/0/0 |
| B tsubasa-fec-pace80 (tuned) | 3/3 | 76.272 [76.258..76.311] | 133.53 [129.99..146.40] | 3/3 yes | 100% | 0/0/0 | 0/0/0 |
| B hysteria2 complete stack (reference) | 3/3 | 75.468 [74.801..76.984] | 602.83 [589.53..613.29] | 3/3 yes | 100% | 0/0/0 | 0/0/0 |
| C tsubasa-default (pace 90, FEC off) | 0/3 | partial delivered-only: 79.618 [79.385..79.635] | 165.34 [162.95..172.14] | 0/3 no | 94.39-94.99% | 1402/1420/1404 | 0/0/166 |
| C tsubasa-fec (pace 90) | 2/3 | valid reps 83.800, 83.388; invalid r3 partial 81.952 | valid 181.76, 205.89; r3 244.28 | 2/3 yes | 100%, 100%, 97.95% | 1639/1638/1734 | 0/0/2928 |
| C tsubasa-fec-pace80 (tuned) | 3/3 | 75.966 [73.849..76.244] | 158.43 [133.71..208.90] | 3/3 yes | 100% | 1748/1719/1923 | 0/0/2215 |
| C hysteria2 complete stack (reference) | 3/3 | 70.597 [59.136..70.920] | 1027.47 [834.16..1127.54] | 3/3 yes | 100% | 1318/1403/1337 | 0/0/0 |

**Table 15b — CPU-s per delivered measured GiB (median [min..max] total; component medians endpoint/shaper/harness)**

| Cell / arm | Total CPU-s/GiB | Endpoint | Shaper | Harness |
|---|---:|---:|---:|---:|
| A tsubasa-default | 270.66 [259.99..274.66] | 112.66 | 36.67 | 118.66 |
| A tsubasa-fec | 281.33 [279.99..309.99] | 126.66 | 42.00 | 119.33 |
| A tsubasa-fec-pace80 | 274.66 [237.33..300.66] | 109.33 | 44.67 | 121.33 |
| A hysteria2 complete stack | 58.67 [54.00..66.67] | 33.33 | 10.67 | 18.00 |
| B tsubasa-default | 274.66 [269.33..289.99] | 106.66 | 43.33 | 121.33 |
| B tsubasa-fec | 295.99 [286.66..312.66] | 133.33 | 47.33 | 122.00 |
| B tsubasa-fec-pace80 | 297.33 [256.66..311.33] | 123.33 | 43.33 | 130.66 |
| B hysteria2 complete stack | 40.67 [28.00..46.67] | 22.67 | 6.00 | 7.33 |
| C tsubasa-default (invalid) | 257.56 [254.24..263.37] | 99.65 | 35.82 | 117.20 |
| C tsubasa-fec (2/3 valid) | 297.99 [270.66..303.99] | 134.00 | 42.67 | 117.33 |
| C tsubasa-fec-pace80 | 313.99 [284.66..316.66] | 137.33 | 45.33 | 133.33 |
| C hysteria2 complete stack | 31.33 [22.67..40.67] | 20.00 | 7.33 | 4.00 |

All 18 main-matrix Tsubasa runs, both unpaced diagnostics and all 9 tuned runs reported zero corrupt or unknown received
datagrams. Every valid Tsubasa run (23 across defaults, FEC and tuned blocks) received 33,554,432 of 33,554,432 bytes and
reported `sha256Match=true`; the six invalid Tsubasa runs (three C default, one C FEC r3, two unpaced diagnostics) report
their partial bytes and `sha256Match=false`.
For seed 1 the canonical 32 MiB payload SHA-256 is `93be6d417914e825fa26a760e8971ac7cb318b819f10d7519058c546132252ce`;
all valid runs at seed 1 match it (seeds 2/3 have their own expected hashes in raw JSON). Hysteria2 received identical
32 MiB canonical hashes per seed. The completed raw records include server/client `-version` strings and executable
SHA-256s (`upstream` object) for Tsubasa; Hysteria2 records the same v2.14.1 executable for both roles.

**Unpaced diagnostic (1 rep each, omitted `--send-rate-mbps`; not part of the paced reference table):** A at 20 ms/0%
delivered only 3,007 of 27,963 datagrams (3,607,232 of 33,554,432 bytes), `valid=false`, shaper forward queue drops 14,960,
random loss 0, partial goodput 36.80 Mbps, p95 210.16 ms, total CPU 710.88 s/GiB. C at 120 ms/5% delivered 3,408 of 27,963
datagrams (4,089,600 of 33,554,432 bytes), `valid=false`, queue drops 14,827, random loss 952, partial goodput 31.01 Mbps,
p95 346.23 ms, total CPU 674.36 s/GiB. These runs show the unbounded UDP sender overwhelming the 1 MiB in-system queue; they
are an application-pacing diagnostic, not a Tsubasa protocol verdict.

### 15.4 Interpretation and limits

- **Relay-only reference, not a gate pass.** With paced 90 Mbps, Tsubasa v314.72 default UDP relay (FEC off) is valid 3/3
  at A and B: about 89.0 Mbps / p95 40 ms and 85.2 Mbps / p95 141 ms, with zero shaper drops and exact payload verification.
  At C (120 ms / 5% forward loss), default relay fails exact delivery 0/3 (about 94-95% delivery) because occasional random
  losses are not recovered without FEC; its 79.6 Mbps partial goodput must not be quoted as a valid result.
- **FEC fixes loss but needs wire-rate headroom.** `-fec` on both ends at 90 Mbps validly recovers all losses in 2/3 C runs
  (83.8 and 83.4 Mbps; p95 182/206 ms), while r3 hits 2,928 forward queue drops (FEC repair overhead against the 100 Mbps/1 MiB
  shaper) and ends incomplete (97.95% delivery, valid=false). Lowering application pacing to 80 Mbps with FEC gives 3/3 valid
  at C: 76.0 Mbps [73.8..76.2], p95 158 ms [134..209]. Even its r3 had 2,215 shaper queue drops on the wire, yet Tsubasa
  recovered every application datagram, so valid delivery is 100%. This is a real tuning trade-off: about 7-8 Mbps less
  goodput than the fastest valid FEC-on 90 Mbps reps buys 3/3 loss-safe exact delivery at 5% loss.
- **Do not compare hard-gate conclusions with Hysteria2/complete stacks.** In the same host/session Hysteria2 complete stack
  delivered 76.9/75.5/70.6 Mbps (A/B/C medians) with p95 about 542/603/1027 ms, valid and exact 9/9. Tsubasa relay-only paced
  numbers look higher at A/B and tuned C, but Tsubasa is a UDP-client-to-UDP-echo packet relay with no SOCKS5, TLS, TUN,
  TCP stream, or application proxy; Hysteria2 is a complete proxy doing a bulk TCP download. Different workload, stack, packet
  sizes, pacing and failure semantics: this table is a Tsubasa UDP transport speed reference only.
- **CPU is workload-inclusive and not directly comparable across rows.** Tsubasa rows are dominated by the FairBench
  per-datagram generator/receiver/echo harness (~115-133 s/GiB) plus loopback UDP process costs; Hysteria2's bulk TCP
  harness uses ~4-18 s/GiB. Even the endpoint+shaper subtotal (Tsubasa ~135-185 s/GiB vs Hysteria2 ~24-45 s/GiB) reflects
  packet-rate relay and small-datagram echo overhead, not an iso-workload protocol efficiency comparison. Windows CPU
  counters quantize these short windows; the complete process breakdown is in each JSON.
- **Limits:** one Windows 10 host, n=3 per main cell, tuned FEC block not interleaved with Hysteria2, no WAN path or real
  hardware shaping, no reverse-loss cell, no IPv6, no FEC tuning sweep beyond `-fec` + pacing, signature `.sig` not
  cryptographically verified, relay is packet mode only (release warning explicitly says not to judge Tsubasa TCP speed by
  `tsubasa-client/server`), and no full-stack Tsubasa result exists yet. Raw JSON, console log, driver and analyzer are kept
  under ignored `tmp/fair/tsubasa-matrix/` and `tmp/fair/`.

### 15.5 Full-stack runner templates (not executed)

Added C#-only, black-box runner JSON templates:

- `examples/tsubasa-udp-relay.{windows-amd64,linux-arm64}.runner.json` (default) and their `.fec.runner.json` variants.
- `examples/tsubasa-yamabiko-full-stack.linux-arm64.udp.runner.json` and `.faketcp.runner.json`.
- `examples/tsubasa-yamabiko-full-stack.windows-amd64.udp.runner.json` and `.faketcp.runner.json` (templates only).

Full-stack path: `yamabiko` proxy mode (`mode = "proxy"`, `exits = ["home=127.0.0.1:{proxyPort}"]`, local SOCKS5 on
`127.0.0.1:{socksPort}`, `transport` UDP or `faketcp-auto`) -> `{proxyPort}` shaped endpoint -> `tsubasa-tun -mode server
-tun-addr 10.9.0.1/24 -listen 127.0.0.1:{serverPort} -streams -transport udp|auto` (server env `TSUBASA_PASSWORD`) ->
TUN -> TCP exit target `{exitHost}:{targetPort}`. Passwords are supplied only as per-run environment values; the generated
`yamabiko.toml` contains no password line. Linux fakeTCP variant requires the server's `-transport auto`; Windows fakeTCP
additionally needs `WinDivert.dll` and `WinDivert64.sys` beside the executable (not bundled with Tsubasa or yamabiko and
never committed). TUN server requires root on Linux / Administrator on Windows.

**Checks performed today:** `yamabiko.exe -config <generated TOML> -check` returned exit 0 with environment password;
`tsubasa-tun.exe -mode server -tun-addr 10.9.0.1/24 -listen 127.0.0.1:<port> -streams -transport udp|auto -check` returned
exit 0 for both transports. Actual non-Administrator Windows TUN start attempt failed immediately with exact stderr:
`tsubasa-tun: open TUN (needs root on Linux and FreeBSD, Administrator on Windows): tun: create Wintun adapter "tsub0" (run as Administrator?): Access is denied.`
No TUN adapter or full-stack process was left behind; no full-stack Tsubasa result exists.

**Netem clarification for UDP tunnel runners:** `--transport-shape tcp-netem` is a historical option name. Its `prio` +
`u32` filters select IPv4 packets by destination/source server port and carry **no protocol selector**, so UDP packets using
that port (for example a Tsubasa/yamabiko UDP tunnel) are shaped along with TCP. SOCKS5 and exit-target ports stay direct.
Inside the netns, `--netem-address <non-loopback-ipv4>` creates the `lfair0` dummy target that `{exitHost}` resolves to; the
TUN server and its stream exit run in the same netns. Kernel netem softirq CPU is excluded from totals (reported in
`netem.limitation`), and netem loss uses the kernel PRNG, not `--seed`. A1 Linux validation of TUN-to-dummy-exit routing,
real TLS/TCP yamabiko setup, and root-required fakeTCP is still pending; do not report these templates as results.

Example Linux/udp runner invocation (not yet run; requires root and ignored arm64 binaries under `tmp/fair/upstream`):

```bash
sudo dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy \
  --transport-shape tcp-netem --netem-address <non-loopback-ipv4> \
  --runner tests/Lingran.FairBench/examples/tsubasa-yamabiko-full-stack.linux-arm64.udp.runner.json \
  --upstream-dir tmp/fair/upstream --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 \
  --rtt-ms 120 --loss-pct 5 --mbps 100 --queue-kib 1024 --timeout-seconds 150 \
  --label tsubasa-full-120-5-100-r1 --out tmp/fair/tsubasa-matrix/tsubasa-full-120-5-100-r1.json
```

For the fakeTCP variant replace `.udp.runner.json` with `.faketcp.runner.json`; both ends require root (Linux) and the
server uses `-transport auto`. Windows templates document the equivalent Administrator + WinDivert prerequisites; Windows
has no `tcp-netem` path in FairBench. No full-stack Tsubasa result has been produced on either platform.

### 15.6 Reproduction

```bash
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm udp-relay \
  --runner tests/Lingran.FairBench/examples/tsubasa-udp-relay.windows-amd64.fec.runner.json \
  --upstream-dir tmp/fair/upstream --bytes-mib 32 --warmup-mib 8 --datagram-bytes 1200 \
  --send-rate-mbps 80 --seed 1 --rtt-ms 120 --loss-pct 5 --mbps 100 --queue-kib 1024 \
  --timeout-seconds 60 --label tsubasa-C-100-120-5-r1-fec-pace80 \
  --out tmp/fair/tsubasa-matrix/tsubasa-C-100-120-5-r1-fec-pace80.json
```

Set `LINGRAN_FAIR_COMMIT` to the tested commit for raw reports. `dotnet test tests/Lingran.FairBench.Tests -c Release`
now includes datagram-header round-trip/rejection tests and committed Tsubasa relay/full-stack runner parsing tests (15 total).
All upstream binaries remain outside git; raw results and drivers remain in ignored `tmp/fair/`.
## 16. A1 Linux arm64 runbook (prepared 2027-01-01; A1 owned by t1-tls-tcp)

These commands are prepared for the A1 Linux arm64 owner (`t1-tls-tcp`); this branch did not access A1. Keep relay-only
rows (section 15, `--arm udp-relay`) in a separate table from complete-stack rows. Record binary hashes, runner argv, raw JSON
and logs for every run; a failed/hung/non-exact run is reported as a failure, not a throughput number.

### 16.1 StreamCoreV1 complete product stack (portable TLS auto on Win10; Linux platform/portable)

Runner variants now committed (all C# FairBench JSON; `multiEndpoint: true`; both binaries accept `{streamcoreRateArgs}`):

- `examples/streamcore-v1.product.windows-amd64.runner.json` — Windows auto (`tlsBackend` omitted; Win10 resolves portable).
- `examples/streamcore-v1.product.linux-arm64.runner.json` — Linux auto (`tlsBackend` omitted; resolves platform).
- `examples/streamcore-v1.product.linux-arm64.platform.runner.json` — explicit `"tlsBackend": "platform"` on both sides.
- `examples/streamcore-v1.product.linux-arm64.portable.runner.json` — explicit `"tlsBackend": "portable"` (pure C# TLS 1.3) on both sides.

Stage Linux arm64 product binaries self-contained into ignored `tmp/fair/streamcore-product-linux/` from a commit that
contains fe27e207 (portable TLS) and record exe SHA-256s. On A1 the dotnet path is `/home/ubuntu/dotnet-sdk11/dotnet`:

```bash
dotnet publish src/Lingran.Cli/Lingran.Cli.csproj -c Release -r linux-arm64 --self-contained true \
  -p:NuGetAudit=false -p:PublishReadyToRun=false -p:DebugType=none -o tmp/fair/streamcore-product-linux/cli
dotnet publish src/Lingran.ServerHost/Lingran.ServerHost.csproj -c Release -r linux-arm64 --self-contained true \
  -p:NuGetAudit=false -p:PublishReadyToRun=false -p:DebugType=none -o tmp/fair/streamcore-product-linux/server
sha256sum tmp/fair/streamcore-product-linux/cli/lingran tmp/fair/streamcore-product-linux/server/Lingran.ServerHost
```

Default/fate StreamCoreV1 complete-stack command (userspace UDP shaper, `--multi-endpoint` is enabled by the runner;
the shaper process is counted in CPU):

```bash
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy \
  --runner tests/Lingran.FairBench/examples/streamcore-v1.product.linux-arm64.runner.json \
  --upstream-dir tmp/fair/streamcore-product-linux \
  --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 \
  --rtt-ms 20 --loss-pct 0 --mbps 100 --queue-kib 1024 --timeout-seconds 180 \
  --label scv1-fate-100-20-0-r1 --out tmp/fair/a1-scv1/scv1-fate-100-20-0-r1.json
```

Tuned rate-control variants: append `--streamcore-rate-control bbr` for BBR, or `--streamcore-rate-control brutal
--streamcore-rate-mbps <rate>` for a declared fixed rate (for example 90 Mbps inside a 100 Mbps cap; brutal requires a
finite positive rate). These options require a runner whose args contain `{streamcoreRateArgs}` (all StreamCoreV1 variants
do); they are rejected for non-StreamCore runners. To test the pure C# backend on Linux swap the runner path to
`.portable.runner.json`; `.platform.runner.json` is explicit native SslStream. `auto` on Linux resolves platform. Use
the same cells and alternating arm order as Hysteria2 (A 100/20/0, B 100/120/0, C 100/120/5; 3 reps, seed=rep; keep
Hysteria2 v2.14.1 `examples/hysteria2.linux-arm64.runner.json` with declared bandwidth and the same UDP shaper). Every
row must report `valid=true`, exact bytes and matching SHA before comparison. Hysteria2 is a complete stack; raw
`--arm streamcore` engine diagnostics are never placed in this table.

**Windows StreamCoreV1 complete-stack smoke (this branch, 2027-01-01):** binaries published self-contained win-x64 from
fe27e207 product sources into ignored `tmp/fair/streamcore-product/` (`lingran.exe` SHA-256
`81690fbe3f7b4f9defc9273038c96174f047a5039c98e4d026d8595138ae1c43`; `Lingran.ServerHost.exe` SHA-256
`d9848a60eca7ba8cf80d8bab3b3d8b031fb3b3a973a9a9b3005d486cbef31ce5`). Runner `streamcore-v1.product.windows-amd64.runner.json`,
100 Mbps shaper, RTT 20 ms, 0% loss, 1 MiB queue, 16 MiB total / 4 MiB warmup, seed 1, 64 KiB chunks, auto backend:
**`valid=true`, 44.239 Mbps, p95 chunk latency 1808.97 ms, total CPU 84.00 s/GiB** (endpoint 74.67 + shaper 5.33 +
harness 4.00), 16,777,216/16,777,216 bytes exact, receiver/canonical SHA-256
`fac9551d34247bcce5ddd3ea59c084218b09cdca7f50afc13d4ee8d80e2e565c`; server log `carrier: StreamCoreV1`, `tls=TLS 1.3`,
`tlsBackend=auto`, client `exit: edge-a state=Connected carrier=StreamCoreV1 health=Healthy`. `multiEndpoint=true`; shaper
forward 12,538 packets / 17,657,224 bytes, random loss 0, queue drops 0; reverse 344 packets. Raw JSON: ignored
`tmp/fair/product-matrix/streamcore-v1-win-auto-smoke.json`. This is **one short smoke proving the complete Windows
portable-TLS product path works end to end**, not a matrix or gate result; the 44.2 Mbps rate and 1.8 s p95 on 16/4 MiB
indicate pacing/window warmup costs that need the A1 32/8 MiB repeated measurements to quantify.

### 16.2 Tsubasa v314.72 on A1 (relay-only and complete-stack rows kept separate)

Stage official unmodified Linux arm64 binaries under ignored `tmp/fair/upstream/tsubasa-v314.72/linux-arm64/` and
`tmp/fair/upstream/yamabiko-v314.72/linux-arm64/` (paths expected by the runners are relative to `--upstream-dir tmp/fair/upstream`;
archive SHA-256s in section 15.1).

**Relay-only reference (separate table):** `examples/tsubasa-udp-relay.linux-arm64.runner.json` (default) or
`examples/tsubasa-udp-relay.linux-arm64.fec.runner.json` (`-fec` on both ends):

```bash
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm udp-relay \
  --runner tests/Lingran.FairBench/examples/tsubasa-udp-relay.linux-arm64.fec.runner.json \
  --upstream-dir tmp/fair/upstream --bytes-mib 32 --warmup-mib 8 --datagram-bytes 1200 \
  --send-rate-mbps 80 --seed 1 --rtt-ms 120 --loss-pct 5 --mbps 100 --queue-kib 1024 \
  --timeout-seconds 60 --label tsubasa-relay-C-100-120-5-r1 --out tmp/fair/a1-tsubasa/tsubasa-relay-C-100-120-5-r1.json
```

Use `--send-rate-mbps 90` for the default/FEC paced-90 rows (FEC off fails exact delivery at 5% loss; see section 15), and
`--send-rate-mbps 80` with `.fec` for the tuned loss-safe variant. This is relay-only UDP echo; never put it in the same
table as StreamCoreV1/Hysteria2/T1/Xray complete stacks.

**Complete-stack TUN runner (root required; not executed yet):** `examples/tsubasa-yamabiko-full-stack.linux-arm64.udp.runner.json`
(UDP) or `.faketcp.runner.json` (yamabiko `faketcp-auto`, server `-transport auto`):

```bash
sudo dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy \
  --transport-shape tcp-netem --netem-address <non-loopback-ipv4> \
  --runner tests/Lingran.FairBench/examples/tsubasa-yamabiko-full-stack.linux-arm64.udp.runner.json \
  --upstream-dir tmp/fair/upstream --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 \
  --rtt-ms 120 --loss-pct 5 --mbps 100 --queue-kib 1024 --timeout-seconds 150 \
  --label tsubasa-full-C-100-120-5-r1 --out tmp/fair/a1-tsubasa/tsubasa-full-C-100-120-5-r1.json
```

The server is `tsubasa-tun -mode server -tun-addr 10.9.0.1/24 -listen 127.0.0.1:{serverPort} -streams -transport udp` (or
`auto` for fakeTCP); yamabiko runs proxy mode on local SOCKS5. `tcp-netem` filters ports without a protocol selector, so
the UDP tunnel port is shaped. First validate inside the netns that the TUN server can reach `{exitHost}` (the `lfair0`
dummy from `--netem-address`) and that root can create the TUN device in the namespace; kernel netem softirq CPU is
excluded from totals and kernel PRNG loss is not `--seed`-controlled. If TUN-to-dummy routing fails, record the exact error
and do not report a throughput; report the blocker to FairBench owner. Compare only against other complete stacks under
the same kernel-netem method, with that CPU caveat.

### 16.3 T1 and Xray VLESS/REALITY on A1

- **T1:** `examples/t1.product.linux-arm64.runner.json`, staged T1 product binaries in `tmp/fair/t1-product` (CLI/ServerHost
  linux-arm64), command in section 12 with `--transport-shape tcp-netem --netem-address <non-loopback-ipv4>`; t1-tls-tcp
  already ran A1 T1/Xray cells (docs `docs/en/tls-tcp.md`). Keep the same cells and alternating order for any rerun.
- **Xray VLESS/REALITY:** `examples/xray-vless-reality.linux-arm64.runner.json`, official xray executable under
  `tmp/fair/upstream/xray-v26.12.31/linux-arm64/xray` (SHA-256 in section 10), command:

```bash
sudo dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy \
  --transport-shape tcp-netem --netem-address <non-loopback-ipv4> \
  --runner tests/Lingran.FairBench/examples/xray-vless-reality.linux-arm64.runner.json \
  --upstream-dir tmp/fair/upstream/xray-v26.12.31 --bytes-mib 32 --warmup-mib 8 --chunk-kib 64 --seed 1 \
  --rtt-ms 120 --loss-pct 1 --mbps 100 --queue-kib 1024 --timeout-seconds 180 \
  --label xray-C-100-120-1-r1 --out tmp/fair/a1-xray/xray-C-100-120-1-r1.json
```

  **REALITY destination caveat:** the runner's REALITY server `dest`/client `serverName` use a public TLS host; FairBench's
  default isolated netns has no external route/DNS, so Xray REALITY handshake times out there (documented in
  `docs/en/tls-tcp.md`). The A1 comparison already used a dedicated namespace with veth+NAT/DNS for REALITY destination
  handshakes and ran FairBench's inner tc commands (payload on loopback; destination handshake unshaped). Use that routed
  namespace/inner-mode procedure for Xray; do not report an isolated-netns timeout as a protocol throughput failure. T1 and
  Xray rows are both kernel-netem; keep their CPU totals separate from userspace-UDP-shaper totals.

### 16.4 Suggested order for t1-tls-tcp (A1 owner)

1. StreamCoreV1 complete stack: validate one short 8/2 MiB portable or auto run, then run A/B/C with the same UDP shaper and
   alternating order against Hysteria2 v2.14.1 for default fate; if valid, add tuned BBR and brutal runs (3 reps, seeds 1-3).
2. Tsubasa full-stack UDP inside `tcp-netem` netns (validate TUN-to-dummy exit and root inside netns first); then fakeTCP if
   root and UDP variant pass. Keep Tsubasa relay-only (section 16.2 top) in a separate table.
3. Reuse the T1/Xray routed-namespace method for any additional T1/Xray rows; do not mix CPU totals across shaping modes.
4. Save every raw JSON/log under ignored `tmp/fair/a1-*` and return them for the final consolidated report.

## 17. T2 fake-TCP / auto-switch benchmark adapter (prepared 2027-01-01; experiment entry pending)

Lead/user fixed T2 as a TCP-target carrier in the stack `StreamCoreV1 (UDP) -> FastTCP (fake-TCP) -> T1`,
with goodput-based automatic switching/failback between UDP and fake-TCP. `t2-fasttcp` reports that the FastTCP
experiment entry is not wired into the product CLI yet: its planned entry is `Lingran.FastTcp.Experiment` with Linux
TUN server/client in an isolated netns/veth+TUN (root or preset netns) and a Windows WinDivert experimental path
(operator-supplied `WinDivert.dll`/`WinDivert64.sys` beside the exe plus an elevated Administrator token). The shared
switch core only switches new flows; observations come from runner stats JSON plus explicit log markers.
`t2-fasttcp` further clarified that the current slice is an isolated echo/cover/TLS1.3+TS1Q lab harness (not the
product CLI/SOCKS entry yet), still being validated on `172.16.0.137`, and that its carrier experiment requires a
runner-created isolated netns/veth/TUN topology (two netns each with TUN + veth, or an existing root host topology);
it cannot run inside FairBench's default lo+dummy netns. The generic runner-owned shaping metadata below was added for
that workflow. No T2
throughput, switch, fallback or gate result exists yet and no T2 number belongs in a comparison table until its
executable slice runs through this adapter.

FairBench keeps `--arm proxy` as a black-box driver for any runner exposing a standard SOCKS5 listener and TCP echo
target: it still validates exact bytes and SHA-256 for every arm, and accounts endpoint + shaper + harness CPU as in
sections 2-3. The adapter below reads everything runner-specific from a runner JSON so no C# change is needed when
`t2-fasttcp` publishes its entry.

### 17.1 Generic runner adapter schema

| Runner JSON field | Behaviour |
| :--- | :--- |
| `server` / `client` | Arbitrary executable, args, env, `readyLog`/`readyLogs` plus new `readyRegexes` (one .NET regex matched per output line) and `readyTimeoutSeconds`; `readyTcp` still waits for the SOCKS5 port. `stopLine` is sent on stdin before kill (for example `exit`) with `stopTimeoutSeconds` so runner stats can flush. |
| `setup` | List of `{exe, args, env, timeoutSeconds}` commands run before shaper/server/client. A launch error, timeout or non-zero exit is fatal and no throughput is reported. |
| `cleanup` | Same command shape run after server/client stop, including on failed runs (for example `ip netns del`). Failures are recorded in `runnerAux.cleanupErrors` and never hide or replace the transfer result. |
| `triggers` | List of `{label, atSeconds, exe, args, env, required, timeoutSeconds}` commands launched at `atSeconds` after the first measured application write starts, while the flow is active (for example a tc change or runner-provided switch control). Each result records scheduled/invoked time, duration, exit code, timeout and log path. A required trigger failure invalidates the run; optional failures are recorded. |
| `observations.client` / `observations.server` | List of `{name, pattern, regex, ignoreCase, required}` watches over timestamped captured logs. Each match records count, first/last elapsed ms and line occurrences (up to 200 per pattern, then `truncated`). Any missing required watch invalidates the run. |
| `stats` | `clientPath` and `serverPath` (placeholders allowed), `waitSeconds`, `fields` mapping output names to dotted/bracket JSON paths (for example `session.carrier`, `session.transitions[0].to`), and `requiredFields`. The report keeps each raw JSON, mapped values, SHA-256 and missing-field list; a required field missing from both client and server invalidates the run. |
| `evidenceFiles` | Additional runner-produced files captured after cleanup: JSON is embedded, text up to 1 MiB is included, binary files get length/SHA-256 only. |
| `shaping` | Runner-owned external shaping/topology declaration: `{owner: "runner"|"none", kind, shaped, topology, description, commands, limitations, kernelSoftirqCpuExcluded, cpuAccounting}`. When `shaped=true` validation requires `owner=runner`, non-empty `kind`/`topology`/`commands`, explicit `kernelSoftirqCpuExcluded` true/false and a non-empty `cpuAccounting` note; it also requires `--transport-shape none` and rejects combining it with FairBench's own UDP shaper or `tcp-netem` (no double shaping). Raw report then sets `config.shaped=true`, `config.shapingOwner=runner:<kind>`, `config.fairbenchShapingActive=false`, keeps `config.shaper`/`config.netem` null and adds top-level `runnerShaping` with declared and placeholder-resolved commands, limitations, `processCpuNote` and `kernelSoftirqCpuExcluded`; `cpu.accounting` appends the declared softirq/CPU caveat. Actual setup/trigger/cleanup command processes and logs remain in `runnerAux`/`evidenceFiles`; inspect them and tc state before citing a shaped result. |
| placeholders | Existing tokens plus `{reverseLossPct}`, `{queueKiB}`, `{halfRttMs}`, `{netemQueuePackets}`, `{netns}` (current isolated netns name in inner `tcp-netem` mode), `{transportShape}`. Commands and env values are substituted; env values are never written to the report, only env names. |

The raw report adds top-level `runnerAux` (`setup`, `cleanup`, `cleanupErrors`, `triggers`, `triggerErrors`),
`observations` (`client`/`server` match arrays), `runnerStats` (raw + mapped) and `evidenceFiles`; existing report
fields are unchanged. `observations`/`stats`/`evidenceFiles` stay empty/null for non-`proxy` arms.

### 17.2 T2 templates and measurement plan

- `examples/t2-fasttcp.template.linux-x64.runner.json` and
  `examples/t2-fasttcp.template.windows-amd64.runner.json` are schema templates, **not runnable runners**: every
  executable, arg, readiness regex, stats path, stats field path and shaping metadata begins with `REPLACE_WITH_`.
  They document Linux root netns/veth/TUN setup+cleanup with `shaping.shaped=true` runner-owned tc-netem metadata,
  Windows elevated WinDivert prerequisites with `shaping.shaped=false` by default, regex readiness, stats field mapping
  for `carrier/state/goodputMbps/loss/retrans/srttMs/cwndBytes/upstreamBytes/downstreamBytes/selectionReason/transitions`,
  required switch/failback log watches, trigger and evidence-file capture. Tests load both templates and verify the
  generic adapter schema; they do not claim a T2 entry exists.
- Linux is the primary shaped path: use root with a dedicated netns/veth/TUN topology and tc-netem (kernel softirq
  CPU excluded from process totals and recorded as such; kernel netem loss is not seed-controlled; payload seed only
  controls bytes). When FairBench's own `--transport-shape tcp-netem` netns is sufficient, use it so tc commands and
  qdisc teardown are recorded in `netem`; when the runner must own a veth+TUN namespace topology, keep setup/cleanup/
  trigger commands in the runner and state that shaping is runner-owned and kernel CPU is excluded. Do not mix
  kernel-netem rows with userspace UDP-shaper rows in one CPU comparison.
- Windows requires an elevated Administrator token and operator-supplied WinDivert 2.2.2 x64 files outside git; the
  recorded local host is non-elevated (`WinDivertOpen` fails with Win32 error 5) and no WinDivert path was run. The
  template is for an elevated operator; an unshaped loopback Windows run is not constrained-path or gate evidence.
- Switch/failback method once the entry lands: because the shared core switches new flows, exercise it with a sequence
  of complete flows/runs under controlled conditions - UDP-favorable baseline (both carriers available), UDP-degraded
  condition that should make the next flow select fake-TCP, then UDP-restored condition that should make a later new
  flow fail back to UDP. Keep the same runner, payload size/warmup/chunks, seed policy, shaping definition and
  alternating order across arms and repetitions; record per-run `carrier`, `selectionReason`, `transitions`, required
  switch/failback log occurrences, exact bytes/SHA-256, goodput, p95 and CPU in raw JSON. Report transitions across
  runs explicitly as a sequence; do not claim in-flow switching when only new flows switch, and do not present
  synthetic trigger log lines as T2 protocol evidence.
- Local adapter validation only: an ignored scratch dummy SOCKS5 runner in `tmp/t2-adapter-smoke` (not T2, not
  committed) was driven through `--arm proxy --transport-shape none` with setup/cleanup flags, regex readiness, two
  scheduled triggers, required switch/failback observations, nested stats mapping, `stopLine` flush and evidence
  capture. Raw `tmp/t2-adapter-smoke/result.json` had `valid=true`, exact 8,388,608 bytes and SHA-256 match, mapped
  stats and both trigger/observation events. A second scratch runner declaring `shaping` metadata produced
  `config.shaped=true`, `shapingOwner=runner:tc-netem`, placeholder-resolved command text, `runnerShaping` and the
  appended CPU caveat; combining that runner with `--transport-shape udp` was rejected as double shaping. This
  validates the adapter/metadata mechanics only, not FastTCP or any real shaping.
- `t2-fasttcp` will send the exact command/args/JSON schema with its first runnable slice; the templates will then be
  replaced by concrete runner JSONs and no C# changes should be required unless a requested feature is missing.

### 17.3 Same-host T2/Xray/T1/Tsubasa matrix recipe and staging bundle (prepared 2027-01-01; not run)

**Staging bundle (ignored, never committed).** The cached Linux x64 upstream artifacts were re-hashed and copied to
`C:/Codes/Lingran/tmp/t2-staging/upstream/`; the machine-readable list is
`C:/Codes/Lingran/tmp/t2-staging/manifest.json` (paths, sizes, SHA-256, archive provenance/licence, expected
`--upstream-dir`). Contents: `hysteria-linux-amd64` (under `upstream/`), `xray-v26.12.31/linux-64/xray` (pass
`--upstream-dir .../upstream/xray-v26.12.31`), `tsubasa-v314.72/linux-amd64/tsubasa-314.72-linux-amd64/{tsubasa-server,
tsubasa-client,tsubasa-tun,tsubasa-middle}`, `yamabiko-v314.72/linux-amd64/yamabiko-314.72-linux-amd64/yamabiko`,
and licence/checksum files. Exact hashes match section 18.1 and the official checksum files:
`hysteria-linux-amd64` 25,333,920 B `365d2ad2...200115`; `xray` 36,991,100 B `ef3092f3...cb8d956` (archive
17,227,484 B `0bbcb820...2b6dd`, `.dgst` SHA2-256 match); `tsubasa-tun` 15,925,408 B `0e0050f4...2045516`
(archive 23,557,397 B `bcc472db...8cba02`, official `SHA256SUMS-314.72` match); `yamabiko` 19,755,168 B
`06a9cef5...aeb2c28a` (archive 8,341,992 B `d726ba16...d7cda`, official match). Tsubasa `.sig` remains not
cryptographically verified (no pinned release key; PolyForm Noncommercial 1.0.0).
On the target host run `chmod +x` on staged executables and record `sha256sum`; stage the FairBench build and the
self-contained product binaries built from the exact commit under test separately (T1/StreamCore `cli/lingran` +
`server/Lingran.ServerHost`, plus T2 lab executables from t2-fasttcp once delivered; record their SHA-256 in raw JSON).

**Rules for any T2 vs T1/Xray/Tsubasa row:**

1. **Same host, build and conditions:** Linux x64 host `172.16.0.137` (only after t2-fasttcp finishes its fix and the
   lead coordinates access), root required for TUN/netns/tc. Record uname/kernel, CPU count, commit, FairBench build,
   every binary version/SHA-256 and raw JSON. T2's current entry is the `Lingran.FastTcp.Experiment` lab harness (not a
   product CLI/SOCKS stack); label it `T2 lab` and keep it separate from complete T1/Xray/Tsubasa rows. Do not claim
   T2 product parity until a real product entry exists. Do not mix raw engine diagnostics or relay-only rows into this table.
2. **Workload parity:** match direction, flow count and concurrency. T2's first lab check was 4-flow ~202 Mbps;
   if its harness drives 4 concurrent flows while a baseline runner drives one FairBench bulk flow, the numbers are
   not comparable - either configure the same flow count/direction for every arm or keep T2 lab in a separate
   diagnostic table. Record chunks/payload bytes, total and warmup (baseline 32+8 MiB; long-run 128+8 and 256+8 MiB
   for T2/T1/Xray/Tsubasa arms that support bulk transfer), fixed payload seed, and per-run exact bytes/SHA-256.
3. **Profiles (3 reps each, seed = rep 1,2,3, alternating or rotating arm order by rep; report median and [min..max]):**
   0% reference rows are reported separately and are not 1%/5% acceptance rows. Reference: R0-20 100 Mbps / 20 ms / 0%,
   R0-120 100 Mbps / 120 ms / 0%. **Priority loss rows:** L1-20 100 Mbps / 20 ms / 1% forward, L1-120 100 Mbps /
   120 ms / 1% forward, L5-20 100 Mbps / 20 ms / 5% forward, L5-120 100 Mbps / 120 ms / 5% forward; optional
   bidirectional variants add `--reverse-loss-pct 1` or `5` and are reported as separate rows. Optional capacity
   P4 500 Mbps / 20 ms / 0%. Use the same forward/reverse definition for both arms; for baseline tcp-netem arms use
   the same packet-level tc netem parameters (delay RTT/2 each way, rate, loss, queue derived from queue-kib) and
   record the exact commands. Never compare a shaped arm against an unshaped one. For every StreamCore row,
   `RateControlMode` and `BrutalRateMbps` are required fields (default Fate when flags are omitted, brutal requires
   `--streamcore-rate-control brutal --streamcore-rate-mbps <rate>`); never mix Fate/default and Brutal100 rows.
   See section 22 and `examples/loss-priority.matrix-recipe.json` for the machine-readable profile/arm manifest.
4. **Topology and runner-owned shaping:** T2 Linux requires a runner-created isolated netns/veth/TUN topology
   (two namespaces each with TUN plus veth; root or preset netns). Declare it in the runner JSON `shaping` block:
   `owner=runner`, `kind=tc-netem`, `shaped=true`, nonempty `topology`, `commands` (resolved tc commands),
   `limitations`, explicit `kernelSoftirqCpuExcluded=true`, and `cpuAccounting`. Invoke FairBench with
   `--transport-shape none` so shaping is never applied twice; setup/trigger/cleanup failures are invalid (`required`
   triggers), and tc/setup output logs are captured as evidence. For T1/Xray/Tsubasa, use FairBench's own
   `--transport-shape tcp-netem` where its isolated lo+dummy netns is sufficient (and it records `netem` commands),
   or the same routed veth+NAT namespace recipe from section 16.3 for Xray REALITY. If a baseline is forced to use a
   different shaping owner/topology than T2, keep CPU rows separate and state the difference; do not silently mix
   userspace UDP-shaper, kernel-netem and TUN/tc rows in one CPU comparison.
5. **Metrics and validity:** every included row must have `valid=true`, exact total bytes and matching sender/
   receiver/canonical SHA-256 (T2 lab stats must expose equivalent exactness evidence; otherwise mark diagnostic and
   not comparable). Record throughput (official app goodput and, once available on the build, the additive
   `--steady-state --steady-state-skip-percent 10` postWarmup/tail fields from the FairBench audit section), p95,
   CPU-s/GiB. CPU accounting: endpoint TUN/proxy/client/server processes included via process counters; FairBench
   harness and userspace shaper included when present; runner setup/cleanup/tc command CPU is recorded under
   `runnerAux`/evidence and is not in the endpoint totals; **kernel tc netem/TUN softirq CPU is excluded** when
   `kernelSoftirqCpuExcluded=true` and must be stated alongside every CPU number. Do not pair auxiliary goodput
   with official-window CPU-s/GiB. Kernel netem random loss is not seed-controlled; `--seed` controls only the
   deterministic application payload (and userspace UDP shaper loss), stated in raw JSON.
6. **Switch/failback (T2 auto-switch):** the shared core only switches new flows, so exercise a sequence of three
   complete flows/runs per rep: UDP-favorable baseline (both carriers available) -> UDP-degraded condition that
   should select fake-TCP for the next flow -> UDP-restored condition that should fail back for a later new flow.
   Record per-run `carrier`, `selectionReason`, `transitions`, required observation counts and stats JSON fields;
   report the transition sequence across runs, never claim in-flow switching; synthetic trigger log lines are not
   T2 protocol evidence. Waiting for t2-fasttcp to supply the concrete experiment exe/args/fixtures/ready markers/
   stats JSON/trigger/cleanup commands; the committed templates remain placeholders and must not be guessed.
7. **Pending gate blockers:** T2's first shared-TunnelCore lab run reached ~202 Mbps with 4 flows but had an
   unexplained server-side retransmission anomaly; wait for the t2-fasttcp fix and its exact runner keys before
   running. Do not occupy 172.16.0.137 or A1 from this branch; the audit worktree (v1/agent/fair-window-audit) holds
   the FairBench steady-state window changes and must be built/cherry-picked into the runner used for long runs.

## 18. Linux x64 baseline runners (prepared 2027-01-01; not yet executed on a Linux x64 host)

The current Windows 10 x64 workstation has no WSL distribution installed (`wsl -l -v` reports none), so these
Linux x64 variants are prepared and schema-tested only; the A1 host is arm64. Binaries were fetched from official
releases into ignored `tmp/fair/upstream` only and are not committed.

### 18.1 Provenance (Linux x64, ignored tmp)

| Artifact | Size bytes | SHA-256 | Verification / licence |
| :--- | ---: | :--- | :--- |
| Hysteria2 v2.14.1 `hysteria-linux-amd64` | 25,333,920 | `365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115` | Matches GitHub release asset `digest` sha256; MIT. Executable staged as `tmp/fair/upstream/hysteria-linux-amd64`. |
| Tsubasa v314.72 `tsubasa-314.72-linux-amd64.tar.gz` | 23,557,397 | `bcc472dbf219d10934611d89e6c391d8be172ca5b1e88cf2ae5b0167898cba02` | Matches official `SHA256SUMS-314.72`; PolyForm Noncommercial 1.0.0; `.sig` not cryptographically verified (no pinned key). Extracted `tsubasa-server` `373ea9b41bc94bbd0ab349a31ad4a63bf9b5cddc29b516a759d4914fec38dfde`, `tsubasa-client` `a9e0d6c5d74b13c6457c6097dff7de2cea46b5d02e14e6a1ada27def2d99068a`, `tsubasa-tun` `0e0050f44e5df0a01595f2828bcee67e5fff874399ddbacb3eeea59952045516`. |
| Yamabiko v314.72 `yamabiko-314.72-linux-amd64.tar.gz` | 8,341,992 | `d726ba16d3a061c1724cf2051f36516e440137969aedad9ede237584da6d7cda` | Matches official `SHA256SUMS-314.72`; extracted `yamabiko` `06a9cef53e296c5d24dcf3a2c47a286ce38ca027c0f3e00e21fb8f0caeb2c28a`. |
| Xray-core v26.12.31 `Xray-linux-64.zip` | 17,227,484 | `0bbcb82064445b3bac014f36769a5edb0450572648663980b37348c4ecd2b6dd` | Matches official `.dgst` SHA2-256; MPL 2.0; extracted `xray` `ef3092f3fd22a027102a4bada7119a5e4741f8eccc3f182be44d30490cb8d956`. |

### 18.2 Added runners

- Hysteria2: `examples/hysteria2.linux-amd64.runner.json` (exe `hysteria-linux-amd64` under `tmp/fair/upstream`).
- Xray VLESS/REALITY: `examples/xray-vless-reality.linux-x64.runner.json` (exe `linux-64/xray` under
  `tmp/fair/upstream/xray-v26.12.31`; REALITY routed-namespace caveat from section 16.3 still applies).
- T1: `examples/t1.product.linux-x64.runner.json`; StreamCoreV1: `examples/streamcore-v1.product.linux-x64.runner.json`,
  `.platform`, `.portable`; Tsubasa relay-only: `examples/tsubasa-udp-relay.linux-amd64.runner.json` and `.fec`;
  Tsubasa full-stack templates: `examples/tsubasa-yamabiko-full-stack.linux-amd64.{udp,faketcp}.runner.json`
  (Tsubasa/Yamabiko extracted under `tmp/fair/upstream/{tsubasa,yamabiko}-v314.72/linux-amd64/...`).
- Linux x64 uses the same product publish commands as section 16 with `-r linux-x64` and a root Linux host for
  `tcp-netem`/TUN/full-stack Tsubasa; streamcore/T1 runners are product-host black boxes and do not require a
  separate x64 runner change beyond `--upstream-dir` staging. Relay-only Tsubasa rows remain separate from full stack.
- No Linux x64 matrix was executed here; do not report copied arm64 numbers as x64 results. A Linux x64 host must
  run the same cells and record its raw JSON/environment (`LINGRAN_FAIR_COMMIT`, uname/kernel, CPU count) before any
  x64 comparison is claimed.

## 19. FairBench test and schema check summary (this branch)

- `dotnet test tests/Lingran.FairBench.Tests/Lingran.FairBench.Tests.csproj -c Release` passes **24/24** including
  the generic log/observation evaluator, JSON field mapping, runner-owned shaping validation, T2 templates, Linux x64
  runner variants, steady-state window tests, the loss-priority matrix recipe test and all earlier shaper/PKI/udp-relay tests.
- No product binaries, upstream sources/binaries or generated benchmark outputs are tracked; all staged artifacts
  and raw logs stay under ignored `tmp/`.
## 20. Goodput-window fairness audit and auxiliary steady-state windows (2027-01-01)

### 20.1 Audit question and code path

`ChunkIo.UploadAsync` records each measured chunk's submit QPC immediately before `stream.WriteAsync`; the official
goodput window in `RunCommand` starts at that first measured submit and ends when the receiver completes the final
chunk. `ChunkIo.ReceiveAsync` records warmup-boundary completion separately. The numerator excludes all warmup bytes,
while the denominator includes any warmup bytes still queued in the sender/proxy/transport at that first measured
submit. This is intentional and documented in `config.goodputDefinition` ('any warmup backlog ahead of the first
measured chunk stays inside the window'). It is a valid submit-to-delivery measure of the measured portion, but it
is **not** a pure steady-state delivery-rate measure when the stack accepts a large warmup into deep buffers without
backpressure.

For a stack that accepts all `W` warmup bytes before the measured phase and then delivers continuously at true rate
`R`, the official value is bounded by `R * M / (M + W)` where `M = total - W`: the warmup drain occupies the window
but its bytes are not in the numerator. The bias is `W / (M + W)` in the ideal deep-buffer limit: 33.3% for 32+8 MiB,
6.25% for 128+8 MiB and 3.125% for 256+8 MiB (if those warmup bytes are still queued). A stack that paces or
backpressures warmup writes drains most of `W` before the first measured submit, so its same-run penalty is much
smaller. Raw StreamCore engine diagnostics are not comparable to complete stacks and are excluded from this audit.

### 20.2 A1 evidence reviewed (reported by speed-streamcore; not re-run on A1 by this audit)

A1 Linux arm64 (Ubuntu 26.04.1, 4 vCPU), 100 Mbps bidirectional shaper, 1 MiB queue, 64 KiB chunks, fixed seed, valid
byte-exact and SHA-256-matching product-stack runs. Long-run values below were supplied by the A1 owner; the
32+8 MiB Hysteria2 window/goodput triple was also read from local raw JSON in ignored `tmp/v1.0.0-run/reports/`.

| Total + warmup (MiB) | StreamCore official Mbps | StreamCore official x total/measured | Hysteria2 official Mbps |
|---|---:|---:|---:|
| 32 + 8 | 72.28 | 96.37 | 87.48 (2.301-2.302 s window) |
| 128 + 8 | 90.77 | 96.44 | 95.61 |
| 256 + 8 | 93.855 | 96.82 | 96.77 |

- **StreamCore:** the three official values all reconcile to ~96.4-96.8 Mbps after multiplying by `total/measured`.
  The 72.28 -> 90.77 -> 93.855 improvement with run length is therefore quantitatively explained by the fixed 8 MiB
  warmup drain being amortised over 24, 120 and 248 measured MiB, not by a slow steady-state rate. The reported
  32 MiB official windows were ~2.8 s, close to the ~2.85 s needed to deliver all 32 MiB at ~94 Mbps.
- **Warmup sweep at fixed 32 MiB total (A1 report to this audit):** StreamCore official goodput was
  92.62 / 83.98 / 72.28 Mbps for warmup 1 / 4 / 8 MiB - falling in proportion to `(32 - warmup) / 32`, the exact
  deep-buffer signature (ideal `R` ~95-96.5 Mbps). Hysteria2 was ~94.55 Mbps at 1 MiB warmup and 87.48 Mbps at 8 MiB
  warmup, i.e. much flatter for small warmup and a smaller drop at 8 MiB.
- **Hysteria2:** the same window definition also prices its residual warmup drain, but its declared-bandwidth,
  paced client blocks `WriteAsync` once its buffers fill, so most warmup is already delivered at the first measured
  submit. At 32+8 MiB, 24 MiB / 87.48 Mbps = 2.301 s versus a theoretical minimum of 2.013 s at 100 Mbps for 24 MiB
  of application payload alone (~0.288 s excess, before any wire overhead); with its observed wire/app ~1.03 the
  maximum application rate under the 100 Mbps shaper is ~97 Mbps, so its official understatement is at most roughly
  10%, not 25%. The 8 MiB-warmup drop (~94.55 -> 87.48) still shows a residual ~0.2 s effect.

**Conclusion.** Yes: at fixed total and warmup, the official window systematically disadvantages a deep-buffering,
un-drained-warmup stack such as StreamCoreV1. At 32+8 MiB the effect can be ~24-25%, enough to exaggerate the
StreamCore-vs-Hysteria2 gap (72.28 vs 87.48 is a 17.4% relative gap) compared with long runs. Hysteria2 is affected
by the same mathematical definition but far less in practice because its client paces/backpressures warmup. Official
256+8 MiB still has Hysteria2 slightly ahead (96.77 vs 93.855 Mbps, 3.0%), and that remaining 3.125% ideal
deep-buffer factor means the true steady-state ordering cannot be declared from the official numbers alone; a
corrected estimate (~96.8 Mbps for StreamCore) is a derivation, not a measurement. The gate needs the auxiliary
windows and long-run official numbers measured together, not a reinterpretation of the old official value.

### 20.2.1 Local Windows diagnostic cross-check (this audit, 2027-01-01; 1 rep per cell, not a gate matrix)

To validate the new switch on real complete stacks without touching A1, both product paths were run locally on Windows 10
(32 logical CPUs, .NET 11.0.1) through the FairBench 100 Mbps bidirectional UDP shaper, 20 ms RTT, 0% loss, 1 MiB
queue, 64 KiB chunks, seed 1, with `--steady-state --steady-state-skip-percent 10`. Hysteria2 was the official
v2.14.1 `hysteria-windows-amd64.exe` (SHA-256 `E7548E89...B84A`); StreamCoreV1 was a locally cached Windows
self-contained product build (`cli/lingran.exe` SHA-256 `33546788930F4804B57F3A35C502D2517F567E01520E999371BF7C8FD22BA47A`,
`server/Lingran.ServerHost.exe` SHA-256 `D4E06E679056F6586F09FACE3BCBDA905F12E02F2C3EBCC3A24CAC7E5F2D1DBD`).
All ten runs were valid with exact bytes and matching SHA-256. Raw JSON is in ignored `tmp/fair/local-steady/`.

| Stack / workload | Official Mbps | Official window s | postWarmup Mbps | tail Mbps | tail window s | warmup drain inside official window s |
|---|---:|---:|---:|---:|---:|---:|
| Hysteria2 32+1 MiB | 92.31 | 2.817 | 96.00 | 95.80 | 2.446 | 0.108 |
| Hysteria2 32+4 MiB | 83.89 | 2.800 | 93.62 | 93.76 | 2.259 | 0.291 |
| Hysteria2 32+8 MiB | 77.02 | 2.614 | 93.88 | 93.54 | 1.939 | 0.470 |
| Hysteria2 128+8 MiB | 87.74 | 11.473 | 91.63 | 91.70 | 9.880 | 0.487 |
| Hysteria2 256+8 MiB | 91.42 | 22.756 | 93.38 | 93.68 | 19.991 | 0.479 |
| StreamCoreV1 32+1 MiB | 62.56 | 4.157 | 65.58 | 67.30 | 3.482 | 0.191 |
| StreamCoreV1 32+4 MiB | 59.13 | 3.972 | 70.29 | 71.87 | 2.947 | 0.631 |
| StreamCoreV1 32+8 MiB | 57.30 | 3.513 | 77.26 | 78.80 | 2.302 | 0.908 |
| StreamCoreV1 128+8 MiB | 72.81 | 13.826 | 76.50 | 78.42 | 11.553 | 0.667 |
| StreamCoreV1 256+8 MiB | 81.56 | 25.507 | 84.63 | 85.20 | 21.980 | 0.925 |

Reading of this local diagnostic: (1) Hysteria2 is clearly affected by the same official-window definition at fixed
32 MiB total - its official goodput falls 92.31 -> 83.89 -> 77.02 Mbps as warmup grows 1 -> 4 -> 8 MiB while its
postWarmup/tail stay ~93.5-96 Mbps and its warmup drain grows 0.11 -> 0.47 s; (2) StreamCoreV1's warmup drain is about
twice as long at 8 MiB (0.91 s vs 0.47 s), so the official column penalises it more (57.30 official vs 78.80 tail);
(3) however, even after removing the warmup drain the local Windows StreamCore stack remains slower than Hysteria2
(tail 85.20 vs 93.68 Mbps at 256+8; 78.80 vs 93.54 at 32+8), and its auxiliary rate itself rises with warmup/length,
so local data shows both a real steady-state deficit and an additional short-window bias. These single-rep Windows
numbers are diagnostic validation of the switch, not a replacement for the A1 3-rep matrix or a gate conclusion.

### 20.3 Additive implementation (`--steady-state`)

`run` accepts `--steady-state` (flag) and optional `--steady-state-skip-percent N` (default 25, finite, 0 <= N < 100;
N > 0 requires the flag). Without the flag, official fields, validity rules, JSON schema and console output are
unchanged. With the flag, official fields are still computed exactly as before and the report adds:

- `result.steadyState.available` / `unavailableReason`, `requestedSkipPercent`, `totalChunks`, `warmupChunks`,
  `measuredChunks`, `skipMeasuredChunks`, `warmupDoneMinusFirstMeasuredSubmitSeconds` (signed),
  `warmupDrainInsideOfficialWindowSeconds` (positive part), `cpuAccounting`, `officialUnchanged`.
- `postWarmup`: the **drain-excluded window** - all measured bytes `M` divided by time from receiver completion of
  the last warmup chunk (warmup boundary) to receiver completion of the final chunk. It removes warmup backlog from
  the denominator and excludes warmup bytes from the numerator. Fields: `goodputMbps`, `windowSeconds`,
  `measuredBytes`, `windowStartTicks`, `windowEndTicks`, `startAfterChunkIndex`, `endChunkIndex`,
  `skippedMeasuredChunks`, `countedChunks`, `definition`.
- `tail`: the **trailing steady-state window** - discard `floor(measuredChunks * skipPercent / 100)` measured chunks
  (clamped to at most `measuredChunks - 1`), then count the remaining tail bytes divided by time from completion of
  the chunk immediately before the tail to final completion. It removes both warmup drain and the measured-prefix
  transient (slow start, initial queue fill). Same fields as `postWarmup`. For long runs prefer `--steady-state-skip-percent
  10` so the tail is at least 9x the discarded bytes.
- `config.steadyStateRequested`, `config.steadyStateSkipPercent`, `config.steadyStateDefinitions`; a second console
  line `FAIRBENCH_STEADY_STATE label=... arm=... post_warmup_mbps=... tail_mbps=... tail_window_s=... skip_percent=...`.
- Validation is unchanged: exact total bytes, sender/receiver/canonical SHA-256 and done/error/warmup flags still
  decide `valid`. Auxiliary windows are additive, derived from the same QPC submit/completion timestamps;
  unavailable/inconsistent timestamps produce `available=false` with a reason and never alter the official result.
  `result.chunkLatencyMs` (p95) remains the official per-chunk submit-to-completion latency over all measured chunks.

**Limits / anti-overclaim:** both auxiliary windows are receiver-read intervals. If the receiver app lags behind
incoming data so measured bytes are already buffered before a window boundary, a short window can read optimistic;
the tail discards bytes and counts fewer than `measuredBytes`; QPC chunk timestamps are only as precise as receiver
read-loop scheduling and chunk size (64 KiB). Auxiliary rates are **not** the official metric and are not a
replacement gate definition. CPU snapshots and `cpu.summary.*` remain on the official window (warmup-boundary
completion to final completion) and official `measuredBytes`; do **not** divide them by auxiliary bytes or report
CPU-s/GiB next to an auxiliary rate as if it were measured on that window. No per-window CPU snapshot is added.
Old reports cannot be retrofitted because they did not persist per-chunk completion timestamps or warmup-boundary
ticks; rerun with the flag.

### 20.4 Tests completed locally (Windows 10, .NET 11.0.1, no A1 use)

- Synthetic deep-buffer model (32 chunks total, 8 warmup, constant delivery rate): official goodput is 75% of the
  true rate, `postWarmup` and 25%-skip `tail` both recover 100% of the same rate; `warmupDrainInsideOfficialWindowSeconds`
  matches the queued warmup interval. This isolates the window arithmetic from protocol timing.
- Skip-percent/validation tests: floor rounding, clamping to leave at least one chunk, zero-skip equality with
  `postWarmup`, rejection of -0.1/100/NaN/Infinity, unavailable reasons for incomplete runs and mismatched boundary
  timestamps, and tail window/bytes arithmetic.
- End-to-end `--arm direct` loopback run (8+2 MiB, 64 KiB, seed 1): valid=true, byte-exact SHA, auxiliary fields
  present with expected chunk indices/counts; a second run without the flag has no steady-state keys and the same
  official `goodputDefinition`. Test suite: **23/23** passing in Release.
- **Not run here:** no A1 access (speed-streamcore owns it); no A1 Hysteria2/StreamCore auxiliary-window cross-check
  yet. Local Windows single-rep diagnostics are in section 20.2.1; the next A1 window should run the 3-rep recipe below.

### 20.5 Fair long-run / steady-state matrix recipe

1. **Scope:** complete product stacks only (e.g. StreamCoreV1 client/SOCKS5/TLS/TCP-exit server vs official
   Hysteria2 v2.14.1 client/server; later T1/Xray/T2/Tsubasa full-stack rows separately, never raw engines or
   relay-only rows). Same topology, same shaper owner and config, same direction (unidirectional upload plus a
   bidirectional cell if the product supports it), same destination payload/echo, same CPU attribution rules.
   For StreamCore rows the rate-control mode is part of the config identity: record `RateControlMode` and
   `BrutalRateMbps` (default Fate when flags are omitted; brutal requires `--streamcore-rate-control brutal
   --streamcore-rate-mbps <rate>`); never compare Fate/default rows with Brutal rows as one configuration.
2. **Workload:** 64 KiB chunks; same warmup for both arms in every cell. Minimum fair set: `32+8`, `128+8`, `256+8` MiB
   (optionally `512+8` if variance remains high). Keep 32+8 as the historical official continuation row; treat
   128+8/256+8 as the long-run official rows. Fixed seed = rep (1,2,3), 3 reps per arm/cell, arm order alternating
   by rep (A/B, B/A, A/B or A/B, B/A, B/A; record order in raw JSON). No cherry-picked reps; report median and
   [min..max] per arm/cell.
3. **Network cells (1 MiB queue, bidirectional 100 Mbps unless stated):** keep 0% reference cells separate from
   loss-priority acceptance cells. 0% reference: A 100 Mbps / RTT 20 ms / 0%, B 100 Mbps / RTT 120 ms / 0%. Loss
   priority: L1-20 100 Mbps / 20 ms / 1% forward, L1-120 100 Mbps / 120 ms / 1% forward, L5-20 100 Mbps / 20 ms /
   5% forward, L5-120 100 Mbps / 120 ms / 5% forward; optional bidirectional variants add `--reverse-loss-pct 1`
   or `5` and are separate rows; optional capacity 500 Mbps / 20 ms / 0%. For Linux tc-netem/TUN product paths use
   the same explicit runner-owned shaping metadata and keep kernel softirq excluded from process CPU totals
   consistently for both arms (state that exclusion). Full loss-priority matrix and commands: section 22.
4. **Always enable `--steady-state --steady-state-skip-percent 10`** (or justify another identical skip percent for
   both arms). Record official and auxiliary side by side: official goodput/window/p95/CPU-s per GiB;
   `postWarmup.goodputMbps`/window; `tail.goodputMbps`/window/counts; `warmupDrainInsideOfficialWindowSeconds`.
   Official `valid` plus exact bytes and SHA-256 must be true for every row included in any table. Report both
   official and auxiliary columns; never label auxiliary values as the official gate metric or pair them with
   official CPU-s/GiB. A gate claim requires the official long-run rows and auxiliary rows to agree in direction
   or an explicit discussion of the discrepancy.
5. **Warmup diagnostic (appendix, not the gate table):** at fixed total 32 MiB, sweep warmup 1/4/8/16 MiB in the
   same cell with the same arm order/3 reps. For a deep-buffer stack, official goodput should fall roughly as
   `(total - warmup) / total` while `postWarmup`/`tail` stay comparatively flat; a paced stack should be flatter in
   the official column. This validates the window diagnosis and must not be used to replace a gate row.
6. **Example A1 commands (only when the lead grants an A1 window; not run by this audit):**

```bash
# from the repo root on A1 after staging product binaries and Hysteria2 as in sections 16.1/16.2;
# set DOTNET_ROOT=/home/ubuntu/dotnet-sdk11 and use a FairBench build of this branch.
# No --streamcore-rate-control flag below means the default Fate controller (RateControlMode=Fate,
# BrutalRateMbps=null); add explicit brutal flags only for a separately labelled Brutal row.
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy \
  --runner tests/Lingran.FairBench/examples/streamcore-v1.product.linux-arm64.runner.json \
  --upstream-dir tmp/fair/streamcore-product-linux \
  --bytes-mib 256 --warmup-mib 8 --chunk-kib 64 --seed 1 \
  --rtt-ms 20 --loss-pct 0 --mbps 100 --queue-kib 1024 --timeout-seconds 300 \
  --steady-state --steady-state-skip-percent 10 --label a1-steady-sc-256 \
  --out tmp/fair/steady-a1/a1-steady-sc-256-r1.json
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy \
  --runner tests/Lingran.FairBench/examples/hysteria2.linux-arm64.runner.json \
  --upstream-dir tmp/fair/upstream \
  --bytes-mib 256 --warmup-mib 8 --chunk-kib 64 --seed 1 \
  --rtt-ms 20 --loss-pct 0 --mbps 100 --queue-kib 1024 --timeout-seconds 300 \
  --steady-state --steady-state-skip-percent 10 --label a1-steady-hy-256 \
  --out tmp/fair/steady-a1/a1-steady-hy-256-r1.json
```

   Use the runner-specific upstream directory layout from section 16 and repeat r1..r3 with alternating order for
   both arms and each `32+8`/`128+8`/`256+8` size. Save raw JSON, console logs, environment/commit/version/SHA and
   shaper stats in ignored tmp; never commit raw runs or binaries.

## 21. A1 steady-state audit results and r4fec2 32+8 discrepancy resolution (2027-01-01)

### 21.1 What was run on A1

Short exclusive A1 window (Linux 7.0.0-1013-oracle aarch64, 4 vCPU, 24 GiB, .NET 11.0.101; own directory
`/home/ubuntu/fair-window-audit-20270101`, removed after collection). FairBench was cross-published linux-arm64 from
origin/main `9c7ffe16` (framework-dependent dll SHA-256 `fe6bc6750b3515d09f2cc54022017e777a99b1aa06626b4311ac28f07d1ba41d`,
`LINGRAN_FAIR_COMMIT=9c7ffe16`). StreamCore product was the cached r4fec2 `8eaf30b2` self-contained platform-TLS build:
`cli/lingran` SHA-256 `c88729fdc68977f2bcfa211873470b9e4294069c5b0f77c0b113a366b9a3dce2`, `server/Lingran.ServerHost`
SHA-256 `74ce1ebc24e698fa303c3bf262f67006ca09acd0f5454401b8831693d62d3cd1`; runner
`runners/platform.runner.json` SHA-256 `bb1e497490d1773c28405ed22b0933ef007a888b05a47be2f913aa479791f6e7`
(identical to `examples/streamcore-v1.product.linux-arm64.platform.runner.json`, `tlsBackend=platform`). Hysteria2 was
official v2.14.1 `upstream/hysteria-linux-arm64` SHA-256 `01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18`
(runner declares bandwidth up/down = 100 Mbps). **StreamCore A1 audit rows below are the default Fate controller:**
the commands passed **no** `--streamcore-rate-control` flag, so `RateControlMode=Fate` and `BrutalRateMbps=null`; the
runner does not add brutal flags. Explicit `--streamcore-rate-control fate` is equivalent. These rows are NOT
comparable to old StreamCore `brutal --streamcore-rate-mbps 100` rows (see 21.3).

Common CLI: `run --arm proxy --runner <platform.runner.json|hysteria-linux.runner.json> --upstream-dir <product|upstream>
--bytes-mib <32|128|256> --warmup-mib 8 --chunk-kib 64 --seed <rep> --rtt-ms <20|120> --loss-pct <0|1> --mbps 100
--queue-kib 1024 --timeout-seconds 240 --steady-state --steady-state-skip-percent 10 --label <label> --out <file>`.
Profile A = RTT 20 ms/loss 0%, B = RTT 120 ms/loss 0%, C = RTT 120 ms/loss 1% forward. A: 3 lengths x 2 arms x 3 reps
= 18 runs; B/C: 128+8 x 2 arms x 3 reps = 6 each. Reps used seed=rep 1,2,3 and alternating arm order (A/C odd reps
StreamCore first, B opposite). **30/30 runs rc=0, valid=true, bytesExact=true, sha256Match=true, steadyState.available=true.**
Raw JSON/logs/script/env: ignored local `C:/Codes/Lingran/tmp/a1-steady-results/` (results/a|b|c, matrix-core.log,
env.txt, summary.json); archive SHA-256 `edc3ba07d280969bf373a778f1de076e3766cb42572e780f33af26657d2ffd32`.

### 21.2 Results (median [min..max]; Mbps, windows/drain in s, p95 in ms, CPU in s/GiB)

CPU is **official window only** (warmup-boundary completion to final-chunk completion) and official measured bytes;
total = endpoint + shaper + harness. StreamCore's generator/receiver live in endpoint processes (harness ~7), while
Hysteria2's SOCKS5 TCP generator/target live in the bench harness (~42-55), so total CPU is workload-inclusive, not
pure protocol CPU. Do not pair auxiliary rates with this CPU.

| Profile / total+warmup | Arm (rate mode) | Official Mbps | postWarmup Mbps | tail Mbps | Official window s | Warmup drain s | p95 ms | CPU total (ep/sh/ha) |
|---|---|---:|---:|---:|---:|---:|---:|---|
| A 20ms/0% 32+8 | StreamCore (Fate default) | 51.923 [51.473..53.099] | 75.141 [74.026..77.376] | 77.089 [75.762..79.440] | 3.877 | 1.192 | 1302.1 | 259.60 (142.93/110.08/6.59) |
| A 20ms/0% 32+8 | Hysteria2 (declared 100 Mbps) | 87.473 [87.458..87.480] | 97.907 [97.818..97.943] | 97.928 [97.914..97.935] | 2.302 | 0.245 | 353.1 | 227.62 (95.57/78.08/55.19) |
| A 20ms/0% 128+8 | StreamCore (Fate default) | 81.817 [81.616..81.836] | 90.689 [90.338..90.820] | 94.175 [94.050..94.406] | 12.303 | 1.204 | 1170.6 | 208.92 (108.46/93.10/7.19) |
| A 20ms/0% 128+8 | Hysteria2 (declared 100 Mbps) | 95.590 [95.580..95.608] | 97.869 [97.853..97.878] | 97.877 [97.837..97.878] | 10.531 | 0.245 | 354.0 | 222.76 (93.78/78.76/49.73) |
| A 20ms/0% 256+8 | StreamCore (Fate default) | 88.850 [88.303..89.172] | 93.645 [93.125..94.015] | 96.605 [96.417..96.697] | 23.414 | 1.202 | 1046.9 | 199.63 (102.44/90.18/7.01) |
| A 20ms/0% 256+8 | Hysteria2 (declared 100 Mbps) | 96.766 [96.727..96.773] | 97.884 [97.844..97.890] | 97.882 [97.844..97.892] | 21.499 | 0.245 | 354.2 | 220.96 (94.10/78.78/48.08) |
| B 120ms/0% 128+8 | StreamCore (Fate default) | 82.080 [82.023..85.048] | 91.033 [90.983..93.541] | 94.669 [94.639..96.018] | 12.264 | 1.206 | 1196.8 | 203.34 (105.39/92.67/7.05) |
| B 120ms/0% 128+8 | Hysteria2 (declared 100 Mbps) | 94.200 [94.194..94.215] | 97.904 [97.885..97.906] | 97.899 [97.890..97.903] | 10.686 | 0.403 | 440.9 | 216.59 (90.54/78.93/47.12) |
| C 120ms/1% fwd 128+8 | StreamCore (Fate default) | 78.491 [78.074..78.756] | 86.903 [86.519..87.224] | 90.168 [90.041..90.502] | 12.825 | 1.241 | 1253.1 | 218.73 (114.86/97.11/6.95) |
| C 120ms/1% fwd 128+8 | Hysteria2 (declared 100 Mbps) | 93.259 [92.677..93.345] | 97.846 [97.206..98.539] | 97.705 [97.186..98.052] | 10.794 | 0.506 | 569.3 | 192.97 (103.25/83.11/6.34) |

Findings:

- **Hysteria2 long-run consistency:** A1 128+8 official 95.590 [95.580..95.608] vs earlier 95.61; 256+8 official
  96.766 [96.727..96.773] vs earlier 96.77; 32+8 87.473 vs 87.48. No discrepancy. Its warmup drain is ~0.245 s at
  20 ms/0%, ~0.403 s at 120 ms/0% and ~0.506 s at 120 ms/1%; postWarmup/tail stay ~97.7-98.0 Mbps across all cells.
- **StreamCore default Fate:** official rises 51.92 -> 81.82 -> 88.85 Mbps while tail rises 77.09 -> 94.18 ->
  96.61 Mbps; postWarmup 75.14 -> 90.69 -> 93.65 Mbps; warmup drain ~1.20 s (3-5x Hysteria2) plus measured-prefix
  slow-start (`postWarmup < tail` at 32/128 MiB). This confirms the official window severely penalises deep-buffer
  slow-start stacks at short measured lengths; at 256+8 the official -8.2% gap is mostly residual 8 MiB warmup
  accounting (~3.1%) plus startup, while tail still shows StreamCore ~1.3% slower (96.605 vs 97.882). Tail remains
  slower at B (-3.3%) and C (-7.7%). On this r4fec2 Fate baseline StreamCore did not beat Hysteria2 in any cell.
  Do not extrapolate this to r6d (`9741818f`+`48f903a0`+`13f7debc`), which speed-streamcore will run separately.
- **CPU/p95:** p95 is official chunk submit-to-complete; StreamCore 1047-1302 ms vs Hysteria2 353-569 ms. CPU total
  includes endpoint processes + userspace shaper + harness; no kernel-netem rows here. Percentages above are relative
  comparisons of reported measured values, not a gate claim.
- A1 cleanup: own directory removed; no benchmark/proxy processes; no netns; `tc qdisc show dev lo` = noqueue;
  speed-streamcore residual MSBuild/VBCSCompiler processes left untouched as instructed.

### 21.3 Why old r4fec2 32+8 showed ~72.26 Mbps while this audit shows 51.92 Mbps

The two numbers are from **different StreamCore rate-control configurations**, not from FairBench/environment drift:

- Old r4fec2 A1 runs in ignored `tmp/v1.0.0-run/reports/streamcore-r4fec2-a1-20270101/matrix/a1-r4fec2-A-brutal-r*.json`
  used the **same product binaries** (`lingran` `c88729fd...`, `ServerHost` `74ce1ebc...`), the same platform runner,
  32+8 MiB, 100 Mbps/20 ms/0%, 1024 KiB queue, 64 KiB chunks, seed 1 and the same official goodput definition, but
  their recorded server/client args explicitly included **`--streamcore-rate-control brutal --streamcore-rate-mbps 100`**.
  Their official values were **72.363 / 72.073 / 72.350 Mbps** (windows 2.782 / 2.793 / 2.783 s); old r4fec2
  offload/portable/smoke A-cell runs also used brutal 100 and landed 72.19-72.38 Mbps. Old Hysteria2 A-cell runs were
  87.500 / 87.494 / 87.476 Mbps, matching this audit's Hysteria2 87.473 [87.458..87.480].
- This audit's StreamCore A 32+8 runs used **default Fate** (no `--streamcore-rate-control` flags; see recorded
  `upstream.clientArgs`/`serverArgs` in raw JSON): official **51.923 [51.473..53.099] Mbps**, windows 3.792-3.911 s,
  postWarmup 75.141 Mbps, tail 77.089 Mbps. The old FairBench build lacked only the additive steady-state fields; its
  official formula/window and Hysteria2 results are identical, and binaries/runner/load conditions match. The ~20.4 Mbps
  difference (+39% relative) is therefore attributed to Fate/default vs explicit Brutal100, not to the new window switch.
- Reporting rule: every StreamCore row must name `RateControlMode` and `BrutalRateMbps`. The old 72.26/72.36 number
  is **Brutal100**, not default; this audit's A1 table is **Fate (default)**. Never merge them in one ranking. The
  `examples/loss-priority.matrix-recipe.json` manifest now makes `rateControl` a required per-row field, and future
  loss-priority rows must state mode explicitly (plus Hysteria2's declared bandwidth up/down).

## 22. Loss-priority acceptance matrix: 1%/5% first, 0% separate (updated 2027-01-01)

User acceptance requirements (v1 not finalised; no result claimed here): on impaired links UDP (StreamCoreV1 full
stack) must be faster than Hysteria2 v2.14.1; FastTCP/T2 must be at least as fast as Tsubasa v314.72 fake-TCP full
stack under the same conditions (target: not slower); ordinary TCP T1/TLS-TCP must be faster than Xray VLESS/REALITY
v26.12.31. FEC/HARQ/etc. may be learned from those protocols; no upstream source/binaries are copied into git. Every
gate row uses complete stacks, the same conditions, **3 reps, seed=rep, alternating order, valid=true with exact bytes
and matching SHA-256**; **1% and 5% rows are reported separately from each other and from 0% rows**. T2 lab and
Tsubasa relay-only rows are always separate tables. The machine-readable manifest is
`tests/Lingran.FairBench/examples/loss-priority.matrix-recipe.json` (manifest only, not executed directly by
FairBench; tested by FairBench.Tests).

### 22.1 Required rows and profiles

| Row id | Scope | RTT | Forward loss | Reverse loss | Priority |
|---|---|---:|---:|---:|---|
| R0-20 | zero-loss reference, separate from acceptance loss tables | 20 ms | 0% | 0% | reference only |
| R0-120 | zero-loss reference, separate from acceptance loss tables | 120 ms | 0% | 0% | reference only |
| L1-20 | loss-priority 1% | 20 ms | 1% | 0% | required |
| L1-120 | loss-priority 1% | 120 ms | 1% | 0% | required |
| L1-20-bi / L1-120-bi | bidirectional 1%, reported separately | 20/120 ms | 1% | 1% | optional (separate row) |
| L5-20 | loss-priority 5% | 20 ms | 5% | 0% | **required** |
| L5-120 | loss-priority 5% | 120 ms | 5% | 0% | **required** |
| L5-20-bi / L5-120-bi | bidirectional 5%, reported separately | 20/120 ms | 5% | 5% | optional (separate row) |

Common workload: 100 Mbps shaper, 1 MiB queue, 64 KiB chunks, 8 MiB warmup, 3 reps with seed=rep 1..3, arm order
alternated/rotated by rep. For UDP/shaper rows and T1/Xray/T2 rows, primary long runs are 128+8 and 256+8 MiB;
32+8 MiB is kept only as short continuity/diagnostic and must not be used to dismiss a deep-buffer stack's long-run
result. Use `--steady-state --steady-state-skip-percent 10` for every row, report official + postWarmup + tail
separately, and keep CPU-s/GiB on the official window only. Record every binary/runner SHA-256, commit, seed, arm
order, runner args, `RateControlMode`/`BrutalRateMbps` for StreamCore and declared bandwidth up/down for Hysteria2.

| Family | Complete stacks compared | Required profiles | Workload | Notes |
|---|---|---|---|---|
| UDP loss-priority | StreamCoreV1 product (SOCKS5/TLS/TCP-exit full stack) vs Hysteria2 v2.14.1 full stack | L1-20, L1-120, L5-20, L5-120 (optional -bi variants) | 128+8 and 256+8; 32+8 continuity only | StreamCore mode required: Fate/default, BBR or Brutal100 recorded per row; our r4fec2 Fate audit is slower than Hysteria2; r6d pending from speed-streamcore. |
| FastTCP/T2 vs fake-TCP | FastTCP/T2 full stack vs Tsubasa v314.72 yamabiko proxy + tsubasa-tun `-streams -transport auto` (fakeTCP) full stack; **T2 lab separate** | L1-20, L1-120, L5-20, L5-120; 0% reference R0 rows | 128+8 and 256+8; match direction and flow count/concurrency | Tsubasa A1 full-stack reference (reported by lead, not re-run here): A 70.522, B 63.001, C 59.152 Mbps (A=20ms/0%, B=120ms/0%, C=120ms/1%). T2 concrete entry/runner awaiting t2-fasttcp; current template has REPLACE_WITH placeholders. |
| Ordinary TCP | T1/TLS-TCP product full stack vs Xray-core v26.12.31 VLESS/REALITY full stack | L1-20, L1-120, L5-20, L5-120 (optional -bi variants) | 128+8 and 256+8; 32+8 continuity if needed | Prior A1 120ms/1% reference: T1 57.11 vs VLESS/REALITY 62.93 Mbps, pending convergence; 5% not yet tested. T1 must be strictly faster; no claim yet. |

### 22.2 Command templates (not executed for 5% in the completed A1 audit)

1. **UDP full-stack 5% / 20 ms (StreamCore vs Hysteria2)** - set `FATE` or `BRUTAL` labels explicitly; never
   compare the two modes as one configuration:

```bash
# StreamCoreV1, default Fate (RateControlMode=Fate, BrutalRateMbps=null): no rate-control flags.
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy \
  --runner tests/Lingran.FairBench/examples/streamcore-v1.product.linux-arm64.platform.runner.json \
  --upstream-dir tmp/fair/streamcore-product-linux \
  --bytes-mib 128 --warmup-mib 8 --chunk-kib 64 --seed 1 --rtt-ms 20 --loss-pct 5 \
  --mbps 100 --queue-kib 1024 --timeout-seconds 240 \
  --steady-state --steady-state-skip-percent 10 --label a1-loss5-20-sc-fate-r1 --out tmp/fair/loss/a1-loss5-20-sc-fate-r1.json
# Separate StreamCoreV1 Brutal100 row (record BrutalRateMbps=100; do not mix with Fate).
# Append: --streamcore-rate-control brutal --streamcore-rate-mbps 100
# Hysteria2 full stack, declared bandwidth up/down=100 Mbps from the runner.
dotnet tests/Lingran.FairBench/bin/Release/net11.0/Lingran.FairBench.dll run --arm proxy \
  --runner tests/Lingran.FairBench/examples/hysteria2.linux-arm64.runner.json \
  --upstream-dir tmp/fair/upstream \
  --bytes-mib 128 --warmup-mib 8 --chunk-kib 64 --seed 1 --rtt-ms 20 --loss-pct 5 \
  --mbps 100 --queue-kib 1024 --timeout-seconds 240 \
  --steady-state --steady-state-skip-percent 10 --label a1-loss5-20-hy-r1 --out tmp/fair/loss/a1-loss5-20-hy-r1.json
```

   Replace `--rtt-ms 20` with `120` for L5-120; repeat with seed 2/3 and alternate arm order. Add
   `--reverse-loss-pct 5` for L5-120-bi or L5-20-bi and label the row bidirectional (separate table). The same
   template applies to L1 profiles with `--loss-pct 1` (and `--reverse-loss-pct 1` for bidirectional) and to 0%
   references with `--loss-pct 0` in their own table; keep 0%/1%/5% columns physically separate.

2. **Ordinary TCP T1 vs Xray VLESS/REALITY (1% and 5% first; Linux root netns required):** use Linux tc-netem via
   FairBench `--transport-shape tcp-netem` when its isolated loopback/dummy namespace works, or the routed veth+NAT
   namespace recipe in section 16.3 for Xray REALITY (standard isolated netns lacks external route/DNS and REALITY
   public dest times out - not a protocol failure). Pass the same `--rtt-ms 20|120 --loss-pct 1|5`, optional
   `--reverse-loss-pct`, `--mbps 100 --queue-kib 1024 --bytes-mib 128|256 --warmup-mib 8 --seed <rep>`, and
   `--steady-state --steady-state-skip-percent 10`; runners are `examples/t1.product.linux-arm64.runner.json`
   and `examples/xray-vless-reality.linux-arm64.runner.json` (x64 equivalents exist). Record tc commands and
   note **kernel netem softirq CPU is excluded** from process totals (loss is kernel PRNG, not seed-controlled;
   payload seed controls only bytes).

3. **FastTCP/T2 vs Tsubasa fake-TCP full stack (1% and 5% first):** on a root Linux x64 host, use Tsubasa
   `examples/tsubasa-yamabiko-full-stack.linux-amd64.faketcp.runner.json` (upstream root with `tsubasa-v314.72/...`
   and `yamabiko-v314.72/...`) and the T2 runner once t2-fasttcp supplies concrete exe/args/fixtures/ready markers/
   stats JSON/trigger/cleanup/shaping commands. T2 currently remains the placeholder
   `examples/t2-fasttcp.template.linux-x64.runner.json` (no guessed CLI keys). Use runner-owned isolated netns/
   veth/TUN + tc-netem, invoke FairBench with `--transport-shape none`, declare `owner=runner`, `kind=tc-netem`,
   `shaped=true`, `topology`, `commands`, `limitations`, `kernelSoftirqCpuExcluded=true`, `cpuAccounting`, and
   require valid exact bytes/SHA and required switch/failback observations. Match direction, flow count and
   concurrency between T2 and Tsubasa fake-TCP baseline (T2's first lab test was 4-flow ~202 Mbps; it is not
   comparable to single-flow rows). Report T2 lab separate from complete product rows and from Tsubasa relay-only
   UDP rows. The A1 Tsubasa full-stack reference values 70.522/63.001/59.152 Mbps are prior context, not a
   substitute for same-window 1%/5% measurements.

### 22.3 Status and non-claims

- No 5% loss measurements were run in the completed A1 audit window (it covered A 20ms/0% at three lengths and B/C
  128+8 at 120ms/0% and 120ms/1%); the next A1/Linux-x64 window assigned by the lead should run the 1%/5% rows above.
- T2 lab entry and the 172.16.0.137 host window wait for t2-fasttcp fix/lead coordination; no T2 or 5% speed claim
  is made here. Existing r4fec2 A1 data is Fate-default, 0%/1% only; old 72.26-style numbers are Brutal100.
- All raw A1 evidence and the new recipe manifest stay in ignored tmp or documentation/templates only; no upstream
  binaries or generated run JSON are committed. This branch changes only README/manifest/test, no product logic.

## 23. High-loss GE burst shaping, transport counters and fallback smoke (2027-01-02)

The bilingual measurement report is [fair-highloss-smoke.md](../../docs/en/fair-highloss-smoke.md) (English) and
[fair-highloss-smoke.zh-CN.md](../../docs/zh-CN/fair-highloss-smoke.md) (Chinese). It contains all 24 shaped smoke
rows, both UDP and fake-TCP Tsubasa full-stack runs, raw command templates, limitations and next steps. This section
records the FairBench/runner contract and the non-gate status.

### 23.1 Gilbert-Elliott loss and observability

- `run --loss-ge-burst-mean <packets>` enables a deterministic two-state GE channel on an active FairBench UDP
  shaper (`--arm streamcore`, or `--arm proxy --transport-shape udp`). It requires positive loss below 100% and
  rejects direct, tcp-netem and runner-owned shaping. Good never loses, Bad always loses; the stationary loss is
  the configured loss percentage and the mean consecutive Bad burst is the configured packet count. Bad->Good
  transition probability is `1/meanBurst`; Good->Bad is `lossFraction/(meanBurst*(1-lossFraction))`. Seeded
  SplitMix64 decisions are reproducible with the same seed/profile. Shaper stats include `lossModel`,
  `geMeanBurstPackets`, `geGoodToBadProbability`, `geBadToGoodProbability`, `lossBursts`, `maxLossBurstPackets`,
  `geBadAtStop`, lifetime forward/reverse wire/delivery/packet counters and elapsed time.
- Top-level `transportMetrics` covers the whole UDP-shaper lifetime (including handshake, warmup and reverse
  traffic), not the official measured window. It reports forward/reverse wire bytes and packets in/out,
  application total/measured bytes, `wireToAppTotal`, `forwardWireToAppMeasured`, packet rates, random-loss
  packets, queue drops and send errors. UDP payload bytes exclude IP/UDP headers. Use it for wire/app and pps,
  never pair its totals with official-window CPU-s/GiB.
- Top-level `streamCoreRecovery` exists only for raw `--arm streamcore` diagnostics and exposes peer FEC/HARQ
  counters (`BlocksRecoveredWithFec`, `HarqRedundantRepairs`, `ExtraRepairRowsSent`, duplicates, repair queue
  drops, etc.). Complete product proxy runners do not expose HARQ/parity/retransmission fields unless a runner
  maps stats explicitly; product-stack HARQ parity remains unmeasured.

### 23.2 Automatic fallback boundary smoke

- `Lingran.TlsTcp.Tests` now has `HighLossFallbackSmokeTests`, a synthetic boundary test (not a real lossy-network
  run). It injects `Unavailable` into UDP primary, then raw FastTcp, then T1 states and checks the composite exit
  walks tiers 0 -> 1 -> 2 -> unavailable (`ActiveTier=-1`), fails closed for new TCP/UDP opens, opens each flow
  once on its original carrier, and never disposes flows during a switch. Run:
  `dotnet test tests/Lingran.TlsTcp.Tests/Lingran.TlsTcp.Tests.csproj -c Release --filter FullyQualifiedName~HighLossFallbackSmokeTests`.
- Product audit finding: `ClientHostCompositeExit` switches on carrier `State != Connected` only; there is no
  packet-loss/quality threshold monitor or config. StreamCoreV1 can stay `Connected` under high loss until the
  carrier fails. Adding an automatic quality trigger is future product work, not part of this benchmark change.

### 23.3 A1 high-loss smoke summary (single rep, non-gate)

- Commit `1110c3b9cdd9ba4d51b935661c93018f35853817`, A1 Ubuntu 26.04 arm64/.NET 11.0.101, full product or upstream
  stacks only, 24 MiB measured + 8 MiB warmup (`--bytes-mib 32 --warmup-mib 8`), 64 KiB chunks, seed 1, 100 Mbps
  UDP shaper/1024 KiB queue or tc-netem, RTT 20/120 ms, forward iid 10/20% or GE 5% mean burst 4, 90 s timeout,
  `--steady-state --steady-state-skip-percent 10`. StreamCoreV1 used explicit Fate (`--streamcore-rate-control fate`);
  Hysteria2 declared 100 Mbps. All raw JSON/logs stay in ignored tmp; 23/24 shaped cells valid with exact bytes/SHA.
- Clear cliff: T1/TLS-TCP fell from 61.17 to 5.63 Mbps official at 20 ms when iid loss went 10% -> 20%, and from
  20.93 to 7.94 Mbps at 120 ms. StreamCoreV1 Fate and Hysteria2 retained 60+ Mbps official at 20% iid; Tsubasa
  UDP/fakeTCP full stacks completed at 51-66 Mbps official. GE 5% burst-4 did not cliff at 20/120 ms.
- StreamCoreV1 official 78.95/67.86/69.82/66.69 Mbps (tail 92.69/89.29/88.60/87.36) vs Hysteria2 86.08/83.42/70.05/56.02
  (tail 100.86/96.31/95.88/72.96) for 20ms-10%, 20ms-20%, 120ms-10%, 120ms-20%. Tail shows a smaller gap and a
  crossover at 120ms/20%, but this is a single-run smoke, not a statistically established ranking. Tsubasa 120ms/10%
  auxiliary post-warmup/tail values exceeded 100 Mbps (129-131 Mbps) due to TUN/stream/TCP buffering draining warmup
  backlog; treat as artifact, no >link-speed claim.
- Blocked/non-claims: Xray VLESS/REALITY was valid unshaped (2330.16 Mbps) but its shaped 20ms/10% cell failed waiting
  for the target because the isolated netns lacks external route/DNS to the REALITY destination (use the routed
  veth+NAT recipe in section 16.3). FastTCP raw product was not measured because raw TUN packets bypass loopback
  port-based tc-netem; use veth/isolation topology and the T2 lab runner supplied by t2-fasttcp. Kernel netem softirq
  CPU is excluded and its loss PRNG is not seeded; wire/app/pps are unavailable for netem rows. No 15% profile,
  bidirectional loss or repetitions were run. Raw evidence archive SHA-256:
  `eb562a26d59c29b6f934a240b417afcb169e34cc0ebf9150b6cac019b21c1f8d`.

### 23.4 Cleanup and next window

A1 smoke artifacts were collected to ignored local report storage and the A1 directory removed; no benchmark
processes or namespaces remained and loopback returned to `noqueue` (`CLEANUP_OK` reported to lead). No further
round was started: the next A1/loss matrix or Xray/FastTCP topology work waits for an explicit lead window.
