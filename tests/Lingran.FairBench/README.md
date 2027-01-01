# Lingran.FairBench (experimental C# fairness measurement harness)

Status: **measurement prototype for the v1.0.0 performance investigation, not a product component and not a gate result.**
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
  (MsQuic), LUC/1, Xray-core VLESS/REALITY, T1, Tsubasa (no authorized binary; operator-supplied only and absent),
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
