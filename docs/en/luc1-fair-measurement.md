# LUC/1 fair measurement plan and current gaps

> Scope: audit of the standalone LUC/1 prototype (`src/Lingran.UdpCarrier`) at the v1.0.0 tree, 2027-01-01.
> LUC/1 is **not wired into any product path** and no product default changed. Product UDP continues to use
> the QUIC DATAGRAM / QUIC-STREAM paths (`Lingran.QuicStreams`, `EntryServer.Udp*`, `LinuxUdpExitBatch`).
> No Tsubasa or Hysteria2 source code was read, copied or translated for this work. No A1, public-network
> or Hysteria2 comparison result exists yet; the numbers in this file are single-process OS loopback only.

## Audit summary (what was actually found and fixed)

- LUC/1 is referenced only by its own tool, project and tests; the product server/exit/client projects do not
  reference `Lingran.UdpCarrier`. The old branch `v1/agent/udp-speed` commit `89e87868` is already contained
  in main as `d1c8dd63` (SOCKS relay allocation fixes); nothing from it is missing on main.
- `LucUdpBatchIo` managed fallback: the hot loops converted `_socket.Send` / `_socket.Receive` method groups
  to fresh delegates on every call, and the receive loop called `Socket.Receive` on empty polls, taking and
  catching a `WouldBlock` `SocketException` each time. Both paths now use the injected seam or cached
  delegates; the managed receive loop returns immediately when no injected seam is present and
  `Socket.Available == 0`.
- `LoopbackRunner` allocated two lambdas (`DrainIo`) on every poll iteration; one handler delegate per
  endpoint is now cached before the loop.
- New regression `BatchIo_ManagedSteadyState_DoesNotAllocatePerSendReceive` drives connected loopback UDP
  sockets through `LucUdpBatchIo(Managed)` and requires under 16 KiB allocated on the calling thread for
  1024 datagrams each way. A standalone probe measured **0.00 B/op** for a warmed managed round (8 messages
  each way), an empty `ReceiveBatch` and a quiet `Socket.Available` check; enqueue-only first-use storage was
  54.46 B/op and is not a steady-state path.
- Pre-existing flake: `Loopback_RealUdpSockets_Aead_Datagram_Smoke` failed 2/5 solo runs on a clean HEAD
  snapshot (window delivery 0.7512 / 0.7698). The smoke test now uses fixed 100 Mbps pacing, 500/1000/300 ms
  warmup/measure/drain and 16 MiB socket buffers; 6/6 solo runs and the full suite passed. Throughput claims
  still belong to the benchmark command below, not to this smoke test.
- Full suite after the changes: **36/36 passed** (`dotnet test tests/Lingran.UdpCarrier.Tests -c Release`).

## Offline loopback baseline (reproducible)

Environment recorded by the result JSON: Windows 10.0.19045, .NET 11.0.1, Intel64 Family 6 Model 173
Stepping 1, 32 logical processors, managed-socket I/O (`ioNativeBatchAvailable=false`), 1100-byte datagrams,
64-symbol blocks, FEC enabled, echo on. The host was shared with other build/test agents, so throughput and
RTT vary between runs. Baseline binaries were built from a clean `git archive` of the same tree; post-fix
runs used the worktree binary. JSON results were kept under the ignored `.tmp/` directory during the audit
and are not committed.

```powershell
$dotnet = 'C:/Users/Aloento/.dotnet/dotnet.exe'
& $dotnet build src/Lingran.UdpCarrier/Lingran.UdpCarrier.csproj -c Release
& $dotnet test tests/Lingran.UdpCarrier.Tests/Lingran.UdpCarrier.Tests.csproj -c Release
$dll = 'src/Lingran.UdpCarrier/bin/Release/net11.0/Lingran.UdpCarrier.dll'
& $dotnet $dll loopback --label aead --warmup-ms 1000 --measure-ms 3000 --drain-ms 300 --aead --io-mode auto --out .tmp/luc/aead.json
& $dotnet $dll loopback --label plain --warmup-ms 1000 --measure-ms 3000 --drain-ms 300 --io-mode auto --out .tmp/luc/plain.json
```

Boundary: both endpoints and the tight single-thread poll driver are in one process on 127.0.0.1; there is
no HTB/netem, RTT or loss injection, no second host, no A1 and no Hysteria2 peer. Loopback echo drops
datagrams whenever `TrySendDatagram` reports backpressure (`echoBackpressureDrops*` counters), which is
part of why delivery and goodput vary.

Medians over 5 runs for AEAD and 3 runs for no-AEAD; ranges in parentheses.

| Arm | Metric | Before fix | After fix |
| :--- | :--- | ---: | ---: |
| AEAD | delivered app goodput, Mbps | 523.5 (480.4–567.5) | 469.2 (364.2–556.9) |
| AEAD | forward app goodput, Mbps | 707.5 (496.9–777.1) | 560.9 (368.3–745.3) |
| AEAD | strict CPU, s/GB delivered | 15.52 (15.12–17.26) | 17.14 (14.53–21.97) |
| AEAD | process allocation, MB/GB delivered | 361.0 (293.7–656.1) | **20.3 (11.8–40.2)** |
| AEAD | protocol wire / delivered app bytes | 2.359 (2.117–2.656) | 2.141 (2.118–2.692) |
| AEAD | window delivery, units ratio | 0.783 (0.643–0.963) | 0.942 (0.631–0.979) |
| AEAD | RTT p95 / p99, ms | 0.764 / 1.147 | 1.352 / 4.895 (one run p95 183.0 / p99 375.1) |
| no AEAD | delivered app goodput, Mbps | 506.6 (494.5–651.2) | 625.7 (624.5–651.2) |
| no AEAD | forward app goodput, Mbps | 815.4 (743.5–825.0) | 651.2 (638.4–666.0) |
| no AEAD | strict CPU, s/GB delivered | 13.67 (12.54–14.57) | 12.85 (12.35–12.88) |
| no AEAD | process allocation, MB/GB delivered | 361.3 (357.7–435.5) | **15.7 (11.1–15.7)** |
| no AEAD | protocol wire / delivered app bytes | 2.529 (2.308–2.742) | 2.073 (2.051–2.116) |
| no AEAD | window delivery, units ratio | 0.681 (0.599–0.802) | 0.973 (0.937–1.000) |
| no AEAD | RTT p95 / p99, ms | 0.885 / 3.787 | 0.699 / 0.966 (max 3.569 / 9.694) |

Reading the table: the allocation reduction (roughly 94–96% of MB/GB) and lower protocol wire per delivered
app byte are repeatable and match the zero-allocation probe. Under AEAD this host did **not** show a median
goodput or CPU-s/GB win (a run with FEC parity and 22 failed blocks produced 183 ms p95 / 375 ms p99 and
pulled the medians down); the no-AEAD median goodput and CPU-s/GB improved, but forward goodput fell while
echo delivery rose. Treat throughput/CPU deltas as noisy loopback observations, not a performance claim
against another carrier. CPU-s/GB includes the driver poll loop and is a conservative bound.

## Public Hysteria2 ideas used as the comparison frame

The following is a mechanism-level hypothesis list drawn from public descriptions of Hysteria2 (UDP/QUIC
transport, configurable up/down bandwidth with a fixed-rate loss-compensating Brutal congestion controller
and a BBR option, masquerading as HTTP/3, UDP via unreliable datagrams, optional/related FEC work in the
wider ecosystem). External documentation could not be fetched from this environment (web provider was not
registered), so before running the plan, pin the Hysteria2 release and record its exact config and version
rather than relying on this summary. Do not enable FEC as a Hysteria2 feature unless the pinned version
documents it; treat FEC as one optional dimension of the comparison.

- **Transport:** LUC/1 is a custom UDP frame/AEAD/block protocol; Hysteria2 runs over QUIC. LUC/1 has no
  PMTU discovery, QUIC connection migration, stream multiplexing or standard ecosystem tooling.
- **Congestion control:** LUC/1 learns a bandwidth estimate and uses Startup/Cruise/Probe/Drain with pacing,
  cwnd caps and FEC-assisted recovery. Hysteria2's Brutal lets the operator declare bandwidth and keeps
  sending at a fixed rate with loss compensation instead of backing off like loss-based CC; this is a
  different fairness contract and must be measured, not asserted better or worse. BBR is the usual
  model-based alternative to include as a third reference.
- **Fairness/rate:** LUC/1 has no per-flow fair queueing, no multi-flow test and no mixed-TCP measurement.
  Hysteria2's fixed-rate behavior can be unfair to competing loss-based flows when bandwidth is over-declared;
  any comparison must therefore report homogeneous fairness, mixed-TCP fairness and the declared-rate
  sensitivity rather than single-flow goodput alone.
- **FEC:** LUC/1 adds per-block parity (up to 32 parity per 64 data symbols; 50% overhead cap) with residual
  loss adaptation. The loopback runs here had zero parity at zero loss except one transient run. FEC is
  optional in the measurement matrix (on/off) and must show a net goodput or tail-latency benefit after its
  overhead; at 20% loss LUC/1's estimator saturates and degrades, so it cannot claim weak-network superiority.

## Executable fair measurement plan

### 1. Testbed and isolation

- Two Linux x86_64 hosts (or one Linux VM with three network namespaces) connected through a Linux router
  namespace: `client ns` → veth → `router ns` (HTB classes + netem/AQM) → veth → `server ns`. Use only
  RFC 5737 documentation addresses in configs: `198.51.100.10/24` (client), `198.51.100.1/24` and
  `203.0.113.1/24` (router), `203.0.113.20/24` (server); never record real public addresses.
- Record kernel (`uname -a`), CPU model, governor (`cpupower frequency-info`), SMT state, NIC model and
  offloads (`ethtool -k`), and free disk before starting. Pin client/server processes and IRQ handling to
  distinct physical cores; run one benchmark at a time on an otherwise idle host.
- Apply per-direction delay and random loss on router egress with HTB as the bottleneck and fq_codel (or
  netem queue limit) as AQM. Template (interface names are placeholders; create matching veth pairs first):

```bash
# On the router namespace, for each direction:
tc qdisc add dev eth-client root handle 1: htb default 10
tc class add dev eth-client parent 1: classid 1:10 htb rate 200mbit ceil 200mbit burst 64k
tc qdisc add dev eth-client parent 1:10 handle 10: fq_codel limit 1000
# For impairment runs, replace the leaf with netem as the HTB child on both directions:
# tc qdisc add dev eth-client parent 1:10 handle 10: netem delay 10ms loss 1% limit 1000
# tc qdisc add dev eth-server parent 1:10 handle 10: netem delay 10ms loss 1% limit 1000
tc -s qdisc show dev eth-client
tc -s qdisc show dev eth-server
```

Ten milliseconds egress delay on each side models 20 ms RTT. Verify achieved RTT/loss with a raw UDP
ping before every arm, and log `tc -s qdisc` before and after each run.
- Matrix: bottleneck {100, 500, 1000} Mbps; RTT {2, 20, 80, 160} ms; random loss {0, 1, 5, 10, 20}%
  (plus one burst-loss profile); queue {1×BDP, 2×BDP, 100 packets} with fq_codel; AEAD {off, on}; FEC
  {off, on}; CC for LUC/1 {auto, fixed} and Hysteria2 {declared bandwidth = 0.8×, 1.0×, 1.2× bottleneck}.
  Run the full matrix only after the smoke subset (100 Mbps, 20/80 ms RTT, 0/1/5% loss) passes.

### 2. Peers under test

- **LUC/1:** needs a two-host datagram runner built on the public `LucSession` API (single-owner thread,
  `TrySendDatagram`, `OnPacket`, `Tick`, echo server) that binds real test-IP sockets. **It does not exist
  yet**; until it does, only single-process loopback evidence is available. The loopback tool is a smoke/
  driver-cost check, not a substitute for the two-host run.
- **Hysteria2:** obtain a pinned official release binary and record version, SHA-256, license, server and
  client config files (tokens/addresses only as placeholders). Run its UDP forwarding against the same UDP
  echo workload with `bandwidth.up` / `bandwidth.down` set to the configured bottleneck. Keep it as an
  external measurement peer; do not copy code into the product or commit third-party binaries.
- **Reference baselines:** raw kernel UDP echo over the same topology (floor for goodput/CPU/latency),
  a single LUC/1 flow, and Hysteria2; add 4+ homogeneous flows and 2 CUBIC TCP bulk flows (`iperf3`/qdisc
  stats) for fairness arms.
- Workload: 1100-byte payloads, continuous offer with a bounded generator, optional echo direction; use a
  monotonically increasing payload pattern so every delivered byte is verified. Warm up 5 s, measure 60 s,
  drain 1 s, 5 repetitions minimum per arm, interleaved ABBA/alternating order to cancel host drift.

### 3. Metrics and acceptance rules

- **Goodput:** delivered app bytes × 8 / measurement seconds, per direction (forward and echo). Report median,
  min, max and all five run values; never drop a valid run because it is unfavorable.
- **Efficiency:** delivered app bytes / L3 wire bytes (both directions); bytes offered vs delivered;
  loss, duplicate, FEC parity and recovery counters from both endpoints and qdisc statistics.
- **CPU:** cgroup v2 `cpu.stat` `usage_usec` delta per endpoint and combined / delivered GB (client, server,
  and total in s/GB). Also report single-core utilization (s/s) so a 625 Mbps result cannot hide a saturated
  driver thread. Keep `--aead` on for any CPU comparison that is meant to represent encrypted transport.
- **Allocations:** for LUC/1, `GC.GetTotalAllocatedBytes(false)` delta / delivered GB and allocation-tracing
  samples; report separately from process CPU. Managed I/O steady-state allocation is expected to be 0 B/op.
- **Tail latency:** echo payload carries sender timestamp; record histogram p50/p95/p99/p99.9/max and sample
  count. Report RTT and one-way only where clocks are synchronized; otherwise RTT only.
- **Fairness:** with N flows, Jain index J = (Σxi)² / (N Σxi²) on 1-second goodput buckets, plus min/median/
  max flow share, p10 share, starvation fraction (share < 5% of link) and convergence time to within 10% of
  final share over the last 30 s. Report separately for homogeneous flows and mixed with CUBIC/BBR flows.
- **Preregister decision rules before running:** claim a win only if the median and all reps meet the stated
  bar: ≥90% of bottleneck goodput at ≤1% loss, ≥80% at 5% loss, no worse than +20% CPU-s/GB than the best
  reference, p99 RTT ≤ 2×base RTT + 20 ms without loss, Jain ≥0.90 for homogeneous N=4 and no flow below 5%
  for >3 s in mixed runs. At 10–20% loss report gaps and do not claim superiority. These thresholds are
  proposals to fix before data collection, not results.
- Store for every run: commit SHA, command line, config files, OS/kernel, qdisc stats, raw endpoint counters,
  time series, and a one-line validity note. Only runs with a documented harness failure may be excluded.

## Current gap register

| Dimension | LUC/1 today | Hysteria2 public design (verify against pinned version) | Evidence needed before any claim |
| :--- | :--- | :--- | :--- |
| Product integration | standalone project, not referenced by Entry/Exit/Client; no CLI/Config selection | mature QUIC carrier shipped as a proxy | none claimed; prototype stays opt-in |
| Real network runner | none; loopback only, same process | client/server binaries over real UDP | two-host C# runner and Linux testbed |
| Congestion control | delay/rate-learning Startup/Cruise/Probe/Drain + pacing; auto startup gain 1.12 | fixed-rate loss-compensating Brutal with configured up/down bandwidth; BBR option | single-flow goodput vs RTT/loss, declared-rate sensitivity |
| Fairness | no per-flow fair queueing, no multi-flow or mixed-TCP test, no fairness proof | fixed-rate behavior can starve loss-based peers when over-declared | Jain N-flow and mixed CUBIC results |
| FEC | per-block parity up to 32/64, adaptive residual target; not exercised on lossy testbed | loss compensation primary; FEC optional/ecosystem | FEC on/off net benefit at 1/5/10/20% loss, overhead bounds |
| Weak-network behavior | 20% loss saturates estimator, degrades (README history) | unknown until measured | 10/20% loss and burst-loss rows; no superiority claim |
| Tail latency | loopback p99 median 4.9 ms AEAD after fix, one 375 ms outlier with FEC repair | unknown | RTT histogram on netem at 20/80/160 ms |
| CPU/allocation | single-thread CPU-bound; managed path allocation cut 94–96%; AEAD goodput/CPU not improved on noisy host | quic-go stack, multi-core potential | cgroup CPU-s/GB and single-core utilization, encrypted |
| Native batch I/O | Linux sendmmsg/recvmmsg path not testable on Windows; Windows run used managed fallback | n/a | Linux VM loopback + netem batch run at same commit |
| Security | static PSK, rekey epochs but no PFS, no 0-RTT/migration/cookies, no formal review | QUIC/TLS 1.3 with standard handshake (verify) | out of scope for this performance audit |
| Measurement | only 127.0.0.1 singles process; echo drops under backpressure; host shared/noisy | none executed | executed testbed plan with committed raw evidence |

## Non-claims

- No A1-host, public-network, HTB/netem or Hysteria2 comparison was run. The loopback rows are not network
  results and must not be advertised as such.
- No upstream Tsubasa or Hysteria2 source was used; the plan invokes Hysteria2 only as an external peer.
- No claim that LUC/1 is faster, fairer or more robust than Hysteria2 follows from the data in this file.

## Next steps

1. Add a C#-only two-host datagram runner (or an internal `LucSession` binding into a future opt-in product
   adapter) so LUC/1 can be measured over real sockets with the existing counters and JSON schema.
2. Execute the smoke subset on the Linux namespace testbed at the pinned commit; archive raw JSON and tc
   output as evidence before expanding the matrix.
3. Pin a Hysteria2 release and run the same UDP echo workload; record version/config/license and never copy
   its code or binaries into the product.
4. Use the fairness/FEC matrix results to decide whether LUC/1 stays an experiment or earns further work
   (multi-core driver, per-flow fairness, loss-estimator improvements, PFS). Until then keep it unwired.
