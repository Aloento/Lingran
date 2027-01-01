# StreamCoreV1 rate control, pacing wait and weak-network regression (local, non-A1)

Status: local Windows validation of the clean-room C# implementation on branch
`v1/agent/speed-streamcore-r2` (base `origin/main` `d2fe45be`), .NET 11.0.1. Nothing here is A1,
Linux product-stack, Tsubasa or Hysteria2 comparison evidence; see
[EXPERIMENTS.md](EXPERIMENTS.md) for the unfilled A1 plan and next single-variable groups. The
mechanisms are implemented from public congestion-control ideas with original C# code; no upstream
protocol source was copied or translated.

## API and how to opt in

- `RateControlMode` (`src/Lingran.StreamCore/RateControlMode.cs`): `Fate = 0` (default), `Brutal = 1`, `Bbr = 2`.
- `ProtocolConfig`: `RateControlMode`, `BrutalRateMbps` (the only fixed-rate property; there is no
  `FixedRateMbps`), `BbrPacingMargin` (default 0.04), `BbrBandwidthFilterMs` (2000), `BbrRttAlarmMinMs` (10),
  `BbrMaxLossFactor` (2.5), `BbrStartupOvershootCapRatio` (1.25), `BbrLossSpikeFraction` (0.08).
- Adaptive FEC tier changed in this branch: `BaseRowsForLoss` now returns 0 rows below 0.5% loss, 4 below 2%,
  **8 below 6%** (was 12), 18 below 12%, and `AdaptiveMaxBaseParityRows` (20) above that; initial estimate
  0.05 therefore starts with 8 base rows instead of 12. `MaxExtraRepairRows` (8) and HARQ remain the safety net.
- `StreamCoreClientOptions.ProtocolConfig` (nullable) is passed to every per-flow TLS 1.3 session.
- Client CLI (`lingran run|check-config`): `--streamcore-rate-control fate|brutal|bbr`; `brutal` requires
  `--streamcore-rate-mbps <n>` in `(0, 100000]`. These flags are rejected unless the configured profile is
  `streamCoreV1` on `run`/`check-config --check-secrets` (and rejected for non-StreamCore in parsing validation).
- ServerHost (`serve|check-config` and `ServerHostOptions`): `--streamcore-rate-control` and
  `--streamcore-rate-mbps`, mapped to `ServerHostOptions.StreamCoreRateControlMode` /
  `StreamCoreBrutalRateMbps` and then `StreamCoreTlsServerOptions.ProtocolConfig`. Omitted flags keep Fate.
- No JSON schema change: these are explicit host/CLI opt-ins for existing StreamCoreV1 sessions. Round 2 adds
  CLI/ServerHost `check-config` regression tests for accepted and rejected flag combinations.
- Merge note: the earlier `ProtocolConfig.FixedRateMbps` prototype was removed when this branch merged; use
  `RateControlMode = Brutal; BrutalRateMbps = <n>` as the single public fixed-rate API and keep `fixedMode` only
  as an internal test seam in `FateRateController`.

## Pacing wait and application-limited feedback (round 2)

- `SendWaiter` (`src/Lingran.StreamCore/SendWaiter.cs`, internal) replaces the send loop's busy-spin workaround.
  On Windows it pairs the auto-reset wake event with `CreateWaitableTimerExW(CREATE_WAITABLE_TIMER_HIGH_RESOLUTION)`
  and `WaitForMultipleObjectsEx`; on other platforms it falls back to `AutoResetEvent.WaitOne(timeoutMs)`.
  `Wait(int timeoutMs)` delegates to `WaitMicroseconds(long timeoutUs)`. `StreamSender.GetPacingWaitMs` tells the
  send loop how long until the pacer has about 1 ms of wire bytes (at least one packet), or a full burst when the
  configured rate makes that quantum larger than the token bucket.
- Measured on this host: `Thread.Sleep(1)` and `WaitOne(1/2)` took about 16 ms; `Thread.SpinWait(64)` took
  0.076 ms, so the old 128-iteration spin cost ~9.7 ms per burst. A 300 us high-resolution timer wait still
  averaged 1.178 ms on this host. Sleeping for every sub-millisecond burst therefore capped the 1200 Mbps
  in-process loopback smoke at ~300-380 Mbps. `SendLoop` now uses `WaitMicroseconds` for waits >= 750 us (all
  low/mid-rate pacing, keeping CPU low) and a bounded `Thread.SpinWait(32)` only for sub-750 us token deficits
  (capacity-limited high-rate bursts). After this hybrid, `WindowsLoopbackThroughputSmokeAtLeastOneGbpsClass`
  passes again (>1 Gbps). `SubMillisecondWaitsAreNotRoundedUpToWholeMilliseconds` keeps the OS-tick fallback
  visible, and the loopback failure message now prints pacing/control state diagnostics.
- `IRateController.OnApplicationLimited(nowUs, bool)` is called by `StreamSender.CollectSendBatch` when the pacer
  had unused tokens and fewer than `maxPackets` queued (writer idle, EOF/tail waiting for ACK, or sparse HARQ
  repairs). Fate and BBR clear their delivery history and freeze bandwidth filtering/state transitions for two
  rounds (Drain still completes its bounded rounds). This stops a sparse repair tail from looking like a 2 Mbps
  path and collapsing pacing; Brutal ignores the hint (fixed rate).

### CPU hotspot decomposition (single run, 100 Mbps / 20 ms / 5% loss / 32 MiB, 8 MiB warm-up, 24 MiB window)

| Build | steady Mbps | CPU s | CPU-s/GiB | send thread s | TP worker s | receive s | shaper s | JIT s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline before SendWaiter, with SHA | 82.08 | 3.094 | 132.0 | 2.406 | 0.188 | 0.141 | 0.094 | 0.266 |
| Baseline before SendWaiter, `--profile-no-hash` | 81.23 | 3.062 | 130.7 | 2.438 | 0.031 | 0.125 | 0.250 | 0.234 |
| First SendWaiter (millisecond waits), with SHA | 80.23 | 0.391 | 16.7 | 0.047 | 0.109 | 0.062 | 0.016 | 0.156 |

The send thread dropped from 2.406 s to 0.047 s (about 51x) and total CPU-s/GiB from 132.0 to 16.7 (about 7.9x)
with steady goodput within noise (-2.3%, single run). Skipping SHA-256 in the decomposition run removed about
0.16 s of worker CPU, so hashing was not the dominant hotspot. `threadCpuSeconds` is measured with
`GetThreadTimes` by live thread ID aggregated by Windows thread description; the first run in a fresh process
also carries tiered-JIT cost (0.156 s here), so repeated runs in one process report lower CPU.

Final-code spot check after the microsecond/hybrid wait change, same WeakNetBench cell (Brutal, 2 runs): submit
63.04 / 64.90 Mbps, steady 83.09 / 86.26 Mbps, p95 930 / 862 ms, CPU-s/GiB 28.7 / 6.67 (first run included
0.359 s JIT; second run total CPU 0.156 s with only 0.016 s on the send thread), allocation 4.18 / 3.55 MiB,
extra repair rows 5 / 10, FEC recovered 366 / 361, forward queue drops 0. The 100 Mbps timer path therefore kept
the CPU improvement while the high-rate spin branch restored loopback throughput.

### FEC base-row sweep (Brutal 100 Mbps / 20 ms / 5% loss / 32 MiB, 3 runs, fixed rows unless noted)

| Base rows | Submit goodput Mbps (3 runs) | p95 ms | CPU-s/GiB | forward wire MB | extra repair rows | queue drops |
|---|---:|---|---:|---:|---:|---:|
| 1 | 54.7 / 55.6 / 55.1 | 2205 / 2106 / 2060 | 13.3 / 6 / 7.3 | 36.37-36.40 | 900-919 | 0 |
| 2 | 67.4 / 63.7 / 63.6 | 1028 / 1076 / 1220 | 25.3 / 11.3 / 6 | 36.44-36.47 | 582-602 | 0 |
| 4 | 65.9 / 64.6 / 66.3 | 970 / 986 / 1032 | 20 / 10.7 / 10.7 | 36.95-36.96 | 185-193 | 0 |
| 6 | 65.0 / 66.3 / 66.9 | 919 / 923 / 895 | 20 / 5.3 / 7.3 | 37.81-37.83 | 34-46 | 0 |
| 8 | 64.9 / 64.9 / 64.9 | 848 / 886 / 843 | 20.7 / 8.7 / 1.3 | 38.85-38.86 | 4-12 | 0 |
| 12 | 61.6 / 60.8 / 61.5 | 880 / 913 / 876 | 18.7 / 12.7 / 4.7 | 41.01 | 0 | 0 |
| adaptive (old 12-row mid tier) | 61.7 / 59.4 / 61.4 | 878 / 996 / 881 | 19.3 / 5.3 / 8 | 41.01-41.05 | 0-1 | 0 |

Eight rows at ~5% loss saves about 2.16 MB of wire bytes per 32 MiB transfer (~5.3%) versus 12 rows, raises
submit-window goodput by ~5-6%, keeps zero decode failures/zero queue drops, and keeps p95 at or below the
12-row baseline. One to four rows shift most recovery to HARQ (hundreds of extra repair rows) and worsen p95
(especially one row at ~2.1 s). The default mid-loss tier is therefore 8 rows; >=6% loss keeps 18-20 rows.

## Semantics, bounds and fairness

### Fate (default; round 2 robustness fixes)
- Delivery estimate: receiver's cumulative packet counter over a 200-500 ms window (>=2x SRTT), sampled at most
  every 50 ms and capped at 1.05x current pacing; per-report delta spikes are ignored.
- Startup waits for the first RTT sample and a fresh delivery sample before growing; at 120-200 ms RTT the old
  50 ms blind holds multiplied 100 -> 150 -> 225 -> 337 Mbps before any report arrived. It then uses the
  smoothed fresh-delivery reference, a 1.5x overshoot cap, saturation drain, and bounded `StartupMaxRounds`.
- Loss is attributed by send-time regime. Low-rate loss above 15% is treated as queue congestion only when RTT
  also shows inflation (`IsRttInflated`); the same gate applies to extreme Startup loss. Persistent 15-25%
  random loss with stable RTT is therefore compensated by `min(1/(1-LowLoss), MaxLossFactor=1.5)`, not collapsed.
- Drain losses and reports for pre-drain packets are excluded from loss attribution. Cooldown pacing keeps the
  random-loss compensation instead of multiplying `Delivered*(1-loss)` by 0.97 each round; without that, high
  random loss and persistent congestion flags collapsed the rate exponentially.
- Cruise holds pacing inside a 5% dead band around `Delivered * LossFactor * margin` instead of re-applying the
  1.2% margin every round (which compounded decay and cancelled the 10% probe). RTT inflation in Cruise must
  persist for three rounds before starting a bounded cooldown; a standing queue is still drained.
- Probe raises pacing by 10%, lasts for at least `SRTT + 60 ms` (clamped to 1..8 rounds), and drains only on
  congestion/RTT inflation rather than unconditionally after one round. This lets the delivery filter actually
  observe spare capacity before returning to Cruise.
- If the delivery filter collapses to zero, Cruise decays 2% per round and Drain falls back to 0.8x previous
  pacing instead of holding or raising an unknown rate. Bounded Startup recovery remains available when the
  recent-best estimate is more than 2x the current delivery.
- Fairness: delivery-rate following with bounded loss compensation; no formal fairness or bounded-latency proof.
  One flow can add at most 1.5x headroom for random loss; the 15% + RTT-inflation gate stops queue-loss escalation.

### Brutal (fixed-rate, loss tolerant)
- `PacingRateBps = BrutalRateMbps * 1e6` for the session lifetime; feedback only feeds diagnostics. Bounded by
  the configured rate; zero RTT/loss responsiveness. Operator must size it for the path and flow count; sending
  above capacity is intentionally allowed and can starve competing traffic. Clean-room pacing only; no upstream code.

### BBR (delay/loss aware, bounded probing)
- Startup grows geometrically, capped at delivered x min(1/(1-loss), 2.5) x 1.25, and exits on a plateau or
  congestion. Cruise paces at delivered x lossFactor x (1 - BbrPacingMargin), with a one-round 1.10x Probe every
  8 rounds. Drain paces at 0.8x delivered for 1..DrainMaxRounds; 0.8-2.5x and margin bounds are validated.
- A loss EWMA above the slow random-loss baseline + 0.08, or RTT inflation, triggers Drain. Drain samples and
  queue-drain losses are excluded from the bandwidth filter and random-loss headroom. Two-round grace and
  min-SRTT relearning after repeated RTT-only drains remain in place; round 2 adds the app-limited guard above.
- Known limitation found by the round 2 matrix: BBR at 0% random loss and 120/200 ms RTT over-sends during
  Startup/probe enough to trigger queue drops, and with adaptive parity at zero loss (0 base rows) the resulting
  drops need slow HARQ repair at high RTT (2.5-8.7 s p95, 20.7 Mbps submit at 200 ms). This branch does not raise
  the zero-loss parity floor or retune BBR Startup; it is recorded as the next BBR/ARQ experiment, not hidden.

## Weak-network harness (`tests/Lingran.StreamCore.Bench/WeakNetBench.cs`)

Run (after building the bench project, from the repository root; JSON output is a JSON array):

```
dotnet tests/Lingran.StreamCore.Bench/bin/Release/net11.0/Lingran.StreamCore.Bench.dll --weaknet \
  --mode fate|brutal|bbr --link-mbps 100 --rate-mbps 100 --rtt-ms 20 --loss-pct 5 \
  --bytes-mib 32 --warmup-mib 8 --runs 2 --timeout-seconds 20 --bbr-margin 0.04 \
  --batch-io auto --json tmp/weak.json
```

- The in-process shaper applies deterministic SplitMix64 random loss, RTT/2 propagation, byte serialization at
  the configured link rate, a bounded serialization queue (`--queue-kib`, default 1024) and bounded inbound queues.
  It drives the real public `StreamCoreDuplexSession` / `StreamCoreStream` path; it is not a kernel qdisc.
- `--batch-io auto|on|off`: `auto`/`on` set `EnableLinuxBatchIo=true` (Linux owned sockets use sendmmsg/recvmmsg
  when available; Windows or missing native ABI transparently uses managed sends); `off` is always managed. The
  harness's in-process shim transport is not a SocketDatagramTransport, so its `IoMode` is always `managed`; actual
  Linux batch/managed counters are covered by the real-socket test `LoopbackIoModeExactBytesAndBatchCounters`.
- Metrics: `goodputMbps` is the submit-window `windowBytes / (lastCompletion - submitTicks[warmupChunks])`
  (FairBench-style). It is the primary fair-throughput field; it includes write-ring/prequeue backlog, so it is
  lower than link capacity. `steadyGoodputMbps` is `windowBytes / (finalRead - warmupReadBoundary)`. It is NOT a
  valid capacity estimate at high RTT/loss: bytes buffered before the warm-up read boundary (or held by a missing
  block and released after it) can drain inside the window and make it exceed the link rate (e.g. 145-236 Mbps
  on a 100 Mbps link). Report it only alongside submit-window goodput and state its definition.
- `cpuSecondsPerGiB` and `allocMiB` are process-wide over the warmup-read-boundary to final-read window (client +
  server + in-process shaper + SHA-256), so they are not comparable to a single-process FairBench CPU counter.
  `latencyP50/P95/MaxMs` are per-64KiB-chunk submit-to-completion times (includes write-ring/prequeue backlog).
- `threadCpuSeconds` / `threadCpuMeasuredSeconds` add per-thread CPU attribution (Windows `GetThreadTimes` keyed
  by thread description; unnamed threads are `unnamed-threadpool`). `--profile-no-hash` skips SHA-256 in both
  writer and reader for decomposition only, sets `sha256Skipped=true`, and still passes validity; never use it
  for reported correctness/throughput results.
- Correctness requires exact byte count, SHA-256 match and all completions; a timeout returns `valid=false` with
  partial counters. `network.forward.BytesIn` includes all protocol wire bytes (headers, FEC parity, repairs,
  retransmissions, warm-up); `wire/app` in the tables below divides it by the full 32 MiB payload.

## Local results (Windows 10 19045, .NET 11.0.1, shared host; non-A1)

### Single-variable screening matrix

29 cells: Fate at loss 0/1/5/10/20% x RTT 20/120/200 ms; BBR and Brutal at loss sweep 0/1/5/10/20% (RTT 20 ms)
and RTT sweep 20/120/200 ms (loss 0%). One run per cell, seed 1, link 100 Mbps, `--rate-mbps 100`, 32 MiB payload,
8 MiB warm-up, adaptive parity, timeout 25 s. `steady*` is the read-boundary metric with the caveat above; all
cells are `valid=true` with SHA-256 match and dictionary `qDrop=0` except where noted. `extra/HARQ` are repair rows
and data repair packets sent; `FEC rec` is blocks recovered with FEC.

| Mode | loss % | RTT ms | submit Mbps | steady* Mbps | p95 ms | CPU-s/GiB | qDrop | wire/app | rows | FEC rec | extra/HARQ | end state |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Fate | 0 | 20 | 70.69 | 95.52 | 815 | 23.3 | 0 | 1.043 | 0 | 0 | 0/0 | Cruise |
| Fate | 0 | 120 | 45.19 | 64.90 | 1530 | 12.7 | 0 | 1.046 | 0 | 0 | 0/0 | Probe |
| Fate | 0 | 200 | 44.25 | 62.96 | 1552 | 14.0 | 0 | 1.048 | 0 | 0 | 0/0 | Probe |
| Fate | 1 | 20 | 67.32 | 90.28 | 900 | 25.3 | 0 | 1.099 | 4 | 176 | 6/0 | Probe |
| Fate | 1 | 120 | 60.89 | 86.24 | 1240 | 21.3 | 0 | 1.097 | 4 | 175 | 12/0 | Probe |
| Fate | 1 | 200 | 43.31 | 61.03 | 2040 | 16.0 | 0 | 1.098 | 4 | 176 | 15/0 | Probe |
| Fate | 5 | 20 | 67.34 | 90.01 | 856 | 24.7 | 0 | 1.158 | 8 | 368 | 6/0 | Cruise |
| Fate | 5 | 120 | 55.49 | 76.57 | 1107 | 20.7 | 0 | 1.158 | 8 | 362 | 6/0 | Cruise |
| Fate | 5 | 200 | 41.14 | 56.07 | 1697 | 12.0 | 0 | 1.159 | 8 | 363 | 8/0 | Probe |
| Fate | 10 | 20 | 62.72 | 84.45 | 900 | 25.3 | 0 | 1.313 | 18 | 375 | 4/0 | Cruise |
| Fate | 10 | 120 | 45.44 | 64.83 | 1469 | 19.3 | 0 | 1.308 | 18 | 375 | 17/0 | Probe |
| Fate | 10 | 200 | 41.51 | 72.59 | 2020 | 10.0 | 0 | 1.304 | 18 | 375 | 24/0 | Cruise |
| Fate | 20 | 20 | 58.73 | 89.76 | 1243 | 14.0 | 0 | 1.358 | 20 | 375 | 281/27 | Cruise |
| Fate | 20 | 120 | 44.39 | 145.26 | 3096 | 5.3 | 0 | 1.356 | 20 | 375 | 329/64 | Cruise |
| Fate | 20 | 200 | 32.01 | 108.70 | 4386 | 3.3 | 0 | 1.353 | 20 | 375 | 372/49 | Probe |
| Brutal | 0 | 20 | 71.80 | 96.89 | 775 | 22.0 | 0 | 1.042 | 0 | 0 | 0/0 | Fixed |
| Brutal | 0 | 120 | 70.34 | 97.11 | 835 | 18.0 | 0 | 1.046 | 0 | 0 | 0/0 | Fixed |
| Brutal | 0 | 200 | 69.04 | 96.96 | 886 | 20.0 | 0 | 1.050 | 0 | 0 | 0/0 | Fixed |
| Brutal | 1 | 20 | 68.06 | 90.95 | 811 | 13.3 | 0 | 1.098 | 4 | 175 | 4/0 | Fixed |
| Brutal | 5 | 20 | 64.96 | 86.54 | 840 | 19.3 | 0 | 1.158 | 8 | 370 | 5/0 | Fixed |
| Brutal | 10 | 20 | 57.36 | 76.12 | 946 | 16.0 | 0 | 1.313 | 18 | 375 | 6/0 | Fixed |
| Brutal | 20 | 20 | 55.49 | 85.72 | 1287 | 13.3 | 0 | 1.357 | 20 | 375 | 268/36 | Fixed |
| BBR | 0 | 20 | 71.06 | 95.72 | 788 | 20.0 | 0 | 1.042 | 0 | 0 | 0/0 | Probe |
| BBR | 0 | 120 | 56.68 | 72.86 | 3379 | 18.7 | 278 | 1.084 | 0 | 22 | 175/103 | Cruise |
| BBR | 0 | 200 | 20.69 | 22.65 | 8663 | 19.3 | 542 | 1.107 | 0 | 44 | 345/198 | Probe |
| BBR | 1 | 20 | 67.10 | 89.26 | 889 | 20.7 | 0 | 1.097 | 4 | 180 | 9/0 | Drain |
| BBR | 5 | 20 | 66.16 | 87.48 | 859 | 29.3 | 0 | 1.158 | 8 | 367 | 4/0 | Cruise |
| BBR | 10 | 20 | 62.24 | 82.88 | 912 | 16.7 | 0 | 1.313 | 18 | 375 | 3/0 | Cruise |
| BBR | 20 | 20 | 60.83 | 88.83 | 1089 | 12.7 | 0 | 1.358 | 20 | 375 | 271/28 | Probe |

Single-run shared-host variance is material (for example Fate 5%/20 ms submit was 67.34 here and 65.3-65.9 in
the three-run anchor below); use repeated anchor cells before drawing fine-grained conclusions.

### Three-run anchors (seeds 1..3; valid 3/3 on every row, qDrop 0)

| Cell | submit Mbps (3 runs) | steady* Mbps | p95 ms | CPU-s/GiB | alloc MiB |
|---|---|---|---:|---|---|
| Fate 5%/20 ms | 65.8 / 65.31 / 65.88 | 87.67 / 88.27 / 87.57 | 896 / 921 / 893 | 26 / 6.7 / 5.3 | 5 / 3.42 / 2.77 |
| Brutal 5%/20 ms | 64.35 / 64.66 / 64.92 | 86.85 / 85.79 / 86.33 | 875 / 892 / 836 | 26 / 8 / 8 | 2.72 / 4.06 / 2.42 |
| BBR 5%/20 ms | 66.15 / 65.79 / 66.27 | 87.43 / 87.46 / 87.81 | 878 / 969 / 852 | 23.3 / 12.7 / 9.3 | 4.4 / 7.88 / 2.66 |
| Fate 10%/200 ms | 37.47 / 44.39 / 45.09 | 58.82 / 70.69 / 63.23 | 1911 / 1634 / 1490 | 16 / 6 / 7.3 | 4.27 / 4.45 / 4.67 |
| Fate 20%/120 ms | 44.83 / 40.14 / 49.78 | 119.96 / 80.88 / 201.03* | 2759 / 3012 / 2988 | 4 / 4.7 / 3.3 | 24.96 / 29.32 / 5.82 |

The first run in a fresh process pays tiered JIT; later runs show the steady-state CPU. Fate at 5%/20 ms now
matches Brutal/BBR submit goodput (65.3-65.9 vs 64.4-64.9 and 65.8-66.3 Mbps) with 8-row FEC, versus ~60-62 Mbps
with 12 rows before. Forced `valid=false` rows were not used to fill any cell.

### High RTT / high loss: Fate does not collapse (single run each, seed 1, 100 Mbps link, 32 MiB/8 MiB)

Fate rows below are the final controller (same as `fate5`), BBR/Brutal rows are from the comparison run after the
shared app-limited/FEC changes; all are `valid=true` with SHA-256 match. Submit-window goodput and p95 are shown
for all three modes; Fate queue drops are 0 on every row.

| Loss % | RTT ms | Fate submit / p95 / wire MB | BBR submit / p95 / fwd qDrop | Brutal submit / p95 / fwd qDrop |
|---:|---:|---|---|---|
| 10 | 120 | 51.26 / 1275 ms / 43.91 | 58.89 / 1095 ms / 0 | 55.81 / 1315 ms / 0 |
| 10 | 200 | 41.17 / 2366 ms / 43.79 | 57.75 / 2559 ms / 279 | 55.83 / 2159 ms / 0 |
| 20 | 20 | 56.06 / 1303 ms / 45.57 | 60.53 / 1122 ms / 0 | 53.98 / 1233 ms / 0 |
| 20 | 120 | 45.22 / 3274 ms / 45.46 | 48.58 / 3127 ms / 0 | 42.17 / 3052 ms / 0 |
| 20 | 200 | 36.05 / 4681 ms / 45.40 | 21.12 / 7864 ms / 389 | 31.66 / 4443 ms / 0 |

These are single-run local samples, not gate results. They show default Fate staying valid at 100 Mbps with
10-20% loss and 120-200 ms RTT (32-56 Mbps submit goodput, zero queue drops), bounded by 18-20 base rows of FEC
and HARQ tail repair; it is not faster than Brutal/BBR on every high-loss/high-RTT cell. Before the round 2 fixes,
intermediate Fate runs on the same harness collapsed to ~1-2 Mbps pacing and 17-23 s p95 (or timed out at 20-30 s)
under the same cells, with 1,300-5,000 queue drops.

### Final-code revalidation after microsecond/hybrid pacing

All rows below are `valid=true`, exact-byte/SHA matched, zero queue drops, 100 Mbps link, 32 MiB payload, 8 MiB
warm-up, seed 1. These were run after the final SendWaiter/SendLoop change; the 29-cell matrix and three-run
anchors above were collected before that wait refinement, so use these as the final-code spot checks (differences
are within shared-host single-run variance) and still not as A1 or upstream evidence.

| Cell | runs | submit Mbps | steady* Mbps | p95 ms | CPU-s/GiB | rows | state |
|---|---:|---|---:|---:|---:|---:|---|
| Brutal 5% / 20 ms | 2 | 63.04 / 64.90 | 83.09 / 86.26 | 930 / 862 | 28.7 / 6.67 | 8 | Fixed |
| Fate 5% / 20 ms | 2 | 67.33 / 66.38 | 90.08 / 89.04 | 907 / 898 | 23.3 / 9.3 | 8 | Cruise / Probe |
| Fate 20% / 120 ms | 1 | 51.92 | 264.21* | 3061 | 2.7 | 20 | Cruise |
| Fate 10% / 200 ms | 1 | 39.47 | 68.68 | 2114 | 6.7 | 18 | Probe |
| Fate 0% / 20 ms | 1 | 70.41 | 95.36 | 828 | 18.7 | 0 | Probe |

The 264.21 Mbps steady value for Fate 20%/120 ms is the documented read-boundary artifact (pre-boundary backlog
draining inside the window), not link capacity; submit-window goodput is the primary metric.

### Correctness and known gaps

- No A1/Linux run of the full TLS 1.3 + TS1Q + SOCKS5 + TcpExit product stack on this branch; Windows 10 lacks a
  real Schannel TLS 1.3 positive path (existing ServerHost/Security skips). A1 still needs the full-stack and
  Linux weak-network rerun; runtime/config checklist is in [EXPERIMENTS.md](EXPERIMENTS.md).
- Linux sendmmsg/recvmmsg was not exercised by WeakNetBench itself (in-process transport); it is covered by the
  real-socket loopback test and must be measured on A1. UDP_SEGMENT/UDP_GRO cmsg offload is not implemented.
- CPU-s/GiB includes both endpoints, the shaper and SHA-256; no client-only CPU or full-stack comparison to
  Hysteria2/Tsubasa is claimed. High-loss runs allocate more (repair queues/arrays); allocation is reported per run.
- BBR at 0% loss / 120-200 ms RTT has the queue-drop + zero-parity HARQ tail weakness documented above. Probes
  and Startup caps are bounded, but fairness is not formally proven, and BBR is still opt-in.
- Fate is still the default. The 5% loss anchor is effectively tied with BBR/Brutal after the 8-row FEC change,
  and Fate stays valid at 10-20% loss / high RTT; default mode changes still need product-stack A1 evidence and
  a lead decision.
