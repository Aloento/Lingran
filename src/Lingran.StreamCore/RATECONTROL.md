# StreamCoreV1 rate control and weak-network regression (local, non-A1)

Status: local Windows validation of the clean-room C# implementation on branch `v1/agent/speed-streamcore`,
.NET 11.0.1. Nothing here is A1, Linux product-stack, Tsubasa or Hysteria2 comparison evidence; see
[EXPERIMENTS.md](EXPERIMENTS.md) for the next single-variable experiments. The mechanisms are implemented from
public congestion-control ideas with original C# code; no upstream protocol source was copied or translated.

## API and how to opt in

- `RateControlMode` (`src/Lingran.StreamCore/RateControlMode.cs`): `Fate = 0` (default), `Brutal = 1`, `Bbr = 2`.
- `ProtocolConfig`: `RateControlMode`, `BrutalRateMbps` (the only fixed-rate property; there is no
  `FixedRateMbps`), `BbrPacingMargin` (default 0.04), `BbrBandwidthFilterMs` (2000), `BbrRttAlarmMinMs` (10),
  `BbrMaxLossFactor` (2.5), `BbrStartupOvershootCapRatio` (1.25), `BbrLossSpikeFraction` (0.08).
- `StreamCoreClientOptions.ProtocolConfig` (nullable) is passed to every per-flow TLS 1.3 session.
- Client CLI (`lingran run|check-config`): `--streamcore-rate-control fate|brutal|bbr`; `brutal` requires
  `--streamcore-rate-mbps <n>` in `(0, 100000]`. These flags are rejected unless the configured profile is
  `streamCoreV1` on `run`/`check-config --check-secrets` (and rejected for non-StreamCore in parsing validation).
- ServerHost (`serve|check-config` and `ServerHostOptions`): `--streamcore-rate-control` and
  `--streamcore-rate-mbps`, mapped to `ServerHostOptions.StreamCoreRateControlMode` /
  `StreamCoreBrutalRateMbps` and then `StreamCoreTlsServerOptions.ProtocolConfig`. Omitted flags keep Fate.
- No JSON schema change: these are explicit host/CLI opt-ins for existing StreamCoreV1 sessions.
- Merge note: another branch prototype used `ProtocolConfig.FixedRateMbps` + `FateRateController(fixedMode)`.
  That field is deliberately not duplicated here. Use `RateControlMode = Brutal; BrutalRateMbps = <n>` as the
  single fixed-rate API; keep `fixedMode` only as an internal test seam if that branch needs it.

## Semantics, bounds and fairness

### Fate (default; repaired feedback collapse)
- Delivery estimate comes from the receiver's cumulative packet counter over a 200-500 ms window (at least
  ~2x SRTT), sampled at most every 50 ms and capped at 1.05x current pacing. Legacy per-report delta samples are
  ignored: timer bunching and Startup bursts made them exceed the physical link by large factors.
- Startup uses the smoothed fresh-delivery reference, a 1.5x overshoot cap and saturation drain, so it cannot
  keep multiplying a spiky sample into a standing queue overflow.
- Loss is attributed by send-time regime as before, but drain-period losses and reports for packets sent just
  before a drain are excluded. Low-rate loss above 15% is classified as queue congestion (factor 1.0), not random
  loss; random loss below that ceiling is compensated up to `MaxLossFactor` (1.5, validated 1..4).
- RTT inflation compares smoothed RTT to the minimum smoothed RTT (raw minima include a report-timer tick).
- If the delivery filter collapses below half of a recently observed rate, and the cooldown has elapsed, Fate
  re-enters bounded Startup (`startup-recovery`) instead of waiting for +10% probes. Recent-best memory decays
  0.5% per round (half-life ~7 s at RoundMs=50) so a genuinely narrower path still converges.
- Fairness: delivery-rate following with loss compensation; no formal fairness or bounded-latency proof. One flow
  with a stale high random-loss factor can add at most 1.5x headroom; the 15% ceiling stops queue-loss escalation.

### Brutal (fixed-rate, loss tolerant)
- PacingRateBps = BrutalRateMbps * 1e6 for the session lifetime; feedback only feeds diagnostics. Bounded by the
  configured rate; zero RTT/loss responsiveness. Operator must size it for the path and flow count; sending above
  capacity is intentionally allowed and can starve competing traffic. This is Hysteria2-Brutal-style clean-room
  pacing only; no upstream code.

### BBR (delay/loss aware, bounded probing)
- Startup grows geometrically but caps pacing at delivered x min(1/(1-loss), 2.5) x 1.25 and exits on a plateau
  or congestion. Cruise paces at delivered x lossFactor x (1 - BbrPacingMargin), with a one-round 1.10x Probe every
  8 rounds. Drain paces at 0.8x delivered for 1..DrainMaxRounds; 0.8-2.5x and margin bounds are validated.
- A loss EWMA above the slow random-loss baseline + 0.08, or RTT inflation, triggers Drain. Drain samples and
  queue-drain losses are excluded from the bandwidth filter and random-loss headroom.
- A two-round post-drain/post-probe grace window prevents already-queued reports from immediately re-triggering
  Drain. If two RTT-only drains fail to lower SRTT while delivery stays healthy, the minimum SRTT baseline is
  relearned; this breaks the margin=0.03 drain spiral observed on the Windows harness.
- Fairness: not formally guaranteed. Probing is bounded to 1.10x for one 50 ms round and Startup to 1.25x delivered
  after the first estimation window; standing RTT inflation is drained, then the baseline is relearned.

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
- Metrics: `goodputMbps` is FairBench-style `windowBytes / (lastCompletion - submitTicks[warmupChunks])`; this
  window includes any warm-up backlog still in flight, so it under-reports when the write ring absorbs the file.
  `steadyGoodputMbps` is `windowBytes / (finalRead - warmupReadBoundary)` and is the better local tuning metric.
  `cpuSecondsPerGiB` and `allocMiB` are process-wide over the steady window (client + server + in-process shaper +
  SHA-256), so they are not comparable to a single-process FairBench CPU counter. `latencyP50/P95/MaxMs` are
  per-64KiB-chunk submit-to-completion times (includes write-ring/prequeue backlog). Correctness requires exact
  byte count, SHA-256 match and all completions; a timeout returns `valid=false` with partial counters.

## Local results (Windows 10 19045, .NET 11.0.1, shared host; non-A1)

Command above with `--link-mbps 100 --rate-mbps 100 --rtt-ms 20 --bytes-mib 32 --warmup-mib 8 --runs 2`,
adaptive parity, 64 KiB chunks, default BBR margin 0.04. Each cell shows run 0 / run 1.

| Mode | loss % | steady goodput Mbps | submit-window goodput Mbps | p95 ms | CPU-s/GiB | alloc MiB | queue drops | base parity | FEC recovered |
|---|---:|---|---|---|---:|---:|---:|---:|---:|
| Fate | 0 | 87.81 / 89.20 | 65.47 / 66.89 | 864 / 824 | 131.3 / 111.3 | 0.98 / 0.96 | 0 / 0 | 0 / 0 | 0 / 0 |
| Fate | 5 | 67.30 / 76.39 | 49.95 / 58.48 | 1152 / 951 | 147.3 / 126.0 | 2.65 / 2.46 | 0 / 0 | 12 / 12 | 363 / 361 |
| Brutal | 0 | 96.97 / 96.40 | 71.50 / 71.21 | 777 / 771 | 114.7 / 101.3 | 1.60 / 1.07 | 0 / 0 | 0 / 0 | 0 / 0 |
| Brutal | 5 | 81.20 / 81.05 | 60.75 / 61.03 | 900 / 884 | 130.0 / 119.3 | 2.65 / 2.59 | 0 / 0 | 12 / 12 | 366 / 364 |
| BBR | 0 | 93.65 / 93.35 | 69.59 / 69.50 | 800 / 797 | 119.3 / 108.7 | 0.95 / 0.96 | 0 / 0 | 0 / 0 | 0 / 0 |
| BBR | 5 | 85.03 / 81.43 | 63.91 / 61.87 | 891 / 886 | 126.0 / 122.7 | 2.47 / 2.47 | 0 / 0 | 12 / 12 | 364 / 363 |

Before the fixes, Fate on the same class of cell (16 MiB / 4 MiB warm-up) delivered ~6.76 Mbps at 0% loss and
~3.26 Mbps at 5% loss with 6,528-10,831 queue drops. The repaired Fate run is 80/81 unit tests (one shared-host
throughput smoke failed in the full run and passed alone in 3 s), 46/46 Carrier, 32/32 Blackbox, 71 passed/13 skipped
Security (same Windows 10 Schannel skips), 210 passed/31 skipped ServerHost, 131 passed/11 skipped CLI; the focused
`RateControlTests` class is 21/21. BBR margin 0.03 at 5% loss was also run 3x after the RTT-baseline fix: valid 3/3,
steady 85.83/82.87/83.09 Mbps, zero queue drops. Raw JSON for the final table is in the git-ignored `tmp/final-*.json`
of the worktree that produced it and is not committed.

## Known gaps / not yet done

- No A1/Linux run of the full TLS 1.3 + TS1Q + SOCKS5 + TcpExit product stack on this branch; Windows 10 lacks a
  real Schannel TLS 1.3 positive path (existing ServerHost/Security skips). A1 still needs the full-stack and
  Linux weak-network rerun.
- Linux sendmmsg/recvmmsg was not exercised by WeakNetBench itself (in-process transport); it is covered by the
  real-socket loopback test and must be measured on A1. UDP_SEGMENT/UDP_GRO cmsg offload is not implemented.
- FEC at 5% loss still uses 12 base parity rows (~18.75% wire overhead over data symbols); no parity reduction or
  GSO/GRO work is in this change.
- CPU-s/GiB in this harness includes both endpoints, the shaper and SHA-256; no client-only CPU or full-stack
  comparison to Hysteria2/Tsubasa is claimed. Fairness is bounded by the documented pacing caps, not proven.
- Fate is still the default; BBR is an explicit opt-in with better 5% loss result (85.03/81.43 vs Fate
  67.30/76.39 Mbps steady) and slightly lower 0% loss result (93.65/93.35 vs 87.81/89.20 Mbps steady); choosing
  BBR as default needs product-stack A1 evidence and a lead decision.
