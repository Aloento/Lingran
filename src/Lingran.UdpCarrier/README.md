# Lingran.UdpCarrier — experimental LUC/1 UDP carrier

Status: **experimental prototype, standalone, explicit opt-in only.** It is not referenced by any
product project and does not change the default QUIC-STREAM path or any `TS1`/`TS1Q`/`ts1-*`/`TSB_*`
profile. All code here is C#; it reuses the existing self-owned `Lingran.QuicFec` project
(`CauchyReedSolomon`, `FecLossEstimator`, `FecRedundancy`) without copying upstream code.

`luc/1` (Lingran UDP Carrier, version 1) is a block-FEC UDP carrier with a loss-tolerant,
receiver-rate-driven congestion controller. It was written to test the hypothesis that a
Hysteria2-style loss-compensated pacer plus adaptive systematic FEC can beat a stock QUIC BBR
UDP carrier on random loss without sacrificing lossless efficiency. Hysteria2 source was not
read or copied; only its published design ideas (loss-compensated pacing, bandwidth/RTT probing,
UDP session multiplexing, authentication/anti-amplification boundaries) informed this design.

## Layout

- `Protocol.cs` — constants (separate from product protocol profiles), frame/flow enums.
- `WireFormat.cs` — 24-byte little-endian header and body helpers.
- `Crypto.cs` — PSK HMAC-SHA256 handshake tags, HKDF-SHA256 per-epoch key schedule, AES-256-GCM packet
  protector with per-frame nonce = `sessionId || epoch || wireSeq` (4+4+4 bytes LE), null protector
  (explicit test-only mode).
- `LucFec.cs` — policy bridge to `Lingran.QuicFec`: adaptive parity count, Cauchy encode/decode.
- `Pacing.cs` — token-bucket pacer with a 250 µs burst budget.
- `CongestionController.cs` — original `LucCongestionController`: Startup / Drain / Cruise / Probe.
- `LucSession.cs`, `LucSession.Receive.cs` — session core: handshake, flows, block sender/receiver,
  FEC settlement, feedback, reliable-stream reassembly and repair, metrics.
- `Options.cs` — all tunables with defaults and validation.
- `Simulation.cs` — deterministic virtual-time FIFO/loss link model driving the real session code.
- `LucUdpBatchIo.cs` — connected-socket UDP I/O abstraction: Linux libc `sendmmsg`/`recvmmsg` via
  `NativeLibrary` + `Marshal.GetDelegateForFunctionPointer`, with a managed non-blocking Socket fallback
  (`auto`/`managed`/`batch` modes, bounded send queue, counters, truncation detection, cancellation).
  The constructor rejects blocking sockets; Interrupted/ConnectionReset retries are bounded to 8
  consecutive errors per call on both native and managed paths, and cancellation is checked before
  every send/receive attempt.
- `LoopbackRunner.cs` — real UDP sockets on 127.0.0.1 through `LucUdpBatchIo`, single-process tight poll loop.
- `Program.cs` — `sim`, `loopback`, `policy` CLI; every run writes a JSON result row.

## Wire and session design (LUC/1)

Header (24 bytes, LE): `verType` (version<<4 | type), `flags`, `bodyLength` (u16), `sessionId` (u32),
`flowId` (u32), `seq` (u32), `aux` (u32), `wireSeq` (u32, AEAD nonce + replay). Frame types:
Hello, Accept, Confirm, Open, OpenAck, Data, Parity, Feedback, Nack, Ping, Pong, Fin, Reset, Close, Rekey
(a Rotate request has flags=0; an acknowledgement has flags=`RekeyAck`).

Handshake: client `Hello` carries a 16-byte HMAC tag over (label, sessionId, clientNonce, geometry).
Server validates it and replies `Accept` with its nonce and tag; the client sends `Confirm`. Keys
are HKDF-SHA256(PSK) → AES-256-GCM for each direction; nonce = sessionId(4 LE) || epoch(4 LE) ||
wireSeq(4 LE); AAD is the 24-byte header. The 256-entry sliding replay window is applied only
**after** AEAD verification succeeds, so an unauthenticated packet with a forged high `wireSeq`
cannot advance replay state or block a later genuine packet.

Key rotation (`Rekey` + `RekeyAck`): `wireSeq` is a uint32 (4,294,967,295 frames per epoch at most).
Before it reaches the next epoch threshold (`RekeyThresholdPackets`, default 2^29 frames after the
epoch base), the sender emits an AEAD-protected `Rekey` request (flags=0, body `epoch+1`) under the
old epoch, switches its TX key and nonce epoch, and keeps the old protector until the peer answers
with `Rekey` flags=`RekeyAck` (body = acknowledged epoch) under the peer's TX key. While
unacknowledged, `Rekey` is retransmitted idempotently under the old key every `RekeyRetransmitUs`
(default 20 ms), with **no fixed 2 s cutoff**; old-epoch retransmissions consume only old-epoch
`wireSeq` values and do not count toward the new epoch's rotation budget. The receiver installs the
epoch+1 key immediately, replies with `RekeyAck`, keeps the previous key with a separate replay
window for `RekeyRxGraceUs` (default 4 s after the switch), and refreshes that grace on every
authenticated retransmitted `Rekey` while repeating the acknowledgement. Thus losing `Rekey` for
more than 2 s, or losing `RekeyAck` beyond the receive grace, recovers once either direction delivers
a frame; the sender fails the session closed if a second rotation becomes due before the previous
one is acknowledged. Each epoch key is HKDF(PSK, sessionId, clientNonce, serverNonce,
label||epoch); nonces are never reused across epochs. If no further epoch or wire sequence remains
(receiver `_rxEpoch == uint.MaxValue` or sender at `uint.MaxValue` when rotation is due), the
session fails closed instead of wrapping. This is key rotation, **not** forward secrecy: all epochs
derive from the static PSK.
Before `Confirm` the server counts only bytes it sent/received and never exceeds 3× received bytes.
Flow admission on the server goes through `Func<LucFlowOpenRequest, LucFlowOpenStatus>? Authorizer`;
null denies all. Flows are bidirectionally usable, id-assigned by the client, max 256 per session.

Flows: `Datagram` (best-effort, unordered; FEC only, never retransmitted) and `Stream` (reliable byte
stream: FEC + deadline NACK retransmission with receiver-driven gap/repair retries, credit window
32 MiB, ordered reassembly; byte-range verified by the benchmark harness). Stream mode is for
correctness demonstration; it is not throughput-optimized (see limitations).

FEC blocks: sequence space is block-aligned (`blockId = seq / BlockK`, index = `seq % BlockK`, K=64
max). The sender aggregates up to K units (each DATA body: 2-byte length + payload + zero padding to
`SymbolBytes`) and seals on K units or after `BlockFlushUs` (4 ms). `r` parity symbols are chosen
per block from `FecLossEstimator.Estimate` (Wilson upper bound over recent blocks) via
`FecRedundancy.ChooseRepairCount(kActual, p, 0.002, 32, 0.5)`; at zero estimated loss `r = 0`.
Parity is Cauchy GF(256) over the full K slots with unused tail slots zeroed. `PARITY` frames carry
`seq = blockId` and `aux = parityIndex | kActual<<8 | r<<16`. The receiver holds a block until all
data symbols arrive, FEC decodes (parity count ≥ missing), or a deadline
`clamp(2*srtt + 10 ms, 40 ms, 500 ms)` expires. Datagrams are delivered immediately on DATA and
recovered units on decode; stream units go through the reassembly map.

Feedback: receiver sends a 40-byte fixed part (cumulative delivered bytes, cumulative received wire
bytes on this flow, delivered/recovered/failed units, entry count, receiver timestamp µs) plus up to
24 block entries (blockId, kActual, direct DATA count, decoded flag) every 500 µs or when 24 entries
accumulate. A zero-entry heartbeat keeps RTT echo and receiver-rate samples flowing while blocks
are open. The sender uses entries to feed the FEC loss estimator, retire per-block inflight bytes
(with a `max(200 ms, 3*srtt)` leak timeout), and computes bandwidth from receiver-clock intervals
(`dt ≥ 2 ms`, up to 2 s) as `ΔwireBytes*8/dt`, normalized by `1/max(0.5, 1 - randomLoss)` when the
path is not queue-inflated. RTT samples come from echoed `seq` entries in a 65,536-slot ring.

Congestion control (`auto`; unified defaults `InitialRateMbps=100`, `StartupGain=1.12` in core,
simulator and loopback): receiver-rate samples are kept as a max over `max(300 ms, 2 RTT)`.
Startup (gain 1.12, cwnd 1.05×BDP) ramps until two no-growth rounds (raw wire-rate growth below
`StartupMinGrowthFraction`, default 5%) or a queue alarm; Drain (gain 0.95) until the queue signal
clears; Cruise (gain 0.98) probes with gain 1.01 for one round every 6 rounds. Queue alarm:
`srtt - minRtt > max(1.5 ms, 1.5% minRtt)`, evaluated on each RTT sample and each round. cwnd =
`min(64 MiB, max(512 KiB, B*minRtt/8 * 2.0))` outside Startup.

Loss-normalization quarantine and conservative startup (phase 2): startup congestion loss used to
feed the 64-block random-loss estimator after the queue drained, so `1/(1-loss)` inflated receiver
rate samples and caused positive-feedback bursts. `LucCongestionController.DrainEvents` now
invalidates the random-loss estimator at every Drain, and rate normalization is suppressed for
`max(500 ms, 4×SRTT)` after a Drain and clamped to 1.25x. Startup gain 1.65 → 1.12 removes the
lossless startup tail-drop burst. Echo `seq=0` is a wire sentinel for "no echo pending" and is no
longer mistaken for the first DATA frame (which produced bogus 390 ms RTT samples and false queue
alarms at low rate). Random loss raises pacing via normalization; only queue delay drains it.
`FixedRate` mode (Brutal-like) is kept strictly as an ablation control.

RTT samples: handshake, periodic Ping/Pong, and echoed DATA `seq` entries in a 65,536-slot ring
(echo 0 is ignored). Feedback with no pending echo does not sample RTT.

## Public interface (integration seam for later productization)

```csharp
var session = new LucSession(isClient, options, sendFrame, nowUs);
session.Start(nowUs);
session.OnPacket(packet, nowUs);      // from the UDP socket receive path
session.Tick(nowUs);                  // timers: pacing, FEC deadlines, feedback, handshakes, rekey, idle timeout
long due = session.NextDueUs(nowUs);  // next suggested wake-up, or -1
bool ok = session.TrySendDatagram(flowId, payload, nowUs);
int n = session.WriteStream(flowId, data, nowUs);
session.CompleteStream(flowId, nowUs);
```
`Authorizer` is the only application-policy hook on the server side. The prototype deliberately
has **no** product wiring: a future opt-in mode would sit behind an explicit new config/carrier
selector and entry/socks dispatch, map Datagram flows to UDP association datagrams and Stream
flows to TCP-like byte pipes, and must not become a fallback for QUIC-STREAM. The product
constants and default stack were not touched. A separate product-integration design note lives
outside the repository (`tmp/v1.0.0-run/reports/lingran-udp-carrier-product-integration-20270101.md`).

Threading/lifetime contract: `LucSession` and `LucUdpBatchIo` are single-owner-thread objects
(one driver thread calls OnPacket/Tick/send/receive in order; callbacks are synchronous).
`LucUdpBatchIo` locks around its own state so a different thread may `Dispose` it, but a receive
callback must not dispose it or close the socket. `LucSession` has no internal lock; callers must
serialize access. `LucUdpBatchIo.Dispose` frees only its native staging memory and never closes the
owning `Socket`. Session memory is bounded by: max 256 flows, 1024 active receive FEC blocks
(session-wide), 65,536 pending reassembly units (session-wide), 32 queued outgoing blocks, max cwnd
64 MiB, send ring 65,536 slots per sending flow, and `IdleTimeoutUs` 120 s. The idle timer is
refreshed only after a frame for this session passes AEAD (or, in the explicit test-only null
protector, session-id/length checks) and replay acceptance; forged, unauthenticated, wrong-session
and replayed datagrams cannot extend it. Worst-case buffered
receive-symbol memory at max geometry is ~90 MiB (1024 blocks × 64 × 1400 B) plus up to 65,536
reassembly payload arrays, send rings ~0.75 MiB per sending flow and cwnd up to 64 MiB — hundreds of
MiB per session worst case, not a small constant.

## CLI

```
dotnet run -c Release --project src/Lingran.UdpCarrier -- sim --label NAME --flow datagram|stream \
  --loss-pct 5 --rtt-ms 120 --link-mbps 1000 --warmup-ms 2000 --measure-ms 3000 --drain-ms 1500 \
  [--initial-rate-mbps 100] [--startup-gain 1.12] [--aead] [--fec on|off] \
  [--cc auto|fixed --fixed-rate-mbps 950] --out result.json
dotnet run -c Release --project src/Lingran.UdpCarrier -- loopback --label NAME --warmup-ms 5000 \
  --measure-ms 3000 --drain-ms 400 [--aead] [--cc auto|fixed] [--initial-rate-mbps 100] \
  [--io-mode auto|managed|batch] [--io-batch 64] [--rekey-threshold N] --out result.json
dotnet run -c Release --project src/Lingran.UdpCarrier -- policy
```
Defaults in `LucCarrierOptions`, `LucSimOptions` and `LucLoopbackOptions` are `InitialRateMbps=100`
and `StartupGain=1.12`. Each result JSON records `commit` from the `LUC_COMMIT` environment variable
(or `unset` when omitted) and `arguments` from the actual process command line, so evidence can be
bound to a commit and exact invocation.

## Measured summary (details and raw JSON in the exploration report)

Phase-1 historical baseline (commit `a85a9e49`, superseded startup controller; kept for context and
**not** the current defaults): 1 Gbps modelled link each way, 60 ms one-way propagation (120 ms RTT),
1100-byte datagrams, K=64, SymbolBytes=1102, null protector unless `--aead`, warmup 2 s, measure 3 s,
drain 1.5 s, seed 1. These are virtual-time model results, **not** network measurements.

| arm | forward app Mbps | forward delivery | wire/app | FEC parity/data | FEC blocks decoded | link queue drops | p95 RTT ms |
|---|---|---|---|---|---|---|---|
| loss0 auto (datagram) | 910.4 | 1.0000 | 2.13 | 0.005 | 0 | 0 | 129.4 |
| loss0 auto AEAD | 910.4 | 1.0000 | 2.27 | 0.005 | 0 | 0 | 129.4 |
| loss5 auto seed 1/2/3 | 784.3 / 783.2 / 799.1 | 0.9999–1.0000 | 2.41–2.47 | 0.170–0.171 | 8579–8784 | 0 | 122.8–124.0 |
| loss5 auto AEAD | 783.1 | 0.9999 | 2.52 | 0.171 | 8499 | 0 | 123.3 |
| loss5 auto FEC off | 633.6 | 0.9501 | 2.26 | 0 | 0 | 0 | 123.0 |
| loss5 fixed 950 ablation | 792.8 | 0.9999 | 2.40 | 0.170 | 8684 | 0 | 120.3 |
| loss10 auto | 727.3 | 0.9999 | 2.70 | 0.285 | 8208 | 0 | 124.9 |
| loss20 auto | 139.1 | 1.0000 | 3.72 | 0.499 | 1424 | 0 | 1785.9 |
| loss0 cold start (no warmup) | 718.9 | 0.9721 | 2.31 | 0.053 | 417 | 11614 | 129.6 |
| stream loss0/loss5 | 607.7 / 457.6 | 1.0000 / 1.0000 | 3.05 / 3.44 | 0.005 / 0.173 | 0 / 6623 | 0 / 0 | 129.4 / 123.8 |

`forward` = client→server datagrams verified by a per-payload sequence verifier; delivery is the
fraction of units accepted in the measured window that were verified delivered by the end of drain.
The client echo path (`appMbps`) is lower on some arms because the benchmark's best-effort echo sink
drops when `TrySendDatagram` returns false under cwnd backpressure (e.g. loss0: 849.2 Mbps / 96.1%
with 10,885 sink drops; loss5 seed 1: 744.8 Mbps / 98.0%); with 1.5 s drain a returned datagram can
also fall outside the window. Zero corrupted payloads in every arm.

Phase-1 Windows loopback (historical; real UDP sockets on 127.0.0.1, 16 MiB buffers, single-threaded
poll driver, 1500 ms warmup / 4000 ms measure / 500 ms drain, 3 repetitions per arm, CPU = in-window
process CPU per delivered application GB including driver and both endpoints; **CPU-bound driver, no
loss/RTT impairment, not an A1 or Hysteria2-comparable measurement**). These phase-1 rows used the
old startup gain 1.65 and per-frame SendTo/ReceiveFrom; phase-2 numbers are in the report addendum:

| arm | app Mbps (3 reps) | strict CPU s/GB (3 reps) | RTT p50 / p95 ms | delivery |
|---|---|---|---|---|
| auto + AEAD | 599.6 / 602.1 / 552.1 | 13.34 / 13.29 / 14.49 | 0.48–0.52 / 0.75–0.84 | 0.976–1.000 |
| auto + Null | 798.2 / 720.3 / 720.4 | 10.02 / 11.15 / 11.02 | 0.48–0.52 / 0.74–0.81 | 0.986–1.000 |
| fixed 1500 + AEAD | 624.7 / 597.0 / 571.2 | 12.81 / 13.40 / 14.12 | 1.22–1.30 / 1.57–1.72 | 1.000 |
| fixed 1500 + Null | 764.7 / 754.4 / 727.9 | 10.42 / 10.65 / 10.73 | 0.98–1.05 / 1.26–1.47 | 1.000 |

Process CPU is ~3.7–4.0 s per 4 s wall window: the single-threaded C# driver saturates one core and
is the bottleneck, so throughput here does not indicate the line rate the carrier could sustain.
Stream-mode loopback (one smoke run) delivered ordered bytes correctly but only 351.7 Mbps forward
/ 214.4 Mbps echo with 36.88 s/GB and 4.03 wire/app; stream mode is not performance-ready.

### Round-3 current-default simulator rows

Deterministic virtual-time simulator at the unified defaults (`--initial-rate-mbps` omitted), 1 Gbps
modelled link, 120 ms RTT, seed 1, datagram, FEC on, 1100-byte datagrams, K=64:

| arm | warmup / measure / drain ms | forward Mbps | forward delivery | overall delivery | queue drops | failed blocks | notes |
|---|---|---|---|---|---|---|---|
| cold loss0 | 0 / 2500 / 500 | 553.8 | 1.0000 | 0.9634 | 0 | 0 | p95 124.3 ms |
| warm loss0 | 2000 / 3000 / 1500 | 911.3 | 1.0000 | 0.9989 | 0 | 0 | p95 121.8 ms |
| cold loss5 | 0 / 2500 / 500 | 422.7 | 0.9986 | 0.9722 | 0 | 89 | decoded 3710, parity/data 0.171 |
| warm loss5 | 2000 / 3000 / 1500 | 789.6 | 1.0000 | 0.9845 | 0 | 2 | decoded 8364, parity/data 0.172 |
| warm loss0 AEAD, rekey threshold 5000 | 2000 / 3000 / 1500 | 896.7 | 1.0000 | 1.0000 | 0 | 40 | 53 rekeys sent/received, 319 retx, 0 auth drops |

Loopback rows (Windows managed fallback and Linux VM auto batch) are regenerated at the same clean
commit and summarized in the exploration report addendum; raw JSON records `commit`, `arguments` and
all counters. Loopback values are noisy and are not repeated here as if fixed constants.

## Tests

`tests/Lingran.UdpCarrier.Tests` (xunit; run `dotnet test tests/Lingran.UdpCarrier.Tests -c Release`):
FEC encode/decode recovery and zero-loss parity policy; PSK-dependent handshake tags; AEAD handshake
and flow open; wrong-PSK rejection; authorizer deny; anti-amplification bound before Confirm; tampered
AEAD datagram rejection with recovery of later traffic; replay-window rejection; explicit null-protector
mode; simulator datagram loss0 near capacity and zero parity in steady state; loss5 FEC recovery;
loss20 FEC; loss5 reliable stream ordered delivery; fixed-seed deterministic repeat; AEAD loss5 sim;
real-socket loopback smoke; invalid-tag high-wireSeq replay non-interference; forced epoch rekey with
old/new key and replay separation; lost Rekey retransmission under the old key and RekeyAck; Rekey lost
for >2 s recovering after retransmit-until-ack; RekeyAck lost beyond the receive grace recovering via
refreshed grace; uint32 epoch ceiling fail-closed (receive wrap rejection and send exhaustion); FinAck
loss and idempotent retry; cold-start loss0 zero tail drops; warmup loss5 auto convergence; default
agreement across core/simulator/loopback; idle timeout not refreshed by forged wrong-session/bad-tag
packets but refreshed by genuine authenticated traffic; managed batch queue/cancellation/dispose
ownership; blocking-socket rejection; bounded managed Interrupted/ConnectionReset retries with
cancellation; Linux batch/fallback selection and Linux truncation skip (platform-gated). Current total:
**35 tests**.

## Round-3 review-fix validation

- Defaults are unified: `LucCarrierOptions`, `LucSimOptions` and `LucLoopbackOptions` all default to
  `InitialRateMbps=100` and `StartupGain=1.12`; `Program.cs --help` prints the same values. Each result
  JSON records `commit` (from `LUC_COMMIT`, or `unset` when omitted) and `arguments` (actual process
  command line).
- Idle timeout (120 s) is refreshed only after session-id/length checks, AEAD verification and replay
  acceptance (or the documented null-protector checks); forged packets cannot keep a session alive.
- Rekey retransmits under the old epoch until `RekeyAck`; the receiver repeats its ack and refreshes
  previous-key grace on each retransmitted `Rekey`. Regressions cover >2 s loss of `Rekey` and >4 s
  loss of `RekeyAck`; uint32 epoch ceilings fail closed.
- `LucUdpBatchIo` rejects blocking sockets, bounds managed Interrupted/ConnectionReset retries to 8
  consecutive errors per call and checks cancellation before every retry; unit tests inject those
  socket errors and verify the bound/cancellation plus blocking-socket rejection. The Linux batch path
  is re-verified on the VM loopback.
- Loopback rows (Windows managed fallback and Linux VM auto batch) were regenerated at the same clean
  commit; exact numbers, counters, host details and measurement boundaries are in each evidence JSON
  and the exploration report addendum. Earlier round-2 loopback numbers were produced at `cbd13cd7`
  with explicit `--initial-rate-mbps 100` and are superseded for provenance; see the report history.
- Measurement boundary: simulator rows are virtual-time model output; loopback rows are real kernel
  UDP on 127.0.0.1 with one CPU-bound driver thread and no HTB/netem impairment. None is A1, a real
  network or a Hysteria2 comparison.

## Known limitations

- 2027-01-01 audit: the managed batch fallback now caches its send/receive delegates and skips empty
  `Socket.Available == 0` polls without throwing, and the loopback driver caches its endpoint handlers.
  Local loopback allocation fell from ~361 MB/GB delivered to ~15–20 MB/GB; see
  [the fair measurement plan and audit notes](../../docs/en/luc1-fair-measurement.md) for measured ranges,
  the Hysteria2 comparison frame and the executable two-host testbed plan (not yet executed).
- No real-network, HTB/netem, A1 or Hysteria2 loss/RTT measurement exists for LUC/1. Simulator results
  are virtual-time model output; Windows and Linux VM loopback are real kernel UDP loopback without
  impairment and with a CPU-bound single driver thread. None of this is evidence of beating Hysteria2.
- Conservative startup gain 1.12 makes the first seconds slower than the old 1.65 probe on high-BDP
  paths; it is a deliberate trade to eliminate the lossless startup overshoot. Startup still relies
  on receiver-rate growth and queue-RTT alarms; no formal fairness proof or multi-flow testing exists.
- At 20% random loss the FEC overhead cap (50%, max 32 parity per 64) is reached, the estimator
  saturates and auto mode degrades (139 Mbps, p95 RTT ~1.8 s). The prototype does not claim weak
  network superiority beyond ~10% loss.
- Reliable `Stream` mode is correct and byte-verified but slower than datagram mode and shows
  substantial NACK/retransmission and feedback overhead; it is not yet suitable as a TCP substitute.
- Feedback/timing rely on a shared or monotonic microsecond clock convention per endpoint; only
  timestamp deltas are compared, but sub-millisecond loopback RTTs interact with the 500 µs feedback
  timer and make the auto bandwidth estimator conservative.
- Security: PSK is a static shared token (prototype); keys are rotated with authenticated `Rekey`/
  `RekeyAck` frames and epoch-bound nonces, but there is **no forward secrecy** (all epochs derive from
  the static PSK; PSK compromise decrypts every epoch), no 0-RTT, no address migration, no cookie
  exchange and no formal protocol review. AES-256-GCM and HMAC/HKDF use .NET primitives.
- Batch I/O: only the Linux x64/arm64 glibc `sendmmsg`/`recvmmsg` path is validated (real Linux VM
  loopback). Non-Linux platforms, non-glibc libc implementations, musl, ABI mismatches and missing
  exports fall back to managed `Socket` calls; `--io-mode batch` throws `PlatformNotSupportedException`
  when unavailable. Callers must configure sockets non-blocking; the constructor rejects blocking
  sockets. Native batch I/O has no platform-independent unit test on Windows; the managed fallback and
  its bounded retry policy are unit-tested with injected socket errors. The driver is still one thread;
  batching reduces syscall count, it does not add multi-core scaling.
- Memory/lifecycle limits are bounded caps, not an allocator-level global budget: see the caps in
  the threading/lifetime paragraph. Idle timeout closes an established session after 120 s with no
  authenticated, non-replayed frame for that session; this is session-level, not per-flow idle eviction.
