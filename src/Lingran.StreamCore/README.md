# Lingran.StreamCore — product engine slice (local integration)

Status: clean-room C# StreamCore wire v2 engine integrated with the independent QA, shared-UDP carrier, TLS 1.3/TS1Q
security layer and the `streamCoreV1` Config/CLI/ServerHost profiles (ALPN `ts1-streamcore/1`). This slice makes
**no** A1 or public network performance claim. All measurements in this README are local loopback on the
development host unless explicitly labelled non-A1. Loss-recovery mechanisms and local weak-network screening are
summarized in the bullets below; the old RATECONTROL/EXPERIMENTS planning docs were removed by the carrier-convergence
change, and gate evidence still requires a pre-registered A1 run.

## Layout

- `src/Lingran.StreamCore` — protocol config, wire v2 codec, GF(256)/Cauchy FEC block, adaptive rate + parity
  controller (`FateRateController`, plus opt-in clean-room `BrutalRateController` and `BbrRateController` selected by
  `RateControlMode`), paced sender, receiver, lazy bounded byte rings, cookie handshake, full-duplex session and
  `StreamCoreStream : Stream`.
- `src/Lingran.StreamCore.Carrier` — single-socket shared UDP listener, endpoint+SessionId demux, per-session
  bounded datagram transports and handshake processor adapter.
- `src/Lingran.StreamCore.Security` — TLS 1.3-only/ALPN `ts1-streamcore/1` layer with explicit roots/EKU/hostname
  validation and in-TLS TS1Q bearer admission; see its own README for scope and tests.
- `tests/Lingran.StreamCore.Tests` — engine unit/loopback/G5-equivalence/rate-control tests (101 at this branch, including rate-control/weaknet and SendWaiter timer regression tests, adaptive parity/settle/extra-parity/HARQ and BBR delivery-sample regressions, duplicate-repair accounting, plus Linux batch/managed IO-mode cases, bounded batch-retry state-machine tests, forced close-timeout path plus pending ReadAsync/WriteAsync waiter unblocking, REPORT HMAC authentication, SIMD FEC recovery reuse, canonical plan-cache reuse, `LoadPending` block-seal equivalence, bounded `OwnFecBlock` pooling and synchronous-send transport fast-path regressions).
- `tests/Lingran.StreamCore.Blackbox.Tests` — independent black-box/adversarial QA (32) with `run-qa.ps1`.
- `tests/Lingran.StreamCore.Carrier.Tests` — carrier tests (46, including the real shared-socket `StreamCoreUdpServer` ↔ `StreamCoreDuplexSession` loopback, bounded per-session outbound queue unit tests for control priority/backpressure/cancellation/close/failure accounting, and a four-session real shared-socket echo test with exact counter conservation).
- `tests/Lingran.StreamCore.Security.Tests` — security tests (90).
- `tests/Lingran.StreamCore.Bench` — public-API loopback benchmark console (one-way + full-duplex).

## Public API summary

- `StreamCoreDuplexSession(Socket connectedSocket, StreamCoreSessionContext context, ProtocolConfig? config = null, bool leaveOpen = false)`
- `StreamCoreDuplexSession(IStreamCoreDatagramTransport transport, StreamCoreSessionContext context, ProtocolConfig? config = null, bool leaveTransportOpen = false)`
- `IStreamCoreDatagramTransport`: `ReceiveAsync(Memory<byte>, CancellationToken)`, `SendAsync(ReadOnlyMemory<byte>, CancellationToken)`, `IAsyncDisposable`.
- `IStreamCoreSyncSendTransport` (optional companion interface): `void Send(ReadOnlySpan<byte>)`. A session prefers this path when its transport implements it. `Send` may send inline or hand off to a bounded internal queue and return once accepted; it must fail closed before acceptance (throw when closed or over a hard capacity) and must account for accepted-but-unsent datagrams on close instead of silently dropping them. `SendAsync` remains the asynchronous entry point and surfaces per-datagram delivery failures as exceptions.
- `StreamCoreStream : Stream`: sync/async read/write, cancellation-aware blocked reads backpressure the receiver;
  writes backpressure on the bounded send ring. `CompleteWriting()` / `CompleteWritingAsync()` close only the local
  write direction after sealing a partial tail and queueing END; the async form waits until END is locally announced
  (not peer acknowledgement). Reads remain open for the peer direction.
- `StreamCoreHandshakeServer` / `StreamCoreHandshake`: cookie Retry/Accept helpers for connected UDP sockets;
  `Cleanup(nowMs)` reclaims expired pending entries, consumed-Accept tombstones and idle IP buckets.
- `StreamCoreSessionStats`: byte/packet/block/FEC/repair/report/security counters plus pacing, RTT p50, current base
  parity rows, partial/zero-parity block counts, plan-cache hits/misses/count, Linux batch IO counters, and
  `ReportAuthenticationEnabled` / `ReportAuthenticationFailures` for the REPORT control-plane HMAC state.

## Wire v2 and byte stream

- 40-byte header: magic `TS`, version 2, kind, 128-bit random SessionId, direction = local role, flags, payload length,
  seq, blockId, aux, index, dataCount, baseParityRows. Packets: Data, Parity, RepairData, Report, End, keepalive/warmup,
  and handshake Hello/Retry/Accept/Drop.
- Default geometry: K=64, SymbolBytes=1400, header 40 B, packet wire 1440 B, IPv4+UDP datagram 1468 B <= MTU 1500,
  IPv6+UDP datagram 1488 B <= MTU 1500 (both validated), L2 frame 1482 B, app bytes per full block 89,600 B, lazy GF(256) Cauchy block with base parity rows + up to 8 extra
  repair rows and HARQ `RepairData` retransmission.
- Exact bytes, no padding: partial final blocks carry `ValidAppBytes`; receiver appends only valid bytes; END identifies
  the exclusive final block boundary and total exact length. Fully unseen tail blocks are represented by EndGap reports
  and repaired by HARQ; permanently missing data keeps `EndKnown` false or `IsFullyDelivered` false and partial reads do
  not return EOF early.
- `IsFullyDelivered` is true when the local outbound END is acknowledged **or** the inbound peer END has been fully
  delivered to the byte stream (and acknowledged). Dispose waits only for local outbound delivery up to `CloseTimeoutMs`.
- Reports are built by a fixed `ReportIntervalMs` timer (default 5 ms), not by a busy loop. Sender loop is paced with a
  token bucket; receiver/send engines are serialized under a gate.
- Settle guard: missing-symbol repairs from a report are acted on only after the block has aged at least
  `max(RepairMinIntervalMs, 2*ReportIntervalMs, RepairSettleRttFraction(0.5)*SRTT)`; the report watermark must cover
  the block. A report without watermark coverage waits `max(2*guard, 1.25*SRTT + 2*ReportIntervalMs + 20ms)` so
  reports built before an initial burst's packets were received cannot trigger bogus extra parity, while a permanently
  lost final sequence cannot stall the tail. Extra parity rows already in flight are tracked from the block's parity
  mask and presumed lost only after `max(RepairMinIntervalMs, 2*SRTT + 2*ReportIntervalMs + 30ms)`, preventing
  duplicate repair rows on stale reports.
- Adaptive base parity: `RowsForLossTarget` picks the smallest row count whose `BlockFailureBound` (binomial tail
  P(Binomial(dataCount + parityRows, lossEstimate) > parityRows)) is at most `AdaptiveBlockFailureTarget` (default 0.02),
  capped by `AdaptiveMaxBaseParityRows`. Initial rows use a stricter target (half) and drops need the stricter
  `target * 0.25` bound, so loss around a threshold does not oscillate rows every block. Loss samples are evaluated
  only after at least `AdaptiveMinDeltaPackets` sequence progress accumulates across reports; the evaluation
  boundary advances only when a window is actually sampled (steady 5 ms reports at 100 Mbps carry ~8 packets, so
  resetting per report previously starved adaptation and kept the initial 8 rows on A1 even with zero loss).
  At SRTT >= 80 ms the 0.5-2%
  loss band keeps at least 4 rows so a 3-row block failure does not add a repair RTT. Only BBR in Startup/Probe
  (`HighRateRegime`) sends `AdaptiveProbeBaseParityRows` (default 1) parity row at zero loss to hedge its bounded
  overdrive; Fate and fixed-rate Brutal pay no probe parity.
- HARQ/repair ordering: phase 1 sends selective `RepairData` for missing data symbols first (block gaps, or blocks whose
  extra-parity budget is exhausted), phase 2 batches missing extra parity rows (bounded per report). The receiver
  checks duplicate active `RepairData` before `CountValidPacket`, so retransmitted repairs do not inflate delivery
  estimates. BBR credits loss with sent+losts exactly once in its loss EWMA and caps delivery samples by the sender's
  own packets sent over the same window; BBR Startup uses the 1.25x overshoot only while delivery is still growing,
  otherwise 1.05x (scaled for high RTT), avoiding repeated zero-loss queue-building bursts.
- FEC recovery: `OwnFecBlock.Recover` combines the inverse matrix with the existing AVX2/AdvSimd nibble-table kernel
  (`G0Gf256.AddMulRow`) instead of a scalar per-byte GF multiply. The receiver's `RecoveryPlan` cache key is
  canonicalized to `(DataMask, DataCount, first missingCount received parity rows)` rather than the full parity mask,
  so blocks with different extraneous parity coverage share a plan; hits/misses/count are exposed in
  `StreamCoreSessionStats`. Cache capacity remains bounded at 256 plans with clear-on-full behavior.
- Optional Linux batch I/O: `ProtocolConfig.EnableLinuxBatchIo` defaults true; for an owned connected UDP socket on
  Linux with available `sendmmsg`/`recvmmsg` the session batches complete packet/report/keepalive sends and drains
  received datagrams in batches (1 ms poll when empty). The batch socket is non-blocking; `SendBatch` retries
  EAGAIN/ENOBUFS only within a retry-count and wall-clock budget (defaults 256 retries / 50 ms), aborts promptly on
  session stop, and throws `BatchSendException` carrying the exact successfully sent prefix on partial failure/timeout.
  Session `DatagramsSent`/`ReportsSent` count only that actual prefix, and the collected-but-unsent tail is treated as
  dropped (recoverable through reports/FEC/HARQ). At the start of close, pending application `ReadAsync`/`WriteAsync`
  waiters are completed immediately with `ObjectDisposedException` through a non-destructive waiter-abort marker
  (ring storage and engine-path abort flags are untouched). On a bounded close join timeout, cleanup leaves rings,
  buffers, wait primitives and native slots allocated rather than disposing objects a live thread may still touch;
  ring storage is only cleared by `Abort` after both engine loops are known joined. Explicit
  transports, `leaveOpen`, non-Linux hosts, or missing
  native entry points fall back to the managed path. `StreamCoreSessionStats.IoMode` / `BatchSendmmsgCalls` /
  `BatchRecvmmsgCalls` / `BatchPartialSends` expose the effective path; native slots are disposed only after both
  session threads are known stopped.
- Opt-in Linux UDP offload (default off, `ProtocolConfig.EnableLinuxUdpOffload` / host `--streamcore-udp-offload`):
  when the existing connected-socket batch path is available, consecutive equal-length batch slots are sent with one
  `sendmsg` carrying `SOL_UDP/UDP_SEGMENT` (capped at the 64 KiB logical GSO payload limit; variable-size or single
  runs stay on `sendmmsg`). Receives enable `UDP_GRO` only when `setsockopt` accepts it, use 8 larger (128 KiB)
  native slots while enabled, and split every coalesced payload at `gso_size` boundaries before protocol/AEAD/replay/
  TS1Q processing. `MSG_TRUNC`/`MSG_CTRUNC` messages are dropped and counted rather than parsed as a packet. Unsupported
  kernel options permanently fall back to `sendmmsg` or stay on the existing managed path; `StreamCoreSessionStats`
  exposes `BatchGsoEnabled`/`BatchGroEnabled`/`BatchGsoSendmsgCalls`/`BatchGroDatagrams`.

## Send/receive hot path (branch `v1/agent/speed-streamcore-next`)

- Optional synchronous send fast path: `IStreamCoreSyncSendTransport.Send(ReadOnlySpan<byte>)` is implemented by the
  owned-socket `SocketDatagramTransport` (direct blocking `Socket.Send`) and by the carrier's
  `StreamCoreSessionDatagramTransport` (bounded handoff to a per-session async send pump). Engine sessions prefer
  this path and avoid an async call per datagram; transports without the interface fall back to an
  `ArrayPool<byte>.Shared`-rented copy and await the returned `ValueTask` directly.
- Shared-listener outbound path: `StreamCoreUdpServer` no longer has a listener-wide `_sendGate`. Each
  `StreamCoreSessionDatagramTransport` owns a bounded outbound queue (defaults `OutboundQueueMaxDatagrams = 256`,
  `OutboundQueueMaxBytes = 1 MiB`, validated in `StreamCoreUdpServerOptions`) drained by one asynchronous pump per
  session through `Socket.SendToAsync`; different sessions can therefore have `SendToAsync` calls in flight
  concurrently on the single shared socket. A stalled destination holds only its own pump and queue, not a
  server-wide lock. `Send` copies into an `ArrayPool` buffer and returns after enqueueing (waiting for capacity when
  full); `SendAsync` enqueues through the same path and awaits actual pump completion.
- Outbound control/data priority and backpressure: separate per-session FIFOs carry control (`Report`, `End`,
  `KeepAlive`) and data (`Data`, `Parity`, `RepairData`); control drains first. Data waits once the queue reaches a
  soft limit that reserves at least a quarter of the configured capacity (minimum one slot, and one datagram is
  always allowed into an empty queue) for control, while control may use the full hard cap. Full queues wait for
  capacity (sync `Monitor.Wait`; async cancellation-aware waiters) instead of dropping: `OutboundBackpressureEvents`
  counts calls that waited, `SendAsync` cancellation while waiting is rejected before enqueue and counted in
  `OutboundRejectedCanceledDatagrams`, and after acceptance a datagram is bounded by the pump and close (cancellation
  no longer aborts an already-queued datagram).
- Outbound close/error accounting: `Close` detaches queued datagrams, returns pooled buffers, wakes blocked
  senders/receivers and cancels the pump's in-flight send. Accepted datagrams not delivered because of close are
  counted in `OutboundDiscardedClosedDatagrams`/`Bytes`; sender failures while open are counted in the transport's
  `OutboundSendFailures` and in server `TxFailures`; successful actual socket sends increment server
  `TxDatagrams`/`TxBytes`; `SendAsync` surfaces pump failures as exceptions. Per-session conservation is
  `OutboundEnqueuedDatagrams = OutboundSentDatagrams + OutboundSendFailures + OutboundDiscardedAfterClose`;
  `OutboundQueuedDatagrams`/`Bytes` gauge queued plus in-flight datagrams and never exceed the configured hard cap.
- Tradeoff: the carrier queue adds one pooled-buffer copy per outbound datagram plus an async pump await (measured
  process allocation increased ~30% in the echo probe below). Server receive remains a single synchronous
  receive/demux loop; see Known gaps.
- Linux batch path writes each engine packet straight into `_batchIo.SendSlot(...)` (no managed staging copy and no
  `_sendBuffer` allocation while batch IO is active); report and keepalive slots still start after the data packets.
- `StreamSender.WritePacket` now requires only the 40-byte header for END packets (previously it demanded
  `PacketWireBytes`, which is impossible for a short batch slot) while data/parity/repair packets still require a
  full packet slot.
- `StreamReceiver.OnPacket(in PacketHeader)` lets the session reuse the header it already parsed and validated
  instead of parsing every wire datagram twice.
- `OwnFecBlock.LoadPending` seals a block without clearing the whole `K * Stride` data area (~90 KiB at the default
  geometry): it copies only pending bytes and clears each symbol's tail padding plus unused source symbols. Reused
  blocks encode bit-identically to fresh blocks (covered by `FecBlockLoadTests`).
- Bounded `OwnFecBlock` reuse: released sender blocks (report-confirmed delivery, bounded pool of 32) and delivered or
  evicted receiver blocks (bounded pool of 8, `Data`/`Parity` cleared before reuse) are recycled instead of
  allocating and collecting ~130 KiB per block (~90 KiB of which is LOH-sized). This cut measured managed allocation
  on a 128 MiB one-way loopback transfer from 3.29 GB/GiB to 0.215–0.244 GB/GiB (see Local validation).
- Loopback caveat: the development host is shared and noisy; in the alternating A/B benchmark below the allocation
  win did not translate into a statistically distinguishable throughput or CPU-s/GB win at this managed-socket
  configuration. Report allocation numbers as allocation evidence, not as a speed claim.

## Bounds and security (transport layer)

- Lazy ring allocation: idle sessions allocate no ring/window buffers. A clean dispose (both engine loops joined)
  releases ring arrays, internal datagram/report buffers and native batch slots, but the disposed
  `StreamCoreDuplexSession` object still references the sender's preallocated fixed arrays
  (`_seqTags uint[1<<18]`, `_seqTimesUs long[1<<18]`, RTT sample storage and pending state, about 3.3 MB total) until
  the session object itself is garbage-collected. This is managed-object retention, not an unmanaged leak. On a
  bounded close join timeout, ring arrays, buffers and native slots are also intentionally retained because a live
  engine thread may still touch them; pending application Read/Write waiters are nevertheless completed immediately.
  After blocks are released or evicted each session keeps a bounded reuse pool of at most 32 sender-side and 8
  receiver-side `OwnFecBlock` instances (≈5 MiB total at the default adaptive geometry: Data 90,112 B + Parity 39,424 B
  per block), empty until the session actually seals or receives blocks; blocks are never shared across sessions and
  are reachable only through that session object.
- Bounded repair queue by count (1024) and bytes (2 MiB), data-repair priority with anti-starvation alternation, and
  per-report (8 KiB) and per-second (8 MiB) repair token buckets. Reports from the active slot must match DataCount,
  ValidAppBytes and parity masks; invalid/replayed reports are rejected and counted without repairs. In-flight HARQ
  suppression is accounted in `RepairBytesReportLimited` so a forged flood cannot amplify repairs.
- Handshake: stateless HMAC cookie bound to SessionId, nonce, remote IP:port and a 60 s monotonic time bucket (current
  or previous bucket accepted), per-IP token bucket, bounded pending table and MaxTrackedIps eviction. While pending,
  retransmitted Hello+cookie resends the identical Accept without allocating; after `TryTakePending` the consumed id
  is a bounded expiry tombstone so a replayed valid-cookie Hello is dropped. Cookie-style anti-amplification applies to
  pre-cookie TLS bytes; TLS 1.3/ALPN/TS1Q authentication is in `StreamCore.Security` above this layer.
- REPORT authentication (B1): TLS 1.3 encrypts DATA application payloads only; StreamCore wire headers, packet/FEC
  metadata and parity payloads remain visible on the wire. When a session is created through
  `StreamCoreTlsSecurity`'s TLS 1.3/TS1Q factories and both sides complete the post-TLS nonce exchange, each REPORT
  frame is appended a 16-byte truncated HMAC-SHA256 tag (`FlagReportAuthenticated`, key derived from two fresh
  32-byte nonces + session id; keys/nonces zeroed after enable). The verifier checks tag, exact length and constant-time
  MAC before parsing entries or changing sender state; missing/bad/tampered tags are rejected and counted in
  `ReportAuthenticationFailures`. `EnableReportAuthentication` discards pending untagged reports and resets all
  report-derived bootstrap state (sequence baseline, END acknowledgment, delivered progress, RTT/repair cursors and
  adaptive loss/base-parity estimates). Before enable, untagged bootstrap reports remain usable for weak-network
  recovery, but an END acknowledgement is only accepted when it carries the exact local end block and total byte
  counts after local END was announced, and a single bootstrap sequence jump above 1,048,576 is rejected without
  advancing the baseline. A report sent just before the peer enables enforcement can be rejected/counted once as an
  in-flight untagged report; signed reports resume normally. Raw `StreamCoreDuplexSession` users outside the Security
  factories do not get control-plane authentication in this slice (the enable API is internal/friend-assembly).

## Local validation (Windows 10 19045, .NET 11.0.1, SOAR-ECS; non-A1 Linux VM; 2027-01-01)

- Windows Release on branch `v1/agent/speed-streamcore-next` (base `2beaf5b5`): Engine 60/60 passed; Carrier 46/46
  passed (2 s); Blackbox QA 32/32 passed; Security 71 passed, 13 skipped (the same Windows 10 Schannel TLS 1.3
  skips), 0 failed. StreamCore-filtered integration tests: ServerHost 11 passed / 1 skipped, CLI 6/6, ClientHost
  27/27, Config 10/10, 0 failed. New carrier tests cover control-before-data ordering with data waiting at the soft
  limit and the hard cap never exceeded, concurrent sync sends bounded and fully delivered after release, blocked-session
  isolation (a blocked sender does not delay another session), `SendAsync` cancellation while waiting for capacity
  (counted, not enqueued), close discarding queued + in-flight datagrams with exact byte/datagram counters and
  unblocking a waiting sender, pump continuation after a sender failure, plus the real four-session shared-socket
  echo test: 800 exact wire echoes (200 × 296-byte wire packet per session, 4 sessions, on top of handshakes),
  `RxDatagrams == TxDatagrams == 808`, `TxBytes == RxBytes + 16 * SessionsAccepted`, `TxFailures == 0`, no queue
  drops or discarded/canceled counters, `OutboundQueuedDatagrams == 0` after drain, sessions accepted and unfaulted.
- Temporary local shared-socket echo probe (uncommitted, removed before commit; Windows 10 19045, .NET 11.0.1; four
  concurrent raw-wire Data echo sessions × 6,000 measured echoes, 1,012-byte payload, window 32; warm-up excluded;
  CPU includes client and server in one process): alternating four-pair A/B against baseline `2beaf5b5` with
  separately published binaries. Baseline goodput median **420.0 Mbps** app (range 403.3–468.8), CPU median
  **93.28 CPU-s/GB**, process allocation median 33.94 MB/run. After this branch goodput median **1004.8 Mbps** app
  (range 901.9–1176.1; +139%), CPU median **76.23 CPU-s/GB** (−18.3%), process allocation median 44.29 MB/run
  (+30.5%). Every run received all 24,000 echoes with `RxDatagrams == TxDatagrams == 26,416` (measured + 2,400
  warm-up echoes + 16 handshake datagrams per direction), `TxFailures == 0`, `OutboundBackpressureEvents == 0` and
  `OutboundDiscardedClosedDatagrams == 0`. This is local loopback carrier-path evidence only, not A1, shaped-network,
  upstream-comparison or gate evidence.
- Windows Release on branch `v1/agent/speed-streamcore` (base `1dc36de7`): Engine 60/60 passed; Carrier 41/41 passed;
  Blackbox QA 32/32 passed; Security 71 passed, 13 skipped (12 positive TLS 1.3 tests + real engine loopback skipped
  because Windows 10 Schannel lacks TLS 1.3), 0 failed. StreamCore-filtered integration tests: ServerHost 11 passed /
  1 skipped (the real TLS 1.3 + TS1Q + TcpExit loopback is the skipped case on this host), CLI 6/6, ClientHost 27/27,
  Config 10/10, 0 failed. New tests cover the real shared-socket `StreamCoreUdpServer` ↔ `StreamCoreDuplexSession`
  bidirectional loopback (96,000 B request / 64,000 B response, exact bytes, `SessionsFaulted=0`,
  `DroppedQueueFullPackets=0`), synchronous send transport usage (zero `SendAsync` calls), `LoadPending` parity
  equivalence and bounded block pooling (`BlocksAllocated` far below blocks transferred, with and without 1-in-17 data
  packet loss recovered by FEC).
- Managed-allocation probe (Release, 128 MiB one-way, `384/256/1200 managed` geometry, in-process connected UDP pair,
  3 rounds per process, rounds 1–2): baseline `1dc36de7` allocated **411,589,176–411,625,624 B** (**3.293 GB/GiB**,
  4,416 B/datagram); branch allocated **26,848,440–30,461,208 B** (**0.215–0.244 GB/GiB**, 288–327 B/datagram), a
  **92.7–93.5 %** reduction. This is a local heap-allocation probe, not a network performance claim.
- Loopback benchmark on Windows 10 (`.NET 11.0.1`, managed IO, `384 256 1200`, one final run on the branch):
  one-way **1488.58 Mbps** app, CPU 2.9219 s = **11.688 CPU-s/GB**, exact 402,653,184 bytes, zero invalid packets;
  full duplex aggregate **1942.49 Mbps**, CPU 5.3125 s = **14.179 CPU-s/GB**, exact bytes both directions.
  In an alternating 4-pair A/B against base `1dc36de7` on the same host (shared with other workload), base medians
  were one-way 1506.04 Mbps / 11.563 CPU-s/GB and duplex 1987.30 Mbps / 14.023 CPU-s/GB; branch medians were
  one-way 1551.60 Mbps / 11.938 CPU-s/GB and duplex 1938.83 Mbps / 13.875 CPU-s/GB, with overlapping ranges. No
  loopback throughput or CPU-s/GB improvement is claimed beyond the allocation reduction; the host was noisy.
- Earlier Windows baseline at `77e4a651` (before this branch): Engine 54/54, Carrier 37/37, Blackbox 32/32, Security
  71 passed / 13 skipped; managed `384 256 1200` one-way 1499.98 Mbps / 12.011 CPU-s/GB, duplex aggregate
  1905.48 Mbps / 10.255 CPU-s/GB.
- Non-A1 Linux x64 VM (1 vCPU, .NET SDK 11.0.101, OpenSSL 3.0.13; no A1 contact; pre-optimization baseline at
  `77e4a651`, **not re-run on this branch**, so Linux batch IO claims remain historical): Engine 54/54 passed including real Linux `linux-sendmmsg-recvmmsg` cases and report-auth session
  loopback (one earlier attempt hit the shared-VM loopback throughput smoke at 722.55 Mbps under load, then passed);
  Carrier 37/37; Blackbox QA 32/32 with `DOTNET_ThreadPool_ForceMinWorkerThreads=32` (cold 1-vCPU thread-pool
  starvation in the pre-existing 8-client ConcurrentHandshakes test caused two 5 s handshake timeouts otherwise; no
  product assertion failed); Security 83 passed, 1 skipped (Windows 10 Schannel-only test), 0 failed. All positive TLS 1.3
  tests and the real-engine loopback pass, now including the post-TS1Q report-auth nonce exchange and report HMAC
  verification; the Windows test run still skips TLS 1.3 positives by platform.
- Loopback benchmark on Windows 10 (`.NET 11.0.1`, managed IO, `384 256 1200`): one-way window 255.766 MiB in 1.43036 s
  = **1499.98 Mbps** app, CPU 3.000 s = **12.011 CPU-s/GB**, total read 402,653,184 bytes exact, zero invalid/duplicate
  packets (batch disabled on Windows); full duplex 256 MiB each direction in 1.68974 s = aggregate **1905.48 Mbps**
  (952.74 per direction), CPU 3.84375 s = **10.255 CPU-s/GB**, exact bytes both directions, zero invalid/duplicate,
  END/ack delivered on both sides.
- Pre-optimization commit `77e4a651` on the non-A1 Linux VM (`taskset -c 0`, 3 alternating batch/managed pairs, `384 256 1200`; not re-run on this branch):
  one-way batch 1186.98 / 1870.95 / 1946.95 Mbps (CPU 4.39 / 4.58 / 4.40 s/GB) vs managed 1089.85 / 1454.83 / 1650.33
  Mbps (CPU 5.89 / 5.57 / 5.19 s/GB); duplex aggregate batch 943.27 / 1862.65 / 2001.07 Mbps (CPU 4.53 / 4.41 / 4.28)
  vs managed 848.55 / 1741.03 / 1403.67 Mbps (CPU 9.62 / 4.91 / 5.74). All runs exact-byte with zero invalid packets,
  zero partial sends and confirmed effective IoMode. Raw logs from that earlier run lived under
  `tmp/v1.0.0-run/reports/streamcore-product-lingran-b1-20270101/`; that directory was lost when the disk filled during
  the v1.0.0 rebuild and is not present on this branch. These are single-vCPU loopback functional/CPU samples with
  high variance (not a WAN, lossy-network, A1 or public performance claim). No Linux run was performed on
  `v1/agent/speed-streamcore`; Linux batch and pooled-block equivalence still need re-measurement there.

## Known gaps / next integration work

- `streamCoreV1` is an explicit opt-in profile in Config/CLI/ServerHost/ClientHost; no default protocol change and no
  package/release wiring. This branch audited and exercised that wiring: CLI `check-config`/`check-secrets` tests 6/6;
  ServerHost `StreamCoreServerConfiguration` rejection paths and `StreamCoreServerHost` forwarding with an injected
  session factory 11 passed / 1 skipped; ClientHost composer 27/27; Config profile tests 10/10. The skipped ServerHost
  case is the real TLS 1.3 + TS1Q + TcpExit loopback (Windows 10 Schannel lacks TLS 1.3); it needs a TLS 1.3-capable
  host and was **not** re-run on this branch. The branch's local end-to-end loopback evidence is the non-TLS
  shared-socket real-server engine test above, not a CLI process launch or a TLS/TS1Q session.
- Shared `StreamCoreUdpServer` still dispatches received datagrams synchronously from one receive loop (no per-session
  receive workers or server-side Linux `recvmmsg` batching); a slow handshake response can hold that loop while it is
  awaited. Outbound sends no longer hold a server-wide lock: each session has a bounded two-priority queue and its own
  async pump issuing `Socket.SendToAsync` concurrently on the shared socket. A stalled destination is isolated at the
  user-space lock/queue level, but kernel send-buffer pressure on the single shared socket can still affect other
  destinations. Server shutdown detaches/counts queued outbound datagrams synchronously but does not explicitly await
  each session's pump task; in-flight cancellation is bounded by socket close and the transport token. No server-side
  `sendmmsg` batching is implemented. No lossy-WAN, RTT-emulated, Tsubasa/Hysteria2 or A1 numbers are claimed; the next
  single-variable matrix requires a pre-registered A1 run.
- Per-flow `StreamCoreDuplexSession` now uses optional Linux batch send/receive on owned connected sockets, but it still
  copies into batch slots inside the session loop and has no SPSC receive pipeline; the shared `StreamCoreUdpServer`
  carrier still uses its per-datagram receive/dispatch loop and per-session async send pumps. Lossy WAN throughput at
  1000 Mbps / 60 ms / 5% loss, strict CPU <=30 s/GB, L3 wire/app accounting and competition gates must be re-measured
  in a new pre-registered experiment (no A1 contact in this slice; no lossy result claimed here).
- REPORT control-plane authentication is enabled automatically only by the `StreamCoreTlsSecurity` factories after
  TLS 1.3 + TS1Q + nonce exchange. Raw-`StreamCoreDuplexSession`/custom-carrier users must not treat bootstrap reports
  as authenticated; this slice exposes no public raw-session key-setup API, so a host integrating raw sessions would
  need to route through the Security layer or add a reviewed authenticated key-exchange API. TLS encrypts DATA
  payloads only; StreamCore headers/parity/FEC metadata remain visible on the wire. No per-DATA-packet authentication
  or encryption at StreamCore itself is added in this slice.
- No TLS session resumption/renegotiation/client certificates/external revocation; bearer token is passed as the
  existing canonical 43-character string; no secret-store or Windows 11/TLS 1.3 positive validation on this host
  (covered on the non-A1 Linux VM).
- `StreamCoreSecurity` remains a standalone project; callers must supply explicit roots and certificate validation.
