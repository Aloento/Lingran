# Lingran.StreamCore — product engine slice (local integration)

Status: clean-room C# StreamCore wire v2 engine integrated locally with the independent QA, shared-UDP carrier and
TLS 1.3/TS1Q security slices. This is **not** wired into ClientHost/ServerHost/Config/CLI yet and makes **no** A1 or
public network performance claim. All measurements in this README are local loopback on the development host.

## Layout

- `src/Lingran.StreamCore` — protocol config, wire v2 codec, GF(256)/Cauchy FEC block, adaptive rate + parity
  controller (`FateRateController`), paced sender, receiver, lazy bounded byte rings, cookie handshake, full-duplex
  session and `StreamCoreStream : Stream`.
- `src/Lingran.StreamCore.Carrier` — single-socket shared UDP listener, endpoint+SessionId demux, per-session
  bounded datagram transports and handshake processor adapter.
- `src/Lingran.StreamCore.Security` — TLS 1.3-only/ALPN `ts1-streamcore/1` layer with explicit roots/EKU/hostname
  validation and in-TLS TS1Q bearer admission; see its own README for scope and tests.
- `tests/Lingran.StreamCore.Tests` — engine unit/loopback/G5-equivalence tests (52, including Linux batch/managed IO-mode cases, bounded batch-retry state-machine tests, a forced close-timeout path, SIMD FEC recovery reuse, canonical plan-cache reuse and 2x-BDP flow-window cases).
- `tests/Lingran.StreamCore.Blackbox.Tests` — independent black-box/adversarial QA (32) with `run-qa.ps1`.
- `tests/Lingran.StreamCore.Carrier.Tests` — carrier tests (37).
- `tests/Lingran.StreamCore.Security.Tests` — security tests (84).
- `tests/Lingran.StreamCore.Bench` — public-API loopback benchmark console (one-way + full-duplex).

## Public API summary

- `StreamCoreDuplexSession(Socket connectedSocket, StreamCoreSessionContext context, ProtocolConfig? config = null, bool leaveOpen = false)`
- `StreamCoreDuplexSession(IStreamCoreDatagramTransport transport, StreamCoreSessionContext context, ProtocolConfig? config = null, bool leaveTransportOpen = false)`
- `IStreamCoreDatagramTransport`: `ReceiveAsync(Memory<byte>, CancellationToken)`, `SendAsync(ReadOnlyMemory<byte>, CancellationToken)`, `IAsyncDisposable`.
- `StreamCoreStream : Stream`: sync/async read/write, cancellation-aware blocked reads backpressure the receiver;
  writes backpressure on the bounded send ring. `CompleteWriting()` / `CompleteWritingAsync()` close only the local
  write direction after sealing a partial tail and queueing END; the async form waits until END is locally announced
  (not peer acknowledgement). Reads remain open for the peer direction.
- `StreamCoreHandshakeServer` / `StreamCoreHandshake`: cookie Retry/Accept helpers for connected UDP sockets;
  `Cleanup(nowMs)` reclaims expired pending entries, consumed-Accept tombstones and idle IP buckets.
- `StreamCoreSessionStats`: byte/packet/block/FEC/repair/report/security counters plus pacing, RTT p50, current base
  parity rows, partial/zero-parity block counts, plan-cache hits/misses/count and Linux batch IO counters.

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
  `max(RepairMinIntervalMs, 2*ReportIntervalMs, 1.25*SRTT)`; the report watermark must cover the block, with a bounded
  second age (`2 * guard`) so a permanently lost final sequence cannot stall the tail. This prevents reordered/in-flight
  symbols from triggering immediate extra parity.
- FEC recovery: `OwnFecBlock.Recover` combines the inverse matrix with the existing AVX2/AdvSimd nibble-table kernel
  (`G0Gf256.AddMulRow`) instead of a scalar per-byte GF multiply. The receiver's `RecoveryPlan` cache key is
  canonicalized to `(DataMask, DataCount, first missingCount received parity rows)` rather than the full parity mask,
  so blocks with different extraneous parity coverage share a plan; hits/misses/count are exposed in
  `StreamCoreSessionStats`. Cache capacity remains bounded at 256 plans with clear-on-full behavior.
- Flow window: default `WindowBlocks` is 1024 (ring byte capacity 91.75 MiB at default geometry) and
  `FlowWindowBytes` remains the 32 MiB base. `FlowWindowBdpMultiple` defaults to 2.0 and `MaxFlowWindowBytes` to
  64 MiB: the sender's room check uses `min(WindowBlocks*AppBytesPerBlock, max(FlowWindowBytes,
  2*pacingRateBps/8*SRTT))` capped at `MaxFlowWindowBytes`. A 120 ms / 1 Gbps session stays at 32 MiB (2*BDP=30 MB),
  while 200/230 ms / 1 Gbps windows expand to 50.0/57.5 MB (2*BDP) and very high RTT caps at 64 MiB; lowering
  `FlowWindowBdpMultiple` to 0 restores the fixed base behavior. High-RTT expansion increases the sender's worst-case
  active block memory (up to ~64 MiB/89.6 KB blocks), a documented per-flow memory tradeoff for the high-RTT matrix.
- Optional Linux batch I/O: `ProtocolConfig.EnableLinuxBatchIo` defaults true; for an owned connected UDP socket on
  Linux with available `sendmmsg`/`recvmmsg` the session batches complete packet/report/keepalive sends and drains
  received datagrams in batches (1 ms poll when empty). The batch socket is non-blocking; `SendBatch` retries
  EAGAIN/ENOBUFS only within a retry-count and wall-clock budget (defaults 256 retries / 50 ms), aborts promptly on
  session stop, and throws `BatchSendException` carrying the exact successfully sent prefix on partial failure/timeout.
  Session `DatagramsSent`/`ReportsSent` count only that actual prefix, and the collected-but-unsent tail is treated as
  dropped (recoverable through reports/FEC/HARQ). On a bounded close join timeout, cleanup leaves rings, buffers,
  wait primitives and native slots allocated rather than disposing objects a live thread may still touch. Explicit
  transports, `leaveOpen`, non-Linux hosts, or missing
  native entry points fall back to the managed path. `StreamCoreSessionStats.IoMode` / `BatchSendmmsgCalls` /
  `BatchRecvmmsgCalls` / `BatchPartialSends` expose the effective path; native slots are disposed only after both
  session threads are known stopped.

## Bounds and security (transport layer)

- Lazy ring allocation: idle sessions allocate no window buffers; dispose releases ring arrays and session buffers.
- Bounded repair queue by count (1024) and bytes (2 MiB), data-repair priority with anti-starvation alternation, and
  per-report (8 KiB) and per-second (8 MiB) repair token buckets. Reports from the active slot must match DataCount,
  ValidAppBytes and parity masks; invalid/replayed reports are rejected and counted without repairs. In-flight HARQ
  suppression is accounted in `RepairBytesReportLimited` so a forged flood cannot amplify repairs.
- Handshake: stateless HMAC cookie bound to SessionId, nonce, remote IP:port and a 60 s monotonic time bucket (current
  or previous bucket accepted), per-IP token bucket, bounded pending table and MaxTrackedIps eviction. While pending,
  retransmitted Hello+cookie resends the identical Accept without allocating; after `TryTakePending` the consumed id
  is a bounded expiry tombstone so a replayed valid-cookie Hello is dropped. Cookie-style anti-amplification applies to
  pre-cookie TLS bytes; TLS 1.3/ALPN/TS1Q authentication is in `StreamCore.Security` above this layer.

## Local validation (Windows 10 19045, .NET 11.0.1, SOAR-ECS, 2026-12-31 / 2027-01-01)

- Engine tests: 52/52 passed (Windows, Release; Linux VM revalidation recorded in the accompanying C5/C7 reports); includes `linux-sendmmsg-recvmmsg` and managed
  loopback exact-byte cases. Carrier tests: 37/37 (real handshake loopback enabled). Blackbox QA via
  `run-qa.ps1 -Configuration Release`: 32/32 PASS, 0 FAILED/BLOCKED/SKIPPED.
- Security tests on Windows 10 Schannel (no TLS 1.3): 71 passed, 13 skipped, 0 failed (12 positive TLS 1.3 tests + real
  engine loopback skipped by platform). On non-A1 Linux x64 VM (.NET SDK 11.0.101, OpenSSL 3.0.13, 1 vCPU): Security
  83 passed, 1 skipped (Windows 10 Schannel-only test), 0 failed; Carrier 37/37; Blackbox QA 32/32; engine loopback
  TLS 1.3 + TS1Q end-to-end passes by default on the TLS 1.3-capable host.
- Loopback benchmark (`dotnet run --project tests/Lingran.StreamCore.Bench -c Release -- 384 256 1200`; 8 MiB
  socket buffers, BurstPackets=64, TailFlushMs=1, ReportIntervalMs=5, adaptive parity, FlowWindow 64 MiB):
  - one-way window 255.997 MiB in 1.5057 s = **1426.26 Mbps** app, process CPU 2.8906 s = **11.56 CPU-s/GB**, all
    402,653,184 bytes exact, 4,494 blocks received, one loopback drop repaired by one HARQ repair packet (server
    `DuplicatePackets=1`, redundant repair), zero invalid/rejected/evicted; handshake median 1.011 ms (5 pairs).
  - full duplex 256 MiB each direction: 1.8063 s, aggregate **1782.91 Mbps** (891.46 Mbps per direction), CPU 4.1406 s
    = **11.04 CPU-s/GB**, exact byte counts both directions, all END/ack flags true, zero invalid/replay/recovered;
    repair queues stayed bounded (client high-water 5,760 B, server 4,320 B).
  - Earlier run of the same benchmark measured 1503.42 Mbps one-way / 1900.53 Mbps aggregate, CPU 12.50/13.38 s/GB;
    local loopback throughput is not lossy-network or upstream-comparison evidence.
- Perf update on non-A1 Linux VM (`.NET SDK 11.0.101`, 1 vCPU, `384 256 1200 <mode>` benchmark): an earlier unpinned
  four-run-per-mode sample was highly variable (one-way batch median 1518 vs managed 1532 Mbps; duplex 1056 vs 1036)
  and did not show a throughput win. A pinned-CPU sample (`taskset -c 0`, five alternating batch/managed pairs, raw data
  under `tmp/v1.0.0-run/reports/streamcore-perf-pinned-20270101/`) measured one-way batch 1725.5-2042.3 Mbps (median
  1874.4, CPU 4.53 s/GB median) vs managed 1587.2-1680.6 Mbps (median 1622.0, CPU 5.28 s/GB median); duplex aggregate
  batch 964.4-1943.2 Mbps (median 1856.9, CPU 4.61) vs managed 507.3-1824.9 Mbps (median 1641.1, CPU 5.22). All runs
  were exact-byte with zero invalid/duplicate packets and partial sends zero; batch IoMode counters confirmed. These are
  single-vCPU loopback measurements only, with heavy duplex variance; they are local functional/CPU evidence, not a WAN,
  lossy-network, A1 or public performance claim.

## Known gaps / next integration work

- No ClientHost/ServerHost/Config/CLI integration, no default protocol change, no package/release wiring in this slice.
- Per-flow `StreamCoreDuplexSession` now uses optional Linux batch send/receive on owned connected sockets, but it still
  copies into batch slots inside the session loop and has no SPSC receive pipeline; the shared `StreamCoreUdpServer`
  carrier still uses its per-datagram receive/dispatch loop. Lossy WAN throughput at
  1000 Mbps / 60 ms / 5% loss, strict CPU <=30 s/GB, L3 wire/app accounting and competition gates must be re-measured
  in a new pre-registered experiment (no A1 contact in this slice; no lossy result claimed here).
- TLS 1.3 is an outer security layer; StreamCore itself does not authenticate reports or data at the transport layer
  (report forgery is bounded by token buckets and session-id/direction validation, not cryptographically prevented).
- No TLS session resumption/renegotiation/client certificates/external revocation; bearer token is passed as the
  existing canonical 43-character string; no secret-store or Windows 11/TLS 1.3 positive validation on this host
  (covered on the non-A1 Linux VM).
- `StreamCoreSecurity` remains a standalone project; callers must supply explicit roots and certificate validation.
