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
- `tests/Lingran.StreamCore.Tests` — engine unit/loopback/G5-equivalence tests (54, including Linux batch/managed IO-mode cases, bounded batch-retry state-machine tests, forced close-timeout path plus pending ReadAsync/WriteAsync waiter unblocking, REPORT HMAC authentication, SIMD FEC recovery reuse and canonical plan-cache reuse).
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
  `max(RepairMinIntervalMs, 2*ReportIntervalMs, 1.25*SRTT)`; the report watermark must cover the block, with a bounded
  second age (`2 * guard`) so a permanently lost final sequence cannot stall the tail. This prevents reordered/in-flight
  symbols from triggering immediate extra parity.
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

## Bounds and security (transport layer)

- Lazy ring allocation: idle sessions allocate no ring/window buffers. A clean dispose (both engine loops joined)
  releases ring arrays, internal datagram/report buffers and native batch slots, but the disposed
  `StreamCoreDuplexSession` object still references the sender's preallocated fixed arrays
  (`_seqTags uint[1<<18]`, `_seqTimesUs long[1<<18]`, RTT sample storage and pending state, about 3.3 MB total) until
  the session object itself is garbage-collected. This is managed-object retention, not an unmanaged leak. On a
  bounded close join timeout, ring arrays, buffers and native slots are also intentionally retained because a live
  engine thread may still touch them; pending application Read/Write waiters are nevertheless completed immediately.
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

- Windows Release (current B1 code): Engine tests 54/54 passed; Carrier 37/37 passed; Blackbox QA 32/32 passed;
  Security 71 passed, 13 skipped (12 positive TLS 1.3 tests + real engine loopback skipped because Windows 10 Schannel
  lacks TLS 1.3), 0 failed.
- Non-A1 Linux x64 VM (1 vCPU, .NET SDK 11.0.101, OpenSSL 3.0.13, host weeny.mesh.aloen.to; no A1 contact; final
  commit `77e4a651`): Engine 54/54 passed including real Linux `linux-sendmmsg-recvmmsg` cases and report-auth session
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
- Final commit `77e4a651` on the non-A1 Linux VM (`taskset -c 0`, 3 alternating batch/managed pairs, `384 256 1200`):
  one-way batch 1186.98 / 1870.95 / 1946.95 Mbps (CPU 4.39 / 4.58 / 4.40 s/GB) vs managed 1089.85 / 1454.83 / 1650.33
  Mbps (CPU 5.89 / 5.57 / 5.19 s/GB); duplex aggregate batch 943.27 / 1862.65 / 2001.07 Mbps (CPU 4.53 / 4.41 / 4.28)
  vs managed 848.55 / 1741.03 / 1403.67 Mbps (CPU 9.62 / 4.91 / 5.74). All runs exact-byte with zero invalid packets,
  zero partial sends and confirmed effective IoMode. Raw logs are under
  `tmp/v1.0.0-run/reports/streamcore-product-lingran-b1-20270101/`; these are single-vCPU loopback functional/CPU
  samples with high variance (not a WAN, lossy-network, A1 or public performance claim).

## Known gaps / next integration work

- No ClientHost/ServerHost/Config/CLI integration, no default protocol change, no package/release wiring in this slice.
- Per-flow `StreamCoreDuplexSession` now uses optional Linux batch send/receive on owned connected sockets, but it still
  copies into batch slots inside the session loop and has no SPSC receive pipeline; the shared `StreamCoreUdpServer`
  carrier still uses its per-datagram receive/dispatch loop. Lossy WAN throughput at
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
