# Thin QUIC-STREAM/1 TCP relay: native-interop audit, loopback measurements and weak-network validation plan

This page records the work of the `speed-tcp-native` and `speed-tcp-bbr` branches on the LegacyV0 thin QUIC-STREAM/1 TCP relay (`ts1-quic-stream/1`), the vendored MsQuic P/Invoke binding, and the opt-in QUIC-FEC/1 TCP profile. The second iteration adds a congestion-control/flow-control configuration audit, fail-closed validation for tuning that the `http3Exit` stack ignores, and a repeatable local delay/loss-proxy benchmark comparing CUBIC and BBR with several window/buffer combinations and p50/p95 application echo RTT. It is an audit and a plan, not a production qualification. Everything measured here is local on one Windows x64 host (real loopback or an in-process test-only UDP proxy); no remote-node, two-host WAN, A1 or gate-eligible result exists, and none is claimed.

## 1. Scope, evidence and non-claims

- Code audited: `src/Lingran.MsQuic`, `src/Lingran.MsQuic.Hosting`, `src/Lingran.QuicStreams`, `src/Lingran.QuicFec`, `src/Lingran.QuicLook`, `src/Lingran.ServerHost`, `src/Lingran.Cli`, and the vendored `src/Meziantou.Framework.MsQuic` binding. `StreamCoreV1` was not modified.
- Runtime: operator-supplied MsQuic 2.6.5 OpenSSL x64, staged from the SHA-256-pinned NuGet artifact in `native/msquic/manifest.json` (staged DLL SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`), on .NET 11.0.1, Windows x64, 16 cores and 32 logical processors. The native DLL stays in the git-ignored `tmp/` directory and is not committed.
- What is verified: managed unit tests and config-validation tests, a focused native loopback suite, a repeatable in-process loopback benchmark that measures throughput, process CPU time, managed allocation and MsQuic native connection statistics, and a local C# UDP proxy matrix with 20 ms one-way delay and 0% or 1% random loss in each direction. Native tests stay gated by `LINGRAN_MSQUIC_INTEGRATION=1` plus `-p:MsQuicNativeDll=<path>`; the benchmarks additionally require `LINGRAN_THINQUIC_BENCH=1`.
- What is not claimed: no Linux, macOS or ARM64 native measurement from this branch; no real WAN or two-host emulated-WAN measurement (the single-host UDP proxy has no shared bandwidth bottleneck and is not gate-eligible); no comparison run against Tsubasa or VLESS; no A1 gate; no production speed, anti-detection or service qualification; no new non-C# product code or native dependency.

## 2. Current thin-QUIC TCP relay and native interop inventory

### 2.1 Data path

One client-initiated bidirectional QUIC stream after the admission stream is one reliable TCP exit flow (`QuicStreamSessionServer` and `QuicStreamExitSession`). After the `TcpExitProtocol` open header and two-byte `Success` status, raw bytes flow on the stream. QUIC owns ordering, retransmission, flow control and congestion control. Each relay direction uses one pooled buffer of `StreamBufferSize` (server default 16 KiB, accepted 16 KiB to 1 MiB) and keeps at most one outstanding write; the client entry relay (`Lingran.Entry`, shared with other carriers) uses `EntryServerOptions.RelayBufferSize` (default 16 KiB). The exit side is `ITcpExitConnection`; `SocketTcpExitConnector` wraps a plain TCP `Socket` with `ReceiveAsync`/`SendAsync`.

The vendored binding copies each native receive callback into managed segments of 4 KiB to 64 KiB (at most 256 KiB buffered; partial consumption pauses the native receive path until the reader drains segments), then copies from those segments into the caller's buffer. Before this branch, each write allocated a `SendOperation`, a `TaskCompletionSource` and a native `QUIC_BUFFER`; each receive segment was a fresh managed array. The default congestion controller is Cubic; BBR is an explicit option. The QUIC-FEC/1 profile (`ts1-quic-fec/1`, default off) carries TCP flow data in RFC 9221 DATAGRAM frames with C# coded reliability (CDRL, Cauchy Reed-Solomon parity and tail symbols) while the QUIC stream carries only control frames.

### 2.2 Native interop inventory

- `src/Meziantou.Framework.MsQuic` calls the MsQuic API function table through C# function pointers loaded from `msquic.dll` / `libmsquic.so`: stream open/send/receive/shutdown, receive-window and congestion-control settings, and `QUIC_PARAM_CONN_STATISTICS_V2` (`GetStatistics`). `MsQuicHostRuntime.EnsureSupported()` requires version 2.6.5 and rejects other runtimes for the thin host.
- `MsQuicConnectionStatisticsSnapshot` is diagnostics-only: smoothed/min/max RTT, PMTU, UDP and stream bytes, packets sent/received, lost packets, dropped packets, congestion events and congestion window. It has no wire representation.
- Existing Linux `libc` P/Invoke in the repository (`sendmmsg`/`recvmmsg`) lives in the UDP batch paths of `Lingran.StreamCore.FastUdpIo`, `Lingran.Entry.EntryServer.Udp.LinuxBatch`, `Lingran.Exit.LinuxUdpExitBatch` and benchmark tools. Those paths are outside the thin-QUIC TCP data path and were not extended here. No C/C++/Rust/Go product helper was added.

## 3. C# improvements implemented in this branch

### 3.1 Pooled receive segments in the vendored MsQuic binding

`src/Meziantou.Framework.MsQuic/MsQuicReceiveBuffer.cs` now rents each 4 KiB to 64 KiB receive segment from `ArrayPool<byte>.Shared` and returns it as soon as it is fully read or when the buffer is cleared (stream abort or disposal). Data layout, `Count`, the `AllocatedBytes` accounting and the 256 KiB backpressure threshold are unchanged; no wire or configuration change. Unit tests in `tests/Lingran.MsQuic.Tests/MsQuicReceiveBufferPoolingTests.cs` cover byte-exact append/read across segment boundaries, bounded segment size, clear-and-reuse, and a 1 MiB append/read cycle that must allocate less than 8 KiB of managed memory on the calling thread after pool warm-up. The full `Lingran.MsQuic.Tests` project passes 22 of 22.

### 3.2 Reusable send-operation slot in the vendored MsQuic binding

`src/Meziantou.Framework.MsQuic/MsQuicStream.cs` keeps one reusable `SendOperation` per stream (only one write can be pending, enforced by the existing `_writing` guard). The nested type implements `IValueTaskSource<Exception?>` over `ManualResetValueTaskSourceCore<Exception?>`; `WriteCoreAsync` resets the slot before each use instead of allocating a `SendOperation`, `Task`, `TaskCompletionSource` and continuation closure per write. The slot only aborts that stream's sending side on cancellation, and `cancellationToken.UnsafeRegister` is skipped when the token cannot be cancelled (`CancellationToken.None`). `CompleteWrites`, `SendComplete`, cancellation and disposal ordering are unchanged; the native `QUIC_BUFFER` descriptor is still allocated and freed per write. The native loopback test `ThinQuicStreamSendSlotTests.Thin_flow_relays_many_sequential_writes_with_cancelable_and_none_tokens` sends 400,037 bytes through one long-lived stream in 1 to 65,536 byte writes, alternating a cancelable token and `CancellationToken.None`, and verifies the echo, clean EOF, flow completion and zero exit-I/O or client-abort errors. Existing `QuicStreamLoopbackTests` and `QuicStreamClientTests` cover backpressure, half-close, resets and back-to-back flows.

### 3.3 Fail-closed validation for `http3Exit` transport tuning

The configuration audit found that `quicStream.congestionControl` and the three receive-window fields were accepted under `profile: http3Exit` even though the platform HTTP/3 client (`Http3ExitClient`, built on `SocketsHttpHandler`) and the cover Kestrel HTTP/3 listener own their QUIC transport parameters. `Http3ExitTunnelHandler` consumes authentication, allow rules, timeouts, `StreamBufferSize`, and flow/session limits, but not the thin-QUIC receive windows or congestion control. `ConfigValidator` now emits `config.option_not_allowed` at each non-default field path for client and server `http3Exit`, and `QuicStreamClientOptions.Validate` / `QuicStreamServerOptions.Validate` reject the same combinations for direct embedders. Explicit default values still validate, as do `maxConcurrentSessions` and `receiveWindowBudgetBytes` changes (the latter remains a validation budget for admission). `streamCoreV1` tuning semantics belong to that carrier and were not changed.

Tests: `Http3_exit_rejects_thin_quic_transport_tuning_that_the_cover_stack_ignores` (client/server config paths and diagnostics), `Client_u2look_options_require_http3_fixed_defaults_and_cubic`, `Server_options_reject_invalid_bounds_missing_dependencies_and_fail_closed_receive_budget`, `Server_connection_options_carry_exact_transport_parameters_and_no_datagrams` (which now also asserts server BBR option propagation), and `Quic_stream_server_maps_bbr_for_legacy_v0_and_fails_closed_for_http3_exit` in `Lingran.ServerHost.Tests` (host mapping for `legacyV0` plus nonzero `check-config` exit and `config.option_not_allowed` diagnostic for `http3Exit`). No default was changed: both `ClientQuicStreamConfig`/`ServerQuicStreamConfig` and `QuicStreamClientOptions`/`QuicStreamServerOptions` keep CUBIC as the default, and BBR is explicit opt-in with no automatic fallback.

### 3.4 Test-only C# delay/loss proxy and application echo probe

`tests/Lingran.QuicStreams.Tests/ThinQuicWeakNetworkBenchmarkTests.cs` adds a C#-only loopback UDP proxy that applies configurable constant one-way delay and deterministic per-direction random loss after the admission handshake, plus a second TCP exit flow that sends fixed 8-byte probes and validates each echo. The probe reports p50/p95 application echo RTT on the shared QUIC connection (nearest-rank over ~20 ms probe spacing). Throughput rounds reuse the existing pattern/FIN verification. The proxy has no bandwidth limit and no competing flows, so this is a single-flow loss/latency pre-screen, not fair WAN or A1 evidence. All benchmark classes stay gated by `LINGRAN_MSQUIC_INTEGRATION=1` and `LINGRAN_THINQUIC_BENCH=1`.

## 4. Local loopback measurements

### 4.1 Method and environment

The benchmark test class is `tests/Lingran.QuicStreams.Tests/ThinQuicThroughputBenchmarkTests.cs`. It runs in one process: a real `QuicStreamExitSession` and `QuicStreamSessionServer` over loopback UDP (MsQuic 2.6.5), with the server's `TestConnector` handler forwarding to the production `SocketTcpExitConnector`, which connects to a local TCP echo server on `127.0.0.1`. Each round opens a fresh flow, writes a fixed pattern of `N` bytes in `chunkSize` pieces, reads the echo until FIN, and stops the clock after the writer and reader finish. Throughput is echo payload bytes divided by wall time (`MiB/s`); each echoed byte also travels once in each relay direction. CPU time is `Process.TotalProcessorTime` of the whole test process (client, server, binding copy and TCP echo) per GiB of echo payload. Managed allocation is `GC.GetTotalAllocatedBytes(true)` per GiB of echo payload. A 16 MiB warm-up precedes timed rounds; tables report the median of 2 or 3 rounds with the payload size noted. The host was shared with other build agents during some runs, so round-to-round noise is large (for example 65.9 to 107.2 MiB/s for the same configuration); these numbers compare this host's configurations and before/after builds, not different machines.

The measurement matrix below uses a 96 MiB payload per timed round, three rounds, and the pooled-receive plus reusable-send build. Server buffer is `QuicStreamServerOptions.StreamBufferSize`; client chunk is the benchmark's caller buffer size (not an entry-relay setting).

| Server relay buffer | Client chunk | Median echo MiB/s | CPU s per GiB | Managed allocation MiB per GiB | Round throughputs MiB/s |
| :--- | :--- | ---: | ---: | ---: | :--- |
| 16 KiB | 16 KiB | 93.2 | 46.00 | 82.4 | 101.3, 93.2, 73.7 |
| 16 KiB | 256 KiB | 99.2 | 42.17 | 79.1 | 102.1, 99.2, 74.5 |
| 64 KiB | 64 KiB | 106.6 | 36.83 | 72.0 | 107.2, 106.6, 101.2 |
| 64 KiB | 256 KiB | 82.2 | 42.83 | 61.0 | 90.5, 82.2, 77.2 |
| 256 KiB | 256 KiB | 94.4 | 38.33 | 61.2 | 102.1, 94.4, 77.3 |
| 1024 KiB | 256 KiB | 68.9 | 36.00 | 49.0 | 79.5, 68.9, 65.9 |

### 4.2 Buffer and chunk sweep, and managed allocation

Before the changes, the same sweep with a 64 MiB payload and two rounds allocated 2109.3 to 2133.5 MiB of managed memory per GiB of echo payload at every configuration. After pooling the receive segments, the allocation fell to 51.1 to 111.3 MiB per GiB; adding the reusable send slot brought it to 49.0 to 82.4 MiB per GiB in the 96 MiB runs. The remaining allocation is dominated by per-write async state machines and cancellation registrations, not by payload buffers. Throughput did not regress consistently, but the host noise is larger than any throughput change (baseline medians were 55.8 to 87.7 MiB/s across the same matrix, and post-change medians 68.9 to 106.6 MiB/s); therefore this branch claims the allocation reduction, not a throughput speedup. No default buffer size was changed; 16 KiB remains the safe default because per-flow memory is two buffers of `StreamBufferSize` on the server and the loopback sweep does not establish a WAN or memory-budget benefit large enough to justify a new default.

| Server buffer / client chunk | Before pooling, MiB allocated per GiB | After pooling and send slot, MiB per GiB |
| :--- | ---: | ---: |
| 16 KiB / 16 KiB | 2133.5 | 82.4 |
| 16 KiB / 256 KiB | 2110.6 | 79.1 |
| 64 KiB / 256 KiB | 2110.9 | 61.0 |

### 4.3 Congestion control: Cubic versus BBR

With a 64 KiB server buffer, 256 KiB client chunk, 64 MiB payload and three rounds: Cubic (the default) had a median 89.5 MiB/s (96.9, 89.5, 89.2), 38.25 CPU seconds per GiB and 69.7 MiB allocated per GiB; BBR had a median 125.0 MiB/s (132.3, 125.0, 107.8), 32.00 CPU seconds per GiB and 63.5 MiB allocated per GiB. Native statistics after the warm-up and three rounds showed client/server smoothed RTT 268.07/152.72 ms with congestion window 102,172,936/102,154,364 bytes for Cubic, versus 1.39/0.93 ms and 436,209/636,071 bytes for BBR; both reported zero lost packets and zero congestion events. On this loopback the large Cubic window is consistent with self-induced queueing delay; BBR paces and keeps the window small. This is a single-host observation, not a WAN recommendation: Cubic stays the default and BBR stays opt-in.

| Algorithm | Median echo MiB/s | CPU s per GiB | Client RTT ms | Server RTT ms | Client cwnd bytes | Server cwnd bytes |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cubic (default) | 89.5 | 38.25 | 268.07 | 152.72 | 102172936 | 102154364 |
| BBR (opt-in) | 125.0 | 32.00 | 1.39 | 0.93 | 436209 | 636071 |

### 4.4 Directional packet loss: plain QUIC versus QUIC-FEC/1

The loss test uses the existing test-only `LossyUdpProxy` between the client and server and drops every 37th client-to-server UDP packet after the handshake and admission. Plain `ts1-quic-stream/1` relayed 8 MiB in 0.428 s (18.7 MiB/s echo, 0.734 CPU s, 510.2 MiB allocated per GiB) with 178 proxy drops, 178 client lost packets, 159 client congestion events, one completed flow and zero exit-I/O errors; retransmission recovered the data. QUIC-FEC/1 relayed 2 MiB in 1.138 s (1.8 MiB/s echo, 0.922 CPU s, 11259.9 MiB allocated per GiB) with 56 proxy drops, 56 client lost packets and 52 client congestion events; the flow completed with zero exit-I/O errors. FEC's application bytes travel in DATAGRAMs and its CDRL allocations dominate at this small block size and payload; this run confirms the recovery path works on loopback, not that FEC is faster. FEC remains experimental and opt-in.

| Profile | Payload MiB | Drop every Nth client packet | Wall seconds | Echo MiB/s | Client lost / congestion events | Proxy dropped | Server completed flows / exit I/O errors |
| :--- | ---: | ---: | ---: | ---: | :--- | ---: | :--- |
| Plain `ts1-quic-stream/1` | 8 | 37 | 0.428 | 18.7 | 178 / 159 | 178 | 1 / 0 |
| `ts1-quic-fec/1` | 2 | 37 | 1.138 | 1.8 | 56 / 52 | 56 | 1 / 0 |

### 4.5 Local delay/loss proxy matrix: CUBIC vs BBR, window/buffer combinations and echo RTT

The second-iteration benchmark is `tests/Lingran.QuicStreams.Tests/ThinQuicWeakNetworkBenchmarkTests.cs` (filter `ThinQuicWeakNetworkBenchmarkTests`, still gated by `LINGRAN_MSQUIC_INTEGRATION=1` and `LINGRAN_THINQUIC_BENCH=1`). Each configuration starts a fresh client/server harness and TCP echo server; a test-only C# UDP proxy sits on the client path and is armed after admission with a constant one-way delay and deterministic random loss in each direction (xorshift state per direction, independent of timing). Timed rounds use a 16 MiB echo payload with an 8 MiB warm-up and three rounds; each round opens a fresh TCP exit flow, verifies echoed pattern bytes and a clean FIN, and reports medians with the full round range. A second TCP flow on the same QUIC connection sends a fixed 8-byte probe about every 20 ms and reports application echo RTT p50/p95 (nearest-rank); it includes the exit TCP socket and QUIC stream scheduling, so it is not a TCP wire RTT and can show RTO-scale stalls. CPU and managed allocation are whole-process values per GiB of echo payload and include the test proxy and probe. Tuning profiles: `default` = 16 KiB server relay buffer, 64 KiB stream receive buffer, 16 MiB stream receive window, 64 MiB connection window; `wide` = 64 KiB relay buffer, 256 KiB receive buffer, 16 MiB stream window, 64 MiB connection window; `small` = 16 KiB relay buffer, 64 KiB receive buffer, 1 MiB stream window, 8 MiB connection window.

20 ms one-way delay (40 ms nominal RTT) with 1% independent random loss in each direction, three timed rounds, 16 MiB per round:

| Tuning | CC | Median MiB/s | Round range MiB/s | Median wall s (16 MiB) | CPU s/GiB | Alloc MiB/GiB | Median p50/p95 echo RTT ms |
| :--- | :--- | ---: | :--- | ---: | ---: | ---: | :--- |
| default | Cubic | 0.6 | 0.6, 0.6, 0.6 | 25.996 | 83.00 | 370.4 | 62.53 / 25934.29 |
| default | BBR | 23.8 | 17.7, 23.8, 30.1 | 0.674 | 58.00 | 3063.9 | 62.45 / 105.18 |
| wide | Cubic | 0.5 | 0.5, 0.5, 0.5 | 32.499 | 128.00 | 358.9 | 62.12 / 32434.64 |
| wide | BBR | 15.8 | 3.7, 25.0, 15.8 | 1.010 | 56.00 | 2523.9 | 62.66 / 787.87 |
| small | Cubic | 0.6 | 0.6, 0.6, 0.6 | 26.028 | 60.00 | 364.0 | 62.74 / 24541.39 |
| small | BBR | 16.9 | 3.1, 17.1, 16.9 | 0.948 | 62.00 | 2336.7 | 62.42 / 328.56 |

Clean loopback and delay-only (40 ms nominal RTT, 0% proxy loss) configurations, same 16 MiB payload and three rounds:

| Condition | Tuning | Cubic MiB/s (range) | BBR MiB/s (range) | Cubic / BBR wall s | Cubic / BBR CPU s/GiB | Cubic / BBR p95 RTT ms |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| loopback | default | 94.8 (71.0–99.4) | 94.7 (85.5–95.2) | 0.169 / 0.169 | 46.00 / 44.00 | 149.19 / 146.72 |
| loopback | wide | 107.9 (97.8–114.8) | 107.7 (98.4–126.8) | 0.148 / 0.149 | 34.00 / 30.00 | 118.81 / 95.98 |
| loopback | small | 111.6 (108.1–115.0) | 120.0 (118.3–125.0) | 0.143 / 0.133 | 33.00 / 35.00 | 59.89 / 100.72 |
| delay 20 ms each way | default | 78.7 (65.8–86.4) | 58.9 (2.8–64.2) | 0.203 / 0.271 | 59.00 / 40.00 | 141.33 / 124.98 |
| delay 20 ms each way | wide | 74.6 (65.0–94.0) | 80.0 (28.2–80.8) | 0.215 / 0.200 | 47.00 / 107.00 | 150.54 / 138.08 |
| delay 20 ms each way | small | 47.5 (30.7–52.4) | 21.5 (2.8–45.4) | 0.337 / 0.745 | 87.00 / 79.00 | 107.65 / 680.73 |

A five-round delay-only confirmation pass (16 MiB per round, `LINGRAN_WEAKNET_ROUNDS=5`) gave: default Cubic 55.7 (44.0–77.0) vs BBR 79.8 (20.9–82.3) MiB/s; wide Cubic 84.9 (81.7–94.0) vs BBR 69.3 (4.4–85.3) MiB/s; small Cubic 51.1 (48.1–56.7) vs BBR 48.8 (3.7–50.7) MiB/s. All rounds verified payload and FIN, with zero exit-I/O errors and zero client aborts, but BBR again had low first rounds (20.9, 4.4 and 3.7 MiB/s) with probe p95 715, 3566 and 4233 ms, while default Cubic showed 3538 client-declared lost packets with zero proxy drops. Clean-delay ordering is therefore not stable in this harness.

Findings and limits:

- On clean loopback, Cubic and BBR are within host noise at every tuning (94.8 vs 94.7, 107.9 vs 107.7, 111.6 vs 120.0 MiB/s); there is no consistent clean-path BBR win and no reason to change the default from CUBIC on this evidence.
- On the delay-only proxy, Cubic gave 47.5–78.7 MiB/s median while BBR gave 21.5–80.0 MiB/s with large round outliers (default BBR round 0 2.8 MiB/s and p95 probe 5.5 s; wide BBR round 0 28.2 MiB/s; small BBR rounds 2.8, 21.5, 45.4 MiB/s and 3.1–45.4 over all runs). The proxy's own drop counters were zero, yet MsQuic reported 502 client-declared lost packets in the default BBR run, consistent with OS socket-buffer drops or host scheduling outside the proxy counters; this condition is noisy and does not establish a clean-delay BBR regression or win. The five-round confirmation pass above shows the same instability.
- Under 1% random loss in each direction plus delay, CUBIC collapsed to 0.5–0.6 MiB/s (26.0–32.5 s per 16 MiB round) with 291–315 congestion events and probe p95 medians 24.5–32.4 s; BBR delivered 15.8–23.8 MiB/s (median round wall 0.674–1.010 s) with probe p95 medians 105–788 ms. All rounds still completed and verified; see the confirmation pass and limitations below for how far this can be generalized.
- All 18 configurations passed payload and FIN verification (`payloadVerified=true`), every configuration reported four completed server flows, zero exit-I/O errors and zero client aborts, and the proxy drops (389–418 per direction in loss runs) matched MsQuic's cumulative lost counts (389–418 per direction). Native snapshots after the default loss run: Cubic client/server cwnd 96,293 / 63,860 bytes and 289 / 299 congestion events; BBR 17,341,759 / 2,160,078 bytes and 356 / 377 events. Across all loss runs BBR's megabyte-scale cwnd indicates it kept sending through losses while Cubic stayed small; this proxy has no shared bandwidth bottleneck, so that is not evidence of BBR fairness or of behaviour under an AQM or competing flows. BBR's managed allocation per GiB was also higher in loss runs (2.3–3.1 GiB/GiB vs 0.36–0.37 GiB/GiB for Cubic) in this whole-process harness, and CPU per GiB was not uniformly lower (56–62 vs 60–128 CPU s/GiB).
- The `small` window setting reduced BBR under loss (16.9 vs 23.8 MiB/s default) and did not help Cubic; `wide` did not beat default under loss (15.8 vs 23.8 MiB/s, within high noise). The evidence does not justify changing any window or buffer default. The tuning defaults stay 16 KiB relay buffer, 64 KiB stream receive buffer, 16 MiB stream window and 64 MiB connection window; CUBIC remains the default and BBR remains explicit opt-in on both endpoints (`quicStream.congestionControl: "bbr"`). No TLS, ALPN, framing or protocol behaviour changes.

## 5. Native acceleration and FEC/CC feasibility

| Capability | Local evidence | Applicability to the thin-QUIC TCP relay | Decision |
| :--- | :--- | :--- | :--- |
| Linux `sendmmsg` / `recvmmsg` | Existing C# P/Invoke in `Lingran.StreamCore.FastUdpIo`, `Lingran.Entry` and `Lingran.Exit` UDP batch paths | UDP datagram batching only; QUIC TCP bytes are encrypted stream data owned by MsQuic, and exit TCP sockets are stream sockets | Not applicable to TCP relay; do not duplicate or extend here |
| Linux `splice` / `sendfile` | No local wrapper; kernel copy between pipe/file and socket | Cannot cross the QUIC/TLS encryption boundary or the managed stream copy; a user-space relay is still required | Not justified without a redesign |
| Linux `io_uring` | No local managed binding in the repository | Would require new unsafe P/Invoke ABI (SQE/CQE rings, registered buffers) and kernel-version gating; MsQuic owns the UDP transport; only exit TCP socket I/O is in scope | Deferred: no measured Linux socket bottleneck yet |
| Windows RIO / IOCP | `.NET Socket` and MsQuic already use IOCP; no local RIO wrapper | RIO needs registration, completion queues and registered buffers; the exit path is one accepted/connected stream per flow and the benchmark has no measured syscall bottleneck | Not justified now |
| MsQuic native statistics / configuration | `QUIC_PARAM_CONN_STATISTICS_V2` via `GetStatistics`; `CongestionControlAlgorithm`; stream and connection receive windows | Read-only diagnostics and explicit tuning (LegacyV0/FEC only); BBR maps to native algorithm id 1; pacing is left at the MsQuic default and was not exposed | Keep diagnostics-only and explicit opt-in; no new native parameter, pacing flag or helper added |
| FEC / CC mechanisms | C# CDRL and Cauchy Reed-Solomon in `Lingran.QuicFec`; Cubic and BBR options; loopback and delay/loss proxy results in 4.3–4.5 | Works with C# only; BBR shows a large single-flow loss-resilience benefit in the local proxy, but fairness and WAN benefit are unproven | Keep defaults (Cubic, FEC off); BBR explicit opt-in; gate remotely before any default change |

### 5.1 Linux sendmmsg/recvmmsg, splice, io_uring

`sendmmsg` and `recvmmsg` batch datagrams on one socket; they do not batch TCP stream payloads. A thin-QUIC TCP flow is a QUIC stream whose packets are sent and received by MsQuic on its own UDP socket; the application only calls `StreamSend`, `StreamReceiveComplete` and a TCP exit socket. Replacing those with Linux syscall batches is therefore not a drop-in improvement. `splice` and `sendfile` avoid user-space copies only between file descriptors where the kernel understands both ends; TLS/QUIC payload is produced and consumed in user space, so they cannot connect the exit socket to a QUIC stream. `io_uring` could theoretically batch exit socket reads and writes, but there is no existing C# binding, it would add substantial unsafe ABI and kernel-compatibility risk, and the current server relay is already limited by per-flow protocol work rather than a demonstrated syscall bottleneck. Existing batch I/O in `StreamCoreV1` and `UdpCarrier` belongs to other owners and was not touched.

### 5.2 Windows RIO and IOCP

MsQuic already drives its UDP sockets with IOCP and `.NET` sockets on Windows use IOCP-based overlapped I/O. Registered I/O (RIO) targets high connection rates with registered buffers and completion queues, and would require a new C# P/Invoke layer plus lifetime and cancellation rework of `SocketTcpExitConnection`. With no profile showing exit-socket call overhead as the limiter on this host, adding RIO now would be speculative and hard to review.

### 5.3 MsQuic native statistics and configuration

The binding already exposes native RTT, PMTU, byte/packet counters, lost and dropped packets, congestion events and cwnd, plus receive-window/CC options. Those were sufficient to show the receive-buffer allocation problem, the Cubic/BBR loopback difference and the emulated loss/latency behaviour. No additional native library or custom native shim is needed for the changes in this branch. `MsQuicConfiguration.CreateSettings` sets `QUIC_SETTINGS.IsSetCongestionControlAlgorithm` and maps `Bbr` to native id 1 and `Cubic` to 0; pacing stays at the MsQuic default (the wrapper never sets the pacing flag), and exposing a pacing-off switch was rejected without evidence because BBR relies on pacing. The wrapper's per-write native `QUIC_BUFFER` allocation was left as is: it is a small native allocation that is not counted by managed GC metrics and changing its lifetime would add teardown risk for little measured gain.

### 5.4 FEC and congestion control

Both mechanisms are implemented in C#. The CDRL sender/receiver, block and tail parity, shared credit and feedback live in `Lingran.QuicFec` and are wired through `QuicFecFlowConnection` / `QuicFecTcpFlow`; the loopback loss test confirms a 2 MiB flow completes after ~2.7% directional loss with no clean-EOF corruption. Congestion control is a native MsQuic setting (`Cubic` default, `Bbr` opt-in) exposed in `ClientQuicStreamConfig.CongestionControl` / `ServerQuicStreamConfig.CongestionControl` (defaults in `src/Lingran.Config/ClientQuicStreamModels.cs` and `ServerQuicStreamModels.cs`), mapped by the CLI (`CliCommandLine.ComposeHostAsync`), `ServerHost` (`QuicStreamServerConfiguration.CreateAsync`) and desktop runtime, and validated again in `QuicStreamClientOptions` / `QuicStreamServerOptions`. The config audit also found that `http3Exit` silently ignored these values; that gap is now closed as described in 3.3. The local delay/loss proxy shows a large BBR advantage under random loss with no shared bottleneck, but it is not a substitute for two-host emulated-WAN or mixed-Cubic fairness measurements; no default was changed. The fair comparison plan is in the next section.

## 6. Fair TCP weak-network validation plan against Tsubasa and VLESS

### 6.1 Gate status and rules

Status: no remote or two-host emulated-WAN run has been performed; the single-host local proxy matrix in 4.5 is a pre-screen only and is not gate-eligible. There is no gate-eligible conclusion for this branch or for the product. This plan is a proposal to be frozen (commit SHA, configurations, thresholds and analysis script) before the first run. It must not embed, copy or translate Tsubasa or VLESS source code; Tsubasa is used only as an independently supplied black-box peer if the operator provides and authorizes one, and VLESS as a public protocol implemented by its own unmodified peer. Lingran remains C# only. Only RFC 5737 documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and example/test tokens may appear in committed configs; no real IPs, tokens, captures or secrets are committed.

### 6.2 Environment and reference setup

Use two dedicated hosts (client and exit/target) with the same OS image and hardware class, or Linux network namespaces on one host for an initial smoke test only. Put `tc netem` (or an equivalent hardware impairment device) on the WAN-facing path and verify it with independent measurements, not just configuration text. Run each variant on the same day in randomized, interleaved order so drift affects all variants. Keep the client entry path identical across variants (for example one local SOCKS5 listener, one flow at a time unless flow count is a matrix dimension), use the same target and payload pattern, and record both client-side and exit-side packet counters. Tsubasa must be a separately built, operator-supplied reference; VLESS must be its own released peer; neither peer is modified or instrumented in ways the other variants do not receive. Record versions, commit SHAs, native library hashes, kernel, CPU governor, network buffer sizes, MTU, TLS settings and exact command lines.

### 6.3 Test matrix

| Dimension | Values to run |
| :--- | :--- |
| One-way delay (RTT) | 10, 40, 120, 250 ms |
| Random loss (bidirectional and directional) | 0%, 0.1%, 1%, 3%, 5%; plus bursty Gilbert-Elliott loss |
| Link rate and asymmetry | 10, 50, 200 Mbit/s downlink; 1:1 and 1:8 uplink/downlink ratios |
| Concurrent TCP flows | 1, 8, 64, with a fixed per-flow cap where applicable |
| Congestion control / fairness | CUBIC/CUBIC, BBR/BBR, and mixed CUBIC/BBR on the two endpoints; include a separate mixed-flow block with competing CUBIC flows and an AQM queue |
| Flow sizes | 64 KiB, 1 MiB, 64 MiB; plus connection churn and idle-timeout recovery |
| Path events | Reordering, duplication, packet blackhole/PMTU, NAT rebinding, idle gaps |
| Lingran profiles | Plain `ts1-quic-stream/1` (Cubic default, and BBR opt-in), `ts1-quic-fec/1` where configured; LegacyV0 only for this comparison |

### 6.4 Metrics and pre-registered acceptance

Collect per-variant: goodput (payload bytes per second), completion time p50/p95/p99, time to first byte, stall time above a fixed threshold, retransmitted/repair overhead, packet loss and congestion events from MsQuic native statistics (and equivalent peer metrics where the peer exposes them), CPU seconds per GiB and peak RSS on both hosts, cross-flow fairness (Jain index or min/max share), byte-exactness, failure/abort rate, clean half-close and teardown behavior, and configuration error rate. Sample sizes must be fixed in advance (for example five repetitions per point with different random seeds), all runs reported, confidence intervals computed, and no point dropped without a recorded reason. Proposed gates, to be explicitly approved before measurement, are listed below; none is currently met as a gate-eligible result.

| Proposed gate | Requirement to freeze before the first run | Current status |
| :--- | :--- | :--- |
| Data integrity | 100% byte-exact echo across all runs and clean EOF/half-close | Local loopback tests pass; remote matrix not run |
| Completion and stalls | Pre-registered p95 completion-time bound and p95 stall bound at each loss/delay point | Not measured on any remote or emulated-WAN path |
| Throughput parity | Pre-registered minimum fraction of the faster reference at each matrix point, with confidence intervals | No Tsubasa/VLESS comparison has been run |
| Efficiency | Pre-registered CPU seconds per GiB and RSS ceilings on both hosts | Local loopback only; no WAN measurement |
| Loss recovery | 100% completion under the loss points for both plain retransmission and opt-in FEC, with overhead reported | Loopback single-point recovery only |
| Reproducibility | Frozen scripts, configs, hashes, raw outputs and analysis notebook committed with the report | Not created yet |

### 6.5 Procedure, artifacts and reporting

1. Freeze a gate manifest: Lingran SHA, Tsubasa/VLESS versions and hashes, host images, `tc` scripts, payload generator, seeds, metric definitions and analysis code. 2. Smoke-test byte-exact relay and teardown on each variant without impairment. 3. Run the matrix in randomized interleaved blocks, capturing raw client/exit counters and a committed-script summary on both hosts. 4. Re-run any outlier once and report both values; never silently drop a run. 5. Publish a report with a pass/fail table per pre-registered gate and explicit non-claims for anything not covered. 6. Keep the local loopback benchmark (`LINGRAN_THINQUIC_BENCH=1`) as a regression signal, but never present it as weak-network or competitive evidence.

## 7. Reproduction

Run from the repository root in PowerShell. Stage the pinned runtime and build with the native library:

```powershell
python scripts/ci/stage-msquic.py --rid win-x64 --out-dir tmp/msquic-native
dotnet build tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Release -p:MsQuicNativeDll=tmp/msquic-native/msquic.dll
dotnet test tests/Lingran.MsQuic.Tests/Lingran.MsQuic.Tests.csproj -c Release
```

Run native contract tests and the opt-in local benchmark:

```powershell
$env:LINGRAN_MSQUIC_INTEGRATION='1'
dotnet test tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Release --no-build -p:MsQuicNativeDll=tmp/msquic-native/msquic.dll --filter 'FullyQualifiedName~ThinQuicStreamSendSlotTests'
$env:LINGRAN_THINQUIC_BENCH='1'
$env:LINGRAN_THINQUIC_BENCH_MB='96'
$env:LINGRAN_THINQUIC_BENCH_ROUNDS='3'
dotnet test tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Release --no-build -p:MsQuicNativeDll=tmp/msquic-native/msquic.dll --filter 'FullyQualifiedName~ThinQuicThroughputBenchmarkTests' --logger 'console;verbosity=detailed'
$env:LINGRAN_WEAKNET_PAYLOAD_MB='16'
$env:LINGRAN_WEAKNET_ROUNDS='3'
$env:LINGRAN_WEAKNET_CONDITIONS='loopback,delay,delay-loss'
$env:LINGRAN_WEAKNET_TUNINGS='default,wide,small'
$env:LINGRAN_WEAKNET_CCS='cubic,bbr'
dotnet test tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Release --no-build -p:MsQuicNativeDll=tmp/msquic-native/msquic.dll --filter 'FullyQualifiedName~ThinQuicWeakNetworkBenchmarkTests' --logger 'console;verbosity=detailed'
```

The throughput filter runs the buffer/chunk sweep, the Cubic/BBR comparison and the plain/FEC loss measurement in sequence; each takes tens of seconds to a few minutes on a shared host. The weak-network matrix with 16 MiB payload, three rounds and all three conditions/tunings/algorithms took 6.8 minutes on this shared host. Native binaries and benchmark output stay in ignored `tmp/` or test output, never in commits.

## 8. Limitations and next steps

- Only Windows x64 local loopback and the in-process UDP delay/loss proxy were measured on this branch; Linux native MsQuic, macOS, ARM64 and two-host emulated-WAN runs remain open.
- The local benchmark runs client, server and TCP echo in one process and excludes the real SOCKS5/HTTP entry relay; client chunk sizes in the sweep are not the default `EntryServerOptions.RelayBufferSize` (16 KiB), so the default product client path will sit below the 256 KiB-chunk rows. Changing the shared entry default was deliberately left out of scope.
- The host was shared with other build agents; throughput and CPU/GiB numbers are noisy and must not be read as a speedup claim. The managed allocation reduction (roughly 2.1 GiB per GiB before to 49 to 111 MiB per GiB after) is reproducible and is the primary measured benefit.
- FEC/1 at small blocks and the chosen loopback settings is much slower than plain QUIC in this single-point test; no gate-eligible conclusion about weak-network benefit or overhead is available.
- No Linux native acceleration or Windows RIO work was added; the evaluation above documents why, and the next step is a two-host emulated-WAN validation following Section 6 before changing any default or claiming a speed/weak-network win.
- The `http3Exit` validation fix is intentionally fail-closed: existing configs that set non-default receive windows or `bbr` under `profile: http3Exit` now fail with `config.option_not_allowed` instead of being silently ignored; move that tuning to `legacyV0` (or remove it for HTTP/3). `streamCoreV1` tuning semantics remain owned by that carrier and were not changed.
- The weak-network proxy is single-host and has no shared bottleneck/AQM; delay-only results were noisy (low first BBR rounds and multi-second probe p95; MsQuic-declared lost packets with zero proxy drops). The loss matrix is a preliminary reproducibility signal, not a WAN/fairness gate: repeat it on two hosts with `tc netem` and mixed CUBIC/BBR flows before changing defaults or claiming a speed win.
