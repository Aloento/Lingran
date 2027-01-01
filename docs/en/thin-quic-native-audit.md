# Thin QUIC-STREAM/1 TCP relay: native-interop audit, loopback measurements and weak-network validation plan

This page records the work of the `speed-tcp-native`, `speed-tcp-bbr` and `speed-bbr-default` branches on the LegacyV0 thin QUIC-STREAM/1 TCP relay (`ts1-quic-stream/1`), the vendored MsQuic P/Invoke binding, and the opt-in QUIC-FEC/1 TCP profile. The second iteration adds a congestion-control/flow-control configuration audit, fail-closed validation for tuning that the `http3Exit` stack ignores, and a repeatable local delay/loss-proxy benchmark comparing CUBIC and BBR with several window/buffer combinations and p50/p95 application echo RTT. The third iteration flips the LegacyV0 default to BBR on both endpoints, keeps explicit CUBIC as opt-out, re-runs the local loopback and delay/loss checks, and adds a Linux arm64 A1 single-host `tc netem` pre-screen. It is an audit and a plan, not a production qualification. All measurements are single-host (Windows x64 local loopback/in-process UDP proxy, or Linux arm64 A1 loopback with UDP-only `tc netem`); no two-host WAN, upstream same-environment comparison or gate-eligible result exists, and none is claimed.

## 1. Scope, evidence and non-claims

- Code audited: `src/Lingran.MsQuic`, `src/Lingran.MsQuic.Hosting`, `src/Lingran.QuicStreams`, `src/Lingran.QuicFec`, `src/Lingran.QuicLook`, `src/Lingran.ServerHost`, `src/Lingran.Cli`, and the vendored `src/Meziantou.Framework.MsQuic` binding. `StreamCoreV1` was not modified.
- Runtime: operator-supplied MsQuic 2.6.5 OpenSSL x64, staged from the SHA-256-pinned NuGet artifact in `native/msquic/manifest.json` (staged DLL SHA-256 `7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9`), on .NET 11.0.1, Windows x64, 16 cores and 32 logical processors. The native DLL stays in the git-ignored `tmp/` directory and is not committed.
- What is verified: managed unit tests and config-validation tests, a focused native loopback suite, a repeatable in-process loopback benchmark that measures throughput, process CPU time, managed allocation and MsQuic native connection statistics, a local C# UDP proxy matrix with 20 ms one-way delay and 0% or 1% random loss in each direction, and a Linux arm64 A1 single-host run (14 protocol tests, full native suite 142 passed / 4 benchmark-skipped, Config default-BBR test) with real `tc netem` on UDP only. Native tests stay gated by `LINGRAN_MSQUIC_INTEGRATION=1` plus `-p:MsQuicNativeDll=<path>`; the benchmarks additionally require `LINGRAN_THINQUIC_BENCH=1`.
- What is not claimed: no macOS or Windows/Linux proof beyond the hosts listed; no real WAN or two-host emulated-WAN measurement (single-host loopback/proxy/tc has no shared bandwidth bottleneck and is not gate-eligible); no comparison run against Hysteria2, VLESS/REALITY or Tsubasa; no A1 gate; no production speed, anti-detection or service qualification; no new non-C# product code or native dependency.

## 2. Current thin-QUIC TCP relay and native interop inventory

### 2.1 Data path

One client-initiated bidirectional QUIC stream after the admission stream is one reliable TCP exit flow (`QuicStreamSessionServer` and `QuicStreamExitSession`). After the `TcpExitProtocol` open header and two-byte `Success` status, raw bytes flow on the stream. QUIC owns ordering, retransmission, flow control and congestion control. Each relay direction uses one pooled buffer of `StreamBufferSize` (server default 16 KiB, accepted 16 KiB to 1 MiB) and keeps at most one outstanding write; the client entry relay (`Lingran.Entry`, shared with other carriers) uses `EntryServerOptions.RelayBufferSize` (default 16 KiB). The exit side is `ITcpExitConnection`; `SocketTcpExitConnector` wraps a plain TCP `Socket` with `ReceiveAsync`/`SendAsync`.

The vendored binding copies each native receive callback into managed segments of 4 KiB to 64 KiB (at most 256 KiB buffered; partial consumption pauses the native receive path until the reader drains segments), then copies from those segments into the caller's buffer. Before this branch, each write allocated a `SendOperation`, a `TaskCompletionSource` and a native `QUIC_BUFFER`; each receive segment was a fresh managed array. The LegacyV0 congestion controller defaults to BBR on both client and server since `speed-bbr-default`; `cubic` remains an explicit opt-out and `http3Exit` still resolves to Cubic. The QUIC-FEC/1 profile (`ts1-quic-fec/1`, default off) carries TCP flow data in RFC 9221 DATAGRAM frames with C# coded reliability (CDRL, Cauchy Reed-Solomon parity and tail symbols) while the QUIC stream carries only control frames.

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

Tests: `Http3_exit_rejects_thin_quic_transport_tuning_that_the_cover_stack_ignores` (client/server config paths and diagnostics), `Client_u2look_profile_requires_http3_and_rejects_wire_tuning_and_bbr`, `Server_options_reject_invalid_bounds_missing_dependencies_and_fail_closed_receive_budget`, `Client_options_reject_invalid_receive_settings_timeouts_and_algorithms`, `Server_connection_options_carry_exact_transport_parameters_and_no_datagrams` (default BBR and explicit CUBIC propagation), and `Quic_stream_server_defaults_to_bbr_for_legacy_v0_allows_cubic_and_fails_closed_for_http3_exit` in `Lingran.ServerHost.Tests` (host mapping for `legacyV0` default BBR, explicit CUBIC opt-out, and nonzero `check-config` exit plus `config.option_not_allowed` diagnostic for `http3Exit` + BBR). Omitted `congestionControl` under `http3Exit`, `u2Look` or `streamCoreV1` resolves to CUBIC; under `legacyV0` it resolves to BBR. Explicit `bbr` under `http3Exit` is still rejected, never silently downgraded or ignored.

### 3.4 Test-only C# delay/loss proxy and application echo probe

`tests/Lingran.QuicStreams.Tests/ThinQuicWeakNetworkBenchmarkTests.cs` adds a C#-only loopback UDP proxy that applies configurable constant one-way delay and deterministic per-direction random loss after the admission handshake, plus a second TCP exit flow that sends fixed 8-byte probes and validates each echo. The probe reports p50/p95 application echo RTT on the shared QUIC connection (nearest-rank over ~20 ms probe spacing). Throughput rounds reuse the existing pattern/FIN verification. The proxy has no bandwidth limit and no competing flows, so this is a single-flow loss/latency pre-screen, not fair WAN or A1 evidence. All benchmark classes stay gated by `LINGRAN_MSQUIC_INTEGRATION=1` and `LINGRAN_THINQUIC_BENCH=1`.

### 3.5 LegacyV0 BBR default and explicit CUBIC opt-out

`speed-bbr-default` promotes BBR from an A/B opt-in to the default congestion controller for the MsQuic LegacyV0 thin-QUIC carrier on both the client and the server. `ClientQuicStreamConfig.CongestionControl` and `ServerQuicStreamConfig.CongestionControl` resolve an omitted value to `Bbr` for `LegacyV0` and `Cubic` for `Http3Exit`, `StreamCoreV1` and u2Look (the platform/carrier profiles that do not consume this knob). `QuicStreamClientOptions.CongestionControlAlgorithm` and `QuicStreamServerOptions.CongestionControlAlgorithm` follow the same profile-aware rule, so direct embedders and the default `new QuicStreamClientOptions()` use BBR while `Profile = Http3Exit` defaults to CUBIC and still rejects explicit `Bbr`. Explicit `cubic` remains available in JSON, config models and low-level options (`quicStream.congestionControl: "cubic"` is the documented opt-out) with no wire, TLS, ALPN or framing change. The JSON reader defaults omission by profile and the writer always emits the effective value (`bbr` for default LegacyV0, `cubic` for default Http3Exit); `packaging/release/templates/server.example.json` now shows `"congestionControl": "bbr"`, while the client template without a `quicStream` section inherits BBR. CLI maps through `CliCommandLine.CreateThinQuicClientOptions`; ServerHost `QuicStreamServerConfiguration.CreateAsync` and Desktop `DesktopRuntimeComposition.BuildQuicOptions` map the effective config value. Congestion control is per-endpoint send direction and is not negotiated: both endpoints default to BBR now, mixed peers interoperate, and there is no automatic fallback from BBR to CUBIC (select `cubic` explicitly on both endpoints to restore the previous default). New/updated tests: `Legacy_v0_defaults_to_bbr_with_cubic_opt_out_and_other_profiles_keep_cubic_defaults`, `Quic_stream_server_defaults_to_bbr_for_legacy_v0_allows_cubic_and_fails_closed_for_http3_exit`, `Thin_client_options_default_to_bbr_for_legacy_v0_and_allow_explicit_cubic_opt_out`, `Thin_client_options_keep_http3_exit_omitted_congestion_control_cubic_and_reject_explicit_bbr`, `LoadAsync_LegacyV0DefaultsToBbrAndExplicitCubicOptsOutInDesktopQuicOptions`, and the updated default/opt-out assertions in `QuicStreamProtocolTests`.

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

With a 64 KiB server buffer, 256 KiB client chunk, 64 MiB payload and three rounds (historical run before the default changed in `speed-bbr-default`): Cubic had a median 89.5 MiB/s (96.9, 89.5, 89.2), 38.25 CPU seconds per GiB and 69.7 MiB allocated per GiB; BBR had a median 125.0 MiB/s (132.3, 125.0, 107.8), 32.00 CPU seconds per GiB and 63.5 MiB allocated per GiB. Native statistics after the warm-up and three rounds showed client/server smoothed RTT 268.07/152.72 ms with congestion window 102,172,936/102,154,364 bytes for Cubic, versus 1.39/0.93 ms and 436,209/636,071 bytes for BBR; both reported zero lost packets and zero congestion events. On this loopback the large Cubic window is consistent with self-induced queueing delay; BBR paces and keeps the window small. This is a single-host observation, not a WAN recommendation; the default decision is recorded in 4.6.

| Algorithm | Median echo MiB/s | CPU s per GiB | Client RTT ms | Server RTT ms | Client cwnd bytes | Server cwnd bytes |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cubic (historical default) | 89.5 | 38.25 | 268.07 | 152.72 | 102172936 | 102154364 |
| BBR (historical opt-in) | 125.0 | 32.00 | 1.39 | 0.93 | 436209 | 636071 |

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

- On clean loopback, Cubic and BBR are within host noise at every tuning (94.8 vs 94.7, 107.9 vs 107.7, 111.6 vs 120.0 MiB/s); there is no consistent clean-path BBR win, but clean-path equivalence means it is not a reason to keep CUBIC on a lossy link. The re-check and default decision are in 4.6.
- On the delay-only proxy, Cubic gave 47.5–78.7 MiB/s median while BBR gave 21.5–80.0 MiB/s with large round outliers (default BBR round 0 2.8 MiB/s and p95 probe 5.5 s; wide BBR round 0 28.2 MiB/s; small BBR rounds 2.8, 21.5, 45.4 MiB/s and 3.1–45.4 over all runs). The proxy's own drop counters were zero, yet MsQuic reported 502 client-declared lost packets in the default BBR run, consistent with OS socket-buffer drops or host scheduling outside the proxy counters; this condition is noisy and does not establish a clean-delay BBR regression or win. The five-round confirmation pass above shows the same instability.
- Under 1% random loss in each direction plus delay, CUBIC collapsed to 0.5–0.6 MiB/s (26.0–32.5 s per 16 MiB round) with 291–315 congestion events and probe p95 medians 24.5–32.4 s; BBR delivered 15.8–23.8 MiB/s (median round wall 0.674–1.010 s) with probe p95 medians 105–788 ms. All rounds still completed and verified; see the confirmation pass and limitations below for how far this can be generalized.
- All 18 configurations passed payload and FIN verification (`payloadVerified=true`), every configuration reported four completed server flows, zero exit-I/O errors and zero client aborts, and the proxy drops (389–418 per direction in loss runs) matched MsQuic's cumulative lost counts (389–418 per direction). Native snapshots after the default loss run: Cubic client/server cwnd 96,293 / 63,860 bytes and 289 / 299 congestion events; BBR 17,341,759 / 2,160,078 bytes and 356 / 377 events. Across all loss runs BBR's megabyte-scale cwnd indicates it kept sending through losses while Cubic stayed small; this proxy has no shared bandwidth bottleneck, so that is not evidence of BBR fairness or of behaviour under an AQM or competing flows. BBR's managed allocation per GiB was also higher in loss runs (2.3–3.1 GiB/GiB vs 0.36–0.37 GiB/GiB for Cubic) in this whole-process harness, and CPU per GiB was not uniformly lower (56–62 vs 60–128 CPU s/GiB).
- The `small` window setting reduced BBR under loss (16.9 vs 23.8 MiB/s default) and did not help Cubic; `wide` did not beat default under loss (15.8 vs 23.8 MiB/s, within high noise). The evidence does not justify changing any window or buffer default. The tuning defaults stay 16 KiB relay buffer, 64 KiB stream receive buffer, 16 MiB stream window and 64 MiB connection window. The congestion-control default was revisited in `speed-bbr-default` and is now BBR for LegacyV0 on both endpoints with explicit `cubic` as opt-out (4.6); `http3Exit` stays CUBIC-only. No TLS, ALPN, framing or protocol behaviour changes.

### 4.6 BBR default re-check in `speed-bbr-default`

The third iteration re-ran the local checks on this same Windows x64 host (shared with other build agents; MsQuic 2.6.5 OpenSSL DLL SHA-256 unchanged) before flipping the default. The weak-network benchmark was run with `LINGRAN_WEAKNET_PAYLOAD_MB=16`, `LINGRAN_WEAKNET_ROUNDS=3`, `LINGRAN_WEAKNET_CONDITIONS=loopback,delay,delay-loss`, `LINGRAN_WEAKNET_TUNINGS=default` and `LINGRAN_WEAKNET_CCS=cubic,bbr` (2 min 2 s, exit 0, all rounds verified). The throughput filter `Thin_quic_relay_throughput_by_congestion_control` was run with `LINGRAN_THINQUIC_BENCH_MB=64` and `LINGRAN_THINQUIC_BENCH_ROUNDS=3`.

| Condition (default tuning) | CC | Median MiB/s | Round throughputs MiB/s | Median wall s (16 MiB) | CPU s/GiB | Alloc MiB/GiB | Median p50/p95 echo RTT ms |
| :--- | :--- | ---: | :--- | ---: | ---: | ---: | :--- |
| loopback | Cubic | 97.6 | 98.9, 97.6, 97.5 | 0.164 | 39.00 | 110.5 | 145.93 / 145.93 |
| loopback | BBR (new default) | 98.1 | 92.2, 102.3, 98.1 | 0.163 | 35.00 | 81.3 | 146.90 / 146.90 |
| 20 ms each way, no loss | Cubic | 74.0 | 67.2, 74.0, 84.0 | 0.216 | 66.00 | 2221.4 | 63.32 / 149.50 |
| 20 ms each way, no loss | BBR (new default) | 77.7 | 74.5, 84.7, 77.7 | 0.206 | 74.00 | 2393.8 | 62.64 / 144.14 |
| 20 ms each way + 1% loss each way | Cubic | 0.6 | 0.6, 0.7, 0.6 | 26.790 | 82.00 | 368.2 | 382.26 / 14998.77 |
| 20 ms each way + 1% loss each way | BBR (new default) | 22.0 | 2.9, 22.0, 34.2 | 0.727 | 80.00 | 3421.7 | 62.45 / 428.09 |

The separate throughput comparison (64 KiB server relay buffer, 256 KiB client chunk, 64 MiB payload, three rounds) gave Cubic median 82.1 MiB/s (86.4, 82.1, 60.6), 40.50 CPU s/GiB and 68.4 MiB/GiB allocated, versus BBR median 121.9 MiB/s (124.5, 121.9, 69.6), 35.00 CPU s/GiB and 65.3 MiB/GiB. All six weak-network configurations reported `payloadVerified=true`, four completed server flows, zero exit-I/O errors and zero client aborts; loss runs had 397–416 proxy drops per direction, matching MsQuic's lost-packet counts.

Decision and trade-offs: clean loopback and delay-only runs show no BBR regression outside host noise (98.1 vs 97.6 and 77.7 vs 74.0 MiB/s), while 20 ms + 1% loss each way improves median throughput from 0.6 to 22.0 MiB/s and median p95 echo RTT from 14,998.77 to 428.09 ms. Because out-of-the-box high-latency/loss behaviour is the target and clean throughput does not regress, `LegacyV0` now defaults to BBR for both client and server; explicit `cubic` restores the old controller. BBR's loss-run managed allocation is higher in this whole-process harness (3421.7 vs 368.2 MiB/GiB) and CPU is similar (80.00 vs 82.00 s/GiB), so memory/CPU ceilings and mixed-CUBIC/AQM fairness remain gate items. BBR's first loss round was noisy (2.9 MiB/s, p95 4422.40 ms) and clean-delay ordering was not stable in the earlier five-round run, so this is a local single-flow pre-screen, not A1/WAN/gate-eligible evidence. Window/buffer defaults are unchanged.

### 4.7 Linux arm64 A1 real tc/netem validation in `speed-bbr-default`

After explicit clearance to use the shared Linux arm64 A1 host exclusively, this branch was built and measured there. Host: 4 vCPU Neoverse-N1, 23 GiB RAM, Ubuntu kernel `7.0.0-1013-oracle` aarch64, .NET SDK `11.0.101`, MsQuic 2.6.5 OpenSSL `linux-arm64` (`libmsquic_2.6.5_arm64.deb` SHA-256 `88ae3c3087cdc6774b5eeea30471d79a21beaf94347d15b44192b7c1174d48ab`; staged `libmsquic.so` SHA-256 `b6f8f5ac5bf2f750549f9f2ee2b8a0d42961e1d6de0d67218d22bae6b48c7cfe`). The pre-state (`tc qdisc show dev lo` = `noqueue`, empty `ip netns list`) was recorded; all files lived in one own `/tmp` directory, which was removed afterwards, and lo was restored to `noqueue`.

Method: the weak-network benchmark ran with `LINGRAN_WEAKNET_CONDITIONS=loopback` (the in-process proxy adds no impairment) while real `tc netem` shaped only UDP on lo. A `prio` root qdisc with four bands (all-zero `priomap`) sent ordinary traffic to band 1; band 4 held `netem ... limit 100000`, selected by an IPv4 `u32` filter (`protocol 17`) and an IPv6 `u32` filter (`u8 0x11 at offset 6`). The inner TCP echo/exit socket therefore stayed unshaped, matching a WAN-like outer QUIC path with a nearby target. Putting netem on all of lo (without the filters) also impaired the inner TCP echo and produced a misleading 2.2 MiB/s plateau; those preliminary whole-lo runs are discarded and not used in any conclusion. netem's drop counter counts GSO skbs, not QUIC packets; MsQuic lost counters are reported separately.

Transport settings were the new LegacyV0 out-of-box defaults: 16 KiB server relay buffer, 64 KiB stream receive buffer, 16 MiB stream window, 64 MiB connection window. Each invocation used three timed rounds plus warm-up and explicitly selected `Cubic` or `Bbr` in the benchmark harness (default resolution to BBR was separately verified by passing Config/QuicStreams tests on A1). Every condition was run twice with the CC order swapped (A = Cubic→BBR, B = BBR→Cubic); the table shows each invocation's median.

| Real tc netem condition (loopback) | CC | Median MiB/s (A; B) | CPU s/GiB (A; B) | Alloc MiB/GiB (A; B) | p95 echo RTT ms (A; B) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| none (16 MiB payload) | Cubic | 104.4; 107.9 | 17.81; 19.16 | 40.5; 50.1 | 53.10; 28.60 |
| none (16 MiB payload) | BBR (new default) | 102.5; 120.5 | 17.73; 18.48 | 40.1; 52.3 | 65.08; 47.64 |
| UDP delay 20 ms, no loss (16 MiB) | Cubic | 101.2; 97.5 | 22.76; 24.96 | 49.0; 48.5 | 66.23; 54.19 |
| UDP delay 20 ms, no loss (16 MiB) | BBR (new default) | 80.3; 98.2 | 23.96; 25.00 | 38.4; 48.1 | 89.17; 75.73 |
| UDP delay 20 ms + loss 1% (8 MiB) | Cubic | 7.2; 6.1 | 72.78; 57.80 | 120.8; 114.8 | 1060.64; 1260.79 |
| UDP delay 20 ms + loss 1% (8 MiB) | BBR (new default) | 39.5; 50.5 | 22.30; 23.86 | 55.3; 57.0 | 68.83; 68.09 |
| UDP delay 40 ms + loss 1% (8 MiB) | Cubic | 2.0; 2.8 | 94.51; 78.81 | 186.8; 149.2 | 3891.10; 2653.66 |
| UDP delay 40 ms + loss 1% (8 MiB) | BBR (new default) | 30.4; 29.7 | 22.97; 27.74 | 56.8; 68.9 | 108.62; 90.64 |

All configs reported `payloadVerified=true`, four completed server flows, zero exit-I/O errors and zero client aborts; the full native QuicStreams suite passed 142 tests with 4 benchmarks skipped, and the Config default-BBR test passed on A1. MsQuic statistics agreed with throughput: at 20 ms + 1% loss order A, Cubic had 254/169 lost packets and 25/19 congestion events (client/server) with cwnd 0.26/0.47 MB, while BBR had 400/159 lost and 26/15 congestion events with cwnd 20.6/8.0 MB; at 40 ms + 1% loss order A, Cubic had 292/339 lost, 64/60 congestion events and cwnd 0.15/0.24 MB versus BBR 235/237 lost, 20/20 congestion events and cwnd 22.9/4.4 MB. netem dropped 274 GSO skbs across both 20 ms + 1% invocations and 445 across both 40 ms + 1% invocations. The unshaped and delay-only rows do not show a reproducible BBR throughput regression (the 20 ms delay-only order is mixed), while loss runs improve 5.5–15× in throughput, 2.4–4.1× in CPU efficiency and 15–36× in p95 echo RTT. Allocation also favored BBR on A1 loss runs, opposite to the Windows in-process proxy's higher BBR allocation; do not generalize allocation across harnesses/hosts. This is still one host with loopback + `tc netem`, one flow, no shared bottleneck, AQM, competing CUBIC/BBR or upstream peer, so it supports the default decision only as a Linux arm64 pre-screen and is not gate-eligible.

## 5. Native acceleration and FEC/CC feasibility

| Capability | Local evidence | Applicability to the thin-QUIC TCP relay | Decision |
| :--- | :--- | :--- | :--- |
| Linux `sendmmsg` / `recvmmsg` | Existing C# P/Invoke in `Lingran.StreamCore.FastUdpIo`, `Lingran.Entry` and `Lingran.Exit` UDP batch paths | UDP datagram batching only; QUIC TCP bytes are encrypted stream data owned by MsQuic, and exit TCP sockets are stream sockets | Not applicable to TCP relay; do not duplicate or extend here |
| Linux `splice` / `sendfile` | No local wrapper; kernel copy between pipe/file and socket | Cannot cross the QUIC/TLS encryption boundary or the managed stream copy; a user-space relay is still required | Not justified without a redesign |
| Linux `io_uring` | No local managed binding in the repository | Would require new unsafe P/Invoke ABI (SQE/CQE rings, registered buffers) and kernel-version gating; MsQuic owns the UDP transport; only exit TCP socket I/O is in scope | Deferred: no measured Linux socket bottleneck yet |
| Windows RIO / IOCP | `.NET Socket` and MsQuic already use IOCP; no local RIO wrapper | RIO needs registration, completion queues and registered buffers; the exit path is one accepted/connected stream per flow and the benchmark has no measured syscall bottleneck | Not justified now |
| MsQuic native statistics / configuration | `QUIC_PARAM_CONN_STATISTICS_V2` via `GetStatistics`; `CongestionControlAlgorithm`; stream and connection receive windows | Read-only diagnostics and explicit tuning (LegacyV0/FEC only); BBR maps to native algorithm id 1; pacing is left at the MsQuic default and was not exposed | Keep diagnostics-only; LegacyV0 now defaults to BBR with explicit CUBIC opt-out; no new native parameter, pacing flag or helper added |
| FEC / CC mechanisms | C# CDRL and Cauchy Reed-Solomon in `Lingran.QuicFec`; Cubic and BBR options; loopback/delay-loss proxy results in 4.3–4.6 and Linux arm64 A1 real UDP-only `tc netem` pre-screen in 4.7 | Works with C# only; BBR shows a large single-flow loss-resilience benefit in both the local proxy and A1 `tc netem`, but fairness and WAN benefit are unproven | FEC stays off; LegacyV0 defaults to BBR (explicit CUBIC opt-out); two-host fairness gate remains open |

### 5.1 Linux sendmmsg/recvmmsg, splice, io_uring

`sendmmsg` and `recvmmsg` batch datagrams on one socket; they do not batch TCP stream payloads. A thin-QUIC TCP flow is a QUIC stream whose packets are sent and received by MsQuic on its own UDP socket; the application only calls `StreamSend`, `StreamReceiveComplete` and a TCP exit socket. Replacing those with Linux syscall batches is therefore not a drop-in improvement. `splice` and `sendfile` avoid user-space copies only between file descriptors where the kernel understands both ends; TLS/QUIC payload is produced and consumed in user space, so they cannot connect the exit socket to a QUIC stream. `io_uring` could theoretically batch exit socket reads and writes, but there is no existing C# binding, it would add substantial unsafe ABI and kernel-compatibility risk, and the current server relay is already limited by per-flow protocol work rather than a demonstrated syscall bottleneck. Existing batch I/O in `StreamCoreV1` and `UdpCarrier` belongs to other owners and was not touched.

### 5.2 Windows RIO and IOCP

MsQuic already drives its UDP sockets with IOCP and `.NET` sockets on Windows use IOCP-based overlapped I/O. Registered I/O (RIO) targets high connection rates with registered buffers and completion queues, and would require a new C# P/Invoke layer plus lifetime and cancellation rework of `SocketTcpExitConnection`. With no profile showing exit-socket call overhead as the limiter on this host, adding RIO now would be speculative and hard to review.

### 5.3 MsQuic native statistics and configuration

The binding already exposes native RTT, PMTU, byte/packet counters, lost and dropped packets, congestion events and cwnd, plus receive-window/CC options. Those were sufficient to show the receive-buffer allocation problem, the Cubic/BBR loopback difference and the emulated loss/latency behaviour. No additional native library or custom native shim is needed for the changes in this branch. `MsQuicConfiguration.CreateSettings` sets `QUIC_SETTINGS.IsSetCongestionControlAlgorithm` and maps `Bbr` to native id 1 and `Cubic` to 0; pacing stays at the MsQuic default (the wrapper never sets the pacing flag), and exposing a pacing-off switch was rejected without evidence because BBR relies on pacing. The wrapper's per-write native `QUIC_BUFFER` allocation was left as is: it is a small native allocation that is not counted by managed GC metrics and changing its lifetime would add teardown risk for little measured gain.

### 5.4 FEC and congestion control

Both mechanisms are implemented in C#. The CDRL sender/receiver, block and tail parity, shared credit and feedback live in `Lingran.QuicFec` and are wired through `QuicFecFlowConnection` / `QuicFecTcpFlow`; the loopback loss test confirms a 2 MiB flow completes after ~2.7% directional loss with no clean-EOF corruption. Congestion control is a native MsQuic setting exposed in `ClientQuicStreamConfig.CongestionControl` / `ServerQuicStreamConfig.CongestionControl` (profile-aware defaults in `src/Lingran.Config/ClientQuicStreamModels.cs` and `ServerQuicStreamModels.cs`: BBR for LegacyV0, CUBIC otherwise), mapped by the CLI (`CliCommandLine.CreateThinQuicClientOptions`), `ServerHost` (`QuicStreamServerConfiguration.CreateAsync`) and desktop runtime, and validated again in `QuicStreamClientOptions` / `QuicStreamServerOptions`. The config audit also found that `http3Exit` silently ignored these values; that gap is closed as described in 3.3, and explicit `cubic` remains the LegacyV0 opt-out (3.5, 4.6). The local delay/loss proxy and the Linux arm64 A1 single-host UDP-only `tc netem` pre-screen (4.7) both show a large BBR advantage under random loss; the A1 loss runs also had lower CPU s/GiB, lower p95 echo RTT and lower managed allocation, while the Windows proxy showed higher BBR allocation. Neither has a shared bottleneck and neither is a substitute for two-host emulated-WAN or mixed-Cubic/AQM fairness measurements. The fair comparison plan is in the next section.

## 6. Fair TCP weak-network validation plan against Tsubasa and VLESS

### 6.1 Gate status and rules

Hard-gate target (user clarification): the final product must be reproducibly strictly faster than Hysteria2 on UDP and than VLESS/REALITY on TCP in the same environment; equality or slower fails. Getting close to Tsubasa's UDP and fakeTCP transport speeds is a secondary best-effort goal. Lingran must use real standard stacks (TLS 1.3/QUIC/MsQuic); no self-invented fake TCP, fake QUIC or custom TCP header is allowed. This thin-QUIC TCP relay uses standard QUIC/TLS 1.3 and compares against VLESS/REALITY; the UDP side is decided by the separate fair carrier matrix.

Status: no remote or two-host emulated-WAN run and no same-environment upstream comparison have been performed. The single-host local proxy matrix in 4.5–4.6 and the Linux arm64 A1 single-host real UDP-only `tc netem` pre-screen in 4.7 are pre-screens only and are not gate-eligible. There is no gate-eligible conclusion for this branch or for the product. This plan is a proposal to be frozen (commit SHA, configurations, thresholds and analysis script) before the first run. It must not embed, copy or translate Tsubasa or VLESS source code; Tsubasa's official public latest stable release v314.72 ([release](https://github.com/AFK-in-RL/tsubasa/releases/tag/v314.72)) is available as an unmodified black-box peer only outside the repository under ignored tmp/ for non-commercial benchmarking under its PolyForm Noncommercial 1.0.0 license; verify the official SHA-256 checksums (SHA256SUMS-314.72 and .sig), do not commit its source, binaries, fixtures, build inputs or release artifacts, and note that FairBench is adding v314.72 Windows/Linux arm64 black-box runners (v313.05 is historical only). VLESS is a public protocol implemented by its own unmodified peer. Lingran remains C# only. Only RFC 5737 documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and example/test tokens may appear in committed configs; no real IPs, tokens, captures or secrets are committed.

### 6.2 Environment and reference setup

Use two dedicated hosts (client and exit/target) with the same OS image and hardware class, or Linux network namespaces on one host for an initial smoke test only. Put `tc netem` (or an equivalent hardware impairment device) on the WAN-facing path and verify it with independent measurements, not just configuration text. Run each variant on the same day in randomized, interleaved order so drift affects all variants. Keep the client entry path identical across variants (for example one local SOCKS5 listener, one flow at a time unless flow count is a matrix dimension), use the same target and payload pattern, and record both client-side and exit-side packet counters. Tsubasa must be the official public unmodified black-box release (latest stable v314.72; v313.05 only historical) downloaded outside the repository into ignored tmp/ and verified against its official SHA-256; FairBench is adding v314.72 Windows/Linux arm64 black-box runners; VLESS must be its own released peer; neither peer is modified or instrumented in ways the other variants do not receive. Record versions, commit SHAs, native library hashes, kernel, CPU governor, network buffer sizes, MTU, TLS settings and exact command lines.

### 6.3 Test matrix

| Dimension | Values to run |
| :--- | :--- |
| One-way delay (RTT) | 10, 40, 120, 250 ms |
| Random loss (bidirectional and directional) | 0%, 0.1%, 1%, 3%, 5%; plus bursty Gilbert-Elliott loss |
| Link rate and asymmetry | 10, 50, 200 Mbit/s downlink; 1:1 and 1:8 uplink/downlink ratios |
| Concurrent TCP flows | 1, 8, 64, with a fixed per-flow cap where applicable |
| Congestion control / fairness | New default BBR/BBR, explicit CUBIC/CUBIC opt-out, and mixed CUBIC/BBR on the two endpoints; include a separate mixed-flow block with competing CUBIC flows and an AQM queue |
| Flow sizes | 64 KiB, 1 MiB, 64 MiB; plus connection churn and idle-timeout recovery |
| Path events | Reordering, duplication, packet blackhole/PMTU, NAT rebinding, idle gaps |
| Lingran profiles | Plain `ts1-quic-stream/1` (LegacyV0 default BBR, explicit CUBIC opt-out), `ts1-quic-fec/1` where configured; LegacyV0 only for this comparison |

### 6.4 Metrics and pre-registered acceptance

Collect per-variant: goodput (payload bytes per second), completion time p50/p95/p99, time to first byte, stall time above a fixed threshold, retransmitted/repair overhead, packet loss and congestion events from MsQuic native statistics (and equivalent peer metrics where the peer exposes them), CPU seconds per GiB and peak RSS on both hosts, cross-flow fairness (Jain index or min/max share), byte-exactness, failure/abort rate, clean half-close and teardown behavior, and configuration error rate. Sample sizes must be fixed in advance (for example five repetitions per point with different random seeds), all runs reported, confidence intervals computed, and no point dropped without a recorded reason. Proposed gates, to be explicitly approved before measurement, are listed below; none is currently met as a gate-eligible result.

| Proposed gate | Requirement to freeze before the first run | Current status |
| :--- | :--- | :--- |
| Data integrity | 100% byte-exact echo across all runs and clean EOF/half-close | Local loopback and A1 single-host `tc netem` tests pass; remote matrix not run |
| Completion and stalls | Pre-registered p95 completion-time bound and p95 stall bound at each loss/delay point | Not measured on any remote or emulated-WAN path |
| Strict throughput win (hard gate) | Reproducible strict win with pre-registered confidence intervals over the faster same-environment reference at each matrix point — strictly faster than Hysteria2 on UDP and VLESS/REALITY on TCP; equality or slower fails. Tsubasa UDP/fakeTCP is only a best-effort reference | No Hysteria2/VLESS/REALITY/Tsubasa comparison has been run |
| Efficiency | Pre-registered CPU seconds per GiB and RSS ceilings on both hosts | Single-host local/A1 pre-screens only; no WAN measurement |
| Loss recovery | 100% completion under the loss points for both plain retransmission and opt-in FEC, with overhead reported | Loopback and A1 single-point recovery only |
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


Linux arm64 A1 (bash; exclusive host use, root required only for `tc`; restore state afterwards). `LINGRAN_WEAKNET_CONDITIONS=loopback` keeps the in-process proxy neutral so only `tc` shapes the outer UDP path; the prio+u32 filters keep the inner TCP echo unshaped:

```bash
python3 scripts/ci/stage-msquic.py --rid linux-arm64 --out-dir tmp/msquic-native
dotnet build tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Release -p:MsQuicNativeDll=tmp/msquic-native/libmsquic.so
sudo tc qdisc add dev lo root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
sudo tc qdisc add dev lo parent 1:4 handle 40: netem delay 20ms loss 1% limit 100000
sudo tc filter add dev lo protocol ip parent 1:0 prio 4 u32 match ip protocol 17 0xff flowid 1:4
sudo tc filter add dev lo protocol ipv6 parent 1:0 prio 5 u32 match u8 0x11 0xff at 6 flowid 1:4
export LINGRAN_MSQUIC_INTEGRATION=1 LINGRAN_THINQUIC_BENCH=1
export LINGRAN_WEAKNET_PAYLOAD_MB=8 LINGRAN_WEAKNET_ROUNDS=3 LINGRAN_WEAKNET_CONDITIONS=loopback LINGRAN_WEAKNET_TUNINGS=default LINGRAN_WEAKNET_CCS=cubic,bbr
dotnet test tests/Lingran.QuicStreams.Tests/Lingran.QuicStreams.Tests.csproj -c Release --no-build --no-restore -p:MsQuicNativeDll=tmp/msquic-native/libmsquic.so --filter 'FullyQualifiedName~Thin_quic_relay_cubic_vs_bbr_under_emulated_weak_network' --logger 'console;verbosity=detailed'
sudo tc qdisc del dev lo root
```

For a symmetric order check, repeat with `LINGRAN_WEAKNET_CCS=bbr,cubic`; for delay-only use `netem delay 20ms limit 100000` without `loss`; for 40 ms loss use `delay 40ms loss 1%`. Do not attach netem directly to the whole of lo for this benchmark: it also impairs the inner TCP echo and creates an artificial throughput bottleneck. On the A1 run Python's IPv6 route stalled the download, so the pinned `.deb` was fetched with `curl -4`, SHA-256-verified and passed to the staging script with `--offline --archive <deb>`. The qdisc was restored with `tc qdisc del dev lo root` to `noqueue`, the netns list stayed empty, the own `/tmp` directory was removed, and `dotnet build-server shutdown` stopped the SDK build servers before returning the host. Raw A1 logs were archived only in ignored `tmp/` and are not committed.

The throughput filter runs the buffer/chunk sweep, the Cubic/BBR comparison and the plain/FEC loss measurement in sequence; each takes tens of seconds to a few minutes on a shared host. The weak-network matrix with 16 MiB payload, three rounds and all three conditions/tunings/algorithms took 6.8 minutes on this shared host; the BBR-default re-check in 4.6 used `LINGRAN_WEAKNET_TUNINGS='default'` and took 2 minutes 2 seconds. Native binaries and benchmark output stay in ignored `tmp/` or test output, never in commits.

## 8. Limitations and next steps

- Measured hosts in this branch: Windows x64 local loopback/in-process UDP proxy and one exclusive Linux arm64 A1 single-host session with real UDP-only `tc netem` (4.7). macOS, two-host emulated-WAN, cross-host Linux/Windows matrices and any remote/provider path remain open; future A1 use requires explicit exclusive clearance and state/cleanup records.
- The local benchmark runs client, server and TCP echo in one process and excludes the real SOCKS5/HTTP entry relay; client chunk sizes in the sweep are not the default `EntryServerOptions.RelayBufferSize` (16 KiB), so the default product client path will sit below the 256 KiB-chunk rows. Changing the shared entry default was deliberately left out of scope.
- The host was shared with other build agents; throughput and CPU/GiB numbers are noisy and must not be read as a speedup claim. The managed allocation reduction (roughly 2.1 GiB per GiB before to 49 to 111 MiB per GiB after) is reproducible and is the primary measured benefit.
- FEC/1 at small blocks and the chosen loopback settings is much slower than plain QUIC in this single-point test; no gate-eligible conclusion about weak-network benefit or overhead is available.
- No Linux native acceleration or Windows RIO work was added; the evaluation above documents why. The LegacyV0 default is BBR based on the local and A1 single-host, single-flow pre-screens; the next step is two-host emulated-WAN validation with shared bottlenecks, AQM and mixed CUBIC/BBR flows following Section 6 before claiming any production speed/weak-network win.
- The `http3Exit` validation fix is intentionally fail-closed: existing configs that set non-default receive windows or `bbr` under `profile: http3Exit` now fail with `config.option_not_allowed` instead of being silently ignored; move that tuning to `legacyV0` (or remove it for HTTP/3). `streamCoreV1` tuning semantics remain owned by that carrier and were not changed.
- The weak-network proxy and the A1 `tc netem` run are single-host and one-flow with no shared bottleneck/AQM; delay-only Windows results were noisy (low first BBR rounds and multi-second probe p95; MsQuic-declared lost packets with zero proxy drops). The loss matrices are preliminary reproducibility signals that motivated the BBR default, not a WAN/fairness gate. BBR's allocation sign differed across harnesses/hosts (higher on the Windows in-process proxy, lower in A1 loss runs), and possible fairness impact under competing flows/AQM remains unverified. On A1, the benchmark harness explicitly selected Cubic or BBR; the default mapping was verified by Config/QuicStreams tests, not by an end-to-end product CLI/ServerHost run.
- The A1 `tc netem` setup must filter only the outer QUIC UDP path: putting netem on the whole of lo also shaped the inner TCP echo and produced an artificial ~2.2 MiB/s plateau (those runs were discarded). netem's dropped counter counts GSO skbs, not per-QUIC-packet loss; use MsQuic lost counters for the latter. A1 raw logs remain in ignored `tmp/` rather than committed artifacts, and this pre-screen did not run Hysteria2, VLESS/REALITY or Tsubasa peers.
