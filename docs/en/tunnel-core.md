# Shared tunnel core (T1 and T2)

**English** | [简体中文](../zh-CN/tunnel-core.md) · [Documentation index](index.md)

`Lingran.TunnelCore` is the carrier-neutral session and flow layer extracted from T1. T1 now runs on it; current main wires the FastTCP raw carrier and an ordered three-tier selector as an explicit opt-in (off by default; `lossyWan` is a further both-end opt-in using the shared mux and adaptive flow window). This page describes the shared contracts, the T1 refactor boundary, the new-flow selector design and the fair TCP weak-network validation plan. It records no speed-gate pass and no T2 product claim.

## Architecture

| Layer | Shared contract | Owner of semantics |
| :--- | :--- | :--- |
| Byte transport | `ITunnelByteTransport` exposes a connected reliable ordered `Stream`, `CompleteWritesAsync` and `IAsyncDisposable`; `StreamTunnelByteTransport` adapts any `Stream` with optional half-close and dispose callbacks. | The carrier: kernel TCP for T1, FastTCP for T2. |
| TLS 1.3 authentication | `TunnelTlsClientAuthenticator` / `TunnelTlsServerAuthenticator` are injected Stream-to-Stream delegates. T1 injects its existing `ITlsTcpStreamFactory` (`SslTcpStreamFactory` or the portable backend) and ALPN `ts1-tls-tcp/1`; T2 can inject the same factory over its reliable Stream. | The injected TLS backend and certificate policy; no TLS 1.2 or 0-RTT. |
| Admission | `TunnelClientSession` and `TunnelSessionServer` call the existing `StreamCoreTlsAdmission` TS1Q exchange inside TLS with a `BearerTokenService` or bearer token. | Shared TS1Q protocol and existing token service. |
| Flow mux | `TunnelProtocol` (10-byte big-endian header, 64 KiB max DATA payload, 16 MiB max flow window), `TunnelFlowMuxConnection`, `TunnelFlow` (`IEntryTcpFlow`). | Shared framing, sequential flow ids, per-flow receive credit, half-close FIN, reset and whole-session fail-closed protocol validation. No per-frame ACK, SACK, retransmission, pacing or congestion control. |
| TcpExit relay | `TunnelSessionServer` owns `ITcpExitAuthorizer`, `ITcpExitConnector`, pooled relay buffers, session/flow limits, counters and cleanup. | Shared TcpExit authorization and data pumping; each entry still maps to its own relay or ClientHost adapter. |
| Session lifecycle | `TunnelClientSession` runs handshake, admission and mux start with bounded timeouts; `TunnelSessionServer.TryStartSession` admits or refuses a connected transport and tracks sessions. | Shared; carrier adapters own DNS, listeners, accept loops and connection setup only. |

## Carrier boundary

- Every carrier remains the single capacity authority. T1 uses kernel TCP congestion control; T2 must use FastTCP congestion control, retransmission, SACK/RACK/TLP, window scaling and pacing. The shared layer never adds a second congestion controller, pacer, FEC or HARQ layer.
- StreamCoreV1 UDP keeps its own FEC, HARQ, pacing and rate control. Those mechanisms are not stacked over the reliable TLS byte stream used by T1 or T2.
- FastTCP does not need to reference `Lingran.TunnelCore`. Its existing `FastTcpClient.Stream`, `CompleteWritingAsync` and `DisposeAsync` are wrapped as `new StreamTunnelByteTransport(client.Stream, client.CompleteWritingAsync, client.DisposeAsync)`. No StreamCore datagram session is placed over FastTCP.
- The shared core does not reference `Lingran.FastTcp`, TUN, WinDivert, MsQuic or StreamCore engine types. Its only project references are Entry, Exit, Auth and StreamCore.Security.

## T1 refactor and compatibility

- `TlsTcpServer` keeps only the real `TcpListener`, accept loop and `TlsTcpServerOptions`; it maps shared stats to the existing `TlsTcpServerStats` record.
- `TlsTcpExitSession` keeps DNS/IP address iteration, TCP connect timeout, client state, cloned trust roots, `IClientHostDirectTcpExit` and entry error mapping; handshake, TS1Q admission, mux and flow open delegate to `TunnelClientSession`.
- The T1 wire protocol and ALPN `ts1-tls-tcp/1` are unchanged. Existing TLS stream factories and server certificate material types stay in `Lingran.TlsTcp`.
- The old T1 mux/protocol implementation types (`TlsTcpMuxConnection`, `TlsTcpMuxFlow`, `TlsTcpMuxOptions`, `TlsTcpServerOpenOutcome`, `TlsTcpProtocolException`, frame enum/header, protocol helpers) moved to neutral `Lingran.TunnelCore` names. T1 keeps `TlsTcpProtocol` constants and `TlsTcpOpenRejectedException`; T1 entry flow opens still map shared rejections to that T1 exception before returning `EntryFlowDispatchException`.

## Three-tier new-flow selector (design only)

The selector is a separate implementation task. Its contract is new-flow/session selection only; established flows are never migrated or replayed.

1. Try StreamCoreV1 UDP when available and healthy.
2. If UDP is blocked or degraded, prefer FastTCP when its elimination gate has passed and the platform permits it.
3. If FastTCP is unavailable, unprivileged, failed or not promoted, fall back to T1 real TCP/TLS 1.3.
4. If every candidate fails, fail closed; never silently use DIRECT.

Health is judged by application-delivered bytes per 2-second window, not raw packet loss. A higher tier is promoted or retained only after four consecutive windows show a clear improvement over the current path. After promotion, a bounded trial may return to the previous tier; faster tiers are probed with backoff, not per flow or per packet. UDP that is completely unresponsive may be bypassed for a new session.

## Fair TCP weak-network validation plan

**Current status: no gate-eligible conclusion.** The evidence below is unit/regression evidence plus the previously recorded T1 A1 snapshot; it is not a same-run Lingran vs Tsubasa/VLESS gate.

Planned comparison:

| Dimension | Planned protocol |
| :--- | :--- |
| Builds | Same commit, Release, fixed toolchains and dependency hashes; T1, FastTCP (only after its淘汰 gate), upstream Tsubasa v314.72 official binary as an external non-commercial black box outside the repository, and official Xray-core VLESS/REALITY. Never copy or embed upstream code in product source. |
| Stack | Full product stack for Lingran (CLI/ServerHost, real TLS 1.3, TS1Q admission, TcpExit, SOCKS5/entry, real exit echo), not raw engine or relay-only measurements. |
| Network | Two hosts or isolated Linux netns with a shared bottleneck on real TCP/UDP paths; test host plus A1 only when exclusively allocated. Conditions: 20 ms and 120 ms RTT, 0% and 1% random loss in both directions, plus a burst-loss recovery case and a low-bandwidth bottleneck case. Use netem only on the intended transport flow, never shaping the inner echo TCP into a false bottleneck. |
| Workload | Fixed seed, warm-up plus measured payload, at least 32 MiB one-way plus 8 MiB warm-up, 64 KiB application chunks; 3 repetitions per cell with alternating arm order; report raw JSON/logs and exact byte/SHA verification. Add a multi-flow and a mixed-bottleneck run where safe. |
| Metrics | Application goodput Mbps, completion wall time, p95 chunk latency, CPU seconds per GiB with exact process/kernel scope, managed allocation per GiB, socket/queue drops, retransmission/loss counters and recovery time after loss bursts. A throughput win must be valid and exact; CPU and latency are reported even when throughput is higher. |
| Fairness | Same host, CPU affinity policy, socket buffers, MTU, TLS profile and traffic direction; one workload at a time; no concurrent heavy tests from other agents; record the full command, config, commit SHA, binary hashes and environment. |
| Exit rule | FastTCP may be promoted only if it measurably and reproducibly beats T1/VLESS under the same weak-network cells; otherwise keep T1 as the standard fallback. Tsubasa is a best-effort closeness target, not a substitute for the hard gate. |

No upstream Tsubasa or VLESS numbers are claimed from this branch. T1 tests and the shared core tests below are local loopback evidence only. No A1, public-network, mixed-CUBIC/BBR, AQM or anti-detection claim is made.

## Verification

```powershell
dotnet test tests/Lingran.TunnelCore.Tests/Lingran.TunnelCore.Tests.csproj -c Release -v minimal
dotnet test tests/Lingran.TlsTcp.Tests/Lingran.TlsTcp.Tests.csproj -c Release -v minimal
dotnet test tests/Lingran.ServerHost.Tests/Lingran.ServerHost.Tests.csproj -c Release -v minimal --filter "FullyQualifiedName~ServerHostCarrierConfigurationTests|FullyQualifiedName~StreamCoreServerHostTests"
dotnet test tests/Lingran.Cli.Tests/Lingran.Cli.Tests.csproj -c Release -v minimal --filter "FullyQualifiedName~CliCommandLineTests"
```

Recorded results on Windows x64 with .NET 11.0.1: TunnelCore 8 passed / 0 failed (2s), T1 40 passed / 0 failed (17s), focused ServerHost 18 passed / 0 failed, focused CLI 12 passed / 0 failed. Tests cover shared mux over a non-TCP paired stream, TS1Q admission rejection and stats, session refusal cleanup, authentication failure cleanup, StreamTunnelByteTransport half-close/dispose, and T1 real TLS loopback/fallback/ClientHost integration. No throughput claim is made because this extraction adds no data-path optimization and intentionally preserves T1 behavior.

## Limitations and next steps

- FastTCP transport adapter, active/passive FastTCP host integration and the three-tier selector are not implemented in this branch; they belong to the FastTCP and auto-switch tasks.
- TLS 1.3 factory/certificate validation types still live in `Lingran.TlsTcp` and are injected as delegates; a later cleanup can lift them into a neutral TLS namespace without changing this session boundary.
- TcpExit pacing, congestion control and wire transport remain exclusively carrier-owned. No FEC/HARQ/pacing is added to T1/T2.
- Next: wire FastTcpClient through `StreamTunnelByteTransport` in a separate integration worktree, implement per-2s application-delivery selection with four-window confirmation and trial return, then run the two-host weak-network matrix before any TCP speed-gate claim.
