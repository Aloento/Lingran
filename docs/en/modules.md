# Module map

**English** | [简体中文](../zh-CN/modules.md) · [Documentation index](index.md)

This page maps the projects in current main `e5dfbe80` by role. A project existing under `src/` does not mean a host wires it; check [Status and limits](status.md). The main solution has **105 projects (54 source, 51 test)** and the mobile solution has **7 projects (5 source, 2 test)**, for **112 projects (59 source, 53 test)** total. `Lingran.UdpCarrier`, `Lingran.QuicFec`, `Lingran.QuicFec.Bench` and their tests plus LegacyV0/thin-QUIC/LUC/FEC code and tests were removed by carrier convergence `bc0d059e`; the current data plane is StreamCoreV1 (default UDP) with T1/TLS-TCP fallback, plus explicit `http3Exit` cover and raw-IP L3. Raw FastTCP is wired through ClientHost/CLI/Desktop/ServerHost as an explicit opt-in (`fastTcpRaw`; raw-only or three-tier with `fastTcpFallback=true` and a dedicated port), off by default and unqualified; `lossyWan` is a further both-end opt-in.

## Hosts and user-facing projects

| Project | Role |
| :--- | :--- |
| **Lingran.Cli** | `lingran` foreground client: check-config, run, offline policy simulation, rule-set bootstrap, system-proxy restore/recover, Linux network tuning, help. |
| **Lingran.ServerHost** | Exit/cover server host: serve, check-config, token issue/list/revoke/rotate, optional service commands. |
| **Lingran.Desktop** | Avalonia developer preview; Fluent 2 shell, command bar, runtime activity log, diagnostics, capability boundary, loading options, High contrast, Reduce motion, Refresh; recorded Desktop.Tests 98/98 and Release build 0 warnings/errors; headless frames are not native acceptance; CUA walkthrough blocked and native acceptance pending. |
| **Lingran.Desktop.Runtime** | Shared in-process runtime: real StreamCoreV1 + T1 fallback composer, direct `tlsTcpV1`, explicit `http3Exit` and optional `u2Look`. |
| **Lingran.Desktop.Core** | Desktop models, capability diagnostics and presentation contracts. |

## Client, configuration, and policy

| Project | Role |
| :--- | :--- |
| **Lingran.Entry** | Loopback HTTP CONNECT and SOCKS5 CONNECT; UDP ASSOCIATE fails closed for current profiles. |
| **Lingran.ClientHost** | Composes entry, policy, custom DNS, exits and TUN TCP dispatch; failover composition awaits concurrent failure correctly. |
| **Lingran.Config** | Strict versioned JSON models, secret references, validation and redacted serialization. Defaults: profile `streamCoreV1`, `tcpFallback` true, `tlsTcpFlowWindowBytes` 4 MiB; removed LUC/FEC/LegacyV0 fields are rejected. |
| **Lingran.Policy / Policy.RuleSets** | In-memory rule compiler/evaluation, pools, selectors, protection floor and rule-set catalog integration. |
| **Lingran.RuleSets / Builtin / Feed / Update / Tool** | Deterministic rule-set compiler/matcher, embedded 16-set catalog `v20261227`, GitHub HTTPS+digest feed, staged updates, offline tooling. |
| **Lingran.Dns / Lingran.Dns.Host** | DNS wire clients, UDP/TCP/DoH/DoT upstreams, caches and in-process host lifecycle. |
| **Lingran.Nodes** | Node manifests, credentials, local snapshots and Desktop import models; library only. |
| **Lingran.Policy.Entry** | Entry-facing policy gate; not wired into ClientHost. |
| **Lingran.Diagnostics / Diagnostics.Host** | Diagnostic catalog, redacted reports and host adapters. |

## Transport, server, and exit

| Project | Role |
| :--- | :--- |
| **Lingran.StreamCore** | Clean-room C# StreamCoreV1 wire-v2/v3 engine: GF(256)/Cauchy FEC blocks, adaptive rate/parity control, paced sender/receiver, full-duplex session, outbound queues and Linux batch I/O hooks. Wire v3 (`EnableWireV3`, default true) negotiates a compact 27-byte header with an 8-byte derived session tag; `SymbolBytes` defaults to 1412 and shared batch receive (`EnableSharedBatchReceive`) is on by default. RateControlMode `{Fate, Brutal, Bbr}` with BrutalRateMbps; default Fate. Local branch experiments are not gate results. |
| **Lingran.StreamCore.Carrier** | Single shared-UDP listener with endpoint+SessionId demux, bounded per-session datagram transports, handshake adapter and Linux `recvmmsg`/`sendmmsg` fast path with opt-in GSO/GRO; wired into ServerHost/ClientHost. Connected-engine A1 offload smoke engaged counters; shared-listener offload end-to-end remains unverified. |
| **Lingran.StreamCore.Security** | TLS 1.3-only `ts1-streamcore/1` security layer with explicit roots/EKU/hostname validation and in-TLS TS1Q bearer admission; backend auto/platform/portable. |
| **Lingran.StreamCore.Client** | Client-side StreamCoreV1 composer and `StreamCoreTcpFallbackClientHostComposer`: one connected UDP socket or same-port T1 per proxied TCP flow; readiness probe, bounded recovery/backoff, circuit breaker, no existing-flow migration; Desktop-wired. |
| **Lingran.TlsTcp / TlsTcp.Portable / TlsPortable** | Sole TCP fallback and direct `tlsTcpV1` carrier: real TCP + TLS 1.3 mux, 10-byte frames, credit-windowed flows (4 MiB default), half-close, kernel TCP congestion control. `TlsPortable` is the pure C# TLS 1.3-only stream backend. Wired into CLI, ServerHost and Desktop Runtime. |
| **Lingran.TunnelCore** | Carrier-neutral reliable-stream tunnel core shared by T1 and planned T2: 10-byte framing, credit-windowed flow mux, half-close, `TunnelClientSession`/`TunnelSessionServer` with injected TLS/TS1Q admission and TcpExit glue. It owns no reliability, FEC, pacing or congestion control; FastTCP is wired only through the explicit opt-in raw carrier and is not a default. |
| **Lingran.FastTcp.Raw / FastTcp.Appearance / StreamCore.Client (raw)** | Explicit opt-in raw-packet FastTCP carrier: appearance/bootstrap front door, real Kestrel cover fallback, TLS 1.3+TS1Q+TcpExit, Linux TUN or operator-supplied WinDivert capture, and the ordered three-tier composite (`fastTcpFallback=true`). Off by default and not qualified. |
| **Lingran.FastTcp / Lingran.FastTcp.Experiment** | Experimental C#-only TCP-like engine/simulator and experiment harness. Linux TUN takeover/port-filter evidence; Windows real capture blocked on non-elevated host; impairment-fairness qualification is not established. The opt-in raw carrier lives in the `Lingran.FastTcp.Raw`/`Appearance` row; the legacy engine is not a product tier or default. |
| **Lingran.MsQuic / Lingran.MsQuic.Hosting / Lingran.QuicStreams** | MsQuic native loading, certificate validation, host helpers, cover/L3 integration and explicit `http3Exit` handling; no default QUIC-STREAM/1/FEC carrier remains. |
| **Lingran.QuicLook / QuicLook.Probe** | Managed client-only `u2Look` for explicit `http3Exit`; CUBIC only, no silent fallback, about 2x slower than native MsQuic on large loopback transfers; no anti-detection pass; development probe helper. |
| **Lingran.Cover / Lingran.Auth / Lingran.Acme / Acme.Hosting** | HTTPS cover site (welcome/static/mirror), bearer token lifecycle and digest storage, optional host-owned ACME lifecycle (public CA/live DNS unqualified). |
| **Lingran.Exit** | Numeric TCP exit codecs, authorizer/connector contracts and socket connectors; current product profiles use TCP exits only. |
| **Lingran.L3 / L3.Quic / L3.Hosts** | Deterministic QUIC-L3/1 core, MsQuic TLS 1.3/TS1Q/DATAGRAM/lease/control sessions, TUN client route/address platforms, Linux/macOS kernel gateways and Windows WinDivert Model R2 gateway. Explicit `l3` opt-in only. |
| **Lingran.Client.Net / Lingran.TcpStack / Lingran.Tun.Primitives** | Client networking helpers, TCP stack primitives and TUN primitives used by platform/experiment code; library-level, not extra carriers. |

## Mobile client foundation

| Project | Role |
| :--- | :--- |
| **Lingran.Mobile.Core** | Platform-neutral mobile contracts, shared client-v1 config loader, capture-aware TUN planning, real `L3QuicTunClient` over `L3QuicClientSession`, fd-backed POSIX TUN, reconnect policy and VPN lifecycle. |
| **Lingran.Mobile.Android** | Avalonia.Android shell, app-private `files/l3` configuration, VPN consent `MainActivity`, foreground `LingranVpnService` with bounded reconnect, capture-aware binder; build-verified, device runtime unverified. |
| **Lingran.Mobile.iOS / iOS.Core / iOS.Tunnel** | Avalonia.iOS shell, `NETunnelProviderManager` controller and packet-tunnel extension over `NEPacketTunnelFlow` with App Group configuration; unsigned simulator build only. |
| **Mobile tests** | `Lingran.Mobile.Core.Tests` (110 managed tests, 4 native-gated skipped in recorded local runs) and `Lingran.Mobile.iOS.Tests` (58/58 recorded). |

## Platform integration and supporting libraries

| Project | Role |
| :--- | :--- |
| **Lingran.Tun.Host / Tun / SplitTun** | Explicit Windows TUN foreground host, Wintun wrapper, route backend, split capture/protection planner and journals; `wintun.dll` 0.14.1 staged beside Windows apps. |
| **Lingran.SystemProxy.Host / SystemTuning** | System-proxy transaction helpers; Linux TCP autotuning commands. |
| **Lingran.NetemBench / UdpIoBench** | Benchmark helpers for netem and UDP I/O; research tools. |
| **Lingran.Entry / Client.Net / TcpStack / Tun.Primitives** | Entry, networking and transport primitives shared by hosts/experiments. |
| **Lingran.FairBench (tests)** | C# fairness harness with product-stack, Hysteria2, Xray VLESS/REALITY, T1, tcp-netem and raw StreamCore runners; main `6cfde9c5`/`6b957a94` add generic runner adapter, runner-owned shaping metadata (double-shaping rejection), T2 schema templates (not runnable) and Linux x64 baseline templates (schema-tested, not executed; 20/20 FairBench tests passed); Tsubasa v314.72 official black-box runners are being added; Tsubasa relay-only and complete-stack tables remain separate, full stack pending. No T2 or performance gate pass. |

## Solutions and verification

| Path | Purpose |
| :--- | :--- |
| `Lingran.slnx` | Main solution: 105 projects (54 source, 51 test). |
| `Lingran.Mobile.slnx` | Mobile solution: 7 projects (5 source, 2 test). |
| `Lingran.Core.slnf` | Core source/test filter kept in sync with the tree check. |
| `packaging/release/` | v1.0.0 portable archive builder (CLI/ServerHost/Desktop), mobile preview packager, release index and smoke tests. The default templates explicitly keep `quicStream.profile: streamCoreV1` + `tcpFallback: true` and contain no `fastTcpRaw` block. |
| `tests/Lingran.FairBench/` | Experimental fairness harness; T1/Xray namespace evidence; generic T2 adapter/schema, runner-owned shaping metadata and Linux x64 templates recorded 20/20 tests; no T2 executable slice, no complete-stack result and no performance gate passes. |
| `eng/anti-detect-c1/` | Anti-detection C1 harness; low-spec profile and StreamCoreV1+T1 driver on r4 branch are non-gate preparation; no capture/approval/model/red-team/verdict exists. |
| `scripts/ci/`, `scripts/v1/` | Tree/docs/privacy checks, MsQuic manifest/staging, acceptance probes. Not edited by documentation passes. |
| `tmp/v1.0.0-run/` | Ignored local reports; earlier reports/frozen bundles lost in disk-full rebuild and not part of the repository. |

## Related pages

[Architecture](architecture.md) · [Development and testing](development.md) · [Status and limits](status.md) · [Security and trust](security.md)

---

**English** | [简体中文](../zh-CN/modules.md) · [Documentation index](index.md)
