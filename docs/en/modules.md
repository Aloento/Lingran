# Module map

**English** | [简体中文](../zh-CN/modules.md) · [Documentation index](index.md)

This page maps the main projects by role. Project-level READMEs are the engineering notes; the curated user guides explain how to run the system. A project existing in `src/` does not mean a host wires it — check [Status and limits](status.md). Other supporting projects under `src/` without a dedicated README contain helpers, models, or research tools. The legacy TS1/HTTP-lane stack, the unwired Firewall, Gateway, KernelGateway, and Relay projects, and the old Socks5 proxy, Identity, Rollout, Qr, and Nodes share/subscription projects and tests were removed in v1; the Linux and macOS kernel gateways and the L3 client host now live in `Lingran.L3.Hosts` and are composed by CLI and ServerHost only through the explicit `l3` opt-in; Relay is not delivered.

## Hosts and user-facing projects

| Project | Role | README |
| :--- | :--- | :--- |
| **Lingran.Cli** | `lingran` foreground client: check-config, run, offline policy simulation, rule-set bootstrap, system-proxy restore/recover, Linux network tuning, help | [README](../../src/Lingran.Cli/README.md) |
| **Lingran.ServerHost** | Exit/cover server host: serve, check-config, token issue/list/revoke/rotate | [README](../../src/Lingran.ServerHost/README.md) |
| **Lingran.Desktop** | Avalonia developer preview shell (in unsigned portable archives; LegacyV0 TCP default, explicit http3Exit/u2Look) with a Fluent 2 shell, shared command bar, runtime activity log (last 200 sanitized entries), snapshot diagnostics, capability boundary and validated runtime loading options; round 2 adds manual High contrast, session-scoped Reduce motion, Refresh (F5) and one title/description per page; recorded local checks: Desktop.Tests **98/98** and Release build 0 warnings/0 errors, headless Avalonia.Headless+Skia 1360×880 frames are not native acceptance; CUA native window walkthrough blocked by approval timeout and native acceptance pending | [README](../../src/Lingran.Desktop/README.md) |
| **Lingran.Desktop.Runtime** | Shared in-process runtime for the desktop preview | [README](../../src/Lingran.Desktop.Runtime/README.md) |

## Client, configuration, and policy

| Project | Role | README |
| :--- | :--- | :--- |
| **Lingran.Entry** | Loopback HTTP CONNECT, SOCKS5 CONNECT, and negotiated UDP ASSOCIATE listeners | [README](../../src/Lingran.Entry/README.md) |
| **Lingran.ClientHost** | Composes entry, policy, custom DNS, exits, and TUN TCP dispatch | [README](../../src/Lingran.ClientHost/README.md) |
| **Lingran.Config** | Strict versioned JSON models, secret references, validation, redacted serialization | [README](../../src/Lingran.Config/README.md) |
| **Lingran.Policy** | In-memory compiler, rule evaluation, pools, selectors, protection floor | [README](../../src/Lingran.Policy/README.md) |
| **Lingran.Policy.RuleSets** | Connects policy matching to compiled rule sets and the read-only store catalog | [README](../../src/Lingran.Policy.RuleSets/README.md) |
| **Lingran.Dns / Lingran.Dns.Host** | DNS wire clients, upstreams, caches, in-process host lifecycle | [Dns](../../src/Lingran.Dns/README.md) · [Dns.Host](../../src/Lingran.Dns.Host/README.md) |

## Transport, server, and exit

| Project | Role | README |
| :--- | :--- | :--- |
| **Lingran.QuicStreams** | LegacyV0, opt-in QUIC-FEC/1, and http3Exit profiles, QUIC-STREAM/1 client/server, optional UDP DATAGRAM; FEC flow adapters and CLI/ServerHost overrides (not Desktop); the vendored MsQuic binding pools receive segments and reuses one send-operation slot per stream (local allocation audit; no speed claim) | [README](../../src/Lingran.QuicStreams/README.md) |
| **Lingran.StreamCore** | Clean-room C# StreamCore wire-v2 engine: GF(256)/Cauchy FEC blocks, adaptive rate/parity control, paced sender/receiver and full-duplex session, with optional Linux batch I/O (`ProtocolConfig.EnableLinuxBatchIo` defaults true on owned connected Linux UDP sockets where `sendmmsg`/`recvmmsg` are available). Used by the explicit opt-in StreamCoreV1 carrier through the Security/Carrier/Client projects; bounded FEC block reuse (at most 32 sender/8 receiver blocks per session) and an optional synchronous send fast path reduced loopback managed allocation from 3.293 to 0.215–0.244 GB/GiB without a claimed throughput/CPU win. Main also adds opt-in `RateControlMode {Fate, Brutal, Bbr}` with `BrutalRateMbps` (replacing `FixedRateMbps`) and bounded per-session outbound queues; local weak-net/raw-wire results are loopback/engine observations only, with no Linux full product-stack re-run, A1 evidence or public-network performance/anti-detection claim. | [README](../../src/Lingran.StreamCore/README.md) |
| **Lingran.StreamCore.Carrier** | Single-socket shared-UDP carrier with endpoint+SessionId demux, bounded per-session datagram transports and handshake processor adapter; wired into ServerHost's StreamCoreV1 listener. | — |
| **Lingran.StreamCore.Security** | TLS 1.3-only `ts1-streamcore/1` SslStream security layer with explicit roots/EKU/hostname validation and in-TLS TS1Q bearer admission; wired into ServerHost and the StreamCoreV1 client composer. | [README](../../src/Lingran.StreamCore.Security/README.md) |
| **Lingran.StreamCore.Client** | Client-side explicit opt-in StreamCoreV1 composer: strict trust roots, TLS 1.3 + ALPN `ts1-streamcore/1` + in-TLS TS1Q, one connected UDP socket and one StreamCore session per proxied TCP flow; composed by CLI/ClientHost only for `quicStream.profile: streamCoreV1`, not Desktop. | — |
| **Lingran.TlsTcp / Lingran.TlsTcp.Portable / Lingran.TlsPortable** | Explicit opt-in T1/TLS-TCP carrier (real TCP + TLS 1.3 multiplexing with 10-byte frames and credit-windowed exit flows, opt-in LegacyV0 UDP→TCP fallback) plus a pure C# TLS 1.3 stream backend for platforms such as Windows 10 Schannel without native TLS 1.3; CLI/ServerHost only, default off, not Desktop. Recorded evidence: 25 focused fake-transport tests, portable-TLS/fallback tests and an unshaped Windows loopback product smoke (357.156 Mbps, not a gate result); no shaped T1 Linux run yet. | [TlsPortable](../../src/Lingran.TlsPortable/README.md) |
| **Lingran.FastTcp** | Experimental C#-only TCP-like engine/simulator and `Lingran.FastTcp.Experiment` harness; no product-host reference, product profile, fallback wiring or default change. Recorded 66-test Release suite, deterministic bottleneck simulation, TLS 1.2 loopback shim and negative controls, WinDivert supply/preflight, and C# Linux TUN transparent TCP takeover (standard curl HTTP/1.1 probes plus concurrent real-TCP benchmarks on two isolated test hosts); Windows real capture is blocked on this non-elevated workstation (Win32 error 5). Current prototype is not a product default and T1 remains the current preferred candidate. T2 may use administrator/system-service privileges and existing license-compatible drivers/kernel interfaces via C# P/Invoke (no new C/kernel drivers unless separately approved); the TUN lab is raw TCP plus a loopback HTTP/1.1 backend without TLS/auth/cover, and impaired-network, contention-fairness, T1/VLESS side-by-side, stability and anti-detection evidence are not yet measured. | [FastTCP experiment](fasttcp-experiment.md) |
| **Lingran.UdpCarrier** | Experimental standalone LUC/1 UDP carrier prototype with simulator, local kernel loopback harness and `sim`/`loopback`/`policy` CLI; no product project references it and it is not a product profile. Recorded local verification: 36 tests pass; managed batch-I/O caching cut loopback allocation from ~361 to 15.7–20.3 MB/GB without an AEAD median goodput gain, and the [LUC/1 fair measurement plan](luc1-fair-measurement.md) is unexecuted. Evidence is virtual-time model and unimpaired localhost loopback only; no real-network/A1/Hysteria2 comparison, no forward secrecy, no throughput or anti-detection claim. | [README](../../src/Lingran.UdpCarrier/README.md) |
| **Lingran.QuicFec** | GF(2^8) systematic Cauchy Reed-Solomon codec, coded DATAGRAM sender/receiver, FEC control frames, loss estimator, and receive credit used by the QUIC-FEC/1 flow adapters; wired into CLI and ServerHost, not Desktop. `Lingran.QuicFec.Bench` is a development benchmark helper only; no performance claim. | — |
| **Lingran.MsQuic / Lingran.MsQuic.Hosting** | Native runtime loading, certificate validation, host helpers, bearer admission protocol | [MsQuic](../../src/Lingran.MsQuic/README.md) · [MsQuic.Hosting](../../src/Lingran.MsQuic.Hosting/README.md) |
| **Lingran.QuicLook** | Managed client-only U2 look stack for explicit `http3Exit` + `lookProfile: u2Look`; no silent fallback; CUBIC only. M4 hardening and benchmarks merged; about 2x slower than native MsQuic on large transfers; no speed-win or final anti-detection qualification (u2Look anti-detection evaluation not passed). | — |
| **Lingran.QuicLook.Probe** | Development command-line probe and capture/verification helpers for QuicLook look/transport slices; not a user-facing host | — |
| **Lingran.Cover** | HTTPS cover site (welcome, static, mirror), certificate loading/validation | [README](../../src/Lingran.Cover/README.md) |
| **Lingran.Auth** | Bearer token lifecycle and digest-only storage | [README](../../src/Lingran.Auth/README.md) |
| **Lingran.Exit** | Numeric TCP/UDP exit codecs, authorizer/connector contracts, socket connectors | [README](../../src/Lingran.Exit/README.md) |
| **Lingran.L3** | QUIC-L3/1 protocol core: control/data codecs, IPv4/IPv6 validation, leases, reassembly, credit limits, and a memory-TUN test seam; wrapped by `Mobile.Core` for the Android client and composed by the explicit opt-in L3 host path | [README](../../src/Lingran.L3/README.md) |
| **Lingran.L3.Quic** | MsQuic QUIC-L3/1 client/server sessions with TLS 1.3, TS1Q admission, DATAGRAM, leases and control; wrapped by `Mobile.Core`'s `L3QuicTunClient` (not runtime-verified on Android). `RequestedMtu` is the client maximum: the server rejects requests above its configured `mtu` with `0x1204` and otherwise offers exactly the requested value; the client rejects an oversized OFFER before `beforeConfirm` (recorded local fix) | [README](../../src/Lingran.L3.Quic/README.md) |
| **Lingran.L3.Hosts** | `L3TunHost`, Linux/Windows/macOS client route/address platforms, Linux/macOS 14+ kernel gateway backends and Windows WinDivert Model R2 gateway backend; composed only by the explicit `l3` opt-in (macOS gateway is dual-stack with a scoped bounded C# IPv4 Fragmentation Needed fallback for the XNU dropped-error bug, real gate run 52879994546, live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443, routed L3TunHost client + gateway E2E on one host remains blocked by the single XNU FIB, not accepted M2-M; Linux client full-path E2E passed at reviewed tip `0b99e044` on 2026-12-30 including clean `StopAsync` rollback; macOS client backend has only a real-utun address/route gate; the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14` (UDP4/TCP4/ICMPv4 echo and translated ICMPv4 errors; UDP6/TCP6/ICMPv6 echo and translated ICMPv6 errors; policy deny and clean rollback; with a test-scoped IPv6 default-path fixture and scoped ICMPv4 type 3 / ICMPv6 type 1 firewall rules verified removed), and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758` (same protocol coverage, policy deny and client/gateway rollback). The historical single-host partial run `52821799186` is recorded in l3-host.md. The Windows client -> Windows WinDivert server same-topology path and Windows/macOS full-tunnel remain unproven; WinDivert operator-supplied, not WFP kernel NAT; no signing) | [README](../../src/Lingran.L3.Hosts/README.md) |

## Mobile client foundation

| Project | Role | README |
| :--- | :--- | :--- |
| **Lingran.Mobile.Core** | Platform-neutral mobile contracts, shared client-v1 configuration loader, capture-aware TUN planning, real `L3QuicTunClient` adapter over `L3QuicClientSession`, fd-backed POSIX TUN device, reconnect policy and `VpnServiceController` lifecycle | [README](../../src/Lingran.Mobile.Core/README.md) |
| **Lingran.Mobile.Android** | Avalonia.Android shell, app-private `files/l3` configuration runtime, VPN consent `MainActivity`, foreground `LingranVpnService` with bounded reconnect, and capture-aware `AndroidTunBinder`; build-verified client, runtime-unverified on Android; missing/invalid config or failed native preflight fails closed | [README](../../src/Lingran.Mobile.Android/README.md) |
| **Lingran.Mobile.Core.Tests** | 110 managed tests and 4 native-gated host loopback tests for the mobile core (114 total; recorded local Windows run on the mobile fix port: 110 passed, 4 native-gated skipped) | — |

## Rule sets

| Project | Role | README |
| :--- | :--- | :--- |
| **Lingran.RuleSets** | Deterministic rule-set compiler and matcher | [README](../../src/Lingran.RuleSets/README.md) |
| **Lingran.RuleSets.Builtin** | Embedded 16-set canonical catalog | [README](../../src/Lingran.RuleSets.Builtin/README.md) |
| **Lingran.RuleSets.Update** | Manifest validation, staged updates, fallback and rollback | [README](../../src/Lingran.RuleSets.Update/README.md) |
| **Lingran.RuleSets.Feed** | Host-driven GitHub release/source reader; no timer or daemon | [README](../../src/Lingran.RuleSets.Feed/README.md) |
| **Lingran.RuleSets.Tool** | Offline prototype rule-set data build tool | [README](../../src/Lingran.RuleSets.Tool/README.md) |

## Platform integration and supporting libraries

| Project | Role | README |
| :--- | :--- | :--- |
| **Lingran.Tun.Host / Lingran.Tun / Lingran.SplitTun** | Explicit Windows TUN foreground host, Wintun wrapper, route backend, split capture/protection planner and journals | [Tun.Host](../../src/Lingran.Tun.Host/README.md) · [Tun](../../src/Lingran.Tun/README.md) · [SplitTun](../../src/Lingran.SplitTun/README.md) |
| **Lingran.SystemProxy.Host / Lingran.SystemTuning** | System-proxy transaction helpers; Linux TCP autotuning commands | [SystemProxy.Host](../../src/Lingran.SystemProxy.Host/README.md) · [SystemTuning](../../src/Lingran.SystemTuning/README.md) |
| **Lingran.Diagnostics / Lingran.Diagnostics.Host** | Diagnostic catalog, redacted reports, host adapters | [Diagnostics](../../src/Lingran.Diagnostics/README.md) · [Diagnostics.Host](../../src/Lingran.Diagnostics.Host/README.md) |
| **Lingran.Acme** | ACME library composed by ServerHost's opt-in host-owned lifecycle; no dedicated ACME CLI management | [README](../../src/Lingran.Acme/README.md) |
| **Lingran.Nodes** | Node manifests, credentials, local snapshots, and Desktop import models; library only | [README](../../src/Lingran.Nodes/README.md) |
| **Lingran.Policy.Entry** | Entry-facing policy gate; not wired into ClientHost | [README](../../src/Lingran.Policy.Entry/README.md) |

## Solutions and verification

| Path | Purpose |
| :--- | :--- |
| `Lingran.slnx` | Desktop solution of 108 projects (56 source, 52 test); with the mobile solution the tree has 115 projects (61 source, 54 test) |
| `Lingran.Mobile.slnx` | Mobile solution of 7 projects (5 source, 2 test): `Mobile.Core`, `Mobile.Android`, `Mobile.iOS`, `Mobile.iOS.Core`, `Mobile.iOS.Tunnel`, `Mobile.Core.Tests` and `Mobile.iOS.Tests`; the app projects need the Android or iOS workload respectively |
| `Lingran.Core.slnf` | Core source/test filter kept in sync with the tree check |
| `packaging/release/` | v1.0.0 cross-platform portable archive builder (CLI/ServerHost/Desktop), mobile preview packager, release index and smoke tests; [README](../../packaging/release/README.md) |
| `tests/Lingran.FairBench/` | C# experimental fairness-measurement harness (product-stack/thin-QUIC/Hysteria2/Xray VLESS-REALITY/T1/tcp-netem/raw StreamCore runners); phase-2 local Windows cross-check is near parity at zero loss and collapses at 1% forward loss, `tcp-netem` is unit-tested only, and no performance gate passes; [README](../../tests/Lingran.FairBench/README.md) |
| `eng/anti-detect-c1/` | Offline/engineering C1 anti-detection evaluation harness; recorded local suite 85 tests OK (skipped=3), with retry-artifact isolation and pre-capture schedule validation fixes; no capture, approval, model or R1/R2 run and no gate result; [README](../../eng/anti-detect-c1/README.md) |
| `packaging/windows-x64/` | PowerShell `smoke.ps1` source bundled into Windows archives; [README](../../packaging/windows-x64/README.md) |
| `scripts/ci/` | Tree and documentation checks, MsQuic manifest/staging, and the macOS dylib build script |
| `scripts/v1/` | Privacy scan and acceptance probe scripts |
| `tests/` | Unit, loopback, and end-to-end suites; native-gated cases require the pinned MsQuic runtime |

## Related pages

[Architecture](architecture.md) · [Development and testing](development.md) · [Status and limits](status.md) · [Security and trust](security.md)

---

**English** | [简体中文](../zh-CN/modules.md) · [Documentation index](index.md)
