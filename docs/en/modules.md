# Module map

**English** | [简体中文](../zh-CN/modules.md) · [Documentation index](index.md)

This page maps the main projects by role. Project-level READMEs are the engineering notes; the curated user guides explain how to run the system. A project existing in `src/` does not mean a host wires it — check [Status and limits](status.md). Other supporting projects under `src/` without a dedicated README contain helpers, models, or research tools. The legacy TS1/HTTP-lane stack, the unwired Firewall, Gateway, KernelGateway, and Relay projects, and the old Socks5 proxy, Identity, Rollout, Qr, and Nodes share/subscription projects and tests were removed in v1; the Linux and macOS kernel gateways and the L3 client host now live in `TsubasaSharp.L3.Hosts` and are composed by CLI and ServerHost only through the explicit `l3` opt-in; Relay is not delivered.

## Hosts and user-facing projects

| Project | Role | README |
| :--- | :--- | :--- |
| **TsubasaSharp.Cli** | `tsubasa` foreground client: check-config, run, offline policy simulation, rule-set bootstrap, system-proxy restore/recover, Linux network tuning, help | [README](../../src/TsubasaSharp.Cli/README.md) |
| **TsubasaSharp.ServerHost** | Exit/cover server host: serve, check-config, token issue/list/revoke/rotate | [README](../../src/TsubasaSharp.ServerHost/README.md) |
| **TsubasaSharp.Desktop** | Avalonia developer preview shell (in unsigned portable archives; LegacyV0 TCP default, explicit http3Exit/u2Look) | [README](../../src/TsubasaSharp.Desktop/README.md) |
| **TsubasaSharp.Desktop.Runtime** | Shared in-process runtime for the desktop preview | [README](../../src/TsubasaSharp.Desktop.Runtime/README.md) |

## Client, configuration, and policy

| Project | Role | README |
| :--- | :--- | :--- |
| **TsubasaSharp.Entry** | Loopback HTTP CONNECT, SOCKS5 CONNECT, and negotiated UDP ASSOCIATE listeners | [README](../../src/TsubasaSharp.Entry/README.md) |
| **TsubasaSharp.ClientHost** | Composes entry, policy, custom DNS, exits, and TUN TCP dispatch | [README](../../src/TsubasaSharp.ClientHost/README.md) |
| **TsubasaSharp.Config** | Strict versioned JSON models, secret references, validation, redacted serialization | [README](../../src/TsubasaSharp.Config/README.md) |
| **TsubasaSharp.Policy** | In-memory compiler, rule evaluation, pools, selectors, protection floor | [README](../../src/TsubasaSharp.Policy/README.md) |
| **TsubasaSharp.Policy.RuleSets** | Connects policy matching to compiled rule sets and the read-only store catalog | [README](../../src/TsubasaSharp.Policy.RuleSets/README.md) |
| **TsubasaSharp.Dns / TsubasaSharp.Dns.Host** | DNS wire clients, upstreams, caches, in-process host lifecycle | [Dns](../../src/TsubasaSharp.Dns/README.md) · [Dns.Host](../../src/TsubasaSharp.Dns.Host/README.md) |

## Transport, server, and exit

| Project | Role | README |
| :--- | :--- | :--- |
| **TsubasaSharp.QuicStreams** | LegacyV0, opt-in QUIC-FEC/1, and http3Exit profiles, QUIC-STREAM/1 client/server, optional UDP DATAGRAM; FEC flow adapters and CLI/ServerHost overrides (not Desktop) | [README](../../src/TsubasaSharp.QuicStreams/README.md) |
| **TsubasaSharp.QuicFec** | GF(2^8) systematic Cauchy Reed-Solomon codec, coded DATAGRAM sender/receiver, FEC control frames, loss estimator, and receive credit used by the QUIC-FEC/1 flow adapters; wired into CLI and ServerHost, not Desktop. `TsubasaSharp.QuicFec.Bench` is a development benchmark helper only; no performance claim. | — |
| **TsubasaSharp.MsQuic / TsubasaSharp.MsQuic.Hosting** | Native runtime loading, certificate validation, host helpers, bearer admission protocol | [MsQuic](../../src/TsubasaSharp.MsQuic/README.md) · [MsQuic.Hosting](../../src/TsubasaSharp.MsQuic.Hosting/README.md) |
| **TsubasaSharp.QuicLook** | Managed client-only U2 look stack for explicit `http3Exit` + `lookProfile: u2Look`; no silent fallback; CUBIC only. M4 hardening and benchmarks merged; about 2x slower than native MsQuic on large transfers; no speed-win or final anti-detection qualification (u2Look anti-detection evaluation not passed). | — |
| **TsubasaSharp.QuicLook.Probe** | Development command-line probe and capture/verification helpers for QuicLook look/transport slices; not a user-facing host | — |
| **TsubasaSharp.Cover** | HTTPS cover site (welcome, static, mirror), certificate loading/validation | [README](../../src/TsubasaSharp.Cover/README.md) |
| **TsubasaSharp.Auth** | Bearer token lifecycle and digest-only storage | [README](../../src/TsubasaSharp.Auth/README.md) |
| **TsubasaSharp.Exit** | Numeric TCP/UDP exit codecs, authorizer/connector contracts, socket connectors | [README](../../src/TsubasaSharp.Exit/README.md) |
| **TsubasaSharp.L3** | QUIC-L3/1 protocol core: control/data codecs, IPv4/IPv6 validation, leases, reassembly, credit limits, and a memory-TUN test seam; wrapped by `Mobile.Core` for the Android client and composed by the explicit opt-in L3 host path | [README](../../src/TsubasaSharp.L3/README.md) |
| **TsubasaSharp.L3.Quic** | MsQuic QUIC-L3/1 client/server sessions with TLS 1.3, TS1Q admission, DATAGRAM, leases and control; wrapped by `Mobile.Core`'s `L3QuicTunClient` (not runtime-verified on Android) | [README](../../src/TsubasaSharp.L3.Quic/README.md) |
| **TsubasaSharp.L3.Hosts** | `L3TunHost`, Linux/Windows/macOS client route/address platforms, Linux/macOS 14+ kernel gateway backends and Windows WinDivert Model R2 gateway backend; composed only by the explicit `l3` opt-in (macOS gateway is dual-stack with a scoped bounded C# IPv4 Fragmentation Needed fallback for the XNU dropped-error bug, real gate run 52879994546, live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443, routed L3TunHost client + gateway E2E on one host remains blocked by the single XNU FIB, not accepted M2-M; Linux client full-path E2E passed at reviewed tip `0b99e044` on 2026-12-30 including clean `StopAsync` rollback; macOS client backend has only a real-utun address/route gate; the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14` (UDP4/TCP4/ICMPv4 echo and translated ICMPv4 errors; UDP6/TCP6/ICMPv6 echo and translated ICMPv6 errors; policy deny and clean rollback; with a test-scoped IPv6 default-path fixture and scoped ICMPv4 type 3 / ICMPv6 type 1 firewall rules verified removed), and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758` (same protocol coverage, policy deny and client/gateway rollback). The historical single-host partial run `52821799186` is recorded in l3-host.md. The Windows client -> Windows WinDivert server same-topology path and Windows/macOS full-tunnel remain unproven; WinDivert operator-supplied, not WFP kernel NAT; no signing) | [README](../../src/TsubasaSharp.L3.Hosts/README.md) |

## Mobile client foundation

| Project | Role | README |
| :--- | :--- | :--- |
| **TsubasaSharp.Mobile.Core** | Platform-neutral mobile contracts, shared client-v1 configuration loader, capture-aware TUN planning, real `L3QuicTunClient` adapter over `L3QuicClientSession`, fd-backed POSIX TUN device, reconnect policy and `VpnServiceController` lifecycle | [README](../../src/TsubasaSharp.Mobile.Core/README.md) |
| **TsubasaSharp.Mobile.Android** | Avalonia.Android shell, app-private `files/l3` configuration runtime, VPN consent `MainActivity`, foreground `TsubasaVpnService` with bounded reconnect, and capture-aware `AndroidTunBinder`; build-verified client, runtime-unverified on Android; missing/invalid config or failed native preflight fails closed | [README](../../src/TsubasaSharp.Mobile.Android/README.md) |
| **TsubasaSharp.Mobile.Core.Tests** | 106 managed tests and 4 native-gated host loopback tests for the mobile core (110 total) | — |

## Rule sets

| Project | Role | README |
| :--- | :--- | :--- |
| **TsubasaSharp.RuleSets** | Deterministic rule-set compiler and matcher | [README](../../src/TsubasaSharp.RuleSets/README.md) |
| **TsubasaSharp.RuleSets.Builtin** | Embedded 16-set canonical catalog | [README](../../src/TsubasaSharp.RuleSets.Builtin/README.md) |
| **TsubasaSharp.RuleSets.Update** | Manifest validation, staged updates, fallback and rollback | [README](../../src/TsubasaSharp.RuleSets.Update/README.md) |
| **TsubasaSharp.RuleSets.Feed** | Host-driven GitHub release/source reader; no timer or daemon | [README](../../src/TsubasaSharp.RuleSets.Feed/README.md) |
| **TsubasaSharp.RuleSets.Tool** | Offline prototype rule-set data build tool | [README](../../src/TsubasaSharp.RuleSets.Tool/README.md) |

## Platform integration and supporting libraries

| Project | Role | README |
| :--- | :--- | :--- |
| **TsubasaSharp.Tun.Host / TsubasaSharp.Tun / TsubasaSharp.SplitTun** | Explicit Windows TUN foreground host, Wintun wrapper, route backend, split capture/protection planner and journals | [Tun.Host](../../src/TsubasaSharp.Tun.Host/README.md) · [Tun](../../src/TsubasaSharp.Tun/README.md) · [SplitTun](../../src/TsubasaSharp.SplitTun/README.md) |
| **TsubasaSharp.SystemProxy.Host / TsubasaSharp.SystemTuning** | System-proxy transaction helpers; Linux TCP autotuning commands | [SystemProxy.Host](../../src/TsubasaSharp.SystemProxy.Host/README.md) · [SystemTuning](../../src/TsubasaSharp.SystemTuning/README.md) |
| **TsubasaSharp.Diagnostics / TsubasaSharp.Diagnostics.Host** | Diagnostic catalog, redacted reports, host adapters | [Diagnostics](../../src/TsubasaSharp.Diagnostics/README.md) · [Diagnostics.Host](../../src/TsubasaSharp.Diagnostics.Host/README.md) |
| **TsubasaSharp.Acme** | ACME library composed by ServerHost's opt-in host-owned lifecycle; no dedicated ACME CLI management | [README](../../src/TsubasaSharp.Acme/README.md) |
| **TsubasaSharp.Nodes** | Node manifests, credentials, local snapshots, and Desktop import models; library only | [README](../../src/TsubasaSharp.Nodes/README.md) |
| **TsubasaSharp.Policy.Entry** | Entry-facing policy gate; not wired into ClientHost | [README](../../src/TsubasaSharp.Policy.Entry/README.md) |

## Solutions and verification

| Path | Purpose |
| :--- | :--- |
| `TsubasaSharp.slnx` | Desktop solution of 87 projects (47 source, 40 test) |
| `TsubasaSharp.Mobile.slnx` | Mobile solution of 7 projects (5 source, 2 test): `Mobile.Core`, `Mobile.Android`, `Mobile.iOS`, `Mobile.iOS.Core`, `Mobile.iOS.Tunnel`, `Mobile.Core.Tests` and `Mobile.iOS.Tests`; the app projects need the Android or iOS workload respectively |
| `TsubasaSharp.Core.slnf` | Core source/test filter kept in sync with the tree check |
| `packaging/release/` | v1.0.0 cross-platform portable archive builder (CLI/ServerHost/Desktop), mobile preview packager, release index and smoke tests; [README](../../packaging/release/README.md) |
| `packaging/windows-x64/` | PowerShell `smoke.ps1` source bundled into Windows archives; [README](../../packaging/windows-x64/README.md) |
| `scripts/ci/` | Tree and documentation checks, MsQuic manifest/staging, and the macOS dylib build script |
| `scripts/v1/` | Privacy scan and acceptance probe scripts |
| `tests/` | Unit, loopback, and end-to-end suites; native-gated cases require the pinned MsQuic runtime |

## Related pages

[Architecture](architecture.md) · [Development and testing](development.md) · [Status and limits](status.md) · [Security and trust](security.md)

---

**English** | [简体中文](../zh-CN/modules.md) · [Documentation index](index.md)
