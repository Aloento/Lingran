# Tsubasa-Sharp documentation

**English** | [简体中文](../zh-CN/index.md) · [README](../../README.md)

> [!NOTE]
> This handbook describes the current source tree. The packaging pipeline now produces unsigned v1.0.0 portable archives plus separately labeled mobile previews, but there is no tagged/published release or signed installer yet, no service is auto-installed (optional C# ServerHost `service` commands are documented under `service/README.md` and are not runtime-qualified), and the project is not production-qualified. The QUIC-STREAM/1 family (LegacyV0 and the opt-in QUIC-FEC/1 TCP profile) remains the default carrier family in the CLI and ServerHost; QUIC-L3/1 is an explicit opt-in raw-IP host path with Linux/macOS 14+ kernel server gateways (the macOS gateway is dual-stack with a scoped bounded C# IPv4 Fragmentation Needed fallback for the XNU dropped-error bug (real gate run 52879994546; live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443, routed L3TunHost client + gateway E2E on one host remains blocked by the single XNU FIB, not accepted M2-M)), the Windows WinDivert Model R2 gateway (operator-supplied WinDivert 2.2.2; not a WFP kernel NAT; release/LGPL approval pending), and Linux/Windows/macOS client route backends. The Linux client full-path E2E gate, including clean `StopAsync` rollback, passed at reviewed tip `0b99e044` on 2026-12-30. The Windows and macOS client backends have real Wintun/real-utun address/route gates; the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14` (UDP4/TCP4/ICMPv4 echo and translated ICMPv4 errors; UDP6/TCP6/ICMPv6 echo and translated ICMPv6 errors; policy deny and clean rollback; with a test-scoped IPv6 default-path fixture and scoped ICMPv4 type 3 / ICMPv6 type 1 firewall rules verified removed), and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758` (same protocol coverage, policy deny and client/gateway rollback). The historical single-host partial run `52821799186` is recorded in l3-host.md. The Windows client -> Windows WinDivert server same-topology path and Windows/macOS full-tunnel remain unproven; full-tunnel/IPv6 bypass routes are plan/fake-system coverage only on those platforms. An Android client foundation is build-verified only and runtime-unverified on Android: it loads shared client-v1 configuration from app-private `files/l3`, wires a real L3 QUIC adapter into a capture-aware `VpnService` TUN path with bounded runtime-fault reconnect, and fails closed on missing/invalid configuration or a failed native preflight. An iOS client foundation is in the tree (55 managed tests, unsigned simulator build): it loads App Group shared configuration, trust roots and owner-only secret files into the real `L3QuicTunClient`/`L3QuicClientSession`, drives a production `NETunnelProviderManager` controller and a `NEPacketTunnelProvider` over `NEPacketTunnelFlow`, and links CI-built pinned static MsQuic/OpenSSL archives. It is not runtime-verified on a device or simulator, is not signed or provisioned, and has no configuration import UI (missing or invalid configuration fails closed). For the precise delivery boundary, read [Status and limits](status.md).

## What Tsubasa-Sharp is

Tsubasa-Sharp is a lightweight proxy that carries TCP connections, and optionally UDP datagrams, from a local proxy port to an exit server over QUIC. Applications talk to a loopback SOCKS5 or HTTP CONNECT proxy. The client sends each allowed flow to the server over QUIC v1 and TLS 1.3; the server checks a bearer token and a numeric destination allowlist, then connects to the destination.

The default profile is **LegacyV0 QUIC-STREAM/1** with TCP exits. Explicit opt-ins include best-effort UDP DATAGRAM on LegacyV0, the QUIC-FEC/1 coded loss-recovery profile for TCP exits, and an HTTP/3 cover profile for TCP-only exits, which also offers the client-only `u2Look` look profile. A foreground, numeric IPv4 TCP Windows TUN mode and a separate explicit opt-in QUIC-L3/1 raw-IP host mode are also explicit opt-ins. The default client path is a loopback proxy, not a system-wide VPN.

## Start here

| I want to… | Read |
| :--- | :--- |
| Install a portable archive or build the binaries | [Install and runtime requirements](install.md) |
| Run a server and client from scratch | [Quick start](quick-start.md) |
| Configure the exit server, certificates, and tokens | [Server configuration](server.md) |
| Configure the local proxy, nodes, policy, and DNS | [Client configuration](client.md) |
| Understand QUIC-STREAM/1, QUIC-FEC/1, UDP DATAGRAM, and HTTP/3 cover | [Protocols and features](protocols.md) |
| Protect keys, tokens, and trust | [Security and trust](security.md) |
| Fix an error or a refused connection | [Troubleshooting](troubleshooting.md) |
| Capture IPv4 TCP through Windows TUN | [Windows TUN opt-in](windows-tun.md) |
| Run the explicit QUIC-L3/1 IPv4/IPv6 host path | [QUIC-L3/1 host opt-in](l3-host.md) |
| Build the Android client foundation | [Android client foundation](android-client.md) |
| Build the iOS client foundation | [iOS client foundation](ios-client.md) |

## Choose a path

| Path | When to use it | What to configure |
| :--- | :--- | :--- |
| **LegacyV0 TCP** (default) | Most deployments that need a reliable TCP proxy | Server cover listener plus separate `quicStream` UDP port; client node endpoint uses that QUIC port |
| **LegacyV0 TCP + UDP DATAGRAM** | UDP applications that can tolerate loss | Both sides opt in: client `quicStream.enableDatagrams: true`, server `quicStream.udpExit.allow` |
| **QUIC-FEC/1 TCP** | TCP exits that need coded loss recovery on lossy paths | Both sides set `quicStream.fec.enabled: true` and matching FEC limits; the client also sets `quicStream.enableDatagrams: true` (an FEC-enabled server enables DATAGRAM itself); see [QUIC-FEC/1](quic-fec.md) |
| **QUIC-UDP-FEC/1 (M2)** | Best-effort UDP datagrams needing optional tail/burst loss protection | UDP-only, experimental, default off: server `quicStream.udpFec.enabled: true`; client also `quicStream.enableDatagrams: true`; `mode=tail`, `block` or `both` with bounded Cauchy GF(256) parity; see [QUIC-UDP-FEC/1](quic-udp-fec.md) |
| **HTTP/3 cover** (`http3Exit`) | TCP exits behind an HTTP/3-capable public cover endpoint | Both sides set `quicStream.profile: http3Exit`; server QUIC port matches a cover listener |
| **Windows TUN** | Foreground numeric IPv4 TCP capture on Windows | `tun` config plus explicit `run --tun-adapter ... --tun-state-dir ...` flags and Wintun |
| **QUIC-L3/1 host** | Explicit opt-in raw-IP TUN tunnel with kernel forwarding; Linux/macOS kernel NAT/ICMP, Windows WinDivert-engine NAT/ICMP translation | Both sides add `l3`; client `run --l3 --l3-state-dir <dir>`; Linux/macOS 14+ and Windows WinDivert Model R2 server gateways (macOS dual-stack with scoped bounded C# IPv4 Fragmentation Needed fallback, real gate run 52879994546, live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443, routed L3TunHost client + gateway E2E on one host remains blocked by the single XNU FIB; WinDivert operator-supplied, not WFP kernel NAT); Linux/Windows/macOS client route backends. The Linux client full-path E2E passed at reviewed tip `0b99e044` on 2026-12-30 (clean `StopAsync` rollback). Elevated Windows client -> WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14` (UDP/TCP/ICMP echo and translated errors, policy deny, rollback; test-scoped IPv6 default-path fixture and firewall rules verified removed); the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758`; Windows client -> Windows WinDivert server same-topology and Windows/macOS full-tunnel remain unproven. |

## Project map

- [Architecture](architecture.md) — how entry, policy, transport, and exit fit together.
- [Module map](modules.md) — the main projects by role and links to their engineering notes.
- [Development and testing](development.md) — build, test, package, and repository checks.
- [QUIC-FEC/1 TCP profile](quic-fec.md) — coded loss recovery wire format, receive credit, validation and limits.
- [QUIC-UDP-FEC/1 profile](quic-udp-fec.md) — UDP-only tail repetition and adaptive block Cauchy parity wire format, memory bounds, loss sampling, configuration and M2 limits.
- [Status and limits](status.md) — what is wired, opt-in, unverified, or not delivered.
- [Root README](../../README.md) · [License](../../LICENSE) · [Third-party notices](../../THIRD-PARTY-NOTICES.md)

---

**English** | [简体中文](../zh-CN/index.md)
