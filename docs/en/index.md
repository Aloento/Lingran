# Tsubasa-Sharp documentation

**English** | [简体中文](../zh-CN/index.md) · [README](../../README.md)

> [!NOTE]
> This handbook describes the current source tree. There is no tagged v1.0.0 release, installer, or service yet, and the project is not production-qualified. QUIC-STREAM/1 remains the default carrier in the CLI and ServerHost; QUIC-L3/1 is an explicit opt-in host path with Linux/macOS 14+ kernel server gateways (the macOS gateway is an explicit partial IPv4-only slice with review fixes merged, not accepted M2-M) and a Linux client route backend (Windows/macOS client route backends are not wired yet). For the precise delivery boundary, read [Status and limits](status.md).

## What Tsubasa-Sharp is

Tsubasa-Sharp is a lightweight proxy that carries TCP connections, and optionally UDP datagrams, from a local proxy port to an exit server over QUIC. Applications talk to a loopback SOCKS5 or HTTP CONNECT proxy. The client sends each allowed flow to the server over QUIC v1 and TLS 1.3; the server checks a bearer token and a numeric destination allowlist, then connects to the destination.

The default profile is **LegacyV0 QUIC-STREAM/1** with TCP exits. Two features are explicit opt-ins: best-effort UDP DATAGRAM on LegacyV0, and an HTTP/3 cover profile for TCP-only exits. A foreground, numeric IPv4 TCP Windows TUN mode and a separate QUIC-L3/1 raw-IP host mode are also explicit opt-ins. The default client path is a loopback proxy, not a system-wide VPN.

## Start here

| I want to… | Read |
| :--- | :--- |
| Install a bundle or build the binaries | [Install and runtime requirements](install.md) |
| Run a server and client from scratch | [Quick start](quick-start.md) |
| Configure the exit server, certificates, and tokens | [Server configuration](server.md) |
| Configure the local proxy, nodes, policy, and DNS | [Client configuration](client.md) |
| Understand QUIC-STREAM/1, UDP DATAGRAM, and HTTP/3 cover | [Protocols and features](protocols.md) |
| Protect keys, tokens, and trust | [Security and trust](security.md) |
| Fix an error or a refused connection | [Troubleshooting](troubleshooting.md) |
| Capture IPv4 TCP through Windows TUN | [Windows TUN opt-in](windows-tun.md) |
| Run the explicit QUIC-L3/1 IPv4/IPv6 host path | [QUIC-L3/1 host opt-in](l3-host.md) |
| Build the Android client foundation | [Android client foundation](android-client.md) |

## Choose a path

| Path | When to use it | What to configure |
| :--- | :--- | :--- |
| **LegacyV0 TCP** (default) | Most deployments that need a reliable TCP proxy | Server cover listener plus separate `quicStream` UDP port; client node endpoint uses that QUIC port |
| **LegacyV0 TCP + UDP DATAGRAM** | UDP applications that can tolerate loss | Both sides opt in: client `quicStream.enableDatagrams: true`, server `quicStream.udpExit.allow` |
| **HTTP/3 cover** (`http3Exit`) | TCP exits behind an HTTP/3-capable public cover endpoint | Both sides set `quicStream.profile: http3Exit`; server QUIC port matches a cover listener |
| **Windows TUN** | Foreground numeric IPv4 TCP capture on Windows | `tun` config plus explicit `run --tun-adapter ... --tun-state-dir ...` flags and Wintun |
| **QUIC-L3/1 host** | Explicit opt-in raw-IP TUN tunnel with kernel forwarding/NAT/ICMP | Both sides add `l3`; client `run --l3 --l3-state-dir <dir>`; Linux/macOS 14+ server gateway, Linux client route backend only |

## Project map

- [Architecture](architecture.md) — how entry, policy, transport, and exit fit together.
- [Module map](modules.md) — the main projects by role and links to their engineering notes.
- [Development and testing](development.md) — build, test, package, and repository checks.
- [Status and limits](status.md) — what is wired, opt-in, unverified, or not delivered.
- [Root README](../../README.md) · [License](../../LICENSE) · [Third-party notices](../../THIRD-PARTY-NOTICES.md)

---

**English** | [简体中文](../zh-CN/index.md)
