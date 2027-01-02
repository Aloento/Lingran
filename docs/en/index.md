# Lingran documentation

**English** | [简体中文](../zh-CN/index.md) · [README](../../README.md)

Lingran is a full-featured C# proxy and TUN/VPN client optimized for high-loss and unstable networks. Its single-node data plane is an ordered three-carrier chain — **StreamCore over UDP with TLS 1.3, FastTCP raw and TLS-TCP** — and every carrier carries TCP, UDP and ICMPv4/ICMPv6 echo. FastTCP raw uses `lossyWan` and needs the shared admission key plus a raw device; when either is unavailable it is skipped with a warning and StreamCore/TLS-TCP continue. CLI and Desktop can capture system traffic through a full or split TUN, and the Android and iOS clients run a full-tunnel VPN over the same client composition. The server serves an HTTPS cover site, authenticates bearer tokens and enforces numeric allowlists; there is no direct fallback.

## Start here

| I want to… | Read |
| :--- | :--- |
| Install a portable archive or build from source | [Install and runtime requirements](install.md) |
| Run a server and client from scratch | [Quick start](quick-start.md) |
| Configure the exit server, certificates, tokens and service management | [Server configuration](server.md) |
| Configure the local proxy, nodes, pools, policy, DNS and tuning | [Client configuration](client.md) |
| See what desktop traffic metrics include | [Desktop traffic metrics](client.md#desktop-traffic-metrics) |
| Understand the three carriers and their TCP, UDP and ICMP paths | [Protocols and modes](protocols.md) |
| Look up commands, flags, defaults and exit codes | [CLI reference](cli.md) |
| Run a full or split TUN on Windows, Linux or macOS | [TUN and VPN](tun.md) |
| Review Windows-specific Wintun, NetTCPIP and firewall behavior | [Windows TUN](windows-tun.md) |
| Protect keys, tokens and trust | [Security and trust](security.md) |
| Fix an error or refused connection | [Troubleshooting](troubleshooting.md) |
| Configure the Android VPN client | [Android client](android-client.md) |
| Configure the iOS VPN client | [iOS client](ios-client.md) |
| Review the v1.0.0 scope and limitations | [Release notes](release-notes.md) |

## Choose a mode

| Mode | Use it when… | What to configure |
| :--- | :--- | :--- |
| **StreamCore + FastTCP raw + TLS-TCP** (default) | You want the default single-node chain carrying TCP, UDP and ICMPv4/ICMPv6 echo | Both sides `quicStream.profile: streamCore` (the default when omitted), the same UDP/TCP bind IP and port, and cover port. Raw uses `quicStream.port + 1` (port 65535 requires an explicit raw port), `lossyWan`, and `LINGRAN_FASTTCP_ADMISSION_KEY` on both ends. Provide on both ends a Linux TUN interface with CAP_NET_ADMIN/root or Windows' bundled WinDivert 2.2.2 x64 DLL and driver with elevation; otherwise raw warns and is skipped while StreamCore → TLS-TCP continues. [Details](protocols.md#streamcore-fasttcp-raw-and-tls-tcp-fallback) |
| **TLS-TCP direct** | You need a TLS/TCP-only carrier while still carrying TCP, UDP and ICMP | Both sides `quicStream.profile: tlsTcp`; TLS 1.3 with ALPN `h2`; kernel TCP congestion control and explicit trust roots. Linux prefers native OpenSSL 3 with kTLS when available; multi-carrier auto-tuning acts only with a valid probe. UDP associations use bounded FIFO message streams inside TLS flows, and ICMP echo is serialized inside one flow, so this path is slower but works wherever TCP works. [Details](protocols.md#tls-13-and-tls-tcp) |
| **FastTCP raw tuning or opt-out** | You want explicit raw ports, bootstrap addresses, protocol profile or device paths, or to remove the middle tier | Override `quicStream.fastTcpRaw` on both ends (matching raw ports); `fastTcpFallback: false` skips the middle tier and server `fastTcpRaw.enabled: false` disables its raw listener. The default key variable is `LINGRAN_FASTTCP_ADMISSION_KEY`. Explicit `tcpFallback: false` without `fastTcpFallback` remains an explicit raw-only mode. [Details](protocols.md#fasttcp-raw-carrier) |
| **TUN global or split VPN on CLI/Desktop** | You need system-wide or route-based capture through the same three carriers | Set `tun.mode` to `full` or `split` (with CIDR `routes`); the CLI TUN host starts automatically and Desktop exposes a structured TUN editor. Full captures all IPv4 plus IPv6 when `includeIpv6` is enabled (the default); split captures only configured CIDRs. Needs Wintun/WinDivert on Windows, kernel TUN on Linux, utun on macOS, plus elevation where required. [Details](tun.md) |
| **Android or iOS full-tunnel VPN** | You need a full-device VPN on mobile | Use the standard `client.json`, `trust-roots.pem` and `secrets/` in app-private storage (Android) or the App Group container (iOS), with `tun.mode: full`. Mobile runs the same ProxyTunClient composition for TCP, UDP and ICMP with no direct fallback; `tun.mode: split` is rejected. [Details](tun.md#platforms-and-permissions) |

## Reference and legal

- [Release notes](release-notes.md) — v1.0.0 scope, configuration compatibility and known limitations.
- [Root README](../../README.md) · [License](../../LICENSE)
- [Third-party notices](../legal/THIRD-PARTY-NOTICES.md)
- [MsQuic third-party notices](../legal/MsQuic-THIRD-PARTY-NOTICES.md) and [MsQuic hosting notices](../legal/MsQuic-Hosting-THIRD-PARTY-NOTICES.md)
- [MsQuic provenance](../legal/msquic-PROVENANCE.md) and [native provenance](../legal/native-PROVENANCE.md)

---

**English** | [简体中文](../zh-CN/index.md)
