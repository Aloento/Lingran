# Lingran documentation

**English** | [简体中文](../zh-CN/index.md) · [README](../../README.md)

Lingran is a full-featured C# L3 proxy optimized for high-loss and unstable networks. The default single-node data plane is the three-tier chain **StreamCore over UDP with TLS 1.3 → FastTCP raw → TLS-TCP fallback** for new flows. FastTCP raw uses `lossyWan` and needs the shared admission key plus a raw device; when either is unavailable it is skipped with a warning and StreamCore/TLS-TCP continue. **QUIC-L3** provides an explicit raw-IP TUN tunnel; other transports and capture modes are explicit opt-ins. The server serves an HTTPS cover site, authenticates bearer tokens and enforces numeric allowlists.

## Start here

| I want to… | Read |
| :--- | :--- |
| Install a portable archive or build from source | [Install and runtime requirements](install.md) |
| Run a server and client from scratch | [Quick start](quick-start.md) |
| Configure the exit server, certificates, tokens and service management | [Server configuration](server.md) |
| Configure the local proxy, nodes, pools, policy, DNS and tuning | [Client configuration](client.md) |
| See what desktop traffic metrics include | [Desktop traffic metrics](client.md#desktop-traffic-metrics) |
| Choose StreamCore + FastTCP raw + TLS-TCP fallback, direct TLS-TCP, HTTP/3 cover or QUIC-L3 | [Protocols and modes](protocols.md) |
| Look up commands, flags, defaults and exit codes | [CLI reference](cli.md) |
| Configure the QUIC-L3 raw-IP host | [QUIC-L3 host](l3-host.md) |
| Capture IPv4 TCP through foreground Windows TUN | [Windows TUN](windows-tun.md) |
| Protect keys, tokens and trust | [Security and trust](security.md) |
| Fix an error or refused connection | [Troubleshooting](troubleshooting.md) |
| Configure the Android L3 client | [Android client](android-client.md) |
| Configure the iOS L3 client | [iOS client](ios-client.md) |
| Review the v1.0.0 scope and limitations | [Release notes](release-notes.md) |

## Choose a mode

| Mode | Use it when… | What to configure |
| :--- | :--- | :--- |
| **StreamCore + FastTCP raw + TLS-TCP fallback** (default) | You want the default single-node chain with UDP primary transport, raw FastTCP middle tier and TCP fallback for new flows | Both sides `quicStream.profile: streamCore` (also the default when omitted), the same UDP/TCP bind IP and port, and cover port. The chain is automatic: raw uses `quicStream.port + 1` (port 65535 requires an explicit raw port), `lossyWan`, and `LINGRAN_FASTTCP_ADMISSION_KEY` on both ends. Provide on both ends a Linux TUN interface with CAP_NET_ADMIN/root or Windows' bundled WinDivert 2.2.2 x64 DLL and driver with elevation; otherwise raw warns and is skipped while StreamCore → TLS-TCP continues. [Details](protocols.md#streamcore-fasttcp-raw-and-tls-tcp-fallback) |
| **TLS-TCP only** | You need TCP-only operation or explicit diagnosis without UDP | Both sides `quicStream.profile: tlsTcp`; TCP exits only, kernel TCP congestion control, trust roots required. Linux prefers native OpenSSL 3 with kTLS when available; multi-carrier auto-tuning acts only with a valid probe. [Details](protocols.md#tls-13-and-tls-tcp) |
| **HTTP/3 cover** | Exits should share a public HTTP/3-capable cover port | Both sides `quicStream.profile: http3Exit`; server `quicStream` port must match a cover listener. Optional client `lookProfile: u2Look`; TCP exits only. [Details](protocols.md#http3-cover-profile) |
| **FastTCP raw custom tuning** | You want explicit raw ports, bootstrap addresses, protocol profile or device paths, or the legacy raw-only mode | Override `quicStream.fastTcpRaw` on both ends (matching raw ports); `fastTcpFallback: false` skips the middle tier, server `fastTcpRaw.enabled: false` disables its raw listener, and `tcpFallback: false` with a raw block and no `fastTcpFallback` selects raw-only. Default key variable is `LINGRAN_FASTTCP_ADMISSION_KEY`. [Details](protocols.md#fasttcp-raw-carrier) |
| **QUIC-L3 raw IP** | You need an IPv4/IPv6 TUN tunnel with forwarding, NAT and ICMP | Server `l3` section instead of `quicStream`; client `l3` section plus `run --l3 --l3-state-dir <dir>` and `--trust-root`. [Details](l3-host.md) |
| **Windows TUN** | You need foreground numeric IPv4 TCP capture on Windows | `tun` section plus `run --tun-adapter ... --tun-state-dir ...`, Wintun 0.14.1 (bundled with Windows x64 archives) and elevation. [Details](windows-tun.md) |

## Reference and legal

- [Release notes](release-notes.md) — v1.0.0 scope, configuration compatibility and known limitations.
- [Root README](../../README.md) · [License](../../LICENSE)
- [Third-party notices](../legal/THIRD-PARTY-NOTICES.md)
- [MsQuic third-party notices](../legal/MsQuic-THIRD-PARTY-NOTICES.md) and [MsQuic hosting notices](../legal/MsQuic-Hosting-THIRD-PARTY-NOTICES.md)
- [MsQuic provenance](../legal/msquic-PROVENANCE.md) and [native provenance](../legal/native-PROVENANCE.md)

---

**English** | [简体中文](../zh-CN/index.md)
