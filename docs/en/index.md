# Lingran documentation

**English** | [简体中文](../zh-CN/index.md) · [README](../../README.md)

> [!NOTE]
> This handbook describes the current source tree. v1.0.0 archives are unsigned packaging candidates built by CI; there is no tagged/published release, signed installer or qualified general OS service, and the project is not production-qualified (macOS has an unsigned opt-in L3 LaunchDaemon helper; see [QUIC-L3/1 host opt-in](l3-host.md#macos-launchdaemon-service-helper)). Optional C# ServerHost `service` commands for systemd, launchd and Windows SCM are documented in `service/README.md`; they are not auto-installed and are not runtime-qualified. The default carrier is the QUIC-STREAM/1 family. QUIC-L3/1 raw-IP tunneling is an explicit opt-in. Mobile artifacts are previews. See [Status and limits](status.md) for exactly what is verified and what remains open. No v1 completion is claimed.

## What Lingran is

Lingran carries TCP connections, and optionally UDP datagrams, from a loopback SOCKS5 or HTTP CONNECT proxy to an exit server over QUIC v1 and TLS 1.3. The server checks a bearer token and a numeric destination allowlist before connecting. The default profile is **LegacyV0 QUIC-STREAM/1** with TCP exits. UDP DATAGRAM, TCP and UDP FEC, HTTP/3 cover, Windows TUN and raw-IP L3 are explicit opt-ins.

## Start here

| I want to… | Read |
| :--- | :--- |
| Install a portable archive or build from source | [Install and runtime requirements](install.md) |
| Run a server and client from scratch | [Quick start](quick-start.md) |
| Configure the exit server, certificates and tokens | [Server configuration](server.md) |
| Configure the local proxy, nodes, policy and DNS | [Client configuration](client.md) |
| Choose TCP, UDP, FEC, HTTP/3 or raw-IP L3 | [Protocols and modes](protocols.md) |
| Look up every command, flag, default and exit code | [CLI reference](cli.md) |
| Configure the QUIC-L3/1 raw-IP host | [QUIC-L3/1 host opt-in](l3-host.md) |
| Capture IPv4 TCP through legacy Windows TUN | [Windows TUN opt-in](windows-tun.md) |
| Understand coded recovery | [QUIC-FEC/1 TCP](quic-fec.md) · [QUIC-UDP-FEC/1](quic-udp-fec.md) |
| Protect keys, tokens and trust | [Security and trust](security.md) |
| Fix an error or refused connection | [Troubleshooting](troubleshooting.md) |
| Check what is verified or missing | [Status and limits](status.md) |
| Audit thin-QUIC native interop and plan a fair TCP weak-network validation | [Thin-QUIC native audit and validation plan](thin-quic-native-audit.md) |
| Build mobile foundations | [Android client](android-client.md) · [iOS client](ios-client.md) |
| Build, test or package the project | [Development and testing](development.md) |
| Plan a fair LUC/1 measurement (no network result yet) | [LUC/1 fair measurement plan](luc1-fair-measurement.md) |
| Review the T2 FastTCP experiment, simulation and negative controls (not product-wired) | [FastTCP experiment](fasttcp-experiment.md) |
| Audit the local Hysteria2 UDP comparison and reproduce it (gate not met) | [Hysteria2 UDP comparison on local Windows loopback](hysteria2-udp-comparison.md) |
| Use the explicit TCP fallback carrier when UDP is unavailable | [T1/TLS-TCP carrier](tls-tcp.md) |

## Choose a mode

| Mode | Use it when… | What to configure |
| :--- | :--- | :--- |
| **LegacyV0 TCP** (default) | You need a reliable TCP proxy with the least configuration | Server `quicStream` on a UDP port (for example 8443) plus the HTTPS cover listener; client node endpoint points at that UDP port. |
| **UDP DATAGRAM** | Applications need best-effort UDP and can tolerate loss | LegacyV0 only. Client `quicStream.enableDatagrams: true`; server `quicStream.udpExit.allow`. |
| **QUIC-FEC/1 TCP** | TCP exits need coded loss recovery on lossy paths | Both sides `quicStream.fec.enabled: true`; client also `enableDatagrams: true`. [Details](protocols.md#quic-fec1-tcp-opt-in) |
| **QUIC-UDP-FEC/1** | Best-effort UDP needs optional tail repetition or bounded block parity | Experimental. Server `quicStream.udpFec.enabled: true` plus `udpExit.allow`; client `quicStream.udpFec.enabled: true` plus `enableDatagrams: true`. [Details](protocols.md#quic-udp-fec1-opt-in) |
| **HTTP/3 cover** | Exits should share a public HTTP/3-capable cover port | Both sides `quicStream.profile: http3Exit`; server QUIC port must equal a cover listener. Optional client `lookProfile: u2Look`. |
| **T1/TLS-TCP** | UDP is unavailable or TCP exit reliability is required; explicit opt-in only | Both sides `quicStream.profile: tlsTcpV1`, or `legacyV0` + `tcpFallback`; real TCP + TLS 1.3, TCP exits only, no DIRECT fallback. [Details](tls-tcp.md) |
| **QUIC-L3/1 raw IP** | You need an IPv4/IPv6 TUN tunnel with kernel forwarding, NAT and ICMP | Server `l3` section instead of `quicStream`; client `l3` section plus `run --l3 --l3-state-dir <dir>` and `--trust-root`. [Details](l3-host.md) |
| **Windows TUN** (legacy) | You need foreground numeric IPv4 TCP capture on Windows | `tun` section plus `run --tun-adapter ... --tun-state-dir ...`, Wintun and elevation. [Details](windows-tun.md) |

## Project map

- [Architecture](architecture.md) — how entry, policy, transport and exit fit together.
- [Modules](modules.md) — the main projects by role and links to engineering notes.
- [Development and testing](development.md) — build, test, package and repository checks.
- [QUIC-FEC/1 TCP profile](quic-fec.md) — coded loss recovery wire format, credit, validation and limits.
- [QUIC-UDP-FEC/1 profile](quic-udp-fec.md) — UDP-only tail repetition and adaptive block parity, memory bounds and M2 limits.
- [Status and limits](status.md) — what is wired, opt-in, unverified or not delivered.
- [Root README](../../README.md) · [License](../../LICENSE) · [Third-party notices](../../THIRD-PARTY-NOTICES.md)

---

**English** | [简体中文](../zh-CN/index.md)
