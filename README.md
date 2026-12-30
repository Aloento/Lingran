# Tsubasa-Sharp

<p align="center">
  <img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" />
</p>

**A lightweight QUIC proxy for TCP — and optionally UDP — with a small, fail-closed exit server.**

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md) · [Quick start](docs/en/quick-start.md)

> [!IMPORTANT]
> **Source-built pre-release.** At the time of writing there is no tagged v1.0.0 release, installer, package, service, or production qualification. The QUIC-STREAM/1 family (LegacyV0 and the opt-in QUIC-FEC/1 TCP profile) is the only carrier wired into the CLI and ServerHost. The QUIC-L3/1 core and loopback session libraries (L3 M1) are in the tree but not wired into CLI, ServerHost, or Windows TUN; there is no OS TUN, forwarding gateway, Relay runtime, or mobile app. Read [Status and limits](docs/en/status.md) for the exact boundary.

## What it is

Tsubasa-Sharp carries allowed flows from a loopback HTTP/SOCKS5 proxy to an exit server over QUIC v1 and TLS 1.3. Applications use a standard local proxy; the client selects an exit through policy and pools; the server checks a bearer token and a numeric destination allowlist before connecting to the destination. The default profile is **LegacyV0 QUIC-STREAM/1** with reliable TCP exits.

Optional features are explicit: best-effort UDP DATAGRAM on LegacyV0, a coded FEC/loss-recovery profile for TCP exits, an HTTP/3 cover profile for TCP exits, and a foreground Windows TUN mode for numeric IPv4 TCP. There is no direct fallback, open relay, or DNS lookup at the exit.

## Features

| Feature | State | Notes |
| :--- | :--- | :--- |
| **QUIC-STREAM/1 TCP exit** | Wired; default | QUIC v1 + TLS 1.3, ALPN `ts1-quic-stream/1`, bearer admission, one TCP flow per client stream, 0-RTT disabled. CLI, ServerHost, and Desktop preview. |
| **QUIC-FEC/1 TCP loss recovery** | Opt-in on both ends; default off | Separate ALPN `ts1-quic-fec/1` with the same QUIC v1/TLS 1.3 bearer admission; TCP flows only. Systematic Cauchy Reed-Solomon over RFC 9221 DATAGRAM plus a reliable control stream with receiver credit. UDP FEC is not implemented and fails closed. See [QUIC-FEC/1](docs/en/quic-fec.md). |
| **UDP DATAGRAM** | Opt-in on both ends | LegacyV0 only. Best effort without ordering, retransmission, deduplication, FEC, fragmentation, or reliable fallback. Disabled in Desktop; rejected by `http3Exit`. Linux high-throughput use requires operator-set `net.core.rmem_max >= 32 MiB`; the product never changes `net.core.*`. |
| **HTTP/3 cover profile** | Opt-in on both ends | `http3Exit` shares a public cover listener/port: TCP HTTP/1.1+HTTP/2 and UDP HTTP/3. TCP exits only; no WebTransport, 0-RTT, or HTTP/3 datagrams. Production/anti-detection qualification is not claimed. |
| **Windows TUN** | Opt-in foreground CLI slice | Numeric IPv4 TCP only; same policy and selected exit. All automated tests use injected doubles; no live Wintun or real route mutation is verified. No service or crash auto-restore. |
| **Platforms and native runtime** | Source build/publish on Windows, Linux, and macOS | Pinned MsQuic 2.6.5 OpenSSL artifacts for win-x64, win-arm64, linux-x64, linux-arm64, osx-arm64, and osx-x64. CI runs native-gated tests on Windows x64, Ubuntu 24.04 x64, and macOS 15 arm64/Intel; ARM64 outputs are cross-built only. The Windows x64 reference bundle is the only packaging slice. |
| **Loopback proxy entry** | Wired | HTTP CONNECT and SOCKS5 CONNECT; SOCKS5 UDP ASSOCIATE only when DATAGRAM was negotiated. Loopback only; LAN sharing is rejected. |
| **Custom DNS** | Opt-in in-process path | UDP, TCP, DoH, and DoT upstreams. Encrypted DNS requires `--dns-trust-root`; hostname DoH/DoT upstreams fail closed today — use IP literals. Every resolved address is re-evaluated. No OS-resolver fallback; Fake-IP is rejected by the CLI. |
| **Policy and rule sets** | Wired | Ordered first-match rules, pools, protection floor, no direct fallback. Embedded catalog `v20261227` with 16 rule sets; feed uses GitHub HTTPS + digests (no offline publisher signature). Updates apply on next start. |
| **Platform helpers** | Explicit opt-in | Transactional system-proxy commands and Linux `network-tuning` (root + `--consent`; only `net.ipv4.tcp_wmem`/`tcp_rmem` maxima, never `net.core.*`). Real OS proxy mutation and live tuning are not verified. |
| **QUIC-L3/1 libraries (M1)** | Library and loopback-session slice; not wired | `TsubasaSharp.L3` provides the QUIC-L3/1 protocol core and `TsubasaSharp.L3.Quic` the MsQuic loopback client/server sessions, using a memory-TUN seam only. CLI, ServerHost, and Windows TUN do not compose them; there is no OS TUN, routing, gateway, or forwarding runtime. |

## Quick start

Follow the full [Quick start: server and client](docs/en/quick-start.md). In short:

1. [Install the Windows x64 reference bundle or publish self-contained binaries](docs/en/install.md) with the pinned MsQuic 2.6.5 OpenSSL runtime.
2. Prepare a server certificate and key for your hostname plus the issuing trust root, and keep the files owner-only.
3. Write `server.json`, issue a bearer token with `TsubasaSharp.ServerHost token issue`, validate with `check-config`, then `serve`.
4. Write `client.json`, validate with `tsubasa check-config --check-secrets --trust-root ca.pem`, then `tsubasa run --trust-root ca.pem` and point an application at `127.0.0.1:7890`.

## Documentation

| Page | What you will find |
| :--- | :--- |
| [Documentation index](docs/en/index.md) | Handbook map and path chooser |
| [Install and runtime requirements](docs/en/install.md) | Bundle, source publish, MsQuic staging, permissions, platform status |
| [Quick start](docs/en/quick-start.md) | From TLS files and token issuance to first proxied request |
| [Server configuration](docs/en/server.md) | Certificates, cover modes, listeners, allowlists, profiles, tokens |
| [Client configuration](docs/en/client.md) | Proxy, nodes, pools, policy, custom DNS, tuning, commands |
| [Protocols and features](docs/en/protocols.md) | QUIC-STREAM/1, UDP DATAGRAM, HTTP/3 cover, TUN, platform helpers |
| [QUIC-FEC/1 TCP profile](docs/en/quic-fec.md) | Coded loss recovery wire format, credit, validation and limits |
| [Security and trust](docs/en/security.md) | Trust boundaries, secrets, limits, non-goals |
| [Troubleshooting](docs/en/troubleshooting.md) | Error codes, certificates, transport, UDP, DNS, TUN and policy issues |
| [Windows TUN opt-in](docs/en/windows-tun.md) | Requirements, capture/protection, journal, cleanup, gaps |
| [Status and limits](docs/en/status.md) | What is wired, opt-in, unverified, or not delivered |
| [Development and testing](docs/en/development.md) | Build, native tests, repository checks, packaging, contribution rules |
| [Architecture](docs/en/architecture.md) · [Module map](docs/en/modules.md) | How components fit and where they live |

## Build and verify

```powershell
dotnet restore TsubasaSharp.slnx
dotnet build TsubasaSharp.slnx -c Release --no-restore
dotnet test TsubasaSharp.slnx -c Release --no-build --no-restore
python scripts/ci/check-docs.py
```

On 2026-12-30 this tree contains 96 projects across two solutions: 93 in `TsubasaSharp.slnx` (50 source, 43 test) and 3 mobile projects in `TsubasaSharp.Mobile.slnx` (2 source, 1 test); `check-docs.py` validates 15 paired pages. The dated snapshot at main `7f16fe6b` recorded **3,754 passed, 12 skipped, 0 failed of 3,766** tests across 41 assemblies in a Windows x64 Release native-gated run with staged MsQuic 2.6.5 OpenSSL (including L3 68/68 and L3.Quic 42/42). See [Status and limits](docs/en/status.md) for the dated snapshot and CI matrix; the QUIC-FEC/1 kernel and loopback evidence is summarized in [QUIC-FEC/1](docs/en/quic-fec.md).

Build requirements, pinned SDK, staged native runtime, and native-gated test commands are in [Development and testing](docs/en/development.md). A Windows x64 reference bundle (CLI + ServerHost, manifest, SBOM, checksums, smoke test) lives in [packaging/windows-x64](packaging/windows-x64/README.md); it is not an installer or a v1.0.0 release.

## License

Tsubasa-Sharp is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE) for the full text and [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md) for third-party notices.

---

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)
