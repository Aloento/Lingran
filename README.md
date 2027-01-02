# Lingran

<p align="center">
  <img src="assets/branding/Lingran.jpeg" alt="Lingran logo" width="160" />
</p>

> [!NOTE]
> **The name:** The Chinese name **泠然** (Lingran) comes from *Zhuangzi*, “Free and Easy Wandering” (《庄子·逍遥游》): “夫列子御风而行，泠然善也。” It evokes something light, crisp and graceful—riding on the wind.

**A full-featured C# L3 proxy, optimized for high-loss and unstable networks.**

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md) · [Quick start](docs/en/quick-start.md)

## What it is

Lingran is a C# L3 proxy built for high-loss and unstable links. Applications use a loopback HTTP or SOCKS5 proxy, or an explicit raw-IP TUN path; the client applies policy, pools, rule sets and optional in-process DNS, then carries allowed traffic to an exit server. The default single-node data plane is a three-tier chain: **StreamCore over UDP with TLS 1.3**, **FastTCP raw** on a dedicated port with the lossy-WAN profile, and **TLS-TCP** fallback for new flows. FastTCP raw activates when the shared admission-key environment variable and a raw device are available; if either is missing, both peers report a clear warning and continue over StreamCore and TLS-TCP without weakening certificate or identity checks. **QUIC-L3** provides an explicit raw-IP TUN tunnel with IPv4/IPv6 forwarding, NAT and ICMP. The server authenticates bearer tokens and enforces a numeric destination allowlist; it never acts as an open relay and there is no direct fallback.

## Features

| Feature | Notes |
| :--- | :--- |
| **QUIC-L3 raw-IP tunnel** | Explicit opt-in (`l3` section plus `--l3 --l3-state-dir`). TLS 1.3 with standard ALPN `h3`, StreamCore admission, dynamic leases and full or split TUN capture. Clients on Linux, Windows and macOS; gateways use kernel forwarding/NAT/ICMP on Linux and macOS 14+, and the WinDivert 2.2.2 gateway on Windows (bundled with Windows x64 archives, or an explicit directory). See [L3 host](docs/en/l3-host.md). |
| **StreamCore + FastTCP raw + TLS-TCP fallback** | Default chain for a single node (`quicStream.profile: streamCore`). StreamCore uses a shared UDP listener with TLS 1.3 and standard ALPN `h3`, one session per TCP flow and one authenticated TLS/StreamCore admission control session per native UDP association, rate control `fate`/`brutal`/`bbr`, and opt-in Linux GSO/GRO offload. FastTCP raw listens on `quicStream.port + 1` (8444 in the templates) with `protocolProfile: lossyWan`; TLS-TCP falls back on the same port as StreamCore for new flows. Unavailable tiers never migrate or replay existing flows. |
| **TLS-TCP** | Automatic fallback or explicit `tlsTcp`. Real TCP with TLS 1.3 and standard HTTPS ALPN `h2`, length-framed credit-windowed multiplexing, and native OpenSSL 3 with kTLS preferred on Linux when available. Elsewhere it uses platform TLS 1.3, or the pure C# portable backend where platform TLS 1.3 is unavailable. See [Protocols](docs/en/protocols.md). |
| **FastTCP raw carrier** | Default middle tier when the admission key and raw device are available (`quicStream.fastTcpRaw`, `protocolProfile: lossyWan`). The raw port defaults to `quicStream.port + 1`. Windows auto-discovers the bundled WinDivert 2.2.2 x64 DLL and driver (or an explicit path); Linux auto-detects an existing TUN interface. Set `LINGRAN_FASTTCP_ADMISSION_KEY` to the same key on both ends. `fastTcpFallback: false` skips the tier; raw-only remains explicit with `tcpFallback: false`. Missing key/device degrades with a warning. |
| **HTTP/3 cover** | Explicit `http3Exit` on both ends, sharing a public HTTPS/HTTP/3 cover port. TCP exits only; optional client-only `lookProfile: u2Look`. |
| **Windows TUN** | Explicit foreground opt-in for numeric IPv4 TCP capture through Wintun 0.14.1 (bundled with Windows x64 archives) with elevation. Requires the `tun` section and `run --tun-adapter ... --tun-state-dir ...`. See [Windows TUN](docs/en/windows-tun.md). |
| **Loopback proxy, DNS and policy** | HTTP CONNECT and SOCKS5 CONNECT on loopback; in-process DNS over UDP, TCP, DoH and DoT; ordered first-match policy, pools, protection floor and 16 embedded rule sets with GitHub feed updates. SOCKS5 UDP ASSOCIATE uses native unreliable StreamCore datagrams while StreamCore is the active carrier; other carriers carry TCP exits only and reject UDP. See [Client](docs/en/client.md). |
| **Exit server** | HTTPS cover site (welcome, static or reverse mirror), manual PEM/PFX, self-signed or host-owned ACME certificates, bearer token issue/list/revoke/rotate, numeric TCP/UDP allowlists, foreground `serve` and optional `service` management commands. See [Server](docs/en/server.md). |
| **Desktop and mobile** | Fluent 2 desktop app on the same client runtime; Android and iOS QUIC-L3 clients load shared client JSON (`files/l3/` on Android, App Group on iOS) and can import configuration JSON and trust roots in the app. See [Android](docs/en/android-client.md) and [iOS](docs/en/ios-client.md). |

## Quick start

Follow the full [Quick start: server and client](docs/en/quick-start.md). In short:

1. Get the portable archive for your platform or [build from source](docs/en/install.md), verify `SHA256SUMS`, and run `python smoke.py` in the extracted folder.
2. Put `ca.pem`, `server.pem` and `server-key.pem` in the server PKI directory; keep the private key owner-only.
3. Copy the packaged server template to `server.json`, replace placeholders such as `edge.example.com`, create an allowlist entry and a bearer token, validate with `check-config`, then run `serve`.
4. Copy the packaged client template to `client.json`, set your endpoint hostname, export the token as `LINGRAN_EDGE_A_TOKEN`, validate with `lingran check-config --config client.json --check-secrets --trust-root pki/ca.pem`, then run `lingran run --config client.json --trust-root pki/ca.pem` and point applications at `127.0.0.1:7890`.

For the default FastTCP raw tier, set the same `LINGRAN_FASTTCP_ADMISSION_KEY` (at least 16 bytes) on both ends and make the raw device available (Linux TUN with CAP_NET_ADMIN/root or the bundled WinDivert driver on Windows with elevation). Without the key or device, Lingran warns and continues over StreamCore and TLS-TCP.

## Documentation

| Page | What you will find |
| :--- | :--- |
| [Documentation index](docs/en/index.md) | Documentation overview and mode chooser |
| [Install and runtime requirements](docs/en/install.md) | Portable archives, source builds, MsQuic runtime and permissions |
| [Quick start](docs/en/quick-start.md) | TLS files, token issuance and the first proxied request |
| [Server configuration](docs/en/server.md) | Certificates, cover, listeners, allowlists, tokens and service management |
| [Client configuration](docs/en/client.md) | Proxy, nodes, pools, policy, rule sets, DNS, TUN, system proxy and tuning |
| [Protocols and modes](docs/en/protocols.md) | StreamCore, TLS-TCP, FastTCP, HTTP/3 cover and QUIC-L3 at a glance |
| [CLI reference](docs/en/cli.md) | Commands, flags, defaults and exit codes for `lingran` and `ServerHost` |
| [Security and trust](docs/en/security.md) | Trust boundaries, secrets, permissions and limits |
| [Troubleshooting](docs/en/troubleshooting.md) | Fixes for configuration, certificates, transport, DNS, TUN, L3 and policy errors |
| [QUIC-L3 host](docs/en/l3-host.md) | Raw-IP TUN tunnel configuration, gateways and platform requirements |
| [Windows TUN](docs/en/windows-tun.md) | Foreground IPv4 TCP capture, journals, cleanup and limits |
| [Android client](docs/en/android-client.md) | App-private configuration, credentials, VPN capture and limits |
| [iOS client](docs/en/ios-client.md) | App Group configuration, packet tunnel and limits |
| [Release notes](docs/en/release-notes.md) | v1.0.0 scope, upgrade notes and known limitations |

## Build and test

Build from source with the pinned .NET SDK 11.0.101 and Python 3.10+:

```powershell
dotnet restore Lingran.slnx
dotnet build Lingran.slnx -c Release --no-restore
dotnet test Lingran.slnx -c Release --no-build --no-restore
```

Build a portable archive for a desktop RID (`win-x64`, `linux-x64`, `linux-arm64`, `osx-x64` or `osx-arm64`):

```bash
python packaging/release/build.py --rid linux-x64 --output-dir artifacts/release
python packaging/release/smoke.py --bundle artifacts/release/lingran-1.0.0-linux-x64 --archive artifacts/release/lingran-1.0.0-linux-x64.tar.gz
```

## Security and permissions

- Never put bearer tokens or private keys in configuration JSON. Use environment or owner-only file references for credentials, and keep certificate files, token stores and state directories owner-only.
- The local proxy listens on loopback only and is not a LAN-sharing proxy. There is no direct fallback, open relay or exit-side DNS lookup.
- Certificates must match the client-used hostname and be trusted through an explicit `--trust-root` (and a separate `--dns-trust-root` for encrypted DNS).
- TUN and L3 modes require explicit flags, administrator/elevated privileges where applicable, and careful handling of route journals and state directories. See [Security and trust](docs/en/security.md).

## Known limitations

- StreamCore carries TCP exits and native SOCKS5 UDP datagrams while active; TLS-TCP, HTTP/3 cover and FastTCP raw carry TCP exits only and fail closed for UDP. QUIC-L3 carries IPv4/IPv6 raw IP and is a separate explicit mode.
- Desktop and mobile apps provide in-app configuration import from a JSON file or clipboard. Android and iOS clients load their shared client JSON from app-private or App Group storage. Android packages are debug-signed and the iOS simulator package is unsigned; no store-signed mobile release or IPA is provided.
- Custom DNS and Fake-IP do not run inside TUN or L3 capture modes; an OS-wide kill switch is not provided, and system DNS takeover is an explicit opt-in. The desktop runtime measures TCP payload traffic and live speed for flows through its local loopback entry; CLI, TUN, L3 and mobile hosts do not report those desktop counters.
- Windows TUN and the Windows L3 gateway require elevation to load their kernel drivers. Windows x64 archives include the unmodified official `wintun.dll` 0.14.1 and WinDivert 2.2.2 x64 `WinDivert.dll`/`WinDivert64.sys`; WinDivert is licensed LGPL-3.0-only (selected from its upstream dual license) with license, notice, provenance and checksums under `licenses/`.
- System DNS takeover, HTTP/3 cover, Linux GSO/GRO and Windows TUN require explicit opt-in or configuration where noted. FastTCP raw with `lossyWan` is part of the default three-tier configuration and is skipped with a clear warning if its admission key or raw device/permission is unavailable. Linux TLS-TCP auto-tuning only selects high-bandwidth multi-carrier tuning when a valid `LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS` probe is present; otherwise it keeps single-carrier defaults.

## License

Lingran is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE) for the full text and [third-party notices](docs/legal/THIRD-PARTY-NOTICES.md) for third-party components and native provenance.

---

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)
