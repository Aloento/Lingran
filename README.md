# Lingran

<p align="center">
  <img src="assets/branding/Lingran.jpeg" alt="Lingran logo" width="160" />
</p>

> [!NOTE]
> **The name:** The Chinese name **泠然** (Lingran) comes from *Zhuangzi*, “Free and Easy Wandering” (《庄子·逍遥游》): “夫列子御风而行，泠然善也。” It evokes something light, crisp and graceful—riding on the wind.

**A full-featured C# proxy for high-loss and unstable networks, with TCP, UDP and ICMP over three carriers and TUN/VPN on every platform.**

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md) · [Quick start](docs/en/quick-start.md)

## What it is

Lingran is a C# proxy and TUN/VPN client built for high-loss and unstable links. Applications use a loopback HTTP or SOCKS5 proxy, or captured tunnels on Windows, Linux, macOS, Android and iOS; the client applies policy, pools, rule sets and optional in-process DNS, then carries allowed traffic to an exit server. The default single-node data plane is an ordered three-carrier chain: **StreamCore over UDP with TLS 1.3**, **FastTCP raw** on a dedicated port with the lossy-WAN profile, and **TLS-TCP**. Each carrier carries TCP, UDP and ICMPv4/ICMPv6 echo end to end: StreamCore and FastTCP raw use native unreliable datagram paths, while TLS-TCP uses bounded per-association message streams inside its TLS flows and is slower but always available when the TCP path works. FastTCP raw activates when the shared admission-key environment variable and a raw device are available; if either is missing, both peers report a clear warning and continue over StreamCore and TLS-TCP without weakening certificate or identity checks. The server authenticates bearer tokens and enforces a numeric destination allowlist; it never acts as an open relay and there is no direct fallback.

## Features

| Feature | Notes |
| :--- | :--- |
| **StreamCore + FastTCP raw + TLS-TCP** | Default chain for a single node (`quicStream.profile: streamCore`). StreamCore runs on a shared UDP listener with TLS 1.3 and ALPN `h3`, one session per TCP flow, rate control `fate`/`brutal`/`bbr` and opt-in Linux GSO/GRO offload. FastTCP raw listens on `quicStream.port + 1` (8444 in the templates) with `protocolProfile: lossyWan`; TLS-TCP shares the StreamCore port for new flows. Lower tiers are used only when better tiers are unavailable, and existing flows never migrate or replay. |
| **TCP, UDP and ICMP on every carrier** | StreamCore carries UDP associations as authenticated unreliable `LRUD` datagrams and ICMPv4/ICMPv6 echo through portless encrypted control associations. FastTCP raw carries native appearance datagrams for UDP and ICMP echo without falling back to its reliable TCP stream. TLS-TCP carries UDP associations in bounded FIFO message streams and serialized ICMP echo over its TLS flows. Exit allowlists authorize TCP and UDP by destination CIDR and port, and ICMP echo by destination CIDR. |
| **TLS-TCP** | Automatic fallback or explicit `tlsTcp`. Real TCP with TLS 1.3 and ALPN `h2`, length-framed credit-windowed multiplexing, and native OpenSSL 3 with kTLS preferred on Linux when available. Elsewhere it uses platform TLS 1.3, or the pure C# portable backend where platform TLS 1.3 is unavailable. See [Protocols](docs/en/protocols.md). |
| **FastTCP raw carrier** | Default middle tier when the admission key and raw device are available (`quicStream.fastTcpRaw`, `protocolProfile: lossyWan`). The raw port defaults to `quicStream.port + 1`. Windows auto-discovers the bundled WinDivert 2.2.2 x64 DLL and driver (or an explicit path); Linux auto-detects an existing TUN interface. Set `LINGRAN_FASTTCP_ADMISSION_KEY` to the same key on both ends. Missing key or device degrades with a warning. |
| **TUN and VPN on every platform** | CLI and Desktop run a full or split TUN through one shared user-space pipeline: TCP is terminated by the in-process TCP stack, and TCP, UDP (including DNS sent to UDP/53) and ICMPv6 when IPv6 is captured are dispatched through the same policy and selected carrier, with no direct fallback. Android and iOS run a full-tunnel VPN with the same client composition. See [TUN and VPN](docs/en/tun.md). |
| **Loopback proxy, DNS and policy** | HTTP CONNECT and SOCKS5 CONNECT on loopback; SOCKS5 UDP ASSOCIATE over the active carrier's UDP path; in-process DNS over UDP, TCP, DoH and DoT; ordered first-match policy, pools, protection floor and 16 embedded rule sets with GitHub feed updates. See [Client](docs/en/client.md). |
| **Exit server** | HTTPS cover site (welcome, static or reverse mirror), manual PEM/PFX, self-signed or host-owned ACME certificates, bearer token issue/list/revoke/rotate, numeric allow rules shared by TCP, UDP and ICMP echo, foreground `serve` and optional `service` management commands. See [Server](docs/en/server.md). |
| **Desktop and mobile** | Fluent 2 desktop app on the same client runtime; Android and iOS clients load the standard client JSON, trust roots and credential files from app-private storage or the iOS App Group and can import configuration JSON and trust roots in the app. See [Android](docs/en/android-client.md) and [iOS](docs/en/ios-client.md). |

## Quick start

Follow the full [Quick start: server and client](docs/en/quick-start.md). In short:

1. Get the portable archive for your platform or [build from source](docs/en/install.md), verify `SHA256SUMS`, and run `python smoke.py` in the extracted folder.
2. Put `ca.pem`, `server.pem` and `server-key.pem` in the server PKI directory; keep the private key owner-only.
3. Copy the packaged server template to `server.json`, replace placeholders such as `edge.example.com`, create an allowlist entry and a bearer token, validate with `check-config`, then run `serve`.
4. Copy the packaged client template to `client.json`, set your endpoint hostname, export the token as `LINGRAN_EDGE_A_TOKEN`, validate with `lingran check-config --config client.json --check-secrets --trust-root pki/ca.pem`, then run `lingran run --config client.json --trust-root pki/ca.pem` and point applications at `127.0.0.1:7890`.

For the default FastTCP raw tier, set the same `LINGRAN_FASTTCP_ADMISSION_KEY` (at least 16 bytes) on both ends and make the raw device available (Linux TUN with CAP_NET_ADMIN/root or the bundled WinDivert driver on Windows with elevation). Without the key or device, Lingran warns and continues over StreamCore and TLS-TCP. To capture system traffic instead of configuring a loopback proxy, set `tun.mode` to `split` or `full`; the CLI starts its TUN host automatically. See [TUN and VPN](docs/en/tun.md).

## Documentation

| Page | What you will find |
| :--- | :--- |
| [Documentation index](docs/en/index.md) | Documentation overview and mode chooser |
| [Install and runtime requirements](docs/en/install.md) | Portable archives, source builds, MsQuic runtime and permissions |
| [Quick start](docs/en/quick-start.md) | TLS files, token issuance and the first proxied request |
| [Server configuration](docs/en/server.md) | Certificates, cover, listeners, allowlists, tokens and service management |
| [Client configuration](docs/en/client.md) | Proxy, nodes, pools, policy, rule sets, DNS, TUN, system proxy and tuning |
| [Protocols and modes](docs/en/protocols.md) | StreamCore, FastTCP raw and TLS-TCP carriers for TCP, UDP and ICMP |
| [CLI reference](docs/en/cli.md) | Commands, flags, defaults and exit codes for `lingran` and `ServerHost` |
| [TUN and VPN](docs/en/tun.md) | Shared TUN data path, permissions, platform limits and real-world validation status |
| [Windows TUN](docs/en/windows-tun.md) | Wintun, NetTCPIP, firewall allowances, journals, cleanup and limits |
| [Security and trust](docs/en/security.md) | Trust boundaries, secrets, permissions and limits |
| [Troubleshooting](docs/en/troubleshooting.md) | Fixes for configuration, certificates, transport, DNS, TUN and policy errors |
| [Android client](docs/en/android-client.md) | App-private configuration, credentials and full-tunnel VPN |
| [iOS client](docs/en/ios-client.md) | App Group configuration, full-tunnel VPN and limits |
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

- Never put bearer tokens or private keys in configuration JSON. Use environment or owner-only file references for credentials, and keep certificate files, token stores and TUN state directories owner-only.
- The local proxy listens on loopback only and is not a LAN-sharing proxy. There is no direct fallback, open relay or exit-side DNS lookup.
- Certificates must match the client-used hostname and be trusted through an explicit `--trust-root` (and a separate `--dns-trust-root` for encrypted DNS).
- TUN and VPN capture need administrator/elevated privileges where the OS requires them, and careful handling of route journals and state directories. TUN capture is fail-closed and never routes around the selected carrier. See [TUN and VPN](docs/en/tun.md) and [Security and trust](docs/en/security.md).

## Known limitations

- All three carriers carry TCP, UDP and ICMPv4/ICMPv6 echo, but their behavior differs: StreamCore and FastTCP raw use native unreliable datagrams; TLS-TCP carries UDP and ICMP inside bounded streams in TLS-TCP flows, so it is slower and subject to per-association ordering and loss behavior. Switching the active carrier closes existing UDP and ICMP flows; they are never migrated. TCP and UDP exit rules require both the destination CIDR and a listed port; ICMP echo requires only the destination CIDR.
- Full-platform TUN/VPN code exists for CLI, Desktop, Android and iOS, with Windows Wintun/NetTCPIP/firewall transaction code and Linux/macOS routing backends. Automated coverage uses fake backends and in-process tests; real elevation, real TUN devices and end-to-end VPN traffic have not yet been validated on target machines. Validate your topology before relying on capture. See [TUN and VPN](docs/en/tun.md).
- TUN and VPN capture do not provide custom DNS, Fake-IP, a local DNS listener, an OS-wide kill switch or system-proxy integration. DNS queries sent to UDP/53 are ordinary tunneled UDP payload; no capture path bypasses policy. Mobile clients are full-tunnel only and reject `tun.mode: split`.
- Desktop traffic counters cover only TCP payload through the desktop runtime's loopback entry; CLI, TUN, VPN and mobile hosts do not report them. Android packages are debug-signed and the iOS simulator package is unsigned; no store-signed mobile release or IPA is provided.
- Windows x64 archives include the unmodified official `wintun.dll` 0.14.1 for proxy TUN and raw FastTCP, and WinDivert 2.2.2 x64 `WinDivert.dll`/`WinDivert64.sys` for raw FastTCP; Raw FastTCP also uses an existing Linux TUN interface on Linux. Both drivers require elevation. WinDivert is licensed LGPL-3.0-only (selected from its upstream dual license) with license, notice, provenance and checksums under `licenses/`. Linux TLS-TCP auto-tuning selects high-bandwidth multi-carrier tuning only when a valid `LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS` probe is present; otherwise it keeps single-carrier defaults.

## License

Lingran is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE) for the full text and [third-party notices](docs/legal/THIRD-PARTY-NOTICES.md) for third-party components and native provenance.

---

**English** | [简体中文](README.zh-CN.md) · [Documentation](docs/en/index.md)
