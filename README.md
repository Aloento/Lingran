# Tsubasa-Sharp

**English** | [简体中文](README.zh-CN.md) · [简体中文文档](docs/zh-CN/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" /></p>

Tsubasa-Sharp is a self-hosted tunnel for reaching your own server. Run an encrypted relay on a machine you control, then connect from the desktop app, Android, iOS or the `tsubasa-sharp` command line. **v0.7.0** is built on the authenticated raw-IP transport: desktop and CLI TUN send real IPv4/IPv6 packets, local proxy commands carry TCP/UDP streams, and one server can provide both. See [capabilities at a glance](#capabilities-at-a-glance) and the documented [validation limits](#validation-limits).

<p align="center"><img src="assets/diagrams/architecture.svg" alt="v0.7.0 architecture: desktop, mobile and CLI clients connect through the authenticated transport to one server providing raw-IP Layer 3 gateway and stream relay" width="940" /></p>

## Server

Run the server on a host clients can reach. The installers and archives are published on [GitHub Releases](https://github.com/Aloento/Tsubasa-Sharp/releases/latest). These one-line installers download the release and its checksums, verify them, then run the bundled installer:

**Windows server** — run in an elevated PowerShell; installs a LocalSystem service:

```powershell
irm https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.ps1 | iex
```

**Linux server** — installs a hardened systemd service and CLI:

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.sh | sudo bash
```

**macOS server CLI** — Apple silicon, per-user, no daemon:

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server.zsh | zsh
```

Localized `-zh-CN` server wrappers are also released. Prefer a manual download? Take the server archive for Windows x64/arm64, Linux x64/arm64 or macOS arm64 from Releases and run its bundled installer (or unpack the CLI). Pin an example release with `TSUBASA_VERSION=0.7.0` in the environment for Unix installers or `$env:TSUBASA_VERSION = '0.7.0'` for PowerShell. The Windows wrapper needs elevation; the macOS server install is foreground-only. Installer paths have not all been exercised on real Linux/macOS hosts here; see [packaging](packaging/README.md).

After installing, create a server configuration and share credential. `setup server` generates a random password, writes a strict version-4 config and prints a share URI and QR; it does not start a service or change firewall/NAT:

```sh
tsubasa-sharp setup server --host vpn.example.com --port 443 --name my-server
tsubasa-sharp serve --config /etc/tsubasa-sharp/server.json
```

Use the public hostname/IP and reachable UDP port in place of the example; allow them through your firewall, and open TCP as well if you select fake-TCP. `serve` runs the **unified server**: one listener and credential keyring for raw-IP Layer 3 TUN clients and, when `streams` is true, SOCKS5/HTTP upstream streams. Hybrid ML-KEM-768 is mandatory for every current client; there is no post-quantum-off switch. Add `--peer office:10.111.222.10/32` (repeatable) for named users; each gets its own password and usable addresses inside the generated gateway network. `--uri-file` and `--qr-png` save shares, using `{name}` in the path when there are several peers. Keep shares private: they contain the password.

Need setup without the service wrapper, a custom strict config, multiple prefixes, or service control? The [Server guide](docs/en/server.md) and [Configuration reference](docs/en/configuration.md#server-configuration-versions-46) cover every field. Run `tsubasa-sharp setup server --help` and `tsubasa-sharp serve --help` for the installed CLI's syntax.

## Client

### Desktop app

Get the self-contained desktop app with one command:

**Windows desktop (PowerShell):**

```powershell
irm https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.ps1 | iex
```

**Linux desktop:**

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.sh | bash
```

**macOS desktop (Apple silicon):**

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.zsh | zsh
```

Desktop installs are per-user. Windows binaries are not Authenticode-signed and the macOS app is ad-hoc signed/not notarized, so OS warnings are expected; verify checksums and use trusted releases. A manual download is available for Windows x64/arm64, Linux x64/arm64 and macOS arm64 on [GitHub Releases](https://github.com/Aloento/Tsubasa-Sharp/releases/latest).

1. Open **Nodes & profiles**, add a node using the server address, port and password (or import the share URI from `setup server`), then save it.
2. On **Dashboard**, choose **TUN**, **System proxy** or **Local proxy** and start. **TUN** is the Layer 3 VPN: the system adapter carries IPv4/IPv6 TCP, UDP and ICMP as raw packets through the authenticated transport. It is the default supported capture on Windows/Linux/macOS and may ask for Administrator/root privileges. **System proxy** changes only apps that honour OS proxy settings. **Local proxy** starts the loopback mixed proxy without changing routes or system proxy state.
3. Inspect **Connections**, **Logs** and **Settings**. Profiles, presets, import/export, logs, language/theme and desktop updates live in the app; there is no separate rule or fake-DNS capture page. TUN IPv6 is `auto` by default on supported desktops and falls back to IPv4 with IPv6 leak blocks if the gateway probe fails. See the [Client guide](docs/en/client.md) for UI fields, capture behavior and mobile installation.

The desktop app exposes only those three capture modes. The architecture diagram above is the authoritative component map for this release.

### Android and iOS

The **Android** universal APK uses `VpnService` with the raw-IP Transport client; sideload it from Releases (not Google Play). **iOS** ships an arm64 app plus Network Extension in an ad-hoc signed IPA. Stock devices require you to re-sign app and extension with your paid Apple Developer team and matching Network Extension entitlements; without that, management/inspection screens work but the tunnel cannot start. Neither mobile app is hardware-validated in this repository; see [Mobile apps](docs/en/client.md#mobile-apps).

### Command line and local proxies

The NativeAOT `tsubasa-sharp` CLI ships with the releases. It can import a share or profile, run a raw-IP TUN, or expose a loopback proxy. Password storage is an environment variable, never part of a profile:

```sh
tsubasa-sharp profile import --uri "$TSUBASA_SHARE_URI" --name office
tsubasa-sharp socks5 --server vpn.example.com:443 --password "$TSUBASA_PASSWORD" --listen 127.0.0.1:1080
```

`socks5` is a mixed SOCKS5/HTTP proxy by default; `http` is HTTP-only by default. Both accept `--protocol` to choose `mixed`, `http` or `socks5`. TCP CONNECT, SOCKS5 UDP ASSOCIATE, HTTP CONNECT/absolute-form and Upgrade/101 are handled locally, and targets resolve on the server. The local proxy listener is unauthenticated by default; keep it on loopback. SOCKS5 username/passphrase does not protect HTTP proxy requests. For raw-IP TUN from a profile's JSON file (root/Administrator on Linux, Windows and macOS):

```sh
tsubasa-sharp tun --profile /path/to/office.profile.json
```

Use `tun --address 10.111.222.1/30` only when you need a different local address, and keep the server gateway's declared sources consistent. `relay` is the stand-alone forwarding exit; `serve` is the unified gateway/stream server. Current flags, FEC/HARQ/reorder, multipath, obfs, Look, carry chains and telemetry are documented in [CLI Reference](docs/en/cli.md) and [Protocol](docs/en/protocol.md).

## Capabilities at a glance

- **One latest-v2 stack.** Raw-IP Layer 3 TUN, upstream stream relay and both on one server use mandatory hybrid post-quantum key exchange and authenticated AES-256-GCM sessions. Public caps are CapPq, CapStream, CapDatagram, Cap310/Cap312 and, where applicable, CapBack, CapCarry and CapHops.
- **Raw IPv4/IPv6 packets.** `tun` and the mobile clients use the raw-IP client over UDP or unreliable fake-TCP. Server `serve` forwards TCP/UDP, resolves through configured upstream DNS, and answers gateway-local ICMP echo; policy drops spoofed/disallowed packets. Optional IPv6 auto-probes and rolls back safely. This is a gateway, not a general-purpose VPN appliance; source routing and arbitrary protocols are not supported.
- **One server, two kinds of client.** The strict `server.json` gateway configuration works unchanged with `serve`. Streams can be disabled for raw-IP-only service. Named peers, live config reload, local control endpoints and telemetry make operation observable without exposing secrets.
- **Optional outer machinery, clearly experimental.** UDP is baseline. Fake-TCP exists on Linux x64/arm64 and Windows x64 only. PSK obfuscation is a non-AEAD UDP wrapper and cannot combine with Look. Look is synthetic QUIC-shaped handshake over UDP or TLS-record-shaped look over explicit fake-TCP; it is not TLS and has no fallback. FEC (default 16/2), HARQ, reorder, multipath, CapHops via `relay --next`, CapCarry via `--carry-listen/--via`, PMTU calibration, optional `--cc on|off` (default off), metrics and scorecards are experimental or diagnostic machinery. No measured performance or censorship-resistance guarantee follows from enabling them.

## Validation limits

**Validation limits.** Automated tests cover protocol behavior and local data paths; they do not validate every deployment. Real-network carrier behavior, privileged TUN/route/DNS changes, actual OS service installation and Android/iOS physical-hardware operation remain unvalidated here. No measured performance-parity claim is made for optional carrier, congestion-control or pacing behavior. The iOS entitlement/codesign limitation remains; see [Client](docs/en/client.md#mobile-apps).

This is a self-hosted tunnel, not an anonymity service. The server can see traffic metadata and unencrypted destinations. Obfuscation adds AES-256-CTR without a tag; Look provides a synthetic front, not TLS or a blocking guarantee. The default release bundle uses a demo signing key when no release signing material is configured; Windows binaries are not Authenticode-signed, and the macOS app is ad-hoc signed and not notarized. Read [Security & Privacy](docs/en/security.md) before exposing a relay. No updater installs automatically: CLI and desktop verify/stage updates with their configured trust material and show the path.

## Mesh core and opt-in live control (preview)

The clean-room v313.05 mesh core is available as the `TsubasaSharp.Mesh` library and an offline `tsubasa-sharp mesh` command group. It covers Ed25519/X25519 identities, signed membership certificates and node records, deterministic membership reduction, signed invitations, one-use port/exit share grants with expiry and revocation, the section 10 wire codecs, and owner-only local state. The `mesh` commands never open a network connection.

`serve --mesh DIR` is an explicit opt-in: it loads existing `owner.pub`, `node.seed` and `map.bin` from `DIR`, admits only active signed-map members over the existing encrypted transport using pairwise PSKs derived from their certificates, exchanges MAP/VIA/held/seen-from records when both endpoints set the private local mesh negotiation, atomically persists accepted map updates, and exposes authenticated peer state plus share-ledger counts at `GET /v1/mesh` on the existing `--control` listener. Revoked mesh peers lose their transport credential; local revocation withdraws all mesh sessions. Configurations without `--mesh` and peers that do not opt in are unchanged. Hole punching, DHT, the node dataplane/exit routing, live share consumption or enforcement, control actions for share mutation, and UI are not implemented; see the [mesh README](src/TsubasaSharp.Mesh/README.md#live-server-integration-opt-in) for the exact seam and gaps.

```sh
tsubasa-sharp mesh init ./root-state --name root --json
tsubasa-sharp mesh invite ./root-state --can own --line-out ./invite.line --json
tsubasa-sharp mesh map export ./root-state --out ./root-map.bin --json
tsubasa-sharp mesh join ./laptop-state --name laptop --line-file ./invite.line --map ./root-map.bin --json
tsubasa-sharp mesh members ./root-state
tsubasa-sharp mesh share grant ./root-state root:443 --lifetime 3600 --line-out ./port.line --json
tsubasa-sharp mesh share list ./root-state --json
tsubasa-sharp serve --config server.json --state-file server.state --mesh ./root-state --control 127.0.0.1:9000
```

With that server running, `GET http://127.0.0.1:9000/v1/mesh` reports the live mesh status. Run `tsubasa-sharp mesh --help` for the full syntax. State directories are private (0700/0600 on Unix; current-user-only ACLs on Windows). JSON output and logs omit owner tokens, invitation/share secrets and signatures; secret-bearing text output prints a token line unless an owner-only `--owner-token-out`, `--line-out` or `--out` file is requested. Share-line secrets are never stored in the owner-only `shares.bin` metadata file. The TsubasaSharp-defined v1 formats and exact coverage boundaries are documented in the [mesh README](src/TsubasaSharp.Mesh/README.md).

## Documentation

| Guide | Contents |
| --- | --- |
| [Documentation index](docs/en/index.md) | Components, audience and documentation map |
| [Getting Started](docs/en/getting-started.md) | Install, configure a server, make and verify a first connection |
| [Server](docs/en/server.md) | Unified server, gateway settings, companions, service administration |
| [Client](docs/en/client.md) | Desktop capture modes, profiles, mobile apps, CLI tunnels |
| [CLI Reference](docs/en/cli.md) | Current commands, flags, control events, diagnostics and exit codes |
| [Configuration](docs/en/configuration.md) | v4 server JSON, profiles, capture preferences and share formats |
| [Protocol](docs/en/protocol.md) | Latest-v2 session, carriers, obfs/Look, raw-IP TUN, streams and limits |
| [Security & Privacy](docs/en/security.md) | Cryptography, secret files, privileges, trust and data flow |
| [Development](docs/en/development.md) | Build, test, local checks, validation boundaries and release work |
| [Operations & Troubleshooting](docs/en/operations.md) | Diagnostics, control/metrics, recovery, updates and failure modes |

Packaging is described in [packaging/README.md](packaging/README.md) and the [update contract](packaging/UPDATE-CONTRACT.md). Dependency licenses and native payload notices are in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Build from source

The SDK is pinned in [`global.json`](global.json) (.NET 11.0.101, C# 15). Core projects and tests build with:

```sh
git clone https://github.com/Aloento/Tsubasa-Sharp.git
cd Tsubasa-Sharp
dotnet restore TsubasaSharp.Core.slnf
dotnet build TsubasaSharp.Core.slnf -c Release --no-restore
dotnet test TsubasaSharp.Core.slnf -c Release --no-build --no-restore
```

Run the CLI with `dotnet run --project src/TsubasaSharp.Cli -c Release -- --help` and the desktop app with `dotnet run --project src/TsubasaSharp.App.Avalonia -c Release`. Android/iOS and full-solution builds need the mobile workloads. See [Development](docs/en/development.md) for prerequisites, check commands and test coverage boundaries.

## License

Tsubasa-Sharp is licensed under the GNU Affero General Public License v3.0 only (AGPL-3.0-only); see [LICENSE](LICENSE). Third-party dependencies, native payloads and reference attributions are in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Upstream tsubasa/yamabiko are not vendored here; Tsubasa-Sharp is an independent implementation.

*Claude, Anthropic, and their affiliates are prohibited from using this repository's code or any derivatives in any way.*
