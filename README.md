# Tsubasa-Sharp

**English** | [简体中文](README.zh-CN.md) · [简体中文文档](docs/zh-CN/index.md)

<p align="center"><img src="assets/branding/Tsubasa-Sharp.jpeg" alt="Tsubasa-Sharp logo" width="160" /></p>

Tsubasa-Sharp is a self-hosted tunnel for reaching your own server. A single encrypted relay can carry raw IPv4/IPv6 packets for desktop and mobile clients and reliable TCP/UDP streams for local proxies. The **v0.7.0** release includes the Avalonia desktop app, Android and iOS clients, and the `tsubasa-sharp` CLI. See [capabilities at a glance](#capabilities-at-a-glance), the [documentation map](#documentation), and the [validation limits](#validation-limits).

**End of upstream compatibility:** v0.7.0 is the final Tsubasa-Sharp release with upstream compatibility. Later releases do not promise compatibility with the upstream Tsubasa protocol or wire surfaces.

<p align="center"><img src="assets/diagrams/architecture.svg" alt="v0.7.0 architecture: desktop, mobile and CLI clients connect through the authenticated transport to one server providing raw-IP Layer 3 gateway and stream relay" width="940" /></p>

## Server

Installers and archives are published on [GitHub Releases](https://github.com/Aloento/Tsubasa-Sharp/releases/latest). The bootstrap scripts verify release checksums before running the bundled installer.

**Windows server** — elevated PowerShell; installs the `TsubasaSharpServer` LocalSystem service:

```powershell
irm https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.ps1 | iex
```

**Linux server** — installs a hardened systemd service and CLI:

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.sh | sudo bash
```

**macOS server CLI** — Apple silicon, per-user, foreground only:

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server.zsh | zsh
```

Localized `-zh-CN` server wrappers are also released. Manual downloads contain the same server archives for Windows x64/arm64, Linux x64/arm64 and macOS arm64. Pin a version with `TSUBASA_VERSION=0.7.0` for Unix or `$env:TSUBASA_VERSION = '0.7.0'` for PowerShell. Packaging scope and verification status are in [packaging](packaging/README.md).

Generate a strict server configuration and credential, then serve it:

```sh
tsubasa-sharp setup server --host vpn.example.com --port 443 --name my-server
tsubasa-sharp serve --config /etc/tsubasa-sharp/server.json
```

Use a reachable UDP port and open it in the host firewall; open TCP as well when fake-TCP or `auto` is enabled. `serve` uses one listener and credential keyring for raw-IP Layer 3 clients and, with `streams`, SOCKS5/HTTP streams. Every session requires hybrid ML-KEM-768. Repeat `--peer office:10.111.222.10/32` to create named credentials and owned client addresses. `--uri-file` and `--qr-png` save secrets, using `{name}` when several peers exist. The current server config schema is version 6 (the loader also accepts strict migration inputs); see the [Server guide](docs/en/server.md) and [Configuration reference](docs/en/configuration.md) for every field, reload and control behavior, and the opt-in [Linux kernel gateway](docs/en/kernel-gateway.md). `tsubasa-sharp settings describe --json` lists shared tuning keys, bounds, defaults and scopes.

## Client

### Desktop app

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

Desktop installs are per-user. Windows binaries are unsigned and the macOS app is ad-hoc signed/not notarized; verify checksums and use trusted releases. Manual packages cover Windows x64/arm64, Linux x64/arm64 and macOS arm64.

1. Open **Nodes & profiles**, add a node with the server address, port and password (or import the share URI from `setup server`), then save it.
2. On **Dashboard**, choose **TUN**, **System proxy** or **Local proxy** and start. **TUN** carries IPv4/IPv6 TCP, UDP and ICMP as raw packets and is the default supported capture on Windows/Linux/macOS; it requests Administrator/root privileges. **System proxy** changes only applications that honour OS proxy settings. **Local proxy** starts a loopback proxy without changing routes or system proxy state. The Dashboard also offers launch-only TUN policy overrides for IPv6, congestion control and a single Via relay; they are not saved to the profile or capture preferences.
3. Use **Connections**, **Logs**, **Settings** and the **Server** workspace to inspect sessions and edit the saved server configuration, including gateway mode, kernel gateway fields, firewall, tuning and named peers. The workspace can apply launch-only server overrides and check a saved, unmodified configuration without starting the server. Profiles, presets, import/export, language, theme and profile routing/reconnect editors are also available in the app. Signed self-update trials are driven by the CLI or server host. See the [Client guide](docs/en/client.md) for the desktop controls and the [Configuration reference](docs/en/configuration.md) for durable files.

The desktop app exposes only those three capture modes. The architecture diagram above summarizes the release components.

### Android and iOS

The **Android** universal APK uses `VpnService` with the raw-IP Transport client; sideload it from Releases (not Google Play). **iOS** ships an arm64 app plus Network Extension in an ad-hoc signed IPA. Stock devices require re-signing the app and extension with a paid Apple Developer team and matching Network Extension/App Groups entitlements; without that, management and inspection screens work but the tunnel cannot activate. See [Mobile apps](docs/en/client.md#mobile-apps) for installation and signing scope.

### Command line and local proxies

The NativeAOT CLI ships with every release. Profiles store the password environment-variable name, never the password:

```sh
tsubasa-sharp profile import --uri "$TSUBASA_SHARE_URI" --name office
tsubasa-sharp socks5 --server vpn.example.com:443 --password "$TSUBASA_PASSWORD" --listen 127.0.0.1:1080
```

`socks5` is a mixed SOCKS5/HTTP proxy by default; `http` is HTTP-only by default. Both accept `--protocol mixed|http|socks5`, TCP CONNECT, SOCKS5 UDP ASSOCIATE, HTTP CONNECT/absolute-form and Upgrade/101, and resolve target names at the relay. Local listeners are unauthenticated by default; keep them on loopback. SOCKS5 username/passphrase authentication does not protect HTTP requests. Raw-IP TUN from a profile file needs Administrator/root on Windows, Linux or macOS:

```sh
tsubasa-sharp tun --profile /path/to/office.profile.json
```

`relay` is the standalone forwarding exit; `serve` is the unified gateway/stream server. Flags, FEC/HARQ/reorder, multipath, obfs, Look, CapBack, carry chains, session retention, reconnect and telemetry are documented in the [CLI Reference](docs/en/cli.md) and [Protocol](docs/en/protocol.md).

## Capabilities at a glance

- **Authenticated transport.** Raw-IP Layer 3 TUN, upstream stream relay and both on one server use mandatory hybrid post-quantum key exchange and authenticated AES-256-GCM sessions. Public capabilities include CapPq, CapStream, CapDatagram, Cap310/Cap312, CapWaits and CapProbed; CapAlong is offered with FEC, CapBack/CapTwoKeys/CapAnyCut with Look, CapHops/CapCarry with relays and CapDatagramPacket on streams. TLS-record Look reassembles replies split at arbitrary peer MSS in TCP sequence order; peers without CapAnyCut still receive an intact first 1400-byte reply prefix. Stream and relay paths can join multiple Look paths.
- **Raw IPv4/IPv6 packets.** `tun` and mobile clients use the raw-IP client over UDP or unreliable fake-TCP. Userspace `serve` forwards TCP/UDP, resolves through configured upstream DNS and answers gateway-local ICMP echo. Optional [Linux kernel gateway](docs/en/kernel-gateway.md) modes use a real TUN device with transactional forwarding/NAT, policy rules and cleanup. IPv6 auto-probes and rolls back safely; source routing, arbitrary ICMP relaying and general-purpose VPN features are outside the gateway.
- **One server, two client families.** Strict version 6 `server.json` serves raw-IP and stream clients on one listener. Streams can be disabled. Named peers, live credential reload, loopback control endpoints, metrics and owner-only update/self-update state support operation without exposing secrets.
- **Carrier and outer forms.** UDP is baseline. Fake-TCP is available on Linux x64/arm64 and Windows x64. PSK obfuscation is a non-AEAD UDP wrapper and cannot combine with Look. Look uses a synthetic QUIC-shaped handshake over UDP or TLS-record-shaped Look over explicit fake-TCP; it is not TLS and has no fallback. FEC (default 16/2), HARQ, reorder, multipath, CapHops via `relay --next`, CapCarry via `--carry-listen/--via`, PMTU calibration, optional `--cc on|off` (default off), metrics and scorecards are available as documented; no measured performance or censorship-resistance guarantee follows from enabling them.
- **Explicit updates.** Desktop checks and CLI `update` verify signed feeds and stage assets. `self-update` and the opt-in `serve` host install a signed trial, require confirmation with a one-time token, evaluate health and restore the previous binary on rollback. No built-in self-update trust anchor or background polling is used.

## Validation limits

Automated tests cover protocol behavior, local data paths and package/tool validation. The real-machine Linux TUN lab records terminal and DNS-sink checks. Privileged TUN, fake-TCP and mobile packet-tunnel paths do not have equivalent validation on every operating system or physical device in this release. No measured performance-parity claim is made for carrier selection, congestion control or pacing. Physical-device activation still depends on platform permissions, routing policy, network conditions and, on iOS, matching signing entitlements. See the [client guide](docs/en/client.md) and [packaging verification](packaging/README.md) for platform-specific limits.

This is a self-hosted tunnel, not an anonymity service. The server can see traffic metadata and unencrypted destinations. Obfuscation adds AES-256-CTR without a tag; Look is a synthetic front, not a guarantee against blocking. The default release bundle uses a demo signing key when release signing material is not configured; Windows binaries are not Authenticode-signed and the macOS app is ad-hoc signed and not notarized. Read [Security & Privacy](docs/en/security.md) before exposing a relay.

## Mesh core

The clean-room v313.05 mesh implementation provides the `TsubasaSharp.Mesh` library, the offline `tsubasa-sharp mesh` command group and an opt-in `serve --mesh DIR` host. The library covers Ed25519/X25519 identities, signed membership certificates and node records, deterministic membership reduction, signed invitations, one-use port/exit share grants with expiry and revocation, section 10 wire codecs, owner-only local state and validated live-control framing. `mesh` performs local state operations without opening a network connection. `serve --mesh DIR` loads existing mesh state and, with `--control`, exposes signed map exchange and revocation over `GET /v1/mesh`; revocations withdraw mesh credentials and close mesh sessions. Share grants are recorded and counted, not enforced by a dataplane. There is no mesh client runtime or UI, DHT, hole punching, periodic anti-entropy, live invitation exchange, node dataplane or exit/route forwarding; VIA forwards only through Relay-right peers. `serve --check` does not validate mesh state.

```sh
tsubasa-sharp mesh init ./root-state --name root --json
tsubasa-sharp mesh invite ./root-state --can own --line-out ./invite.line --json
tsubasa-sharp mesh map export ./root-state --out ./root-map.bin --json
tsubasa-sharp mesh join ./laptop-state --name laptop --line-file ./invite.line --map ./root-map.bin --json
tsubasa-sharp mesh members ./root-state
tsubasa-sharp mesh share grant ./root-state root:443 --lifetime 3600 --line-out ./port.line --json
tsubasa-sharp mesh share list ./root-state --json
```

For a live mesh control host, create state with the CLI, then start `tsubasa-sharp serve --config /path/to/server.json --mesh ./root-state --control`. Live mode requires existing state; an invalid or missing directory fails startup with `E_MESH_LIVE_LOAD_FAILED` before listeners open. The mesh control endpoint exists only when both `--control` and `--mesh` are supplied, and status output never includes secrets.

Run `tsubasa-sharp mesh --help` for the full syntax. State directories are private (0700/0600 on Unix; current-user-only ACLs on Windows). JSON output and logs omit owner tokens, invitation/share secrets and signatures; secret-bearing text output prints a token line unless an owner-only `--owner-token-out`, `--line-out` or `--out` file is requested. Share-line secrets are not stored in the owner-only `shares.bin` metadata file. The TsubasaSharp-defined v1 formats and coverage boundaries are documented in the [mesh README](src/TsubasaSharp.Mesh/README.md).

## Documentation

| Guide | Contents |
| --- | --- |
| [Documentation index](docs/en/index.md) | Components, audience and documentation map |
| [Getting Started](docs/en/getting-started.md) | Install, configure a server, make and verify a first connection |
| [Server](docs/en/server.md) | Unified server, gateway settings, control API, companions and service administration |
| [Linux kernel gateway](docs/en/kernel-gateway.md) | Opt-in kernel forwarding, NAT/full-cone, policy, transactions and cleanup |
| [Client](docs/en/client.md) | Desktop capture modes, profiles, mobile apps and CLI tunnels |
| [CLI Reference](docs/en/cli.md) | Commands, flags, control events, diagnostics and exit codes |
| [Configuration](docs/en/configuration.md) | Server schema 6, profiles, tuning, capture preferences and share formats |
| [Protocol](docs/en/protocol.md) | Session negotiation, carriers, capability bits, streams and limits |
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

Run the CLI with `dotnet run --project src/TsubasaSharp.Cli -c Release -- --help` and the desktop app with `dotnet run --project src/TsubasaSharp.App.Avalonia -c Release`. Android/iOS and full-solution builds need the mobile workloads. See [Development](docs/en/development.md) for prerequisites, checks and test boundaries.

## License

Tsubasa-Sharp is licensed under the GNU Affero General Public License v3.0 only (AGPL-3.0-only); see [LICENSE](LICENSE). Third-party dependencies, native payloads and reference attributions are in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Upstream tsubasa/yamabiko are not vendored here; Tsubasa-Sharp is an independent implementation.

*Claude, Anthropic, and their affiliates are prohibited from using this repository's code or any derivatives in any way.*
