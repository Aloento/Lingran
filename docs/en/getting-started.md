# Getting Started

**English** | [简体中文](../zh-CN/getting-started.md) · [Project README](../../README.md)

This walkthrough uses release **0.7.0** examples. You need a host reachable by clients for the server and a supported desktop or command-line client. Pick a UDP port you control, such as `443`, and allow it through the host firewall and NAT; installers do not change firewall rules.

## 1. Install

Golden path: download the latest stable release from [GitHub Releases](https://github.com/Aloento/Tsubasa-Sharp/releases/latest), or use the one-click bootstrap for your platform. Each bootstrap downloads the release, verifies its SHA-256 checksums, and runs the bundled installer. The scripts are tested with static checks and local fixtures, not on every live platform.

Desktop (per-user):

```powershell
irm https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.ps1 | iex
```

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.sh | bash
```

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install.zsh | zsh
```

Server: on Windows run this in an already-elevated PowerShell; on Linux use `sudo`; the macOS script installs an Apple-silicon CLI and starter config per user without a daemon.

```powershell
irm https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.ps1 | iex
```

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server-en.sh | sudo bash
```

```sh
curl -fsSL https://github.com/Aloento/Tsubasa-Sharp/releases/latest/download/install-server.zsh | zsh
```

To pin 0.7.0, put `TSUBASA_VERSION=0.7.0` in the shell-side environment before the script (for example `… | sudo TSUBASA_VERSION=0.7.0 bash`; exclude the leading `v`). In PowerShell set `$env:TSUBASA_VERSION = '0.7.0'` first. Downloaded copies accept `--version` / `-Version`. Manual archives and their checksums are on the same release page; see [Server](server.md) and [Client](client.md).

## 2. Prepare the server

`setup server` writes a strict version 6 configuration, a share URI containing a generated password, and optionally a QR image. It does not start or install a service.

```sh
tsubasa-sharp setup server --host vpn.example.com --port 443
tsubasa-sharp serve --config /etc/tsubasa-sharp/server.json
```

The generated configuration uses name `latest-v1`, transport `udp`, streams `on`, FEC generation 16 with 2 repairs, HARQ and reorder on, and the gateway defaults shown in [Configuration](configuration.md#generated-server-defaults). IPv4 and IPv6 forwarding are enabled on the gateway. Allow UDP 443 to the host.

For several users, give each a named peer with its own credential and client address range:

```sh
tsubasa-sharp setup server --host vpn.example.com --port 443 \
  --peer alice:10.111.222.10/32 --peer bob:10.111.222.11/32
```

In peer mode the shared password is omitted and each peer gets a separate share URI/QR. Add `{name}` to `--uri-file` or `--qr-png` paths when generating files for multiple peers. `--transport auto` additionally enables fake-TCP where the host supports it; `--transport faketcp` requires it. `--streams off` makes the gateway raw-IP only.

On Windows, the server installer creates the `TsubasaSharpServer` service that runs `serve --windows-service` and passes the config and state paths; on Linux, `install-server-en.sh` bootstraps a rollout release and starts the hardened systemd unit. See [Server](server.md).

## 3. Connect a desktop client

Open the app. Under **Nodes & profiles**, import the share URI (it includes the connection password) or create a profile. A profile stores the name of a password environment variable, not the password; if a password is needed at run time, enter it in the app for that session. Changes to the active profile take effect on the next start.

On **Dashboard**, choose a capture mode in **Settings**:

1. **TUN (Layer 3 VPN)** — default and recommended. Starts after elevation (administrator/root). The app captures raw IPv4/IPv6 packets and sends them to the server gateway. MTU defaults to 1380; advanced TUN options also let you set the interface name, UDP path count and, on Windows, a Wintun DLL path. The Dashboard also offers launch-only overrides for IPv6 policy, congestion control and a Via relay; they do not change the profile or persistent capture preferences.
2. **System proxy** — configures the operating system proxy and restores it on stop. It reaches only applications that honour system proxy settings.
3. **Local proxy only** — exposes a loopback proxy with a random port chosen at each start. Use **Mixed**, **HTTP** or **SOCKS5** protocol in this mode.

Press **Start**. Then open a site in a normal application. **Connections** shows recent per-connection rows for proxy modes only; use the server status and CLI telemetry for real byte and transport information. **Logs** and **Settings → Updates** are described in [Client](client.md).

## 4. Or use the CLI

Profiles are shared by the GUI and CLI. A profile file stores a password environment-variable name; set that variable in the process environment to the connection password, then point the command at the profile file.

```sh
tsubasa-sharp profile import --uri 'tsubasa-sharp://v1/share?...' --id office
tsubasa-sharp tun --profile /path/to/TsubasaSharp/profiles/office.profile.json
```

For a local proxy instead of a TUN interface:

```sh
tsubasa-sharp socks5 --profile /path/to/TsubasaSharp/profiles/office.profile.json --listen 127.0.0.1:1080
```

Point a SOCKS5-capable application at `127.0.0.1:1080`; a mixed listener also accepts HTTP CONNECT and ordinary HTTP proxy requests. Keep a non-authenticated listener on loopback. The proxy's `--protocol` can select `mixed`, `http` or `socks5`; SOCKS5 username/password authentication uses `--proxy-username` and `--proxy-passphrase`. `--http` is an alias-free separate `http` command.

A minimal manual share import can also pass the server directly: `tsubasa-sharp socks5 --server HOST:PORT --password …`, but prefer the profile flow or supply the secret from your own environment; do not put real credentials in shell history.

## 5. Verify

- Server: `tsubasa-sharp doctor`, then `tsubasa-sharp status --json` after `serve` is running. Service installs write a heartbeat state file every five seconds.
- TUN: run with `--control` for NDJSON `ready`, `stats` and `stopped` events, or `--metrics 127.0.0.1:PORT` for JSON and Prometheus output. The ready event reports transport, IPv6 state and active paths.
- Proxy: check the local listener and, with `--control`, the `ready` event. Logs go to stderr.
- Desktop: confirm the selected capture mode becomes active and restored when stopped. On a normal stop the TUN routes/DNS and system proxy are restored from their journals.

If a session fails, compare the client profile with the server: same password, same outer obfuscation style, compatible carrier and Look mode. Every current session requires hybrid post-quantum key exchange; there is no off switch. Next steps: [Server](server.md), [Client](client.md), [Operations & Troubleshooting](operations.md).
