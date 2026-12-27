# Client

**English** | [简体中文](../zh-CN/client.md) · [Project README](../../README.md)

Every v0.7.0 client uses the authenticated transport. A desktop or server installation includes the desktop app and `tsubasa-sharp` CLI; Android and iOS ship the shared raw-IP Transport client. The desktop app also has a local server workspace; signed self-update trials are an explicit CLI/server path.

## Desktop app

The Avalonia desktop app is built for Windows x64/arm64, Linux x64/arm64 and macOS arm64. Its pages are:

| Page | Purpose |
| --- | --- |
| **Dashboard** | Select the active node/profile, start or stop the active capture mode, read current status and restore errors, and set launch-only TUN overrides for IPv6 policy, congestion control and a single Via relay |
| **Nodes & profiles** | Create, edit, delete and activate profiles; probe endpoint reachability; import share URIs; export a profile or share |
| **Connections** | Bounded recent per-connection rows, populated **only in proxy capture modes**. It is not a complete list of system traffic |
| **Logs** | Bounded, redacted local diagnostic log |
| **Settings** | Capture mode, proxy protocol, persistent advanced TUN options, language, theme and updates |
| **Server** | Edit a strict v6 server configuration (server/transport settings, named peers, gateway mode and kernel gateway fields, firewall and shared tuning), validate or save it, set launch-only serve overrides, check readiness, and start or stop the local `serve` process with a live state and bounded log view |

Choose **English** or **简体中文** and Light/Dark/System in Settings. An update check is explicit; downloading a verified asset only stages it and never executes or installs it automatically. The Server workspace edits the local server configuration and lifecycle rather than the client profile. It persists gateway mode (`userspace`/`kernel`/`auto`) and kernel gateway fields (interface name, route table, rule priority, journal path and UDP full-cone); its tuning editor also covers shared catalog fields including server tuning and firewall. The separate profile editor persists routes, reconnect policy and supported profile tuning; share-side tuning persistence is not available. For a server start, the workspace can override congestion control, firewall, tail repair, gateway backend, maximum rate and control address without writing those run overrides back to `server.json`. **Check readiness** applies the same overrides to `serve --check` on the saved, unmodified configuration while the local process is stopped or in a failed state; it never starts the server. The desktop has no controls for `--workers`, `--windows-service` or `serve --self-update-*`. The explicit signed `self-update` trial belongs to `tsubasa-sharp self-update` and opt-in `serve --self-update-*`; desktop Settings does not install a trial or provide rollback.

### Capture modes

| Mode | What it does | Notes |
| --- | --- | --- |
| **TUN (Layer 3 VPN)** | Creates an OS TUN device and carries full raw IPv4/IPv6 packets through the Transport | Default on Windows, Linux and macOS. Requires administrator/root; MTU defaults to 1380; IPv6 policy defaults to `auto`, which probes IPv6 and installs leak-blocking routes when it cannot be activated. The Dashboard can override IPv6 policy for one launch |
| **System proxy** | Applies the OS proxy settings to a loopback listener started by the app, restores them on stop | Covers only applications that honour system proxy settings. Windows permits Mixed or HTTP; Linux and macOS require Mixed |
| **Local proxy only** | Starts only a loopback proxy on an OS-assigned random port, shown on the Dashboard | Mixed, HTTP or SOCKS5 protocol; changes no routes or system proxy |

There is no proxy protocol selector for TUN. The desktop proxy listener is unauthenticated and loopback-only; do not forward its port. The app does not configure proxy usernames or passphrases. For TUN, profile-level FEC, HARQ and reorder values come from the profile. Congestion control and IPv6 policy have launch-only overrides on the Dashboard; without an override they use the profile/default behavior, so IPv6 defaults to `auto`.

Advanced TUN settings are collapsed by default and apply to the next TUN start: interface name, MTU 1280–1380 (default 1380), UDP paths 1–16 (default 1), and an optional `wintun.dll` path on Windows. Saving settings while a session is running does not retarget that session; stop, change and start again. Elevation happens when starting TUN: the app requests UAC on Windows, `pkexec` on Linux, or `osascript` on macOS, and preserves the invoking user's configuration directory for the elevated child.

The Dashboard also provides **Tunnel policy for this launch**: IPv6 `auto`/`off`/`require` (default `auto`), congestion control `inherit`/`on`/`off` (default `inherit`), and optional Via host, port and password. These runtime overrides are never written to the profile, `capture.json` or logs and reset when the TUN workspace is recreated. `auto` probes IPv6 and blocks leaks when it is unavailable, `off` disables IPv6, and `require` refuses to start when the probe fails. Via is one final raw-IP relay and cannot be combined with Look, a multi-server profile or a fake-TCP outer hop; enter a hostname or IP literal without brackets and a port from 1 to 65535. Leave the password blank to use `TSUBASA_VIA_PASSWORD`; a non-blank password is passed only through the child process environment, cleared after every start attempt and redacted from logs.

**Readiness and restore.** A start waits for the chosen backend to become ready. A normal stop restores TUN routes/DNS or system proxy via the journal/ledger and reports success only when restoration is confirmed. A failed or interrupted start/stop can leave state needing recovery; use the app's displayed recovery path or `tsubasa-sharp doctor --recovery`. TUN is not a kill switch: if cleanup fails, some traffic may fail or take another route depending on OS policy.

### Profiles

Profiles are files under the per-user application data directory `TsubasaSharp/profiles/<id>.profile.json`, with the active ID in `active-profile`. The CLI and GUI share this catalog. The GUI fields are:

- ID, display name, server host and port;
- password environment-variable name and an optional run-time password entered for the current app session;
- FEC generation 1–256, FEC repairs 0–64, HARQ, reorder;
- optional additional server endpoints (`servers[]`), ordered failover with the primary endpoint first; only one is active at a time and there is no load balancing;
- direct routes (CIDR prefixes, at most 256; the default route applies when none are specified) and reconnect policy: enabled by default, initial delay 1000 ms, max delay 30000 ms, unlimited attempts (`0`), attempt timeout 30000 ms and health-check interval 2000 ms;
- optional shared `tuning` values (transport, MTU calibration, retained sessions, flow-control windows and stream rate/tail repair); secret-free exports and share URIs omit tuning;
- obfuscation prefix (off, random or TLS-record), carrier (auto, UDP only or fake-TCP; in advanced options), optional QUIC Look hostname.

A new profile begins with a starting setup — **Recommended** or **Upstream-compatible** — only while creating it. Current values are written explicitly; later edits never rewrite a profile from a preset. Look cannot be combined with obfuscation and requires a non-fake-TCP carrier. Up to 64 profiles are supported. IDs are 1–40 lowercase letters/digits/hyphens and cannot be reserved Windows device names; invalid files are listed and skipped rather than silently overwritten.

Changes to the active profile take effect at the next session start. The app probes latency by a direct TCP handshake to the server endpoint; that number is not tunnel round-trip time. Profiles never store the password or a password hash. If neither a run-time password nor the referenced environment variable is available, start reports a missing password. Set the named variable in the environment that launches the app when using environment-based credentials.

### Sharing and export

- **Import** accepts a `tsubasa-sharp://v1/share?…` URI, including the embedded connection password. When the ID already exists, choose overwrite/replace or import as a copy with a new ID. Overwriting replaces the stored run-time password; a copy gets its own ID.
- **Export profile** writes the same secret-free JSON or text diagnostic as `share export`/`profile export`: checksummed, but unkeyed SHA-256 is an integrity check, not encryption. It cannot restore the password and is not a working share.
- **Share URI/QR** is secret output. The GUI can generate one only while the share panel is open if a run-time password or environment-derived secret is available; saving it writes the password to the chosen file in plaintext. The URI embeds a generated connection password; treat it like a password.

See [Configuration](configuration.md#client-profile-v1) for the exact profile and export schemas, and [Capture preferences](configuration.md#desktop-capture-preferences) for `capture.json`.

## Command-line TUN

`tsubasa-sharp tun` is the raw-IP Layer 3 client. It captures complete IPv4/IPv6 packets from a real OS TUN adapter. It does not terminate TCP in a user-space stack, does not expose SOCKS5 and does not apply domain rules or fake-IP DNS.

```sh
tsubasa-sharp tun --profile /path/to/TsubasaSharp/profiles/office.profile.json
```

With no overrides, the profile supplies server, password-environment name, carrier, obfuscation and Look. The server hostname is resolved for each connection attempt, preferring IPv4 then IPv6; the chosen address stays fixed for that session and its route is bypassed so the transport does not loop into the TUN device. With reconnect enabled, a failure or address move re-resolves the active endpoint name without reinstalling the TUN device. The password is read from `PasswordEnvironmentVariable`, or from `--password` when supplied; it is stretched with Argon2id to the session PSK. Every session negotiates hybrid ML-PQ; there is no off switch.

Key platform defaults:

- **Interface:** `tsubasa0` on Linux/Windows; a kernel-assigned `utun` on macOS.
- **Addresses:** IPv4 `10.111.222.1/30`; IPv6 `fd74:7375:6261::1/64`. A non-default address requires matching server `localAddresses` and peer ranges.
- **MTU:** 1380 (range 1280–1380 while IPv6 auto/require; 576–1380 only with `--ipv6 off`).
- **DNS:** the gateway peer addresses derived from the client address. No DNS transport flags exist.
- **IPv6:** `--ipv6 auto|off|require` (bare `--ipv6` means auto, the default). `auto` installs IPv6 then sends a gateway-local ICMPv6 echo probe; only a valid reply activates IPv6. On failure it rolls IPv6 back, installs leak-block routes, and continues IPv4 with status `blocked`. `require` fails and restores if no valid reply arrives. `off` installs block routes and never sends IPv6. An IPv6-only server endpoint fails and restores.

`--transport` overrides the profile carrier: `udp`, `faketcp` or `auto`. `auto` prefers UDP, attaches fake-TCP when the platform supports it, switches on measured carrier conditions, tries UDP for half the connect-timeout budget before making fake-TCP primary, and keeps probing. If fake-TCP is unavailable, auto stays UDP. Obfuscation forces UDP. Look uses QUIC-shaped Look over UDP or, with explicit `faketcp`, TLS-record Look. `--paths 1..16` adds local UDP paths for the same endpoint; raw-IP `tun` permits only one path when Look is used and the server must allow UDP. Proxy streams can join extra Look paths as Back flows with CapBack; see Local proxies below.

FEC overrides: `--fec auto|off` (auto uses the profile), `--fec-generation`, `--fec-repairs`, `--fec-flush-ms`, and paired `--harq`, `--reorder`, `--reorder-hold-ms`, `--reorder-depth`. Values above 64 repairs are rejected. Setting FEC/HARQ/reorder is meaningful for the raw-IP transport only. `--cc on` opts into optional congestion control and pacing. `--report 30s|5m` prints a periodic path scorecard (default 30s; `0` disables; stderr).

### Observation and recovery

- `--control` writes NDJSON to stdout: `ready` (interface, ipv6/status, mtu, backend, transport, active paths, front, server), `stats` every 500 ms (bytes/packets up/down, dropped packets, IPv6-blocked packets, active connections/paths, carrier/delivery/loss/RTT fields) and `stopped`. Logs go to stderr.
- `--metrics 127.0.0.1:PORT` or `--metrics unix:PATH` serves JSON at `/`, Prometheus text at `/metrics`, `/healthz` and `/readyz`. Keep it loopback/local.
- `--journal PATH` selects the restore journal (default platform path). Do not delete a journal to hide a failed restore; stop cleanly or let the next start recover it. `doctor --recovery` inspects pending TUN journals and system-proxy ledgers.
- `--run-seconds 1..86400`, `--stop-on-stdin-eof`, interface/MTU/address overrides, `--wintun-dll`, and `--linux-dns-backend resolvectl|resolvconf` are available for services and testing.

**Requirements.** Linux needs root or `CAP_NET_ADMIN` plus `iproute2` and `resolvectl`/`resolvconf` as applicable. macOS needs root or the proper entitlement and uses system networking tools. Windows needs Administrator and the bundled Wintun driver (or an explicit `--wintun-dll` path). Fake-TCP additionally needs Linux raw-socket capabilities and RST suppression, or Windows x64 Administrator/WinDivert. See [CLI Reference](cli.md#tun) for every option, and [Protocol](protocol.md#raw-ip-layer-3-tun) for the data path.

## Local proxies

`socks5` is a mixed SOCKS5/HTTP listener by default on `127.0.0.1:1080`. It accepts SOCKS5 CONNECT with IPv4, IPv6 or domain targets and UDP ASSOCIATE (FRAG=0; IPv4/IPv6/domain when the relay offers UDP relay). SOCKS5 BIND is refused. HTTP requests can use CONNECT or absolute-form forwarding, with keep-alive, chunked bodies, interim responses, HEAD, and Upgrade/101. Target hostnames are resolved at the relay, not locally. The proxy does not intercept TLS.

`http` is the HTTP-only command; with a profile it defaults to `127.0.0.1:8080`. Both commands use the reliable stream path (TCP targets and `udp:` stream datagrams) over a UDP or fake-TCP carrier. They require hybrid PQ and a CapStream-capable server; a `serve` with `streams` enabled provides it. Profiles supply server, carrier, Look and obfuscation, while profile FEC/HARQ/reorder fields are ignored with a warning. A profile with a Look name still works only under Look rules; profile routes and reconnect policy remain client-side TUN settings and do not apply to local proxies.

`--protocol mixed|http|socks5` selects the local protocol for either command (`socks5` defaults to mixed, `http` to HTTP-only). Proxy-level authentication is available only for SOCKS5, using `--proxy-username` and `--proxy-passphrase` (RFC 1929); HTTP proxy requests stay unauthenticated. Keep listeners on loopback unless you add a firewall and accept the risk; non-loopback binds warn. There is no Unix socket listener for the proxy. `socks5 --system-proxy` applies the bound listener to OS proxy settings and restores it on exit or failure; `http --system-proxy` is allowed only where the platform supports an HTTP-only system proxy role.

`tsubasa-sharp relay --listen HOST:PORT --server HOST:PORT` runs a local forwarding entry that connects through another relay. It is not a proxy; its listening side expects a compatible session endpoint (for example another relay/client). The CLI reference documents `relay --next`, `--carry-listen`, `socks5/http --via`, `--paths` and `--hops`.

## Mobile apps

- **Android:** a universal APK for arm64-v8a and x86_64. It uses Android `VpnService` with `LatestRawIpTunnelClient` over the Transport. It is not distributed through Google Play; sideload the release APK. Automated tests do not validate physical-device VPN behaviour; use a device in your target environment to verify it.
- **iOS:** an arm64 app with a Packet Tunnel extension using the raw-IP client. The ad-hoc/self-signed IPA cannot activate Network Extensions on a stock device. Actual tunnel use requires re-signing the app **and** extension with a paid Apple Developer team and matching Network Extensions/App Groups entitlements. Without that, profile management and inspection work but the tunnel does not. A separately signed IPA is produced only when all optional Apple signing secrets are configured. Physical-device runtime validation depends on the target device and signing setup and is not supplied by unit tests.

Neither mobile app includes a store update mechanism or runs the desktop app upgrader. See [packaging](../../packaging/README.md#android-and-ios) for artifacts and signing evidence.
