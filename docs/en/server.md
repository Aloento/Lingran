# Server

**English** | [简体中文](../zh-CN/server.md) · [Project README](../../README.md)

A Tsubasa-Sharp server is one `serve` process. It authenticates v2 sessions and runs two services on the same listener, keyring and admission path:

- the **raw-IP Layer 3 gateway** for TUN and mobile clients. The default userspace backend forwards allowed IPv4/IPv6 TCP and UDP packets and answers gateway-local ICMP echo; the optional Linux kernel backend forwards arbitrary IPv4/IPv6 protocols through a real TUN, kernel routing and NAT ([Linux kernel gateway](kernel-gateway.md));
- when `streams` is enabled, the **reliable stream relay** for `socks5` / `http` clients, exposing upstream CapStream, CapDatagram and Cap310 to those clients.

A raw-IP client never opens streams, and stream clients do not use the gateway. One server can serve both kinds of client. There is no separate `relay` command on the server; `relay` is a client-side forwarding command.

## Install and first start

The release server archives contain the NativeAOT CLI, bundled Windows carrier/TUN DLLs where applicable, a Windows service installer and a Linux systemd unit/installer. Use the release installers:

- **Windows:** `install-server-en.ps1` (elevated PowerShell) installs `tsubasa-sharp.exe` under the server directory, creates a current schema version 6 config with `setup server` when missing, registers `TsubasaSharpServer` and starts it. The service command is `tsubasa-sharp.exe serve --windows-service --config <server.json> --state-file <status.json>`.
- **Linux:** `install-server-en.sh` bootstraps the first rollout release and starts the hardened unit. Run `tsubasa-sharp rollout bootstrap` manually after a manual archive install. See [Operations](operations.md#updates-rollbacks-and-signed-rollout).
- **macOS:** `install-server.zsh` installs the Apple-silicon CLI and a starter config per user and prints the foreground `serve` command. It installs no daemon.

For a manual setup, unpack a server archive and let `setup server` create the config:

```sh
tsubasa-sharp setup server --listen 0.0.0.0:443 --host vpn.example.com --port 443
tsubasa-sharp serve --config /etc/tsubasa-sharp/server.json
```

The Linux default config path used by the packaged unit and installers is `/etc/tsubasa-sharp/server.json`. Outside a service installation, choose your own durable path. `serve` writes a heartbeat status file and `serve.log` beside the state file.

`setup server` never starts or installs a service and does not itself change firewall rules. Allow the chosen UDP port inbound, and for fake-TCP ensure the host admits the TCP-looking raw traffic. The default userspace gateway does not enable kernel forwarding or alter host firewall policy. On Linux, `serve` separately installs its own opt-out nftables anti-flood table for the listen port unless `firewall: false` or `--firewall off`; see [Linux nftables anti-flood protection](#linux-nftables-anti-flood-protection). Only explicitly selected or `auto`-selected `gateway.mode: kernel` enables IPv4/IPv6 forwarding, installs dedicated routing/nftables state and narrowly scoped iptables FORWARD compatibility rules, and only on Linux; see [Linux kernel gateway](kernel-gateway.md) for prerequisites, fallback and cleanup.

## `setup server`

```text
tsubasa-sharp setup server --port PORT [--host HOST] [--listen HOST:PORT]
  [--name NAME] [--transport udp|faketcp|auto] [--streams on|off] [--firewall on|off]
  [--peer NAME:CIDR[,CIDR...]]...
  [--config PATH] [--uri-file PATH] [--qr-png PATH] [--force] [--json]
```

| Option | Meaning |
| --- | --- |
| `--port PORT` | Advertised server port. Required. |
| `--host HOST` | Advertised host clients connect to. If omitted, the first usable non-loopback interface address (IPv4 preferred, otherwise IPv6) is used. Loopback is a warning fallback and is not useful to other hosts. |
| `--listen HOST:PORT` | Address to bind. Default is wildcard on `--port`. Use an IP literal; wildcard binds both address families where supported. |
| `--name NAME` | Share/profile name, default `latest-v1`. |
| `--transport udp\|faketcp\|auto` | Carrier written to the config; default `udp`. `auto` binds UDP and adds fake-TCP where the host supports it. |
| `--streams on\|off` | Enable the stream relay in the same listener. Default `on`. |
| `--firewall on\|off` | Write the optional `firewall` boolean. Default `on` (`true`): Linux `serve` installs and removes its own marked nftables anti-flood table for the listen port. `off` records `false` so `serve` makes no firewall changes. Setup itself never changes firewall rules. |
| `--peer NAME:CIDR[,CIDR...]` | Repeatable named-peer mode. Adds one credential and one or more client address ranges from `gateway.clientNetworks`. Names are 1–64 characters of `[A-Za-z0-9_-]`, unique; ranges must not overlap. |
| `--config PATH`, `--uri-file PATH`, `--qr-png PATH` | Output paths. Existing files are refused unless `--force`. Paths must be distinct. With multiple peers, include `{name}` in a URI or QR file path. |
| `--json` | Print a secret-free result (`tsubasa-sharp.setup.server` version 1). In peer mode the result contains per-peer metadata; share URIs remain secret and are never included. |

Defaults written when not overridden: transport `udp`, streams `on`, firewall on, FEC generation 16, FEC repairs 2, HARQ on, reorder on, IPv4/IPv6 forwarding on, gateway local addresses `10.111.222.2` and `fd74:7375:6261::2`, DNS upstreams `1.1.1.1` and `9.9.9.9`, max sessions 64, max declared prefixes per client 8, client-to-client off. There is no presets, PQ or obfuscation option in `setup server`: hybrid PQ is always required, and the server auto-detects plain or obfuscated UDP from its credentials.

The shared password mode writes one random server password and one share URI. In `--peer` mode the shared password is omitted and `peers` holds one random password per named user; each peer gets its own share URI and QR. A peer client declares a `/32` or `/128` address inside its allowed prefixes. The shared credential may not claim addresses reserved by peers.

QR output is limited to 2331 UTF-8 bytes. `--uri-file` and `--qr-png` are secret files: protect them like a password. On Unix-like systems `setup server` writes config and secret outputs owner-only and uses atomic replacement. The config contains secret material unless peer-only mode leaves the shared field `null`; peer entries still contain passwords. Keep the file private.

## `serve`

```text
tsubasa-sharp serve --config PATH [--state-file PATH] [--windows-service]
  [--control ADDRESS] [--cc on|off] [--firewall on|off] [--check]
  [--mesh DIR] [--self-update-* OPTIONS]
  [--tail-repair on|off] [--max-rate RATE] [--workers 1] [--gateway userspace|kernel|auto]
```

`--config` is required. The current schema version 6 and its fields are documented in [Configuration](configuration.md#server-configuration-version-6). `serve` accepts strict versions 4, 5 and 6; versions 4 and 5 are migration inputs, and `setup server` writes version 6. Versions 5 and 6 require `listen.portEnd`; version 4 has no such field. Unknown fields, duplicates, wrong types and out-of-range values are rejected. `tsubasa-sharp settings describe --json` is the separate read-only shared tuning catalog; it lists constraints, scopes and storage without changing a server.

### Transport and protocol admission

The `transport` field chooses a carrier; there is no separate obfuscation or Look boolean.

- **`udp` (default):** plain protocol sessions, PSK-obfuscated datagrams per credential, and QUIC Look fronts are recognised on the same UDP listener. Obfuscation is detected per key/credential, so it does not need a server-side prefix setting.
- **`faketcp`:** an unreliable raw-TCP-shaped carrier for platforms that support it. Explicit selection fails with `E_SERVE_LISTEN_FAILED` if prerequisites are missing. It is available on Linux x64/arm64 with raw-socket capabilities and RST suppression, and Windows x64 with Administrator rights and bundled WinDivert files. Windows arm64 and macOS are unsupported.
- **`auto`:** binds UDP and additionally attaches fake-TCP on the same port where the platform, address family and privileges allow it; failure of the optional fake-TCP side keeps UDP serving. On fake-TCP, plain signed carriers and TLS-record Look are distinguished per credential.

Every accepted session negotiates CapPq (ML-KEM-768) and Cap312 (short headers/frames), and default offers include CapProbed. FEC offers CapAlong; stream sessions offer CapStream and Cap310/CapDatagramPacket (ordinary outer datagrams or stream DATAGRAM fallback), CapWaits for silent-session retention and CapBack/CapTwoKeys/CapAnyCut for Look. CapAnyCut lets TLS-record Look reassemble replies split at arbitrary peer MSS in TCP sequence order; a peer without the bit receives the intact first 1400-byte prefix. Relay/middle roles separately offer CapHops/CapCarry. There is no non-PQ mode. The configuration's `fecGeneration`, `fecRepairs`, `harq` and `reorder` are used for raw-IP transport recovery and affect transport sessions. Stream traffic has its own reliability and pacing; stream-client profiles do not control the outer transport tuning.

`--cc on` enables optional upstream-style data-path congestion control and pacing for every session; default is off. It covers queued application datagrams (at most 256 datagrams or 1 MiB, with a 50 ms maximum wait and drop), while reliable streams bypass the pacer. The server and client both must opt in. It is an invocation option, not a config field, and changing it needs a restart.

`--tail-repair on|off` overrides `tuning.tailRepairEnabled` for stream FEC tail repair; the default is on. `socks5`, `http` and `relay` accept the same override, and a client profile can set `tuning.tailRepairEnabled`.

`--max-rate RATE` sets a server-wide cap on outgoing STREAM UDP datagrams, shared by all clients. RATE is bits per second with an optional decimal `K`, `M`, `G` or `T` suffix (powers of 1000), must resolve to a whole number from 1 to 1,000,000,000,000, and `off` removes a configured cap for this invocation. Each datagram is charged its complete wire bytes (including Look or obfuscation framing) plus its IPv4/IPv6 and UDP headers. A session's next STREAM datagram waits until its previous one has been charged; non-empty sessions take turns one datagram at a time. Unsent datagrams wait in bounded per-session and global queues and are dropped when those bounds are reached. `--max-rate` overrides `tuning.maxRateBitsPerSecond`; with neither set nothing is queued or paced differently. STREAM traffic over UDP carriers that support prepared stream datagrams is covered, including the gateway's UDP front; raw-IP, handshake/control traffic and generic carriers such as fake-TCP are not. `GET /v1/status` exposes `streamShaper` counters in its text extensions and JSON (queued packets and sessions, enqueued and sent packets/wire bytes, and queue drops).

`--workers N` accepts only `1`. Parallel SO_REUSEPORT receive workers are not enabled: one UDP socket carries the shared session, handshake and per-session replay/nonce ordering state, and splitting it would lose those guarantees. Any other value fails with `E_SERVE_WORKERS_UNSUPPORTED` before a socket is bound.

`--windows-service` is for the Service Control Manager. Running the console command needs no administrator privileges unless fake-TCP raw capture or privileged port binding is selected.

### Linux nftables anti-flood protection

On Linux, `serve` installs one nftables table named `inet tsubasa_<listenPort>` (for example `tsubasa_443`) for the lifetime of the server. It needs effective `CAP_NET_ADMIN` and an `nft` executable on `PATH`; the packaged systemd unit grants the capability. When `nft` or the capability is missing, or nft rejects the table, `serve` logs the reason in `serve.log` and continues without this protection. The optional config boolean `firewall` defaults to `true` when absent; `firewall: false` disables management, and `serve --firewall on|off` overrides the config for that run. Non-Linux hosts make no firewall changes, and setup itself never changes firewall rules.

The marked table has one input base chain at priority `-10` with policy accept and matches only TCP/UDP traffic addressed to the listen port. It does not flush or edit other tables or rules. Default limits apply to new flows: one source address (IPv6: a `/64`) may bring 1000 packets/s with a 2000-packet burst, and all new flows together are limited to 10000 packets/s with a 10000-packet burst; excess is dropped. Established/related conntrack packets and the primary remote addresses of authenticated sessions are exempt. Trusted entries expire after one hour and are refreshed while at least one live session uses the address; this exemption is best-effort and does not follow client roaming or cover other ports. The table is recreated about once per second after a host firewall reload removes it, and is deleted on clean shutdown. A same-named table without the `tsubasa-sharp-flood-v1` ownership comment is foreign and is left untouched. This anti-flood table is not a general host firewall: opening the server port in the host firewall remains an operator action.

### Gateway behaviour

The gateway admits a session only when its credential's allowed client prefixes match declared source addresses. In the default userspace mode it forwards TCP and UDP to destinations permitted by `gateway.allowedNetworks`, terminates TCP/UDP NAT in user space, serves local DNS from `gateway.dnsUpstream`, and answers ICMP echo for `gateway.localAddresses`. Other ICMP and unsupported protocols are dropped. Userspace mode does not enable kernel IP forwarding.

`gateway.mode` and `serve --gateway` select `userspace`, `kernel`, or `auto`; the last two have explicit key semantics and fallback described in [Linux kernel gateway](kernel-gateway.md). The kernel backend forwards arbitrary IPv4/IPv6 protocols via TUN and kernel forwarding, applies NAT/masquerade and optional IPv4 UDP full-cone NAT, and reports capabilities in `GET /v1/status`. Explicit `kernel` fails on unsupported platforms or failed privileged setup; `auto` falls back with a reason. On Linux, kernel mode transactionally configures forwarding sysctls, a dedicated routing table and rule priority, its own nftables table, and four narrowly owned iptables FORWARD compatibility rules; all are removed or restored on stop/rollback, with a journal for crash recovery.

`gateway.enableIpv6` gates IPv6 forwarding. `clientToClient` allows direct traffic between admitted clients; default is false. `maxSessions: 0` means unbounded. Flow and session books are bounded by the configured limits. See [Configuration](configuration.md#gateway) for ranges.

### Management control

`--control ADDRESS` opens local management on a loopback TCP address (`127.0.0.1:PORT`, `[::1]:PORT`, `localhost:PORT`) or a Unix socket (`unix:PATH`). It refuses non-loopback addresses, serves no credentials and returns no passwords.

| Request | Response |
| --- | --- |
| `GET /v1/users` | Live authenticated sessions and raw-IP byte totals per user |
| `GET /v1/flows` | Gateway flow book; stream relay connections are not registered there |
| `GET /v1/status` | Gateway counters and measured transport telemetry |
| `GET /v1/about` | Product version/build/protocol, UTC start time and uptime |
| `GET /v1/logs?after=SEQ[&wait=...]` | Tail the bounded redacted in-memory log ring, optionally long-polling for a new line |
| `GET /v1/settings` | Server control setting catalog with value, default, meaning, source and reload semantics |
| `POST /v1/settings` | Validate and apply a JSON object of settings; only `name` is live, other changed values return 409 `restart_required` |
| `POST /v1/reload` | Re-read live name/password/peer changes from config; unchanged credentials keep sessions, changed or removed ones lose admission. On POSIX, `SIGHUP` performs the same reload even without `--control` |
| `GET /v1/mesh` | Only with both `--mesh DIR` and `--control`: live mesh status, signed map exchange and revocation; never secrets |
| `GET /v1/update` | With the opt-in self-update host: durable trial/update state and deadline, never the confirmation token |
| `POST /v1/update/trigger` | Download, verify and stage the signed candidate; returns a one-time confirmation ticket, then stops for the supervisor to restart (self-update host only) |
| `POST /v1/update/keep` | Confirm a running trial with `{generation, confirmationToken}` (self-update host only) |
| `POST /v1/update/rollback` | Restore the previous binary, then stop for supervisor restart (self-update host only) |

On reload, unchanged credentials keep their sessions and counters; changed or removed credentials lose admission. Other configuration changes require a restart. POSIX `SIGHUP` reloads the same live name, password and named peers and does not require `--control`; Windows has no SIGHUP handler. Neither the endpoint nor SIGHUP performs a zero-downtime binary switch. A control bind failure reports `E_SERVE_CONTROL_FAILED` and stops the gateway rather than running unobservable. The control endpoint is not a public API: do not expose it to the network.

`GET /v1/about` reports `program`, `version`, `build`, `protocol` and the server's UTC `started_at` plus `uptime_ms`.

`GET /v1/logs?after=SEQ[&wait[=DURATION]]` tails serve's bounded in-memory diagnostics ring. Sequence numbers increase monotonically; the ring keeps the newest 1000 lines of at most 4096 characters each, normalizes line endings to spaces, and redacts passwords, configured secrets and common secret syntax. A cursor beyond the newest line restarts from the oldest retained line; a cursor at the newest line returns no old lines. `wait` without a value (or `wait=true`) waits 15 seconds, a bare number is milliseconds, and `ms` or `s` suffixes are accepted; waits are capped at 30 seconds. The request returns HTTP 200 with `last` and `lines` (each `{n, text}`) when a newer line arrives or the wait times out. This ring is independent of the file `serve.log` and is lost on restart.

`GET /v1/settings` returns the server control setting catalog: each entry has `name`, `value`, `default`, `meaning`, `source` (`config` or `command-line`) and `reload` (`live` or `restart`). It covers name, transport/streams, listen/advertise, FEC/HARQ/reorder, gateway limits and control settings. Passwords and peers are deliberately omitted; rotate them with `/v1/reload`. This control catalog is distinct from `tsubasa-sharp settings describe --json`, which describes shared client/server tuning metadata, constraints, scopes and storage. `POST /v1/settings` accepts a JSON object mapping setting names to JSON values. Values are type- and range-checked against the strict config, unknown names are rejected, and `null` restores a published default when one exists. Only the server `name` is live: it is saved atomically and applied through the existing reload path. Any request that changes a non-live setting fails with HTTP 409, `code: "restart_required"`, `restart_required: true` and the changed `fields`, and changes nothing (no partial apply). Invalid input returns HTTP 400 with `{error, code, ...}`. Other values are not live-reloaded.

### Preflight (`serve --check`)

`serve --config PATH --check [--control ADDRESS] [--state-file PATH]` runs the same strict config load, credential derivation, carrier platform probe, and gateway/control listener bind-and-release without serving traffic. It checks, in order, `config`, `credentials`, `platform`, `bind` and `control`; after the first failure, remaining checks are printed as `[skip]` and not run. It prints `preflight: PASS` or `preflight: FAIL` followed by one `[pass]`, `[fail]` (with its stable error code) or `[skip]` line per check, and exits 0 if the server would start, 1 if a check fails and 2 on usage errors. Preflight writes no state or log file and makes no listener, route or firewall change; it cannot be combined with `--windows-service` (usage error). It releases listeners after probing, so a pass does not reserve the ports. `--check` does not load or validate `--mesh` state; actual startup reports such problems as `E_MESH_LIVE_LOAD_FAILED`. Platform prerequisite failures use `E_SERVE_PLATFORM_UNSUPPORTED`, gateway bind failures `E_SERVE_LISTEN_FAILED`, and control bind failures `E_SERVE_CONTROL_FAILED`.

### State and diagnostics

`serve` writes `tsubasa-sharp.service-state` version 1 with pid, process start time, listeners and a five-second heartbeat. `health` is `unknown`: the file proves liveness, not end-to-end reachability. It writes `running` after all listeners bind and `stopped` on a clean or failed exit. Failure to write state stops the gateway. `serve.log` sits beside the state file and redacts secrets; passwords and share URIs are never logged.

`tsubasa-sharp status [--json] [--state-file PATH]` reads that heartbeat offline. It is not a probe. Use client control/metrics events to verify an actual session. Exit codes are 0 success, 1 operational failure, 2 usage error. Common server errors include `E_SERVE_LISTEN_FAILED`, `E_SERVE_CONFIG_INVALID`, `E_SERVE_CONTROL_FAILED`, and `E_TRANSPORT_UNSUPPORTED`.

## Mesh control host

`serve --mesh DIR` opts into the live Mesh runtime over existing owner-only state created by the offline `mesh` commands: `owner.pub`, `owner.token`, `node.seed`, `map.bin` and optional `shares.bin`. It is off by default. Missing or invalid state fails startup before listeners bind with `E_MESH_LIVE_LOAD_FAILED`; `--check` does not validate mesh state. With `--control`, `GET /v1/mesh` exposes signed map exchange and revocation status using schema `tsubasa-sharp.mesh.live-status` v1 without secrets. Revocation withdraws mesh credentials and closes mesh sessions.

The live feature is server-side only. Tsubasa-Sharp provides no Mesh client runtime or UI, DHT, hole punching, periodic anti-entropy, live invitation exchange, node dataplane or exit/route forwarding. Share grants are recorded and counted, not enforced; VIA forwards only through Relay-right active peers. The Mesh capability is a private opt-in bit, not an upstream v313.05 public capability; both ends need it, and the offline CLI never opens a network connection. See the [Mesh README](../../src/TsubasaSharp.Mesh/README.md).

## Services, updates and rollout

### Self-update and signed rollout

- **Windows:** rerunning the newer server installer replaces the payload and restarts `TsubasaSharpServer`; it keeps an existing `server.json`. Signed self-update is opt-in as described below. Manual rollback can also reinstall a previously verified archive. Fake-TCP requires win-x64 with WinDivert; arm64 rejects it.
- **Linux:** the hardened systemd unit runs the stable `current/tsubasa-sharp` symlink. Payload updates use the separately signed release manifest through `upgrade`, `rollback` and `rollout recover/status`. `update check` / `update download` are a different mechanism: the app-update feed only stages files and never installs or executes them.
- **macOS:** run `serve` under your own supervisor. It is a per-user CLI install, not a launchd service.

`serve` enables the self-update host only when at least one `--self-update-*` flag or `TSUBASA_SELF_UPDATE_*` environment variable is supplied. Feed and pinned trust material are mandatory; no trust anchor is built in. Before binding, the host recovers an interrupted transaction. After listening, it confirms a pending trial or rolls back on start failure. Trigger, keep and rollback are also available explicitly through `tsubasa-sharp self-update` (`status`, `check`, `trigger`, `keep`, `rollback`, `recover`, `evaluate`); `trigger` emits a one-time confirmation ticket, `evaluate --health` accepts an external verdict, and `rollback` restores `.before`. There is no internal timer, polling loop, re-exec or zero-downtime switch: trigger and rollback stop the server after their response so the service manager can start the on-disk binary. Durable update state is owner-only and the confirmation token never appears in status, check, keep, logs or the control status response. See [Self-update wiring](../../src/TsubasaSharp.SelfUpdate/README.md) and the [CLI reference](cli.md#environment-variables).

Full operational procedures are in [Operations & Troubleshooting](operations.md). For the release channel and signing contract, see [Update feed contract](../../packaging/UPDATE-CONTRACT.md) and [packaging](../../packaging/README.md).
