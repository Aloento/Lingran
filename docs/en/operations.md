# Operations & Troubleshooting

**English** | [简体中文](../zh-CN/operations.md) · [Project README](../../README.md)

This page covers running v0.7.0: diagnostics, local observability, restore procedures and validation limits. Command syntax is summarized in [CLI Reference](cli.md); exact options are available from `tsubasa-sharp <command> --help`.

## First checks

```bash
tsubasa-sharp --version
tsubasa-sharp doctor --json
tsubasa-sharp status --json
```

`status` is a local snapshot (no network connection); use `doctor` for environment checks. `doctor --check` performs active checks, and `--listen HOST:PORT --transport udp|tcp` checks a local listener/socket. Neither command should print a password or share URI; redact hostnames and addresses before sharing JSON.

Exit codes are `0` success, `1` operational/restore failure and `2` usage/config failure. Error codes are more useful than message text. Typical areas: missing/invalid profile or environment variable, strict server-config rejection, unsupported carrier/platform, bind/permission denial, Look/obfs conflict, failed routing/DNS install or a signature/checksum failure. Keep stderr, the command and features used.

## TUN

**Must-read boundaries.** TUN installs routes and DNS on the host and needs Administrator/root. The desktop capture choices are TUN, System proxy and Local proxy. IPv4 TCP/UDP/ICMP is carried as raw IP through the Transport; optional IPv6 `auto` probes the gateway-local IPv6 echo. `auto` failure rolls back IPv6 and installs leak-block routes while IPv4 continues; `require` fails the tunnel instead and restores; `off` installs IPv6 leak blocks without an IPv6 address. Defaults are MTU 1380, address `10.111.222.1/30`, IPv6 `fd74:7375:6261::1/64` and interface `tsubasa0` (Linux/Windows), `utun` on macOS.

| Symptom | What to check |
| --- | --- |
| Cannot open adapter/elevation | Run desktop as Administrator or CLI from an elevated shell with required tools; verify TUN driver can load. On Windows packaging, Wintun ships for both x64/arm64. |
| Tunnel starts then reverts | Read the first error. Check MTU range (1280–1380 with IPv6 auto/require, down to 576 with off), interface name collisions, route table/DNS backend. |
| IPv6 auto gives IPv4-only | The local gateway ICMPv6 probe failed and was rolled back by design. Use a reachable `--ipv6-address`, choose `off` deliberately, or diagnose gateway IPv6/enableIpv6 and upstream routing. |
| DNS fails | In TUN mode DNS is configured toward the gateway; server `gateway.dnsUpstream` must resolve names. Check local DNS backend (Linux `--linux-dns-backend resolvectl|resolvconf`); the fallback is not a leak fix. |
| Fake-TCP unavailable | Use UDP, or provide platform support: Linux x64/arm64 raw capabilities and iptables/nftables; Windows x64 Admin + WinDivert. Windows arm64/macOS support only UDP; explicit fake-TCP/conflicting Look fails. |
| Interrupted run | Next start handles a recorded journal; if cleanup failed, follow the error's recovery guidance. Do not delete a pending journal before routes are restored. |

On Linux, install the packaged systemd unit or invoke the CLI with the documented capabilities; the README's server install path is for the server, not desktop TUN. For raw diagnostics, run `tun --control` to stream NDJSON `ready`, `stats` (about every 500 ms) and `stopped` records to stdout. Stats include active/total connections, bytes/packets up/down, IPv6-blocked packets, dropped packets, active paths and carrier counters. Use `--run-seconds N` for a bounded run and `--stop-on-stdin-eof` for supervisor-managed runs.

- `--metrics ADDRESS` (loopback or `unix:PATH`) serves local JSON at `/`, Prometheus text at `/metrics`, plus `/healthz` and `/readyz`. It is not an internet-facing API.
- `--report DURATION` prints a local scorecard (for example `30s` or `5m`; `0` disables); with `--control` it goes to stderr so stdout stays NDJSON. The scorecard is diagnostic: it reports what was measured and does not establish measured performance parity.
- Profile transport FEC/HARQ/reorder values configure the raw-IP transport. `--fec auto|off`, `--fec-repairs`, `--fec-generation`, `--fec-flush-ms`, `--harq on|off`, `--reorder on|off`, reorder hold/depth, keepalive/connect/idle timeouts, carrier, obfs, Look and optional `--cc on|off` are command/config choices where applicable; `--cc on|off` is accepted by `tun`, `serve`, `socks5` and `http` and needs both endpoints enabled. It covers application datagrams: the bounded queue holds at most 256 datagrams or 1 MiB, drops items waiting over 50 ms, and reliable streams bypass the pacer. The raw-IP and relay choices must match the topology.
- Proxy streams carry multiple Look paths; raw-IP `tun` accepts a single Look path. `tsubasa-sharp settings describe --json` reports the shared tuning defaults and bounds.
- If the desktop cannot install a capture change, stop the tunnel and inspect the reported restore error. Closing the window is not a substitute for a clean stop.

## System proxy and local proxy

The desktop System proxy mode and CLI system-proxy commands change OS proxy settings only; they do not alter routes or transparently capture non-cooperating apps. `system-proxy status` shows current state; `system-proxy enable --endpoint HOST:PORT` points eligible apps at the local listener; `disable` restores recorded settings. If the app was interrupted and settings remain, `system-proxy recover` (or `doctor --recovery`) reads the recovery ledger; optional `--data-dir` selects its directory. Do not run recovery while another tunnel owns the settings.

The local server endpoint should be the loopback address of your `socks5` (default `127.0.0.1:1080`, mixed SOCKS5/HTTP by default) or `http` (default `127.0.0.1:8080`, HTTP-only by default) process. SOCKS5 username/passphrase is accepted only by the SOCKS5 protocol; HTTP proxy requests are not covered. Keep these listeners on loopback. SOCKS5 BIND is refused; CONNECT and UDP ASSOCIATE are supported. Absolute-form HTTP, CONNECT and Upgrade/101 work through HTTP; plain HTTP proxy request bodies for CONNECT tunnel to the relay.

## Unified server

`serve` reads strict schema `tsubasa-sharp.server.config` files with `mode: "server"` and version 4, 5 or 6; version 6 is current, version 4 has no `listen.portEnd`, and versions 5 and 6 require it. Versions 4 and 5 are migration inputs. Unknown or misspelled fields fail rather than being ignored. Generated server configuration includes top-level `firewall` and `tuning` objects; both are optional on input and take their defaults when omitted. The default Linux path is `/etc/tsubasa-sharp/server.json`; Windows service uses the configured `program-data` equivalent when no `--config` is supplied by the service wrapper. `--state-file PATH` selects the service-state JSON (schema `tsubasa-sharp.service-state`, version 1): it reports one of the states and a liveness heartbeat every 5 seconds; unknown health is explicit. `--windows-service` runs as the Windows service host entry and should be chosen by the service manager/installer, not an interactive shell.

**Manage locally.** `serve --control ADDRESS` enables a local management server (including reload, optional live mesh status and, with opt-in self-update flags, update actions). ADDRESS must be a loopback host with a port or `unix:PATH`: `127.0.0.1:PORT`, `[::1]:PORT`, `localhost:PORT` or a Unix socket path. It is not authenticated at the HTTP layer; bind only loopback/owner-only socket, and protect the host account. Responses contain no passwords/share URIs but do contain session addresses and counters.

| Endpoint | Method and contents |
| --- | --- |
| `/v1/status` | GET — server counters and telemetry such as transport/session/path/gateway activity |
| `/v1/users` | GET — live authenticated sessions/users and their raw-IP byte totals |
| `/v1/flows` | GET — gateway flow book; proxy stream connections are not registered per flow here |
| `/v1/about` | GET — product version/build/protocol, UTC start time and uptime |
| `/v1/logs` | GET with an `after` cursor and optional `wait` — tail the bounded redacted in-memory log ring (at most 1000 lines, 30s wait) |
| `/v1/settings` | GET — server control-setting catalog; POST — strict validation, live apply only for `name`, other changed values return 409 `restart_required` |
| `/v1/reload` | POST — re-reads live name/password/named-peer changes without dropping the listener; changed credentials close affected sessions, unchanged sessions continue, and other settings require restart |
| `/v1/mesh` | GET only when both `--mesh DIR` and `--control` are supplied — live mesh control status, signed map exchange and revocation, never secrets |
| `/v1/update` | GET — durable self-update/trial state and deadline when the opt-in host is enabled; never returns the confirmation token |
| `/v1/update/trigger` | POST — download, verify and stage a signed candidate, return a one-time ticket, then stop for the supervisor restart |
| `/v1/update/keep` | POST — confirm a running trial with `{generation, confirmationToken}` |
| `/v1/update/rollback` | POST — restore the previous binary and stop for the supervisor restart |

On POSIX, `SIGHUP` performs the same live reload as `/v1/reload` even without `--control`; Windows has no SIGHUP handler. The update routes exist only when at least one `--self-update-*` flag or `TSUBASA_SELF_UPDATE_*` environment variable is supplied. The control settings catalog is distinct from `tsubasa-sharp settings describe --json`, which reports shared client/server tuning metadata, CLI flags, defaults, ranges, scopes and storage.

Example with the usual loopback port: `curl http://127.0.0.1:9090/v1/status`. Do not expose this port to a network. `serve --config PATH --check` is the side-effect-free startup preflight: it validates config and credentials, probes the carrier platform, and binds then releases the gateway and control listeners without writing state or log files. It does not load or validate `--mesh` state; see [Server](server.md#management-control) for the report and exit codes. On systemd, inspect the service with `systemctl status tsubasa-sharp` / `journalctl -u tsubasa-sharp`; on Windows use the Service Control Manager, `Get-Service TsubasaSharpServer`, `Start-Service TsubasaSharpServer` or `Stop-Service TsubasaSharpServer` (the display name is Tsubasa-Sharp Server). The installer does not alter the firewall. A startup config error should be fixed in the JSON and the service restarted.

**Server transport defaults.** One listener accepts raw-IP TUN clients and stream proxy clients; `streams: true` enables the latter. `transport: auto` keeps UDP and adds fake-TCP on the same port when permitted; explicit `faketcp` fails if unsupported. Advertised host/port must be reachable by clients; default advertised host is an advertised first usable IPv4 and falling back to loopback is only useful locally. Setup preflight cannot test provider firewalls/NAT. Open the chosen UDP port and, for fake-TCP, make sure TCP-looking IPv4 traffic reaches the host.

## Named peers, sharing and rotation

`setup server --peer NAME:CIDR[,CIDR...]` creates a named credential with its own generated password, allowed client prefixes and a per-peer share URI/QR. Peer names and prefixes must not overlap, and prefixes must be inside `gateway.clientNetworks`. `--uri-file PATH` / `--qr-png PATH` accept a `{name}` placeholder when multiple peers exist; QR payloads are capped at 2331 UTF-8 bytes. `setup server` defaults to streams on and generates a gateway that forwards TCP/UDP with local DNS and gateway-local ICMP echo; no service is installed or started.

`share inspect --uri URI` or `--file PATH` parses without dumping the secret; add `--json` for machine-readable secret-free output. `share export` creates the same secret-free export. `share qr` can render terminal/PNG output from a URI/file and needs `--force` to overwrite. Keep share output private because it contains the connection password. If a share leaks, set a new password/regenerate the peer and restart or reload the server, then redistribute. `--control POST /v1/reload` re-reads password and peer changes; removing a live connection's credential may need a restart/expiry to be fully effective. `setup server --force` rewrites outputs: check existing files before replacing them.

## Live mesh host

`serve --mesh DIR` is an explicit server opt-in over existing owner-only mesh state created by `tsubasa-sharp mesh`: `owner.pub`, `owner.token`, `node.seed`, `map.bin` and optional `shares.bin`. Startup fails with `E_MESH_LIVE_LOAD_FAILED` before binding when state is missing or invalid; `--check` does not validate it. The host exchanges signed maps and processes revocations through `GET /v1/mesh`, which exists only with `--control`. Status uses schema `tsubasa-sharp.mesh.live-status` v1 and contains no tokens or signatures. A revocation withdraws credentials and closes mesh sessions.

Only the server runtime is provided. There is no mesh client runtime, UI, DHT, hole punching, periodic anti-entropy, live invitation exchange, node dataplane or exit/route forwarding. Share grants are recorded and counted but not enforced; VIA forwards only through Relay-right peers. Other live tunnels continue to use the documented `serve`, `relay`, `tun` and proxy paths.

## Updates, rollbacks and signed rollout

**Feed and staging path.** These commands never install or launch an installer:

- `update check` validates feed metadata; `update download` verifies a matching asset and stages it under the update directory, then prints the path. Supply the trust material explicitly through `--feed`, `--channel`, `--asset-kind`, `--updates-dir`, `--public-key`, `--key-id` or the paired `TSUBASA_UPDATE_*` environment variables described by `update --help`. Release feeds are signed ECDSA P-256; signature, channel/asset/kind and checksum validation are required.
- The desktop updater uses the built-in pinned trust anchor (demo key in default/test builds), shows availability/progress/staged location, and does not launch an installer. Windows binaries have no Authenticode signature and the macOS app is ad-hoc/not notarized. Verify a release's signature independently before trusting a demo build.
- `rollout status`, `rollout recover`, `rollout bootstrap --version 0.7.0 --release-dir DIR` manage the signed Linux update ledger/link; `upgrade` and `rollback` move to a verified version. All need the operator's local public key/current trust and follow their documented service and health steps.
- Android/iOS have no update controller. Replace a build only from a source you trust.

**Explicit signed self-update trial (CLI/server).** This separate, opt-in path can install a verified same-kind trial but never polls, schedules or performs a zero-downtime switch. `tsubasa-sharp self-update status|check|trigger|keep|evaluate|rollback|recover` and the matching `serve --self-update-*` host require a feed and operator-supplied trust material; there is no built-in self-update anchor. `trigger` downloads, verifies and stages a signed candidate, returns a one-time confirmation ticket and stops the server for the supervisor to restart. The service manager must restart the binary; the operator then calls `evaluate --health` (or the server checks at startup), confirms the trial with `keep` using the ticket before its deadline, or rolls it back with `rollback`. Recovery restores an interrupted transaction. Packaging units do not enable these flags automatically.

See [packaging/UPDATE-CONTRACT.md](../../packaging/UPDATE-CONTRACT.md) for feed/schema/signing details, [Server](server.md#self-update-and-signed-rollout) for the self-update control and lifecycle, and [packaging/README.md](../../packaging/README.md) for install/uninstall layout.

## Validation status

Release validation covers protocol behavior, strict configuration, local data paths, optional CapProbed/CapAlong/congestion-control paths on deterministic or loopback tests, Linux gateway planners and packaging fixtures. TLS-record Look coverage includes CapAnyCut negotiation, reassembly of reply segments cut at arbitrary peer MSS or delivered out of order, and the intact first-1400-byte prefix for peers without that bit; the dedicated pinned upstream Look interoperability run passes all five selected scenarios. CapTwoKeys Look, live mesh control, profile routes/reconnect and signed self-update have automated coverage but lack a real-network or lossy-path laboratory verdict. It does not establish measured performance parity: optional carriers, congestion control, pacing and carrier switching have automated coverage, not a throughput, latency, CPU-cost or delivery guarantee. Real-machine Linux lab evidence records userspace TUN terminal and DNS-sink checks in isolated network namespaces. Kernel gateway activation, Windows/macOS TUN, fake-TCP across real networks, the full IPv6 matrix, client-to-client traffic, physical Android/iOS devices and iOS signing entitlements require validation in the target environment; automated tests do not replace those checks.

When escalating, include version, OS/architecture, carrier/mode/features, exact CLI or UI action, exit/error code, redacted status/control output and whether a restore journal/ledger is pending. Never send a password, share URI, QR image, raw config with credentials, key material or packet capture in public.
