# Operations & Troubleshooting

**English** | [简体中文](../zh-CN/operations.md) · [Project README](../../README.md)

This page is for running v0.7.0: diagnostics, local observability, restore procedures and validation limits. Command syntax is summarized in [CLI Reference](cli.md); exact options are available from `tsubasa-sharp <command> --help`.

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
| Interrupted run | Next start handles a recorded journal; if cleanup previously failed, follow the error's recovery guidance. Do not delete a pending journal before routes are restored. |

On Linux, install the packaged systemd unit or invoke the CLI with the documented capabilities; the README's server install path is for the server, not desktop TUN. For raw diagnostics, run `tun --control` to stream NDJSON `ready`, `stats` (about every 500 ms) and `stopped` records to stdout. Stats include active/total connections, bytes/packets up/down, IPv6-blocked packets, dropped packets, active paths and carrier counters. Use `--run-seconds N` for a bounded run and `--stop-on-stdin-eof` for supervisor-managed runs.

- `--metrics ADDRESS` (loopback or `unix:PATH`) serves local JSON at `/`, Prometheus text at `/metrics`, plus `/healthz` and `/readyz`. It is not an internet-facing API.
- `--report DURATION` on `socks5`, `http` and `tun` prints a measured interval scorecard (for example `30s` or `5m`; `0` disables). It reports path RTT/queue/variation, wire loss before repair, observed byte rates, application datagrams received/rebuilt and its derived loss, availability, PMTU-window state and the 0–100 score; unknown fields are explicitly gaps. With `--control` it goes to stderr so stdout stays NDJSON. The scorecard is diagnostic: it reports what was measured and does not establish measured performance parity.
- Profile transport FEC/HARQ/reorder values configure the raw-IP transport. `--fec auto|off`, `--fec-repairs`, `--fec-generation`, `--fec-flush-ms`, `--harq on|off`, `--reorder on|off`, reorder hold/depth, keepalive/connect/idle timeouts, carrier, obfs, Look and experimental `--cc on|off` are command/config choices where applicable. `--cc` is accepted by `socks5`, `http`, `tun` and `serve`; it is off by default, paces only application datagrams with a bounded queue and 50 ms wait, and must be enabled at both peers (`serve --cc on`). Streams bypass the application pacer.
- If the desktop cannot install a capture change, stop the tunnel and inspect the reported restore error. Closing the window is not a substitute for a clean stop.

## System proxy and local proxy

The desktop System proxy mode and CLI system-proxy commands change OS proxy settings only; they do not alter routes or transparently capture non-cooperating apps. `system-proxy status` shows current state; `system-proxy enable --endpoint HOST:PORT` points eligible apps at the local listener; `disable` restores recorded settings. If the app was interrupted and settings remain, `system-proxy recover` (or `doctor --recovery`) reads the recovery ledger; optional `--data-dir` selects its directory. Do not run recovery while another tunnel owns the settings.

The local server endpoint should be the loopback address of your `socks5` (default `127.0.0.1:1080`, mixed SOCKS5/HTTP by default) or `http` (default `127.0.0.1:8080`, HTTP-only by default) process. SOCKS5 username/passphrase is accepted only by the SOCKS5 protocol; HTTP proxy requests are not covered. Keep these listeners on loopback. SOCKS5 BIND is refused; CONNECT and UDP ASSOCIATE are supported. Absolute-form HTTP, CONNECT and Upgrade/101 work through HTTP; plain HTTP proxy request bodies for CONNECT tunnel to the relay.

## Unified server

`serve` reads a strict schema `tsubasa-sharp.server.config` file with `mode: "server"`; versions 4, 5 and 6 are accepted and setup writes version 6. Unknown or misspelled fields fail rather than being ignored. The default Linux path is `/etc/tsubasa-sharp/server.json`; Windows service uses the configured `program-data` equivalent when no `--config` is supplied by the service wrapper. `--state-file PATH` selects the service-state JSON (schema `tsubasa-sharp.service-state`, version 1): it reports one of the states and a liveness heartbeat every 5 seconds; unknown health is explicit. `--windows-service` runs as the Windows service host entry and should be chosen by the service manager/installer, not an interactive shell.

**Manage locally.** `serve --control ADDRESS` enables a read-only-ish local management server (plus reload). ADDRESS must be a loopback host with a port or `unix:PATH`: `127.0.0.1:PORT`, `[::1]:PORT`, `localhost:PORT` or a Unix socket path. It is not authenticated at the HTTP layer; bind only loopback/owner-only socket, and protect the host account. Responses contain no passwords/share URIs but do contain session addresses and counters.

| Endpoint | Method and contents |
| --- | --- |
| `/v1/status` | GET — server counters and telemetry such as transport/session/path/gateway activity |
| `/v1/users` | GET — live authenticated sessions/users and their raw-IP byte totals |
| `/v1/flows` | GET — gateway flow book; proxy stream connections are not registered per flow here |
| `/v1/about` | GET — product version/build/protocol, UTC start time and uptime |
| `/v1/logs` | GET with an `after` cursor and optional `wait` — tail the bounded redacted in-memory log ring (at most 1000 lines, 30s wait) |
| `/v1/settings` | GET — setting metadata catalog; POST — strict validation, live apply only for `name`, other changed values return 409 `restart_required` |
| `/v1/reload` | POST — re-reads live password/named-peer changes without dropping the listener where supported; other settings still require a service restart |

Example with the usual loopback port: `curl http://127.0.0.1:9090/v1/status`. Do not expose this port to a network. `serve --config PATH --check` is the side-effect-free startup preflight: it validates config and credentials, probes the carrier platform, and binds then releases the gateway and control listeners without writing state or log files; see [Server](server.md#management-control) for the report and exit codes. On systemd, inspect the service with `systemctl status tsubasa-sharp` / `journalctl -u tsubasa-sharp`; on Windows use the Service Control Manager, `Get-Service TsubasaSharpServer`, `Start-Service TsubasaSharpServer` or `Stop-Service TsubasaSharpServer` (the display name is Tsubasa-Sharp Server). The installer does not alter the firewall. A startup config error should be fixed in the JSON and the service restarted.

**Server transport defaults.** One listener accepts raw-IP TUN clients and stream proxy clients; `streams: true` enables the latter. `transport: auto` keeps UDP and adds fake-TCP on the same port when permitted; explicit `faketcp` fails if unsupported. Advertised host/port must be reachable by clients; default advertised host is an advertised first usable IPv4 and falling back to loopback is only useful locally. Setup preflight cannot test provider firewalls/NAT. Open the chosen UDP port and, for fake-TCP, make sure TCP-looking IPv4 traffic reaches the host.

## Named peers, sharing and rotation

`setup server --peer NAME:CIDR[,CIDR...]` creates a named credential with its own generated password, allowed client prefixes and a per-peer share URI/QR. Peer names and prefixes must not overlap, and prefixes must be inside `gateway.clientNetworks`. `--uri-file PATH` / `--qr-png PATH` accept a `{name}` placeholder when multiple peers exist; QR payloads are capped at 2331 UTF-8 bytes. `setup server` defaults to streams on and generates a gateway that forwards TCP/UDP with local DNS and gateway-local ICMP echo; no service is installed or started.

`share inspect --uri URI` or `--file PATH` parses without dumping the secret; add `--json` for machine-readable secret-free output. `share export` creates the same secret-free export. `share qr` can render terminal/PNG output from a URI/file and needs `--force` to overwrite. Keep share output private because it contains the connection password. If a share leaks, set a new password/regenerate the peer and restart or reload the server, then redistribute. `--control POST /v1/reload` re-reads password and peer changes; removing a live connection's credential may need a restart/expiry to be fully effective. `setup server --force` rewrites outputs: check existing files before replacing them.

## Updates, rollbacks and signed rollout

These commands are for release operators and do not auto-install:

- `update check` validates feed metadata; `update download` verifies a matching asset and stages it under the update directory, then prints the path. Supply the trust material explicitly through `--feed`, `--channel`, `--asset-kind`, `--updates-dir`, `--public-key`, `--key-id` or the paired `TSUBASA_UPDATE_*` environment variables described by `update --help`. Release feeds are signed ECDSA P-256; signature, channel/asset/kind and checksum validation are required.
- The desktop updater uses the built-in pinned trust anchor (demo key in default/test builds), shows availability/progress/staged location, and does not launch an installer. Windows binaries have no Authenticode signature and the macOS app is ad-hoc/not notarized. Verify a release's signature independently before trusting a demo build.
- `rollout status`, `rollout recover`, `rollout bootstrap --version 0.7.0 --release-dir DIR` manage the signed Linux update ledger/link; `upgrade` and `rollback` move to a verified version. All need the operator's local public key/current trust. They never restart services themselves unless the documented packaging procedure says to do so.
- Android/iOS have no update controller. Replace a build only from a source you trust.

See [packaging/UPDATE-CONTRACT.md](../../packaging/UPDATE-CONTRACT.md) for feed/schema/signing details and [packaging/README.md](../../packaging/README.md) for install/uninstall layout.

## Validation status

Release validation covers protocol behavior, strict configuration, local data paths and packaging fixtures. It does not establish measured performance parity: optional fake-TCP, obfuscation, Look/CapBack, multipath, CapHops/CapCarry chains, CC/pacing and automatic carrier switching remain experimental or diagnostic. Automated tests do not validate Android or iOS tunnels on physical hardware; iOS ad-hoc builds still need a paid team's signed Network Extension entitlement to run on stock devices. Privileged TUN/route/DNS mutation, actual service installs and third-party live interoperability need validation in your environment.

When escalating, include version, OS/architecture, carrier/mode/features, exact CLI or UI action, exit/error code, redacted status/control output and whether a restore journal/ledger is pending. Never send a password, share URI, QR image, raw config with credentials, key material or packet capture in public.
