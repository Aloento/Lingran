# CLI Reference

**English** | [简体中文](../zh-CN/cli.md) · [Project README](../../README.md)

The `tsubasa-sharp` executable is shared by server archives, desktop bundles and the macOS server CLI. Run `tsubasa-sharp --help` for the summary or `tsubasa-sharp <command> --help` for a command. Exit codes are **0** success, **1** operational failure, **2** usage error. Commands returning data support `--json`; diagnostics go to stderr. The direct client entry points are `tun`, `socks5` and `http`; `serve` runs the unified server.

## Command map

| Command | Purpose |
| --- | --- |
| `relay` | Authenticated transport listener for relays/clients, optional middle-hop, carrier list or carried outer listener |
| `socks5` | Mixed SOCKS5/HTTP local proxy (default protocol Mixed), stream relay client |
| `http` | Second local proxy entry point (default protocol HTTP) |
| `tun` | Raw-IP Layer 3 VPN using an OS TUN adapter |
| `setup server` | Generate strict version 6 server config, share URI and QR |
| `serve` | Run unified raw-IP gateway and stream server from strict version 6 config; optional signed self-update host and live mesh control |
| `profile` | Create and manage profiles in the shared GUI catalog |
| `settings` | Read-only shared tuning and server-setting metadata catalog (`settings describe [--json]`) |
| `mesh` | Offline mesh identities, membership, maps, invitations and share grants; live mesh starts through `serve --mesh DIR` |
| `share` | Inspect, export or render a share URI/file as a QR |
| `doctor`, `status`, `version` | Offline preflight, heartbeat status, build metadata |
| `system-proxy` | Standalone OS proxy status/apply/restore |
| `update` | Check/download a signed update asset, stage only |
| `self-update` | Explicit signed self-update trial: trigger, keep, rollback, recover, evaluate |
| `upgrade`, `rollback`, `rollout` | Linux signed-manifest deployment and recovery |

## relay

```text
tsubasa-sharp relay --listen HOST:PORT [--password PW]
  [--carrier udp|fake-tcp|auto] [--pq auto|require]
  [--tail-repair on|off]
  [--look quic --look-site HOST:PORT [--look-shape PATH]]
  [--next HOST:PORT[,HOST:PORT...] [--up-password PW]
   [--up-transport udp|faketcp|auto] [--paths N]]
  [--carry-listen HOST:FIRST-LAST --carry-password PW]
  [--obfs [--obfs-prefix none|random|tls]]
  [--control] [--paths N] [--hops]
```

`relay` listens for authenticated sessions and offers the public stream relay. Clients set `--server` to its listen address and share its password (or its config credential). It is a forwarder, not a local SOCKS/HTTP proxy.

- `--carrier udp|fake-tcp|auto`: UDP is the default. `auto` adds fake-TCP where supported and switches on measured carrier conditions. `--obfs` and Look force UDP unless explicit Look rules apply.
- `--pq auto|require`: both request the hybrid exchange; `off` is rejected by these commands. Every current session negotiates PQ.
- `--look quic --look-site HOST:PORT`: enables a Look front. `--look-shape PATH` supplies a v1 calibration JSON; with none the first flight is two 1250-byte datagrams. `--look-name` is a client-side flag; the relay side uses `--look-site`.
- `--next HOST:PORT[,HOST:PORT...] [--up-password PW]`: run as a middle hop that forwards to an ordered list of 1–16 upstream relays. It offers CapHops and CapCarry. An unavailable or lost ordinary onward session tries later entries, then earlier candidates; existing streams are not migrated. `--up-transport udp|faketcp|auto` selects the ordinary onward carrier (default `udp`) and `--paths N` (1–16) sets its path count at connection time. CapCarry forwarding sublinks remain UDP. `--hops` asks for measured hop reports (client-side on `socks5`/`http`).
- `--carry-listen HOST:FIRST-LAST --carry-password PW`: in addition to the ordinary exit, open outer CapCarry listeners on a port range with a different carry password. Outer carry uses plain or obfuscated UDP only and cannot be combined with `--next` or `--look`.
- `--hop DURATION` and `--hop-limit` are usage errors: sessions are not migrated while alive. Use `--next` or `--server` for endpoint selection.
- `--paths N` (1–16): add local paths for plain/obfs UDP, QUIC Look, or TLS-record Look over fake-TCP. `--control` emits NDJSON stdout events; logs go to stderr.
- `--tail-repair on|off`: stream FEC tail repair for this relay's forwarded streams; default on. On `socks5`/`http` it overrides the profile's `tuning.tailRepairEnabled`.

## socks5 and http

```text
tsubasa-sharp socks5 [--profile PATH] [--listen HOST:PORT]
  [--server HOST:PORT[,HOST:PORT...] | --via HOST:PORT --via-password PW]
  [--password PW] [--protocol mixed|http|socks5]
  [--tail-repair on|off]
  [--proxy-username USER --proxy-passphrase PW]
  [--carrier udp|fake-tcp|auto] [--obfs [--obfs-prefix STYLE]]
  [--look quic --look-name NAME] [--pq auto|require]
  [--paths N] [--hops] [--cc on|off] [--report DURATION] [--control]
  [--system-proxy [--system-proxy-data-dir DIR]]

tsubasa-sharp http [--profile PATH] [--listen HOST:PORT]
  [--server HOST:PORT[,HOST:PORT...] | --via HOST:PORT --via-password PW]
  [--password PW] [--protocol http|mixed|socks5] ...
```

`socks5` defaults to `127.0.0.1:1080`; `http` with a profile defaults to `127.0.0.1:8080`. Without a profile, `--listen` and an endpoint (`--server` or `--via`) are required. `--server` accepts 1–16 ordered comma-separated `HOST:PORT` entries and a profile may store the same list in `servers[]`; one relay session is active, and a failed session tries later entries before earlier candidates without migrating existing streams. A profile supplies server, password-environment name, carrier, obfs prefix and Look name. `--server`, `--password`, `--carrier`, `--obfs`/`--obfs-prefix` and `--look` override matching profile values. Profile FEC, HARQ and reorder fields are ignored with a warning on stream commands. Stream FEC tail repair defaults to on; `--tail-repair on|off` overrides a profile's `tuning.tailRepairEnabled` for this run. `--paths 1..16` joins extra Look or UDP paths to one stream session; CapBack is negotiated for Look and extra Look paths use Back flows when available. Raw-IP TUN Look sessions remain single-path.

- **Protocols.** `socks5` defaults to `mixed`; `http` defaults to `http`. `mixed` accepts SOCKS5 and HTTP proxy requests on one listener. `socks5` accepts SOCKS5 no-auth CONNECT (IPv4/IPv6/domain), UDP ASSOCIATE with FRAG=0 and refuses BIND. `http` accepts CONNECT, absolute-form HTTP/1.x forwarding, keep-alive, chunked bodies, 1xx, HEAD/204/304, Expect: 100-continue and Upgrade/101 with strict framing. TLS is end-to-end; no interception. Idle connections time out after 120 seconds.
- **Proxy authentication.** `--proxy-username` and `--proxy-passphrase` enable RFC 1929 SOCKS5 authentication on mixed or SOCKS5 listeners only. HTTP proxy requests do not use that authentication.
- **Stream path.** Streams run the upstream-compatible CapStream layer over the selected carrier, requiring CapPq, CapStream and the server's stream service. Targets are resolved at the relay. `--paths 1..16` (including additional Look paths) and `--hops` apply to local proxy sessions; `--via` replaces `--server`.
- **`--via HOST:PORT --via-password PW`** starts an outer CapCarry chain to a middle/exit hop. The outer hop is plain or obfuscated UDP only; `--look`, `--hops` and fake-TCP outer paths are rejected. Chain and exit passwords must differ. `--paths` applies to the outer path count.
- **`--obfs` / `--obfs-prefix none|random|tls`**: PSK-wrapped UDP with a decorative prefix. Look cannot be combined with obfuscation. `--look quic` requires `--look-name NAME` for clients (a DNS hostname). Auto Look stays UDP; explicit `fake-tcp` selects TLS-record Look.
- **`--control`** emits NDJSON stdout: `ready` (actual listener, server), `stats` every 500 ms (timestamp, active/total connections, bytes up/down), `health` (peer reachability), `stopped`. `--pq` accepts only `auto` or `require`; `off` is rejected.
- **`--cc on|off`** opts into congestion control and pacing for application datagrams on both endpoints (default off). The queue holds up to 256 datagrams or 1 MiB and drops when an item waits over 50 ms; reliable streams bypass the pacer.
- **`--report DURATION`** prints a periodic path scorecard to stderr (Go-style duration, for example `30s` or `5m`; `0` disables). It reports measured path timing and marks gaps where samples are unavailable; with `--control` it stays on stderr so stdout remains NDJSON. Unsupported flags are usage errors.
- **`--system-proxy`** applies the bound listener after listener and relay are ready and restores settings on exit or failure. Windows supports an HTTP-only system proxy role or Mixed; Linux/macOS require Mixed. A wildcard bind is applied as loopback. `--system-proxy-data-dir` selects the ledger directory. Without this option the process never changes OS proxy settings.

## tun

```text
tsubasa-sharp tun --profile PATH [--password PW]
  [--interface NAME] [--mtu N] [--address IPv4] [--ipv6-address IPv6]
  [--ipv6 [auto|off|require]]
  [--routes CIDR[,CIDR...]] [--journal PATH] [--wintun-dll PATH]
  [--linux-dns-backend resolvectl|resolvconf]
  [--run-seconds N] [--control] [--stop-on-stdin-eof]
  [--metrics ADDRESS] [--report DURATION]
  [--transport udp|faketcp|auto] [--paths N]
  [--fec auto|off] [--fec-generation N] [--fec-repairs N]
  [--fec-flush-ms N] [--harq on|off] [--reorder on|off]
  [--reorder-hold-ms N] [--reorder-depth N]
  [--keepalive-ms N] [--connect-timeout-ms N] [--idle-timeout-ms N]
  [--cc on|off] [--obfs] [--obfs-prefix none|random|tls]
  [--look-name NAME]
  [--server HOST:PORT[,HOST:PORT...] | --via HOST:PORT --via-password PW]
  [--reconnect on|off] [--reconnect-initial-delay-ms N] [--reconnect-max-delay-ms N]
  [--reconnect-attempts N] [--reconnect-timeout-ms N] [--reconnect-health-ms N]
```

`--profile` is required and supplies endpoint/password-environment/carrier/obfs/Look. `--password` overrides the environment lookup. There is no PQ-off switch; hybrid PQ is mandatory. `--address`/`--l3-address` default to `10.111.222.1/30`; `--ipv6-address`/`--l3-ipv6-address` default to `fd74:7375:6261::1/64`. `--ipv6` defaults to auto and probes gateway-local ICMPv6 before activation; `off` installs leak-block routes; `require` fails and restores on no valid reply. MTU default is 1380 (1280–1380 with IPv6 auto/require; 576–1380 with IPv6 off). Interface defaults to `tsubasa0` on Linux/Windows and an OS-assigned `utun` on macOS.

`--transport` overrides the profile carrier. `auto` prefers UDP, adds fake-TCP where supported and switches on measured conditions; when fake-TCP is unavailable it remains UDP. Obfuscation forces UDP. `--look-name` selects QUIC Look over UDP, or TLS-record Look with explicit `fake-tcp`; auto Look stays UDP. `--paths` adds up to 16 paths for UDP; more than one path is rejected with Look. `--fec auto` uses the profile, `off` disables FEC (and HARQ when not explicitly conflicting). Generation overrides must be valid; repairs above 64 are rejected. `--cc on` optionally enables per-path congestion control and pacing; it is off by default and both endpoints must enable it. `--report 30s` (or `5m`, `0` to disable) prints a path scorecard. Unknown flags are rejected by the parser.

`--server HOST:PORT[,HOST:PORT...]` replaces the profile's ordered endpoint list; a lost session tries later servers then earlier candidates, without migrating existing flows. `--reconnect on` (the default) re-resolves endpoint names on failure and when the active name moves to another address, then reapplies routes, bypass and DNS while the TUN device and journal stay in place. `--reconnect off` attempts only the first endpoint once and stops on transport failure, with no DNS-change or failover recovery. Backoff and liveness are controlled by `--reconnect-initial-delay-ms`, `--reconnect-max-delay-ms`, `--reconnect-attempts` (0 means unlimited), `--reconnect-timeout-ms` and `--reconnect-health-ms`.

`--routes CIDR[,CIDR...]` selects split-tunnel destinations: only those prefixes are sent through the interface (`0.0.0.0/0` or `::/0` selects a full IPv4 or IPv6 tunnel). When omitted, the existing default IPv4 tunnel and IPv6 behavior are installed. Split routes add to existing routes; the relay endpoint bypass is pinned through the original upstream path and wins over an equal host route. Routes are recorded in the journal and removed on restore.

`--via HOST:PORT --via-password PW` instead joins a final CapCarry raw-IP listener through one outer UDP relay (plain or `--obfs`), with `--paths` applying to that outer link. Via uses `TSUBASA_VIA_PASSWORD` as a fallback, requires an outer password different from the inner `--password`, needs a single-server profile, and cannot combine with `--look`, explicit fake-TCP, a multi-server profile or an explicit `--server` override. The accepted capture path is the OS TUN adapter described here; input modes and flags outside its options schema (including `--l3-vpn`, `--rules`, `--hop`/`--hop-limit`, DNS-transport options and `--relay-ip`) are usage errors.

`--journal PATH` names the OS restore journal. `--run-seconds` is 1–86400; `--stop-on-stdin-eof` supports supervision; `--control` writes NDJSON `ready`, 500 ms `stats`, and `stopped`. `--metrics ADDRESS` accepts a loopback TCP endpoint or `unix:PATH` and serves JSON at `/`, Prometheus at `/metrics`, `/healthz` and `/readyz`. Bound metrics addresses are reported on stderr. With `--control`, the scorecard goes to stderr. Errors use `E_TUN_OPTIONS_INVALID`, `E_TUN_SERVER_ADDRESS`, `E_TUN_CONNECT_FAILED`, `E_TUN_IPV6_UNAVAILABLE`, `E_TUN_METRICS_FAILED`, `E_TUN_RUN_FAILED`, `E_TUN_STOP_FAILED`, `E_TUN_RESTORE_PENDING`. See [Client](client.md#command-line-tun) for the data path and privilege requirements.

## setup server and serve

Full signatures and options are in [Server](server.md). Summary:

```text
tsubasa-sharp setup server --port PORT [--host HOST] [--listen HOST:PORT]
  [--name NAME] [--transport udp|faketcp|auto] [--streams on|off]
  [--firewall on|off]
  [--peer NAME:CIDR[,CIDR...]]... [--config PATH] [--uri-file PATH]
  [--qr-png PATH] [--force] [--json]

tsubasa-sharp serve --config PATH [--state-file PATH] [--windows-service]
  [--control ADDRESS] [--cc on|off] [--firewall on|off] [--check]
  [--mesh DIR] [--self-update-* OPTIONS]
  [--tail-repair on|off] [--max-rate RATE] [--workers 1] [--gateway userspace|kernel|auto]
```

`setup server` writes schema `tsubasa-sharp.server.config` v6 and refuses existing output files without `--force`. `serve` accepts strict schema versions 4, 5 and 6 (version 6 is current; versions 5 and 6 require `listen.portEnd`); `--control` is loopback TCP or `unix:PATH` and adds `GET /v1/about`, `GET /v1/logs`, `GET/POST /v1/settings`, `POST /v1/reload`, status/user/flow views and, when enabled, `GET /v1/mesh`; `--check` runs the side-effect-free startup preflight (exit 0 pass, 1 fail, 2 usage), does not load or validate mesh state, and cannot be combined with `--windows-service`; `--cc on` enables optional congestion control for application datagrams and needs clients to opt in. `--firewall` controls the Linux anti-flood table. `--tail-repair` overrides `tuning.tailRepairEnabled`. `--max-rate` sets the shared wire-level STREAM UDP cap (bits/s or a decimal K/M/G/T suffix; `off` removes it; the aggregate limit admits whole numbers up to 1,000,000,000,000 bits/s) and `--workers` accepts only `1` (parallel receive workers are refused before binding). `--gateway` overrides `gateway.mode` for this invocation: `kernel` requires Linux with TUN/nftables capabilities, `auto` falls back to userspace with an explicit reported reason, and `userspace` is the default behavior. See [Server](server.md#serve) and [Linux kernel gateway](kernel-gateway.md).
With opt-in `--self-update-*` flags or `TSUBASA_SELF_UPDATE_*` environment variables, `serve` also recovers an interrupted self-update before binding, confirms a pending signed trial after listening (or rolls it back on start failure), and with `--control` exposes loopback-only `GET /v1/update` and `POST /v1/update/trigger|keep|rollback`; see [Self-update wiring](../../src/TsubasaSharp.SelfUpdate/README.md). Trigger and rollback stop the server after their response (`E_SELF_UPDATE_RESTART_REQUIRED`) so the service manager starts the on-disk binary; there is no zero-downtime switch.

On POSIX, `SIGHUP` also reloads the live name, password and named peers; it works without `--control`. Sessions whose credentials changed close, while unchanged sessions continue. Other settings require a restart; Windows has no SIGHUP handler.

`--mesh DIR` is an opt-in live control host over existing owner-only mesh state (`owner.pub`, `owner.token`, `node.seed`, `map.bin` and optional `shares.bin`). Missing or invalid state fails before listeners open with `E_MESH_LIVE_LOAD_FAILED`. With `--control`, `GET /v1/mesh` returns signed map exchange and revocation status using schema `tsubasa-sharp.mesh.live-status` v1 without secrets; revocations withdraw mesh credentials and close mesh sessions. Live mesh requires matching support on the other end. There is no client runtime or UI, DHT, hole punching, periodic sync, live invitation exchange, node dataplane or exit forwarding; grants are counted, not enforced. The offline `mesh` commands remain the way to create and edit state.

**Desktop parity.** The desktop Server workspace persists the gateway mode and kernel gateway fields in `server.json`. Its launch-only override controls map to `--cc`, `--firewall`, `--tail-repair`, `--gateway`, `--max-rate` and `--control` for a server start; they do not rewrite the saved file. **Check readiness** passes the same overrides to `serve --check` against the saved, unmodified configuration while the local process is stopped or failed; it never starts the server. The GUI does not expose `--workers`, `--windows-service` or the `serve --self-update-*` options. For TUN, the Dashboard's launch-only tunnel policy maps to `--ipv6`, `--cc` and `--via`; a Via password is passed only through the child environment, and these overrides are not stored in the profile or `capture.json`. See the [Client guide](client.md) and [Configuration](configuration.md).

## Profiles

```text
tsubasa-sharp profile list [--json] [--dir PATH]
tsubasa-sharp profile show [ID] [--json] [--dir PATH]
tsubasa-sharp profile use ID [--json] [--dir PATH]
tsubasa-sharp profile activate ID [--json] [--dir PATH]
tsubasa-sharp profile delete ID [--json] [--dir PATH]
tsubasa-sharp profile import (--uri TEXT | --file PATH) [--id ID] [--overwrite] [--json] [--dir PATH]
tsubasa-sharp profile create --server HOST:PORT [--preset recommended|upstream-compatible|basic]
  [--name NAME] [--look-name NAME] [--carrier auto|udp|fake-tcp]
  [--env ENV] [--id ID] [--overwrite] [--json] [--dir PATH]
tsubasa-sharp profile export ID [--json | --share-uri] [--dir PATH]
```

Profiles live in the current user's `TsubasaSharp/profiles` catalog unless `--dir` is supplied. `use`/`activate` atomically changes the active pointer without touching a running client; `delete` only removes the profile file and reports if it was active. `import` stores the profile without saving the password (the share's secret is used at import time only where the app/service requires it); `create` never reads, generates, saves or prints a password and stores only the environment-variable name (default `TSUBASA_PASSWORD`). `export` is secret-free by default. `export --share-uri` is explicit secret output and reads the password from the named environment variable; it cannot be combined with `--json`. Optional `routes` (normalized CIDR prefixes, at most 256) and `reconnect` policy are persisted for `tun` and editable in the desktop profile editor; `create` writes only its compact base fields unless those objects are supplied. Secret-free exports are not working shares. Errors are `E_PROFILE_*` or `E_SHARE_*`.

## Share

```text
tsubasa-sharp share inspect (--uri TEXT | --file PATH) [--json]
tsubasa-sharp share export  (--uri TEXT | --file PATH) [--json]
tsubasa-sharp share qr      (--uri TEXT | --file PATH) [--png PATH] [--terminal] [--json] [--force]
```

`inspect` and `export` accept a share URI or file and emit secret-free metadata only. `share qr` emits a QR to the terminal, a PNG, or both; this is **secret output** containing the connection credential. `--json` for `share qr` is secret-free and never contains the QR/URI.

## Utility commands

- `tsubasa-sharp version [--json]` and `--version [--json]`: build/runtime metadata.
- `tsubasa-sharp settings describe [--json]`: read-only shared tuning and server-setting catalog. Text lists constraints, scopes, storage, labels and capabilities; JSON uses schema `tsubasa-sharp.settings-catalog` version 1 with `settings[]` and `capabilities[]`. The report includes profile routes and reconnect fields and the server tuning/firewall scopes; `profile.shareTuning` is not shared. It reports metadata, not live or edited values, and exits 0. Unknown arguments or subcommands are usage errors (2).
- `tsubasa-sharp mesh <command> [options]`: offline mesh identity, certificate, membership, map, invitation and share-grant operations; it never opens a network connection. See the [mesh README](../../src/TsubasaSharp.Mesh/README.md) and `mesh --help`.
- `tsubasa-sharp doctor [--json] [--check] [--profile PATH] [--listen HOST:PORT] [--transport udp|tcp] [--recovery [--data-dir PATH]]`: offline preflight. Runtime-dependent checks are listed in `notRun`. `--recovery` is a read-only check for pending TUN journals and system-proxy ledgers; it never restores state. Exit 0 if executed checks pass, 1 if any fails, 2 for usage.
- `tsubasa-sharp status [--json] [--state-file PATH]`: reads a `serve` heartbeat state; reports `stopped`, `running` or `unknown` with evidence. Returns 0 for any reported state, 2 for usage. Not a network probe.
- `tsubasa-sharp system-proxy status|enable|disable|recover [--endpoint HOST:PORT] [--data-dir DIR] [--json]`: standalone OS proxy management. `enable` requires `--endpoint` and leaves a ledger for `disable` or `recover`; `--data-dir` selects the ledger directory.
- `tsubasa-sharp update check|download [--feed URL] [--channel CHANNEL] [--asset-kind cli|desktop|installer|apk] [--updates-dir DIR] [--json]`: verifies the signed `tsubasa.update-feed` v1 and stages a hash-verified asset. It never installs or executes it. The CLI has no built-in feed, so `--feed` or `TSUBASA_UPDATE_FEED` is required; trust anchors come from `--public-key`/`--key-id` or matching environment variables where supported. See [Update feed contract](../../packaging/UPDATE-CONTRACT.md).
- `tsubasa-sharp self-update status|check|trigger|keep|rollback|recover|evaluate [options]`: explicit signed install/trial/rollback. `check`/`trigger` require `--feed` and `--trust` (PEM key plus `--key-id`, or JSON trust store) and have no built-in key; `trigger` prints a one-time confirmation ticket, `keep` confirms it by `--ticket FILE` or `--generation N --token TOKEN`, `evaluate --health ...` rolls back on a bad verdict, `rollback` restores the previous binary. `--json` uses schema `tsubasa-sharp.self-update` v1; exit code 3 means a keep/evaluate ended in rollback. See [Self-update wiring](../../src/TsubasaSharp.SelfUpdate/README.md).
- Linux rollouts: `upgrade --manifest PATH --artifact-dir DIR [--version SEMVER] [options]`, `rollback [options]`, `rollout status`, `rollout recover`, `rollout bootstrap --version SEMVER --release-dir DIR`. See [Operations](operations.md#updates-rollbacks-and-signed-rollout).

## Environment variables

| Variable | Used by |
| --- | --- |
| `TSUBASA_PASSWORD` | Default profile password environment-variable name; any `[A-Z][A-Z0-9_]{0,127}` name can be stored instead |
| `TSUBASA_CARRY_PASSWORD`, `TSUBASA_VIA_PASSWORD` | Carried hop/chain credentials where supported |
| `TSUBASA_UPDATE_FEED`, `TSUBASA_UPDATE_PUBLIC_KEY`, `TSUBASA_UPDATE_KEY_ID`, `TSUBASA_UPDATE_CHANNEL` | App/CLI update feed, pinned trust material and channel |
| `TSUBASA_SELF_UPDATE_*` | Explicit self-update: `FEED`, `TRUST`, `KEY_ID`, `CHANNEL`, `PLATFORM`, `RID`, `ASSET_KIND`, `INSTALL_DIR`, `BINARY`, `STATE_DIR`, `PAYLOAD_ENTRY`, `TRIAL_DURATION`, `INSTALLED_VERSION` |
| `TSUBASA_VERSION` | Version pin for bootstrap installers (for example `0.7.0`, no leading `v`) |
| `TSUBASA_CLI_PATH` | CLI executable path for the macOS desktop app with a custom install prefix |
| `TSUBASA_DEBUG` | Extra diagnostic output where honoured; never use to expose secrets in logs |

Run `tsubasa-sharp <command> --help` for the complete option list in this build.
