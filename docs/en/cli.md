# CLI reference

**English** | [简体中文](../zh-CN/cli.md) · [Documentation index](index.md)

`lingran` is the client CLI; `Lingran.ServerHost` is the exit and cover server. Both are foreground hosts: they do not install, start or supervise an operating-system service unless you explicitly use the documented `service` command. All flags are strict: unknown options, duplicates, missing values and conflicting modes fail closed with a nonzero exit code. Run `lingran --help` or `Lingran.ServerHost --help` for the authoritative built-in text.

## Client commands

```text
lingran check-config --config <file> [--secret-file-root <dir>] [--check-secrets] [--trust-root <file>] [--dns-trust-root <file>] [--rule-set-store <dir>] [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <dir> [--system-proxy-service <name>]] [--system-dns --system-dns-state-dir <dir> [--system-dns-interface <name>] [--system-dns-service <name>]]
lingran simulate-policy --config <file> --facts <file> [--rule-set-store <dir>]
lingran run --config <file> [--secret-file-root <dir>] [--trust-root <file>] [--dns-trust-root <file>] [--rule-set-store <dir>] [--streamcore-rate-control fate|brutal|bbr] [--streamcore-rate-mbps <n>] [--streamcore-udp-offload] [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <dir> [--system-proxy-service <name>]] [--tun-state-dir <dir>] [--tun-adapter <name>] [--tun-create] [--tun-wintun-dll <file>] [--system-dns --system-dns-state-dir <dir> [--system-dns-interface <name>] [--system-dns-service <name>]]
lingran system-proxy-restore --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <dir> [--system-proxy-service <name>]
lingran system-proxy-recover --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <dir> [--system-proxy-service <name>]
lingran system-dns-restore --system-dns-state-dir <dir> [--system-dns-interface <name>] [--system-dns-service <name>]
lingran system-dns-recover --system-dns-state-dir <dir> [--system-dns-interface <name>] [--system-dns-service <name>]
lingran rule-sets-bootstrap --store <dir>
lingran network-tuning status
lingran network-tuning apply --consent [--persist]
lingran network-tuning restore --consent
lingran help
```

### check-config

Parse and validate the JSON document, absolute paths and default route policy without opening sockets. A `tun` section with `mode` `split` or `full` is validated here, including TUN option and route checks, without opening a device, creating the state directory, changing routes or elevating. `--check-secrets` additionally resolves credentials and validates host composition (certificate/key, listeners and carrier configuration); it requires `--trust-root`. Exit codes: `0` accepted, `1` runtime or policy failure, `2` usage error, `3` check-config rejection. With `--system-dns`, it also checks takeover policy and the state directory and prints the selected target, listeners and direct upstream mode; it does not bind port 53, write a journal or modify OS DNS settings.

### simulate-policy

Offline what-if evaluation only: evaluates caller-supplied synthetic flow facts against the compiled policy and prints the decision with its ordered explanation. It assumes all exits are healthy, reads no secrets, opens no sockets or listeners, sends no DNS or feed request and never connects. `--facts` is a strict synthetic JSON document (RFC 6901 escape sequences supported):

```json
{ "version": 1, "flows": [{
  "domain": "api.example.com",
  "destinationAddress": "203.0.113.10",
  "sourceAddress": "127.0.0.1",
  "destinationPort": 443, "sourcePort": 52144, "transport": "tcp"
}] }
```

Omitted flow fields stay unknown. The result is one of `block`, `reject` or `route` with the matching rule and pool. `ruleSet` matches are not expanded; compile a store first or supply explicit rules. For example `lingran simulate-policy --config client.json --facts facts.json`.

### run

Composes the configured client host, starts the loopback SOCKS5/HTTP CONNECT listener and waits for Ctrl+C. Default single-node `streamCore` composes the three-carrier StreamCore over UDP → FastTCP raw (`lossyWan`, port `quicStream.port + 1`) → same-port TLS-TCP fallback chain; all three carriers carry TCP, UDP and ICMPv4/ICMPv6 echo. StreamCore and FastTCP raw use native unreliable datagrams for UDP and ICMP echo; TLS-TCP carries UDP associations as bounded FIFO message streams inside TLS-TCP flows and serializes ICMP echo inside one flow, so it is slower but available when only TCP works. FastTCP raw reads the shared `LINGRAN_FASTTCP_ADMISSION_KEY` and auto-detects an existing Linux TUN interface or Windows WinDivert supply; if its key, device or permission is unavailable, the client prints a `cli.fasttcp_raw_skipped` warning and continues over StreamCore → TLS-TCP. `fastTcpFallback: false` skips the raw tier; legacy raw-only mode (`tcpFallback: false` with a raw block and no `fastTcpFallback`) fails closed. `tlsTcp` selects TLS-TCP directly. `--trust-root` is required (1–64 PEM CERTIFICATE blocks) and replaces platform trust for all `quicStream` carriers. SOCKS5 UDP ASSOCIATE is carried over the active carrier's UDP path; switching the active carrier closes existing UDP and ICMP associations and never migrates them. `--system-dns` is a separate explicit opt-in that redirects the system resolver to a local forwarder; see below.

Interactive runs request elevation on demand when the configuration needs a privilege the current process lacks; see On-demand elevation below.

**Automatic TUN host.** When the configuration has a `tun` section with `mode: split` or `mode: full`, `run` also starts the cross-platform TUN host and the global/split VPN data path automatically; no separate opt-in flag is required. `run` still requires `--trust-root` and at least one connected direct relay endpoint (`cli.tun_relay_unavailable` otherwise). `--tun-state-dir <dir>` is optional on Windows, Linux and macOS and defaults to LocalApplicationData/Lingran/tun with a safe temporary fallback. `--tun-adapter <name>` (default `Lingran`), `--tun-create` and `--tun-wintun-dll <file>` are optional Windows-only controls; Linux and macOS reject them and select the platform TUN device automatically. TUN `full` captures all IPv4 traffic plus IPv6 when `tun.includeIpv6` is enabled (default true); `split` captures only configured CIDRs. Custom DNS, `systemProxy.enabled`, `--rule-set-store`, and `--system-dns` cannot be combined with TUN. DNS sent to UDP/53 is ordinary tunneled UDP payload, not a local DNS proxy. TCP is terminated by the in-process user-space stack, and TCP, UDP and ICMP flows are dispatched through the same ClientHost policy and selected carrier with no direct fallback. A failed rollback retains the journal and exits nonzero; startup recovery requires the adapter to exist. See [TUN and VPN](tun.md).

StreamCore options: `--streamcore-rate-control fate|brutal|bbr` (default `fate`), `--streamcore-rate-mbps <n>` (only with `brutal`, `0 < n <= 100000`), and `--streamcore-udp-offload` (Linux GSO/GRO, default off; unsupported kernels fall back to the managed path). Requesting `--streamcore-udp-offload` on non-Linux or for a non-StreamCore profile is rejected. `--tls12-compatibility` is a ServerHost option and is rejected for `quicStream`.

Default FastTCP raw uses `protocolProfile: lossyWan` (BBR, 100 Mbps initial pacing and adaptive lossy-WAN tuning) on both ends; explicit `protocolProfile: default` selects the original tuning. TLS-TCP on Linux prefers native OpenSSL 3 with kTLS requested when available and otherwise uses platform TLS; `LINGRAN_TLS_TCP_TLS_BACKEND=portable|platform|openssl|auto` overrides the backend and `LINGRAN_TLS_TCP_KTLS=0` disables kTLS. TLS-TCP multi-carrier auto-tuning is enabled by default but only selects its high-bandwidth profile with a valid positive `LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS` probe (>=300 Mbps: 4 carriers, fixed 24 MiB window, at most 8 flows; lower values: 1 adaptive carrier; absent/invalid: single-carrier manual defaults). `LINGRAN_TLS_TCP_AUTO_HB=0` disables the auto policy and `LINGRAN_TLS_TCP_CARRIERS` sets the carrier count explicitly.

### On-demand elevation

Before opening a privileged device or changing OS state, the CLI requests elevation when the current process lacks the privilege and standard input, output and error are all attached to an interactive terminal. Windows uses a UAC prompt; Linux and macOS use `sudo` with `--preserve-env` for `LINGRAN_*` variables and any configured FastTCP admission-key variable. Lingran never reads the password; the native sudo prompt handles it. Required operations are `run --system-dns`, a `run` with `tun.mode` `split` or `full` (where the OS requires elevation to open the TUN device or change routes), `system-dns-restore`, `system-dns-recover`, and Linux `network-tuning apply`/`restore`. The default three-tier chain treats FastTCP raw elevation as optional: it requests it only when the raw key, device and configuration resolve and the process lacks network-administrator privilege; denying or cancelling continues over StreamCore → TLS-TCP with a warning. Legacy raw-only mode fails closed. When automatic requests are unavailable (redirected stdio, `LINGRAN_NO_ELEVATION=1`, or an elevated relaunch still lacking the privilege), the CLI prints the elevation error and a copy-pasteable command instead. Required elevation that is denied, cancelled or fails exits with code `126`; status and validation commands never request elevation. With elevation, the interactive parent waits for the elevated child and exits with its exit code. The elevated child carries `LINGRAN_ELEVATION_ATTEMPT=1` to prevent relaunch loops.

### system-proxy-restore and system-proxy-recover

`systemProxy.enabled` requires per-run `--system-proxy-consent <windows|linux-gnome|macos>` and `--system-proxy-app-data <existing absolute directory>` on every run of `check-config` and `run`. On macOS use `--system-proxy-service <name>` to select one `networksetup` service (one value; multiple values are rejected). These options are invalid when `systemProxy.enabled` is false, except for the two explicit journal commands. `system-proxy-restore` writes captured values back from the journal and returns; `system-proxy-recover` recovers the journal from an interrupted session. Normal exit restores values before releasing the listener; a failed restore retains the journal and exits nonzero. There is no crash auto-restore or watchdog.

### system-dns, system-dns-restore and system-dns-recover

`--system-dns` is an opt-in on `run` (and accepted by `check-config` for validation) that requires `--system-dns-state-dir <existing absolute non-reparse directory>`; its `journal.json` and `writer.lock` entries, when present, must be regular files. It requires custom DNS with encrypted `doh`/`dot` upstreams using IP-literal endpoints and `--dns-trust-root`, or `udp`/`tcp` upstreams on loopback addresses; `system` mode, Fake-IP, remote plaintext and hostname endpoints are rejected. On Windows, `--system-dns-interface <name>` optionally selects an adapter; without it the active IPv4 default-route adapter is used. On macOS, `--system-dns-service <name>` is required and selects the exact `networksetup` service. Linux rejects both target options.

The client binds `127.0.0.1:53` and `[::1]:53` over UDP and TCP and forwards queries to the configured upstreams directly, not through the proxy tunnel. Binding or policy failure leaves OS DNS unchanged. It writes an integrity-checked journal of the original resolver state before changing it; a failed or cancelled step rolls back completed changes and exits nonzero; if rollback cannot be verified, the journal is kept and recovery is required. Normal exit and cancellation restore what was changed before the listeners stop. An unresolved journal blocks the next takeover (`cli.system_dns_recovery_required`) until you run `system-dns-restore` (write captured values back) or `system-dns-recover` (recover an interrupted session) with the same state directory and target options and enough privileges. A failed restore keeps the journal and exits nonzero. There is no crash auto-recovery or watchdog. `--system-dns` conflicts with TUN mode (`tun.mode` split/full) and `--tun-*` options.

Interactive `run --system-dns`, `system-dns-restore` and `system-dns-recover` request elevation automatically when needed (see On-demand elevation).

### rule-sets-bootstrap

`rule-sets-bootstrap --store <new-empty-or-initialized-dir>` validates the embedded `v20261227` canonical rule sets offline, writes an app-owned update manifest and makes it the initial active bundle. It reads no config or secrets and makes no network request. Afterwards `--rule-set-store <dir>` on `check-config` validates the active bundle offline; `simulate-policy` loads it read-only; `run` also checks the configured public GitHub feed when due and compiles a successful update into the store for the next run (no hot reload).

### network-tuning

Linux-only and never automatic. `status` is read-only. `apply --consent` requires effective root, raises only the `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem` maximums to at most 32 MiB, verifies both write-backs and journals the previous values. `apply --consent --persist` also installs `/etc/sysctl.d/90-lingran-tcp-autotune.conf`; without it the change is runtime-only. `restore --consent` requires root and restores the baseline plus removes the owned drop-in. It never writes `net.core.*`; set `net.core.rmem_max >= 32 MiB` yourself for high UDP throughput.

Interactive `apply`/`restore` requests elevation automatically when needed; non-interactive invocations print a copy-pasteable command instead.

## Client options

| Option | Notes |
| :--- | :--- |
| `--config <file>` | Required for `check-config`, `simulate-policy`, `run`. Strict version-1 JSON. |
| `--facts <file>` | `simulate-policy` only. Strict synthetic flow-facts JSON. |
| `--secret-file-root <dir>` | Owner-only directory containing file credential references (`kind: file`). |
| `--check-secrets` | `check-config` only: resolve credentials and validate host composition; requires `--trust-root`. |
| `--trust-root <file>` | PEM CERTIFICATE bundle (1–64 anchors) replacing platform trust for StreamCore, FastTCP raw and TLS-TCP; required by `run` and `check-config --check-secrets`. |
| `--dns-trust-root <file>` | PEM CERTIFICATE bundle (1–64 anchors) for DoH/DoT DNS upstreams; required when custom DNS uses either encrypted upstream. |
| `--system-dns` | `run` and `check-config` only: opt in to OS resolver takeover with a loopback DNS forwarder. Requires `--system-dns-state-dir` and custom encrypted or loopback DNS policy; `run` requires administrator rights and requests UAC/sudo when interactive and needed (see On-demand elevation). Conflicts with TUN mode and `--tun-*`. |
| `--system-dns-state-dir <dir>` | Existing absolute, non-reparse directory for the takeover journal; required with `--system-dns` and for `system-dns-restore`/`system-dns-recover`. |
| `--system-dns-interface <name>` | Windows target adapter; omitted selects the active IPv4 default-route adapter. Valid with `--system-dns` and the two maintenance commands. |
| `--system-dns-service <name>` | macOS `networksetup` service name; required there. Valid with `--system-dns` and the two maintenance commands. |
| `--rule-set-store <dir>` | Use the active bundle of an initialized local update store instead of embedded rule sets. Rejected when TUN mode is enabled. |
| `--streamcore-rate-control <mode>` | `fate` (default), `brutal` or `bbr` for `streamCore` flows. |
| `--streamcore-rate-mbps <n>` | Fixed send rate for `brutal` only; `0 < n <= 100000`. |
| `--streamcore-udp-offload` | Opt in to Linux `UDP_SEGMENT` (GSO) and `UDP_GRO` on owned StreamCore UDP sockets. Default off. |
| `--system-proxy-consent <os>` | `windows`, `linux-gnome` or `macos`; explicit per-run consent for managed OS proxy changes. |
| `--system-proxy-app-data <dir>` | Existing absolute non-reparse directory for the system-proxy journal. |
| `--system-proxy-service <name>` | macOS `networksetup` service name; valid only with `macos` consent. |
| `--store <dir>` | `rule-sets-bootstrap` only: new empty directory or already initialized store. |
| `--consent` | Required for `network-tuning apply` and `restore`; never implied by config or `run`. |
| `--persist` | `network-tuning apply` only: install the owned `sysctl.d` drop-in for reboot persistence. |
| `--tun-state-dir <dir>` | Optional absolute, non-reparse directory for the exclusive TUN host lock and durable route-transaction journals when `tun.mode` is split or full. Defaults to LocalApplicationData/Lingran/tun with a safe temporary fallback; accepted on Windows, Linux and macOS. |
| `--tun-adapter <name>` | Windows-only optional Wintun adapter name for `run` with TUN enabled; default `Lingran`. Linux and macOS select the platform TUN device automatically and reject this flag. |
| `--tun-create` | Windows-only optional; create the Wintun adapter with the official Wintun driver instead of opening an existing adapter. Rejected on Linux and macOS. |
| `--tun-wintun-dll <file>` | Windows-only optional absolute path to the official `wintun.dll`; without it only the DLL next to the executable is loaded. Rejected on Linux and macOS. |
| `-h`, `--help` | Print help and exit 0. |

## ServerHost commands

```text
Lingran.ServerHost serve --config <file> [options]
Lingran.ServerHost check-config --config <file> [options]
Lingran.ServerHost token <issue|list|revoke|rotate> --store <dir> [options]
Lingran.ServerHost service install|uninstall|status [options]
```

`serve` validates the strict document and starts the cover/exit listeners; `check-config` validates without binding. `--config` and `--store` must be absolute where documented. Token management:

```text
Lingran.ServerHost token issue  --store <absolute-dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list   --store <absolute-dir>
Lingran.ServerHost token revoke --store <absolute-dir> --id <guid>
Lingran.ServerHost token rotate --store <absolute-dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

`issue` creates the store if needed and prints the descriptor and plaintext token once (or writes the token to a new protected file under `--output`). `list` prints descriptors only. `revoke` deletes a token by id. `rotate` atomically replaces the digest for the same id and token directory, so old tokens stop authenticating; authorization values expire after 1–90 days (default 30). Missing stores for list/revoke/rotate fail closed.

### ServerHost options

| Option | Notes |
| :--- | :--- |
| `--config <file>` | Explicit ServerConfig JSON; required for `serve` and `check-config`. |
| `--allow-external-certificate-files` | Allow manual PEM/PFX material from paths or secrets; required for `manualPem` and `manualPfx` on both commands. |
| `--secret-file-root <dir>` | Root directory for `SecretReference` of `kind: file`. |
| `--tls12-compatibility` | Enable TLS 1.2 for legacy/test use; rejected when the document contains `quicStream`. |
| `--ephemeral-ports-for-testing` | Bind public listeners to unused test ports (testing only). |
| `--streamcore-rate-control <mode>` | `fate` (default), `brutal` or `bbr`; explicit StreamCore pacing/congestion strategy. |
| `--streamcore-rate-mbps <n>` | Fixed send rate in Mbps for `brutal`; `0 < n <= 100000`. |
| `--streamcore-udp-offload` | Opt in to Linux GSO/GRO on the shared StreamCore listener (default off). |
| `--fasttcp-bootstrap-port <port>` | Optional explicit bootstrap target port; raw FastTCP auto-mounts it when omitted. |
| `--fasttcp-bootstrap-key-env <name>` | Optional bootstrap HMAC key environment variable (base64/base64url/hex, at least 32 bytes). |
| `--fasttcp-bootstrap-token-store <dir>` | Durable bearer-token directory shared with `token` (optional; explicit mode defaults to in-memory). |
| `--fasttcp-raw-linux-tun <if>` | Opt in to the raw FastTCP listener on an existing Linux TUN interface (root or CAP_NET_ADMIN). |
| `--fasttcp-raw-windivert-dir <path>` | Optional explicit WinDivert.dll path or directory for raw FastTCP (Administrator). On Windows, omitting it uses the bundled WinDivert 2.2.2 x64 files beside the executable when raw FastTCP is opted in with other raw flags. |
| `--fasttcp-raw-windivert-filter <expr>` | Optional explicit WinDivert network-layer filter. When omitted on Windows, a narrow filter is derived from the raw bind address and port. |
| `--fasttcp-raw-key-env <name>` | Environment variable with the raw FastTCP admission key (base64/base64url/hex, at least 16 bytes; default `LINGRAN_FASTTCP_ADMISSION_KEY`). |
| `--fasttcp-raw-port <port>` | Dedicated raw FastTCP TCP listen port for explicit CLI mode (default `quicStream.port + 1`, distinct from `quicStream.port`). |
| `--fasttcp-raw-protocol-profile <default\|lossy-wan>` | Raw FastTCP protocol profile; `lossy-wan` (default) selects BBR with 100 Mbps initial pacing and adaptive lossy-WAN tuning and must match the client. |
| `--windows-service <name>`, `--windows-service-log <file>` | Windows launcher options before `serve`; run under the Service Control Manager and append stdout/stderr to the absolute file. |

Raw FastTCP is auto-enabled beside StreamCore from the config or defaults: port `quicStream.port + 1`, profile `lossyWan`, key variable `LINGRAN_FASTTCP_ADMISSION_KEY`, auto-detected Linux TUN or Windows WinDivert supply, and a bootstrap endpoint auto-mounted on the real cover listener using `tokenStoreDirectory`. It carries TCP, UDP and ICMPv4/ICMPv6 echo, with UDP and ICMP echo on its native appearance datagram channel. Missing key, device or permission prints a warning and keeps cover/StreamCore/TLS-TCP running. `fastTcpRaw.enabled: false` disables the raw listener; explicit `enabled: true` or explicit `--fasttcp-raw-*` CLI flags remain strict and fail when prerequisites are missing. See [Server configuration](server.md#quicstream-fields).

Service management (see [Server configuration](server.md#service-management)):

```text
Lingran.ServerHost service install --config <file> [--name <name>] [--user <user>] [--group <group>] [--dry-run]        # Linux/macOS
Lingran.ServerHost service install --config <file> [--name <name>] [--log <file>] [--no-start] [--dry-run]        # Windows
Lingran.ServerHost service uninstall [--name <name>]
Lingran.ServerHost service status [--name <name>]
```

Default name is `lingran-server`; `--user`/`--group` are Linux/macOS only, `--log`/`--no-start` are Windows only. See [Server configuration](server.md) for fail-closed behavior and platform details.

## Exit codes and output

- `0`: success or help displayed. `1`: runtime, validation, authentication, listener or restore failure. `2`: usage or argument error. `3`: `check-config` rejection.
- Diagnostics go to stderr as `error: <code> [<json-path>]: <message>` where a path applies; structured validation messages may be `error: <code>: <message>`.
- Long-running `run`, `serve` and `network-tuning status` print status lines to stdout; do not parse human prose in scripts when a JSON output is available (`check-config` printed JSON summaries in tests use `LINGRAN_EMIT_JSON=1`).
- No command makes an implicit external request except `run` checking the configured public rule-set feed when due. `simulate-policy`, `check-config` and `rule-sets-bootstrap` are offline.

## Related

- [Client configuration](client.md) and [Server configuration](server.md) for JSON fields.
- [Protocols and modes](protocols.md) for carriers and profiles.
- [Troubleshooting](troubleshooting.md) for common error codes.
- [TUN and VPN](tun.md) for capture configuration, permissions and limits.

---

**English** | [简体中文](../zh-CN/cli.md) · [Documentation index](index.md)
