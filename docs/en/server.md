# Server configuration and operation

**English** | [简体中文](../zh-CN/server.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

`Lingran.ServerHost` is the reference exit server. It always serves an HTTPS **cover** site and can expose either a `quicStream` TCP-exit service or a raw-IP QUIC-L3 exit (`l3`). The two sections are mutually exclusive; without either section the server is cover-only. It runs in the foreground by default; no service is installed automatically and there is no signed installer. Optional C# `service install|uninstall|status` commands manage systemd, launchd or Windows SCM, plus an opt-in macOS L3 LaunchDaemon helper (see [Service management](#service-management) and [L3 host](l3-host.md)).

For flags and exit codes see [CLI reference](cli.md); for raw-IP routing see [QUIC-L3 host opt-in](l3-host.md).

## Configuration file rules

- UTF-8, `version: 1` JSON, at most 262,144 bytes and nesting depth 32.
- Unknown fields, duplicate fields, wrong-case names, comments, trailing commas and non-integer values where integers are required are rejected.
- Every path must be absolute. On Windows write backslashes as `\\` in JSON. Secrets are references, never raw values in the document.
- Validation is static unless noted. Change the file and restart to apply. Failure prints `error: <code> [<json-path>]: <message>` to stderr and exits nonzero.

## Default server example

```json
{
  "version": 1,
  "domains": ["edge.example.com"],
  "listeners": [
    { "id": "public", "bind": "0.0.0.0", "port": 443 }
  ],
  "certificate": {
    "kind": "manualPem",
    "certificate": { "path": "C:\\lingran\\pki\\server.pem" },
    "privateKey": { "path": "C:\\lingran\\pki\\server-key.pem" }
  },
  "cover": {
    "mode": "welcome",
    "welcome": { "brandName": "Example" }
  },
  "quicStream": {
    "profile": "streamCore",
    "tcpFallback": true,
    "fastTcpRaw": {
      "port": 8444,
      "protocolProfile": "lossyWan",
      "admissionKeyEnv": "LINGRAN_FASTTCP_ADMISSION_KEY"
    },
    "bind": "0.0.0.0",
    "port": 8443,
    "tokenStoreDirectory": "C:\\lingran\\example-tokens",
    "allow": [
      { "cidr": "203.0.113.10/32", "ports": [443] }
    ]
  }
}
```

With `profile` omitted it is also `streamCore`; with `tcpFallback` omitted or null on `streamCore`, fallback is enabled. The server then binds StreamCore on UDP `bind:port` and TLS-TCP on the same IP and numeric port using the same certificate, token store and allowlist. It also auto-enables the FastTCP raw listener on a separate TCP port (by default `quicStream.port + 1`, here 8444) with `lossyWan` when the shared admission key in `LINGRAN_FASTTCP_ADMISSION_KEY` and a raw device/permission are available. If the key, device or permission is missing, the auto-enabled raw listener is skipped with a clear warning and cover/StreamCore/TLS-TCP still start. Clients still need trust roots. Replace all placeholders with host-local absolute paths and RFC 5737/test addresses, and set the same admission key on both ends to activate FastTCP raw.

## Top-level fields

| Field | Required | Rules |
| :--- | :--- | :--- |
| `version` | Yes | Integer `1`. |
| `domains` | Yes | 1–32 unique lowercase ASCII host names, each at most 253 characters; the public hostnames clients use. |
| `listeners` | Yes | 1–8 HTTPS cover listeners. Each has a unique `id`, an IP-literal `bind` and `port` 1–65535; two may not share bind address and port. `0.0.0.0` is allowed. |
| `certificate` | Yes | Certificate source; see [Certificates](#certificates). |
| `cover` | Yes | What unauthenticated HTTPS requests see; see [Cover modes](#cover-modes). |
| `quicStream` | No | TCP-exit service: StreamCore (default, with FastTCP raw middle tier and TLS-TCP fallback), direct TLS-TCP, or explicit HTTP/3 cover. Mutually exclusive with `l3`. |
| `l3` | No | Raw-IP QUIC-L3 exit; mutually exclusive with `quicStream`. See [L3 host](l3-host.md). |

## Certificates

`certificate.kind` selects one shape:

| Kind | Fields | Notes |
| :--- | :--- | :--- |
| `manualPem` | `certificate`, `privateKey`, optional `privateKeyPassword` secret reference | Practical CLI path; requires `--allow-external-certificate-files` on `check-config` and `serve`. |
| `manualPfx` | `file`, optional `password` secret reference | Same flag and permission checks. |
| `selfSigned` | `acknowledgeRisk: true` | Fresh ephemeral certificate at every start; high risk and unsuitable when clients pin trust. |
| `acme` | Account, directory, state, challenge and renewal fields | Explicit consent fields including `termsOfServiceAgreed: true`, `allowIssuance: true`, account-key secret reference, HTTPS `directoryUrl`, private `stateDirectory`, challenges and renewal settings. Public-CA issuance and live DNS verification require your own validation; there is no dedicated ACME CLI. |

A file reference is `{ "path": "<absolute path>" }` and is not resolved under `--secret-file-root`. A secret reference is `{ "kind": "environment|file", "name": "..." }`; password fields always use it. The CLI resolves environment/file and rejects `store`. For file secrets, `--secret-file-root <dir>` must contain an owner-only file of at most 4096 bytes. Both certificate and key files must be owner-only (Windows ACL only current user, `SYSTEM`, `Administrators`; Unix no group/other bits). Invalid permissions produce `host.certificate_preflight_failed`. Certificates must be valid for the client-used name with SAN and `serverAuth` EKU. `check-config` prints chain trust and warns if the host OS does not trust it; that warning does not block serving, but browsers and probes may reject the certificate.

## Cover modes

| `cover.mode` | Matching object | Fields |
| :--- | :--- | :--- |
| `welcome` | `welcome` | Optional `brandName`, `tagline`, `description`, `contactEmail`, `language`. |
| `static` | `static` | `rootDirectory`: absolute directory of static files. |
| `mirror` | `mirror` | `upstreamUrl`: HTTPS URL with no userinfo, query or fragment, and not a private or loopback literal. |

Only the object matching `mode` is allowed. Cover is served on every `listeners` entry over HTTPS. Missing/invalid bearer tokens on cover requests are handled as ordinary cover traffic; with `http3Exit` this also applies to HTTP/3 requests.

## quicStream fields

| Field | Default / range | Purpose |
| :--- | :--- | :--- |
| `bind` | Required IP literal | Address for the StreamCore UDP listener, TLS-TCP listener, auto-enabled FastTCP raw listener or HTTP/3 cover listener. |
| `port` | Required 1–65535 | UDP port for StreamCore; with default fallback also the TLS-TCP TCP port. TCP port for `tlsTcp`; for `http3Exit` it must match one cover listener's bind and port. FastTCP raw uses `port + 1` by default and must bind a different port. |
| `tokenStoreDirectory` | Required absolute existing directory | Holds `bearer-tokens.json`; must exist before `check-config`/`serve` (`token issue` creates it if permissions allow). |
| `allow` | Required 1–32 rules | Numeric TCP allowlist: `{ "cidr": "<canonical numeric CIDR>", "ports": [1..64 distinct ports] }`; `/0` rejected, default-deny, no wildcard or hostname. |
| `profile` | `streamCore` | `streamCore`, `tlsTcp` or `http3Exit`; removed/unknown values fail validation. |
| `tlsBackend` | `auto` | `auto`, `platform` or `portable`; only valid for `streamCore`. `platform` fails closed without TLS 1.3; `portable` forces pure C# TLS 1.3 with explicit roots. |
| `tcpFallback` | `true` on `streamCore` | Omitted/null means `true`; `false` disables TLS-TCP fallback. Only valid for `streamCore`. |
| `fastTcpRaw` | enabled with derived defaults on `streamCore` | Optional raw FastTCP middle tier. Omitted or `enabled` not false auto-enables a separate raw TCP listener; `enabled: false` opts out; `enabled: true` makes missing prerequisites a validation or startup error. See the field notes below. |
| `tlsTcpFlowWindowBytes` | 4194304 (4 MiB) | 4096–16777216 bytes; per-flow TLS-TCP credit for `tlsTcp` or StreamCore fallback. Effective flows × window must fit `receiveWindowBudgetBytes`. |
| `receiveWindowBudgetBytes` | 268435456 (256 MiB) | At least 64 MiB; bounds TLS-TCP flow credit/concurrency. |
| `maxConcurrentSessions` | 4 | 1–32. |
| `maxConcurrentFlowsPerConnection` | 64 | 1–256. |
| `maxConcurrentFlows` | 64 | 1–4096; 1–1024 for `streamCore`. |

On the default `streamCore` profile, the raw listener uses `port: quicStream.port + 1` (8443 → 8444) unless `fastTcpRaw.port` overrides it; it must differ from `quicStream.port`, cover listeners and other listeners. `protocolProfile` defaults to `lossyWan` (BBR with 100 Mbps initial pacing and the validated lossy-WAN tuning); explicit `default` selects the original tuning and must match the client. `admissionKeyEnv` defaults to `LINGRAN_FASTTCP_ADMISSION_KEY`, read at `check-config`/`serve` time; key values are never stored or logged. `linuxTunInterface` auto-detects an existing Linux TUN interface (CAP_NET_ADMIN or root required); `winDivertDllPath` auto-discovers the bundled WinDivert 2.2.2 x64 DLL and driver beside the application; `winDivertFilter` defaults to a narrow raw-port filter. `validateOfficialWinDivertSupply` defaults to true, `mtuBytes` to 1500 and `enableTcpTimestamps` to false. The server mounts the FastTCP bootstrap endpoint on the configured real cover listener using the existing `tokenStoreDirectory` and a per-start authority; no raw key file is distributed. With an auto-enabled listener, missing prerequisites record a warning and cover/StreamCore/TLS-TCP still start. Explicit `enabled: true` or explicit raw CLI flags (`--fasttcp-raw-*`) remain strict and fail validation or startup. A client opts out with `fastTcpFallback: false`; the server opts out with `fastTcpRaw.enabled: false`.

Unsupported fields are rejected by configuration validation; DATAGRAM and FEC switches are not part of the current schema. For `http3Exit`, the cover Kestrel listener owns QUIC transport parameters; omitted `congestionControl` resolves to `cubic`, while conflicting QUIC transport tuning fails validation.

## Profiles

**StreamCore, FastTCP raw and TLS-TCP fallback (default).** The shared UDP listener demultiplexes strictly by remote endpoint and session id. Each admitted flow maps to one StreamCore session protected by TLS 1.3 (standard ALPN `h3`, StreamCore admission inside TLS, cover certificate) and then uses the existing TcpExit open header, numeric allowlist and connector. There is no flow mux over StreamCore. Native UDP associations use a dedicated authenticated TLS 1.3 + StreamCore admission control session and carry unordered native datagrams directly on the shared UDP listener under the same numeric allow-list; UDP ASSOCIATE is available only while StreamCore is the active carrier. With fallback enabled the server starts a TLS-TCP listener on the same bind IP and numeric port. The auto-enabled FastTCP raw listener binds the separate raw TCP port (default `quicStream.port + 1`), uses the same cover certificate for TLS 1.3 with raw FastTCP record-look and StreamCore admission, reads the shared admission key from `LINGRAN_FASTTCP_ADMISSION_KEY`, and serves bootstrap tokens from the existing cover/token store. If its key, device or permission is unavailable, it is skipped with a warning and the lower tiers start normally; explicit `fastTcpRaw.enabled: true` and explicit raw CLI flags fail closed instead. Clients perform a real UDP readiness probe and fail new flows over to TLS-TCP with bounded backoff/circuit breaker when UDP fails or is lost; existing flows never migrate. `tcpFallback=false` disables the TLS-TCP listener. TLS 1.3 is mandatory; Windows 10 Schannel lacks it, so `auto`/`portable` selects the pure C# backend there. `check-config` prints the selected carrier/TLS backend without binding and reports an auto-enabled raw listener, including a warning when it would be skipped. The server defaults to `fate` rate control; `--streamcore-rate-control fate|brutal|bbr` and `--streamcore-rate-mbps` (Brutal only) override per run, and are rejected for other profiles.

**TLS-TCP direct (`tlsTcp`).** One real TCP listener on `bind:port`, TLS 1.3 with standard HTTPS ALPN `h2` using the cover certificate, StreamCore admission inside TLS, then credit-windowed multiplexed TCP flows (4 MiB default per-flow window). Rejects options that apply only to other profiles, including QUIC-only tuning, look profile, HTTP/3 co-binding and `tcpFallback`. See [Protocols and modes](protocols.md).

**HTTP/3 cover (`http3Exit`).** Set `bind`/`port` identical to one `listeners` entry; that listener serves HTTP/1.1+HTTP/2 on TCP and HTTP/3 on UDP. TCP exits only; no WebTransport, 0-RTT or HTTP/3 datagrams; cannot combine with `--tls12-compatibility` or removed UDP/FEC settings. See [Protocols and modes](protocols.md).

## Allowlists

The exit connects only to numeric destinations matching an allow rule for the matching transport and port; TCP and UDP are authorized independently, though current profiles serve TCP exits only. No DNS lookup happens in the exit path. If no rule matches, the flow is refused. Allowlists never accept hostnames or wildcards; use example/test/RFC 5737 values in documentation and configs.

## Bearer tokens

Tokens are managed with `token` against the same store directory:

```text
Lingran.ServerHost token issue  --store <absolute-dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list   --store <absolute-dir>
Lingran.ServerHost token revoke --store <absolute-dir> --id <guid>
Lingran.ServerHost token rotate --store <absolute-dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

- `--store` must be absolute. `issue` creates a missing directory when permissions allow; `list`, `revoke` and `rotate` require an existing store.
- `issue` prints the descriptor and plaintext bearer token once. Plaintext cannot be recovered from the store; losing it means issuing a new token or rotating.
- `--output` writes the new token to a new protected file instead of only printing it.
- The store keeps SHA-256 digests in `bearer-tokens.json`, not plaintext. The directory must be private (Unix mode 700; restricted ACL on Windows).
- `rotate --id` replaces that credential's token; `revoke` disables it. In client configuration reference the token via `credential` (environment or owner-only secret file); never paste it into config.

## Command reference

| Command | What it does |
| :--- | :--- |
| `check-config --config <file> [options]` | Strict schema/certificate/token-store/profile validation; does not bind sockets. Returns 0 accepted, 1 rejected. |
| `serve --config <file> [options]` | Starts cover listeners and the optional exit in the foreground; Ctrl+C stops. |
| `service install\|uninstall\|status [options]` | Optional C# service management (systemd, launchd, Windows SCM); `--dry-run` renders previews. See [Service management](#service-management). |
| `token issue\|list\|revoke\|rotate --store <absolute-dir>` | Manages bearer credentials. |
| `--allow-external-certificate-files` | Required for `manualPem`/`manualPfx` material. |
| `--secret-file-root <dir>` | Root for `kind: "file"` secret references only; not certificate/key path references. |
| `--tls12-compatibility` | Cover-only compatibility switch; rejected with `quicStream` or `l3`. |
| `--streamcore-rate-control`, `--streamcore-rate-mbps` | Per-run StreamCore rate-control mode and Brutal rate; rejected for other profiles. |
| `--streamcore-udp-offload` | Opt in to Linux `UDP_SEGMENT` (GSO) and `UDP_GRO` on the shared StreamCore UDP listener; default off, unsupported kernels fall back. |
| `--ephemeral-ports-for-testing` | Testing only. |
| `--help` | Prints command usage. |

## Operating notes

- **Ports:** Default StreamCore with FastTCP raw and TLS-TCP fallback needs the cover TCP port (for example 443), the `quicStream` UDP+TCP port (for example 8443) and the FastTCP raw TCP port (for example 8444), so open TCP 443, UDP 8443, TCP 8443 and TCP 8444 on the host firewall. If the admission key or raw device is unavailable, the raw listener is skipped and the service still uses 443/8443. `http3Exit` serves cover and exit on the matching cover port; `tlsTcp` needs TCP only for the exit.
- **No exit DNS:** clients send numeric destinations; the server authorizes and connects to those numbers. Name resolution, when used, happens on the client through custom DNS.
- **Foreground by default:** extracting an archive installs no service. Optional C# service commands are documented under [Service management](#service-management); Windows accepts `--windows-service <name>` and `--windows-service-log <absolute file>` before `serve` and fails closed outside SCM with `windows_service_unavailable`. Only the configured service manager or supervisor restarts a process. The macOS L3 LaunchDaemon helper is not a general service manager or signed installer.
- **Fail closed:** a missing or denied allow rule, invalid certificate or token store refuses startup or the flow. There is no open relay or direct fallback. See [Security and trust](security.md) and [Troubleshooting](troubleshooting.md).


## Service management

`ServerHost service install|uninstall|status` uses the operating system service manager through explicit argument vectors; nothing is installed during extraction, and `smoke.py` only checks the service command help. The command references the extracted archive and configuration in place: keep their absolute paths unchanged while the service is installed. It does not create users, groups, configuration, certificates, tokens or firewall rules. `--dry-run` prints the rendered unit, plist or Windows registration and exits without changing the host. Uninstall fails closed: if stop/unload fails or readback shows the service still running, the definition is kept and the command returns nonzero.

### Linux (systemd)

```sh
sudo ./server/Lingran.ServerHost service install --config /etc/lingran/server.json --name lingran-server --dry-run
sudo ./server/Lingran.ServerHost service install --config /etc/lingran/server.json --name lingran-server
sudo ./server/Lingran.ServerHost service status --name lingran-server
sudo ./server/Lingran.ServerHost service uninstall --name lingran-server
```

Defaults: unit `/etc/systemd/system/<name>.service`, name `lingran-server`, user and group `root`. Install writes the unit atomically (mode 0644), reads it back, runs `systemctl daemon-reload`, then restarts an active unit or enables and starts an inactive one and verifies it is active. The unit passes `--allow-external-certificate-files`, restarts on failure after 5 seconds and sends `SIGINT` for graceful shutdown; logs go to the systemd journal (`journalctl -u <name>.service`). `--user <user>` and `--group <group>` select a dedicated account that you create and grant access to configuration, PKI and token store first. Uninstall disables and stops the unit, verifies it is inactive, removes the unit and reloads systemd; missing units are reported without changing the host.

### macOS (launchd)

```sh
sudo ./server/Lingran.ServerHost service install --config /etc/lingran/server.json --name lingran-server --dry-run
sudo ./server/Lingran.ServerHost service install --config /etc/lingran/server.json --name lingran-server
sudo ./server/Lingran.ServerHost service status --name lingran-server
sudo ./server/Lingran.ServerHost service uninstall --name lingran-server
```

Defaults: plist `/Library/LaunchDaemons/<label>.plist`, label `lingran-server`, user `root`; `--group` is optional. Install writes the plist atomically (mode 0644), verifies it reads back, sets `root:wheel` ownership, validates with `plutil -lint`, boots out an already-loaded job before replacing the plist, then bootstraps, enables and verifies loaded state. The daemon starts at load, is kept alive on unsuccessful exit and writes logs to `/var/log/<label>.out.log` and `/var/log/<label>.err.log`. Moving the archive requires rerunning install; a loaded job is unloaded, rewritten and reloaded.

### Windows (Service Control Manager)

```text
.\server\Lingran.ServerHost.exe service install --config C:\ProgramData\Lingran\server.json --name lingran-server --dry-run
.\server\Lingran.ServerHost.exe service install --config C:\ProgramData\Lingran\server.json --name lingran-server
.\server\Lingran.ServerHost.exe service status --name lingran-server
.\server\Lingran.ServerHost.exe service uninstall --name lingran-server
```

Defaults: service name `lingran-server`, log file `%ProgramData%\Lingran\logs\server-service.log`, automatic startup, `LocalSystem`, failure recovery restarting after 5, 10 and 30 seconds. `--no-start` registers without starting; `--log <absolute file>` changes the log path. Install refuses an existing service, runs `sc.exe create`, `sc.exe failure` and (unless `--no-start`) `sc.exe start`, then verifies `RUNNING` through `START_PENDING`. Uninstall stops and deletes the service only after verifying stopped state and absence. Install and uninstall require administrator rights. The launcher mode accepts `--windows-service <name>` and `--windows-service-log <absolute file>` before `serve`, reports SCM states, maps stop/shutdown to host cancellation and fails closed with `windows_service_unavailable` outside the SCM.

The macOS L3 LaunchDaemon helper (`service render|install|status|uninstall` with `--label`, `--allow-external-certificate-files`, `--secret-file-root` and render-only `--server-executable`) is separate; see [L3 host](l3-host.md).

---

**English** | [简体中文](../zh-CN/server.md) · [Documentation index](index.md)
