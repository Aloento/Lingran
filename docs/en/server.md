# Server configuration and operation

**English** | [简体中文](../zh-CN/server.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

`Lingran.ServerHost` is the reference exit server. It always serves an HTTPS **cover** site and can expose either a QUIC-STREAM/1 exit (`quicStream`) or a raw-IP QUIC-L3/1 exit (`l3`). The two sections are mutually exclusive; without either section the server is cover-only and is not a proxy exit. The server runs in the foreground by default; no service is installed automatically and there is no signed installer. Optional C# ServerHost `service install|uninstall|status` commands manage systemd, launchd and the Windows Service Control Manager (with `--windows-service` launcher support; see `service/README.md`); no shell or PowerShell helper is bundled, and real service-manager installation and runtime are not qualified by archive smoke.

For all flags and exit codes, see the [CLI reference](cli.md). For raw-IP routing, see [QUIC-L3/1 host opt-in](l3-host.md).

## Configuration file rules

- UTF-8, `version: 1` JSON, at most 262,144 bytes and nesting depth 32.
- Unknown fields, duplicate fields, wrong-case names, comments, trailing commas, and non-integer values where integers are required are rejected.
- Every path must be absolute. On Windows write backslashes as `\\` in JSON, for example `C:\\lingran\\pki\\server.pem`.
- Secrets are references, never raw values inside the document.
- Validation is static unless noted. Change the file and restart the server to apply it.
- On failure the CLI prints `error: <code> [<json-path>]: <message>` to stderr and exits nonzero.

## Complete LegacyV0 example

This is the same shape as the [Quick start](quick-start.md), using Windows paths. Replace them with absolute paths on your host. The [HTTP/3 cover profile](#http3-cover-profile), [UDP](#udp-datagram-opt-in), and [FEC](#quic-fec1-tcp-opt-in) sections below show opt-in fragments.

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
    "bind": "0.0.0.0",
    "port": 8443,
    "tokenStoreDirectory": "C:\\lingran\\example-tokens",
    "allow": [
      { "cidr": "1.1.1.1/32", "ports": [443] }
    ]
  }
}
```

## Top-level fields

| Field | Required | Rules |
| :--- | :--- | :--- |
| `version` | Yes | Integer `1`. |
| `domains` | Yes | 1–32 unique lowercase ASCII host names, each at most 253 characters. Put the public hostname clients use here. |
| `listeners` | Yes | 1–8 HTTPS cover listeners. Each has a unique `id`, an IP-literal `bind`, and `port` 1–65535. Two listeners may not share the same bind address and port. `0.0.0.0` is allowed. |
| `certificate` | Yes | Certificate source; see [Certificates](#certificates). |
| `cover` | Yes | What unauthenticated HTTPS requests see; see [Cover modes](#cover-modes). |
| `quicStream` | No | QUIC-STREAM/1 exit service, including TCP/UDP and optional profiles. Mutually exclusive with `l3`. |
| `l3` | No | Raw-IP QUIC-L3/1 exit. Mutually exclusive with `quicStream`. See [QUIC-L3/1 host opt-in](l3-host.md). |

## Certificates

`certificate.kind` selects one shape:

| Kind | Fields | Notes |
| :--- | :--- | :--- |
| `manualPem` | `certificate` (file reference), `privateKey` (file reference), optional `privateKeyPassword` (secret reference) | Practical CLI path. Requires `--allow-external-certificate-files` on both `check-config` and `serve`. |
| `manualPfx` | `file` (file reference), optional `password` (secret reference) | Practical CLI path. Same flag and permission checks. |
| `selfSigned` | `acknowledgeRisk: true` | Generates a fresh ephemeral certificate at each start. High risk; unsuitable for clients that pin trust across restarts. |
| `acme` | Account, directory, state, challenges, and renewal fields | Opt-in host-owned ACME lifecycle. Requires explicit `termsOfServiceAgreed: true`, `allowIssuance: true`, an account key secret reference, an HTTPS `directoryUrl`, a private `stateDirectory`, challenges, and renewal settings. Public-CA issuance and live DNS verification are not qualified, and there is no dedicated ACME CLI management. This guide uses manual PEM/PFX. See the [Config README](../../src/Lingran.Config/README.md) for fields. |

A file reference is `{ "path": "<absolute path>" }`: it is read directly and is not resolved under `--secret-file-root`. A secret reference is `{ "kind": "environment|file", "name": "..." }`. Manual certificate material accepts either shape; password fields always use the secret shape. The CLI resolves `environment` and `file` and rejects `store`. For `kind: "file"`, pass `--secret-file-root <dir>`; the secret must be a single owner-only file of at most 4096 bytes under that root.

Both certificate and key files must be owner-only. On Windows the ACL may grant access only to the current user, `SYSTEM`, and `Administrators`; on Unix clear all group and other bits (`chmod 600`). The server checks both files directly and reports `host.certificate_preflight_failed` if either is too open. Certificates must be valid for the name clients use (SAN and `serverAuth` EKU). See [Quick start: Protect the TLS files](quick-start.md#protect-the-tls-files) for copy-paste commands.

`check-config` prints `certificate: source=manual-pem trust=UntrustedChain ...` plus a warning when the chain is not trusted by the host OS. That warning does not block serving, but browsers and active probes will reject the certificate unless they trust your CA. It is not a readiness or anti-detection claim.

## Cover modes

| `cover.mode` | Matching object | Fields |
| :--- | :--- | :--- |
| `welcome` | `welcome` | Optional `brandName`, `tagline`, `description`, `contactEmail`, `language`. |
| `static` | `static` | `rootDirectory`: absolute directory of static files. |
| `mirror` | `mirror` | `upstreamUrl`: HTTPS URL with no userinfo, query, or fragment, and not a private or loopback literal. |

Only the object matching `mode` is allowed. The cover is served on every `listeners` entry over HTTPS. An invalid or missing bearer token on a cover request is handled as ordinary cover traffic; in `http3Exit` this also applies to HTTP/3 requests.

## QUIC-STREAM/1 exit

`quicStream` is optional. When present, these fields are required unless marked optional:

| Field | Default / range | Purpose |
| :--- | :--- | :--- |
| `bind` | Required; IP literal | Address for the QUIC socket, the shared StreamCoreV1 UDP listener, or the T1/TLS-TCP listener (`tlsTcpV1`, including the fallback TCP listener on the same address). |
| `port` | Required; 1–65535 | Separate UDP port in `legacyV0` and `streamCoreV1`; TCP port in `tlsTcpV1`; with `legacyV0` + `tcpFallback` the same numeric port is used for UDP and the extra T1 TCP listener. With `http3Exit` it must match one cover listener's bind and port. |
| `tokenStoreDirectory` | Required; absolute existing directory | Directory holding `bearer-tokens.json`. It must exist before `check-config` or `serve`; `token issue` creates it when permissions allow. |
| `allow` | Required; 1–32 rules | Numeric TCP destination allowlist. Each rule is `{ "cidr": "<canonical numeric CIDR>", "ports": [1..64 distinct ports] }`. `/0` is rejected. Default-deny; no wildcard or hostname. |
| `udpExit` | Optional; omitted = off | `{ "allow": [ ... ], "socketReceiveBufferBytes": 4194304 }`. `allow` has the same rule shape for UDP; optional `socketReceiveBufferBytes` bounds the requested receive buffer of the connected exit socket from 64 KiB to 16 MiB (default 4 MiB). Forbidden with `http3Exit` and `streamCoreV1`. |
| `fec` | Optional; omitted = off | `{ "enabled": true }` opts into the TCP-only `ts1-quic-fec/1` profile. `tcpFec` must be `true` and `udpFec` must be `false`; UDP CDF is not implemented. Forbidden with `http3Exit` and `streamCoreV1`. Tuning: [QUIC-FEC/1](quic-fec.md). |
| `udpFec` | Optional; omitted = off | `{ "enabled": true }` opts into best-effort UDP repair. Requires `udpExit.allow`, must not be combined with `fec.enabled`, and is forbidden with `http3Exit` and `streamCoreV1`. Tuning: [QUIC-UDP-FEC/1](quic-udp-fec.md). |
| `profile` | `legacyV0` (default), `http3Exit`, `streamCoreV1`, or `tlsTcpV1` | Selects the protocol profile. There is no negotiation or fallback between profiles; `tcpFallback` is the one explicit UDP-first/T1 composite. |

### Allowlists

The exit connects only to numeric destinations that match an allow rule for the matching transport and port. TCP and UDP are authorized independently: a TCP rule never authorizes UDP. No DNS lookup happens in the exit path. If no rule matches, the flow is refused.

### Profiles and tuning

| Field | Default | Allowed values |
| :--- | :--- | :--- |
| `profile` | `legacyV0` | `legacyV0`, `http3Exit`, `streamCoreV1`, `tlsTcpV1` |
| `tcpFallback` | `false` | Boolean; valid only with `legacyV0`. Starts an additional T1/TLS-TCP listener on the same bind address and numeric port as the QUIC UDP listener. |
| `tlsTcpFlowWindowBytes` | 4194304 (4 MiB) | 4096–16777216 bytes; valid for `tlsTcpV1` or `legacyV0` + `tcpFallback`. Effective T1 flows × window must fit `receiveWindowBudgetBytes` (default 256 MiB). |
| `streamReceiveWindowBytes` | 16777216 (16 MiB) | Power of two from 1 MiB to 64 MiB |
| `streamReceiveBufferBytes` | 65536 (64 KiB) | 4 KiB to 1 MiB |
| `connectionFlowControlWindowBytes` | 67108864 (64 MiB) | Power of two from 4 KiB to 256 MiB; at least the stream window |
| `receiveWindowBudgetBytes` | 268435456 (256 MiB) | At least 64 MiB; `maxConcurrentSessions × connectionFlowControlWindowBytes` must not exceed it |
| `congestionControl` | `bbr` for `legacyV0`; `cubic` for `http3Exit`/`streamCoreV1` | `cubic`, `bbr` |
| `bbrInflightGain` | omitted (automatic) | Optional `double?` sender-side BBR inflight-guard gain. Omitted/null resolves to 1.5 only when the effective profile is `legacyV0` and congestion control is `bbr`; otherwise off. `0` disables (valid on any profile as a no-op); an explicit finite value must be in `[1.0, 2.0]`; nonzero values outside `legacyV0`+`bbr` fail (`config.option_not_allowed` at the field path), as do out-of-range/non-finite (`config.out_of_range`) and wrong JSON types (`config.invalid_type`). The guard limits exit→client stream backlog using read-only MsQuic network statistics (activation BDP ≥ 512 KiB, clamp 256 KiB–256 MiB, fail-open); it is absent on CUBIC/http3Exit/FEC/UDP-FEC paths and does not change wire format or native CC. |
| `maxConcurrentSessions` | 4 | 1–32 |
| `maxConcurrentFlowsPerConnection` | 64 | 1–256 |
| `maxConcurrentFlows` | 64 | 1–4096; 1–1024 in `streamCoreV1` |

The receive-window fields and `congestionControl` tune the separate MsQuic listener. LegacyV0 now defaults to BBR on both client and server; set `congestionControl: "cubic"` explicitly to opt out (no automatic fallback). With `profile: http3Exit` the tunnel runs on the cover Kestrel HTTP/3 listener, which owns its QUIC transport parameters: omitted `congestionControl` resolves to `cubic`, while non-default `streamReceiveWindowBytes`, `streamReceiveBufferBytes`, `connectionFlowControlWindowBytes`, or `congestionControl: bbr` fails validation (`config.option_not_allowed` at that field path). `receiveWindowBudgetBytes` remains the validation budget for `maxConcurrentSessions × connectionFlowControlWindowBytes`. For LegacyV0 + BBR, `bbrInflightGain` omitted/null automatically enables the sender-side BBR inflight guard at gain 1.5 for exit→client bulk stream writes (each endpoint applies its own configured value to its outgoing bulk stream direction); set `bbrInflightGain: 0` to disable it, or choose a finite value in `[1.0, 2.0]` to tune. Nonzero values outside LegacyV0 + BBR, non-finite/out-of-range values and wrong JSON types fail validation; FEC/UDP-FEC flows do not create the guard. Pacing remains at the MsQuic default.

QUIC transport uses TLS 1.3 only and never offers 0-RTT. `streamCoreV1` also needs TLS 1.3 from the platform provider; Windows 10 Schannel cannot negotiate TLS 1.3. `--tls12-compatibility` is a cover-only option and is rejected when `quicStream` or `l3` is present. `--ephemeral-ports-for-testing` is for tests only; do not use it in a deployment.

### UDP DATAGRAM opt-in

Add `udpExit` under `quicStream` to allow UDP datagrams. Both peers must opt in: the server has `udpExit.allow`, and the client sets `quicStream.enableDatagrams: true`. The UDP allowlist is independent of the TCP `allow` list.

```json
"quicStream": {
  "bind": "0.0.0.0",
  "port": 8443,
  "tokenStoreDirectory": "C:\\lingran\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ],
  "udpExit": {
    "allow": [ { "cidr": "1.1.1.1/32", "ports": [53] } ],
    "socketReceiveBufferBytes": 4194304
  }
}
```

UDP DATAGRAM is available only in `legacyV0`, is best effort, and has no ordering, retransmission, deduplication, FEC, fragmentation, or reliable fallback. A client that does not negotiate it sees UDP as unavailable. Limits are in [Protocols and modes](protocols.md#udp-datagram-opt-in).

### QUIC-FEC/1 TCP opt-in

QUIC-FEC/1 is selected with `quicStream.fec.enabled: true`, not with `profile`. It is off by default and available only in `legacyV0`. The client must also set `quicStream.fec.enabled: true` and `quicStream.enableDatagrams: true`. An FEC-enabled server enables DATAGRAM for its listener itself; the server schema has no `enableDatagrams` field. Add this inside the existing `quicStream` object:

```json
"fec": { "enabled": true }
```

`tcpFec` must stay `true` and `udpFec` must stay `false`; UDP CDF fails closed. When FEC is enabled, `maxConcurrentSessions × fec.connectionWindowBytes` must not exceed `receiveWindowBudgetBytes`. `check-config` and `serve` print the resolved `quic-fec: enabled=...` line. `--quic-fec`/`--no-quic-fec` and the `--quic-fec-*` tuning flags override the file for that run. No throughput or anti-detection superiority is claimed. See [QUIC-FEC/1](quic-fec.md).

### QUIC-UDP-FEC/1 opt-in

Best-effort UDP repair is selected with `quicStream.udpFec.enabled: true` and requires `udpExit.allow`. It is off by default, available only in `legacyV0`, and rejected with `fec.enabled` or `http3Exit`. The client must set `quicStream.udpFec.enabled: true` and `quicStream.enableDatagrams: true`. Add this inside the existing `quicStream` object and keep `udpExit` configured:

```json
"udpFec": { "enabled": true }
```

The `udpFec` section accepts the tuning fields in [QUIC-UDP-FEC/1](quic-udp-fec.md). The `--quic-udp-fec`/`--no-quic-udp-fec` and `--quic-udp-fec-*` flags override the file for that run.

### HTTP/3 cover profile

Set `profile: http3Exit` and make `quicStream.bind` and `quicStream.port` identical to one `listeners` entry. That listener then serves HTTP/1.1 and HTTP/2 over TCP and HTTP/3 over UDP on the same address and port; there is no separate QUIC listener in this profile.

```json
"listeners": [
  { "id": "public", "bind": "0.0.0.0", "port": 443 }
],
"quicStream": {
  "bind": "0.0.0.0",
  "port": 443,
  "profile": "http3Exit",
  "tokenStoreDirectory": "C:\\lingran\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ]
}
```

`http3Exit` is TCP-exit only. It rejects `udpExit`, `enableDatagrams`, `fec`, and `udpFec`, and cannot be combined with `--tls12-compatibility`. `check-config` reports `profile: http3Exit`, listener HTTP versions including `HTTP/3`, and QUIC `alpn=h3`. WebTransport, 0-RTT, and HTTP/3 datagrams are not implemented. See [Protocols and modes](protocols.md#http3-cover-profile-http3exit) for request handling.

### StreamCoreV1 opt-in profile

Set `profile: streamCoreV1` inside `quicStream` on both the server and the client. Omission keeps the default `legacyV0` QUIC-STREAM/1 path unchanged, and there is no negotiation or fallback between carriers.

```json
"quicStream": {
  "profile": "streamCoreV1",
  "bind": "0.0.0.0",
  "port": 8443,
  "tokenStoreDirectory": "C:\\lingran\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ],
  "maxConcurrentFlows": 64
}
```

The server starts one shared UDP listener on `bind`/`port` with the StreamCore engine's strict remote-endpoint/session-id demux. Each admitted flow maps to one StreamCore session; production protects it with TLS 1.3, ALPN `ts1-streamcore/1`, TS1Q bearer admission inside TLS and the server's cover certificate, then runs the existing TcpExit open header, numeric allow-list and connector. One TLS/StreamCore session carries one proxied TCP flow: there is no mux. `maxConcurrentFlows` bounds concurrent sessions (1–1024). The profile rejects `udpExit`, non-default `fec` and `udpFec`, HTTP/3 cover co-binding and `--tls12-compatibility`; in both `check-config` and `serve`, any `--quic-fec`, `--no-quic-fec`, `--quic-fec-*`, `--quic-udp-fec`, `--no-quic-udp-fec` or `--quic-udp-fec-*` flag is rejected before binding with `host.quic_stream_options_invalid`; the token store directory must already exist. Clients need `--trust-root`, an HTTPS endpoint and strict `serverName` validation, and reject `lookProfile`, `enableDatagrams`, `fec`, `udpFec`, QUIC-FEC CLI flags and overrides. `check-config` reports `profile: streamCoreV1`, `carrier: StreamCoreV1` and `streamcore: bind=... port=... alpn=ts1-streamcore/1 tls=TLS 1.3 allowRules=... maxConcurrentFlows=...` without binding the port or printing the store path.

Runtime TLS 1.3 is mandatory and platform-provided. On Windows 10 (Schannel without TLS 1.3), repository tests verify configuration, offline host/CLI composition and a loopback relay of the shared listener and TcpExit path over the real StreamCore cookie handshake and demux via a test-only session seam; the real TLS 1.3 + TS1Q loopback test is skipped there. No throughput or anti-detection claim is made.

### T1/TLS-TCP opt-in profile

Set `profile: tlsTcpV1` inside `quicStream` on both server and client for an explicit TCP-exit-only carrier. The server starts one real TCP listener on `bind`/`port`, authenticates TLS 1.3 with ALPN `ts1-tls-tcp/1` using the server cover certificate (through platform `SslStream`, or the C# portable TLS 1.3 backend on Windows 10), runs the existing TS1Q bearer admission inside TLS, and multiplexes credit-windowed TCP exit flows through the existing numeric allowlist and connector. Per-flow receive credit defaults to 4 MiB (4 KiB–16 MiB via `tlsTcpFlowWindowBytes`); the server validates the effective-flow × window budget against `receiveWindowBudgetBytes`, and `streamReceiveBufferBytes` remains QUIC-only. `tlsTcpV1` rejects `udpExit`, `fec`, `udpFec`, DATAGRAM, HTTP/3 cover co-binding, `lookProfile` and QUIC-only tuning. With `profile: legacyV0` and `tcpFallback: true`, the server starts the extra T1 TCP listener on the same bind address and numeric port alongside the unchanged QUIC UDP listener; clients opt in separately. T1 has no UDP exit, no FEC, no 0-RTT, no per-frame ACK/SACK/retransmission and no DIRECT fallback. See [T1/TLS-TCP carrier](tls-tcp.md) for architecture, configuration, security boundary and A1 measurements.

## Bearer tokens

Tokens are managed with the `token` command against the same store directory:

```text
Lingran.ServerHost token issue  --store <absolute-dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list   --store <absolute-dir>
Lingran.ServerHost token revoke --store <absolute-dir> --id <guid>
Lingran.ServerHost token rotate --store <absolute-dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

- `--store` must be an absolute directory path. `issue` creates a missing directory when permissions allow; `list`, `revoke`, and `rotate` require an existing store.
- `issue` prints the credential descriptor and the plaintext bearer token once. Losing it means issuing a new token or rotating the old one; plaintext cannot be recovered from the store.
- `--output` writes the new token to a new protected file instead of only printing it.
- The store keeps SHA-256 digests in `bearer-tokens.json`, not plaintext tokens. The directory must be private (Unix mode 700; restricted ACL on Windows).
- `rotate` replaces the token of the credential identified by `--id`; `revoke` disables that credential.
- In the client configuration, reference the token through `credential`, for example an environment variable or an owner-only file under `--secret-file-root`. Do not paste it into the config document.

## Command reference

| Command | What it does |
| :--- | :--- |
| `check-config --config <file> [options]` | Strict schema validation, certificate preflight, token-store existence, and profile checks. Does not bind sockets. Returns 0 when accepted, 1 when rejected. |
| `serve --config <file> [options]` | Starts the cover listeners and the optional exit in the foreground. Stop with Ctrl+C. |
| `service install\|uninstall\|status [options]` | Optional C# OS service management (systemd, launchd, Windows SCM); `service install --dry-run` renders the unit/plist/registration preview. See `service/README.md`; real service-manager runtime is not qualified. |
| `token issue\|list\|revoke\|rotate --store <absolute-dir>` | Manages bearer credentials in the configured store. |
| `--allow-external-certificate-files` | Required for `manualPem` and `manualPfx` certificate/key material. |
| `--secret-file-root <dir>` | Root for `kind: "file"` secret references only. Does not apply to certificate/key `{ "path": ... }` references. |
| `--tls12-compatibility` | Cover-only compatibility switch; rejected with `quicStream` or `l3`. |
| `--quic-fec`, `--no-quic-fec`, `--quic-fec-*` | Per-run overrides for the QUIC-FEC/1 TCP listener profile and its tuning. The client must also opt in. Rejected before binding with `host.quic_stream_options_invalid` when `quicStream.profile` is `streamCoreV1`. Full list: [CLI reference](cli.md). |
| `--quic-udp-fec`, `--no-quic-udp-fec`, `--quic-udp-fec-*` | Per-run overrides for the QUIC-UDP-FEC/1 profile and its tuning. Rejected before binding with `host.quic_stream_options_invalid` when `quicStream.profile` is `streamCoreV1`. Full list: [CLI reference](cli.md). |
| `--ephemeral-ports-for-testing` | Testing only. |
| `--help` | Prints command usage. |

## Operating notes

- **Ports:** LegacyV0 needs the cover TCP port (for example 443) and the separate `quicStream` UDP port (for example 8443). `http3Exit` serves both on the matching cover port. Open the corresponding TCP and UDP ports on the host firewall.
- **No exit DNS:** clients send numeric destinations; the server authorizes and connects to those numbers. Name resolution, when used, happens on the client through custom DNS.
- **Foreground by default unless explicitly installed as a service:** the process has no built-in watchdog or daemon mode and no service is installed by extracting the archive. Optional C# ServerHost `service install|uninstall|status` commands manage systemd, launchd and the Windows Service Control Manager (see `service/README.md`; no shell or PowerShell helper is bundled). The Windows launcher accepts `--windows-service <name>` and `--windows-service-log <absolute file>` before `serve`; outside the Service Control Manager it fails closed with `windows_service_unavailable`. If the process exits, only the configured service manager restart policy (or your supervisor) restarts it. On macOS, the separate unsigned `ServerHost service render|install|status|uninstall` helper installs, inspects and uninstalls an ownership-recorded L3 LaunchDaemon plist that starts the configured ServerHost under launchd; a guarded macOS CI gate passed the real launchd lifecycle in run `53011403330` (root process, TCP cover LISTEN + UDP L3 sockets, protocol logs, graceful SIGTERM stop, clean uninstall) without asserting a TCP TLS 1.3 cover handshake on macOS .NET 11 or routed L3 traffic. It is not a general service manager or signed installer (see [L3 host](l3-host.md#macos-launchdaemon-service-helper)).
- **Fail closed:** without a matching allow rule, or with an invalid certificate or token store, the server refuses to start or refuses the flow. There is no open relay or direct fallback.
- **Next:** configure the [Client](client.md), review [Security and trust](security.md), or fix errors in [Troubleshooting](troubleshooting.md).

---

**English** | [简体中文](../zh-CN/server.md) · [Documentation index](index.md)
