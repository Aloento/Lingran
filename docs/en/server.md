# Server configuration and operation

**English** | [简体中文](../zh-CN/server.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

`TsubasaSharp.ServerHost` is the reference exit server. It serves an HTTPS **cover** site on one or more listeners and, when `quicStream` is configured, accepts authenticated QUIC exit flows. Without `quicStream` the server is cover-only and is not a proxy exit. The server runs in the foreground by default; no service is installed automatically and there is no signed installer. Optional C# ServerHost `service install|uninstall|status` commands manage systemd, launchd and the Windows Service Control Manager (with `--windows-service` launcher support); see `service/README.md`. No shell or PowerShell helper is bundled, and real service-manager installation and runtime are not qualified by archive smoke.

## Configuration file rules

- UTF-8 version-1 JSON, at most 262,144 bytes and nesting depth 32.
- Unknown fields, duplicate fields, wrong-case names, comments, trailing commas, and non-integer values where integers are required are rejected.
- Paths are absolute. Secrets are references, never raw values inside the document.
- Validation is static unless noted; change the file and restart the server to apply it.
- On failure, the CLI prints `error: <code> [<json-path>]: <message>` to stderr and exits nonzero.

## Complete LegacyV0 example

This is the same shape as the [Quick start](quick-start.md), using Windows paths; replace them with absolute paths on your host. The [HTTP/3](#http3-cover-profile) and [UDP](#udp-datagram-opt-in) sections below show the opt-in fragments.

```json
{
  "version": 1,
  "domains": ["edge.example.com"],
  "listeners": [
    { "id": "public", "bind": "0.0.0.0", "port": 443 }
  ],
  "certificate": {
    "kind": "manualPem",
    "certificate": { "path": "C:\\tsubasa\\pki\\server.pem" },
    "privateKey": { "path": "C:\\tsubasa\\pki\\server-key.pem" }
  },
  "cover": {
    "mode": "welcome",
    "welcome": { "brandName": "Example" }
  },
  "quicStream": {
    "bind": "0.0.0.0",
    "port": 8443,
    "tokenStoreDirectory": "C:\\tsubasa\\example-tokens",
    "allow": [
      { "cidr": "1.1.1.1/32", "ports": [443] }
    ]
  }
}
```

## Top-level fields

| Field | Required | Type and rules |
| :--- | :--- | :--- |
| `version` | Yes | Integer `1`. |
| `domains` | Yes | 1–32 unique lowercase ASCII host names, each at most 253 characters. Put the public hostname clients use here. |
| `listeners` | Yes | 1–8 HTTPS cover listeners. Each has a unique `id`, an IP-literal `bind`, and `port` 1–65535. Two listeners may not share the same bind address and port. `0.0.0.0` is allowed. |
| `certificate` | Yes | Certificate source. See [Certificates](#certificates). |
| `cover` | Yes | What unauthenticated HTTPS requests see. See [Cover modes](#cover-modes). |
| `quicStream` | No | Enables QUIC-STREAM/1 exit service. See [QUIC-STREAM/1 exit](#quic-stream1-exit). Without it the server serves cover only. |

## Certificates

`certificate.kind` selects one shape:

| Kind | Fields | Notes |
| :--- | :--- | :--- |
| `manualPem` | `certificate` (file reference), `privateKey` (file reference), optional `privateKeyPassword` (secret reference) | Practical CLI path. Requires the `--allow-external-certificate-files` flag on both `check-config` and `serve`. |
| `manualPfx` | `file` (file reference), optional `password` (secret reference) | Practical CLI path. Same flag and permission checks. |
| `selfSigned` | `acknowledgeRisk: true` | Generates a fresh ephemeral certificate at each start. High risk and unsuitable for clients that pin trust across restarts. |
| `acme` | ACME account, directory, state, challenges, and renewal fields | Opt-in host-owned ACME lifecycle in ServerHost. Requires explicit `termsOfServiceAgreed: true`, `allowIssuance: true`, an account key secret reference, an HTTPS `directoryUrl`, a private `stateDirectory`, challenges, and renewal settings. Public-CA issuance and live DNS verification are not qualified; no dedicated ACME CLI management exists. This guide uses manual PEM/PFX. See the [Config README](../../src/TsubasaSharp.Config/README.md) for field details. |

Certificate fields accept two reference shapes. A file reference is `{ "path": "<absolute path>" }`: the path is read directly and is not resolved under `--secret-file-root`. A secret reference is `{ "kind": "environment|file", "name": "..." }`; `manualPem` and `manualPfx` accept it in place of a path, and `privateKeyPassword` and `password` always use this shape. The CLI resolves `environment` and `file` secret kinds and rejects `store`. For `kind: "file"`, pass `--secret-file-root <dir>`; the secret must be a single owner-only file of at most 4096 bytes under that root. `manualPem` and `manualPfx` require `--allow-external-certificate-files` for both path-based and secret-based certificate material.

Both certificate and key files must be owner-only. On Windows the ACL may grant access only to the current user, `SYSTEM`, and `Administrators`; on Unix clear all group and other bits (`chmod 600`). The server checks both files directly, not just the folder, and reports `host.certificate_preflight_failed` if either is too open. Certificates must be valid for the name clients use (SAN and `serverAuth` EKU). See [Quick start: Protect the TLS files](quick-start.md#protect-the-tls-files) for copy-paste commands.

`check-config` prints `certificate: source=manual-pem trust=UntrustedChain ...` plus a warning when the chain is not trusted by the host OS. That warning does not block serving, but it means browsers and active probes will reject the certificate unless they trust your CA. It is not a readiness or anti-detection claim.

## Cover modes

| `cover.mode` | Matching object | Fields |
| :--- | :--- | :--- |
| `welcome` | `welcome` | Optional `brandName`, `tagline`, `description`, `contactEmail`, `language`. |
| `static` | `static` | `rootDirectory`: absolute directory of static files. |
| `mirror` | `mirror` | `upstreamUrl`: HTTPS URL with no userinfo, query, or fragment, and not a private or loopback literal. |

Only the object matching `mode` is allowed. The cover is served on every `listeners` entry over HTTPS. An invalid or missing bearer token on a cover request is simply handled as ordinary cover traffic. In `http3Exit`, that also applies to HTTP/3 requests.

## QUIC-STREAM/1 exit

`quicStream` is optional; when present these fields are required unless marked optional:

| Field | Default / range | Purpose |
| :--- | :--- | :--- |
| `bind` | Required; IP literal | Address for the QUIC socket. |
| `port` | Required; 1–65535 | Separate UDP port for LegacyV0. With `http3Exit`, must match a cover listener's bind and port. |
| `tokenStoreDirectory` | Required; absolute existing directory | Directory holding `bearer-tokens.json`. It must exist before server `check-config` or `serve`; `token issue` creates it when permissions allow. |
| `allow` | Required; 1–32 rules | Numeric TCP destination allowlist. Each rule is `{ "cidr": "<canonical numeric CIDR>", "ports": [1..64 distinct ports] }`. `/0` is rejected. Default-deny; no wildcard or hostname. |
| `udpExit` | Optional; omitted = off | `{ "allow": [ ... ], "socketReceiveBufferBytes": 4194304 }`. `allow` uses the same rule shape for UDP; optional `socketReceiveBufferBytes` is the connected UDP exit socket's requested receive buffer, bounded from 64 KiB to 16 MiB (default 4 MiB). Its presence enables the best-effort UDP DATAGRAM exit when the client also opts in. Forbidden with `http3Exit`. |
| `fec` | Optional; omitted = off | QUIC-FEC/1 settings. `{ "enabled": true }` opts this listener into the separate TCP-only `ts1-quic-fec/1` profile and automatically enables DATAGRAM for it. `tcpFec` must stay `true`; `udpFec` must stay `false` (UDP CDF is not implemented). Tuning fields and ranges: [QUIC-FEC/1](quic-fec.md). Enabling FEC is rejected with `http3Exit` (which also rejects DATAGRAM). |
| `profile` | `legacyV0` (default) or `http3Exit` | Selects the protocol profile. There is no negotiation or fallback between them. |

### Allowlists

The exit connects only to numeric destinations that match an allow rule for the matching transport and port. TCP and UDP are authorized independently: a TCP rule never authorizes UDP. No DNS lookup happens in the exit path. If no rule matches, the flow is refused.

### Profiles and tuning

| Field | Default | Allowed values |
| :--- | :--- | :--- |
| `profile` | `legacyV0` | `legacyV0`, `http3Exit` |
| `streamReceiveWindowBytes` | 16777216 (16 MiB) | Power of two from 1 MiB to 64 MiB |
| `streamReceiveBufferBytes` | 65536 (64 KiB) | 4 KiB to 1 MiB |
| `connectionFlowControlWindowBytes` | 67108864 (64 MiB) | Power of two from 4 KiB to 256 MiB; at least the stream window |
| `receiveWindowBudgetBytes` | 268435456 (256 MiB) | At least 64 MiB; `maxConcurrentSessions × connectionFlowControlWindowBytes` must not exceed it |
| `congestionControl` | `cubic` | `cubic`, `bbr` |
| `maxConcurrentSessions` | 4 | 1–32 |
| `maxConcurrentFlowsPerConnection` | 64 | 1–256 |
| `maxConcurrentFlows` | 64 | 1–4096 |

QUIC transport uses TLS 1.3 only and never offers 0-RTT. `--tls12-compatibility` is a cover-only option and is rejected when `quicStream` is present. `--ephemeral-ports-for-testing` is for tests only; do not use it in a deployment.

### UDP DATAGRAM opt-in

Add `udpExit` under `quicStream` to allow UDP datagrams. Both peers must opt in: the server has `udpExit.allow`, and the client sets `quicStream.enableDatagrams: true`. The UDP allowlist is independent of `allow`.

```json
"quicStream": {
  "bind": "0.0.0.0",
  "port": 8443,
  "tokenStoreDirectory": "C:\\tsubasa\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ],
  "udpExit": {
    "allow": [ { "cidr": "1.1.1.1/32", "ports": [53] } ],
    "socketReceiveBufferBytes": 4194304
  }
}
```

UDP DATAGRAM is available only in `legacyV0`, is best effort, and has no ordering, retransmission, deduplication, FEC, fragmentation, or reliable fallback. A client that does not negotiate it sees UDP as unavailable. The protocol limits are in [Protocols and features](protocols.md#udp-datagram-opt-in).

### QUIC-FEC/1 TCP profile (opt-in)

QUIC-FEC/1 is selected with `quicStream.fec.enabled: true` on the server, not with `profile`. It is off by default and available only in `legacyV0`; the client must also set `quicStream.fec.enabled: true` and `quicStream.enableDatagrams: true`. An FEC-enabled server enables DATAGRAM for its listener itself; the server schema has no `enableDatagrams` field. Add this fragment inside the existing `quicStream` object (the required listener fields above still apply):

```json
"fec": { "enabled": true }
```

`tcpFec` must stay `true` and `udpFec` must stay `false`; UDP CDF fails closed. When FEC is enabled, `maxConcurrentSessions × fec.connectionWindowBytes` must not exceed `receiveWindowBudgetBytes`. `check-config` and `serve` print the resolved `quic-fec: enabled=...` line. `--quic-fec`/`--no-quic-fec` and the `--quic-fec-*` tuning flags override the file for that run. No throughput or anti-detection superiority is claimed. See [QUIC-FEC/1](quic-fec.md).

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
  "tokenStoreDirectory": "C:\\tsubasa\\example-tokens",
  "allow": [ { "cidr": "1.1.1.1/32", "ports": [443] } ]
}
```

`http3Exit` is TCP-exit only. It rejects `udpExit` and `enableDatagrams`, and cannot be combined with `--tls12-compatibility`. `check-config` then reports `profile: http3Exit`, listener HTTP versions including `HTTP/3`, and QUIC `alpn=h3`. WebTransport, 0-RTT, and HTTP/3 datagrams are not implemented. See [Protocols and features](protocols.md#http3-cover-profile-http3exit) for request handling.

## Bearer tokens

Tokens are managed with the `token` command against the same store directory:

```text
TsubasaSharp.ServerHost token issue  --store <dir> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
TsubasaSharp.ServerHost token list   --store <dir>
TsubasaSharp.ServerHost token revoke --store <dir> --id <guid>
TsubasaSharp.ServerHost token rotate --store <dir> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

- `issue` prints the credential descriptor and the plaintext bearer token once. Losing it means issuing a new token or rotating the old one; the plaintext cannot be recovered from the store.
- `--output` writes the new token to a new protected file instead of only printing it.
- The store keeps digests in `bearer-tokens.json`, not plaintext tokens. The directory must be private (Unix mode 700; restricted ACL on Windows).
- `rotate` replaces the token of the credential identified by `--id` with a new token; `revoke` disables the credential identified by `--id`.
- In the client configuration, reference the token through `credential` — for example an environment variable or an owner-only file under `--secret-file-root`. Do not paste it into the config document.

## Command reference

| Command | What it does |
| :--- | :--- |
| `check-config --config <file>` | Strict schema validation, certificate preflight, token-store existence, and profile checks. Does not bind sockets. Returns 0 when accepted, 1 when rejected. |
| `serve --config <file>` | Starts the cover listeners and optional QUIC exit in the foreground. Stop with Ctrl+C. |
| `token issue\|list\|revoke\|rotate` | Manages bearer credentials in the configured store. |
| `--allow-external-certificate-files` | Required for `manualPem` and `manualPfx` certificate/key files. |
| `--secret-file-root <dir>` | Root directory for secret references with `kind: "file"` only. Does not apply to certificate/key `{ "path": ... }` file references. |
| `--tls12-compatibility` | Cover-only compatibility switch; rejected with `quicStream`. |
| `--quic-fec`, `--no-quic-fec` | Per-run override enabling or disabling the QUIC-FEC/1 TCP listener profile; the client must also opt in. |
| `--quic-fec-block-k`, `--quic-fec-parity-r`, `--quic-fec-flow-window-bytes`, and other `--quic-fec-*` flags | Per-run overrides for `quicStream.fec` tuning (block/parity/symbol bounds, windows, HARQ, direct retransmit, and report/flush timing). `--quic-fec-udp` and `--no-quic-fec-tcp` fail closed. Full list and ranges: [QUIC-FEC/1](quic-fec.md). |
| `--ephemeral-ports-for-testing` | Testing only. |
| `--help` | Prints command usage. |

## Operating notes

- **Ports:** LegacyV0 needs the cover TCP port (for example 443) and the separate `quicStream` UDP port (for example 8443). `http3Exit` serves both on the matching cover port. Open the corresponding TCP and UDP ports on the host firewall.
- **No exit DNS:** clients send numeric destinations; the server authorizes and connects to those numbers. Name resolution, when used, happens on the client through its custom DNS configuration.
- **Foreground only unless explicitly installed as a service:** the process has no built-in watchdog or daemon mode and no service is installed by the archive. Optional C# ServerHost `service install|uninstall|status` commands manage systemd, launchd and the Windows Service Control Manager (see `service/README.md`; no shell or PowerShell helper is bundled). The Windows launcher accepts `--windows-service <name>` and `--windows-service-log <absolute file>` before `serve`; outside the Service Control Manager it fails closed with `windows_service_unavailable`. If the server process exits, only the configured service manager restart policy (or your supervisor) restarts it.
- **Fail closed:** without a matching allow rule, or with an invalid certificate/token-store setup, the server refuses to start or refuses the flow. There is no open relay or direct fallback.
- **Next:** configure the [Client](client.md), review [Security and trust](security.md), or fix errors in [Troubleshooting](troubleshooting.md).

---

**English** | [简体中文](../zh-CN/server.md) · [Documentation index](index.md)
