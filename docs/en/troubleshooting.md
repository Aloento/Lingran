# Troubleshooting

**English** | [简体中文](../zh-CN/troubleshooting.md) · [Documentation index](index.md)

Use the error code and JSON path first. `tsubasa` exits `0` on success or clean shutdown, `1` for rejected configuration or runtime failure, and `2` for usage errors. Diagnostics have the form `error: <code> [<json-path>]: <message>` on stderr. Keep server and client in separate terminals while diagnosing.

## First checks

```text
tsubasa help
tsubasa check-config --config client.json
tsubasa check-config --config client.json --check-secrets --trust-root ca.pem
TsubasaSharp.ServerHost check-config --config server.json --allow-external-certificate-files
TsubasaSharp.ServerHost token list --store tokens
```

Plain `check-config` checks the document, not the live TLS connection. `--check-secrets` adds credential resolution and host composition for the client; the server does not need it. Add `--secret-file-root <dir>` only for secret references with `kind: "file"` (for example the client credential, server `privateKeyPassword`/`password`, or a certificate/key supplied as a secret); it does not apply to certificate/key `{ "path": "..." }` file references. Those paths are absolute. For `manualPem`/`manualPfx`, add `--allow-external-certificate-files` to server `check-config` and `serve` whether the material comes from a path or a secret. Add `--dns-trust-root <file>` for encrypted DNS.

## Configuration errors

- **Unknown, duplicate, or malformed field:** the message includes `[$.path.to.field]`. Compare it with [Server configuration](server.md) or [Client configuration](client.md). JSON must be UTF-8, version 1, with no comments, trailing commas, wrong-case names, or raw secrets. The limit is 262,144 bytes and depth 32.
- **A path is rejected:** paths must be absolute, and certificate/key files must pass the owner-only check.
- **A flag is rejected:** `--tls12-compatibility` is cover-only and conflicts with `quicStream`; `--ephemeral-ports-for-testing` is not for deployment. The server needs `--allow-external-certificate-files` for `manualPem` and `manualPfx`. FEC switches that request unsupported modes (`tcpFec: false`/`--no-quic-fec-tcp` or `udpFec: true`/`--quic-fec-udp`) are rejected at validation.

## Certificates and tokens

**`host.quic_stream_credential_store_unavailable [$.quicStream.tokenStoreDirectory]`** — the token store directory does not exist. Issue a token before server `check-config` or `serve`; `token issue` creates the store when the parent permits private permissions. The server does not create it during config validation.

**`host.certificate_preflight_failed [$.certificate]`** — a certificate or key file is readable by another account or group. Restrict both files: on Unix run `chmod 600 /path/to/tsubasa/pki/server.pem /path/to/tsubasa/pki/server-key.pem` for the walkthrough layout; on Windows use the `icacls` commands in [Quick start: Protect the TLS files](quick-start.md#protect-the-tls-files). Allow only the current user, `SYSTEM`, and `Administrators`. ServerHost checks both the certificate and key ACLs, and the message can mention the private key even when the certificate file is the one with broad access; restricting only the folder is not enough.

**`check-config` warns `trust=UntrustedChain`** — this is expected for a private test CA. It does not stop the server, but browsers or probes that do not trust your CA reject the site. Clients must also receive your CA root with `--trust-root`; the leaf must match the hostname in the node endpoint (or `serverName`) and carry the `serverAuth` EKU.

**Missing `--allow-external-certificate-files`** — add it to both server `check-config` and `serve` when using `manualPem` or `manualPfx`.

**Token rejected or `client_host.secret_invalid_format`** — make sure the environment variable or file contains the exact token printed by `server token issue` for that server, with no extra characters. If it was lost, issue a new token or rotate an existing credential and update the client reference.

**Token store operation fails or is denied** — put the store in a private directory (Unix mode 700; Windows owner-only ACL) that your account controls. Shared repository or temp directories with broad inherited ACLs are refused. The store holds digests only; plaintext tokens cannot be recovered from it.

**File secret rejected** — a secret reference with `kind: "file"` needs `--secret-file-root <dir>`; the file must be a single owner-only file of at most 4096 bytes under that root. Certificate/key `{ "path": ... }` references are absolute paths and do not use this root. The `store` secret kind is not supported by the CLI.

## Transport and runtime

**`cli.quic_stream_runtime_unavailable`** — the pinned MsQuic 2.6.5 OpenSSL runtime was not loaded. On Windows use the portable archive or a self-contained publish with `msquic.dll` copied beside the executable. A framework-dependent build may load an older `msquic.dll` from the .NET shared runtime before the app-local copy. On Linux use the portable archive (or place the staged `libmsquic.so.2` beside a self-contained publish) and install `libssl3t64` and `libnuma1`. On macOS use the matching `osx-arm64` or `osx-x64` portable archive (or place `libmsquic.dylib` plus its versioned aliases beside a self-contained publish). See [Install](install.md).

**Client cannot connect or handshake fails** — check, in order: both sides use the same `quicStream.profile`; the LegacyV0 node endpoint uses the server `quicStream` UDP port (for example 8443), not the TCP cover port; the `http3Exit` endpoint uses the shared public cover host and port; TCP/UDP ports are open on the firewall; the client `--trust-root` matches the server certificate issuer; and the endpoint host or `serverName` matches the certificate SAN. For `http3Exit`, the client must first pass an unauthenticated cover GET probe; its TLS and HTTP/3 path has no fallback to TCP or HTTP/2.

**QUIC-FEC/1 connection fails or a flow stalls** — both sides must opt in (`quicStream.fec.enabled: true` or `--quic-fec`), and the client must also set `quicStream.enableDatagrams: true`. The handshake must negotiate DATAGRAM with `MaxDatagramSendSize - 20 >= 64`; otherwise the connection fails closed before any bearer is sent. `tcpFec` must stay `true` and `udpFec` must stay `false` — UDP FEC is rejected at validation and UDP associations fail closed. `allowPlainFallback` retries plain v1 only when explicitly enabled and only on ALPN `0x178` before bearer. If both sides are configured and bulk flows still stall or fail, check the FEC reliability follow-up in [Status and limits](status.md) and see [QUIC-FEC/1](quic-fec.md).

**`cli.dns_trust_root_required`** — encrypted DNS (`doh` or `dot`) needs `--dns-trust-root <file>`. The DNS trust root is separate from the QUIC `--trust-root`.

**`cli.dns_host_rejected ... (bootstrap_required)`** — the CLI DNS schema has no bootstrap address for a hostname-based DoH/DoT upstream. Use an IP literal in the `doh` URL or `dot.host` today. The client never falls back to the OS resolver.

**Domain targets fail while IP targets work** — domain targets require `dns.mode: custom`; in the default `system` mode use absolute IP destinations (SOCKS5 may send IP literals). Every resolved A/AAAA is re-evaluated by policy. If a rule needs a fact that is missing, it is skipped. `fakeIp` is schema-only and is rejected with `cli.dns_fakeip_unsupported`.

**UDP does not work** — both peers must opt in: client `quicStream.enableDatagrams: true` and server `quicStream.udpExit.allow`, both on `legacyV0`; `http3Exit` rejects UDP. The server UDP allowlist is separate from the TCP list. If DATAGRAM is not negotiated, SOCKS5 UDP ASSOCIATE is unavailable and fails closed. Even when enabled, loss, reordering, and drops are expected because there is no retry or fragmentation; there is no reliable fallback. On Linux set `net.core.rmem_max >= 32 MiB` for high-throughput UDP.

## TUN, system proxy, and tuning

**`client_host.unsupported_capability [$.tun]`** — plain `run` and `check-config` reject a configured `tun` section. Use TUN only with `run --tun-adapter <name> --tun-state-dir <dir>` plus a valid IPv4 `split` or `full` config with `includeIpv6: false`, Wintun, and elevation. TUN also rejects custom DNS (`cli.tun_dns_unsupported`), `systemProxy.enabled` (`cli.tun_system_proxy_unsupported`), and `--rule-set-store` (`cli.tun_rule_set_unsupported`). It is numeric IPv4 TCP only.

**`cli.tun_relay_unavailable`** — the selected exit has not reported a connected relay endpoint yet, so TUN has nothing to protect. Ensure the client can connect first and retry. **`tun.state_locked`** means another TUN host is using the state directory. **Rollback or recovery failure** retains the journal and exits nonzero; rerun explicitly with the same state directory while the adapter exists. There is no service or crash auto-restore. Full details: [Windows TUN opt-in](windows-tun.md).

**System proxy consent error** — set `systemProxy.enabled: true` and pass both `--system-proxy-consent <windows|linux-gnome|macos>` and `--system-proxy-app-data <existing-absolute-directory>`; macOS also needs `--system-proxy-service <name>`. Do not pass consent flags when the config disables systemProxy. If a previous run left a journal, start is refused until you run `system-proxy-recover` with the same arguments. Real OS proxy mutation is not verified.

**`network-tuning` fails** — it is Linux-only, and `apply`/`restore` need effective root plus `--consent`. It only changes `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem` maxima (up to 32 MiB), never `net.core.*`, never runs from `run` or `check-config`, and has no automatic restore. Run `network-tuning status` to inspect the current state; tests use a fake filesystem only.

## Policy and proxy use

**Server refuses a destination** — server allowlists accept numeric CIDRs and ports only, default-deny, and have no wildcard or `/0`. TCP and UDP are authorized independently. Add the exact destination range and port, or test with an allowed destination. No DNS is performed at the exit.

**Client policy blocks or routes unexpectedly** — rules are ordered first-match; `route` needs a valid pool, while `block`/`reject` forbid a pool. `ruleSet` must be declared in `ruleSetIds`. Protected ranges cannot be sent to a remote exit. Reproduce with `tsubasa simulate-policy --config client.json --facts facts.json`; the offline report explains matched and skipped rules. Synthetic facts are caller-supplied and do not perform DNS; a simulated route is not authorization to connect.

**Application ignores the proxy** — Tsubasa-Sharp does not transparently capture traffic by default. Configure the application with HTTP proxy or SOCKS5 proxy `127.0.0.1:7890`, or test with `curl.exe -x http://127.0.0.1:7890 -I https://1.1.1.1/`. The listener is loopback-only; LAN sharing is rejected. TUN capture is a separate explicit Windows mode.

**`curl` reports a certificate error for the destination** — that TLS session is between `curl` and the destination through the tunnel; Tsubasa-Sharp carries raw TCP bytes and does not replace the destination certificate. Use a destination whose certificate matches its name, or use `-k` only for a deliberate test.

## Reporting a problem

Include the command, exit code, the `error: <code> [<json-path>]: ...` line, operating system and architecture, whether you used a portable archive or a source build, and the relevant non-secret config snippet. **Redact** bearer tokens, private keys, certificate passwords, and environment values. Do not attach token plaintext or a `bearer-tokens.json` store.

For limits on what has actually been verified, see [Status and limits](status.md).

---

**English** | [简体中文](../zh-CN/troubleshooting.md) · [Documentation index](index.md)
