# Troubleshooting

**English** | [简体中文](../zh-CN/troubleshooting.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

Start with the exact error code and JSON path printed on stderr: `error: <code> [<json-path>]: <message>`. Most failures are caught by `check-config` before any socket is bound. For complete flags see the [CLI reference](cli.md).

## First checks

```bash
tsubasa --help
tsubasa check-config --config /abs/path/client.json
tsubasa check-config --config /abs/path/client.json --check-secrets --trust-root /abs/path/ca.pem
TsubasaSharp.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files
TsubasaSharp.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files --secret-file-root /abs/path/secrets
```

If the error is about credentials, encrypted DNS, a TUN adapter, or L3, add the corresponding flags shown in the [CLI reference](cli.md). `check-config` does not bind listeners or test connectivity.

## Configuration and absolute paths

- `config.path_not_absolute`: a path field is relative or malformed. Every path in the JSON must be absolute. On Windows use forward slashes or doubled backslashes inside JSON string literals, for example `C:\\\\tsubasa\\\\pki\\\\server.pem`.
- `error: --store must be an absolute directory path.`: the `token` command was given a relative `--store`. Use an absolute directory and the same path in `quicStream.tokenStoreDirectory`.
- Unknown field, wrong-case name, duplicate key, comment, or trailing comma: the JSON is strict. Compare against the [server](server.md) or [client](client.md) examples instead of adding extra fields.
- `client_host.unsupported_capability`: a `tun` section was supplied without explicit TUN flags. Plain `run` and `check-config` reject it; see [Windows TUN](windows-tun.md) or use the separate `l3` path.
- Port or listener conflict: the cover listener must not collide on bind address and port. In `http3Exit`, `quicStream.bind:port` must equal one cover listener; in `legacyV0`, the QUIC UDP port is separate from the cover TCP port.

## Certificates and tokens

| Symptom or code | What to check |
| :--- | :--- |
| `host.certificate_preflight_failed` | Certificate and private key are not owner-only, or unreadable. On Unix run `chmod 600` on both files. On Windows allow only the current user, `SYSTEM`, and `Administrators`. |
| Manual certificate rejected | Pass `--allow-external-certificate-files` to both ServerHost `check-config` and `serve`. `manualPem` and `manualPfx` both need it. |
| File secret rejected | Pass `--secret-file-root <dir>`. The secret must be a single owner-only file of at most 4096 bytes under that root. `store` references are not supported by the CLI. |
| `host.quic_stream_credential_store_unavailable` | The `tokenStoreDirectory` does not exist or is not usable. Run `TsubasaSharp.ServerHost token issue --store <absolute-dir> --label <label>` first and use the same absolute directory in the config. |
| Client authentication fails | Issue a new bearer token or rotate the old one, update the environment variable or secret file referenced by `credential`, and confirm the client `serverName` / endpoint host matches the certificate SAN. |
| `UntrustedChain` from `check-config` | The host does not trust the private CA. Browsers and active probes will reject the certificate unless they trust that CA. This warning is not a readiness claim. |

See [Server: Certificates](server.md#certificates) and [Quick start: Protect the TLS files](quick-start.md#protect-the-tls-files). ServerHost `--tls12-compatibility` is rejected with `quicStream` or `l3`; do not use it for a QUIC listener.

## Network and proxy failures

- **Connection refused or timed out:** confirm the server is running, the client endpoint uses the correct profile and port, and the host firewall allows TCP and UDP as required. `legacyV0` uses the cover TCP port and a separate QUIC UDP port; `http3Exit` uses one shared port.
- **TLS or certificate name error:** check the endpoint host, `serverName`, certificate SAN/`serverAuth` EKU, and the exact `--trust-root` passed to `run` or `check-config --check-secrets`.
- **HTTP 407 or SOCKS5 authentication required:** the local proxy has no user/password layer; only applications configured to use it reach the loopback listener. Bind is loopback-only and not a LAN-sharing proxy.
- **Domain names fail under `dns.mode: system`:** domain targets require `dns.mode: custom` in the CLI. With `system` mode use IP literals. See [Client: DNS](client.md#dns).
- **Encrypted DNS fails with `bootstrap_required`:** hostname-based DoH/DoT has no bootstrap address field. Use an IP literal in the `doh` URL or `dot.host`. Pass a separate `--dns-trust-root` that actually trusts the DNS endpoint certificate.
- **`cli.dns_fakeip_unsupported`:** Fake-IP is schema-only and rejected by the CLI.
- **UDP unavailable:** UDP requires LegacyV0, client `quicStream.enableDatagrams: true`, server `quicStream.udpExit.allow` matching the destination and port, and successful DATAGRAM negotiation. `http3Exit` and `quicStream.fec.enabled` do not open UDP exits.
- **QUIC-FEC/1 not connecting:** both sides need `fec.enabled: true`, the client also needs `enableDatagrams: true`, and `tcpFec`/`udpFec` must stay `true`/`false`. A failed plain retry is not automatic. See [QUIC-FEC/1](quic-fec.md).
- **QUIC-UDP-FEC/1 rejected:** it is LegacyV0 only, cannot be combined with `fec.enabled` or `http3Exit`, and needs `udpExit.allow`. See [QUIC-UDP-FEC/1](quic-udp-fec.md).

## TUN, system proxy, and tuning

- **`client_host.unsupported_capability` with `tun`:** legacy TUN needs Windows plus explicit `run --tun-adapter <name> --tun-state-dir <abs-dir>`, a valid Wintun 0.14.1 DLL, and elevation. TUN rejects custom DNS, `systemProxy.enabled`, and `--rule-set-store`. All automated TUN tests are injected-double only; no live Wintun/route path is qualified. See [Windows TUN](windows-tun.md).
- **TUN state or adapter errors:** use an absolute, non-reparse `--tun-state-dir`, ensure the named adapter exists or pass `--tun-create` with the official DLL, and do not run two clients against the same state directory. See the [Windows TUN](windows-tun.md) and [Client: Windows TUN opt-in](client.md#windows-tun-opt-in).
- **System proxy flags rejected:** `--system-proxy-consent` and `--system-proxy-app-data` are valid only when `systemProxy.enabled` is true or for restore/recover. macOS also requires `--system-proxy-service`. An interrupted transaction may block a new start until `tsubasa system-proxy-recover` is run with the same consent arguments. Real OS proxy mutation is not verified. See [Protocols and modes: System proxy](protocols.md#system-proxy).
- **`network-tuning` fails:** it is Linux-only; `apply` and `restore` require effective root plus `--consent`. It changes only `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem` maxima (up to 32 MiB) and never touches `net.core.*`. If the host changed sysctls externally, status may report `applied_inactive`; apply again or restore. See [Linux network tuning](protocols.md#linux-network-tuning).
- **High UDP throughput is clipped:** on Linux set `net.core.rmem_max >= 32 MiB` yourself. Tsubasa-Sharp never writes `net.core.*`; `network-tuning` manages only TCP memory settings.

## L3

| Code or symptom | What to check |
| :--- | :--- |
| `cli.l3_config_required` / `cli.l3_opt_in_required` | An `l3` section and the flags must agree. Pass `--l3 --l3-state-dir <absolute-directory>` to `check-config` and `run`; `run` also needs `--trust-root`. |
| `host.l3_tls12_conflict` | Remove `--tls12-compatibility` when `l3` is configured. |
| `host.l3_platform_unsupported` | Server L3 is only composed for Linux, macOS 14+, and Windows with a WinDivert directory. Check the platform and required fields. |
| `l3.rollback_failed` / `l3.recovery_failed` | Stop and resolve the reported TUN/route/journal transaction before starting again. Do not delete an active state directory. |
| Windows server L3 fails preflight | Supply an absolute `l3.winDivertDllDirectory` containing WinDivert 2.2.2. `serve` verifies the pinned DLL/SYS digests and Authenticode; `check-config` checks syntax only. WinDivert is not WFP kernel NAT and release/LGPL approval is pending. |
| L3 does not pass on one machine or full-tunnel is unproven | Read the platform limits and evidence in [QUIC-L3/1 host opt-in](l3-host.md) and [Status and limits](status.md). Do not use `tun` flags for L3. |

## Getting more detail

- [CLI reference](cli.md) for every flag and range.
- [Server configuration](server.md) and [Client configuration](client.md) for schema details.
- [Security and trust](security.md) for permissions, tokens, and trust limits.
- [Status and limits](status.md) for what is verified and what is not.

---

**English** | [简体中文](../zh-CN/troubleshooting.md) · [Documentation index](index.md)