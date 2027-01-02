# Troubleshooting

**English** | [简体中文](../zh-CN/troubleshooting.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

Start with the exact error code and JSON path printed on stderr: `error: <code> [<json-path>]: <message>`. Most failures are caught by `check-config` before any socket is bound. For complete flags see the [CLI reference](cli.md).

## First checks

```bash
lingran --help
lingran check-config --config /abs/path/client.json
lingran check-config --config /abs/path/client.json --check-secrets --trust-root /abs/path/ca.pem
Lingran.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files
Lingran.ServerHost check-config --config /abs/path/server.json --allow-external-certificate-files --secret-file-root /abs/path/secrets
```

If the error is about credentials, encrypted DNS, a TUN adapter, or L3, add the corresponding flags shown in the [CLI reference](cli.md). `check-config` does not bind listeners or test connectivity; with `--system-dns` it only validates takeover policy and the state directory.

## Configuration and absolute paths

- `config.path_not_absolute`: a path field is relative or malformed. Every path in the JSON must be absolute. On Windows use forward slashes or doubled backslashes inside JSON string literals, for example `C:\\lingran\\pki\\server.pem`.
- `error: --store must be an absolute directory path.`: the `token` command was given a relative `--store`. Use an absolute directory and the same path in `quicStream.tokenStoreDirectory`.
- Unknown field, wrong-case name, duplicate key, comment, or trailing comma: the JSON is strict. Compare against the [server](server.md) or [client](client.md) examples instead of adding extra fields.
- `client_host.unsupported_capability`: a `tun` section was supplied without explicit TUN flags. Plain `run` and `check-config` reject it; see [Windows TUN](windows-tun.md) or use the separate `l3` path.
- Port or listener conflict: the cover listener must not collide on bind address and port. In `http3Exit`, `quicStream.bind:port` must equal one cover listener; default `streamCoreV1` uses one numeric port for UDP and the T1 fallback TCP listener, independent of the cover TCP port.

## Certificates and tokens

| Symptom or code | What to check |
| :--- | :--- |
| `host.certificate_preflight_failed` | Certificate and private key are not owner-only, or unreadable. On Unix run `chmod 600` on both files. On Windows allow only the current user, `SYSTEM`, and `Administrators`. |
| Manual certificate rejected | Pass `--allow-external-certificate-files` to both ServerHost `check-config` and `serve`. `manualPem` and `manualPfx` both need it. |
| File secret rejected | Pass `--secret-file-root <dir>`. The secret must be a single owner-only file of at most 4096 bytes under that root. `store` references are not supported by the CLI. |
| `host.quic_stream_credential_store_unavailable` | The `tokenStoreDirectory` does not exist or is not usable. Run `Lingran.ServerHost token issue --store <absolute-dir> --label <label>` first and use the same absolute directory in the config. |
| Client authentication fails | Issue a new bearer token or rotate the old one, update the environment variable or secret file referenced by `credential`, and confirm the client `serverName` / endpoint host matches the certificate SAN. |
| `UntrustedChain` from `check-config` | The host does not trust the private CA. Browsers and clients will reject the certificate unless they trust that CA. This warning is informational, not a trust claim. |

See [Server configuration](server.md) and [Quick start](quick-start.md). ServerHost `--tls12-compatibility` is rejected with `quicStream` or `l3`; do not use it for a QUIC listener.

## Network and proxy failures

- **Connection refused or timed out:** confirm the server is running, the client endpoint uses the correct profile and port, and the host firewall allows TCP and UDP as required. Default `streamCoreV1` uses UDP and TCP on the same `quicStream` port (with T1 fallback on TCP); `http3Exit` shares one cover port; `tlsTcpV1` uses the TCP `quicStream` port.
- **TLS or certificate name error:** check the endpoint host, `serverName`, certificate SAN/`serverAuth` EKU, and the exact `--trust-root` passed to `run` or `check-config --check-secrets`.
- **HTTP 407 or SOCKS5 authentication required:** the local proxy has no user/password layer; only applications configured to use it reach the loopback listener. Bind is loopback-only and not a LAN-sharing proxy.
- **Domain names fail under `dns.mode: system`:** domain targets require `dns.mode: custom` in the CLI. With `system` mode use IP literals. See [Client configuration](client.md).
- **Encrypted DNS fails with `bootstrap_required`:** hostname-based DoH/DoT has no bootstrap address field. Use an IP literal in the `doh` URL or `dot.host`. Pass a separate `--dns-trust-root` that actually trusts the DNS endpoint certificate.
- **`cli.dns_fakeip_unsupported`:** Fake-IP is schema-only and rejected by the CLI.
- **System DNS policy rejected (`system_dns.custom_dns_required`, `system_dns.fakeip_unsupported`, `system_dns.encrypted_or_loopback_upstream_required`, `system_dns.trust_root_required`):** takeover requires `dns.mode: custom`, no Fake-IP, and either DoH/DoT with IP-literal endpoints plus `--dns-trust-root`, or UDP/TCP resolving only to loopback IP addresses. Hostname endpoints and remote plaintext resolvers are not accepted. On macOS pass the exact `networksetup` service with `--system-dns-service`; Linux rejects Windows/macOS target options. `--system-dns` cannot be combined with `--l3` or `--tun-*` (`cli.system_dns_conflict`).
- **`cli.system_dns_state_dir_required` / `cli.system_dns_state_dir_invalid` / `cli.system_dns_backend_unavailable`:** pass an existing absolute, non-reparse `--system-dns-state-dir`; existing `journal.json` and `writer.lock` entries must be regular files. If the platform tools or target options are unavailable, takeover is refused without changing OS DNS. In the desktop client the state directory defaults to the application data directory and is created when takeover starts.
- **Port 53 bind failure or access denied when takeover starts:** both `127.0.0.1:53` and `[::1]:53` must bind for UDP and TCP. Stop or reconfigure another local DNS server on port 53, enable IPv6 loopback, and run with administrator/root privileges. No OS DNS setting is changed when binding fails; if applying fails, rollback is attempted, and an unverified rollback keeps the journal and requires explicit recovery.
- **`cli.system_dns_recovery_required` or desktop `desktop_runtime.system_dns_recovery_required`:** an unresolved takeover journal exists in the state directory. Nothing was overwritten. Run `lingran system-dns-restore --system-dns-state-dir <dir>` or `lingran system-dns-recover --system-dns-state-dir <dir>` with the same target option used to start (`--system-dns-interface` on Windows, `--system-dns-service` on macOS) and sufficient privileges. Exit code `0` and `outcome=Restored` or `outcome=Recovered` confirm the journal was cleared.
- **Restore failed (`cli.system_dns_restore_failed`, `cli.system_dns_recover_failed`, or desktop cleanup failure):** the journal is retained so recovery can be retried. Read the reported target, run the recovery command above, and do not reconnect or reuse the state directory until it succeeds. There is no automatic crash recovery or watchdog.
- **DNS queries fail while the proxy works:** system DNS takeover forwards directly to the configured upstreams, not through the proxy tunnel. If direct access to those upstreams is blocked or their TLS trust is wrong, resolution fails instead of falling back to another resolver. Check direct egress, the `--dns-trust-root` bundle and IP-literal endpoints, then restore or recover DNS before disabling the feature.
- **UDP ASSOCIATE fails closed:** native UDP is available only while StreamCore is the active carrier. T1/TLS-TCP fallback, `tlsTcpV1`, FastTCP raw and `http3Exit` carry TCP exits only and refuse UDP ASSOCIATE; switching away from StreamCore closes existing UDP associations. Restore a working StreamCore primary. UDP payloads are limited to 65468 bytes per datagram (no IP fragmentation) and are dropped if larger; the exit must also allow the numeric destination in the configured allow-list.
- **UDP primary fails:** default `streamCoreV1` requires UDP readiness and a reachable UDP port. If UDP is unavailable or lost, new flows move to same-port T1 when fallback is enabled (the default); existing flows are not migrated, failed Opens are not replayed, and existing UDP associations are closed. Without fallback, fix the UDP firewall/port.
- **Unknown or unsupported profile rejected:** use `streamCoreV1`, `tlsTcpV1` or `http3Exit`, and remove fields that do not belong to the chosen profile. See [Protocols and modes](protocols.md).
- **Desktop traffic stays at 0 B or speed drops to zero:** counters cover only TCP payload forwarded through the desktop runtime's loopback entry, and speed is averaged over the last 3 seconds. Confirm applications use the local proxy endpoint shown in the app; idle speeds fall to 0 B/s, and disconnecting clears the counters. UDP, CLI/TUN/L3 hosts and traffic sent directly to another proxy are not counted, and latency is not measured.

## TUN, system proxy, system DNS, and tuning

- **`client_host.unsupported_capability` with `tun`:** Windows TUN needs Windows plus explicit `run --tun-adapter <name> --tun-state-dir <abs-dir>`, a valid Wintun 0.14.1 DLL, and elevation. TUN rejects custom DNS, `systemProxy.enabled`, and `--rule-set-store`. See [Windows TUN](windows-tun.md).
- **TUN state or adapter errors:** use an absolute, non-reparse `--tun-state-dir`, ensure the named adapter exists or pass `--tun-create` with the official DLL, and do not run two clients against the same state directory. See [Windows TUN](windows-tun.md) and [Client configuration](client.md).
- **System proxy flags rejected:** `--system-proxy-consent` and `--system-proxy-app-data` are valid only when `systemProxy.enabled` is true or for restore/recover. macOS also requires `--system-proxy-service`. An interrupted transaction may block a new start until `lingran system-proxy-recover` is run with the same consent arguments. See the [CLI reference](cli.md).
- **Windows or macOS system DNS target errors:** on Windows use the exact adapter name (without `--system-dns-interface` the active IPv4 default-route adapter is selected; an adapter without an IPv4 default route is not chosen). On macOS the service name must exist, be enabled and match `networksetup -listallnetworkservices`; leading/trailing whitespace, control characters and a leading `-` are rejected. Target options must match those used to create the journal when restoring or recovering.
- **Linux `/etc/resolv.conf` is a symlink or managed by another DNS daemon:** Lingran saves and restores the exact original file, symbolic link or absent file. Another resolver manager may rewrite `resolv.conf` while takeover is active; do not manage the same host resolver concurrently. If restoration fails, keep the journal and use `system-dns-recover`.
- **`network-tuning` fails:** it is Linux-only; `apply` and `restore` require effective root plus `--consent`. It changes only `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem` maxima (up to 32 MiB) and never touches `net.core.*`. If the host changed sysctls externally, status may report `applied_inactive`; apply again or restore. See the [CLI reference](cli.md).
- **High UDP throughput is clipped:** on Linux set `net.core.rmem_max >= 32 MiB` yourself. Lingran never writes `net.core.*`; `network-tuning` manages only TCP memory settings.

## L3

| Code or symptom | What to check |
| :--- | :--- |
| `cli.l3_config_required` / `cli.l3_opt_in_required` | An `l3` section and the flags must agree. Pass `--l3 --l3-state-dir <absolute-directory>` to `check-config` and `run`; `run` also needs `--trust-root`. |
| `host.l3_tls12_conflict` | Remove `--tls12-compatibility` when `l3` is configured. |
| `host.l3_platform_unsupported` | Server L3 is only composed for Linux, macOS 14+, and Windows with a WinDivert directory (Windows archives stage one in `server/`). Check the platform and required fields. |
| `l3.rollback_failed` / `l3.recovery_failed` | Stop and resolve the reported TUN/route/journal transaction before starting again. Do not delete an active state directory. |
| Windows server L3 fails preflight | Set `l3.winDivertDllDirectory` to an absolute directory containing the pinned WinDivert 2.2.2 files (Windows archives stage them in `server/`). `serve` verifies the pinned DLL/SYS digests and Authenticode; `check-config` checks syntax only. WinDivert is not WFP kernel NAT. |
| L3 does not pass on one machine or full-tunnel is unproven | Read the platform requirements in [QUIC-L3/1 host](l3-host.md). Do not use `tun` flags for L3. |

## Getting more detail

- [CLI reference](cli.md) for every flag and range.
- [Server configuration](server.md) and [Client configuration](client.md) for schema details.
- [Security and trust](security.md) for permissions, tokens, and trust limits.
- [QUIC-L3/1 host](l3-host.md) for raw-IP tunnel requirements and limits.

---

**English** | [简体中文](../zh-CN/troubleshooting.md) · [Documentation index](index.md)
