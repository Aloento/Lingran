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

If the error is about credentials, encrypted DNS or TUN options, check the corresponding flags and fields in the [CLI reference](cli.md) and [TUN and VPN](tun.md). `check-config` validates the document, including a TUN section in `split` or `full` mode, without opening a device, creating state directories, changing routes or elevating. With `--system-dns` it only validates takeover policy and the state directory.

## Configuration and absolute paths

- `config.path_not_absolute`: a path field is relative or malformed. Every path in the JSON must be absolute. On Windows use forward slashes or doubled backslashes inside JSON string literals, for example `C:\\lingran\\pki\\server.pem`.
- `error: --store must be an absolute directory path.`: the `token` command was given a relative `--store`. Use an absolute directory and the same path in `quicStream.tokenStoreDirectory`.
- Unknown field, wrong-case name, duplicate key, comment, or trailing comma: the JSON is strict. Compare against the [server](server.md) or [client](client.md) examples instead of adding extra fields.
- `client_host.unsupported_capability`: the configuration requests a capability that the selected host does not support. A `tun` section with `mode: split` or `full` is supported by CLI and Desktop without opt-in flags; check its fields and mode against [TUN and VPN](tun.md).
- Port or listener conflict: the cover listener must not collide on bind address and port. Default `streamCore` uses one numeric port for UDP and the TLS-TCP fallback TCP listener, independent of the cover TCP port; FastTCP raw uses `quicStream.port + 1` on a distinct port; `tlsTcp` uses the TCP `quicStream` port only.

## Certificates and tokens

| Symptom or code | What to check |
| :--- | :--- |
| `host.certificate_preflight_failed` | Certificate and private key are not owner-only, or unreadable. On Unix run `chmod 600` on both files. On Windows allow only the current user, `SYSTEM`, and `Administrators`. |
| Manual certificate rejected | Pass `--allow-external-certificate-files` to both ServerHost `check-config` and `serve`. `manualPem` and `manualPfx` both need it. |
| File secret rejected | Pass `--secret-file-root <dir>`. The secret must be a single owner-only file of at most 4096 bytes under that root. `store` references are not supported by the CLI. |
| `host.quic_stream_credential_store_unavailable` | The `tokenStoreDirectory` does not exist or is not usable. Run `Lingran.ServerHost token issue --store <absolute-dir> --label <label>` first and use the same absolute directory in the config. |
| Client authentication fails | Issue a new bearer token or rotate the old one, update the environment variable or secret file referenced by `credential`, and confirm the client `serverName` / endpoint host matches the certificate SAN. |
| `UntrustedChain` from `check-config` | The host does not trust the private CA. Browsers and clients will reject the certificate unless they trust that CA. This warning is informational, not a trust claim. |

See [Server configuration](server.md) and [Quick start](quick-start.md). ServerHost `--tls12-compatibility` is rejected with `quicStream`; do not use it for StreamCore or TLS-TCP.

## Network and proxy failures

- **Connection refused or timed out:** confirm the server is running, the client endpoint uses the correct profile and port, and the host firewall allows TCP and UDP as required. Default `streamCore` uses UDP and TCP on the same `quicStream` port (StreamCore on UDP, TLS-TCP fallback on TCP); `tlsTcp` uses the TCP `quicStream` port only. FastTCP raw needs TCP 8444 by default plus its shared admission key and raw device/permission on both ends.
- **TLS or certificate name error:** check the endpoint host, `serverName`, certificate SAN/`serverAuth` EKU, and the exact `--trust-root` passed to `run` or `check-config --check-secrets`.
- **HTTP 407 or SOCKS5 authentication required:** the local proxy has no user/password layer; only applications configured to use it reach the loopback listener. Bind is loopback-only and not a LAN-sharing proxy.
- **Domain names fail under `dns.mode: system`:** domain targets require `dns.mode: custom` in the CLI. With `system` mode use IP literals. See [Client configuration](client.md).
- **Encrypted DNS fails with `bootstrap_required`:** hostname-based DoH/DoT has no bootstrap address field. Use an IP literal in the `doh` URL or `dot.host`. Pass a separate `--dns-trust-root` that actually trusts the DNS endpoint certificate.
- **`cli.dns_fakeip_unsupported`:** Fake-IP is schema-only and rejected by the CLI.
- **System DNS policy rejected (`system_dns.custom_dns_required`, `system_dns.fakeip_unsupported`, `system_dns.encrypted_or_loopback_upstream_required`, `system_dns.trust_root_required`):** takeover requires `dns.mode: custom`, no Fake-IP, and either DoH/DoT with IP-literal endpoints plus `--dns-trust-root`, or UDP/TCP resolving only to loopback IP addresses. Hostname endpoints and remote plaintext resolvers are not accepted. On macOS pass the exact `networksetup` service with `--system-dns-service`; Linux rejects Windows/macOS target options. `--system-dns` cannot be combined with TUN mode (`tun.mode` split or full) or `--tun-*` options (`cli.system_dns_conflict`).
- **`cli.system_dns_state_dir_required` / `cli.system_dns_state_dir_invalid` / `cli.system_dns_backend_unavailable`:** pass an existing absolute, non-reparse `--system-dns-state-dir`; existing `journal.json` and `writer.lock` entries must be regular files. If the platform tools or target options are unavailable, takeover is refused without changing OS DNS. In the desktop client the state directory defaults to the application data directory and is created when takeover starts.
- **Port 53 bind failure or access denied when takeover starts:** both `127.0.0.1:53` and `[::1]:53` must bind for UDP and TCP. Stop or reconfigure another local DNS server on port 53, enable IPv6 loopback, and run with administrator/root privileges. No OS DNS setting is changed when binding fails; if applying fails, rollback is attempted, and an unverified rollback keeps the journal and requires explicit recovery.
- **`cli.system_dns_recovery_required` or desktop `desktop_runtime.system_dns_recovery_required`:** an unresolved takeover journal exists in the state directory. Nothing was overwritten. Run `lingran system-dns-restore --system-dns-state-dir <dir>` or `lingran system-dns-recover --system-dns-state-dir <dir>` with the same target option used to start (`--system-dns-interface` on Windows, `--system-dns-service` on macOS) and sufficient privileges. Exit code `0` and `outcome=Restored` or `outcome=Recovered` confirm the journal was cleared.
- **Restore failed (`cli.system_dns_restore_failed`, `cli.system_dns_recover_failed`, or desktop cleanup failure):** the journal is retained so recovery can be retried. Read the reported target, run the recovery command above, and do not reconnect or reuse the state directory until it succeeds. There is no automatic crash recovery or watchdog.
- **DNS queries fail while the proxy works:** system DNS takeover forwards directly to the configured upstreams, not through the proxy tunnel. If direct access to those upstreams is blocked or their TLS trust is wrong, resolution fails instead of falling back to another resolver. Check direct egress, the `--dns-trust-root` bundle and IP-literal endpoints, then restore or recover DNS before disabling the feature.
- **UDP or ICMP fail closed:** all three carriers support UDP and ICMPv4/ICMPv6 echo. StreamCore and FastTCP raw use native unreliable datagrams; TLS-TCP carries each UDP association as a bounded FIFO message stream inside a TLS-TCP flow and serializes ICMP echo inside one flow, so it is slower but usable when only TCP works. Switching the active carrier closes existing UDP and ICMP associations and never migrates them. On native datagram paths payloads are limited to 65468 bytes per datagram (no IP fragmentation) and larger datagrams are dropped. For UDP the exit requires both a destination CIDR and port match in `allow`; for ICMP echo the destination must be inside any configured CIDR.
- **UDP primary fails:** default `streamCore` requires UDP readiness and a reachable UDP port. If UDP is unavailable or lost, new flows move to same-port TLS-TCP when fallback is enabled (the default); new UDP associations then use TLS-TCP's bounded streams, existing flows are never migrated, failed Opens are not replayed, and existing UDP/ICMP associations are closed. Without fallback, fix the UDP firewall/port.
- **Unknown or removed profile rejected:** use `streamCore` or `tlsTcp`, and remove fields that do not belong to the chosen profile; removed legacy profile names and look fields fail validation. See [Protocols and modes](protocols.md).
- **Desktop traffic stays at 0 B or speed drops to zero:** counters cover only TCP payload forwarded through the desktop runtime's loopback entry, and speed is averaged over the last 3 seconds. Confirm applications use the local proxy endpoint shown in the app; idle speeds fall to 0 B/s, and disconnecting clears the counters. UDP, ICMP, CLI/TUN/VPN hosts and traffic sent directly to another proxy are not counted, and latency is not measured.

## TUN, system proxy, system DNS, and tuning

- **TUN is not started or flags are rejected:** set `tun.mode` to `split` (at least one CIDR in `routes`) or `full` (no custom routes); `run` then enters ProxyTunHost automatically. `--tun-adapter`, `--tun-create` and `--tun-wintun-dll` without an enabled `tun` section fail with `cli.tun_config_required`; those three flags are Windows-only and fail on Linux/macOS with `cli.tun_windows_only_option`. TUN rejects custom DNS, `systemProxy.enabled`, `--rule-set-store` and `--system-dns` (`cli.tun_dns_unsupported`, `cli.tun_system_proxy_unsupported`, `cli.tun_rule_set_unsupported`). See [TUN and VPN](tun.md).
- **TUN state, adapter or relay errors:** `cli.tun_relay_unavailable` means no connected direct relay endpoint is available; establish a carrier connection first. `--tun-state-dir` is optional on all platforms (default LocalApplicationData/Lingran/tun with a temporary fallback); if supplied it must be absolute and non-reparse, and only one client may use it at a time. On Windows the default adapter is `Lingran`; ensure it exists or pass `--tun-create` with the official Wintun DLL. On Linux/macOS omit the Windows-only flags and provide root/administrator privileges for device and route changes. Startup and rollback failures retain a journal; resolve them before restarting and never delete an active state directory. Real TUN/elevation paths have not been validated end to end; see [TUN and VPN](tun.md) and [Client configuration](client.md).
- **System proxy flags rejected:** `--system-proxy-consent` and `--system-proxy-app-data` are valid only when `systemProxy.enabled` is true or for restore/recover. macOS also requires `--system-proxy-service`. An interrupted transaction may block a new start until `lingran system-proxy-recover` is run with the same consent arguments. See the [CLI reference](cli.md).
- **Windows or macOS system DNS target errors:** on Windows use the exact adapter name (without `--system-dns-interface` the active IPv4 default-route adapter is selected; an adapter without an IPv4 default route is not chosen). On macOS the service name must exist, be enabled and match `networksetup -listallnetworkservices`; leading/trailing whitespace, control characters and a leading `-` are rejected. Target options must match those used to create the journal when restoring or recovering.
- **Linux `/etc/resolv.conf` is a symlink or managed by another DNS daemon:** Lingran saves and restores the exact original file, symbolic link or absent file. Another resolver manager may rewrite `resolv.conf` while takeover is active; do not manage the same host resolver concurrently. If restoration fails, keep the journal and use `system-dns-recover`.
- **`network-tuning` fails:** it is Linux-only; `apply` and `restore` require effective root plus `--consent`. It changes only `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem` maxima (up to 32 MiB) and never touches `net.core.*`. If the host changed sysctls externally, status may report `applied_inactive`; apply again or restore. See the [CLI reference](cli.md).
- **High UDP throughput is clipped:** on Linux set `net.core.rmem_max >= 32 MiB` yourself. Lingran never writes `net.core.*`; `network-tuning` manages only TCP memory settings.

## TUN and VPN platforms

| Code or symptom | What to check |
| :--- | :--- |
| `mobile.config.tun_split_unsupported` | Android and iOS VPNs always capture all traffic. Set `tun.mode` to `full` or `disabled`; split capture is available on CLI and Desktop with at least one CIDR in `routes`. |
| `cli.tun_relay_unavailable` | `run` needs at least one connected direct relay endpoint before it opens the TUN host. Check node connectivity, credentials, trust root and the selected policy/exit, then retry. |
| Windows TUN backend, device or route failure | TUN needs an elevated Administrator token. Windows uses Wintun 0.14.1 plus the NetTCPIP/PowerShell backend for adapter, addresses, routes and scoped inbound ICMP firewall allowances owned by the TUN transaction. The default adapter is `Lingran`; omit the Windows-only flags on other platforms. Failed rollback or recovery keeps the journal for explicit repair. |
| Linux or macOS TUN device or route failure | Linux and macOS select their platform TUN backend automatically and need root/administrator rights for utun/tun device and route changes. Do not pass `--tun-adapter`, `--tun-create` or `--tun-wintun-dll`. Resolve journal or rollback errors before restarting. |
| Android or iOS VPN fails to start | Android loads `client.json`, `trust-roots.pem` and `secrets/` from the app-private files directory; iOS loads them from App Group `group.to.aloen.lingran`. Both use ProxyTunClient with the shared TUN pipeline, full default routes and a fail-closed DNS placeholder, and require VPN consent on Android. |
| Validation status on a physical device | Windows Wintun/NetTCPIP/firewall and Linux/macOS route backends have code and fake-backend tests; real elevation and real-device TUN/VPN paths have not been validated end to end. WinDivert 2.2.2 backs raw FastTCP only, not proxy TUN. |

## Getting more detail

- [CLI reference](cli.md) for every flag and range.
- [Server configuration](server.md) and [Client configuration](client.md) for schema details.
- [Security and trust](security.md) for permissions, tokens, and trust limits.
- [TUN and VPN](tun.md) for global/split capture, platform permissions and limits.

---

**English** | [简体中文](../zh-CN/troubleshooting.md) · [Documentation index](index.md)
