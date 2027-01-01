# CLI reference

**English** | [简体中文](../zh-CN/cli.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

This page lists the command-line surfaces implemented by `lingran` (client) and `Lingran.ServerHost` (server). Flags come from the current parsers; configuration is described in [Client](client.md), [Server](server.md) and [Protocols and modes](protocols.md).

## Conventions

- Both CLIs reject unknown options and invalid values. JSON configuration files must be UTF-8 version-1 documents; paths that are required to be absolute remain absolute.
- `<file>`, `<directory>` and `<name>` are placeholders. Quote paths containing spaces.
- `lingran` exits `0` for success or clean shutdown, `1` for configuration/runtime failures and `2` for usage errors. ServerHost `token` rejects a relative `--store` with exit `2`. Failures print an `error: ...` line to stderr.
- `--help` / `-h` prints usage. Missing required arguments or incompatible combinations fail before work starts.

## Client commands

```text
lingran help
lingran check-config --config <file> [options]
lingran simulate-policy --config <file> --facts <file> [--rule-set-store <directory>]
lingran run --config <file> [options]
lingran system-proxy-restore --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]
lingran system-proxy-recover --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]
lingran rule-sets-bootstrap --store <directory>
lingran network-tuning status
lingran network-tuning apply --consent [--persist]
lingran network-tuning restore --consent
```

| Command | Purpose |
| :--- | :--- |
| `help` | Print client usage. |
| `check-config` | Parse and validate configuration and policy. With `--check-secrets` it resolves credentials and composes the real host without binding a proxy socket. |
| `simulate-policy` | Evaluate strict synthetic flow facts against policy without network, DNS or secret access. |
| `run` | Start the foreground loopback proxy, or an explicitly enabled TUN or L3 path. StreamCoreV1/T1 require `--trust-root`; L3 requires `--l3 --l3-state-dir`. |
| `system-proxy-restore` / `system-proxy-recover` | Restore or recover an explicit/interrupted OS proxy transaction using the same consent identity. |
| `rule-sets-bootstrap` | Initialize a local rule-set store offline from the embedded catalog. |
| `network-tuning` | Linux-only status/apply/restore for TCP memory maxima with consent. |

## Client options

| Option | Used by | Meaning |
| :--- | :--- | :--- |
| `--config <file>` | `check-config`, `simulate-policy`, `run` | Explicit client JSON file; there is no implicit default path. |
| `--facts <file>` | `simulate-policy` | Strict synthetic flow-facts JSON version 1, 1–256 flows. |
| `--secret-file-root <dir>` | `check-config`, `run` | Owner-only root for `credential` references with `kind: "file"`. |
| `--check-secrets` | `check-config` | Resolve credentials and validate real host composition; requires `--trust-root`. |
| `--trust-root <file>` | `check-config --check-secrets`, `run` | PEM trust bundle with 1–64 `CERTIFICATE` blocks, at most 1 MiB, replacing platform trust for StreamCoreV1/T1/http3Exit. |
| `--dns-trust-root <file>` | `check-config --check-secrets`, `run` | Separate PEM trust bundle for encrypted DoH/DoT upstreams. |
| `--rule-set-store <dir>` | `check-config`, `simulate-policy`, `run` | Use the active bundle of an initialized local rule-set store instead of the embedded catalog. |
| `--streamcore-rate-control <fate\|brutal\|bbr>` | `check-config --check-secrets`, `run` | Explicit StreamCoreV1 rate-control mode, default `fate`; rejected for non-StreamCore profiles. |
| `--streamcore-rate-mbps <n>` | `check-config --check-secrets`, `run` | Fixed Brutal send rate, `0 < n <= 100000`; valid only with `brutal`. |
| `--streamcore-udp-offload` | `check-config --check-secrets`, `run` | Opt in to Linux `UDP_SEGMENT` (GSO) and `UDP_GRO` on owned StreamCoreV1 connected UDP sockets; default off; unsupported kernels fall back. Rejected for non-StreamCore profiles. |
| `--store <dir>` | `rule-sets-bootstrap` | Destination for offline initialization. |
| `--consent` / `--persist` | `network-tuning` | Required acknowledgement for host-global TCP memory changes; `--persist` installs a sysctl.d file. |
| `-h`, `--help` | All client commands | Print usage. |

### System proxy options

| Option | Meaning |
| :--- | :--- |
| `--system-proxy-consent <windows\|linux-gnome\|macos>` | Explicit consent platform; valid only when `systemProxy.enabled` is true or for restore/recover commands. |
| `--system-proxy-app-data <directory>` | Existing absolute directory for system-proxy transaction journals; required with consent. |
| `--system-proxy-service <name>` | macOS `networksetup` service name; only with `macos` consent. |

### Windows TUN options

| Option | Meaning |
| :--- | :--- |
| `--tun-adapter <name>` | `run` only. Open an existing Wintun adapter, or the name to create with `--tun-create`; needs a `tun` section and `--tun-state-dir`. |
| `--tun-state-dir <dir>` | Absolute non-reparse state directory for the exclusive TUN lock and route-transaction journal. |
| `--tun-create` | Create the Wintun adapter with elevation; valid only with `--tun-adapter`. |
| `--tun-wintun-dll <file>` | Absolute path to official `wintun.dll`; if omitted, only the DLL next to the executable is loaded. |

### L3 options

| Option | Meaning |
| :--- | :--- |
| `--l3` | Explicit opt-in to QUIC-L3/1 for a config with an `l3` section; requires `--l3-state-dir` and `--trust-root`; mutually exclusive with `--tun-*`, legacy `tun`, `systemProxy.enabled`, custom DNS and `--rule-set-store`. |
| `--l3-state-dir <dir>` | Absolute non-reparse state directory for the exclusive L3 client TUN lock and route journal. |

## StreamCoreV1 and T1 behavior

`run` defaults to `quicStream.profile: streamCoreV1` with `tcpFallback: true` unless configuration says otherwise. `check-config` prints the selected carrier. StreamCoreV1 requires `--trust-root` (1–64 PEM anchors) for `run` and `check-config --check-secrets`; trust roots, HTTPS endpoints, strict server names and credentials are checked offline. The CLI says which profiles are supported and rejects removed LUC/1, QUIC-FEC/1, QUIC-UDP-FEC/1, LegacyV0 and thin-QUIC options; there are no `--quic-fec-*` or `--quic-udp-fec-*` overrides. `tlsTcpV1` selects T1 directly; `tcpFallback=false` disables fallback and `profile: http3Exit` selects the explicit cover. StreamCore rate-control flags apply only to `streamCoreV1` and are rejected by `tlsTcpV1`/`http3Exit`.

## ServerHost commands

```text
Lingran.ServerHost serve --config <file> [options]
Lingran.ServerHost check-config --config <file> [options]
Lingran.ServerHost token <issue|list|revoke|rotate> --store <absolute-directory> [options]
Lingran.ServerHost token issue --store <absolute-directory> --label <label> [--lifetime-days 1-90] [--output <absolute-new-file>]
Lingran.ServerHost token list --store <absolute-directory>
Lingran.ServerHost token revoke --store <absolute-directory> --id <guid>
Lingran.ServerHost token rotate --store <absolute-directory> --id <guid> [--lifetime-days 1-90] [--output <absolute-new-file>]
```

| Command | Purpose |
| :--- | :--- |
| `check-config --config <file> [options]` | Validate strict schema, certificate material, token-store existence, cover settings and `quicStream` or `l3` profile rules without binding listeners. |
| `serve --config <file> [options]` | Start cover listeners and the optional exit service in the foreground; stop with Ctrl+C. With default `streamCoreV1` + fallback, bind UDP StreamCoreV1 and TCP T1 on the same bind IP/numeric port. |
| `token issue` | Create a bearer credential, print its descriptor and plaintext once, or write plaintext to a new protected file with `--output`. |
| `token list` | List stored credential descriptors without plaintext. |
| `token revoke --id <guid>` | Disable that credential. |
| `token rotate --id <guid>` | Replace that credential's token with a new one. |

### ServerHost options

| Option | Meaning |
| :--- | :--- |
| `--config <file>` | Explicit server JSON file, required by `check-config` and `serve`. |
| `--allow-external-certificate-files` | Allow `manualPem`/`manualPfx` material from paths or secret references; required by both `check-config` and `serve`. |
| `--secret-file-root <dir>` | Root for `SecretReference` with `kind: "file"`; not used for certificate/key path references. |
| `--tls12-compatibility` | Enable TLS 1.2 for legacy/test use; rejected with `quicStream` or `l3` and not anti-detection eligible. |
| `--ephemeral-ports-for-testing` | Bind public listeners to unused test ports; testing only. |
| `--streamcore-rate-control <fate\|brutal\|bbr>` | Explicit StreamCoreV1 rate-control mode, default `fate`; rejected for other profiles. |
| `--streamcore-rate-mbps <n>` | Brutal send rate in Mbps, `0 < n <= 100000`; only with `brutal`. |
| `--streamcore-udp-offload` | Opt in to Linux `UDP_SEGMENT` (GSO) and `UDP_GRO` on the shared StreamCoreV1 listener; default off, unsupported kernels fall back. |
| `--help` / `-h` | Print server usage. |

### Token commands

| Command | Required and optional arguments |
| :--- | :--- |
| `token issue` | `--store <absolute-dir> --label <label>`; optional `--lifetime-days 1-90` and `--output <absolute-new-file>`. |
| `token list` | `--store <absolute-dir>`. |
| `token revoke` | `--store <absolute-dir> --id <guid>`. |
| `token rotate` | `--store <absolute-dir> --id <guid>`; optional `--lifetime-days 1-90` and `--output <absolute-new-file>`. |

`--store` must be absolute; `issue` creates a missing store, while `list`, `revoke` and `rotate` require an existing one. The store keeps SHA-256 token digests in `bearer-tokens.json`, not plaintext. `--output` must be a new protected file; plaintext is shown once and cannot be recovered from the store. See [Server configuration](server.md).

## Notes and failure behavior

- **Profile exclusivity:** `quicStream` and `l3` are mutually exclusive on the server. On the client, `l3` conflicts with configured `tun`, `systemProxy.enabled`, non-system DNS, Fake-IP and `--rule-set-store`. Removed profile names and removed FEC/DATAGRAM/UDP-exit options fail validation before binding.
- **TUN/L3 opt-in:** Plain `check-config` and `run` reject a `tun` section. `--l3` and `--l3-state-dir` must be supplied together with an `l3` section; `run` with L3 also needs `--trust-root`.
- **System proxy and tuning:** System-proxy mutation requires explicit consent and app-data flags. `network-tuning apply`/`restore` require root and `--consent`; they never touch `net.core.*` and are never invoked by `run` or `check-config`.
- **No release claim:** This reference describes the current tree. See [Status and limits](status.md) for verified evidence and unqualified areas.

---

**English** | [简体中文](../zh-CN/cli.md) · [Documentation index](index.md)
