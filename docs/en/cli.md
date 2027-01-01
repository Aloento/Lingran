# CLI reference

**English** | [简体中文](../zh-CN/cli.md) · [Documentation index](index.md) · [Quick start](quick-start.md)

This page lists the command-line surfaces implemented by the two product CLIs in this tree: `lingran` (client) and `Lingran.ServerHost` (server). Flags are taken from the current parsers, not from protocol wishes. Configuration shapes and behavior are described in [Client](client.md), [Server](server.md), and [Protocols and modes](protocols.md).

## Conventions

- Both CLIs reject unknown options and invalid values. JSON configuration files must be UTF-8 version-1 documents with absolute paths where paths are required.
- `<file>`, `<directory>`, and `<name>` are placeholders. Quote paths containing spaces in your shell.
- The client exits `0` for success or clean shutdown, `1` for configuration/runtime failures, and `2` for usage errors. ServerHost `token` rejects a relative `--store` with exit `2`. Failures print an `error: ...` line to stderr.
- `--help` / `-h` prints usage. A missing required argument or an incompatible combination fails before work starts.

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
| `check-config` | Parse and validate the configuration and policy. With `--check-secrets` it also resolves credentials and composes the real host. Does not bind a proxy socket. |
| `simulate-policy` | Evaluate strict synthetic flow facts against the policy without network, DNS, or secret access. |
| `run` | Start the foreground loopback proxy, or an explicitly enabled TUN or L3 path. Requires `--trust-root` (and `--l3` flags when an `l3` section is configured). |
| `system-proxy-restore` | Restore the OS proxy settings from an explicit or interrupted transaction. |
| `system-proxy-recover` | Recover an interrupted OS proxy transaction using the same consent and app-data identity. |
| `rule-sets-bootstrap` | Initialize a local rule-set store offline from the embedded catalog. |
| `network-tuning` | Linux-only: show status, apply TCP memory changes with consent, or restore them. |

## Client option reference

### Validation and composition options

| Option | Used by | Meaning |
| :--- | :--- | :--- |
| `--config <file>` | `check-config`, `simulate-policy`, `run` | Explicit client JSON file. There is no implicit default path. |
| `--facts <file>` | `simulate-policy` | Strict synthetic flow-facts JSON, version 1, 1–256 flows. |
| `--secret-file-root <dir>` | `check-config`, `run` | Owner-only root for `credential` references with `kind: "file"`. |
| `--check-secrets` | `check-config` | Resolve credentials and validate real host composition. Requires `--trust-root`. |
| `--trust-root <file>` | `check-config --check-secrets`, `run` | PEM trust bundle with 1–64 `CERTIFICATE` blocks, at most 1 MiB, replacing platform trust for QUIC. |
| `--dns-trust-root <file>` | `check-config --check-secrets`, `run` | Separate PEM trust bundle for encrypted DoH/DoT upstreams. |
| `--rule-set-store <dir>` | `check-config`, `simulate-policy`, `run` | Use the active bundle of an initialized local rule-set store instead of the embedded catalog. |
| `--store <dir>` | `rule-sets-bootstrap` | Destination for offline initialization. |
| `--consent` | `network-tuning apply`, `network-tuning restore` | Required acknowledgement for the host-global TCP memory change. |
| `--persist` | `network-tuning apply` | Also install `/etc/sysctl.d/90-lingran-tcp-autotune.conf`. |
| `-h`, `--help` | All client commands | Print usage. |

### System proxy options

| Option | Meaning |
| :--- | :--- |
| `--system-proxy-consent <windows\|linux-gnome\|macos>` | Explicit consent platform. Valid only when `systemProxy.enabled` is true, or for the restore/recover commands. |
| `--system-proxy-app-data <directory>` | Existing absolute directory holding system-proxy transaction journals. Required with `--system-proxy-consent`. |
| `--system-proxy-service <name>` | macOS `networksetup` service name; valid only with `macos` consent. |

### Windows TUN options

| Option | Meaning |
| :--- | :--- |
| `--tun-adapter <name>` | `run` only. Open an existing Wintun adapter by name, or the name to create with `--tun-create`. Requires a `tun` section with split/full mode and `--tun-state-dir`. |
| `--tun-state-dir <dir>` | Absolute, non-reparse state directory for the exclusive TUN lock and route-transaction journal. Required with `--tun-adapter`. |
| `--tun-create` | Create the Wintun adapter with elevation instead of opening an existing one. Valid only with `--tun-adapter`. |
| `--tun-wintun-dll <file>` | Absolute path to the official `wintun.dll`. If omitted, only the DLL next to the executable is loaded. Valid only with `--tun-adapter`. |

### L3 options

| Option | Meaning |
| :--- | :--- |
| `--l3` | Explicit opt-in to the QUIC-L3/1 raw-IP TUN host for a config with an `l3` section. Requires `--l3-state-dir` and `--trust-root`. Mutually exclusive with `--tun-*`, legacy `tun`, `systemProxy.enabled`, custom DNS, and `--rule-set-store`. |
| `--l3-state-dir <dir>` | Absolute, non-reparse state directory for the exclusive L3 client TUN lock and route-transaction journal. Required with `--l3`. |

### QUIC-FEC/1 options

These options apply to `run` and `check-config` and override `quicStream.fec` for that run. Defaults shown are the effective configuration defaults when the field is omitted. The client and server must both opt in.

| Option | Range / default | Meaning |
| :--- | :--- | :--- |
| `--quic-fec` / `--no-quic-fec` | default off | Explicitly enable or disable the opt-in `ts1-quic-fec/1` TCP profile. |
| `--quic-fec-block-k <8..64>` | default 64 | Maximum data symbols per block (FEC hello `maxBlockK`). |
| `--quic-fec-parity-r <0..96>` | default 96 | Maximum repair symbols per block (FEC hello `maxParityR`). |
| `--quic-fec-symbol-bytes <64..1400>` | default 1400 | Maximum logical symbol size in bytes. |
| `--quic-fec-block-flush-ms <1..50>` | default 10 | Partial-block flush timer in milliseconds. |
| `--quic-fec-target-residual <0.0001..0.05>` | default 0.002 | Target residual block failure probability. |
| `--quic-fec-max-overhead-ratio <0..1.5>` | default 1.25 | Maximum repair/data ratio. |
| `--quic-fec-report-interval-ms <5..100>` | default 20 | REPORT interval in milliseconds. |
| `--quic-fec-harq` / `--no-quic-fec-harq` | default on | Enable or disable feedback-driven extra parity. |
| `--quic-fec-direct-retransmit` / `--no-quic-fec-direct-retransmit` | default on | Enable or disable deadline-driven DATA retransmit. |
| `--quic-fec-flow-window-bytes <n>` | 1 MiB–64 MiB; default 32 MiB | Per-direction application credit window. |
| `--quic-fec-connection-window-bytes <n>` | 1 MiB–256 MiB; default 64 MiB; at least the flow window | Per-connection credit window. |
| `--quic-fec-max-blocks-ahead <1..512>` | default 512 | Maximum receiver block states ahead. |
| `--quic-fec-allow-plain-fallback` / `--no-quic-fec-allow-plain-fallback` | default off | Retry plain v1 only when the server refuses the FEC ALPN (`0x178`) before bearer. |

QUIC-FEC/1 is TCP only in this build: UDP CDF is not implemented and stays fail-closed. The client usage does not offer `--quic-fec-udp`. ServerHost additionally recognizes `--quic-fec-tcp` / `--no-quic-fec-tcp` and `--quic-fec-udp` / `--no-quic-fec-udp`: TCP must stay enabled and UDP requests are rejected. See [QUIC-FEC/1](quic-fec.md).

### QUIC-UDP-FEC/1 options

These options apply to `run` and `check-config` and override `quicStream.udpFec` for that run. The profile is experimental and best effort; it is not a reliability layer.

| Option | Range / default | Meaning |
| :--- | :--- | :--- |
| `--quic-udp-fec` / `--no-quic-udp-fec` | default off | Explicitly enable or disable the UDP-only QUIC-UDP-FEC/1 profile. |
| `--quic-udp-fec-mode <tail\|block\|both>` | default `tail` | Tail repetition, adaptive block parity, or both. |
| `--quic-udp-fec-small-bytes <0..1400>` | default 128 | Largest payload eligible for k=1 tail repetition; `0` disables it. |
| `--quic-udp-fec-small-pps <1..10000>` | default 200 | Per-flow tail-repetition token bucket in packets per second. |
| `--quic-udp-fec-tail-min-loss <0..0.2>` | default 0.005 | Minimum loss estimate that enables tail/block protection. |
| `--quic-udp-fec-block-k <8..64>` | default 64 | Maximum data symbols per block. |
| `--quic-udp-fec-parity-r <0..96>` | default 96 | Maximum repair symbols per block. |
| `--quic-udp-fec-symbol-bytes <64..1400>` | default 1400 | Maximum symbol width in bytes. |
| `--quic-udp-fec-block-flush-ms <1..20>` | default 5 | Block flush delay from the first DATA symbol. |
| `--quic-udp-fec-target-residual <0.0001..0.05>` | default 0.002 | Target residual block failure probability. |
| `--quic-udp-fec-max-overhead-ratio <0..1.25>` | default 0.25 | Maximum repair/data ratio per block. |
| `--quic-udp-fec-report-interval-ms <20..200>` | default 50 | Reserved UDP_FEC_REPORT interval; no report frames are emitted yet. |
| `--quic-udp-fec-flow-window-bytes <262144..16777216>` | default 1 MiB | Per-flow, per-direction receive memory window. |
| `--quic-udp-fec-connection-window-bytes <1048576..67108864>` | default 8 MiB; at least the flow window | Per-connection shared receive memory window. |
| `--quic-udp-fec-max-blocks-ahead <1..32>` | default 8 | Maximum active/ahead coded blocks per receiver. |
| `--quic-udp-fec-allow-plain-fallback` / `--no-quic-udp-fec-allow-plain-fallback` | default off | Retry plain v1 UDP only on ALPN `0x178` before bearer. |

See [QUIC-UDP-FEC/1](quic-udp-fec.md) for the adaptive behavior and measured limits.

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
| `check-config --config <file> [options]` | Validate strict schema, certificate material, token-store existence, cover settings, and `quicStream` or `l3` profile rules. Does not bind public listeners. |
| `serve --config <file> [options]` | Start the cover listeners and optional exit service in the foreground. Stop with Ctrl+C. |
| `token issue` | Create a bearer credential, print its descriptor and plaintext once, or write the plaintext to a new protected file with `--output`. |
| `token list` | List stored credential descriptors without recovering plaintext. |
| `token revoke --id <guid>` | Disable the credential with that ID. |
| `token rotate --id <guid>` | Replace the token of that credential with a new one. |

### ServerHost options

| Option | Meaning |
| :--- | :--- |
| `--config <file>` | Explicit server JSON file, required by `check-config` and `serve`. |
| `--allow-external-certificate-files` | Allow `manualPem` and `manualPfx` material from paths or secret references; required by both `check-config` and `serve`. |
| `--secret-file-root <dir>` | Root directory for `SecretReference` with `kind: "file"`. Not used for certificate/key `{ "path": ... }` references. |
| `--tls12-compatibility` | Enable TLS 1.2 for legacy/test use. Rejected with `quicStream` or `l3`; not anti-detection eligible. |
| `--ephemeral-ports-for-testing` | Bind public listeners to unused test ports. Testing only. |
| `--quic-fec` / `--no-quic-fec` | Enable or disable the opt-in QUIC-FEC/1 TCP listener profile, overriding `quicStream.fec.enabled`. |
| `--quic-fec-*` | Per-run overrides for `quicStream.fec` tuning: the same names, ranges, and defaults as the client QUIC-FEC/1 table above, plus the ServerHost-only legacy TCP/UDP switches noted there. |
| `--quic-udp-fec` / `--no-quic-udp-fec` and `--quic-udp-fec-*` | Per-run overrides for `quicStream.udpFec` tuning: the same names, ranges, and defaults as the client QUIC-UDP-FEC/1 table above. |
| `--help` / `-h` | Print server usage. |

### Token commands

| Command | Required and optional arguments |
| :--- | :--- |
| `token issue` | `--store <absolute-dir> --label <label>`; optional `--lifetime-days 1-90` and `--output <absolute-new-file>`. |
| `token list` | `--store <absolute-dir>`. |
| `token revoke` | `--store <absolute-dir> --id <guid>`. |
| `token rotate` | `--store <absolute-dir> --id <guid>`; optional `--lifetime-days 1-90` and `--output <absolute-new-file>`. |

`--store` must be an absolute directory path; `issue` creates a missing store directory, while `list`, `revoke`, and `rotate` require an existing store. The store keeps SHA-256 token digests in `bearer-tokens.json`, not plaintext. `--output` must name a new protected file; plaintext is displayed once and cannot be recovered from the store. See [Server: Bearer tokens](server.md#bearer-tokens).

## Notes and failure behavior

- **Per-run overrides:** FEC and UDP-FEC CLI flags override the configuration only for that invocation; the JSON file is not rewritten. Both peers must agree on the selected feature. With `quicStream.profile: streamCoreV1` the client CLI rejects those flags (`cli.quic_fec_config_invalid`), and ServerHost `check-config` and `serve` reject every QUIC-FEC/UDP-FEC flag and override before binding with `host.quic_stream_options_invalid`; `check-config` and `run` print `carrier: StreamCoreV1`, and `--trust-root` (1–64 PEM anchors) is mandatory for `run` and `check-config --check-secrets`. StreamCoreV1 composition checks trust roots, HTTPS endpoints, strict server names and credentials offline; real TLS 1.3 connections need a platform provider that supports TLS 1.3 (Windows 10 Schannel does not).
- **Profile exclusivity:** `quicStream` and `l3` are mutually exclusive on the server. On the client, `l3` conflicts with a configured `tun`, `systemProxy.enabled`, non-system DNS, Fake-IP, and `--rule-set-store`.
- **TUN/L3 opt-in:** Plain `check-config` and `run` reject a `tun` section. `--l3` and `--l3-state-dir` must be supplied together and only with an `l3` section. `run` with L3 also needs `--trust-root`.
- **System proxy and tuning:** System-proxy mutation requires explicit consent and app-data flags. `network-tuning apply` and `restore` require effective root and `--consent`; they never touch `net.core.*` and are never invoked by `run` or `check-config`.
- **No release claim:** This reference describes the current tree. See [Status and limits](status.md) for what is verified and what remains unqualified.

---

**English** | [简体中文](../zh-CN/cli.md) · [Documentation index](index.md)
