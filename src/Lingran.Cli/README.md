# Lingran.Cli

**A bounded, foreground client host for the Lingran thin TCP-exit data path: LegacyV0 QUIC-STREAM/1 (with optional UDP DATAGRAM) or the opt-in HTTP/3 exit profile.**

`lingran` validates a strict client configuration, composes the selected thin carrier — default LegacyV0 QUIC-STREAM/1 (ALPN `ts1-quic-stream/1`) or opt-in Http3Exit over standard HTTP/3 — and exposes the client host's loopback SOCKS5 and HTTP CONNECT listener. It can also evaluate routing policy, use an explicit in-process DNS responder, and apply a managed operating-system proxy setting for the duration of a foreground run.

> [!IMPORTANT]
> Lingran is a clean-room transport foundation; this is not a released, installable v1.0.0 product. The CLI is a development host, not an installer, system service, or unattended daemon. Http3Exit (`quicStream.profile: http3Exit`) is an explicit opt-in on the public cover endpoint. LegacyV0 is the default; its UDP exit is opt-in and available only when both the client `enableDatagrams` and server `udpExit` are configured and the profile is LegacyV0; an explicit Windows TUN opt-in (`run --tun-adapter <name> --tun-state-dir <dir>`) serves numeric IPv4 TCP only and is covered by injected-double tests. A separate explicit QUIC-L3/1 raw-IP opt-in (`run --l3 --l3-state-dir <dir>` with an `l3` config section) composes `L3TunHost`; the client route backend supports Linux, Windows and macOS (the separate Linux `L3TunHost` + QUIC + kernel gateway + target E2E gate passed at reviewed tip `0b99e044` on 2026-12-30 with clean `StopAsync` rollback; Windows Wintun and macOS utun have their own real address/route transaction gates, not live CLI/QUIC tunnel searches or traffic runs; full-tunnel/IPv6 bypass routes are plan/fake-system only on Windows/macOS; macOS adds no signing/DNS takeover), and the CLI end-to-end tests inject TUN/platform/gateway doubles—see [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md). The CLI does not provide Fake-IP, implicit OS-proxy configuration, OS DNS changes, or proxy auto-configuration, and a real remote-node deployment has not been exercised.

## Overview

At a glance:

| Surface | What you get |
| --- | --- |
| Transport | Loopback SOCKS5 TCP CONNECT and HTTP CONNECT always; SOCKS5 UDP ASSOCIATE only when the QUIC-STREAM/1 exit negotiates DATAGRAM and the client enables it |
| Transport | TLS 1.3 with a required caller-supplied trust anchor: default QUIC-STREAM/1 (ALPN `ts1-quic-stream/1`, optional UDP DATAGRAM) or opt-in HTTP/3 (`quicStream.profile: http3Exit`, ALPN `h3`, no TCP/HTTP fallback); no legacy TS1 fallback |
| Name resolution | In-process custom DNS only when `dns.mode: custom` is configured; no DNS listener |
| Routing | Ordered first-match policy rules, built-in protection, runtime-derived health, and native failover/load-balance selection |
| QUIC-L3/1 host (explicit opt-in) | Foreground raw-IP tunnel via `--l3 --l3-state-dir <dir>` with an `l3` section; real `L3TunHost` + `L3QuicClientSession`, Linux/Windows/macOS client route/address backends (the separate Linux client full-path E2E gate passed at reviewed tip `0b99e044` on 2026-12-30, including clean rollback; Windows and macOS have separate real-Wintun/real-utun address/route transaction gates; the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14` (UDP4/TCP4/ICMPv4 echo and translated ICMPv4 errors; UDP6/TCP6/ICMPv6 echo and translated ICMPv6 errors; policy deny and clean rollback; with a test-scoped IPv6 default-path fixture and scoped ICMPv4 type 3 / ICMPv6 type 1 firewall rules verified removed), and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758` (same protocol coverage, policy deny and client/gateway rollback). The historical single-host partial run `52821799186` is recorded in l3-host.md. The Windows client -> Windows WinDivert server same-topology path and Windows/macOS full-tunnel remain unproven; on Windows/macOS full-tunnel/IPv6 bypass routes are plan/fake-system only; macOS adds no signing/DNS takeover) |
| System proxy | Explicit per-run consent with a transactional journal; foreground restore only |
| TCP autotuning | Separate Linux-only, explicit-administrator `network-tuning` commands; never automatic |
| Operations | `check-config`, `run`, offline `simulate-policy`, offline `rule-sets-bootstrap`, and journal-based restore/recover commands |

The CLI composes the same shared `Lingran.ClientHost` used by other hosts through `QuicStreamClientHostComposer.CreateHost`. It adds no alternate egress path: only a policy `Route` decision to an eligible, connected exit is dispatched. Policy denials and carrier failures never fall back to a direct connection.

## Capabilities

- **Strict configuration and diagnostics.** A versioned, schema-checked client document is required. Unknown fields, unsupported capabilities, and inconsistent combinations fail closed with stable, sanitized diagnostics. Optional client `quicStream.profile` selects `legacyV0` (default) or `http3Exit`; LegacyV0 tuning selects receive windows and congestion control (BBR default; explicit `cubic` opts out) and can opt in to DATAGRAM with `enableDatagrams: true` (default false). Omission uses the defaults; `http3Exit` rejects `enableDatagrams`.
- **Explicit carrier profile.** `run` always composes via `QuicStreamClientHostComposer.CreateHost`; `quicStream.profile` selects the frozen default `legacyV0` or the opt-in `http3Exit` profile, with no automatic fallback between them and no legacy TS1 or HTTP-lane carrier. LegacyV0 performs `TS1Q` bearer admission on client stream 0 and carries one TCP exit flow per later client bidirectional stream. Http3Exit uses standard HTTP/3 (`HttpClient`, Version30/RequestVersionExact, TLS 1.3, explicit trust roots and server-name validation) and one authenticated H3 POST per TCP exit flow to the configured public cover endpoint; it never falls back to TCP HTTP/1.1 or HTTP/2, and it rejects `enableDatagrams`/`udpExit` because HTTP/3 datagrams and a UDP exit are not implemented.
- **Real loopback entry.** SOCKS5 and HTTP CONNECT accept numeric TCP destinations. SOCKS5 UDP ASSOCIATE and UDP datagrams are available only in LegacyV0 when the client config sets `quicStream.enableDatagrams: true`, the server config enables `quicStream.udpExit`, and the QUIC peers negotiate RFC 9221 DATAGRAM; otherwise (including always under `http3Exit`) the entry refuses UDP and fails closed as unavailable while the TCP path is unchanged. Explicit domain targets work through the configured custom DNS resolver and are re-evaluated per returned address (for both TCP and UDP).
- **Ordered policy routing.** Explicit `policy.rules` are evaluated in order with first-match semantics. The terminal route uses `policy.defaultPool` subject to the protection boundary. Runtime health is observed from the live QUIC-STREAM/1 exit session, not by probing destinations.
- **Offline policy what-if.** `simulate-policy` compiles the configured policy and evaluates a strict caller-supplied facts document. It prints the real decision and explanation without listening, connecting, resolving, or changing anything.
- **Local rule sets.** The embedded rule-set catalog is the default. A pre-initialized store can be loaded read-only for checks and used with the foreground feed scheduler during `run`; updates require a restart.
- **Managed OS proxy, opt-in only.** Windows current-user Internet Settings, per-user Linux GNOME settings, and a caller-selected macOS network service are available through explicit consent flags. No setting is changed without them.
- **Explicit Linux TCP autotuning.** A separate administrator-only command group previews, applies, persists, restores and journals a bounded `net.ipv4.tcp_wmem`/`tcp_rmem` maximum raise. It is never part of `run` or `check-config`.

## Usage

```text
lingran check-config --config <client.json> [--secret-file-root <directory>] [--check-secrets] [--trust-root <file>]
    [--dns-trust-root <file>]
    [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]]
    [--rule-set-store <directory>]

lingran run --config <client.json> [--secret-file-root <directory>] [--trust-root <file>]
    [--dns-trust-root <file>]
    [--system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory> [--system-proxy-service <name>]]
    [--rule-set-store <directory>]

lingran simulate-policy --config <client.json> --facts <flow-facts.json> [--rule-set-store <directory>]

lingran rule-sets-bootstrap --store <directory>
lingran system-proxy-restore --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory>
    [--system-proxy-service <name>]
lingran system-proxy-recover --system-proxy-consent <windows|linux-gnome|macos> --system-proxy-app-data <directory>
    [--system-proxy-service <name>]
lingran network-tuning status
lingran network-tuning apply --consent [--persist]
lingran network-tuning restore --consent
lingran help
```

| Command | Purpose |
| --- | --- |
| `check-config` | Validate the configuration, capability checks, compiled policy, optional rule-set store, and optional system-proxy consent. |
| `run` | Validate the same inputs, start the real client host, and block in the foreground until shutdown. |
| `simulate-policy` | Offline what-if only: evaluate strict synthetic flow facts against the real compiled policy and print each decision and explanation; no host starts. |
| `rule-sets-bootstrap` | Initialize a new app-owned rule-set store offline from the embedded v20261227 release. |
| `system-proxy-restore` | Restore the previous OS proxy values recorded in the journal for the selected mode. |
| `system-proxy-recover` | Resolve an interrupted system-proxy transaction from its journal. |
| `network-tuning status` | Read-only Linux preview of current `tcp_wmem`/`tcp_rmem`, the bounded target, ownership and recovery state. |
| `network-tuning apply --consent [--persist]` | Explicit effective-root Linux change: raise only the TCP autotune maximum to 32 MiB with verified read-back and a journal; optionally install the owned drop-in. |
| `network-tuning restore --consent` | Explicit effective-root restore of the recorded exact previous vectors and removal of the owned drop-in and journal. |
| `help` | Print the command syntax. |

Exit status is `0` for an accepted plan, help, or a clean shutdown; `1` for a rejected plan or runtime failure; and `2` for a usage error. Diagnostics go to stderr as:

```text
error: <code> [<json-path>]: <message>
```

Status and summary lines go to stdout. Warnings stay visible and do not reject a valid plan.

### Validate a configuration

```bash
lingran check-config --config ./client.json
lingran check-config --config ./client.json --check-secrets --trust-root ./pki/ts1-ca.pem
```

`check-config` loads the explicit JSON file through `ConfigCodec` and the client-host loader, checks every capability check, compiles the policy, and probes its default-route shape. It prints an accepted plan summary with carrier `QUIC-STREAM/1`. Without `--check-secrets` it does not resolve credentials; it does validate explicitly supplied trust-root inputs. With `--check-secrets` it requires `--trust-root`, resolves credentials, composes and disposes the real thin host (`QuicStreamClientHostComposer.CreateHost`), and reports `secrets: resolved` and `composition: accepted`. It does not open a listener or bind a carrier.

### Simulate a policy decision offline

```bash
lingran simulate-policy --config ./client.json --facts ./flow-facts.json
lingran simulate-policy --config ./client.json --facts ./flow-facts.json --rule-set-store ./state/rule-sets
```

`simulate-policy` is a clearly labelled, offline what-if command. It validates the configuration and compiles the real explicit rules or built-in defaults through the same policy bridge and `PolicyCompiler`/`PolicyEvaluator` as the host, then evaluates the supplied flows. It never creates the client host or a listener, opens a socket, resolves a name, scans processes, starts the rule-set feed, resolves credentials, or changes an OS setting. It does not connect or capture traffic. The only accepted options are `--config`, `--facts`, and optional `--rule-set-store`; credential, trust-root, and system-proxy options are usage errors. The simulation prints an offline-only banner, policy identity and fingerprint, rule-set source, assumptions, the dispatch boundary, and a per-flow `flow [i]: ...` summary followed by the complete ordered policy explanation. Output is deterministic for the same inputs and contains no timestamps, secrets, or paths. Invalid configuration, policy, rule-set store, or facts print sanitized `error: <code> [<json-path>]: <message>` diagnostics and exit `1` after validation; input failures produce no partial flow decisions. Usage errors exit `2`. Policy warnings are shown on stderr and do not reject an otherwise valid simulation.

The facts input is a strict UTF-8 JSON document of at most 262,144 bytes. `version` must be the integer `1` and `flows` must be a non-empty array of at most 256 objects. Duplicate or unknown fields anywhere, wrong types, null values, comments, trailing commas, extra document content, or malformed input are rejected. Each flow may contain any subset of these six fields; an omitted field remains unknown and is never guessed:

```json
{
  "version": 1,
  "flows": [
    {
      "domain": "api.example",
      "destinationAddress": "203.0.113.10",
      "sourceAddress": "198.51.100.20",
      "destinationPort": 443,
      "sourcePort": 50000,
      "transport": "tcp"
    }
  ]
}
```

The supported fields match the facts `ClientHost` passes to the real policy evaluator: `domain` is a valid domain name (normalized, no wildcard and no IP literal); `destinationAddress` and `sourceAddress` are IPv4 or IPv6 literals only; `destinationPort` and `sourcePort` are integers from 1 to 65535; and `transport` is the lowercase string `tcp` or `udp`. `{}` is a valid flow whose fields are all unknown. Facts the host does not supply are not part of this schema and are rejected as unknown fields, for example application protocol, process or package names, network type, Wi-Fi SSID, interface names or address sets, and Fake-IP binding information. Those facts stay unknown for policy evaluation.

No DNS lookup or address correlation is performed. A `destinationAddress` is caller-supplied synthetic input, not evidence that a domain resolves there; including both fields supplies independent what-if facts, which is useful for modelling a post-resolution re-evaluation without claiming a real DNS answer. Missing facts skip only conditions that require them, as at runtime, so an incomplete flow is not guaranteed to match a route. Built-in protection, private-default decisions, unsupported or malformed policy behavior, and fail-closed results all come from the real evaluator rather than a parallel model.

Each flow is evaluated independently with a fresh sticky-state context. To validate policy shape without observing runtime health, the evaluation uses the same synthetic context as startup probes: every exit is `Healthy`, measurements such as latency and success are unknown, and no live runtime health is observed. Output includes the actual decision kind (including `Block`, `Reject`, `Route`, `Direct`, `Dns`, and `FailClosed`), basis, matched rule and index (or `none`), pool and selector details when an exit was selected, eligible exits, skipped-unknown count, failure, and warning count. `host-gate=permit-route` reflects the CLI dispatch rule: only a policy `Route` with a selected exit could be dispatched by the real host. `host-gate=deny` means this simulated decision does not authorize dispatch. Built-in `Direct` and other decisions are never dispatched, and a simulated route is not permission to connect.

With no `--rule-set-store`, rule-set references compile against the embedded catalog. With `--rule-set-store` the active persisted bundle is loaded read-only and compiled as the complete rule-set catalog; the command does not bootstrap, create, repair, update, or query a feed. A missing, invalid, unknown, or tampered explicit store is rejected, never silently replaced with embedded rules, and a valid store is not modified. As with `check-config`, `systemProxy.enabled` in the configuration is reported as runtime-only and ignored here; no consent or app-data directory is required or inspected. Credentials and trust-root inputs are not resolved or validated by the simulation; the configuration and policy gates still reject shapes the CLI cannot represent.

### Run the host

```bash
lingran run --config ./client.json --trust-root ./pki/ts1-ca.pem
lingran run --config ./client.json --trust-root ./pki/ts1-ca.pem
```

`run` requires `--trust-root <file>`; omitting it fails with `cli.trust_root_required` before any listener or carrier activity. It performs the same validation, always composes the thin QUIC-STREAM/1 host through `QuicStreamClientHostComposer.CreateHost`, and starts it. It prints the bound loopback listener and exit states. Ctrl+C stops it cleanly and prints `run: stopping` and `run: stopped`. A rejected startup prints a sanitized diagnostic and exits `1`.

### Initialize and use a rule-set store

```bash
lingran rule-sets-bootstrap --store ./state/rule-sets
lingran check-config --config ./client.json --rule-set-store ./state/rule-sets
lingran run --config ./client.json --rule-set-store ./state/rule-sets --trust-root ./pki/ts1-ca.pem
```

`rule-sets-bootstrap` accepts only `--store`, needs no configuration or credentials, and makes no network request. The destination may be absent, empty, or contain only recognizable store-owned `bundles` and `staging` leftovers. A file or any other non-empty destination is rejected untouched. It validates and compiles all 16 embedded v20261227 sets before committing `state.json`, creates the pinned bundle `v20261227-14f48c600c23104a`, and prints `rule-sets: bootstrap initialized ...` on first use. Repeating the command on a verified initialized store revalidates it without resetting `Current`, `Previous`, or a rollback marker; a damaged store is rejected rather than repaired.

`--rule-set-store` requires an already initialized `RuleSetBundleStore` containing `state.json`. The CLI never creates or repairs it and never falls back to built-in sets when the option is present. `check-config` reads the persisted `Current` bundle through `ActiveBundlePolicyRuleSetCatalog`, compiles the complete policy, and prints `rule-sets: active ...` without writing anything. Missing, invalid, incomplete, or tampered bundles fail closed before a listener opens.

During `run`, a foreground `RuleSetFeedScheduler` starts after host composition on the same store. It waits for the persisted daily gate and backoff, runs at most one check at a time, and is cancelled and observed before the host and system proxy stop. Only the existing authorized GitHub feed contract is used. A successful update atomically switches the store's `Current` bundle for the next start and prints `rule-sets: updated ...; restart required, live policy remains <version>`. A failed check records backoff and leaves the running host on its startup policy and last-good bundle. There is no hot reload or silent fallback; a store rollback is likewise adopted only by a later load or start.

> [!WARNING]
> Only one writer may use a store root at a time. There is no OS lock or lease across processes. Never run `run`, `rule-sets-bootstrap`, rollback, or another store mutator concurrently against the same directory. Constructing `RuleSetBundleStore` clears `staging`, and `check-config` is neither a lock nor a consistent snapshot against a concurrent writer. Stop or exclude writers before checking, and run bootstrap when no `run` is active.

### Restore or recover the system proxy

```bash
lingran system-proxy-restore --system-proxy-consent windows --system-proxy-app-data C:/ProgramData/Lingran/client
lingran system-proxy-recover --system-proxy-consent macos --system-proxy-service "Wi-Fi" --system-proxy-app-data /Users/Shared/lingran
```

These explicit maintenance commands take the same consent, app-data, and (for macOS) service flags, reject `--config` and unrelated options, and do not open a listener. They report only the bounded result, return `0` only for a verified successful or already-complete outcome, and stop with a nonzero status if recovery is incomplete. On failure the journal is retained. Foreign changes and corrupt journals are refused without overwriting them; a clean directory is an idempotent no-op.

## Explicit Linux TCP autotuning (administrator only)

TCP autotuning is **not** part of `check-config` or `run` and is never triggered on startup. It is a separate, explicit-administrator, Linux-only command group. It changes the current Linux network namespace's TCP autotuning and is **host-global** there: every TCP socket in that namespace can be affected, not only Lingran.

```bash
lingran network-tuning status
sudo lingran network-tuning apply --consent
sudo lingran network-tuning apply --consent --persist
sudo lingran network-tuning restore --consent
```

`status` is read-only, needs no root or `--consent`, and never creates a directory, journal, drop-in or sysctl value. `apply` and `restore` require effective root and an explicit `--consent`; the parser exits `2` for missing/duplicate consent or unrelated options, and a platform, permission, validation, read-back or conflict failure is a nonzero `1` with a bounded `cli.network_tuning_<code>` diagnostic. None of these commands accept `--config`, credential, system-proxy or rule-set options. Success prints the verified vectors and status line; apply also prints the host-global scope and explicit revert command.

The only managed keys are `net.ipv4.tcp_wmem` and `net.ipv4.tcp_rmem`, read from `/proc/sys/net/ipv4`. The plan preserves each key's current minimum and default and raises only a lower maximum to `33554432` bytes (32 MiB). An existing larger maximum is kept, and planning/apply never lowers a value. `net.core.*` is never read or written and is not needed for this autotuning. The library uses direct file APIs only: no shell, external `sysctl` process, arbitrary sysctl path, or config-selected value.

`apply` first writes and read-back-verifies a SHA-256-sealed journal at `/var/lib/lingran/tcp-autotune/journal.json` containing the exact previous vectors and target. It writes each procfs vector in place, parses the read-back and compares it with the target. With `--persist`, it also writes the owned drop-in `/etc/sysctl.d/90-lingran-tcp-autotune.conf` (clear ownership marker, revert hint, only those two keys plus one owner id) and verifies its bytes. An existing drop-in at that path without an ownership journal is a `dropin_conflict`; a modified/missing owned drop-in is `dropin_tampered`. A current sysctl value that is neither the journal's recorded previous value nor its recorded target is `journal_conflict`. Corrupt/tampered journals, foreign drop-ins and foreign sysctl values are refused without overwriting them. A fresh apply next to any pre-existing file at the managed drop-in path is refused even if that file looks similar, because ownership is unknown.

`apply` is idempotent for the same persistence mode: a repeat returns `already_applied` without writing. Applying when both maxima are already at target with no journal is `already_at_target` with no mutation. If a journal exists its `--persist` choice must match; changing it is `journal_conflict`. If any write or read-back fails, or the apply is cancelled after the journal exists, the manager attempts verified rollback of both previous vectors, the owned drop-in and the journal. The command then exits nonzero and reports the root-cause code and rollback. If automatic rollback cannot be verified, it reports `rollback_failed` and retains the journal; run `restore` to recover.

`restore` records its phase in the journal, removes and verifies absence of only the exact owned drop-in, writes the recorded previous `tcp_wmem`/`tcp_rmem` with read-back verification, then removes the journal. It is resumable after cancellation or failure: the journal stays and a rerun continues. Repeating restore with no journal is a successful `nothing_to_restore` no-op (unless a foreign drop-in exists, which is a conflict). Restore never rolls values back to the target on failure.

A runtime-only apply is **not** reapplied after reboot. Its journal remains and `status` reports `applied_inactive`; repeat `apply` with the same `--persist` choice to reactivate or `restore` to return to the recorded baseline. `--persist` relies on the distribution's boot-time sysctl loader (for example systemd-sysctl reading `/etc/sysctl.d`) and is not a guarantee; this CLI installs no service or boot hook. **No automatic restore occurs at reboot, logout, exit, crash or cancellation.** The operator must run `network-tuning restore --consent` explicitly. `status` reports `ready`, `already_at_target`, `applied`, `applied_inactive`, interrupted phases, or an error code; only the read-only status can return `0` for a not-yet-applied plan.

There is no cross-process lock: run one administrator tuning command at a time. The manager does not switch network namespaces. The production file adapter is thin direct-file code; unit and CLI tests use the injected in-memory file-system/runtime seams and never read or change an actual host sysctl. See [Lingran.SystemTuning](../Lingran.SystemTuning/README.md) for the API and full safety contract.

## Transport and trust

Two explicit profiles are available in `quicStream.profile`: default `legacyV0` (QUIC-STREAM/1, ALPN `ts1-quic-stream/1`, over TLS 1.3) and opt-in `http3Exit` (standard HTTP/3, ALPN `h3`, over TLS 1.3 on the configured node's public cover endpoint). `run` always composes the selected host with `QuicStreamClientHostComposer.CreateHost`; `check-config --check-secrets` composes and disposes the same host. There is no fallback between profiles and no legacy TS1 or HTTP-lane carrier. LegacyV0 uses one QUIC bidirectional stream per TCP exit flow after `TS1Q` bearer admission on client stream 0; admission failures do not fall back to another carrier. When configured on both sides in LegacyV0, an optional UDP exit uses a tagged reliable control stream and best-effort RFC 9221 DATAGRAMs with the existing UDP exit authorizer/connector; without negotiation UDP fails closed. Http3Exit performs an unauthenticated cover GET over HTTP/3 first (strict explicit trust roots, server name and TLS 1.3, no TCP/HTTP fallback), then one authenticated H3 POST per TCP exit flow with the existing `TcpExitProtocol` open header and raw relay; unauthenticated or invalid-auth requests receive only the cover response. Hostname endpoints resolve all addresses under the handshake timeout, try each in resolver order with strict SNI/certificate validation, continue after per-address ALPN/transport/timeout failures, report `Unavailable` if all fail, and fault immediately only on a certificate-validator rejection; the chosen connected IP endpoint is reported for TUN relay protection. Http3Exit is TCP-exit only and rejects `enableDatagrams`/`udpExit`; it does not advertise SOCKS5 UDP ASSOCIATE. The loopback TCP entry and policy are shared with the other hosts. The old HTTP/2 lane and legacy TS1 lane projects were removed in v1; no legacy runtime remains, and the old `--http2-stream-window-mib` option has been removed. On Linux, high-throughput LegacyV0 DATAGRAM deployments need the operator to set `net.core.rmem_max >= 32 MiB`; MsQuic sets `SO_RCVBUF` itself, and this product only documents the requirement (it never modifies `net.core.*`; `network-tuning` manages only `net.ipv4.tcp_wmem`/`tcp_rmem`).

Optional client `quicStream` fields in the configuration select the profile and tune LegacyV0; omitting the section, or a field, uses the defaults:

| Field | Default | Accepted values |
| --- | --- | --- |
| `profile` | `legacyV0` | `legacyV0` or `http3Exit` |
| `streamReceiveWindowBytes` | `16777216` (16 MiB) | power of two from 1 MiB to 64 MiB |
| `streamReceiveBufferBytes` | `65536` (64 KiB) | 4 KiB to 1 MiB |
| `connectionFlowControlWindowBytes` | `67108864` (64 MiB) | power of two from 4 KiB to 256 MiB, at least the stream window |
| `congestionControl` | `bbr` for `legacyV0`; `cubic` for `http3Exit` | `cubic` or `bbr` |
| `bbrInflightGain` | omitted (automatic) | Optional `double?`: omitted/null auto-selects 1.5 only for `legacyV0` + `bbr` (otherwise guard off); `0` disables; an explicit finite value must be in `[1.0, 2.0]`. Nonzero values outside `legacyV0` + `bbr` fail validation (`config.option_not_allowed`); FEC/UDP-FEC flows do not create the guard. |
| `enableDatagrams` | `false` | LegacyV0 only; rejected with `http3Exit` |

The window/buffer fields and `congestionControl` tune the MsQuic LegacyV0 path. LegacyV0 defaults to BBR on both endpoints; set `congestionControl: "cubic"` explicitly to opt out (there is no automatic fallback). With `profile: http3Exit`, an omitted `congestionControl` resolves to `cubic`, while explicit `bbr` or a non-default value for `streamReceiveWindowBytes`, `streamReceiveBufferBytes`, `connectionFlowControlWindowBytes` fails validation (`config.option_not_allowed` at the field path); the platform HTTP/3 client does not consume those settings. Explicit default values remain accepted. Under LegacyV0 + BBR, omitted `bbrInflightGain` automatically enables the C# sender-side inflight guard at gain 1.5 (256 KiB–256 MiB target clamp, BDP ≥ 512 KiB activation, fail-open on unavailable native statistics); set `bbrInflightGain: 0` to disable it or a value in `[1.0, 2.0]` to tune. Nonzero gains outside LegacyV0 + BBR, non-finite/out-of-range values and wrong types fail validation; FEC/UDP-FEC paths do not create the guard.

> [!CAUTION]
> HTTP/3 is available only through the explicit `quicStream.profile: http3Exit` opt-in; the default remains LegacyV0. The H3 profile is TCP-exit only (no HTTP/3 DATAGRAM, UDP exit, WebTransport or 0-RTT) and rejects `enableDatagrams`/`udpExit`. UDP exit/DATAGRAM is an optional LegacyV0 QUIC-STREAM/1 extension (disabled unless configured on both peers). The default proxy path does not wire TUN; the explicit Windows TUN opt-in serves numeric IPv4 TCP only with injected-double tests and no live Wintun evidence. There is no helper, sidecar, or substitute protocol.

> The separate explicit `l3` opt-in is not the default proxy path and does not alter LegacyV0/H3/UDP behavior. It requires `--l3 --l3-state-dir <dir>`, `--trust-root`, and an `l3` config section; it cannot be combined with custom DNS, `systemProxy.enabled`, Fake-IP, legacy TUN flags, or `--rule-set-store`, and it never falls back to QUIC-STREAM/1, HTTP/3, or UDP exit. On a session fault the CLI reports the error and retains the applied TUN/routes until explicit Ctrl+C, then stops and rolls back. See [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md) for schema, platform limits and evidence.

`--trust-root <file>` is required by `run` and `check-config --check-secrets` and is never read from configuration. It accepts 1–64 PEM `CERTIFICATE` blocks within a 1 MiB file. The bundle replaces platform trust for every configured node; platform trust is never used implicitly for the thin carrier. Non-certificate blocks, private keys, malformed or non-UTF-8 content, and unreadable or oversized files fail closed with a sanitized diagnostic before credential lookup. The bundle never relaxes TLS 1.3, certificate validity, or configured hostname verification.

`--dns-trust-root <file>` is a separate input used only by the in-process DNS host. It is required whenever any DNS pool contains a `doh` or `dot` upstream and is rejected when custom DNS is not configured (`cli.dns_trust_root_unexpected`). It uses the same strict 1–64 PEM bundle validation, and the explicit bundle is installed as the DNS host's only trust roots: the platform store is never used implicitly. Certificate validity, hostname verification, and TLS are not relaxed.

## Explicit DNS and domain targets

Custom DNS is available only when the document sets `dns.mode` to `custom` with one or more pools and a default pool. The CLI then creates a restricted in-process `DnsHost` from the validated `dns` section and injects its `DnsHostDomainResolver` through `ClientHostOptions.DomainResolver` into the composed client host. The host reuses the configured DNS router, cache, pools, and upstream transports. It never starts a DNS listener and opens no DNS socket or port. `check-config` makes no DNS query; no query is sent before the first domain TCP or UDP request.

Policy is evaluated on the requested name first. Only a name routed to a usable exit is resolved; the resolver tries A then AAAA records. Each returned address is re-evaluated by the real compiled policy before use. An address routed to a policy exit is then sent through the selected exit and default pool. A negative answer, resolution failure, timeout, invalid answer, or empty result fails the request through the normal entry error path for that request. There is no OS-resolver fallback, direct connection, or A-only retry. Without custom DNS, domain-name TCP and UDP targets fail closed, and `dns.mode: system` does not enable DNS in this host.

Custom DNS with Fake-IP is rejected as `cli.dns_fakeip_unsupported` before a listener opens or credentials are resolved. `--dns-trust-root` without custom DNS is rejected as `cli.dns_trust_root_unexpected`. A hostname DoH or DoT upstream requires a bootstrap address, which the current client schema does not carry, so the DNS host rejects it with `bootstrap_required` rather than using an OS resolver. An IP-literal DoH or DoT upstream with `--dns-trust-root` passes validation; no loopback DoH or DoT exchange is tested.

The thin CLI path always carries TCP exit flows and can carry optional UDP DATAGRAM exit flows when the client sets `quicStream.enableDatagrams: true` and the server exposes `quicStream.udpExit` with a matching UDP allowlist; when either side does not negotiate DATAGRAM, SOCKS5 UDP ASSOCIATE fails closed and is unavailable. The old HTTP/2 and reliable-UDP paths were removed; there is no reliable UDP fallback. Domain UDP uses the same explicit custom DNS resolver and per-address UDP policy evaluation as TCP; without a resolver, domain UDP ASSOCIATE fails closed. DNS upstream selection (UDP, TCP, DoH or DoT) is part of the custom DNS host and does not provide a proxy UDP egress path. Without the separate Windows TUN opt-in, these options create no local DNS server, TUN, rule-set reference, LAN sharing, OS DNS setting, IPv6 OS environment configuration, route, or transparent capture.

## Managed system proxy

Managed operating-system proxy settings are an explicit per-run opt-in. `systemProxy.enabled: true` without consent flags is rejected by `check-config` and `run` before a listener opens, with `cli.system_proxy_consent_required`. Consent supplied while `systemProxy.enabled` is false is rejected as `cli.system_proxy_consent_unexpected`. `--system-proxy-consent` and `--system-proxy-app-data` must be supplied together on checks, runs, and both maintenance commands. Consent is never stored in config, an environment variable, or a service.

`--system-proxy-consent <windows|linux-gnome|macos>` selects the managed plan and backend for this process:

| Value | Platform | Backend and notes |
| --- | --- | --- |
| `windows` | Windows | Current-user HKCU Internet Settings; only changed fields are journaled. |
| `linux-gnome` | Linux | Per-user GNOME `gsettings`. Linux environment-only proxy settings are not offered by this CLI. |
| `macos` | macOS | `networksetup` for one caller-selected service, also supplied through `--system-proxy-service <name>`. |

Unsupported platforms fail closed with `cli.system_proxy_platform_unsupported`. A headless Linux session, missing `gsettings` or `networksetup`, or another backend failure is reported rather than bypassed. The plan is generated only from the validated `localProxy` loopback endpoint by the matching canonical `SystemProxyPlanner`, then checked by `SystemProxyPlanValidator`. There are no arbitrary targets, shell strings, or user-supplied commands.

`--system-proxy-app-data <directory>` must be an existing absolute, non-reparse directory no longer than 1024 characters, not a filesystem root, with no control characters. An existing `<app-data>/system-proxy` must be a plain directory, and its `journal.json` and `writer.lock` must be plain files. Paths are never echoed in diagnostics. The manager journals only fields it changes beneath that directory before mutating them. A journal can contain sensitive previous values, so protect the app-data directory. If a journal already exists, `check-config` and `run` fail before listening with `cli.system_proxy_recovery_required`; a normal start never adopts or overwrites it.

`check-config` with valid consent validates the mode, app-data directory, plan, and pending-journal check, then reports `system-proxy: configured consent=<mode>`. It does not apply proxy values, start a listener, create a journal, or remove one. `--check-secrets` does not change that. `run` validates and preflights first, starts the loopback listener, then calls `ApplyAsync` and keeps listening only after a successful apply. On Ctrl+C or normal exit it calls `RestoreAsync` without cancellation before stopping the listener and host.

A failed apply, failed restore, conflict, corruption, or reported backend failure returns nonzero and reports only bounded `outcome=... state=...` fields, never raw backend messages or values. After a failed apply or restore the CLI stops the listener and reports that restoration is not verified; the retained journal can require explicit recovery. Cancellation during apply relies on the manager's rollback: a verified rollback with no remaining journal, or a successful restore, returns zero; an unverified rollback, retained journal, or failed restore returns nonzero.

> [!WARNING]
> This is a foreground lifecycle. It adds no watchdog, daemon, OS service, auto-restart, crash or power-loss restoration, or WinINet broadcast. A crash can leave OS proxy settings pointing at a dead loopback listener until an operator explicitly recovers. Applications that cache proxy settings may need a restart after a Windows registry change. The CLI does not configure system-wide or other-user settings, WinHTTP, WPAD, PAC, macOS service discovery, or automatic proxy configuration, and it does not clear unrelated proxy fields.

The automated lifecycle tests use an injected in-memory backend and a loopback-only test host. The real platform adapters have not been exercised against a real Windows registry, GSettings, or `networksetup` installation.

## Routing, health, and rule sets

The CLI builds one compiled rule-based policy. Explicit `policy.rules` are evaluated in declared order by the first-match-wins engine; the first matching rule can block, reject, or route to its named pool. Missing or unknown facts skip only conditions that require them rather than matching broadly. When no explicit rule matches, the terminal match-all route sends the flow to `policy.defaultPool`, subject to the protection boundary. Pools use the selector kinds Auto, Smart, Manual, Failover, and LoadBalance. See [Lingran.Policy](../Lingran.Policy/README.md) for the rule model and selector semantics.

Startup policy probes use synthetic all-Healthy observations with unknown latency only to validate the compiled rule and pool shape. These are not runtime health and are never installed on the host. At each TCP or UDP flow decision, and at each resolved-address decision, `ClientHost` replaces the evaluation context's health with a fresh snapshot derived from the live thin direct-exit runtimes; caller-supplied static health cannot override it. Only a `Connected` runtime is `Healthy`; `Unavailable`, `Faulted`, and `Closed` are `Unhealthy`, and `Idle`, `Connecting`, and `Reconnecting` are `Unknown`. Health is never `Degraded`, and no destination, latency, or exit-acceptance probe is performed. `run` prints runtime exit health; `check-config` and initial validation use the separate synthetic healthy context for shape probes only.

With no eligible connected candidate, routing fails closed without direct fallback. Manual selection and LoadBalance sticky affinity remain while the chosen runtime is usable; a selection changes only for a later flow or address decision. Once an exit accepts a flow or its payload, that flow is never silently rerouted to another node; an unusable selection reports failure, and a narrow pre-dispatch race fails cleanly. There is no multi-node retry or supervisor; the session runtime's own reconnect behavior is used as shipped.

`run` exposes the real `ClientHost` entry listener: SOCKS5 and HTTP CONNECT for numeric TCP destinations and, with explicit custom DNS, domain-name TCP CONNECT resolved in process. Each DNS answer for a domain TCP flow is re-evaluated against the real policy before dispatch; a denied or protected answer never reaches the exit or a direct path. SOCKS5 UDP ASSOCIATE is advertised only when the composed QUIC-STREAM/1 direct exit has `enableDatagrams` negotiated; otherwise it is refused/unavailable and fails closed. When enabled, UDP destination policy is evaluated with UDP transport facts, including per-address evaluation for resolved domain targets. Only a route to a policy exit is dispatched. Direct decisions never authorize CLI egress, and policy or server denial never falls back to direct.

The current `ClientHost` supplies domain, address, port, and transport facts but not interface-address sets, so local classification is limited to facts it actually has — for example, equal source and destination addresses. An unmatched private destination that reaches the terminal route keeps its protection decision instead of selecting the default pool. An explicit rule may route private destinations to a pool, while destinations classified as platform-protected or local by available facts keep their built-in protection decision. Entry and exit limits govern connections and per-destination flows (TCP and UDP share the server's flow caps); UDP exit is limited to best-effort datagrams over a negotiated RFC 9221 QUIC-STREAM/1 association when configured.

## Configuration and secrets

The config path is mandatory and is not echoed. Parsing, validation, size, and unknown-field rules come from the config and client-host modules. The CLI accepts the optional client `quicStream` section: `profile` (`legacyV0` default or `http3Exit`), LegacyV0 tuning (receive windows and congestion control; BBR default, explicit `cubic` opts out; omission uses the defaults) and `enableDatagrams` (default `false`; rejected with `http3Exit`), the explicit custom DNS form and the explicit `systemProxy.enabled` opt-in, and additionally rejects `SecretReferenceKind.Store`. Fake-IP, LAN sharing, and other capabilities not wired into this host fail closed through `ClientHostConfigLoader` with diagnostics before a listener opens; a configured `tun` section is rejected unless `run` receives the explicit Windows `--tun-adapter`/`--tun-state-dir` opt-in. An `l3` section requires the separate explicit `--l3 --l3-state-dir <dir>` pair on `run`/`check-config`, rejects custom DNS, `systemProxy.enabled`, Fake-IP, legacy TUN, `--tun-*` and `--rule-set-store`, and never falls back to another carrier. The CLI owns the system-proxy check so the loader cannot silently ignore `systemProxy.enabled`: enabling it without per-run flags is rejected. There is no direct, plaintext, or unconfigured fallback. See [Lingran.Config](../Lingran.Config/README.md) for the document schema and [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md) for `l3`.

Only environment and file credential references are resolved, by the CLI itself. An environment reference names the variable; a file reference names one bare file under the explicit `--secret-file-root`. The root must exist. Files must be regular, non-reparse, owner-only files within 4096 bytes, UTF-8, with an optional trailing CR or LF removed, and must not grant group, other, or broad non-owner ACL access. Resolved values are held in managed memory, passed to `ClientHostSecretLoader` as TS1 credentials, cleared on disposal, and never printed. Diagnostics omit reference names, values, and filesystem paths. No plaintext token belongs in config, command line, or committed fixtures.

## Verification and current status

Build and run the CLI test suite:

```bash
dotnet build src/Lingran.Cli/Lingran.Cli.csproj -c Release
dotnet test tests/Lingran.Cli.Tests/Lingran.Cli.Tests.csproj -c Release
```

The tests use synthetic tokens, placeholder endpoints, temporary owner-only files, and loopback sockets only. They exercise strict config and trust-root rejection (including the required `--trust-root` for `run` and `check-config --check-secrets`), client `quicStream` tuning/bounds, credential handling, real thin composer validation, the policy bridge, and a test-injected real `ClientHost` over loopback. The policy bridge tests include truthful UDP probe facts and verify that local or private UDP destinations do not select a policy exit at the library layer. DNS tests cover the CLI checks, strict DNS trust roots, typed rejections, and a loopback `DnsHost` over a UDP upstream through the test connector seam; they do not prove a production carrier or encrypted-DNS exchange.

Rule-set tests use a synthetic 16-set store, a fake GitHub HTTP handler, and a manual time provider. They exercise offline `check-config`, update-to-catalog reload with the real `PolicyEvaluator`, preservation of the startup policy after a failed check, and the scheduler in an in-process composed host. Bootstrap tests cover fresh offline initialization, idempotent repeat, preservation of updated and rolled-back state, rejection of damaged or unknown destinations, and read-only checks. System-proxy tests use only a test-only in-memory backend; they cover consent, unsupported platforms, strict app-data validation, listener-ready before apply, restore before listener stop, cancellation, apply and restore failures, recovery, stale journals, foreign changes, and non-disclosure of sentinel values. They do not exercise a real OS adapter. A compiled-process test separately verifies that enabled system proxy without explicit consent fails before listening and without OS mutation.

TCP-autotuning tests use an injected in-memory file system and fixed clock. They cover maximum-only planning, consent/platform/administrator gates, runtime and persisted apply, read-back verification, idempotence, partial-write and read-back rollback, cancellation in apply and restore, failed rollback recovery, journal corruption/conflict, foreign drop-ins/values, ownership and exact restore. Hosted CLI tests use an injected runtime to check help, parser errors, no-consent behavior, truthful exit codes and scope warnings. No test reads or changes an actual host sysctl; the production file adapter has not been exercised against a live Linux host in this suite.

Offline simulation tests run the real CLI with explicit compiled rules, embedded rule sets, and an active store bundle. They cover block, reject, route, default-pool, unknown-fact, protected-address, private-default, and Fake-IP fail-closed decisions; strict facts rejection; read-only store use and no fallback; deterministic output; and no secret, environment, socket, or runtime-only dependency. A runtime socket-event observer confirms that simulation opens no network resources.

Loopback end-to-end tests run the compiled `ServerHost` and the compiled CLI through a real QUIC-STREAM/1 listener and TCP exit. The gated tests require Windows x64, an operator-supplied, approved app-local MsQuic 2.6.5 OpenSSL DLL, `LINGRAN_MSQUIC_INTEGRATION=1` and `-p:MsQuicNativeDll=<path>`; without all of them they are skipped, and skipped tests are not passes:

```bash
dotnet test tests/Lingran.Cli.Tests/Lingran.Cli.Tests.csproj -c Release --filter FullyQualifiedName~CliThinQuicEndToEndTests -p:MsQuicNativeDll=<path>
```

The thin end-to-end case drives `ServerHost serve --config <server.json>` and `lingran run --trust-root <file> --config <client.json>`, then sends a SOCKS5 TCP CONNECT flow through the loopback listener, the QUIC-STREAM/1 listener and the TCP exit to an echo endpoint, and verifies shutdown cleanup without disclosing tokens. The six `ThinQuicFact` cases in the CLI suite cover real `check-config --check-secrets` thin composition with environment and owner-only file credentials, multiple nodes/default-pool reporting, custom DNS composition without queries, valid trust-root handling without opening sockets, and the server-CLI/client-CLI end-to-end flow above. The old CLI HTTP/2 and legacy UDP end-to-end tests and the stream-window option unit tests were removed with the legacy CLI paths. Loopback UDP coverage now lives in the thin QUIC-STREAM/1 tests (tagged control stream + best-effort DATAGRAM relay and real `ClientHost` + `EntryServer` SOCKS5 UDP ASSOCIATE). No network access beyond loopback is used.

After merging main (including the Windows TUN host slice) and adding the Http3Exit fail-closed UDP and H3+TUN coverage, pre-cleanup local Windows x64 Release runs on the native-capable x64 output with `LINGRAN_MSQUIC_INTEGRATION=1` and `-p:MsQuicNativeDll=<path>` on build and test recorded 119 passing CLI tests (including literal-IP and localhost multi-address HTTP/3 end-to-end cases with TUN relay wiring/cleanup and SOCKS5 UDP refusal, plus injected-double TUN CLI tests), 72 passing QuicStreams tests (27 ungated unit plus 45 native, including 11 UDP DATAGRAM cases), 310 passing Config tests, 133 passing/1 skipped ServerHost tests, and 17 passing `Tun.Host.Tests`; the 43-assembly full solution recorded 3,790 passed, 12 skipped, 0 failed of 3,802. An earlier ungated Release run recorded 3,703 passed, 67 skipped, 0 failed of 3,770. After removing the four unwired Firewall/Gateway/KernelGateway/Relay projects and their tests, the 2026-12-30 post-cleanup ungated Release run recorded 3,564 passed, 92 skipped, 0 failed of 3,656 across 39 assemblies (CLI.Tests: 111 passed, 8 skipped of 119); the native-gated suite was not re-run after the deletion. These are bounded local results, not production, remote-node or TUN live evidence, anti-detection or throughput qualification.

**Current boundaries.** There is no installer, GUI, service, supervisor, LAN sharing configuration, DNS listener, Fake-IP, or automatic proxy configuration. The default proxy path provides no TUN, route or ICMP control; the explicit per-run Windows TUN opt-in (`run --tun-adapter <name> --tun-state-dir <dir>`) composes `Lingran.Tun.Host` for numeric IPv4 TCP only, with UDP/DNS/IPv6 dropped or refused and cleanup/rollback; it has injected-double tests only and no live Wintun/route validation. The separate explicit QUIC-L3/1 opt-in composes `L3TunHost` and a kernel gateway for raw IPv4/IPv6 including kernel-handled ICMP (or the Windows WinDivert Model R2 gateway behind an operator-supplied WinDivert directory; not WFP kernel NAT; LGPL/release approval pending); its client route backend supports Linux, Windows and macOS (the separate Linux client full-path E2E gate—real TUN + `L3TunHost` + QUIC + kernel gateway + real TCP/UDP/ICMP targets, including clean `StopAsync` rollback—passed at reviewed tip `0b99e044` on 2026-12-30; the Windows Wintun and macOS utun backends have separate real address/route transaction gates, and the Windows client over a WSL2 Linux kernel gateway passed dual-stack IPv4+IPv6 socket-level E2E in CI `52966391122` at tip `afe19e14` (UDP4/TCP4/ICMPv4 echo and translated ICMPv4 errors; UDP6/TCP6/ICMPv6 echo and translated ICMPv6 errors; policy deny and clean rollback; with a test-scoped IPv6 default-path fixture and scoped ICMPv4 type 3 / ICMPv6 type 1 firewall rules verified removed), and the Windows WinDivert server gateway passed a real dual-stack host-path gate with a WSL2 Linux client in CI `52957182717` at tip `10541758` (same protocol coverage, policy deny and client/gateway rollback). The historical single-host partial run `52821799186` is recorded in l3-host.md. The Windows client -> Windows WinDivert server same-topology path and Windows/macOS full-tunnel remain unproven; on Windows/macOS full-tunnel/IPv6 bypass routes are plan/fake-system only; macOS adds no signing or DNS takeover), the macOS gateway is dual-stack with a scoped bounded C# IPv4 Fragmentation Needed fallback for XNU's dropped-error bug (real macOS backend gate run 52879994546; live macOS server-gateway + MsQuic client-session raw-packet slice passed in run 52956904443, routed L3TunHost client + gateway E2E on one host remains blocked by the single XNU FIB, not accepted M2-M), and non-privileged tests inject TUN/platform/gateway doubles. The managed system-proxy lifecycle is foreground-only. The CLI wires the explicit `quicStream.profile` selection (`legacyV0` default or opt-in `http3Exit`) through `QuicStreamClientHostComposer.CreateHost`, with no fallback between profiles and no legacy TS1/HTTP-lane carrier. Http3Exit is TCP-exit only over standard HTTP/3 on the public cover endpoint; UDP exit/DATAGRAM is an optional LegacyV0 QUIC-STREAM/1 extension that is disabled unless both peers are configured for it. A real remote-node deployment, real OS proxy adapter operation, live client OS TUN/route traffic operation, and production performance, anti-detection or security qualification remain outside the validated scope. See [Windows TUN host slice](../../docs/en/windows-tun.md) and [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md).

On the merged l3-host tree's 2026-12-30 local Windows x64 Debug native-gated run (`LINGRAN_MSQUIC_INTEGRATION=1`, `-p:MsQuicNativeDll=<path>`, sequential `-m:1` because full-parallel attempts hit unrelated load-sensitive flakes): **CLI.Tests 134 passed, 0 skipped** (including `CliL3Tests` 13/13 and the two native-gated `CliL3EndToEndTests` driving actual ServerHostCommandLine serve and CliCommandLine run over loopback with injected gateway/certificate/TUN/platform seams, including CLI cleanup retry after double rollback failure), `L3.Hosts` 95/95, Config 328/328, ServerHost 146 passed/1 skipped, L3.Quic 46/46, QuicStreams 102/102, QuicFec 72/72, and the 44-assembly full solution **4,064 passed, 12 skipped, 0 failed of 4,076**. The 12 skips are other environment/platform-gated tests (real-Pebble ACME, diagnostics-host platform checks and similar), not L3/CLI tests. These are bounded local results, not production, remote-node or real client TUN/route/gateway live evidence, anti-detection or throughput qualification.

## Related documentation

- [Lingran.ClientHost](../Lingran.ClientHost/README.md) — shared client composition, entries, policy, and health.
- [Lingran.QuicStreams](../Lingran.QuicStreams/README.md) — the thin QUIC-STREAM/1 server/client composition and exit protocol.
- [Lingran.ServerHost](../Lingran.ServerHost/README.md) — the `quicStream` server configuration, cover host and listener.
- [Lingran.Config](../Lingran.Config/README.md) — versioned client and server contract.
- [Lingran.Entry](../Lingran.Entry/README.md) — loopback SOCKS5 and HTTP CONNECT server.
- [Lingran.Policy](../Lingran.Policy/README.md) and [Lingran.Policy.RuleSets](../Lingran.Policy.RuleSets/README.md) — routing engine and rule-set adapters.
- [Lingran.SystemProxy.Host](../Lingran.SystemProxy.Host/README.md) — transactional managed-proxy backends.
- [Lingran.SystemTuning](../Lingran.SystemTuning/README.md) — explicit-administrator Linux TCP autotune plan, journal, apply and restore.
- [QUIC-L3/1 host opt-in](../../docs/en/l3-host.md) — explicit `l3` configuration, CLI flags, architecture, evidence gaps.
- [Security model](../../docs/en/security.md), [current status](../../docs/en/status.md), and [development guide](../../docs/en/development.md).
