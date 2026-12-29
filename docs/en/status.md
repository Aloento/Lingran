# Project status

**English** | [简体中文](../zh-CN/status.md) · [Documentation index](index.md)

> [!IMPORTANT]
> **No v1.0.0 has shipped.** There is no tag, release artefact, installable package, installer, service or complete host. Tsubasa-Sharp is a pre-release foundation with bounded, tested slices, not a production product.

## Overview

The repository contains tested libraries, a bounded client CLI and development server, and an Avalonia desktop shell backed by its in-process runtime. All three compose the thin **QUIC-STREAM/1** TCP-exit profile over native MsQuic. The TS1 session/runtime, HTTP-lane carrier stack, old direct-TS1 MsQuic carrier/host APIs, Relay hop runtime and Gateway L3 adapter were removed in v1; there is no legacy-carrier selector or compatibility promise.

| Question | Answer |
| :--- | :--- |
| Has v1.0.0 shipped? | No. There is no tag, package, installer, service or complete deployable host. |
| What is the foundation? | The QUIC-STREAM/1 thin TCP-exit profile (`ts1-quic-stream/1`) over QUIC v1 and TLS 1.3, composed with `ClientHost`, `Entry`, `ServerHost` and the `TcpExitProtocol`; policy, rule sets, DNS, Config, Auth/ACME, Nodes and platform libraries. |
| What can be exercised from source? | `tsubasa` CLI and `ServerHost`: loopback SOCKS5/HTTP CONNECT, numeric TCP exit over QUIC-STREAM/1, explicit custom DNS for domain TCP targets, policy/rule-set flows, offline `simulate-policy`; Desktop inspection and lifecycle over the same thin path. |
| What is disabled or unverified? | UDP exit and SOCKS5 UDP ASSOCIATE (no thin DATAGRAM transport yet; fail closed), HTTP/3, TUN/L3 wiring, relay hops, gateway packet forwarding, remote-node and production qualification. Native MsQuic test cases are gated and require the operator-supplied 2.6.5 OpenSSL runtime. |
| What is not claimed? | Production readiness, an independent security audit, performance/fairness/anti-detection thresholds, lossy-network or cross-platform validation, or a complete VPN. |

## Capability matrix

| Capability | Implemented library slice | Wired host or CLI | Explicitly unsupported or not verified |
| :--- | :--- | :--- | :--- |
| **QUIC-STREAM/1 TCP-exit profile** | `TsubasaSharp.QuicStreams` runs `ts1-quic-stream/1` over native MsQuic as a separate listener and client exit composed with real `ServerHost`/`ClientHost`. Admission on client stream 0 uses the `TS1Q` bearer frame and a one-byte reply; each later client bidirectional stream carries one `TcpExitProtocol` open header (IPv4 9 / IPv6 21 bytes), two-byte `[1, TcpExitStatus]` reply and raw relay bytes. Defaults: 66 inbound server bidirectional streams (max(66, MaxConcurrentFlowsPerConnection + 2), up to 258), 64 live flows per connection, 16 MiB stream / 64 MiB connection receive windows within a 256 MiB budget, 64 KiB buffer, 5 s header timeout, 10 s handshake/auth/connect timeouts. Client tuning: stream window 16 MiB, buffer 64 KiB, connection window 64 MiB, `cubic` (default) or `bbr`. | The CLI's only carrier: `run` always composes via `QuicStreamClientHostComposer.CreateHost`, and `check-config --check-secrets` composes/disposes the same host; `--trust-root <file>` (1–64 PEM anchors) is required and never stored in config. `ServerConfig.quicStream` is optional: required `bind` IP literal, `port`, existing `tokenStoreDirectory`, non-empty numeric `allow` list; optional bounds/tuning. `check-config` validates without binding; `serve` uses `QuicStreamServerHost` (real cover host + separate listener, live-reloadable cover certificate, cleanup; certificate reload reaches new QUIC handshakes without restarting the listener). Desktop runtime composes the same composer. | Experimental v0 profile; 0-RTT and DATAGRAM disabled; no TS1 packets travel on this path, so UDP ASSOCIATE cannot be carried. Requires operator-supplied app-local MsQuic 2.6.5 OpenSSL x64 runtime (not committed). TUN/L3 is not wired. No production qualification, remote-node run or throughput/anti-detection claim. Linux/ARM64 unverified. Native test cases are environment-gated. |
| **Client entry and CLI** | `Entry` (SOCKS5 CONNECT, HTTP CONNECT; UDP ASSOCIATE disabled), `ClientHost` with injected direct TCP exits, policy evaluation, fresh runtime-derived exit health, explicit custom DNS for domain TCP targets, strict config/secrets, rule-set store/feed, offline `simulate-policy`, system-proxy commands and Linux `network-tuning`. | Loopback TCP entry; CLI carries TCP exit flows only. `simulate-policy` evaluates strict version-1 synthetic facts (at most 256 flows, 262,144 bytes) with the real evaluator, opens no socket, resolves no name, reads no secret and marks only `Route` with a selected exit as permit-route. | UDP exit/DATAGRAM is unavailable; no LAN sharing, local DNS listener, installer or service in the CLI; no OS-resolver fallback; TUN not wired. `network-tuning` requires effective-root Linux + `--consent`, is never invoked by `run`/`check-config`, and has fake-filesystem tests only. |
| **Exit library** | Version 1 numeric TCP and UDP wire codecs, `ITcpExitAuthorizer`/`IUdpExitAuthorizer`, `ITcpExitConnector`/`IUdpExitConnector`, `SocketTcpExitConnector`/`SocketUdpExitConnector`. | TCP protocol, authorizers and connectors are used by `QuicStreamExitSession`. | Old `TcpExitService`/`UdpExitService` were removed. **UDP exit is unavailable pending a thin DATAGRAM transport**; retained UDP contracts are compile-time seams only. No DNS, NAT or firewall; no reliable UDP fallback. |
| **Policy and routing** | Immutable snapshots, three-valued matching, ordered rules, pools, protection floor and fail-closed defaults. | Ordered `policy.rules`/`policy.ruleSetIds` in ClientHost and CLI; new-flow failover from live exit state. | No active latency/destination/exit probes; no mid-flow reroute; no direct fallback; no interface-address sets in ClientHost. |
| **Rule sets and feed** | Deterministic compiler and matcher; pinned 16-set built-in bundle; validated store, strict manifests, feed, rollback and offline bootstrap. | `--rule-set-store` activates a store; `run` starts the feed scheduler; `rule-sets-bootstrap` initialises a first store offline. Updates apply after restart. | No hot reload; one writer per store. The feed has no offline publisher signature or pinned feed key and relies on GitHub HTTPS and digests. The builder format is a prototype. |
| **DNS** | DNS wire codec, DoH, DoT, UDP/TCP upstreams, per-pool caches, Fake-IP, loopback listeners and in-process resolution. | CLI custom DNS uses the in-process `DnsHost` only. Policy admits the domain, then each A/AAAA result is re-evaluated; custom trust roots are explicit. | No OS resolver hook, default DNS use, CLI DNS listener, DNSSEC, DoQ or DoH over HTTP/2. No plaintext fallback. Regex timeout fails closed. |
| **ServerHost, tokens and certificates** | ServerHost development host, Cover HTTPS, Auth bearer lifecycle, ACME operations/hosting and the QUIC-STREAM/1 listener composition (`QuicStreamServerHost`). | `serve` and `check-config`; token issue/list/revoke/rotate; optional `quicStream` listener; host-owned ACME lifecycle. Without `quicStream` the server is cover-only. | Legacy `httpLane` and the HTTP-lane hosting stack were removed. No public CA or live DNS verification; no ACME CLI; no application handler, installer, service manager or admin UI. Keys are unencrypted at rest. `quicStream` conflicts with `--tls12-compatibility`. Certificate reload (`QuicStreamServerHost.ReloadCertificateAsync`) updates new cover TCP and QUIC handshakes live; established connections keep their certificate. |
| **Desktop** | Fluent 2 Light/Dark Avalonia shell with seven pages and an in-process `Desktop.Runtime` controller. | Strict config loading, connect/cancel/disconnect/retry over one loopback SOCKS5/HTTP TCP entry through the real QUIC-STREAM/1 `ClientHost`. Nodes shows live thin exit state and carrier/health only for a verified connected exit; Policy shows compiled snapshots; Tools runs only config-derived diagnostics and lists all 25 results honestly; Settings separates schema validity from runtime acceptance. | Not packaged. No HTTP/3, UDP, TUN, system-proxy mutation, Fake-IP, LAN sharing, traffic metrics, network/OS diagnostics, enforcement or persisted settings. GUI trust-root/rule-set-store options and awaited window-exit cleanup remain deferred. No successful real remote/outbound QUIC-STREAM/1 connection is claimed on Windows 10. |
| **Platform integration** | TUN planning/backends, Windows Wintun device and bounded IPv4 route transactions, transactional system-proxy adapters, Linux `SystemTuning`. | System-proxy apply/restore are per-run CLI opt-ins after consent; `network-tuning` commands are explicit administrator-only. | TUN is not wired into a host; Windows route mutations are fake-runner tested plus a read-only snapshot probe; real OS proxy changes are unverified; Linux autotuning has fake-filesystem tests only. |
| **Diagnostics** | 25-check catalog, evidence classification, bilingual reports and opt-in host probe adapters. | CLI runs no probes. Desktop Tools explicitly runs only config-derived checks (including the rule-set snapshot); all results listed, unavailable/indeterminate states stay explicit. | At most eight checks can have a probe; results do not prove enforcement or connectivity. No automatic scan or remediation executor. |
| **Identity, relay, gateway, MsQuic helpers** | P-256 identity, signed membership reducer, share-grant ledger; Relay envelope/topology/identifiers/share-grant authorization; carrier-neutral Gateway L3 policy/flow models and listener declarations; `MsQuicConnectionStatisticsSnapshot` and five shared MsQuic host helpers. | None (MsQuic helpers are composed by QuicStreams/ServerHost). | Not wired end to end and not an account system. Relay hop runtime/endpoints and Gateway L3 adapter were removed; there is no runnable relay hop or packet-forwarding gateway runtime. MsQuic wrapper/carrier APIs beyond the snapshot were removed. |

## Verified in this tree

- Repository checks pass: `check-v1-tree.py` (89 projects, 47 source and 42 test, no removed legacy project references), `check-docs.py` (six paired pages, links resolve) and `privacy-scan.py --tracked` (0 findings).
- Release solution build succeeds with 0 warnings and 0 errors. The standard Release test run passes: 3,649 passed, 54 skipped, 0 failed of 3,703 tests across 42 assemblies. With `TSUBASHARP_MSQUIC_INTEGRATION=1` and `-p:MsQuicNativeDll=<path>` (MsQuic 2.6.5 OpenSSL), the native-gated run also passes: 3,700 passed, 12 skipped, 0 failed of 3,712 (QuicStreams 45/45, Cli 110/110, ServerHost 112 passed/1 skipped).
- The test suite covers strict config validation, loopback SOCKS5/HTTP CONNECT, numeric TCP exit over QUIC-STREAM/1, explicit custom DNS for TCP, policy/rule-set flows, auth/ACME, Cover defaults, desktop runtime inspection/lifecycle, platform planners and injected system-proxy/TUN backends. The former TS1/Session, HTTP-lane, legacy exit service, Relay hop/node and Gateway L3 adapter tests were removed with those runtimes.
- Native QUIC-STREAM/1 test cases are environment-gated Windows x64 loopback tests. Earlier recorded native evidence is not a claim about remote nodes, lossy networks, Linux/ARM64 or production.

## Not demonstrated

- An installable v1.0.0, a complete host, system TUN capture or any end-to-end VPN path.
- Production transport qualification, independent security audit or certification.
- Production throughput, fairness, anti-detection or six-platform claims; full accessibility audits; a packaged desktop build; a successful real outbound Desktop connection on Windows 10.
- Public ACME issuance, live DNS verification, real OS system-proxy mutation, live Windows route mutation, live Linux sysctl validation, or a CLI run against a real remote node.
- UDP exit/DATAGRAM over the thin profile, HTTP/3, Desktop UDP, or Relay/Gateway forwarding runtimes.

## Compatibility

- C# on .NET targeting `net11.0`; SDK pinned by `global.json` (11.0.101). Build/test instructions are in [Development and testing](development.md).
- Configuration is strict version 1: unknown or duplicate fields are rejected; version 0 documents are not accepted. Legacy `httpLane`/exit-service config shapes were removed.
- v1 has no legacy-carrier compatibility promise. TS1/HTTP-lane session and carrier projects, old MsQuic carrier/host APIs and their tests are deleted. Protocol/contract names used by thin (e.g. `TcpExitProtocol`, Config `quicStream` models, Nodes `Ts1Credential`/snapshot schema names) are retained deliberately.
- There is no general OS support matrix. TUN libraries exist for Linux and Windows at different maturity levels; no macOS TUN. QUIC-STREAM/1 requires TLS 1.3 and rejects `--tls12-compatibility`.

## Related documentation

- [Architecture](architecture.md) — components, flow and composition rules
- [Security model](security.md) — trust boundaries and verification limits
- [Module reference](modules.md) — every project by role
- [Development and testing](development.md) — build, test and contribution workflow
- [Documentation index](index.md) · [README](../../README.md)

---

**English** | [简体中文](../zh-CN/status.md)