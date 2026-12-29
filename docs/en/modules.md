# Module reference

**English** | [简体中文](../zh-CN/modules.md) · [Documentation index](index.md)

> [!NOTE]
> A module is one project with a narrow responsibility. A linked module README is the engineering note for that project; this page is the map. A library slice existing here does not mean a host composes it — see [Project status](status.md).

## Overview

Tsubasa-Sharp is split into small projects so each boundary can be reviewed and tested on its own. The list below follows the path of a flow: transport and session, client entry, server edge, policy and rule data, DNS, configuration and identity, platform integration, diagnostics and the desktop shell. Supporting libraries sit at the end. The solution contains 93 projects: 49 source projects and 44 test projects.

### Transport and session

| Project | Role | Boundary |
| :--- | :--- | :--- |
| [TsubasaSharp.TS1](../../src/TsubasaSharp.TS1/) | Core TS1 protocol: flow kinds, frames, windows, session lifecycle, ping/pong and optional repair. Reliable-flow receive windows and send budgets default to 32 MiB (27,963 units), within session-level 32 MiB send and 64 MiB receive byte budgets, and are allocated lazily; bookkeeping and repair metadata are excluded. | Defines the protocol, not a host. The session runtime supplies carriers, time and execution; the per-flow hard limit is 64 MiB (1,048,576 units). |
| [TsubasaSharp.Session](../../src/TsubasaSharp.Session/) | Carrier-neutral session runtime and carrier seam used by the development hosts; flow setup, lifecycle and delivery. | No listener, discovery or policy; requires an injected carrier and peer identity. |
| [TsubasaSharp.MsQuic](../../src/TsubasaSharp.MsQuic/README.md) | Native MsQuic connection statistics snapshot (`MsQuicConnectionStatisticsSnapshot`) used by the QUIC-STREAM/1 host through the MIT-licensed Meziantou.Framework.MsQuic 1.0.4 binding. | Not a carrier; the former direct-TS1 carrier and datagram helpers were removed. Requires an operator-supplied app-local MsQuic 2.6.5 OpenSSL runtime; the native DLL is not committed. |
| [TsubasaSharp.MsQuic.Hosting](../../src/TsubasaSharp.MsQuic.Hosting/README.md) | Shared native-MSQuic host helpers retained for QUIC-STREAM/1: runtime loading, binding exceptions, strict certificate validation, host timeouts and the bearer admission protocol. | Helper library only; the former TS1 host composers, session server and old-host tests were removed. Requires an operator-supplied app-local MsQuic 2.6.5 OpenSSL runtime, not bundled. |
| [TsubasaSharp.QuicStreams](../../src/TsubasaSharp.QuicStreams/README.md) | QUIC-STREAM/1 thin TCP-exit profile (ALPN `ts1-quic-stream/1`): `QuicStreamServerHost`, `QuicStreamClientHostComposer` and `QuicStreamExitSession` compose a separate native QUIC listener and client exit into real ServerHost/ClientHost with existing authorizers, connectors and strict certificate validation. Admission on client stream 0 uses bearer admission (`TS1Q` form with a one-byte status reply); each later client bidirectional stream carries one existing `TcpExitProtocol` open header (IPv4 9 bytes / IPv6 21 bytes), a two-byte `[1, TcpExitStatus]` reply and raw relay bytes. | The CLI's only carrier (`run` and Desktop runtime compose via `QuicStreamClientHostComposer`; `check-config --check-secrets` composes and disposes the same host) and an optional `ServerHost` path via the server `quicStream` section (`check-config` validates without binding; `serve` starts real cover host + separate listener with a cloned cover certificate and cleans up; `--tls12-compatibility` is rejected with quicStream). Optional client `quicStream` tuning; `--trust-root` is required for `run` and `check-config --check-secrets`. Does not carry legacy TS1 packets, UDP exit, 0-RTT or DATAGRAM (disabled in v0); not HTTP/3 or WebTransport. Requires an operator-supplied app-local MsQuic 2.6.5 OpenSSL runtime. 45 tests: 11 ungated unit tests and 34 environment-gated Windows x64 native cases; Linux/ARM64 and production qualification unverified. |
| [TsubasaSharp.Client.Net](../../src/TsubasaSharp.Client.Net/) | IP-packet, flow, packet-writer and interception primitives. | Building blocks only; not a host or a full TCP/IP stack. |
| [TsubasaSharp.TcpStack](../../src/TsubasaSharp.TcpStack/) | TCP termination helpers and statistics. | Helpers, not an integrated networking stack. |

### Client entry

| Project | Role | Boundary |
| :--- | :--- | :--- |
| [TsubasaSharp.Entry](../../src/TsubasaSharp.Entry/README.md) | Local listener front end: SOCKS5 CONNECT, SOCKS5 UDP ASSOCIATE and HTTP/1.1 CONNECT become one typed flow request. | No DNS, dialing or policy. Loopback by default; LAN needs an explicit allowlist and verifier. |
| [TsubasaSharp.ClientHost](../../src/TsubasaSharp.ClientHost/README.md) | Library behind the CLI and Desktop runtime: combines a policy snapshot, injected direct TCP exits and loopback SOCKS5/HTTP CONNECT. | Never discovers carriers or mutates the system; a caller-supplied domain resolver is the only name-resolution path. Direct thin exits carry no UDP flows, so SOCKS5 UDP ASSOCIATE is unavailable on the CLI path. |
| [TsubasaSharp.Cli](../../src/TsubasaSharp.Cli/README.md) | Bounded foreground host: check-config, run, offline simulate-policy, rule-set bootstrap, system-proxy restore/recover, explicit-administrator Linux network-tuning (status/apply/restore) and help. Loopback only; QUIC-STREAM/1 thin TCP-exit only. | Not a service, installer or GUI. `run` always composes QUIC-STREAM/1 via `QuicStreamClientHostComposer.CreateHost`, with no protocol selector and no legacy TS1 fallback; `--trust-root` is required by `run` and `check-config --check-secrets`. Optional client `quicStream` tuning only (16 MiB stream / 64 KiB buffer / 64 MiB connection / CUBIC defaults). Zero `HttpLane`/`ClientHost.Http2` references; UDP exit/DATAGRAM and TUN/L3 are not wired, so SOCKS5 UDP ASSOCIATE is unavailable. `simulate-policy` evaluates strict version-1 synthetic facts (at most 256 flows and 262,144 bytes) with the real compiled evaluator and opens no socket, resolver or secret access; only Route with a selected exit is marked permit-route. No TUN, LAN sharing or store secret references; domain targets require explicit custom DNS. `network-tuning` never runs in `run`/`check-config`; it requires effective-root Linux and `--consent`, changes only current-namespace tcp_wmem/tcp_rmem maxima up to 32 MiB, keeps a sealed journal and is tested only with injected file-system seams. |
| [TsubasaSharp.Socks5](../../src/TsubasaSharp.Socks5/) | SOCKS5 and HTTP proxy protocol parsing and reply helpers. | Protocol helpers only. |

### Server edge

| Project | Role | Boundary |
| :--- | :--- | :--- |
| [TsubasaSharp.ServerHost](../../src/TsubasaSharp.ServerHost/README.md) | Strict ServerConfig to Kestrel HTTPS developer host: Cover site, token CLI, optional QUIC-STREAM/1 TCP-exit listener (`quicStream`) and optional host-owned ACME lifecycle. | No application handler, API gateway, TUN, service manager or general hot reload. `check-config` validates `quicStream` and the existing token store without binding; `serve` uses `QuicStreamServerHost` (real cover host + separate listener, cloned cover certificate, cleanup on failure/shutdown). `quicStream` conflicts with `--tls12-compatibility`; without it the host is cover-only. |
| [TsubasaSharp.Cover](../../src/TsubasaSharp.Cover/README.md) | HTTPS Kestrel site in welcome, static-directory or read-only mirror mode; certificate loading, validation and live reload. | Library, not a standalone executable. TLS 1.2 and self-signed modes are explicit test opt-ins. Kestrel keeps its default HTTP/2 flow-control windows. |
| [TsubasaSharp.Auth](../../src/TsubasaSharp.Auth/README.md) | Opaque bearer tokens with digest-only storage, expiry, rotation, revocation and an optional loopback admin API. | No account system, OAuth, rate limiter or TLS termination; active credentials converge by polling. |
| [TsubasaSharp.Acme](../../src/TsubasaSharp.Acme/README.md) | ACME v2 certificate operations: account and order handling, challenge models and durable local state. | Tested against local test authorities, not a public CA. Keys are unencrypted at rest; no ACME CLI. |
| [TsubasaSharp.Acme.Hosting](../../src/TsubasaSharp.Acme.Hosting/) | Challenge responder hosting plus certificate selection and reload helpers for the ACME path. | A building block owned by ServerHost, not a standalone service. |
| [TsubasaSharp.Exit](../../src/TsubasaSharp.Exit/README.md) | Numeric TCP request/status protocol over reliable byte flows and UDP datagram exit over unreliable messages. | Caller-supplied authorizer and connector, default-deny; the thin QUIC-STREAM/1 path uses only the TCP exit protocol. No DNS, NAT or firewall; UDP has no reliable fallback and belongs to legacy TS1 lanes. |

### Policy, rule sets and naming

| Project | Role | Boundary |
| :--- | :--- | :--- |
| [TsubasaSharp.Policy](../../src/TsubasaSharp.Policy/README.md) | Pure in-memory compiler and evaluator: immutable snapshots, three-valued matching, ordered actions, pools and a protection floor. Health is caller-supplied. | No network, probing, DNS allocation, persistence or UI. |
| [TsubasaSharp.Policy.Entry](../../src/TsubasaSharp.Policy.Entry/README.md) | Entry-facing fail-closed gate that maps typed Entry flow requests to real Policy evaluation; an eligible rule-based route delegates once. | Not wired into ClientHost, CLI or TUN; no selected exit crosses the dispatcher seam. |
| [TsubasaSharp.Policy.RuleSets](../../src/TsubasaSharp.Policy.RuleSets/README.md) | Connects Policy's rule-set seam to compiled rule sets and a read-only store catalog. | No network, file I/O or policy decisions of its own. |
| [TsubasaSharp.RuleSets](../../src/TsubasaSharp.RuleSets/README.md) | Deterministic in-process SRS v5 compiler and matcher with strict parse limits and non-backtracking regex support. | A provisional profile: interoperability is not proven and there is no complete wire specification. |
| [TsubasaSharp.RuleSets.Builtin](../../src/TsubasaSharp.RuleSets.Builtin/README.md) | Embedded canonical rule-set bundle: 16 sets plus manifest, licence and notices. | No I/O, feed or source network. |
| [TsubasaSharp.RuleSets.Feed](../../src/TsubasaSharp.RuleSets.Feed/README.md) | Host-driven, data-only pull from authorized public GitHub release metadata and JSON sources into the validated local store. | No timer or daemon. GitHub HTTPS, digests and upstream hashes are the trust anchor; the caller schedules it. |
| [TsubasaSharp.RuleSets.Update](../../src/TsubasaSharp.RuleSets.Update/README.md) | Strict manifests, full-set validation, staged switch, previous/builtin fallback and manual rollback for a local store. | One writer per root, HTTPS only, optional pinned P-256 verification; no scheduler. |
| [TsubasaSharp.RuleSets.Tool](../../src/TsubasaSharp.RuleSets.Tool/README.md) | Network-free prototype rule-set data build tool. | The source format is not a production contract; legal review is still outstanding. |
| [TsubasaSharp.Dns](../../src/TsubasaSharp.Dns/README.md) | DNS wire codec, DoH (HTTP/1.1 POST) and DoT clients, UDP/TCP upstreams, per-pool routing and caches, Fake-IP and loopback DNS servers. | No DoH GET or HTTP/2, DNSSEC, DoQ, OS resolver hook or plaintext fallback. Regex matching fails closed on timeout. |
| [TsubasaSharp.Dns.Host](../../src/TsubasaSharp.Dns.Host/README.md) | Validated lifecycle around Dns: loopback-first UDP and optional TCP listeners, in-process resolution, status and disposal. | Not wired into a host except the CLI in-process path; non-loopback binds need an explicit allowed-client list. No daemon, reload or persistence. |

### Configuration, nodes and identity

| Project | Role | Boundary |
| :--- | :--- | :--- |
| [TsubasaSharp.Config](../../src/TsubasaSharp.Config/README.md) | Versioned strict JSON contract for server and client documents (including optional `quicStream` sections), deterministic and redacted serialization, secret references and local data-path planning. | Parsing library only; invalid input is returned as a result, not thrown. Parsing does not read secrets or the token store; host adapters enforce existence and runtime conflicts. |
| [TsubasaSharp.Nodes](../../src/TsubasaSharp.Nodes/README.md) | Node manifests, access credentials, checksummed local snapshots, share URIs and one-shot bounded subscription reading. | No scheduler, runtime switching or host integration; the credential store is process-local. |
| [TsubasaSharp.Identity](../../src/TsubasaSharp.Identity/) | P-256 node and member keys and IDs, a signed membership-log reducer, invitation tokens and an in-process share-grant ledger. | Not an account system and not wired to transport or a host. File keys are unencrypted unless a caller supplies a protector. |
| [TsubasaSharp.Qr](../../src/TsubasaSharp.Qr/) | QR payload rendering helper used by Nodes. | A presentation helper, not a credential store. |
| [TsubasaSharp.Rollout](../../src/TsubasaSharp.Rollout/) | Release manifest signing and verification layout helpers. | Not a release pipeline or an update mechanism. |

### Platform integration

| Project | Role | Boundary |
| :--- | :--- | :--- |
| [TsubasaSharp.Tun](../../src/TsubasaSharp.Tun/README.md) | TUN device and OS route adapters: Linux /dev/net/tun with an iproute2 backend, and Windows Wintun with a bounded IPv4 route transaction backend. | Library, not a daemon. Windows route mutations have fake-runner coverage only, plus a read-only snapshot probe; live mutations are untested. No macOS implementation. |
| [TsubasaSharp.Tun.Primitives](../../src/TsubasaSharp.Tun.Primitives/) | Shared low-level TUN primitives. | Building blocks only. |
| [TsubasaSharp.SplitTun](../../src/TsubasaSharp.SplitTun/README.md) | Capture planning for full and split TUN, protection exclusions, Fake-IP coverage and a transactional journal state machine. | The journal is in-memory, not crash-durable; no host composes the planner. |
| [TsubasaSharp.SystemProxy.Host](../../src/TsubasaSharp.SystemProxy.Host/README.md) | Validates a system-proxy plan, captures originals and applies, restores or recovers settings transactionally on Windows, GNOME, macOS and a child-process environment overlay. | Requires explicit consent; injected backends only and real OS behaviour is unverified. No watchdog, admin scope, WinINet/WPAD/PAC. |
| [TsubasaSharp.SystemTuning](../../src/TsubasaSharp.SystemTuning/README.md) | Linux-only explicit-administrator TCP autotuning behind `tsubasa network-tuning`: raise only `net.ipv4.tcp_wmem`/`tcp_rmem` maximum to at most 32 MiB, preserve min/default, SHA-256-sealed journal with read-back/rollback and optional owned `/etc/sysctl.d/90-tsubasa-tcp-autotune.conf` drop-in. | Requires effective root and consent, acts in the current network namespace (host-global there) and never touches `net.core.*`; no automatic restore, daemon, watchdog, cross-process lock or namespace switch. Tests use an injected file system only; the physical Linux adapter is not live-validated. |
| [TsubasaSharp.Firewall](../../src/TsubasaSharp.Firewall/) | Linux nftables flood-protection helpers. | Helpers only; not wired. |
| [TsubasaSharp.Gateway](../../src/TsubasaSharp.Gateway/) | Partial TS1 reliable-IP-packet gateway adapter and listener declarations. | Not wired; tested in memory. |
| [TsubasaSharp.KernelGateway](../../src/TsubasaSharp.KernelGateway/) | Partial Linux kernel-gateway TUN, routing and firewall helpers with a journal. | Not wired; no privileged end-to-end verification. |
| [TsubasaSharp.Relay](../../src/TsubasaSharp.Relay/README.md) | Host-neutral TS1 ReliableBytes relay core: strict route envelope, hop authorization and one compiled next hop. | Every hop sees plaintext; fail closed, no wildcard or catch-all. Not wired. |

### Diagnostics and desktop

| Project | Role | Boundary |
| :--- | :--- | :--- |
| [TsubasaSharp.Diagnostics](../../src/TsubasaSharp.Diagnostics/README.md) | 25-check catalog, evidence classification, bilingual messages, report generation, leak-prevention evaluation (not enforcement), remediation previews and an in-memory report store. | No probes ship here and no network I/O or remediation executor exists. Redaction is best effort; export needs confirmation. |
| [TsubasaSharp.Diagnostics.Host](../../src/TsubasaSharp.Diagnostics.Host/README.md) | Allowlisted host-probe adapters: the rules snapshot by default, at most one TLS probe, one local-proxy probe and five opt-in config-derived checks. | At most eight of the 25 checks can have probes; it never reads secrets and does not prove enforcement or connectivity. Not wired into the CLI; the desktop runtime explicitly composes only config-derived probes, never the network probes. |
| [TsubasaSharp.Desktop](../../src/TsubasaSharp.Desktop/README.md) | Fluent 2 Light/Dark Avalonia shell with seven pages, a session-scoped theme and a shared in-process runtime. Nodes shows live configured TS1 exits and verified carrier/health; Policy shows the compiled snapshot, pools, selectors and rules; Tools explicitly runs config-derived diagnostics and shows all 25 results with unavailable or indeterminate states kept explicit. Settings separates schema validity from runtime acceptance. | Automated palette/contrast checks, headless renders and a default-window native Windows 10 walkthrough, not a full keyboard, screen-reader or DPI audit. The renders and walkthrough predate the inspection cards, and no native screenshot of them is recorded. Not migrated to QUIC-STREAM/1 (still HTTP/2 TLS 1.3); no HTTP/3, TUN, system-proxy mutation, Fake-IP, LAN sharing, traffic metrics, network/OS diagnostics, enforcement or persisted settings; no packaged build. GUI trust-root and rule-set-store options and awaited window-exit cleanup remain deferred. A successful real outbound connection is unverified on Windows 10. |
| [TsubasaSharp.Desktop.Core](../../src/TsubasaSharp.Desktop.Core/) | Local workspace, configuration, snapshot and import-preview models behind the shell. | UI-independent and network-free. |
| [TsubasaSharp.Desktop.Runtime](../../src/TsubasaSharp.Desktop.Runtime/README.md) | In-process controller behind the desktop shell: strict config loading and validation, policy and secret gates, in-process DNS, real HTTP/2 TLS 1.3 ClientHost composition, lifecycle controls, redacted snapshots, compiled-rule inspection, real TS1 exit health and only config-derived diagnostics. | One loopback SOCKS5/HTTP entry only. It runs no network or OS probe and no enforcement. Has not migrated to QUIC-STREAM/1 and remains on HTTP/2 TLS 1.3; no HTTP/3, QUIC-STREAM/1, system-proxy/TUN/Fake-IP/LAN/relay changes or persistence. Validation cancellation disposes composed resources; Refresh clears stale Connected/carrier state when the host or verified exits are lost; aggregate health is healthy only when every exit is Healthy. Expected failures return structured results; logs are bounded and snapshots omit secrets. No successful real TLS 1.3 outbound connection has been verified on the local Windows 10 host. |

### Supporting libraries and tools

| Project | Role | Boundary |
| :--- | :--- | :--- |
| [TsubasaSharp.NetemBench](../../src/TsubasaSharp.NetemBench/) | Network-emulation benchmark harness. | A benchmark tool; its output is not production evidence. |
| [TsubasaSharp.UdpIoBench](../../src/TsubasaSharp.UdpIoBench/) | UDP I/O benchmark tool. | A benchmark tool; its output is not production evidence. |

## Reading a module README

Module READMEs describe wire formats, APIs, limits and test scope in more depth. Where this map and a project README differ, prefer the README and the code — and tell us, because documentation drift is a bug.

For the complete boundary between library slices, wired hosts and explicit non-goals, read [Project status](status.md). For the end-to-end path, read [Architecture](architecture.md).

## Related documentation

- [Architecture](architecture.md) — how the slices compose into the wired flow path
- [Project status](status.md) — capability matrix and explicit non-goals
- [Security model](security.md) — trust boundaries, limits and evidence
- [Development and testing](development.md) — build and test workflow
- [Documentation index](index.md)

---

**English** | [简体中文](../zh-CN/modules.md)
