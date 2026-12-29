# Project status

**English** | [简体中文](../zh-CN/status.md) · [Documentation index](index.md)

> [!IMPORTANT]
> **No v1.0.0 has shipped.** There is no tag or release artefact, no installable package, installer, service or complete host. Tsubasa-Sharp is an active clean-room foundation with real, bounded slices — not a production product.

## Overview

Tsubasa-Sharp is at the **independent foundation** stage. The repository contains tested libraries, a bounded client CLI and development server, and an Avalonia desktop client shell backed by its in-process runtime. This page separates three questions that are easy to blur: what code exists, what a host actually composes, and what has not been demonstrated.

- **Implemented library slice** — code exists and is tested in isolation. A host may not use it.
- **Wired** — composed into the `tsubasa` CLI, `ServerHost` or the desktop shell through its runtime along a documented path. It is still development-grade.
- **Explicitly unsupported or not verified** — deliberately unavailable, or without evidence. A missing option is rejected, not silently replaced.

### At a glance

| Question | Answer |
| :--- | :--- |
| Has v1.0.0 shipped? | No. There is no tag, package, installer, service or complete deployable host. |
| What is the foundation? | TS1: a carrier-neutral session and flow runtime, used by the development hosts through an authenticated HTTP/2 lane. |
| What can be exercised from source? | The `tsubasa` CLI and `ServerHost`: loopback proxy entry, numeric TCP/UDP exit, explicit custom DNS, policy and rule-set flows, plus the offline `simulate-policy` what-if over strict synthetic facts. Desktop inspection covers live runtime TS1 exits, compiled policy cards and on-demand config-derived diagnostics. |
| What is explicitly disabled? | HTTP/3 and QUIC carriers. No external-language helper or substitute protocol is part of the product. |
| What is not claimed? | Production readiness, an independent security audit, performance or anti-detection thresholds, or a complete VPN. |

## Capability matrix

| Capability | Implemented library slice | Wired host or CLI | Explicitly unsupported or not verified |
| :--- | :--- | :--- | :--- |
| **TS1 session core** | Reliable byte flows, reliable IP-packet flows, unreliable messages, setup, windows, lifecycle, ping/pong and optional repair; carrier-neutral runtime. | Used by ClientHost and ServerHost through the HTTP/2 lane. | No flow migration: replacement means a new TS1 session. No external interoperability claim. |
| **HTTP/2 carrier** | Authenticated full-duplex lane over TLS 1.3 with bearer admission and bounded TS1 packet records. | The CLI's only carrier; `ServerHost` exposes it only with `httpLane`. | No other TS1 carrier. TLS 1.2 and self-signed modes are explicit local-test opt-ins, not defaults. Windows 10 Schannel cannot negotiate TLS 1.3. |
| **HTTP/3 and QUIC** | None. | None. | Explicitly disabled. A .NET-native or direct-library implementation with proven standard interoperability is required and is not available; there is no external-language helper and no substitute protocol. |
| **Client entry and CLI** | Entry (`SOCKS5 CONNECT`, `SOCKS5 UDP ASSOCIATE`, `HTTP CONNECT`), ClientHost, ClientHost.Http2 and the `tsubasa` CLI. | Loopback listeners; numeric TCP CONNECT and SOCKS5 UDP ASSOCIATE; domain targets through explicit custom DNS. `check-config`, `run`, offline `simulate-policy`, `rule-sets-bootstrap` and system-proxy commands. `simulate-policy` uses strict version-1 facts (at most 256 flows and 262,144 bytes), the real evaluator and read-only optional store access; it opens no socket, resolves no name, reads no secret and marks only Route with a selected exit as permit-route. | No LAN sharing, local DNS server, installer or service; the separate desktop GUI is listed below. A real remote-node run has not been exercised. The CLI rejects TUN and store secret references. |
| **Policy and routing** | Immutable snapshots, three-valued matching, ordered rules, pools, protection floor and fail-closed defaults. | Ordered `policy.rules` and `policy.ruleSetIds` in ClientHost and the CLI; new-flow failover from live session state. | No active latency, destination or exit probes; no mid-flow reroute; no direct fallback. No interface-address sets in ClientHost. |
| **Rule sets and feed** | Deterministic compiler and matcher; pinned 16-set built-in bundle; validated store, strict manifests, feed, rollback and offline bootstrap. | `--rule-set-store` activates a store; `run` starts the feed scheduler; `rule-sets-bootstrap` initialises a first store offline. Updates apply after restart. | No hot reload; one writer per store. The feed has no offline publisher signature or pinned feed key and relies on GitHub HTTPS and digests. The builder format is a prototype, not production. |
| **DNS** | DNS wire codec, DoH, DoT, UDP/TCP upstreams, per-pool caches, Fake-IP, loopback listeners and in-process resolution. | CLI custom DNS: in-process `DnsHost` only. Policy admits the domain, then each A/AAAA result is re-evaluated; custom trust roots are explicit. | No OS resolver hook, default DNS use, CLI DNS listener, DNSSEC, DoQ or DoH over HTTP/2. No plaintext fallback. A regex timeout fails closed. Dns.Host listeners are not wired. |
| **ServerHost, tokens and certificates** | ServerHost development host, Cover HTTPS, Auth bearer lifecycle, ACME operations and hosting. | `serve` and `check-config`; token issue, list, revoke and rotate; optional HTTP/2 lane; host-owned ACME lifecycle in ServerHost. | No public CA or live DNS verification and no ACME CLI. No application handler, installer, service manager or admin UI. Keys are unencrypted at rest. |
| **Platform integration** | TUN planning and backend libraries; Linux route backend; Windows Wintun device and bounded IPv4 route transaction backend; system-proxy adapter. | System-proxy apply and restore are per-run CLI opt-ins after explicit consent. | TUN is not wired into the CLI or a host. Windows route mutations are fake-runner tested only, plus a read-only snapshot probe — no live-mutation evidence. No macOS TUN. Real OS proxy changes are unverified. |
| **Diagnostics** | 25-check catalog, evidence classification, reports and opt-in host probe adapters. | The CLI runs no probes. Desktop Tools explicitly runs only config-derived checks (including the rule-set snapshot); all results are listed and unavailable or indeterminate checks stay explicit. No network/TLS/local-proxy probe or OS inspection runs there. | At most eight checks can have a probe and results do not prove enforcement or connectivity. No automatic scan or remediation executor. |
| **Desktop** | Fluent 2 Light/Dark Avalonia shell with seven pages, a session-scoped theme and an in-process runtime controller. | Loads strict config, connects, cancels, disconnects and retries over one loopback SOCKS5/HTTP entry through the real HTTP/2 TLS 1.3 ClientHost. Nodes shows real TS1 exit state and carrier/health only for a verified connected exit; Policy shows the compiled fingerprint, pools, selectors and rules; Tools explicitly runs only config-derived diagnostics and lists all 25 results with unavailable or indeterminate states honest; Settings separates schema validity from runtime acceptance. Refresh clears stale Connected/carrier state, aggregate health is healthy only when every exit is Healthy, cancelled validation disposes composed resources and late operations after disposal are rejected/typed disposed. | No HTTP/3/QUIC, TUN, system-proxy mutation, Fake-IP, LAN sharing, traffic or latency metrics, network/OS diagnostics, enforcement or persisted settings; not packaged. GUI trust-root and rule-set-store options and awaited window-exit cleanup remain deferred. Evidence is palette/contrast tests, headless renders and a native default-window walkthrough, not a full keyboard, screen-reader or DPI audit; renders and walkthrough predate the inspection cards and no native screenshot of them is recorded. No successful real outbound connection has been verified on Windows 10. |
| **Identity, relay and gateway** | P-256 identity, signed membership reducer, share-grant ledger; TS1 relay; partial gateway and kernel-gateway helpers. | None. | Not wired and not an account system. Every relay hop sees plaintext. No privileged end-to-end verification. |

## Verified in this tree

- TS1 sessions and flows are exercised in loopback and synthetic-carrier tests, including windowing, lifecycle, ping/pong and optional repair.
- The HTTP/2 lane is exercised over TLS 1.3, with explicit local test seams where TLS 1.3 is unavailable; authentication, credential invalidation and loopback exit flows are covered.
- CLI and ServerHost slices are exercised through strict config validation, loopback SOCKS5/HTTP CONNECT, numeric TCP/UDP exits, custom-DNS domain admission and address re-evaluation, rule-store lifecycle and injected system-proxy backends.
- Desktop checks cover the Fluent 2 Light/Dark palettes, contrast, accessibility metadata and 46 headless Skia renders of the real Avalonia window across both languages, a narrow layout, and loaded-runtime and invalid-config states. A recorded native Windows 10 walkthrough on the default-size window exposed seven navigation entries, theme radios and the language control in the real accessibility tree; pointer and Invoke interactions changed light/dark visuals and switched the Dashboard to English. Those renders and that walkthrough predate the new inspection cards; no native screenshot of the new Nodes, Policy or Tools cards is recorded. Targeted local Release runs at bc506cfb passed 51 Desktop.Runtime tests and 84 Desktop tests, including real-runtime inspection bindings and lifecycle guards. Only the default-size window was captured, and this is not a full keyboard, screen-reader or DPI audit; no successful real TLS 1.3 connection is claimed on Windows 10.
- The Windows TUN snapshot probe parsed real command output through the production parser. The route transaction backend ran with a fake PowerShell runner covering prepare, apply, rollback, idempotence, collision and foreign-change refusal, and recovery.
- Batching, buffering and session-pump optimizations are present. There is no hard performance, fairness or anti-detection gate and no superiority claim.

Recorded CI at bc506cfb passed all jobs in run 52417852766 and its privacy gate succeeded (run 52417852774); run 52417852338 also succeeded. Targeted local Release runs at that head passed 51 Desktop.Runtime tests and 84 Desktop tests. These are job-level and bounded results, not production qualification.

## Not demonstrated

- An installable v1.0.0, a full host, system TUN capture or any end-to-end VPN path.
- A production transport qualification, independent security audit or certification.
- Throughput, fairness, anti-detection or six-platform claims; a full keyboard, screen-reader or DPI accessibility audit; native walkthrough coverage of the new inspection cards or beyond the default-size window; GUI trust-root or rule-set-store selection; awaited window-exit cleanup; a successful real outbound connection from the Windows 10 desktop host; a packaged desktop build.
- Public ACME certificate issuance, live DNS verification, real OS system-proxy mutation, live Windows route mutation, or a CLI run against a real remote node.
- HTTP/3 or QUIC transport.

## Compatibility

- The implementation is C# on .NET and targets `net11.0`. The repository pins .NET SDK 11.0.101 in `global.json`; build instructions are in [Development and testing](development.md).
- Configuration is strict version 1: unknown or duplicate fields are rejected, and version 0 documents are not accepted. Legacy rule-set input is not part of the flow.
- The HTTP/2 lane requires TLS 1.3. A TLS 1.2 compatibility switch exists for local compatibility testing but is not the default and is not eligible for an anti-detection claim.
- There is no general OS support matrix. TUN libraries exist for Linux and Windows at different levels of maturity; there is no macOS TUN implementation. The only wired TS1 carrier is HTTP/2.

## Related documentation

- [Architecture](architecture.md) — components, flow and composition rules
- [Security model](security.md) — trust boundaries and verification limits
- [Module reference](modules.md) — every project by role
- [Development and testing](development.md) — build, test and contribution workflow
- [Documentation index](index.md) · [README](../../README.md)

---

**English** | [简体中文](../zh-CN/status.md)
