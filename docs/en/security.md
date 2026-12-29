# Security model

**English** | [简体中文](../zh-CN/security.md) · [Documentation index](index.md)

> [!WARNING]
> **No independent security audit has been performed.** Tsubasa-Sharp is pre-release, development-grade software. This page describes design intent, current controls and the limits of the evidence — not a certification, a guarantee or a production-readiness statement.

## Overview

Tsubasa-Sharp treats security as a set of explicit boundaries rather than a single switch. Each boundary has a defined job, an owner and a way to fail. The recurring rule is **fail closed**: the absence of a fact is not a match, a denied flow is not a route, and an unavailable transport is not replaced by a weaker one.

| Boundary | Control today | Not provided by that control |
| :--- | :--- | :--- |
| **Local application to Entry** | Loopback bind by default; LAN requires an explicit source allowlist and verifier; strict SOCKS5 and HTTP CONNECT parsing. | Loopback does not authenticate local software. It limits reachability, not local privilege. |
| **Client to server** | HTTPS with negotiated TLS 1.3, an opaque bearer credential and per-request policy decisions. | No 0-RTT, no TLS 1.2 default and no implicit downgrade. No account system or OAuth. |
| **Server lane to exit** | Default-deny authorizer over canonical numeric CIDRs and TCP ports; optional, independent UDP allowlist; caller-supplied connector. | No DNS, NAT, firewall or automatic direct fallback. A configured allowlist is an operator decision, not a sandbox. |
| **Host to operating system** | Explicit configuration, per-run consent for system proxy and bounded, journaled TUN plans. | These paths are not wired end to end; real OS mutation evidence is largely absent. See the platform subsection. |
| **Configuration and keys** | Strict schemas, named secret references, redacted serialization and digest-only token storage. | ACME and identity keys are unencrypted at rest. No key protector ships. |
| **Diagnostics** | Injected probes, explicit registration, no secret reads and best-effort redaction. Desktop runs only config-derived probes. | A diagnostic result does not prove that a control is enforced, that traffic leaks, or that connectivity works. |

## Transport and authentication

- **Session security evidence.** TS1 session security is built on TLS 1.3, peer authentication and the exclusion of 0-RTT. The HTTP/2 lane requires HTTPS and negotiated TLS 1.3; it has no implicit fallback to TLS 1.2.
- **One carrier.** HTTP/2 over TLS 1.3 is the only wired TS1 carrier. HTTP/3 and QUIC are explicitly disabled: a .NET-native or direct-library implementation with proven standard interoperability is not yet available. No external-language helper and no substitute protocol are part of the product.
- **Bearer credentials.** Tokens are opaque 256-bit secrets. Stores keep SHA-256 digests and metadata, not token plaintext; comparison is constant-time and an unrecognised credential gets a uniform empty 401. Expiry, rotation and per-token/per-device revocation are supported.
- **Revalidation.** Server lanes periodically revalidate active credentials (default 1 s, configurable from 50 ms to 5 min, never later than expiry). A rejected token is a fatal authentication failure on the lane. Polling is not instant, and a blocking handler may delay teardown.
- **Lane admission.** `httpLane` is off by default. When enabled, it needs an existing token store and a default-deny allow list of canonical numeric CIDRs and TCP ports. A TCP allowlist does not imply UDP: `httpLane.udpExit.allow` is a separate decision.
- **Certificate modes.** The default is a real certificate chain. Self-signed certificates require an explicit risk acknowledgement, and TLS 1.2 compatibility is an explicit opt-in for local testing; neither is a default, and neither supports an anti-detection claim. Windows 10 with Schannel cannot negotiate TLS 1.3.
- **Auth administration API.** The optional token administration API checks the real peer address and accepts loopback connections only; non-loopback requests receive an empty 404. It also requires a separate administrative bearer key. Plain HTTP on loopback is not authentication, and an administrative key is not OS-level process isolation.
- **Cover management listener.** The optional management listener binds to loopback only. It validates `Host` and requires any `Origin` to match the bound loopback authority as a browser boundary. It is anonymous plain HTTP: these checks are not authentication.

## Policy, fail-closed behaviour and limits

- **Policy facts.** Matching is three-valued: a missing fact does not match. Ordered rules are first-match-wins; explicit block and reject results do not become routes. The protection floor is applied to default-pool routing, and platform-protected destinations stay protected.
- **No direct fallback.** In the CLI a `direct` policy action never opens an outbound path, and a denial never falls back to direct. `defaultPool` is itself subject to the protection floor.
- **Name resolution is opt-in.** Without `dns.mode: custom`, the CLI accepts numeric destinations only. With custom DNS, policy must admit the domain before resolution; each resolved A/AAAA address is then evaluated again. DoH/DoT hostnames need explicit bootstrap and custom trust roots; there is no OS resolver fallback.
- **Fail-closed details.** A rule-set regex timeout returns SERVFAIL and stops evaluation without later rules, pool or upstream. A rule-set update must validate all 16 sets before the atomic switch; on failure the previous valid set stays active. A feed failure keeps the startup snapshot and an accepted update needs a restart.
- **Exit health.** New-flow health is derived from the live TS1 session state: Connected with a live session is healthy; Unavailable, Faulted or Closed is unhealthy; anything else is unknown. There are no latency, destination or exit probes and no mid-flow reroute. If no healthy exit exists, the flow fails closed.
- **UDP semantics.** UDP exit uses unreliable TS1 messages: one whole datagram per message, no reliable fallback. There is one flow per association destination, no per-datagram re-resolution, migration, retransmit or fragmentation.
- **Bounded resources.** Configuration, policy, rule-set parsing, DNS, HTTP/2 lanes and queueing all apply explicit limits and deadlines. Examples include at most 128 ordered policy rules, 64 values per match field and bounded queues and deadlines in lanes and exit services.
- **Feed trust.** The authorized feed reads public GitHub release metadata and JSON sources over an allowlisted HTTPS origin, verifies hashes, sizes and counts, then converts into the local store. It does not carry an offline publisher signature or pinned feed key today; that trust depends on GitHub HTTPS plus digests and upstream hashes. A store has one writer at a time.

## Secrets, keys and diagnostics

- **Configuration secrets.** A configuration document holds references, not literal secrets. A reference can name an environment variable, an owner-restricted file, or a store entry; the CLI rejects store references. File references must stay under `--secret-file-root` and are size-capped. Redacted serialization omits the values.
- **Token plaintext.** A newly issued token is displayed once, or written to a new protected file; the store retains only its digest and metadata. Rotation and revocation act on the stored identity, not on the plaintext.
- **Long-lived keys.** ACME account keys and identity file keys are unencrypted on disk unless a caller supplies a protector. None is bundled. Rely on host file permissions and protect backups accordingly. ACME has been exercised only against local test authorities and mocks, not a public CA.
- **Diagnostics.** Diagnostic host probes use explicitly registered checks, never read secret values and do not execute remediation. At most eight of the 25 catalog checks can have a host probe; other checks remain Unavailable. Desktop Tools explicitly runs only config-derived checks (including the rule-set snapshot) and lists all 25 results with unavailable or indeterminate states kept explicit; it runs no network, TLS or local-proxy probe, no OS inspection and no enforcement. Report redaction is best effort and export requires confirmation. The leak-prevention evaluator is advisory, not enforcement.
- **No secret material in checks.** A diagnostic result can show available evidence or that evidence is missing. It cannot prove enforcement, absence of leaks, DNS safety, trust correctness or connectivity.

## Local trust and platform boundaries

- **Loopback is not user authentication.** A loopback listener keeps traffic local but does not distinguish processes running as the same user. The LAN mode of Entry is explicit and requires a source allowlist plus a verifier; the CLI runs loopback only and does not support LAN sharing.
- **Desktop runtime.** The Avalonia shell shares an in-process `Desktop.Runtime` controller. It composes strictly validated configuration, policy and secret gates, in-process DNS and the real HTTP/2 TLS 1.3 ClientHost behind a single loopback SOCKS5/HTTP entry. Snapshots expose redacted summaries rather than the raw config, tokens or resolved secrets; logs are bounded to codes and fixed messages, and expected failures remain structured results. Disposal cancels pending work and releases the loopback entry and carrier resources in order. Validation cancellation disposes its composed runtime; late operations after disposal are rejected or return typed disposed results. Refresh clears stale Connected/carrier state when the running host or a verified exit is lost; aggregate health is healthy only when every exit is Healthy. Nodes shows carrier and health only for a verified connected exit. Policy reads the compiled snapshot without evaluating a flow, and Tools runs only config-derived diagnostics: unavailable or indeterminate checks are reported honestly and no network or OS probe or enforcement runs. Settings schema validity is distinct from runtime acceptance, and a runtime rejection clears the schema-valid claim. The UI does not yet expose trust-root or rule-set-store options, and window-exit cleanup is not awaited; explicit awaited disposal is required for orderly cleanup. The runtime never changes system-proxy, TUN, Fake-IP, LAN-sharing or relay settings and does not expose HTTP/3 or QUIC. Tests cover validation, refused-endpoint startup cleanup, lifecycle and inspection bindings, stale-state and cancellation cleanup, and health aggregation; a successful real TLS 1.3 outbound connection has not been verified on the local Windows 10 host.
- **System proxy.** Applying a proxy requires `systemProxy.enabled`, an explicit per-run consent flag and an app-data directory. The adapter journals only fields it changed, restores on normal exit or Ctrl+C, and fails closed on foreign, conflicting or corrupt state. It has been tested only with injected backends; real OS behaviour is unverified. There is no crash watchdog, WinINet/WPAD/PAC support or admin-wide mode.
- **TUN.** TUN capture is not wired into the CLI or a host. The Linux device and route backend and the Windows Wintun device plus bounded IPv4 route transaction backend are libraries. Windows route mutations are covered only by a fake PowerShell runner; a read-only snapshot probe exercised the real-output parser. Live Windows route mutation is untested, IPv6 capture is refused, and there is no macOS implementation.
- **Privilege.** Creating or routing a TUN device is an operating-system operation that may need elevation. The backends use argument vectors and validated plans rather than arbitrary shell text where applicable, and refuse collisions or ambiguous paths. None of this is a claim that a live privileged deployment has been verified.

## Verification limits

The evidence behind this page is bounded and should be read that way. Most tests use loopback, local fixtures, synthetic peers or fake runners. ACME tests use local test authorities and mocks. The Windows TUN backend has not exercised live route mutation; the real-OS system-proxy path is unverified; a real remote-node CLI run has not been performed. Desktop evidence includes automated palette and contrast checks, headless Skia renders, and a recorded native Windows 10 walkthrough at the default size; that native coverage predates the new inspection cards and no native screenshot of them is recorded. It is not a full keyboard, screen-reader or DPI audit. Automated tests cover the real-runtime inspection cards, diagnostics and lifecycle guards, but desktop outbound TLS 1.3 remains unverified on this Windows 10 host.

There has been no independent security audit or production qualification. HTTP/3 and QUIC are unavailable, there is no general VPN, and no throughput, fairness or anti-detection threshold is gated or claimed. See [Project status](status.md) for the full matrix and [Development and testing](development.md) for what each test layer covers.

## Related documentation

- [Architecture](architecture.md) — boundaries, carriers and composition rules
- [Project status](status.md) — capability matrix and explicit non-goals
- [Module reference](modules.md) — per-project roles and limits
- [Development and testing](development.md) — test scope and contribution workflow
- [Documentation index](index.md)

---

**English** | [简体中文](../zh-CN/security.md)
