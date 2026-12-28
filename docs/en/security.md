# Security model

**English** | [简体中文](../zh-CN/security.md) · [Documentation index](index.md)

> **No independent security audit has been completed.** This page describes what individual libraries are designed to check. It does not establish that a complete system is secure, because no complete system exists, and no security property has been validated as a product claim.

## Transport admission and authentication

- **V1.Session** treats carrier security evidence as production-ready only when it records TLS 1.3, successful authentication and no 0-RTT use. The server side of TS1 refuses a connection without that evidence; unknown security is never verified. Fatal authentication or security-policy failures do not fall back to another carrier.
- **V1.HttpLane** requires HTTPS and an actually negotiated TLS 1.3 session by default. It accepts one lane per HTTP/2 connection. Its authenticated client path enforces TLS 1.3 and platform certificate validation; it can also deliberately represent caller-supplied unknown or loopback-cleartext test transport, which must not be accepted in production.
- **0-RTT is the host's responsibility.** The libraries state that the HTTP lane and bearer front door cannot detect or disable it. A host must reject 0-RTT or not serve protected routes. The Go HTTP/3 sidecar does disable server 0-RTT and session tickets. The server does not automatically close live lanes when a token is revoked or rotated: the host must retain lane handles and abort them. The H3 edge checks a bearer token once when a lane opens; it does not re-check per datagram.
- **V1.Auth** issues 256-bit opaque bearer tokens, stores only SHA-256 digests, compares in constant time, returns uniform empty 401 challenges, and supports expiry, atomic rotation and per-token/per-device revocation. File stores use owner-only permissions and atomic replacement. The optional admin API is loopback-only and uses a separate admin key.
- **V1.Entry** and its system-proxy plan helpers default to loopback. Exposing the entry listener on other interfaces requires explicit LAN mode, a source allowlist and a credential verifier. HTTP CONNECT input is restricted to strict HTTP/1.1 tunnel requests.

## Fail-closed decisions and limited host actions

- Policy evaluation is fail-closed when no valid snapshot is loaded. Fake-IP evidence requires an active matching binding; its protection floor precedes ordinary rules; missing or ambiguous facts are skipped rather than treated as a match; no eligible exit fails closed. A failed policy publish keeps the last-good snapshot.
- DNS encrypted transports never fall back to plaintext, another bootstrap, another pool or a system proxy when they fail. Per-pool caches stay isolated. The local DNS server admits loopback clients by default; broader clients require explicit configuration. Fake-IP answers require a matching prefix and map entry.
- SplitTun does not classify a Fake-IP mapping as captured when the map entry is missing. Capture plans require explicit protection exclusions and record missing or failed platform state in the transaction journal.
- Diagnostics never turns a timeout, truncated evidence or an exception into a safe result. Its leak-prevention policy is a pure decision that requires a host-enforced egress adapter; it is not kernel enforcement.
- These are decisions or plans. Partial gateway code can act on host state when a caller drives it: V1.Gateway's listener-firewall executor issues nftables changes through an injected Linux command runner, and KernelGateway's runtime can open a TUN device and manage a private route table, rules, nftables state and sysctls. No composed host wires policy or session traffic to these components; their tests use in-memory sessions, injected packet sinks and fake or injected command runners, and no privileged end-to-end validation is recorded. They are not production enforcement.

## Secrets, keys and reports

- Node tokens are opaque, canonical Base64url strings held in a secret wrapper that redacts its string form and zeroes memory on dispose. Share URIs omit credentials by default; including credentials makes the URI and any generated QR code secret. Stored snapshots contain node references, not credential values.
- ACME account and certificate keys are stored as plaintext JSON files protected only by owner-only directory/file permissions and atomic replacement; they are not encrypted at rest. The ACME client is experimental and has not been tested against a public CA. Identity file key stores also save unencrypted PKCS#8 unless a caller-supplied protector is attached; no protector ships. In-memory stores are not durable.
- Diagnostics exports require explicit user confirmation. Redaction is best effort, not proof that a report contains no sensitive data. The optional report store is in-memory and bounded.
- V1.Config stores secret references rather than secret values. Its round-trip serialization includes reference names and is not log-safe; the redacted form masks them and is intentionally rejected on parsing. Configuration validation does not resolve secrets, load certificates or enforce runtime policy.
- Cover permits a self-signed certificate only with an explicit development opt-in and marks the listener as not eligible for anti-detection; an explicitly enabled TLS 1.2 path is marked the same way. Manual certificate reload keeps the previous valid certificate if the new one fails.
- This documentation uses loopback and documentation values only. No real node, domain or credential is needed to build or test the source.

## Local trust and testing limitations

- **Loopback is not a security boundary** against other processes on the same machine. H3Bridge's fabric listener has no authentication and binds only 127.0.0.1; the sidecar's introspection server is local HTTP/2 without TLS. Host access controls and process isolation are outside these libraries.
- No independent audit, penetration test, adversarial network test, cryptographic review or abuse-resistance evaluation has been completed. No production hardening or rate limiting is claimed; individual components have bounds, but there is no complete host-level admission control or DoS protection.
- The recorded HttpLane and Cover integration tests ran on cleartext loopback or with TLS 1.2, not with a successful TLS 1.3 handshake. The sidecar tests use a loopback client and synthetic settings. ACME tests use a mock CA or a local test CA; no public CA or live DNS provider was used. Gateway and kernel-gateway tests use in-memory sessions, injected packet sinks and fake or injected command runners; no privileged end-to-end TUN, routing or firewall test is recorded.
- There are no production throughput, anti-detection, six-platform validation or usability acceptance results. See [Project status](status.md).
- Use this tree only for development and review: do not give it real credentials, real traffic or production infrastructure.
