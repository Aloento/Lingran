# Module reference

**English** | [简体中文](../zh-CN/modules.md) · [Documentation index](index.md)

> Everything below is a development library, prototype or tool. None is an installable product; read [Project status](status.md) before relying on a description.

The .NET solution `TsubasaSharp.slnx` (and the same project list in `TsubasaSharp.Core.slnf`) contains 31 source projects and 28 test projects: v1 modules, shared supporting libraries and their tests. One Go module, V1.Edge.H3, is maintained separately. Directories outside the solution are not part of the current build.

## Protocol core and session runtime

**TsubasaSharp.TS1** — In-tree TS1 session and flow protocol core and state machine. Three flow kinds: reliable byte streams, reliable IP-packet flows and unreliable messages. It defines packet and record framing, flow open/accept/refuse/finish/reset, flow-control windows, ping/pong, report and optional repair records, plus bounded state and timeouts. No socket, transport, TLS, congestion control or host: the carrier owns byte allowance. There is no complete user-space reliable transport, no congestion-control implementation and no socket/TUN integration in this tree, and no external interoperability validation exists.

**TsubasaSharp.V1.Session** — Carrier-neutral session runtime: states, factory registration, health checks, an authentication gate, candidate preference, reconnect/backoff and switching limits. Only two carrier kinds exist: HTTP/3 over QUIC and HTTP/2 over TLS 1.3. Server sessions accept only security evidence that is TLS 1.3, authenticated and not 0-RTT. A replacement is always a new TS1 session; flow state is not carried over. Scope limit: interfaces and orchestration only. No working carrier adapter or factory is in the tree, it is not connected to H3Bridge, and it performs no handshake itself.

## Configuration and gateway foundations

**[TsubasaSharp.V1.Config](../../src/TsubasaSharp.V1.Config/README.md)** — Versioned configuration contract for future server and client hosts. Strict parsing and validation of version 1 documents, deterministic serialization, redacted output, typed secret references and pure local-data path planning. Limits: no file I/O, secret resolution, certificate loading, network or listener operation, TUN changes or system-proxy changes; validation is not enforcement. No host consumes it yet.

**TsubasaSharp.V1.Gateway** — Partial server-side gateway building blocks. It accepts pending inbound TS1 reliable-IP-packet flows (TCP only), validates IPv4/IPv6 packets, drains them to an injected packet sink and sends reply packets from the TUN into the owning flow. It also provides validated listener declarations and a Linux-only nftables listener-firewall plan and executor with ownership checks. Limits: the adapter is single-threaded and the caller must serialize it with the owning session; no complete routing/NAT or TCP termination, no UDP/ICMP flow handling and no composed host wiring; tests use an in-memory TS1 harness and a fake command runner, not real sockets or privileges.

**TsubasaSharp.KernelGateway** — Linux-specific kernel forwarding backend library. Capability probing and activation selection; planning of private routes, rules, firewall state and sysctls; a runtime that can open TUN and manage owned route, rule and nftables artifacts with a journal and cleanup. Limits: no recorded privileged end-to-end validation; unit tests use stubs or injected command runners. It is not wired to V1.Gateway or a supported host.

## Transport, entry and edge

**[TsubasaSharp.V1.HttpLane](../../src/TsubasaSharp.V1.HttpLane/README.md)** — Server middleware and client for one HTTP/2 lane carrying length-prefixed TS1 packets with a bearer token. It enforces HTTPS and TLS 1.3 by default, rejects wrong methods or protocols and a second lane on one connection, and includes queue backpressure and half-close semantics. Client transport security distinguishes a self-validating TLS 1.3 handler from caller-declared unknown security and loopback-cleartext tests. Limits: no pooling, retransmission, congestion control, automatic reconnect or replacement; the host must abort active lanes on token revocation or rotation and disable 0-RTT. The recorded tests used cleartext loopback or a TLS 1.2 composition, not a successful TLS 1.3 handshake.

**[TsubasaSharp.V1.H3Bridge](../../src/TsubasaSharp.V1.H3Bridge/README.md)** — Loopback-only bridge components for the Go HTTP/3 edge: an h2c bearer introspection server (`POST /introspect`) and a framed loopback TCP listener (`OPEN`/`DATA`/`CLOSE`). It is a transport seam, not a TS1 handshake or session; it has no TLS and no public listener, and its loopback fabric listener has no authentication. Scope limit: no host composition, metrics, rate limiting or client factory; it does not reference V1.Session and does not perform a TS1 handshake.

**[TsubasaSharp.V1.Edge.H3](../../src/TsubasaSharp.V1.Edge.H3/README.md)** (Go) — Separate Go module (Go 1.27.5) exposing one UDP socket that serves both a small HTTP/3 reverse proxy to one controlled loopback HTTP/1.1 origin and an authenticated HTTP/3 datagram lane (`:protocol ts1`) to a loopback-only fabric IPC connection. HTTP/3 settings advertise datagrams and extended CONNECT; server 0-RTT and session tickets are disabled. Bearer introspection is checked once when a lane opens. Status: loopback tests only with a quic-go client and synthetic settings; not a cross-vendor test. It is not in the .NET solution, but repository CI runs its Go check script. It has no production hardening, performance or anti-detection evaluation. Missing: .NET adapters, certificate automation/reload, multiple origins, a public-origin proxy, metrics/tracing.

**[TsubasaSharp.V1.Entry](../../src/TsubasaSharp.V1.Entry/README.md)** — Local proxy front-end library. On one listener it accepts SOCKS5 CONNECT and UDP ASSOCIATE plus HTTP/1.1 CONNECT, turns them into typed Flow requests for an injected dispatcher, and applies strict parsing and resource limits. Loopback-only by default; LAN requires explicit enablement, a source allowlist and a credential verifier. Its SystemProxy namespace computes plans only; it neither executes nor rolls them back. Limits: no DNS, outbound dialling, TLS, real cover or public listener, policy, account store/UI or CLI; it does not apply a system proxy.

**[TsubasaSharp.V1.Cover](../../src/TsubasaSharp.V1.Cover/README.md)** — HTTPS listener library with three site modes: built-in welcome site, static directory, and read-only mirror of one configured public origin. TLS 1.3 is the default with HTTP/1.1 and HTTP/2; HTTP/3 is not enabled. Certificate sources are manual PEM/PFX with validation and hot reload, explicitly opted-in development self-signed, or an extension seam for ACME. A separate loopback health/status listener is included. Limits: library only; no standalone executable, CLI or config schema, no ACME integration, and tests use synthetic certificates and loopback only. TLS 1.2 is only allowed when explicitly configured and is marked as not eligible for anti-detection; the self-signed path is marked the same way.

## Data, policy and naming

**[TsubasaSharp.V1.Dns](../../src/TsubasaSharp.V1.Dns/README.md)** — DNS client/server toolkit: DNS-over-HTTPS POST over HTTP/1.1, DNS-over-TLS, explicit bootstrapping, per-pool isolated caches, Fake-IP mapping, a loopback UDP/TCP server and diagnostic interfaces. Failures do not fall back to plaintext or another pool. Limits: no DoH GET or HTTP/2, no DNSSEC validation, no DNS-over-QUIC, no OS resolver or TUN integration, and not a host; DoT uses one connection per query; caches and leases are in memory.

**[TsubasaSharp.V1.SplitTun](../../src/TsubasaSharp.V1.SplitTun/README.md)** — Capture planning (default dual-stack, full tunnel, explicit split) with mandatory protection exclusions and Fake-IP coverage checks; a platform TUN backend seam and a transactional journal state machine. Limits: in-memory only; there is no platform backend and it does not create TUN devices, change routes or DNS, inspect packets or enforce policy. Its journal store is not crash-durable.

**[TsubasaSharp.V1.Policy](../../src/TsubasaSharp.V1.Policy/README.md)** — Pure in-memory policy compiler and engine: compiles rules, route policies and exit pools to an immutable snapshot; three-valued matching; fail-closed defaults; a protection floor; actions Direct, Block, Reject, Dns and Route; exit selection from caller-supplied health observations; simulator and explainer. Limits: no network, probing, DNS allocation, persistence, UI or enforcement. Rule sets are integrated through a catalog seam. No policy is in force today.

**[TsubasaSharp.V1.RuleSets](../../src/TsubasaSharp.V1.RuleSets/README.md)** — Deterministic in-process compiler and matcher for the project's provisional rule-set wire profile. Strict parse limits, an immutable compiled matcher, non-backtracking regular expressions, and facts supplied by the caller. Limit: **not proven interoperable** with other producers: there is no complete public wire specification or sample in the repository, and the profile is defined by this project's tests. No network, update or encoder. Some optional fields are provisional and rejected by default.

**[TsubasaSharp.V1.RuleSets.Tool](../../src/TsubasaSharp.V1.RuleSets.Tool/README.md)** — Network-free two-stage command-line builder. It validates a pinned snapshot of a JSON source bundle and emits this project's rule-set files, a manifest and attribution files. It outputs data only: no embedding, signing, publishing or update index. Prototype status: its source format is not production input and legal review is outstanding.

**[TsubasaSharp.V1.Nodes](../../src/TsubasaSharp.V1.Nodes/README.md)** — Strict node manifest, credential, configuration and snapshot documents with versioning and unknown-field rejection. A one-shot, bounded subscription reader, share URIs, and a checksummed local snapshot store. Limits: no scheduler, runtime switch or host integration; snapshots are storage and do not take effect; the credential store is process-local only.

## Security, identity and diagnostics

**[TsubasaSharp.V1.Auth](../../src/TsubasaSharp.V1.Auth/README.md)** — ASP.NET Core library for opaque bearer-token lifecycle (issue, expiry, rotation, per-token/per-device revocation): 256-bit tokens stored only as SHA-256 digests, constant-time comparison, uniform empty 401 responses, file and in-memory stores, Cover front-door integration, an HTTPS/TLS 1.3 transport guard and an optional loopback-only admin API. Limits: no TLS termination, certificate or ACME handling, rate limiter, audit, OAuth/OIDC/DPoP/mTLS or multi-host store. The host must disable 0-RTT. Revocation immediately affects new requests, but active lanes must be aborted by the host (see [Security model](security.md)).

**TsubasaSharp.V1.Identity** — P-256 node/member keys and IDs derived from public keys, signature helpers, a file key store, invitation tokens (only a digest at rest), a signed membership-log reducer and an in-process share-grant ledger. Limits: not an account system; no login/registration, UI, network transport or host integration. The file key store saves unencrypted PKCS#8 unless an optional caller-supplied protector is attached; none ships. Membership and share permissions cover this library's control operations only, not operating-system or transport permissions.

**[TsubasaSharp.V1.Diagnostics](../../src/TsubasaSharp.V1.Diagnostics/README.md)** — Diagnostic orchestration: 25 built-in check definitions, evidence classification (measured/cached/unavailable/unsupported → supported/not supported/indeterminate), bilingual messages, report generation, leak-prevention evaluation, remediation previews and an in-memory report store. Limits: **no probes ship**, no network I/O and no remediation executor. Without host-supplied probes, results are unavailable. The leak-prevention evaluator is not kernel enforcement. Redaction is best effort; export requires explicit user confirmation.

**[TsubasaSharp.Acme](../../src/TsubasaSharp.Acme/README.md)** and **TsubasaSharp.Acme.Hosting** — Experimental ACME v2 client: local P-256 keys, JWS, all three challenge types, finalize/download and renewal bookkeeping; optional Kestrel HTTP-01 and TLS-ALPN-01 responders, certificate selection and reload helpers. State lives in private files; keys are stored unencrypted with only operating-system permissions. Limits: not wired to a server; no public CA, live DNS provider or public DNS has been used or verified. Default tests use a mock CA; opt-in tests use a local test CA over loopback. The renewal runner has no built-in timer. The hosting-helper tests are Windows-only. This is not production-ready.

## Supporting libraries

These shared libraries provide building blocks or tools for the v1 modules. They are not standalone products and do not constitute validation results.

| Module | Current role |
| --- | --- |
| `TsubasaSharp.Crypto` | Shared AES-256-GCM helpers and native backend wrapper. |
| `TsubasaSharp.Client.Net` | IP-packet, flow and packet-writer helpers, and interception models. |
| `TsubasaSharp.Dns` | DNS wire codec and shared models (different from `V1.Dns`). |
| `TsubasaSharp.Firewall` | Helpers for Linux nftables flood-protection rules. |
| `TsubasaSharp.Qr` | QR code rendering helpers. |
| `TsubasaSharp.Rollout` | Release-manifest signing/verification and rollout layout helpers; not a release pipeline. |
| `TsubasaSharp.Socks5` | SOCKS5/HTTP proxy protocol helpers. |
| `TsubasaSharp.TcpStack` | TCP connection-termination helpers and statistics. |
| `TsubasaSharp.Tun` | Operating-system TUN device abstractions. |
| `TsubasaSharp.NetemBench`, `TsubasaSharp.UdpIoBench` | Network-emulation and UDP throughput tools; not production throughput evidence. |
