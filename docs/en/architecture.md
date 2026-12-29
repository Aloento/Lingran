# Architecture

**English** | [简体中文](../zh-CN/architecture.md) · [Documentation index](index.md)

> [!NOTE]
> This page describes both the intended shape of Tsubasa-Sharp and the slices that actually exist. There is no complete host: a path marked **wired** is reachable through the `tsubasa` CLI or `ServerHost`, but remains development-grade.

## Overview

Tsubasa-Sharp separates four questions. How does a local application ask for a flow? What does policy allow, and to which exit? Which TS1 session and carrier move it? And how does a numeric exit open the destination? Keeping those questions in separate libraries is what lets a slice be implemented, reviewed and tested without pretending the rest of the system exists.

| Plane | Responsibility | Principal projects | State |
| :--- | :--- | :--- | :--- |
| **Local entry** | Accept loopback proxy protocols and produce typed flow requests | Entry, ClientHost | Wired in the CLI |
| **Policy and naming** | Select an exit from a compiled snapshot; resolve names only when explicitly configured | Policy, Policy.RuleSets, Dns.Host | Wired in the CLI within a defined scope |
| **Session** | Flow setup, flow kinds, windows, lifecycle and optional repair | TS1, Session | Library used by the development hosts |
| **Carrier** | Carry session frames over an authenticated stream | HttpLane, HttpLane.Hosting | The only wired carrier: HTTP/2 over TLS 1.3 |
| **Native carrier candidate** | Carry TS1 frames or datagrams directly over native MsQuic | TsubasaSharp.V1.MsQuic | Experimental library only; not wired into any host and not HTTP/3 |
| **Exit** | Authorize and connect a numeric destination; serve UDP datagrams | Exit, Exit.Hosting | Library; optional in `ServerHost` lanes |
| **Server framing** | HTTPS, Cover content, tokens and certificate lifecycle | Cover, Auth, Acme, ServerHost | Bounded development executable |
| **Platform** | TUN planning, OS route devices and transactional system-proxy settings | Tun, SplitTun, SystemProxy.Host | Largely standalone; not wired end to end |
| **Desktop** | Local configuration and client-session surfaces | Desktop, Desktop.Core, Desktop.Runtime | Local-first Avalonia shell wired to a bounded real client runtime with live TS1 inspection and on-demand config-derived diagnostics; preview, not packaged |

## How it works

The wired path is deliberately narrow: a loopback proxy request becomes a TS1 flow, travels over an authenticated HTTP/2 lane to `ServerHost`, and ends at a numeric exit.

```mermaid
flowchart LR
    subgraph Client["Client host"]
        E["Entry<br/>SOCKS5 · HTTP CONNECT"] --> P["Policy snapshot"]
        P --> CH["ClientHost"]
        CH --> TS["TS1 session"]
        TS --> HL["HttpLane.Hosting<br/>HTTP/2 over TLS 1.3"]
    end

    subgraph Server["Server host"]
        SH["HTTPS listener<br/>Cover + tokens"] --> HLA["HTTP/2 lane admission"]
        HLA --> SES["TS1 session"]
        SES --> EX["Exit service"]
        EX --> CON["Caller connector"]
    end

    HL -- "authenticated lane" --> SH
    CON --> D["Numeric destination"]
```

1. **Entry** accepts a loopback SOCKS5 or HTTP CONNECT request and turns it into one typed flow request.
2. **ClientHost** evaluates that request against the compiled policy snapshot. The CLI only resolves domain names when custom DNS is explicitly configured.
3. **TS1 session** opens over the selected exit using the HTTP/2 lane. Exit health comes from the live session state, not from probes.
4. **ServerHost** admits the HTTP/2 lane only when `httpLane` is configured, revalidates bearer credentials, and hands the TS1 session to the exit adapters.
5. **Exit** accepts a numeric destination, asks the caller-supplied authorizer, and dials through the caller-supplied connector. It never performs DNS and has no automatic direct fallback.
### Transport budgets

The wired HTTP/2 lane uses larger but bounded buffering. Owned client handlers default to a 16 MiB per-stream window and a 64 MiB connection window. The matching Kestrel server windows are opt-in through `CoverServerOptions.EnableHttpLaneHttp2Tuning` (default `false`); `ServerHost` enables that option only when an authenticated HTTP/2 lane is wired, so a cover-only listener keeps Kestrel's normal windows because unauthenticated cover visitors share the same connection credit. Queue and write-batch defaults propagate from `HttpLane` through `HttpLane.Hosting` to `ClientHost.Http2` and `ServerHost`. A caller-supplied `HttpClient` owns its window settings. Each side's frame queue defaults to 256 pooled frames, and the writer immediately drains up to 256 KiB of already queued frames into one write and flush without a timer; the first frame and initial handshake flush are immediate. Only complete encoded frames, including their headers, are batched; at least one complete encoded frame is required (`MaxPacketSize + 5` bytes total, 16,389 at the default 16,384-byte packet size), and borrowed or pooled views are returned on all paths. TLS, authentication, frame and flow-control rules and backpressure are unchanged; retained memory is bounded but can be larger. TS1 reliable-flow send budgets default to 16 MiB (13,982 units), with session send and receive ceilings of 16 MiB and 32 MiB and a hard per-flow limit of 64 MiB (1,048,576 units). Flow state and receive metadata are allocated lazily.

### Policy and naming

**Policy** is a pure, in-process evaluator over immutable snapshots. Rules are ordered and first-match-wins; actions include direct, block, reject, DNS and route. A route names a pool, and the pool selects an exit from health observations supplied by the caller. The protection floor and fail-closed defaults apply before a terminal route is accepted. In the CLI, a direct action never opens an implicit egress path. The evaluator does no networking, probing or DNS allocation of its own. The CLI's offline simulate-policy command evaluates strict synthetic facts (version 1, at most 256 flows and 262,144 bytes) through the same compiled policy and evaluator without a host, resolver, socket or secret access; only Route with a selected exit is marked permit-route, as a what-if answer and not permission to connect.

**Naming is opt-in.** By default, the CLI accepts numeric TCP and UDP destinations only. A client document can select `dns.mode: custom` with named pools and a default pool; the CLI then builds an in-process `DnsHost` (no listener) and a domain resolver. Policy must admit the domain, then each resolved A/AAAA address is evaluated again before a numeric TS1 TCP or UDP exit is used. DoH or DoT upstream hostnames need an explicit bootstrap, and a DoH/DoT pool requires `--dns-trust-root`. There is no OS resolver or direct fallback.

**Rule data** follows the same explicit path. The built-in catalog is the embedded canonical rule-set bundle. A caller can instead read a pre-initialised store with `--rule-set-store`: `check-config` is offline and read-only, while `run` starts the host-neutral feed scheduler. An accepted update is validated and switched for the next start; there is no hot reload. Initialise a store once with the offline bootstrap command. Only one writer should operate on a store at a time.

### Exit health and failover

Exit health is derived for each new flow from the live `Ts1SessionRuntime`, not from active latency, destination or exit probes.

| Observation | Health used for new-flow selection |
| :--- | :--- |
| `Connected` with an open live session | Healthy |
| `Unavailable`, `Faulted` or `Closed` | Unhealthy |
| `Idle`, `Connecting`, `Reconnecting`, or `Connected` without a live session | Unknown |

The runtime never reports `Degraded`. Auto, Smart and Failover selectors move new flows away from nodes with no healthy exit; when none is available the flow fails closed. Sticky and LoadBalance selections are preserved. Existing flows are not rerouted, and there is no mid-flow migration.

## Composition rules

- **HTTP/2 lane on the server.** `ServerHost` serves Cover HTTPS by default. A TS1 lane exists only when the server document contains `httpLane`: an existing token-store directory, a default-deny allow list of canonical numeric CIDRs and TCP ports, and optionally a path (default `/api/stream`). Adding `httpLane.udpExit.allow` independently opts the admitted session into UDP exit; TCP and UDP do not imply one another.
- **Library composition.** `ServerHostOptions.HttpLane` lets a caller supply a handler and token store instead of a configured lane; the two forms cannot be combined. The `ClientHost.Http2` composition helper binds one HTTP/2 carrier factory to one credential-bound gate per exit and performs no network I/O itself.
- **Desktop runtime.** `TsubasaSharp.Desktop.Runtime` sits behind the Avalonia shell and composes strict configuration loading, policy and secret validation, in-process DNS, and the real HTTP/2 TLS 1.3 ClientHost. It exposes explicit load, validate, connect, disconnect, cancel, refresh and dispose operations with redacted snapshots and live inspection. The Nodes view joins configured exits with real runtime TS1 state and health; carrier and health appear only for a verified connected exit, otherwise they remain Unknown. The Policy card reads the loaded runtime's compiled snapshot, including fingerprint, pools, selectors and ordered rules, without evaluating a flow. Tools can explicitly run only config-derived diagnostic probes, including the rule-set snapshot: all 25 results are listed, checks without a probe remain unavailable or indeterminate, and no network or OS inspection or enforcement is performed. Settings labels schema validity separately from runtime gates; a runtime rejection clears the Valid claim. Refresh clears stale Connected/carrier state if the running host or a verified connected exit is lost, and the aggregate health summary is healthy only when every exit is Healthy. A cancelled validation disposes its composed runtime, and late operations after disposal return typed disposed results instead of registering work. The UI does not yet expose trust-root or rule-set-store options, and window-exit cleanup is started without being awaited; use explicit awaited disposal where orderly cleanup matters. Its scope is one loopback SOCKS5/HTTP entry; it does not enable HTTP/3 or QUIC, TUN, system-proxy changes, Fake-IP, LAN sharing or persisted settings. Because Schannel lacks TLS 1.3, a successful real outbound connection has not been verified on the local Windows 10 host.

- **Bearer credentials.** The `Auth` library issues opaque 256-bit tokens, stores only SHA-256 digests and supports expiry, rotation and per-token/per-device revocation. Server lanes revalidate them by polling. The `ServerHost` CLI exposes token issue, list, revoke and rotate commands over a token store.
- **Transport security.** The HTTP/2 lane requires HTTPS and negotiated TLS 1.3. The session security evidence is TLS 1.3, authentication and no 0-RTT. Windows 10 with Schannel does not negotiate TLS 1.3, so it cannot be a compatible lane endpoint. There is no implicit TLS 1.2 fallback.
- **Certificates.** `ServerHost` owns the certificate lifecycle: manual PEM/PFX material, a development self-signed option with explicit risk acknowledgement, or ACME. The ACME path has account keys, orders, HTTP-01, manual DNS-01, TLS-ALPN-01 and a Cloudflare DNS-01 adapter. It is exercised with local test authorities and mocks, not a public CA. ACME keys are stored unencrypted with host file permissions and there is no ACME CLI.
- **System proxy.** Applying a proxy is a per-run CLI opt-in after the local listener is ready; it requires `systemProxy.enabled`, `--system-proxy-consent <windows|linux-gnome|macos>` and `--system-proxy-app-data <directory>` (plus `--system-proxy-service <name>` on macOS). `system-proxy-restore` and `system-proxy-recover` are explicit maintenance commands. Restore happens on normal exit or Ctrl+C. There is no crash watchdog or automatic crash recovery, and only injected in-memory backends have been tested. See [Security model](security.md) for the platform detail.
- **Experimental native MsQuic carrier.** `TsubasaSharp.V1.MsQuic` is a standalone experimental carrier that implements `ITs1CarrierConnection` over native MsQuic through the MIT-licensed `Meziantou.Framework.MsQuic` 1.0.4 binding. It can carry one `TS1_PACKET` per QUIC bidirectional stream or one TS1 packet per RFC 9221 datagram; it is not HTTP/3 or WebTransport and does not add an HTTP/3 cover. It is not composed into `ClientHost`, the CLI, configuration, `ServerHost` or Desktop. Callers provide a connected connection or stream that has passed TLS 1.3, peer-authentication and no-0-RTT checks and report `Ts1CarrierSecurityEvidence`; the carrier itself does not validate certificates. Datagram payloads must fit the live negotiated maximum on both endpoints, with no truncation or stream fallback. Tests require an operator-supplied, approved app-local MsQuic 2.6.5 OpenSSL runtime; the native DLL is not committed, and the older 2.5.12 runtime from the shared .NET runtime must not be used. The recorded evidence is unit tests plus environment-gated local Windows loopback only, not lossy-network, Linux, Schannel or production qualification. No other-language helper process is part of the product.

## Design principles

- **Fail closed at the boundary.** Deny is not a route; a missing fact is not a match; an unavailable exit fails rather than falling back to direct.
- **Narrow seams.** Policy, naming, carriers, exit authorization and OS integration meet through small interfaces with callers supplying the sensitive pieces.
- **Explicit resources.** Queues, tables, timeouts, request sizes and policy collections are bounded. Domain matching uses non-backtracking patterns with a fail-closed timeout.
- **Managed implementation with one native candidate dependency.** Tsubasa-Sharp is C# on .NET and has no auxiliary-language helper process. The standalone experimental MsQuic carrier is a managed binding to an operator-supplied third-party native runtime; it is not wired into a host.
- **Evidence matches the claim.** A fake runner is called a fake runner; loopback tests are not described as live-network or OS integration. See [Development and testing](development.md).

## Not connected today

The following exist only as libraries or untested building blocks and are not composed into `ServerHost`, the CLI or a complete host: TUN capture and route activation, split-TUN planning, relay, Gateway and KernelGateway, the `Policy.Entry` gate, the experimental native MsQuic carrier, non-loopback DNS stub listeners and system-wide DNS or route changes. The `Diagnostics.Host` network probes (`net.tcp-tls` and `net.local-proxy`) are not wired into any GUI. The desktop shell explicitly composes only config-derived diagnostics alongside its live inspection; TUN, system-proxy mutation and relay remain outside it.

## Related documentation

- [Project status](status.md) — the capability matrix, including explicit non-goals
- [Module reference](modules.md) — project-by-project roles and boundaries
- [Security model](security.md) — trust boundaries, resource limits and verification scope
- [Development and testing](development.md) — build, test and contribution workflow
- [Documentation index](index.md)

---

**English** | [简体中文](../zh-CN/architecture.md)
