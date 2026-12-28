# Architecture

**English** | [简体中文](../zh-CN/architecture.md) · [Documentation index](index.md)

> This page describes the intended design and the boundaries of the modules that exist today. It is not a description of a working end-to-end system: no complete runnable host exists.

## Intended shape (planned)

The v1 direction is a session-oriented transport foundation for carrying application traffic between a local entry point and a remote endpoint. In the intended product, the pieces would fit together roughly as follows. Labels identify the limited slices that exist today; all other connections are still **not wired**.

```text
 Applications / captured packets
        │
        ├─ proxy-aware clients ──► V1.Entry  (SOCKS5, HTTP CONNECT)   [loopback TCP part in ClientHost]
        └─ captured traffic    ──► V1.SplitTun capture plan + host adapter   [not wired]
        │                                    │
        │                    DNS (V1.Dns) and policy (V1.Policy, V1.RuleSets)
        │                                    │
        └─────────────────────► TsubasaSharp.TS1 session in V1.Session
                                     ├─ HTTP/2 lane: V1.HttpLane.Hosting + V1.HttpLane   [adapter exists]
                                     └─ HTTP/3 lane: V1.Edge.H3 + V1.H3Bridge   [not wired]
                                           │
                                           ▼
                                    remote endpoint
```

On the public-facing side, Cover provides HTTPS listeners and a bounded V1.ServerHost executable serves Cover from V1.Config. Auth for bearer-token access and ACME as a certificate source are not wired into that host, and no service offers them together. Nodes would supply node, credential and subscription data. The configuration contract (**V1.Config**) is now loaded by the two bounded host slices below; the gateway components remain outside any composed host.

## Current boundaries

### Local intake and capture

- **V1.Entry** accepts SOCKS5 CONNECT, SOCKS5 UDP ASSOCIATE and strict HTTP/1.1 CONNECT on loopback by default, turns them into typed Flow requests and hands them to an injected dispatcher. It does no DNS lookup, outbound connection, policy or fallback by itself. LAN exposure needs explicit options and a credential verifier. System-proxy support is limited to computing plans for loopback endpoints. The bounded V1.ClientHost slice uses Entry only for loopback TCP CONNECT flows.
- **V1.SplitTun** is an in-memory capture plan: capture prefixes, protection exclusions, Fake-IP coverage and platform-transaction states. It has no real platform backend, does not modify routes, DNS or TUN devices and moves no packets.

### Names, rules and decisions

- **V1.Dns** provides encrypted DNS client building blocks (DoH POST, DoT), bootstrapping, per-pool caches, Fake-IP mappings and loopback UDP/TCP DNS listeners. It is not an OS resolver, a DNSSEC validator or an enforcement mechanism.
- **V1.RuleSets** compiles and matches its own provisional rule-set profile; **V1.Policy** evaluates flow facts into decisions (Direct, Block, Reject, Dns, Route) and exit selection. The policy engine does not allocate DNS answers or probe health. The bounded ClientHost consults a compiled policy snapshot before opening a loopback-proxy TS1 flow; it accepts only numeric TCP destinations and does not provide general host-level enforcement.
- **V1.Policy.RuleSets** is an in-memory adapter that joins the Policy rule-set seam to the embedded built-in catalog or caller-supplied v5 assets. **V1.RuleSets.Builtin** embeds a fixed 16-set canonical bundle and validates and compiles every set before use; it is asset-only. **V1.RuleSets.Update** is a data-only library that verifies all 16 sets, switches bundles atomically and keeps a retained previous or built-in bundle for rollback. It uses HTTPS-only transport, optional pinned P-256 signatures (otherwise TLS-only, not publisher authentication), and no real feed, key or background scheduler. These three modules are not wired into ServerHost or ClientHost.
- **V1.Nodes** defines the node manifest, credential and configuration documents, one-shot subscription reads, checksummed local snapshots and share URIs. It has no scheduler, runtime switch or host integration.
- No complete host turns these decisions into general traffic handling: the ClientHost path is one bounded TCP slice, and DNS is not resolved by it.

### Configuration, bounded hosts and gateway foundations

- **V1.Config** defines the versioned server and client configuration contract: strict schema version 1 parsing and validation, deterministic serialization, redacted output and pure local-data path planning. The library itself performs no file, secret, certificate, network or listener operations; its bounded host consumers are below.
- **V1.ServerHost** is an executable slice with `serve` and `check-config` commands. It loads an explicit `ServerConfig`, applies certificate and secret-resolver policy and runs a real Kestrel HTTPS Cover listener (welcome, static or mirror). Manual PEM/PFX certificate files need an explicit opt-in, self-signed certificates need a risk acknowledgement, and TLS 1.3 is the default. It has no TS1 data plane, Auth, ACME (ACME configuration is rejected), gateway, TUN, management listener, configuration hot reload, OS service, installer or admin UI; check-config binds no listener.
- **V1.ClientHost** is a library, not an executable. It converts validated ClientConfig documents into a plan, requires caller-supplied secrets through an explicit resolver seam and caller-injected carrier factories and security gates per node, and then drives the real TS1 session runtime, Policy evaluation and loopback Entry server. It accepts only SOCKS5 CONNECT or HTTP/1.1 CONNECT for numeric IPv4/IPv6 TCP destinations and uses TS1 reliable-byte flows on an already connected selected exit. Unsupported configuration such as custom DNS or Fake-IP, TUN, system proxy and LAN sharing is rejected rather than ignored; there is no direct fallback and no carrier is created or discovered by the host. It has no DNS, UDP, TUN, system-proxy, LAN-share or HTTP/3 support, and it is not wired to ServerHost.
- **V1.Gateway** contains partial gateway building blocks: IPv4/IPv6 packet validation and binding of pending inbound TS1 reliable-IP-packet flows (TCP only) to an injected packet sink, with replies routed back into the owning flow; listener declaration parsing; and a Linux-only nftables listener-firewall plan and executor driven through an injected command runner with table-ownership checks. It is not a carrier factory and has no complete routing/NAT or TCP termination; its tests use in-memory sessions and fake runners.
- **KernelGateway** is a Linux-specific forwarding backend library: capability probing and activation choice, private routing, firewall and sysctl planning, and a runtime that can open TUN and manage a private route table and rules plus an nftables table with an artifact journal and cleanup. It is not wired to V1.Gateway, V1.ClientHost or V1.Session, has no recorded privileged end-to-end validation and is not a supported host.

### Transport core and carriers

- **TsubasaSharp.TS1** defines the session and flow protocol core: reliable byte and IP-packet flows, unreliable messages, flow setup and accept, windows, lifecycle, ping/pong and optional repair records. Congestion control and byte allowance belong to the carrier. It has no sockets, TLS, congestion control or host.
- **V1.Session** is a carrier-neutral runtime with two carrier kinds only: HTTP/3 over QUIC and HTTP/2 over TLS 1.3. It selects registered healthy factories, authenticates first and accepts only carriers with production-ready security evidence. A replacement connection is always a new TS1 session; flow state is not transferred. **V1.HttpLane.Hosting** supplies an HTTP/2 lane adapter and carrier factory; no HTTP/3 adapter is wired and H3Bridge is not a Session carrier.
- **V1.HttpLane** provides an HTTP/2 lane for TS1 packet frames and enforces TLS 1.3 by default. **V1.HttpLane.Hosting** joins that lane to V1.Session: `HttpLaneSessionServer` admits server lanes and `HttpLaneCarrierFactory` creates an HTTP/2 client carrier. Its owned HTTPS client requires HTTP/2, TLS 1.3 and platform certificate validation; a supplied client or loopback h2c lacks that evidence and is refused by the production gate. The server revalidates each lane's bound bearer credential: bundled Auth stores signal committed local invalidation and every lane polls active state at a bounded interval (default one second, no later than expiry), hard-closing with `TokenInvalidated`; the hosting adapter maps that to fatal `AuthenticationFailed`. Custom stores without notifications and cross-process changes converge within the polling interval. The loopback HTTPS/HTTP/2 adapter tests use an internal test-only seam and do not complete a TLS 1.3 handshake. There is no pooling, loss, fairness or soak evidence.
- **V1.Edge.H3** is a separate Go sidecar that combines an HTTP/3 reverse proxy with an authenticated TS1 datagram lane to a loopback bridge (**V1.H3Bridge**). H3Bridge is a loopback transport seam only; it does no TS1 handshake and the Session runtime has no carrier kind for it. HTTP/3 over QUIC is therefore not a wired carrier.
- Encrypted transports are expected to prove TLS 1.3 plus authentication without 0-RTT. The recorded HTTP-lane, HTTP/2 hosting and Cover tests used cleartext loopback or TLS 1.2 rather than completing a TLS 1.3 handshake; see [Security model](security.md).

### Edge, identity and diagnostics

- **V1.Cover** is a library for HTTPS Kestrel listeners: a self-contained welcome site, static files or a read-only single-origin mirror. Certificates come from a manual file source, an explicitly enabled development-only self-signed source, or a certificate source seam. V1.ServerHost wraps it with a bounded configuration loader; Cover itself has no host, CLI or ACME issuance.
- **V1.Auth** implements opaque bearer-token lifecycle, a front-door integration for Cover and a transport guard. **V1.Identity** defines P-256 node/member keys, invitations, membership logs and a share-grant gate. Neither is wired into ServerHost. **ACME** is an experimental issuance client with hosting helpers that is not wired to a server and has not been tested against a public CA.
- **V1.Diagnostics** orchestrates diagnostic definitions with injected probes, reviews evidence (including leak-prevention policy) and produces redacted reports. It ships no probes or remediation executor; without host-supplied probes its checks are unavailable.

## What is not connected

- There is no complete host: ServerHost serves HTTPS Cover only and has no TS1, Auth or ACME path; ClientHost has no executable and depends on caller-injected carriers and a compiled policy snapshot. No host composes the Go HTTP/3 edge, a TUN capture path, system-wide DNS enforcement, system-proxy application, the gateway components or policy/RuleSets.Update wiring. There is also no admin UI, service supervisor, installer, updater, telemetry export or packaged release.
- A production-validated TLS 1.3 HTTP/2 carrier path, an HTTP/3 QUIC path through the Go edge and H3Bridge, a complete composed host, host-side diagnostic probes, further platform adapters and production validation remain planned. These are plans, not delivered capabilities; see [Project status](status.md).

## Design principles

- **Fail closed.** A missing policy snapshot or no eligible exit fails closed rather than silently going direct. ClientHost rejects unsupported configuration and has no direct fallback. A carrier that is unavailable or does not meet the security requirement is not selected.
- **I/O at the boundary.** Decision and parsing components are in-memory and do no network I/O. The bounded hosts perform explicit configuration loading, listeners and (for ClientHost) TS1 flow setup; gateway components accept injected packet sinks or command runners. A complete host remains responsible for composition, sockets, clocks, platform changes and enforcement, and no complete host exists.
- **No implicit legacy support.** There is no old-protocol fallback, old configuration import or compatibility switch.
