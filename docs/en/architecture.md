# Architecture

**English** | [简体中文](../zh-CN/architecture.md) · [Documentation index](index.md)

> This page describes the intended design and the boundaries of the modules that exist today. It is not a description of a working end-to-end system: no complete runnable host exists.

## Intended shape (planned)

The v1 direction is a session-oriented transport foundation for carrying application traffic between a local entry point and a remote endpoint. In the intended product, the pieces would fit together roughly as follows. Every connection shown here is **not wired**.

```text
 Applications / captured packets
        │
        ├─ proxy-aware clients ──► V1.Entry  (SOCKS5, HTTP CONNECT)
        └─ captured traffic    ──► V1.SplitTun capture plan + host adapter
        │                                    │
        │                    DNS (V1.Dns) and policy (V1.Policy, V1.RuleSets)
        │                                    │
        └─────────────────────► TsubasaSharp.TS1 session in V1.Session
                                     ├─ HTTP/2 lane: V1.HttpLane (TLS 1.3)
                                     └─ HTTP/3 lane: V1.Edge.H3 + V1.H3Bridge (not wired)
                                           │
                                           ▼
                                    remote endpoint
```

On the public-facing side, Cover would provide HTTPS listeners, with Auth for bearer-token access and ACME as a certificate source; Nodes would supply node, credential and subscription data. None of this is assembled yet.

The configuration contract (**V1.Config**) defines versioned server and client documents for future hosts. **V1.Gateway** and **KernelGateway** add partial gateway building blocks, including Linux-specific code. No composed host loads the configuration or drives those gateway components yet.

## Current boundaries

### Local intake and capture

- **V1.Entry** accepts SOCKS5 CONNECT, SOCKS5 UDP ASSOCIATE and strict HTTP/1.1 CONNECT on loopback by default, turns them into typed Flow requests and hands them to an injected dispatcher. It does no DNS lookup, outbound connection, policy or fallback by itself. LAN exposure needs explicit options and a credential verifier. System-proxy support is limited to computing plans for loopback endpoints.
- **V1.SplitTun** is an in-memory capture plan: capture prefixes, protection exclusions, Fake-IP coverage and platform-transaction states. It has no real platform backend, does not modify routes, DNS or TUN devices and moves no packets.

### Names, rules and decisions

- **V1.Dns** provides encrypted DNS client building blocks (DoH POST, DoT), bootstrapping, per-pool caches, Fake-IP mappings and loopback UDP/TCP DNS listeners. It is not an OS resolver, a DNSSEC validator or an enforcement mechanism.
- **V1.RuleSets** compiles and matches its own rule-set profile; **V1.Policy** evaluates flow facts into decisions (Direct, Block, Reject, Dns, Route) and exit selection. Both are pure in-memory components. The policy engine does not allocate DNS answers, probe health or enforce anything.
- **V1.Nodes** defines the node manifest, credential and configuration documents, one-shot subscription reads, checksummed local snapshots and share URIs. It has no scheduler, runtime switch or host integration.
- No composed host applies these decisions to traffic today.

### Configuration and gateway foundations

- **V1.Config** defines the versioned server and client configuration contract for future hosts: strict schema version 1 parsing and validation, deterministic serialization, redacted output and pure local-data path planning. It does not load files, resolve secrets, load certificates, listen or change host state; no host consumes it yet.
- **V1.Gateway** contains partial gateway building blocks: IPv4/IPv6 packet validation and binding of pending inbound TS1 reliable-IP-packet flows (TCP only) to an injected packet sink, with replies routed back into the owning flow; listener declaration parsing; and a Linux-only nftables listener-firewall plan and executor driven through an injected command runner with table-ownership checks. It is not a carrier factory and has no complete routing/NAT or TCP termination; its tests use in-memory sessions and fake runners.
- **KernelGateway** is a Linux-specific forwarding backend library: capability probing and activation choice, private routing, firewall and sysctl planning, and a runtime that can open TUN and manage a private route table and rules plus an nftables table with an artifact journal and cleanup. It is not wired to V1.Gateway or V1.Session, has no recorded privileged end-to-end validation and is not a supported host.

### Transport core and carriers

- **TsubasaSharp.TS1** defines the session and flow protocol core: reliable byte and IP-packet flows, unreliable messages, flow setup and accept, windows, lifecycle, ping/pong and optional repair records. Congestion control and byte allowance belong to the carrier. It has no sockets, TLS, congestion control or host.
- **V1.Session** is a carrier-neutral runtime with two carrier kinds only: HTTP/3 over QUIC and HTTP/2 over TLS 1.3. It selects registered healthy factories, authenticates first and accepts only carriers with production-ready security evidence. A replacement connection is always a new TS1 session; flow state is not transferred. No working carrier adapter or factory is supplied.
- **V1.HttpLane** provides an HTTP/2 lane for TS1 packet frames and enforces TLS 1.3 by default. **V1.Edge.H3** is a separate Go sidecar that combines an HTTP/3 reverse proxy with an authenticated TS1 datagram lane to a loopback bridge (**V1.H3Bridge**). H3Bridge is a loopback transport seam only; it does no TS1 handshake and the Session runtime has no carrier kind for it. HTTP/3 over QUIC is therefore not a wired production carrier.
- Encrypted transports are expected to prove TLS 1.3 plus authentication without 0-RTT. The recorded HTTP-lane and Cover tests used cleartext loopback or TLS 1.2 rather than completing a TLS 1.3 handshake; see [Security model](security.md).

### Edge, identity and diagnostics

- **V1.Cover** is a library for HTTPS Kestrel listeners: a self-contained welcome site, static files or a read-only single-origin mirror. Certificates come from a manual file source, an explicitly enabled development-only self-signed source, or a certificate source seam; there is no host, CLI or ACME issuance in it.
- **V1.Auth** implements opaque bearer-token lifecycle, a front-door integration for Cover and a transport guard. **V1.Identity** defines P-256 node/member keys, invitations, membership logs and a share-grant gate. **ACME** is an experimental issuance client with hosting helpers that is not wired to a server and has not been tested against a public CA.
- **V1.Diagnostics** orchestrates diagnostic definitions with injected probes, reviews evidence (including leak-prevention policy) and produces redacted reports. It ships no probes or remediation executor; without host-supplied probes its checks are unavailable.

## What is not connected

- No executable host composes the libraries. There is no Entry→Policy→TS1 path, no TS1 session over an actual carrier, no composed TUN capture path or system-wide DNS enforcement, no Cover listener with Auth and ACME, no admin UI, service supervisor, installer, updater, telemetry export or packaged release. The configuration, gateway and Linux kernel-runtime libraries are not wired into that missing host.
- Planned next steps include carrier adapters (including an HTTP/3 QUIC path using the Go edge through H3Bridge), a composed host that consumes V1.Config and drives the partial gateway components, host-side probe implementations and further platform adapters, and production validation. These are plans, not delivered capabilities; see [Project status](status.md).

## Design principles

- **Fail closed.** A missing policy snapshot or no eligible exit fails closed rather than silently going direct. A carrier that is unavailable or does not meet the security requirement is not selected.
- **I/O at the boundary.** Decision and parsing components are in-memory and do no network I/O. Gateway components accept injected packet sinks or command runners; a host remains responsible for composition, sockets, clocks, platform changes and enforcement, and no composed host exists.
- **No implicit legacy support.** There is no old-protocol fallback, old configuration import or compatibility switch.
