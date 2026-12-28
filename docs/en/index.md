# Tsubasa-Sharp documentation

**English** | [简体中文](../zh-CN/index.md) · [Project README](../../README.md)

> **Development state.** Tsubasa-Sharp is in the foundation stage of its independent v1 implementation. It is **not a released v1.0.0**, and there is **no installable or deployable product**. The repository contains independent libraries, partial prototypes and two bounded development host slices, not a complete runnable host.

## Documentation

- [Project status](status.md) — what exists today, what remains planned, and which claims have not been demonstrated.
- [Architecture](architecture.md) — the intended end-to-end shape, current module boundaries, bounded host slices and seams not yet wired.
- [Module reference](modules.md) — the scope and limits of each current library, tool and prototype.
- [Security model](security.md) — intended checks, limits, and testing caveats.
- [Development and testing](development.md) — requirements, build/test commands and what the test suites do not establish.

## Where the project stands

The current development line includes the TS1 protocol core, the versioned V1.Config contract and independent v1 modules: Cover, Auth, ACME, Policy, RuleSets, DNS, Nodes, Identity, Entry, H3Bridge, Diagnostics and Session, plus the partial gateway libraries V1.Gateway and KernelGateway and shared supporting libraries. V1.HttpLane.Hosting supplies an HTTP/2 lane carrier adapter and session host; RuleSets.Builtin, Policy.RuleSets and RuleSets.Update supply embedded rule data, a policy adapter and data-only rule-set updates.

Two bounded host slices consume V1.Config. The V1.ServerHost executable serves Kestrel HTTPS Cover from an explicit server configuration but has no TS1 data plane, Auth or ACME integration. The V1.ClientHost library can drive Policy, Entry and a TS1 session runtime for loopback TCP proxy flows using caller-injected carrier factories and security gates; it has no executable or bundled production carrier. They are not a single complete host. The Go HTTP/3 edge is still not wired to the session runtime, and DNS/UDP/TUN capture, system proxy, LAN sharing and production carrier validation remain absent or unproven.

There is no installer, desktop or mobile client, supported product CLI, service, administration UI, release package or supported deployment. Planned capabilities are labelled as planned; draft behaviour and unverified features are not presented as available.

There is no production QUIC or TCP throughput result, no demonstrated anti-detection capability, no validated six-platform support and no completed usability acceptance for a product. No recorded test has completed a TLS 1.3 handshake.

v1 is a new design. It does not offer compatibility with earlier Tsubasa-Sharp servers, profiles, configuration, share links, APIs or wire formats, and contains no legacy mode or migration importer.

For the precise boundary between what exists and what does not, start with [Project status](status.md).
