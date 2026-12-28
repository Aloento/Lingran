# Tsubasa-Sharp documentation

**English** | [简体中文](../zh-CN/index.md) · [Project README](../../README.md)

> **Development state.** Tsubasa-Sharp is in the foundation stage of its independent v1 implementation. It is **not a released v1.0.0**, and there is **no installable or deployable product**. The repository contains independent libraries and partial prototypes, not a complete runnable host.

## Documentation

- [Project status](status.md) — what exists today, what remains planned, and which claims have not been demonstrated.
- [Architecture](architecture.md) — the intended end-to-end shape, current module boundaries, and seams that are not wired.
- [Module reference](modules.md) — the scope and limits of each current library and prototype.
- [Security model](security.md) — intended checks, limits, and testing caveats.
- [Development and testing](development.md) — requirements, build/test commands and what the test suites do not establish.

## Where the project stands

The current development line centres on the TS1 protocol core, the versioned V1.Config contract and a set of independent v1 libraries and partial prototypes: Cover, Auth, ACME, Policy, DNS, Nodes, Identity, Entry, H3Bridge, Diagnostics and Session, plus partial gateway libraries (V1.Gateway and KernelGateway) and data-plane supporting libraries. They are not yet composed into a single runnable host. There is no installer, desktop or mobile client, CLI product, service, administration UI, release package or supported deployment.

There is no production QUIC or TCP throughput result, no demonstrated anti-detection capability, no validated six-platform support and no completed usability acceptance for a product. Planned capabilities are labelled as planned; draft behaviour and unverified features are not presented as available.

v1 is a new design. It does not offer compatibility with earlier Tsubasa-Sharp servers, profiles, configuration, share links, APIs or wire formats, and contains no legacy mode or migration importer.

For the precise boundary between what exists and what does not, start with [Project status](status.md).
