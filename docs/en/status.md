# Project status

**English** | [简体中文](../zh-CN/status.md) · [Documentation index](index.md)

> **Foundation in progress — not a release, not installable, and not a runnable host.**
>
> This tree is the foundation stage of an independent v1 implementation. It is not a released v1.0.0. There is no package, installer, app, service or supported deployment, and no production claim — throughput, anti-detection, six-platform support or usability — has been validated.

## At a glance

| Item | Status |
| --- | --- |
| v1.0.0 release | None |
| Installable or deliverable artifact | None |
| Complete runnable host | None |
| Production-ready carrier | None |
| Production acceptance gates | None passed |
| Current stage | Foundation in progress |

## What is in the tree

TS1 and the data-plane supporting libraries are standalone core libraries. V1.Config defines a versioned configuration contract, and V1.Gateway and KernelGateway provide partial gateway building blocks. Cover, Auth, ACME, Policy, DNS, Nodes, Identity, Entry, H3Bridge, Diagnostics and Session are independent libraries and partial prototypes. None is composed into a complete runnable host.

| Area | Present in this tree | Not present or not validated |
| --- | --- | --- |
| TS1 and session | TS1 protocol core; carrier-neutral session runtime with security evidence and switching rules | No carrier adapter or factory; no congestion control; no complete user-space reliable transport; no host; no production QUIC or TCP throughput |
| HTTP lanes | HTTP/2 lane library; Go HTTP/3 edge and loopback bridge prototype | The Go edge is not connected to the .NET session runtime; no working QUIC carrier; no cross-vendor or load validation |
| Edge and front door | Cover HTTPS listener library (welcome, static, mirror); Auth token lifecycle; experimental ACME client and helpers | No composed server or CLI product; V1.Config is not loaded by a host; no ACME issuance verified with a public CA; Cover has no HTTP/3; no host-level rate limiting |
| Configuration | Version 1 server/client configuration contract; strict parsing and validation; deterministic and redacted serialization; pure local-data path planning | No host loads it; no file or secret resolution, certificate loading, listening or enforcement |
| Gateway components | Partial TS1 reliable-IP-packet adapter; listener declarations and Linux nftables listener-firewall plan/executor; Linux kernel-gateway TUN, routing and firewall helpers with an artifact journal | Not wired to the Session carrier path or a host; no complete routing/NAT or TCP termination; no recorded privileged end-to-end validation; no complete gateway |
| Policy and rules | In-memory Policy engine; provisional RuleSets compiler/matcher | No policy enforcement in a host; rule-set wire profile not proven interoperable; not wired |
| DNS | DoH POST, DoT, caches, Fake-IP, loopback server | No host, OS resolver integration, DNSSEC or DNS-over-QUIC |
| Local entry and capture | Entry proxy front-end library; SplitTun capture planner | SplitTun itself has no platform backend; KernelGateway is separate and not wired to it; no complete route/DNS, system-proxy or packet path |
| Nodes and identity | Node documents, subscription reader, snapshot store, share URIs; P-256 identity, invitations, membership log, share-grant ledger | No scheduler or runtime switch; no accounts, login or transport; no UI |
| Diagnostics | Orchestration, 25 check definitions, evidence rules, reports | No probes ship; no remediation or enforcement |
| Supporting libraries | Cryptography, codecs, QR and benchmark tools | They do not form a product |

## What has not been demonstrated

- **No production QUIC or TCP throughput result.** No acceptance benchmark data is presented here; benchmark utilities are not results.
- **No anti-detection claim.** The explicitly enabled TLS 1.2 and self-signed paths are marked as ineligible; no anti-detection approach has been validated.
- **No six-platform validation.** Some tests are platform-specific; no six-platform matrix or independent support conclusion exists.
- **No usability acceptance.** No product-level usability study or user testing has been completed.
- **No independent security audit.** See [Security model](security.md) for scope and caveats.

## Planned, not wired

- a runnable host composed from these libraries that loads V1.Config and wires policy into the gateway components;
- production carrier adapters: an HTTP/3 QUIC path through the Go edge and loopback bridge, and an HTTP/2 TLS 1.3 lane. The session runtime contains reconnect/switch semantics, but no working carrier exists;
- completion of operating-system integration around the partial gateway code: a composed TUN capture path, end-to-end DNS/route/firewall changes, and system-proxy application and rollback;
- host-side diagnostic probes and remediation, and policy enforcement;
- certificate issuance through ACME with a public CA, and automatic certificate lifecycle;
- administration UI, packaging, updater, telemetry and other product surfaces.

These are intended directions only, with no delivery-date commitment; none of the items above is implemented end to end.

## Specific absences

There is no complete user-space reliable TCP transport, no congestion-control or fairness implementation, and no production QUIC carrier. The TS1 reliable-flow model is a specification and in-process exercises, not a delivered transport. V1.Gateway and KernelGateway include socket- and TUN-facing code, but they are partial host-side building blocks with no composed packet path and no recorded privileged end-to-end validation.

## Compatibility

v1 is a new design. There is no compatibility switch, fallback path, legacy mode or migration importer for earlier Tsubasa-Sharp servers, profiles, configuration, share links, APIs or wire formats. This working tree is not an upgrade target for an earlier deployment.

## What you can do today

Read the source, run the development tests and review the security model; see [Development and testing](development.md). A successful build or test run is not a release.
