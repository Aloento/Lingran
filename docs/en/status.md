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

TS1 and the data-plane (DP) libraries are standalone core libraries. Cover, Auth, ACME, Policy, DNS, Nodes, Identity, Entry, H3Bridge, Diagnostics and Session are independent libraries and partial prototypes. They are not yet composed into a complete runnable host.

| Area | Present in this tree | Not present or not validated |
| --- | --- | --- |
| TS1 and session | TS1 protocol core; carrier-neutral session runtime with security evidence and switching rules | No carrier adapter or factory; no congestion control; no complete user-space reliable transport; no host; no production QUIC or TCP throughput |
| HTTP lanes | HTTP/2 lane library; Go HTTP/3 edge and loopback bridge prototype | The Go edge is not connected to the .NET session runtime; no working QUIC carrier; no cross-vendor, load or CI validation |
| Edge and front door | Cover HTTPS listener library (welcome, static, mirror); Auth token lifecycle; experimental ACME client and helpers | No composed server or CLI/config schema; no ACME issuance verified with a public CA; Cover has no HTTP/3; no host-level rate limiting |
| Policy and rules | In-memory Policy engine; provisional RuleSets compiler/matcher | No policy enforcement in a host; rule-set wire profile not proven interoperable; not wired |
| DNS | DoH POST, DoT, caches, Fake-IP, loopback server | No host, OS resolver integration, DNSSEC or DNS-over-QUIC |
| Local entry and capture | Entry proxy front-end library; SplitTun capture planner | No TUN backend, route/DNS changes, system-proxy application or wired packet path |
| Nodes and identity | Node documents, subscription reader, snapshot store, share URIs; P-256 identity, invitations, membership log, share-grant ledger | No scheduler or runtime switch; no accounts, login or transport; no UI |
| Diagnostics | Orchestration, 25 check definitions, evidence rules, reports | No probes ship; no remediation or enforcement |
| Supporting libraries | Cryptography, codecs, QR and benchmark tools | They do not form a product |

## What has not been demonstrated

- **No production QUIC or TCP throughput result.** No acceptance benchmark data is presented here; benchmark utilities are not results.
- **No anti-detection claim.** The explicitly enabled TLS 1.2 and self-signed paths are marked as ineligible; no anti-detection approach has been validated.
- **No six-platform validation.** Some tests are platform-specific; no six-platform matrix or independent support conclusion exists.
- **No usability acceptance.** The documentation is still being prepared, and no acceptance study has been completed.
- **No independent security audit.** See [Security model](security.md) for scope and caveats.

## Planned, not wired

- a runnable host composed from these libraries;
- production carrier adapters: an HTTP/3 QUIC path through the Go edge and loopback bridge, and an HTTP/2 TLS 1.3 lane. The session runtime contains reconnect/switch semantics, but no working carrier exists;
- operating-system integration: TUN capture with a platform backend, DNS/route/firewall changes, and system-proxy application and rollback;
- host-side diagnostic probes and remediation, and policy enforcement;
- certificate issuance through ACME with a public CA, and automatic certificate lifecycle;
- administration UI, packaging, updater, telemetry and other product surfaces.

These are intended directions only, with no delivery-date commitment; none of the items above is implemented end to end.

## Specific absences

There is no user-space reliable TCP transport, no congestion-control or fairness implementation, and no real socket or TUN implementation. The TS1 reliable-flow model is a specification and in-process exercises, not a delivered transport. There is no production QUIC carrier either.

## Compatibility

v1 is a new design. There is no compatibility switch, fallback path, legacy mode or migration importer for earlier Tsubasa-Sharp servers, profiles, configuration, share links, APIs or wire formats. This working tree is not an upgrade target for an earlier deployment.

## What you can do today

Read the source, run the development tests and review the security model; see [Development and testing](development.md). A successful build or test run is not a release.
