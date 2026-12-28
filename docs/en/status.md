# Project status

**English** | [简体中文](../zh-CN/status.md) · [Documentation index](index.md)

> **A foundation and bounded integration slices are in progress — not a release and not installable.**
>
> This tree is an independent v1 rewrite in progress. It is not a released v1.0.0. There are two bounded development host slices, but no complete end-to-end product, package, installer, app, service or supported deployment. No production claim — throughput, anti-detection, six-platform support or usability — has been validated.

## At a glance

| Item | Status |
| --- | --- |
| v1.0.0 release | None |
| Installable or deliverable artifact | None |
| Complete end-to-end host | None |
| Bounded development host slices | ServerHost executable: Kestrel HTTPS Cover only. ClientHost library: configuration-driven loopback TCP CONNECT with caller-injected secrets, carrier factories and gates |
| Production-ready carrier | None; an HTTP/2 session hosting adapter is present but not production validated |
| Production acceptance gates | None passed |
| Current stage | Independent rewrite foundation; bounded development integration slices |

## What is in the tree

The .NET solution contains 37 source projects and 34 test projects (71 in total); the Go HTTP/3 edge is a separate module. The tree has progressed from isolated libraries to two deliberately limited integration slices, but it does not contain a complete runnable host.

| Area | Present in this tree | Not present or not validated |
| --- | --- | --- |
| TS1 and session | TS1 protocol core; carrier-neutral session runtime with security evidence and switching rules; V1.HttpLane.Hosting HTTP/2 lane adapter and carrier factory | No HTTP/3 carrier adapter; no congestion control; no complete user-space reliable transport; no production QUIC or TCP throughput; no recorded TLS 1.3 handshake |
| HTTP lanes | HTTP/2 lane library and session-joining HTTP/2 hosting adapter with automatic active-lane credential revalidation; Go HTTP/3 edge and loopback bridge prototype | The Go edge is not connected to the .NET session runtime and retains open-time bearer checks only; no production QUIC carrier; no cross-vendor or load validation; HTTP/2 hosting adapter runtime tests use a test-only h2c evidence seam, and production TLS 1.3 lane tests do not run on the local Windows 10 host |
| Edge and front door | Cover HTTPS listener library (welcome, static, mirror); V1.ServerHost executable with `serve` and `check-config` and an opt-in authenticated HTTP/2 TS1 lane; Auth token lifecycle; experimental ACME client and helpers | ServerHost without configuration exposes Cover only and has no ACME, gateway or TUN; ACME configuration is rejected; Identity is not wired; no ACME issuance verified with a public CA; Cover has no HTTP/3; no host-level rate limiting; the opt-in lane requires TLS 1.3 and is not locally exercised end to end on Windows 10 |
| Configuration | Version 1 server/client configuration contract; strict parsing and validation; deterministic and redacted serialization; typed secret references; pure local-data path planning; bounded loaders in ServerHost and ClientHost | The contract library itself has no file, secret, certificate, network or enforcement actions; no complete host or hot reload; unsupported settings are rejected |
| Development hosts | ServerHost: executable Kestrel HTTPS Cover slice with certificate policy, secret resolver seams, preflight and an opt-in authenticated HTTP/2 TS1 lane with automatic credential revalidation. ClientHost: library with ClientConfig planning, explicit secrets, injected per-node factories and admission gates, real TS1 runtime, Policy evaluation and Entry loopback SOCKS5/HTTP CONNECT | ClientHost has no executable, CLI or bundled carrier and supports only numeric-IPv4/IPv6 TCP CONNECT; no DNS, UDP, TUN, system proxy, LAN sharing or HTTP/3; no direct fallback; the two hosts are not wired to each other; local HTTP lane runtime tests use h2c, not a TLS 1.3 or full production-network validation |
| Gateway components | Partial TS1 reliable-IP-packet gateway adapter; listener declarations and Linux nftables listener-firewall plan/executor; Linux kernel-gateway TUN, routing and firewall helpers with an artifact journal | Not wired to a host or the bounded HTTP/2 path; no complete routing/NAT or TCP termination; no recorded privileged end-to-end validation; no complete gateway |
| Policy and rules | In-memory Policy engine and compiled snapshots; Policy.RuleSets adapter; embedded 16-set Builtin catalog; RuleSets.Update with strict v5 manifests, all-16-set validation, atomic switch, fallback, rollback and optional pinned ECDSA | ClientHost consults policy only for its bounded numeric TCP flows; built-in catalog and update service are not wired into either host; no real feed, signing key or PKI and no background scheduler; rule-set wire profile not proven interoperable; no general policy enforcement |
| DNS | DoH POST, DoT, caches, Fake-IP, loopback server | No host, OS resolver integration, DNSSEC or DNS-over-QUIC; ClientHost performs no DNS resolution |
| Local entry and capture | Entry proxy front-end library used in its loopback TCP mode by ClientHost; SplitTun capture planner; separate partial Gateway/KernelGateway pieces | No platform capture backend; no complete route/DNS, system-proxy or packet path; ClientHost rejects UDP, LAN sharing and domain targets |
| Nodes and identity | Node documents, subscription reader, snapshot store, share URIs; P-256 identity, invitations, membership log, share-grant ledger | No scheduler or runtime switch; no accounts, login or transport; no UI; not wired into the hosts |
| Diagnostics | Orchestration, 25 check definitions, evidence rules, reports | No probes ship; no remediation or enforcement; no host probe integration |
| Supporting libraries | Cryptography, codecs, QR and benchmark tools | They do not form a product |

## What has not been demonstrated

- **No production QUIC or TCP throughput result.** Benchmark utilities are not results, and no acceptance benchmark data is presented here. A recent local Windows Release run of the .NET test solution is a development snapshot, not production evidence.
- **No successful TLS 1.3 handshake has been recorded in this tree.** The HTTP/2 hosting tests use a test-only h2c seam and Cover/ServerHost smoke tests used TLS 1.2 compatibility on a recorded Windows 10 host. TLS 1.3 remains the production default; test success does not demonstrate that it has been negotiated end to end.
- **No production end-to-end host validation.** The two host slices are not connected to each other; ClientHost integration tests inject test-only carriers and gates; ServerHost tests its Cover slice only. No privileged TUN/routing/firewall path has been tested end to end.
- **No anti-detection claim.** The explicitly enabled TLS 1.2 and self-signed paths are marked as ineligible; no anti-detection approach has been validated.
- **No six-platform validation.** Some tests are platform-specific; no six-platform matrix or independent support conclusion exists.
- **No usability acceptance.** No product-level usability study or user testing has been completed.
- **No independent security audit.** See [Security model](security.md) for scope and caveats.

## Planned, not wired

- a complete composed host spanning the HTTPS front door, Auth, TS1 sessions, policy, gateway/kernel networking and operating-system integration; the two bounded hosts are separate and do not connect to each other;
- production-qualified carrier paths and end-to-end evidence: an HTTP/3 QUIC path through the Go edge and loopback bridge, and a validated HTTP/2 TLS 1.3 path. Hosting supplies an HTTP/2 adapter, but no recorded TLS 1.3 handshake, production qualification or performance/fairness evidence exists;
- completion of operating-system integration around the partial gateway code: a composed TUN capture path, end-to-end DNS/route/firewall changes, and system-proxy application and rollback;
- rule-set catalog and update integration in a host, including scheduling; automatic update is currently a data-only library with no real feed or PKI;
- host-side diagnostic probes and remediation, and policy enforcement for transports beyond the bounded ClientHost TCP path;
- certificate issuance through ACME with a public CA and automatic lifecycle integrated with the server; ServerHost currently rejects ACME configuration;
- administration UI, packaging, updater, telemetry and other product surfaces.

These are intended directions only, with no delivery-date commitment; none of the items above is implemented end to end.

## Specific absences

There is no complete user-space reliable TCP transport, no congestion-control or fairness implementation, and no production-qualified QUIC carrier. The TS1 reliable-flow core and bounded HTTP/2 host adapter exercise in-process and loopback paths, not a delivered production transport. V1.Gateway and KernelGateway include socket- and TUN-facing code, but they are partial host-side building blocks with no composed packet path and no recorded privileged end-to-end validation.

## Compatibility

v1 is a new design. There is no compatibility switch, fallback path, legacy mode or migration importer for earlier Tsubasa-Sharp servers, profiles, configuration, share links, APIs or wire formats. This working tree is not an upgrade target for an earlier deployment.

## What you can do today

Read the source, run the development tests and review the security model; see [Development and testing](development.md). V1.ServerHost's `check-config` and `serve` commands provide a local Cover-only development slice. V1.ClientHost is a library used through a .NET host or its test harness with injected dependencies. A successful build or test run is not a release.
