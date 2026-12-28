# Project status

**English** | [简体中文](../zh-CN/status.md) · [Documentation index](index.md)

> **A foundation and bounded integration slices are in progress — not a release and not installable.**
>
> This tree is an independent v1 rewrite in progress. It is not a released v1.0.0. There are bounded development hosts (server, client library and CLI), a partial desktop shell and a test-only integration host, but no complete end-to-end product, package, installer, service or supported deployment. No production claim — throughput, anti-detection, six-platform support or usability — has been validated.

## At a glance

| Item | Status |
| --- | --- |
| v1.0.0 release | None |
| Installable or deliverable artifact | None |
| Complete end-to-end host | None |
| Bounded development host slices | ServerHost executable: Kestrel HTTPS Cover by default, library-only opt-in authenticated HTTP/2 TS1 lane with a caller handler and caller-owned bearer store, and explicit ACME lifecycle APIs. ClientHost library: configuration-driven loopback numeric TCP CONNECT with caller-injected secrets, carriers and gates, and numeric TCP exit request/reply. V1.Cli: `tsubasa check-config` and `run` foreground client host. V1.Desktop: partial local-only Avalonia shell. V1.Exit.Hosting: handler adapter from admitted lane sessions to TcpExitService. |
| Production-ready carrier | None; the HTTP/2 lane adapter and opt-in ServerHost lane have bounded tests, not production qualification |
| Production validation | None completed |
| Current stage | Independent rewrite foundation; bounded development integration slices |

## What is in the tree

The .NET solution contains 44 source projects and 41 test projects (85 in total); the Go HTTP/3 edge is a separate module. The tree has progressed from isolated libraries to several deliberately limited integration slices, but it does not contain a complete product host.

| Area | Present in this tree | Not present or not validated |
| --- | --- | --- |
| TS1 and session | TS1 protocol core; carrier-neutral session runtime with security evidence and switching rules; V1.HttpLane.Hosting HTTP/2 lane adapter and carrier factory; V1.Exit strict numeric TCP request/reply; V1.ClientHost.Http2 explicit per-node HTTP/2 composition | No HTTP/3 carrier adapter; no congestion control; no complete user-space reliable transport; no production QUIC or TCP throughput; no production-qualified TLS 1.3 carrier |
| HTTP lanes | HTTP/2 lane library and session-joining HTTP/2 hosting adapter with automatic active-lane credential revalidation; Go HTTP/3 edge and loopback bridge with per-launch HMAC local authentication, single-use capabilities and a test-only .NET integration host | The Go edge is not connected to the .NET session runtime and checks bearer credentials only at lane open, not per datagram; authenticating the loopback hops mitigates but does not close local trust concerns: they remain unencrypted, with no OS process isolation and no positive admission acknowledgement. No production QUIC carrier; no cross-vendor or load validation; local HTTP/2 lane runtime tests use h2c/TLS 1.2, while bounded real-host TLS 1.3 HTTP/2 tests and five loopback numeric TCP exit end-to-end tests ran in Ubuntu CI at a28b895, whose workflow jobs all passed; no production qualification |
| Edge and front door | Cover HTTPS listener library (welcome, static, mirror) with loopback management Host/Origin validation; V1.ServerHost executable with `serve` and `check-config` and an opt-in authenticated HTTP/2 TS1 lane; Auth token lifecycle and automatic HTTP/2 lane credential invalidation; experimental ACME client and helpers with connection- and timeout-bound TLS-ALPN-01 responders | ServerHost without library HTTP-lane options exposes Cover only; ACME management requires explicit host settings and typed APIs, and has been tested only with a mock CA and local Pebble; it has no gateway or TUN; Identity is not wired; Cloudflare DNS-01 and TLS-ALPN-01 host wiring are untested; Cover has no HTTP/3; no host-level rate limiting; local Windows 10 TLS 1.3 tests skip because Schannel lacks TLS 1.3 |
| Configuration | Version 1 server/client configuration contract; strict parsing and validation; deterministic and redacted serialization; typed secret references; pure local-data path planning; bounded loaders in ServerHost and ClientHost | The contract library itself has no file, secret, certificate, network or enforcement actions; no complete host or hot reload; unsupported settings are rejected |
| Development hosts | ServerHost: executable Kestrel HTTPS Cover slice with certificate policy, secret resolver seams, preflight, an opt-in authenticated HTTP/2 TS1 lane with automatic credential revalidation and explicit host-owned ACME lifecycle APIs. ClientHost: library with ClientConfig planning, explicit secrets, injected per-node factories and admission gates, real TS1 runtime, Policy evaluation, Entry loopback SOCKS5/HTTP CONNECT and numeric TCP exit request/reply; V1.ClientHost.Http2 provides optional explicit per-node HTTP/2 composition. V1.Exit.Hosting adapts admitted lane sessions to TcpExitService. V1.Cli is a bounded foreground client host with `check-config` and `run`; V1.Desktop and V1.Desktop.Core provide a partial local-only Avalonia shell. | ClientHost itself has no executable or bundled carrier and supports only numeric-IPv4/IPv6 TCP CONNECT, with no DNS, UDP, TUN, system proxy, LAN sharing or HTTP/3 and no direct fallback. The CLI serves only loopback numeric TCP with one terminal route, no health probe, retry/supervisor or service, and a run against a real remote node has not been exercised locally. Desktop has only four local slices, no runtime connection and no interactive or visual validation. ServerHost has no bundled application handler. Loopback end-to-end tests compose ClientHost → ServerHost opt-in lane → Exit.Hosting → TcpExitService with an explicit test authorizer and connector. There is no complete packaged host. CI at a28b895 passed all jobs; local Windows 10 still skips TLS 1.3 tests; no production qualification. |
| Gateway components | Partial TS1 reliable-IP-packet gateway adapter; listener declarations and Linux nftables listener-firewall plan/executor; Linux kernel-gateway TUN, routing and firewall helpers with an artifact journal | Not wired to a host or the bounded HTTP/2 path; no complete routing/NAT or TCP termination; no recorded privileged end-to-end validation; no complete gateway |
| Policy and rules | In-memory Policy engine and compiled snapshots; Policy.RuleSets adapter; embedded 16-set Builtin catalog; RuleSets.Update with strict v5 manifests, all-16-set validation, atomic switch, fallback, rollback and optional pinned ECDSA | ClientHost consults policy only for its bounded numeric TCP flows; built-in catalog and update service are not wired into either host; no real feed, signing key or PKI and no background scheduler; rule-set wire profile not proven interoperable; no general policy enforcement |
| DNS | DoH POST, DoT, caches, Fake-IP, loopback server | No host, OS resolver integration, DNSSEC or DNS-over-QUIC; ClientHost performs no DNS resolution |
| Local entry and capture | Entry proxy front-end library used in its loopback TCP mode by ClientHost; SplitTun capture planner and transaction contracts; V1.Tun standalone Linux `/dev/net/tun` device and route-transaction backend; separate partial Gateway/KernelGateway pieces | V1.Tun is Linux-only and not wired to a host; no Windows/macOS backend; its recorded suite covers it through scripted native calls and a fake `ip` runner (90 passed, one opt-in kernel test skipped); no complete route/DNS, system-proxy or packet path; ClientHost rejects UDP, LAN sharing and domain targets |
| Nodes and identity | Node documents, subscription reader, snapshot store, share URIs; P-256 identity, invitations, membership log, share-grant ledger | No scheduler or runtime switch; no accounts, login or transport; no UI; not wired into the hosts |
| Diagnostics | Orchestration, 25 check definitions, evidence rules, reports | No probes ship; no remediation or enforcement; no host probe integration |
| Supporting libraries | Cryptography, codecs, QR and benchmark tools | They do not form a product |

## What has not been demonstrated

- **No production QUIC or TCP throughput result.** Benchmark utilities are not results, and no acceptance benchmark data is presented here. A local Windows Release run at the earlier `a16bbc5` snapshot recorded 3,262 passed, 12 skipped and 0 failed; it is a historical development snapshot, not production evidence. The later V1.Tun ordinary test project recorded 90 passed and 1 skipped (the opt-in Linux real-kernel test); it is not part of that snapshot.
- **TLS 1.3 evidence is bounded, not a production qualification.** CI at a28b895 passed all workflow jobs on Windows and Ubuntu. The Ubuntu job ran bounded real-host TLS 1.3 HTTP/2 tests for the opt-in ServerHost lane and all five loopback end-to-end numeric TCP exit tests through ClientHost → ServerHost lane → Exit.Hosting → TcpExitService. The local Windows 10 host skips TLS 1.3 tests because Schannel lacks TLS 1.3, and many adapter tests use h2c or TLS 1.2. End-to-end tests use an explicit test authorizer and connector, synthetic credentials and loopback only, so the result is not production qualification. A separately recorded local integration check runs the Go edge with a test-only .NET bridge and Auth host over loopback; it uses synthetic data only.
- **No production end-to-end host validation.** Loopback end-to-end tests compose the client library, opt-in ServerHost HTTP lane, Exit.Hosting and TcpExitService with an explicit test authorizer and connector; the CLI uses a real HTTP/2 client composition, but a run against a real remote node has not been exercised locally. ServerHost has no bundled application handler. No privileged TUN, routing or firewall path has been tested end to end. V1.Tun's recorded ordinary suite uses injected native and command boundaries and is not an end-to-end run.
- **No anti-detection claim.** The explicitly enabled TLS 1.2 and self-signed paths are marked as ineligible; no anti-detection approach has been validated.
- **No six-platform validation.** Some tests are platform-specific; no six-platform matrix or independent support conclusion exists.
- **No usability acceptance.** No product-level usability study or user testing has been completed.
- **No independent security audit.** See [Security model](security.md) for scope and caveats.

## Planned, not wired

- a complete composed host spanning the HTTPS front door, Auth, TS1 sessions, policy, gateway/kernel networking and operating-system integration; current bounded slices and loopback tests are not a complete product host;
- production-qualified carrier paths and end-to-end evidence: an HTTP/3 QUIC path through the Go edge and loopback bridge, and a production-validated HTTP/2 TLS 1.3 path. Bounded opt-in ServerHost tests have recorded real-host TLS 1.3 HTTP/2 handshakes in CI, but there is no production qualification or pool, loss, fairness or soak evidence;
- completion of operating-system integration around V1.Tun and the partial gateway code: a composed TUN capture path, a production supervisor with durable recovery, end-to-end DNS/route/firewall changes, and system-proxy application and rollback;
- rule-set catalog and update integration in a host, including scheduling; automatic update is currently a data-only library with no real feed or PKI;
- host-side diagnostic probes and remediation, and policy enforcement for transports beyond the bounded ClientHost TCP path;
- public-CA ACME issuance over live DNS and the untested Cloudflare DNS-01 and TLS-ALPN-01 host wiring; the host ACME lifecycle is tested only with a mock CA and a local Pebble CA, and ACME has no CLI commands;
- administration UI, packaging, updater, telemetry and other product surfaces.

These are intended directions only, with no delivery-date commitment; none of the items above is implemented end to end.

## Specific absences

There is no complete user-space reliable TCP transport, no congestion-control or fairness implementation, and no production-qualified QUIC carrier. The TS1 reliable-flow core and bounded HTTP/2 host adapter exercise in-process and loopback paths, not a delivered production transport. V1.Tun supplies only a Linux library for TUN and route transactions, and V1.Gateway and KernelGateway are partial host-side building blocks. None is wired into a composed packet path, and no privileged end-to-end validation is recorded.

## Compatibility

v1 is a new design. There is no compatibility switch, fallback path, legacy mode or migration importer for earlier Tsubasa-Sharp servers, profiles, configuration, share links, APIs or wire formats. This working tree is not an upgrade target for an earlier deployment.

## What you can do today

Read the source, run the development tests and review the security model; see [Development and testing](development.md). V1.ServerHost's `check-config` and `serve` commands provide a local Cover-only development slice; the optional HTTP/2 TS1 lane exists only through library options, and host-managed ACME uses typed APIs. V1.Cli offers a bounded `tsubasa check-config` and `run` path for strict client configurations, loopback numeric TCP and one configured default-pool route; the desktop shell exposes local-only slices. These are development slices, not a release or a supported deployment.
