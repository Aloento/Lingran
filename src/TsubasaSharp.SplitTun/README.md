# TsubasaSharp.SplitTun

**Immutable capture planning, policy attribution and platform transaction contracts for split TUN.**

TsubasaSharp.SplitTun is a pure, BCL-only planning library. It answers two questions without changing a host: would a destination enter the TUN interface, and — only if it does — what does a supplied policy matcher say about the flow? It is deterministic and side-effect free: it creates no tunnel, changes no routes, configures no DNS, reads no packets, allocates no Fake-IP addresses, resolves no domains and implements no rule engine.

## Overview

### At a glance

| Area | Detail |
| --- | --- |
| Nature | Pure planning, validation and transaction coordinator |
| Capture input | Explicit capture configuration and mandatory protection policy |
| Policy input | Caller-supplied `IFlowPolicyMatcher` and `MatchFacts`-style flow facts |
| Fake-IP | Immutable per-session table supplied by the caller; no allocator or TTL timer |
| Operating-system side effects | None |
| Tests | In-memory doubles only |

`CapturePlan.Assess` is the entry point. It returns a `RouteAssessment` with one of four dispositions:

| Disposition | Meaning |
| --- | --- |
| `Captured` | The destination is inside the effective TUN capture routes. Only now can `IFlowPolicyMatcher.Match` run. |
| `ProtectionBypass` | A protection rule, or a private default that was not explicitly opted in, keeps the destination out of TUN. `MatchedProtection` names the rule. |
| `NotCapturedByScope` | The destination is outside the configured capture routes. This is not a policy verdict of Direct, and the policy matcher is not called. |
| `FakeIpMappingMissing` | The destination is in a configured Fake-IP prefix but the supplied table has no live mapping. This is an explicit fail-closed result. |

`RouteAssessment.Trace` records ingress normalization, Fake-IP inversion, protection matching, capture matching and optional policy attribution. `Reason` is a human-readable summary. Facts passed to policy include the target domain (explicit or restored from Fake-IP), the normalized destination (the virtual IPv4 address for Fake-IP), source, port, protocol, domain origin, the matched capture rule and any applied private opt-in.

## Capabilities

- Immutable capture plans covering default, full-tunnel, explicit split and empty split configurations.
- A mandatory protection floor with longest-prefix, priority and identifier tie-breaking.
- Private-range opt-in validation and a before/after preview of effective capture coverage.
- IPv4-mapped address normalization and deterministic CIDR arithmetic.
- IPv4 Fake-IP inversion with explicit fail-closed handling for missing mappings.
- A platform-neutral TUN plan and a transactional journal for prepare, apply, rollback and recovery.
- Model-only tests with in-memory backends and journal stores.

## How it works

### Capture modes

`CaptureConfiguration` distinguishes an omitted include list from an explicitly empty one:

- **Default.** `CaptureConfiguration.Default` has `Mode = Default` and `IncludedRoutes == null`, meaning
  dual-stack default capture. Its raw rules are IPv4 `0.0.0.0/0` and the IPv6 halves `::/1` plus
  `8000::/1`. `UsesIpv6HalfDefault` is true and the halves are visible in `DefaultIpv6HalfRoutes`;
  coalesced coverage is all IPv6 (`HasFullIpv6Route`, `IsDualStackDefault`).
- **Full tunnel.** `CaptureConfiguration.FullTunnel` uses explicit `0.0.0.0/0` and `::/0`. A non-null
  include list is rejected, including an empty one.
- **Split.** `CaptureConfiguration.Split(prefixes...)` captures only the listed prefixes. Nothing is
  added implicitly.
- **Empty split.** `CaptureConfiguration.SplitEmpty` captures nothing.

Split mode rejects an omitted include list; default and full modes reject an unexpected include
list. `PlannedCapture.RouteRules` preserves rule provenance and order. `ConfiguredRoutes`,
`EffectivePrivateOptInRoutes` and `EffectiveRoutes` expose canonical coalesced coverage. The most
specific matching route rule wins; ties keep the lowest rule order.

### Protection floor and private opt-in

`ProtectionPolicy` is mandatory and separate from policy rules. Base protection covers loopback,
unspecified addresses, link-local addresses, limited broadcast, IPv4/IPv6 multicast, DHCP, DHCPv6,
NDP, mDNS, SSDP and LLMNR. Additional inputs add:

- `remotePrivateOptIns` — only prefixes entirely inside the private default set may be opted in.
  The default private set is RFC 1918, IPv4 CGNAT (`100.64.0.0/10`) and IPv6 ULA (`fc00::/7`).
  These ranges bypass capture unless explicitly opted in.
- `relayEndpoints` — configured local proxy or relay endpoints. They always bypass capture and
  outrank a host route of equal length.
- `localInterfaces` — local host addresses plus the IPv4 directed broadcast of each supplied subnet.
- `platformReservedPrefixes` — caller-supplied operating-system or local-management reserved ranges.
  These are never captured.

Protection matching prefers the longest prefix, then the highest priority, then the rule identifier.
Relay endpoints have priority 2000, platform-reserved prefixes 1800, local hosts 900 and subnet
broadcast 700. Protected prefixes are subtracted from effective capture routes and cannot be opted
in. `PrivateOptInPreview` reports requested, effective, still-bypassed and excluded prefixes, with
address counts, before any platform change is made.

IPv4-mapped IPv6 inputs are normalized to IPv4 before matching. CIDR canonicalization, containment,
coalescing, subtraction and address counts are handled by `IpPrefixMath`.

### Fake-IP is virtual, not private

Fake-IP is disabled unless the caller supplies IPv4 prefixes with `FakeIpConfiguration.Create`.
There is no implicit platform-wide prefix and IPv6 Fake-IP is rejected. Configured Fake-IP prefixes
must be fully covered by effective capture routes, or plan creation fails; this keeps virtual
addresses out of the physical path.

During `Assess`, a destination inside a configured Fake-IP prefix is inverted before protection or
capture decisions:

- With a mapping, the restored normalized domain overrides any explicitly supplied `Domain`.
  `DomainOrigin` is `FakeIpMapping`, `IsFakeIp` is true, and `Destination` and
  `FakeIpVirtualAddress` retain the virtual IPv4 address for IP facts while `Domain` carries the
  restored name.
- With no mapping — unknown, expired, released or belonging to another snapshot — the result is
  `FakeIpMappingMissing` with no policy verdict and no protection-bypass fallback. Even a private
  CIDR overlapping the virtual prefix cannot turn an unmapped Fake-IP into a direct private
  destination.
- `FakeIpTable` is an immutable single-session snapshot passed to each assessment. This library
  has no TTL timer or allocator; the runtime supplies the current snapshot and enforces session,
  expiry and count policy. Table and plan prefix sets must match.

### Platform boundary and transactions

`PlatformTunPlan.Create(CapturePlan, TunInterfaceRequest)` turns a plan into explicit capture and
bypass route requirements. It records interface intent (name, optional addresses, MTU) but does not
create the interface. The adapter realizes bypass rules even when capture is a default route,
selects native mechanisms, checks address and route conflicts, and maps resource keys to the
operating system.

`ITunPlatformBackend` supplies the adapter contract: prepare a desired `PlatformChangeSet`, read a
current value, and write a new value or remove it (`null`). `PlatformTunTransactionManager`
coordinates prepare, apply, rollback and recovery over an `IPlatformJournalStore`:

- `PrepareAsync` reads and journals original values without writing the platform.
- `ApplyAsync` persists `Applying`, writes changes in adapter order and then persists `Applied`.
  Any write or acknowledgement failure attempts reverse-order compensation with cancellation
  disabled and reports both failures when compensation also fails.
- `RollbackAsync` restores an applied or incomplete journal from the persisted journal, not from
  a caller copy. `RecoverAsync` restores incomplete journals and reports unresolved ones without
  discarding them; terminal `Applied` journals stay active.
- Statuses are `Prepared`, `Applying`, `Applied`, `RollingBack`, `RolledBack` and
  `RollbackFailed`. Recovery is driven by persisted status and original values, not by whether a
  write acknowledgement arrived.

Adapters and stores must honor these boundaries:

- `InMemoryPlatformJournalStore` is a serialization and reference implementation for tests, not a
  crash-durable store. A real implementation needs atomic, durable journal saves and serialization
  of every process that can touch the same resources.
- Backend reads and writes should be idempotent and, where possible, atomic per resource. A crash
  can occur between any two operations; recovery rewrites every journaled original in reverse
  order.
- `TsubasaSharp.Tun.Host` supplies `FilePlatformJournalStore` (exclusive state-directory lock, validated durable atomic journal saves and corrupt-content rejection) and composes this planner for the explicit Windows CLI TUN opt-in. This library does not itself change routes or wire a host; see [the Windows TUN host slice](../../docs/en/windows-tun.md).
- The coordinator does not track resource ownership across transactions. If active transactions
  share a resource, the caller must roll back newest-first or enforce ownership in the adapter.
  An older `Applied` rollback can otherwise overwrite a newer owner. Do not run global recovery
  concurrently with an active apply.
- Nothing in this library runs an operating-system command, changes DNS, installs routes, creates a
  TUN device or captures packets.

## Usage

```csharp
using System.Net;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.FakeIp;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;

var protections = ProtectionPolicy.Create(
    remotePrivateOptIns: [IpPrefix.Parse("10.20.0.0/16")]);
var fakeIp = FakeIpConfiguration.Create([IpPrefix.Parse("198.18.0.0/15")]);
var plan = CapturePlan.Create(
    CaptureConfiguration.Split(IpPrefix.Parse("0.0.0.0/0"), IpPrefix.Parse("::/0")),
    protections,
    fakeIp);

FakeIpTable table = FakeIpTable.Empty(fakeIp)
    .WithMapping(IPAddress.Parse("198.18.0.7"), "Example.COM.");

RouteAssessment virtualFlow = plan.Assess(
    new FlowQuery { Destination = IPAddress.Parse("198.18.0.7"), DestinationPort = 443 },
    table,
    policyMatcher: null);
// virtualFlow.IsCaptured == true, Domain == "example.com", IsFakeIp == true.

RouteAssessment unmapped = plan.Assess(
    new FlowQuery { Destination = IPAddress.Parse("198.18.0.8"), DestinationPort = 443 },
    table);
// unmapped.Disposition == FakeIpMappingMissing.
```

Pass an `IFlowPolicyMatcher` to receive `CapturedFlowFacts` and return `PolicyAttribution`. A `null`
matcher leaves `Policy` null while still reporting `Captured`; a matcher returning null is an error.
Policy actions are data (`Route`, `Direct`, `Block`, `Reject`, `Dns`) and are not executed here.

## Security and boundaries

**Implemented here:** immutable capture planning and explanations, protection and opt-in previews,
IPv4-mapped normalization and CIDR math, IPv4 Fake-IP inversion with fail-closed missing mappings,
a platform-neutral plan, and a simulated transaction/journal coordinator with rollback and recovery
tests.

**Not implemented here:** per-platform backends, privilege handling, native route, DNS or interface
application, packet ingress or egress, reassembly, header handling, packet filtering, NAT, server
gateway behavior, DNS allocation or TTL policy, policy rule matching and real crash or power-loss
durability. These need integration and operating-system validation on Linux, Windows and macOS
before any TUN backend can be considered operational. The test project uses only in-memory doubles;
there is no live packet path.

A separate library, [TsubasaSharp.Tun](../TsubasaSharp.Tun/README.md), supplies a bounded Linux
`/dev/net/tun` device and route-transaction adapter referencing these contracts, alongside a Windows
Wintun TUN device wrapper and a bounded Windows IPv4 NetTCPIP route adapter. That adapter's
mutations are tested only through a fake command runner; a read-only PowerShell snapshot probe
validates real snapshot deserialization only. It does not implement DNS, firewall/WFP, DHCP, IPv6
or adapter lifecycle. It is standalone and not wired into ClientHost, ServerHost or this planning
core; macOS has no native backend. Its live Linux-kernel test is opt-in and was not run. The
planning decisions and transaction contracts in this project remain authoritative.

## Verification and current status

```bash
dotnet test tests/TsubasaSharp.SplitTun.Tests/TsubasaSharp.SplitTun.Tests.csproj
```

Tests cover capture modes and tie-breaking, protection precedence and private opt-in previews,
mapped-address normalization, Fake-IP restoration and missing-mapping refusal, platform plan
generation, transaction ordering, compensation, rollback, recovery and journal error paths. All
backends and stores are in-memory doubles.

## Related documentation

- [TsubasaSharp.Tun](../TsubasaSharp.Tun/README.md) — TUN device implementations and route
  adapters.
- [TsubasaSharp.Policy](../TsubasaSharp.Policy/README.md) — policy evaluation that consumes flow
  facts and attribution.
- [Architecture](../../docs/en/architecture.md) and [documentation index](../../docs/en/index.md).
