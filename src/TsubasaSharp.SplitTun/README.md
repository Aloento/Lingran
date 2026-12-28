# Split TUN planning core

This is an independent, BCL-only library for answering two questions without changing a host:

1. **Capture:** would this destination enter the TUN interface, stay on the physical path because it is protected or outside the configured capture scope, or fail because a virtual address has no live mapping?
2. **Policy attribution:** if, and only if, the destination is captured, what does a supplied policy matcher say about the flow?

It is a deterministic planning and explanation layer. It does not create a tunnel, change routes, configure DNS, read packets, allocate Fake-IP addresses, resolve domains, or implement a rule engine. No operating-system command or network access is performed by the library.

## Concepts

### Capture is not policy

`CapturePlan.Assess` is the entry point. It returns a `RouteAssessment` with one of four dispositions:

| Disposition | Meaning |
| --- | --- |
| `Captured` | The destination is inside the effective TUN capture routes. Only now can `IFlowPolicyMatcher.Match` run. |
| `ProtectionBypass` | A protection rule (or a private default that was not explicitly opted in) keeps the destination out of TUN. `MatchedProtection` names the rule. |
| `NotCapturedByScope` | The destination is outside the configured capture routes. This is **not** a policy verdict of Direct, and the policy matcher is not called. |
| `FakeIpMappingMissing` | The destination is in a configured Fake-IP prefix but the supplied table has no live mapping. This is an explicit fail-closed result. |

`RouteAssessment.Trace` records ingress normalization, Fake-IP inversion, protection matching, capture matching, and optional policy attribution. `Reason` is a human-readable summary. Facts passed to policy include the target domain (explicit or restored from Fake-IP), the normalized destination (the virtual IPv4 address for Fake-IP), source, port, protocol, domain origin, the matched capture rule, and any applied private opt-in.

### Capture modes and the omitted default

`CaptureConfiguration` distinguishes "omitted" from "explicitly empty":

- `CaptureConfiguration.Default` / `Mode = Default` with `IncludedRoutes == null`: dual-stack default capture. Its raw rules are IPv4 `0.0.0.0/0` and the IPv6 halves `::/1` plus `8000::/1`. `UsesIpv6HalfDefault` is true and the half-default is visible in `DefaultIpv6HalfRoutes`. Coalesced semantic coverage is still all IPv6 (`HasFullIpv6Route`, `IsDualStackDefault`).
- `CaptureConfiguration.FullTunnel`: explicit dual-stack full tunnel using `0.0.0.0/0` and `::/0`. A non-null include list is rejected, including an empty one.
- `CaptureConfiguration.Split(prefixes...)`: captures only the explicit prefixes. There is no implicit IPv6 addition.
- `CaptureConfiguration.SplitEmpty`: an explicit split list with no entries; captures nothing.

The mode also rejects an omitted include list in split mode and an unexpected include list in default or full mode. `PlannedCapture.RouteRules` preserves rule provenance and order; `ConfiguredRoutes`, `EffectivePrivateOptInRoutes`, and `EffectiveRoutes` expose canonical coalesced coverage. The most specific matching route rule wins; ties keep the lowest rule order.

### Protection floor and private opt-in

`ProtectionPolicy` is mandatory and separate from policy rules. The base protection covers loopback, unspecified addresses, link-local addresses, limited broadcast, IPv4/IPv6 multicast, DHCP, DHCPv6, NDP, mDNS, SSDP, and LLMNR. Additional inputs add:

- `remotePrivateOptIns`: only prefixes entirely inside the private default set may be opted in. The default private set is RFC 1918, IPv4 CGNAT (`100.64.0.0/10`), and IPv6 ULA (`fc00::/7`). These private ranges bypass capture unless explicitly opted in.
- `relayEndpoints`: configured local proxy/relay endpoints; these always bypass capture and outrank a host route of equal length.
- `localInterfaces`: local host addresses plus the IPv4 directed broadcast of each supplied subnet.
- `platformReservedPrefixes`: caller-supplied operating-system or local-management reserved ranges; these are never captured.

Protection matching prefers the longest prefix, then the highest priority, then the rule identifier. Relay endpoints have priority 2000, platform-reserved prefixes 1800, local hosts 900, and subnet broadcast 700. Protected prefixes are subtracted from effective capture routes and cannot be opted in. `PrivateOptInPreview` reports requested, effective, still-bypassed, and excluded prefixes, with address counts, before any platform change is made.

Centrally, IPv4-mapped IPv6 inputs are normalized to IPv4 before matching. CIDR canonicalization, containment, coalescing, subtraction, and address counts are handled by `IpPrefixMath`.

### Fake-IP is virtual, not private

Fake-IP is disabled unless the caller supplies IPv4 prefixes with `FakeIpConfiguration.Create`; there is no implicit platform-wide prefix and IPv6 Fake-IP is rejected. Configured Fake-IP prefixes must be fully covered by effective capture routes, otherwise plan creation fails. This keeps virtual addresses out of the physical path.

In `Assess`, a destination inside a configured Fake-IP prefix is inverted before protection or capture decisions:

- With a mapping, the restored normalized domain overrides any explicitly supplied `Domain`. `DomainOrigin` is `FakeIpMapping`, `IsFakeIp` is true, and `Destination` / `FakeIpVirtualAddress` retain the virtual IPv4 address for IP facts while `Domain` carries the restored name.
- With no mapping (unknown, expired, released, or belonging to another snapshot), the result is `FakeIpMappingMissing` with no policy verdict and no protection-bypass fallback. Even a private CIDR overlapping the virtual prefix cannot turn an unmapped Fake-IP into a direct private destination.
- `FakeIpTable` is an immutable single-session snapshot passed to each assessment. This library has no TTL timer or allocator; the runtime must supply the current snapshot and enforce session/expiry/count policy. Table and plan prefix sets must match.

## Example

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

Pass an `IFlowPolicyMatcher` to receive `CapturedFlowFacts` and return `PolicyAttribution`. A `null` matcher leaves `Policy` null while still reporting `Captured`; a matcher returning null is an error. Policy actions are data (`Route`, `Direct`, `Block`, `Reject`, `Dns`) and are not executed here.

## Platform boundary and transactions

`PlatformTunPlan.Create(CapturePlan, TunInterfaceRequest)` turns a plan into explicit capture and bypass route requirements. It records interface intent (name, optional addresses, MTU) but does not create the interface. The adapter is responsible for realizing bypass rules even when capture is a default route, selecting native mechanisms, checking for address/route conflicts, and mapping resource keys to the operating system.

`ITunPlatformBackend` supplies the adapter contract: prepare a desired `PlatformChangeSet`, read a current value, and write a new value or remove it (`null`). `PlatformTunTransactionManager` coordinates prepare/apply/rollback/recovery over an `IPlatformJournalStore`:

- `PrepareAsync` reads and journals original values without writing the platform.
- `ApplyAsync` persists `Applying`, writes changes in adapter order, then persists `Applied`. Any write or acknowledgement failure attempts reverse-order compensation with cancellation disabled and reports both failures if compensation fails.
- `RollbackAsync` restores an applied or incomplete journal, using the store snapshot rather than a caller copy. `RecoverAsync` restores incomplete journals and reports unresolved ones without discarding them; terminal `Applied` journals stay active.
- Statuses are `Prepared`, `Applying`, `Applied`, `RollingBack`, `RolledBack`, and `RollbackFailed`. Recovery works from persisted status and original values, not from whether a write acknowledgement arrived.

Boundaries the adapter must honor:

- `InMemoryPlatformJournalStore` is a serialization/reference implementation for tests, not a crash-durable store. A real adapter/store must make journal saves atomic and durable and serialize all processes that can touch the same resources.
- Backend reads/writes should be idempotent and ideally atomic per resource. A crash can occur between any two operations; recovery rewrites every journaled original in reverse order.
- This coordinator does not track resource ownership across transactions. If multiple active transactions touch the same resource, the caller must roll back newest-first or enforce ownership in the adapter. An older `Applied` rollback can otherwise overwrite a newer owner. Do not run a global recovery concurrently with an active apply.
- Nothing here runs an operating-system command, changes DNS, installs routes, creates a TUN device, or captures packets.

## Scope and validation status

Implemented here: immutable capture planning and explanations, protection and opt-in previews, IPv4-mapped normalization and CIDR math, IPv4 Fake-IP inversion with fail-closed missing mappings, a platform-neutral plan, and a simulated transaction/journal coordinator with rollback and recovery tests. The test project uses only in-memory doubles.

Not implemented here: per-platform backends, privilege handling, native route/DNS/interface application, packet ingress/egress, reassembly, header handling, packet filtering, NAT, server gateway behavior, DNS allocation/TTL policy, policy rule matching, and real crash/power-loss durability. These require integration and real operating-system validation on Linux, Windows, and macOS before a TUN backend can be considered operational.

A separate library, [TsubasaSharp.Tun](../TsubasaSharp.Tun/README.md), supplies a bounded Linux `/dev/net/tun` device and a route-transaction adapter against these contracts, plus a Windows Wintun TUN device wrapper and a bounded Windows IPv4 NetTCPIP route-transaction adapter. The Windows adapter's mutations are tested only through a fake command runner; a read-only PowerShell snapshot probe validated real snapshot deserialization only. It does not implement DNS, firewall/WFP, DHCP, IPv6 or adapter lifecycle. It is standalone and not wired into ClientHost, ServerHost or this planning core, and macOS has no native backend. Its live Linux-kernel test is opt-in and was not run here; no live TUN data path is claimed. The planning decisions and transaction contracts in this project remain authoritative.
