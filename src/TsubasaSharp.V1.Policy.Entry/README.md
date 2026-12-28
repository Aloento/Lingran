# TsubasaSharp.V1.Policy.Entry

`TsubasaSharp.V1.Policy.Entry` is a narrow, entry-facing policy point for the existing
`TsubasaSharp.V1.Entry` request seam. `EntryFlowPolicyGate` accepts the same
`EntryFlowRequest` produced for SOCKS5 CONNECT, SOCKS5 UDP ASSOCIATE, and HTTP CONNECT,
turns it into truthful `FlowFacts` without I/O, and evaluates it with the real
`TsubasaSharp.V1.Policy` engine against one compiled immutable snapshot. It contains no
rule engine of its own: first-match ordering, matcher semantics, rule sets, protection
prefixes, built-in set resolution, exit pools, and selector eligibility all come from
`PolicyEvaluator` and the compiled snapshot.

The library is deliberately fail closed. Only a Rule-based `Route` decision with an
eligible, selected policy exit may call the supplied downstream `IEntryFlowDispatcher`.
`Block`, `Reject`, `Direct`, `DNS`, unknown/unsupported facts, missing snapshots, and
invalid targets never call it.

## Status and boundary

This is the first library-level policy gate over the real V1.Entry request types and the
real Policy compiler/evaluator. It is not host, CLI, system-proxy, TUN, or Mesh wiring,
and it does not claim those entry points are integrated. The root solution/filter is
owned by the repository integrator; this project is built directly while isolated.

The gate has no Direct or DNS execution provider. Every engine decision of kind `Direct`
is returned as `DirectUnsupported`, including a `Direct` rule, `ExplicitDirect` mode, and
policy-enabled protection/private default Direct decisions. Every `Dns` rule is
`DnsUnsupported`. Neither is sent to the downstream dispatcher as a fallback or a tunnel
target. `Block` and `Reject` likewise end at the gate. The gate itself performs no DNS
lookup, socket operation, clock read, process inspection, payload sniffing, interface
enumeration, or network probe.

The supplied downstream dispatcher owns any sockets and enforcement of the chosen exit.
The existing `IEntryFlowDispatcher` seam carries only the original request and token, not
an `ExitSelection`. A Route call therefore still passes that original request unchanged.
Integrators that need the downstream hop to honor the selected exit must use the
observed/returned `EntryPolicyEvaluation.Exit` (for example through
`EntryFlowPolicyGateOptions.Observer`) in their own dispatch composition. The gate does
not silently encode an exit selection into a mutated request, and calling the downstream
without honoring the selected exit is not an end-to-end Route implementation.

## Usage

```csharp
using TsubasaSharp.V1.Policy;
using TsubasaSharp.V1.Policy.Entry;

EntryPolicySnapshotProvider snapshots = new();
EntryPolicyPublishResult published = snapshots.Publish(
    document,
    new PolicyCompileOptions { RuleSets = catalog },
    generationId: "release-1");
if (!published.Succeeded)
{
    // The last-good generation, if any, is still active and is reported in ActiveGeneration.
    // Diagnostics explain why the candidate was rejected; fail closed when there is no generation.
}

EntryFlowPolicyGate gate = new(snapshots, downstream, new EntryFlowPolicyGateOptions
{
    EvaluationContext = new PolicyEvaluationContext { Health = observedHealth },
    Observer = evaluation => Console.WriteLine(evaluation.Explain()),
});

EntryPolicyEvaluation preview = gate.Evaluate(request);
IEntryTcpFlow flow = await gate.DispatchTcpAsync(request, cancellationToken);
```

`document` is an ordinary `PolicyDocument`. `catalog` can be any `IRuleSetCatalog`; for the
embedded canonical release use `BuiltinPolicyRuleSetCatalog.OpenDefault()` from
`TsubasaSharp.V1.Policy.RuleSets` (release `v20261227`, 16 sets). This project does not
depend on the rule-set adapter and adds no catalog of its own.

`DispatchTcpAsync` and `DispatchUdpAsync` are the `IEntryFlowDispatcher` implementation.
`Evaluate` is a non-dispatching preview. A non-delegable dispatch throws
`EntryFlowDispatchException` with `EntryFlowFailure.Denied` (or `InvalidTarget` for an
unrepresentable entry target) and never invokes the downstream. A delegable dispatch calls
the matching downstream method exactly once with the original request and token. Downstream
exceptions propagate unchanged. Pre-cancelled tokens short-circuit without evaluation or
dispatch; cancellation after evaluation but before downstream also prevents the call.

## Snapshot generations and reload

`IEntryPolicySnapshotProvider.Current` returns at most one immutable
`EntryPolicyGeneration` bundle: monotonic generation number, explicit `GenerationId`, and
the compiled `CompiledPolicySnapshot` with its SHA-256 `Fingerprint`. The gate reads
`Current` exactly once per evaluation, so facts, the engine decision, selector inputs,
and the reported generation number/id/fingerprint all belong to the same generation.
An in-flight evaluation keeps its pinned snapshot; it is not changed by a later publish.

`EntryPolicySnapshotProvider` wraps the real `PolicyHandler`. Its publish methods serialize
attempts, compile the whole candidate through `PolicyCompiler`, and atomically swap the
bundled generation only after success. A null document, invalid or unsupported rules,
missing terminal MATCH rule, unknown references, bad rule set, selector error, or other
compile-time rejection leaves the previous generation completely active. The failed
result has `Succeeded = false`, the retained `ActiveGeneration` (if any), and diagnostics.
No snapshot at all makes the gate fail closed with `NoSnapshotLoaded`. This provider does
not watch files or poll; the caller/update layer decides when to call `Publish` or
`PublishSnapshot`.

`generationId` is an optional caller label: non-blank, at most 128 characters, no control
characters. If omitted, the id is deterministic: `generation-<number>:<first 16 hex of
the snapshot fingerprint>`. The fingerprint is computed by the Policy compiler from the
compiled semantics and is the value to bind to an external manifest. `GenerationId` is a
label, not a trust signal; the hash is the snapshot identity.

## Truthful facts

The request type already carries the transport, source endpoint, and destination. The gate
maps only those fields and never enriches them:

| EntryFlowRequest input | FlowFacts slot | Origin recorded by the gate |
|---|---|---|
| Domain destination (`TargetKind.Domain`) | `Domain` = `DomainName.TryNormalize` value | `ExplicitRequest`, priority 300, detail `EntryFlowRequest.Destination.Host` |
| Numeric IPv4/IPv6 destination | `DestinationAddress` | `ExplicitRequest`, priority 300 |
| Destination port | `DestinationPort` | `ExplicitRequest`, priority 300 |
| SOCKS5 CONNECT / HTTP CONNECT transport | `Transport.Tcp` | `ExplicitRequest`, priority 300 |
| SOCKS5 UDP ASSOCIATE transport | `Transport.Udp` | `ExplicitRequest`, priority 300 |
| `SourceEndPoint.Address` | `SourceAddress` | `PacketHeader`, priority 100; this is the entry client peer, or the pinned UDP source |
| `SourceEndPoint.Port` | `SourcePort` | `PacketHeader`, priority 100 |

Domain entries do not get a `DestinationAddress`; numeric entries do not get a `Domain`.
Numeric entries are never reinterpreted as host names and domain entries are never
resolved. The domain is normalized with the Policy `DomainName.TryNormalize` rules
(trim, trailing dot, IDN/Punycode, case), not with a new hostname parser. If that
normalization rejects the entry host (for example whitespace or an IP literal carried in
a Domain destination), the result is `InvalidTarget`: the Policy engine is not called,
`Facts` and `Decision` are null, and the gate does not fall back to numeric facts. The
destination supplied in the request remains the actual target; no SNI/Host/HTTP header is
consulted.

`ApplicationProtocol`, `ProcessName`, `PackageName`, `NetworkType`, `WifiSsid`,
`InterfaceName`, `InterfaceAddresses`, and `FakeIpBinding` are always missing in this
slice. `ListenerEndPoint` and the listener context remain on `EntryPolicyEvaluation.Request`
for explanation but have no FlowFacts slot here; no interface address is synthesized from
them. `FactProvenance` lists every one of the 14 FlowFacts slots, including the reason a
slot is missing. `MissingFacts` and `UnknownFactSkips` expose those gaps; missing facts
are skipped by the Policy matcher and are never treated as wildcards or as Direct.

## Outcomes

`EntryPolicyEvaluation.Disposition` is the gate-level enforcement result;
`EntryPolicyEvaluation.Decision` is the unmodified Policy engine decision, including its
ordered rule trace and any exit selection.

| Gate disposition | Engine decision | Downstream call |
|---|---|---|
| `Route` | `Kind == Route`, `UsesPolicyExit`, selected exit with a node | exactly once |
| `Block` | `Block` | never |
| `Reject` | `Reject` | never |
| `DirectUnsupported` | `Direct` (rule, ExplicitDirect mode, or protection/private default) | never |
| `DnsUnsupported` | `Dns` | never |
| `FailClosed` | `FailClosed` (missing snapshot, no terminal match, unsupported matcher, no eligible exit, ...) | never |
| `InvalidTarget` | not evaluated | never |

Only `CanDelegate == true` (that is, `Disposition == Route`) reaches the downstream. A
`Route` decision without a selected policy exit is forced to `FailClosed`. The Policy
engine itself enforces first-match order, default route policies, exit-pool membership,
and selector eligibility. For example, Auto with no caller-supplied health observations
fails closed with `NoEligibleExit`; the gate never chooses an exit or fabricates health.

## Explanation and state

`EntryPolicyEvaluation` exposes `Request`, the pinned `ActiveGeneration`/`Snapshot`, the
gate `Disposition` and `Reason`, the truthful `Facts`, `FactProvenance`, `MissingFacts`,
the engine `Decision`, `Exit`/`Failure`, `SkippedRules` (both `SkippedUnknown` and
`SkippedNotMatched`), and `UnknownFactSkips`. `Explain()` includes the request shape,
generation number/id/fingerprint, the engine's deterministic explanation, ordered failed
and skipped rules, and each missing fact's reason. `Explain()` includes the host from the
request: treat it as per-flow sensitive output and do not persist it by default.

An optional `Observer` runs once for each dispatch evaluation, including denied ones
and before any downstream dispatch. An observer exception propagates and prevents the
downstream call. The observer must be thread-safe; the gate retains no per-flow history.

`Counters` is a fixed-size snapshot of nine saturating `long` counters: evaluations, the
seven dispositions, and downstream dispatch attempts. No counter includes a domain or
other per-flow key, and no mutable global state is used. `Evaluate` increments the
evaluation/disposition counters; dispatch uses the same path and adds a downstream
attempt only when it is about to call the supplied dispatcher.

## Tests and current evidence

```text
dotnet test tests/TsubasaSharp.V1.Policy.Entry.Tests/TsubasaSharp.V1.Policy.Entry.Tests.csproj
```

`tests/TsubasaSharp.V1.Policy.Entry.Tests` uses the real Policy compiler/evaluator and
the real embedded rule-set catalog. It covers explicit Block/Route/Reject/default-route
policies, first-match, a real `v20261227` `airlane-private` lookup over a domain and an IP
literal, missing/unknown facts, Direct/Dns denials, built-in platform protection Direct
denial, unsupported rule-set matchers, invalid domain targets, both dispatch directions
and all three entry protocols, selector health/empty-eligibility, atomic last-good reload,
concurrent readers, generation id/hash binding, observer failures, cancellation, and
counters. All flow targets in tests are reserved example domains or documentation/loopback
addresses. There is no host/CLI integration test because this slice does not wire those
layers.
