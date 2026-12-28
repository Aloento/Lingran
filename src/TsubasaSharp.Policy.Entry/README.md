# TsubasaSharp.Policy.Entry

**The entry-facing policy gate: truthful request facts in, one fail-closed disposition out.**

`TsubasaSharp.Policy.Entry` connects the `TsubasaSharp.Entry` request seam to the real `TsubasaSharp.Policy` engine. It accepts the same `EntryFlowRequest` produced for SOCKS5 `CONNECT`, SOCKS5 `UDP ASSOCIATE`, and HTTP `CONNECT`, turns it into truthful `FlowFacts` without I/O, evaluates it against one compiled immutable snapshot, and delegates to the downstream entry dispatcher only for a fully eligible `Route` decision.

It contains no rule engine of its own: first-match ordering, matcher semantics, rule sets, protection prefixes, built-in set resolution, exit pools, and selector eligibility all come from `PolicyEvaluator` and the compiled snapshot.

## Overview

| | |
| --- | --- |
| **Input** | `EntryFlowRequest` — original entry facts and destination |
| **Output** | `EntryPolicyEvaluation` and dispatch via `IEntryFlowDispatcher` |
| **Snapshot source** | Injected `IEntryPolicySnapshotProvider`; the bundled provider wraps `PolicyHandler` |
| **Delegates only when** | Engine decision is `Route` with an eligible, selected policy exit |
| **Side effects** | None in evaluation; a delegable dispatch calls the downstream exactly once |

## Capabilities

- **One compiled snapshot per evaluation.** Facts, rule trace, selector inputs, exit selection, and reported generation all belong to the same pinned generation.
- **Atomic last-good publication.** Candidate compilation either becomes the active generation or leaves the last-good generation untouched; failed results carry diagnostics.
- **Truthful fact mapping.** Only facts actually present on the request are populated, each with provenance. Missing facts remain missing and are never treated as wildcards.
- **Explicit disposition.** `Route`, `Block`, `Reject`, `DirectUnsupported`, `DnsUnsupported`, `FailClosed`, and `InvalidTarget` are distinct gate outcomes.
- **Non-dispatching preview.** `Evaluate` gives the same analysis without calling the downstream.
- **Fixed telemetry.** Counters cover evaluations, dispositions, and downstream attempts without per-flow keys.

## Usage

```csharp
using TsubasaSharp.Policy;
using TsubasaSharp.Policy.Entry;

EntryPolicySnapshotProvider snapshots = new();
EntryPolicyPublishResult published = snapshots.Publish(
    document,
    new PolicyCompileOptions { RuleSets = catalog },
    generationId: "release-1");
if (!published.Succeeded)
{
    // The last-good generation, if any, stays active (see ActiveGeneration).
    // Diagnostics explain the rejected candidate. No generation means fail closed.
}

EntryFlowPolicyGate gate = new(snapshots, downstream, new EntryFlowPolicyGateOptions
{
    EvaluationContext = new PolicyEvaluationContext { Health = observedHealth },
    Observer = evaluation => Console.WriteLine(evaluation.Explain()),
});

EntryPolicyEvaluation preview = gate.Evaluate(request);
IEntryTcpFlow flow = await gate.DispatchTcpAsync(request, cancellationToken);
```

`document` is an ordinary `PolicyDocument`. `catalog` can be any `IRuleSetCatalog`; for the embedded canonical release use `BuiltinPolicyRuleSetCatalog.OpenDefault()` from [TsubasaSharp.Policy.RuleSets](../TsubasaSharp.Policy.RuleSets/README.md) (release `v20261227`, 16 sets). This project does not depend on the rule-set adapter and adds no catalog of its own.

`DispatchTcpAsync` and `DispatchUdpAsync` implement `IEntryFlowDispatcher`. `Evaluate` is a non-dispatching preview. A non-delegable dispatch throws `EntryFlowDispatchException` with `EntryFlowFailure.Denied` (or `InvalidTarget` for an unrepresentable entry target) and never invokes the downstream. A delegable dispatch calls the matching downstream method exactly once with the original request and token. Downstream exceptions propagate unchanged. Pre-cancelled tokens short-circuit without evaluation or dispatch; cancellation after evaluation but before downstream also prevents the call.

## Snapshot generations and reload

`IEntryPolicySnapshotProvider.Current` returns at most one immutable `EntryPolicyGeneration` bundle: a monotonic generation number, an explicit `GenerationId`, and the compiled `CompiledPolicySnapshot` with its SHA-256 `Fingerprint`. The gate reads `Current` exactly once per evaluation. An in-flight evaluation keeps its pinned snapshot and is not changed by a later publish.

`EntryPolicySnapshotProvider` wraps the real `PolicyHandler`. Its publish methods serialize attempts, compile the whole candidate through `PolicyCompiler`, and atomically swap the bundled generation only after success. A null document, invalid or unsupported rules, missing terminal MATCH rule, unknown references, bad rule set, selector error, or other compile-time rejection leaves the previous generation completely active. The failed result has `Succeeded = false`, the retained `ActiveGeneration` (if any), and diagnostics. With no snapshot at all, the gate fails closed with `NoSnapshotLoaded`. This provider does not watch files or poll; the caller/update layer decides when to call `Publish` or `PublishSnapshot`.

`generationId` is an optional caller label: non-blank, at most 128 characters, no control characters. If omitted, the id is deterministic: `generation-<number>:<first 16 hex of the snapshot fingerprint>`. The fingerprint is computed by the Policy compiler from compiled semantics and is the value to bind to an external manifest. `GenerationId` is a label, not a trust signal; the hash is the snapshot identity.

## Truthful facts

The request already carries the transport, source endpoint, and destination. The gate maps only those fields and never enriches them:

| `EntryFlowRequest` input | `FlowFacts` slot | Provenance recorded by the gate |
| --- | --- | --- |
| Domain destination (`TargetKind.Domain`) | `Domain` = `DomainName.TryNormalize` value | `ExplicitRequest`, priority 300, detail `EntryFlowRequest.Destination.Host` |
| Numeric IPv4/IPv6 destination | `DestinationAddress` | `ExplicitRequest`, priority 300 |
| Destination port | `DestinationPort` | `ExplicitRequest`, priority 300 |
| SOCKS5 CONNECT / HTTP CONNECT | `Transport.Tcp` | `ExplicitRequest`, priority 300 |
| SOCKS5 UDP ASSOCIATE | `Transport.Udp` | `ExplicitRequest`, priority 300 |
| `SourceEndPoint.Address` | `SourceAddress` | `PacketHeader`, priority 100 (entry client peer or pinned UDP source) |
| `SourceEndPoint.Port` | `SourcePort` | `PacketHeader`, priority 100 |

Domain entries do not get a `DestinationAddress`; numeric entries do not get a `Domain`. Numeric entries are never reinterpreted as host names, and domains are never resolved. The domain is normalized with `DomainName.TryNormalize` (trim, trailing dot, IDN/Punycode, case), not with a new hostname parser. If normalization rejects the entry host — for example whitespace, or an IP literal carried in a Domain destination — the result is `InvalidTarget`: the Policy engine is not called, `Facts` and `Decision` are null, and there is no fallback to numeric facts. The destination supplied in the request remains the actual target; no SNI, Host header, or HTTP header is consulted.

`ApplicationProtocol`, `ProcessName`, `PackageName`, `NetworkType`, `WifiSsid`, `InterfaceName`, `InterfaceAddresses`, and `FakeIpBinding` are always missing from this adapter's fact model. `ListenerEndPoint` and listener context remain on `EntryPolicyEvaluation.Request` for explanation but have no `FlowFacts` slot here; no interface address is synthesized from them. `FactProvenance` lists every one of the 14 `FlowFacts` slots, including the reason a slot is missing. `MissingFacts` and `UnknownFactSkips` expose those gaps. The Policy matcher skips a rule when a fact is missing; it never treats it as a wildcard or as Direct.

## Outcomes and explanation

`EntryPolicyEvaluation.Disposition` is the gate-level enforcement result; `Decision` is the unmodified Policy engine decision, including ordered rule trace and exit selection.

| Gate disposition | Engine decision | Downstream call |
| --- | --- | --- |
| `Route` | `Kind == Route`, `UsesPolicyExit`, selected exit with a node | Exactly once |
| `Block` | `Block` | Never |
| `Reject` | `Reject` | Never |
| `DirectUnsupported` | `Direct` — rule, `ExplicitDirect` mode, or protection/private default | Never |
| `DnsUnsupported` | `Dns` | Never |
| `FailClosed` | `FailClosed` — missing snapshot, no terminal match, unsupported matcher, no eligible exit, … | Never |
| `InvalidTarget` | Not evaluated | Never |

Only `CanDelegate == true` (that is, `Disposition == Route`) reaches the downstream. A `Route` decision without a selected policy exit is forced to `FailClosed`. The Policy engine itself enforces first-match order, default route policies, exit-pool membership, and selector eligibility. For example, `Auto` with no caller-supplied health observations fails closed with `NoEligibleExit`; the gate never chooses an exit or fabricates health.

`EntryPolicyEvaluation` exposes `Request`, the pinned `ActiveGeneration` and `Snapshot`, `Disposition`, `Reason`, `Facts`, `FactProvenance`, `MissingFacts`, `Decision`, `Exit`, `Failure`, `SkippedRules` (`SkippedUnknown` and `SkippedNotMatched`), and `UnknownFactSkips`. `Explain()` includes the request shape, generation number/id/fingerprint, deterministic engine explanation, ordered failed and skipped rules, and each missing fact's reason. `Explain()` includes the host from the request: treat it as per-flow sensitive output and do not persist it by default.

An optional `Observer` runs once for each dispatch evaluation, including denied ones and before any downstream dispatch. An observer exception propagates and prevents the downstream call. Observers must be thread-safe; the gate retains no per-flow history. `Counters` is a fixed snapshot of nine saturating `long` counters: evaluations, the seven dispositions, and downstream dispatch attempts. No counter includes a domain or other per-flow key, and no mutable global state is used. `Evaluate` increments evaluation and disposition counters; dispatch uses the same path and adds a downstream attempt only when it is about to call the supplied dispatcher.

## The selected exit is not encoded into the request

The downstream dispatcher owns any sockets and enforcement of the chosen exit. The existing `IEntryFlowDispatcher` seam carries only the original request and token, not an `ExitSelection`. A `Route` call therefore passes the original request unchanged. Integrators that need the downstream hop to honor the selected exit must use the observed or returned `EntryPolicyEvaluation.Exit` — for example through `EntryFlowPolicyGateOptions.Observer` — in their own dispatch composition. The gate does not silently encode an exit selection into a mutated request, and calling the downstream without honoring the selected exit is not an end-to-end Route implementation.

## Security and boundaries

- **Fail closed.** `Block`, `Reject`, `Direct`, `Dns`, unknown or missing facts, absent snapshots, invalid targets, and unsupported matchers never call the downstream. There is no Direct or DNS execution provider: every `Direct` engine decision is `DirectUnsupported` and every `Dns` rule is `DnsUnsupported`; neither is sent as a fallback or tunnel target.
- **No I/O in the gate.** It performs no DNS lookup, socket operation, clock read, process inspection, payload sniffing, interface enumeration, or network probe. The supplied snapshot provider and observer are caller-owned code.
- **One snapshot, one decision.** An evaluation never mixes snapshots across a publish. A missing snapshot is `FailClosed`; no partial state is used.
- **Narrow adapter only.** This library is not host, CLI, system-proxy, TUN, or Mesh wiring; those integrations are separate.
- **Sensitive explanation.** `Explain()` contains the requested host. Logs, metrics, and counters must not add per-flow keys; follow the privacy guidance in the [security model](../../docs/en/security.md).

## Verification and current status

```bash
dotnet test tests/TsubasaSharp.Policy.Entry.Tests/TsubasaSharp.Policy.Entry.Tests.csproj -c Release --nologo
```

Tests use the real Policy compiler/evaluator and the real embedded rule-set catalog. They cover explicit Block/Route/Reject/default-route policies, first-match order, a real `v20261227` `airlane-private` lookup over a domain and an IP literal, missing/unknown facts, Direct/Dns denials, built-in protection Direct denial, unsupported rule-set matchers, invalid domain targets, both dispatch directions and all three entry protocols, selector health and empty eligibility, atomic last-good reload, concurrent readers, generation id/hash binding, observer failures, cancellation, and counters. Flow targets are reserved example domains or documentation/loopback addresses. There is no host/CLI integration test because this package does not wire those layers.

## Related documentation

- [TsubasaSharp.Policy](../TsubasaSharp.Policy/README.md) — rule evaluation, protection prefixes, and selectors.
- [TsubasaSharp.Policy.RuleSets](../TsubasaSharp.Policy.RuleSets/README.md) — the rule-set catalog adapter.
- [TsubasaSharp.Entry](../TsubasaSharp.Entry/README.md) — request types and the dispatcher seam.
- [TsubasaSharp.ClientHost](../TsubasaSharp.ClientHost/README.md) — a separate runtime composition.
