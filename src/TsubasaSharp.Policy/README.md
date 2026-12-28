# TsubasaSharp.Policy

**A pure, deterministic policy engine for TsubasaSharp flow decisions.**

`TsubasaSharp.Policy` compiles declarative rules, matchers, route policies, and exit pools into an immutable snapshot. It evaluates caller-supplied flow facts without DNS, sockets, clock access, file I/O, or network I/O. It is a policy component, not a proxy, packet filter, resolver, health prober, or TS1 transport.

## Overview

A `Route` decision selects an exit node from a caller-declared pool; it does not connect. The host must carry the flow to that node over TS1 only and enforce the returned policy. The evaluator does not discover nodes or probe health. It is used by the bounded [TsubasaSharp.ClientHost](../TsubasaSharp.ClientHost/README.md) data path and by the fail-closed [TsubasaSharp.Policy.Entry](../TsubasaSharp.Policy.Entry/README.md) adapter; general network enforcement remains outside this library.

## Capabilities

- Immutable, versioned compiled snapshots with a SHA-256 semantic fingerprint and atomic, last-good publication.
- Four logical layers: flow facts, a control action, ordered rules and matchers, and route selection from an exit pool.
- Three-valued matcher logic where missing or ambiguous facts skip a rule instead of matching broadly.
- Built-in protection for platform ranges, local addresses, private ranges, and caller-supplied Fake-IP bindings.
- Five selectors: Auto, Smart, Manual, Failover, and weighted LoadBalance with caller-owned sticky state.
- Deterministic explanation, offline simulation, and optional thread-safe statistics.

## How it works

### The four-layer model

| Layer | Types | Responsibility |
| --- | --- | --- |
| 1. Facts | `FlowFacts`, `FlowFactsBuilder`, `DomainEvidence`, `FakeIpBinding`, `FactOrigin` | Describe the observed flow and the provenance of each fact. A fact may be absent. |
| 2. Control action | `PolicyActionDefinition`, `PolicyActionKind` | Decide what the host must do: `Direct`, `Block`, `Reject`, `Dns`, or `Route`. |
| 3. Ordered rules | `PolicyRuleDefinition`, `MatcherDefinition`, `PolicyMatcher` | Evaluate conditions against facts. The first match is final; only the last unconditional `MATCH` is terminal fallback. |
| 4. Route selection | `RoutePolicyDefinition`, `ExitPoolDefinition`, `ExitSelectorDefinition`, `ExitSelection` | After a `Route` match, select an eligible node from the named pool. |

`Block`, `Reject`, `Direct`, and `Dns` never enter the exit selector. `PermitsDirectEgress` is true only for an actual `Direct` decision. `Route` means a selected policy exit, never permission to fall back locally.

### Actions

- **`Direct`** — explicit local egress. It can come from a matched explicit rule, a terminal decision in `ExplicitDirect` mode, or built-in protection. It is not a fallback for unavailable exits or matcher failures.
- **`Block`** — local refusal, for example a TCP reset or ICMP administratively prohibited selected by the host. No outbound flow.
- **`Reject`** — silent drop. No outbound flow.
- **`Dns`** — selects an opaque named DNS behaviour or result-handling policy by `TargetId`. The library does not resolve names or send DNS messages; the host enforces this, and a later connection still goes through policy.
- **`Route`** — names a route policy. Its selector must produce a healthy or eligible exit, or evaluation fails closed.

### Flow facts and provenance

`FlowFacts` is immutable. `FlowFactsBuilder` can supply an explicit request domain, resolved L3 domain, domain hints, IPv4 or IPv6 source and destination addresses, source and destination ports, transport, application protocol, process or package, network type, Wi-Fi SSID, interface name, interface addresses, and a Fake-IP binding. All may be missing.

`FactOrigin` carries a `FactSource`, priority, and optional detail; `FlowFact<T>` retains whether a value exists and where it came from. Domain evidence priority is: explicit request 300, Fake-IP allocation 260, TLS SNI 240, HTTP Host 230, resolved L3 200, history hint 100. If the highest present priority disagrees, the effective domain is ambiguous and reported as unknown; lower-priority evidence never overwrites higher-trust evidence. History is only a hint, never proof of identity. A resolved domain is metadata for domain matchers; destination IP matchers still inspect the actual destination address.

Other fact priorities default to explicit request 300, resolved L3 200, and remaining sources 100, as defined by `PolicyFactPriorities`. The core consumes supplied values only; it never performs reverse lookup, DNS, packet capture, or OS queries.

### Matching and three-valued logic

- Conditions include nested `And`, `Or`, and `Not`; domain exact, suffix, keyword, and regex; destination, source, and interface CIDR; port ranges; transport; application protocol; network type; process; package; Wi-Fi SSID; interface name; and rule-set references. Empty `And` or `Or` operands are compile errors. There are no implicit wildcards.
- A true match is required. `False` skips a rule (`skipped:not-matched`); a missing or ambiguous fact produces `Unknown` and skips it (`skipped:unknown-or-missing-fact`). `Not(Unknown)` stays `Unknown`; `And` and `Or` use three-valued semantics. `PolicyDecision.Trace` records each rule outcome and matcher-tree reason, including missing facts.
- `MATCH` is the `AllMatcherDefinition` created by `PolicyMatcher.MatchAll()`. In a rule-based policy it must be the final rule and the only `MATCH`; otherwise compilation fails. If evaluation reaches the end without a decision, it returns `FailClosed`, never `Direct`.
- Domain normalization is case-insensitive, strips the trailing root dot, and applies BCL IDN mapping to ASCII or Punycode. Suffix matching respects label boundaries, including a leading-dot suffix form; a bare suffix does not match an unrelated label that merely ends with the same characters. Exact matching compares the complete normalized name. Keyword is an ordinal substring match on the normalized name. Regex uses `RegexOptions.NonBacktracking` with case-insensitive culture-invariant matching; unsupported or invalid patterns fail compilation. A platform-reported regex timeout is a matcher error and fails closed.
- IPv4 and IPv6 CIDRs honor prefix and network boundaries. IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is canonicalized before matching. Invalid prefixes, port ranges outside `0-65535`, a start greater than an end, and invalid enum values are compile errors.

### Protection, private defaults, and Fake-IP

Protection is evaluated before ordinary rules and cannot be overridden by a rule, rule set, or selector.

- **Platform-protected ranges are direct-only:** `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `fe80::/10`, `ff00::/8`.
- A flow is also direct-only when the destination equals the source or any supplied local interface address.
- **Private/default-direct ranges** are `10.0.0.0/8`, `100.64.0.0/10`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`. `GlobalProxy` and `ExplicitDirect` keep these direct. `RuleBased` lets an explicit earlier rule route them, while the terminal `MATCH` applies private-default Direct behaviour. They are never sent to an exit by implicit fallback.
- Additional protected or private prefixes may be supplied in `PolicyCompileOptions`; they extend the defaults and are validated at compile time.
- **Fake-IP** uses `198.18.0.0/15`. A destination in that range requires an Active, caller-supplied `FakeIpBinding` matching the destination. Missing, expired (`Expired`), other-session (`ForeignSession`), or mismatched bindings fail closed with distinct Fake-IP failure kinds. A valid binding contributes its target domain as Fake-IP-allocation evidence while destination-IP rules still see the observed virtual address.

### Policy modes

`PolicyMode.RuleBased` is the normal ordered mode and requires a terminal `MATCH` and at least one rule. `PolicyMode.GlobalProxy` forbids explicit rules and requires `GlobalRoutePolicyId` naming a compiled route policy; it synthesizes the terminal `mode:global` Route rule. It still cannot override platform or local protection and does not select Direct for unavailable exits. `PolicyMode.ExplicitDirect` forbids rules and a global route policy, permanently warns `ExplicitDirectModeActive`, and synthesizes `mode:direct` as an explicit direct policy. Protected ranges remain protected, and a missing snapshot still fails closed.

### Route policies and exit selection

A `RoutePolicyDefinition` names a pool and a selector. Pools contain unique node IDs with finite weights in `[1e-6, 1e9]`, defaulting to `1.0`. All route and exit references are validated at compile time; an unknown pool, missing ID, empty pool, unknown manual node, or invalid selector prevents publication.

| Selector | Eligibility and behaviour | Unknown or unhealthy handling |
| --- | --- | --- |
| `ExitSelector.Auto()` | Only externally `Healthy` nodes. Prefer measured latency ascending; unmeasured latency sorts last; ties keep pool order. | Unknown is ineligible. A healthy node with unknown latency can win only after measured healthy nodes and adds `UnknownLatencyOrderedLast`. |
| `ExitSelector.Smart(weights)` | `Healthy` or `Degraded` nodes are eligible. Score is a weighted normalized sum: health (Healthy 1.0, Degraded 0.5), latency (best eligible measured latency divided by this node's latency, clamped to 0..1), and supplied success rate. Weights are `Health`, `Latency`, `SuccessRate`; each must be finite and non-negative, and their sum positive and finite. Highest score wins; exact ties keep pool order. | Unknown and Unhealthy are ineligible. Missing latency or success rate scores zero for that term and emits `MissingMeasurementsScoredZero` when the term has nonzero weight. A low score is computed from supplied observations, never a hidden probe. |
| `ExitSelector.Manual(nodeId)` | Always targets the named pool member. A Healthy target selects normally. | A non-Healthy target emits `ManualExitNotHealthy` and returns `ManualConfirmationRequired` with no exit unless the caller explicitly sets `ManualUnhealthyConfirmed = true`. The warning remains after confirmation. |
| `ExitSelector.Failover()` | First `Healthy` node in declared pool order. | Unknown, Degraded, and Unhealthy are skipped; none healthy fails closed (`NoEligibleExit`). |
| `ExitSelector.LoadBalance(StickyScope.Target)` | Weighted assignment among `Healthy` nodes. Uses a deterministic FNV-1a hash of the route/sticky key modulo integer weight units (`weight * 1_000_000`, rounded away from zero); storage is a caller-supplied side table. | Only Healthy nodes are eligible. Existing sticky affinity is reused while the node stays Healthy; if it becomes ineligible, reassignment emits `StickyAffinityReassigned`. None healthy fails closed. |

Health is an external `ExitHealthSnapshot` of `ExitObservation` samples: node, `Unknown|Healthy|Degraded|Unhealthy`, optional latency and success rate, and observation time. Missing observations are `Unknown`; no measurement is invented. If both `PolicyEvaluationContext.EvaluationTime` and `MaxObservationAge` are set, stale or untimestamped samples are downgraded to `Unknown` with `ObservationStale`; otherwise the caller owns freshness. The evaluator does not read the system clock.

Load-balance keys are `{routePolicyId}|target:{domain or normalized IP}` for `Target` scope, or `{routePolicyId}|flow:{StickyKey}` for `Flow` scope. Target scope requires a destination identity and Flow scope a non-empty `StickyKey`; missing inputs fail closed with `StickyTargetMissing` or `StickyKeyMissing`. Supply a shared `ExitStickyState` in the evaluation context for real affinity; omitting it fails closed with `StickyStateMissing`. A missing previous mapping on a healthy pool is simply a new deterministic assignment, so the same target or flow sticks to the same eligible node rather than randomly switching an established login session. `PolicySimulator` isolates sticky state by default so simulation never mutates the live table. The host is responsible for creating a fresh flow key or session boundary when a new connection should be load-balanced.

`ExitSelection` exposes `Status`, `SelectedNodeId`, a selected score where applicable, the sticky key, per-candidate `ExitCandidateAssessment` (eligibility, health, reason, sticky-preserved flag, weight, supplied latency/success/time), and warnings. `PolicyDecision.Exit` is present only for `Route`. Failure to select is a `FailClosed` decision with an explicit `PolicyFailureKind`: missing route policy, unknown or empty pool, invalid selector, no eligible exit, unknown node, sticky input problems, and so on.

## Usage

```csharp
using TsubasaSharp.Policy;

var document = new PolicyDocument
{
    Id = "desktop-default",
    Rules =
    [
        // First matching rule wins. Missing domain evidence makes this rule skip, not match.
        new(PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Route("via-exit"), Id = "api-to-exit"),
        new(PolicyMatcher.DomainExact("blocked.example"), PolicyActionDefinition.Block(), Id = "block"),
        // Explicit, unique, final catch-all. It must choose an action; it is not a direct fallback.
        new(PolicyMatcher.MatchAll(), PolicyActionDefinition.Reject(), Id = "terminal-match"),
    ],
    ExitPools =
    [
        new ExitPoolDefinition("main-pool", [new("node-a", "Primary"), new("node-b", "Backup")]),
    ],
    RoutePolicies =
    [
        new RoutePolicyDefinition("exit", "main-pool", ExitSelector.Failover()),
    ],
};

PolicyCompilationResult compiled = PolicyCompiler.Compile(document);
if (!compiled.Succeeded || compiled.Snapshot is null)
{
    foreach (PolicyDiagnostic diagnostic in compiled.Diagnostics)
        Console.Error.WriteLine(diagnostic);
    return;
}

CompiledPolicySnapshot snapshot = compiled.Snapshot;
FlowFacts facts = new FlowFactsBuilder()
    .SetExplicitRequestDomain("api.example.com")
    .SetDestinationAddress("203.0.113.10")
    .SetDestinationPort(443)
    .SetTransport(TransportProtocol.Tcp)
    .Build();

var context = PolicyEvaluationContext.Empty with
{
    // These are caller-provided observations; the library probes nothing.
    Health = ExitHealthSnapshot.From(
        new ExitObservation("node-a", ExitHealth.Healthy, TimeSpan.FromMilliseconds(30), 0.99),
        new ExitObservation("node-b", ExitHealth.Unhealthy)),
};
PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts, context);
Console.WriteLine($"{decision.Kind} / rule={decision.MatchedRuleId} / exit={decision.Exit?.SelectedNodeId}");
Console.WriteLine(PolicyExplainer.Explain(snapshot, facts, decision));
```

### Publish snapshots safely

`PolicyHandler` is the recommended long-lived entry point. It publishes compiled snapshots atomically and returns the exact snapshot and generation used for a decision:

```csharp
var handler = new PolicyHandler();
PolicyPublishResult first = handler.Publish(document);          // generation 1 on success
PolicyPublishResult bad = handler.Publish(brokenDocument);       // no replacement
PolicyPublishResult good = handler.Publish(nextDocument);        // generation 2
PolicyAssignment assignment = handler.Evaluate(facts, context);  // lock-free read of one generation
CompiledPolicySnapshot? pinned = assignment.Snapshot;           // remains valid after later publishes
```

On failed publication, `Succeeded` is false, `KeptLastGood` reports whether a previous snapshot remains active, and the result carries the same generation and snapshot as the active last-good state. A handler with no snapshot returns a `FailClosed` decision (`NoSnapshotLoaded`); it never defaults to Direct. Pin an assignment or snapshot to keep an established session on its original policy; new evaluations use the latest successful generation.

## Failure semantics

The engine fails closed for missing snapshots, missing terminal fallbacks, unknown route references, matcher unsupported or failed exceptions, invalid compiled state, and selector failures. A normal missing fact is different: it skips only the dependent rule, and the required terminal `MATCH` still applies. A policy without that terminal `MATCH` would already have failed compilation.

`Unknown` matcher results never count as true. Rule-set matches can return `Unsupported` or `Failed`; these fail closed instead of silently skipping as a normal miss. `PolicyDecision.Failure` explains fail-closed outcomes. Warnings — explicit direct mode, manual unhealthy, stale observations, missing Smart measurements, sticky reassignment — are listed separately. Compile warnings and diagnostics are on `PolicyCompilationResult` and on a published snapshot; compile errors always yield no snapshot.

## Explanation, simulation, and statistics

- `PolicyExplainer.Explain(snapshot, facts, decision)` renders snapshot ID, version, fingerprint, mode, protection, fact provenance, every rule's order, outcome, reason, and matcher trace, the selected action, selection assessments, failure, and warnings. `ExplainFacts(facts)` shows present, missing, or ambiguous values. The output is deterministic and side-effect free.
- `PolicySimulator.Simulate(snapshot, flows, context)` evaluates synthetic or caller-provided flows only; it never resolves or sends anything. `PolicySimulator.Compare(before, after, flows, contextFactory)` runs the same flows under two snapshots and reports per-flow differences; `contextFactory` creates fresh context and sticky state for each side. `PolicySimulationReport.PerformsNetworkIo` and `PerformsDnsResolution` are false.
- `PolicyStatistics.Record(decision)` is an optional thread-safe side table. It aggregates counts by decision kind, matched rule, fail-closed kind, and warning code. `GetSnapshot()` returns an immutable point-in-time `PolicyStatisticsSnapshot`; `Reset()` clears counters. These count decisions observed by the caller over its sampling window, not packet or byte volume or network measurements. Nothing is persisted and the compiled snapshot is never mutated.

## Snapshot integrity and limits

`CompiledPolicySnapshot` is immutable. Its `Fingerprint` is a lowercase SHA-256 over canonical compiled semantics, including resolved rule-set fingerprints, and `Revision` exposes that fingerprint. Compilation and evaluation are deterministic for the same inputs and snapshot; evaluation allocates per-call results and traces only and reads no mutable globals. `PolicyHandler` serializes publish attempts with a lock, compiles fully before switching, uses atomic reference publication, and evaluates from a single read snapshot. Failed publication never alters the last-good snapshot or its generation.

Compilation is bounded by `PolicyLimits`: `MaxRules` (1024), `MaxMatcherDepth` (32), `MaxMatcherNodes` (4096), `MaxRegexLength` (512), `MaxExitPools` (256), `MaxRoutePolicies` (256), `MaxCandidatesPerPool` (256), and `MaxIdentifierLength` (128). Invalid limits reject the document. Identifiers use ASCII letters, digits, and `- _ . :`; rule IDs may be omitted to receive `rule-{n}`. Diagnostic codes and matcher paths identify the offending location.

## Rule-set extension point

`RuleSetMatcherDefinition` and `PolicyMatcher.RuleSet(id, requiredVersion)` are the stable boundary for rule-set components. This project contains no SRS parser and does not reference the rule-set implementations directly. [TsubasaSharp.Policy.RuleSets](../TsubasaSharp.Policy.RuleSets/README.md) supplies an in-memory catalog adapter for compiled SRS v5 assets, including the embedded built-in catalog.

At compile time the caller supplies an `IRuleSetCatalog` in `PolicyCompileOptions`. `Resolve` must return `Resolved` with an `IRuleSetMatcher` exposing `Id`, `Version`, and `Match`. A missing, version-mismatched, unavailable, or unsupported reference produces diagnostics and no snapshot. Rule-set identity and version are included in the compiled matcher fingerprint input. At evaluation the referenced matcher receives immutable `FlowFacts`. `Matched` and `NotMatched` participate in normal rule flow; `Unknown` propagates as unknown, while `Unsupported` and `Failed` fail closed with a trace. Any catalog or matcher implementation is caller-owned and must honour the no-I/O rule during evaluation if determinism is required. This project does not decode SRS bytes.

## Security and boundaries

- No TS1 dialer, server, tunnel, or platform packet redirection is implemented or tested here. `Route` and exit selection are pure decisions. The bounded `ClientHost` host consumes snapshots for accepted loopback SOCKS5, HTTP CONNECT, and SOCKS5 UDP ASSOCIATE flows and opens a selected exit only through caller-injected carriers and gates. `Policy.Entry` is a separate fail-closed adapter for Entry requests; it is not wired into the CLI or a TUN.
- No real health probing, active measurement, DNS resolver, or Fake-IP allocator. All such data is external input and may be absent or unknown.
- No client accounts, configuration cloud sync, UI, persistence, or default logging of user domains or processes. Counters and traces are in-memory unless the caller chooses to retain them.
- Exit identifiers are opaque configured names. The policy model has no alternative proxy protocol, cloud gateway, or hidden node type.

## Verification and current status

```bash
dotnet build src/TsubasaSharp.Policy/TsubasaSharp.Policy.csproj --nologo
dotnet test tests/TsubasaSharp.Policy.Tests/TsubasaSharp.Policy.Tests.csproj --nologo -v:q
```

The test project covers ordered first-match behaviour and the explicit terminal `MATCH`, nested and unknown logic, missing facts, domain/IP/port normalization and boundary vectors, regex safety, unknown or failed rule-set references, Fake-IP and protection precedence, compile diagnostics and fingerprint stability, atomic publish rollback, concurrent read and pin behaviour, every selector (including Smart arithmetic, freshness, and manual confirmation), deterministic LoadBalance stickiness and reassignment, explanations, offline simulator comparison, and side-table statistics.

## Related documentation

- [TsubasaSharp.Policy.Entry](../TsubasaSharp.Policy.Entry/README.md) — fail-closed Entry adapter and policy publishing.
- [TsubasaSharp.Policy.RuleSets](../TsubasaSharp.Policy.RuleSets/README.md) — built-in and store-backed rule-set catalogs.
- [TsubasaSharp.ClientHost](../TsubasaSharp.ClientHost/README.md) — runtime health source and policy consumer.
- [TsubasaSharp.Config](../TsubasaSharp.Config/README.md) — the serialized policy document contract.
- [Architecture](../../docs/en/architecture.md) and [security model](../../docs/en/security.md).
