# TsubasaSharp V1 Policy Core

`TsubasaSharp.V1.Policy` is a pure in-memory policy engine: it compiles declarative rules, matchers, route policies and exit pools into an immutable snapshot, then evaluates caller-supplied flow facts without doing DNS, socket, clock, file or network I/O. It is the policy component for the V1 data plane; it is not a proxy, packet filter, name resolver, health prober or TS1 transport implementation.

## Status and boundary

- **Target framework:** `net11.0`, C# `LangVersion 15`, nullable enabled, warnings treated as errors. No runtime package dependencies.
- **What a `Route` decision means:** the evaluator has chosen an exit node from a caller-declared exit pool. It does not connect to that node. The host must carry the flow to that node over **TS1 only** and enforce the returned policy. The repository contains partial gateway building blocks and a bounded development V1.ClientHost slice. That ClientHost evaluates a compiled snapshot for accepted loopback numeric TCP flows and opens reliable bytes only on the selected exit through caller-injected carriers and gates. This library itself does not connect to a node; no complete host applies these decisions to general live traffic or connects them to TS1. No selector here is a live network implementation.
- **What this library does not do:** probe node health, measure latency, resolve domains, populate DNS or Fake-IP tables, send packets, parse rule-set binaries, or provide client accounts/cloud sync. Health, observations, sticky storage and domain evidence are explicit inputs or side tables.
- Exit identifiers are opaque configured names. The policy model has no alternative proxy protocol, cloud gateway or hidden-node type.

## Projects and verification

```text
src/TsubasaSharp.V1.Policy/
tests/TsubasaSharp.V1.Policy.Tests/
```

Both projects are part of the repository solution and its curated core solution filter. The production project references only the BCL. Tests use xUnit and a `ProjectReference` to the policy project.

```sh
dotnet build src/TsubasaSharp.V1.Policy/TsubasaSharp.V1.Policy.csproj --nologo
dotnet test tests/TsubasaSharp.V1.Policy.Tests/TsubasaSharp.V1.Policy.Tests.csproj --nologo -v:q
```

## Quick start

```csharp
using TsubasaSharp.V1.Policy;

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

`PolicyHandler` is the recommended long-lived entry point. It publishes compiled snapshots atomically and returns the exact snapshot/generation used for a decision:

```csharp
var handler = new PolicyHandler();
PolicyPublishResult first = handler.Publish(document);          // generation 1 on success
PolicyPublishResult bad = handler.Publish(brokenDocument);       // no replacement
PolicyPublishResult good = handler.Publish(nextDocument);        // generation 2
PolicyAssignment assignment = handler.Evaluate(facts, context);  // lock-free read of one generation
CompiledPolicySnapshot? pinned = assignment.Snapshot;           // remains valid and unchanged after later publishes
```

On a failed publish, `Succeeded` is false, `KeptLastGood` indicates whether a previous snapshot remains active, and the result carries the same generation/snapshot as the active last-good state. A handler with no snapshot returns a `FailClosed` decision (`NoSnapshotLoaded`); it never defaults to Direct. Pin an assignment or a snapshot to keep an established session on its original policy; new evaluations use the latest successful generation.

## Four-layer model

| Layer | Type(s) | Responsibility |
|---|---|---|
| 1. Facts | `FlowFacts`, `FlowFactsBuilder`, `DomainEvidence`, `FakeIpBinding`, `FactOrigin` | Describe the observed flow and the provenance/priority of each fact. A fact may be absent. |
| 2. Control action | `PolicyActionDefinition` / `PolicyActionKind`: `Direct`, `Block`, `Reject`, `Dns`, `Route` | Decide what the host must do. There are no other behaviors. |
| 3. Ordered rules and conditions | `PolicyRuleDefinition`, `MatcherDefinition`, `PolicyMatcher` | Evaluate conditions against facts. First match is final. Only the last unconditional `MATCH` is the fallback. |
| 4. Route selection and exit pool | `RoutePolicyDefinition`, `ExitPoolDefinition`, `ExitSelectorDefinition`, `ExitSelection` | Reached only when a `Route` rule matches. Select an eligible exit node from a declared pool using an explicit policy. |

`Block`, `Reject`, `Direct` and `Dns` never enter the exit selector. `PermitsDirectEgress` is true only for an actual `Direct` decision; `Route` is a selected policy exit, not permission to fall back locally.

### Actions

- `Direct`: explicit local egress. It arises from a matched explicit rule, a terminal decision in `ExplicitDirect` mode, or the built-in protections below. It is not a fallback for unavailable exits or matcher failures.
- `Block`: local refusal (for example TCP RST, ICMP administratively prohibited, or a DNS error selected by the host). No outbound flow.
- `Reject`: silent drop. No outbound flow.
- `Dns`: selects an opaque named DNS behavior/result handling policy via `TargetId`. The library does not resolve names or send DNS messages; the host enforces it, and a later connection still goes through policy.
- `Route`: names a route policy. That selector must produce a healthy/eligible exit or evaluation fails closed.

### Flow facts and provenance

`FlowFacts` is immutable. Use `FlowFactsBuilder` to set explicit request domain, resolved L3 domain, domain hints, IPv4/IPv6 source/destination addresses, source/destination ports, transport, application protocol, process/package name, network type, Wi-Fi SSID, interface name, interface addresses and Fake-IP binding. All may be missing. `FactOrigin` carries a `FactSource`, priority and optional detail; `FlowFact<T>` retains whether a value exists and where it came from.

Domain evidence has source-specific priority: explicit request (300), Fake-IP allocation (260), TLS SNI (240), HTTP Host (230), QUIC Initial SNI (220), resolved L3 (200), history hint (100). When evidence at the highest present priority disagrees, the effective domain is ambiguous and is reported as unknown; lower-priority evidence does not overwrite a higher-trust source. History is only a hint, never proof of identity. A resolved domain is factual metadata for domain matchers; destination IP matchers still inspect the actual destination address.

Other fact priorities default to explicit request 300, resolved L3 200 and the remaining sources 100 (as defined by `PolicyFactPriorities` and each builder setter's origin). The core consumes supplied values; it never performs reverse lookup, DNS, packet capture or OS queries.

### Matching and three-valued logic

- Conditions include nested `And`/`Or`/`Not`, domain exact/suffix/keyword/regex, destination/source/interface CIDR, source/destination port ranges, transport, application protocol, network type, process, package, Wi-Fi SSID, interface name and rule-set references. Empty `And`/`Or` operands are compile errors; there are no implicit wildcards.
- A true match is required. `False` skips a rule (`skipped:not-matched`); a missing or ambiguous fact produces `Unknown` and skips it (`skipped:unknown-or-missing-fact`). Three-valued `Not(Unknown)` stays `Unknown`; `And`/`Or` use three-valued semantics. Each rule result is in `PolicyDecision.Trace`, including a matcher tree trace with the reason and missing fact where applicable.
- `MATCH` is the `AllMatcherDefinition` created by `PolicyMatcher.MatchAll()`. In a rule-based policy it must be the final rule and the only `MATCH`; otherwise compilation fails. A `MATCH` before the end is rejected rather than silently truncated. If evaluation reaches the end without a decision (for example a malformed/unsupported snapshot or rule-set outcome), it returns `FailClosed`, never Direct.
- Domain normalization is case-insensitive, strips the trailing root dot, and handles IDN via the BCL IDN mapping to ASCII/Punycode. Suffix matching respects label boundaries (including a leading-dot suffix form; a bare suffix does not match an unrelated label that merely ends with the same characters). Exact matches the complete normalized name. Keyword is an ordinal substring match on the normalized name. Regex is compiled with the BCL `RegexOptions.NonBacktracking` engine (with case-insensitive culture-invariant matching); unsupported expressions, invalid patterns and over-budget patterns fail compilation with diagnostics. A runtime regex timeout, if reported by the platform, is treated as a matcher error and fails closed.
- IPv4/IPv6 CIDRs honor their prefix length and network boundaries. IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is canonicalized to IPv4 before address matching. Invalid prefixes, port ranges outside 0-65535 (or start greater than end), and invalid enum values are compile errors.

### Protection, private defaults and Fake-IP

Protection is evaluated before ordinary rules and is not overridable by a rule, rule set or selector:

- Platform-protected ranges are direct-only: `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `fe80::/10`, `ff00::/8`.
- The flow is also direct-only when destination equals the source or any supplied local interface address.
- Private/default-direct ranges are `10.0.0.0/8`, `100.64.0.0/10`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`. `GlobalProxy` and `ExplicitDirect` keep these Direct; `RuleBased` lets an explicit earlier rule route them, while the terminal `MATCH` applies the private-default Direct behavior. They are never sent to an exit by an implicit fallback.
- Additional protected/private prefixes may be supplied in `PolicyCompileOptions`; they extend the defaults and are validated at compile time.
- The virtual range is `198.18.0.0/15`. A destination in that range requires an Active caller-supplied `FakeIpBinding` matching the destination. Missing, expired (`Expired`), other-session (`ForeignSession`) or mismatched bindings fail closed with distinct Fake-IP failure kinds. A valid binding contributes its target domain as Fake-IP-allocation evidence while destination-IP rules still see the observed virtual address. These protections are evaluated before private ranges, so a virtual address cannot be misclassified as a private direct route.

### Policy modes

`PolicyMode.RuleBased` is the normal ordered mode and requires a terminal `MATCH` and at least one rule. `PolicyMode.GlobalProxy` forbids explicit rules and requires `GlobalRoutePolicyId` pointing at a compiled route policy; it synthesizes the terminal `mode:global` Route rule. It still cannot override platform/local protection and does not select Direct for unavailable exits. `PolicyMode.ExplicitDirect` forbids rules/global route policy, permanently warns `ExplicitDirectModeActive`, and synthesizes `mode:direct` as an explicit direct policy. Protected ranges remain protected, and a missing snapshot still fails closed.

### Route policies and exit selection

A `RoutePolicyDefinition` names a pool and a selector. Pools contain unique node IDs with finite weights in `[1e-6, 1e9]` (default `1.0`). All route/exit references are validated at compile time; an unknown pool, missing id, empty pool, missing/unknown manual node or invalid selector prevents publishing. `ExitSelector` factories:

| Selector | Eligibility and behavior | Unknown/unhealthy handling |
|---|---|---|
| `ExitSelector.Auto()` | Only externally `Healthy` nodes. Prefer measured latency ascending; unmeasured latency sorts last; ties keep pool order. | Unknown is ineligible. A healthy node with unknown latency can win only after measured healthy nodes and adds `UnknownLatencyOrderedLast`. |
| `ExitSelector.Smart(weights)` | `Healthy` or `Degraded` can be eligible. Score is a weighted normalized sum: health (Healthy 1.0, Degraded 0.5), latency (best eligible measured latency divided by this node's latency, clamped to 0..1), and supplied success rate. Weights are `Health`, `Latency`, `SuccessRate`; each must be finite and non-negative, and their sum must be positive and finite. Highest score wins; exact ties keep pool order. | Unknown/Unhealthy are ineligible; missing latency or success rate scores zero in that term and emits `MissingMeasurementsScoredZero` when that term has nonzero weight. A low score is computed from supplied observations, never a hidden probe. |
| `ExitSelector.Manual(nodeId)` | Always targets the named pool member. Healthy selects normally. | A non-Healthy manual target emits `ManualExitNotHealthy`; evaluation returns `ManualConfirmationRequired` and no exit unless the caller explicitly sets `ManualUnhealthyConfirmed = true`. Even after confirmation the warning remains. |
| `ExitSelector.Failover()` | First `Healthy` node in declared pool order. | Unknown, Degraded and Unhealthy are skipped; none healthy fails closed (`NoEligibleExit`). |
| `ExitSelector.LoadBalance(StickyScope.Target)` | Weighted assignment among `Healthy` nodes. Uses a deterministic FNV-1a hash of the route/sticky key modulo integer weight units (`weight * 1_000_000`, rounded away from zero); storage is a caller-supplied side table. | Only Healthy nodes are eligible. Existing sticky affinity is reused while the node stays Healthy. If it becomes ineligible, reassignment produces `StickyAffinityReassigned`; none healthy fails closed. |

Health is an external `ExitHealthSnapshot` of `ExitObservation` samples (node, `Unknown|Healthy|Degraded|Unhealthy`, optional latency, success rate, observation time). Missing observations are `Unknown`; no measurement is invented. If both `PolicyEvaluationContext.EvaluationTime` and `MaxObservationAge` are set, stale or untimestamped samples are downgraded to `Unknown` with `ObservationStale`; otherwise the caller owns freshness. The evaluator does not read the system clock.

Load-balance keys are `{routePolicyId}|target:{domain or normalized IP}` for `Target` scope, or `{routePolicyId}|flow:{StickyKey}` for `Flow` scope. Target scope requires a destination identity and Flow scope requires a non-empty `StickyKey`; missing inputs fail closed with `StickyTargetMissing`/`StickyKeyMissing`. Provide a shared `ExitStickyState` in the evaluation context for real affinity; omitting it fails closed with `StickyStateMissing`. A missing previous mapping on a healthy pool is simply new deterministic assignment. Same target/flow therefore sticks to the same eligible node rather than randomly switching an established login session. `PolicySimulator` isolates sticky state by default so simulation never mutates the live affinity table. The host is responsible for creating a fresh flow key/session boundary when a genuinely new connection should be load-balanced.

`ExitSelection` exposes `Status`, `SelectedNodeId`, selected score where applicable, sticky key, per-candidate `ExitCandidateAssessment` (eligibility, health, reason, sticky-preserved flag, weight, supplied latency/success/time) and warnings. `PolicyDecision.Exit` is present only for the Route action; failure to select is a `FailClosed` decision with an explicit `PolicyFailureKind` (missing route policy, unknown/empty pool, invalid selector, no eligible exit, unknown node, sticky input problems, and so on).

## Failure semantics

The engine fails closed for missing snapshots, missing terminal fallback, unknown route references, matcher unsupported/failed exceptions, invalid compiled state and selector failures. A normal missing fact is different: it skips only the dependent rule and, if no rule matches, the required terminal `MATCH` still applies (or, for a malformed policy without one, compilation would already have failed). `Unknown` matcher results never count as true. Rule-set matches can return `Unsupported` or `Failed`; these fail closed instead of silently skipping as a normal miss.

`PolicyDecision.Failure` explains fail-closed outcomes. Warnings (explicit direct mode, manual unhealthy, stale observation, missing smart-score measurements, sticky reassignment) are listed separately. Compile warnings/diagnostics are on `PolicyCompilationResult` and on a published snapshot; compile errors always yield no snapshot.

## Explanation, simulation and statistics

- `PolicyExplainer.Explain(snapshot, facts, decision)` renders the snapshot id/version/fingerprint, mode, protection, fact provenance, every rule's order/outcome/reason/matcher trace, selected action, selection assessments, failure and warnings. `ExplainFacts(facts)` shows which values are present, missing or ambiguous. `PolicyExplainer.Explain` is deterministic and side-effect free.
- `PolicySimulator.Simulate(snapshot, flows, context)` evaluates synthetic/caller-provided flows only; it never resolves or sends anything. `PolicySimulator.Compare(before, after, flows, contextFactory)` runs the same flows under two snapshots and reports per-flow differences; `contextFactory` creates fresh context/sticky state for each side. `PolicySimulationReport.PerformsNetworkIo` and `PerformsDnsResolution` are false.
- `PolicyStatistics.Record(decision)` is an optional, thread-safe side table. It aggregates counts by decision kind, matched rule, fail-closed kind and warning code. `GetSnapshot()` returns an immutable point-in-time `PolicyStatisticsSnapshot`; `Reset()` clears counters. These are counts of decisions observed by the caller over its sampling window, not packet/byte volume or network measurements. Nothing is persisted and the compiled snapshot is never mutated.

## Snapshot integrity and determinism

`CompiledPolicySnapshot` is immutable. Its `Fingerprint` is a lowercase SHA-256 over the canonical compiled semantics (including resolved rule-set fingerprints), and `Revision` exposes that fingerprint. Compilation and evaluation are deterministic for the same inputs and snapshot; evaluation allocates per-call results/traces only and reads no mutable globals. `PolicyHandler` serializes publish attempts with a lock, compiles fully before switching, uses atomic reference publication, and evaluates from a single read snapshot. Failed publications never alter the last-good snapshot or its generation.

Compilation is bounded by `PolicyLimits`: `MaxRules` (1024), `MaxMatcherDepth` (32), `MaxMatcherNodes` (4096), `MaxRegexLength` (512), `MaxExitPools` (256), `MaxRoutePolicies` (256), `MaxCandidatesPerPool` (256), and `MaxIdentifierLength` (128). Invalid limits reject the document. Identifiers use ASCII letters/digits and `- _ . :`; rule ids may be omitted to get `rule-{n}`. Diagnostic codes and matcher paths identify the offending location.

## Rule-set extension point

`RuleSetMatcherDefinition` / `PolicyMatcher.RuleSet(id, requiredVersion)` is a stable boundary for the separate rule-set components. This project contains no SRS parser and does not directly reference them; V1.Policy.RuleSets supplies an in-memory catalog adapter for compiled SRS v5 assets, including the embedded Builtin catalog. At compile time the caller provides an `IRuleSetCatalog` in `PolicyCompileOptions`. `Resolve` must return `Resolved` with an `IRuleSetMatcher` (which exposes `Id`, `Version` and `Match`); not found, version mismatch, unavailable or unsupported references produce diagnostics and no snapshot. Rule-set identity/version are included in the compiled matcher's own fingerprint input. At evaluation the referenced matcher is called with immutable `FlowFacts`; `Matched` and `NotMatched` participate in normal rule flow, while `Unknown` propagates as unknown and `Unsupported`/`Failed` fail closed with a trace. Any catalog/matcher implementation is caller-owned and must itself honor the no-I/O rule during evaluation if determinism is required. No binary SRS format is claimed as implemented here.

## Deliberate non-goals and current integration boundary

- No TS1 dialer, server, tunnel or platform packet redirection is implemented or tested here. `Route` and exit selection are pure decisions in this library. The bounded ClientHost slice is its only current consumer: it evaluates snapshots for local numeric TCP flows and opens a selected exit over the existing TS1 runtime. General network enforcement and latency measurements are not demonstrated.
- No real health probing, active measurements, DNS resolver or Fake-IP allocator. All such data is external input and may be absent/unknown.
- No client user accounts, configuration cloud sync, UI, persistence or default logging of user domains/processes. Counters and traces are in-memory unless a caller chooses to retain them.
- No SRS parser/engine in this project and no claim of full SRS v5 binary conformance; V1.Policy.RuleSets supplies the catalog adapter, while the matcher vocabulary and `IRuleSetCatalog` seam remain generic.

## Test coverage

The `tests/TsubasaSharp.V1.Policy.Tests` project covers ordered first-match behavior and explicit terminal MATCH, nested/unknown logic, missing facts, domain/IP/port normalization and boundary vectors, regex safety, unknown/failed rule-set references, Fake-IP and protection precedence, compile diagnostics/fingerprint stability, atomic publish rollback and concurrent read/pin behavior, each selector (including smart arithmetic, freshness and manual confirmation), deterministic load-balance stickiness and reassignment, explanations, offline simulator comparison and side-table statistics.
