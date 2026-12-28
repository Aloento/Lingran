# TsubasaSharp.V1.Policy.RuleSets

This BCL-only library joins the policy rule-set seam (`IRuleSetCatalog` / `IRuleSetMatcher`) to
`TsubasaSharp.V1.RuleSets` compiled SRS v5 sets. It adds no network, file, DNS, clock, or
process I/O and defines no wire protocol. The SRS v5 profile remains the project-provisional
profile described in [the RuleSets module README](../TsubasaSharp.V1.RuleSets/README.md); this
adapter adds no evidence of upstream wire compatibility.

## Integration seam

A future built-in asset loader supplies already-encoded SRS v5 payloads as `RuleSetAsset`
values. `RuleSetCatalog` eagerly decodes each asset once with `SrsV5.Load`, using the library's
`RuleSetLimits.Default`, then serves only immutable in-memory results. There is no built-in
loader, file discovery, download, or source-format conversion here.

```csharp
using TsubasaSharp.V1.Policy;
using TsubasaSharp.V1.Policy.RuleSets;

RuleSetAsset asset = new("builtin-main", "1.0.0", encodedSrsV5Bytes);
RuleSetCatalog catalog = new([asset]);
PolicyCompilationResult compiled = PolicyCompiler.Compile(document, new PolicyCompileOptions
{
    RuleSets = catalog,
});
```

`RuleSetAsset.Id`, `RuleSetAsset.Version`, and `RuleSetAsset.Encoded` are immutable copies.
An id must be unique under ordinal comparison. `Entries` is sorted by ordinal id and records
fixed load state (`Available`, `Unsupported`, or `Unavailable`) and a diagnostic for failures.

`RuleSetCatalog.Resolve(id, requiredVersion)` uses this precedence:

- unknown id -> `NotFound` (ordinal, case-sensitive);
- non-empty declared version differs from a non-null, non-whitespace `requiredVersion` ->
  `VersionMismatch` with the declared `ResolvedVersion`, even when the payload could not load;
- available payload -> `Resolved` with the cached matcher;
- `UnsupportedVersion`, `UnsupportedFeature`, or `UnsupportedRegex` load error -> `Unsupported`;
- every other load exception -> `Unavailable`.

A null or whitespace `requiredVersion` means any version. A non-blank requirement is compared
exactly as supplied; `PolicyCompiler` trims it before calling `Resolve`. Failed loads never
produce a matcher. Setup errors such as duplicate ids are rejected while constructing the
catalog. The catalog is immutable after construction and safe to read concurrently.

`CompiledRuleSetMatcher.Match(FlowFacts)` maps outcomes as follows.

| Compiled SRS v5 result | Policy matcher result |
|---|---|
| `Matched` | `Matched` (reason includes rule index and prior skipped count) |
| `NotMatched` | `NotMatched` |
| `Skipped` | `Unknown` (never a negative match) |
| unknown numeric outcome or exception | `Failed` |

`Match(null)` returns `Failed` without throwing. Unexpected evaluation exceptions are caught
and returned as `Failed`; the policy evaluator turns `Failed` into a fail-closed decision.
`Unsupported` is a resolution-time outcome here: decoding rejects unsupported features before
a matcher can be created, so no match-time rule-set `Unsupported` status is invented.

## Fact mapping

`RuleSetMatchFactsMapper.ToMatchFacts` maps only facts with direct RuleSets equivalents:
effective non-ambiguous `Domain`, source and destination address and port, TCP/UDP
`Transport` as the lowercase RuleSets `Network` string, process name, package name, Wi-Fi
SSID, and the four common network types (Wi-Fi, cellular, Ethernet, other). Names and SSID
are passed without case or whitespace rewriting. Policy VPN, loopback, missing network type,
ICMP, ICMPv6, and other transport remain unknown (`null`) because RuleSets has no equivalent
for them. Unknown and ambiguous domains also remain null.

RuleSets `QueryType`, `ProcessPath`, `WifiBssid`, `NetworkIsExpensive`,
`NetworkIsConstrained`, `InterfaceAddresses`, and `DefaultInterfaceAddresses` stay null:
Policy facts do not supply them or do not map a Policy network type to individual interface
addresses. Policy interface name, interface-address list, application protocol, and Fake-IP
binding are not RuleSet facts. Leaving a condition's fact unknown makes that RuleSet rule
skip rather than silently decide a negative result for the whole set.

## AdGuard status

The catalog always calls `SrsV5.Load(asset.Encoded)` with default limits. The provisional
RuleSets AdGuard behavior (`AllowProvisionalAdGuard`) is therefore disabled and a tag-16 rule
loads as `Unsupported`. This adapter exposes no switch to enable the provisional behavior and
does not claim AdGuard compatibility.

## Known limits

- RuleSets semantics are the project's v5 profile, not a verified official v5 specification.
- Only the facts listed above are represented. Policy-only or unassociated facts remain unknown.
- Version strings are caller-supplied catalog metadata, not read from the SRS payload or
  validated as semantic versions.
- No asset loader is included; the input seam is a constructed `RuleSetAsset` sequence.

## Verification

```sh
dotnet build src/TsubasaSharp.V1.Policy.RuleSets/TsubasaSharp.V1.Policy.RuleSets.csproj --nologo
dotnet test tests/TsubasaSharp.V1.Policy.RuleSets.Tests/TsubasaSharp.V1.Policy.RuleSets.Tests.csproj --nologo -v:q
```

The tests use programmatically built SRS v5 fixtures and reserved `.example` names/RFC 5737
documentation addresses only. They cover fact mapping, all three match outcomes, load
classification, version mismatch, identity/immutability, and Policy compile plus evaluate.
