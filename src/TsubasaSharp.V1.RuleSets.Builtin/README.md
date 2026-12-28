# TsubasaSharp.V1.RuleSets.Builtin

This project embeds the reviewed canonical release `v20261227` as a pure built-in asset: 16 SRS version 5
rule sets plus the original manifest, licence and notice. It has no file-system, network, feed or source-JSON
dependency. The canonical bytes live unmodified under `Content/v20261227/` and are embedded in the assembly.

## API

```csharp
using TsubasaSharp.V1.RuleSets.Builtin;

BuiltinRuleSetCatalog catalog = BuiltinRuleSets.OpenDefault();
CompiledRuleSet ruleSet = catalog.Get("airlane-gfw");
RuleSetMatchResult result = ruleSet.Match(new MatchFacts { Domain = domain, DestinationAddress = address });
```

`BuiltinRuleSets.ReleaseId` is always `v20261227`; there is no release selector or fallback format. `OpenDefault()`
validates and compiles the whole release on first use, caches one immutable, thread-safe catalog for the process
lifetime, and returns that same instance on later calls. `Get(id)` / `TryGet` provide exact, case-sensitive id
lookup of an immutable compiled `CompiledRuleSet`; `GetInfo(id)` and `Sets` expose the pinned manifest facts.

Canonical sets mix domain conditions with destination-IP fallback conditions. `MatchFacts` properties are optional
and a missing fact is unknown: a rule that depends on it is `Skipped`, not a negative match. Supply every fact the
caller knows, including both `Domain` and `DestinationAddress` where appropriate. See the core RuleSets README
for match outcomes, skip counts and statistics.

## Validation and failure

Before any decoding, the loader pins the embedded manifest SHA-256 (`2535d7b9accecf5406fa4595d1112da01246f5122e663912f0d61fc6c58f2637`),
checks its canonical structure, release identity, ordered 16-set manifest, aggregate counts and the byte length and
SHA-256 of every manifest-listed set plus the licence and notice. It then sends all 16 SRS v5 payloads to the product
`SrsV5.Load` compiler and checks their flat rule counts. Any missing, malformed, changed or rejected resource aborts
the entire load; there is no silent skip, partial catalog, legacy fallback, external lookup or runtime download.
Failures throw `BuiltinRuleSetLoadException` with a stable `Code`, affected `RuleSetId`/`Field` when applicable
and the original `RuleSetFormatException` as the inner exception. Never catch this to continue with a subset.

The release contains 16 sets and 38 top-level rules over 320,135 expanded entries. All entries participate in the
real compiler load and integrity checks; tests exercise representative positive and negative samples plus
fail-closed mutations rather than duplicating 320,135 hand-written per-entry assertions.

## Provenance and scope

`Content/v20261227/LICENSE`, `NOTICE.md` and `manifest.json` travel byte-for-byte with the rule sets and retain
their attribution. This delivery records upstream notices as supplied; it is not a legal review.

This library supplies only embedded assets. Online updates, release feeds, signing and background scheduling
are out of scope. It uses the product's SRS version 5 compiler; this is not a claim that the wire profile has
been externally confirmed against, or is officially interoperable with, an upstream implementation.
