# TsubasaSharp.RuleSets.Builtin

**Integrity-checked SRS v5 rule sets embedded in the assembly, ready for offline use.**

TsubasaSharp.RuleSets.Builtin carries the canonical `v20261227` release as a self-contained asset: 16 SRS version 5 rule sets with their original manifest, license and notice. The library reads nothing from the file system or network and has no source-JSON dependency.

## Overview

### At a glance

| Area | Detail |
| --- | --- |
| Release | `v20261227` — the only release this package embeds |
| Contents | 16 SRS v5 sets, manifest, `LICENSE` and `NOTICE.md` |
| Scale | 38 top-level rules over 320,135 expanded entries |
| Runtime dependencies | `TsubasaSharp.RuleSets` compiler only |
| External I/O | None; assets are assembly resources |
| Catalog | One immutable, thread-safe instance per process |

The set identifiers are `airlane-cn`, `airlane-ads`, `airlane-gfw`, `airlane-google`,
`airlane-microsoft`, `airlane-apple`, `airlane-ai`, `airlane-streaming`, `airlane-gaming`,
`airlane-social`, `airlane-dev`, `airlane-private`, `airlane-iran`, `airlane-iran-blocked`,
`airlane-russia` and `airlane-ru-blocked`.

## Capabilities

- **Offline and self-contained.** All 16 sets are embedded in the assembly; there is no source
  JSON, file-system lookup, download or fallback format.
- **Integrity pinned.** The embedded manifest, every set, the license and the notice are checked
  by length and SHA-256 before use. The repository's `.gitattributes` marks
  `src/TsubasaSharp.RuleSets.Builtin/Content/**` as binary (`-text`), so line-ending conversion
  cannot alter the canonical bytes.
- **Whole-release compilation.** First use validates all 16 payloads through `SrsV5.Load` and
  checks their flat rule counts. A release is accepted or rejected as a whole.
- **Immutable catalog.** Successful initialization is cached for the process lifetime; callers
  cannot mutate the catalog or its compiled sets.

## Usage

```csharp
using System.Net;
using TsubasaSharp.RuleSets;
using TsubasaSharp.RuleSets.Builtin;

BuiltinRuleSetCatalog catalog = BuiltinRuleSets.OpenDefault();
CompiledRuleSet ruleSet = catalog.Get("airlane-gfw");
RuleSetMatchResult result = ruleSet.Match(new MatchFacts
{
    Domain = "www.example.com",
    DestinationAddress = IPAddress.Parse("2001:db8::10"),
});
```

`BuiltinRuleSets.ReleaseId` is always `v20261227`; there is no release selector or fallback format.
`OpenDefault()` validates and compiles the whole release on first use and returns the same immutable,
thread-safe catalog on later calls. `Get(id)` and `TryGet` provide exact, case-sensitive ID lookup
of a `CompiledRuleSet`. `GetInfo(id)` and `Sets` expose the pinned manifest facts.

Canonical sets mix domain conditions with destination-IP fallback conditions. `MatchFacts`
properties are optional, and a missing fact is unknown: a rule that depends on it is `Skipped`,
not a negative match. Supply every fact the caller knows, including both `Domain` and
`DestinationAddress` where appropriate. Match outcomes, skip counts and statistics are documented
in the [core RuleSets reference](../TsubasaSharp.RuleSets/README.md).

## Validation and failure

Before decoding any rule payload, the loader verifies the embedded manifest SHA-256
`2535d7b9accecf5406fa4595d1112da01246f5122e663912f0d61fc6c58f2637`, checks its canonical
structure, release identity, ordered 16-set manifest, aggregate counts, and the byte length and
SHA-256 of every manifest-listed set plus the license and notice. It then sends all 16 SRS v5
payloads through the product `SrsV5.Load` compiler and checks their flat rule counts.

A missing, malformed, changed or rejected resource aborts the entire load. There is no silent
skip, partial catalog, legacy fallback, external lookup or runtime download. Failures throw
`BuiltinRuleSetLoadException` with a stable `Code`, the affected `RuleSetId` or `Field` when
applicable, and the original `RuleSetFormatException` as the inner exception. Do not catch this
exception to continue with a subset of the release.

The release contains 16 sets and 38 top-level rules over 320,135 expanded entries. All entries
participate in the real compiler load and integrity checks. Tests exercise representative positive
and negative samples plus fail-closed mutations rather than duplicating 320,135 hand-written
per-entry assertions.

## Security and boundaries

- The package supplies embedded data only. It does not fetch, select, sign, update or schedule
  releases, and it does not persist anything.
- Integrity checks establish that the shipped bytes match the pinned release. They do not certify
  the SRS v5 wire profile beyond the exercised canonical fields and data. Compatibility is scoped,
  as described in the [core RuleSets compatibility note](../TsubasaSharp.RuleSets/README.md#overview).
- `Content/v20261227/LICENSE`, `NOTICE.md` and `manifest.json` travel byte-for-byte with the rule
  sets and retain their attribution. This delivery records upstream notices as supplied; it is not
  a legal review.
- Do not handle a load failure by falling back to fewer sets. A failed release is unsupported.

## Verification and current status

```bash
dotnet test tests/TsubasaSharp.RuleSets.Builtin.Tests/TsubasaSharp.RuleSets.Builtin.Tests.csproj
```

The test project covers the pinned release identity and counts, representative positive and
negative matches, integrity mutations of the embedded assets, and the fail-closed exception
contract. The embedded data is fixed at `v20261227`: adding a release requires updating the
embedded content and its pins together.

## Related documentation

- [TsubasaSharp.RuleSets](../TsubasaSharp.RuleSets/README.md) — compiler, wire profile and matching
  contract.
- [TsubasaSharp.RuleSets.Update](../TsubasaSharp.RuleSets.Update/README.md) — verified data
  updates, atomic activation and rollback.
- [TsubasaSharp.RuleSets.Feed](../TsubasaSharp.RuleSets.Feed/README.md) — host-driven feed sync and
  offline bootstrap from this catalog.
- [TsubasaSharp.RuleSets.Tool](../TsubasaSharp.RuleSets.Tool/README.md) — offline build utility for
  canonical data.
- [Documentation index](../../docs/en/index.md).
