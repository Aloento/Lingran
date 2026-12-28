# TsubasaSharp.Policy.RuleSets

This library joins the policy rule-set seam (`IRuleSetCatalog` / `IRuleSetMatcher`) to
`TsubasaSharp.RuleSets` compiled SRS v5 sets. It adds no third-party dependency, network,
file, DNS, clock, or process I/O and defines no wire protocol. The SRS v5 profile remains the
project-provisional profile described in
[the RuleSets module README](../TsubasaSharp.RuleSets/README.md); this adapter adds no
evidence of upstream wire compatibility.

## Built-in embedded release

`BuiltinPolicyRuleSetCatalog.OpenDefault()` is the explicit adapter for the fixed built-in
release from `TsubasaSharp.RuleSets.Builtin`. `BuiltinRuleSetCatalog` has already validated
and compiled the embedded sets; this adapter wraps those compiled `CompiledRuleSet` instances
without decoding their SRS bytes again. `BuiltinCatalog` exposes the same underlying catalog.

```csharp
using TsubasaSharp.Policy;
using TsubasaSharp.Policy.RuleSets;

BuiltinPolicyRuleSetCatalog catalog = BuiltinPolicyRuleSetCatalog.OpenDefault();
PolicyCompilationResult compiled = PolicyCompiler.Compile(document, new PolicyCompileOptions
{
    RuleSets = catalog,
});
```

`ReleaseId` (currently `v20261227`) is both the built-in release id and the version of every
matcher in this view. It is release-level metadata, not a per-set SRS version. `Entries` has
one `Available` entry per built-in set, sorted ordinal by id. Ids are case-sensitive. A null
or whitespace `requiredVersion` means any version; another requirement must equal `ReleaseId`
exactly (after `PolicyCompiler`'s normal trim) or `Resolve` returns `VersionMismatch` with the
declared `ResolvedVersion` and no matcher. Unknown ids return `NotFound`. Every set is already
loaded, so a successful lookup returns a cached matcher; no `Unsupported` or `Unavailable`
entry exists in this view.

Opening is all-or-nothing. If the built-in release cannot be validated or compiled,
`OpenDefault()` propagates `BuiltinRuleSetLoadException`; it returns no partial adapter and
offers no empty-catalog fallback. The public constructor wraps another successfully opened
`BuiltinRuleSetCatalog` using the same already-compiled source. It cannot build a built-in
view from arbitrary unvalidated bytes. `OpenDefault()` and every resolved matcher are cached
and reusable; `Entries` is an immutable snapshot.

The embedded sets are compiled by the Builtin project with `RuleSetLimits.Default`, so
provisional AdGuard behavior remains disabled. This adapter adds no switch to enable it.

## Store-backed active bundle

`ActiveBundlePolicyRuleSetCatalog.LoadAsync(store)` compiles exactly the `Current` bundle
persisted by `RuleSetBundleStore`, without calling `LoadActiveAsync` or mutating store state.
It never falls back to `Previous`, the built-in catalog, or the embedded release. This is the
adapter used by an explicit CLI `--rule-set-store`.

```csharp
RuleSetBundleStore store = new(appOwnedStoreRoot);
ActiveBundlePolicyRuleSetCatalog catalog = await ActiveBundlePolicyRuleSetCatalog.LoadAsync(store);
PolicyCompilationResult compiled = PolicyCompiler.Compile(document, new PolicyCompileOptions
{
    RuleSets = catalog,
});
```

This adapter validates the state descriptor against the manifest and the files under
`bundles/<bundleId>/`: manifest SHA-256, the fixed 16 ids and file names, each set's size,
SHA-256, `SrsV5` decode under the store limits, non-zero rule counts and manifest totals. All
16 sets must compile to available entries. Missing, corrupt, inconsistent, or unsupported data
throws `RuleSetBundleException` with reason `BundleInvalid`; there is no partial catalog.
`Version` is `v` plus the bundle version and is used as every set's matcher version.
`Descriptor` and `Entries` describe this loaded snapshot.

The store overload uses `store.Limits` and `ActiveBundlePolicyRuleSetCatalog.DefaultMaxManifestBytes` (1 MiB) by default; `LoadAsync(store, maxManifestBytes, cancellationToken)` accepts the caller's configured manifest cap (1–16 MiB). `LoadReadOnlyAsync(rootPath, limits, maxManifestBytes, cancellationToken)` is the non-mutating variant for status checks and `check-config`: it reads `state.json` through `RuleSetBundleStore.ReadStateReadOnly`, never constructs a store, creates directories, cleans `staging`, or writes state. It explicitly takes the same store limits and manifest cap. The loader validates and compiles every set with those limits and passes the same limits to `RuleSetCatalog(IEnumerable<RuleSetAsset>, RuleSetLimits)`, so accepting a non-default limit such as `AllowProvisionalAdGuard` in prevalidation cannot silently make an entry unavailable under default compilation limits. Read-only access is not a lock or a consistent snapshot against a concurrent writer; serialize all writers and readers that must observe a stable bundle.

Loading is a fixed snapshot: later feed updates may atomically change the store, but do not
change this catalog or a `PolicySnapshot` compiled from it. Reload the catalog and recompile
the policy for the next host start to adopt a new store bundle. This adapter does not watch
files, schedule checks, download data, roll back the store, or hot-reload live policy.

## Caller-supplied SRS v5 assets

Callers with already-encoded SRS v5 payloads use `RuleSetAsset` and `RuleSetCatalog`. The
catalog eagerly decodes each asset once with `SrsV5.Load` under `RuleSetLimits.Default` (or the
limits passed to the two-argument catalog constructor), then serves only immutable in-memory
results. There is no file discovery, download, or
source-format conversion here.

```csharp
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

## Match outcomes

`CompiledRuleSetMatcher.Match(FlowFacts)` is used by both catalog paths and maps outcomes as
follows.

| Compiled SRS v5 result | Policy matcher result |
|---|---|
| `Matched` | `Matched` (reason includes rule index and prior skipped count) |
| `NotMatched` | `NotMatched` |
| `Skipped` | `Unknown` (never a negative match) |
| unknown numeric outcome or exception | `Failed` |

`Match(null)` returns `Failed` without throwing. Unexpected evaluation exceptions are caught
and returned as `Failed`; the policy evaluator turns `Failed` into a fail-closed decision.
`Unsupported` is a resolution-time outcome for caller-supplied assets: decoding rejects
unsupported features before a matcher can be created, so no match-time rule-set `Unsupported`
status is invented.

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

`RuleSetCatalog` always calls `SrsV5.Load(asset.Encoded)` with default limits, and the built-in
loader also uses `RuleSetLimits.Default`. The provisional RuleSets AdGuard behavior
(`AllowProvisionalAdGuard`) is therefore disabled on both paths and a tag-16 rule loads as
`Unsupported` for caller-supplied assets. This adapter exposes no switch to enable the
provisional behavior and does not claim AdGuard compatibility.

## Known limits

- RuleSets semantics are the project's v5 profile, not a verified official v5 specification.
- Only the facts listed above are represented. Policy-only or unassociated facts remain unknown.
- Caller-supplied version strings are catalog metadata, not read from the SRS payload or
  validated as semantic versions. The built-in path has one release id for all 16 sets and
  no per-set version to report.
- The built-in adapter exposes only the fixed embedded release and takes an already opened
  `BuiltinRuleSetCatalog`. `ActiveBundlePolicyRuleSetCatalog` is a strict one-shot snapshot
  loader for an already-persisted update-store bundle, not a directory scanner, downloader,
  watcher, or hot-reload mechanism.

## Verification

```sh
dotnet build src/TsubasaSharp.Policy.RuleSets/TsubasaSharp.Policy.RuleSets.csproj --nologo
dotnet test tests/TsubasaSharp.Policy.RuleSets.Tests/TsubasaSharp.Policy.RuleSets.Tests.csproj --nologo -v:q
```

The tests cover programmatically built SRS v5 fixtures and the real embedded 16-set catalog.
Fixtures use reserved documentation names and addresses only. Coverage includes fact mapping,
all three match outcomes, load classification, version mismatch, identity/immutability,
Policy compile plus evaluate, built-in resolution and policy evaluation, and provisional
AdGuard remaining disabled.
