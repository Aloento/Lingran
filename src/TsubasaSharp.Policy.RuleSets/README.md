# TsubasaSharp.Policy.RuleSets

**Bridges policy rule-set lookups to compiled TsubasaSharp RuleSets matchers.**

This adapter joins the policy rule-set seam (`IRuleSetCatalog` / `IRuleSetMatcher`) to compiled SRS v5 sets from `TsubasaSharp.RuleSets`. It adds no third-party dependency, network, file, DNS, clock, or process I/O and defines no wire protocol. The SRS v5 profile remains the project-provisional profile described in [the RuleSets module README](../TsubasaSharp.RuleSets/README.md); this adapter adds no evidence of upstream wire compatibility.

## Overview

| Catalog | Source | Use |
| --- | --- | --- |
| `BuiltinPolicyRuleSetCatalog` | Fixed embedded release `v20261227`, 16 sets | `OpenDefault()` for the canonical built-in catalog |
| `ActiveBundlePolicyRuleSetCatalog` | Current bundle persisted by `RuleSetBundleStore` | One-shot load for an explicit host start or read-only check |
| `RuleSetCatalog` | Caller-supplied `RuleSetAsset` payloads | Already-encoded SRS v5 bytes supplied by the caller |

All three are immutable once loaded. They are adapters only: they do not download, schedule, watch, select a bundle, or activate policy.

## Capabilities

- **Built-in release.** `BuiltinPolicyRuleSetCatalog.OpenDefault()` wraps already validated and compiled embedded sets without decoding their SRS bytes again.
- **Store-backed bundles.** `ActiveBundlePolicyRuleSetCatalog.LoadAsync(store)` validates and compiles exactly the store's `Current` bundle, never falling back to `Previous` or embedded data.
- **Read-only loading.** `LoadReadOnlyAsync(...)` validates and compiles without constructing a store, creating directories, cleaning staging, or writing state.
- **Exact version handling.** A null or whitespace `requiredVersion` means any version; a non-blank requirement must match exactly.
- **Deterministic results.** Catalog entries and IDs sort ordinally and are case-sensitive. Failed payloads never produce a matcher.
- **Truthful fact mapping.** Only facts with direct RuleSets equivalents are mapped; all others remain unknown and cause the relevant rule to skip.

## Built-in embedded release

```csharp
using TsubasaSharp.Policy;
using TsubasaSharp.Policy.RuleSets;

BuiltinPolicyRuleSetCatalog catalog = BuiltinPolicyRuleSetCatalog.OpenDefault();
PolicyCompilationResult compiled = PolicyCompiler.Compile(document, new PolicyCompileOptions
{
    RuleSets = catalog,
});
```

`BuiltinRuleSetCatalog` has already validated and compiled the embedded sets; this adapter wraps those `CompiledRuleSet` instances without decoding SRS bytes again. `BuiltinCatalog` exposes the same underlying catalog. `ReleaseId` is currently `v20261227` and is both the built-in release id and the version of every matcher in this view. It is release-level metadata, not a per-set SRS version. `Entries` has one `Available` entry per built-in set, sorted ordinal by id. IDs are case-sensitive.

A null or whitespace `requiredVersion` means any version; another requirement must equal `ReleaseId` exactly (after `PolicyCompiler`'s normal trim) or `Resolve` returns `VersionMismatch` with the declared `ResolvedVersion` and no matcher. Unknown ids return `NotFound`. Every set is already loaded, so a successful lookup returns a cached matcher; this view has no `Unsupported` or `Unavailable` entry.

Opening is all-or-nothing. If the built-in release cannot be validated or compiled, `OpenDefault()` propagates `BuiltinRuleSetLoadException`; it returns no partial adapter and has no empty-catalog fallback. The public constructor wraps another successfully opened `BuiltinRuleSetCatalog` using the same already-compiled source. It cannot build a built-in view from arbitrary unvalidated bytes. `OpenDefault()` and every resolved matcher are cached and reusable; `Entries` is an immutable snapshot.

Embedded sets compile with `RuleSetLimits.Default`, so provisional AdGuard behavior remains disabled. This adapter adds no switch to enable it.

## Store-backed active bundle

`ActiveBundlePolicyRuleSetCatalog.LoadAsync(store)` compiles exactly the `Current` bundle persisted by `RuleSetBundleStore` without calling `LoadActiveAsync` or mutating store state. It never falls back to `Previous`, the built-in catalog, or the embedded release. This is the adapter used by an explicit CLI `--rule-set-store`.

```csharp
RuleSetBundleStore store = new(appOwnedStoreRoot);
ActiveBundlePolicyRuleSetCatalog catalog = await ActiveBundlePolicyRuleSetCatalog.LoadAsync(store);
PolicyCompilationResult compiled = PolicyCompiler.Compile(document, new PolicyCompileOptions
{
    RuleSets = catalog,
});
```

The adapter validates the state descriptor against the manifest and the files under `bundles/<bundleId>/`: manifest SHA-256, the fixed 16 IDs and file names, each set's size, SHA-256, `SrsV5` decode under the store limits, non-zero rule counts, and manifest totals. All 16 sets must compile to available entries. Missing, corrupt, inconsistent, or unsupported data throws `RuleSetBundleException` with reason `BundleInvalid`; there is no partial catalog. `Version` is `v` plus the bundle version and is used as every set's matcher version. `Descriptor` and `Entries` describe this loaded snapshot.

The store overload uses `store.Limits` and `ActiveBundlePolicyRuleSetCatalog.DefaultMaxManifestBytes` (1 MiB) by default; `LoadAsync(store, maxManifestBytes, cancellationToken)` accepts a caller-configured manifest cap (1–16 MiB). `LoadReadOnlyAsync(rootPath, limits, maxManifestBytes, cancellationToken)` is the non-mutating variant for status checks and `check-config`: it reads `state.json` through `RuleSetBundleStore.ReadStateReadOnly`, never constructs a store, creates directories, cleans `staging`, or writes state. It takes the same store limits and manifest cap. The loader validates and compiles every set with those limits and passes the same limits to `RuleSetCatalog(IEnumerable<RuleSetAsset>, RuleSetLimits)`, so accepting a non-default limit such as `AllowProvisionalAdGuard` in prevalidation cannot silently make an entry unavailable under default compilation limits. Read-only access is not a lock or a consistent snapshot against a concurrent writer; serialize all writers and readers that must observe a stable bundle.

Loading is a fixed snapshot: later feed updates may atomically change the store but do not change this catalog or a `PolicySnapshot` compiled from it. Reload the catalog and recompile policy for the next host start to adopt a new store bundle. This adapter does not watch files, schedule checks, download data, roll back the store, or hot-reload live policy.

## Caller-supplied SRS v5 assets

Callers with already-encoded SRS v5 payloads use `RuleSetAsset` and `RuleSetCatalog`. The catalog eagerly decodes each asset once with `SrsV5.Load` under `RuleSetLimits.Default` (or the limits passed to the two-argument constructor), then serves only immutable in-memory results. There is no file discovery, download, or source-format conversion here.

```csharp
RuleSetAsset asset = new("builtin-main", "1.0.0", encodedSrsV5Bytes);
RuleSetCatalog catalog = new([asset]);
PolicyCompilationResult compiled = PolicyCompiler.Compile(document, new PolicyCompileOptions
{
    RuleSets = catalog,
});
```

`RuleSetAsset.Id`, `RuleSetAsset.Version`, and `RuleSetAsset.Encoded` are immutable copies. An id must be unique under ordinal comparison. `Entries` sorts by ordinal id and records fixed load state (`Available`, `Unsupported`, or `Unavailable`) with a diagnostic for failures.

`RuleSetCatalog.Resolve(id, requiredVersion)` uses this precedence:

1. Unknown id → `NotFound` (ordinal, case-sensitive).
2. Non-empty declared version differs from a non-null, non-whitespace `requiredVersion` → `VersionMismatch` with the declared `ResolvedVersion`, even when the payload could not load.
3. Available payload → `Resolved` with the cached matcher.
4. `UnsupportedVersion`, `UnsupportedFeature`, or `UnsupportedRegex` load error → `Unsupported`.
5. Every other load exception → `Unavailable`.

A null or whitespace `requiredVersion` means any version. A non-blank requirement is compared exactly as supplied; `PolicyCompiler` trims it before calling `Resolve`. Failed loads never produce a matcher. Setup errors such as duplicate ids are rejected while constructing the catalog. The catalog is immutable after construction and safe to read concurrently.

## Match outcomes

`CompiledRuleSetMatcher.Match(FlowFacts)` is used by both catalog paths and maps outcomes as follows:

| Compiled SRS v5 result | Policy matcher result |
| --- | --- |
| `Matched` | `Matched` — reason includes rule index and prior skipped count |
| `NotMatched` | `NotMatched` |
| `Skipped` | `Unknown` — never a negative match |
| Unknown numeric outcome or exception | `Failed` |

`Match(null)` returns `Failed` without throwing. Unexpected evaluation exceptions are caught and returned as `Failed`; the policy evaluator turns `Failed` into a fail-closed decision. `Unsupported` is a resolution-time outcome for caller-supplied assets: decoding rejects unsupported features before a matcher exists, so no match-time `Unsupported` status is invented.

## Fact mapping

`RuleSetMatchFactsMapper.ToMatchFacts` maps only facts with direct RuleSets equivalents: effective non-ambiguous `Domain`, source and destination address and port, TCP/UDP `Transport` as the lowercase RuleSets `Network` string, process name, package name, Wi-Fi SSID, and the four common network types (Wi-Fi, cellular, Ethernet, other). Names and SSID are passed without case or whitespace rewriting. Policy VPN, loopback, missing network type, ICMP, ICMPv6, and other transport remain unknown (`null`) because RuleSets has no equivalent for them. Unknown and ambiguous domains also remain null.

RuleSets `QueryType`, `ProcessPath`, `WifiBssid`, `NetworkIsExpensive`, `NetworkIsConstrained`, `InterfaceAddresses`, and `DefaultInterfaceAddresses` stay null: Policy facts do not supply them or do not map a Policy network type to individual interface addresses. Policy interface name, interface-address list, application protocol, and Fake-IP binding are not RuleSet facts. Leaving a condition's fact unknown makes that RuleSet rule skip rather than silently decide a negative result for the whole set.

## AdGuard status

`RuleSetCatalog` always calls `SrsV5.Load(asset.Encoded)` with default limits, and the built-in loader also uses `RuleSetLimits.Default`. The provisional RuleSets AdGuard behavior (`AllowProvisionalAdGuard`) is therefore disabled on both paths, and a tag-16 rule loads as `Unsupported` for caller-supplied assets. This adapter exposes no switch to enable the provisional behavior and does not claim AdGuard compatibility.

## Security and boundaries

- RuleSets semantics are the project's v5 profile, not a verified official v5 specification. This adapter does not establish upstream wire compatibility.
- Only the facts listed above are represented. Policy-only or unassociated facts remain unknown, and unknown facts skip rather than allow.
- Caller-supplied version strings are catalog metadata, not read from the SRS payload or validated as semantic versions. The built-in path has one release id for all 16 sets and no per-set version.
- The built-in adapter exposes only the fixed embedded release and takes an already opened `BuiltinRuleSetCatalog`. `ActiveBundlePolicyRuleSetCatalog` is a strict one-shot snapshot loader for an already-persisted update-store bundle — not a directory scanner, downloader, watcher, or hot-reload mechanism.
- No rule-set data leaves the process through this library. Do not feed untrusted files as `RuleSetAsset` without the caller's own resource policy; decoding is bounded, but the integrator owns provenance and activation.

## Verification and current status

```bash
dotnet build src/TsubasaSharp.Policy.RuleSets/TsubasaSharp.Policy.RuleSets.csproj --nologo
dotnet test tests/TsubasaSharp.Policy.RuleSets.Tests/TsubasaSharp.Policy.RuleSets.Tests.csproj --nologo -v:q
```

Tests cover programmatically built SRS v5 fixtures and the real embedded 16-set catalog. Fixtures use reserved documentation names and addresses only. Coverage includes fact mapping, all three match outcomes, load classification, version mismatch, identity and immutability, Policy compile plus evaluate, built-in resolution and policy evaluation, and provisional AdGuard remaining disabled.

## Related documentation

- [TsubasaSharp.Policy](../TsubasaSharp.Policy/README.md) — the evaluator and compiler that consume the catalog.
- [TsubasaSharp.Policy.Entry](../TsubasaSharp.Policy.Entry/README.md) — the entry-facing gate over compiled policy.
- [TsubasaSharp.RuleSets](../TsubasaSharp.RuleSets/README.md) — the SRS v5 profile and compiled set model.
- [TsubasaSharp.RuleSets.Update](../TsubasaSharp.RuleSets.Update/README.md) — the persisted bundle store this adapter reads.
