# TsubasaSharp.RuleSets.Feed

**Host-driven, data-only synchronization from the public AirLane GitHub release feed.**

TsubasaSharp.RuleSets.Feed reads the latest release metadata for `MirrorGroup/airlane-rulesets`,
downloads its verified JSON rule sources, converts all 16 sets through the in-repo canonical v5
pipeline and hands the complete candidate to `TsubasaSharp.RuleSets.Update` for validation,
compilation and atomic activation. It never downloads or loads upstream binary `.srs` files.

## Overview

### At a glance

| Area | Detail |
| --- | --- |
| Target framework | `net11.0` |
| Execution model | Host-started, awaitable library; no service, daemon or OS timer |
| Source | GitHub latest-release metadata and the release's JSON rule sources |
| Validation | HTTPS, allowlisted hosts, strict schemas, hashes, bounds and full v5 compilation |
| Activation | Existing `RuleSetBundleStore` transaction with last-good fallback and rollback |
| State | `feed-state.json` beside the store's `state.json` |

> [!IMPORTANT]
> The feed trusts GitHub release metadata over TLS and the digests it carries. It has no offline
> publisher signature or pinned feed key. The public feed is not a production distribution
> channel, and the library installs no daemon or schedule of its own: the host supplies the
> lifecycle, clock and timer.

## Capabilities

- **Host-driven scheduling.** Check only when due, persist the next-check time, or call
  `CheckAndApplyAsync` explicitly. `RuleSetFeedScheduler` is an awaitable loop the host starts and
  cancels; constructing it starts no task, and waits use the supplied `TimeProvider`.
- **Strict release intake.** Requires a dated release tag, the fixed 16-set catalog, a JSON
  manifest and all 16 JSON sources. Hashes, sizes and digests are checked before conversion;
  legacy binary-only releases are rejected before any binary is requested.
- **Canonical local conversion.** Only verified JSON bytes enter the `RuleDocumentPipeline` and
  `SrsV5Encoder`. Upstream `.srs`, MRS, list and YAML assets are never decoded or executed.
- **Verified activation.** All 16 converted v5 sets are compiled by `SrsV5.Load` inside the Update
  transaction before the active bundle switches. Previous and builtin bundles remain available.
- **Offline bootstrap.** A new store can be initialized from the embedded `v20261227` release
  without a network request.
- **Bounded I/O and state.** HTTPS-only, allowlisted hosts, manual same-origin redirects, response
  size limits, timeouts and path-free state.

## Usage

### Host integration

The host owns the clock and calls the feed from its own lifecycle hooks:

```csharp
var store = new RuleSetBundleStore(appRulesRoot);
await store.InitializeBuiltinAsync(appBuiltinSource, cancellationToken);

var options = new RuleSetFeedOptions(); // public repository, daily gate, standard bounds
using var feed = new RuleSetFeedService(store, options);

RuleSetFeedResult? check = await feed.CheckIfDueAsync(cancellationToken); // null when not due
if (check is { Status: RuleSetFeedStatus.Updated })
{
    RuleSetBundle active = await store.LoadActiveAsync(cancellationToken);
    // Compilation is already done: active.Sets contains the verified v5 rule sets.
}
```

`CheckIfDueAsync` respects the persisted next-check time; `CheckAndApplyAsync` ignores it. Both
return a `RuleSetFeedResult` with stable `Status`, `Reason`, `Detail`, candidate hashes and the
active bundle. A failed check is a returned result, not an exception. Call `store.LoadActiveAsync()`
at startup and after an update; the store also falls back to its last-good bundle if the active
files fail verification.

`RuleSetFeedState` persists the feed's ETag, last-successful release tag, version and source hash,
failure count, last attempt and `NextEarliestCheckAt`. Those last-success fields are historical:
after a local rollback they can still name the rolled-back release until a newer release succeeds.
A host that must not accept the store's last-good or previous fallback can load only the persisted
`Current` bundle with `ActiveBundlePolicyRuleSetCatalog.LoadAsync(store)` before its next start.

### Foreground scheduler

For a foreground host lifecycle, start the optional `RuleSetFeedScheduler` on the same service
instance and cancel it before disposing that service:

```csharp
var scheduler = new RuleSetFeedScheduler(feed, result =>
{
    // Log only bounded Status, Reason and candidate hashes; never log response bodies or URLs.
});
await scheduler.RunAsync(cancellationToken); // completes normally after cancellation
```

`RunAsync` checks immediately only when the durable daily gate is due; otherwise it waits for
`NextEarliestCheckAt` on the injected clock. It calls `CheckIfDueAsync` one at a time, invokes the
callback synchronously for each completed result (including failures), and never loops on a
failure before the backoff gate. A second concurrent call on the same scheduler throws
`InvalidOperationException`. A missing next-check time uses a one-minute guard, and waits clamp at
30 days. Cancellation ends the loop without a callback. No OS timer, service, daemon or thread is
created by the library.

The default schedule is 24 hours. Failure backoff starts at 15 minutes, doubles up to 24 hours and
has 25% downward jitter by default. State is path-free and contains no URL, response body,
credential or secret.

A caller-supplied `HttpClient` is accepted, but automatic redirects must be disabled; a
client-followed redirect fails `RedirectRejected`. The parameterless constructor creates a client
with cookies, decompression and automatic redirects disabled.

### Offline embedded bootstrap

`RuleSetEmbeddedStoreBootstrap.InitializeAsync(root, options, cancellationToken)` is the explicit
offline first-install path for a store later used by the feed. It takes defensive copies of the
validated embedded `v20261227` SRS v5 encodings from `BuiltinRuleSetCatalog.OpenDefault()`, checks
their byte counts and hashes against the builtin catalog, generates the app-owned Update manifest
through the same Feed writer and hands the complete source to
`RuleSetBundleStore.InitializeBuiltinAsync`. No caller-supplied source bytes, upstream binary
`.srs`, network, process or source-format conversion is involved. The Update validation and
compilation pass runs over all 16 sets before the state commit.

A fresh store receives bundle `v20261227-7d40a8d226eb171c` (16 sets, 38 top-level rules and
1,950,339 v5 bytes). The pinned publication time is `2026-12-27T06:56:09Z`; the canonical
manifest's `source.generatedAt` is a different field and is not substituted for it.

The destination must be missing, empty or contain only recognizable store-owned `bundles` or
`staging` leftovers. Other non-empty directories and files are rejected untouched. Repeating the
bootstrap on a valid initialized store is idempotent: it revalidates without rewriting `state.json`
and never resets an accepted update, `Previous` or a manual rollback marker. A damaged initialized
store is rejected, not repaired. Failure before the state commit leaves no active `state.json`
bundle. Use options consistent with the later feed service (source, channel, limits). The library
performs no cross-process locking, so serialize bootstrap, scheduler and all other store writers.
The CLI exposes the same operation as `tsubasa rule-sets-bootstrap --store <directory>`.

## How it works

### Sync pipeline

1. **Read release metadata.** `GET
   https://api.github.com/repos/MirrorGroup/airlane-rulesets/releases/latest`. A conditional
   request is sent only when a stored ETag exists and the last-successful feed version still
   equals the active store version. A 304 after rollback or fallback is not an active success:
   metadata is fetched unconditionally so the normal candidate, rollback and replay checks run.
   Drafts, prereleases, unsupported tags and future-dated releases are rejected. Tags must be
   `vYYYYMMDD`; the numeric date is the bundle version, so an older or rolled-back version cannot
   be installed.
2. **Require release assets.** The release must provide `manifest.json` and all 16 fixed-catalog
   `airlane-*.json` assets. A legacy release with only `.srs` assets is rejected before any
   binary is requested. Each asset needs a `sha256:` digest and a bounded positive size.
3. **Verify the manifest and sources.** The upstream manifest requires JSON source support
   (`version` 1), exact fields, the fixed 16 set IDs and a `files.json.sha256` for every set. Its
   `json` hashes must equal the GitHub asset digests. All 16 JSON sources are downloaded and
   checked against both digests and declared sizes before conversion.
4. **Convert in a temporary staging directory.** Only those verified JSON bytes are copied with
   the manifest and passed to the `RuleDocumentPipeline` / `SrsV5Encoder` canonical pipeline.
   Upstream binary `.srs`, MRS, list and YAML assets are never read, decoded, executed or passed to
   `SrsV5.Load`. Unsupported source conditions and schema changes fail closed with
   `UnsupportedFormat`.
5. **Apply through Update.** The application-owned update manifest is built and sent with the
   encoded v5 sets through the existing `RuleSetUpdateService` in-memory transport. That service
   applies source, channel, version and count checks plus hash and size checks, compiles all 16
   sets with `SrsV5.Load` and only then switches the bundle atomically. It retains the previous
   and builtin bundles. `store.RollbackAsync()` restores last-good locally, and the next feed check
   rejects replay of that version.

### Trust and rejection boundaries

- Network access is HTTPS-only on port 443, with no user info or fragment, and only to
  allowlisted hosts: `api.github.com`, `github.com`, `objects.githubusercontent.com` and
  `release-assets.githubusercontent.com`. Redirects are followed manually (default at most 4) and
  every hop is rechecked. Response bodies are bounded even when `Content-Length` is absent; every
  request uses the configured timeout and the caller's cancellation token.
- Integrity is anchored in the GitHub release metadata `digest` supplied over TLS. This library
  has no offline publisher signature or pinned feed key. Existing signed-envelope support in
  `TsubasaSharp.RuleSets.Update` remains available to direct Update callers.
- An allowlisted redirect target receives only the normal request; cookies are disabled and no
  credentials are attached. Error and result details omit URLs, redirect query strings and
  response bodies. The ETag is the only response header value persisted.
- Strict upstream parsing means a future change to the upstream manifest or source JSON can stop
  syncing. That is intentional: unsupported input is rejected, the active bundle is left
  untouched, and no partial conversion is applied.
- Source and channel labels are validated when `RuleSetFeedOptions` is constructed, before any
  HTTP request, and must match the Update manifest contract.

### Default limits

| Resource | Default |
| --- | --- |
| One HTTP request | 30 s, at most 4 redirects |
| GitHub release metadata | 2 MiB |
| Upstream manifest | 512 KiB |
| One JSON source | 8 MiB |
| All JSON sources | 32 MiB |
| One converted v5 set | 32 MiB |
| All converted v5 sets | 64 MiB |
| Generated update manifest | `RuleSetFeedOptions.MaxManifestBytes` (default 512 KiB; accepted range 1–16 MiB) |
| Rule count guard | Update default: drop above 50% or growth above 4x, evaluated after download and conversion but before loading converted sets |

All limits are configurable through `RuleSetFeedOptions`; the matching `RuleSetUpdateOptions`
limits apply to the generated update. A fresh daily check is gated by `NextEarliestCheckAt`, and
failures back off. The gate uses the host's `TimeProvider`.

## Security and boundaries

- This is a data-only library. It does not modify host policy, install rules, change DNS, or
  issue routing or proxy commands. The host must reload `LoadActiveAsync()` after activation.
- Only JSON sources are processed. Converting untrusted data stays within the strict schemas,
  size limits and v5 resource bounds of `TsubasaSharp.RuleSets`.
- The feed does not overcome store ownership: one writer process per store root is required, and
  there is no cross-process lock. Do not run bootstrap, scheduling, rollback or the feed
  concurrently against the same directory.
- No live credentials, production feed domain, signing key or publisher PKI is supplied. The
  public GitHub release endpoint is the only source this library is designed to read.

## Verification and current status

```bash
dotnet test tests/TsubasaSharp.RuleSets.Feed.Tests/TsubasaSharp.RuleSets.Feed.Tests.csproj
```

Tests use synthetic fixtures and an in-memory HTTP handler; they never contact an external
network or use live credentials. Coverage includes JSON-to-v5 conversion and atomic switching,
daily gating and ETag behavior, manifest and source tamper, missing assets, legacy-only releases,
unsupported conditions, format rejection, option validation before HTTP, downgrade and
rolled-back replay (including post-rollback 304 revalidation), redirect and host rejection,
bounded unknown-length responses and timeout. Scheduler tests cover daily gating, single-flight
behavior and prompt cancellation. Bootstrap tests cover fresh offline initialization against the
pinned manifest and time, idempotent repeats, non-reset of updated and rolled-back stores,
tamper and destination rejection, and configured limits propagated to compilation and the Update
transaction.

## Related documentation

- [TsubasaSharp.RuleSets](../TsubasaSharp.RuleSets/README.md) — wire profile, compiler and matcher.
- [TsubasaSharp.RuleSets.Update](../TsubasaSharp.RuleSets.Update/README.md) — manifest, verification,
  atomic store and publisher-authentication details.
- [TsubasaSharp.RuleSets.Builtin](../TsubasaSharp.RuleSets.Builtin/README.md) — embedded release used
  by offline bootstrap.
- [TsubasaSharp.RuleSets.Tool](../TsubasaSharp.RuleSets.Tool/README.md) — canonical JSON-to-v5 build
  pipeline.
- [Documentation index](../../docs/en/index.md).
