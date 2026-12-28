# TsubasaSharp.RuleSets.Feed

Host-driven, data-only sync for the public `MirrorGroup/airlane-rulesets` GitHub release feed. It reads GitHub's latest-release metadata and the release's JSON rule sources, converts every source through the in-repo canonical v5 pipeline, then hands the complete candidate to `TsubasaSharp.RuleSets.Update` for verification, compilation and atomic activation in a `RuleSetBundleStore`. It never downloads or loads upstream binary `.srs` files.

Targets `net11.0`. It is a library: it installs no service or daemon. `RuleSetFeedScheduler` is an awaitable loop the host starts and cancels; constructing it starts no task, and its waits use the supplied `TimeProvider`.

## Host usage

The host owns the clock/timer and must call the feed from its own lifecycle hook (startup, resume, or a periodic callback). Typical flow:

```csharp
var store = new RuleSetBundleStore(appRulesRoot);
await store.InitializeBuiltinAsync(appBuiltinSource, cancellationToken);

var options = new RuleSetFeedOptions(); // public repository, daily gate, standard bounds
using var feed = new RuleSetFeedService(store, options);

RuleSetFeedResult? check = await feed.CheckIfDueAsync(cancellationToken); // null when not due
if (check is { Status: RuleSetFeedStatus.Updated })
{
    RuleSetBundle active = await store.LoadActiveAsync(cancellationToken);
    // Recompile is already done: active.Sets contains the verified v5 rule sets.
}
```

Use `CheckAndApplyAsync` to ignore the persisted next-check time. `CheckIfDueAsync` and `CheckAndApplyAsync` return a `RuleSetFeedResult` with stable `Status`, `Reason`, `Detail`, candidate hashes and the active bundle. A failed check is a returned result, not an exception. `RuleSetFeedState` persists the feed's ETag, last-successful release tag/version/source hash, failure count, last attempt and `NextEarliestCheckAt` in `feed-state.json` next to the store's `state.json`. Those last-success fields are historical: after a local rollback they can still name the rolled-back release until a newer release succeeds. The host should call `store.LoadActiveAsync()` at startup and after an update: the store also falls back to its last-good bundle if active files fail verification.

For a foreground host lifecycle, start the optional `RuleSetFeedScheduler` on the same service instance and cancel it before disposing that service:

```csharp
var scheduler = new RuleSetFeedScheduler(feed, result =>
{
    // Log only the bounded Status/Reason/candidate hashes; never log response bodies or URLs.
});
await scheduler.RunAsync(cancellationToken); // completes normally after cancellation
```

`RunAsync` checks immediately only when the durable daily gate is due, otherwise waits for `NextEarliestCheckAt` on the injected clock. It calls `CheckIfDueAsync` one at a time, invokes the callback synchronously for each completed result (including failures), and never loops on a failure before the backoff gate. A second concurrent call on the same scheduler throws `InvalidOperationException`; an unexpected missing next-check time uses a one-minute guard, and waits clamp at 30 days. Cancellation ends the loop without a callback. The host owns this task; there is no OS timer, service, daemon, or thread created by the library. A host that must not accept the Update store's last-good/previous fallback can load only the persisted `Current` bundle with `ActiveBundlePolicyRuleSetCatalog.LoadAsync(store)` before its next start.

The default schedule is 24 hours. Failure backoff starts at 15 minutes, doubles up to 24 hours, and has 25% downward jitter by default. State is path-free and contains no URL, response body, credential, or secret. A caller-supplied `HttpClient` is accepted, but automatic redirects must be disabled: a client-followed redirect fails `RedirectRejected`. The parameterless constructor creates its own client with cookies, decompression and automatic redirects disabled.

## Sync pipeline

1. `GET https://api.github.com/repos/MirrorGroup/airlane-rulesets/releases/latest` (conditional request when a stored ETag exists and the last-successful feed version still equals the active store version). A 304 after rollback or fallback is not treated as an active success: metadata is fetched unconditionally so the normal candidate and Update rollback/replay checks still run. Drafts, prereleases, unsupported tags and future-dated releases are rejected. Tags must be `vYYYYMMDD`; the numeric date is the bundle version, so an older or rolled-back version cannot be installed.
2. Require the GitHub release asset `manifest.json`, plus all 16 fixed-catalog assets `airlane-*.json`. A legacy release with only `.srs` assets is rejected before any binary is requested. Each asset must have a `sha256:` digest and a bounded positive size.
3. Download and hash the upstream manifest; its JSON sources require manifest `version` 1, exact fields, the fixed 16 set ids, and a `files.json.sha256` for every set. The manifest `json` hashes must equal the GitHub asset digests. All 16 JSON sources are downloaded and checked against both digests and declared sizes before conversion.
4. Copy only those verified JSON bytes into a temporary staging directory with the manifest and call the existing `RuleDocumentPipeline` / `SrsV5Encoder` canonical pipeline. Upstream binary `.srs`/MRS/list/YAML assets are never read, decoded, executed or passed to `SrsV5.Load`. Unsupported source conditions and schema changes fail closed with `UnsupportedFormat`.
5. Build the application-owned update manifest, send it with the encoded v5 sets through the existing `RuleSetUpdateService` in-memory transport. That service applies source/channel/version/count checks and hash/size checks, compiles all 16 sets with `SrsV5.Load`, and only then switches the bundle atomically. It retains the previous and builtin bundles; `store.RollbackAsync()` restores last-good locally and rejects replay of that version on the next feed check.

### Trust and rejection boundaries

- Network access is HTTPS-only on port 443, with no userinfo or fragment, and only allowlisted hosts: `api.github.com`, `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`. Redirects are followed manually (default at most 4) and every hop is rechecked. Response bodies are bounded even when `Content-Length` is absent; every request uses the configured timeout and the caller's cancellation token.
- Integrity is anchored in the GitHub release metadata `digest` supplied over TLS. This slice has no offline publisher signature or pinned feed key; it does not claim authentication beyond GitHub/TLS plus those digests. Existing signed-envelope support in `TsubasaSharp.RuleSets.Update` remains available to direct Update callers.
- An allowlisted redirect target receives only the normal request; cookies are disabled and no credentials are attached. Error/result details do not include URLs, redirect query strings or response bodies. The ETag is the only response header value persisted.
- Strict upstream parsing means a future change to the upstream manifest or source JSON can stop syncing. That is intentional: unsupported input is rejected and the active bundle is left untouched rather than partially converted.

## Default limits

| Resource | Default |
| --- | --- |
| One HTTP request | 30 s, at most 4 redirects |
| GitHub release metadata | 2 MiB |
| Upstream manifest | 512 KiB |
| One JSON source | 8 MiB |
| All JSON sources | 32 MiB |
| One converted v5 set | 32 MiB |
| All converted v5 sets | 64 MiB |
| Generated update manifest | 1 MiB |
| Rule count guard | existing Update default: drops >50% or growth >4x. Runs inside Update after all upstream JSON responses have been downloaded and converted, before loading converted v5 sets. |

All are configurable through `RuleSetFeedOptions`; the existing `RuleSetUpdateOptions` limits are applied to the generated update by the Update service. A fresh daily check is gated by `NextEarliestCheckAt`, and failures back off; the gate is supplied by the host's clock (`TimeProvider`).

## Tests and observed upstream support

Run the unit suite from the repository root:

```text
dotnet test tests/TsubasaSharp.RuleSets.Feed.Tests/TsubasaSharp.RuleSets.Feed.Tests.csproj
```

Tests use synthetic fixtures and an in-memory HTTP handler: positive JSON-to-v5 conversion/atomic switch with daily gating and ETag; manifest and source tamper; missing asset/partial release; legacy-only release and manifest; unsupported JSON condition; encoder-only format rejection; invalid option labels rejected at construction with no HTTP request; downgrade; rolled-back replay including post-rollback 304 revalidation; blocked/allowlisted redirects; plain HTTP/unknown host rejection; bounded unknown-length response; timeout through injected clock. Scheduler tests cover daily gating without early checks, rejection of a concurrent loop, and prompt in-flight cancellation without a result callback.

A live public-feed probe on 2026-12-28 (ignored scratch only, not part of the test suite) started from a real v20261227 source conversion and successfully installed upstream release `v20261228`: 16 sets, 38 compiled top-level rules, 1,953,399 v5 bytes, generated bundle manifest SHA-256 `b9e3acad3735eed0376a56aeb4753c9a765ded7346ee7401c3a9020235569721`, with source manifest SHA-256 `bf2582ee8e29ea01f0792a7ad2f984a644aab11d823d450eea082eee2d4b684f`. That confirms the current upstream JSON shape is supported; it does not broaden the strict schema above.
