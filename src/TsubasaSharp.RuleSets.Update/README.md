# TsubasaSharp.RuleSets.Update

Client-side data-update slice for canonical SRS v5 rule sets. It accepts only an application-owned, strictly versioned update manifest (optionally signed), downloads rule data over HTTPS, verifies every set, compiles all 16 sets with `SrsV5.Load`, and atomically switches a locally stored bundle. The previous bundle and the builtin bundle are retained; a manual local rollback is available.

Targets `net11.0`. The only runtime project reference is `TsubasaSharp.RuleSets`; no third-party runtime package is used.

## Status and boundaries - read first

- **No real distribution channel is delivered.** There is no production feed host, domain, channel, signing key or PKI provisioning, and this slice creates no Release, deployment or feed. Tests use only `example.test` names, RFC-reserved addresses and a loopback Kestrel HTTPS fixture.
- **The library is not a background service.** It has no timer, daemon or operating-system scheduler, and does not run while the host process is closed. The host must call `CheckIfDueAsync` on its own lifecycle hooks (startup, resume, network change, or its own timer) or call `CheckAndApplyAsync` explicitly. Persisted state carries the next-earliest time and failure backoff. **Six-platform host integration has not been wired in this slice.**
- **TLS-only is not publisher authentication.** With no pinned publisher key, an accepted manifest is authenticated only by the platform-validated HTTPS connection, and results report `RuleSetPublisherAuthentication.TlsOnly`. Optional pinned BCL ECDSA P-256 verification is implemented, but no real key is configured or shipped; there is no claim of strong offline publisher authentication. See [Publisher authentication](#publisher-authentication).
- **Scope of change:** only the library's bundle directory and `state.json`. It publishes `CompiledRuleSet` objects to the host; it does not install rules, change host policy, issue actions/proxies/DNS commands, touch accounts or overwrite builtin rule packages. The host must reload `LoadActiveAsync()` after an update or rollback.
- **No release channel or publisher trust is configured.** Real distribution channels, domains, signing-key and PKI provisioning are outside this library.

## Layout and store lifecycle

```text
<root>/state.json                         strict, versioned state; no absolute path or URL
<root>/bundles/<bundleId>/manifest.json   exact accepted manifest bytes
<root>/bundles/<bundleId>/<id>.srs        all 16 canonical v5 set files
<root>/staging/<guid>/                    transient write area; cleared on store construction
```

`bundleId` is `v<version>-<first 16 hex of manifest SHA-256>`. A store is intended for **one writer process per root**; it has no cross-process lock. One `RuleSetUpdateService` serializes its own calls with a semaphore. Store construction clears `staging`; a caller that must not mutate a store (for example a status check) should use `RuleSetBundleStore.ReadStateReadOnly(rootPath)` plus a read-only catalog loader instead, and readers still require external writer serialization.

Typical host flow:

```csharp
string root = Path.Combine(appDataDirectory, "rules");
var store = new RuleSetBundleStore(root);
await store.InitializeBuiltinAsync(builtinV5Source, cancellationToken); // validates all 16 sets first
RuleSetBundle active = await store.LoadActiveAsync(cancellationToken);

var options = new RuleSetUpdateOptions
{
    FeedUri = new Uri("https://updates.example.test/stable/manifest.json"), // placeholder, not a configured channel
};
using var updater = new RuleSetUpdateService(store, options);
RuleSetUpdateResult? result = await updater.CheckIfDueAsync(cancellationToken); // null => not due
if (result is { Status: RuleSetUpdateStatus.Updated })
{
    active = await store.LoadActiveAsync(cancellationToken);
    // Use active.Sets (IReadOnlyList<CompiledRuleSet>) for matching.
}
```

`InitializeBuiltinAsync` accepts the host-supplied `RuleSetBundleSource` (manifest bytes plus 16 v5 set byte arrays), validates its own manifest schema and every set with `SrsV5.Load`, stores it, and seeds `builtin = current` on a new root. Repeating it with the same builtin content is idempotent and does not reset an accepted update. Supplying a different builtin to an already initialized root is rejected as `BundleInvalid`; app-shipped-builtin replacement needs an explicit migration and is not implemented in this slice.

- `LoadActiveAsync` verifies the current manifest SHA-256, all 16 file SHA-256/sizes/declared rule counts and recompiles every set. If current fails, it falls back to `previous` and then `builtin`, persisting that choice and moving the failed version to `rolledBackFrom`. If all candidates fail it throws `RuleSetBundleException(BundleInvalid)`. Call it at host startup as well as after an update.
- `DescribeRollback()` returns a `RuleSetBundleDiff` (current to previous) with per-set old/new rule counts, byte delta and changed flag. It does not mutate anything.
- `RollbackAsync()` validates `previous` first, then makes it current and consumes `previous`; the abandoned current is remembered as `rolledBackFrom`. A missing previous is `NoPreviousBundle`. The automatic updater will refuse to reinstall that rolled-back version (`RolledBackVersionRejected`); a genuinely newer version can still be accepted. Rollback is a local operation and downloads nothing.
- A successful upgrade sets `previous` to the bundle that was current, leaves `builtin` intact, clears `rolledBackFrom`, and prunes bundles other than builtin/current/previous.

State uses schema `tsubasa.ruleset-v5-update-state` v1 (strict fields, duplicate/unknown fields rejected). It records `builtin`, `current`, `previous`, `rolledBackFrom` descriptors (version, manifest SHA-256, publish time, totals and 16 set summaries), `manifestETag`, `consecutiveFailures`, `lastAttempt` (at, status, reason, detail, candidate version), `lastSuccess` and `nextEarliestAttemptAt`. It contains **no absolute paths, URLs, credentials or account identifiers**. A malformed state file causes `RuleSetBundleException(StateReadError)` at store construction; it is never silently reset.

### Atomic activation and failure behavior

An update downloads all 16 sets into memory, compares declared length, SHA-256, and declared top-level rule count, and calls `SrsV5.Load` on every set before activation. It then writes the manifest plus all 16 files into a unique staging directory, renames the complete directory into `bundles/`, and uses a temp-file plus `File.Move(..., overwrite: true)` to atomically write `state.json`. The state write is the commit point; `current` and `previous` switch together. A failure before that point leaves `current` and its validated files untouched, and staging is deleted. A crash can leave only a fully validated directory or a staging directory; the store clears staging on construction and reuses an existing bundle directory only after full revalidation. Half a set is never activated.

A failed check records `lastAttempt`/`consecutiveFailures`/`nextEarliestAttemptAt` but does not change `current`, `previous` or `lastSuccess`. `CheckAndApplyAsync` returns a `Failed` result with a stable `RuleSetUpdateReason` for validation, HTTP and file errors; `CheckIfDueAsync` returns `null` only when no attempt is due. Cancelling the caller token records a `Cancelled` attempt and rethrows `OperationCanceledException`. `StateReadError`, `StateWriteError`, `BundleInvalid`, `NoPreviousBundle` are store exceptions; service attempts report their failure as a result.

## Owned update manifest v1

The application-owned manifest is **not** the human-readable canonical manifest. Its exact schema marker is `tsubasa.ruleset-v5-update` with `schemaVersion` 1. Every field below is required; any missing field, unknown field, wrong type, duplicate JSON key, comment or trailing comma fails.

| Field | Contract |
| --- | --- |
| `schema`, `schemaVersion` | Exact strings/numbers above. Another `schema` gives `UnknownManifestSchema`; another schema version gives `UnsupportedSchemaVersion`. |
| `source`, `channel` | Must equal `options.ExpectedSource` / `ExpectedChannel` (defaults `tsubasa-rules-v5` / `stable`). |
| `bundleVersion` | Positive integer, monotonically increasing relative to local state. |
| `publishedAt` | UTC timestamp ending in `Z`; later than the check time by more than `MaxPublishedAtSkew` gives `PublishedInFuture`. |
| `minClientVersion` | Strict `MAJOR.MINOR.PATCH`; it must not be above `options.ClientVersion`. |
| `format`, `formatVersion`, `encodingProfile` | Exactly `SRS`, `5` and `tsubasa.rules-v5-canonical/1`. Old formats or other profiles are rejected. |
| `totalBytes`, `totalRules` | Positive totals; both must equal the sums over `sets`. Each set `bytes` and `rules` must be positive. |
| `sets` | Exactly the fixed 16 catalog ids, each once: id, `file` = `id + ".srs"`, `bytes`, lowercase 64-hex `sha256`, `rules`. Unknown/renamed/duplicate/deleted ids or file names give `SetCatalogMismatch`. |
| `generator`, `license` | Non-empty display metadata strings (up to 256 chars); provenance content is the publisher's responsibility. |

The fixed ids live in `RuleSetCatalog`: `airlane-cn`, `airlane-ads`, `airlane-gfw`, `airlane-google`, `airlane-microsoft`, `airlane-apple`, `airlane-ai`, `airlane-streaming`, `airlane-gaming`, `airlane-social`, `airlane-dev`, `airlane-private`, `airlane-iran`, `airlane-iran-blocked`, `airlane-russia`, `airlane-ru-blocked`. Set order in the array is not significant. `rules` is the count of **top-level compiled rules** (`CompiledRuleSet.Rules.Count`), which must also equal `CompiledRuleSet.Statistics.RuleCount`; a mismatch or empty compiled set fails before activation. A zero `rules` value fails early with `EmptySet`.

Version policy uses the pair (bundleVersion, exact manifest SHA-256): same version and same manifest digest is `NoUpdate/AlreadyCurrent`; same version with a different payload is `SameVersionDifferentPayload`; a lower version is `VersionDowngrade`. After a manual rollback, the rolled-back version is refused as `RolledBackVersionRejected`. A candidate must pass the count guard for the total and for each set: by default a drop of more than 50% or growth above 4x versus current is `RuleCountAnomaly` and stops **before any set download**. `RuleCountGuard.AllowAbnormalChange = true` is an explicit operator override of that guard only; every hash/size/v5/rule-count check still applies.

The test fixture `tests/TsubasaSharp.RuleSets.Update.Tests/Fixtures/canonical-v5-v20261227.update.json` is a concrete, URL-free v1 manifest for the 16 real canonical v5 files (38 top-level rules, 1,950,339 bytes). The canonical project manifest is data provenance, not an accepted update document.

## Publisher authentication

An optional self-contained envelope (schema `tsubasa.ruleset-v5-update-envelope`, version 1) carries these exact fields: `schema`, `schemaVersion`, `keyId`, `algorithm` = `ES256`, `payload` (unpadded base64url of the exact manifest bytes), and `signature` (unpadded base64url of the 64-byte IEEE P1363 `r||s` value). Verification uses BCL `ECDsa.VerifyData` with SHA-256 over the decoded payload bytes. No canonicalization is applied.

Configure pinned public keys with `RuleSetUpdateOptions.PinnedPublisherKeys`: `KeyId` plus Base64 SubjectPublicKeyInfo. Keys must be NIST P-256; up to eight unique key ids are allowed. When any key is pinned, an unsigned manifest fails `MissingSignature` and a valid envelope must name a pinned `keyId`; unknown key id is `UnknownSigningKey` and a bad or tampered signature is `InvalidSignature` before manifest parsing. Setting `RequireSignedManifest = true` requires at least one pinned key at construction. When no key is pinned, a signed envelope is rejected with `UnknownSigningKey`; a raw manifest may be accepted, but the result is explicitly `TlsOnly`. No real public key, private key, rotation infrastructure or PKI is included. Production callers needing publisher authentication must supply and protect their own pinned key out of band.

## HTTPS, redirects and retry behavior

`RuleSetUpdateOptions.FeedUri` must be an absolute HTTPS URL without userinfo. The production constructor creates its own `SocketsHttpHandler` and relies on platform certificate validation. There is no public handler/callback injection; the internal constructor taking a test handler exists only for tests.

- Only `GET` is sent. The manifest request carries `If-None-Match` only when state has an ETag. Set requests are relative to `FeedUri` by `new Uri(FeedUri, setId + ".srs")` and are fetched under the same directory as a normal manifest URL; no other protocol, format path or account cloud is tried.
- Redirects (301/302/303/307/308) are followed manually only to the exact same HTTPS origin (scheme, host and effective port) and not to a URI with userinfo. Cross-origin or plaintext redirects are `RedirectRejected`; exceeding `MaxRedirects` is `TooManyRedirects`. There is no HSTS-based expansion. Every hop remains a GET.
- No `Authorization`, `Cookie`, `DPoP` or proxy credential header is added; cookies and credentials are disabled on the production handler, and automatic decompression is off.
- Per-request timeout (`RequestTimeout`, default 20 s) is enforced through the injected `TimeProvider`. Defaults: manifest ≤ 512 KiB, each set ≤ 32 MiB, total ≤ 64 MiB, redirects ≤ 4. A response over the read limit is `ResponseTooLarge`; a short body or Content-Length mismatch is `IncompleteDownload`. Downloaded bytes must match the manifest before parsing.
- Retryable per-request failures (408, 429, 5xx, network/timeout/incomplete responses) retry up to `Retry.MaxAttempts` (default 3) with exponential backoff from `BaseDelay` 1 s, capped at `MaxDelay` 30 s and downward jitter of `JitterFraction` 0.25. Other HTTP errors and TLS validation failures are not retried. Owned scheduler backoff is separate: successful/no-update checks schedule the next check after `Schedule.CheckInterval` (default 12 h); consecutive failures start at 15 min, double up to 24 h, and are jittered down by 25% by default. All of this is recorded in state through the injected time provider.
- A 304 is `NoUpdate/NotModified304` only when the request actually carried `If-None-Match`; an unsolicited 304 is `Failed/UnexpectedNotModified`. A current manifest returned again is `NoUpdate/AlreadyCurrent`. `lastSuccess` is updated only after a verified activation.

## Tests

```text
dotnet test tests/TsubasaSharp.RuleSets.Update.Tests/TsubasaSharp.RuleSets.Update.Tests.csproj
```

The 51-test suite uses a real loopback Kestrel HTTPS server with a test-only self-signed P-256 certificate accepted only by the internal test seam, plus an injected `TimeProvider` and deterministic random. It verifies that the production constructor rejects that certificate using system trust. It also compiles the 16 real canonical v5 files (copied to `Fixtures/canonical-v5-v20261227` together with the upstream MIT `LICENSE` and `NOTICE.md`) and generated small v5 sets for negative variants.

Coverage includes strict manifest/envelope parsing, pinned-signature success and tamper/unknown-key/missing-signature failures, canonical upgrade, persisted ETag 304, already-current, replay/downgrade/rollback refusal, metadata and limit guards, hash/size/rule-count mismatches, half-download/404, old v4/JSON/broken/empty set payloads, failed-update retention across restart, fallback and manual rollback, staging cleanup, restart persistence, timeout/cancel/retry with injected time, same-origin redirects and cross-origin/plaintext rejection, response-size limits, unsolicited 304s, and the absence of credential headers. Tests do not contact any external network. The fixture `README.md` records source attribution.

## Known gaps

- No production channel/domain, no deployed feed, no signing key/PKI provisioning and no real Release. Publisher authentication without a pinned key is explicitly TLS-only; the optional P-256 path is implemented and tested but not provisioned.
- No host integration or OS background scheduling is included. State and scheduling APIs are in place for a host to call.
- Replacing the app-shipped builtin at an existing root, and cross-process writer coordination, are not implemented. A changed builtin is rejected; use one writer process per root.
- External license/notice compliance for any future real distribution is a publisher/host obligation; this library stores the manifest's `license` label but does not adjudicate licenses.
