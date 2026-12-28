# TsubasaSharp.RuleSets.Update

**Verified, atomic client-side data updates for canonical SRS v5 rule sets.**

TsubasaSharp.RuleSets.Update accepts an application-owned, strictly versioned update manifest
(optionally signed), downloads rule data over HTTPS, verifies every set, compiles all 16 sets with
`SrsV5.Load` and atomically switches a locally stored bundle. The previous and builtin bundles are
retained, and a manual local rollback is available.

## Overview

### At a glance

| Area | Detail |
| --- | --- |
| Target framework | `net11.0` |
| Runtime dependency | `TsubasaSharp.RuleSets` only |
| State | One `RuleSetBundleStore` root (state, bundles, staging) |
| Activation | All 16 sets verified and compiled before one state-file commit |
| Publisher authentication | TLS by default; optional pinned BCL ECDSA P-256 envelope |
| Execution | Library calls only; no timer, daemon, OS service or built-in feed |

> [!IMPORTANT]
> No real distribution channel, domain, feed, signing key or PKI is shipped. The host must call
> `CheckIfDueAsync` on its own lifecycle hooks or call `CheckAndApplyAsync` explicitly. TLS alone
> is not publisher authentication; results without a pinned key report
> `RuleSetPublisherAuthentication.TlsOnly`.

## Capabilities

- **Strict manifest contract.** An exact schema, fixed 16-set catalog, positive sizes and counts,
  version monotonicity and a publisher-defined source/channel label must all match.
- **Verified downloads.** HTTPS only, same-origin redirects, bounded response sizes and timeouts,
  optional retries and a rule-count guard evaluated before set downloads.
- **Whole-bundle validation.** Every set's length, SHA-256, declared top-level rule count and
  compiled form are checked before activation.
- **Atomic switch and rollback.** The state file is the commit point. Failed candidates leave the
  current bundle untouched; `LoadActiveAsync` falls back to last-good and the builtin bundle, and
  `RollbackAsync` restores the previous local bundle.
- **Replay and downgrade protection.** A rolled-back version, a lower version or the same version
  with different content is rejected.
- **Optional publisher signatures.** A self-contained ES256 envelope verified with BCL
  `ECDsa.VerifyData` can be required against explicitly pinned P-256 public keys.

## Usage

### Host flow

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

The `FeedUri` above is an example placeholder; there is no built-in production endpoint. A host
must reload `LoadActiveAsync()` after an update or rollback. The service publishes
`CompiledRuleSet` objects to the host; it does not install rules, change host policy, issue
actions or touch proxies, DNS commands or accounts.

### Store layout and lifecycle

```text
<root>/state.json                         strict, versioned state; no absolute path or URL
<root>/bundles/<bundleId>/manifest.json   exact accepted manifest bytes
<root>/bundles/<bundleId>/<id>.srs        all 16 canonical v5 set files
<root>/staging/<guid>/                    transient write area; cleared on store construction
```

`bundleId` is `v<version>-<first 16 hex of manifest SHA-256>`. A store is intended for **one writer
process per root**; it has no cross-process lock. One `RuleSetUpdateService` serializes its own
calls with a semaphore. Store construction clears `staging`, so a caller that must not mutate a
store (for example a status check) should use `RuleSetBundleStore.ReadStateReadOnly(rootPath)` plus
a read-only catalog loader. Readers still require external writer serialization.

`InitializeBuiltinAsync` accepts the host-supplied `RuleSetBundleSource` (manifest bytes plus 16 v5
set byte arrays), validates its manifest schema and every set with `SrsV5.Load`, stores it and
seeds `builtin = current` on a new root. Repeating it with the same builtin content is idempotent
and does not reset an accepted update. Supplying a different builtin to an already initialized
root is rejected as `BundleInvalid`; replacing the app-shipped builtin needs an explicit migration
that is not implemented here.

`LoadActiveAsync` verifies the current manifest SHA-256, every set's SHA-256, size and declared
rule count, and recompiles all sets. If the current bundle fails it falls back to `previous` and
then `builtin`, persists that choice and records the failed version in `rolledBackFrom`. If all
candidates fail it throws `RuleSetBundleException(BundleInvalid)`. Call it at host startup and
after updates as well as rollbacks.

`DescribeRollback()` returns a `RuleSetBundleDiff` from current to previous with per-set rule
counts, byte delta and changed flag. It mutates nothing. `RollbackAsync()` validates `previous`,
makes it current, consumes `previous` and remembers the abandoned current as `rolledBackFrom`. A
missing previous bundle is `NoPreviousBundle`. The automatic updater refuses to reinstall a
rolled-back version (`RolledBackVersionRejected`); a genuinely newer version can still be
accepted. Rollback performs no download.

A successful upgrade sets `previous` to the bundle that was current, leaves `builtin` intact, clears
`rolledBackFrom` and prunes bundles other than builtin, current and previous. State uses schema
`tsubasa.ruleset-v5-update-state` v1 with strict fields: `builtin`, `current`, `previous` and
`rolledBackFrom` descriptors, `manifestETag`, `consecutiveFailures`, `lastAttempt`, `lastSuccess`
and `nextEarliestAttemptAt`. It contains no absolute paths, URLs, credentials or account
identifiers. A malformed state file causes `StateReadError` at store construction and is never
silently reset.

## How it works

### Owned update manifest v1

The application-owned manifest is not the human-readable canonical manifest. Its schema marker is
`tsubasa.ruleset-v5-update` with `schemaVersion` `1`. Every field below is required; a missing
field, unknown field, wrong type, duplicate JSON key, comment or trailing comma fails.

| Field | Contract |
| --- | --- |
| `schema`, `schemaVersion` | Exact identifiers above. A different schema gives `UnknownManifestSchema`; another version gives `UnsupportedSchemaVersion`. |
| `source`, `channel` | Must equal `options.ExpectedSource` and `options.ExpectedChannel` (defaults `tsubasa-rules-v5` / `stable`). |
| `bundleVersion` | Positive integer, strictly increasing relative to local state. |
| `publishedAt` | UTC timestamp ending in `Z`; more than `MaxPublishedAtSkew` in the future gives `PublishedInFuture`. |
| `minClientVersion` | Strict `MAJOR.MINOR.PATCH`; must not exceed `options.ClientVersion`. |
| `format`, `formatVersion`, `encodingProfile` | Exactly `SRS`, `5` and `tsubasa.rules-v5-canonical/1`. |
| `totalBytes`, `totalRules` | Positive totals equal to the sums over `sets`. Each set's `bytes` and `rules` must be positive. |
| `sets` | Exactly the fixed 16 catalog IDs, each once: `id`, `file` = `id + ".srs"`, `bytes`, lowercase 64-hex `sha256`, `rules`. Unknown, renamed, duplicate, deleted or mismatched entries give `SetCatalogMismatch`. |
| `generator`, `license` | Non-empty display metadata strings of at most 256 characters; provenance content is the publisher's responsibility. |

The fixed IDs live in `RuleSetCatalog`: `airlane-cn`, `airlane-ads`, `airlane-gfw`,
`airlane-google`, `airlane-microsoft`, `airlane-apple`, `airlane-ai`, `airlane-streaming`,
`airlane-gaming`, `airlane-social`, `airlane-dev`, `airlane-private`, `airlane-iran`,
`airlane-iran-blocked`, `airlane-russia` and `airlane-ru-blocked`. Set order in the array is not
significant. `rules` is the count of top-level compiled rules (`CompiledRuleSet.Rules.Count`),
which must equal `CompiledRuleSet.Statistics.RuleCount`. A mismatch or empty compiled set fails
before activation; zero `rules` fails early with `EmptySet`.

Version policy uses the pair (bundleVersion, exact manifest SHA-256): same version and same digest
is `NoUpdate/AlreadyCurrent`; same version with a different payload is
`SameVersionDifferentPayload`; a lower version is `VersionDowngrade`; a rolled-back version is
`RolledBackVersionRejected`. The candidate must pass the count guard for the total and for each
set. By default, a drop greater than 50% or growth above 4x versus current is `RuleCountAnomaly`
and stops before any set download. `RuleCountGuard.AllowAbnormalChange = true` is an explicit
operator override of that guard only; all hash, size, v5 and rule-count checks still apply.

The fixture `tests/TsubasaSharp.RuleSets.Update.Tests/Fixtures/canonical-v5-v20261227.update.json`
is a concrete URL-free v1 manifest for the 16 real canonical v5 files (38 top-level rules,
1,950,339 bytes). The canonical project manifest is data provenance, not an accepted update
document. See the [fixture notes](../../tests/TsubasaSharp.RuleSets.Update.Tests/Fixtures/README.md).

### Atomic activation and failure behavior

An update downloads all 16 sets into memory, compares each declared length, SHA-256 and top-level
rule count, and calls `SrsV5.Load` on every set before activation. It then writes the manifest and
all 16 files into a unique staging directory, renames the complete directory into `bundles/`, and
writes `state.json` through a temporary file plus `File.Move(..., overwrite: true)`. That state
write is the commit point; `current` and `previous` switch together. A failure before that point
leaves `current` and its validated files untouched, and staging is deleted.

A crash can leave only a fully validated bundle directory or a staging directory; the store clears
staging on construction and reuses an existing bundle directory only after full revalidation. A
partial set is never activated.

A failed check records `lastAttempt`, `consecutiveFailures` and `nextEarliestAttemptAt` without
changing `current`, `previous` or `lastSuccess`. `CheckAndApplyAsync` returns a `Failed` result with
a stable `RuleSetUpdateReason` for validation, HTTP and file errors; `CheckIfDueAsync` returns
`null` only when no attempt is due. Cancelling the caller token records a `Cancelled` attempt and
rethrows `OperationCanceledException`. `StateReadError`, `StateWriteError`, `BundleInvalid` and
`NoPreviousBundle` are store exceptions; service attempts report their failure as results.

### Publisher authentication

An optional self-contained envelope (schema `tsubasa.ruleset-v5-update-envelope`, version `1`)
carries these exact fields: `schema`, `schemaVersion`, `keyId`, `algorithm` = `ES256`, `payload`
(unpadded base64url of the exact manifest bytes) and `signature` (unpadded base64url of the
64-byte IEEE P1363 `r||s` value). Verification uses BCL `ECDsa.VerifyData` with SHA-256 over the
decoded payload bytes. No canonicalization is applied.

Configure pinned public keys with `RuleSetUpdateOptions.PinnedPublisherKeys`: `KeyId` plus Base64
SubjectPublicKeyInfo. Keys must be NIST P-256 and up to eight unique key IDs are allowed. When any
key is pinned, an unsigned manifest fails `MissingSignature`; a valid envelope must name a pinned
`keyId`. Unknown key IDs are `UnknownSigningKey` and a bad or tampered signature is
`InvalidSignature` before manifest parsing. `RequireSignedManifest = true` requires at least one
pinned key at construction. When no key is pinned, a signed envelope is rejected with
`UnknownSigningKey`; a raw manifest may be accepted, and the result is explicitly `TlsOnly`. No
real public key, private key, rotation infrastructure or PKI is included. Production callers need
to supply and protect their own pinned key out of band.

### HTTPS, redirects and retry

- `RuleSetUpdateOptions.FeedUri` must be an absolute HTTPS URL without user info. The production
  constructor creates its own `SocketsHttpHandler` and relies on platform certificate validation.
  There is no public handler or callback injection; an internal constructor accepting a test
  handler exists only for tests.
- Only `GET` is sent. The manifest request carries `If-None-Match` only when state has an ETag.
  Set requests are resolved with `new Uri(FeedUri, setId + ".srs")` under the same directory as the
  manifest URL. No other protocol, format path or account cloud is tried.
- Redirects (301, 302, 303, 307, 308) are followed manually only to the exact same HTTPS origin
  (scheme, host and effective port) and never to a URI with user info. Cross-origin or plaintext
  redirects are `RedirectRejected`; exceeding `MaxRedirects` is `TooManyRedirects`. Every hop is
  a `GET`.
- No `Authorization`, `Cookie`, `DPoP` or proxy credential header is added. Cookies and credentials
  are disabled on the production handler and automatic decompression is off.
- Per-request timeout (`RequestTimeout`, default 20 s) uses the injected `TimeProvider`. Defaults:
  manifest at most 512 KiB, each set at most 32 MiB, total at most 64 MiB and at most 4 redirects.
  A response above the read limit is `ResponseTooLarge`; a short body or `Content-Length` mismatch
  is `IncompleteDownload`. Downloaded bytes must match the manifest before parsing.
- Retryable per-request failures (408, 429, 5xx, network, timeout and incomplete responses) retry
  up to `Retry.MaxAttempts` (default 3) with exponential backoff from `BaseDelay` 1 s, capped at
  `MaxDelay` 30 s and downward jitter of `JitterFraction` 0.25. Other HTTP errors and TLS
  validation failures are not retried. Separate scheduler backoff is described below.
- A 304 is `NoUpdate/NotModified304` only when the request actually carried `If-None-Match`; an
  unsolicited 304 is `Failed/UnexpectedNotModified`. A current manifest returned again is
  `NoUpdate/AlreadyCurrent`. `lastSuccess` is updated only after a verified activation.

`RuleSetUpdateOptions.Schedule` defaults to a 12-hour check interval. Consecutive failures start
at 15 minutes and double up to 24 hours, with 25% downward jitter by default. All times are
recorded in state through the injected time provider.

## Security and boundaries

- **Host-driven only.** There is no timer, daemon or operating-system scheduler. Persisted state
  carries the next earliest attempt and failure backoff; the host invokes checks on its lifecycle
  hooks or its own timer. Host integration and OS background scheduling are not included.
- **No production channel or trust provisioning.** No domain, feed, deployed endpoint, signing key
  or PKI is delivered. With no pinned key, acceptance is TLS-only. The optional P-256 path is
  implemented and tested but not provisioned.
- **Single writer.** No cross-process lock is implemented. Coordinate all writers to one store
  root; read-only callers require external serialization.
- **Scope of change.** Only the store's bundle directory and `state.json` are written. Builtin
  package files are not overwritten, and replacing an app-shipped builtin at an existing root is
  not implemented.
- **License labels.** This library stores the manifest's `license` string and does not adjudicate
  licenses; external license and notice compliance is a publisher/host obligation.

## Verification and current status

```bash
dotnet test tests/TsubasaSharp.RuleSets.Update.Tests/TsubasaSharp.RuleSets.Update.Tests.csproj
```

Tests use a real loopback Kestrel HTTPS server with a test-only self-signed P-256 certificate
accepted only by the internal test seam, plus an injected `TimeProvider` and deterministic random.
They verify that the production constructor rejects that certificate using system trust. The suite
compiles the 16 real canonical v5 files under `Fixtures/canonical-v5-v20261227` (with the upstream
MIT `LICENSE` and `NOTICE.md`) and small generated v5 sets for negative variants.

Coverage includes strict manifest and envelope parsing, pinned-signature success and tamper,
unknown-key and missing-signature failures, canonical upgrade, persisted ETag 304, already-current,
replay, downgrade and rollback refusal, metadata and limit guards, hash, size and rule-count
mismatches, half-download and 404 cases, legacy and broken payloads, failed-update retention across
restart, fallback and manual rollback, staging cleanup, restart persistence, timeout, cancellation
and retry with injected time, same-origin and rejected redirects, response limits, unsolicited 304
responses and the absence of credential headers. Tests do not contact any external network.

## Related documentation

- [TsubasaSharp.RuleSets](../TsubasaSharp.RuleSets/README.md) — wire format, compiler and matcher.
- [TsubasaSharp.RuleSets.Feed](../TsubasaSharp.RuleSets.Feed/README.md) — optional host-driven feed
  and offline bootstrap built on this update path.
- [TsubasaSharp.RuleSets.Builtin](../TsubasaSharp.RuleSets.Builtin/README.md) — embedded builtin
  release.
- [Update test fixtures](../../tests/TsubasaSharp.RuleSets.Update.Tests/Fixtures/README.md) —
  provenance and metadata for the canonical v5 test data.
- [Documentation index](../../docs/en/index.md).
