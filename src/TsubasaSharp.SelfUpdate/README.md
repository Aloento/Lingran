# TsubasaSharp.SelfUpdate

Reusable, policy-free core for explicit signed self-update trials (the v313.05 install/trial/rollback flow).
It builds on `TsubasaSharp.Update` (signed feed verification, pinned HTTPS downloader) and
`TsubasaSharp.Rollout` (safe archive extraction, archive limits). It does not own a CLI, HTTP endpoint,
configuration schema, timer, or supervisor: the host calls the explicit methods below.

## Security model

- **Trust anchors are mandatory.** `SelfUpdateOptions.TrustStore` has no default and there is no built-in demo key.
  Feed signatures, channels and minimum-version rules are verified by `UpdateWorkflow`; the asset SHA-256 is
  verified by `UpdateDownloader` and re-checked after staging.
- **Version rules.** A feed older than the installed version is `DowngradeRejected`; the same version with the
  same asset is `UpToDate` and with a different asset is `VersionConflict`; `minVersion`, channel, platform,
  runtime identifier, asset kind and archive format are all checked before anything is downloaded/extracted.
- **Safe extraction.** `.tar.gz`/`.tgz`/`.zip` only, through `ReleaseArchiveExtractor` with configurable
  `ReleaseArchiveLimits`: links, traversal, duplicates, oversized/too many entries are rejected. The payload
  entry is a caller-configured forward-slash relative path (no dot segments, no rooted/backslash paths).
- **Atomic files.** State, journal, binary, backup and staged payload are written via temp file + atomic rename.
  The state file is strict JSON with a schema, fixed property set and hash/version/generation invariants.

## Public API (`SelfUpdateService`)

```csharp
var layout = new SelfUpdateLayout(installDirectory, "tsubasa-sharp", stateDirectory: null);
var options = new SelfUpdateOptions
{
    FeedUrl = "https://updates.example/channels/stable/latest.json",
    Channel = "stable",
    Platform = UpdatePlatform.Linux,
    RuntimeIdentifier = "linux-x64",
    AssetKind = UpdateAssetKind.Cli,
    TrustStore = myPinnedTrustStore,          // required
    InstalledVersion = "1.0.0",               // seed when no state exists yet
    PayloadEntryPath = "tsubasa-sharp",
    TrialDuration = TimeSpan.FromSeconds(60),
};
using var service = new SelfUpdateService(layout, options, httpClient: null);
```

| Method | Purpose |
| --- | --- |
| `Task<SelfUpdateResult> TriggerAsync(CancellationToken)` | Explicit update only: recover any interrupted transaction, verify the feed, download and verify the asset, stage it under `releases/<version>-<sha12>/`, write the activation journal, save `.before`, switch the installed binary, commit the trial state. Returns `TrialStarted` with `Trial` (or `UpToDate` / `Failed`). Never polls and never waits for a deadline. |
| `Task<SelfUpdateState> GetStateAsync(CancellationToken)` | Durable state, or the seeded initial state. Throws `InvalidDataException` when the file is corrupt. |
| `Task<SelfUpdateResult> KeepAsync(SelfUpdateTrialTicket, CancellationToken)` | Confirms the trial if the generation/token match and the deadline has not passed. Advances the generation, records `LastConfirmation`, clears the trial. Idempotent: repeating returns `AlreadyKept`; an expired trial is rolled back (`TrialExpired`). |
| `Task<SelfUpdateResult> KeepAsync(long generation, string token, CancellationToken)` | Same, for a host that only has the durable state after a restart. |
| `Task<SelfUpdateResult> EvaluateTrialAsync(SelfUpdateTrialHealth, CancellationToken)` | Host health report: `Healthy` before the deadline → `TrialPending`; `StartFailed` / `Unhealthy` / `Unreachable` / `Healthy` after the deadline → rollback with the matching `FailureCode` (`TrialStartFailed`, `TrialUnhealthy`, `TrialUnreachable`, `TrialExpired`). |
| `Task<SelfUpdateResult> RollbackAsync(CancellationToken)` | Explicit rollback: restores the previous binary from `.before` and its state, cancelling an active trial or reinstating the previous release kept after `Keep`; `NothingToDo` when neither exists. |
| `Task<SelfUpdateResult> RecoverAsync(CancellationToken)` | Startup recovery from the durable journal; resolves an interrupted activation by committing it (trial) or rolling it back, and an interrupted rollback by completing it. Idempotent; `TriggerAsync` also invokes this automatically. |
| `Layout` | The resolved paths for the host (binary, `.before`, releases, state, journal, lock). |

`SelfUpdateTrialTicket` contains `Generation`, `ConfirmationToken` (43-char base64url, 256 random bits),
`StartedAt`, `Deadline`, `TargetVersion`, `PreviousVersion`; `SelfUpdateTrialTicket.FromTrial(state.Trial)`
projects a persisted trial after a restart. All results carry `Status`, `FailureCode`, `Detail`, the resulting
`State`, and when relevant `Trial`, `Check`, `DownloadError`, `Recovery` and `Warnings`.

## On-disk layout

```
<install>/<binary>                      installed binary (switched atomically)
<install>/<binary>.before               previous binary (exists while state records a previous release)
<install>/releases/<version>-<sha12>/   staged release payloads (validated by signed asset hash)
<state>/state.json                      durable generation, installed/previous metadata, active trial, last confirmation
<state>/transaction.json                activation/rollback journal while a transaction is in flight
<state>/lock                            cross-process exclusive lock (contending calls return OperationInProgress)
<state>/staging, downloads             scratch asset/download directories
<state>/backups/<sha>.bin               preserved older `.before` while a newer trial is pending
```

State semantics: an active trial records `StateBefore` (the complete pre-activation state), target version/release/
artifact/binary hashes, deadline and token. `Generation` increases on every committed activation, confirmation and
rollback. `Previous*` is the immediately previous installed release; `Keep` leaves it (and `.before`) in place so
explicit rollback stays available. When a second trial replaces a kept release, the older backup is preserved in the
backup store; aborting that trial restores both the kept release and its own `.before`. Backup bytes are always
verified against the SHA-256 recorded in state before being restored; missing/corrupt backups refuse the operation
without touching the installed binary.

## Host integration (follow-up, not in this pass)

1. Build options from the host's existing config/trust anchors; keep the trust store out of this core.
2. Call `TriggerAsync` only from an explicit update request. On `TrialStarted`, restart/re-exec into the newly
   installed binary and pass the trial ticket to the process that serves the trial.
3. The trial process must answer `KeepAsync(ticket)` once it can serve requests (or the host confirms on its
   behalf); otherwise the host must call `EvaluateTrialAsync` (start failure, unhealthy, unreachable, timer past
   `Deadline`) which rolls back. There is no internal timer or polling loop: the supervisor/runtime owns timing.
4. After any crash/restart call `RecoverAsync` before serving; `TriggerAsync` also recovers automatically.
5. CLI/HTTP/config schema and server lifecycle wiring are intentionally left for the follow-up.

## Tests

`tests/TsubasaSharp.SelfUpdate.Tests` (xunit, temp directories, ECDSA-signed feeds, stub HTTP, fake clock, fake
health): `TriggerTests`, `TrialRollbackTests`, `RecoveryTests`, `FaultInjectionTests`, `ApiAndStateTests`.
They cover signed-feed and hash rejection, downgrade/conflict/min-version/asset rules, traversal archives, trial
confirmation/timeout/health, explicit and automatic rollback, crash and fault injection at every step, idempotence,
lock contention, cancellation, disposition, strict state/journal validation and path/config validation.
