# TsubasaSharp.SelfUpdate

Reusable, policy-free core for explicit signed self-update trials (the v313.05 install/trial/rollback flow).
It builds on `TsubasaSharp.Update` (signed feed verification, pinned HTTPS downloader) and
`TsubasaSharp.Rollout` (safe archive extraction, archive limits). The library itself owns no CLI, HTTP endpoint,
configuration schema, timer, or supervisor: the host calls the explicit methods below. The opt-in host
wiring lives in `TsubasaSharp.Cli` as `tsubasa-sharp self-update` and `serve --self-update-*`, documented below.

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

## CLI (`tsubasa-sharp self-update`)

`tsubasa-sharp self-update status|check|trigger|keep|rollback|recover|evaluate [options]` is the explicit,
foreground command surface. Nothing polls: only `check` and `trigger` contact the feed, and only `trigger`
downloads, extracts, stages or installs anything. `--help` prints the full option list.

- Trust and feed are mandatory for `check`/`trigger`: `--feed URL` (HTTPS) and `--trust FILE`. The trust file is
  either one ECDSA P-256 SubjectPublicKeyInfo public-key PEM block plus `--key-id ID`, or a JSON document
  `{ "schema": "tsubasa.self-update-trust", "version": 1, "keys": [{ "keyId", "publicKeyPem" }] }` (1-8 keys,
  unique ids, no unknown fields). There is no built-in or demo key. Pinned trust, signature, channel, version,
  minVersion, RID, asset kind and hash verification are the same `UpdateWorkflow`/`UpdateDownloader` checks as
  the core.
- `status`, `keep`, `rollback`, `recover` and `evaluate` use the layout only (`--install-dir`, `--state-dir`,
  `--binary`, `--installed-version`; defaults: this CLI's directory, `<install-dir>/.self-update`,
  `tsubasa-sharp[.exe]` and this build's version). They refuse feed/trust/asset flags and never touch the network.
- `trigger` returns a one-time ticket (`generation`, `confirmationToken`, `startedAt`, `deadline`, target and
  previous version) in the result. `keep --ticket FILE` accepts either the whole trigger JSON or its `ticket`
  object; `--generation N --token TOKEN` is the same confirmation without a file. `evaluate --health
  healthy|start-failed|unhealthy|unreachable` applies an externally observed verdict. `recover` finishes an
  interrupted switch/rollback from the durable journal and is idempotent.
- Every value also has a `TSUBASA_SELF_UPDATE_*` environment default (an explicit flag wins):
  `FEED`, `TRUST`, `KEY_ID`, `CHANNEL`, `PLATFORM`, `RID`, `ASSET_KIND`, `INSTALL_DIR`, `BINARY`, `STATE_DIR`,
  `PAYLOAD_ENTRY`, `TRIAL_DURATION` (plain seconds, or `500ms`/`60s`/`2m`, 1 s..1 h; default 60 s) and
  `INSTALLED_VERSION`. `--allow-insecure-loopback` is a flag-only test switch (no environment default).
  `--trial-duration` and `--payload-entry` are feed/activation policy options and are refused by the
  layout-only commands.
- `--json` prints one compact document with `schema: "tsubasa-sharp.self-update"`, `v: 1`, `operation`, `ok`,
  `status`, `failureCode`, `detail`, `state`, `trial`, `ticket`, `recovery`, `check`, `downloadError`, `warnings`
  and (for `status`/`check`) `context`. `state`/`trial` never contain the confirmation token; `ticket` is
  populated only for a `TrialStarted` trigger result. `status` reports `idle`, `trialPending` or `trialExpired`
  and the trial deadline. Human output prints the same fields as lines; failure details are one secret-free line.
- Exit codes: `0` success (`check` with no error, including up to date / no release for platform), `1` failure
  (including corrupt state and `check` feed/signature errors), `2` usage/configuration error, `3` a `keep` or
  `evaluate` request ended in a rollback (`trialExpired`, `trialStartFailed`, `trialUnhealthy`, `trialUnreachable`).

## HTTP control plane (opt-in with `serve --control`)

The routes are mapped only when serve's self-update host is enabled, on the existing management router and under
its loopback-only guard (loopback peer/Host, no cross-site Fetch metadata, loopback Origin only). There is no new
listener, port, auth scheme or config-schema key.

| Route | Request | Success | Notes |
| --- | --- | --- | --- |
| `GET /v1/update` | none | `200` status JSON (`operation: status`, state, trial deadline/expired, no ticket, no context) | `500 stateCorrupt` when state is unreadable |
| `POST /v1/update/trigger` | empty, whitespace or `{}` | `200 trialStarted` with the one-time ticket | schedules a restart after the response |
| `POST /v1/update/keep` | `{"generation":N,"confirmationToken":"..."}` (exact fields) | `200 kept` / `alreadyKept` | never restarts |
| `POST /v1/update/rollback` | empty, whitespace or `{}` | `200 rolledBack` (schedules a restart after the response) or `nothingToDo` | restores `.before` and state |

Conflicts are `409` (`trialInProgress`, `invalidTrialToken`, `noActiveTrial`, `trialExpired` with a rolled-back
trial, `versionConflict`, `operationInProgress`), policy/feed refusals are `422` (`feedRejected`,
`minimumVersionNotMet`, `downgradeRejected`, `noMatchingAsset`, `assetRejected`), malformed bodies are
`400 invalidRequest` (fixed messages, request body is never echoed), cancellation is `503 cancelled`, and other
failures are `500`. The restart callback fires at most once per process, so a trigger followed by a rollback in
the same process cannot request two restarts.

## `serve` lifecycle wiring

Self-update is opt-in in `serve`: any `--self-update-*` flag or any non-empty `TSUBASA_SELF_UPDATE_*`
environment variable enables it (the flags mirror the CLI options with a `--self-update-` prefix). The full
feed+trust configuration is required; layout-only serve configuration is refused. No existing config-file field is
added or changed.

1. **Before config load/listen:** the host runs `RecoverAsync` in `SelfUpdateServeHost.PrepareAsync`. A recovery
   failure stops with `E_SELF_UPDATE_RECOVERY_FAILED` (exit 1, no socket bound). Recovery that rolled back or
   completed a rollback restores the previous binary and stops with `E_SELF_UPDATE_RESTART_REQUIRED`; the service
   manager is expected to start the restored binary. If recovery committed an activation (trial already recorded),
   the pending trial is loaded.
2. **After listeners are bound and `onRunning`:** a pending startup trial is evaluated as `Healthy`. Before the
   deadline this calls `Keep` with the persisted ticket (new binary confirmed) and serving continues; at/after the
   deadline it rolls back and the server stops with `E_SELF_UPDATE_TRIAL_FAILED` (exit 1). No other health probe
   exists; "healthy" means the configured listeners bound and the loop started.
3. **Start failure before confirmation:** the wrapper catches the failure, calls
   `EvaluateTrialAsync(StartFailed)` best-effort (no caller cancellation token), rolls back the binary and state,
   then rethrows the original startup error. The next start runs the previous binary.
4. **Trigger/rollback through the control plane:** the response (including the ticket) is written first, then
   `AfterSend` cancels the server token. After clean shutdown the host throws `E_SELF_UPDATE_RESTART_REQUIRED`
   (exit 1). Trigger and rollback do not re-exec in process and there is no zero-downtime claim: the new/restored
   binary runs only when the service manager starts it again.
5. **Reload:** `POST /v1/reload` runs `RecoverAsync` before the regular config reload; a recovery failure returns a
   `500` management hook error and a restored rollback returns `409` telling the operator to restart instead.
6. `status`/`GET /v1/update` show the trial deadline without the confirmation token; the token is stored only in
   the durable state file (mode 0600 on Unix) and returned once from trigger. Logs never contain it.

A trial started by the CLI `trigger` while a server is running behaves the same at the next start: the started
process reads the pending trial, evaluates it as healthy and keeps it before the deadline. The running process is
not signalled by the CLI command; the operator/service manager performs the restart.

## Limits and host responsibilities

- **No internal timer.** Deadlines are enforced whenever state is acted on: startup confirmation, explicit
  `evaluate`/`keep`, `trigger`, or recovery. A pending trial does not roll itself back while no process acts on
  it. Use the service manager's restart policy (`Restart=on-failure`/`always`) so an exit 1 is followed by a
  start of the on-disk binary, which then evaluates or rolls back; an OS-level failure to exec the new binary or a
  crash before managed Main cannot self-heal without an external watchdog/rollout supervisor. Packaging
  units retain their existing restart policy and do not enable self-update flags automatically.
- **No zero-downtime handoff / no in-process re-exec.** Trigger and rollback always stop the server and rely on a
  service manager or operator to start the on-disk binary. Staged release directories are not garbage-collected
  beyond preserving the immediate previous `.before`.
- **No config schema changes.** Self-update is configured only by CLI flags/environment or the library options;
  the `--control` endpoint set grows only when the host is enabled. Trial confirmation is "server reached
  listening"; there are no application-level liveness probes, canaries or multi-node coordination.
- **Host integration ownership:** Packaging units do not enable self-update flags automatically. Operators
  supply the opt-in flags and an explicit restart policy, provide a health probe that calls `evaluate`, and
  manage release-directory retention. The core API in this README (`TriggerAsync`, `KeepAsync`,
  `EvaluateTrialAsync`, `RollbackAsync`, `RecoverAsync`, `GetStateAsync`, `CreateLocal`) is the embedding seam.

## Tests

`tests/TsubasaSharp.SelfUpdate.Tests` (xunit, temp directories, ECDSA-signed feeds, stub HTTP, fake clock, fake
health): `TriggerTests`, `TrialRollbackTests`, `RecoveryTests`, `FaultInjectionTests`, `ApiAndStateTests`,
plus the CLI wiring suite: `CliConfigTests`, `SelfUpdateCommandTests`, `SelfUpdateControlTests`
and `SelfUpdateServeHostTests`. They cover signed-feed and hash rejection, downgrade/conflict/min-version/asset
rules, traversal archives, trial confirmation/timeout/health, explicit and automatic rollback, crash and fault
injection at every step, idempotence, lock contention, cancellation, disposition, strict state/journal validation
and path/config validation; and the CLI option/env/trust loading, JSON and human output (token shown once, never
logged), exit codes, ticket files, control-plane request validation/status mapping/restart-once behavior, and
serve recovery-before-listen plus startup confirmation/start-failure rollback.
