# TsubasaSharp.SystemProxy.Host

**Explicit-consent, journaled system-proxy transactions for Windows, GNOME, and macOS.**

This host-side safety layer validates a `SystemProxyPlan` from `TsubasaSharp.Entry`, records the exact previous values of the fields it will change, and applies or restores those values transactionally. It is not a proxy, listener, CLI, daemon, or operating-system service. The default is to do nothing: constructing a manager, backend, store, or validator performs no filesystem or operating-system I/O.

## Overview

| | |
| --- | --- |
| **Supported plans** | Windows HKCU Internet Settings; Linux GNOME per-user gsettings; macOS `networksetup` for one selected service |
| **Out-of-process plans** | Linux child-process environment overlay only; manager returns `Unsupported` |
| **Persistence** | A checksummed journal in an injected app-data directory, plus a writer lock |
| **Trigger** | Only an explicit `ApplyAsync`, `RestoreAsync`, or `RecoverAsync` call |
| **Automated coverage** | In-memory fake stores/executors and synthetic loopback endpoints; no real OS settings are changed |

## Capabilities

- **Explicit action only.** The caller must have obtained user consent for that exact approved plan before `ApplyAsync`. Nothing applies at startup, on a timer, or as a construction side effect.
- **Canonical plan validation.** Only numeric loopback endpoints and the shape produced by `SystemProxyPlanner` for the platform are accepted; plan notes are preserved on the validation result.
- **Snapshot before mutation.** Only changed fields are journaled with exact original values (including missing) and desired values, persisted before the first write.
- **Foreign-change detection.** A journal is recoverable only while each field still holds the original value or the value this library applied.
- **Verified restoration.** Failed rollbacks keep the journal and report resulting state; success is reported only after verification.
- **Single-writer serialization.** A `writer.lock` with `FileShare.None` covers the whole operation for one journal directory.

## Supported plans and backends

| Platform | Backend and construction | Fields changed | Notes |
| --- | --- | --- | --- |
| Windows | `WindowsProxyBackend(new WindowsRegistryRxSnapshotStore())` | `ProxyEnable`, `ProxyServer`, `ProxyOverride`, and clearing `AutoConfigURL` to an empty string | Current-user HKCU Internet Settings only. The live store changes the current user's proxy when the manager writes; construct it explicitly. |
| Linux GNOME | `LinuxGnomeProxyBackend(executor)` | The nine `org.gnome.system.proxy` fields from `SystemProxyPlanner.LinuxGnome` | Per-user gsettings; snapshots use `gsettings get` before writes. |
| macOS | `MacOsProxyBackend(executor, serviceName)` | Web, secure web, and SOCKS proxy host/port, bypass domains, and the three on/off states | One caller-selected network service. The name is validated, not discovered. |
| Linux environment | `LinuxEnvironmentProxyBackend` / `LinuxEnvironmentProxyOverlay` | None in the manager; four variables in a child process environment | Child-only. `ApplyAsync` returns `Unsupported` and never changes the parent environment. |

`SystemProxyProcessExecutor` is the concrete `ISystemProxyProcessExecutor`. It starts a process without a shell, passes each argument as an argv token, captures bounded standard output and error (65,536 characters per stream), and kills the process tree on cancellation. Tests inject fakes and never execute `gsettings`, `networksetup`, or the Windows registry adapter.

### Windows

`WindowsRegistryRxSnapshotStore` is marked `[SupportedOSPlatform("windows")]` and uses `Registry.CurrentUser`. It accepts only string and DWORD registry values. The backend allows only `Software\Microsoft\Windows\CurrentVersion\Internet Settings` values needed by the validated plan. It does not touch AutoDetect, non-empty PAC or `AutoConfigURL`, WinHTTP, policy keys, other users, or unrelated values. A previously missing value is represented by `null` and restored by deleting the value.

The live adapter does not broadcast a WinINet settings-change notification. Applications that cache proxy configuration can continue using the old setting until restarted or signed out. This library provides no PAC/WPAD support.

### Linux GNOME

`LinuxGnomeProxyBackend` reads every relevant gsettings value through the injected executor, normalizes the returned GVariant text, and restores the read-back value. It writes only schema/key pairs present in the validated nine-command plan, using a fixed argv shape (`gsettings set <schema> <key> <value>`) with token validation. Only applications that honor per-user GNOME proxy settings are affected. A missing or failing `gsettings` executable or unavailable session becomes a `CommandFailed` or `ProcessFailed` backend error.

### macOS

The caller must supply an existing network service name that `networksetup` accepts. The name may not be empty, start with `-`, be surrounded by whitespace, or contain control characters. The backend does not enumerate or choose the active service. Commands use fixed `networksetup` verbs with separate argv tokens.

Clearing bypass domains sends the literal argument `Empty` when the captured list is empty. Reading an untouched service relies on `networksetup`'s "no bypass domains" response. These `networksetup` behaviors have not been exercised on a real macOS host.

### Linux environment: child-only by design

Use `LinuxEnvironmentProxyOverlay.CreateChildEnvironment(plan)` to obtain the four child-environment entries, or `LinuxEnvironmentProxyOverlay.ApplyToChildStartInfo(startInfo, plan)` to set them on an existing `ProcessStartInfo`. The values are `http_proxy`, `https_proxy`, `all_proxy`, and `no_proxy` from the validated plan. The overlay does not change the current process, call `Environment.SetEnvironmentVariable`, or clear inherited proxy variables outside those four. The transaction manager intentionally returns `Unsupported` for environment-only plans because it cannot snapshot or mutate a parent environment.

## Usage: explicit Windows transaction

```csharp
using TsubasaSharp.Entry.SystemProxy;
using TsubasaSharp.SystemProxy.Host;

SystemProxyPlan plan = SystemProxyPlanner.Windows(
    new SystemProxyEndpoint("127.0.0.1", 7890));

SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);
if (!validation.IsValid)
{
    // Rejected plans never reach a backend or the journal.
    throw new InvalidOperationException(string.Join("; ", validation.Issues));
}

// The caller has already obtained explicit consent for this approved plan.
var backend = new WindowsProxyBackend(new WindowsRegistryRxSnapshotStore());
var manager = new SystemProxyTransactionManager(backend, appDataDirectory);

// Optional explicit recovery from an earlier run, before ApplyAsync.
SystemProxyOperationResult recovery = await manager.RecoverAsync();

// Keep the loopback listener running before, during, and after ApplyAsync.
SystemProxyOperationResult applied = await manager.ApplyAsync(plan);
if (!applied.Succeeded)
{
    // On Failed, ResultingState may be Mixed or Unknown and the journal is kept.
    // Report it; do not assume settings were restored.
    return;
}

// ... serve traffic through the already-running loopback endpoint ...

SystemProxyOperationResult restored = await manager.RestoreAsync();
if (!restored.Succeeded)
{
    // The journal is retained for a later explicit recovery. Do not tear down a
    // listener that applied settings may still reference.
    return;
}
```

For GNOME, pass `new LinuxGnomeProxyBackend(new SystemProxyProcessExecutor())`; for macOS, also supply the chosen service name. A `SystemProxyOperationResult` has `Outcome`, `Message`, `Succeeded`, and, where applicable, `ResultingState` and `Validation`.

| Outcome | Meaning |
| --- | --- |
| `Applied`, `AlreadyApplied` | Writes completed, or the planned values were already in place / the same completed journal matches. No new writes for already applied. |
| `Restored`, `AlreadyRestored`, `RecoveryCompleted`, `RecoveryNotNeeded` | Restoration or explicit recovery completed or was unnecessary. |
| `Rejected` | Validation failed; `Validation` lists `SystemProxyPlanIssueCode` values and messages. |
| `Unsupported` | Backend or platform does not support this plan shape, e.g. an environment-only plan through the manager. |
| `Conflict` | A foreign value, another transaction, or an incompatible applied journal blocks the operation. Nothing is overwritten. |
| `CorruptJournal` | The journal fails format or checksum checks. Nothing is overwritten. |
| `Busy` | Another writer holds the lock. |
| `Failed` | The operation did not complete; inspect `ResultingState` and keep the journal. |

## Journal, locking, and recovery

The injected app-data directory is the only place the library writes. `JournalDirectory` is `<full app-data>/system-proxy`, with `journal.json` and `writer.lock` inside it.

- A single writer holds `writer.lock` with `FileShare.None` for the whole operation. This serializes callers using the same journal directory, but not unrelated applications that edit the same operating-system settings.
- The journal contains only the planned fields that changed, their exact original values (possibly `null` for missing), desired values, endpoint, backend identity, platform, transaction id, timestamp, and phase. Unrelated settings are never captured or logged.
- The file is written to `journal.<guid>.tmp` and atomically renamed over `journal.json`. It is a SHA-256-checked envelope around strict JSON. The checksum detects accidental damage or tampering; it is not an authentication mechanism. Stale temporary files are ignored and removed under the lock.
- On Unix, the journal directory is restricted to the current user (`0700`) and journal files are created user-read/write only (`0600`). On Windows, journal files get a protected ACL granting only the current user. Treat the journal as sensitive: it can contain the previous proxy configuration.
- `ApplyAsync` writes the `Applying` journal before the first setting change. Success is recorded as `Applied`. A failure attempts reverse-order restoration with cancellation disabled. Only a verified return of every journaled field to its original value removes the journal; otherwise it remains for diagnosis/recovery.
- `RecoverAsync` and `RestoreAsync` classify every journaled field as original, desired, or foreign. If any field is foreign, they return `Conflict` without writing. If all are original, they remove the journal. Otherwise they attempt restoration, verify it, and remove the journal only on complete success.

Recovery is never automatic. An `applied` journal is deliberately kept until an explicit restore so a later start can undo it. An apply with a different plan while an applied journal exists is rejected with `Conflict`. An incomplete or rolled-back-failed journal is likewise not overwritten by a new apply. There is an unavoidable time-of-check/time-of-use window between manager reads and a backend write; the manager detects and reports it when possible but cannot make third-party writers atomic.

> [!WARNING]
> Keep the loopback listener alive while proxy settings can still point at it. Call `RestoreAsync` explicitly on normal shutdown and only then tear the listener down. A crash or power loss can leave settings pointing at a dead loopback endpoint. On the next start, call `RecoverAsync` explicitly before trusting settings or serving traffic, and handle `Conflict` or `Failed` before continuing.

## Host integration and current limits

`TsubasaSharp.Cli` is the host integration. Its explicit per-run managed system-proxy lifecycle gates this library behind `systemProxy.enabled: true` and `--system-proxy-consent` / `--system-proxy-app-data` (plus `--system-proxy-service` on macOS): `check-config` only validates; `run` applies after its listener is ready and restores on normal exit or Ctrl+C; `system-proxy-restore` and `system-proxy-recover` are explicit maintenance commands. This library never applies automatically.

Implemented: pure plan validation; Windows HKCU, GNOME, macOS, and environment backends; an argv-based process executor; atomic, checksum-protected journal storage with restrictive permissions; single-writer locking; apply/rollback/restore/recover transitions; and injected-fake tests for failure and conflict paths.

Not implemented: starting or supervising a listener; auto-start, tray, watchdog, or OS service integration; system-wide or other-user settings; WinHTTP, WPAD, or non-empty PAC configuration; macOS service discovery; automatic crash restoration; network reachability or authentication. Automated tests use only in-memory fake stores/executors and synthetic loopback endpoints and never change real registry, `gsettings`, `networksetup`, or proxy settings. Real Windows, GNOME, and macOS behavior has not been validated on real hosts; CLI unit tests use an injected in-memory backend, and compiled-process coverage is limited to missing-consent rejection before listening.

## Verification and current status

```bash
dotnet build src/TsubasaSharp.SystemProxy.Host/TsubasaSharp.SystemProxy.Host.csproj --nologo
dotnet test tests/TsubasaSharp.SystemProxy.Host.Tests/TsubasaSharp.SystemProxy.Host.Tests.csproj -c Release --nologo
```

The test suite covers validator rejection before backend reads, journal round-trips and checksum failures, restrictive journal permissions where applicable, lock contention, successful apply, identity outcomes, foreign-value conflicts, failed writes with rollback, rollback failures that retain the journal, restore, recovery, and cancellation handling. These are fake-backend tests: real OS adapter validation remains separate work.

## Related documentation

- [TsubasaSharp.Entry](../TsubasaSharp.Entry/README.md) — `SystemProxyPlan`, planners, validation shapes, and the pure command runner.
- [TsubasaSharp.Cli](../TsubasaSharp.Cli/README.md) — the explicit per-run host lifecycle and maintenance commands.
- [TsubasaSharp.Config](../TsubasaSharp.Config/README.md) — `systemProxy.enabled` intent in the client schema.
- [Security model](../../docs/en/security.md) and [current status](../../docs/en/status.md).
