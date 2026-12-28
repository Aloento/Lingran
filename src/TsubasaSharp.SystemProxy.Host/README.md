# Transactional system-proxy host

This library validates a `SystemProxyPlan` from `TsubasaSharp.Entry`, captures the exact previous values of the fields it will change, and applies or restores those settings transactionally. It is a host-side safety layer, not a proxy, listener, CLI, daemon, or operating-system service.

The default is to do nothing. Constructing a manager, backend, store, or validator performs no filesystem or operating-system I/O. Settings are read and changed only by an explicit call to `ApplyAsync` (or by an explicit `RestoreAsync` / `RecoverAsync` operation against an existing journal). No process starts or resumes a transaction automatically.

## Safety contract

- **Explicit action only.** Before calling `ApplyAsync`, the caller must have obtained the user's consent for that exact approved plan. The library never applies at startup, on a timer, or as a side effect of construction.
- **Loopback only, canonical plans only.** The endpoint must be a numeric loopback address with an explicit port. A hostname, wildcard, LAN address, mapped IPv6 address, or scoped IPv6 address is rejected. Every plan step is checked against the canonical shape produced by `SystemProxyPlanner` for its platform; a plan is never used as shell text. Invalid plans return `Rejected` with issues and are rejected before backend reads or journal creation. Plan notes are preserved on the validation result.
- **Snapshot before mutation.** Only fields whose current value differs from the desired value are journaled. Each entry holds the exact original value, including "missing", plus the desired value. The journal is persisted before the first mutation and the manager re-reads planned fields before writing.
- **Fail closed on foreign changes.** An applied or incomplete journal is recoverable only while each journaled field still holds its original value or the value this library applied. Any other value, a different backend or transaction, or a damaged journal produces `Conflict` or `CorruptJournal` without overwriting the field.
- **No claim after a failed rollback.** If best-effort rollback cannot restore every field, the journal is retained and the result reports `Failed` with `ResultingState`. `ApplyAsync` returning an unsuccessful outcome does not by itself mean the settings are back to their original values.
- **Keep the listener alive.** Do not stop the loopback proxy listener while proxy settings can still point at it. On normal shutdown call `RestoreAsync` explicitly and only tear the listener down after a successful restore. A crash or power loss can leave settings pointing at a dead loopback endpoint: without an external watchdog or operating-system service this library cannot restore anything at that moment. On the next start, call `RecoverAsync` explicitly before trusting settings or serving traffic, and handle `Conflict` / `Failed` before continuing.

## Supported plans and backends

| Platform | Backend and construction | Fields changed | Notes |
| --- | --- | --- | --- |
| Windows | `WindowsProxyBackend(new WindowsRegistryRxSnapshotStore())` | `ProxyEnable`, `ProxyServer`, `ProxyOverride`, and clearing `AutoConfigURL` to an empty string | Current-user HKCU Internet Settings only. The live store changes the current user's proxy when the manager writes; construct it explicitly. |
| Linux GNOME | `LinuxGnomeProxyBackend(executor)` | The nine `org.gnome.system.proxy` fields from `SystemProxyPlanner.LinuxGnome` | Per-user gsettings. Snapshots are read with `gsettings get` before writes. |
| macOS | `MacOsProxyBackend(executor, serviceName)` | Web, secure web and SOCKS proxy host/port, bypass domains, and the three on/off states | One caller-selected network service. The service name is validated, not discovered. |
| Linux environment | `LinuxEnvironmentProxyBackend` / `LinuxEnvironmentProxyOverlay` | None in the manager; four variables in a child process environment | Child-only. `ApplyAsync` returns `Unsupported` and never changes the parent environment. |

`SystemProxyProcessExecutor` is the concrete `ISystemProxyProcessExecutor`. It starts a process without a shell, passes each argument as an argv token, captures bounded standard output and error (65,536 characters per stream), and kills the process tree on cancellation. Tests inject fakes and never execute `gsettings`, `networksetup`, or the Windows registry adapter.

### Windows

`WindowsRegistryRxSnapshotStore` is marked `[SupportedOSPlatform("windows")]` and uses `Registry.CurrentUser`. It accepts only string and DWORD registry values. The backend allows only `Software\Microsoft\Windows\CurrentVersion\Internet Settings` values needed by the validated plan. It does not touch AutoDetect, non-empty PAC/AutoConfigURL, WinHTTP, policy keys, other users, or unrelated values. A previously missing value is represented by `null` and restored by deleting the value.

The live adapter does not broadcast a WinINet settings-change notification. Applications that cache proxy configuration can continue using the old setting until restarted or signed out. This library provides no PAC/WPAD support.

### Linux GNOME

`LinuxGnomeProxyBackend` reads every relevant gsettings value through the injected executor, normalizes the returned GVariant text, and restores the read-back value. It writes only the schema/key pairs present in the validated nine-command plan, using a fixed argv shape (`gsettings set <schema> <key> <value>`) with token validation. Only applications that honor the per-user GNOME proxy settings are affected. A missing or failing `gsettings` executable or unavailable session becomes a `CommandFailed` or `ProcessFailed` backend error.

### macOS

The caller must supply an existing network service name that `networksetup` accepts. The name may not be empty, start with `-`, be surrounded by whitespace, or contain control characters. The backend does not enumerate or choose the active service. Commands use fixed `networksetup` verbs with separate argv tokens.

Clearing bypass domains sends the literal argument `Empty` when the captured list is empty. Reading an untouched service relies on `networksetup`'s "no bypass domains" response. These `networksetup` behaviors have not been exercised on a real macOS host in this change.

### Linux environment: child-only by design

Use `LinuxEnvironmentProxyOverlay.CreateChildEnvironment(plan)` to obtain the four child-environment entries, or `LinuxEnvironmentProxyOverlay.ApplyToChildStartInfo(startInfo, plan)` to set them on an existing `ProcessStartInfo`. The values are `http_proxy`, `https_proxy`, `all_proxy` and `no_proxy` from the validated plan. The overlay does not change the current process, call `Environment.SetEnvironmentVariable`, or clear inherited proxy variables that are not among those four. The transaction manager intentionally returns `Unsupported` for environment-only plans because it cannot snapshot or mutate a parent environment.

## Example: explicit Windows transaction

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

// Optionally explicit: recover a journal from an earlier run before ApplyAsync.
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

For GNOME pass `new LinuxGnomeProxyBackend(new SystemProxyProcessExecutor())` as the backend; for macOS also supply the chosen service name. A `SystemProxyOperationResult` has `Outcome`, `Message`, `Succeeded` and, where applicable, `ResultingState` and `Validation`. Successful outcomes are `Applied`, `AlreadyApplied`, `Restored`, `AlreadyRestored`, `RecoveryCompleted` and `RecoveryNotNeeded`. Other outcomes are `Rejected`, `Unsupported`, `Conflict`, `CorruptJournal`, `Busy` and `Failed`.

- `AlreadyApplied`: the planned values were already in place, or the same completed journal still matches. No new writes are made.
- `AlreadyRestored` / `RecoveryNotNeeded`: there is no applicable journal to change.
- `Busy`: another writer holds the lock.
- `Rejected`: validation failed; `Validation` lists `SystemProxyPlanIssueCode` values and messages.
- `Unsupported`: the backend or platform does not support this plan shape (for example an environment-only plan through the manager).
- `Conflict`: a foreign value, another transaction, or an incompatible applied journal blocks the operation. Nothing is overwritten.
- `CorruptJournal`: the journal fails its format or checksum check. Nothing is overwritten.

## Journal, locking, and recovery

The injected app-data directory is the only place the library writes. `JournalDirectory` is `<full app-data>/system-proxy`, with `journal.json` and `writer.lock` inside it.

- A single writer holds `writer.lock` with `FileShare.None` for the whole operation. This serializes callers that use the same journal directory. It cannot serialize unrelated applications that edit the same operating-system settings.
- The journal contains only the planned fields that changed, their exact original values (possibly `null` for missing), desired values, the endpoint, backend identity, platform, a transaction id, timestamp and phase. Unrelated settings are never captured or logged.
- The file is written to `journal.<guid>.tmp` and atomically renamed over `journal.json`. It is a SHA-256-checked envelope around strict JSON. The checksum detects accidental damage or tampering but is not an authentication mechanism. Stale temporary files are ignored and removed under the lock.
- On Unix, the journal directory is restricted to the current user (`0700`) and journal files are created user-read/write only (`0600`). On Windows, journal files get a protected ACL granting only the current user. Treat the journal as sensitive: it can contain the previous proxy configuration.
- `ApplyAsync` writes the `Applying` journal before the first setting change. Success is recorded as `Applied`. A failure attempts reverse-order restoration with cancellation disabled. Only a verified return of every journaled field to its original value removes the journal; otherwise it stays for diagnosis/recovery.
- `RecoverAsync` and `RestoreAsync` classify every journaled field as original, desired, or foreign. If any field is foreign, they return `Conflict` without writing. If all are original, they remove the journal. Otherwise they attempt restoration, verify it, and remove the journal only on complete success.

Recovery is never automatic. A `applied` journal is deliberately kept until an explicit restore so a later start can undo it. An apply with a different plan while an applied journal exists is rejected with `Conflict`. An incomplete or rolled-back-failed journal is likewise not overwritten by a new apply. There is a small unavoidable time-of-check/time-of-use window between the manager's reads and a backend write; the manager detects and reports it when possible but cannot make third-party writers atomic.

## Scope and validation status

Implemented: pure plan validation; Windows HKCU, GNOME, macOS and environment backends; an argv-based process executor; atomic, checksum-protected journal storage with restrictive permissions; single-writer locking; apply/rollback/restore/recover state transitions; and injected-fake tests for the failure and conflict paths.

Not implemented or not claimed by this library: starting or supervising any proxy listener; auto-start, tray, watchdog, or operating-system service integration; system-wide or other-user settings; WinHTTP, WPAD or non-empty PAC configuration; macOS service discovery; automatic crash restoration; and network reachability or authentication. TsubasaSharp.Cli is the only host integration: its explicit per-run managed system-proxy lifecycle gates the library behind `systemProxy.enabled: true` and `--system-proxy-consent`/`--system-proxy-app-data` (and `--system-proxy-service` on macOS); `check-config` only validates, `run` applies after its listener is ready and restores on normal exit or Ctrl+C, and `system-proxy-restore`/`system-proxy-recover` are explicit maintenance commands. This library never applies automatically. The library's automated tests use only in-memory fake stores/executors and synthetic loopback endpoints. They never change the real registry, gsettings, networksetup, or proxy settings. Real Windows, GNOME and macOS behavior remains to be verified in a separately approved integration environment; CLI unit tests use an injected in-memory backend and compiled-process evidence covers only missing-consent rejection before listening.
