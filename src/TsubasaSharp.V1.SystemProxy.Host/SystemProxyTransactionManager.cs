using TsubasaSharp.V1.Entry.SystemProxy;

namespace TsubasaSharp.V1.SystemProxy.Host;

/// <summary>
/// Applies, restores and recovers a single transactional system-proxy change. Nothing is read or
/// written until ApplyAsync is called explicitly. A single-writer lock and a checksummed journal
/// under the injected app-data directory make Restore and crash Recover fail closed whenever the
/// current state no longer matches what the journal says. Live settings are touched only through
/// the explicitly constructed backend; this type never auto-detects a platform.
/// </summary>
public sealed class SystemProxyTransactionManager
{
    private readonly ISystemProxyBackend _backend;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Creates a manager rooted in <paramref name="appDataDirectory"/>. Construction performs no I/O
    /// and never recovers a stale transaction by itself.
    /// </summary>
    public SystemProxyTransactionManager(ISystemProxyBackend backend, string appDataDirectory, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentException.ThrowIfNullOrWhiteSpace(appDataDirectory);
        _backend = backend;
        _timeProvider = timeProvider ?? TimeProvider.System;
        string root = Path.GetFullPath(appDataDirectory);
        JournalDirectory = Path.Combine(root, "system-proxy");
        JournalFilePath = Path.Combine(JournalDirectory, "journal.json");
        LockFilePath = Path.Combine(JournalDirectory, "writer.lock");
    }

    /// <summary>The private subdirectory that holds the journal and writer lock.</summary>
    public string JournalDirectory { get; }

    /// <summary>The checksummed journal path.</summary>
    public string JournalFilePath { get; }

    /// <summary>The single-writer lock path.</summary>
    public string LockFilePath { get; }

    /// <summary>
    /// Validates the plan as data, captures every field it would change before any mutation, writes
    /// the journal, then writes and verifies the planned values. A pending journal is never
    /// overwritten. Repeating the exact already-applied plan returns AlreadyApplied. A partial
    /// failure triggers a best-effort rollback to the originals; if rollback cannot be verified the
    /// journal is retained for an explicit RestoreAsync or RecoverAsync and the result is Failed.
    /// </summary>
    public async ValueTask<SystemProxyOperationResult> ApplyAsync(SystemProxyPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        cancellationToken.ThrowIfCancellationRequested();

        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);
        if (!validation.IsValid)
            return Result(SystemProxyOutcome.Rejected, "The system-proxy plan is invalid; no setting was read or changed.", validation: validation);
        if (plan.Platform != _backend.Platform)
            return Result(SystemProxyOutcome.Unsupported, "The selected backend does not handle the plan's platform.");
        if (validation.Intent != SystemProxyPlanIntent.Enable)
            return Result(SystemProxyOutcome.Unsupported,
                "Linux environment plans are child-process overlays only. Use LinuxEnvironmentProxyOverlay with the child's ProcessStartInfo; the parent process environment is never mutated.");

        SystemProxyChangeSet changeSet;
        try
        {
            changeSet = _backend.CreateChangeSet(plan);
        }
        catch (SystemProxyPlanRejectedException ex)
        {
            return Result(SystemProxyOutcome.Rejected, "The backend rejected the system-proxy plan; no setting was read or changed.", validation: ex.Validation);
        }
        catch (SystemProxyBackendException ex)
        {
            return Result(ex.Error == SystemProxyBackendError.Unsupported ? SystemProxyOutcome.Unsupported : SystemProxyOutcome.Failed, ex.Message);
        }
        catch (Exception)
        {
            return Result(SystemProxyOutcome.Failed, "The backend could not derive a change set; no setting was read or changed.");
        }

        if (changeSet.Platform != _backend.Platform
            || !string.Equals(changeSet.BackendId, _backend.BackendId, StringComparison.Ordinal)
            || changeSet.Intent != SystemProxyPlanIntent.Enable)
        {
            return Result(SystemProxyOutcome.Failed, "The backend returned an inconsistent change set; no setting was read or changed.");
        }

        SystemProxyOperationResult? lockFailure = TryAcquireWriterLock(out FileStream? lockStream);
        if (lockFailure is not null) return lockFailure;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryReadJournal(out SystemProxyJournal? existing, out SystemProxyOperationResult? readFailure))
                return readFailure!;

            if (existing is not null)
                return await ApplyWithExistingJournalAsync(existing, changeSet, cancellationToken).ConfigureAwait(false);

            var included = new List<SystemProxyFieldMutation>();
            var originals = new Dictionary<SystemProxyFieldKey, SystemProxySettingValue?>();
            try
            {
                foreach (SystemProxyFieldMutation mutation in changeSet.Mutations)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    SystemProxySettingValue? current = await _backend.ReadAsync(mutation.Key, cancellationToken).ConfigureAwait(false);
                    if (Equals(current, mutation.DesiredValue)) continue;
                    included.Add(mutation);
                    originals[mutation.Key] = current;
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (SystemProxyBackendException ex)
            {
                return Result(ex.Error == SystemProxyBackendError.Unsupported ? SystemProxyOutcome.Unsupported : SystemProxyOutcome.Failed,
                    "Could not snapshot the current proxy fields; no setting was changed. " + ex.Message);
            }
            catch (Exception)
            {
                return Result(SystemProxyOutcome.Failed, "Could not snapshot the current proxy fields; no setting was changed.");
            }

            if (included.Count == 0)
                return Result(SystemProxyOutcome.AlreadyApplied, "The planned proxy fields already match; nothing was changed.", SystemProxySettingsState.Applied);

            SystemProxyJournal journal = CreateJournal(changeSet, included, originals);
            try
            {
                SystemProxyJournalFile.Write(JournalFilePath, journal);
            }
            catch (Exception)
            {
                TryDeleteJournal();
                return Result(SystemProxyOutcome.Failed, "The transaction journal could not be written; no proxy setting was changed.");
            }

            bool preflightMatches;
            try
            {
                preflightMatches = true;
                foreach (SystemProxyFieldMutation mutation in changeSet.Mutations)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    SystemProxySettingValue? current = await _backend.ReadAsync(mutation.Key, cancellationToken).ConfigureAwait(false);
                    bool expected = originals.TryGetValue(mutation.Key, out SystemProxySettingValue? original)
                        ? Equals(current, original)
                        : Equals(current, mutation.DesiredValue);
                    if (expected) continue;
                    preflightMatches = false;
                    break;
                }
            }
            catch (OperationCanceledException)
            {
                TryDeleteJournal();
                throw;
            }
            catch (Exception)
            {
                TryDeleteJournal();
                return Result(SystemProxyOutcome.Failed, "Could not re-read the proxy fields before writing; no setting was changed.");
            }
            if (!preflightMatches)
            {
                TryDeleteJournal();
                return Result(SystemProxyOutcome.Conflict,
                    "A proxy field changed while the transaction was being prepared; no setting was written. Retry with a fresh plan.");
            }

            try
            {
                foreach (SystemProxyJournalEntry entry in journal.Entries)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    await _backend.WriteAsync(KeyOf(entry), ToSetting(entry.Desired)!, cancellationToken).ConfigureAwait(false);
                }

                cancellationToken.ThrowIfCancellationRequested();
                bool allDesired = await AllPlannedFieldsAreDesiredAsync(changeSet, cancellationToken).ConfigureAwait(false);
                if (!allDesired)
                    return await RollbackAfterApplyFailureAsync(journal, "Apply verification did not confirm every desired proxy value").ConfigureAwait(false);

                journal.Phase = SystemProxyJournalPhase.Applied;
                SystemProxyJournalFile.Write(JournalFilePath, journal);
                return Result(SystemProxyOutcome.Applied,
                    "Applied " + journal.Entries.Count + " proxy field(s) and recorded their original values in the journal. Use RestoreAsync with this manager to restore them.",
                    SystemProxySettingsState.Applied);
            }
            catch (OperationCanceledException)
            {
                RollbackOutcome rollback = await RollbackAsync(journal).ConfigureAwait(false);
                if (rollback.State == SystemProxySettingsState.Original) throw;
                return Result(SystemProxyOutcome.Failed,
                    "Cancellation interrupted Apply and rollback did not verify the original values. " + rollback.Message, rollback.State);
            }
            catch (Exception)
            {
                return await RollbackAfterApplyFailureAsync(journal, "Apply failed while writing or verifying proxy fields").ConfigureAwait(false);
            }
        }
        finally
        {
            lockStream?.Dispose();
        }
    }

    /// <summary>
    /// Explicitly restores the fields covered by the pending journal to their captured exact
    /// originals. If any covered field equals neither the original nor the desired value, nothing is
    /// written and the result is Conflict. Calling this again after a successful restore returns
    /// AlreadyRestored and performs no write.
    /// </summary>
    public ValueTask<SystemProxyOperationResult> RestoreAsync(CancellationToken cancellationToken = default) =>
        RestoreOrRecoverAsync(recovery: false, cancellationToken);

    /// <summary>
    /// Explicit next-start recovery for a journal left by a crash. Like RestoreAsync, it restores
    /// only when every field still matches either its captured original or its desired applied
    /// value; a foreign modification yields Conflict and is never overwritten. No recovery runs
    /// automatically at construction or startup.
    /// </summary>
    public ValueTask<SystemProxyOperationResult> RecoverAsync(CancellationToken cancellationToken = default) =>
        RestoreOrRecoverAsync(recovery: true, cancellationToken);

    private async ValueTask<SystemProxyOperationResult> RestoreOrRecoverAsync(bool recovery, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        SystemProxyOperationResult? lockFailure = TryAcquireWriterLock(out FileStream? lockStream);
        if (lockFailure is not null) return lockFailure;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryReadJournal(out SystemProxyJournal? journal, out SystemProxyOperationResult? readFailure))
                return readFailure!;
            if (journal is null)
                return recovery
                    ? Result(SystemProxyOutcome.RecoveryNotNeeded, "No pending system-proxy journal exists; nothing was changed.", SystemProxySettingsState.Original)
                    : Result(SystemProxyOutcome.AlreadyRestored, "No pending system-proxy journal exists; nothing was changed.", SystemProxySettingsState.Original);

            if (!IsCompatible(journal))
                return Result(SystemProxyOutcome.Conflict, "A system-proxy journal from another backend or platform is present; refusing to touch its fields.");

            (EntryState[]? states, string? classificationError) = await ClassifyAsync(journal.Entries, cancellationToken).ConfigureAwait(false);
            if (classificationError is not null || states is null)
                return Result(SystemProxyOutcome.Failed, classificationError ?? "Could not read the journal's proxy fields; no setting was changed.", SystemProxySettingsState.Unknown);

            if (states.Any(state => state == EntryState.Foreign))
                return Result(SystemProxyOutcome.Conflict,
                    "A journaled proxy field differs from both its captured original and applied values (foreign change); refusing to restore or overwrite it. Inspect the setting or journal manually.",
                    SystemProxySettingsState.Unknown);

            if (states.All(state => state == EntryState.Original))
            {
                if (!TryDeleteJournal())
                    return Result(SystemProxyOutcome.Failed, "The journaled fields already match their original values, but the journal could not be removed; run RestoreAsync again.", SystemProxySettingsState.Original);
                return recovery
                    ? Result(SystemProxyOutcome.RecoveryCompleted, "Recovery found the journaled fields already at their original values and removed the journal.", SystemProxySettingsState.Original)
                    : Result(SystemProxyOutcome.Restored, "The journaled fields already match their original values; removed the journal.", SystemProxySettingsState.Original);
            }

            journal.Phase = SystemProxyJournalPhase.Restoring;
            try
            {
                SystemProxyJournalFile.Write(JournalFilePath, journal);
            }
            catch (Exception)
            {
                return Result(SystemProxyOutcome.Failed, "The restore state could not be written to the journal; no proxy setting was changed.", Describe(states));
            }

            for (int index = journal.Entries.Count - 1; index >= 0; index--)
            {
                if (states[index] == EntryState.Original) continue;
                try
                {
                    await _backend.WriteAsync(KeyOf(journal.Entries[index]), ToSetting(journal.Entries[index].Original), CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    // Best effort: continue with the other fields, then verify and report honestly.
                }
            }

            (EntryState[]? after, string? verifyError) = await ClassifyAsync(journal.Entries, CancellationToken.None).ConfigureAwait(false);
            if (verifyError is not null || after is null)
                return Result(SystemProxyOutcome.Failed, "Restore could not verify the resulting fields; the journal was retained for another explicit RecoverAsync or RestoreAsync.", SystemProxySettingsState.Unknown);
            if (after.Any(state => state == EntryState.Foreign))
                return Result(SystemProxyOutcome.Failed, "A journaled field changed to a foreign value during restore; it was not overwritten and the journal was retained.", SystemProxySettingsState.Unknown);
            if (!after.All(state => state == EntryState.Original))
                return Result(SystemProxyOutcome.Failed, "Restore did not verify all journaled fields at their original values; the journal was retained for another explicit RecoverAsync or RestoreAsync.", Describe(after));

            if (!TryDeleteJournal())
                return Result(SystemProxyOutcome.Failed, "The proxy fields were restored, but the journal could not be removed; run RestoreAsync again.", SystemProxySettingsState.Original);

            return recovery
                ? Result(SystemProxyOutcome.RecoveryCompleted, "Recovery restored the captured original proxy values and removed the journal.", SystemProxySettingsState.Original)
                : Result(SystemProxyOutcome.Restored, "Restored the captured original proxy values and removed the journal.", SystemProxySettingsState.Original);
        }
        finally
        {
            lockStream?.Dispose();
        }
    }

    private async ValueTask<SystemProxyOperationResult> ApplyWithExistingJournalAsync(
        SystemProxyJournal existing, SystemProxyChangeSet changeSet, CancellationToken cancellationToken)
    {
        if (!IsCompatible(existing))
            return Result(SystemProxyOutcome.Conflict, "A system-proxy journal from another backend or platform is present; refusing to overwrite it.");
        if (existing.Phase != SystemProxyJournalPhase.Applied)
            return Result(SystemProxyOutcome.Conflict, "An unfinished system-proxy journal is present; run RecoverAsync or RestoreAsync before applying again.");

        (EntryState[]? states, string? classificationError) = await ClassifyAsync(existing.Entries, cancellationToken).ConfigureAwait(false);
        if (classificationError is not null || states is null)
            return Result(SystemProxyOutcome.Failed, classificationError ?? "Could not read current proxy fields for the pending journal.", SystemProxySettingsState.Unknown);
        if (!states.All(state => state == EntryState.Desired))
            return Result(SystemProxyOutcome.Conflict,
                "A journal is present and the current proxy fields do not all match its applied values; refusing to overwrite. Run RecoverAsync or RestoreAsync.",
                Describe(states));

        bool planIsAlreadyApplied;
        try
        {
            planIsAlreadyApplied = await AllPlannedFieldsAreDesiredAsync(changeSet, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            return Result(SystemProxyOutcome.Failed, "Could not re-read the planned fields for the pending journal; no setting was changed.", SystemProxySettingsState.Unknown);
        }

        if (planIsAlreadyApplied)
            return Result(SystemProxyOutcome.AlreadyApplied,
                "This exact proxy plan is already applied; nothing was changed. Use RestoreAsync to restore the recorded originals.", SystemProxySettingsState.Applied);
        return Result(SystemProxyOutcome.Conflict,
            "A different proxy transaction is already applied; restore it before applying this plan.", SystemProxySettingsState.Applied);
    }

    private async ValueTask<SystemProxyOperationResult> RollbackAfterApplyFailureAsync(SystemProxyJournal journal, string reason)
    {
        RollbackOutcome rollback = await RollbackAsync(journal).ConfigureAwait(false);
        return Result(SystemProxyOutcome.Failed, reason + ". " + rollback.Message, rollback.State);
    }

    private async ValueTask<RollbackOutcome> RollbackAsync(SystemProxyJournal journal)
    {
        journal.Phase = SystemProxyJournalPhase.Restoring;
        try
        {
            SystemProxyJournalFile.Write(JournalFilePath, journal);
        }
        catch (Exception)
        {
            // The original journal write may have failed; rolling back is still the safest attempt.
        }

        for (int index = journal.Entries.Count - 1; index >= 0; index--)
        {
            SystemProxyJournalEntry entry = journal.Entries[index];
            SystemProxySettingValue? current;
            try
            {
                current = await _backend.ReadAsync(KeyOf(entry), CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception)
            {
                continue;
            }
            SystemProxySettingValue? original = ToSetting(entry.Original);
            SystemProxySettingValue desired = ToSetting(entry.Desired)!;
            if (Equals(current, original)) continue;
            if (!Equals(current, desired)) continue; // Foreign: never overwrite.
            try
            {
                await _backend.WriteAsync(KeyOf(entry), original, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Best effort: verify and report honestly after trying all entries.
            }
        }

        (EntryState[]? after, string? verifyError) = await ClassifyAsync(journal.Entries, CancellationToken.None).ConfigureAwait(false);
        if (verifyError is not null || after is null)
            return new RollbackOutcome(SystemProxySettingsState.Unknown, "Rollback state could not be verified; the journal was retained.");
        if (after.All(state => state == EntryState.Original))
        {
            if (TryDeleteJournal())
                return new RollbackOutcome(SystemProxySettingsState.Original, "Rollback restored the captured original values.");
            return new RollbackOutcome(SystemProxySettingsState.Original, "The fields match their captured original values, but the journal could not be removed; run RestoreAsync again.");
        }
        return new RollbackOutcome(Describe(after), "Rollback did not verify the original values; the journal was retained for RecoverAsync or RestoreAsync.");
    }

    private async ValueTask<(EntryState[]? States, string? Error)> ClassifyAsync(IReadOnlyList<SystemProxyJournalEntry> entries, CancellationToken cancellationToken)
    {
        var states = new EntryState[entries.Count];
        for (int index = 0; index < entries.Count; index++)
        {
            SystemProxyJournalEntry entry = entries[index];
            SystemProxySettingValue? current;
            try
            {
                current = await _backend.ReadAsync(KeyOf(entry), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (SystemProxyBackendException ex)
            {
                return (null, "Could not read a journaled proxy field (" + ex.Error + ").");
            }
            catch (Exception)
            {
                return (null, "Could not read a journaled proxy field.");
            }

            SystemProxySettingValue? original = ToSetting(entry.Original);
            SystemProxySettingValue desired = ToSetting(entry.Desired)!;
            states[index] = Equals(current, original) ? EntryState.Original
                : Equals(current, desired) ? EntryState.Desired
                : EntryState.Foreign;
        }
        return (states, null);
    }

    private async ValueTask<bool> AllPlannedFieldsAreDesiredAsync(SystemProxyChangeSet changeSet, CancellationToken cancellationToken)
    {
        foreach (SystemProxyFieldMutation mutation in changeSet.Mutations)
        {
            cancellationToken.ThrowIfCancellationRequested();
            SystemProxySettingValue? current = await _backend.ReadAsync(mutation.Key, cancellationToken).ConfigureAwait(false);
            if (!Equals(current, mutation.DesiredValue)) return false;
        }
        return true;
    }

    private SystemProxyJournal CreateJournal(
        SystemProxyChangeSet changeSet,
        IReadOnlyList<SystemProxyFieldMutation> included,
        IReadOnlyDictionary<SystemProxyFieldKey, SystemProxySettingValue?> originals)
    {
        return new SystemProxyJournal
        {
            FormatVersion = 1,
            BackendId = _backend.BackendId,
            Platform = _backend.Platform,
            EndpointHost = changeSet.Endpoint.Host,
            EndpointPort = changeSet.Endpoint.Port,
            Phase = SystemProxyJournalPhase.Applying,
            TransactionId = Guid.NewGuid().ToString("N"),
            CreatedAtUtc = _timeProvider.GetUtcNow(),
            Entries = included.Select(mutation => new SystemProxyJournalEntry
            {
                Area = mutation.Key.Area,
                Name = mutation.Key.Name,
                Original = FromSetting(originals[mutation.Key]),
                Desired = FromSetting(mutation.DesiredValue)!,
            }).ToList(),
        };
    }

    private bool IsCompatible(SystemProxyJournal journal) =>
        journal.Platform == _backend.Platform && string.Equals(journal.BackendId, _backend.BackendId, StringComparison.Ordinal);

    private bool TryReadJournal(out SystemProxyJournal? journal, out SystemProxyOperationResult? failure)
    {
        journal = null;
        failure = null;
        try
        {
            string text;
            try
            {
                text = File.ReadAllText(JournalFilePath);
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                return true;
            }
            if (!SystemProxyJournalFile.TryDeserialize(text, out journal, out string? reason))
            {
                failure = Result(SystemProxyOutcome.CorruptJournal,
                    "The system-proxy journal failed checksum or structure validation; no proxy setting was changed. " + (reason ?? ""));
                journal = null;
                return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            failure = Result(SystemProxyOutcome.Failed, "The system-proxy journal could not be read; no proxy setting was changed.");
            return false;
        }
    }

    private SystemProxyOperationResult? TryAcquireWriterLock(out FileStream? lockStream)
    {
        lockStream = null;
        try
        {
            Directory.CreateDirectory(JournalDirectory);
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(JournalDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return Result(SystemProxyOutcome.Failed, "The system-proxy journal directory could not be prepared; no proxy setting was changed.");
        }

        try
        {
            lockStream = new FileStream(LockFilePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException)
        {
            return Result(SystemProxyOutcome.Busy, "Another system-proxy operation holds the single-writer lock; no proxy setting was changed.");
        }
        catch (UnauthorizedAccessException)
        {
            return Result(SystemProxyOutcome.Failed, "The system-proxy writer lock could not be opened; no proxy setting was changed.");
        }
        catch (NotSupportedException)
        {
            return Result(SystemProxyOutcome.Failed, "The system-proxy writer lock could not be opened; no proxy setting was changed.");
        }

        CleanupStaleTemporaries();
        return null;
    }

    private void CleanupStaleTemporaries()
    {
        try
        {
            foreach (string file in Directory.EnumerateFiles(JournalDirectory, "journal.*.tmp", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    File.Delete(file);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private bool TryDeleteJournal()
    {
        try
        {
            // Do not gate deletion on File.Exists: an access-denied path may report false and
            // would then be mistaken for a successfully removed journal.
            File.Delete(JournalFilePath);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return false;
        }
    }

    private static SystemProxyFieldKey KeyOf(SystemProxyJournalEntry entry) => new(entry.Area, entry.Name);

    private static SystemProxySettingValue? ToSetting(SystemProxyJournalValue? value)
    {
        if (value is null) return null;
        return value.Kind == SystemProxyValueKind.String
            ? SystemProxySettingValue.FromString(value.StringValue!)
            : SystemProxySettingValue.FromDWord(value.DWordValue!.Value);
    }

    private static SystemProxyJournalValue? FromSetting(SystemProxySettingValue? value)
    {
        if (value is null) return null;
        return value.Kind == SystemProxyValueKind.String
            ? new SystemProxyJournalValue { Kind = SystemProxyValueKind.String, StringValue = value.StringValue! }
            : new SystemProxyJournalValue { Kind = SystemProxyValueKind.DWord, DWordValue = value.DWordValue!.Value };
    }

    private static SystemProxySettingsState Describe(EntryState[] states)
    {
        if (states.Length == 0 || states.Any(state => state == EntryState.Foreign)) return SystemProxySettingsState.Unknown;
        if (states.All(state => state == EntryState.Original)) return SystemProxySettingsState.Original;
        if (states.All(state => state == EntryState.Desired)) return SystemProxySettingsState.Applied;
        if (states.Any(state => state == EntryState.Desired)) return SystemProxySettingsState.Mixed;
        return SystemProxySettingsState.Unknown;
    }

    private static SystemProxyOperationResult Result(
        SystemProxyOutcome outcome,
        string message,
        SystemProxySettingsState? state = null,
        SystemProxyPlanValidation? validation = null) =>
        new(outcome, message, state, validation);

    private enum EntryState
    {
        Original,
        Desired,
        Foreign,
    }

    private sealed record RollbackOutcome(SystemProxySettingsState State, string Message);
}
