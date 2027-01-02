namespace Lingran.SystemDns.Host;

/// <summary>
/// Applies, restores and recovers one transactional system DNS takeover. Nothing is read or written
/// until an operation is called explicitly. A single-writer lock and checksummed journal under the
/// injected state directory make apply, restore and crash recovery fail closed: a pending or
/// unfinished journal is never silently overwritten, and a DNS configuration that differs from both
/// the captured original and the managed loopback values is never overwritten.
/// </summary>
public sealed class SystemDnsTransactionManager
{
    private readonly ISystemDnsBackend _backend;
    private readonly TimeProvider _timeProvider;

    /// <summary>Creates a manager for one backend rooted in <paramref name="stateDirectory"/>; construction performs no I/O.</summary>
    public SystemDnsTransactionManager(ISystemDnsBackend backend, string stateDirectory, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);
        _backend = backend;
        _timeProvider = timeProvider ?? TimeProvider.System;
        StateDirectory = Path.GetFullPath(stateDirectory);
        JournalFilePath = Path.Combine(StateDirectory, "journal.json");
        LockFilePath = Path.Combine(StateDirectory, "writer.lock");
    }

    /// <summary>The directory holding the journal and single-writer lock.</summary>
    public string StateDirectory { get; }

    /// <summary>The checksummed journal file path.</summary>
    public string JournalFilePath { get; }

    /// <summary>The single-writer lock file path.</summary>
    public string LockFilePath { get; }

    /// <summary>The backend target description used for operator messages.</summary>
    public string TargetDescription => _backend.TargetDescription;

    /// <summary>
    /// Captures the current system DNS configuration, writes it to a checksummed journal, then applies
    /// and verifies loopback DNS servers. When the settings already equal the loopback values, nothing
    /// is changed and AlreadyApplied is returned. When an earlier journal is pending, this method never
    /// overwrites it: an already-applied matching journal returns AlreadyApplied, and every other state
    /// returns Conflict so the operator can recover or restore first. Failures and cancellation attempt
    /// a verified rollback; if rollback cannot be verified the journal is retained.
    /// </summary>
    public async ValueTask<SystemDnsOperationResult> ApplyAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        SystemDnsOperationResult? lockFailure = TryAcquireWriterLock(out FileStream? lockStream);
        if (lockFailure is not null) return lockFailure;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryReadJournal(out SystemDnsJournal? existing, out SystemDnsOperationResult? readFailure))
                return readFailure!;
            if (existing is not null)
                return await ApplyWithExistingJournalAsync(existing, cancellationToken).ConfigureAwait(false);
            if (!IsSafeDescription(_backend.TargetDescription))
                return Result(SystemDnsOutcome.Failed, "The DNS backend returned an invalid target description; no setting was changed.");

            SystemDnsCapturedState captured;
            try
            {
                captured = await _backend.CaptureAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (SystemDnsBackendException ex)
            {
                return Result(MapBackendFailure(ex.Error), "Could not read the current system DNS configuration; no setting was changed. " + ex.Message);
            }
            catch (Exception)
            {
                return Result(SystemDnsOutcome.Failed, "Could not read the current system DNS configuration; no setting was changed.");
            }
            if (!IsValidCapture(captured))
                return Result(SystemDnsOutcome.Failed, "The DNS backend returned an invalid snapshot; no setting was changed.");
            if (captured.AlreadyDesired)
                return Result(SystemDnsOutcome.AlreadyApplied, "The system DNS settings already point to the loopback resolver; nothing was changed.");

            SystemDnsJournal journal = CreateJournal(captured);
            try
            {
                SystemDnsJournalFile.Write(JournalFilePath, journal);
            }
            catch (Exception)
            {
                TryDeleteJournal();
                return Result(SystemDnsOutcome.Failed, "The system DNS transaction journal could not be written; no DNS setting was changed.");
            }

            bool preflightMatches;
            try
            {
                SystemDnsCapturedState current = await _backend.CaptureAsync(cancellationToken).ConfigureAwait(false);
                preflightMatches = string.Equals(current.Payload, captured.Payload, StringComparison.Ordinal)
                    && string.Equals(current.BackendId, captured.BackendId, StringComparison.Ordinal)
                    && current.Platform == captured.Platform;
            }
            catch (OperationCanceledException)
            {
                TryDeleteJournal();
                throw;
            }
            catch (Exception)
            {
                TryDeleteJournal();
                return Result(SystemDnsOutcome.Failed, "Could not re-read the DNS settings before writing; no setting was changed.");
            }
            if (!preflightMatches)
            {
                TryDeleteJournal();
                return Result(SystemDnsOutcome.Conflict, "The system DNS settings changed while the transaction was being prepared; no setting was written. Retry to capture the new settings.");
            }

            SystemDnsCapturedState original = FromJournal(journal);
            try
            {
                await _backend.ApplyAsync(original, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                RollbackOutcome rollback = await RollbackAsync(journal).ConfigureAwait(false);
                if (rollback.State == SystemDnsStateMatch.Original) throw;
                return Result(SystemDnsOutcome.Failed,
                    "Cancellation interrupted system DNS apply, and rollback did not verify the original settings; the journal was retained. " + rollback.Message);
            }
            catch (SystemDnsBackendException ex)
            {
                RollbackOutcome rollback = await RollbackAsync(journal).ConfigureAwait(false);
                SystemDnsOutcome outcome = rollback.State == SystemDnsStateMatch.Original ? MapBackendFailure(ex.Error) : SystemDnsOutcome.Failed;
                return Result(outcome, "System DNS apply failed: " + ex.Message + " " + rollback.Message);
            }
            catch (Exception)
            {
                RollbackOutcome rollback = await RollbackAsync(journal).ConfigureAwait(false);
                return Result(SystemDnsOutcome.Failed, "System DNS apply failed unexpectedly. " + rollback.Message);
            }

            (SystemDnsStateMatch? state, string? classifyError) = await TryClassifyAsync(original, CancellationToken.None).ConfigureAwait(false);
            if (state != SystemDnsStateMatch.Desired)
            {
                RollbackOutcome rollback = await RollbackAsync(journal).ConfigureAwait(false);
                string reason = classifyError is not null
                    ? "System DNS apply could not be verified: " + classifyError
                    : "System DNS apply did not verify the managed loopback settings.";
                return Result(SystemDnsOutcome.Failed, reason + " " + rollback.Message);
            }

            journal.Phase = SystemDnsJournalPhase.Applied;
            try
            {
                SystemDnsJournalFile.Write(JournalFilePath, journal);
            }
            catch (Exception)
            {
                RollbackOutcome rollback = await RollbackAsync(journal).ConfigureAwait(false);
                return Result(SystemDnsOutcome.Failed,
                    "The loopback DNS settings were applied but the transaction journal could not record the applied state. " + rollback.Message);
            }
            return Result(SystemDnsOutcome.Applied,
                "System DNS now points to the local resolver (" + journal.TargetDescription + "). The original settings are recorded; restore or recover will put them back.");
        }
        finally
        {
            lockStream?.Dispose();
        }
    }

    /// <summary>
    /// Restores the settings covered by the pending journal to their captured exact originals and
    /// removes the journal. A pending journal is restored only when the current state still matches
    /// either the captured original or the managed loopback values (or the mixed applied state for
    /// IPv4/IPv6 families); a foreign modification returns Conflict and is never overwritten. With no
    /// pending journal this returns AlreadyRestored and changes nothing.
    /// </summary>
    public ValueTask<SystemDnsOperationResult> RestoreAsync(CancellationToken cancellationToken = default) =>
        RestoreOrRecoverAsync(recovery: false, cancellationToken);

    /// <summary>
    /// Explicit next-start recovery for a journal left behind by an abnormal exit. It follows the same
    /// safety rules as <see cref="RestoreAsync"/>: a foreign DNS configuration is never overwritten,
    /// and no recovery runs automatically at construction or startup.
    /// </summary>
    public ValueTask<SystemDnsOperationResult> RecoverAsync(CancellationToken cancellationToken = default) =>
        RestoreOrRecoverAsync(recovery: true, cancellationToken);

    private async ValueTask<SystemDnsOperationResult> RestoreOrRecoverAsync(bool recovery, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        SystemDnsOperationResult? lockFailure = TryAcquireWriterLock(out FileStream? lockStream);
        if (lockFailure is not null) return lockFailure;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryReadJournal(out SystemDnsJournal? journal, out SystemDnsOperationResult? readFailure))
                return readFailure!;
            if (journal is null)
            {
                return recovery
                    ? Result(SystemDnsOutcome.RecoveryNotNeeded, "No pending system DNS journal exists; nothing to recover.")
                    : Result(SystemDnsOutcome.AlreadyRestored, "No pending system DNS journal exists; nothing was changed.");
            }
            if (!IsCompatible(journal))
                return Result(SystemDnsOutcome.Conflict, "A system DNS journal from another backend, platform, or target is present; refusing to touch it.");

            SystemDnsCapturedState original = FromJournal(journal);
            (SystemDnsStateMatch? state, string? classifyError) = await TryClassifyAsync(original, cancellationToken).ConfigureAwait(false);
            if (classifyError is not null || state is null)
                return Result(SystemDnsOutcome.Failed, classifyError ?? "Could not read the current system DNS configuration; no setting was changed.");
            if (state == SystemDnsStateMatch.Foreign)
                return Result(SystemDnsOutcome.Conflict,
                    "The system DNS settings differ from both the captured original and the managed loopback values; refusing to restore or overwrite them. The journal was retained.");
            if (state == SystemDnsStateMatch.Original)
            {
                if (!TryDeleteJournal())
                    return Result(SystemDnsOutcome.Failed, "The DNS settings already match their captured originals, but the journal could not be removed; run this operation again.");
                return recovery
                    ? Result(SystemDnsOutcome.Recovered, "Recovery found the DNS settings already at their captured originals and removed the journal.")
                    : Result(SystemDnsOutcome.Restored, "The DNS settings already match their captured originals; removed the journal.");
            }

            journal.Phase = SystemDnsJournalPhase.Restoring;
            try
            {
                SystemDnsJournalFile.Write(JournalFilePath, journal);
            }
            catch (Exception)
            {
                return Result(SystemDnsOutcome.Failed, "The restore state could not be written to the journal; no DNS setting was changed.");
            }

            SystemDnsBackendException? restoreFailure = null;
            try
            {
                await _backend.RestoreAsync(original, CancellationToken.None).ConfigureAwait(false);
            }
            catch (SystemDnsBackendException ex)
            {
                restoreFailure = ex;
            }
            catch (Exception)
            {
                restoreFailure = new SystemDnsBackendException(SystemDnsBackendError.InvalidState, "The restore operation failed unexpectedly.");
            }

            (SystemDnsStateMatch? after, string? verifyError) = await TryClassifyAsync(original, CancellationToken.None).ConfigureAwait(false);
            if (verifyError is not null || after is null)
                return Result(SystemDnsOutcome.Failed, "Restore could not verify the resulting DNS settings; the journal was retained for restore or recovery.");
            if (after == SystemDnsStateMatch.Original)
            {
                if (!TryDeleteJournal())
                    return Result(SystemDnsOutcome.Failed, "The DNS settings were restored, but the journal could not be removed; run restore or recover again.");
                if (restoreFailure is not null && restoreFailure.Error == SystemDnsBackendError.PermissionDenied)
                {
                    return recovery
                        ? Result(SystemDnsOutcome.Recovered, "Recovery verified the captured original DNS settings and removed the journal.")
                        : Result(SystemDnsOutcome.Restored, "Verified the captured original DNS settings and removed the journal.");
                }
                return recovery
                    ? Result(SystemDnsOutcome.Recovered, "Recovery restored the captured original DNS settings and removed the journal.")
                    : Result(SystemDnsOutcome.Restored, "Restored the captured original DNS settings and removed the journal.");
            }
            if (restoreFailure is not null)
            {
                return Result(MapBackendFailure(restoreFailure.Error),
                    "Restore failed: " + restoreFailure.Message + " The journal was retained; run restore or recover again.");
            }
            if (after == SystemDnsStateMatch.Foreign)
                return Result(SystemDnsOutcome.Failed, "The DNS settings changed to a foreign value during restore; the journal was retained for inspection.");
            return Result(SystemDnsOutcome.Failed, "Restore did not verify the captured original DNS settings; the journal was retained for another restore or recovery.");
        }
        finally
        {
            lockStream?.Dispose();
        }
    }

    private async ValueTask<SystemDnsOperationResult> ApplyWithExistingJournalAsync(SystemDnsJournal existing, CancellationToken cancellationToken)
    {
        if (!IsCompatible(existing))
            return Result(SystemDnsOutcome.Conflict, "A system DNS journal from another backend, platform, or target is present; refusing to touch it or overwrite it.");
        if (existing.Phase != SystemDnsJournalPhase.Applied)
            return Result(SystemDnsOutcome.Conflict, "An unfinished system DNS journal is present; run recover or restore before applying again.");

        (SystemDnsStateMatch? state, string? classifyError) = await TryClassifyAsync(FromJournal(existing), cancellationToken).ConfigureAwait(false);
        if (classifyError is not null || state is null)
            return Result(SystemDnsOutcome.Failed, classifyError ?? "Could not read the current system DNS configuration; no setting was changed.");
        return state switch
        {
            SystemDnsStateMatch.Desired => Result(SystemDnsOutcome.AlreadyApplied,
                "A system DNS takeover with this backend is already applied; nothing was changed. Use restore to put the recorded original settings back."),
            SystemDnsStateMatch.Original => Result(SystemDnsOutcome.Conflict,
                "A pending system DNS journal exists and the DNS settings already match its captured originals; run recover or restore to clear the journal before applying again."),
            SystemDnsStateMatch.Mixed => Result(SystemDnsOutcome.Conflict,
                "A pending system DNS journal exists and the DNS settings match its original and applied values only partially; run recover or restore before applying again."),
            _ => Result(SystemDnsOutcome.Conflict,
                "A pending system DNS journal exists and the DNS settings were changed externally; refusing to overwrite them. Run recover or restore to inspect and close the journal."),
        };
    }

    private async ValueTask<RollbackOutcome> RollbackAsync(SystemDnsJournal journal)
    {
        SystemDnsCapturedState original = FromJournal(journal);
        (SystemDnsStateMatch? state, string? classifyError) = await TryClassifyAsync(original, CancellationToken.None).ConfigureAwait(false);
        if (classifyError is not null || state is null)
            return new RollbackOutcome(SystemDnsStateMatch.Foreign, "Rollback state could not be verified; the journal was retained.");
        if (state == SystemDnsStateMatch.Original)
        {
            if (TryDeleteJournal())
                return new RollbackOutcome(SystemDnsStateMatch.Original, "Rollback confirmed the captured original DNS settings.");
            return new RollbackOutcome(SystemDnsStateMatch.Original, "The DNS settings match the captured originals, but the journal could not be removed; run restore again.");
        }
        if (state == SystemDnsStateMatch.Foreign)
            return new RollbackOutcome(SystemDnsStateMatch.Foreign, "The DNS settings were changed externally after apply began; rollback did not overwrite them and the journal was retained.");
        try
        {
            await _backend.RestoreAsync(original, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Verify below; the journal is retained unless the original state is confirmed.
        }
        (SystemDnsStateMatch? after, string? afterError) = await TryClassifyAsync(original, CancellationToken.None).ConfigureAwait(false);
        if (afterError is null && after == SystemDnsStateMatch.Original)
        {
            if (TryDeleteJournal())
                return new RollbackOutcome(SystemDnsStateMatch.Original, "Rollback restored and verified the captured original DNS settings.");
            return new RollbackOutcome(SystemDnsStateMatch.Original, "Rollback restored the captured original DNS settings, but the journal could not be removed; run restore again.");
        }
        return new RollbackOutcome(after ?? SystemDnsStateMatch.Foreign, "Rollback did not verify the captured original DNS settings; the journal was retained for restore or recovery.");
    }

    private async ValueTask<(SystemDnsStateMatch? State, string? Error)> TryClassifyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken)
    {
        try
        {
            SystemDnsStateMatch state = await _backend.ClassifyAsync(original, cancellationToken).ConfigureAwait(false);
            if (!Enum.IsDefined(state))
                return (null, "The DNS backend returned an invalid configuration classification; no setting was changed.");
            return (state, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (SystemDnsBackendException ex)
        {
            return (null, "Could not read the current system DNS configuration: " + ex.Message);
        }
        catch (Exception)
        {
            return (null, "Could not read the current system DNS configuration.");
        }
    }

    private bool IsCompatible(SystemDnsJournal journal) =>
        journal.Platform == _backend.Platform && string.Equals(journal.BackendId, _backend.BackendId, StringComparison.Ordinal);

    private bool IsValidCapture(SystemDnsCapturedState? captured) =>
        captured is not null
        && captured.Platform == _backend.Platform
        && string.Equals(captured.BackendId, _backend.BackendId, StringComparison.Ordinal)
        && !string.IsNullOrEmpty(captured.Payload)
        && captured.Payload.Length <= SystemDnsJournalFile.MaximumPayloadLength;

    private static bool IsSafeDescription(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 1024) return false;
        if (char.IsWhiteSpace(text[0]) || char.IsWhiteSpace(text[^1])) return false;
        foreach (char c in text)
        {
            if (char.IsControl(c)) return false;
        }
        return true;
    }

    private SystemDnsJournal CreateJournal(SystemDnsCapturedState captured) => new()
    {
        FormatVersion = 1,
        BackendId = _backend.BackendId,
        Platform = _backend.Platform,
        TargetDescription = _backend.TargetDescription,
        Phase = SystemDnsJournalPhase.Applying,
        TransactionId = Guid.NewGuid().ToString("N"),
        CreatedAtUtc = _timeProvider.GetUtcNow(),
        OriginalPayload = captured.Payload,
    };

    private static SystemDnsCapturedState FromJournal(SystemDnsJournal journal) =>
        new(journal.BackendId, journal.Platform, journal.OriginalPayload, AlreadyDesired: false);

    private bool TryReadJournal(out SystemDnsJournal? journal, out SystemDnsOperationResult? failure)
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
            if (!SystemDnsJournalFile.TryDeserialize(text, out journal, out string? reason))
            {
                failure = Result(SystemDnsOutcome.Failed,
                    "The system DNS journal failed checksum or structure validation; no DNS setting was changed. " + (reason ?? ""));
                journal = null;
                return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            failure = Result(SystemDnsOutcome.Failed, "The system DNS journal could not be read; no DNS setting was changed.");
            return false;
        }
    }

    private SystemDnsOperationResult? TryAcquireWriterLock(out FileStream? lockStream)
    {
        lockStream = null;
        try
        {
            Directory.CreateDirectory(StateDirectory);
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(StateDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return Result(SystemDnsOutcome.Failed, "The system DNS journal directory could not be prepared; no DNS setting was changed.");
        }

        try
        {
            lockStream = new FileStream(LockFilePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException)
        {
            return Result(SystemDnsOutcome.Failed, "Another system DNS operation holds the writer lock; no DNS setting was changed.");
        }
        catch (UnauthorizedAccessException)
        {
            return Result(SystemDnsOutcome.Failed, "The system DNS writer lock could not be opened; no DNS setting was changed.");
        }
        catch (NotSupportedException)
        {
            return Result(SystemDnsOutcome.Failed, "The system DNS writer lock could not be opened; no DNS setting was changed.");
        }
        CleanupStaleTemporaries();
        return null;
    }

    private void CleanupStaleTemporaries()
    {
        try
        {
            foreach (string file in Directory.EnumerateFiles(StateDirectory, "journal.*.tmp", SearchOption.TopDirectoryOnly))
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

    private static SystemDnsOutcome MapBackendFailure(SystemDnsBackendError error) => error switch
    {
        SystemDnsBackendError.PermissionDenied => SystemDnsOutcome.PermissionDenied,
        SystemDnsBackendError.Unsupported => SystemDnsOutcome.Unsupported,
        _ => SystemDnsOutcome.Failed,
    };

    private static SystemDnsOperationResult Result(SystemDnsOutcome outcome, string message)
    {
        bool succeeded = outcome is SystemDnsOutcome.Applied or SystemDnsOutcome.AlreadyApplied
            or SystemDnsOutcome.Restored or SystemDnsOutcome.AlreadyRestored
            or SystemDnsOutcome.Recovered or SystemDnsOutcome.RecoveryNotNeeded;
        return new SystemDnsOperationResult(succeeded, outcome, message);
    }

    private readonly record struct RollbackOutcome(SystemDnsStateMatch State, string Message);
}
