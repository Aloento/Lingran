namespace TsubasaSharp.SelfUpdate;

public sealed partial class SelfUpdateService
{
    /// <summary>
    /// Explicit rollback: restores the previous binary and its state. If a trial is active it is cancelled; if only a
    /// previous release is recorded (after Keep) it is reinstated. When neither exists the call is a no-op.
    /// </summary>
    public async Task<SelfUpdateResult> RollbackAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Cancelled(SelfUpdateOperation.Rollback, DiagnosticState());
        }

        try
        {
            using FileStream? layoutLock = _store.TryAcquireLock();
            if (layoutLock is null)
            {
                return Failed(SelfUpdateOperation.Rollback, SelfUpdateFailureCode.OperationInProgress,
                    "Another self-update operation is already in progress for this layout.", DiagnosticState());
            }
            return RollbackLocked();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return Cancelled(SelfUpdateOperation.Rollback, DiagnosticState());
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Rollback, SelfUpdateFailureCode.UnexpectedError,
                "The rollback failed: " + ex.Message, DiagnosticState());
        }
        finally
        {
            _gate.Release();
        }
    }

    private SelfUpdateResult RollbackLocked()
    {
        SelfUpdateState state;
        try
        {
            state = _store.ReadState() ?? CreateInitialState();
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Rollback, SelfUpdateFailureCode.StateCorrupt,
                "The self-update state is unreadable or corrupt: " + ex.Message, DiagnosticState());
        }

        if (state.Trial is null && state.PreviousVersion is null)
        {
            return Ok(SelfUpdateOperation.Rollback, SelfUpdateStatus.NothingToDo, state,
                "There is no active trial or recorded previous version to roll back to.");
        }
        return RollbackInternal(state, Now(), SelfUpdateOperation.Rollback, SelfUpdateFailureCode.None);
    }

    private SelfUpdateState BuildRollbackTarget(SelfUpdateState state, DateTimeOffset now)
    {
        if (state.Trial is { } trial)
        {
            SelfUpdateState before = trial.StateBefore;
            return before with
            {
                Generation = state.Generation + 1,
                InstalledBinarySha256 = before.InstalledBinarySha256 ?? state.PreviousBinarySha256,
                // StateBefore is the kept state that existed before this trial: its previous release (and the
                // preserved backup that belongs to it) remains valid after the trial is aborted.
                Trial = null,
                LastConfirmation = before.LastConfirmation,
                UpdatedAt = now,
            };
        }

        return state with
        {
            Generation = state.Generation + 1,
            InstalledVersion = state.PreviousVersion!,
            InstalledReleaseId = state.PreviousReleaseId,
            InstalledArtifactSha256 = state.PreviousArtifactSha256,
            InstalledBinarySha256 = state.PreviousBinarySha256,
            PreviousVersion = null,
            PreviousReleaseId = null,
            PreviousArtifactSha256 = null,
            PreviousBinarySha256 = null,
            Trial = null,
            LastConfirmation = null,
            UpdatedAt = now,
        };
    }

    private SelfUpdateResult RollbackInternal(
        SelfUpdateState state, DateTimeOffset now, SelfUpdateOperation operation, SelfUpdateFailureCode reasonCode,
        string? detailOverride = null)
    {
        SelfUpdateState target = BuildRollbackTarget(state, now);
        string? expectedRestoreSha = target.InstalledBinarySha256;
        if (expectedRestoreSha is null || !SelfUpdateLayout.IsLowerHexSha256(expectedRestoreSha))
        {
            return Failed(operation, SelfUpdateFailureCode.StateCorrupt,
                "The state to roll back to does not record a valid installed binary hash.", state);
        }

        string? backupHash = SelfUpdateFiles.TryHashFile(_layout.BackupPath);
        if (backupHash is null || backupHash != expectedRestoreSha)
        {
            SelfUpdateFailureCode code = backupHash is null && !SelfUpdateFiles.DirectoryEntryExists(_layout.BackupPath)
                ? SelfUpdateFailureCode.BackupMissing
                : SelfUpdateFailureCode.BackupCorrupt;
            return Failed(operation, code,
                code == SelfUpdateFailureCode.BackupMissing
                    ? "The .before backup is missing; nothing was changed."
                    : "The .before backup does not match the previous binary hash recorded in the state; nothing was changed.",
                state);
        }

        // If the state we are returning to itself has a previous release, its .before backup must still exist in
        // the preserved-backup store: restoring the installed binary overwrites .before with the current binary.
        if (target.PreviousVersion is not null)
        {
            string? previousSha = target.PreviousBinarySha256;
            if (previousSha is null || !SelfUpdateLayout.IsLowerHexSha256(previousSha))
            {
                return Failed(operation, SelfUpdateFailureCode.StateCorrupt,
                    "The state to roll back to records a previous version without a valid binary hash.", state);
            }
            bool preserved = SelfUpdateFiles.TryHashFile(_layout.BackupPath) == previousSha ||
                             SelfUpdateFiles.TryHashFile(_layout.GetPreservedBackupPath(previousSha)) == previousSha;
            if (!preserved)
            {
                bool any = SelfUpdateFiles.DirectoryEntryExists(_layout.BackupPath) ||
                           SelfUpdateFiles.DirectoryEntryExists(_layout.GetPreservedBackupPath(previousSha));
                return Failed(operation, any ? SelfUpdateFailureCode.BackupCorrupt : SelfUpdateFailureCode.BackupMissing,
                    any
                        ? "The preserved .before backup of the previous release is corrupt; nothing was changed."
                        : "The preserved .before backup of the previous release is missing; nothing was changed.", state);
            }
        }

        string detail = detailOverride ?? (reasonCode == SelfUpdateFailureCode.None
            ? "Version " + target.InstalledVersion + " was restored from .before and the previous state reinstated."
            : "Version " + target.InstalledVersion + " was restored from .before.");

        var transaction = new SelfUpdateJournal
        {
            Kind = SelfUpdateJournalKinds.Rollback,
            TransactionId = Guid.NewGuid().ToString("N"),
            CreatedAt = now,
            PreviousBinarySha256 = expectedRestoreSha,
            StateBefore = state,
            StateAfter = target,
        };

        bool written = false;
        try
        {
            _hooks.Before(SelfUpdateSteps.RollbackJournalBefore);
            _store.WriteJournal(transaction);
            written = true;
            _hooks.After(SelfUpdateSteps.RollbackJournalAfter);

            _hooks.Before(SelfUpdateSteps.RollbackRestoreBefore);
            SelfUpdateFiles.CopyFileAtomic(_layout.BackupPath, _layout.BinaryPath, SelfUpdateFiles.ExecutableFileMode);
            _hooks.After(SelfUpdateSteps.RollbackRestoreAfter);

            _hooks.Before(SelfUpdateSteps.RollbackCommitBefore);
            _store.WriteState(target);
            _hooks.After(SelfUpdateSteps.RollbackCommitAfter);

            _hooks.Before(SelfUpdateSteps.RollbackSyncBackupBefore);
            SyncBeforeBackupCore(target);
            _hooks.After(SelfUpdateSteps.RollbackSyncBackupAfter);

            _hooks.Before(SelfUpdateSteps.RollbackJournalDeleteBefore);
            _store.DeleteJournal();
            _hooks.After(SelfUpdateSteps.RollbackJournalDeleteAfter);

            CleanupBackups();
            return RolledBackResult(operation, target, reasonCode, detail, recovery: null);
        }
        catch (SelfUpdateSimulatedCrashException)
        {
            throw;
        }
        catch (Exception ex)
        {
            SelfUpdateJournal? onDisk = written ? transaction : _store.TryReadJournalForDiagnostics();
            if (onDisk is null)
            {
                return Failed(operation, SelfUpdateFailureCode.JournalFailed,
                    "The rollback could not begin because its journal could not be written; nothing was changed: " + ex.Message, state);
            }

            try
            {
                SelfUpdateRecoveryReport report = RecoverJournalCore(onDisk, _store.ReadState() ?? state, Now());
                SelfUpdateState finalState = _store.ReadState() ?? target;
                if (report.Outcome == SelfUpdateRecoveryOutcome.RollbackCompleted)
                {
                    return RolledBackResult(operation, finalState, reasonCode, detail, report);
                }
                return Failed(operation, FailureCodeFromRecoveryException(ex),
                    "The rollback ended in an unexpected recovery outcome: " + ex.Message, finalState, recovery: report);
            }
            catch (Exception recoveryError) when (recoveryError is not SelfUpdateSimulatedCrashException)
            {
                return Failed(operation, FailureCodeFromRecoveryException(recoveryError),
                    "The rollback failed (" + ex.Message + ") and automatic recovery also failed (" + recoveryError.Message +
                    "). The transaction journal is retained for RecoverAsync.", DiagnosticState(),
                    recovery: null, status: SelfUpdateStatus.RollbackFailed);
            }
        }
    }

    private static SelfUpdateResult RolledBackResult(
        SelfUpdateOperation operation, SelfUpdateState state, SelfUpdateFailureCode failureCode, string detail,
        SelfUpdateRecoveryReport? recovery)
    {
        return new SelfUpdateResult
        {
            Operation = operation,
            Status = SelfUpdateStatus.RolledBack,
            FailureCode = failureCode,
            Detail = detail,
            State = state,
            Recovery = recovery,
            Warnings = [],
        };
    }
}
