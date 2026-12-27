namespace TsubasaSharp.SelfUpdate;

public sealed partial class SelfUpdateService
{
    /// <summary>
    /// Finishes an interrupted activation or rollback from its durable journal. Call this at startup before the
    /// installed binary is launched. When no journal exists the method is a no-op.
    /// </summary>
    public async Task<SelfUpdateResult> RecoverAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Cancelled(SelfUpdateOperation.Recover, DiagnosticState());
        }

        try
        {
            using FileStream? layoutLock = _store.TryAcquireLock();
            if (layoutLock is null)
            {
                return Failed(SelfUpdateOperation.Recover, SelfUpdateFailureCode.OperationInProgress,
                    "Another self-update operation is already in progress for this layout.", DiagnosticState());
            }
            return RecoverLocked();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return Cancelled(SelfUpdateOperation.Recover, DiagnosticState());
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Recover, FailureCodeFromRecoveryException(ex),
                "The self-update recovery failed: " + ex.Message, DiagnosticState());
        }
        finally
        {
            _gate.Release();
        }
    }

    private SelfUpdateResult RecoverLocked()
    {
        DateTimeOffset now = Now();
        SelfUpdateState? current;
        SelfUpdateJournal? journal;
        try
        {
            _hooks.Before(SelfUpdateSteps.RecoveryReadBefore);
            current = _store.ReadState();
            journal = _store.ReadJournal();
            _hooks.After(SelfUpdateSteps.RecoveryReadAfter);
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Recover, SelfUpdateFailureCode.StateCorrupt,
                "The self-update state or journal is unreadable: " + ex.Message, DiagnosticState());
        }

        if (journal is null)
        {
            return Ok(SelfUpdateOperation.Recover, SelfUpdateStatus.NothingToDo, current ?? CreateInitialState(),
                "There is no interrupted self-update transaction to recover.");
        }

        try
        {
            SelfUpdateRecoveryReport report = RecoverJournalCore(journal, current ?? CreateInitialState(), now);
            SelfUpdateState finalState = _store.ReadState() ?? current ?? CreateInitialState();
            string detail = report.Outcome == SelfUpdateRecoveryOutcome.Committed
                ? "The interrupted activation had already committed; its journal was cleared."
                : "The interrupted self-update transaction was rolled back and the previous version restored.";
            return Ok(SelfUpdateOperation.Recover, SelfUpdateStatus.Recovered, finalState, detail, recovery: report);
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Recover, FailureCodeFromRecoveryException(ex),
                "The interrupted self-update transaction could not be recovered: " + ex.Message, DiagnosticState());
        }
    }

    private SelfUpdateRecoveryReport RecoverJournalCore(SelfUpdateJournal journal, SelfUpdateState current, DateTimeOffset now)
    {
        if (journal.Kind == SelfUpdateJournalKinds.Activate)
        {
            SelfUpdateState after = journal.StateAfter;
            SelfUpdateTrialState? targetTrial = after.Trial;
            bool committed = after.Generation == current.Generation && targetTrial is not null &&
                             current.Trial is not null && current.Trial.Token == targetTrial.Token &&
                             current.InstalledVersion == after.InstalledVersion &&
                             current.InstalledArtifactSha256 == after.InstalledArtifactSha256;
            if (!committed && targetTrial is not null && current.Generation == after.Generation + 1 &&
                current.Trial is null && current.LastConfirmation is { } confirmation &&
                confirmation.Token == targetTrial.Token && current.InstalledVersion == after.InstalledVersion &&
                current.InstalledArtifactSha256 == after.InstalledArtifactSha256)
            {
                committed = true;
            }
            if (committed)
            {
                _hooks.Before(SelfUpdateSteps.RecoveryJournalBefore);
                _store.DeleteJournal();
                _hooks.After(SelfUpdateSteps.RecoveryJournalAfter);
                // A committed activation leaves an active trial; its .before (and the preserved previous-release
                // backup needed if that trial is later aborted) must stay until Keep or rollback resolves it.
                if (current.Trial is null) CleanupBackups();
                return new SelfUpdateRecoveryReport
                {
                    Outcome = SelfUpdateRecoveryOutcome.Committed,
                    TransactionKind = SelfUpdateJournalKinds.Activate,
                    TransactionId = journal.TransactionId,
                    BinaryRestored = false,
                    StateWritten = false,
                };
            }

            string oldSha = journal.PreviousBinarySha256;
            bool binaryRestored = false;
            string? currentBinaryHash = SelfUpdateFiles.TryHashFile(_layout.BinaryPath);
            if (!string.Equals(currentBinaryHash, oldSha, StringComparison.Ordinal))
            {
                _hooks.Before(SelfUpdateSteps.RecoveryRestoreBefore);
                RestoreBinaryFromBackup(oldSha, SelfUpdateFailureCode.BackupCorrupt);
                _hooks.After(SelfUpdateSteps.RecoveryRestoreAfter);
                binaryRestored = true;
            }

            SelfUpdateState restored;
            if (binaryRestored)
            {
                restored = journal.StateBefore with
                {
                    Generation = Math.Max(journal.StateBefore.Generation, current.Generation) + 1,
                    UpdatedAt = now,
                };
            }
            else if (IsAlreadyRolledBack(current, journal.StateBefore, oldSha))
            {
                // A previous recovery attempt already reinstated this release and wrote its state, then failed
                // before clearing the journal. Keep the newer generation and timestamp so a retry is idempotent.
                restored = current;
            }
            else
            {
                restored = journal.StateBefore;
            }
            if (restored.Trial is not null) restored = restored with { Trial = null };
            bool stateWritten = false;
            if (binaryRestored || current != restored)
            {
                _hooks.Before(SelfUpdateSteps.RecoveryStateBefore);
                _store.WriteState(restored);
                _hooks.After(SelfUpdateSteps.RecoveryStateAfter);
                stateWritten = true;
            }

            SyncBeforeBackupAfterAbort(restored);
            _hooks.Before(SelfUpdateSteps.RecoveryJournalBefore);
            _store.DeleteJournal();
            _hooks.After(SelfUpdateSteps.RecoveryJournalAfter);
            CleanupBackups();
            return new SelfUpdateRecoveryReport
            {
                Outcome = SelfUpdateRecoveryOutcome.RolledBack,
                TransactionKind = SelfUpdateJournalKinds.Activate,
                TransactionId = journal.TransactionId,
                BinaryRestored = binaryRestored,
                StateWritten = stateWritten,
            };
        }

        if (journal.Kind == SelfUpdateJournalKinds.Rollback)
        {
            SelfUpdateState target = journal.StateAfter;
            string expected = target.InstalledBinarySha256 ??
                              throw new SelfUpdateStepException(SelfUpdateFailureCode.StateCorrupt,
                                  "The rollback journal target has no installed binary hash.");
            bool binaryRestored = false;
            string? currentBinaryHash = SelfUpdateFiles.TryHashFile(_layout.BinaryPath);
            if (!string.Equals(currentBinaryHash, expected, StringComparison.Ordinal))
            {
                _hooks.Before(SelfUpdateSteps.RecoveryRestoreBefore);
                RestoreBinaryFromBackup(expected, SelfUpdateFailureCode.BackupCorrupt);
                _hooks.After(SelfUpdateSteps.RecoveryRestoreAfter);
                binaryRestored = true;
            }

            bool stateWritten = false;
            if (current != target)
            {
                _hooks.Before(SelfUpdateSteps.RecoveryStateBefore);
                _store.WriteState(target);
                _hooks.After(SelfUpdateSteps.RecoveryStateAfter);
                stateWritten = true;
            }

            SyncBeforeBackupAfterAbort(target);
            _hooks.Before(SelfUpdateSteps.RecoveryJournalBefore);
            _store.DeleteJournal();
            _hooks.After(SelfUpdateSteps.RecoveryJournalAfter);
            CleanupBackups();
            return new SelfUpdateRecoveryReport
            {
                Outcome = SelfUpdateRecoveryOutcome.RollbackCompleted,
                TransactionKind = SelfUpdateJournalKinds.Rollback,
                TransactionId = journal.TransactionId,
                BinaryRestored = binaryRestored,
                StateWritten = stateWritten,
            };
        }

        throw new SelfUpdateStepException(SelfUpdateFailureCode.StateCorrupt,
            "The self-update journal has an unknown transaction kind '" + journal.Kind + "'.");
    }

    /// <summary>
    /// Before a new activation overwrites <c>.before</c> with the currently installed binary, make sure the backup
    /// belonging to a previous release (if the state already carries one) survives the activation in the backup store.
    /// </summary>
    private static bool IsAlreadyRolledBack(SelfUpdateState current, SelfUpdateState before, string oldSha)
    {
        return current.Trial is null &&
               current.InstalledBinarySha256 == oldSha &&
               current.InstalledVersion == before.InstalledVersion &&
               current.InstalledReleaseId == before.InstalledReleaseId &&
               current.InstalledArtifactSha256 == before.InstalledArtifactSha256 &&
               current.PreviousVersion == before.PreviousVersion &&
               current.PreviousReleaseId == before.PreviousReleaseId &&
               current.PreviousArtifactSha256 == before.PreviousArtifactSha256 &&
               current.PreviousBinarySha256 == before.PreviousBinarySha256 &&
               current.LastConfirmation == before.LastConfirmation &&
               current.Generation >= before.Generation;
    }

    private void EnsurePreviousBackupPreserved(SelfUpdateState stateBefore)
    {
        if (stateBefore.PreviousVersion is null) return;
        string? expected = stateBefore.PreviousBinarySha256;
        if (expected is null || !SelfUpdateLayout.IsLowerHexSha256(expected))
        {
            throw new SelfUpdateStepException(SelfUpdateFailureCode.BackupCorrupt,
                "The previous version recorded in the state has no valid binary hash.");
        }

        string backupPath = _layout.BackupPath;
        string storePath = _layout.GetPreservedBackupPath(expected);
        string? backupHash = SelfUpdateFiles.TryHashFile(backupPath);
        string? storedHash = SelfUpdateFiles.TryHashFile(storePath);
        if (backupHash == expected && storedHash == expected) return;

        if (backupHash == expected)
        {
            try
            {
                Directory.CreateDirectory(_layout.BackupsDirectory);
                SelfUpdateFiles.CopyFileAtomic(backupPath, storePath);
            }
            catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException and not SelfUpdateStepException)
            {
                throw new SelfUpdateStepException(SelfUpdateFailureCode.BackupFailed,
                    "The previous-release backup could not be copied into the backup store: " + ex.Message);
            }
            if (SelfUpdateFiles.TryHashFile(storePath) != expected)
            {
                throw new SelfUpdateStepException(SelfUpdateFailureCode.BackupFailed,
                    "The previous-release backup did not verify after being copied into the backup store.");
            }
            return;
        }

        if (storedHash == expected)
        {
            try
            {
                SelfUpdateFiles.CopyFileAtomic(storePath, backupPath);
            }
            catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException and not SelfUpdateStepException)
            {
                throw new SelfUpdateStepException(SelfUpdateFailureCode.BackupFailed,
                    "The previous-release backup could not be restored beside the installed binary: " + ex.Message);
            }
            if (SelfUpdateFiles.TryHashFile(backupPath) != expected)
            {
                throw new SelfUpdateStepException(SelfUpdateFailureCode.BackupFailed,
                    "The previous-release backup did not verify after being restored beside the installed binary.");
            }
            return;
        }

        bool anythingExists = SelfUpdateFiles.DirectoryEntryExists(backupPath) || SelfUpdateFiles.DirectoryEntryExists(storePath);
        throw new SelfUpdateStepException(anythingExists ? SelfUpdateFailureCode.BackupCorrupt : SelfUpdateFailureCode.BackupMissing,
            anythingExists
                ? "The .before backup of the previous release does not match the hash recorded in the state."
                : "The .before backup of the previous release is missing.");
    }

    /// <summary>Atomically restores the installed binary from <c>.before</c> or the preserved backup store.</summary>
    private void RestoreBinaryFromBackup(string expectedSha256, SelfUpdateFailureCode corruptCode)
    {
        string backupPath = _layout.BackupPath;
        string storePath = _layout.GetPreservedBackupPath(expectedSha256);
        string source;
        if (SelfUpdateFiles.TryHashFile(backupPath) == expectedSha256) source = backupPath;
        else if (SelfUpdateFiles.TryHashFile(storePath) == expectedSha256) source = storePath;
        else
        {
            bool any = SelfUpdateFiles.DirectoryEntryExists(backupPath) || SelfUpdateFiles.DirectoryEntryExists(storePath);
            throw new SelfUpdateStepException(any ? corruptCode : SelfUpdateFailureCode.BackupMissing,
                any
                    ? "No valid backup matching the expected binary hash could be found; the backup is corrupt."
                    : "No backup of the previous binary could be found.");
        }

        try
        {
            SelfUpdateFiles.CopyFileAtomic(source, _layout.BinaryPath, SelfUpdateFiles.ExecutableFileMode);
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException and not SelfUpdateStepException)
        {
            throw new SelfUpdateStepException(SelfUpdateFailureCode.RecoveryFailed,
                "The previous binary could not be restored: " + ex.Message);
        }
        if (SelfUpdateFiles.TryHashFile(_layout.BinaryPath) != expectedSha256)
        {
            throw new SelfUpdateStepException(SelfUpdateFailureCode.RecoveryFailed,
                "The restored binary did not match the expected hash.");
        }
    }

    /// <summary>Re-establishes the invariant that <c>.before</c> exists exactly when the state records a previous release.</summary>
    private void SyncBeforeBackupAfterAbort(SelfUpdateState restored)
    {
        _hooks.Before(SelfUpdateSteps.RecoverySyncBackupBefore);
        SyncBeforeBackupCore(restored);
        _hooks.After(SelfUpdateSteps.RecoverySyncBackupAfter);
    }

    private void SyncBeforeBackupCore(SelfUpdateState restored)
    {
        if (restored.PreviousVersion is null || restored.PreviousBinarySha256 is null)
        {
            SelfUpdateFiles.TryDeleteFile(_layout.BackupPath);
        }
        else
        {
            string expected = restored.PreviousBinarySha256;
            if (SelfUpdateFiles.TryHashFile(_layout.BackupPath) != expected)
            {
                string storePath = _layout.GetPreservedBackupPath(expected);
                bool storeValid = SelfUpdateFiles.TryHashFile(storePath) == expected;
                if (!storeValid)
                {
                    bool any = SelfUpdateFiles.DirectoryEntryExists(_layout.BackupPath) || SelfUpdateFiles.DirectoryEntryExists(storePath);
                    throw new SelfUpdateStepException(any ? SelfUpdateFailureCode.BackupCorrupt : SelfUpdateFailureCode.BackupMissing,
                        any
                            ? "The preserved .before backup of the previous release is corrupt."
                            : "The preserved .before backup of the previous release is missing.");
                }
                try
                {
                    SelfUpdateFiles.CopyFileAtomic(storePath, _layout.BackupPath);
                }
                catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException and not SelfUpdateStepException)
                {
                    throw new SelfUpdateStepException(SelfUpdateFailureCode.RecoveryFailed,
                        "The .before backup could not be restored: " + ex.Message);
                }
            }
        }
    }

    /// <summary>Best-effort removal of the preserved-backup store after a fully resolved activation or rollback.</summary>
    private void CleanupBackups()
    {
        string directory = _layout.BackupsDirectory;
        if (!Directory.Exists(directory)) return;
        try
        {
            foreach (string file in Directory.EnumerateFiles(directory)) SelfUpdateFiles.TryDeleteFile(file);
            if (!Directory.EnumerateFileSystemEntries(directory).Any()) Directory.Delete(directory);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
