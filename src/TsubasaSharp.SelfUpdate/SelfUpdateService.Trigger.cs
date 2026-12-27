using TsubasaSharp.Rollout;
using TsubasaSharp.Update;

namespace TsubasaSharp.SelfUpdate;

public sealed partial class SelfUpdateService
{
    /// <summary>
    /// Performs one explicit update check: verifies the signed feed, rejects downgrades/version conflicts/asset
    /// mismatches, downloads and verifies the configured asset, extracts it safely into a versioned directory beside
    /// the installed binary, writes the <c>.before</c> backup, and atomically switches to the new binary on trial.
    /// No update is ever discovered or fetched without calling this method.
    /// </summary>
    public async Task<SelfUpdateResult> TriggerAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Cancelled(SelfUpdateOperation.Trigger, DiagnosticState());
        }

        try
        {
            using FileStream? layoutLock = _store.TryAcquireLock();
            if (layoutLock is null)
            {
                return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.OperationInProgress,
                    "Another self-update operation is already in progress for this layout.", DiagnosticState());
            }
            return await TriggerLockedAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return Cancelled(SelfUpdateOperation.Trigger, DiagnosticState());
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.UnexpectedError,
                "The self-update trigger failed: " + ex.Message, DiagnosticState());
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<SelfUpdateResult> TriggerLockedAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = Now();
        var warnings = new List<string>();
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
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.StateCorrupt,
                "The self-update state or journal is unreadable: " + ex.Message, DiagnosticState());
        }

        SelfUpdateRecoveryReport? startupRecovery = null;
        if (journal is not null)
        {
            try
            {
                startupRecovery = RecoverJournalCore(journal, current ?? CreateInitialState(), now);
                warnings.Add("Recovered an interrupted self-update transaction before checking for updates.");
                current = _store.ReadState() ?? CreateInitialState();
            }
            catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
            {
                return Failed(SelfUpdateOperation.Trigger, FailureCodeFromRecoveryException(ex),
                    "An interrupted self-update transaction could not be recovered: " + ex.Message, DiagnosticState());
            }
        }

        SelfUpdateState state = current ?? CreateInitialState();
        if (state.Trial is not null)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.TrialInProgress,
                "A self-update trial is already in progress; Keep it, evaluate its health, or roll it back first.",
                state, warnings: warnings, recovery: startupRecovery);
        }

        if (_options.LocalStateOnly || _options.FeedUrl is null || _options.TrustStore is null)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.FeedRejected,
                "No signed update feed is configured for this service; trigger requires a feed URL and a pinned trust store.",
                state, warnings: warnings, recovery: startupRecovery);
        }

        string? currentBinarySha = SelfUpdateFiles.TryHashFile(_layout.BinaryPath);
        if (currentBinarySha is null)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.InstalledBinaryMissing,
                "The installed binary does not exist at the configured layout path.", state, warnings: warnings, recovery: startupRecovery);
        }
        if (state.InstalledBinarySha256 is not null && !string.Equals(state.InstalledBinarySha256, currentBinarySha, StringComparison.Ordinal))
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.InstalledBinaryMismatch,
                "The installed binary does not match the binary hash recorded in the durable state; refusing to check for or stage a replacement.",
                state, warnings: warnings, recovery: startupRecovery);
        }

        UpdateCheckResult check;
        try
        {
            _hooks.Before(SelfUpdateSteps.TriggerVerifyBefore);
            using var workflow = new UpdateWorkflow(BuildWorkflowOptions(state), _httpClient);
            check = await workflow.CheckAsync(cancellationToken).ConfigureAwait(false);
            _hooks.After(SelfUpdateSteps.TriggerVerifyAfter);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return Cancelled(SelfUpdateOperation.Trigger, state, warnings);
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.FeedRejected,
                "The update check failed: " + ex.Message, state, warnings: warnings, recovery: startupRecovery);
        }

        SelfUpdateResult? policyFailure = EvaluateFeedPolicy(check, state, warnings, startupRecovery, out SelfUpdateResult? upToDate);
        if (policyFailure is not null) return policyFailure;
        if (upToDate is not null) return upToDate;

        VerifiedUpdateFeed feed = check.Feed!;
        VerifiedUpdateAsset asset = check.Asset!;

        StagedUpdate staged;
        try
        {
            _hooks.Before(SelfUpdateSteps.TriggerDownloadBefore);
            using var downloader = new UpdateDownloader(_layout.DownloadsDirectory, BuildDownloaderOptions(), _httpClient);
            staged = await downloader.DownloadAsync(feed, asset, progress: null, cancellationToken).ConfigureAwait(false);
            _hooks.After(SelfUpdateSteps.TriggerDownloadAfter);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return Cancelled(SelfUpdateOperation.Trigger, state, warnings, check);
        }
        catch (UpdateDownloadException ex)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.DownloadFailed, ex.Message, state, check, ex.Error, warnings: warnings, recovery: startupRecovery);
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.DownloadFailed,
                "The update download failed: " + ex.Message, state, check, warnings: warnings, recovery: startupRecovery);
        }

        string? stagedHash = SelfUpdateFiles.TryHashFile(staged.AssetPath);
        if (!string.Equals(staged.Sha256, asset.Sha256, StringComparison.Ordinal) ||
            !string.Equals(stagedHash, asset.Sha256, StringComparison.Ordinal) ||
            staged.SizeBytes != asset.SizeBytes)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.DownloadFailed,
                "The downloaded archive does not match the signed feed size and SHA-256.", state, check,
                UpdateDownloadError.HashMismatch, warnings: warnings, recovery: startupRecovery);
        }

        string releaseId = SelfUpdateLayout.CreateReleaseId(feed.Version.ToString(), asset.Sha256);
        string releaseDirectory = _layout.GetReleaseDirectory(releaseId);
        string payloadSha = string.Empty;
        if (!TryGetPayloadHash(releaseDirectory, out payloadSha))
        {
            string extractDirectory = Path.Combine(_layout.ReleaseDirectory, ".staging-" + Guid.NewGuid().ToString("N"));
            string extractedPayload = GetPayloadPath(extractDirectory, _options.PayloadEntryPath);
            string? extractionCopy = null;
            try
            {
                Directory.CreateDirectory(_layout.ReleaseDirectory);
                // UpdateDownloader inserts an attempt token before the final extension, so a staged '.tar.gz'
                // ends in '-<token>.gz'. Extract from a hard-linked-free normalized copy whose name matches the
                // signed asset's archive kind; the copy is short-lived and always removed below.
                extractionCopy = PrepareExtractionCopy(staged.AssetPath, asset);
                try
                {
                    _hooks.Before(SelfUpdateSteps.TriggerExtractBefore);
                    ReleaseArchiveExtractor.Extract(extractionCopy, asset.Sha256, extractDirectory, _options.ArchiveLimits, cancellationToken);
                    _hooks.After(SelfUpdateSteps.TriggerExtractAfter);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    SelfUpdateFiles.TryDeleteDirectory(extractDirectory);
                    return Cancelled(SelfUpdateOperation.Trigger, state, warnings, check);
                }
                catch (ReleaseArtifactException ex)
                {
                    SelfUpdateFiles.TryDeleteDirectory(extractDirectory);
                    return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.ArchiveRejected,
                        "The release archive was rejected: " + ex.Message, state, check, warnings: warnings, recovery: startupRecovery);
                }
                catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
                {
                    SelfUpdateFiles.TryDeleteDirectory(extractDirectory);
                    return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.ArchiveRejected,
                        "The release archive could not be extracted: " + ex.Message, state, check, warnings: warnings, recovery: startupRecovery);
                }

                try
                {
                    _hooks.Before(SelfUpdateSteps.TriggerStageBefore);
                    string? extractedHash = SelfUpdateFiles.IsRegularFile(extractedPayload) ? SelfUpdateFiles.TryHashFile(extractedPayload) : null;
                    if (extractedHash is null)
                    {
                        throw new SelfUpdateStepException(SelfUpdateFailureCode.PayloadMissing,
                            "The release archive does not contain the configured payload entry '" + _options.PayloadEntryPath + "'.");
                    }
                    SelfUpdateFiles.SetExecutable(extractedPayload);
                    if (Directory.Exists(releaseDirectory)) Directory.Delete(releaseDirectory, recursive: true);
                    else if (File.Exists(releaseDirectory)) File.Delete(releaseDirectory);
                    Directory.Move(extractDirectory, releaseDirectory);
                    payloadSha = extractedHash;
                    _hooks.After(SelfUpdateSteps.TriggerStageAfter);
                }
                catch (SelfUpdateStepException ex)
                {
                    SelfUpdateFiles.TryDeleteDirectory(extractDirectory);
                    return Failed(SelfUpdateOperation.Trigger, ex.Code, ex.Message, state, check, warnings: warnings, recovery: startupRecovery);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    SelfUpdateFiles.TryDeleteDirectory(extractDirectory);
                    return Cancelled(SelfUpdateOperation.Trigger, state, warnings, check);
                }
                catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
                {
                    SelfUpdateFiles.TryDeleteDirectory(extractDirectory);
                    return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.StagingFailed,
                        "The extracted release could not be staged beside the installed binary: " + ex.Message, state, check,
                        warnings: warnings, recovery: startupRecovery);
                }
            }
            catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
            {
                SelfUpdateFiles.TryDeleteDirectory(extractDirectory);
                return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.StagingFailed,
                    "The release could not be extracted into a staging directory: " + ex.Message, state, check,
                    warnings: warnings, recovery: startupRecovery);
            }
            finally
            {
                if (extractionCopy is not null) SelfUpdateFiles.TryDeleteFile(extractionCopy);
            }
        }
        string? previousBinarySha = SelfUpdateFiles.TryHashFile(_layout.BinaryPath);
        if (previousBinarySha is null)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.InstalledBinaryMissing,
                "The installed binary disappeared during staging.", state, check, warnings: warnings, recovery: startupRecovery);
        }
        if (state.InstalledBinarySha256 is not null && !string.Equals(state.InstalledBinarySha256, previousBinarySha, StringComparison.Ordinal))
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.InstalledBinaryMismatch,
                "The installed binary does not match the binary hash recorded in the durable state; refusing to replace it.",
                state, check, warnings: warnings, recovery: startupRecovery);
        }

        SelfUpdateState stateBefore = state with { InstalledBinarySha256 = previousBinarySha };
        try
        {
            EnsurePreviousBackupPreserved(stateBefore);
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            SelfUpdateFailureCode code = ex is SelfUpdateStepException step ? step.Code : SelfUpdateFailureCode.BackupFailed;
            return Failed(SelfUpdateOperation.Trigger, code,
                "The existing previous-release backup could not be preserved: " + ex.Message, state, check,
                warnings: warnings, recovery: startupRecovery);
        }

        var trial = new SelfUpdateTrialState
        {
            Generation = stateBefore.Generation + 1,
            Token = GenerateToken(),
            StartedAt = now,
            Deadline = now + _options.TrialDuration,
            TargetVersion = feed.Version.ToString(),
            TargetReleaseId = releaseId,
            TargetArtifactSha256 = asset.Sha256,
            TargetBinarySha256 = payloadSha,
            StateBefore = stateBefore,
        };
        var stateAfter = new SelfUpdateState
        {
            Generation = trial.Generation,
            InstalledVersion = trial.TargetVersion,
            InstalledReleaseId = trial.TargetReleaseId,
            InstalledArtifactSha256 = trial.TargetArtifactSha256,
            InstalledBinarySha256 = trial.TargetBinarySha256,
            PreviousVersion = stateBefore.InstalledVersion,
            PreviousReleaseId = stateBefore.InstalledReleaseId,
            PreviousArtifactSha256 = stateBefore.InstalledArtifactSha256,
            PreviousBinarySha256 = stateBefore.InstalledBinarySha256,
            Trial = trial,
            LastConfirmation = stateBefore.LastConfirmation,
            UpdatedAt = now,
        };
        var transaction = new SelfUpdateJournal
        {
            Kind = SelfUpdateJournalKinds.Activate,
            TransactionId = Guid.NewGuid().ToString("N"),
            CreatedAt = now,
            PreviousBinarySha256 = previousBinarySha,
            StateBefore = stateBefore,
            StateAfter = stateAfter,
        };

        try
        {
            _hooks.Before(SelfUpdateSteps.TriggerJournalBefore);
            _store.WriteJournal(transaction);
            _hooks.After(SelfUpdateSteps.TriggerJournalAfter);
        }
        catch (SelfUpdateSimulatedCrashException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return FinishJournalWriteFailure(transaction, stateBefore, ex, check, warnings, startupRecovery);
        }

        SelfUpdateFailureCode phase = SelfUpdateFailureCode.JournalFailed;
        try
        {
            phase = SelfUpdateFailureCode.BackupFailed;
            _hooks.Before(SelfUpdateSteps.TriggerBackupBefore);
            SelfUpdateFiles.CopyFileAtomic(_layout.BinaryPath, _layout.BackupPath);
            _hooks.After(SelfUpdateSteps.TriggerBackupAfter);

            phase = SelfUpdateFailureCode.SwitchFailed;
            _hooks.Before(SelfUpdateSteps.TriggerSwitchBefore);
            SelfUpdateFiles.CopyFileAtomic(GetPayloadPath(releaseDirectory, _options.PayloadEntryPath), _layout.BinaryPath, SelfUpdateFiles.ExecutableFileMode);
            _hooks.After(SelfUpdateSteps.TriggerSwitchAfter);

            phase = SelfUpdateFailureCode.CommitFailed;
            _hooks.Before(SelfUpdateSteps.TriggerCommitBefore);
            _store.WriteState(stateAfter);
            _hooks.After(SelfUpdateSteps.TriggerCommitAfter);

            _hooks.Before(SelfUpdateSteps.TriggerJournalDeleteBefore);
            _store.DeleteJournal();
            _hooks.After(SelfUpdateSteps.TriggerJournalDeleteAfter);

            // The preserved copy of the previous release's backup must survive until the trial is kept
            // (or rolled back); aborting this trial restores .before from it.
            return Ok(SelfUpdateOperation.Trigger, SelfUpdateStatus.TrialStarted, stateAfter,
                "Version " + trial.TargetVersion + " was installed on trial. Confirm it with Keep before the deadline.",
                SelfUpdateTrialTicket.FromTrial(trial), check, recovery: startupRecovery, warnings: warnings);
        }
        catch (SelfUpdateSimulatedCrashException)
        {
            throw;
        }
        catch (Exception ex)
        {
            try
            {
                _hooks.Before(SelfUpdateSteps.RecoveryReadBefore);
                SelfUpdateState reread = _store.ReadState() ?? stateBefore;
                _hooks.After(SelfUpdateSteps.RecoveryReadAfter);
                SelfUpdateRecoveryReport report = RecoverJournalCore(transaction, reread, Now());
                SelfUpdateState finalState = _store.ReadState() ?? (report.Outcome == SelfUpdateRecoveryOutcome.Committed ? stateAfter : stateBefore);
                if (report.Outcome == SelfUpdateRecoveryOutcome.Committed)
                {
                    warnings.Add("The activation committed, but a following step reported an error: " + ex.Message);
                    SelfUpdateTrialTicket? ticket = finalState.Trial is { } activeTrial ? SelfUpdateTrialTicket.FromTrial(activeTrial) : null;
                    return Ok(SelfUpdateOperation.Trigger, SelfUpdateStatus.TrialStarted, finalState,
                        "Version " + finalState.InstalledVersion + " was installed on trial.", ticket, check, recovery: report, warnings: warnings);
                }
                return Failed(SelfUpdateOperation.Trigger, phase,
                    "The update activation failed and the previous version was restored: " + ex.Message,
                    finalState, check, warnings: warnings, recovery: report);
            }
            catch (Exception recoveryError) when (recoveryError is not SelfUpdateSimulatedCrashException)
            {
                return Failed(SelfUpdateOperation.Trigger, FailureCodeFromRecoveryException(recoveryError),
                    "The update activation failed (" + ex.Message + ") and automatic recovery also failed (" + recoveryError.Message +
                    "). The transaction journal is retained for RecoverAsync.", DiagnosticState(), check,
                    warnings: warnings);
            }
        }
    }

    private SelfUpdateResult? EvaluateFeedPolicy(UpdateCheckResult check, SelfUpdateState state, List<string> warnings, SelfUpdateRecoveryReport? startupRecovery, out SelfUpdateResult? upToDate)
    {
        upToDate = null;
        if (check.Status == UpdateCheckStatus.Error)
        {
            SelfUpdateFailureCode code = check.Error == UpdateCheckError.MinimumVersionNotMet
                ? SelfUpdateFailureCode.MinimumVersionNotMet
                : SelfUpdateFailureCode.FeedRejected;
            return Failed(SelfUpdateOperation.Trigger, code, check.Message ?? "The update feed could not be used.", state, check, warnings: warnings, recovery: startupRecovery);
        }

        VerifiedUpdateFeed? feed = check.Feed;
        if (feed is null)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.FeedRejected,
                "The verified feed did not contain a release.", state, check, warnings: warnings, recovery: startupRecovery);
        }

        UpdateSemanticVersion installed = UpdateSemanticVersion.Parse(state.InstalledVersion);
        int comparison = feed.Version.CompareTo(installed);
        if (comparison < 0)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.DowngradeRejected,
                "The feed offers " + feed.Version + ", which is older than installed version " + state.InstalledVersion + "; downgrades are refused.",
                state, check, warnings: warnings, recovery: startupRecovery);
        }
        if (comparison == 0)
        {
            VerifiedUpdateAsset? sameAsset = check.Asset;
            if (state.InstalledArtifactSha256 is not null && sameAsset is not null &&
                !string.Equals(sameAsset.Sha256, state.InstalledArtifactSha256, StringComparison.Ordinal))
            {
                return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.VersionConflict,
                    "The feed offers version " + feed.Version + " with a different artifact than the installed one; refusing an ambiguous overwrite.",
                    state, check, warnings: warnings, recovery: startupRecovery);
            }
            upToDate = Ok(SelfUpdateOperation.Trigger, SelfUpdateStatus.UpToDate, state,
                "Version " + state.InstalledVersion + " is already installed.", check: check, recovery: startupRecovery, warnings: warnings);
            return null;
        }

        if (check.Status == UpdateCheckStatus.NoReleaseForPlatform || check.Asset is null)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.NoMatchingAsset,
                "No signed asset matches this platform, runtime identifier and asset kind.", state, check, warnings: warnings, recovery: startupRecovery);
        }
        if (check.Status != UpdateCheckStatus.Available)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.FeedRejected,
                "The feed did not offer an installable release.", state, check, warnings: warnings, recovery: startupRecovery);
        }

        VerifiedUpdateAsset asset = check.Asset;
        if (asset.Platform != _options.Platform || asset.Kind != _options.AssetKind ||
            !string.Equals(asset.Rid, _options.RuntimeIdentifier, StringComparison.OrdinalIgnoreCase))
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.NoMatchingAsset,
                "The selected asset does not match this platform, runtime identifier and asset kind.", state, check, warnings: warnings, recovery: startupRecovery);
        }
        if (!IsSupportedArchiveFile(asset.File))
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.AssetRejected,
                "The selected asset is not a supported .tar.gz, .tgz or .zip release archive.", state, check, warnings: warnings, recovery: startupRecovery);
        }
        return null;
    }

    private SelfUpdateResult FinishJournalWriteFailure(
        SelfUpdateJournal transaction, SelfUpdateState stateBefore, Exception failure, UpdateCheckResult check,
        List<string> warnings, SelfUpdateRecoveryReport? startupRecovery)
    {
        SelfUpdateJournal? onDisk;
        SelfUpdateState? onDiskState;
        try
        {
            onDiskState = _store.ReadState();
            onDisk = _store.ReadJournal();
        }
        catch (Exception ex)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.JournalFailed,
                "The journal could not be written (" + failure.Message + ") and the state is unreadable: " + ex.Message,
                DiagnosticState(), check, warnings: warnings);
        }

        if (onDisk is null)
        {
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.JournalFailed,
                "The self-update journal could not be written: " + failure.Message, onDiskState ?? stateBefore, check,
                warnings: warnings, recovery: startupRecovery);
        }

        try
        {
            SelfUpdateRecoveryReport report = RecoverJournalCore(onDisk, onDiskState ?? stateBefore, Now());
            SelfUpdateState finalState = _store.ReadState() ?? onDiskState ?? stateBefore;
            if (report.Outcome == SelfUpdateRecoveryOutcome.Committed)
            {
                SelfUpdateTrialTicket? ticket = finalState.Trial is { } activeTrial ? SelfUpdateTrialTicket.FromTrial(activeTrial) : null;
                return Ok(SelfUpdateOperation.Trigger, SelfUpdateStatus.TrialStarted, finalState,
                    "Version " + finalState.InstalledVersion + " was installed on trial.", ticket, check, recovery: report, warnings: warnings);
            }
            return Failed(SelfUpdateOperation.Trigger, SelfUpdateFailureCode.JournalFailed,
                "The self-update journal could not be written: " + failure.Message, finalState, check,
                warnings: warnings, recovery: report);
        }
        catch (Exception ex) when (ex is not SelfUpdateSimulatedCrashException)
        {
            return Failed(SelfUpdateOperation.Trigger, FailureCodeFromRecoveryException(ex),
                "The self-update journal could not be written (" + failure.Message + ") and recovery also failed (" + ex.Message + ").",
                DiagnosticState(), check, warnings: warnings);
        }
    }

    private UpdateWorkflowOptions BuildWorkflowOptions(SelfUpdateState state) => new()
    {
        FeedUrl = _options.FeedUrl,
        Channel = _options.Channel,
        AssetKind = _options.AssetKind,
        CurrentVersion = state.InstalledVersion,
        Platform = _options.Platform,
        RuntimeIdentifier = _options.RuntimeIdentifier,
        TrustStore = _options.TrustStore!,
        FeedFetch = _options.FeedFetch,
        RequestTimeout = _options.RequestTimeout,
        MaxRedirects = _options.MaxRedirects,
        MaxFeedBytes = _options.MaxFeedBytes,
        AllowInsecureLoopbackForTests = _options.AllowInsecureLoopbackForTests,
        UpdatesRoot = _layout.DownloadsDirectory,
        AbsoluteMaximumBytes = _options.AbsoluteMaximumBytes,
        DownloadTimeout = _options.DownloadTimeout,
        UtcNow = _options.UtcNow,
    };

    private UpdateDownloaderOptions BuildDownloaderOptions() => new()
    {
        AbsoluteMaximumBytes = _options.AbsoluteMaximumBytes,
        DownloadTimeout = _options.DownloadTimeout,
        MaxRedirects = _options.MaxRedirects,
        AllowInsecureLoopbackForTests = _options.AllowInsecureLoopbackForTests,
        UtcNow = _options.UtcNow,
    };

    private static bool IsSupportedArchiveFile(string fileName)
    {
        return fileName.EndsWith(".tar.gz", StringComparison.OrdinalIgnoreCase) ||
               fileName.EndsWith(".tgz", StringComparison.OrdinalIgnoreCase) ||
               fileName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
    }

    private string PrepareExtractionCopy(string stagedAssetPath, VerifiedUpdateAsset asset)
    {
        string extension = asset.File.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) ? ".zip"
            : asset.File.EndsWith(".tgz", StringComparison.OrdinalIgnoreCase) ? ".tgz" : ".tar.gz";
        Directory.CreateDirectory(_layout.StagingDirectory);
        string copyPath = Path.Combine(_layout.StagingDirectory, ".archive-" + Guid.NewGuid().ToString("N") + extension);
        File.Copy(stagedAssetPath, copyPath, overwrite: false);
        return copyPath;
    }

    private static string GetPayloadPath(string releaseDirectory, string payloadRelativePath)
    {
        string fullRoot = Path.GetFullPath(releaseDirectory);
        string result = fullRoot;
        foreach (string segment in payloadRelativePath.Split('/')) result = Path.Combine(result, segment);
        string full = Path.GetFullPath(result);
        if (!full.StartsWith(fullRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw new SelfUpdateStepException(SelfUpdateFailureCode.PayloadMissing, "The payload path escapes the release directory.");
        return full;
    }

    private bool TryGetPayloadHash(string releaseDirectory, out string payloadSha)
    {
        payloadSha = string.Empty;
        if (!Directory.Exists(releaseDirectory)) return false;
        string payloadPath;
        try
        {
            payloadPath = GetPayloadPath(releaseDirectory, _options.PayloadEntryPath);
        }
        catch (SelfUpdateStepException)
        {
            return false;
        }
        if (!SelfUpdateFiles.IsRegularFile(payloadPath)) return false;
        string? hash = SelfUpdateFiles.TryHashFile(payloadPath);
        if (hash is null) return false;
        payloadSha = hash;
        return true;
    }
}
