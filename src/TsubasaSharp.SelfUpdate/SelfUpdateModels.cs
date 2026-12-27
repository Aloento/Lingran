using TsubasaSharp.Update;

namespace TsubasaSharp.SelfUpdate;

/// <summary>Durable record of an update that the requester confirmed with Keep.</summary>
public sealed record SelfUpdateConfirmation
{
    /// <summary>Generation of the trial that was confirmed.</summary>
    public required long Generation { get; init; }
    public required string Token { get; init; }
    public required DateTimeOffset ConfirmedAt { get; init; }
    public required string TargetVersion { get; init; }
}

/// <summary>
/// Durable trial record written before the installed binary is switched. It is cleared by Keep or by a rollback.
/// <see cref="StateBefore"/> is the complete state snapshot from before activation (with <see cref="Trial"/> null).
/// </summary>
public sealed record SelfUpdateTrialState
{
    public required long Generation { get; init; }
    /// <summary>Opaque confirmation token handed to the requester; required by Keep.</summary>
    public required string Token { get; init; }
    public required DateTimeOffset StartedAt { get; init; }
    public required DateTimeOffset Deadline { get; init; }
    public required string TargetVersion { get; init; }
    public required string TargetReleaseId { get; init; }
    public required string TargetArtifactSha256 { get; init; }
    public required string TargetBinarySha256 { get; init; }
    public required SelfUpdateState StateBefore { get; init; }
}

/// <summary>
/// Durable self-update state. Generation increases on every trial activation, Keep and rollback, and never decreases.
/// Previous* describes the immediate rollback target while a confirmed update has not been rolled back yet.
/// </summary>
public sealed record SelfUpdateState
{
    public const string Schema = "tsubasa.self-update-state";
    public const int SchemaVersion = 1;

    public required long Generation { get; init; }
    public required string InstalledVersion { get; init; }
    public string? InstalledReleaseId { get; init; }
    public string? InstalledArtifactSha256 { get; init; }
    public string? InstalledBinarySha256 { get; init; }
    public string? PreviousVersion { get; init; }
    public string? PreviousReleaseId { get; init; }
    public string? PreviousArtifactSha256 { get; init; }
    public string? PreviousBinarySha256 { get; init; }
    public SelfUpdateTrialState? Trial { get; init; }
    public SelfUpdateConfirmation? LastConfirmation { get; init; }
    public required DateTimeOffset UpdatedAt { get; init; }

    /// <summary>True when a trial is active and has not been confirmed.</summary>
    public bool IsTrialActive => Trial is not null;

    /// <summary>True when a confirmed update can still be rolled back.</summary>
    public bool CanRollback => PreviousVersion is not null;
}

/// <summary>The value a requester must present to <see cref="SelfUpdateService.KeepAsync"/> before the deadline.</summary>
public sealed record SelfUpdateTrialTicket
{
    public required long Generation { get; init; }
    public required string ConfirmationToken { get; init; }
    public required DateTimeOffset StartedAt { get; init; }
    public required DateTimeOffset Deadline { get; init; }
    public required string TargetVersion { get; init; }
    public string? PreviousVersion { get; init; }

    /// <summary>Projects the durable trial record onto the ticket a requester must present to KeepAsync.</summary>
    public static SelfUpdateTrialTicket FromTrial(SelfUpdateTrialState trial)
    {
        ArgumentNullException.ThrowIfNull(trial);
        return new SelfUpdateTrialTicket
        {
            Generation = trial.Generation,
            ConfirmationToken = trial.Token,
            StartedAt = trial.StartedAt,
            Deadline = trial.Deadline,
            TargetVersion = trial.TargetVersion,
            PreviousVersion = trial.StateBefore.InstalledVersion,
        };
    }
}

/// <summary>Health report supplied by the host process that runs the trial binary.</summary>
public enum SelfUpdateTrialHealth
{
    /// <summary>The new binary started and can serve requests.</summary>
    Healthy,
    /// <summary>The new binary failed to start.</summary>
    StartFailed,
    /// <summary>The new binary started but reported an unhealthy state.</summary>
    Unhealthy,
    /// <summary>The requester could not reach the new binary.</summary>
    Unreachable,
}

public enum SelfUpdateOperation
{
    Trigger,
    Keep,
    Rollback,
    Evaluate,
    Recover,
}

public enum SelfUpdateStatus
{
    UpToDate,
    TrialStarted,
    TrialPending,
    Kept,
    AlreadyKept,
    RolledBack,
    Recovered,
    NothingToDo,
    Failed,
    RollbackFailed,
    Cancelled,
}

public enum SelfUpdateFailureCode
{
    None,
    OperationInProgress,
    StateCorrupt,
    InstalledBinaryMissing,
    InstalledBinaryMismatch,
    TrialInProgress,
    FeedRejected,
    MinimumVersionNotMet,
    NoMatchingAsset,
    DowngradeRejected,
    VersionConflict,
    AssetRejected,
    DownloadFailed,
    ArchiveRejected,
    PayloadMissing,
    StagingFailed,
    BackupFailed,
    BackupMissing,
    BackupCorrupt,
    JournalFailed,
    SwitchFailed,
    CommitFailed,
    RecoveryFailed,
    NoActiveTrial,
    InvalidTrialToken,
    TrialExpired,
    TrialStartFailed,
    TrialUnhealthy,
    TrialUnreachable,
    Cancelled,
    UnexpectedError,
}

public enum SelfUpdateRecoveryOutcome
{
    /// <summary>An interrupted activation had not committed and the previous binary was restored.</summary>
    RolledBack,
    /// <summary>An interrupted activation had already committed; the trial remains active.</summary>
    Committed,
    /// <summary>An interrupted rollback was completed (or had already completed its state write).</summary>
    RollbackCompleted,
}

/// <summary>What <see cref="SelfUpdateService.RecoverAsync"/> (or an inline recovery) did to finish a journal.</summary>
public sealed record SelfUpdateRecoveryReport
{
    public required SelfUpdateRecoveryOutcome Outcome { get; init; }
    public required string TransactionKind { get; init; }
    public required string TransactionId { get; init; }
    public bool BinaryRestored { get; init; }
    public bool StateWritten { get; init; }
}

/// <summary>Single structured result shape for every explicit self-update operation.</summary>
public sealed record SelfUpdateResult
{
    public required SelfUpdateOperation Operation { get; init; }
    public required SelfUpdateStatus Status { get; init; }
    public SelfUpdateFailureCode FailureCode { get; init; }
    public string? Detail { get; init; }
    public SelfUpdateState? State { get; init; }
    /// <summary>Confirmation ticket when a trial was started by this operation.</summary>
    public SelfUpdateTrialTicket? Trial { get; init; }
    public UpdateCheckResult? Check { get; init; }
    public UpdateDownloadError? DownloadError { get; init; }
    public SelfUpdateRecoveryReport? Recovery { get; init; }
    public IReadOnlyList<string> Warnings { get; init; } = [];

    public bool IsSuccess => Status is not (SelfUpdateStatus.Failed or SelfUpdateStatus.RollbackFailed or SelfUpdateStatus.Cancelled);
}

internal static class SelfUpdateJournalKinds
{
    public const string Activate = "activate";
    public const string Rollback = "rollback";
}

internal sealed record SelfUpdateJournal
{
    public const string Schema = "tsubasa.self-update-journal";
    public const int SchemaVersion = 1;

    public required string Kind { get; init; }
    public required string TransactionId { get; init; }
    public required DateTimeOffset CreatedAt { get; init; }
    /// <summary>Activate: hash of the binary before switching. Rollback: hash of the binary being restored.</summary>
    public required string PreviousBinarySha256 { get; init; }
    public required SelfUpdateState StateBefore { get; init; }
    public required SelfUpdateState StateAfter { get; init; }
}

internal sealed class SelfUpdateHooks
{
    public Action<string>? BeforeStep { get; set; }
    public Action<string>? AfterStep { get; set; }

    public void Before(string step) => BeforeStep?.Invoke(step);
    public void After(string step) => AfterStep?.Invoke(step);
}

/// <summary>Fault injected by tests to simulate a process death: it bypasses inline recovery.</summary>
internal sealed class SelfUpdateSimulatedCrashException(string message) : Exception(message);

internal static class SelfUpdateSteps
{
    public const string TriggerVerifyBefore = "trigger.verify.before";
    public const string TriggerVerifyAfter = "trigger.verify.after";
    public const string TriggerDownloadBefore = "trigger.download.before";
    public const string TriggerDownloadAfter = "trigger.download.after";
    public const string TriggerExtractBefore = "trigger.extract.before";
    public const string TriggerExtractAfter = "trigger.extract.after";
    public const string TriggerStageBefore = "trigger.stage.before";
    public const string TriggerStageAfter = "trigger.stage.after";
    public const string TriggerBackupBefore = "trigger.backup.before";
    public const string TriggerBackupAfter = "trigger.backup.after";
    public const string TriggerJournalBefore = "trigger.journal.before";
    public const string TriggerJournalAfter = "trigger.journal.after";
    public const string TriggerSwitchBefore = "trigger.switch.before";
    public const string TriggerSwitchAfter = "trigger.switch.after";
    public const string TriggerCommitBefore = "trigger.commit.before";
    public const string TriggerCommitAfter = "trigger.commit.after";
    public const string TriggerJournalDeleteBefore = "trigger.journal.delete.before";
    public const string TriggerJournalDeleteAfter = "trigger.journal.delete.after";
    public const string KeepWriteBefore = "keep.write.before";
    public const string KeepWriteAfter = "keep.write.after";
    public const string RollbackJournalBefore = "rollback.journal.before";
    public const string RollbackJournalAfter = "rollback.journal.after";
    public const string RollbackRestoreBefore = "rollback.restore.before";
    public const string RollbackRestoreAfter = "rollback.restore.after";
    public const string RollbackCommitBefore = "rollback.commit.before";
    public const string RollbackCommitAfter = "rollback.commit.after";
    public const string RollbackSyncBackupBefore = "rollback.syncbackup.before";
    public const string RollbackSyncBackupAfter = "rollback.syncbackup.after";
    public const string RollbackJournalDeleteBefore = "rollback.journal.delete.before";
    public const string RollbackJournalDeleteAfter = "rollback.journal.delete.after";
    public const string RecoveryReadBefore = "recovery.read.before";
    public const string RecoveryReadAfter = "recovery.read.after";
    public const string RecoveryRestoreBefore = "recovery.restore.before";
    public const string RecoveryRestoreAfter = "recovery.restore.after";
    public const string RecoveryStateBefore = "recovery.state.before";
    public const string RecoveryStateAfter = "recovery.state.after";
    public const string RecoverySyncBackupBefore = "recovery.syncbackup.before";
    public const string RecoverySyncBackupAfter = "recovery.syncbackup.after";
    public const string RecoveryJournalBefore = "recovery.journal.before";
    public const string RecoveryJournalAfter = "recovery.journal.after";
}
