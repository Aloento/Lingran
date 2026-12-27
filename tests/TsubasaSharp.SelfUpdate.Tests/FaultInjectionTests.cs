using System.Text;
using TsubasaSharp.Update;
using Xunit;

namespace TsubasaSharp.SelfUpdate.Tests;

public sealed class FaultInjectionTests
{
    private sealed record ExpectedTriggerFailure(
        SelfUpdateStatus Status, SelfUpdateFailureCode Code, SelfUpdateRecoveryOutcome? Outcome,
        bool BinaryRestored, bool StateWritten, bool StateFileExists, bool BackupExists,
        string FinalVersion, bool TrialActive, bool WarningExpected);

    private static readonly Dictionary<(string Step, bool Before), ExpectedTriggerFailure> TriggerFailures = new()
    {
        [("trigger.verify.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.FeedRejected, null, false, false, false, false, "1.0.0", false, false),
        [("trigger.verify.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.FeedRejected, null, false, false, false, false, "1.0.0", false, false),
        [("trigger.download.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.DownloadFailed, null, false, false, false, false, "1.0.0", false, false),
        [("trigger.download.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.DownloadFailed, null, false, false, false, false, "1.0.0", false, false),
        [("trigger.extract.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.ArchiveRejected, null, false, false, false, false, "1.0.0", false, false),
        [("trigger.extract.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.ArchiveRejected, null, false, false, false, false, "1.0.0", false, false),
        [("trigger.stage.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.StagingFailed, null, false, false, false, false, "1.0.0", false, false),
        [("trigger.stage.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.StagingFailed, null, false, false, false, false, "1.0.0", false, false),
        [("trigger.journal.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.JournalFailed, null, false, false, false, false, "1.0.0", false, false),
        [("trigger.journal.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.JournalFailed, SelfUpdateRecoveryOutcome.RolledBack, false, false, false, false, "1.0.0", false, false),
        [("trigger.backup.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.BackupFailed, SelfUpdateRecoveryOutcome.RolledBack, false, false, false, false, "1.0.0", false, false),
        [("trigger.backup.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.BackupFailed, SelfUpdateRecoveryOutcome.RolledBack, false, false, false, false, "1.0.0", false, false),
        [("trigger.switch.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.SwitchFailed, SelfUpdateRecoveryOutcome.RolledBack, false, false, false, false, "1.0.0", false, false),
        [("trigger.switch.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.SwitchFailed, SelfUpdateRecoveryOutcome.RolledBack, true, true, true, false, "1.0.0", false, false),
        [("trigger.commit.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.CommitFailed, SelfUpdateRecoveryOutcome.RolledBack, true, true, true, false, "1.0.0", false, false),
        [("trigger.commit.after", false)] = new(SelfUpdateStatus.TrialStarted, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.Committed, false, false, true, true, "1.1.0", true, true),
        [("trigger.journal.delete.before", true)] = new(SelfUpdateStatus.TrialStarted, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.Committed, false, false, true, true, "1.1.0", true, true),
        [("trigger.journal.delete.after", false)] = new(SelfUpdateStatus.TrialStarted, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.Committed, false, false, true, true, "1.1.0", true, true),
    };

    public static IEnumerable<object[]> TriggerFailureCases() =>
        TriggerFailures.Keys.Select(key => new object[] { key.Step, key.Before });

    [Theory]
    [MemberData(nameof(TriggerFailureCases))]
    public async Task Trigger_Hook_Failure_Is_Recovered_Inline_Or_Reports_The_Committed_Trial(string step, bool before)
    {
        ExpectedTriggerFailure expected = TriggerFailures[(step, before)];
        using var h = new SelfUpdateHarness();
        PublishedRelease release = h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateHookedService(
            before: s => { if (before && s == step) throw new InvalidOperationException("injected failure at " + s); },
            after: s => { if (!before && s == step) throw new InvalidOperationException("injected failure at " + s); });

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateOperation.Trigger, result.Operation);
        Assert.Equal(expected.Status, result.Status);
        Assert.Equal(expected.Code, result.FailureCode);
        Assert.Equal(expected.Status is SelfUpdateStatus.TrialStarted, result.IsSuccess);
        if (expected.Outcome is null)
        {
            Assert.Null(result.Recovery);
        }
        else
        {
            Assert.NotNull(result.Recovery);
            Assert.Equal(expected.Outcome, result.Recovery!.Outcome);
            Assert.Equal("activate", result.Recovery.TransactionKind);
            Assert.False(string.IsNullOrEmpty(result.Recovery.TransactionId));
            Assert.Equal(expected.BinaryRestored, result.Recovery.BinaryRestored);
            Assert.Equal(expected.StateWritten, result.Recovery.StateWritten);
        }
        Assert.Equal(expected.WarningExpected, result.Warnings.Count > 0);

        SelfUpdateState final = await service.GetStateAsync();
        Assert.Equal(expected.FinalVersion, result.State!.InstalledVersion);
        Assert.Equal(expected.FinalVersion, final.InstalledVersion);
        Assert.Equal(expected.TrialActive, result.State.IsTrialActive);
        Assert.Equal(expected.TrialActive, final.IsTrialActive);
        Assert.Equal(expected.StateFileExists, File.Exists(h.Layout.StatePath));
        Assert.Equal(expected.BackupExists, File.Exists(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(expected.FinalVersion == "1.1.0" ? release.PayloadText : SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        if (expected.StateFileExists)
        {
            Assert.Equal(result.State, final);
        }
        if (expected.FinalVersion == "1.1.0")
        {
            Assert.NotNull(result.Trial);
            Assert.Equal(result.State.Trial?.Token, result.Trial!.ConfirmationToken);
            Assert.Equal("1.0.0", final.PreviousVersion);
            Assert.Equal(SelfUpdateHarness.InitialBinaryText, File.ReadAllText(h.Layout.BackupPath));
            SelfUpdateResult keep = await service.KeepAsync(result.Trial!);
            Assert.Equal(SelfUpdateStatus.Kept, keep.Status);
            Assert.Null(keep.State!.Trial);
        }
        else if (expected.Outcome is not null)
        {
            Assert.Null(result.Trial);
            Assert.Equal("1.0.0", result.State.InstalledVersion);
            Assert.Equal(SelfUpdateHarness.Sha256(Encoding.UTF8.GetBytes(SelfUpdateHarness.InitialBinaryText)), result.State.InstalledBinarySha256);
            Assert.Null(result.State.PreviousVersion);
        }

        // Whatever happened, a fresh RecoverAsync has nothing left to do and the install is still usable.
        using SelfUpdateService fresh = h.CreateService();
        SelfUpdateResult recover = await fresh.RecoverAsync();
        Assert.Equal(SelfUpdateStatus.NothingToDo, recover.Status);
        Assert.False(File.Exists(h.Layout.JournalPath));
        if (expected.Outcome is null)
        {
            Assert.Null(recover.State!.Trial);
            Assert.Equal("1.0.0", recover.State.InstalledVersion);
        }
    }

    [Fact]
    public async Task Trigger_Can_Be_Retried_After_An_Inline_Recovery()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        bool injected = false;
        using (SelfUpdateService failing = h.CreateHookedService(after: s =>
        {
            if (s == "trigger.switch.after" && !injected)
            {
                injected = true;
                throw new InvalidOperationException("injected once");
            }
        }))
        {
            SelfUpdateResult failed = await failing.TriggerAsync();
            Assert.Equal(SelfUpdateStatus.Failed, failed.Status);
            Assert.Equal(SelfUpdateFailureCode.SwitchFailed, failed.FailureCode);
            Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
            Assert.Equal("1.0.0", failed.State!.InstalledVersion);
        }

        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult retry = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.TrialStarted, retry.Status);
        Assert.Equal(SelfUpdateFailureCode.None, retry.FailureCode);
        Assert.Equal("1.1.0", retry.State!.InstalledVersion);
        Assert.Equal("1.0.0", retry.State.PreviousVersion);
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, File.ReadAllText(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));

        SelfUpdateResult keep = await service.KeepAsync(retry.Trial!);
        Assert.Equal(SelfUpdateStatus.Kept, keep.Status);
        Assert.Null(keep.State!.Trial);
    }

    private sealed record ExpectedRollbackFailure(
        SelfUpdateStatus Status, SelfUpdateFailureCode Code, SelfUpdateRecoveryOutcome? Outcome,
        bool BinaryRestored, bool StateWritten);

    private static readonly Dictionary<(string Step, bool Before), ExpectedRollbackFailure> RollbackFailures = new()
    {
        [("rollback.journal.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.JournalFailed, null, false, false),
        [("rollback.journal.after", false)] = new(SelfUpdateStatus.RolledBack, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.RollbackCompleted, true, true),
        [("rollback.restore.before", true)] = new(SelfUpdateStatus.RolledBack, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.RollbackCompleted, true, true),
        [("rollback.restore.after", false)] = new(SelfUpdateStatus.RolledBack, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.RollbackCompleted, false, true),
        [("rollback.commit.before", true)] = new(SelfUpdateStatus.RolledBack, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.RollbackCompleted, false, true),
        [("rollback.commit.after", false)] = new(SelfUpdateStatus.RolledBack, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.RollbackCompleted, false, false),
        [("rollback.syncbackup.before", true)] = new(SelfUpdateStatus.RolledBack, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.RollbackCompleted, false, false),
        [("rollback.syncbackup.after", false)] = new(SelfUpdateStatus.RolledBack, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.RollbackCompleted, false, false),
        [("rollback.journal.delete.before", true)] = new(SelfUpdateStatus.RolledBack, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.RollbackCompleted, false, false),
        [("rollback.journal.delete.after", false)] = new(SelfUpdateStatus.RolledBack, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.RollbackCompleted, false, false),
    };

    public static IEnumerable<object[]> RollbackFailureCases() =>
        RollbackFailures.Keys.Select(key => new object[] { key.Step, key.Before });

    [Theory]
    [MemberData(nameof(RollbackFailureCases))]
    public async Task Rollback_Hook_Failure_Is_Recovered_Inline_Or_Leaves_The_Trial_Untouched(string step, bool before)
    {
        ExpectedRollbackFailure expected = RollbackFailures[(step, before)];
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        SelfUpdateState trialState;
        using (SelfUpdateService healthy = h.CreateService())
        {
            SelfUpdateResult trigger = await healthy.TriggerAsync();
            trialState = trigger.State!;
        }

        using SelfUpdateService service = h.CreateHookedService(
            before: s => { if (before && s == step) throw new InvalidOperationException("injected failure at " + s); },
            after: s => { if (!before && s == step) throw new InvalidOperationException("injected failure at " + s); });
        SelfUpdateResult result = await service.RollbackAsync();

        Assert.Equal(SelfUpdateOperation.Rollback, result.Operation);
        Assert.Equal(expected.Status, result.Status);
        Assert.Equal(expected.Code, result.FailureCode);
        if (expected.Outcome is null)
        {
            Assert.Null(result.Recovery);
            Assert.Equal(trialState, result.State);
            Assert.Equal(trialState, await service.GetStateAsync());
            Assert.Equal("binary-1.1.0", h.BinaryText);
            Assert.Equal(SelfUpdateHarness.InitialBinaryText, File.ReadAllText(h.Layout.BackupPath));
            Assert.False(File.Exists(h.Layout.JournalPath));

            using SelfUpdateService healthy = h.CreateService();
            SelfUpdateResult retry = await healthy.RollbackAsync();
            Assert.Equal(SelfUpdateStatus.RolledBack, retry.Status);
            Assert.Equal("1.0.0", retry.State!.InstalledVersion);
        }
        else
        {
            Assert.NotNull(result.Recovery);
            Assert.Equal(expected.Outcome, result.Recovery!.Outcome);
            Assert.Equal("rollback", result.Recovery.TransactionKind);
            Assert.Equal(expected.BinaryRestored, result.Recovery.BinaryRestored);
            Assert.Equal(expected.StateWritten, result.Recovery.StateWritten);
            SelfUpdateState final = await service.GetStateAsync();
            Assert.Equal(result.State, final);
            Assert.Equal("1.0.0", final.InstalledVersion);
            Assert.Null(final.Trial);
            Assert.Null(final.PreviousVersion);
            Assert.Equal(trialState.Generation + 1, final.Generation);
            Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
            Assert.False(File.Exists(h.Layout.BackupPath));
            Assert.False(File.Exists(h.Layout.JournalPath));
            Assert.Equal(SelfUpdateStatus.NothingToDo, (await service.RollbackAsync()).Status);
            Assert.Equal(SelfUpdateStatus.NothingToDo, (await service.RecoverAsync()).Status);
            Assert.Equal(final, await service.GetStateAsync());
        }
    }
}
