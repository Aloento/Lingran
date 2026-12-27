using System.Text;
using TsubasaSharp.Update;
using Xunit;

namespace TsubasaSharp.SelfUpdate.Tests;

public sealed class RecoveryTests
{
    private sealed record ExpectedActivation(
        SelfUpdateStatus Status, SelfUpdateFailureCode Code, SelfUpdateRecoveryOutcome? Outcome,
        bool BinaryRestored, bool StateWritten, bool StateFileExists, bool BackupExists,
        string FinalVersion, bool TrialActive);

    private static readonly Dictionary<(string Step, bool Before), ExpectedActivation> ActivationExpectations = new()
    {
        [("trigger.verify.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.FeedRejected, null, false, false, false, false, "1.0.0", false),
        [("trigger.verify.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.FeedRejected, null, false, false, false, false, "1.0.0", false),
        [("trigger.download.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.DownloadFailed, null, false, false, false, false, "1.0.0", false),
        [("trigger.download.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.DownloadFailed, null, false, false, false, false, "1.0.0", false),
        [("trigger.extract.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.ArchiveRejected, null, false, false, false, false, "1.0.0", false),
        [("trigger.extract.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.ArchiveRejected, null, false, false, false, false, "1.0.0", false),
        [("trigger.stage.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.StagingFailed, null, false, false, false, false, "1.0.0", false),
        [("trigger.stage.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.StagingFailed, null, false, false, false, false, "1.0.0", false),
        [("trigger.journal.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.JournalFailed, null, false, false, false, false, "1.0.0", false),
        [("trigger.journal.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.JournalFailed, SelfUpdateRecoveryOutcome.RolledBack, false, true, true, false, "1.0.0", false),
        [("trigger.backup.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.BackupFailed, SelfUpdateRecoveryOutcome.RolledBack, false, true, true, false, "1.0.0", false),
        [("trigger.backup.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.BackupFailed, SelfUpdateRecoveryOutcome.RolledBack, false, true, true, false, "1.0.0", false),
        [("trigger.switch.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.SwitchFailed, SelfUpdateRecoveryOutcome.RolledBack, false, true, true, false, "1.0.0", false),
        [("trigger.switch.after", false)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.SwitchFailed, SelfUpdateRecoveryOutcome.RolledBack, true, true, true, false, "1.0.0", false),
        [("trigger.commit.before", true)] = new(SelfUpdateStatus.Failed, SelfUpdateFailureCode.CommitFailed, SelfUpdateRecoveryOutcome.RolledBack, true, true, true, false, "1.0.0", false),
        [("trigger.commit.after", false)] = new(SelfUpdateStatus.TrialStarted, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.Committed, false, false, true, true, "1.1.0", true),
        [("trigger.journal.delete.before", true)] = new(SelfUpdateStatus.TrialStarted, SelfUpdateFailureCode.None, SelfUpdateRecoveryOutcome.Committed, false, false, true, true, "1.1.0", true),
        [("trigger.journal.delete.after", false)] = new(SelfUpdateStatus.NothingToDo, SelfUpdateFailureCode.None, null, false, false, true, true, "1.1.0", true),
    };

    public static IEnumerable<object[]> ActivationCrashCases() =>
        ActivationExpectations.Keys.Select(key => new object[] { key.Step, key.Before });

    [Fact]
    public async Task Recover_Without_A_Journal_Is_A_Idempotent_NoOp()
    {
        using var h = new SelfUpdateHarness();
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult first = await service.RecoverAsync();

        Assert.Equal(SelfUpdateOperation.Recover, first.Operation);
        Assert.Equal(SelfUpdateStatus.NothingToDo, first.Status);
        Assert.Equal(SelfUpdateFailureCode.None, first.FailureCode);
        Assert.Null(first.Recovery);
        Assert.Equal(SelfUpdateHarness.InitialVersion, first.State!.InstalledVersion);
        Assert.Null(first.State.Trial);
        Assert.Equal(first.State, await service.GetStateAsync());
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);

        SelfUpdateResult second = await service.RecoverAsync();
        Assert.Equal(SelfUpdateStatus.NothingToDo, second.Status);
        Assert.Equal(first.State, second.State);

        h.PublishRelease("1.1.0");
        SelfUpdateResult trigger = await service.TriggerAsync();
        SelfUpdateResult keep = await service.KeepAsync(trigger.Trial!);
        int requests = h.Handler.RequestCount;

        SelfUpdateResult afterKeep = await service.RecoverAsync();
        Assert.Equal(SelfUpdateStatus.NothingToDo, afterKeep.Status);
        Assert.Equal(keep.State, afterKeep.State);
        Assert.Equal(requests, h.Handler.RequestCount);
        Assert.Equal("binary-1.1.0", h.BinaryText);
    }

    [Theory]
    [MemberData(nameof(ActivationCrashCases))]
    public async Task Activation_Crash_Leaves_A_Durable_Journal_That_Recover_Finishes(string step, bool before)
    {
        ExpectedActivation expected = ActivationExpectations[(step, before)];
        using var h = new SelfUpdateHarness();
        PublishedRelease release = h.PublishRelease("1.1.0");
        using (SelfUpdateService crashing = h.CreateHookedService(
            before: s => { if (before && s == step) throw new SelfUpdateSimulatedCrashException("simulated crash at " + s); },
            after: s => { if (!before && s == step) throw new SelfUpdateSimulatedCrashException("simulated crash at " + s); }))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashing.TriggerAsync());
        }

        using SelfUpdateService recoveryService = h.CreateService();
        SelfUpdateResult recovered = await recoveryService.RecoverAsync();

        bool hasJournalOutcome = expected.Outcome is not null;
        Assert.Equal(hasJournalOutcome ? SelfUpdateStatus.Recovered : SelfUpdateStatus.NothingToDo, recovered.Status);
        Assert.Equal(SelfUpdateOperation.Recover, recovered.Operation);
        Assert.Equal(SelfUpdateFailureCode.None, recovered.FailureCode);
        Assert.True(recovered.IsSuccess);
        if (hasJournalOutcome)
        {
            Assert.NotNull(recovered.Recovery);
            Assert.Equal(expected.Outcome, recovered.Recovery!.Outcome);
            Assert.Equal("activate", recovered.Recovery.TransactionKind);
            Assert.False(string.IsNullOrEmpty(recovered.Recovery.TransactionId));
            Assert.Equal(expected.BinaryRestored, recovered.Recovery.BinaryRestored);
            Assert.Equal(expected.StateWritten, recovered.Recovery.StateWritten);
        }
        else
        {
            Assert.Null(recovered.Recovery);
        }

        SelfUpdateState final = await recoveryService.GetStateAsync();
        Assert.Equal(final, recovered.State);
        Assert.Equal(expected.FinalVersion, final.InstalledVersion);
        Assert.Equal(expected.TrialActive, final.IsTrialActive);
        Assert.Equal(expected.BackupExists, File.Exists(h.Layout.BackupPath));
        Assert.Equal(expected.StateFileExists, File.Exists(h.Layout.StatePath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(expected.FinalVersion == "1.1.0" ? release.PayloadText : SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        if (expected.TrialActive)
        {
            Assert.Equal("1.0.0", final.PreviousVersion);
            Assert.Equal(SelfUpdateHarness.Sha256(Encoding.UTF8.GetBytes(SelfUpdateHarness.InitialBinaryText)), final.PreviousBinarySha256);
            Assert.Equal(SelfUpdateHarness.InitialBinaryText, File.ReadAllText(h.Layout.BackupPath));
        }
        else
        {
            Assert.Null(final.PreviousVersion);
            Assert.Null(final.Trial);
            Assert.False(File.Exists(h.Layout.BackupPath));
        }

        SelfUpdateResult again = await recoveryService.RecoverAsync();
        Assert.Equal(SelfUpdateStatus.NothingToDo, again.Status);
        Assert.Equal(final, again.State);
        Assert.Equal(final, await recoveryService.GetStateAsync());
        Assert.Equal(expected.FinalVersion == "1.1.0" ? release.PayloadText : SelfUpdateHarness.InitialBinaryText, h.BinaryText);

        if (expected.TrialActive)
        {
            SelfUpdateResult keep = await recoveryService.KeepAsync(SelfUpdateTrialTicket.FromTrial(final.Trial!));
            Assert.Equal(SelfUpdateStatus.Kept, keep.Status);
            Assert.Null(keep.State!.Trial);
            Assert.Equal(release.PayloadText, h.BinaryText);
            Assert.Equal("1.0.0", keep.State.PreviousVersion);
        }
    }

    private sealed record ExpectedRollback(
        SelfUpdateRecoveryOutcome? Outcome, bool BinaryRestored, bool StateWritten, bool BackupExists, bool TrialActive);

    private static readonly Dictionary<(string Step, bool Before), ExpectedRollback> RollbackExpectations = new()
    {
        [("rollback.journal.before", true)] = new(null, false, false, true, true),
        [("rollback.journal.after", false)] = new(SelfUpdateRecoveryOutcome.RollbackCompleted, true, true, false, false),
        [("rollback.restore.before", true)] = new(SelfUpdateRecoveryOutcome.RollbackCompleted, true, true, false, false),
        [("rollback.restore.after", false)] = new(SelfUpdateRecoveryOutcome.RollbackCompleted, false, true, false, false),
        [("rollback.commit.before", true)] = new(SelfUpdateRecoveryOutcome.RollbackCompleted, false, true, false, false),
        [("rollback.commit.after", false)] = new(SelfUpdateRecoveryOutcome.RollbackCompleted, false, false, false, false),
        [("rollback.syncbackup.before", true)] = new(SelfUpdateRecoveryOutcome.RollbackCompleted, false, false, false, false),
        [("rollback.syncbackup.after", false)] = new(SelfUpdateRecoveryOutcome.RollbackCompleted, false, false, false, false),
        [("rollback.journal.delete.before", true)] = new(SelfUpdateRecoveryOutcome.RollbackCompleted, false, false, false, false),
        [("rollback.journal.delete.after", false)] = new(null, false, false, false, false),
    };

    public static IEnumerable<object[]> RollbackCrashCases() =>
        RollbackExpectations.Keys.Select(key => new object[] { key.Step, key.Before });

    [Theory]
    [MemberData(nameof(RollbackCrashCases))]
    public async Task Rollback_Crash_Is_Recovered_And_Never_Leaves_A_Half_Applied_State(string step, bool before)
    {
        ExpectedRollback expected = RollbackExpectations[(step, before)];
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using (SelfUpdateService triggerService = h.CreateService())
        {
            SelfUpdateResult trigger = await triggerService.TriggerAsync();
            Assert.Equal(SelfUpdateStatus.TrialStarted, trigger.Status);
        }
        using (SelfUpdateService crashing = h.CreateHookedService(
            before: s => { if (before && s == step) throw new SelfUpdateSimulatedCrashException("simulated crash at " + s); },
            after: s => { if (!before && s == step) throw new SelfUpdateSimulatedCrashException("simulated crash at " + s); }))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashing.RollbackAsync());
        }

        using SelfUpdateService recoveryService = h.CreateService();
        SelfUpdateResult recovered = await recoveryService.RecoverAsync();
        bool hasJournalOutcome = expected.Outcome is not null;

        Assert.Equal(hasJournalOutcome ? SelfUpdateStatus.Recovered : SelfUpdateStatus.NothingToDo, recovered.Status);
        if (hasJournalOutcome)
        {
            Assert.NotNull(recovered.Recovery);
            Assert.Equal(expected.Outcome, recovered.Recovery!.Outcome);
            Assert.Equal("rollback", recovered.Recovery.TransactionKind);
            Assert.False(string.IsNullOrEmpty(recovered.Recovery.TransactionId));
            Assert.Equal(expected.BinaryRestored, recovered.Recovery.BinaryRestored);
            Assert.Equal(expected.StateWritten, recovered.Recovery.StateWritten);
        }
        else
        {
            Assert.Null(recovered.Recovery);
        }

        SelfUpdateState final = await recoveryService.GetStateAsync();
        Assert.Equal(final, recovered.State);
        Assert.Equal(expected.BackupExists, File.Exists(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(expected.TrialActive, final.IsTrialActive);
        if (expected.TrialActive)
        {
            Assert.Equal("1.1.0", final.InstalledVersion);
            Assert.Equal("binary-1.1.0", h.BinaryText);
            Assert.Equal(SelfUpdateHarness.InitialBinaryText, File.ReadAllText(h.Layout.BackupPath));
        }
        else
        {
            Assert.Equal("1.0.0", final.InstalledVersion);
            Assert.Null(final.PreviousVersion);
            Assert.Null(final.Trial);
            Assert.Null(final.LastConfirmation);
            Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
            Assert.False(File.Exists(h.Layout.BackupPath));
        }

        SelfUpdateResult again = await recoveryService.RecoverAsync();
        Assert.Equal(SelfUpdateStatus.NothingToDo, again.Status);
        Assert.Equal(final, again.State);
        Assert.Equal(final, await recoveryService.GetStateAsync());

        SelfUpdateResult rollback = await recoveryService.RollbackAsync();
        if (expected.TrialActive)
        {
            Assert.Equal(SelfUpdateStatus.RolledBack, rollback.Status);
            Assert.Equal("1.0.0", rollback.State!.InstalledVersion);
            Assert.Null(rollback.State.PreviousVersion);
            Assert.Null(rollback.State.Trial);
            Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
            Assert.False(File.Exists(h.Layout.BackupPath));
            Assert.False(File.Exists(h.Layout.JournalPath));
            Assert.Equal(SelfUpdateStatus.NothingToDo, (await recoveryService.RollbackAsync()).Status);
        }
        else
        {
            Assert.Equal(SelfUpdateStatus.NothingToDo, rollback.Status);
            Assert.Equal(final, rollback.State);
            Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        }
    }

    [Fact]
    public async Task Rollback_Crash_After_Keep_Recovery_Restores_Previous_And_Deletes_The_Backup()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using (SelfUpdateService first = h.CreateService())
        {
            SelfUpdateResult trigger = await first.TriggerAsync();
            Assert.Equal(SelfUpdateStatus.Kept, (await first.KeepAsync(trigger.Trial!)).Status);
        }
        using (SelfUpdateService crashing = h.CreateHookedService(after: s =>
        {
            if (s == "rollback.commit.after") throw new SelfUpdateSimulatedCrashException("crash after rollback commit");
        }))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashing.RollbackAsync());
        }

        using SelfUpdateService recoveryService = h.CreateService();
        SelfUpdateResult recovered = await recoveryService.RecoverAsync();

        Assert.Equal(SelfUpdateStatus.Recovered, recovered.Status);
        Assert.NotNull(recovered.Recovery);
        Assert.Equal(SelfUpdateRecoveryOutcome.RollbackCompleted, recovered.Recovery!.Outcome);
        Assert.False(recovered.Recovery.BinaryRestored);
        Assert.False(recovered.Recovery.StateWritten);
        SelfUpdateState final = await recoveryService.GetStateAsync();
        Assert.Equal(recovered.State, final);
        Assert.Equal("1.0.0", final.InstalledVersion);
        Assert.Null(final.PreviousVersion);
        Assert.Null(final.LastConfirmation);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(SelfUpdateStatus.NothingToDo, (await recoveryService.RollbackAsync()).Status);
    }

    [Fact]
    public async Task Keep_Crash_Before_Write_Leaves_The_Trial_Active_And_Confirmable()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        SelfUpdateState trialState;
        SelfUpdateTrialTicket ticket;
        using (SelfUpdateService crashing = h.CreateHookedService(before: s =>
        {
            if (s == "keep.write.before") throw new SelfUpdateSimulatedCrashException("crash before confirmation write");
        }))
        {
            SelfUpdateResult trigger = await crashing.TriggerAsync();
            trialState = trigger.State!;
            ticket = trigger.Trial!;
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashing.KeepAsync(ticket));
        }

        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult recovered = await service.RecoverAsync();
        Assert.Equal(SelfUpdateStatus.NothingToDo, recovered.Status);
        Assert.Equal(trialState, recovered.State);
        Assert.Equal(trialState, await service.GetStateAsync());
        Assert.Equal("binary-1.1.0", h.BinaryText);

        SelfUpdateResult keep = await service.KeepAsync(ticket);
        Assert.Equal(SelfUpdateStatus.Kept, keep.Status);
        Assert.Null(keep.State!.Trial);
    }

    [Fact]
    public async Task Keep_Crash_After_Write_Is_Already_Kept_And_Is_Not_Rolled_Back()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        SelfUpdateTrialTicket ticket;
        using (SelfUpdateService crashing = h.CreateHookedService(after: s =>
        {
            if (s == "keep.write.after") throw new SelfUpdateSimulatedCrashException("crash after confirmation write");
        }))
        {
            SelfUpdateResult trigger = await crashing.TriggerAsync();
            ticket = trigger.Trial!;
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashing.KeepAsync(ticket));
        }

        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult recovered = await service.RecoverAsync();
        Assert.Equal(SelfUpdateStatus.NothingToDo, recovered.Status);
        Assert.Null(recovered.Recovery);
        SelfUpdateState state = await service.GetStateAsync();
        Assert.Equal(state, recovered.State);
        Assert.Null(state.Trial);
        Assert.Equal(ticket.ConfirmationToken, state.LastConfirmation!.Token);
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.True(File.Exists(h.Layout.BackupPath));

        SelfUpdateResult again = await service.KeepAsync(ticket);
        Assert.Equal(SelfUpdateStatus.AlreadyKept, again.Status);
        Assert.Equal(state, again.State);
        Assert.Equal("binary-1.1.0", h.BinaryText);
    }

    [Fact]
    public async Task Recover_Recognizes_An_Activation_Journal_After_Keep_Already_Confirmed()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using (SelfUpdateService crashing = h.CreateHookedService(before: s =>
        {
            if (s == "trigger.journal.delete.before") throw new SelfUpdateSimulatedCrashException("crash before journal cleanup");
        }))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashing.TriggerAsync());
        }
        Assert.True(File.Exists(h.Layout.JournalPath));

        using SelfUpdateService service = h.CreateService();
        SelfUpdateState crashedState = await service.GetStateAsync();
        SelfUpdateTrialTicket ticket = SelfUpdateTrialTicket.FromTrial(crashedState.Trial!);
        SelfUpdateResult keep = await service.KeepAsync(ticket);
        Assert.Equal(SelfUpdateStatus.Kept, keep.Status);
        Assert.True(File.Exists(h.Layout.JournalPath));

        SelfUpdateResult recovered = await service.RecoverAsync();

        Assert.Equal(SelfUpdateStatus.Recovered, recovered.Status);
        Assert.NotNull(recovered.Recovery);
        Assert.Equal(SelfUpdateRecoveryOutcome.Committed, recovered.Recovery!.Outcome);
        Assert.Equal("activate", recovered.Recovery.TransactionKind);
        Assert.False(recovered.Recovery.BinaryRestored);
        Assert.False(recovered.Recovery.StateWritten);
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(keep.State, recovered.State);
        Assert.Equal(keep.State, await service.GetStateAsync());
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.True(File.Exists(h.Layout.BackupPath));
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, File.ReadAllText(h.Layout.BackupPath));
        Assert.Equal(SelfUpdateStatus.NothingToDo, (await service.RecoverAsync()).Status);
    }

    [Fact]
    public async Task Trigger_Recovers_An_Interrupted_Activation_Before_Checking_The_Feed()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using (SelfUpdateService crashing = h.CreateHookedService(after: s =>
        {
            if (s == "trigger.switch.after") throw new SelfUpdateSimulatedCrashException("crash after switch");
        }))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashing.TriggerAsync());
        }
        Assert.True(File.Exists(h.Layout.JournalPath));
        Assert.Equal("binary-1.1.0", h.BinaryText);

        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult trigger = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.TrialStarted, trigger.Status);
        Assert.Equal(SelfUpdateFailureCode.None, trigger.FailureCode);
        Assert.NotNull(trigger.Recovery);
        Assert.Equal(SelfUpdateRecoveryOutcome.RolledBack, trigger.Recovery!.Outcome);
        Assert.Equal("activate", trigger.Recovery.TransactionKind);
        Assert.True(trigger.Recovery.BinaryRestored);
        Assert.True(trigger.Recovery.StateWritten);
        Assert.NotEmpty(trigger.Warnings);
        Assert.Equal(2, trigger.State!.Generation);
        Assert.Equal("1.1.0", trigger.State.InstalledVersion);
        Assert.Equal("1.0.0", trigger.State.PreviousVersion);
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, File.ReadAllText(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(trigger.State, await service.GetStateAsync());

        SelfUpdateResult keep = await service.KeepAsync(trigger.Trial!);
        Assert.Equal(SelfUpdateStatus.Kept, keep.Status);
        Assert.Equal(3, keep.State!.Generation);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Recovery_Refuses_A_Corrupt_Or_Missing_Backup_Keeps_The_Journal_And_Can_Be_Retried(bool corrupt)
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using (SelfUpdateService crashing = h.CreateHookedService(after: s =>
        {
            if (s == "trigger.switch.after") throw new SelfUpdateSimulatedCrashException("crash after switch");
        }))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashing.TriggerAsync());
        }
        byte[] backup = File.ReadAllBytes(h.Layout.BackupPath);
        if (corrupt) File.WriteAllText(h.Layout.BackupPath, "tampered backup");
        else File.Delete(h.Layout.BackupPath);

        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult failed = await service.RecoverAsync();

        Assert.Equal(SelfUpdateStatus.Failed, failed.Status);
        Assert.Equal(corrupt ? SelfUpdateFailureCode.BackupCorrupt : SelfUpdateFailureCode.BackupMissing, failed.FailureCode);
        Assert.False(failed.IsSuccess);
        Assert.True(File.Exists(h.Layout.JournalPath));
        Assert.False(File.Exists(h.Layout.StatePath));
        Assert.Equal("binary-1.1.0", h.BinaryText);

        SelfUpdateResult failedAgain = await service.RecoverAsync();
        Assert.Equal(SelfUpdateStatus.Failed, failedAgain.Status);
        Assert.Equal(corrupt ? SelfUpdateFailureCode.BackupCorrupt : SelfUpdateFailureCode.BackupMissing, failedAgain.FailureCode);
        Assert.True(File.Exists(h.Layout.JournalPath));

        File.WriteAllBytes(h.Layout.BackupPath, backup);
        SelfUpdateResult recovered = await service.RecoverAsync();

        Assert.Equal(SelfUpdateStatus.Recovered, recovered.Status);
        Assert.Equal(SelfUpdateRecoveryOutcome.RolledBack, recovered.Recovery!.Outcome);
        Assert.True(recovered.Recovery.BinaryRestored);
        Assert.True(recovered.Recovery.StateWritten);
        SelfUpdateState final = await service.GetStateAsync();
        Assert.Equal(recovered.State, final);
        Assert.Equal("1.0.0", final.InstalledVersion);
        Assert.Null(final.Trial);
        Assert.Null(final.PreviousVersion);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
    }

    [Fact]
    public async Task Recovery_State_Write_Failure_Keeps_The_Journal_And_A_Retry_Completes()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using (SelfUpdateService crashing = h.CreateHookedService(after: s =>
        {
            if (s == "trigger.switch.after") throw new SelfUpdateSimulatedCrashException("crash after switch");
        }))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashing.TriggerAsync());
        }

        using (SelfUpdateService failing = h.CreateHookedService(before: s =>
        {
            if (s == "recovery.state.before") throw new InvalidOperationException("state volume read-only");
        }))
        {
            SelfUpdateResult failed = await failing.RecoverAsync();
            Assert.Equal(SelfUpdateStatus.Failed, failed.Status);
            Assert.Equal(SelfUpdateFailureCode.RecoveryFailed, failed.FailureCode);
        }

        Assert.True(File.Exists(h.Layout.JournalPath));
        Assert.False(File.Exists(h.Layout.StatePath));
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);

        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult recovered = await service.RecoverAsync();

        Assert.Equal(SelfUpdateStatus.Recovered, recovered.Status);
        Assert.Equal(SelfUpdateRecoveryOutcome.RolledBack, recovered.Recovery!.Outcome);
        Assert.False(recovered.Recovery.BinaryRestored);
        Assert.True(recovered.Recovery.StateWritten);
        SelfUpdateState final = await service.GetStateAsync();
        Assert.Equal(recovered.State, final);
        Assert.Equal("1.0.0", final.InstalledVersion);
        Assert.Null(final.Trial);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
    }

    [Fact]
    public async Task Recovery_Journal_Delete_Failure_Keeps_The_Journal_And_A_Retry_Is_Idempotent()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using (SelfUpdateService crashing = h.CreateHookedService(after: s =>
        {
            if (s == "trigger.switch.after") throw new SelfUpdateSimulatedCrashException("crash after switch");
        }))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashing.TriggerAsync());
        }

        using (SelfUpdateService failing = h.CreateHookedService(before: s =>
        {
            if (s == "recovery.journal.before") throw new InvalidOperationException("journal delete failed");
        }))
        {
            SelfUpdateResult failed = await failing.RecoverAsync();
            Assert.Equal(SelfUpdateStatus.Failed, failed.Status);
            Assert.Equal(SelfUpdateFailureCode.RecoveryFailed, failed.FailureCode);
        }

        Assert.True(File.Exists(h.Layout.JournalPath));
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        SelfUpdateState alreadyRestored;
        using (SelfUpdateService reader = h.CreateService())
        {
            alreadyRestored = await reader.GetStateAsync();
        }
        Assert.Equal("1.0.0", alreadyRestored.InstalledVersion);
        Assert.Null(alreadyRestored.Trial);

        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult recovered = await service.RecoverAsync();

        Assert.Equal(SelfUpdateStatus.Recovered, recovered.Status);
        Assert.Equal(SelfUpdateRecoveryOutcome.RolledBack, recovered.Recovery!.Outcome);
        Assert.False(recovered.Recovery.BinaryRestored);
        Assert.False(recovered.Recovery.StateWritten);
        Assert.Equal(alreadyRestored, recovered.State);
        Assert.Equal(alreadyRestored, await service.GetStateAsync());
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.Equal(SelfUpdateStatus.NothingToDo, (await service.RecoverAsync()).Status);
    }
}
