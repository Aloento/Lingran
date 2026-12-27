using System.Text;
using TsubasaSharp.Update;
using Xunit;

namespace TsubasaSharp.SelfUpdate.Tests;

public sealed class TrialRollbackTests
{
    private static string Flip(string token) => (token[0] == 'A' ? "B" : "A") + token[1..];

    private static string ShaText(string text) => SelfUpdateHarness.Sha256(Encoding.UTF8.GetBytes(text));

    [Fact]
    public async Task Explicit_Rollback_During_Trial_Restores_Previous_Binary_State_And_Clears_Backup()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult trigger = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, trigger.Status);
        SelfUpdateTrialTicket ticket = trigger.Trial!;
        h.Clock.Advance(TimeSpan.FromSeconds(10));

        SelfUpdateResult rollback = await service.RollbackAsync();

        Assert.Equal(SelfUpdateOperation.Rollback, rollback.Operation);
        Assert.Equal(SelfUpdateStatus.RolledBack, rollback.Status);
        Assert.Equal(SelfUpdateFailureCode.None, rollback.FailureCode);
        Assert.True(rollback.IsSuccess);
        Assert.NotNull(rollback.State);
        Assert.Equal("1.0.0", rollback.State!.InstalledVersion);
        Assert.Equal(ShaText(SelfUpdateHarness.InitialBinaryText), rollback.State.InstalledBinarySha256);
        Assert.Null(rollback.State.InstalledReleaseId);
        Assert.Null(rollback.State.InstalledArtifactSha256);
        Assert.Null(rollback.State.PreviousVersion);
        Assert.Null(rollback.State.PreviousBinarySha256);
        Assert.Null(rollback.State.Trial);
        Assert.Null(rollback.State.LastConfirmation);
        Assert.Equal(trigger.State!.Generation + 1, rollback.State.Generation);
        Assert.Equal(h.Clock.Now, rollback.State.UpdatedAt);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(rollback.State, await service.GetStateAsync());

        SelfUpdateResult again = await service.RollbackAsync();
        Assert.Equal(SelfUpdateStatus.NothingToDo, again.Status);
        Assert.Equal(rollback.State, again.State);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);

        SelfUpdateResult evaluate = await service.EvaluateTrialAsync(SelfUpdateTrialHealth.StartFailed);
        Assert.Equal(SelfUpdateStatus.NothingToDo, evaluate.Status);
        Assert.Equal(rollback.State, evaluate.State);

        SelfUpdateResult staleKeep = await service.KeepAsync(ticket);
        Assert.Equal(SelfUpdateStatus.Failed, staleKeep.Status);
        Assert.Equal(SelfUpdateFailureCode.NoActiveTrial, staleKeep.FailureCode);
        Assert.Equal(rollback.State, staleKeep.State);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
    }

    [Fact]
    public async Task Explicit_Rollback_After_Keep_Restores_Previous_Binary_And_Previous_State()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult trigger = await service.TriggerAsync();
        SelfUpdateResult keep = await service.KeepAsync(trigger.Trial!);
        Assert.Equal(SelfUpdateStatus.Kept, keep.Status);
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, File.ReadAllText(h.Layout.BackupPath));
        h.Clock.Advance(TimeSpan.FromMinutes(5));

        SelfUpdateResult rollback = await service.RollbackAsync();

        Assert.Equal(SelfUpdateOperation.Rollback, rollback.Operation);
        Assert.Equal(SelfUpdateStatus.RolledBack, rollback.Status);
        Assert.Equal(SelfUpdateFailureCode.None, rollback.FailureCode);
        Assert.Equal("1.0.0", rollback.State!.InstalledVersion);
        Assert.Equal(ShaText(SelfUpdateHarness.InitialBinaryText), rollback.State.InstalledBinarySha256);
        Assert.Null(rollback.State.InstalledReleaseId);
        Assert.Null(rollback.State.InstalledArtifactSha256);
        Assert.Null(rollback.State.PreviousVersion);
        Assert.Null(rollback.State.PreviousBinarySha256);
        Assert.Null(rollback.State.Trial);
        Assert.Null(rollback.State.LastConfirmation);
        Assert.Equal(keep.State!.Generation + 1, rollback.State.Generation);
        Assert.Equal(h.Clock.Now, rollback.State.UpdatedAt);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(rollback.State, await service.GetStateAsync());

        SelfUpdateResult again = await service.RollbackAsync();
        Assert.Equal(SelfUpdateStatus.NothingToDo, again.Status);
        Assert.Equal(rollback.State, again.State);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);

        // The rolled-back install is fully usable again: the same signed feed offers the update once more.
        SelfUpdateResult retry = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, retry.Status);
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, File.ReadAllText(h.Layout.BackupPath));
    }

    [Fact]
    public async Task Keep_Rejects_Wrong_Token_Wrong_Generation_And_Missing_Trial()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult noTrial = await service.KeepAsync(0, new string('A', 43));
        Assert.Equal(SelfUpdateStatus.Failed, noTrial.Status);
        Assert.Equal(SelfUpdateFailureCode.NoActiveTrial, noTrial.FailureCode);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.StatePath));

        SelfUpdateResult trigger = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, trigger.Status);
        SelfUpdateTrialTicket ticket = trigger.Trial!;

        SelfUpdateResult wrongToken = await service.KeepAsync(ticket with { ConfirmationToken = Flip(ticket.ConfirmationToken) });
        Assert.Equal(SelfUpdateStatus.Failed, wrongToken.Status);
        Assert.Equal(SelfUpdateFailureCode.InvalidTrialToken, wrongToken.FailureCode);
        Assert.Equal(trigger.State, wrongToken.State);
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.NotNull((await service.GetStateAsync()).Trial);

        SelfUpdateResult wrongGeneration = await service.KeepAsync(ticket with { Generation = ticket.Generation + 1 });
        Assert.Equal(SelfUpdateFailureCode.InvalidTrialToken, wrongGeneration.FailureCode);
        Assert.Equal(trigger.State, wrongGeneration.State);
        Assert.NotNull((await service.GetStateAsync()).Trial);

        SelfUpdateResult keep = await service.KeepAsync(ticket);
        Assert.Equal(SelfUpdateStatus.Kept, keep.Status);

        SelfUpdateResult lateWrongToken = await service.KeepAsync(ticket with { ConfirmationToken = Flip(ticket.ConfirmationToken) });
        Assert.Equal(SelfUpdateStatus.Failed, lateWrongToken.Status);
        Assert.Equal(SelfUpdateFailureCode.InvalidTrialToken, lateWrongToken.FailureCode);
        Assert.Equal(keep.State, lateWrongToken.State);

        SelfUpdateResult lateWrongGeneration = await service.KeepAsync(ticket with { Generation = ticket.Generation + 7 });
        Assert.Equal(SelfUpdateFailureCode.InvalidTrialToken, lateWrongGeneration.FailureCode);
        Assert.Equal(keep.State, lateWrongGeneration.State);

        SelfUpdateResult already = await service.KeepAsync(ticket);
        Assert.Equal(SelfUpdateStatus.AlreadyKept, already.Status);
        Assert.Equal(keep.State, already.State);
        Assert.Equal("binary-1.1.0", h.BinaryText);
    }

    [Fact]
    public async Task Keep_Just_Before_The_Deadline_Succeeds_And_At_The_Deadline_Rolls_Back_With_TrialExpired()
    {
        using var first = new SelfUpdateHarness();
        first.PublishRelease("1.1.0");
        using (SelfUpdateService service = first.CreateService())
        {
            SelfUpdateResult trigger = await service.TriggerAsync();
            first.Clock.Advance(TimeSpan.FromSeconds(60) - TimeSpan.FromMilliseconds(1));
            SelfUpdateResult keep = await service.KeepAsync(trigger.Trial!);
            Assert.Equal(SelfUpdateStatus.Kept, keep.Status);
            Assert.Equal(first.Clock.Now, keep.State!.LastConfirmation!.ConfirmedAt);
        }

        using var second = new SelfUpdateHarness();
        second.PublishRelease("1.1.0");
        using SelfUpdateService s = second.CreateService();
        SelfUpdateResult t2 = await s.TriggerAsync();
        second.Clock.Advance(TimeSpan.FromSeconds(60));
        SelfUpdateResult expired = await s.KeepAsync(t2.Trial!);

        Assert.Equal(SelfUpdateOperation.Keep, expired.Operation);
        Assert.Equal(SelfUpdateStatus.RolledBack, expired.Status);
        Assert.Equal(SelfUpdateFailureCode.TrialExpired, expired.FailureCode);
        Assert.True(expired.IsSuccess);
        Assert.Equal("1.0.0", expired.State!.InstalledVersion);
        Assert.Null(expired.State.PreviousVersion);
        Assert.Null(expired.State.Trial);
        Assert.Null(expired.State.LastConfirmation);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, second.BinaryText);
        Assert.False(File.Exists(second.Layout.BackupPath));
        Assert.False(File.Exists(second.Layout.JournalPath));
        Assert.Equal(expired.State, await s.GetStateAsync());

        SelfUpdateResult late = await s.KeepAsync(t2.Trial!);
        Assert.Equal(SelfUpdateFailureCode.NoActiveTrial, late.FailureCode);
        Assert.Equal(expired.State, late.State);
    }

    [Fact]
    public async Task Evaluate_Healthy_Before_Deadline_Is_Pending_Then_Expires_At_Deadline()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult trigger = await service.TriggerAsync();
        h.Clock.Advance(TimeSpan.FromSeconds(20));

        SelfUpdateResult pending = await service.EvaluateTrialAsync(SelfUpdateTrialHealth.Healthy);

        Assert.Equal(SelfUpdateOperation.Evaluate, pending.Operation);
        Assert.Equal(SelfUpdateStatus.TrialPending, pending.Status);
        Assert.Equal(SelfUpdateFailureCode.None, pending.FailureCode);
        Assert.Equal(trigger.State, pending.State);
        Assert.Equal(trigger.Trial, pending.Trial);
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.NotNull((await service.GetStateAsync()).Trial);

        h.Clock.Advance(TimeSpan.FromSeconds(40));
        SelfUpdateResult expired = await service.EvaluateTrialAsync(SelfUpdateTrialHealth.Healthy);

        Assert.Equal(SelfUpdateOperation.Evaluate, expired.Operation);
        Assert.Equal(SelfUpdateStatus.RolledBack, expired.Status);
        Assert.Equal(SelfUpdateFailureCode.TrialExpired, expired.FailureCode);
        Assert.Equal("1.0.0", expired.State!.InstalledVersion);
        Assert.Null(expired.State.Trial);
        Assert.Null(expired.State.PreviousVersion);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.Equal(expired.State, await service.GetStateAsync());

        SelfUpdateResult after = await service.EvaluateTrialAsync(SelfUpdateTrialHealth.Unhealthy);
        Assert.Equal(SelfUpdateStatus.NothingToDo, after.Status);
        Assert.Equal(expired.State, after.State);
    }

    [Theory]
    [InlineData(SelfUpdateTrialHealth.StartFailed, SelfUpdateFailureCode.TrialStartFailed)]
    [InlineData(SelfUpdateTrialHealth.Unhealthy, SelfUpdateFailureCode.TrialUnhealthy)]
    [InlineData(SelfUpdateTrialHealth.Unreachable, SelfUpdateFailureCode.TrialUnreachable)]
    public async Task Evaluate_Unhealthy_Reports_Roll_Back_Immediately(SelfUpdateTrialHealth health, SelfUpdateFailureCode expectedCode)
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult trigger = await service.TriggerAsync();
        h.Clock.Advance(TimeSpan.FromSeconds(5));

        SelfUpdateResult result = await service.EvaluateTrialAsync(health);

        Assert.Equal(SelfUpdateOperation.Evaluate, result.Operation);
        Assert.Equal(SelfUpdateStatus.RolledBack, result.Status);
        Assert.Equal(expectedCode, result.FailureCode);
        Assert.False(result.State!.IsTrialActive);
        Assert.Equal("1.0.0", result.State.InstalledVersion);
        Assert.Null(result.State.PreviousVersion);
        Assert.Equal(trigger.State!.Generation + 1, result.State.Generation);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(result.State, await service.GetStateAsync());
        SelfUpdateResult retry = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, retry.Status);
        Assert.Equal("1.0.0", retry.State!.PreviousVersion);
    }

    [Fact]
    public async Task Evaluate_And_Rollback_Without_A_Trial_Are_NoOps_And_Invalid_Health_Throws()
    {
        using var h = new SelfUpdateHarness();
        using SelfUpdateService service = h.CreateService();

        SelfUpdateResult evaluate = await service.EvaluateTrialAsync(SelfUpdateTrialHealth.Unreachable);
        Assert.Equal(SelfUpdateStatus.NothingToDo, evaluate.Status);
        Assert.Equal(SelfUpdateHarness.InitialVersion, evaluate.State!.InstalledVersion);

        SelfUpdateResult rollback = await service.RollbackAsync();
        Assert.Equal(SelfUpdateStatus.NothingToDo, rollback.Status);
        Assert.Equal(SelfUpdateStatus.NothingToDo, (await service.RecoverAsync()).Status);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => service.EvaluateTrialAsync((SelfUpdateTrialHealth)99));
        await Assert.ThrowsAsync<ArgumentNullException>(() => service.KeepAsync((SelfUpdateTrialTicket)null!));
        await Assert.ThrowsAsync<ArgumentNullException>(() => service.KeepAsync(0, null!));
    }

    [Fact]
    public async Task Sequential_Keeps_Chain_Backups_And_Rollback_Restores_Only_The_Immediately_Previous_Release()
    {
        using var h = new SelfUpdateHarness();
        PublishedRelease first = h.PublishRelease("1.1.0", payloadText: "binary-1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult t1 = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.Kept, (await service.KeepAsync(t1.Trial!)).Status);

        PublishedRelease second = h.PublishRelease("1.2.0", payloadText: "binary-1.2.0");
        SelfUpdateResult t2 = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, t2.Status);
        Assert.Equal("1.1.0", t2.State!.PreviousVersion);
        Assert.Equal("binary-1.1.0", File.ReadAllText(h.Layout.BackupPath));
        SelfUpdateResult keep2 = await service.KeepAsync(t2.Trial!);
        Assert.Equal(SelfUpdateStatus.Kept, keep2.Status);

        Assert.Equal("1.2.0", keep2.State!.InstalledVersion);
        Assert.Equal(second.PayloadSha256, keep2.State.InstalledBinarySha256);
        Assert.Equal(second.ArchiveSha256, keep2.State.InstalledArtifactSha256);
        Assert.Equal("1.1.0", keep2.State.PreviousVersion);
        Assert.Equal(first.PayloadSha256, keep2.State.PreviousBinarySha256);
        Assert.Equal(first.ArchiveSha256, keep2.State.PreviousArtifactSha256);
        Assert.Equal("binary-1.2.0", h.BinaryText);
        Assert.Equal("binary-1.1.0", File.ReadAllText(h.Layout.BackupPath));
        Assert.False(Directory.Exists(h.Layout.BackupsDirectory) && Directory.EnumerateFiles(h.Layout.BackupsDirectory).Any());

        SelfUpdateResult rollback = await service.RollbackAsync();

        Assert.Equal(SelfUpdateStatus.RolledBack, rollback.Status);
        Assert.Equal("1.1.0", rollback.State!.InstalledVersion);
        Assert.Equal(first.PayloadSha256, rollback.State.InstalledBinarySha256);
        Assert.Equal(first.ArchiveSha256, rollback.State.InstalledArtifactSha256);
        Assert.Equal(SelfUpdateLayout.CreateReleaseId("1.1.0", first.ArchiveSha256), rollback.State.InstalledReleaseId);
        Assert.Null(rollback.State.PreviousVersion);
        Assert.Null(rollback.State.PreviousBinarySha256);
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(rollback.State, await service.GetStateAsync());

        Assert.Equal(SelfUpdateStatus.NothingToDo, (await service.RollbackAsync()).Status);

        SelfUpdateResult retry = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, retry.Status);
        Assert.Equal("binary-1.2.0", h.BinaryText);
        Assert.Equal("binary-1.1.0", File.ReadAllText(h.Layout.BackupPath));
        Assert.Equal("1.1.0", retry.State!.PreviousVersion);
    }

    [Fact]
    public async Task Aborting_A_Second_Trial_Restores_The_First_Kept_Release_And_Its_Preserved_Backup()
    {
        using var h = new SelfUpdateHarness();
        PublishedRelease first = h.PublishRelease("1.1.0", payloadText: "binary-1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult t1 = await service.TriggerAsync();
        SelfUpdateResult keep1 = await service.KeepAsync(t1.Trial!);
        Assert.Equal(SelfUpdateStatus.Kept, keep1.Status);

        PublishedRelease second = h.PublishRelease("1.2.0", payloadText: "binary-1.2.0");
        SelfUpdateResult t2 = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, t2.Status);
        Assert.Equal("binary-1.2.0", h.BinaryText);
        Assert.Equal("binary-1.1.0", File.ReadAllText(h.Layout.BackupPath));
        Assert.Equal("binary-1.0.0", File.ReadAllText(h.Layout.GetPreservedBackupPath(ShaText(SelfUpdateHarness.InitialBinaryText))));

        h.Clock.Advance(TimeSpan.FromSeconds(15));
        SelfUpdateResult aborted = await service.EvaluateTrialAsync(SelfUpdateTrialHealth.Unhealthy);

        Assert.Equal(SelfUpdateStatus.RolledBack, aborted.Status);
        Assert.Equal(SelfUpdateFailureCode.TrialUnhealthy, aborted.FailureCode);
        Assert.Equal("1.1.0", aborted.State!.InstalledVersion);
        Assert.Equal(first.PayloadSha256, aborted.State.InstalledBinarySha256);
        Assert.Equal(first.ArchiveSha256, aborted.State.InstalledArtifactSha256);
        Assert.Equal(SelfUpdateLayout.CreateReleaseId("1.1.0", first.ArchiveSha256), aborted.State.InstalledReleaseId);
        Assert.Equal("1.0.0", aborted.State.PreviousVersion);
        Assert.Equal(ShaText(SelfUpdateHarness.InitialBinaryText), aborted.State.PreviousBinarySha256);
        Assert.Null(aborted.State.Trial);
        Assert.Equal(keep1.State!.LastConfirmation, aborted.State.LastConfirmation);
        Assert.Equal(t2.State!.Generation + 1, aborted.State.Generation);
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.Equal("binary-1.0.0", File.ReadAllText(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.False(Directory.Exists(h.Layout.BackupsDirectory) && Directory.EnumerateFiles(h.Layout.BackupsDirectory).Any());
        Assert.Equal(aborted.State, await service.GetStateAsync());

        SelfUpdateResult rollback = await service.RollbackAsync();
        Assert.Equal(SelfUpdateStatus.RolledBack, rollback.Status);
        Assert.Equal("1.0.0", rollback.State!.InstalledVersion);
        Assert.Equal(ShaText(SelfUpdateHarness.InitialBinaryText), rollback.State.InstalledBinarySha256);
        Assert.Null(rollback.State.PreviousVersion);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.Equal(rollback.State, await service.GetStateAsync());
        _ = second;
    }

    [Fact]
    public async Task Keep_Write_Failure_Leaves_The_Trial_Active_And_A_Retry_Confirms_It()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        SelfUpdateTrialTicket ticket;
        SelfUpdateState trialState;
        using (SelfUpdateService failing = h.CreateHookedService(step =>
        {
            if (step == "keep.write.before") throw new InvalidOperationException("disk full");
        }))
        {
            SelfUpdateResult trigger = await failing.TriggerAsync();
            ticket = trigger.Trial!;
            trialState = trigger.State!;

            SelfUpdateResult keep = await failing.KeepAsync(ticket);

            Assert.Equal(SelfUpdateOperation.Keep, keep.Operation);
            Assert.Equal(SelfUpdateStatus.Failed, keep.Status);
            Assert.Equal(SelfUpdateFailureCode.CommitFailed, keep.FailureCode);
            Assert.Equal(trialState, keep.State);
            Assert.NotNull(keep.State!.Trial);
            Assert.Equal(trialState, await failing.GetStateAsync());
        }

        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.True(File.Exists(h.Layout.BackupPath));

        using SelfUpdateService healthy = h.CreateService();
        SelfUpdateResult retried = await healthy.KeepAsync(ticket);
        Assert.Equal(SelfUpdateStatus.Kept, retried.Status);
        Assert.Null(retried.State!.Trial);
        Assert.Equal(ticket.ConfirmationToken, retried.State.LastConfirmation!.Token);
        Assert.Equal(retried.State, await healthy.GetStateAsync());
    }

    [Fact]
    public async Task Keep_Post_Commit_Hook_Failure_Still_Reports_Kept_With_A_Warning()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateHookedService(after: step =>
        {
            if (step == "keep.write.after") throw new InvalidOperationException("metrics sink down");
        });
        SelfUpdateResult trigger = await service.TriggerAsync();

        SelfUpdateResult keep = await service.KeepAsync(trigger.Trial!);

        Assert.Equal(SelfUpdateStatus.Kept, keep.Status);
        Assert.Equal(SelfUpdateFailureCode.None, keep.FailureCode);
        Assert.Null(keep.State!.Trial);
        Assert.NotEmpty(keep.Warnings);
        Assert.Equal(keep.State, await service.GetStateAsync());
        Assert.Equal(SelfUpdateStatus.AlreadyKept, (await service.KeepAsync(trigger.Trial!)).Status);
    }

    [Fact]
    public async Task Rollback_Refuses_Missing_Or_Corrupt_Backup_Without_Changing_State_Or_Binary()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult trigger = await service.TriggerAsync();
        byte[] backup = File.ReadAllBytes(h.Layout.BackupPath);

        File.Delete(h.Layout.BackupPath);
        SelfUpdateResult missing = await service.RollbackAsync();
        Assert.Equal(SelfUpdateStatus.Failed, missing.Status);
        Assert.Equal(SelfUpdateFailureCode.BackupMissing, missing.FailureCode);
        Assert.Equal(trigger.State, missing.State);
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.Equal(trigger.State, await service.GetStateAsync());
        Assert.False(File.Exists(h.Layout.JournalPath));

        SelfUpdateResult missingEvaluation = await service.EvaluateTrialAsync(SelfUpdateTrialHealth.StartFailed);
        Assert.Equal(SelfUpdateStatus.Failed, missingEvaluation.Status);
        Assert.Equal(SelfUpdateFailureCode.BackupMissing, missingEvaluation.FailureCode);
        Assert.Equal(trigger.State, missingEvaluation.State);
        Assert.Equal("binary-1.1.0", h.BinaryText);

        File.WriteAllBytes(h.Layout.BackupPath, Encoding.UTF8.GetBytes("tampered backup"));
        SelfUpdateResult corrupt = await service.RollbackAsync();
        Assert.Equal(SelfUpdateStatus.Failed, corrupt.Status);
        Assert.Equal(SelfUpdateFailureCode.BackupCorrupt, corrupt.FailureCode);
        Assert.Equal(trigger.State, corrupt.State);
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.Equal(trigger.State, await service.GetStateAsync());
        Assert.False(File.Exists(h.Layout.JournalPath));

        File.WriteAllBytes(h.Layout.BackupPath, backup);
        SelfUpdateResult ok = await service.RollbackAsync();
        Assert.Equal(SelfUpdateStatus.RolledBack, ok.Status);
        Assert.Equal(SelfUpdateHarness.InitialBinaryText, h.BinaryText);
        Assert.Null(ok.State!.PreviousVersion);
    }

    [Fact]
    public async Task Trigger_Refuses_To_Activate_A_New_Release_When_The_Recorded_Previous_Backup_Is_Missing()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using SelfUpdateService service = h.CreateService();
        SelfUpdateResult t1 = await service.TriggerAsync();
        SelfUpdateResult keep1 = await service.KeepAsync(t1.Trial!);
        Assert.Equal(SelfUpdateStatus.Kept, keep1.Status);

        h.PublishRelease("1.2.0");
        File.Delete(h.Layout.BackupPath);
        int requests = h.Handler.RequestCount;

        SelfUpdateResult result = await service.TriggerAsync();

        Assert.Equal(SelfUpdateStatus.Failed, result.Status);
        Assert.Equal(SelfUpdateFailureCode.BackupMissing, result.FailureCode);
        Assert.Equal(keep1.State, result.State);
        Assert.Equal(keep1.State, await service.GetStateAsync());
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Equal(requests + 2, h.Handler.RequestCount);
    }
}
