using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.Cli;
using TsubasaSharp.SelfUpdate;
using Xunit;

namespace TsubasaSharp.SelfUpdate.Tests;

public sealed class SelfUpdateServeHostTests
{
    private static Action<string> CrashAt(string target) => step =>
    {
        if (step == target) throw new SelfUpdateSimulatedCrashException("crash at " + step);
    };

    private static string WriteTrust(SelfUpdateHarness h)
    {
        var store = new JsonObject
        {
            ["schema"] = "tsubasa.self-update-trust",
            ["version"] = 1,
            ["keys"] = new JsonArray(new JsonObject
            {
                ["keyId"] = h.Key.KeyId,
                ["publicKeyPem"] = h.Key.Key.ExportSubjectPublicKeyInfoPem(),
            }),
        };
        string path = Path.Combine(h.Root, "trust.json");
        File.WriteAllText(path, store.ToJsonString(), new UTF8Encoding(false));
        return path;
    }

    private static SelfUpdateCliInputs Inputs(SelfUpdateHarness h, string trustPath) => new()
    {
        FeedUrl = h.FeedUri.AbsoluteUri,
        TrustPath = trustPath,
        Platform = "linux",
        RuntimeIdentifier = "linux-x64",
        InstallDirectory = h.Layout.InstallDirectory,
        StateDirectory = h.Layout.StateDirectory,
        BinaryFileName = SelfUpdateHarness.BinaryName,
        InstalledVersion = SelfUpdateHarness.InitialVersion,
    };

    private static async Task<(SelfUpdateResult Trigger, string Token)> TriggerAsync(SelfUpdateHarness h)
    {
        using var service = h.CreateService();
        SelfUpdateResult result = await service.TriggerAsync();
        Assert.Equal(SelfUpdateStatus.TrialStarted, result.Status);
        Assert.True(result.IsSuccess);
        return (result, result.Trial!.ConfirmationToken);
    }

    private static void AssertNoToken(IEnumerable<string> lines, string token)
    {
        foreach (string line in lines) Assert.DoesNotContain(token, line, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Prepare_NoState_HasNoPendingTrial_AndSecondPrepareThrows()
    {
        using var h = new SelfUpdateHarness();
        var log = new List<string>();
        using var host = new SelfUpdateServeHost(h.CreateService(), log.Add);
        await host.PrepareAsync();
        Assert.False(host.HasUnresolvedStartupTrial);
        Assert.Null(await host.ConfirmServingAsync());
        await host.EvaluateStartFailureBestEffortAsync();
        Assert.Empty(log);
        Assert.Equal("binary-1.0.0", h.BinaryText);
        await Assert.ThrowsAsync<InvalidOperationException>(() => host.PrepareAsync());
    }

    [Fact]
    public async Task Prepare_AfterRestart_LogsPendingTrial_AndConfirmServingKeeps()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        var (trigger, token) = await TriggerAsync(h);
        Assert.Equal(1, trigger.Trial!.Generation);

        var log = new List<string>();
        using var host = new SelfUpdateServeHost(h.CreateService(), log.Add);
        await host.PrepareAsync();
        Assert.True(host.HasUnresolvedStartupTrial);
        Assert.Contains(log, line => line.Contains("pending trial generation=1 target=1.1.0 deadline=2026-06-02T12:01:00", StringComparison.Ordinal));
        AssertNoToken(log, token);

        SelfUpdateResult? confirm = await host.ConfirmServingAsync();
        Assert.NotNull(confirm);
        Assert.Equal(SelfUpdateStatus.Kept, confirm!.Status);
        Assert.True(confirm.IsSuccess);
        Assert.False(host.HasUnresolvedStartupTrial);
        Assert.Null(await host.ConfirmServingAsync());

        SelfUpdateState state = await host.Service.GetStateAsync();
        Assert.Null(state.Trial);
        Assert.Equal("1.1.0", state.InstalledVersion);
        Assert.NotNull(state.LastConfirmation);
        Assert.Equal(token, state.LastConfirmation!.Token);
        Assert.Equal(trigger.Trial.Generation, state.LastConfirmation.Generation);
        Assert.Contains(log, line => line.Contains("trial confirmed generation=1 target=1.1.0", StringComparison.Ordinal));
        AssertNoToken(log, token);

        await host.EvaluateStartFailureBestEffortAsync();
        Assert.Equal("binary-1.1.0", h.BinaryText);
    }

    [Fact]
    public async Task ConfirmServing_AtDeadline_RollsBackAndDoesNotKeep()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        var (_, token) = await TriggerAsync(h);
        h.Clock.Advance(TimeSpan.FromSeconds(60));

        var log = new List<string>();
        using var host = new SelfUpdateServeHost(h.CreateService(), log.Add);
        await host.PrepareAsync();
        Assert.True(host.HasUnresolvedStartupTrial);
        SelfUpdateResult? confirm = await host.ConfirmServingAsync();
        Assert.NotNull(confirm);
        Assert.Equal(SelfUpdateStatus.RolledBack, confirm!.Status);
        Assert.Equal(SelfUpdateFailureCode.TrialExpired, confirm.FailureCode);
        Assert.False(SelfUpdateCommand.ResultSucceeded(confirm));
        Assert.False(host.HasUnresolvedStartupTrial);
        Assert.Null(await host.ConfirmServingAsync());

        Assert.Equal("binary-1.0.0", h.BinaryText);
        SelfUpdateState state = await host.Service.GetStateAsync();
        Assert.Null(state.Trial);
        Assert.Equal("1.0.0", state.InstalledVersion);
        Assert.Null(state.PreviousVersion);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.Contains(log, line => line.Contains("trial not confirmed status=rolledBack failureCode=trialExpired rollback=complete", StringComparison.Ordinal));
        AssertNoToken(log, token);

        await host.EvaluateStartFailureBestEffortAsync();
        Assert.Equal("binary-1.0.0", h.BinaryText);
    }

    [Fact]
    public async Task EvaluateStartFailure_RollsBackAndLogs()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        var (_, token) = await TriggerAsync(h);
        Assert.Equal("binary-1.1.0", h.BinaryText);

        var log = new List<string>();
        using var host = new SelfUpdateServeHost(h.CreateService(), log.Add);
        await host.PrepareAsync();
        Assert.True(host.HasUnresolvedStartupTrial);
        await host.EvaluateStartFailureBestEffortAsync();
        Assert.False(host.HasUnresolvedStartupTrial);
        Assert.Equal("binary-1.0.0", h.BinaryText);
        SelfUpdateState state = await host.Service.GetStateAsync();
        Assert.Null(state.Trial);
        Assert.Equal("1.0.0", state.InstalledVersion);
        Assert.Null(state.PreviousVersion);
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.Contains(log, line => line.Contains("start failed before confirmation; previous binary restored (failureCode=trialStartFailed)", StringComparison.Ordinal));
        AssertNoToken(log, token);

        await host.EvaluateStartFailureBestEffortAsync();
        Assert.Null(await host.ConfirmServingAsync());
        Assert.Equal("binary-1.0.0", h.BinaryText);
    }

    [Fact]
    public async Task Prepare_RecoversCommittedActivation_ThenConfirmServingKeeps()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using (var crashed = h.CreateHookedService(after: CrashAt("trigger.commit.after")))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashed.TriggerAsync());
        }
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.True(File.Exists(h.Layout.JournalPath));
        SelfUpdateState durable = SelfUpdateJson.ParseState(File.ReadAllBytes(h.Layout.StatePath));
        string token = durable.Trial!.Token;

        var log = new List<string>();
        using var host = new SelfUpdateServeHost(h.CreateService(), log.Add);
        await host.PrepareAsync();
        Assert.True(host.HasUnresolvedStartupTrial);
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.Contains(log, line => line.Contains("pending trial generation=1 target=1.1.0", StringComparison.Ordinal));
        AssertNoToken(log, token);

        SelfUpdateResult? confirm = await host.ConfirmServingAsync();
        Assert.NotNull(confirm);
        Assert.Equal(SelfUpdateStatus.Kept, confirm!.Status);
        Assert.False(host.HasUnresolvedStartupTrial);
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.Contains(log, line => line.Contains("trial confirmed generation=1 target=1.1.0", StringComparison.Ordinal));
        AssertNoToken(log, token);
    }

    [Fact]
    public async Task Prepare_RecoversInterruptedActivation_RestoresAndRequiresRestart()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using (var crashed = h.CreateHookedService(after: CrashAt("trigger.switch.after")))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashed.TriggerAsync());
        }
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.True(File.Exists(h.Layout.JournalPath));

        var log = new List<string>();
        using var host = new SelfUpdateServeHost(h.CreateService(), log.Add);
        CliOperationException ex = await Assert.ThrowsAsync<CliOperationException>(() => host.PrepareAsync());
        Assert.Equal("E_SELF_UPDATE_RESTART_REQUIRED", ex.Code);
        Assert.Equal("binary-1.0.0", h.BinaryText);
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.False(host.HasUnresolvedStartupTrial);
        SelfUpdateState state = await host.Service.GetStateAsync();
        Assert.Null(state.Trial);
        Assert.Equal("1.0.0", state.InstalledVersion);
        Assert.Null(await host.ConfirmServingAsync());
    }

    [Fact]
    public async Task Prepare_RecoversInterruptedRollback_RestoresAndRequiresRestart()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        var (trigger, _) = await TriggerAsync(h);
        using (var first = h.CreateService())
        {
            SelfUpdateResult kept = await first.KeepAsync(trigger.Trial!.Generation, trigger.Trial.ConfirmationToken);
            Assert.Equal(SelfUpdateStatus.Kept, kept.Status);
        }
        using (var crashed = h.CreateHookedService(before: CrashAt("rollback.restore.before")))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashed.RollbackAsync());
        }
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.True(File.Exists(h.Layout.JournalPath));
        Assert.True(File.Exists(h.Layout.BackupPath));

        var log = new List<string>();
        using var host = new SelfUpdateServeHost(h.CreateService(), log.Add);
        CliOperationException ex = await Assert.ThrowsAsync<CliOperationException>(() => host.PrepareAsync());
        Assert.Equal("E_SELF_UPDATE_RESTART_REQUIRED", ex.Code);
        Assert.Equal("binary-1.0.0", h.BinaryText);
        Assert.False(File.Exists(h.Layout.JournalPath));
        Assert.False(File.Exists(h.Layout.BackupPath));
        Assert.False(host.HasUnresolvedStartupTrial);
        SelfUpdateState state = await host.Service.GetStateAsync();
        Assert.Null(state.Trial);
        Assert.Equal("1.0.0", state.InstalledVersion);
        Assert.Null(state.PreviousVersion);
        Assert.Null(await host.ConfirmServingAsync());
    }

    [Fact]
    public async Task Prepare_CorruptState_RefusesToServe()
    {
        using var h = new SelfUpdateHarness();
        Directory.CreateDirectory(h.Layout.StateDirectory);
        File.WriteAllText(h.Layout.StatePath, "{ not a valid self-update state");
        var log = new List<string>();
        using var host = new SelfUpdateServeHost(h.CreateService(), log.Add);
        CliOperationException ex = await Assert.ThrowsAsync<CliOperationException>(() => host.PrepareAsync());
        Assert.Equal("E_SELF_UPDATE_RECOVERY_FAILED", ex.Code);
        Assert.Contains("stateCorrupt", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("not a valid", ex.Message, StringComparison.Ordinal);
        Assert.False(host.HasUnresolvedStartupTrial);
        Assert.Null(await host.ConfirmServingAsync());
        await host.EvaluateStartFailureBestEffortAsync();
        Assert.Equal("binary-1.0.0", h.BinaryText);
    }

    [Fact]
    public async Task Prepare_FailedRecovery_RefusesToServe()
    {
        using var h = new SelfUpdateHarness();
        h.PublishRelease("1.1.0");
        using (var crashed = h.CreateHookedService(after: CrashAt("trigger.switch.after")))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashed.TriggerAsync());
        }
        File.Delete(h.Layout.BackupPath);
        if (Directory.Exists(h.Layout.BackupsDirectory))
        {
            foreach (string file in Directory.GetFiles(h.Layout.BackupsDirectory)) File.Delete(file);
        }
        Assert.Equal("binary-1.1.0", h.BinaryText);

        var log = new List<string>();
        using var host = new SelfUpdateServeHost(h.CreateService(), log.Add);
        CliOperationException ex = await Assert.ThrowsAsync<CliOperationException>(() => host.PrepareAsync());
        Assert.Equal("E_SELF_UPDATE_RECOVERY_FAILED", ex.Code);
        Assert.Contains("backup", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(h.Layout.JournalPath));
        Assert.Equal("binary-1.1.0", h.BinaryText);
        Assert.False(host.HasUnresolvedStartupTrial);
    }

    [Fact]
    public async Task RunRelay_CorruptState_FailsBeforeConfigLoad()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrust(h);
        Directory.CreateDirectory(h.Layout.StateDirectory);
        File.WriteAllText(h.Layout.StatePath, "not-json");
        var options = new ServeOptions(
            Path.Combine(h.Root, "missing-config.json"), Path.Combine(h.Root, "serve-state.json"),
            SelfUpdate: Inputs(h, trust));
        CliOperationException ex = await Assert.ThrowsAsync<CliOperationException>(() => ServeCommand.RunRelayAsync(options, CancellationToken.None));
        Assert.Equal("E_SELF_UPDATE_RECOVERY_FAILED", ex.Code);
        Assert.False(File.Exists(options.ConfigPath));
        Assert.False(File.Exists(options.StateFile));
    }

    [Fact]
    public async Task RunRelay_RestoredBinary_FailsBeforeConfigLoad()
    {
        using var h = new SelfUpdateHarness();
        string trust = WriteTrust(h);
        h.PublishRelease("1.1.0");
        using (var crashed = h.CreateHookedService(after: CrashAt("trigger.switch.after")))
        {
            await Assert.ThrowsAsync<SelfUpdateSimulatedCrashException>(() => crashed.TriggerAsync());
        }
        Assert.Equal("binary-1.1.0", h.BinaryText);
        var options = new ServeOptions(
            Path.Combine(h.Root, "missing-config.json"), Path.Combine(h.Root, "serve-state.json"),
            SelfUpdate: Inputs(h, trust));
        CliOperationException ex = await Assert.ThrowsAsync<CliOperationException>(() => ServeCommand.RunRelayAsync(options, CancellationToken.None));
        Assert.Equal("E_SELF_UPDATE_RESTART_REQUIRED", ex.Code);
        Assert.Equal("binary-1.0.0", h.BinaryText);
        Assert.False(File.Exists(options.ConfigPath));
        Assert.False(File.Exists(options.StateFile));
        Assert.False(File.Exists(h.Layout.JournalPath));
    }
}
