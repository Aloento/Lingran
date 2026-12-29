using TsubasaSharp.V1.SystemTuning;

namespace TsubasaSharp.Cli.Tests;

internal sealed class FakeCliNetworkTuningRuntime : ICliNetworkTuningRuntime
{
    internal int InspectCalls { get; private set; }
    internal int ApplyCalls { get; private set; }
    internal int RestoreCalls { get; private set; }
    internal bool? LastConsent { get; private set; }
    internal bool? LastPersist { get; private set; }

    internal TcpAutotuneInspection Inspection { get; set; } = new(
        false, TcpAutotuneCodes.Ready, "Ready to raise only the maximum.",
        new TcpAutotuneVector(4096, 16384, 4194304),
        new TcpAutotuneVector(4096, 131072, 6291456),
        new TcpAutotuneVector(4096, 16384, 33554432),
        new TcpAutotuneVector(4096, 131072, 33554432),
        ChangeRequired: true);

    internal TcpAutotuneOperationResult ApplyResult { get; set; } = new(
        true, true, false, TcpAutotuneCodes.Applied, "Applied with read-back verification.", true,
        new TcpAutotuneVector(4096, 16384, 33554432),
        new TcpAutotuneVector(4096, 131072, 33554432));

    internal TcpAutotuneOperationResult RestoreResult { get; set; } = new(
        true, true, false, TcpAutotuneCodes.Restored, "Restored and verified.", true,
        new TcpAutotuneVector(4096, 16384, 4194304),
        new TcpAutotuneVector(4096, 131072, 6291456));

    public TcpAutotuneInspection Inspect()
    {
        InspectCalls++;
        return Inspection;
    }

    public TcpAutotuneOperationResult Apply(bool consent, bool persist, CancellationToken cancellationToken)
    {
        ApplyCalls++;
        LastConsent = consent;
        LastPersist = persist;
        cancellationToken.ThrowIfCancellationRequested();
        return ApplyResult;
    }

    public TcpAutotuneOperationResult Restore(bool consent, CancellationToken cancellationToken)
    {
        RestoreCalls++;
        LastConsent = consent;
        cancellationToken.ThrowIfCancellationRequested();
        return RestoreResult;
    }
}

public sealed class CliNetworkTuningTests
{
    [Fact]
    public async Task Help_documents_admin_only_host_global_scope_consent_and_exact_revert()
    {
        CliHarnessResult result = await CliHarness.RunAsync(["help"]);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal("", result.StandardError);
        Assert.Contains("tsubasa network-tuning status", result.StandardOutput);
        Assert.Contains("tsubasa network-tuning apply --consent [--persist]", result.StandardOutput);
        Assert.Contains("tsubasa network-tuning restore --consent", result.StandardOutput);
        Assert.Contains("host-global for the current Linux network namespace", result.StandardOutput);
        Assert.Contains("32 MiB", result.StandardOutput);
        Assert.Contains("net.core.*", result.StandardOutput);
        Assert.Contains("--persist", result.StandardOutput);
        Assert.Contains("effective root", result.StandardOutput);
    }

    [Theory]
    [InlineData("status")]
    [InlineData("apply")]
    [InlineData("restore")]
    public async Task Subcommand_help_prints_usage_without_requiring_consent(string verb)
    {
        var runtime = new FakeCliNetworkTuningRuntime();

        CliHarnessResult result = await CliHarness.RunAsync(
            ["network-tuning", verb, "--help"], networkTuningRuntime: runtime);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("network-tuning", result.StandardOutput);
        Assert.Equal("", result.StandardError);
        Assert.Equal(0, runtime.InspectCalls + runtime.ApplyCalls + runtime.RestoreCalls);
    }

    [Fact]
    public async Task Network_tuning_help_and_parser_errors_never_invoke_the_runtime()
    {
        var runtime = new FakeCliNetworkTuningRuntime();
        CliHarnessResult help = await CliHarness.RunAsync(["network-tuning", "--help"], networkTuningRuntime: runtime);
        Assert.Equal(0, help.ExitCode);
        Assert.Contains("network-tuning apply --consent", help.StandardOutput);

        var cases = new (string[] Args, string Expected)[]
        {
            (["network-tuning"], "network-tuning requires status, apply or restore."),
            (["network-tuning", "bogus"], "unknown network-tuning command."),
            (["network-tuning", "apply"], "network-tuning apply/restore requires --consent."),
            (["network-tuning", "restore"], "network-tuning apply/restore requires --consent."),
            (["network-tuning", "apply", "--persist"], "network-tuning apply/restore requires --consent."),
            (["network-tuning", "apply", "--consent", "--consent"], "--consent may be specified only once."),
            (["network-tuning", "apply", "--consent", "--persist", "--persist"], "--persist may be specified only once."),
            (["network-tuning", "status", "--consent"], "unknown option."),
            (["network-tuning", "status", "--persist"], "unknown option."),
            (["network-tuning", "restore", "--consent", "--persist"], "unknown option."),
            (["network-tuning", "status", "--config", "client.json"], "unknown option for this command."),
            (["network-tuning", "apply", "--consent", "--config", "client.json"], "unknown option for this command."),
            (["network-tuning", "apply", "--consent", "--store", "/tmp/store"], "unknown option."),
        };

        foreach ((string[] args, string expected) in cases)
        {
            CliHarnessResult result = await CliHarness.RunAsync(args, networkTuningRuntime: runtime);
            Assert.True(result.ExitCode == 2, "Expected exit 2 for: " + string.Join(' ', args));
            Assert.Equal("", result.StandardOutput);
            Assert.StartsWith("error: ", result.StandardError);
            Assert.Contains("error: " + expected, result.StandardError);
            Assert.Contains("Usage:", result.StandardError);
        }
        Assert.Equal(0, runtime.InspectCalls + runtime.ApplyCalls + runtime.RestoreCalls);
    }

    [Fact]
    public async Task Unknown_network_tuning_word_and_unknown_option_are_not_echoed()
    {
        const string sentinel = "UNKNOWN_NETWORK_TUNING_SENTINEL";
        CliHarnessResult verb = await CliHarness.RunAsync(["network-tuning", sentinel]);
        CliHarnessResult option = await CliHarness.RunAsync(["network-tuning", "status", "--" + sentinel]);

        Assert.Equal(2, verb.ExitCode);
        Assert.DoesNotContain(sentinel, verb.AllOutput);
        Assert.Equal(2, option.ExitCode);
        Assert.DoesNotContain(sentinel, option.AllOutput);
    }

    [Fact]
    public async Task Status_is_read_only_and_reports_current_target_scope_and_revert()
    {
        var runtime = new FakeCliNetworkTuningRuntime();

        CliHarnessResult result = await CliHarness.RunAsync(
            ["network-tuning", "status"], networkTuningRuntime: runtime);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal("", result.StandardError);
        Assert.Equal(1, runtime.InspectCalls);
        Assert.Equal(0, runtime.ApplyCalls + runtime.RestoreCalls);
        Assert.Contains("network-tuning: status ready error=false change_required=true managed=false", result.StandardOutput);
        Assert.Contains("network-tuning: current tcp_wmem = 4096 16384 4194304", result.StandardOutput);
        Assert.Contains("network-tuning: current tcp_rmem = 4096 131072 6291456", result.StandardOutput);
        Assert.Contains("network-tuning: target tcp_wmem = 4096 16384 33554432", result.StandardOutput);
        Assert.Contains("network-tuning: target tcp_rmem = 4096 131072 33554432", result.StandardOutput);
        Assert.Contains("dropin_present=false dropin_owned=false journal=none", result.StandardOutput);
        Assert.Contains("host-global", result.StandardOutput);
        Assert.Contains("network-tuning: revert: tsubasa network-tuning restore --consent", result.StandardOutput);
    }

    [Fact]
    public async Task Status_conflict_is_nonzero_on_stderr_without_any_mutation()
    {
        var runtime = new FakeCliNetworkTuningRuntime
        {
            Inspection = new TcpAutotuneInspection(true, TcpAutotuneCodes.JournalConflict,
                "A current tcp_wmem/tcp_rmem value is neither the recorded previous value nor the recorded target."),
        };

        CliHarnessResult result = await CliHarness.RunAsync(
            ["network-tuning", "status"], networkTuningRuntime: runtime);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal(1, runtime.InspectCalls);
        Assert.Equal(0, runtime.ApplyCalls + runtime.RestoreCalls);
        Assert.Contains("network-tuning: status journal_conflict error=true", result.StandardOutput);
        Assert.StartsWith("error: cli.network_tuning_journal_conflict [$]: ", result.StandardError);
        Assert.Contains("neither the recorded previous value nor the recorded target", result.StandardError);
    }

    [Fact]
    public async Task Apply_with_consent_and_persist_passes_flags_and_reports_verified_result()
    {
        var runtime = new FakeCliNetworkTuningRuntime();

        CliHarnessResult result = await CliHarness.RunAsync(
            ["network-tuning", "apply", "--consent", "--persist"], networkTuningRuntime: runtime);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal("", result.StandardError);
        Assert.Equal(1, runtime.ApplyCalls);
        Assert.Equal(0, runtime.InspectCalls + runtime.RestoreCalls);
        Assert.True(runtime.LastConsent);
        Assert.True(runtime.LastPersist);
        Assert.Contains("network-tuning: apply applied succeeded=true changed=true rolled_back=false persisted=true", result.StandardOutput);
        Assert.Contains("network-tuning: current tcp_wmem = 4096 16384 33554432", result.StandardOutput);
        Assert.Contains("network-tuning: current tcp_rmem = 4096 131072 33554432", result.StandardOutput);
        Assert.Contains("host-global", result.StandardOutput);
        Assert.Contains("network-tuning: revert: tsubasa network-tuning restore --consent", result.StandardOutput);
    }

    [Fact]
    public async Task Apply_without_persist_passes_false_and_reports_runtime_only_scope()
    {
        var runtime = new FakeCliNetworkTuningRuntime
        {
            ApplyResult = new TcpAutotuneOperationResult(true, true, false, TcpAutotuneCodes.Applied,
                "Applied with read-back verification.", false,
                new TcpAutotuneVector(4096, 16384, 33554432),
                new TcpAutotuneVector(4096, 131072, 33554432)),
        };

        CliHarnessResult result = await CliHarness.RunAsync(
            ["network-tuning", "apply", "--consent"], networkTuningRuntime: runtime);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal("", result.StandardError);
        Assert.True(runtime.LastConsent);
        Assert.False(runtime.LastPersist);
        Assert.Contains("network-tuning: apply applied succeeded=true changed=true rolled_back=false persisted=false", result.StandardOutput);
        Assert.Contains("Runtime-only apply is not reapplied after reboot", result.StandardOutput);
    }

    [Fact]
    public async Task Apply_failure_reports_rollback_and_exits_nonzero()
    {
        var runtime = new FakeCliNetworkTuningRuntime
        {
            ApplyResult = new TcpAutotuneOperationResult(false, false, true, TcpAutotuneCodes.ReadbackMismatch,
                "The read-back did not match. Automatic rollback verified the previous tcp_wmem/tcp_rmem and drop-in state.",
                true, new TcpAutotuneVector(4096, 16384, 4194304), new TcpAutotuneVector(4096, 131072, 6291456)),
        };

        CliHarnessResult result = await CliHarness.RunAsync(
            ["network-tuning", "apply", "--consent", "--persist"], networkTuningRuntime: runtime);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal(1, runtime.ApplyCalls);
        Assert.Contains("network-tuning: apply readback_mismatch succeeded=false changed=false rolled_back=true persisted=true", result.StandardOutput);
        Assert.StartsWith("error: cli.network_tuning_readback_mismatch [$]: ", result.StandardError);
        Assert.Contains("Automatic rollback verified", result.StandardError);
    }

    [Fact]
    public async Task Restore_requires_consent_and_reports_exact_restore_or_failure_truthfully()
    {
        var runtime = new FakeCliNetworkTuningRuntime();
        CliHarnessResult success = await CliHarness.RunAsync(
            ["network-tuning", "restore", "--consent"], networkTuningRuntime: runtime);

        Assert.Equal(0, success.ExitCode);
        Assert.Equal("", success.StandardError);
        Assert.Equal(1, runtime.RestoreCalls);
        Assert.Equal(0, runtime.ApplyCalls + runtime.InspectCalls);
        Assert.True(runtime.LastConsent);
        Assert.Contains("network-tuning: restore restored succeeded=true changed=true rolled_back=false persisted=true", success.StandardOutput);
        Assert.Contains("network-tuning: current tcp_wmem = 4096 16384 4194304", success.StandardOutput);
        Assert.Contains("network-tuning: current tcp_rmem = 4096 131072 6291456", success.StandardOutput);
        Assert.Contains("no automatic restore is scheduled", success.StandardOutput);

        var failedRuntime = new FakeCliNetworkTuningRuntime
        {
            RestoreResult = new TcpAutotuneOperationResult(false, true, false, TcpAutotuneCodes.RestoreInterrupted,
                "The restore is incomplete. The journal is retained; rerun network-tuning restore --consent.", true,
                new TcpAutotuneVector(1, 2, 3), new TcpAutotuneVector(4, 5, 6)),
        };
        CliHarnessResult failed = await CliHarness.RunAsync(
            ["network-tuning", "restore", "--consent"], networkTuningRuntime: failedRuntime);
        Assert.Equal(1, failed.ExitCode);
        Assert.Contains("network-tuning: restore restore_interrupted succeeded=false", failed.StandardOutput);
        Assert.DoesNotContain("current tcp_wmem", failed.StandardOutput);
        Assert.DoesNotContain("current tcp_rmem", failed.StandardOutput);
        Assert.StartsWith("error: cli.network_tuning_restore_interrupted [$]: ", failed.StandardError);
        Assert.Contains("journal is retained", failed.StandardError);
    }

    [Fact]
    public async Task Cancellation_is_propagated_after_the_explicit_apply_reaches_the_runtime()
    {
        var runtime = new FakeCliNetworkTuningRuntime();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            CliHarness.RunAsync(["network-tuning", "apply", "--consent"], cancellation.Token,
                networkTuningRuntime: runtime));
        Assert.Equal(1, runtime.ApplyCalls);
        Assert.True(runtime.LastConsent);
    }
}
