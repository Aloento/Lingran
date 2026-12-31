using System.Text.Json.Nodes;

namespace TsubasaSharp.Cli.Tests;

public sealed class CliCommandLineTests
{
    [Theory]
    [InlineData("help")]
    [InlineData("-h")]
    [InlineData("--help")]
    public async Task Help_prints_usage_without_config(string command)
    {
        CliHarnessResult result = await CliHarness.RunAsync([command]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("Usage:", result.StandardOutput);
        Assert.Contains("check-config", result.StandardOutput);
        Assert.Contains("run", result.StandardOutput);
        Assert.Equal("", result.StandardError);
    }

    [Theory]
    [InlineData("check-config", "--help")]
    [InlineData("run", "-h")]
    public async Task Subcommand_help_prints_usage_without_config(string command, string helpOption)
    {
        CliHarnessResult result = await CliHarness.RunAsync([command, helpOption]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("Usage:", result.StandardOutput);
        Assert.Equal("", result.StandardError);
    }

    [Fact]
    public async Task Usage_errors_exit_two_without_opening_config_or_echoing_the_option()
    {
        var cases = new (string[] Args, string Expected)[]
        {
            ([], "a command is required."),
            (["bogus-command"], "unknown command."),
            (["check-config"], "--config <file> is required."),
            (["check-config", "--unknown-option"], "unknown option."),
            (["check-config", "--config"], "--config requires a non-empty file path."),
            (["check-config", "--config", "  "], "--config requires a non-empty file path."),
            (["check-config", "--config", "--another-option"], "--config requires a non-empty file path."),
            (["check-config", "--config", "one.json", "--config", "two.json"], "--config may be specified only once."),
            (["check-config", "--config", "client.json", "--secret-file-root"], "--secret-file-root requires a non-empty directory path."),
            (["check-config", "--config", "client.json", "--secret-file-root", "a", "--secret-file-root", "b"], "--secret-file-root may be specified only once."),
            (["check-config", "--config", "client.json", "--check-secrets", "--check-secrets"], "--check-secrets may be specified only once."),
            (["check-config", "--config", "client.json", "--quic-fec", "--quic-fec"], "--quic-fec may be specified only once."),
            (["check-config", "--config", "client.json", "--no-quic-fec", "--no-quic-fec"], "--no-quic-fec may be specified only once."),
            (["run", "--config", "client.json", "--check-secrets"], "unknown option."),
            (["check-config", "--config", "client.json", "--quic-fec-block-k", "7"], "--quic-fec-block-k must be an integer between 8 and 64."),
            (["check-config", "--config", "client.json", "--quic-fec-block-k", "65"], "--quic-fec-block-k must be an integer between 8 and 64."),
            (["check-config", "--config", "client.json", "--quic-fec-symbol-bytes", "abc"], "--quic-fec-symbol-bytes must be an integer between 64 and 1400."),
            (["check-config", "--config", "client.json", "--quic-fec-target-residual", "0.5"], "--quic-fec-target-residual must be a number between 0.0001 and 0.05."),
            (["check-config", "--config", "client.json", "--quic-fec-harq", "--no-quic-fec-harq"], "--no-quic-fec-harq conflicts with an earlier QUIC-FEC tuning flag"),
            (["check-config", "--config", "client.json", "--quic-fec-flow-window-bytes"], "--quic-fec-flow-window-bytes requires a value."),
            (["check-config", "--config", "client.json", "--quic-fec-udp", "--no-quic-fec-udp"], "--no-quic-fec-udp conflicts with an earlier QUIC-FEC tuning flag"),
            (["check-config", "--config", "client.json", "--quic-udp-fec", "--no-quic-udp-fec"], "--no-quic-udp-fec conflicts with an earlier QUIC-UDP-FEC tuning flag"),
            (["check-config", "--config", "client.json", "--quic-udp-fec-mode"], "--quic-udp-fec-mode requires a value."),
            (["check-config", "--config", "client.json", "--quic-udp-fec-mode", "always"], "--quic-udp-fec-mode must be one of tail, block or both."),
            (["check-config", "--config", "client.json", "--quic-udp-fec-small-bytes", "1401"], "--quic-udp-fec-small-bytes must be an integer between 0 and 1400."),
            (["check-config", "--config", "client.json", "--quic-udp-fec-small-pps", "0"], "--quic-udp-fec-small-pps must be an integer between 1 and 10000."),
            (["check-config", "--config", "client.json", "--quic-udp-fec-tail-min-loss", "0.5"], "--quic-udp-fec-tail-min-loss must be a number between 0 and 0.2."),
            (["check-config", "--config", "client.json", "--quic-udp-fec-allow-plain-fallback", "--no-quic-udp-fec-allow-plain-fallback"], "--no-quic-udp-fec-allow-plain-fallback conflicts with an earlier QUIC-UDP-FEC tuning flag"),
        };

        foreach ((string[] args, string expected) in cases)
        {
            CliHarnessResult result = await CliHarness.RunAsync(args);

            Assert.True(result.ExitCode == 2, "Expected exit 2 for: " + string.Join(' ', args));
            Assert.Equal("", result.StandardOutput);
            Assert.StartsWith("error: ", result.StandardError);
            Assert.Contains("error: " + expected, result.StandardError);
            Assert.Contains("Usage:", result.StandardError);
        }
    }

    [Fact]
    public async Task Unknown_option_is_not_echoed()
    {
        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", "client.json", "--UNKNOWN_SECRET_SENTINEL"]);

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("error: unknown option.", result.StandardError);
        Assert.DoesNotContain("UNKNOWN_SECRET_SENTINEL", result.AllOutput);
    }

    [Fact]
    public async Task Missing_config_file_is_rejected_without_echoing_its_path()
    {
        using var directory = new CliTempDirectory();
        string missing = Path.Combine(directory.Root, "missing-config-sentinel.json");

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", missing]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: client_host.config_file_unreadable [$]", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
        Assert.DoesNotContain("missing-config-sentinel", result.StandardError);
        Assert.DoesNotContain(directory.Root, result.StandardError);
    }

    [Fact]
    public async Task Malformed_json_is_rejected_without_a_stack_trace()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteText("malformed.json", "{ \"version\": 1,");

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.StartsWith("error: config.", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
        Assert.DoesNotContain("Exception", result.StandardError);
    }

    [Fact]
    public async Task Check_config_echoes_all_effective_quic_fec_values_and_cli_overrides()
    {
        using var directory = new CliTempDirectory();
        using var datagramsOffDirectory = new CliTempDirectory();
        string datagramsOffPath = datagramsOffDirectory.WriteConfig(CliTestConfig.SingleNode());
        JsonObject fecDocument = CliTestConfig.SingleNode();
        fecDocument["quicStream"] = new JsonObject { ["enableDatagrams"] = true };
        string path = directory.WriteConfig(fecDocument);

        CliHarnessResult datagramsOff = await CliHarness.RunAsync(["check-config", "--config", datagramsOffPath, "--quic-fec"]);
        Assert.Equal(1, datagramsOff.ExitCode);
        Assert.Contains("cli.quic_fec_config_invalid", datagramsOff.StandardError, StringComparison.Ordinal);
        Assert.Contains("$.quicStream.enableDatagrams", datagramsOff.StandardError, StringComparison.Ordinal);
        Assert.Contains("EnableDatagrams must be true when QUIC-FEC/1 is enabled.", datagramsOff.StandardError, StringComparison.Ordinal);

        CliHarnessResult defaults = await CliHarness.RunAsync(["check-config", "--config", path]);
        Assert.Equal(0, defaults.ExitCode);
        Assert.Contains(
            "quic-fec: enabled=false alpn=none tcpFec=true udpFec=false maxBlockK=64 maxParityR=96 maxSymbolBytes=1400 blockFlushMs=10 targetResidual=0.002 maxOverheadRatio=1.25 reportIntervalMs=20 harqEnabled=true directRetransmitEnabled=true flowWindowBytes=33554432 connectionWindowBytes=67108864 maxBlocksAhead=512 allowPlainFallback=false",
            defaults.StandardOutput, StringComparison.Ordinal);

        CliHarnessResult tuned = await CliHarness.RunAsync([
            "check-config", "--config", path, "--quic-fec",
            "--quic-fec-block-k", "16", "--quic-fec-parity-r", "12", "--quic-fec-symbol-bytes", "1000",
            "--quic-fec-block-flush-ms", "7", "--quic-fec-target-residual", "0.005", "--quic-fec-max-overhead-ratio", "1.1",
            "--quic-fec-report-interval-ms", "15", "--no-quic-fec-harq", "--no-quic-fec-direct-retransmit",
            "--quic-fec-flow-window-bytes", "2097152", "--quic-fec-connection-window-bytes", "4194304",
            "--quic-fec-max-blocks-ahead", "64", "--quic-fec-allow-plain-fallback",
            "--quic-fec-tcp", "--no-quic-fec-udp"]);
        Assert.Equal(0, tuned.ExitCode);
        Assert.Contains(
            "quic-fec: enabled=true alpn=ts1-quic-fec/1 tcpFec=true udpFec=false maxBlockK=16 maxParityR=12 maxSymbolBytes=1000 blockFlushMs=7 targetResidual=0.005 maxOverheadRatio=1.1 reportIntervalMs=15 harqEnabled=false directRetransmitEnabled=false flowWindowBytes=2097152 connectionWindowBytes=4194304 maxBlocksAhead=64 allowPlainFallback=true",
            tuned.StandardOutput, StringComparison.Ordinal);

        CliHarnessResult badCombo = await CliHarness.RunAsync([
            "check-config", "--config", path, "--quic-fec", "--quic-fec-flow-window-bytes", "2097152", "--quic-fec-connection-window-bytes", "1048576"]);
        Assert.Equal(1, badCombo.ExitCode);
        Assert.Contains("cli.quic_fec_config_invalid", badCombo.StandardError, StringComparison.Ordinal);

        CliHarnessResult udpFec = await CliHarness.RunAsync([
            "check-config", "--config", path, "--quic-fec", "--quic-fec-udp"]);
        Assert.Equal(1, udpFec.ExitCode);
        Assert.Contains("cli.quic_fec_config_invalid", udpFec.StandardError, StringComparison.Ordinal);
        Assert.Contains("udpFec must be false", udpFec.StandardError, StringComparison.Ordinal);

        CliHarnessResult tcpDisabled = await CliHarness.RunAsync([
            "check-config", "--config", path, "--no-quic-fec-tcp"]);
        Assert.Equal(1, tcpDisabled.ExitCode);
        Assert.Contains("cli.quic_fec_config_invalid", tcpDisabled.StandardError, StringComparison.Ordinal);
        Assert.Contains("tcpFec must be true", tcpDisabled.StandardError, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Cancelled_secret_check_propagates_the_cancellation()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(CliTestConfig.SingleNode());
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            CliHarness.RunAsync(["check-config", "--config", path, "--check-secrets"], cancellation.Token));
    }

    [Fact]
    public async Task Check_config_echoes_all_effective_quic_udp_fec_values_and_cli_overrides()
    {
        using var directory = new CliTempDirectory();
        using var datagramsOffDirectory = new CliTempDirectory();
        string datagramsOffPath = datagramsOffDirectory.WriteConfig(CliTestConfig.SingleNode());
        JsonObject document = CliTestConfig.SingleNode();
        document["quicStream"] = new JsonObject { ["enableDatagrams"] = true };
        string path = directory.WriteConfig(document);

        CliHarnessResult datagramsOff = await CliHarness.RunAsync(["check-config", "--config", datagramsOffPath, "--quic-udp-fec"]);
        Assert.Equal(1, datagramsOff.ExitCode);
        Assert.Contains("cli.udp_fec_config_invalid", datagramsOff.StandardError, StringComparison.Ordinal);
        Assert.Contains("$.quicStream.enableDatagrams", datagramsOff.StandardError, StringComparison.Ordinal);
        Assert.Contains("EnableDatagrams must be true when QUIC-UDP-FEC/1 is enabled.", datagramsOff.StandardError, StringComparison.Ordinal);

        CliHarnessResult defaults = await CliHarness.RunAsync(["check-config", "--config", path]);
        Assert.Equal(0, defaults.ExitCode);
        Assert.Contains(
            "quic-udp-fec: enabled=false mode=both smallDatagramBytes=128 smallMaxPacketsPerSecond=200 tailMinLoss=0.005 maxBlockK=64 maxParityR=96 maxSymbolBytes=1400 blockFlushMs=5 targetResidual=0.002 maxOverheadRatio=1.25 reportIntervalMs=50 flowWindowBytes=1048576 connectionWindowBytes=8388608 maxBlocksAhead=8 allowPlainFallback=false",
            defaults.StandardOutput, StringComparison.Ordinal);

        JsonObject enabledDocument = CliTestConfig.SingleNode();
        enabledDocument["quicStream"] = new JsonObject
        {
            ["enableDatagrams"] = true,
            ["udpFec"] = new JsonObject { ["enabled"] = true, ["smallDatagramBytes"] = 96 },
        };
        using var enabledDirectory = new CliTempDirectory();
        string enabledPath = enabledDirectory.WriteConfig(enabledDocument);
        CliHarnessResult fromConfig = await CliHarness.RunAsync(["check-config", "--config", enabledPath]);
        Assert.Equal(0, fromConfig.ExitCode);
        Assert.Contains(
            "quic-udp-fec: enabled=true mode=both smallDatagramBytes=96 smallMaxPacketsPerSecond=200 tailMinLoss=0.005 maxBlockK=64 maxParityR=96 maxSymbolBytes=1400 blockFlushMs=5 targetResidual=0.002 maxOverheadRatio=1.25 reportIntervalMs=50 flowWindowBytes=1048576 connectionWindowBytes=8388608 maxBlocksAhead=8 allowPlainFallback=false",
            fromConfig.StandardOutput, StringComparison.Ordinal);

        CliHarnessResult disabledByFlag = await CliHarness.RunAsync(["check-config", "--config", enabledPath, "--no-quic-udp-fec"]);
        Assert.Equal(0, disabledByFlag.ExitCode);
        Assert.Contains("quic-udp-fec: enabled=false mode=both smallDatagramBytes=96", disabledByFlag.StandardOutput, StringComparison.Ordinal);

        CliHarnessResult tuned = await CliHarness.RunAsync([
            "check-config", "--config", path, "--quic-udp-fec",
            "--quic-udp-fec-mode", "both", "--quic-udp-fec-small-bytes", "64",
            "--quic-udp-fec-small-pps", "50", "--quic-udp-fec-tail-min-loss", "0.01",
            "--quic-udp-fec-block-k", "16", "--quic-udp-fec-parity-r", "12",
            "--quic-udp-fec-symbol-bytes", "1000", "--quic-udp-fec-block-flush-ms", "7",
            "--quic-udp-fec-target-residual", "0.005", "--quic-udp-fec-max-overhead-ratio", "1.1",
            "--quic-udp-fec-report-interval-ms", "25", "--quic-udp-fec-flow-window-bytes", "524288",
            "--quic-udp-fec-connection-window-bytes", "2097152", "--quic-udp-fec-max-blocks-ahead", "4",
            "--quic-udp-fec-allow-plain-fallback"]);
        Assert.Equal(0, tuned.ExitCode);
        Assert.Contains(
            "quic-udp-fec: enabled=true mode=both smallDatagramBytes=64 smallMaxPacketsPerSecond=50 tailMinLoss=0.01 maxBlockK=16 maxParityR=12 maxSymbolBytes=1000 blockFlushMs=7 targetResidual=0.005 maxOverheadRatio=1.1 reportIntervalMs=25 flowWindowBytes=524288 connectionWindowBytes=2097152 maxBlocksAhead=4 allowPlainFallback=true",
            tuned.StandardOutput, StringComparison.Ordinal);

        CliHarnessResult blockMode = await CliHarness.RunAsync(["check-config", "--config", path, "--quic-udp-fec-mode", "block"]);
        Assert.Equal(0, blockMode.ExitCode);
        Assert.Contains("quic-udp-fec: enabled=false mode=block", blockMode.StandardOutput, StringComparison.Ordinal);

        CliHarnessResult badFlowWindow = await CliHarness.RunAsync([
            "check-config", "--config", path, "--quic-udp-fec",
            "--quic-udp-fec-flow-window-bytes", "2097152", "--quic-udp-fec-connection-window-bytes", "1048576"]);
        Assert.Equal(1, badFlowWindow.ExitCode);
        Assert.Contains("cli.udp_fec_config_invalid", badFlowWindow.StandardError, StringComparison.Ordinal);
        Assert.Contains("$.quicStream.udpFec", badFlowWindow.StandardError, StringComparison.Ordinal);

        CliHarnessResult bothProfiles = await CliHarness.RunAsync(["check-config", "--config", path, "--quic-fec", "--quic-udp-fec"]);
        Assert.Equal(1, bothProfiles.ExitCode);
        Assert.Contains("cli.udp_fec_config_invalid", bothProfiles.StandardError, StringComparison.Ordinal);
        Assert.Contains("cannot be enabled together", bothProfiles.StandardError, StringComparison.Ordinal);
    }
}
