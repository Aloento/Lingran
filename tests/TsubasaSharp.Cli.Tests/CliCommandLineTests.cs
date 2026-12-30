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
    public async Task Cancelled_secret_check_propagates_the_cancellation()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(CliTestConfig.SingleNode());
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            CliHarness.RunAsync(["check-config", "--config", path, "--check-secrets"], cancellation.Token));
    }
}
