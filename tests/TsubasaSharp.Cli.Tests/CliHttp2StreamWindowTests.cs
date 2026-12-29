using TsubasaSharp.ClientHost.Tests;

namespace TsubasaSharp.Cli.Tests;

public sealed class CliHttp2StreamWindowTests
{
    private const string OptInValue = "33554432";
    private const string Sentinel = "operator-ceiling-sentinel";

    private static string? CurrentCeiling() =>
        Environment.GetEnvironmentVariable(CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable);

    [Fact]
    public async Task Default_and_explicit_16_leave_the_operator_environment_untouched()
    {
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable, Sentinel);
        string path = directory.WriteConfig(CliTestConfig.SingleNode());
        string[][] cases =
        [
            ["check-config", "--config", path],
            ["check-config", "--config", path, "--http2-stream-window-mib", "16"],
        ];

        foreach (string[] args in cases)
        {
            string? atEntry = null;
            CliHarnessResult result = await CliHarness.RunAsync(
                args, onEntryEnvironmentPrepared: () => atEntry = CurrentCeiling());

            Assert.True(result.ExitCode == 0, string.Join(' ', args) + ": " + result.StandardError);
            Assert.Contains("check-config: accepted", result.StandardOutput);
            Assert.Equal(Sentinel, atEntry);
            Assert.Equal(Sentinel, CurrentCeiling());
        }
    }

    [Fact]
    public async Task Explicit_32_sets_the_runtime_ceiling_at_entry_and_restores_the_previous_value()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(CliTestConfig.SingleNode());
        string missing = directory.FilePath("missing-config.json");
        string[] args = ["check-config", "--config", path, "--http2-stream-window-mib", "32"];

        using (new CliEnvironmentScope(CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable, Sentinel))
        {
            string? atEntry = null;
            CliHarnessResult result = await CliHarness.RunAsync(
                args, onEntryEnvironmentPrepared: () => atEntry = CurrentCeiling());
            Assert.Equal(0, result.ExitCode);
            Assert.Equal(OptInValue, atEntry);
            Assert.Equal(Sentinel, CurrentCeiling());

            bool rejectedEntryReached = false;
            CliHarnessResult rejected = await CliHarness.RunAsync(
                ["check-config", "--config", missing, "--http2-stream-window-mib", "32"],
                onEntryEnvironmentPrepared: () => rejectedEntryReached = CurrentCeiling() == OptInValue);
            Assert.Equal(1, rejected.ExitCode);
            Assert.True(rejectedEntryReached);
            Assert.Equal(Sentinel, CurrentCeiling());
        }

        using (new CliEnvironmentScope(CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable, null))
        {
            string? atEntry = null;
            CliHarnessResult result = await CliHarness.RunAsync(
                args, onEntryEnvironmentPrepared: () => atEntry = CurrentCeiling());
            Assert.Equal(0, result.ExitCode);
            Assert.Equal(OptInValue, atEntry);
            Assert.Null(CurrentCeiling());
        }

        using (new CliEnvironmentScope(CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable, OptInValue))
        {
            string? atEntry = null;
            CliHarnessResult result = await CliHarness.RunAsync(
                args, onEntryEnvironmentPrepared: () => atEntry = CurrentCeiling());
            Assert.Equal(0, result.ExitCode);
            Assert.Equal(OptInValue, atEntry);
            Assert.Equal(OptInValue, CurrentCeiling());
        }
    }

    [Fact]
    public async Task Composition_receives_the_selected_window_and_never_mutates_the_environment()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        using var tokenScope = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        using var environment = new CliEnvironmentScope(CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable, Sentinel);
        string path = directory.WriteConfig(CliTestConfig.SingleNode());
        CliConfigLoadResult loaded = CliConfigLoader.LoadFile(path);
        Assert.True(loaded.IsValid);
        CliLoadedConfig config = loaded.Config!;
        CliPolicyBuild policy = CliPolicyBridge.Build(config.Plan);
        Assert.True(policy.IsValid, string.Join(" | ", policy.Errors));

        Assert.Equal(16, new CliOptions(CliCommandKind.CheckConfig, path, null, true, null).Http2StreamWindowMib);

        foreach ((int mib, int expectedBytes) in new[] { (16, 16 * 1024 * 1024), (32, 32 * 1024 * 1024) })
        {
            var options = new CliOptions(CliCommandKind.CheckConfig, path, null, true, null, Http2StreamWindowMib: mib);
            int? observed = null;
            var composition = await CliCommandLine.ComposeHostAsync(
                config.Plan, policy, options, observeLaneOptions: lane => observed = lane.InitialHttp2StreamWindowSize);
            try
            {
                Assert.NotNull(composition.Host);
                Assert.Equal(expectedBytes, observed);
                Assert.Equal(Sentinel, CurrentCeiling());
            }
            finally
            {
                if (composition.Host is not null)
                    await composition.Host.DisposeAsync();
            }
        }
    }

    [Theory]
    [InlineData("0")]
    [InlineData("17")]
    [InlineData("33")]
    [InlineData("64")]
    [InlineData("-1")]
    [InlineData("32MiB")]
    [InlineData("16.0")]
    [InlineData("33554432")]
    public async Task Invalid_window_value_exits_2_before_config_secrets_or_listener(string value)
    {
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable, Sentinel);
        string missingConfig = directory.FilePath("missing-config.json");

        foreach (string command in new[] { "check-config", "run" })
        {
            string[] args = command == "check-config"
                ? [command, "--config", missingConfig, "--check-secrets", "--http2-stream-window-mib", value]
                : [command, "--config", missingConfig, "--http2-stream-window-mib", value];
            bool entryReached = false;
            CliHarnessResult result = await CliHarness.RunAsync(
                args, onEntryEnvironmentPrepared: () => entryReached = true);

            Assert.True(result.ExitCode == 2, command + " / " + value + ": " + result.StandardError);
            Assert.Equal("", result.StandardOutput);
            Assert.Contains("error: --http2-stream-window-mib must be 16 or 32.", result.StandardError);
            Assert.Contains("Usage:", result.StandardError);
            Assert.False(entryReached);
            Assert.Equal(Sentinel, CurrentCeiling());
            Assert.DoesNotContain("client_host.config_file_unreadable", result.AllOutput);
            Assert.DoesNotContain("cli.secret_environment_missing", result.AllOutput);
            Assert.DoesNotContain("run: listening on", result.AllOutput);
        }
    }

    [Fact]
    public async Task Missing_duplicate_and_other_command_uses_are_usage_errors_without_environment_mutation()
    {
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable, Sentinel);
        string path = directory.WriteConfig(CliTestConfig.SingleNode());
        string facts = directory.FilePath("facts.json");
        string store = directory.FilePath("store");
        string appData = directory.FilePath("app-data");
        const string only = "error: --http2-stream-window-mib is supported only by check-config and run.";
        const string requires = "error: --http2-stream-window-mib requires 16 or 32.";
        const string once = "error: --http2-stream-window-mib may be specified only once.";
        var cases = new (string[] Args, string Expected)[]
        {
            (["check-config", "--config", path, "--http2-stream-window-mib"], requires),
            (["check-config", "--config", path, "--http2-stream-window-mib", "--check-secrets"], requires),
            (["check-config", "--config", path, "--http2-stream-window-mib", "16", "--http2-stream-window-mib", "32"], once),
            (["simulate-policy", "--config", path, "--facts", facts, "--http2-stream-window-mib", "32"], only),
            (["rule-sets-bootstrap", "--store", store, "--http2-stream-window-mib", "32"], only),
            (["system-proxy-restore", "--system-proxy-consent", "windows", "--system-proxy-app-data", appData, "--http2-stream-window-mib", "32"], only),
            (["system-proxy-recover", "--system-proxy-consent", "windows", "--system-proxy-app-data", appData, "--http2-stream-window-mib", "32"], only),
            (["network-tuning", "status", "--http2-stream-window-mib", "32"], only),
            (["network-tuning", "apply", "--consent", "--http2-stream-window-mib", "32"], only),
            (["network-tuning", "restore", "--consent", "--http2-stream-window-mib", "32"], only),
        };

        foreach ((string[] args, string expected) in cases)
        {
            bool entryReached = false;
            CliHarnessResult result = await CliHarness.RunAsync(
                args, onEntryEnvironmentPrepared: () => entryReached = true);

            Assert.True(result.ExitCode == 2, string.Join(' ', args) + ": " + result.StandardError);
            Assert.Equal("", result.StandardOutput);
            Assert.Contains(expected, result.StandardError);
            Assert.Contains("Usage:", result.StandardError);
            Assert.False(entryReached);
            Assert.Equal(Sentinel, CurrentCeiling());
        }
    }

    [Theory]
    [InlineData("help")]
    [InlineData("run --help")]
    [InlineData("check-config -h")]
    public async Task Help_documents_the_explicit_opt_in_and_its_process_scope(string commandLine)
    {
        using var environment = new CliEnvironmentScope(CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable, Sentinel);

        CliHarnessResult result = await CliHarness.RunAsync(commandLine.Split(' '));

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("--http2-stream-window-mib <16|32>", result.StandardOutput);
        Assert.Contains(CliHttp2StreamWindow.RuntimeCeilingEnvironmentVariable, result.StandardOutput);
        Assert.Contains("33554432", result.StandardOutput);
        Assert.Contains("check-config and run only", result.StandardOutput);
        Assert.Contains("never clamped", result.StandardOutput);
        Assert.Equal(Sentinel, CurrentCeiling());
    }
}
