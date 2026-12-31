using System.Text.Json.Nodes;
using TsubasaSharp.Config;
using TsubasaSharp.ClientHost.Tests;

namespace TsubasaSharp.Cli.Tests;

public sealed class CliL3Tests
{
    private static JsonObject L3Document(string mode = "split", bool full = false)
    {
        JsonObject document = CliTestConfig.SingleNode();
        document["l3"] = new JsonObject
        {
            ["nodeId"] = "edge-a",
            ["port"] = 4433,
            ["capture"] = new JsonObject
            {
                ["mode"] = mode,
                ["routes"] = mode == "split" ? new JsonArray("10.0.0.0/8", "fd00::/8") : new JsonArray(),
            },
            ["requestedMtu"] = full ? 1500 : 1400,
        };
        return document;
    }

    private static string[] L3Args(string config, string stateDir, params string[] extra)
    {
        var args = new List<string> { "check-config", "--config", config, "--l3", "--l3-state-dir", stateDir };
        args.AddRange(extra);
        return [.. args];
    }

    [Fact]
    public async Task Check_config_accepts_explicit_l3_offline_without_starting_a_host()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(L3Document());
        string stateDir = directory.FilePath("l3-state");

        CliHarnessResult result = await CliHarness.RunAsync(L3Args(path, stateDir));

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("carrier: QUIC-L3/1", result.StandardOutput);
        Assert.Contains("l3: node=edge-a port=4433 capture=split routes=2 requestedMtu=1400", result.StandardOutput);
        Assert.Contains("l3-protection: dns_takeover=False dns_policy=system_untouched os_kill_switch=False fault_policy=blackhole_retain_tun_routes", result.StandardOutput);
        Assert.Equal("", result.StandardError);
        Assert.DoesNotContain(directory.Root, result.AllOutput);
    }

    [Fact]
    public async Task L3_config_requires_explicit_opt_in_and_flags_require_l3_config()
    {
        using var directory = new CliTempDirectory();
        string l3Path = directory.WriteText("l3.json", L3Document().ToJsonString());
        string plainPath = directory.WriteText("plain.json", CliTestConfig.SingleNode().ToJsonString());
        string stateDir = directory.FilePath("l3-state");

        CliHarnessResult omitted = await CliHarness.RunAsync(["check-config", "--config", l3Path]);
        Assert.Equal(1, omitted.ExitCode);
        Assert.Contains("error: cli.l3_opt_in_required [$.l3]", omitted.StandardError);
        Assert.Contains("check-config: rejected", omitted.StandardError);
        Assert.Equal("", omitted.StandardOutput);

        CliHarnessResult noConfig = await CliHarness.RunAsync(L3Args(plainPath, stateDir));
        Assert.Equal(1, noConfig.ExitCode);
        Assert.Contains("error: cli.l3_config_required [$.l3]", noConfig.StandardError);
        Assert.Equal("", noConfig.StandardOutput);

        CliHarnessResult optInPlain = await CliHarness.RunAsync(["check-config", "--config", plainPath]);
        Assert.Equal(0, optInPlain.ExitCode);
        Assert.DoesNotContain("QUIC-L3/1", optInPlain.StandardOutput);
    }

    [Theory]
    [InlineData(new[] { "check-config", "--config", "client.json", "--l3" }, "--l3 requires --l3-state-dir <directory>.")]
    [InlineData(new[] { "check-config", "--config", "client.json", "--l3-state-dir", "C:\\state" }, "--l3-state-dir requires --l3.")]
    [InlineData(new[] { "check-config", "--config", "client.json", "--l3", "--l3-state-dir", "C:\\state", "--l3" }, "--l3 may be specified only once.")]
    [InlineData(new[] { "check-config", "--config", "client.json", "--l3", "--l3-state-dir", "C:\\state", "--l3-state-dir", "D:\\other" }, "--l3-state-dir may be specified only once.")]
    [InlineData(new[] { "simulate-policy", "--config", "client.json", "--l3", "--l3-state-dir", "C:\\state" }, "unknown option.")]
    [InlineData(new[] { "run", "--config", "client.json", "--l3", "--l3-state-dir", "C:\\state", "--tun-adapter", "tun0", "--tun-state-dir", "C:\\tun" }, "--l3 cannot be combined with --tun-* options.")]
    public async Task L3_flag_usage_errors_exit_two(string[] args, string expected)
    {
        CliHarnessResult result = await CliHarness.RunAsync(args);

        Assert.Equal(2, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: " + expected, result.StandardError);
        Assert.Contains("Usage:", result.StandardError);
    }

    [Fact]
    public async Task Check_config_rejects_relative_or_root_l3_state_directory()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(L3Document());

        CliHarnessResult relative = await CliHarness.RunAsync(L3Args(path, "relative-state"));
        Assert.Equal(1, relative.ExitCode);
        Assert.Contains("error: cli.l3_invalid_state_directory [$.l3]", relative.StandardError);
        Assert.Equal("", relative.StandardOutput);

        string? root = Path.GetPathRoot(directory.Root);
        if (!string.IsNullOrEmpty(root))
        {
            CliHarnessResult rootResult = await CliHarness.RunAsync(L3Args(path, root));
            Assert.Equal(1, rootResult.ExitCode);
            Assert.Contains("error: cli.l3_invalid_state_directory [$.l3]", rootResult.StandardError);
        }
    }

    [Fact]
    public async Task Check_config_rejects_l3_conflicts_with_legacy_tun_and_custom_dns()
    {
        using var directory = new CliTempDirectory();
        string stateDir = directory.FilePath("l3-state");
        JsonObject withTun = L3Document();
        withTun["tun"] = JsonNode.Parse("""{ "mode": "split", "routes": ["10.0.0.0/8"] }""");
        CliHarnessResult tun = await CliHarness.RunAsync(L3Args(directory.WriteText("tun.json", withTun.ToJsonString()), stateDir));
        Assert.Equal(1, tun.ExitCode);
        Assert.Contains("error: config.l3_conflict [$.tun]", tun.StandardError);
        Assert.Equal("", tun.StandardOutput);

        JsonObject withDns = L3Document();
        CliTestConfig.WithLoopbackUdpDns(withDns, 5353);
        CliHarnessResult dns = await CliHarness.RunAsync(L3Args(directory.WriteText("dns.json", withDns.ToJsonString()), stateDir));
        Assert.Equal(1, dns.ExitCode);
        Assert.Contains("error: config.l3_conflict [$.dns]", dns.StandardError);
        Assert.Equal("", dns.StandardOutput);
    }

    [Fact]
    public async Task Check_secrets_l3_resolves_token_and_validates_offline_trust_root()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        string path = directory.WriteConfig(L3Document());
        string stateDir = directory.FilePath("l3-state");
        string trustRoot = CliThinTestSupport.WriteTrustRoot(directory);

        CliHarnessResult ok = await CliHarness.RunAsync(L3Args(path, stateDir, "--check-secrets", "--trust-root", trustRoot));
        Assert.True(ok.ExitCode == 0, ok.StandardError);
        Assert.Contains("secrets: resolved", ok.StandardOutput);
        Assert.Contains("composition: accepted", ok.StandardOutput);
        Assert.Contains("carrier: QUIC-L3/1", ok.StandardOutput);
        Assert.Equal("", ok.StandardError);
        Assert.DoesNotContain(token, ok.AllOutput);

        CliHarnessResult noTrust = await CliHarness.RunAsync(L3Args(path, stateDir, "--check-secrets"));
        Assert.Equal(1, noTrust.ExitCode);
        Assert.Contains("error: cli.l3_trust_root_required [$]", noTrust.StandardError);
        Assert.Equal("", noTrust.StandardOutput);
    }

    [Fact]
    public async Task Run_l3_gates_before_starting_any_host()
    {
        using var directory = new CliTempDirectory();
        string l3Path = directory.WriteText("l3.json", L3Document().ToJsonString());
        string plainPath = directory.WriteText("plain.json", CliTestConfig.SingleNode().ToJsonString());
        string stateDir = directory.FilePath("l3-state");
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, ClientHostTestData.CreateSyntheticToken());

        CliHarnessResult noOptIn = await CliHarness.RunAsync(["run", "--config", l3Path]);
        Assert.Equal(1, noOptIn.ExitCode);
        Assert.Contains("error: cli.l3_opt_in_required [$.l3]", noOptIn.StandardError);
        Assert.Equal("", noOptIn.StandardOutput);

        CliHarnessResult noConfig = await CliHarness.RunAsync(["run", "--config", plainPath, "--l3", "--l3-state-dir", stateDir]);
        Assert.Equal(1, noConfig.ExitCode);
        Assert.Contains("error: cli.l3_config_required [$.l3]", noConfig.StandardError);
        Assert.Equal("", noConfig.StandardOutput);

        CliHarnessResult noTrust = await CliHarness.RunAsync(["run", "--config", l3Path, "--l3", "--l3-state-dir", stateDir]);
        Assert.Equal(1, noTrust.ExitCode);
        Assert.Contains("error: cli.l3_trust_root_required [$]", noTrust.StandardError);
        Assert.Contains("run: rejected", noTrust.StandardError);
        Assert.Equal("", noTrust.StandardOutput);
    }
}
