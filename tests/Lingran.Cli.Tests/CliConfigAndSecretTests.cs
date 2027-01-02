using System.Text.Json.Nodes;
using Lingran.ClientHost.Tests;

namespace Lingran.Cli.Tests;

public sealed class CliConfigAndSecretTests
{
    private static JsonObject WithFileCredential(string fileName, string selector = "failover")
    {
        JsonObject document = CliTestConfig.SingleNode(selector);
        JsonNode credential = document["nodes"]![0]!["credential"]!;
        credential["kind"] = "file";
        credential["name"] = fileName;
        return document;
    }

    [Fact]
    public async Task Check_config_accepts_minimal_config_without_resolving_secrets()
    {
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);
        string path = directory.WriteConfig(CliTestConfig.SingleNode());

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("local-proxy: 127.0.0.1:18080", result.StandardOutput);
        Assert.Contains("nodes: 1", result.StandardOutput);
        Assert.Contains("pools: 1", result.StandardOutput);
        Assert.Contains("default-pool: primary", result.StandardOutput);
        Assert.Equal("", result.StandardError);
        Assert.DoesNotContain(CliTestConfig.EnvironmentNameA, result.AllOutput);
    }

    [Fact]
    public async Task Check_config_accepts_every_supported_pool_selector()
    {
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);

        foreach (string selector in new[] { "auto", "smart", "manual", "failover", "loadBalance" })
        {
            string path = directory.WriteConfig(CliTestConfig.SingleNode(selector));
            CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);

            Assert.True(result.ExitCode == 0, "Selector " + selector + ": " + result.StandardError);
            Assert.Contains("check-config: accepted", result.StandardOutput);
            Assert.DoesNotContain("error:", result.StandardError);
        }
    }

    [Fact]
    public async Task Check_config_reports_an_auto_selector_policy_warning_without_failing()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(CliTestConfig.SingleNode("auto"));

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("warning: policy.UnknownLatencyOrderedLast [$.policy]", result.StandardError);
        Assert.DoesNotContain("error:", result.StandardError);
    }

    [Fact]
    public async Task Check_secrets_reports_a_missing_environment_credential_without_revealing_the_name()
    {
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);
        string path = directory.WriteConfig(CliTestConfig.SingleNode());
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: cli.secret_environment_missing [$.nodes[0].credential]", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
        Assert.DoesNotContain(CliTestConfig.EnvironmentNameA, result.AllOutput);
    }

    [Fact]
    public async Task Check_secrets_resolves_environment_and_validates_streamcore_composition()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        string path = directory.WriteConfig(CliTestConfig.SingleNode());
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("carrier: StreamCore → FastTCP raw → TLS-TCP fallback", result.StandardOutput);
        Assert.Contains("secrets: resolved", result.StandardOutput);
        Assert.Contains("composition: accepted", result.StandardOutput);
        Assert.DoesNotContain(token, result.AllOutput);
        Assert.DoesNotContain(CliTestConfig.EnvironmentNameA, result.AllOutput);
        Assert.DoesNotContain("error:", result.StandardError);
    }

    [Fact]
    public async Task Check_secrets_rejects_a_malformed_token_without_echoing_its_sentinel()
    {
        using var directory = new CliTempDirectory();
        string invalidToken = new('q', 42);
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, invalidToken);
        string path = directory.WriteConfig(CliTestConfig.SingleNode());
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: client_host.secret_invalid_format [$.nodes[0].credential]", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
        Assert.DoesNotContain(invalidToken, result.AllOutput);
    }

    [Fact]
    public async Task Check_config_with_two_nodes_resolves_both_and_reports_a_nonfirst_default_pool()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        using var environmentA = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        using var environmentB = new CliEnvironmentScope(CliTestConfig.EnvironmentNameB, token);
        JsonObject document = CliTestConfig.TwoNodes();
        document["policy"]!["defaultPool"] = "secondary";
        string path = directory.WriteConfig(document);
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("nodes: 2", result.StandardOutput);
        Assert.Contains("pools: 2", result.StandardOutput);
        Assert.Contains("default-pool: secondary", result.StandardOutput);
        Assert.Contains("secrets: resolved", result.StandardOutput);
        Assert.Contains("composition: accepted", result.StandardOutput);
        Assert.Contains("carrier: StreamCore → FastTCP raw → TLS-TCP fallback", result.StandardOutput);
        Assert.Contains("warning: cli.fasttcp_raw_skipped", result.StandardError, StringComparison.Ordinal);
        Assert.Contains("exactly one node", result.StandardError, StringComparison.Ordinal);
        Assert.DoesNotContain(token, result.AllOutput);
        Assert.DoesNotContain("error:", result.StandardError);
    }

    [Fact]
    public async Task Check_secrets_accepts_an_owner_only_file_secret_and_trims_line_endings()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        directory.WriteText("edge-a.token", token + "\r\n");
        JsonObject document = WithFileCredential("edge-a.token");
        string path = directory.WriteConfig(document);
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--secret-file-root", directory.Root, "--check-secrets", "--trust-root", trustRoot]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("secrets: resolved", result.StandardOutput);
        Assert.Contains("composition: accepted", result.StandardOutput);
        Assert.DoesNotContain(token, result.AllOutput);
    }

    [Fact]
    public async Task Check_secrets_file_requires_a_file_root_and_an_existing_root()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(WithFileCredential("edge-a.token"));
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);

        CliHarnessResult withoutRoot = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);
        Assert.Equal(1, withoutRoot.ExitCode);
        Assert.Contains("error: cli.secret_file_root_required [$.nodes[0].credential]", withoutRoot.StandardError);

        string missingRoot = Path.Combine(directory.Root, "missing-root");
        CliHarnessResult withMissingRoot = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--secret-file-root", missingRoot, "--check-secrets", "--trust-root", trustRoot]);
        Assert.Equal(1, withMissingRoot.ExitCode);
        Assert.Contains("error: cli.secret_file_root_invalid [$.nodes[0].credential]", withMissingRoot.StandardError);
    }

    [Fact]
    public async Task Check_secrets_file_rejects_missing_traversal_and_world_readable_files()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);

        string missingPath = directory.WriteConfig(WithFileCredential("missing.token"));
        CliHarnessResult missing = await CliHarness.RunAsync(
            ["check-config", "--config", missingPath, "--secret-file-root", directory.Root, "--check-secrets", "--trust-root", trustRoot]);
        Assert.Equal(1, missing.ExitCode);
        Assert.Contains("error: cli.secret_file_invalid [$.nodes[0].credential]", missing.StandardError);

        string vault = Path.Combine(directory.Root, "vault");
        Directory.CreateDirectory(vault);
        directory.WriteText("escape.token", token);
        string traversalPath = directory.WriteConfig(WithFileCredential("../escape.token"));
        CliHarnessResult traversal = await CliHarness.RunAsync(
            ["check-config", "--config", traversalPath, "--secret-file-root", vault, "--check-secrets", "--trust-root", trustRoot]);
        Assert.Equal(1, traversal.ExitCode);
        Assert.Contains("error: cli.secret_file_invalid [$.nodes[0].credential]", traversal.StandardError);
        Assert.DoesNotContain(token, traversal.AllOutput);

        string loosePath = directory.WriteText("edge-a.token", token);
        CliTestPermissions.MakeWorldReadable(loosePath);
        string looseConfigPath = directory.WriteConfig(WithFileCredential("edge-a.token"));
        CliHarnessResult loose = await CliHarness.RunAsync(
            ["check-config", "--config", looseConfigPath, "--secret-file-root", directory.Root, "--check-secrets", "--trust-root", trustRoot]);
        Assert.Equal(1, loose.ExitCode);
        Assert.Contains("error: cli.secret_file_invalid [$.nodes[0].credential]", loose.StandardError);
        Assert.DoesNotContain(token, loose.AllOutput);
    }

    [Fact]
    public async Task Check_config_rejects_unknown_rule_sets_before_any_secret_lookup()
    {
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);
        JsonObject document = CliTestConfig.SingleNode();
        document["policy"]!["ruleSetIds"] = new JsonArray("baseline");
        string path = directory.WriteConfig(document);

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets"]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: cli.policy_rule_set_unknown [$.policy.ruleSetIds[0]]", result.StandardError);
        Assert.DoesNotContain("cli.secret_", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
    }

    [Fact]
    public async Task Check_config_rejects_a_store_credential_kind()
    {
        using var directory = new CliTempDirectory();
        JsonObject document = CliTestConfig.SingleNode();
        document["nodes"]![0]!["credential"]!["kind"] = "store";
        string path = directory.WriteConfig(document);

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: cli.unsupported_capability [$.nodes[0].credential]", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
    }

    [Fact]
    public async Task Check_config_rejects_a_non_loopback_listener(
        )
    {
        using var directory = new CliTempDirectory();
        JsonObject document = CliTestConfig.SingleNode();
        document["localProxy"]!["bind"] = "0.0.0.0";
        string path = directory.WriteConfig(document);

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: config.local_proxy_bind_not_loopback [$.localProxy.bind]", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
    }

    [Fact]
    public async Task Check_config_reports_a_missing_credential_reference()
    {
        using var directory = new CliTempDirectory();
        JsonObject document = CliTestConfig.SingleNode();
        var node = document["nodes"]![0]!.AsObject();
        Assert.True(node.Remove("credential"));
        string path = directory.WriteConfig(document);

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: client_host.credential_reference_missing [$.nodes[0].credential]", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
    }

    [Fact]
    public async Task Unwired_lan_share_fails_closed_before_run_binds_while_tun_is_supported()
    {
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        JsonObject document = CliTestConfig.WithUnwiredFeatures(CliTestConfig.SingleNode(port: port));
        string path = directory.WriteConfig(document);

        CliHarnessResult check = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(1, check.ExitCode);
        Assert.Equal("", check.StandardOutput);
        Assert.Contains("error: client_host.unsupported_capability", check.StandardError);
        Assert.Equal(1, check.StandardError.Split("client_host.unsupported_capability").Length - 1);
        foreach (string diagnosticPath in new[]
                 {
                     "$.lanShare.enabled",
                 })
            Assert.Contains("[" + diagnosticPath + "]", check.StandardError);
        Assert.DoesNotContain("[$.tun]", check.StandardError);
        Assert.Contains("check-config: rejected", check.StandardError);
        Assert.DoesNotContain("$.systemProxy.enabled", check.StandardError);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        CliHarnessResult run = await CliHarness.RunAsync(["run", "--config", path], timeout.Token);

        Assert.Equal(1, run.ExitCode);
        Assert.Equal("", run.StandardOutput);
        Assert.Contains("error: client_host.unsupported_capability", run.StandardError);
        Assert.Contains("run: rejected", run.StandardError);
        Assert.DoesNotContain("run: starting", run.AllOutput);
        ClientHostTestData.AssertLoopbackPortAvailable(port);
    }

    [Fact]
    public async Task Run_reports_a_missing_secret_and_never_starts_the_listener()
    {
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);
        string path = directory.WriteConfig(CliTestConfig.SingleNode(port: port));
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        CliHarnessResult result = await CliHarness.RunAsync(["run", "--config", path, "--trust-root", trustRoot], timeout.Token);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: cli.secret_environment_missing [$.nodes[0].credential]", result.StandardError);
        Assert.Contains("run: rejected", result.StandardError);
        Assert.DoesNotContain("run: starting", result.AllOutput);
        ClientHostTestData.AssertLoopbackPortAvailable(port);
    }
}
