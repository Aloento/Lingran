using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using TsubasaSharp.ClientHost;
using TsubasaSharp.ClientHost.Tests;

namespace TsubasaSharp.Cli.Tests;

public sealed class CliH3Tests
{
    [Fact]
    public async Task Http2_is_the_byte_identical_default_and_explicit_selection()
    {
        using var directory = new CliTempDirectory();
        string configPath = directory.WriteConfig(CliTestConfig.SingleNode());

        CliHarnessResult implicitResult = await CliHarness.RunAsync(["check-config", "--config", configPath]);
        CliHarnessResult explicitResult = await CliHarness.RunAsync(["check-config", "--config", configPath, "--carrier", "http2"]);

        Assert.Equal(0, implicitResult.ExitCode);
        Assert.Equal(0, explicitResult.ExitCode);
        Assert.Equal(implicitResult.StandardOutput, explicitResult.StandardOutput);
        Assert.Equal(implicitResult.StandardError, explicitResult.StandardError);
        Assert.Contains("check-config: accepted", implicitResult.StandardOutput);
        Assert.Contains("local-proxy: 127.0.0.1:18080", implicitResult.StandardOutput);
        Assert.DoesNotContain("carrier:", implicitResult.StandardOutput);
    }

    [Fact]
    public async Task H3_usage_options_fail_with_exit_two_before_loading_config_or_helper()
    {
        var cases = new (string[] Args, string Expected, string? Forbidden)[]
        {
            (["check-config", "--config", "client.json", "--carrier"], "--carrier requires a value: http2 or h3.", null),
            (["check-config", "--config", "client.json", "--carrier", "quic-sentinel-value"], "--carrier must be http2 or h3.", "quic-sentinel-value"),
            (["check-config", "--config", "client.json", "--carrier", "h3", "--carrier", "http2"], "--carrier may be specified only once.", null),
            (["check-config", "--config", "client.json", "--carrier", "http2", "--h3-helper", "/private/h3-helper-sentinel"], "HTTP/3 options require --carrier h3.", "/private/h3-helper-sentinel"),
            (["check-config", "--config", "client.json", "--carrier", "http2", "--h3-server-name", "h3-sni-sentinel"], "HTTP/3 options require --carrier h3.", "h3-sni-sentinel"),
            (["check-config", "--config", "client.json", "--h3-server-name", "h3-sni-sentinel"], "HTTP/3 options require --carrier h3.", "h3-sni-sentinel"),
            (["check-config", "--config", "client.json", "--carrier", "h3"], "--carrier h3 requires --h3-helper <file>.", null),
            (["check-config", "--config", "client.json", "--carrier", "h3", "--h3-helper", "/private/h3-helper-sentinel"], "--carrier h3 requires --trust-root <file>.", "/private/h3-helper-sentinel"),
            (["check-config", "--config", "client.json", "--carrier", "h3", "--h3-helper"], "--h3-helper requires a non-empty file path.", null),
            (["check-config", "--config", "client.json", "--carrier", "h3", "--h3-helper", "unused-helper", "--h3-server-name"], "--h3-server-name requires a non-empty server name.", "unused-helper"),
            (["check-config", "--config", "client.json", "--carrier", "h3", "--h3-helper", "/private/one-helper-sentinel", "--h3-helper", "/private/two-helper-sentinel"], "--h3-helper may be specified only once.", "/private/one-helper-sentinel"),
            (["check-config", "--config", "client.json", "--carrier", "h3", "--h3-helper", "unused-helper", "--h3-server-name", "one-h3-sni-sentinel", "--h3-server-name", "two-h3-sni-sentinel"], "--h3-server-name may be specified only once.", "one-h3-sni-sentinel"),
        };

        foreach ((string[] args, string expected, string? forbidden) in cases)
        {
            CliHarnessResult result = await CliHarness.RunAsync(args);

            Assert.True(result.ExitCode == 2, "Expected exit 2 for: " + string.Join(' ', args));
            Assert.Equal("", result.StandardOutput);
            Assert.StartsWith("error: ", result.StandardError);
            Assert.Contains("error: " + expected, result.StandardError);
            Assert.Contains("Usage:", result.StandardError);
            if (forbidden is not null)
                Assert.DoesNotContain(forbidden, result.AllOutput);
        }
    }

    [Fact]
    public async Task H3_helper_preflight_rejects_unusable_paths_before_reading_trust_roots()
    {
        using var directory = new CliTempDirectory();
        string configPath = directory.WriteConfig(CliTestConfig.SingleNode());
        string missingTrustRoot = directory.FilePath("h3-trust-root-must-not-be-read.pem");
        string nonExecutablePath = directory.WriteText(
            OperatingSystem.IsWindows() ? "h3-helper-not-exe-sentinel.txt" : "h3-helper-not-exec-sentinel",
            "not an executable");
        string relative = Path.Combine("h3-relative-helper-sentinel", "helper");
        var cases = new (string HelperPath, string ExpectedCode, string? Forbidden)[]
        {
            (relative, CliH3Preflight.HelperPathInvalidCode, "h3-relative-helper-sentinel"),
            (directory.FilePath("h3-missing-helper-sentinel"), CliH3Preflight.HelperNotFoundCode, "h3-missing-helper-sentinel"),
            (directory.Root, CliH3Preflight.HelperNotFileCode, null),
            (nonExecutablePath, CliH3Preflight.HelperNotExecutableCode, "h3-helper-not"),
        };

        foreach ((string helperPath, string expectedCode, string? forbidden) in cases)
        {
            CliHarnessResult result = await CliHarness.RunAsync([
                "check-config", "--config", configPath, "--carrier", "h3",
                "--h3-helper", helperPath, "--trust-root", missingTrustRoot,
            ]);

            Assert.True(result.ExitCode == 1, "Expected rejection for helper: " + helperPath);
            Assert.Equal("", result.StandardOutput);
            Assert.Contains("error: " + expectedCode + " [$]:", result.StandardError);
            Assert.Contains("check-config: rejected", result.StandardError);
            Assert.DoesNotContain("cli.trust_root_", result.StandardError);
            Assert.DoesNotContain(missingTrustRoot, result.AllOutput);
            if (forbidden is not null)
                Assert.DoesNotContain(forbidden, result.AllOutput);
        }
    }

    [Fact]
    public async Task H3_server_name_preflight_rejects_invalid_overrides_before_reading_trust_roots()
    {
        using var directory = new CliTempDirectory();
        string configPath = directory.WriteConfig(CliTestConfig.SingleNode());
        string helperPath = WriteH3Helper(directory);
        string missingTrustRoot = directory.FilePath("h3-trust-root-must-not-be-read.pem");
        string[] invalidNames =
        [
            "bad h3-sni-sentinel",
            "bad-h3-sni-sentinel/host",
            "bad-h3-sni-sentinel:443",
            "bad-h3-sni-sentinel[0]",
            new string('n', 254),
        ];

        foreach (string name in invalidNames)
        {
            CliHarnessResult result = await CliHarness.RunAsync([
                "check-config", "--config", configPath, "--carrier", "h3",
                "--h3-helper", helperPath, "--trust-root", missingTrustRoot, "--h3-server-name", name,
            ]);

            Assert.Equal(1, result.ExitCode);
            Assert.Equal("", result.StandardOutput);
            Assert.Contains("error: cli.h3_server_name_invalid [$]:", result.StandardError);
            Assert.Contains("check-config: rejected", result.StandardError);
            Assert.DoesNotContain("cli.trust_root_", result.StandardError);
            Assert.DoesNotContain("cli.h3_helper_", result.StandardError);
            Assert.DoesNotContain(name, result.AllOutput);
            Assert.DoesNotContain(missingTrustRoot, result.AllOutput);
        }
    }

    [Fact]
    public void Preflight_server_name_validation_applies_to_the_effective_node_name_and_override()
    {
        var node = new ClientHostNode(
            "edge-a", "Edge A", new Uri("https://edge-a.example.test/ts1"), "bad h3-node-sni-sentinel", null);
        var plan = new ClientHostPlan(
            new IPEndPoint(IPAddress.Loopback, 18080), [node], [], "primary", []);

        CliDiagnostic invalidNodeName = Assert.IsType<CliDiagnostic>(CliH3Preflight.ValidateServerName(plan, null));
        Assert.Equal(CliH3Preflight.ServerNameInvalidCode, invalidNodeName.Code);
        Assert.Equal("$.nodes[0]", invalidNodeName.Path);
        Assert.Equal("The effective HTTP/3 server name is not a valid DNS hostname or IPv4 literal.", invalidNodeName.Message);
        Assert.DoesNotContain("bad h3-node-sni-sentinel", invalidNodeName.Message);
        Assert.Null(CliH3Preflight.ValidateServerName(plan, "override.example.test"));

        CliDiagnostic invalidOverride = Assert.IsType<CliDiagnostic>(CliH3Preflight.ValidateServerName(plan, "override:bad"));
        Assert.Equal(CliH3Preflight.ServerNameInvalidCode, invalidOverride.Code);
        Assert.Equal("$", invalidOverride.Path);
        Assert.True(CliH3Preflight.IsValidServerName("127.0.0.1"));
        Assert.True(CliH3Preflight.IsValidServerName("override.example.test"));
        Assert.False(CliH3Preflight.IsValidServerName("bad:name"));
        Assert.False(CliH3Preflight.IsValidServerName(new string('n', 254)));
        Assert.False(CliH3Preflight.IsValidServerName(" "));
    }

    [Fact]
    public async Task H3_check_config_accepts_helper_override_and_trust_roots_without_resolving_secrets()
    {
        using var directory = new CliTempDirectory();
        using X509Certificate2 certificate = CreateCertificate("h3-cli-config-root");
        string trustRootPath = directory.WriteText("h3-trust-root.pem", certificate.ExportCertificatePem());
        string helperPath = WriteH3Helper(directory);
        string configPath = directory.WriteConfig(CliTestConfig.SingleNode());
        string overrideName = "sni-h3-config.example.test";
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);

        CliHarnessResult result = await CliHarness.RunAsync([
            "check-config", "--config", configPath, "--carrier", "h3",
            "--h3-helper", helperPath, "--trust-root", trustRootPath, "--h3-server-name", overrideName,
        ]);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal("", result.StandardError);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("carrier: h3", result.StandardOutput);
        Assert.DoesNotContain("secrets: resolved", result.StandardOutput);
        Assert.DoesNotContain("composition: accepted", result.StandardOutput);
        Assert.DoesNotContain(CliTestConfig.EnvironmentNameA, result.AllOutput);
        Assert.DoesNotContain(helperPath, result.AllOutput);
        Assert.DoesNotContain(trustRootPath, result.AllOutput);
        Assert.DoesNotContain(overrideName, result.AllOutput);
        Assert.DoesNotContain(directory.Root, result.AllOutput);
    }

    [Fact]
    public async Task H3_check_secrets_composes_the_real_h3_host_without_launching_the_helper_or_leaking_secrets()
    {
        using var directory = new CliTempDirectory();
        using X509Certificate2 certificate = CreateCertificate("h3-cli-composition-root");
        string trustRootPath = directory.WriteText("h3-trust-root.pem", certificate.ExportCertificatePem());
        string markerPath = directory.FilePath("h3-helper-launched.marker");
        string helperPath = WriteH3Helper(directory, markerPath);
        string configPath = directory.WriteConfig(CliTestConfig.SingleNode());
        string token = ClientHostTestData.CreateSyntheticToken();

        foreach (string? overrideName in new string?[] { null, "sni-h3-composition.example.test" })
        {
            using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
            string[] args =
            [
                "check-config", "--config", configPath, "--check-secrets", "--carrier", "h3",
                "--h3-helper", helperPath, "--trust-root", trustRootPath,
            ];
            if (overrideName is not null)
                args = [.. args, "--h3-server-name", overrideName];

            CliHarnessResult result = await CliHarness.RunAsync(args);

            Assert.True(result.ExitCode == 0, "H3 composition failed: " + result.StandardError);
            Assert.Equal("", result.StandardError);
            Assert.Contains("check-config: accepted", result.StandardOutput);
            Assert.Contains("carrier: h3", result.StandardOutput);
            Assert.Contains("secrets: resolved", result.StandardOutput);
            Assert.Contains("composition: accepted", result.StandardOutput);
            Assert.DoesNotContain(token, result.AllOutput);
            Assert.DoesNotContain(CliTestConfig.EnvironmentNameA, result.AllOutput);
            Assert.DoesNotContain(helperPath, result.AllOutput);
            Assert.DoesNotContain(trustRootPath, result.AllOutput);
            Assert.DoesNotContain(directory.Root, result.AllOutput);
            if (overrideName is not null)
                Assert.DoesNotContain(overrideName, result.AllOutput);
            Assert.False(File.Exists(markerPath), "The helper must not be launched during check-config composition.");
            Assert.Null(Environment.GetEnvironmentVariable(CliTestConfig.EnvironmentNameA));
        }
    }

    [Fact]
    public async Task H3_check_secrets_scrubs_environment_credentials_only_after_h2_selection_stays_compatible()
    {
        using var directory = new CliTempDirectory();
        using X509Certificate2 certificate = CreateCertificate("h3-cli-scrub-root");
        string trustRootPath = directory.WriteText("h3-trust-root.pem", certificate.ExportCertificatePem());
        string helperPath = WriteH3Helper(directory);
        string configPath = directory.WriteConfig(CliTestConfig.SingleNode());
        string token = ClientHostTestData.CreateSyntheticToken();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);

        string[] common =
        [
            "check-config", "--config", configPath, "--check-secrets",
            "--trust-root", trustRootPath,
        ];
        CliHarnessResult h2 = await CliHarness.RunAsync(common);
        Assert.True(h2.ExitCode == 0, h2.StandardError);
        Assert.Equal(token, Environment.GetEnvironmentVariable(CliTestConfig.EnvironmentNameA));

        CliHarnessResult h3 = await CliHarness.RunAsync(
            [.. common, "--carrier", "h3", "--h3-helper", helperPath]);
        Assert.True(h3.ExitCode == 0, h3.StandardError);
        Assert.Null(Environment.GetEnvironmentVariable(CliTestConfig.EnvironmentNameA));
    }

    [Fact]
    public async Task H3_check_secrets_uses_the_existing_secret_provider_and_does_not_launch_the_helper_when_missing()
    {
        using var directory = new CliTempDirectory();
        using X509Certificate2 certificate = CreateCertificate("h3-cli-secret-root");
        string trustRootPath = directory.WriteText("h3-trust-root.pem", certificate.ExportCertificatePem());
        string markerPath = directory.FilePath("h3-helper-launched.marker");
        string helperPath = WriteH3Helper(directory, markerPath);
        string configPath = directory.WriteConfig(CliTestConfig.SingleNode());
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);

        CliHarnessResult result = await CliHarness.RunAsync([
            "check-config", "--config", configPath, "--check-secrets", "--carrier", "h3",
            "--h3-helper", helperPath, "--trust-root", trustRootPath,
        ]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: cli.secret_environment_missing [$.nodes[0].credential]", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
        Assert.DoesNotContain("cli.h3_", result.StandardError);
        Assert.DoesNotContain(helperPath, result.AllOutput);
        Assert.False(File.Exists(markerPath), "The helper must not be launched before the credential exists.");
    }

    [Fact]
    public async Task H3_selection_does_not_bypass_invalid_rule_set_or_unwired_feature_gates()
    {
        using var directory = new CliTempDirectory();
        string missingHelper = directory.FilePath("h3-helper-missing-sentinel");
        string missingTrustRoot = directory.FilePath("h3-trust-root-missing-sentinel.pem");

        JsonObject withRuleSets = CliTestConfig.SingleNode();
        withRuleSets["policy"]!["ruleSetIds"] = new JsonArray("baseline");
        string ruleSetsPath = directory.WriteConfig(withRuleSets);
        CliHarnessResult ruleSets = await CliHarness.RunAsync([
            "check-config", "--config", ruleSetsPath, "--check-secrets", "--carrier", "h3",
            "--h3-helper", missingHelper, "--trust-root", missingTrustRoot,
        ]);

        Assert.Equal(1, ruleSets.ExitCode);
        Assert.Equal("", ruleSets.StandardOutput);
        Assert.Contains("error: cli.policy_rule_set_unknown [$.policy.ruleSetIds[0]]", ruleSets.StandardError);
        Assert.Contains("check-config: rejected", ruleSets.StandardError);
        Assert.DoesNotContain("cli.h3_", ruleSets.StandardError);
        Assert.DoesNotContain(missingHelper, ruleSets.AllOutput);

        JsonObject withUnwiredFeatures = CliTestConfig.WithUnwiredFeatures(CliTestConfig.SingleNode());
        string unwiredPath = directory.WriteConfig(withUnwiredFeatures);
        CliHarnessResult unwired = await CliHarness.RunAsync([
            "check-config", "--config", unwiredPath, "--carrier", "h3",
            "--h3-helper", missingHelper, "--trust-root", missingTrustRoot,
        ]);

        Assert.Equal(1, unwired.ExitCode);
        Assert.Equal("", unwired.StandardOutput);
        Assert.Contains("error: client_host.unsupported_capability", unwired.StandardError);
        Assert.Contains("check-config: rejected", unwired.StandardError);
        Assert.DoesNotContain("cli.h3_", unwired.StandardError);
        Assert.DoesNotContain(missingHelper, unwired.AllOutput);
    }

    [Fact]
    public async Task H3_check_config_validates_the_required_trust_root_before_secret_lookup()
    {
        using var directory = new CliTempDirectory();
        string helperPath = WriteH3Helper(directory);
        string configPath = directory.WriteConfig(CliTestConfig.SingleNode());
        string missingTrustRoot = directory.FilePath("missing-h3-trust-root.pem");
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);

        CliHarnessResult missing = await CliHarness.RunAsync([
            "check-config", "--config", configPath, "--check-secrets", "--carrier", "h3",
            "--h3-helper", helperPath, "--trust-root", missingTrustRoot,
        ]);
        Assert.Equal(1, missing.ExitCode);
        Assert.Equal("", missing.StandardOutput);
        Assert.Contains("error: cli.trust_root_unreadable [$]", missing.StandardError);
        Assert.Contains("check-config: rejected", missing.StandardError);
        Assert.DoesNotContain("cli.secret_", missing.StandardError);
        Assert.DoesNotContain(missingTrustRoot, missing.AllOutput);

        string invalidTrustRoot = directory.WriteText("invalid-h3-trust-root.pem", "not a certificate");
        CliHarnessResult invalid = await CliHarness.RunAsync([
            "check-config", "--config", configPath, "--check-secrets", "--carrier", "h3",
            "--h3-helper", helperPath, "--trust-root", invalidTrustRoot,
        ]);
        Assert.Equal(1, invalid.ExitCode);
        Assert.Equal("", invalid.StandardOutput);
        Assert.Contains("error: cli.trust_root_invalid [$]", invalid.StandardError);
        Assert.Contains("check-config: rejected", invalid.StandardError);
        Assert.DoesNotContain("cli.secret_", invalid.StandardError);
        Assert.DoesNotContain(invalidTrustRoot, invalid.AllOutput);
    }

    private static string WriteH3Helper(CliTempDirectory directory, string? markerPath = null)
    {
        if (OperatingSystem.IsWindows())
            return directory.WriteText("h3-helper.exe", "placeholder executable; the CLI must not launch it in these tests");

        string script = markerPath is null
            ? "#!/bin/sh\nexit 42\n"
            : "#!/bin/sh\nprintf launched > '" + markerPath.Replace("'", "'\\''") + "'\nexit 42\n";
        string path = directory.WriteText("h3-helper", script);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return path;
    }

    private static X509Certificate2 CreateCertificate(string commonName)
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + commonName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(7));
    }
}
