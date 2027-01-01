using System.Text.Json.Nodes;
using Lingran.ClientHost.Tests;

namespace Lingran.Cli.Tests;

public sealed class StreamCoreCliTests
{
    private static JsonObject StreamCoreClientDocument()
    {
        JsonObject document = CliTestConfig.SingleNode();
        document["quicStream"] = new JsonObject { ["profile"] = "streamCoreV1" };
        return document;
    }

    [Fact]
    public async Task Check_config_streamcore_reports_the_explicit_carrier_without_quic_fec_lines()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(StreamCoreClientDocument());

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.StandardError);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("carrier: StreamCoreV1", result.StandardOutput);
        Assert.DoesNotContain("carrier: QUIC-STREAM/1", result.StandardOutput);
        Assert.DoesNotContain("quic-fec:", result.StandardOutput);
        Assert.DoesNotContain("quic-stream:", result.StandardOutput);
        Assert.DoesNotContain("secrets: resolved", result.StandardOutput);
    }

    [Fact]
    public async Task Check_secrets_composes_streamcore_v1_offline_with_explicit_trust_root_and_never_echoes_token()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        string path = directory.WriteConfig(StreamCoreClientDocument());
        string trustRoot = CliThinTestSupport.WriteTrustRoot(directory);

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.StandardError);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("carrier: StreamCoreV1", result.StandardOutput);
        Assert.Contains("secrets: resolved", result.StandardOutput);
        Assert.Contains("composition: accepted", result.StandardOutput);
        Assert.DoesNotContain("carrier: QUIC-STREAM/1", result.StandardOutput);
        Assert.DoesNotContain(token, result.AllOutput);
        Assert.DoesNotContain("quic-fec:", result.StandardOutput);
    }

    [Fact]
    public async Task Check_secrets_streamcore_requires_an_explicit_trust_root()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        string path = directory.WriteConfig(StreamCoreClientDocument());

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path, "--check-secrets"]);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("error: cli.trust_root_required", result.StandardError);
        Assert.Contains("streamCoreV1 profile requires --trust-root", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
        Assert.DoesNotContain(token, result.AllOutput);
    }

    [Fact]
    public async Task Check_secrets_streamcore_rejects_missing_credential()
    {
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);
        string path = directory.WriteConfig(StreamCoreClientDocument());
        string trustRoot = CliThinTestSupport.WriteTrustRoot(directory);

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("check-config: rejected", result.StandardError);
        Assert.DoesNotContain("secrets: resolved", result.StandardOutput);
    }

    [Fact]
    public async Task Check_config_streamcore_rejects_quic_fec_flags_fail_closed()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(StreamCoreClientDocument());

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path, "--quic-fec"]);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("cli.quic_fec_config_invalid", result.StandardError);
        Assert.Contains("not supported with the streamCoreV1 profile", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
    }

    [Fact]
    public async Task Check_secrets_streamcore_rejects_non_streamcore_fec_flag_even_with_trust_root()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        string path = directory.WriteConfig(StreamCoreClientDocument());
        string trustRoot = CliThinTestSupport.WriteTrustRoot(directory);

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot, "--quic-udp-fec"]);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("cli.quic_fec_config_invalid", result.StandardError);
        Assert.DoesNotContain("secrets: resolved", result.StandardOutput);
    }
}
