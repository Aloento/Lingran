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
        Assert.DoesNotContain("carrier: HTTP/3 exit", result.StandardOutput);
        Assert.DoesNotContain("quic-fec:", result.StandardOutput);
        Assert.DoesNotContain("http3-exit:", result.StandardOutput);
        Assert.DoesNotContain("secrets: resolved", result.StandardOutput);
    }

    [Fact]
    public async Task Check_secrets_composes_streamcore_v1_offline_with_explicit_trust_root_and_never_echoes_token()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        string path = directory.WriteConfig(StreamCoreClientDocument());
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("warning: cli.fasttcp_raw_skipped", result.StandardError, StringComparison.Ordinal);
        Assert.Contains("StreamCore/TLS-TCP", result.StandardError, StringComparison.Ordinal);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("carrier: StreamCoreV1", result.StandardOutput);
        Assert.Contains("secrets: resolved", result.StandardOutput);
        Assert.Contains("composition: accepted", result.StandardOutput);
        Assert.DoesNotContain("carrier: HTTP/3 exit", result.StandardOutput);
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
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);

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

        Assert.Equal(2, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: unknown option.", result.StandardError);
        Assert.Contains("Usage:", result.StandardError);
        Assert.DoesNotContain("check-config: rejected", result.AllOutput);
    }

    [Fact]
    public async Task Check_secrets_streamcore_rejects_non_streamcore_fec_flag_even_with_trust_root()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        string path = directory.WriteConfig(StreamCoreClientDocument());
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot, "--quic-udp-fec"]);

        Assert.Equal(2, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: unknown option.", result.StandardError);
        Assert.DoesNotContain("secrets: resolved", result.AllOutput);
    }

    [Fact]
    public async Task Check_config_streamcore_accepts_rate_control_flags_and_rejects_invalid_combinations()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(StreamCoreClientDocument());

        CliHarnessResult bbr = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--streamcore-rate-control", "bbr"]);
        Assert.Equal(0, bbr.ExitCode);
        Assert.Equal(string.Empty, bbr.StandardError);
        Assert.Contains("carrier: StreamCoreV1", bbr.StandardOutput);

        CliHarnessResult brutal = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--streamcore-rate-control", "brutal", "--streamcore-rate-mbps", "50"]);
        Assert.Equal(0, brutal.ExitCode);
        Assert.Equal(string.Empty, brutal.StandardError);
        Assert.Contains("carrier: StreamCoreV1", brutal.StandardOutput);

        CliHarnessResult offload = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--streamcore-udp-offload"]);
        Assert.Equal(0, offload.ExitCode);
        Assert.Equal(string.Empty, offload.StandardError);
        Assert.Contains("carrier: StreamCoreV1", offload.StandardOutput);

        CliHarnessResult duplicateOffload = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--streamcore-udp-offload", "--streamcore-udp-offload"]);
        Assert.Equal(2, duplicateOffload.ExitCode);
        Assert.Contains("--streamcore-udp-offload may be specified only once", duplicateOffload.StandardError);

        CliHarnessResult missingRate = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--streamcore-rate-control", "brutal"]);
        // Command-line usage violations exit 2 (same convention as other malformed flags); config semantic
        // validation failures above exit 1.
        Assert.Equal(2, missingRate.ExitCode);
        Assert.Contains("--streamcore-rate-control brutal requires --streamcore-rate-mbps", missingRate.StandardError);

        CliHarnessResult wrongRate = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--streamcore-rate-control", "bbr", "--streamcore-rate-mbps", "50"]);
        Assert.Equal(2, wrongRate.ExitCode);
        Assert.Contains("--streamcore-rate-mbps is valid only with --streamcore-rate-control brutal", wrongRate.StandardError);

        CliHarnessResult badMode = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--streamcore-rate-control", "fixed"]);
        Assert.Equal(2, badMode.ExitCode);
        Assert.Contains("--streamcore-rate-control must be fate, brutal or bbr", badMode.StandardError);
    }

    [Fact]
    public async Task Check_config_rejects_streamcore_rate_flags_for_non_streamcore_profile()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(CliTestConfig.SingleNode());
        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--streamcore-rate-control", "bbr"]);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("cli.streamcore_rate_config_invalid", result.StandardError);
        Assert.Contains("streamCoreV1", result.StandardError);

        CliHarnessResult offload = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--streamcore-udp-offload"]);
        Assert.Equal(1, offload.ExitCode);
        Assert.Contains("cli.streamcore_rate_config_invalid", offload.StandardError);
        Assert.Contains("streamCoreV1", offload.StandardError);
    }
}
