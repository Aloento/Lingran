using System.Text.Json.Nodes;
using Lingran.ClientHost.Tests;

namespace Lingran.Cli.Tests;

public sealed class ThreeTierCliConfigTests
{
    private const string RawKeyEnv = "LINGRAN_THREE_TIER_CLI_CONFIG_TEST";

    private static JsonObject Document(bool threeTier = true, bool killSwitch = false, bool tcpFallback = true, int? serverPort = 9443)
    {
        JsonObject document = CliTestConfig.SingleNode();
        var raw = new JsonObject
        {
            ["coverBaseUri"] = "https://cover.example/",
            ["localAddress"] = "10.77.0.1",
            ["serverAddress"] = "10.77.0.2",
            ["linuxTunInterface"] = "tun0",
            ["winDivertDllPath"] = "C:/windivert",
            ["winDivertFilter"] = "tcp",
            ["admissionKeyEnv"] = RawKeyEnv,
        };
        if (serverPort is int port) raw["serverPort"] = port;
        var quic = new JsonObject
        {
            ["profile"] = "streamCoreV1",
            ["tcpFallback"] = tcpFallback,
            ["fastTcpRaw"] = raw,
        };
        if (threeTier) quic["fastTcpFallback"] = !killSwitch;
        document["quicStream"] = quic;
        return document;
    }

    private static (string Token, string AdmissionKey) Credentials() => (
        ClientHostTestData.CreateSyntheticToken(),
        Convert.ToBase64String(Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray()));

    [Fact]
    public async Task Check_config_reports_explicit_three_tier_carrier()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(Document());
        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.StandardError);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("carrier: StreamCoreV1 → FastTCP raw → T1/TLS-TCP fallback (explicit three-tier)", result.StandardOutput);
    }

    [Fact]
    public async Task Default_config_without_quic_stream_reports_the_three_tier_default()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(CliTestConfig.SingleNode());
        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.StandardError);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("carrier: StreamCoreV1 → FastTCP raw → T1/TLS-TCP fallback", result.StandardOutput);
    }

    [Fact]
    public async Task Check_secrets_composes_three_tier_without_opening_device_and_never_echoes_keys()
    {
        using var directory = new CliTempDirectory();
        var (token, admissionKey) = Credentials();
        using var tokenEnv = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        using var keyEnv = new CliEnvironmentScope(RawKeyEnv, admissionKey);
        string path = directory.WriteConfig(Document());
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);
        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.StandardError);
        Assert.Contains("secrets: resolved", result.StandardOutput);
        Assert.Contains("composition: accepted", result.StandardOutput);
        Assert.DoesNotContain(token, result.AllOutput);
        Assert.DoesNotContain(admissionKey, result.AllOutput);
        Assert.DoesNotContain(RawKeyEnv, result.AllOutput);
    }

    [Fact]
    public async Task Three_tier_missing_admission_key_skips_raw_and_composes_streamcore()
    {
        using var directory = new CliTempDirectory();
        var (token, _) = Credentials();
        using var tokenEnv = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        string path = directory.WriteConfig(Document());
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);
        using (new CliEnvironmentScope(RawKeyEnv, null))
        {
            CliHarnessResult missing = await CliHarness.RunAsync(
                ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);
            Assert.Equal(0, missing.ExitCode);
            Assert.Contains("warning: cli.fasttcp_raw_skipped", missing.StandardError);
            Assert.Contains("StreamCore/TLS-TCP", missing.StandardError);
            Assert.Contains("composition: accepted", missing.StandardOutput);
            Assert.DoesNotContain(token, missing.AllOutput);
        }
    }

    [Fact]
    public async Task Kill_switch_false_skips_the_raw_block_and_keeps_ordinary_streamcore_to_t1_composition()
    {
        using var directory = new CliTempDirectory();
        var (token, _) = Credentials();
        using var tokenEnv = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        // No admission key environment variable is set: the bypassed raw block must not be bound or decoded.
        string path = directory.WriteConfig(Document(threeTier: true, killSwitch: true, tcpFallback: true, serverPort: 9443));
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);
        using (new CliEnvironmentScope(RawKeyEnv, null))
        {
            CliHarnessResult result = await CliHarness.RunAsync(
                ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);
            Assert.Equal(0, result.ExitCode);
            Assert.Equal(string.Empty, result.StandardError);
            Assert.Contains("composition: accepted", result.StandardOutput);
            Assert.Contains("carrier: StreamCoreV1 + T1/TLS-TCP fallback (native UDP while StreamCore active)", result.StandardOutput);
        }
    }

    [Fact]
    public async Task Legacy_raw_only_config_without_fastTcpFallback_keeps_raw_only_carrier_text()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(Document(threeTier: false, tcpFallback: false, serverPort: null));
        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);
        Assert.Equal(0, result.ExitCode);
        Assert.Contains("carrier: StreamCoreV1 over FastTCP raw packet carrier (explicit; no T1 fallback)", result.StandardOutput);
    }

    [Fact]
    public async Task Three_tier_without_dedicated_server_port_derives_the_raw_port_and_is_accepted()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(Document(serverPort: null));
        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.StandardError);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("carrier: StreamCoreV1 → FastTCP raw → T1/TLS-TCP fallback (explicit three-tier)", result.StandardOutput);
    }
}
