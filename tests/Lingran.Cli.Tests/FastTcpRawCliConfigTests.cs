using System.Text.Json.Nodes;
using Lingran.ClientHost.Tests;

namespace Lingran.Cli.Tests;

public sealed class FastTcpRawCliConfigTests
{
    private const string RawKeyEnv = "LINGRAN_RAW_CLI_CONFIG_TEST";

    private static JsonObject Document()
    {
        JsonObject document = CliTestConfig.SingleNode();
        document["quicStream"] = new JsonObject
        {
            ["profile"] = "streamCore",
            ["tcpFallback"] = false,
            ["fastTcpRaw"] = new JsonObject
            {
                ["coverBaseUri"] = "https://cover.example/",
                ["localAddress"] = "10.77.0.1",
                ["serverAddress"] = "10.77.0.2",
                ["linuxTunInterface"] = "tun0",
                ["winDivertDllPath"] = "C:/windivert",
                ["winDivertFilter"] = "tcp",
                ["admissionKeyEnv"] = RawKeyEnv,
            },
        };
        return document;
    }

    [Fact]
    public async Task Check_config_reports_raw_carrier_without_touching_device()
    {
        using var directory = new CliTempDirectory();
        string path = directory.WriteConfig(Document());
        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.StandardError);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("carrier: StreamCore over FastTCP raw packet carrier (explicit; no TLS-TCP fallback)", result.StandardOutput);
    }

    [Fact]
    public async Task Check_secrets_composes_raw_client_without_opening_device_and_never_echoes_keys()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        string admissionKey = Convert.ToBase64String(Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray());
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
    public async Task Check_secrets_rejects_unusable_raw_device_config_before_opening_it()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux()) return;
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        string admissionKey = Convert.ToBase64String(Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray());
        using var tokenEnv = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        using var keyEnv = new CliEnvironmentScope(RawKeyEnv, admissionKey);
        JsonObject document = Document();
        JsonObject raw = document["quicStream"]!["fastTcpRaw"]!.AsObject();
        raw.Remove("linuxTunInterface");
        raw.Remove("winDivertDllPath");
        raw.Remove("winDivertFilter");
        if (OperatingSystem.IsWindows())
        {
            // A wildcard local address cannot derive a narrow client WinDivert filter; composition must reject it
            // before any native supply or device is opened.
            raw["localAddress"] = "0.0.0.0";
        }
        else
        {
            raw["winDivertDllPath"] = "C:/windivert";
            raw["winDivertFilter"] = "tcp";
        }
        string path = directory.WriteConfig(document);
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);
        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("fasttcp.raw.client.device_invalid", result.StandardError);
        Assert.DoesNotContain("composition: accepted", result.StandardOutput);
        Assert.DoesNotContain(token, result.AllOutput);
        Assert.DoesNotContain(admissionKey, result.AllOutput);
    }

    [Fact]
    public async Task Check_secrets_accepts_windows_bundled_windivert_defaults_without_opening_device()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        string admissionKey = Convert.ToBase64String(Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray());
        using var tokenEnv = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        using var keyEnv = new CliEnvironmentScope(RawKeyEnv, admissionKey);
        JsonObject document = Document();
        JsonObject raw = document["quicStream"]!["fastTcpRaw"]!.AsObject();
        raw.Remove("linuxTunInterface");
        raw.Remove("winDivertDllPath");
        raw.Remove("winDivertFilter");
        string path = directory.WriteConfig(document);
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);
        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.StandardError);
        Assert.Contains("secrets: resolved", result.StandardOutput);
        Assert.Contains("composition: accepted", result.StandardOutput);
    }

    [Fact]
    public async Task Check_secrets_rejects_missing_or_short_raw_admission_key_fail_closed()
    {
        using var directory = new CliTempDirectory();
        string token = ClientHostTestData.CreateSyntheticToken();
        using var tokenEnv = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);
        string path = directory.WriteConfig(Document());
        using (new CliEnvironmentScope(RawKeyEnv, null))
        {
            CliHarnessResult missing = await CliHarness.RunAsync(
                ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);
            Assert.Equal(1, missing.ExitCode);
            Assert.Contains("cli.fasttcp_raw_admission_key_invalid", missing.StandardError);
            Assert.DoesNotContain("composition: accepted", missing.StandardOutput);
        }
        using (new CliEnvironmentScope(RawKeyEnv, "short"))
        {
            CliHarnessResult weak = await CliHarness.RunAsync(
                ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);
            Assert.Equal(1, weak.ExitCode);
            Assert.Contains("cli.fasttcp_raw_admission_key_invalid", weak.StandardError);
        }
    }
}
