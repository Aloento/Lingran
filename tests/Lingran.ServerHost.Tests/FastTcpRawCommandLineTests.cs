using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Xunit;

namespace Lingran.ServerHost.Tests;

public sealed class FastTcpRawCommandLineTests
{
    private static async Task<JsonObject> StreamCoreDocumentWithStoreAsync(TestDirectory workspace, bool tcpFallback = false, string profile = "streamCoreV1")
    {
        string store = workspace.PathOf("tokens");
        var service = new BearerTokenService(new JsonFileBearerTokenStore(store));
        using IssuedBearerToken issued = await service.IssueAsync("raw-cli", TimeSpan.FromMinutes(5));
        JsonObject document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, "127.0.0.1", 4443, 443);
        document["quicStream"]!["profile"] = profile;
        document["quicStream"]!["tcpFallback"] = tcpFallback;
        return document;
    }

    private static async Task<(int ExitCode, string StandardOutput, string StandardError)> CheckAsync(
        TestDirectory workspace, JsonObject document, params string[] extraArguments)
    {
        string path = HostConfigJson.Write(workspace, document);
        using var output = new StringWriter();
        using var error = new StringWriter();
        int exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path, .. extraArguments], output, error);
        return (exit, output.ToString(), error.ToString());
    }

    [Fact]
    public async Task CheckConfig_AcceptsExplicitRawFlags_WithoutOpeningTheNativeProviderOrEchoingKeys()
    {
        using var workspace = new TestDirectory();
        JsonObject document = await StreamCoreDocumentWithStoreAsync(workspace);
        string bootstrapEnv = "LINGRAN_RAW_CLI_BOOTSTRAP_" + Guid.NewGuid().ToString("N");
        string admissionEnv = "LINGRAN_RAW_CLI_ADMISSION_" + Guid.NewGuid().ToString("N");
        string bootstrapKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        string admissionKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        Environment.SetEnvironmentVariable(bootstrapEnv, bootstrapKey);
        Environment.SetEnvironmentVariable(admissionEnv, admissionKey);
        try
        {
            (int exit, string stdout, string stderr) = await CheckAsync(workspace, document,
                "--fasttcp-bootstrap-port", "4443", "--fasttcp-bootstrap-key-env", bootstrapEnv,
                "--fasttcp-raw-windivert-dir", "C:\\not-opened-by-check-config",
                "--fasttcp-raw-windivert-filter", "tcp and tcp.DstPort == 4443",
                "--fasttcp-raw-key-env", admissionEnv,
                "--fasttcp-raw-protocol-profile", "lossy-wan");
            Assert.Equal(0, exit);
            Assert.Equal(string.Empty, stderr);
            Assert.Contains("check-config: accepted", stdout, StringComparison.Ordinal);
            Assert.Contains("fasttcp-bootstrap: targetPort=4443", stdout, StringComparison.Ordinal);
            Assert.Contains("fasttcp-raw: device=windivert supply=operator-provided", stdout, StringComparison.Ordinal);
            Assert.Contains("cover=real-kestrel tls=TLS 1.3 recordLook=on", stdout, StringComparison.Ordinal);
            Assert.Contains("protocolProfile=lossy-wan", stdout, StringComparison.Ordinal);
            Assert.DoesNotContain(bootstrapEnv, stdout + stderr, StringComparison.Ordinal);
            Assert.DoesNotContain(admissionEnv, stdout + stderr, StringComparison.Ordinal);
            Assert.DoesNotContain(bootstrapKey, stdout + stderr, StringComparison.Ordinal);
            Assert.DoesNotContain(admissionKey, stdout + stderr, StringComparison.Ordinal);
            Assert.DoesNotContain("not-opened-by-check-config", stdout + stderr, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(bootstrapEnv, null);
            Environment.SetEnvironmentVariable(admissionEnv, null);
        }
    }

    [Fact]
    public async Task CheckConfig_AcceptsWindowsBundledWinDivertDefaults_WhenRawKeyIsConfigured()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var workspace = new TestDirectory();
        JsonObject document = await StreamCoreDocumentWithStoreAsync(workspace);
        string admissionEnv = "LINGRAN_RAW_CLI_BUNDLED_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(admissionEnv, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        try
        {
            (int exit, string stdout, string stderr) = await CheckAsync(workspace, document,
                "--fasttcp-raw-key-env", admissionEnv);
            Assert.Equal(0, exit);
            Assert.Equal(string.Empty, stderr);
            Assert.Contains("check-config: accepted", stdout, StringComparison.Ordinal);
            Assert.Contains("fasttcp-raw: device=windivert supply=bundled filter=auto", stdout, StringComparison.Ordinal);
            Assert.DoesNotContain(admissionEnv, stdout + stderr, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(admissionEnv, null);
        }
    }

    [Fact]
    public async Task CheckConfig_RejectsRawFlagCombinationsBeforeOpeningNativeIo()
    {
        using var workspace = new TestDirectory();
        JsonObject document = await StreamCoreDocumentWithStoreAsync(workspace);
        string bootstrapEnv = "LINGRAN_RAW_CLI_BOOTSTRAP_" + Guid.NewGuid().ToString("N");
        string admissionEnv = "LINGRAN_RAW_CLI_ADMISSION_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(bootstrapEnv, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        Environment.SetEnvironmentVariable(admissionEnv, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        try
        {
            // Default bootstrap is zero-configuration: raw flags alone auto-mount the bootstrap endpoint
            // on the real Cover front door with the configured quicStream bearer store and an in-process authority.
            (int exit, string autoOut, string autoErr) = await CheckAsync(workspace, document,
                "--fasttcp-raw-windivert-dir", "C:\\windivert", "--fasttcp-raw-windivert-filter", "tcp", "--fasttcp-raw-key-env", admissionEnv);
            Assert.Equal(0, exit);
            Assert.Equal(string.Empty, autoErr);
            Assert.Contains("check-config: accepted", autoOut, StringComparison.Ordinal);
            Assert.Contains("fasttcp-bootstrap: targetPort=4443", autoOut, StringComparison.Ordinal);
            Assert.Contains("bearerStore=configured auto=true", autoOut, StringComparison.Ordinal);
            Assert.DoesNotContain(bootstrapEnv, autoOut + autoErr, StringComparison.Ordinal);
            Assert.DoesNotContain(admissionEnv, autoOut + autoErr, StringComparison.Ordinal);

            (exit, _, string stderr) = await CheckAsync(workspace, document,
                "--fasttcp-bootstrap-port", "4443", "--fasttcp-bootstrap-key-env", bootstrapEnv,
                "--fasttcp-raw-linux-tun", "tun0", "--fasttcp-raw-windivert-dir", "C:\\windivert",
                "--fasttcp-raw-windivert-filter", "tcp", "--fasttcp-raw-key-env", admissionEnv);
            Assert.Equal(2, exit);
            Assert.Contains("mutually exclusive", stderr, StringComparison.Ordinal);

            (exit, _, string missingKeyEnv) = await CheckAsync(workspace, document,
                "--fasttcp-bootstrap-port", "4443", "--fasttcp-bootstrap-key-env", bootstrapEnv,
                "--fasttcp-raw-linux-tun", "tun0");
            Assert.Equal(2, exit);
            Assert.Contains("--fasttcp-raw-key-env", missingKeyEnv, StringComparison.Ordinal);

            Environment.SetEnvironmentVariable(admissionEnv, "not-a-key");
            (exit, _, stderr) = await CheckAsync(workspace, document,
                "--fasttcp-bootstrap-port", "4443", "--fasttcp-bootstrap-key-env", bootstrapEnv,
                "--fasttcp-raw-linux-tun", "tun0", "--fasttcp-raw-key-env", admissionEnv);
            Assert.Equal(2, exit);
            Assert.Contains("missing or is not a valid", stderr, StringComparison.Ordinal);
            Assert.DoesNotContain("not-a-key", stderr, StringComparison.Ordinal);

            Environment.SetEnvironmentVariable(admissionEnv, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
            (exit, _, stderr) = await CheckAsync(workspace, document,
                "--fasttcp-bootstrap-port", "4443", "--fasttcp-bootstrap-key-env", bootstrapEnv,
                "--fasttcp-raw-linux-tun", "tun0", "--fasttcp-raw-key-env", admissionEnv,
                "--fasttcp-raw-protocol-profile", "turbo");
            Assert.Equal(2, exit);
            Assert.Contains("--fasttcp-raw-protocol-profile must be default or lossy-wan", stderr, StringComparison.Ordinal);

            (exit, _, stderr) = await CheckAsync(workspace, document,
                "--fasttcp-bootstrap-port", "4443", "--fasttcp-bootstrap-key-env", bootstrapEnv,
                "--fasttcp-raw-protocol-profile", "lossy-wan");
            Assert.Equal(2, exit);
            Assert.Contains("--fasttcp-raw-* options require", stderr, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(bootstrapEnv, null);
            Environment.SetEnvironmentVariable(admissionEnv, null);
        }
    }

    [Fact]
    public async Task CheckConfig_RejectsRawWithNonStreamCoreProfile_OrTcpFallback_OrPortMismatch()
    {
        using var workspace = new TestDirectory();
        string bootstrapEnv = "LINGRAN_RAW_CLI_BOOTSTRAP_" + Guid.NewGuid().ToString("N");
        string admissionEnv = "LINGRAN_RAW_CLI_ADMISSION_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(bootstrapEnv, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        Environment.SetEnvironmentVariable(admissionEnv, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        try
        {
            string[] flags =
            [
                "--fasttcp-bootstrap-port", "4443", "--fasttcp-bootstrap-key-env", bootstrapEnv,
                "--fasttcp-raw-linux-tun", "tun0", "--fasttcp-raw-key-env", admissionEnv,
            ];
            JsonObject nonStreamCore = await StreamCoreDocumentWithStoreAsync(workspace, profile: "tlsTcpV1");
            (int exit, string stdout, string stderr) = await CheckAsync(workspace, nonStreamCore, flags);
            Assert.Equal(1, exit);
            Assert.Contains("check-config: rejected", stdout, StringComparison.Ordinal);
            Assert.Contains(HostErrorCodes.FastTcpRawOptionsInvalid, stderr, StringComparison.Ordinal);

            JsonObject fallback = await StreamCoreDocumentWithStoreAsync(workspace, tcpFallback: true);
            (exit, stdout, stderr) = await CheckAsync(workspace, fallback, flags);
            Assert.Equal(1, exit);
            Assert.Contains("tcpFallback=false", stderr, StringComparison.Ordinal);

            JsonObject wrongPort = await StreamCoreDocumentWithStoreAsync(workspace);
            wrongPort["quicStream"]!["port"] = 4444;
            (exit, stdout, stderr) = await CheckAsync(workspace, wrongPort, flags);
            Assert.Equal(1, exit);
            Assert.Contains(HostErrorCodes.FastTcpRawOptionsInvalid, stderr, StringComparison.Ordinal);

            JsonObject validPort = await StreamCoreDocumentWithStoreAsync(workspace);
            (exit, stdout, stderr) = await CheckAsync(workspace, validPort, [.. flags, "--fasttcp-raw-protocol-profile", "lossy-wan", "--streamcore-rate-control", "fate"]);
            Assert.Equal(1, exit);
            Assert.Contains("check-config: rejected", stdout, StringComparison.Ordinal);
            Assert.Contains(HostErrorCodes.FastTcpRawOptionsInvalid, stderr, StringComparison.Ordinal);
            Assert.Contains("lossyWan protocol profile selects BBR", stderr, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(bootstrapEnv, null);
            Environment.SetEnvironmentVariable(admissionEnv, null);
        }
    }
}
