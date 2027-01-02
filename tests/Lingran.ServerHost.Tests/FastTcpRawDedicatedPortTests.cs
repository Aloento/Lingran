using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Lingran.Auth;

namespace Lingran.ServerHost.Tests;

public sealed class FastTcpRawDedicatedPortTests
{
    private static async Task<JsonObject> StreamCoreDocumentAsync(TestDirectory workspace, bool tcpFallback)
    {
        string store = workspace.PathOf("tokens");
        var service = new BearerTokenService(new JsonFileBearerTokenStore(store));
        using IssuedBearerToken issued = await service.IssueAsync("raw-port", TimeSpan.FromMinutes(5));
        JsonObject document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, "127.0.0.1", 4443, 443);
        document["quicStream"]!["profile"] = "streamCore";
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
    public async Task CheckConfig_AcceptsThreeTierRawDedicatedPortCoexistingWithTlsTcpListenerAndAutoBootstrap()
    {
        using var workspace = new TestDirectory();
        JsonObject document = await StreamCoreDocumentAsync(workspace, tcpFallback: true);
        string admissionEnv = "LINGRAN_RAW_PORT_TEST_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(admissionEnv, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        try
        {
            (int exit, string stdout, string stderr) = await CheckAsync(workspace, document,
                "--fasttcp-raw-windivert-dir", "C:\\windivert",
                "--fasttcp-raw-windivert-filter", "tcp and tcp.DstPort == 9443",
                "--fasttcp-raw-key-env", admissionEnv,
                "--fasttcp-raw-port", "9443");
            Assert.Equal(0, exit);
            Assert.Equal(string.Empty, stderr);
            Assert.Contains("check-config: accepted", stdout, StringComparison.Ordinal);
            Assert.Contains("fasttcp-bootstrap: targetPort=9443", stdout, StringComparison.Ordinal);
            Assert.Contains("fasttcp-raw: device=windivert", stdout, StringComparison.Ordinal);
            Assert.Contains("port=9443", stdout, StringComparison.Ordinal);
            Assert.DoesNotContain(admissionEnv, stdout + stderr, StringComparison.Ordinal);
        }
        finally { Environment.SetEnvironmentVariable(admissionEnv, null); }
    }

    [Fact]
    public async Task CheckConfig_RejectsThreeTierRawWithoutDistinctDedicatedPortAndMismatchedBootstrapTarget()
    {
        using var workspace = new TestDirectory();
        JsonObject document = await StreamCoreDocumentAsync(workspace, tcpFallback: true);
        string bootstrapEnv = "LINGRAN_RAW_PORT_BS_" + Guid.NewGuid().ToString("N");
        string admissionEnv = "LINGRAN_RAW_PORT_AD_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(bootstrapEnv, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        Environment.SetEnvironmentVariable(admissionEnv, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        try
        {
            string[] rawFlags = ["--fasttcp-raw-windivert-dir", "C:\\windivert", "--fasttcp-raw-windivert-filter", "tcp", "--fasttcp-raw-key-env", admissionEnv];
            // TLS-TCP fallback on the quicStream port requires an explicit dedicated raw port.
            (int exit, _, string stderr) = await CheckAsync(workspace, document, rawFlags);
            Assert.Equal(1, exit);
            Assert.Contains("requires an explicit fastTcpRaw.port distinct from quicStream.port", stderr, StringComparison.Ordinal);

            // The raw port may not collide with quicStream.port.
            (exit, _, stderr) = await CheckAsync(workspace, document, [.. rawFlags, "--fasttcp-raw-port", "4443"]);
            Assert.Equal(1, exit);
            Assert.Contains("must differ from quicStream.port", stderr, StringComparison.Ordinal);

            // An explicitly configured bootstrap target must follow the dedicated raw port, not quicStream.port.
            (exit, _, stderr) = await CheckAsync(workspace, document,
                [.. rawFlags, "--fasttcp-raw-port", "9443", "--fasttcp-bootstrap-port", "4443", "--fasttcp-bootstrap-key-env", bootstrapEnv]);
            Assert.Equal(1, exit);
            Assert.Contains("bootstrap target port must equal the raw FastTCP listen port", stderr, StringComparison.Ordinal);

            // Explicit bootstrap target on the dedicated raw port is accepted.
            (exit, string stdout, stderr) = await CheckAsync(workspace, document,
                [.. rawFlags, "--fasttcp-raw-port", "9443", "--fasttcp-bootstrap-port", "9443", "--fasttcp-bootstrap-key-env", bootstrapEnv]);
            Assert.Equal(0, exit);
            Assert.Equal(string.Empty, stderr);
            Assert.Contains("fasttcp-bootstrap: targetPort=9443", stdout, StringComparison.Ordinal);
            Assert.Contains("port=9443", stdout, StringComparison.Ordinal);

            (exit, _, stderr) = await CheckAsync(workspace, document, [.. rawFlags, "--fasttcp-raw-port", "70000"]);
            Assert.Equal(2, exit);
            Assert.Contains("TCP port in 1..65535", stderr, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(bootstrapEnv, null);
            Environment.SetEnvironmentVariable(admissionEnv, null);
        }
    }

    [Fact]
    public async Task CheckConfig_KeepsLegacyRawOnlyModeOnQuicStreamPortWhenDedicatedPortIsOmitted()
    {
        using var workspace = new TestDirectory();
        JsonObject document = await StreamCoreDocumentAsync(workspace, tcpFallback: false);
        string admissionEnv = "LINGRAN_RAW_LEGACY_TEST_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(admissionEnv, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        try
        {
            (int exit, string stdout, string stderr) = await CheckAsync(workspace, document,
                "--fasttcp-raw-windivert-dir", "C:\\windivert", "--fasttcp-raw-windivert-filter", "tcp",
                "--fasttcp-raw-key-env", admissionEnv);
            Assert.Equal(0, exit);
            Assert.Equal(string.Empty, stderr);
            Assert.Contains("fasttcp-bootstrap: targetPort=4443", stdout, StringComparison.Ordinal);
            Assert.Contains("fasttcp-raw: device=windivert", stdout, StringComparison.Ordinal);
            Assert.Contains("port=quicStream", stdout, StringComparison.Ordinal);
        }
        finally { Environment.SetEnvironmentVariable(admissionEnv, null); }
    }
}
