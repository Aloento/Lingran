using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.Config;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;

namespace Lingran.ServerHost.Tests;

public sealed class FastTcpBootstrapFrontDoorHostTests
{
    private static async Task<(RawTlsConnection Tls, RawHttpResponse Response)> SendAsync(
        int port, SslProtocols protocol, string method, string path, string? bearer = null, string? body = null)
    {
        RawTlsConnection tls = await RawTlsConnection.ConnectAsync(port, HostConfigJson.Domain, protocol, "http/1.1");
        try
        {
            Dictionary<string, string>? headers = bearer is null ? null : new Dictionary<string, string> { ["Authorization"] = "Bearer " + bearer };
            await tls.SendRequestAsync(method, path, HostConfigJson.Domain, headers, body);
            RawHttpResponse response = await tls.ReadResponseAsync(method);
            return (tls, response);
        }
        catch
        {
            await tls.DisposeAsync();
            throw;
        }
    }

    [Fact]
    public async Task FrontDoor_Tls12CompatibilityFallback_StillServesCover_ButBootstrapIsRejectedByTransportPolicy()
    {
        int port = HostProcess.FindFreeLoopbackPort();
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned(port: port, bind: "127.0.0.1", mode: "welcome", brandName: "Cover Front Door Brand"));
        var store = new InMemoryBearerTokenStore();
        using IssuedBearerToken issued = await new BearerTokenService(store).IssueAsync("bootstrap-test-device", TimeSpan.FromMinutes(5));
        string bearer = issued.RevealSecret();
        var authority = new FakeTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        var options = new ServerHostOptions
        {
            AllowTls12Compatibility = true,
            FastTcpBootstrap = new ServerHostFastTcpBootstrapOptions { Authority = authority, TargetPort = 18443, BearerTokenStore = store, AllowTls12CompatibilityForTesting = true },
        };
        ServerHostCreateResult created = await ServerHost.CreateAsync(config, options);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using ServerHost host = created.Host!;
        await host.StartAsync();
        var (coverTls, cover) = await SendAsync(port, SslProtocols.Tls12, "GET", "/");
        await using (coverTls)
        {
            Assert.Equal(200, cover.StatusCode);
            Assert.Contains("Cover Front Door Brand", cover.BodyText, StringComparison.Ordinal);
        }
        var (bootstrapTls, bootstrap) = await SendAsync(port, SslProtocols.Tls12, "POST", "/api/fasttcp/bootstrap", bearer, "");
        await using (bootstrapTls)
        {
            Assert.Equal(403, bootstrap.StatusCode);
            Assert.Empty(bootstrap.Body);
        }
        Assert.Equal(0, authority.OutstandingTokenCount);
        await host.StopAsync();
    }

    [Tls13PlatformFact]
    public async Task FrontDoor_RealTls13_IssuesTokenForBearer_WhileCoverAndUnauthenticatedRequestsStayReal()
    {
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned(bind: "127.0.0.1", mode: "welcome", brandName: "TLS13 Front Door Brand"));
        var store = new InMemoryBearerTokenStore();
        using IssuedBearerToken issued = await new BearerTokenService(store).IssueAsync("bootstrap-test-device", TimeSpan.FromMinutes(5));
        string bearer = issued.RevealSecret();
        var authority = new FakeTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        var options = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            FastTcpBootstrap = new ServerHostFastTcpBootstrapOptions { Authority = authority, TargetPort = 18443, BearerTokenStore = store },
        };
        ServerHostCreateResult created = await ServerHost.CreateAsync(config, options);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using ServerHost host = created.Host!;
        await host.StartAsync();
        int port = host.BoundPort;
        var (coverTls, cover) = await SendAsync(port, SslProtocols.Tls13, "GET", "/");
        await using (coverTls)
        {
            Assert.True(coverTls.SslProtocol == SslProtocols.Tls13);
            Assert.Equal(200, cover.StatusCode);
            Assert.Contains("TLS13 Front Door Brand", cover.BodyText, StringComparison.Ordinal);
        }
        var (unknownTls, unknown) = await SendAsync(port, SslProtocols.Tls13, "POST", "/definitely-not-bootstrap", body: "");
        await using (unknownTls)
        {
            Assert.True(unknown.Body.Length > 0);
        }
        // Missing or wrong Bearer must be indistinguishable from any unregistered cover path (no 401 oracle).
        var (anonymousTls, anonymous) = await SendAsync(port, SslProtocols.Tls13, "POST", "/api/fasttcp/bootstrap", body: "");
        await using (anonymousTls)
        {
            Assert.Equal(unknown.StatusCode, anonymous.StatusCode);
            Assert.Equal(unknown.Body, anonymous.Body);
        }
        var (badBearerTls, badBearer) = await SendAsync(port, SslProtocols.Tls13, "POST", "/api/fasttcp/bootstrap", new string('A', 43), "");
        await using (badBearerTls)
        {
            Assert.Equal(unknown.StatusCode, badBearer.StatusCode);
            Assert.Equal(unknown.Body, badBearer.Body);
        }
        Assert.Equal(0, authority.OutstandingTokenCount);
        var (bootstrapTls, bootstrap) = await SendAsync(port, SslProtocols.Tls13, "POST", "/api/fasttcp/bootstrap", bearer, "");
        await using (bootstrapTls)
        {
            Assert.Equal(200, bootstrap.StatusCode);
            Assert.Contains("no-store", bootstrap.Header("Cache-Control"), StringComparison.OrdinalIgnoreCase);
            using JsonDocument document = JsonDocument.Parse(bootstrap.Body);
            string token = document.RootElement.GetProperty("token").GetString()!;
            Assert.Equal(18443, document.RootElement.GetProperty("targetPort").GetInt32());
            Assert.True(FakeTcpBootstrapWire.IsValidEncodedToken(token));
            Assert.Equal(FakeTcpBootstrapTokenRedeemStatus.Redeemed, authority.Redeem(token, IPAddress.Loopback, 18443));
            Assert.Equal(FakeTcpBootstrapTokenRedeemStatus.Replayed, authority.Redeem(token, IPAddress.Loopback, 18443));
        }
        await host.StopAsync();
    }

    [Tls13PlatformFact]
    public async Task FrontDoor_AutoMountedBootstrap_Tls13IssuesTokenForBearer_AndRejectsUnknownProbes()
    {
        using var directory = new TestDirectory();
        string storePath = directory.PathOf("tokens");
        var store = new JsonFileBearerTokenStore(storePath);
        using IssuedBearerToken issued = await new BearerTokenService(store).IssueAsync("auto-bootstrap-device", TimeSpan.FromMinutes(5));
        string bearer = issued.RevealSecret();
        int coverPort = HostProcess.FindFreeLoopbackPort();
        int rawPort = HostProcess.FindFreeLoopbackPort();
        int exitPort = HostProcess.FindFreeLoopbackPort();
        JsonObject document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: coverPort, bind: "127.0.0.1", mode: "welcome", brandName: "Auto Bootstrap Cover Brand"),
            storePath, "127.0.0.1", rawPort, exitPort);
        document["quicStream"]!["profile"] = "streamCoreV1";
        document["quicStream"]!["tcpFallback"] = false;
        ServerConfig config = HostConfigJson.Parse(document);
        var authority = new FakeTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        // No FastTcpBootstrap option: the plan must mount the bootstrap front door automatically using the
        // quicStream bearer store and bind the issued token to quicStream.port.
        var options = new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            FastTcpRaw = new ServerHostFastTcpRawOptions
            {
                Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => throw new InvalidOperationException("raw device must not open during cover front-door test") },
                AdmissionKey = RandomNumberGenerator.GetBytes(32),
                Authority = authority,
            },
        };
        ServerHostCreateResult created = await ServerHost.CreateAsync(config, options);
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using ServerHost host = created.Host!;
        ServerHostFastTcpBootstrapOptions autoBootstrap = Assert.IsType<ServerHostFastTcpBootstrapOptions>(host.Options.FastTcpBootstrap);
        Assert.Same(authority, autoBootstrap.Authority);
        Assert.Equal(rawPort, autoBootstrap.TargetPort);
        Assert.Equal("/api/fasttcp/bootstrap", autoBootstrap.Path);
        Assert.NotNull(autoBootstrap.BearerTokenStore);
        await host.StartAsync();
        var (coverTls, cover) = await SendAsync(coverPort, SslProtocols.Tls13, "GET", "/");
        await using (coverTls)
        {
            Assert.Equal(200, cover.StatusCode);
            Assert.Contains("Auto Bootstrap Cover Brand", cover.BodyText, StringComparison.Ordinal);
        }
        var (unknownTls, unknown) = await SendAsync(coverPort, SslProtocols.Tls13, "POST", "/definitely-not-bootstrap", body: "");
        await using (unknownTls)
        {
            Assert.True(unknown.Body.Length > 0);
        }
        // Unauthenticated bootstrap probes receive the same cover response as an unknown path; no 401 oracle.
        var (anonymousTls, anonymous) = await SendAsync(coverPort, SslProtocols.Tls13, "POST", "/api/fasttcp/bootstrap", body: "");
        await using (anonymousTls)
        {
            Assert.Equal(unknown.StatusCode, anonymous.StatusCode);
            Assert.Equal(unknown.Body, anonymous.Body);
        }
        var (badBearerTls, badBearer) = await SendAsync(coverPort, SslProtocols.Tls13, "POST", "/api/fasttcp/bootstrap", new string('A', 43), "");
        await using (badBearerTls)
        {
            Assert.Equal(unknown.StatusCode, badBearer.StatusCode);
            Assert.Equal(unknown.Body, badBearer.Body);
        }
        Assert.Equal(0, authority.OutstandingTokenCount);
        var (wrongMethodTls, wrongMethod) = await SendAsync(coverPort, SslProtocols.Tls13, "GET", "/api/fasttcp/bootstrap", bearer);
        await using (wrongMethodTls)
        {
            Assert.Equal(405, wrongMethod.StatusCode);
            Assert.Empty(wrongMethod.Body);
        }
        var (bootstrapTls, bootstrap) = await SendAsync(coverPort, SslProtocols.Tls13, "POST", "/api/fasttcp/bootstrap", bearer, "");
        await using (bootstrapTls)
        {
            Assert.Equal(200, bootstrap.StatusCode);
            using JsonDocument response = JsonDocument.Parse(bootstrap.Body);
            string token = response.RootElement.GetProperty("token").GetString()!;
            Assert.Equal(rawPort, response.RootElement.GetProperty("targetPort").GetInt32());
            Assert.Equal(FakeTcpBootstrapTokenRedeemStatus.Redeemed, authority.Redeem(token, IPAddress.Loopback, rawPort));
            Assert.Equal(FakeTcpBootstrapTokenRedeemStatus.Replayed, authority.Redeem(token, IPAddress.Loopback, rawPort));
        }
        await host.StopAsync();
    }

    [Fact]
    public async Task CheckConfig_FastTcpBootstrapCliFlags_FromEnvKeyAndSharedStore_AreAcceptedAndRedacted()
    {
        using var directory = new TestDirectory();
        string configPath = HostConfigJson.Write(directory, HostConfigJson.SelfSigned(port: 18443));
        string envName = "LINGRAN_TEST_BOOTSTRAP_KEY_" + Guid.NewGuid().ToString("N");
        string keyText = "hex:" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        Environment.SetEnvironmentVariable(envName, keyText);
        try
        {
            using var output = new StringWriter();
            using var error = new StringWriter();
            int exit = await ServerHostCommandLine.RunAsync([
                "check-config", "--config", configPath, "--ephemeral-ports-for-testing",
                "--fasttcp-bootstrap-port", "18443",
                "--fasttcp-bootstrap-key-env", envName,
                "--fasttcp-bootstrap-token-store", Path.Combine(directory.Root, "bearer-store"),
            ], output, error);
            Assert.Equal(0, exit);
            Assert.Equal(string.Empty, error.ToString());
            Assert.Contains("check-config: accepted", output.ToString(), StringComparison.Ordinal);
            Assert.Contains("fasttcp-bootstrap: targetPort=18443", output.ToString(), StringComparison.Ordinal);
            Assert.Contains("tls=TLS 1.3", output.ToString(), StringComparison.Ordinal);
            Assert.Contains("bearerStore=shared", output.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain(keyText, output.ToString(), StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(envName, output.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain(keyText, error.ToString(), StringComparison.OrdinalIgnoreCase);
            Assert.True(Directory.Exists(Path.Combine(directory.Root, "bearer-store")));
        }
        finally
        {
            Environment.SetEnvironmentVariable(envName, null);
        }
    }

    [Fact]
    public async Task CheckConfig_FastTcpBootstrapFlags_RejectTls12MissingOrShortKeysAndOrphanFlags()
    {
        using var directory = new TestDirectory();
        string configPath = HostConfigJson.Write(directory, HostConfigJson.SelfSigned(port: 18443));
        string envName = "LINGRAN_TEST_BOOTSTRAP_KEY_" + Guid.NewGuid().ToString("N");
        string shortKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        Environment.SetEnvironmentVariable(envName, "hex:" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        try
        {
            async Task<(int Exit, string Out, string Err)> RunAsync(params string[] arguments)
            {
                using var output = new StringWriter();
                using var error = new StringWriter();
                int exit = await ServerHostCommandLine.RunAsync(arguments, output, error);
                return (exit, output.ToString(), error.ToString());
            }
            var tls12 = await RunAsync("check-config", "--config", configPath, "--tls12-compatibility",
                "--fasttcp-bootstrap-port", "18443", "--fasttcp-bootstrap-key-env", envName);
            Assert.Equal(2, tls12.Exit);
            Assert.Equal(string.Empty, tls12.Out);
            Assert.Contains("TLS 1.3-only", tls12.Err, StringComparison.Ordinal);
            Environment.SetEnvironmentVariable(envName, shortKey);
            var shortKeyResult = await RunAsync("check-config", "--config", configPath,
                "--fasttcp-bootstrap-port", "18443", "--fasttcp-bootstrap-key-env", envName);
            Assert.Equal(2, shortKeyResult.Exit);
            Assert.Equal(string.Empty, shortKeyResult.Out);
            Assert.Contains("at least 32 bytes", shortKeyResult.Err, StringComparison.Ordinal);
            Assert.DoesNotContain(shortKey, shortKeyResult.Err, StringComparison.Ordinal);
            var missingEnv = await RunAsync("check-config", "--config", configPath,
                "--fasttcp-bootstrap-port", "18443", "--fasttcp-bootstrap-key-env", envName + "_missing");
            Assert.Equal(2, missingEnv.Exit);
            Assert.Contains("environment variable", missingEnv.Err, StringComparison.OrdinalIgnoreCase);
            var missingKey = await RunAsync("check-config", "--config", configPath, "--fasttcp-bootstrap-port", "18443");
            Assert.Equal(2, missingKey.Exit);
            Assert.Contains("--fasttcp-bootstrap-key-env", missingKey.Err, StringComparison.Ordinal);
            var orphan = await RunAsync("check-config", "--config", configPath, "--fasttcp-bootstrap-key-env", envName);
            Assert.Equal(2, orphan.Exit);
            Assert.Contains("require --fasttcp-bootstrap-port", orphan.Err, StringComparison.Ordinal);
            var badPort = await RunAsync("check-config", "--config", configPath, "--fasttcp-bootstrap-port", "70000", "--fasttcp-bootstrap-key-env", envName);
            Assert.Equal(2, badPort.Exit);
            Assert.Contains("1..65535", badPort.Err, StringComparison.Ordinal);
        }
        finally
        {
            Environment.SetEnvironmentVariable(envName, null);
        }
    }
}