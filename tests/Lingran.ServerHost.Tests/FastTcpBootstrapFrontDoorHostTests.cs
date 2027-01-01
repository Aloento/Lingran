using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using Lingran.Auth;
using Lingran.Config;
using Lingran.FastTcp.Appearance;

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
            FastTcpBootstrap = new ServerHostFastTcpBootstrapOptions { Authority = authority, TargetPort = 18443, BearerTokenStore = store },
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
        var (anonymousTls, anonymous) = await SendAsync(port, SslProtocols.Tls13, "POST", "/api/fasttcp/bootstrap", body: "");
        await using (anonymousTls)
        {
            Assert.Equal(401, anonymous.StatusCode);
            Assert.Empty(anonymous.Body);
        }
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
}
