using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.ServerHost.Tests;

public sealed class ServerHostHttpLaneConfigurationTests
{
    private static JsonObject WithHttpLane(JsonObject document, string storeDirectory, string cidr = "127.0.0.1/32", params int[] ports)
    {
        var allow = new JsonArray();
        foreach (var port in ports.Length == 0 ? [443] : ports)
            allow.Add(new JsonObject { ["cidr"] = cidr, ["ports"] = new JsonArray { port } });
        document["httpLane"] = new JsonObject
        {
            ["path"] = "/api/stream",
            ["tokenStoreDirectory"] = storeDirectory,
            ["allow"] = allow,
        };
        return document;
    }

    private static string CreateStoreDirectory(TestDirectory workspace)
    {
        var directory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(directory);
        return directory;
    }

    private static StubCertificateMaterialProvider UnexpectedProvider()
        => new(_ => throw new InvalidOperationException("Certificate material must not be requested for invalid lane setup."));

    [Fact]
    public async Task Configured_lane_wires_real_exit_handler_and_store_without_options_lane()
    {
        using var workspace = new TestDirectory();
        var storeDirectory = CreateStoreDirectory(workspace);
        var config = HostConfigJson.Parse(WithHttpLane(HostConfigJson.SelfSigned(), storeDirectory, ports: [443]));
        var initial = await ScriptedCertificates.CreateSelfSignedAsync();
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        });

        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        Assert.Equal(1, provider.Calls);
        Assert.NotNull(result.Host);
        Assert.True(result.Host!.HttpLaneEnabled);
        Assert.NotNull(result.Host.HttpLaneSessions);
        await result.Host.DisposeAsync();
        Assert.True(source.Disposed);
    }

    [Fact]
    public async Task Configured_lane_with_missing_store_directory_fails_before_provider_and_does_not_create_it()
    {
        using var workspace = new TestDirectory();
        var missing = workspace.PathOf("does-not-exist");
        var config = HostConfigJson.Parse(WithHttpLane(HostConfigJson.SelfSigned(), missing));
        var provider = UnexpectedProvider();

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        });

        Assert.False(result.Succeeded);
        Assert.Null(result.Host);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.HttpLaneCredentialStoreUnavailable, diagnostic.Code);
        Assert.Equal("$.httpLane.tokenStoreDirectory", diagnostic.Path);
        Assert.Equal(0, provider.Calls);
        Assert.False(Directory.Exists(missing));
    }

    [Fact]
    public async Task Configured_lane_with_corrupt_store_fails_before_provider()
    {
        using var workspace = new TestDirectory();
        var storeDirectory = CreateStoreDirectory(workspace);
        File.WriteAllText(Path.Combine(storeDirectory, JsonFileBearerTokenStore.SnapshotFileName), "{not-json");
        var config = HostConfigJson.Parse(WithHttpLane(HostConfigJson.SelfSigned(), storeDirectory));
        var provider = UnexpectedProvider();

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        });

        Assert.False(result.Succeeded);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.HttpLaneCredentialStoreUnavailable, diagnostic.Code);
        Assert.Equal("$.httpLane.tokenStoreDirectory", diagnostic.Path);
        Assert.DoesNotContain(storeDirectory, diagnostic.Message, StringComparison.Ordinal);
        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task Invalid_configured_lane_does_not_bind_its_listener_port()
    {
        using var workspace = new TestDirectory();
        int port = HostProcess.FindFreeLoopbackPort();
        var config = HostConfigJson.Parse(WithHttpLane(HostConfigJson.SelfSigned(port: port), workspace.PathOf("missing-store")));
        var provider = UnexpectedProvider();

        var result = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            CertificateMaterialProvider = provider,
        });

        Assert.False(result.Succeeded);
        Assert.Null(result.Host);
        Assert.Equal(HostErrorCodes.HttpLaneCredentialStoreUnavailable, Assert.Single(result.Diagnostics).Code);
        Assert.Equal(0, provider.Calls);
        using var probe = new TcpListener(IPAddress.Loopback, port);
        probe.Start();
        probe.Stop();
    }

    [Fact]
    public async Task Configured_lane_keeps_tls12_conflict_and_rejects_two_lane_specifications_before_provider()
    {
        using var workspace = new TestDirectory();
        var storeDirectory = CreateStoreDirectory(workspace);
        var config = HostConfigJson.Parse(WithHttpLane(HostConfigJson.SelfSigned(), storeDirectory));

        var tls12Provider = UnexpectedProvider();
        var tls12 = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            AllowTls12Compatibility = true,
            CertificateMaterialProvider = tls12Provider,
        });
        Assert.False(tls12.Succeeded);
        var diagnostic = Assert.Single(tls12.Diagnostics);
        Assert.Equal(HostErrorCodes.HttpLaneTls12Conflict, diagnostic.Code);
        Assert.Equal("$.httpLane", diagnostic.Path);
        Assert.Equal(0, tls12Provider.Calls);

        var bothProvider = UnexpectedProvider();
        var both = await ServerHost.CreateAsync(config, new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = bothProvider,
            HttpLane = new ServerHostHttpLaneOptions
            {
                Handler = (_, _, _) => ValueTask.CompletedTask,
                BearerTokenStore = new InMemoryBearerTokenStore(),
            },
        });
        Assert.False(both.Succeeded);
        var conflict = Assert.Single(both.Diagnostics);
        Assert.Equal(HostErrorCodes.HttpLaneOptionsInvalid, conflict.Code);
        Assert.Equal("$.httpLane", conflict.Path);
        Assert.Equal(0, bothProvider.Calls);
    }

    [Fact]
    public async Task Baseline_cover_only_host_still_requires_no_token_store()
    {
        var config = HostConfigJson.Parse(HostConfigJson.SelfSigned());
        var result = await ServerHost.CreateAsync(config, new ServerHostOptions { UseEphemeralPortsForTesting = true });
        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        Assert.False(result.Host!.HttpLaneEnabled);
        Assert.Null(result.Host.HttpLaneSessions);
        await result.Host.DisposeAsync();
    }

    [Fact]
    public void Exit_allowlist_is_default_deny_exact_and_family_and_port_aware()
    {
        var authorizer = new HttpLaneTcpExitAllowlistAuthorizer(
        [
            new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [8443] },
            new HttpLaneAllowRuleConfig { Cidr = "10.1.0.0/16", Ports = [443, 8443] },
            new HttpLaneAllowRuleConfig { Cidr = "2001:db8::/32", Ports = [443] },
        ]);

        Assert.True(authorizer.IsAllowed(IPAddress.Parse("127.0.0.1"), 8443));
        Assert.False(authorizer.IsAllowed(IPAddress.Parse("127.0.0.2"), 8443));
        Assert.False(authorizer.IsAllowed(IPAddress.Parse("127.0.0.1"), 443));
        Assert.False(authorizer.IsAllowed(IPAddress.Parse("127.0.0.1"), 0));
        Assert.False(authorizer.IsAllowed(IPAddress.Parse("127.0.0.1"), 65536));
        Assert.True(authorizer.IsAllowed(IPAddress.Parse("10.1.2.3"), 443));
        Assert.True(authorizer.IsAllowed(IPAddress.Parse("10.1.255.255"), 8443));
        Assert.False(authorizer.IsAllowed(IPAddress.Parse("203.0.113.1"), 443));
        Assert.False(authorizer.IsAllowed(IPAddress.Parse("10.1.2.3"), 80));
        Assert.False(authorizer.IsAllowed(IPAddress.Parse("192.0.2.1"), 443));
        Assert.True(authorizer.IsAllowed(IPAddress.Parse("2001:db8:ffff::1"), 443));
        Assert.False(authorizer.IsAllowed(IPAddress.Parse("2001:db9::1"), 443));
        Assert.False(authorizer.IsAllowed(IPAddress.Parse("::1"), 443));
        Assert.False(authorizer.IsAllowed(IPAddress.Parse("::ffff:127.0.0.1"), 8443));

        var empty = new HttpLaneTcpExitAllowlistAuthorizer([]);
        Assert.False(empty.IsAllowed(IPAddress.Loopback, 443));
        Assert.False(empty.IsAllowed(IPAddress.IPv6Loopback, 443));
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.1/33")]
    [InlineData("not-an-address/24")]
    public void Exit_allowlist_rejects_invalid_or_zero_prefix(string cidr)
    {
        Assert.Throws<ArgumentException>(() => new HttpLaneTcpExitAllowlistAuthorizer(
            [new HttpLaneAllowRuleConfig { Cidr = cidr, Ports = [443] }]));
    }

    [Fact]
    public void Exit_allowlist_rejects_empty_or_out_of_range_ports()
    {
        Assert.Throws<ArgumentException>(() => new HttpLaneTcpExitAllowlistAuthorizer(
            [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [] }]));
        Assert.Throws<ArgumentException>(() => new HttpLaneTcpExitAllowlistAuthorizer(
            [new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [0] }]));
    }
}
