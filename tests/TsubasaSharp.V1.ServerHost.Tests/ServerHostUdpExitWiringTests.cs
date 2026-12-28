using System.Net;
using System.Reflection;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover.Certificates;
using TsubasaSharp.V1.Exit;
using TsubasaSharp.V1.Exit.Hosting;

namespace TsubasaSharp.V1.ServerHost.Tests;

public sealed class ServerHostUdpExitWiringTests
{
    private const int TcpAllowedPort = 18443;
    private const int UdpAllowedPort = 18444;
    private const int TcpOnlyPort = 18445;

    [Fact]
    public async Task Configured_http_lane_stays_tcp_only_unless_udp_exit_is_explicitly_opted_in()
    {
        using var workspace = new TestDirectory();
        string storeDirectory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(storeDirectory);

        await using (ServerHost tcpOnly = await CreateHostAsync(WithHttpLane(
            HostConfigJson.SelfSigned(port: 8443), storeDirectory, [TcpAllowedPort, TcpOnlyPort])))
        {
            var options = Assert.IsType<ServerHostHttpLaneOptions>(tcpOnly.Options.HttpLane);
            Assert.NotNull(options.Handler);
            var tcpOnlyHandler = Assert.IsType<TcpExitHttpLaneSessionHandler>(options.Handler!.Target);
            Assert.IsType<SocketTcpExitConnector>(tcpOnlyHandler.Connector);
        }

        await using ServerHost host = await CreateHostAsync(WithHttpLane(
            HostConfigJson.SelfSigned(port: 8443), storeDirectory, [TcpAllowedPort, TcpOnlyPort], [UdpAllowedPort]));
        var lane = Assert.IsType<ServerHostHttpLaneOptions>(host.Options.HttpLane);
        var composite = Assert.IsType<TcpUdpExitHttpLaneSessionHandler>(lane.Handler!.Target);
        Assert.IsType<SocketTcpExitConnector>(composite.TcpConnector);
        Assert.IsType<SocketUdpExitConnector>(composite.UdpConnector);

        var tcpPolicy = Assert.IsType<HttpLaneTcpExitAllowlistAuthorizer>(composite.TcpAuthorizer);
        var udpPolicy = Assert.IsType<HttpLaneUdpExitAllowlistAuthorizer>(composite.UdpAuthorizer);
        Assert.True(tcpPolicy.IsAllowed(IPAddress.Loopback, TcpAllowedPort));
        Assert.True(tcpPolicy.IsAllowed(IPAddress.Loopback, TcpOnlyPort));
        Assert.False(tcpPolicy.IsAllowed(IPAddress.Loopback, UdpAllowedPort));
        Assert.True(udpPolicy.IsAllowed(IPAddress.Loopback, UdpAllowedPort));
        Assert.False(udpPolicy.IsAllowed(IPAddress.Loopback, TcpAllowedPort));
        Assert.False(udpPolicy.IsAllowed(IPAddress.Loopback, TcpOnlyPort));
        Assert.False(udpPolicy.IsAllowed(IPAddress.Parse("192.0.2.1"), UdpAllowedPort));
    }

    [Fact]
    public async Task Configured_h3_stays_tcp_only_unless_udp_exit_is_explicitly_opted_in()
    {
        using var workspace = new TestDirectory();
        string storeDirectory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(storeDirectory);
        string edge = workspace.PathOf("h3-edge.exe");
        File.WriteAllText(edge, "synthetic placeholder, never executed by planning tests");

        await using (ServerHost tcpOnly = await CreateHostAsync(WithH3(
            HostConfigJson.SelfSigned(port: 8443), edge, storeDirectory, [TcpAllowedPort, TcpOnlyPort])))
        {
            Assert.True(tcpOnly.H3Enabled);
            Assert.False(tcpOnly.HttpLaneEnabled);
            var options = Assert.IsType<ServerHostH3Options>(tcpOnly.Options.H3);
            Assert.NotNull(options.Handler);
            Assert.IsType<TcpExitHttpLaneSessionHandler>(FindCaptured<TcpExitHttpLaneSessionHandler>(options.Handler!));
        }

        await using ServerHost host = await CreateHostAsync(WithH3(
            HostConfigJson.SelfSigned(port: 8443), edge, storeDirectory, [TcpAllowedPort, TcpOnlyPort], [UdpAllowedPort]));
        Assert.True(host.H3Enabled);
        var h3Options = Assert.IsType<ServerHostH3Options>(host.Options.H3);
        var composite = FindCaptured<TcpUdpExitHttpLaneSessionHandler>(h3Options.Handler!);
        Assert.IsType<SocketTcpExitConnector>(composite.TcpConnector);
        Assert.IsType<SocketUdpExitConnector>(composite.UdpConnector);

        var tcpPolicy = Assert.IsType<HttpLaneTcpExitAllowlistAuthorizer>(composite.TcpAuthorizer);
        var udpPolicy = Assert.IsType<HttpLaneUdpExitAllowlistAuthorizer>(composite.UdpAuthorizer);
        Assert.True(tcpPolicy.IsAllowed(IPAddress.Loopback, TcpAllowedPort));
        Assert.False(tcpPolicy.IsAllowed(IPAddress.Loopback, UdpAllowedPort));
        Assert.True(udpPolicy.IsAllowed(IPAddress.Loopback, UdpAllowedPort));
        Assert.False(udpPolicy.IsAllowed(IPAddress.Loopback, TcpOnlyPort));
        Assert.False(udpPolicy.IsAllowed(IPAddress.Parse("192.0.2.1"), UdpAllowedPort));
    }

    private static JsonArray CreateAllowRules(int[] ports)
    {
        var allowedPorts = new JsonArray();
        foreach (int port in ports)
            allowedPorts.Add(port);
        return new JsonArray(new JsonObject
        {
            ["cidr"] = "127.0.0.1/32",
            ["ports"] = allowedPorts,
        });
    }

    private static JsonObject WithHttpLane(JsonObject document, string storeDirectory, int[] tcpPorts, int[]? udpPorts = null)
    {
        document["httpLane"] = new JsonObject
        {
            ["path"] = "/api/stream",
            ["tokenStoreDirectory"] = storeDirectory,
            ["allow"] = CreateAllowRules(tcpPorts),
        };
        if (udpPorts is not null)
            document["httpLane"]!["udpExit"] = new JsonObject { ["allow"] = CreateAllowRules(udpPorts) };
        return document;
    }

    private static JsonObject WithH3(JsonObject document, string edgePath, string storeDirectory, int[] tcpPorts, int[]? udpPorts = null)
    {
        document["h3"] = new JsonObject
        {
            ["edgeExecutablePath"] = edgePath,
            ["listenerId"] = "primary",
            ["tokenStoreDirectory"] = storeDirectory,
            ["allow"] = CreateAllowRules(tcpPorts),
        };
        if (udpPorts is not null)
            document["h3"]!["udpExit"] = new JsonObject { ["allow"] = CreateAllowRules(udpPorts) };
        return document;
    }

    private static async Task<ServerHost> CreateHostAsync(JsonObject document)
    {
        var initial = await ScriptedCertificates.CreateSelfSignedAsync();
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var result = await ServerHost.CreateAsync(HostConfigJson.Parse(document), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        });
        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        Assert.Equal(1, provider.Calls);
        return Assert.IsType<ServerHost>(result.Host);
    }

    private static T FindCaptured<T>(Delegate handler) where T : class
    {
        object target = handler.Target ?? throw new InvalidOperationException("The configured H3 handler was not a capturing closure.");
        object? captured = target.GetType()
            .GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
            .Select(field => field.GetValue(target))
            .OfType<T>()
            .SingleOrDefault();
        return Assert.IsType<T>(captured);
    }
}
