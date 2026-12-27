using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Crypto;
using TsubasaSharp.Transport;
using TsubasaSharp.TunnelHost;

namespace TsubasaSharp.Protocol.Tests;

public sealed partial class CliServerProductTests
{
    [Fact]
    public void EndpointSpecs_OrderedMultiServerProfile_ValidatesAndRoundTrips()
    {
        Assert.True(EndpointSpecs.TryParseClientEndpoints("a.example:443,[2001:db8::1]:8443,127.0.0.1:9443", out EndpointSpec[] parsed, out _));
        Assert.Equal(new[] { new EndpointSpec("a.example", 443), new EndpointSpec("2001:db8::1", 8443), new EndpointSpec("127.0.0.1", 9443) }, parsed);
        Assert.False(EndpointSpecs.TryParseClientEndpoints("", out _, out _));
        Assert.False(EndpointSpecs.TryParseClientEndpoints("a:0", out _, out _));
        Assert.False(EndpointSpecs.TryParseClientEndpoints(string.Join(',', Enumerable.Repeat("a:443", 17)), out _, out _));
        Assert.Equal(1, OrderedEndpointFailover.FailoverOrder(3, 0)[0]);
        Assert.Equal(0, OrderedEndpointFailover.FailoverOrder(3, 2)[0]);
        Assert.Empty(OrderedEndpointFailover.RecoveryOrder(0));
        Assert.Equal(new[] { 0, 1 }, OrderedEndpointFailover.RecoveryOrder(2));

        ClientProfile profile = ClientProfile.Basic with
        {
            Name = "ordered-v1",
            Servers = new[] { new EndpointSpec("127.0.0.1", 443), new EndpointSpec("127.0.0.1", 8443) },
        };
        profile.Validate();
        Assert.Equal(2, profile.GetServerEndpoints().Count);
        ClientProfile mismatched = profile with { ServerHost = "other.example" };
        Assert.Throws<ClientProfileValidationException>(() => mismatched.Validate());
        using var dir = new TempDir();
        string path = Path.Combine(dir.Path, "ordered.json");
        new ProfileStore(path).Save(profile);
        ClientProfile loaded = new ProfileStore(path).Load();
        Assert.Equal(profile.Servers, loaded.Servers);
        Assert.Equal("127.0.0.1", loaded.ServerHost);
    }

    [Fact]
    public async Task ServerConfigV5_ListenRange_IsSerializedAndV4IsAccepted()
    {
        using var dir = new TempDir();
        string path = Path.Combine(dir.Path, "server.json");
        ServerConfigFile config = ServerConfigFile.Create("range-test", LatestTestPassword, "127.0.0.1", 443,
            new IPEndPoint(IPAddress.Loopback, 41000), fecGeneration: 16, fecRepairs: 2,
            listenPortEnd: 41002);
        Assert.Equal(new[] { 41000, 41001, 41002 }, config.ListenEndpoints.Select(endpoint => endpoint.Port));
        Assert.Equal("127.0.0.1:41000-41002", config.ListenText);
        await File.WriteAllTextAsync(path, config.Serialize());
        ServerConfigFile loaded = ServerConfigFile.Load(path);
        Assert.Equal(5, ServerConfigFile.Version);
        Assert.Equal(41002, loaded.ListenPortEnd);
        Assert.Equal(3, loaded.ListenEndpoints.Count);

        JsonObject legacy = JsonNode.Parse(config.Serialize())!.AsObject();
        legacy["version"] = 4;
        legacy["listen"]!.AsObject().Remove("portEnd");
        await File.WriteAllTextAsync(path, legacy.ToJsonString());
        ServerConfigFile upgraded = ServerConfigFile.Load(path);
        Assert.Equal(41000, upgraded.ListenPort);
        Assert.Equal(41000, upgraded.ListenPortEnd);
        Assert.Single(upgraded.ListenEndpoints);
        using (JsonDocument parsed = JsonDocument.Parse(upgraded.Serialize()))
            Assert.Equal(5, parsed.RootElement.GetProperty("version").GetInt32());

        JsonObject missingEnd = JsonNode.Parse(config.Serialize())!.AsObject();
        missingEnd["listen"]!.AsObject().Remove("portEnd");
        await File.WriteAllTextAsync(path, missingEnd.ToJsonString());
        Assert.Equal("E_SERVER_CONFIG_INVALID", Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path)).Code);

        Assert.Equal(new[] { 42000, 42001 }, ServerConfigFile.ParseListenEndpoints("127.0.0.1:42000-42001").Select(endpoint => endpoint.Port));
        Assert.Throws<CliOperationException>(() => ServerConfigFile.ParseListenEndpoints("127.0.0.1:42002-42000"));
        Assert.Throws<CliOperationException>(() => ServerConfigFile.ParseListenEndpoints("127.0.0.1:42000-43025"));
        Assert.Throws<CliOperationException>(() => ServerConfigFile.Create("range-test", LatestTestPassword, "127.0.0.1", 443,
            new IPEndPoint(IPAddress.Loopback, 41002), listenPortEnd: 41000));
    }

    [Fact]
    public async Task TunServerList_PreparesOrderedEndpointsAndBypassesEveryAddress()
    {
        using var dir = new TempDir();
        const string environmentName = "TSUBASA_TUN_MULTI_SERVER";
        string profilePath = SaveLatestTunProfile(dir, 443, environmentName);
        Func<string, string?> environment = name => name == environmentName ? LatestTestPassword : null;
        Func<string, IPAddress[]> resolve = host => host == "localhost"
            ? new[] { IPAddress.Parse("10.20.30.40") }
            : throw new InvalidOperationException("literal hosts must not be resolved");
        TunCliOptions parsed = TunCommand.Parse(new[] { "--profile", profilePath, "--server", "127.0.0.1:443,localhost:8443,[2001:db8::1]:9443" });
        using TunPreparedOptions prepared = await TunCommand.PrepareAsync(parsed, CancellationToken.None, resolve, environment);
        Assert.Equal(3, prepared.ServerEndPoints.Count);
        Assert.Equal(new IPEndPoint(IPAddress.Parse("127.0.0.1"), 443), prepared.ServerEndPoint);
        Assert.Equal(new IPEndPoint(IPAddress.Parse("10.20.30.40"), 8443), prepared.ServerEndPoints[1]);
        Assert.Equal(AddressFamily.InterNetworkV6, prepared.ServerEndPoints[2].AddressFamily);
        Assert.Contains(IPAddress.Parse("10.20.30.40"), prepared.HostOptions.BypassAddresses);
        Assert.Contains(IPAddress.Parse("2001:db8::1"), prepared.HostOptions.BypassAddresses);
        Assert.Equal(3, prepared.HostOptions.BypassAddresses.Count);
        TunCliOptions off = parsed with { Ipv6Policy = TunnelIpv6Policy.Off };
        await Assert.ThrowsAsync<CommandLineException>(() => TunCommand.PrepareAsync(off, CancellationToken.None, resolve, environment));
        TunCliOptions invalid = TunCommand.Parse(new[] { "--profile", profilePath, "--server", "not-an-endpoint" });
        await Assert.ThrowsAsync<CommandLineException>(() => TunCommand.PrepareAsync(invalid, CancellationToken.None, resolve, environment));
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(new[] { "--profile", profilePath, "--server" }));
    }

    [Fact]
    public async Task Gateway_ServeRange_BindsAndAcceptsLatestClientsOnEveryUdpPort()
    {
        int firstPort = 0;
        for (int attempt = 0; attempt < 32 && firstPort == 0; attempt++)
        {
            using var first = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            first.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            int candidate = ((IPEndPoint)first.LocalEndPoint!).Port;
            if (candidate >= 65535) continue;
            using var second = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                second.Bind(new IPEndPoint(IPAddress.Loopback, candidate + 1));
                firstPort = candidate;
            }
            catch (SocketException) { }
        }
        Assert.NotEqual(0, firstPort);
        ServerConfigFile config = ServerConfigFile.Create("range-gateway-test", LatestTestPassword, "127.0.0.1", firstPort,
            new IPEndPoint(IPAddress.Loopback, firstPort), fecGeneration: 16, fecRepairs: 0, harq: false,
            listenPortEnd: firstPort + 1);
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try
        {
            using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
            await using var gateway = new LatestLayer3Gateway(config.ListenEndpoint, config, credentials);
            await gateway.StartAsync(timeout.Token);
            Assert.Equal(firstPort, gateway.LocalEndPoint.Port);
            foreach (IPEndPoint endpoint in config.ListenEndpoints)
            {
                await using var client = new UdpTransportClient(endpoint,
                    RawClientOptions(psk, config, new InnerPrefix(IPAddress.Parse("10.111.222.1"), 32)));
                await client.StartAsync(timeout.Token);
                Assert.True(client.IsEstablished);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }
}
