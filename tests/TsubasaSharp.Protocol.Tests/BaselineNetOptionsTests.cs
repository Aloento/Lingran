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
        Assert.Equal(6, ServerConfigFile.Version);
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
            Assert.Equal(6, parsed.RootElement.GetProperty("version").GetInt32());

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

    [Fact]
    public void TuningOptions_ProfileRoundTripsAndRejectsInvalidValues()
    {
        TuningOptions tuning = new()
        {
            FecMinRepairs = 3, FecResidualTarget = 0.005, FecFlushMs = 35, ReorderHoldMs = 77,
            ReorderDepth = 512, KeepaliveMs = 20000, ConnectTimeoutMs = 17000, SessionIdleTimeoutMs = 90000,
            RestRetentionSeconds = 3600, RestOnCarrierLoss = false, MaxRetainedSessions = 7,
            PathMtuCalibrationEnabled = false, PathMtuDiscoveryEnabled = false, SizingPolicy = "split",
            MaxWireDatagram = 1400, PathMtuWindowLow = 312, PathMtuWindowHigh = 500,
            ConnectionWindowBytes = 1L << 20, StreamWindowBytes = 1L << 19,
        };
        ClientProfile profile = ClientProfile.Basic with { Name = "tuned-v1", Tuning = tuning };
        profile.Validate();
        using var dir = new TempDir();
        string path = Path.Combine(dir.Path, "tuned.json");
        new ProfileStore(path).Save(profile);
        ClientProfile loaded = new ProfileStore(path).Load();
        Assert.Equal(tuning, loaded.Tuning);
        Assert.Throws<ClientProfileValidationException>(() => (profile with { Tuning = tuning with { FecResidualTarget = 0 } }).Validate());
        Assert.Throws<ClientProfileValidationException>(() => (profile with { Tuning = tuning with { PathMtuWindowHigh = null } }).Validate());
        Assert.Throws<ClientProfileValidationException>(() => (profile with { Tuning = tuning with { SizingPolicy = "maybe" } }).Validate());
    }

    [Fact]
    public async Task TuningOptions_TunProfileIsSeededAndCliOverridesApply()
    {
        TuningOptions tuning = new()
        {
            FecMinRepairs = 2, FecResidualTarget = 0.02, FecFlushMs = 17, ReorderHoldMs = 88, ReorderDepth = 512,
            KeepaliveMs = 12345, ConnectTimeoutMs = 23456, SessionIdleTimeoutMs = 34567,
            RestRetentionSeconds = 600, RestOnCarrierLoss = false, MaxRetainedSessions = 9,
            PathMtuCalibrationEnabled = false, PathMtuDiscoveryEnabled = false, SizingPolicy = "padup",
            MaxWireDatagram = 1440, PathMtuWindowLow = 300, PathMtuWindowHigh = 400,
        };
        ClientProfile profile = ClientProfile.Basic with
        {
            Name = "tun-tuning", PasswordEnvironmentVariable = "TSUBASA_TUN_TUNING_TEST", FecRepairs = 4, Harq = true,
            Tuning = tuning,
        };
        using var dir = new TempDir();
        string profilePath = Path.Combine(dir.Path, "tuning-profile.json");
        new ProfileStore(profilePath).Save(profile);
        Func<string, string?> environment = name => name == profile.PasswordEnvironmentVariable ? LatestTestPassword : null;
        TunCliOptions parsed = TunCommand.Parse(new[] { "--profile", profilePath });
        using TunPreparedOptions prepared = await TunCommand.PrepareAsync(parsed, CancellationToken.None, environment: environment);
        TransportOptions options = prepared.TransportOptions;
        Assert.Equal(2, options.FecMinRepairs);
        Assert.Equal(0.02, options.FecResidualTarget);
        Assert.Equal(17, options.FecFlushInterval.TotalMilliseconds);
        Assert.Equal(88, options.ReorderHold.TotalMilliseconds);
        Assert.Equal(512, options.ReorderDepth);
        Assert.Equal(12345, options.KeepaliveInterval.TotalMilliseconds);
        Assert.Equal(23456, options.ConnectTimeout.TotalMilliseconds);
        Assert.Equal(34567, options.SessionIdleTimeout.TotalMilliseconds);
        Assert.Equal(TimeSpan.FromSeconds(600), options.RestRetention);
        Assert.False(options.RestOnCarrierLoss);
        Assert.Equal(9, options.MaxRetainedSessions);
        Assert.False(options.PathMtuCalibrationEnabled);
        Assert.False(options.PathMtuDiscoveryEnabled);
        Assert.Equal(PathMtuPolicy.PadUp, options.SizingPolicy);
        Assert.Equal(1440, options.MaxWireDatagram);
        Assert.Equal(300, options.PathMtuWindowLow);
        Assert.Equal(400, options.PathMtuWindowHigh);

        TunCliOptions overridden = TunCommand.Parse(new[]
        {
            "--profile", profilePath, "--fec-min", "4", "--fec-target", "0.05", "--calibrate", "on",
            "--pmtu", "on", "--policy", "split", "--wire-mtu", "1400", "--window", "auto",
        });
        using TunPreparedOptions changed = await TunCommand.PrepareAsync(overridden, CancellationToken.None, environment: environment);
        Assert.Equal(4, changed.TransportOptions.FecMinRepairs);
        Assert.Equal(0.05, changed.TransportOptions.FecResidualTarget);
        Assert.True(changed.TransportOptions.PathMtuCalibrationEnabled);
        Assert.True(changed.TransportOptions.PathMtuDiscoveryEnabled);
        Assert.Equal(PathMtuPolicy.Split, changed.TransportOptions.SizingPolicy);
        Assert.Equal(1400, changed.TransportOptions.MaxWireDatagram);
        Assert.Null(changed.TransportOptions.PathMtuWindowLow);
        Assert.Null(changed.TransportOptions.PathMtuWindowHigh);
        Assert.Equal(PathMtuPolicy.PadUp, options.SizingPolicy);
        await Assert.ThrowsAsync<CommandLineException>(() => TunCommand.PrepareAsync(parsed with { PathMtuWindow = "500-1600" }, CancellationToken.None, environment: environment));
    }

    [Fact]
    public async Task TuningOptions_ServerV6PersistsAndMapsKnobsWhileV5Defaults()
    {
        TuningOptions tuning = new()
        {
            FecMinRepairs = 2, FecResidualTarget = 0.01, FecFlushMs = 21, ReorderHoldMs = 55, ReorderDepth = 400,
            KeepaliveMs = 16000, ConnectTimeoutMs = 17000, SessionIdleTimeoutMs = 130000,
            RestRetentionSeconds = 1800, RestOnCarrierLoss = false, MaxRetainedSessions = 8,
            PathMtuCalibrationEnabled = false, PathMtuDiscoveryEnabled = false, SizingPolicy = "split",
            MaxWireDatagram = 1400, PathMtuWindowLow = 312, PathMtuWindowHigh = 500,
            ConnectionWindowBytes = 1L << 20, StreamWindowBytes = 1L << 19,
        };
        ServerConfigFile config = ServerConfigFile.Create("tuning-server", LatestTestPassword, "127.0.0.1", 443,
            new IPEndPoint(IPAddress.Loopback, 41000), tuning: tuning);
        using var dir = new TempDir();
        string path = Path.Combine(dir.Path, "server.json");
        await File.WriteAllTextAsync(path, config.Serialize());
        ServerConfigFile loaded = ServerConfigFile.Load(path);
        Assert.Equal(6, ServerConfigFile.Version);
        Assert.Equal(tuning, loaded.Tuning);
        TransportOptions options = loaded.ToTransportOptions();
        Assert.Equal(2, options.FecMinRepairs);
        Assert.Equal(0.01, options.FecResidualTarget);
        Assert.Equal(21, options.FecFlushInterval.TotalMilliseconds);
        Assert.Equal(55, options.ReorderHold.TotalMilliseconds);
        Assert.Equal(400, options.ReorderDepth);
        Assert.Equal(16000, options.KeepaliveInterval.TotalMilliseconds);
        Assert.Equal(17000, options.ConnectTimeout.TotalMilliseconds);
        Assert.Equal(130000, options.SessionIdleTimeout.TotalMilliseconds);
        Assert.Equal(TimeSpan.FromSeconds(1800), options.RestRetention);
        Assert.False(options.RestOnCarrierLoss);
        Assert.Equal(8, options.MaxRetainedSessions);
        Assert.False(options.PathMtuCalibrationEnabled);
        Assert.False(options.PathMtuDiscoveryEnabled);
        Assert.Equal(PathMtuPolicy.Split, options.SizingPolicy);
        Assert.Equal(1400, options.MaxWireDatagram);
        Assert.Equal(312, options.PathMtuWindowLow);
        Assert.Equal(500, options.PathMtuWindowHigh);

        JsonObject legacy = JsonNode.Parse(config.Serialize())!.AsObject();
        legacy["version"] = 5;
        legacy.Remove("tuning");
        await File.WriteAllTextAsync(path, legacy.ToJsonString());
        ServerConfigFile upgraded = ServerConfigFile.Load(path);
        Assert.Equal(new TuningOptions(), upgraded.Tuning);
        Assert.True(upgraded.ToTransportOptions().PathMtuCalibrationEnabled);

        JsonObject bad = JsonNode.Parse(config.Serialize())!.AsObject();
        bad["tuning"]!["fecResidualTarget"] = 0;
        await File.WriteAllTextAsync(path, bad.ToJsonString());
        Assert.Equal("E_SERVER_CONFIG_INVALID", Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path)).Code);
        JsonObject unknown = JsonNode.Parse(config.Serialize())!.AsObject();
        unknown["tuning"]!["notAField"] = 1;
        await File.WriteAllTextAsync(path, unknown.ToJsonString());
        Assert.Equal("E_SERVER_CONFIG_INVALID", Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path)).Code);
    }

    [Fact]
    public void TuningOptions_ProxyCliAndProfileSelectReceiveWindows()
    {
        RunOptions direct = CommandLine.Parse(new[]
        { "socks5", "--listen", "127.0.0.1:1080", "--server", "127.0.0.1:443", "--password", "secret", "--conn-window", "2MiB", "--stream-window", "900000" });
        Assert.Equal(2L * 1024 * 1024, direct.ConnectionWindowBytes);
        Assert.Equal(900000, direct.StreamWindowBytes);
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
        { "socks5", "--listen", "127.0.0.1:1080", "--server", "127.0.0.1:443", "--password", "secret", "--conn-window", "0" }));
        using var dir = new TempDir();
        string path = Path.Combine(dir.Path, "proxy-tuned.json");
        new ProfileStore(path).Save(ClientProfile.Basic with
        {
            Name = "proxy-tuned", PasswordEnvironmentVariable = "TSUBASA_PROXY_TUNING_TEST",
            Tuning = new TuningOptions { ConnectionWindowBytes = 1234567, StreamWindowBytes = 700000 },
        });
        RunOptions fromProfile = CommandLine.Parse(new[] { "socks5", "--profile", path, "--listen", "127.0.0.1:1080" },
            name => name == "TSUBASA_PROXY_TUNING_TEST" ? LatestTestPassword : null);
        Assert.Equal(1234567, fromProfile.ConnectionWindowBytes);
        Assert.Equal(700000, fromProfile.StreamWindowBytes);
        RunOptions overridden = CommandLine.Parse(new[] { "socks5", "--profile", path, "--listen", "127.0.0.1:1080", "--conn-window", "1M" },
            name => name == "TSUBASA_PROXY_TUNING_TEST" ? LatestTestPassword : null);
        Assert.Equal(1000000, overridden.ConnectionWindowBytes);
        Assert.Equal(700000, overridden.StreamWindowBytes);
    }
}
