using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Crypto;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Share;
using TsubasaSharp.Transport;
using TsubasaSharp.Tun;
using TsubasaSharp.TunnelHost;

namespace TsubasaSharp.Protocol.Tests;

public sealed partial class CliServerProductTests
{
    private const string AlicePeerPassword = "alice-peer-password-0123456789-abcdefgh";
    private const string BobPeerPassword = "bob-peer-password-9876543210-abcdefghij";

    private static ServerPeerConfigFile[] NamedPeerFixtures() =>
    [
        new ServerPeerConfigFile
        {
            Name = "alice",
            Password = AlicePeerPassword,
            AllowedClientPrefixes = new[] { "10.111.222.5/32", "fd74:7375:6261::5/128" },
        },
        new ServerPeerConfigFile
        {
            Name = "bob",
            Password = BobPeerPassword,
            AllowedClientPrefixes = new[] { "10.111.222.9/32", "fd74:7375:6261::9/128" },
        },
    ];

    [Theory]
    [InlineData(AddressFamily.InterNetwork)]
    [InlineData(AddressFamily.InterNetworkV6)]
    public async Task TunCommand_Multipath_AddsRequestedUdpPaths_OnLoopback(AddressFamily outerFamily)
    {
        using var dir = new TempDir();
        ServerConfigFile config = LatestTestConfig();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        IPEndPoint listen = new(outerFamily == AddressFamily.InterNetwork ? IPAddress.Loopback : IPAddress.IPv6Loopback, 0);
        await using var gateway = new LatestLayer3Gateway(listen, config, credentials);
        await gateway.StartAsync(timeout.Token);
        const string environmentName = "TSUBASA_TUN_MULTIPATH_PASSWORD";
        string serverHost = outerFamily == AddressFamily.InterNetwork ? "127.0.0.1" : "::1";
        string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName, serverHost);
        string journalPath = Path.Combine(dir.Path, "multipath.journal.json");
        var platform = new FakeTunnelHostPlatform();
        FakeTunDevice? createdDevice = null;
        var stdout = new CapturingTextWriter();
        var stderr = new CapturingTextWriter();
        using var runCts = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        Task<int> run = TunCommand.RunAsync(
            new[] { "--profile", profilePath, "--transport", "udp", "--interface", "tsumulti0", "--mtu", "1380", "--journal", journalPath, "--control", "--ipv6", "auto", "--paths", "4" },
            stdout, stderr, runCts.Token,
            environment: name => name == environmentName ? LatestTestPassword : null,
            resolveHost: _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
            standardInput: TextReader.Null,
            platform: platform,
            deviceFactory: _ => createdDevice ??= new FakeTunDevice("tsumulti0"),
            ipv6ProbeTimeout: TimeSpan.FromSeconds(2));
        try
        {
            JsonElement ready = await WaitForControlEventAsync(stdout, "ready", timeoutMs: 10000);
            Assert.Equal(4, ready.GetProperty("activePaths").GetInt32());
            Assert.Equal("tun", ready.GetProperty("command").GetString());
            Assert.Equal("auto", ready.GetProperty("ipv6Mode").GetString());
            Assert.Equal("active", ready.GetProperty("ipv6Status").GetString());
            Assert.True(ready.GetProperty("ipv6").GetBoolean());
            Assert.Equal("udp", ready.GetProperty("transport").GetString());
            Assert.NotNull(createdDevice);
            FakeTunDevice device = createdDevice!;
            IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
            IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
            Assert.True(device.Inject(RawIpTestPackets.IcmpEcho(clientV4, gatewayV4, 0x4141, 1, "multipath-v4"u8)));
            byte[] v4Reply = await device.ReadOutputAsync(packet => IsIcmpReplyFrom(packet, gatewayV4, clientV4), 8000);
            AssertIcmpEchoReply(v4Reply, gatewayV4, clientV4);
            IPAddress clientV6 = IPAddress.Parse("fd74:7375:6261::1");
            IPAddress gatewayV6 = IPAddress.Parse("fd74:7375:6261::2");
            Assert.True(device.Inject(RawIpTestPackets.IcmpEcho(clientV6, gatewayV6, 0x4242, 1, "multipath-v6"u8)));
            byte[] v6Reply = await device.ReadOutputAsync(packet => IsIcmpReplyFrom(packet, gatewayV6, clientV6), 8000);
            AssertIcmpEchoReply(v6Reply, gatewayV6, clientV6);

            JsonElement stats = await WaitForControlEventAsync(stdout, "stats", timeoutMs: 8000, document =>
                document.GetProperty("activePaths").GetInt32() == 4 &&
                document.GetProperty("paths").GetArrayLength() == 4 &&
                document.GetProperty("packetsUp").GetInt64() >= 2 &&
                document.GetProperty("transportDatagramsSent").GetInt64() > 0 &&
                document.GetProperty("transportDatagramsReceived").GetInt64() > 0);
            var ids = new HashSet<int>();
            bool anyPathSent = false;
            foreach (JsonElement path in stats.GetProperty("paths").EnumerateArray())
            {
                ids.Add(path.GetProperty("id").GetInt32());
                Assert.True(path.GetProperty("enabled").GetBoolean());
                Assert.False(path.GetProperty("dead").GetBoolean());
                if (path.GetProperty("sentPackets").GetInt64() > 0) anyPathSent = true;
            }
            Assert.Equal(4, ids.Count);
            Assert.Contains(0, ids);
            Assert.Contains(1, ids);
            Assert.Contains(2, ids);
            Assert.Contains(3, ids);
            Assert.True(anyPathSent);
            Assert.True(stats.GetProperty("fecSourcesSent").GetInt64() >= 0);
            Assert.True(stats.GetProperty("nacksSent").GetInt64() >= 0);
            Assert.True(stats.GetProperty("keepalivesSent").GetInt64() >= 0);
            Assert.Equal("udp", stats.GetProperty("transport").GetString());
            Assert.False(stats.GetProperty("carrierAutoSelectionEnabled").GetBoolean());
            Assert.Equal(JsonValueKind.Null, stats.GetProperty("carrierAutoSelectedPath").ValueKind);
            Assert.False(stats.GetProperty("carrierAutoUsesFakeTcp").GetBoolean());
            Assert.Equal(JsonValueKind.Null, stats.GetProperty("carrierAutoPhase").ValueKind);
            foreach (JsonElement path in stats.GetProperty("paths").EnumerateArray())
                Assert.Equal("udp", path.GetProperty("carrier").GetString());
        }
        finally
        {
            if (!run.IsCompleted)
            {
                await runCts.CancelAsync();
                try { await run.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            }
        }
        int exitCode = await run.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(0, exitCode);
        Assert.Equal(string.Empty, stderr.Text.Trim());
        await WaitForControlEventAsync(stdout, "stopped", timeoutMs: 2000);
        Assert.False(File.Exists(journalPath));
        Assert.NotNull(createdDevice);
        Assert.True(createdDevice!.IsDisposed);
        Assert.True(platform.Restores.Length >= 1);
    }

    [Fact]
    public async Task TunCommand_AppliesRealTransportTuning_AndRejectsUnsupportedSettings()
    {
        using var dir = new TempDir();
        const string environmentName = "TSUBASA_TUN_TUNING_PASSWORD";
        string profilePath = SaveLatestTunProfile(dir, 443, environmentName);
        Func<string, string?> environment = name => name == environmentName ? LatestTestPassword : null;
        Func<string, IPAddress[]> noResolution = _ => throw new InvalidOperationException("literal profile hosts must not be resolved");
        TunCliOptions parsed = TunCommand.Parse(new[]
        {
            "--profile", profilePath, "--transport", "udp", "--paths", "3", "--fec", "auto",
            "--fec-repairs", "5", "--fec-generation", "12", "--fec-flush-ms", "17", "--harq", "off",
            "--reorder", "on", "--reorder-hold-ms", "33", "--reorder-depth", "512",
            "--keepalive-ms", "1200", "--connect-timeout-ms", "1300", "--idle-timeout-ms", "14000",
            "--ipv6", "off", "--mtu", "1300",
        });
        Assert.Equal(CarrierSelectionMode.Udp, parsed.Transport);
        using (TunPreparedOptions prepared = await TunCommand.PrepareAsync(parsed, CancellationToken.None, noResolution, environment))
        {
            TransportOptions options = prepared.TransportOptions;
            Assert.Equal(CarrierSelectionMode.Udp, prepared.Transport);
            Assert.Equal(3, prepared.Paths);
            Assert.True(options.FecEnabled);
            Assert.Equal(5, options.FecRepairs);
            Assert.Equal(12, options.FecGeneration);
            Assert.Equal(17, options.FecFlushInterval.TotalMilliseconds);
            Assert.False(options.HarqEnabled);
            Assert.True(options.ReorderEnabled);
            Assert.Equal(33, options.ReorderHold.TotalMilliseconds);
            Assert.Equal(512, options.ReorderDepth);
            Assert.Equal(1200, options.KeepaliveInterval.TotalMilliseconds);
            Assert.Equal(1300, options.ConnectTimeout.TotalMilliseconds);
            Assert.Equal(14000, options.SessionIdleTimeout.TotalMilliseconds);
            Assert.False(options.IPv6Enabled);
            Assert.Equal(1300, options.InnerMtu);
            Assert.Single(options.InnerPrefixes);
            Assert.Equal(AddressFamily.InterNetwork, options.InnerPrefixes[0].Address.AddressFamily);
            byte[] derived = options.Psk;
            Assert.Equal(32, derived.Length);
            byte[] expected = PasswordKeyDerivation.DerivePsk(LatestTestPassword);
            Assert.Equal(expected, derived);
            CryptographicOperations.ZeroMemory(expected);
            prepared.Dispose();
            Assert.All(derived, value => Assert.Equal((byte)0, value));
        }

        using (TunPreparedOptions defaults = await TunCommand.PrepareAsync(
            TunCommand.Parse(new[] { "--profile", profilePath, "--ipv6", "off" }),
            CancellationToken.None, noResolution, environment))
        {
            TransportOptions options = defaults.TransportOptions;
            Assert.Equal(CarrierSelectionMode.Auto, defaults.Transport);
            Assert.Equal(1, defaults.Paths);
            Assert.True(options.FecEnabled);
            Assert.Equal(2, options.FecRepairs);
            Assert.Equal(16, options.FecGeneration);
            Assert.Equal(TimeSpan.FromMilliseconds(25), options.FecFlushInterval);
            Assert.True(options.HarqEnabled);
            Assert.True(options.ReorderEnabled);
            Assert.Equal(TimeSpan.FromMilliseconds(40), options.ReorderHold);
            Assert.Equal(256, options.ReorderDepth);
            Assert.Equal(TimeSpan.FromSeconds(15), options.KeepaliveInterval);
            Assert.Equal(TimeSpan.FromSeconds(15), options.ConnectTimeout);
            Assert.Equal(TimeSpan.FromSeconds(120), options.SessionIdleTimeout);
            Assert.False(options.IPv6Enabled);
        }

        using (TunPreparedOptions fecOff = await TunCommand.PrepareAsync(
            TunCommand.Parse(new[] { "--profile", profilePath, "--fec", "off", "--transport", "fake-tcp", "--ipv6", "off" }),
            CancellationToken.None, noResolution, environment))
        {
            TransportOptions options = fecOff.TransportOptions;
            Assert.Equal(CarrierSelectionMode.FakeTcp, fecOff.Transport);
            Assert.False(options.FecEnabled);
            Assert.Equal(0, options.FecRepairs);
            Assert.False(options.HarqEnabled);
            Assert.True(options.ReorderEnabled);
        }

        CommandLineException fixedMode = Assert.Throws<CommandLineException>(() =>
            TunCommand.Parse(new[] { "--profile", profilePath, "--fec-mode", "fixed" }));
        Assert.Contains("not supported", fixedMode.Message, StringComparison.Ordinal);
        Assert.Contains("No tunnel was started", fixedMode.Message, StringComparison.Ordinal);
        CommandLineException hopLimit = Assert.Throws<CommandLineException>(() =>
            TunCommand.Parse(new[] { "--profile", profilePath, "--hop-limit", "8" }));
        Assert.Contains("--hop-limit is not supported", hopLimit.Message, StringComparison.Ordinal);
        Assert.Contains("No tunnel was started", hopLimit.Message, StringComparison.Ordinal);
        await Assert.ThrowsAsync<CommandLineException>(async () =>
        {
            using TunPreparedOptions rejected = await TunCommand.PrepareAsync(
                TunCommand.Parse(new[] { "--profile", profilePath, "--fec", "off", "--harq", "on", "--ipv6", "off" }),
                CancellationToken.None, noResolution, environment);
        });
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(new[] { "--profile", profilePath, "--paths", "17" }));
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(new[] { "--profile", profilePath, "--keepalive-ms", "9" }));
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(new[] { "--profile", profilePath, "--reorder-depth", "7" }));
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(new[] { "--profile", profilePath, "--fec-repairs", "65" }));
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(new[] { "--profile", profilePath, "--transport", "quic" }));
    }

    [Fact]
    public async Task ServerConfigV3_NamedPeers_BindKeyringPrefixesAndRejectUnknownKeys()
    {
        using var dir = new TempDir();
        ServerPeerConfigFile[] peers = NamedPeerFixtures();
        ServerConfigFile config = LatestTestConfig(peers: peers, password: null);
        Assert.Null(config.Password);
        Assert.Equal(2, config.Peers.Count);
        string serialized = config.Serialize();
        using (JsonDocument raw = JsonDocument.Parse(serialized))
        {
            Assert.Equal(JsonValueKind.Null, raw.RootElement.GetProperty("password").ValueKind);
            Assert.Equal(2, raw.RootElement.GetProperty("peers").GetArrayLength());
            Assert.Equal("alice", raw.RootElement.GetProperty("peers")[0].GetProperty("name").GetString());
        }
        string configPath = Path.Combine(dir.Path, "peers.json");
        await File.WriteAllTextAsync(configPath, serialized);
        Assert.Equal(serialized, ServerConfigFile.Load(configPath).Serialize());
        Assert.Throws<InvalidOperationException>(() => config.ToShareProfile());

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(50));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        Assert.Equal(2, credentials.PeerCount);
        Assert.False(credentials.HasSharedKey);
        await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
        await gateway.StartAsync(timeout.Token);
        byte[] alicePsk = PasswordKeyDerivation.DerivePsk(AlicePeerPassword);
        byte[] bobPsk = PasswordKeyDerivation.DerivePsk(BobPeerPassword);
        IPAddress aliceV4 = IPAddress.Parse("10.111.222.5");
        IPAddress bobV4 = IPAddress.Parse("10.111.222.9");
        IPAddress aliceV6 = IPAddress.Parse("fd74:7375:6261::5");
        IPAddress bobV6 = IPAddress.Parse("fd74:7375:6261::9");
        IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
        IPAddress gatewayV6 = IPAddress.Parse("fd74:7375:6261::2");
        try
        {
            await using var alice = new UdpTransportClient(gateway.LocalEndPoint, RawClientOptions(alicePsk,
                config, new InnerPrefix(aliceV4, 32), new InnerPrefix(aliceV6, 128)));
            await using var bob = new UdpTransportClient(gateway.LocalEndPoint, RawClientOptions(bobPsk,
                config, new InnerPrefix(bobV4, 32), new InnerPrefix(bobV6, 128)));
            await alice.StartAsync(timeout.Token);
            await bob.StartAsync(timeout.Token);
            await WaitUntilCliAsync(() => gateway.ActiveSessionCount == 2 && gateway.Sessions.Count == 2 &&
                gateway.Sessions.Any(session => session.PeerName == "alice" && session.ClientPrefixes.Count == 2) &&
                gateway.Sessions.Any(session => session.PeerName == "bob" && session.ClientPrefixes.Count == 2), "named peer sessions");
            ServerSessionInfo aliceSession = gateway.Sessions.Single(session => session.PeerName == "alice");
            ServerSessionInfo bobSession = gateway.Sessions.Single(session => session.PeerName == "bob");
            Assert.Contains(aliceSession.ClientPrefixes, prefix => prefix.Address.Equals(aliceV4) && prefix.Bits == 32);
            Assert.Contains(aliceSession.ClientPrefixes, prefix => prefix.Address.Equals(aliceV6) && prefix.Bits == 128);
            Assert.Contains(bobSession.ClientPrefixes, prefix => prefix.Address.Equals(bobV4) && prefix.Bits == 32);
            Assert.Contains(bobSession.ClientPrefixes, prefix => prefix.Address.Equals(bobV6) && prefix.Bits == 128);
            await AssertEchoRoundTripAsync(alice, aliceV4, gatewayV4, "alice-v4", timeout.Token);
            await AssertEchoRoundTripAsync(alice, aliceV6, gatewayV6, "alice-v6", timeout.Token);
            await AssertEchoRoundTripAsync(bob, bobV4, gatewayV4, "bob-v4", timeout.Token);
            await AssertEchoRoundTripAsync(bob, bobV6, gatewayV6, "bob-v6", timeout.Token);

            LatestLayer3GatewayStatistics beforeMisuse = gateway.GetStatistics();
            await using var misuse = new UdpTransportClient(gateway.LocalEndPoint, RawClientOptions(alicePsk,
                config, new InnerPrefix(bobV4, 32), new InnerPrefix(bobV6, 128)));
            var misuseReplies = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
            misuse.DatagramReceived += datagram => misuseReplies.TrySetResult(datagram);
            await misuse.StartAsync(timeout.Token);
            await WaitUntilCliAsync(() => gateway.Sessions.Count == 3 &&
                gateway.Sessions.Any(session => session.PeerName == "alice" && session.ClientPrefixes.Count == 0),
                "misused alice key session without accepted prefixes");
            LatestLayer3GatewayStatistics afterRejectedDeclaration = gateway.GetStatistics();
            Assert.True(afterRejectedDeclaration.Transport.PolicyDropped >= beforeMisuse.Transport.PolicyDropped + 2);
            await misuse.SendAsync(RawIpTestPackets.IcmpEcho(bobV4, gatewayV4, 0x5151, 1, "stolen-source"u8), timeout.Token);
            await Task.Delay(250, timeout.Token);
            LatestLayer3GatewayStatistics afterStolenSource = gateway.GetStatistics();
            Assert.Equal(afterRejectedDeclaration.DatagramsReceived, afterStolenSource.DatagramsReceived);
            Assert.False(misuseReplies.Task.IsCompleted);
            await AssertEchoRoundTripAsync(bob, bobV4, gatewayV4, "bob-still-authorized", timeout.Token);

            LatestLayer3GatewayStatistics beforeWrongKey = gateway.GetStatistics();
            byte[] wrongPsk = PasswordKeyDerivation.DerivePsk("not-a-configured-peer-password-0123456789");
            try
            {
                await using var wrongKey = new UdpTransportClient(gateway.LocalEndPoint, RawClientOptions(wrongPsk,
                    config, new InnerPrefix(IPAddress.Parse("10.111.222.44"), 32)) with
                    { ConnectTimeout = TimeSpan.FromMilliseconds(350) });
                await Assert.ThrowsAnyAsync<Exception>(() => wrongKey.StartAsync(timeout.Token));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wrongPsk);
            }
            LatestLayer3GatewayStatistics afterWrongKey = gateway.GetStatistics();
            long beforeRefusals = beforeWrongKey.Transport.RefusedHandshakes + beforeWrongKey.Transport.AuthFailures;
            long afterRefusals = afterWrongKey.Transport.RefusedHandshakes + afterWrongKey.Transport.AuthFailures;
            Assert.True(afterRefusals > beforeRefusals);
            Assert.Equal(3, gateway.ActiveSessionCount);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(alicePsk);
            CryptographicOperations.ZeroMemory(bobPsk);
        }
    }

    [Fact]
    public void ServerConfigV3_PeerValidation_RejectsSharedSecretsOverlapsAndOutOfRangePrefixes()
    {
        ServerPeerConfigFile[] valid = NamedPeerFixtures();
        ServerConfigFile baseline = LatestTestConfig(peers: valid, password: null);
        Assert.Equal(2, baseline.Peers.Count);
        ServerConfigFile noCredential = baseline with { Password = null, Peers = Array.Empty<ServerPeerConfigFile>() };
        AssertConfigInvalid(noCredential);
        ServerConfigFile duplicateName = baseline with
        {
            Peers = new[] { valid[0], valid[1] with { Name = "alice" } },
        };
        AssertConfigInvalid(duplicateName);
        ServerConfigFile duplicatePassword = baseline with
        {
            Peers = new[] { valid[0], valid[1] with { Password = valid[0].Password } },
        };
        AssertConfigInvalid(duplicatePassword);
        ServerConfigFile sharedPasswordReused = baseline with { Password = valid[0].Password };
        AssertConfigInvalid(sharedPasswordReused);
        ServerConfigFile overlap = baseline with
        {
            Peers = new[] { valid[0] with { AllowedClientPrefixes = new[] { "10.111.222.0/24" } }, valid[1] },
        };
        AssertConfigInvalid(overlap);
        ServerConfigFile outside = baseline with
        {
            Peers = new[] { valid[0] with { AllowedClientPrefixes = new[] { "192.0.2.7/32" } }, valid[1] },
        };
        AssertConfigInvalid(outside);
        ServerConfigFile emptyPrefixes = baseline with
        {
            Peers = new[] { valid[0] with { AllowedClientPrefixes = Array.Empty<string>() }, valid[1] },
        };
        AssertConfigInvalid(emptyPrefixes);
        ServerConfigFile invalidName = baseline with
        {
            Peers = new[] { valid[0] with { Name = "bad name!" }, valid[1] },
        };
        AssertConfigInvalid(invalidName);
        ServerConfigFile emptyPassword = baseline with
        {
            Peers = new[] { valid[0] with { Password = string.Empty }, valid[1] },
        };
        AssertConfigInvalid(emptyPassword);
    }

    [Theory]
    [InlineData("udp", CarrierSelectionMode.Udp, true)]
    [InlineData("faketcp", CarrierSelectionMode.FakeTcp, false)]
    [InlineData("auto", CarrierSelectionMode.Auto, true)]
    public async Task ServerConfigV3_CarrierPolicy_RoundTripsAndMapsShareAndListener(string transport, CarrierSelectionMode mode, bool udpListenerEnabled)
    {
        using var dir = new TempDir();
        ServerPeerConfigFile[] peers = NamedPeerFixtures();
        ServerConfigFile config = LatestTestConfig(peers: peers, password: null, transport: transport, listenPort: GetUnusedUdpPort());
        Assert.Equal(mode, config.CarrierMode);
        Assert.Equal(transport, config.TransportText);
        Assert.Equal(mode, config.ToShareProfile(peers[0]).Carrier);
        Assert.Equal(udpListenerEnabled, config.ToTransportOptions().UdpListenerEnabled);
        string path = Path.Combine(dir.Path, "carrier-" + transport + ".json");
        config.Save(path, overwrite: false);
        ServerConfigFile loaded = ServerConfigFile.Load(path);
        Assert.Equal(transport, loaded.TransportText);
        Assert.Equal(mode, loaded.CarrierMode);
        using JsonDocument raw = JsonDocument.Parse(await File.ReadAllTextAsync(path));
        Assert.Equal(transport, raw.RootElement.GetProperty("transport").GetString());
    }

    [Fact]
    public void ServerConfigV3_UnknownCarrier_IsRejected()
    {
        CliOperationException error = Assert.Throws<CliOperationException>(() => LatestTestConfig(transport: "quic"));
        Assert.Equal("E_SERVER_CONFIG_INVALID", error.Code);
    }

    [Theory]
    [InlineData("faketcp", "faketcp", CarrierSelectionMode.FakeTcp, false)]
    [InlineData("fake-tcp", "faketcp", CarrierSelectionMode.FakeTcp, false)]
    [InlineData("auto", "auto", CarrierSelectionMode.Auto, true)]
    public async Task SetupServer_CarrierOption_GeneratesMatchingTransportAndShareProfile(
        string option, string canonical, CarrierSelectionMode mode, bool udpListenerEnabled)
    {
        using var dir = new TempDir();
        int port = GetUnusedUdpPort();
        string configPath = Path.Combine(dir.Path, "carrier.json");
        string uriPath = Path.Combine(dir.Path, "carrier.uri");
        CliResult result = await RunCliAsync(new[]
        {
            "setup", "server", "--port", port.ToString(), "--host", "127.0.0.1", "--listen", "127.0.0.1:" + port,
            "--transport", option, "--config", configPath, "--uri-file", uriPath, "--json",
        });
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.Stderr);
        using (JsonDocument output = JsonDocument.Parse(result.Stdout))
            Assert.Equal(canonical, output.RootElement.GetProperty("transport").GetString());
        ServerConfigFile config = ServerConfigFile.Load(configPath);
        Assert.Equal(canonical, config.TransportText);
        Assert.Equal(mode, config.CarrierMode);
        Assert.Equal(udpListenerEnabled, config.ToTransportOptions().UdpListenerEnabled);
        ShareImportResult imported = ShareImport.ImportFile(uriPath);
        Assert.True(imported.Success, imported.Message);
        Assert.Equal(mode, imported.Profile!.Carrier);
    }

    [Fact]
    public async Task Gateway_FakeTcpCarrier_AdmitsNamedPeerKeysAndRejectsUdpClients()
    {
        if (!FakeTcpCapabilities.Probe(AddressFamily.InterNetwork).Supported) return;
        int port = GetUnusedUdpPort();
        ServerPeerConfigFile[] peers = NamedPeerFixtures();
        ServerConfigFile config = LatestTestConfig(peers: peers, password: null, transport: "faketcp", listenPort: port);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(50));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        await using var gateway = new LatestLayer3Gateway(config.ListenEndpoint, config, credentials);
        await gateway.StartAsync(timeout.Token);
        Assert.Equal(port, gateway.LocalEndPoint.Port);
        byte[] alicePsk = PasswordKeyDerivation.DerivePsk(AlicePeerPassword);
        byte[] bobPsk = PasswordKeyDerivation.DerivePsk(BobPeerPassword);
        IPAddress aliceV4 = IPAddress.Parse("10.111.222.5");
        IPAddress bobV4 = IPAddress.Parse("10.111.222.9");
        IPAddress aliceV6 = IPAddress.Parse("fd74:7375:6261::5");
        IPAddress bobV6 = IPAddress.Parse("fd74:7375:6261::9");
        IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
        IPAddress gatewayV6 = IPAddress.Parse("fd74:7375:6261::2");
        try
        {
            await using (var udp = new UdpTransportClient(gateway.LocalEndPoint, RawClientOptions(alicePsk, config,
                new InnerPrefix(aliceV4, 32)) with { ConnectTimeout = TimeSpan.FromMilliseconds(350) }))
                await Assert.ThrowsAnyAsync<Exception>(() => udp.StartAsync(timeout.Token));

            FakeTcpDatagramCarrier aliceCarrier = await ConnectFakeTcpAsync(gateway.LocalEndPoint, alicePsk, timeout.Token);
            await using var alice = new UdpTransportClient(aliceCarrier, gateway.LocalEndPoint,
                RawClientOptions(alicePsk, config, new InnerPrefix(aliceV4, 32), new InnerPrefix(aliceV6, 128)), TransportCarrierKind.FakeTcp);
            await alice.StartAsync(timeout.Token);
            Assert.Equal(TransportCarrierKind.FakeTcp, alice.GetCarrierKind(0));

            FakeTcpDatagramCarrier bobCarrier = await ConnectFakeTcpAsync(gateway.LocalEndPoint, bobPsk, timeout.Token);
            await using var bob = new UdpTransportClient(bobCarrier, gateway.LocalEndPoint,
                RawClientOptions(bobPsk, config, new InnerPrefix(bobV4, 32), new InnerPrefix(bobV6, 128)), TransportCarrierKind.FakeTcp);
            await bob.StartAsync(timeout.Token);
            await WaitUntilCliAsync(() => gateway.Sessions.Count == 2 &&
                gateway.Sessions.Any(session => session.PeerName == "alice") &&
                gateway.Sessions.Any(session => session.PeerName == "bob"), "named fake-TCP peer sessions");

            await AssertEchoRoundTripAsync(alice, aliceV4, gatewayV4, "fake-alice-v4", timeout.Token);
            await AssertEchoRoundTripAsync(alice, aliceV6, gatewayV6, "fake-alice-v6", timeout.Token);
            await AssertEchoRoundTripAsync(bob, bobV4, gatewayV4, "fake-bob-v4", timeout.Token);
            await AssertEchoRoundTripAsync(bob, bobV6, gatewayV6, "fake-bob-v6", timeout.Token);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(alicePsk);
            CryptographicOperations.ZeroMemory(bobPsk);
        }
    }

    [Fact]
    public async Task Gateway_AutoCarrier_ServesUdpAndFakeTcpOnTheSamePort()
    {
        if (!FakeTcpCapabilities.Probe(AddressFamily.InterNetwork).Supported) return;
        int port = GetUnusedUdpPort();
        ServerConfigFile config = LatestTestConfig(transport: "auto", listenPort: port);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        await using var gateway = new LatestLayer3Gateway(config.ListenEndpoint, config, credentials);
        await gateway.StartAsync(timeout.Token);
        Assert.Equal(port, gateway.LocalEndPoint.Port);
        byte[] psk = PasswordKeyDerivation.DerivePsk(LatestTestPassword);
        IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
        IPAddress clientV6 = IPAddress.Parse("fd74:7375:6261::1");
        IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
        IPAddress gatewayV6 = IPAddress.Parse("fd74:7375:6261::2");
        try
        {
            await using var udp = new UdpTransportClient(gateway.LocalEndPoint,
                RawClientOptions(psk, config, new InnerPrefix(clientV4, 32), new InnerPrefix(clientV6, 128)));
            await udp.StartAsync(timeout.Token);
            await AssertEchoRoundTripAsync(udp, clientV4, gatewayV4, "auto-gateway-udp", timeout.Token);

            // Both sessions stay active together, so they need distinct source prefixes.
            // Reusing the UDP client's addresses would be an ownership conflict, not a carrier fault.
            IPAddress fakeV4 = IPAddress.Parse("10.111.222.3");
            IPAddress fakeV6 = IPAddress.Parse("fd74:7375:6261::3");
            FakeTcpDatagramCarrier carrier = await ConnectFakeTcpAsync(gateway.LocalEndPoint, psk, timeout.Token);
            await using var fake = new UdpTransportClient(carrier, gateway.LocalEndPoint,
                RawClientOptions(psk, config, new InnerPrefix(fakeV4, 32), new InnerPrefix(fakeV6, 128)), TransportCarrierKind.FakeTcp);
            await fake.StartAsync(timeout.Token);
            await WaitUntilCliAsync(() => gateway.ActiveSessionCount == 2, "auto gateway UDP and fake-TCP sessions");
            await AssertEchoRoundTripAsync(fake, fakeV4, gatewayV4, "auto-gateway-faketcp-v4", timeout.Token);
            await AssertEchoRoundTripAsync(fake, fakeV6, gatewayV6, "auto-gateway-faketcp-v6", timeout.Token);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task TunCommand_ExplicitUnsupportedFakeTcp_FailsBeforeOpeningDevice()
    {
        if (FakeTcpCapabilities.Probe(AddressFamily.InterNetwork).Supported) return;
        using var dir = new TempDir();
        const string environmentName = "TSUBASA_TUN_FAKETCP_UNSUPPORTED_PASSWORD";
        string profilePath = SaveLatestTunProfile(dir, 443, environmentName);
        var platform = new FakeTunnelHostPlatform();
        bool deviceRequested = false;
        var stdout = new CapturingTextWriter();
        var stderr = new CapturingTextWriter();
        int exitCode = await TunCommand.RunAsync(
            new[] { "--profile", profilePath, "--transport", "faketcp", "--ipv6", "off" },
            stdout, stderr, CancellationToken.None,
            environment: name => name == environmentName ? LatestTestPassword : null,
            resolveHost: _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
            standardInput: TextReader.Null,
            platform: platform,
            deviceFactory: _ => { deviceRequested = true; return new FakeTunDevice("never"); },
            ipv6ProbeTimeout: TimeSpan.FromMilliseconds(500));
        Assert.Equal(1, exitCode);
        Assert.False(deviceRequested);
        Assert.Empty(platform.Applies);
        Assert.Contains("E_TUN_CONNECT_FAILED", stderr.Text, StringComparison.Ordinal);
        Assert.Contains("fake-TCP is not supported", stderr.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("running", stdout.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TunCommand_FakeTcpCarrier_PumpsRawIpWithFakeTunDevice()
    {
        if (!FakeTcpCapabilities.Probe(AddressFamily.InterNetwork).Supported) return;
        using var dir = new TempDir();
        int port = GetUnusedUdpPort();
        ServerConfigFile config = LatestTestConfig(transport: "faketcp", listenPort: port);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        await using var gateway = new LatestLayer3Gateway(config.ListenEndpoint, config, credentials);
        await gateway.StartAsync(timeout.Token);
        const string environmentName = "TSUBASA_TUN_FAKETCP_PASSWORD";
        string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName);
        string journalPath = Path.Combine(dir.Path, "faketcp.journal.json");
        var platform = new FakeTunnelHostPlatform();
        FakeTunDevice? createdDevice = null;
        var stdout = new CapturingTextWriter();
        var stderr = new CapturingTextWriter();
        using var runCts = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        Task<int> run = TunCommand.RunAsync(
            new[] { "--profile", profilePath, "--transport", "faketcp", "--interface", "tsufake0", "--journal", journalPath, "--control", "--ipv6", "auto" },
            stdout, stderr, runCts.Token,
            environment: name => name == environmentName ? LatestTestPassword : null,
            resolveHost: _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
            standardInput: TextReader.Null,
            platform: platform,
            deviceFactory: _ => createdDevice ??= new FakeTunDevice("tsufake0"),
            ipv6ProbeTimeout: TimeSpan.FromSeconds(2));
        try
        {
            JsonElement ready = await WaitForControlEventAsync(stdout, "ready", timeoutMs: 10000);
            Assert.Equal("raw-ip-faketcp", ready.GetProperty("backend").GetString());
            Assert.Equal("faketcp", ready.GetProperty("transport").GetString());
            Assert.Equal(1, ready.GetProperty("activePaths").GetInt32());
            Assert.Equal("active", ready.GetProperty("ipv6Status").GetString());
            Assert.NotNull(createdDevice);
            IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
            IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
            Assert.True(createdDevice!.Inject(RawIpTestPackets.IcmpEcho(clientV4, gatewayV4, 0x6161, 1, "fake-tun-v4"u8)));
            byte[] reply = await createdDevice.ReadOutputAsync(packet => IsIcmpReplyFrom(packet, gatewayV4, clientV4), 8000);
            AssertIcmpEchoReply(reply, gatewayV4, clientV4);
            JsonElement stats = await WaitForControlEventAsync(stdout, "stats", timeoutMs: 8000, document =>
                document.GetProperty("transport").GetString() == "faketcp" &&
                document.GetProperty("packetsUp").GetInt64() >= 1 &&
                document.GetProperty("paths").GetArrayLength() == 1 &&
                document.GetProperty("paths")[0].GetProperty("carrier").GetString() == "faketcp");
            Assert.False(stats.GetProperty("carrierAutoSelectionEnabled").GetBoolean());
            Assert.Equal(JsonValueKind.Null, stats.GetProperty("carrierAutoSelectedPath").ValueKind);
            await runCts.CancelAsync();
            Assert.Equal(0, await run.WaitAsync(TimeSpan.FromSeconds(15)));
            Assert.Equal(string.Empty, stderr.Text.Trim());
            await WaitForControlEventAsync(stdout, "stopped", timeoutMs: 2000);
            Assert.False(File.Exists(journalPath));
            Assert.True(createdDevice.IsDisposed);
            Assert.NotEmpty(platform.Restores);
        }
        finally
        {
            if (!run.IsCompleted)
            {
                await runCts.CancelAsync();
                try { await run.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            }
        }
    }

    private static Task<FakeTcpDatagramCarrier> ConnectFakeTcpAsync(IPEndPoint endpoint, byte[] psk, CancellationToken cancellationToken)
        => FakeTcpDatagramCarrier.ConnectAsync(endpoint, psk,
            new FakeTcpDatagramCarrierOptions { DialTimeout = TimeSpan.FromSeconds(8) }, cancellationToken).AsTask();

    [Fact]
    public async Task Gateway_WildcardUdpListener_AcceptsIpv4AndIpv6Clients()
    {
        int port = GetUnusedUdpPort();
        ServerConfigFile config = ServerConfigFile.Create(
            "wildcard-gateway-test", LatestTestPassword, "127.0.0.1", port,
            new IPEndPoint(IPAddress.IPv6Any, port));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        await using var gateway = new LatestLayer3Gateway(config.ListenEndpoint, config, credentials);
        await gateway.StartAsync(timeout.Token);
        Assert.Equal(AddressFamily.InterNetworkV6, gateway.LocalEndPoint.AddressFamily);
        Assert.Equal(port, gateway.LocalEndPoint.Port);
        byte[] psk = PasswordKeyDerivation.DerivePsk(LatestTestPassword);
        IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
        IPAddress clientV6 = IPAddress.Parse("fd74:7375:6261::1");
        IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
        IPAddress gatewayV6 = IPAddress.Parse("fd74:7375:6261::2");
        try
        {
            IPEndPoint v4Endpoint = new(IPAddress.Loopback, port);
            await using var v4 = new UdpTransportClient(v4Endpoint,
                RawClientOptions(psk, config, new InnerPrefix(clientV4, 32)));
            await v4.StartAsync(timeout.Token);
            await AssertEchoRoundTripAsync(v4, clientV4, gatewayV4, "wildcard-v4", timeout.Token);

            IPEndPoint v6Endpoint = new(IPAddress.IPv6Loopback, port);
            await using var v6 = new UdpTransportClient(v6Endpoint,
                RawClientOptions(psk, config, new InnerPrefix(clientV6, 128)));
            await v6.StartAsync(timeout.Token);
            await AssertEchoRoundTripAsync(v6, clientV6, gatewayV6, "wildcard-v6", timeout.Token);
            await WaitUntilCliAsync(() => gateway.ActiveSessionCount == 2, "wildcard IPv4 and IPv6 sessions");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    private static void AssertConfigInvalid(ServerConfigFile config)
    {
        CliOperationException error = Assert.Throws<CliOperationException>(() => config.Validate());
        Assert.Equal("E_SERVER_CONFIG_INVALID", error.Code);
    }

    [Fact]
    public async Task SetupServer_MultiPeer_GeneratesBoundCredentialsAndSecretFreeJson()
    {
        using var dir = new TempDir();
        int port = GetUnusedUdpPort();
        string configPath = Path.Combine(dir.Path, "peers.json");
        string uriTemplate = Path.Combine(dir.Path, "share-{name}.uri");
        CliResult result = await RunCliAsync(new[]
        {
            "setup", "server", "--port", port.ToString(), "--host", "127.0.0.1",
            "--listen", "127.0.0.1:" + port, "--config", configPath, "--uri-file", uriTemplate,
            "--peer", "alice:10.111.222.5/32,fd74:7375:6261::5/128",
            "--peer", "bob:10.111.222.9/32,fd74:7375:6261::9/128", "--json",
        });
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.Stderr);
        using (JsonDocument outputDocument = JsonDocument.Parse(result.Stdout))
        {
            JsonElement output = outputDocument.RootElement;
            Assert.True(output.GetProperty("ok").GetBoolean());
            Assert.Equal("peers", output.GetProperty("credentialMode").GetString());
            Assert.Equal(2, output.GetProperty("peerCount").GetInt32());
            Assert.Equal(JsonValueKind.Null, output.GetProperty("shareUri").ValueKind);
            Assert.Equal(JsonValueKind.Null, output.GetProperty("uriFile").ValueKind);
            Assert.Equal(JsonValueKind.Null, output.GetProperty("qrPng").ValueKind);
            Assert.False(output.GetProperty("containsSecret").GetBoolean());
            Assert.Equal(2, output.GetProperty("peers").GetArrayLength());
            Assert.Equal("alice", output.GetProperty("peers")[0].GetProperty("name").GetString());
            Assert.Equal("10.111.222.5/32", output.GetProperty("peers")[0].GetProperty("allowedClientPrefixes")[0].GetString());
            Assert.Equal(JsonValueKind.Null, output.GetProperty("peers")[0].GetProperty("shareUri").ValueKind);
            Assert.Equal(Path.Combine(dir.Path, "share-alice.uri"), output.GetProperty("peers")[0].GetProperty("uriFile").GetString());
            Assert.Equal(Path.Combine(dir.Path, "share-bob.uri"), output.GetProperty("peers")[1].GetProperty("uriFile").GetString());
        }
        ServerConfigFile config = ServerConfigFile.Load(configPath);
        Assert.Null(config.Password);
        Assert.Equal(2, config.Peers.Count);
        Assert.Equal("alice", config.Peers[0].Name);
        Assert.Equal("bob", config.Peers[1].Name);
        Assert.NotEqual(config.Peers[0].Password, config.Peers[1].Password);
        Assert.DoesNotContain(config.Peers[0].Password, result.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain(config.Peers[1].Password, result.Stdout, StringComparison.Ordinal);
        for (int i = 0; i < config.Peers.Count; i++)
        {
            ServerPeerConfigFile peer = config.Peers[i];
            string uriPath = Path.Combine(dir.Path, "share-" + peer.Name + ".uri");
            Assert.True(File.Exists(uriPath));
            string uri = await File.ReadAllTextAsync(uriPath);
            Assert.DoesNotContain(uri.Trim(), result.Stdout, StringComparison.Ordinal);
            ShareImportResult imported = ShareImport.ImportFile(uriPath);
            Assert.True(imported.Success, imported.Message);
            ShareProfile profile = imported.Profile!;
            Assert.Equal(peer.Name, profile.Name);
            Assert.Equal(peer.Password, profile.Password);
            Assert.Equal(CarrierSelectionMode.Udp, profile.Carrier);
            Assert.Equal(port, profile.ServerPort);
            Assert.Equal(16, profile.FecGeneration);
            Assert.Equal(2, profile.FecRepairs);
        }

        string rejectedConfig = Path.Combine(dir.Path, "rejected.json");
        string rejectedUri = Path.Combine(dir.Path, "rejected.uri");
        CliResult invalid = await RunCliAsync(new[]
        {
            "setup", "server", "--port", port.ToString(), "--host", "127.0.0.1",
            "--listen", "127.0.0.1:" + port, "--config", rejectedConfig, "--uri-file", rejectedUri,
            "--peer", "alice:10.111.222.5/32", "--peer", "bob:10.111.222.9/32", "--json",
        });
        Assert.Equal(2, invalid.ExitCode);
        Assert.Contains("{name}", invalid.Stderr, StringComparison.Ordinal);
        Assert.False(File.Exists(rejectedConfig));
        Assert.False(File.Exists(rejectedUri));
    }
}
