using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Protocol.Tests;

public sealed partial class CliServerProductTests
{
    [Fact]
    public void Relay_NextListUpTransportAndPaths_ParseAndRejectConflicts()
    {
        RunOptions relay = CommandLine.Parse(new[]
        {
            "relay", "--listen", "127.0.0.1:4444", "--password", LatestTestPassword,
            "--next", "127.0.0.1:5001,[2001:db8::1]:5002,localhost:5003",
            "--up-transport", "faketcp", "--paths", "3",
        }, _ => null);
        Assert.Equal(new[]
        {
            new IPEndPoint(IPAddress.Loopback, 5001),
            new IPEndPoint(IPAddress.Parse("2001:db8::1"), 5002),
            new IPEndPoint(IPAddress.Parse("127.0.0.1"), 5003),
        }, relay.NextHops);
        Assert.Equal(CarrierSelectionMode.FakeTcp, relay.UpTransport);
        Assert.Equal(3, relay.Paths);
        Assert.NotNull(relay.NextHops);
        Assert.Equal(relay.NextHops[0], relay.NextHop);
        RunOptions defaults = CommandLine.Parse(new[]
            { "relay", "--listen", "127.0.0.1:4444", "--password", LatestTestPassword, "--next", "127.0.0.1:5001" }, _ => null);
        Assert.Null(defaults.UpTransport);
        Assert.Equal(1, defaults.Paths);
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
            { "relay", "--listen", "127.0.0.1:4444", "--password", LatestTestPassword, "--server", "127.0.0.1:5001" }, _ => null));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
            { "relay", "--listen", "127.0.0.1:4444", "--password", LatestTestPassword, "--next", "127.0.0.1:5001", "--up-transport", "tcp" }, _ => null));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
            { "relay", "--listen", "127.0.0.1:4444", "--password", LatestTestPassword, "--up-transport", "udp" }, _ => null));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
            { "relay", "--listen", "127.0.0.1:4444", "--password", LatestTestPassword, "--paths", "2" }, _ => null));
        CommandLineException hop = Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
            { "relay", "--listen", "127.0.0.1:4444", "--password", LatestTestPassword, "--next", "127.0.0.1:5001", "--hop", "5m" }, _ => null));
        Assert.Contains("not implemented", hop.Message);
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
            { "relay", "--listen", "127.0.0.1:4444", "--password", LatestTestPassword, "--next", string.Join(',', Enumerable.Repeat("127.0.0.1:5001", 17)) }, _ => null));
        Assert.Throws<CommandLineException>(() => TunCommand.Parse(new[] { "--profile", "unused", "--hop", "5m" }));
        Assert.Throws<ArgumentException>(() => new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), new byte[32], 8, null, null,
            middle: new RelayMiddleOptions(Array.Empty<IPEndPoint>(), new byte[32])));
    }

    [Fact]
    public async Task Middle_OrderedNextHops_FailsOverToLaterExit_WithFakeTcpUpstreamAndExtraPaths()
    {
        if (!FakeTcpCapabilities.Probe(AddressFamily.InterNetwork).Supported) return;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        CancellationToken ct = timeout.Token;
        byte[] psk = PasswordKeyDerivation.DerivePsk("v07-middle-ordered-next-list-password-0123456789");
        await using TopologyEchoFixture echo = new();
        await using var exit = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null,
            carrier: CarrierSelectionMode.FakeTcp);
        await exit.StartAsync(ct);
        Assert.True(exit.FakeTcpIngressEnabled);
        IPEndPoint unavailable = new(IPAddress.Loopback, UnusedUdpPortV07());
        await using var middle = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null,
            middle: new RelayMiddleOptions(new[] { unavailable, exit.LocalEndPoint }, psk, CarrierSelectionMode.FakeTcp, 2));
        await middle.StartAsync(ct);
        RelayStreamClient? client = null;
        try
        {
            client = await RelayStreamClient.ConnectAsync(middle.LocalEndPoint, psk, options: new RelayStreamClientOptions
            {
                EnableHopMetrics = true,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
            }, ct: ct);
            byte[] payload = new byte[4096];
            new Random(8701).NextBytes(payload);
            await using (Stream stream = await client.OpenStreamAsync("127.0.0.1", echo.TcpPort, ct))
            {
                await stream.WriteAsync(payload, ct);
                byte[] echoed = new byte[payload.Length];
                await stream.ReadExactlyAsync(echoed, ct);
                Assert.Equal(payload, echoed);
            }
            Assert.Equal(1, exit.ActiveSessions);
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
        }
    }

    [Fact]
    public async Task Tun_Via_ValidatesConflicts_AndPreservesInnerAndOuterCredentials()
    {
        using var dir = new TempDir();
        const string environmentName = "TSUBASA_TUN_VIA_OPTIONS";
        string profilePath = SaveLatestTunProfile(dir, 443, environmentName);
        Func<string, string?> environment = name => name == environmentName ? LatestTestPassword : null;
        const string outerPassword = "v07-tun-via-outer-password-0123456789-abcdef";
        TunCliOptions parsed = TunCommand.Parse(new[]
        {
            "--profile", profilePath, "--via", "127.0.0.1:5000", "--via-password", outerPassword,
            "--transport", "udp", "--ipv6", "off",
        });
        using (TunPreparedOptions prepared = await TunCommand.PrepareAsync(parsed, CancellationToken.None, environment: environment))
        {
            Assert.True(prepared.UsingVia);
            Assert.Equal(new IPEndPoint(IPAddress.Loopback, 5000), prepared.ServerEndPoint);
            Assert.Equal(new[] { prepared.ServerEndPoint }, prepared.ServerEndPoints);
            Assert.Equal(PasswordKeyDerivation.DerivePsk(LatestTestPassword), prepared.TransportOptions.Psk);
            Assert.Equal(PasswordKeyDerivation.DerivePsk(outerPassword), prepared.ViaPsk);
            Assert.NotEqual(prepared.ViaPsk, prepared.TransportOptions.Psk);
            Assert.Equal(CarrierSelectionMode.Udp, prepared.Transport);
        }
        await Assert.ThrowsAsync<CommandLineException>(() => TunCommand.PrepareAsync(parsed with { ViaPassword = LatestTestPassword }, CancellationToken.None, environment: environment));
        await Assert.ThrowsAsync<CommandLineException>(() => TunCommand.PrepareAsync(parsed with { ViaPassword = null }, CancellationToken.None, environment: environment));
        await Assert.ThrowsAsync<CommandLineException>(() => TunCommand.PrepareAsync(parsed with { Transport = CarrierSelectionMode.FakeTcp }, CancellationToken.None, environment: environment));
        await Assert.ThrowsAsync<CommandLineException>(() => TunCommand.PrepareAsync(parsed with { ServerList = "127.0.0.1:443" }, CancellationToken.None, environment: environment));
        await Assert.ThrowsAsync<CommandLineException>(() => TunCommand.PrepareAsync(parsed with { ViaPassword = null }, CancellationToken.None,
            environment: name => name == "TSUBASA_VIA_PASSWORD" ? null : environment(name)));
    }

    [Fact]
    public async Task Tun_Via_CarriesRawIpThroughAnObfuscatedOuterHop_AndOpensRequestedOuterPaths()
    {
        using var dir = new TempDir();
        const string environmentName = "TSUBASA_TUN_VIA_ROUNDTRIP";
        const string innerPassword = "v07-tun-via-inner-password-0123456789-abc";
        const string outerPassword = "v07-tun-via-outer-chain-password-9876543210";
        byte[] innerPsk = PasswordKeyDerivation.DerivePsk(innerPassword);
        byte[] outerPsk = PasswordKeyDerivation.DerivePsk(outerPassword);
        string profilePath = Path.Combine(dir.Path, "via-profile.json");
        ClientProfile profile = ClientProfile.Basic with
        {
            Name = "v07-tun-via",
            ServerHost = "127.0.0.1",
            ServerPort = 443,
            PasswordEnvironmentVariable = environmentName,
            FecRepairs = 0,
            Harq = false,
            Reorder = false,
        };
        profile.Validate();
        new ProfileStore(profilePath).Save(profile);
        IPEndPoint exitEndpoint = new(IPAddress.Loopback, UnusedUdpPortV07());
        byte[] payload = new byte[73];
        new Random(8702).NextBytes(payload);
        byte[] packet = new byte[20 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), (ushort)packet.Length);
        packet[8] = 64;
        packet[9] = 17;
        new byte[] { 10, 0, 0, 1 }.CopyTo(packet.AsSpan(12, 4));
        new byte[] { 10, 0, 0, 2 }.CopyTo(packet.AsSpan(16, 4));
        payload.CopyTo(packet, 20);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        using var serverObfs = new TsubasaSharp.Obfs.ObfsCodec(outerPsk);
        await using var exit = new RelayCarriedExit(new[] { exitEndpoint }, innerPsk, outerPsk, 8, obfs: serverObfs);
        exit.InnerServer.DatagramReceived += d =>
        {
            if (d.Datagram.Payload.AsSpan().SequenceEqual(packet)) _ = exit.InnerServer.SendAsync(d.SessionId, d.Datagram.Payload);
        };
        await exit.StartAsync(ct);
        TunCliOptions parsed = TunCommand.Parse(new[]
        {
            "--profile", profilePath, "--via", exitEndpoint.ToString(), "--via-password", outerPassword,
            "--obfs", "--obfs-prefix", "random", "--ipv6", "off", "--paths", "2",
        });
        using TunPreparedOptions prepared = await TunCommand.PrepareAsync(parsed, CancellationToken.None,
            environment: name => name == environmentName ? innerPassword : null);
        Assert.True(prepared.UsingVia);
        Assert.Equal(ObfsPrefix.Random, prepared.ObfsStyle);
        await using TunCarrierFailover tun = await TunCarrierFailover.ConnectAsync(prepared, ct);
        Assert.Equal("udp", tun.Transport);
        Assert.Equal("obfs-random", tun.Front);
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        tun.DatagramReceived += d =>
        {
            if (d.Payload.AsSpan().SequenceEqual(packet)) received.TrySetResult();
        };
        await tun.SendAsync(packet, ct);
        await received.Task.WaitAsync(TimeSpan.FromSeconds(20), ct);
        await tun.AddAdditionalUdpPathsAsync(2, ct);
        Assert.True(exit.ActiveChannelCount >= 1);
    }

    [Fact]
    public async Task Tun_Via_SingleEndpoint_ReconnectsAfterItsExitRestarts()
    {
        using var dir = new TempDir();
        const string environmentName = "TSUBASA_TUN_VIA_RECONNECT";
        const string innerPassword = "v07-tun-via-reconnect-inner-password-0123456789";
        const string outerPassword = "v07-tun-via-reconnect-outer-password-9876543210";
        byte[] innerPsk = PasswordKeyDerivation.DerivePsk(innerPassword);
        byte[] outerPsk = PasswordKeyDerivation.DerivePsk(outerPassword);
        string profilePath = Path.Combine(dir.Path, "via-reconnect-profile.json");
        ClientProfile profile = ClientProfile.Basic with
        {
            Name = "v07-tun-via-reconnect",
            ServerHost = "127.0.0.1",
            ServerPort = 443,
            PasswordEnvironmentVariable = environmentName,
            FecRepairs = 0,
            Harq = false,
            Reorder = false,
        };
        profile.Validate();
        new ProfileStore(profilePath).Save(profile);
        IPEndPoint exitEndpoint = new(IPAddress.Loopback, UnusedUdpPortV07());
        byte[] packet = new byte[20 + 73];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), (ushort)packet.Length);
        packet[8] = 64;
        packet[9] = 17;
        new byte[] { 10, 0, 0, 1 }.CopyTo(packet.AsSpan(12, 4));
        new byte[] { 10, 0, 0, 2 }.CopyTo(packet.AsSpan(16, 4));
        new Random(8703).NextBytes(packet.AsSpan(20));
        byte[] secondPacket = packet.ToArray();
        secondPacket[20] ^= 0xff;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        CancellationToken ct = timeout.Token;
        await using var firstExit = new RelayCarriedExit(new[] { exitEndpoint }, innerPsk, outerPsk, 8);
        firstExit.InnerServer.DatagramReceived += d =>
        {
            if (d.Datagram.Payload.AsSpan().SequenceEqual(packet)) _ = firstExit.InnerServer.SendAsync(d.SessionId, d.Datagram.Payload);
        };
        await firstExit.StartAsync(ct);
        TunCliOptions parsed = TunCommand.Parse(new[]
        {
            "--profile", profilePath, "--via", exitEndpoint.ToString(), "--via-password", outerPassword,
            "--ipv6", "off", "--idle-timeout-ms", "500",
        });
        using TunPreparedOptions prepared = await TunCommand.PrepareAsync(parsed, CancellationToken.None,
            environment: name => name == environmentName ? innerPassword : null);
        await using TunCarrierFailover tun = await TunCarrierFailover.ConnectAsync(prepared, ct);
        var firstReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        tun.DatagramReceived += d =>
        {
            if (d.Payload.AsSpan().SequenceEqual(packet)) firstReceived.TrySetResult();
        };
        await tun.SendAsync(packet, ct);
        await firstReceived.Task.WaitAsync(TimeSpan.FromSeconds(20), ct);
        UdpTransportClient firstClient = tun.Client;
        await firstExit.DisposeAsync();
        RelayCarriedExit? secondExit = null;
        try
        {
            // The only --via endpoint must be retried, not fail over to an empty candidate list.
            secondExit = new RelayCarriedExit(new[] { exitEndpoint }, innerPsk, outerPsk, 8);
            secondExit.InnerServer.DatagramReceived += d =>
            {
                if (d.Datagram.Payload.AsSpan().SequenceEqual(secondPacket)) _ = secondExit.InnerServer.SendAsync(d.SessionId, d.Datagram.Payload);
            };
            await secondExit.StartAsync(ct);
            // RawIpTunnelHost drives recovery through ReconnectAsync; a single --via endpoint must
            // still be retried rather than producing an empty candidate list.
            var recovered = await tun.ReconnectAsync(ct);
            Assert.False(ReferenceEquals(tun.Client, firstClient));
            Assert.Contains(exitEndpoint.Address, recovered.RelayAddresses!);
            Assert.False(tun.Client.Completion.IsCompleted);
            var secondReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            tun.DatagramReceived += d =>
            {
                if (d.Payload.AsSpan().SequenceEqual(secondPacket)) secondReceived.TrySetResult();
            };
            await tun.SendAsync(secondPacket, ct);
            await secondReceived.Task.WaitAsync(TimeSpan.FromSeconds(20), ct);
        }
        finally
        {
            if (secondExit is not null) await secondExit.DisposeAsync();
        }
    }

    private static int UnusedUdpPortV07()
    {
        using Socket socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    private sealed class TopologyEchoFixture : IAsyncDisposable
    {
        private readonly TcpListener _tcp = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        public TopologyEchoFixture()
        {
            _tcp.Start();
            TcpPort = ((IPEndPoint)_tcp.LocalEndpoint).Port;
            _ = Task.Run(TcpLoopAsync);
        }
        public int TcpPort { get; }
        private async Task TcpLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient accepted;
                try { accepted = await _tcp.AcceptTcpClientAsync(_cts.Token); } catch { return; }
                _ = Task.Run(async () =>
                {
                    using (accepted)
                    {
                        try
                        {
                            NetworkStream stream = accepted.GetStream();
                            byte[] buffer = new byte[16 * 1024];
                            while (true)
                            {
                                int read = await stream.ReadAsync(buffer, _cts.Token);
                                if (read == 0) break;
                                await stream.WriteAsync(buffer.AsMemory(0, read), _cts.Token);
                            }
                        } catch { }
                    }
                });
            }
        }
        public ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _tcp.Stop();
            _cts.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
