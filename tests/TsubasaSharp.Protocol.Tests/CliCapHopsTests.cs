using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.Protocol;
using TsubasaSharp.RelayPaths;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Protocol.Tests;

public sealed class CliCapHopsTests
{
    private const string TestPassphrase = "cap-hops-middle-relay-password-0123456789";
    private static readonly ulong MiddleCapabilities = ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapHops | ProtocolV2.CapDatagramPacket;

    [Fact]
    public async Task Middle_ForwardsTcpAndUdpStreams_AndReportsOwnAndNextHop()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        CancellationToken ct = timeout.Token;
        byte[] psk = PasswordKeyDerivation.DerivePsk(TestPassphrase);
        await using var echo = new EchoFixture();
        await using var exit = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null);
        await exit.StartAsync(ct);
        await using var middle = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null,
            middle: new RelayMiddleOptions(exit.LocalEndPoint, psk));
        await middle.StartAsync(ct);
        RelayStreamClient? client = null;
        try
        {
            client = await RelayStreamClient.ConnectAsync(middle.LocalEndPoint, psk, options: new RelayStreamClientOptions
            {
                EnableHopMetrics = true,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
            }, ct: ct);
            Assert.Equal(MiddleCapabilities, client.NegotiatedCapabilities);
            Assert.True(client.SupportsCapHops);

            byte[] tcpPayload = new byte[65_536];
            new Random(7001).NextBytes(tcpPayload);
            await using (Stream stream = await client.OpenStreamAsync("127.0.0.1", echo.TcpPort, ct))
            {
                await stream.WriteAsync(tcpPayload, ct);
                byte[] echoed = new byte[tcpPayload.Length];
                await stream.ReadExactlyAsync(echoed, ct);
                Assert.Equal(tcpPayload, echoed);
            }

            await using (RelayUdpFlow flow = await client.OpenUdpAsync("127.0.0.1", echo.UdpPort, ct))
            {
                byte[] datagram = new byte[512];
                new Random(7002).NextBytes(datagram);
                await flow.SendAsync(datagram, ct);
                RelayUdpDatagram? received = await flow.ReceiveAsync(TimeSpan.FromSeconds(10), ct);
                Assert.True(received.HasValue);
                Assert.Equal(datagram, received.Value.Payload.ToArray());
            }

            await client.RequestHopsAsync(ct);
            await WaitUntilAsync(() => client.HopStatuses.Count >= 2 && client.HopStatuses.Any(h => h.Hop == 1), 10, ct);
            IReadOnlyList<HopStatus> hops = client.HopStatuses;
            Assert.Equal(0, hops[0].Hop);
            Assert.Equal(1, hops[1].Hop);
            Assert.True(hops[0].WindowHigh > 0);
            Assert.True(hops[1].WindowHigh > 0);
            Assert.InRange(hops[1].Loss, 0, 1);
            Assert.True(hops[1].RateBytesPerSecond >= 0);
            Assert.Equal(0UL, client.NegotiatedCapabilities & (ProtocolV2.CapCarry | ProtocolV2.PrivateCapabilitiesMask));
            Assert.Equal(1, exit.ActiveSessions);
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
        }
    }

    [Fact]
    public async Task Middle_ForwardsRawIpBothWays_AndDefaultClientDoesNotOfferHops()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        byte[] psk = PasswordKeyDerivation.DerivePsk(TestPassphrase);
        byte[] payload = new byte[73];
        new Random(7003).NextBytes(payload);
        byte[] packet = new byte[20 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), (ushort)packet.Length);
        packet[8] = 64;
        packet[9] = 17;
        new byte[] { 10, 0, 0, 1 }.CopyTo(packet.AsSpan(12, 4));
        new byte[] { 10, 0, 0, 2 }.CopyTo(packet.AsSpan(16, 4));
        payload.CopyTo(packet, 20);

        var rawOptions = new TransportOptions
        {
            Psk = psk.ToArray(),
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            FecEnabled = false,
            ReorderEnabled = false,
            RequireDeclaredSource = false,
            KeepaliveInterval = TimeSpan.FromMilliseconds(100),
        };
        await using var rawExit = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), rawOptions);
        rawExit.DatagramReceived += d =>
        {
            if (d.Datagram.Payload.AsSpan().SequenceEqual(packet)) _ = rawExit.SendAsync(d.SessionId, d.Datagram.Payload);
        };
        await rawExit.StartAsync(ct);
        await using var middle = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null,
            middle: new RelayMiddleOptions(rawExit.LocalEndPoint, psk));
        await middle.StartAsync(ct);
        RelayStreamClient? client = null;
        try
        {
            client = await RelayStreamClient.ConnectAsync(middle.LocalEndPoint, psk, options: new RelayStreamClientOptions
            {
                EnableHopMetrics = true,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
            }, ct: ct);
            Assert.Equal(MiddleCapabilities, client.NegotiatedCapabilities);
            var received = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.RawIpDatagramReceived += d =>
            {
                if (d.Payload.AsSpan().SequenceEqual(packet)) received.TrySetResult(d);
            };
            await client.SendRawIpDatagramAsync(packet, ct);
            RawIpDatagram echoed = await received.Task.WaitAsync(TimeSpan.FromSeconds(12), ct);
            Assert.Equal(packet, echoed.Payload);
            Assert.Equal(IPAddress.Parse("10.0.0.1"), echoed.Source);
            Assert.Equal(IPAddress.Parse("10.0.0.2"), echoed.Destination);
            await WaitUntilAsync(() => rawExit.ActiveSessionCount == 1 && middle.ActiveSessions == 1, 10, ct);
            await WaitUntilAsync(() => client.HopStatuses.Count >= 1, 10, ct);
            Assert.Equal(1, rawExit.ActiveSessionCount);
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
        }

        // An ordinary client to the same middle negotiates exactly the pre-Hops public bit set.
        await using RelayStreamClient plain = await RelayStreamClient.ConnectAsync(middle.LocalEndPoint, psk,
            options: new RelayStreamClientOptions { HandshakeTimeout = TimeSpan.FromSeconds(15) }, ct: ct);
        Assert.Equal(ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapDatagramPacket, plain.NegotiatedCapabilities);
        Assert.False(plain.SupportsCapHops);
        await plain.RequestHopsAsync(ct);
    }

    [Fact]
    public async Task ThreeHopChain_ReportsBothMiddlesBeyondOrigin()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        CancellationToken ct = timeout.Token;
        byte[] psk = PasswordKeyDerivation.DerivePsk(TestPassphrase);
        await using var echo = new EchoFixture();
        await using var exit = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null);
        await exit.StartAsync(ct);
        await using var middle2 = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null,
            middle: new RelayMiddleOptions(exit.LocalEndPoint, psk));
        await middle2.StartAsync(ct);
        await using var middle1 = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null,
            middle: new RelayMiddleOptions(middle2.LocalEndPoint, psk));
        await middle1.StartAsync(ct);
        RelayStreamClient? client = null;
        try
        {
            client = await RelayStreamClient.ConnectAsync(middle1.LocalEndPoint, psk, options: new RelayStreamClientOptions
            {
                EnableHopMetrics = true,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
            }, ct: ct);
            Assert.Equal(MiddleCapabilities, client.NegotiatedCapabilities);
            byte[] payload = new byte[8192];
            new Random(7004).NextBytes(payload);
            await using (Stream stream = await client.OpenStreamAsync("127.0.0.1", echo.TcpPort, ct))
            {
                await stream.WriteAsync(payload, ct);
                byte[] echoed = new byte[payload.Length];
                await stream.ReadExactlyAsync(echoed, ct);
                Assert.Equal(payload, echoed);
            }
            DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(12);
            IReadOnlyList<HopStatus> hops = [];
            while (DateTime.UtcNow < deadline)
            {
                await client.RequestHopsAsync(ct);
                await Task.Delay(100, ct);
                hops = client.HopStatuses;
                if (hops.Count >= 3 && hops[1].WindowHigh > 0 && hops[2].WindowHigh > 0) break;
            }
            Assert.Equal(new[] { 0, 1, 2 }, hops.Select(h => h.Hop).ToArray());
            Assert.True(hops[1].WindowHigh > 0, "first middle did not report its measured onward link");
            Assert.True(hops[2].WindowHigh > 0, "second middle did not report its measured onward link");
            Assert.Equal(1, middle1.ActiveSessions);
            Assert.Equal(1, middle2.ActiveSessions);
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
        }
    }

    [Fact]
    public void Parse_RelayNextAndUpPassword_AreRelayOnly()
    {
        RunOptions options = CommandLine.Parse(new[]
        {
            "relay", "--listen", "127.0.0.1:42000", "--password", TestPassphrase,
            "--next", "127.0.0.1:42001", "--up-password", "next-hop-password-0123456789012345",
        }, _ => null);
        Assert.Equal(new IPEndPoint(IPAddress.Loopback, 42001), options.NextHop);
        Assert.Equal("next-hop-password-0123456789012345", options.UpstreamPassword);
        Assert.False(options.EnableHopMetrics);
        Assert.True(CommandLine.Parse(new[] { "socks5", "--listen", "127.0.0.1:42000", "--server", "127.0.0.1:42001", "--password", TestPassphrase, "--hops" }, _ => null).EnableHopMetrics);
        Assert.True(CommandLine.Parse(new[] { "http", "--listen", "127.0.0.1:42000", "--server", "127.0.0.1:42001", "--password", TestPassphrase, "--hops" }, _ => null).EnableHopMetrics);
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[] { "relay", "--listen", "127.0.0.1:42000", "--password", TestPassphrase, "--hops" }, _ => null));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
            { "relay", "--listen", "127.0.0.1:42000", "--password", TestPassphrase, "--up-password", "x" }, _ => null));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[]
            { "socks5", "--listen", "127.0.0.1:42000", "--server", "127.0.0.1:42001", "--password", TestPassphrase, "--next", "127.0.0.1:42002" }, _ => null));
    }

    [Fact]
    public async Task AttachedHost_ServesStreamsOnCallerServer_AndLeavesItAliveOnDispose()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        CancellationToken ct = timeout.Token;
        byte[] psk = PasswordKeyDerivation.DerivePsk(TestPassphrase);
        await using var echo = new EchoFixture();
        var options = new TransportOptions
        {
            Psk = psk.ToArray(),
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            FecEnabled = false,
            ReorderEnabled = false,
            MaxSessions = 8,
            RequireDeclaredSource = false,
        };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), options);
        var host = new RelayTransportHost(server);
        await host.StartAsync(ct);
        Assert.Equal(server.LocalEndPoint, host.LocalEndPoint);
        await server.StartAsync(ct);
        RelayStreamClient? client = null;
        try
        {
            client = await RelayStreamClient.ConnectAsync(server.LocalEndPoint, psk, options: new RelayStreamClientOptions
            {
                HandshakeTimeout = TimeSpan.FromSeconds(15),
            }, ct: ct);
            Assert.Equal(ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapDatagramPacket, client.NegotiatedCapabilities);
            byte[] payload = new byte[4096];
            new Random(7005).NextBytes(payload);
            await using (Stream stream = await client.OpenStreamAsync("127.0.0.1", echo.TcpPort, ct))
            {
                await stream.WriteAsync(payload, ct);
                byte[] echoed = new byte[payload.Length];
                await stream.ReadExactlyAsync(echoed, ct);
                Assert.Equal(payload, echoed);
            }
            await host.DisposeAsync();
            Assert.True(server.ActiveSessionCount >= 1, "attached host disposed the caller-owned transport server");
            Assert.True(client.IsAlive);
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, int seconds, CancellationToken ct)
    {
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(seconds);
        while (DateTime.UtcNow < deadline && !condition()) await Task.Delay(25, ct);
        Assert.True(condition(), "condition was not met before the deadline");
    }

    private sealed class EchoFixture : IAsyncDisposable
    {
        private readonly TcpListener _tcp = new(IPAddress.Loopback, 0);
        private readonly UdpClient _udp = new(new IPEndPoint(IPAddress.Loopback, 0));
        private readonly CancellationTokenSource _cts = new();
        public EchoFixture()
        {
            _tcp.Start();
            TcpPort = ((IPEndPoint)_tcp.LocalEndpoint).Port;
            UdpPort = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
            _ = Task.Run(TcpLoopAsync);
            _ = Task.Run(UdpLoopAsync);
        }
        public int TcpPort { get; }
        public int UdpPort { get; }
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
        private async Task UdpLoopAsync()
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    UdpReceiveResult received = await _udp.ReceiveAsync(_cts.Token);
                    await _udp.SendAsync(received.Buffer, received.RemoteEndPoint, _cts.Token);
                }
            } catch { }
        }
        public ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _tcp.Stop();
            _udp.Dispose();
            _cts.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
