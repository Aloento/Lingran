using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using TsubasaSharp.Client.Core.Tunneling;
using TsubasaSharp.Client.Transport;
using TsubasaSharp.Transport;
using Xunit;

namespace TsubasaSharp.Client.Transport.Tests;

public sealed class LatestRawIpTunnelClientTests
{
    private static readonly byte[] Psk = Enumerable.Range(1, 32).Select(static value => (byte)value).ToArray();

    private static RawIpTunnelClientOptions Options(IReadOnlyList<IPEndPoint> servers, int mtu = 1380) => new()
    {
        Psk = Psk,
        Servers = servers,
        InnerAddresses = new[] { TunnelCidr.Parse("10.99.0.2/32"), TunnelCidr.Parse("fd99::2/128") },
        TunMtu = mtu,
    };

    private static TransportOptions ServerOptions() => new()
    {
        Psk = Psk,
        ReorderHold = TimeSpan.FromMilliseconds(10),
    };

    private static async Task<UdpTransportServer> StartServerAsync(IPAddress address, bool echo, bool answerIpv6Echo = true, int ipv6EchoDelayMs = 0)
    {
        var server = new UdpTransportServer(new IPEndPoint(address, 0), ServerOptions());
        if (echo || answerIpv6Echo)
        {
            server.DatagramReceived += datagram =>
            {
                try
                {
                    byte[] payload = datagram.Datagram.Payload;
                    bool isEchoRequest = payload.Length >= 48 && (payload[0] >> 4) == 6 && payload[6] == 58 &&
                        payload[40] == 128 && payload[41] == 0;
                    byte[]? response = null;
                    int delayMs = 0;
                    if (isEchoRequest)
                    {
                        if (answerIpv6Echo)
                        {
                            response = BuildIpv6EchoReply(payload);
                            delayMs = ipv6EchoDelayMs;
                        }
                    }
                    else if (echo)
                    {
                        response = payload;
                    }
                    if (response is null) return;
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            if (delayMs > 0) await Task.Delay(delayMs);
                            await server.SendAsync(datagram.SessionId, response);
                        }
                        catch (Exception)
                        {
                        }
                    });
                }
                catch (Exception) { }
            };
        }
        await server.StartAsync();
        return server;
    }

    private static ushort Checksum(ReadOnlySpan<byte> header)
    {
        uint sum = 0;
        for (int i = 0; i + 1 < header.Length; i += 2)
            sum += BinaryPrimitives.ReadUInt16BigEndian(header[i..]);
        if ((header.Length & 1) != 0) sum += (uint)header[^1] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static byte[] BuildIpv6EchoReply(byte[] request)
    {
        byte[] reply = (byte[])request.Clone();
        reply[40] = 129;
        byte[] oldSource = request.AsSpan(8, 16).ToArray();
        request.AsSpan(24, 16).CopyTo(reply.AsSpan(8, 16));
        oldSource.CopyTo(reply.AsSpan(24, 16));
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(42, 2), 0);
        int upperLength = reply.Length - 40;
        var pseudo = new byte[40 + upperLength];
        reply.AsSpan(8, 32).CopyTo(pseudo.AsSpan(0, 32));
        BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(32, 4), (uint)upperLength);
        pseudo[39] = 58;
        reply.AsSpan(40).CopyTo(pseudo.AsSpan(40));
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(42, 2), Checksum(pseudo));
        return reply;
    }

    private static byte[] V4(string source, string destination, int payloadLength)
    {
        var packet = new byte[20 + payloadLength];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), (ushort)packet.Length);
        packet[8] = 64;
        packet[9] = 17;
        IPAddress.Parse(source).GetAddressBytes().CopyTo(packet, 12);
        IPAddress.Parse(destination).GetAddressBytes().CopyTo(packet, 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10), Checksum(packet.AsSpan(0, 20)));
        for (int i = 20; i < packet.Length; i++) packet[i] = (byte)(i * 7);
        return packet;
    }

    private static byte[] V6(string source, string destination, int payloadLength)
    {
        var packet = new byte[40 + payloadLength];
        BinaryPrimitives.WriteUInt32BigEndian(packet, 0x60000000u);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), (ushort)payloadLength);
        packet[6] = 17;
        packet[7] = 64;
        IPAddress.Parse(source).GetAddressBytes().CopyTo(packet, 8);
        IPAddress.Parse(destination).GetAddressBytes().CopyTo(packet, 24);
        for (int i = 40; i < packet.Length; i++) packet[i] = (byte)(i * 5);
        return packet;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string what)
    {
        DateTime end = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (!condition())
        {
            if (DateTime.UtcNow >= end) throw new TimeoutException("condition not reached: " + what);
            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    [Fact]
    public async Task EchoesRawIpv4_DeclaresPrefixes_AndPreservesPacket()
    {
        await using UdpTransportServer server = await StartServerAsync(IPAddress.Loopback, echo: true);
        await using var client = new LatestRawIpTunnelClient(Options(new[] { server.LocalEndPoint }));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);

        Assert.True(client.IsActive);
        await WaitUntilAsync(() => server.Sessions.Count == 1 && server.Sessions[0].ClientPrefixes.Count == 2, "declared prefixes");
        ServerSessionInfo session = server.Sessions[0];
        Assert.True(session.IsEstablished);
        Assert.Contains(new InnerPrefix(IPAddress.Parse("10.99.0.2"), 32), session.ClientPrefixes);
        Assert.Contains(new InnerPrefix(IPAddress.Parse("fd99::2"), 128), session.ClientPrefixes);

        byte[] packet = V4("10.99.0.2", "198.51.100.9", 100);
        Assert.True(await client.SendPacketAsync(packet));
        byte[] received = new byte[1380];
        int length = await client.ReceivePacketAsync(received, cts.Token);
        Assert.Equal(packet.Length, length);
        Assert.Equal(packet, received.AsSpan(0, length).ToArray());
    }

    [Fact]
    public async Task EchoesRawIpv6_DeclaresPrefixes_AndPreservesPacket()
    {
        if (!Socket.OSSupportsIPv6) return;
        await using UdpTransportServer server = await StartServerAsync(IPAddress.IPv6Loopback, echo: true);
        await using var client = new LatestRawIpTunnelClient(Options(new[] { server.LocalEndPoint }));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);

        Assert.True(client.IsActive);
        await WaitUntilAsync(() => server.Sessions.Count == 1 && server.Sessions[0].ClientPrefixes.Count == 2, "IPv6 declared prefixes");
        Assert.Contains(new InnerPrefix(IPAddress.Parse("fd99::2"), 128), server.Sessions[0].ClientPrefixes);

        var probe = Assert.IsAssignableFrom<IRawIpTunnelClientIpv6Probe>(client);
        Assert.Single(probe.EffectiveInnerAddresses);
        Assert.Equal(AddressFamily.InterNetwork, probe.EffectiveInnerAddresses[0].AddressFamily);
        Assert.Single(probe.EffectiveOptions.InnerAddresses);
        byte[] packet = V6("fd99::2", "2001:db8::99", 64);
        Assert.False(await client.SendPacketAsync(packet));
        Assert.True(await probe.ProbeIpv6GatewayAsync(timeout: TimeSpan.FromSeconds(5)));
        Assert.Equal(2, probe.EffectiveInnerAddresses.Count);
        Assert.Equal(2, probe.EffectiveOptions.InnerAddresses.Count);
        Assert.Equal(1380, probe.EffectiveOptions.TunMtu);
        probe.EffectiveOptions.Validate();
        Assert.True(await client.SendPacketAsync(packet));
        byte[] received = new byte[1380];
        int length = await client.ReceivePacketAsync(received, cts.Token);
        Assert.Equal(packet.Length, length);
        Assert.Equal(packet, received.AsSpan(0, length).ToArray());
    }

    [Fact]
    public async Task ProbeWithoutReply_KeepsIpv6Blocked_AndIpv4StillEchoes()
    {
        await using UdpTransportServer server = await StartServerAsync(IPAddress.Loopback, echo: true, answerIpv6Echo: false);
        await using var client = new LatestRawIpTunnelClient(Options(new[] { server.LocalEndPoint }));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);
        var probe = Assert.IsAssignableFrom<IRawIpTunnelClientIpv6Probe>(client);

        byte[] ipv6 = V6("fd99::2", "2001:db8::99", 16);
        Assert.False(await client.SendPacketAsync(ipv6));
        Assert.False(await probe.ProbeIpv6GatewayAsync(timeout: TimeSpan.FromMilliseconds(350), cancellationToken: cts.Token));
        Assert.True(client.IsActive);
        Assert.Single(probe.EffectiveInnerAddresses);
        Assert.Equal(AddressFamily.InterNetwork, probe.EffectiveInnerAddresses[0].AddressFamily);
        Assert.Single(probe.EffectiveOptions.InnerAddresses);
        probe.EffectiveOptions.Validate();
        Assert.False(await client.SendPacketAsync(ipv6));

        // A v6 packet pushed by the server after the failed probe must also be dropped locally.
        await server.SendAsync(server.Sessions[0].SessionId, V6("2001:db8::99", "fd99::2", 16));
        byte[] ipv4 = V4("10.99.0.2", "198.51.100.9", 30);
        Assert.True(await client.SendPacketAsync(ipv4));
        byte[] received = new byte[1380];
        int length = await client.ReceivePacketAsync(received, cts.Token);
        Assert.Equal(ipv4, received.AsSpan(0, length).ToArray());
    }

    [Fact]
    public async Task ProbeWithInvalidChecksumReply_DoesNotEnableIpv6()
    {
        await using UdpTransportServer server = await StartServerAsync(IPAddress.Loopback, echo: false, answerIpv6Echo: false);
        server.DatagramReceived += datagram =>
        {
            try
            {
                byte[] payload = datagram.Datagram.Payload;
                if (payload.Length >= 48 && (payload[0] >> 4) == 6 && payload[6] == 58 &&
                    payload[40] == 128 && payload[41] == 0)
                {
                    byte[] reply = BuildIpv6EchoReply(payload);
                    reply[42] ^= 0x01;
                    _ = server.SendAsync(datagram.SessionId, reply);
                }
            }
            catch (Exception)
            {
            }
        };
        await using var client = new LatestRawIpTunnelClient(Options(new[] { server.LocalEndPoint }));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);
        var probe = Assert.IsAssignableFrom<IRawIpTunnelClientIpv6Probe>(client);

        Assert.False(await probe.ProbeIpv6GatewayAsync(timeout: TimeSpan.FromMilliseconds(400), cancellationToken: cts.Token));
        Assert.Single(probe.EffectiveInnerAddresses);
        Assert.False(await client.SendPacketAsync(V6("fd99::2", "2001:db8::99", 16)));
    }

    [Fact]
    public async Task Probe_DoesNotConsumeQueuedIpv4_AndCancellationLeavesIpv6Blocked()
    {
        await using UdpTransportServer server = await StartServerAsync(IPAddress.Loopback, echo: true, ipv6EchoDelayMs: 500);
        await using var client = new LatestRawIpTunnelClient(Options(new[] { server.LocalEndPoint }));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);
        var probe = Assert.IsAssignableFrom<IRawIpTunnelClientIpv6Probe>(client);

        byte[] queued = V4("10.99.0.2", "198.51.100.9", 24);
        Assert.True(await client.SendPacketAsync(queued));
        using (var probeCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(150)))
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
                await probe.ProbeIpv6GatewayAsync(timeout: TimeSpan.FromSeconds(5), cancellationToken: probeCts.Token));
        }
        Assert.Single(probe.EffectiveInnerAddresses);
        Assert.False(await client.SendPacketAsync(V6("fd99::2", "2001:db8::99", 16)));

        Assert.True(await probe.ProbeIpv6GatewayAsync(timeout: TimeSpan.FromSeconds(5), cancellationToken: cts.Token));
        Assert.Equal(2, probe.EffectiveInnerAddresses.Count);
        byte[] received = new byte[1380];
        int length = await client.ReceivePacketAsync(received, cts.Token);
        Assert.Equal(queued, received.AsSpan(0, length).ToArray());

        // Probe replies (including delayed replies from the canceled attempt and retries) must never appear
        // in the application receive queue after IPv6 becomes usable.
        byte[] ipv6 = V6("fd99::2", "2001:db8::99", 32);
        Assert.True(await client.SendPacketAsync(ipv6));
        length = await client.ReceivePacketAsync(received, cts.Token);
        Assert.Equal(ipv6, received.AsSpan(0, length).ToArray());
        await Task.Delay(450);
        using var shortWait = new CancellationTokenSource(TimeSpan.FromMilliseconds(80));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await client.ReceivePacketAsync(received, shortWait.Token));
    }

    [Fact]
    public async Task StartAsync_TriesServersSequentially_ThenUsesTheSecondEndpoint()
    {
        // A bound UDP socket that never answers makes the first attempt hit the engine's connect timeout.
        await using var silent = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), ServerOptions());
        await using UdpTransportServer live = await StartServerAsync(IPAddress.Loopback, echo: true);
        await using IRawIpTunnelClient client = new LatestRawIpTunnelClientFactory().Create(
            Options(new[] { silent.LocalEndPoint, live.LocalEndPoint }));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));

        await client.StartAsync(cts.Token);

        Assert.True(client.IsActive);
        await WaitUntilAsync(() => live.Sessions.Count == 1 && live.Sessions[0].IsEstablished, "second server session");
        byte[] packet = V4("10.99.0.2", "198.51.100.20", 16);
        Assert.True(await client.SendPacketAsync(packet));
        byte[] received = new byte[1380];
        int length = await client.ReceivePacketAsync(received, cts.Token);
        Assert.Equal(packet.Length, length);
    }

    [Fact]
    public async Task StartAsync_Cancellation_FaultsCompletion_AndLeavesClientInactive()
    {
        await using var silent = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), ServerOptions());
        await using IRawIpTunnelClient client = new LatestRawIpTunnelClient(Options(new[] { silent.LocalEndPoint }));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await client.StartAsync(cts.Token));

        Assert.False(client.IsActive);
        Assert.True(client.Completion.IsFaulted);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.Completion);
        Assert.False(await client.SendPacketAsync(V4("10.99.0.2", "198.51.100.9", 4)));
        Assert.Equal(0, await client.ReceivePacketAsync(new byte[1380]));
    }

    [Fact]
    public async Task StartAsync_FailurePreservesEngineError_AndFaultsCompletion()
    {
        await using IRawIpTunnelClient client = new LatestRawIpTunnelClient(
            Options(new[] { new IPEndPoint(IPAddress.Loopback, 1) }, mtu: 10));

        ArgumentOutOfRangeException thrown = await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () => await client.StartAsync());

        Assert.Equal("InnerMtu", thrown.ParamName);
        Assert.False(client.IsActive);
        Assert.True(client.Completion.IsFaulted);
        ArgumentOutOfRangeException observed = await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.Completion);
        Assert.Contains("InnerMtu", observed.Message);
    }

    [Fact]
    public async Task SendPacketAsync_ReturnsFalse_WhenInactiveOversizeMalformedOrQueueFull()
    {
        await using var silent = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), ServerOptions());
        IRawIpTunnelClient inactive = new LatestRawIpTunnelClient(Options(new[] { silent.LocalEndPoint }));
        byte[] sample = V4("10.99.0.2", "198.51.100.9", 20);
        Assert.False(await inactive.SendPacketAsync(sample));
        await inactive.DisposeAsync();

        await using UdpTransportServer server = await StartServerAsync(IPAddress.Loopback, echo: false);
        await using IRawIpTunnelClient client = new LatestRawIpTunnelClient(Options(new[] { server.LocalEndPoint }));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);
        Assert.True(client.IsActive);

        Assert.False(await client.SendPacketAsync(new byte[1381]));
        Assert.False(await client.SendPacketAsync(new byte[20]));
        Assert.False(await client.SendPacketAsync(sample.AsSpan(0, 12).ToArray()));
        Assert.True(await client.SendPacketAsync(sample));
        await Assert.ThrowsAsync<ArgumentException>(async () => await client.ReceivePacketAsync(new byte[8]));

        // The bounded send queue must reject work once the producer outruns the UDP send pump.
        int rejected = 0;
        for (int i = 0; i < 5000; i++)
        {
            if (!await client.SendPacketAsync(sample)) rejected++;
        }
        Assert.True(rejected > 0);
        Assert.True(client.IsActive);

        await client.DisposeAsync();
        Assert.False(await client.SendPacketAsync(sample));
    }

    [Fact]
    public async Task DisposeAsync_CancelsSession_CompletesNormally_AndReturnsZeroOnReceive()
    {
        await using UdpTransportServer server = await StartServerAsync(IPAddress.Loopback, echo: true);
        var client = new LatestRawIpTunnelClient(Options(new[] { server.LocalEndPoint }));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);
        Assert.True(client.IsActive);

        await client.DisposeAsync();
        await client.DisposeAsync();

        Assert.False(client.IsActive);
        Assert.True(client.Completion.IsCompletedSuccessfully);
        Assert.False(await client.SendPacketAsync(V4("10.99.0.2", "198.51.100.9", 4)));
        Assert.Equal(0, await client.ReceivePacketAsync(new byte[1380]));
    }

    [Fact]
    public async Task EngineFault_AfterStart_FaultsCompletionWithEngineMessage()
    {
        await using UdpTransportServer server = await StartServerAsync(IPAddress.Loopback, echo: true);
        await using var client = new LatestRawIpTunnelClient(Options(new[] { server.LocalEndPoint }));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);
        UdpTransportClient engine = Assert.IsType<UdpTransportClient>(client.Engine);

        MethodInfo fail = typeof(UdpTransportClient).GetMethod("FailLocked", BindingFlags.Instance | BindingFlags.NonPublic)!;
        fail.Invoke(engine, new object?[] { "simulated latest transport fault", null });

        InvalidOperationException observed = await Assert.ThrowsAsync<InvalidOperationException>(() => client.Completion.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal("simulated latest transport fault", observed.Message);
        Assert.False(client.IsActive);
        Assert.False(await client.SendPacketAsync(V4("10.99.0.2", "198.51.100.9", 4)));
        Assert.Equal(0, await client.ReceivePacketAsync(new byte[1380]));
    }

    [Fact]
    public async Task EngineClosingUnexpectedly_FaultsCompletion()
    {
        await using UdpTransportServer server = await StartServerAsync(IPAddress.Loopback, echo: true);
        await using var client = new LatestRawIpTunnelClient(Options(new[] { server.LocalEndPoint }));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);
        await client.Engine!.DisposeAsync();

        IOException observed = await Assert.ThrowsAsync<IOException>(() => client.Completion.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Contains("closed unexpectedly", observed.Message);
        Assert.False(client.IsActive);
    }

    [Fact]
    public async Task SocketHook_RunsBeforeBind_AndFailureAbortsStart()
    {
        await using UdpTransportServer server = await StartServerAsync(IPAddress.Loopback, echo: true);
        bool called = false;
        bool wasBound = true;
        var factory = new LatestRawIpTunnelClientFactory(socket =>
        {
            called = true;
            wasBound = socket.IsBound;
        });
        await using IRawIpTunnelClient client = factory.Create(Options(new[] { server.LocalEndPoint }));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);
        Assert.True(called);
        Assert.False(wasBound);
        Assert.True(client.IsActive);

        var failing = new LatestRawIpTunnelClientFactory(_ => throw new InvalidOperationException("VpnService protect failed."));
        await using IRawIpTunnelClient refused = failing.Create(Options(new[] { server.LocalEndPoint }));
        InvalidOperationException observed = await Assert.ThrowsAsync<InvalidOperationException>(async () => await refused.StartAsync(cts.Token));
        Assert.Equal("VpnService protect failed.", observed.Message);
        Assert.True(refused.Completion.IsFaulted);
        Assert.False(refused.IsActive);
        InvalidOperationException completion = await Assert.ThrowsAsync<InvalidOperationException>(() => refused.Completion);
        Assert.Equal("VpnService protect failed.", completion.Message);
    }
}
