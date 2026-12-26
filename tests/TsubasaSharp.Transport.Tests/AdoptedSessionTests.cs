using System.Collections.Concurrent;
using System.Net;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class AdoptedSessionTests
{
    private static byte[] Key(byte value) => Enumerable.Repeat(value, 32).ToArray();

    private static (TransportNegotiatedSession Client, TransportNegotiatedSession Server) Pair(uint sessionId, byte c2s = 0x11, byte s2c = 0x22,
        ulong? capabilities = null)
    {
        ulong caps = capabilities ?? LatestCapabilities.Offered;
        return (new TransportNegotiatedSession(sessionId, isClient: true, caps, Key(c2s), Key(s2c)),
            new TransportNegotiatedSession(sessionId, isClient: false, caps, Key(c2s), Key(s2c)));
    }

    [Fact]
    public async Task AdoptedSession_ExternalPhaseOneKeys_SkipHandshakeAndEchoRawIp()
    {
        var options = new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(options);
        var received = new ConcurrentQueue<ServerDatagram>();
        server.DatagramReceived += d => { received.Enqueue(d); _ = server.SendAsync(d.SessionId, d.Datagram.Payload); };
        var opened = new ConcurrentQueue<ServerSessionInfo>();
        server.SessionOpened += info => opened.Enqueue(info);
        await server.StartAsync();
        (TransportNegotiatedSession clientNegotiated, TransportNegotiatedSession serverNegotiated) = Pair(0x10203040);
        (MemoryCarrier clientCarrier, MemoryCarrier serverCarrier) = MemoryCarrier.CreatePair();
        ServerSessionInfo adopted = await server.AdoptSessionAsync(serverNegotiated, TestSupport.Psk, serverCarrier);
        Assert.True(adopted.IsEstablished);
        Assert.Equal(0x10203040u, adopted.SessionId);
        Assert.Equal(LatestCapabilities.Offered, adopted.NegotiatedCapabilities);
        Assert.Single(opened);
        Assert.True(opened.TryDequeue(out ServerSessionInfo? openedInfo) && openedInfo.IsEstablished);
        var clientOptions = new TransportOptions
        {
            Psk = TestSupport.Psk,
            ReorderHold = TimeSpan.FromMilliseconds(10),
            InnerPrefixes = new[]
            {
                new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32),
                new InnerPrefix(IPAddress.Parse("2001:db8:10::10"), 128),
            },
        };
        await using var client = new UdpTransportClient(clientCarrier, new IPEndPoint(IPAddress.Loopback, 43210), clientOptions, clientNegotiated);
        var echoed = new ConcurrentQueue<RawIpDatagram>();
        var got = new SemaphoreSlim(0);
        client.DatagramReceived += d => { echoed.Enqueue(d); got.Release(); };
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(client.IsEstablished);
        Assert.Equal(0x10203040u, client.SessionId);
        Assert.Equal(LatestCapabilities.Offered, client.NegotiatedCapabilities);
        Assert.Equal(0L, client.Statistics.HandshakeInitiations);
        Assert.Equal(1L, client.Statistics.HandshakesCompleted);
        Assert.Equal(1L, server.Statistics.HandshakesCompleted);
        Assert.Equal(1L, server.Statistics.SessionsAccepted);
        byte[] v4 = TestSupport.V4("192.0.2.10", "198.51.100.7", 80);
        byte[] v6 = TestSupport.V6("2001:db8:10::10", "2001:4860:4860::8888", 81);
        foreach (byte[] packet in new[] { v4, v6 })
        {
            await client.SendAsync(packet);
            Assert.True(await got.WaitAsync(TimeSpan.FromSeconds(5)), "adopted session echo timed out");
            Assert.True(echoed.TryDequeue(out RawIpDatagram? delivered));
            Assert.Equal(packet, delivered.Payload);
        }
        Assert.Equal(2, received.Count);
        foreach (ServerDatagram delivered in received) Assert.Equal("", delivered.PeerName);
        Assert.Equal(TransportCarrierKind.Udp, server.GetCarrierKind(client.SessionId, 0));
        await server.DisposeAsync();
        Assert.False(serverCarrier.IsOpen);
    }

    [Fact]
    public async Task AdoptSession_KeyringLookupRejectsUnknownOrRefusedCredential_AndLeavesCarrierOwnedByCaller()
    {
        byte[] alicePsk = Key(0x33);
        byte[] refusedPsk = Key(0x44);
        var keyring = TransportPeerKeyring.Create(new[]
        {
            new TransportPeer("alice", alicePsk, new[] { new InnerPrefix(IPAddress.Parse("192.0.2.20"), 32) }),
            new TransportPeer("refused", refusedPsk, refuseReason: "disabled"),
        });
        var options = new TransportOptions { ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(options, keyring);
        server.DatagramReceived += d => { _ = server.SendAsync(d.SessionId, d.Datagram.Payload); };
        await server.StartAsync();
        (TransportNegotiatedSession clientNegotiated, TransportNegotiatedSession serverNegotiated) = Pair(0x22334455);
        (MemoryCarrier clientCarrier, MemoryCarrier serverCarrier) = MemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp, TransportCarrierKind.FakeTcp);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => server.AdoptSessionAsync(serverNegotiated, TestSupport.Psk, serverCarrier));
        Assert.True(serverCarrier.IsOpen);
        Assert.Equal(0, server.ActiveSessionCount);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => server.AdoptSessionAsync(serverNegotiated, refusedPsk, serverCarrier));
        Assert.True(serverCarrier.IsOpen);
        ServerSessionInfo adopted = await server.AdoptSessionAsync(serverNegotiated, alicePsk, serverCarrier);
        Assert.Equal("alice", adopted.PeerName);
        Assert.Equal(1, server.ActiveSessionCount);
        var clientOptions = new TransportOptions
        {
            Psk = alicePsk,
            ReorderHold = TimeSpan.FromMilliseconds(10),
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.20"), 32) },
        };
        await using var client = new UdpTransportClient(clientCarrier, new IPEndPoint(IPAddress.Loopback, 43211), clientOptions, clientNegotiated);
        var got = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.DatagramReceived += d => got.TrySetResult(d);
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(10));
        byte[] packet = TestSupport.V4("192.0.2.20", "198.51.100.9", 443);
        await client.SendAsync(packet);
        Assert.Equal(packet, (await TestSupport.WithTimeout(got.Task)).Payload);
        Assert.Equal(TransportCarrierKind.FakeTcp, server.GetCarrierKind(client.SessionId, 0));
    }

    [Fact]
    public async Task AdoptSession_RejectsWrongRoleUnsupportedCapsCapacityAndDuplicateId_WithoutConsumingCarrier()
    {
        var options = new TransportOptions { Psk = TestSupport.Psk, MaxSessions = 1, ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(options);
        await server.StartAsync();
        (_, TransportNegotiatedSession serverNegotiated) = Pair(0x33445566);
        (TransportNegotiatedSession wrongRole, _) = Pair(0x11111111);
        (MemoryCarrier c0, MemoryCarrier s0) = MemoryCarrier.CreatePair();
        await Assert.ThrowsAsync<ArgumentException>(() => server.AdoptSessionAsync(wrongRole, TestSupport.Psk, s0));
        Assert.True(s0.IsOpen);
        (_, TransportNegotiatedSession withStreams) = Pair(0x22222222, capabilities: LatestCapabilities.Offered | LatestCapabilities.CapStream);
        await Assert.ThrowsAsync<NotSupportedException>(() => server.AdoptSessionAsync(withStreams, TestSupport.Psk, s0));
        Assert.True(s0.IsOpen);
        ServerSessionInfo first = await server.AdoptSessionAsync(serverNegotiated, TestSupport.Psk, s0);
        Assert.Equal(1, server.ActiveSessionCount);
        (_, TransportNegotiatedSession secondSid) = Pair(0x44556677);
        (MemoryCarrier c1, MemoryCarrier s1) = MemoryCarrier.CreatePair();
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.AdoptSessionAsync(secondSid, TestSupport.Psk, s1));
        Assert.True(s1.IsOpen);
        (_, TransportNegotiatedSession duplicateSid) = Pair(first.SessionId, c2s: 0x55, s2c: 0x66);
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.AdoptSessionAsync(duplicateSid, TestSupport.Psk, s1));
        Assert.True(s1.IsOpen);
        Assert.Equal(1, server.ActiveSessionCount);
        await c0.DisposeAsync(); await c1.DisposeAsync(); await s1.DisposeAsync();
    }

    [Fact]
    public async Task AdoptSession_KeyringUpdateClosesAdoptedSession_AndClientCtorRequiresMatchingRoleAndOptions()
    {
        byte[] alicePsk = Key(0x33);
        var keyring = TransportPeerKeyring.Create(new[]
        {
            new TransportPeer("alice", alicePsk),
            new TransportPeer("bob", Key(0x44)),
        });
        var options = new TransportOptions { ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(options, keyring);
        await server.StartAsync();
        (TransportNegotiatedSession clientNegotiated, TransportNegotiatedSession serverNegotiated) = Pair(0x55667788);
        (MemoryCarrier clientCarrier, MemoryCarrier serverCarrier) = MemoryCarrier.CreatePair();
        ServerSessionInfo adopted = await server.AdoptSessionAsync(serverNegotiated, alicePsk, serverCarrier);
        Assert.Equal("alice", adopted.PeerName);
        var clientOptions = new TransportOptions { Psk = alicePsk, ReorderHold = TimeSpan.FromMilliseconds(10) };
        Assert.Throws<ArgumentException>(() => new UdpTransportClient(clientCarrier, new IPEndPoint(IPAddress.Loopback, 1), clientOptions, serverNegotiated));
        (TransportNegotiatedSession withStreams, _) = Pair(0x66778899, capabilities: LatestCapabilities.Offered | LatestCapabilities.CapStream);
        Assert.Throws<NotSupportedException>(() => new UdpTransportClient(clientCarrier, new IPEndPoint(IPAddress.Loopback, 1), clientOptions, withStreams));
        Assert.True(clientCarrier.IsOpen);
        var updated = TransportPeerKeyring.Create(new[] { new TransportPeer("bob", Key(0x44)) });
        Assert.Equal(1, server.UpdatePeerKeyring(updated));
        Assert.Equal(0, server.ActiveSessionCount);
        // Session removal is synchronous; carrier retirement (including flow teardown) is asynchronous.
        await TestSupport.WaitUntilAsync(() => !serverCarrier.IsOpen, TimeSpan.FromSeconds(5), "revoked adopted carrier retirement");
        await clientCarrier.DisposeAsync();
    }

    [Fact]
    public async Task AdoptedSession_BufferedCarrierDataDeliveredOnSubscribe_IsNotDroppedBeforeAttach()
    {
        var options = new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(options);
        await server.StartAsync();
        (TransportNegotiatedSession clientNegotiated, TransportNegotiatedSession serverNegotiated) = Pair(0x778899aa);
        (MemoryCarrier clientCarrier, MemoryCarrier serverCarrier) = MemoryCarrier.CreatePair();
        ServerSessionInfo adopted = await server.AdoptSessionAsync(serverNegotiated, TestSupport.Psk, serverCarrier);
        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.12", 53);
        await server.SendAsync(adopted.SessionId, packet);
        clientCarrier.DeliverBufferedOnSubscribe = true;
        var clientOptions = new TransportOptions
        {
            Psk = TestSupport.Psk,
            ReorderHold = TimeSpan.FromMilliseconds(10),
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) },
        };
        await using var client = new UdpTransportClient(clientCarrier, new IPEndPoint(IPAddress.Loopback, 43220), clientOptions, clientNegotiated);
        var got = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.DatagramReceived += d => got.TrySetResult(d);
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(10));
        RawIpDatagram delivered = await TestSupport.WithTimeout(got.Task);
        Assert.Equal(packet, delivered.Payload);
        Assert.Equal(0L, client.Statistics.HandshakeInitiations);
        Assert.Equal(1L, client.Statistics.DataFramesReceived);
    }
}
