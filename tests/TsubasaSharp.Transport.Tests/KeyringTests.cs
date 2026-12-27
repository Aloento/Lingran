using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class KeyringTests
{
    private static byte[] Key(byte fill)
    {
        var key = new byte[32];
        Array.Fill(key, fill);
        return key;
    }

    private static TransportOptions ClientOptions(byte[] psk, params InnerPrefix[] prefixes) => new()
    {
        Psk = psk,
        InnerPrefixes = prefixes,
        ReorderHold = TimeSpan.FromMilliseconds(10),
        ConnectTimeout = TimeSpan.FromSeconds(5),
    };

    private static byte[] Hello(byte[] psk, byte[] ephemeral) => HandshakeCodec.BuildInit(psk, ephemeral,
        DateTimeOffset.UtcNow.ToUnixTimeSeconds(), LatestCapabilities.Version, LatestCapabilities.Version, LatestCapabilities.Offered);

    private static void ExpectSilentDatagram(Socket probe, byte[] hello)
    {
        probe.Send(hello);
        var buffer = new byte[512];
        try
        {
            int received = probe.Receive(buffer);
            Assert.Fail("server answered a handshake that should have been ignored (" + received + " bytes)");
        }
        catch (SocketException ex)
        {
            Assert.True(ex.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock,
                "expected a quiet socket, got " + ex.SocketErrorCode);
        }
    }

    [Fact]
    public async Task MultiPsk_AuthenticatesByName_AppliesBoundPrefixesAndReservedAddressPolicy()
    {
        byte[] aliceKey = Key(0x11), bobKey = Key(0x22), sharedKey = Key(0x33);
        var aliceV4 = new InnerPrefix(IPAddress.Parse("10.20.0.2"), 32);
        var aliceV6 = new InnerPrefix(IPAddress.Parse("2001:db8:20::2"), 128);
        var bobV4 = new InnerPrefix(IPAddress.Parse("10.20.0.3"), 32);
        var alice = new TransportPeer("alice", aliceKey, new[] { aliceV4, aliceV6 });
        var bob = new TransportPeer("bob", bobKey, new[] { bobV4 });
        TransportPeerKeyring keyring = TransportPeerKeyring.Create(new[] { alice, bob }, sharedKey);
        var serverOptions = new TransportOptions { Psk = [], ReorderHold = TimeSpan.FromMilliseconds(10), MaxSessions = 4 };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), serverOptions, keyring);
        var opened = new ConcurrentQueue<ServerSessionInfo>();
        var updated = new ConcurrentQueue<ServerSessionInfo>();
        var received = new ConcurrentQueue<ServerDatagram>();
        server.SessionOpened += info => opened.Enqueue(info);
        server.SessionUpdated += info => updated.Enqueue(info);
        server.DatagramReceived += d =>
        {
            received.Enqueue(d);
            try { _ = server.SendAsync(d.SessionId, d.Datagram.Payload); } catch { /* closed session */ }
        };
        await server.StartAsync();

        // The shared key is unbound: it may not take an address bound to alice.
        await using var shared = new UdpTransportClient(server.LocalEndPoint, ClientOptions(sharedKey, aliceV4));
        var sharedEcho = new ConcurrentQueue<RawIpDatagram>();
        shared.DatagramReceived += d => sharedEcho.Enqueue(d);
        using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20))) await shared.StartAsync(cts.Token);
        await TestSupport.WaitUntilAsync(() => server.ActiveSessionCount == 1, TimeSpan.FromSeconds(5), "shared session");
        byte[] rogue = TestSupport.V4("10.20.0.2", "198.51.100.5", 37);
        await shared.SendAsync(rogue);
        await TestSupport.WaitUntilAsync(() => server.Statistics.PolicyDropped >= 1, TimeSpan.FromSeconds(5), "reserved address drop");
        await TestSupport.WaitUntilAsync(() => server.Statistics.DataFramesReceived >= 1, TimeSpan.FromSeconds(5), "rogue data processed");
        Assert.Empty(received);
        Assert.Null(server.FindSessionByInnerAddress(aliceV4.Address));
        Assert.Empty(sharedEcho);

        await using var aliceClient = new UdpTransportClient(server.LocalEndPoint, ClientOptions(aliceKey, aliceV4, aliceV6));
        await using var bobClient = new UdpTransportClient(server.LocalEndPoint, ClientOptions(bobKey, bobV4));
        var aliceEcho = new ConcurrentQueue<RawIpDatagram>();
        var bobEcho = new ConcurrentQueue<RawIpDatagram>();
        aliceClient.DatagramReceived += d => aliceEcho.Enqueue(d);
        bobClient.DatagramReceived += d => bobEcho.Enqueue(d);
        using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20)))
            await Task.WhenAll(aliceClient.StartAsync(cts.Token), bobClient.StartAsync(cts.Token));
        await TestSupport.WaitUntilAsync(() => server.ActiveSessionCount == 3 && server.Sessions.All(s => s.IsEstablished), TimeSpan.FromSeconds(8), "three established sessions");
        await TestSupport.WaitUntilAsync(() => server.FindSessionByInnerAddress(aliceV4.Address) == aliceClient.SessionId
            && server.FindSessionByInnerAddress(bobV4.Address) == bobClient.SessionId, TimeSpan.FromSeconds(5), "bound addresses");
        Assert.Equal(aliceClient.SessionId, server.FindSessionByInnerAddress(aliceV4.Address));
        Assert.NotEqual(shared.SessionId, server.FindSessionByInnerAddress(aliceV4.Address));
        await TestSupport.WaitUntilAsync(() => opened.Count == 3, TimeSpan.FromSeconds(5), "opened events");
        // In-pieces 1-RTT completes the key inside the handshake, so a session first reported
        // through SessionOpened is already established.
        Assert.All(opened, info => Assert.True(info.IsEstablished));
        Assert.All(opened, info => Assert.NotEqual(default, info.OpenedAt));
        Assert.All(opened, info => Assert.NotNull(info.Statistics));
        Assert.Equal(new[] { "", "alice", "bob" }, opened.Select(o => o.PeerName).OrderBy(n => n, StringComparer.Ordinal).ToArray());
        await TestSupport.WaitUntilAsync(() => updated.Any(i => i.PeerName == "alice" && i.IsEstablished && i.ClientPrefixes.Contains(aliceV4) && i.ClientPrefixes.Contains(aliceV6)),
            TimeSpan.FromSeconds(5), "alice established+prefix update");
        Assert.Contains(server.Sessions, s => s.PeerName == "alice" && s.SessionId == aliceClient.SessionId && s.Statistics != null && s.Statistics.DataFramesReceived >= 0);
        Assert.DoesNotContain(server.Sessions, s => s.PeerName == "" && s.ClientPrefixes.Count > 0);

        byte[] alice4 = TestSupport.V4("10.20.0.2", "198.51.100.20", 61);
        byte[] alice6 = TestSupport.V6("2001:db8:20::2", "2001:db8:20::99", 48);
        byte[] bob4 = TestSupport.V4("10.20.0.3", "198.51.100.30", 33);
        await aliceClient.SendAsync(alice4);
        await aliceClient.SendAsync(alice6);
        await bobClient.SendAsync(bob4);
        await TestSupport.WaitUntilAsync(() => aliceEcho.Any(d => d.Payload.SequenceEqual(alice4)) && aliceEcho.Any(d => d.Payload.SequenceEqual(alice6)),
            TimeSpan.FromSeconds(8), "alice v4+v6 echo");
        await TestSupport.WaitUntilAsync(() => bobEcho.Any(d => d.Payload.SequenceEqual(bob4)), TimeSpan.FromSeconds(8), "bob v4 echo");
        await TestSupport.WaitUntilAsync(() => received.Any(d => d.Datagram.Payload.SequenceEqual(alice4)) && received.Any(d => d.Datagram.Payload.SequenceEqual(bob4)),
            TimeSpan.FromSeconds(5), "gateway datagrams");
        ServerDatagram aliceDatagram = received.First(d => d.Datagram.Payload.SequenceEqual(alice6));
        Assert.Equal("alice", aliceDatagram.PeerName);
        Assert.Equal(aliceClient.SessionId, aliceDatagram.SessionId);
        Assert.Equal("bob", received.First(d => d.Datagram.Payload.SequenceEqual(bob4)).PeerName);
        Assert.DoesNotContain(received, d => d.Datagram.Payload.SequenceEqual(rogue));
        Assert.DoesNotContain(received, d => d.SessionId == shared.SessionId);
        Assert.Empty(sharedEcho);
    }

    [Fact]
    public async Task UnknownRefusedAndStreamsOnlyKeys_AreSilent_SharedKeyHoldsUnreservedAddress()
    {
        byte[] sharedKey = Key(0x44), refusedKey = Key(0x55), streamsKey = Key(0x66), unknownKey = Key(0x77);
        var refused = new TransportPeer("revoked", refusedKey, refuseReason: "revoked by operator");
        var streams = new TransportPeer("streams-only", streamsKey, streamsOnly: true);
        TransportPeerKeyring keyring = TransportPeerKeyring.Create(new[] { refused, streams }, sharedKey);
        var serverOptions = new TransportOptions { Psk = [], ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), serverOptions, keyring);
        var opened = new ConcurrentQueue<ServerSessionInfo>();
        var updated = new ConcurrentQueue<ServerSessionInfo>();
        server.SessionOpened += info => opened.Enqueue(info);
        server.SessionUpdated += info => updated.Enqueue(info);
        await server.StartAsync();

        using (var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
            probe.Connect(server.LocalEndPoint);
            probe.ReceiveTimeout = 120;
            ExpectSilentDatagram(probe, Hello(unknownKey, RandomNumberGenerator.GetBytes(32)));
            await TestSupport.WaitUntilAsync(() => server.Statistics.AuthFailures == 1, TimeSpan.FromSeconds(5), "unknown key counted");
            Assert.Empty(opened);

            ExpectSilentDatagram(probe, Hello(refusedKey, RandomNumberGenerator.GetBytes(32)));
            await TestSupport.WaitUntilAsync(() => server.Statistics.RefusedHandshakes == 1, TimeSpan.FromSeconds(5), "refused key counted");
            Assert.Empty(opened);

            ExpectSilentDatagram(probe, Hello(streamsKey, RandomNumberGenerator.GetBytes(32)));
            await TestSupport.WaitUntilAsync(() => server.Statistics.RefusedHandshakes == 2, TimeSpan.FromSeconds(5), "streams-only without hook counted");
            Assert.Empty(opened);
        }
        Assert.Equal(0, server.ActiveSessionCount);
        Assert.Equal(0, server.Statistics.SessionsAccepted);

        var allowed = new InnerPrefix(IPAddress.Parse("10.20.0.4"), 32);
        await using var shared = new UdpTransportClient(server.LocalEndPoint, ClientOptions(sharedKey, allowed));
        var echoes = new ConcurrentQueue<RawIpDatagram>();
        shared.DatagramReceived += d => echoes.Enqueue(d);
        server.DatagramReceived += d => { try { _ = server.SendAsync(d.SessionId, d.Datagram.Payload); } catch { } };
        using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20))) await shared.StartAsync(cts.Token);
        await TestSupport.WaitUntilAsync(() => server.FindSessionByInnerAddress(allowed.Address) == shared.SessionId, TimeSpan.FromSeconds(5), "shared unreserved address");
        await TestSupport.WaitUntilAsync(() => opened.Count == 1 && updated.Any(i => i.PeerName == "" && i.IsEstablished && i.ClientPrefixes.Contains(allowed)), TimeSpan.FromSeconds(5), "shared identity update");
        byte[] packet = TestSupport.V4("10.20.0.4", "198.51.100.44", 44);
        await shared.SendAsync(packet);
        await TestSupport.WaitUntilAsync(() => echoes.Any(d => d.Payload.SequenceEqual(packet)), TimeSpan.FromSeconds(8), "shared echo");
        Assert.Equal("", server.Sessions.Single().PeerName);
        Assert.Equal(1, server.Statistics.SessionsAccepted);
        Assert.Equal(1, server.Statistics.AuthFailures);
        Assert.Equal(2, server.Statistics.RefusedHandshakes);
    }

    [Fact]
    public async Task StreamsOnlyKey_AllowedByHook_EstablishesButRawIpIsDropped()
    {
        byte[] streamsKey = Key(0x67);
        var streams = new TransportPeer("streams", streamsKey, streamsOnly: true);
        TransportPeerKeyring keyring = TransportPeerKeyring.Create(new[] { streams });
        var serverOptions = new TransportOptions { Psk = [], ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), serverOptions, keyring, _ => TransportPeerAdmission.Allow);
        var opened = new ConcurrentQueue<ServerSessionInfo>();
        var updated = new ConcurrentQueue<ServerSessionInfo>();
        var received = new ConcurrentQueue<ServerDatagram>();
        server.SessionOpened += info => opened.Enqueue(info);
        server.SessionUpdated += info => updated.Enqueue(info);
        server.DatagramReceived += d => received.Enqueue(d);
        await server.StartAsync();

        await using var client = new UdpTransportClient(server.LocalEndPoint, ClientOptions(streamsKey, new InnerPrefix(IPAddress.Parse("10.20.0.6"), 32)));
        using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20))) await client.StartAsync(cts.Token);
        await TestSupport.WaitUntilAsync(() => updated.Any(i => i.PeerName == "streams" && i.IsEstablished), TimeSpan.FromSeconds(5), "streams session established");
        await TestSupport.WaitUntilAsync(() => opened.Count == 1, TimeSpan.FromSeconds(5), "streams opened");
        Assert.Equal("streams", opened.Single().PeerName);
        byte[] packet = TestSupport.V4("10.20.0.6", "198.51.100.6", 26);
        await client.SendAsync(packet);
        await TestSupport.WaitUntilAsync(() => server.Statistics.DataFramesReceived >= 1 && server.Statistics.PolicyDropped >= 1, TimeSpan.FromSeconds(8), "streams raw-IP drop");
        await Task.Delay(100);
        Assert.Empty(received);
        Assert.Null(server.FindSessionByInnerAddress(IPAddress.Parse("10.20.0.6")));
        Assert.True(server.ActiveSessionCount == 1);
        Assert.Empty(server.Sessions.Single().ClientPrefixes);
        Assert.Equal(1, server.Statistics.SessionsAccepted);
        Assert.Equal(0, server.Statistics.RefusedHandshakes);
    }

    [Fact]
    public async Task MaxSessions_RefusesNewClientAtCapacity_ThenAdmitsAfterIdleCleanup()
    {
        byte[] aliceKey = Key(0x12), bobKey = Key(0x23);
        var alice = new TransportPeer("alice", aliceKey, new[] { new InnerPrefix(IPAddress.Parse("10.30.0.2"), 32) });
        var bob = new TransportPeer("bob", bobKey, new[] { new InnerPrefix(IPAddress.Parse("10.30.0.3"), 32) });
        TransportPeerKeyring keyring = TransportPeerKeyring.Create(new[] { alice, bob });
        var serverOptions = new TransportOptions
        {
            Psk = [],
            ReorderHold = TimeSpan.FromMilliseconds(10),
            MaxSessions = 1,
            SessionIdleTimeout = TimeSpan.FromMilliseconds(500),
            KeepaliveInterval = TimeSpan.FromSeconds(30),
        };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), serverOptions, keyring);
        var opened = new ConcurrentQueue<ServerSessionInfo>();
        var closed = new ConcurrentQueue<SessionEnded>();
        server.SessionOpened += info => opened.Enqueue(info);
        server.SessionClosed += info => closed.Enqueue(info);
        await server.StartAsync();
        Assert.Equal(1, server.MaxSessions);

        await using var aliceClient = new UdpTransportClient(server.LocalEndPoint, ClientOptions(aliceKey));
        using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20))) await aliceClient.StartAsync(cts.Token);
        await TestSupport.WaitUntilAsync(() => server.ActiveSessionCount == 1 && opened.Count == 1, TimeSpan.FromSeconds(5), "alice admitted");
        Assert.Equal("alice", opened.Single().PeerName);
        Assert.Equal("alice", server.Sessions.Single().PeerName);

        await using (var bobClient = new UdpTransportClient(server.LocalEndPoint, ClientOptions(bobKey)))
        {
            InvalidOperationException refused = await Assert.ThrowsAsync<InvalidOperationException>(() => bobClient.StartAsync());
            Assert.Contains("server refused the handshake", refused.Message);
            // The in-pieces client sends several key pieces immediately; with no state admitted at
            // capacity each of them is refused and counted, so this is a per-datagram counter.
            await TestSupport.WaitUntilAsync(() => server.Statistics.CapacityRejected >= 1, TimeSpan.FromSeconds(5), "capacity rejection counted");
            Assert.Equal(1, server.ActiveSessionCount);
            Assert.Single(opened);
            Assert.Equal("alice", server.Sessions.Single().PeerName);
            Assert.True(server.Statistics.SessionsRejected >= 1);
            Assert.Empty(closed);
        }

        await TestSupport.WaitUntilAsync(() => closed.Count == 1, TimeSpan.FromSeconds(5), "idle close");
        SessionEnded ended = closed.Single();
        Assert.Equal(aliceClient.SessionId, ended.SessionId);
        Assert.Equal("alice", ended.PeerName);
        Assert.Equal("session idle timeout", ended.Reason);
        await TestSupport.WaitUntilAsync(() => server.ActiveSessionCount == 0, TimeSpan.FromSeconds(3), "slot freed");
        Assert.Empty(server.Sessions);

        await using var bobAgain = new UdpTransportClient(server.LocalEndPoint, ClientOptions(bobKey));
        using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20))) await bobAgain.StartAsync(cts.Token);
        await TestSupport.WaitUntilAsync(() => server.ActiveSessionCount == 1 && opened.Count == 2, TimeSpan.FromSeconds(5), "bob admitted after cleanup");
        Assert.Equal("bob", opened.Last().PeerName);
        Assert.Equal("bob", server.Sessions.Single().PeerName);
        Assert.True(server.Statistics.CapacityRejected >= 1);
        Assert.Equal(2, server.Statistics.SessionsAccepted);
    }

    [Fact]
    public async Task UpdatePeerKeyring_ClosesRemovedAndAddressConflictSessions_KeepsUnaffectedSession()
    {
        byte[] aliceKey = Key(0x13), bobKey = Key(0x24), daveKey = Key(0x35), carolKey = Key(0x46);
        var alicePrefix = new InnerPrefix(IPAddress.Parse("10.40.0.2"), 32);
        var bobPrefix = new InnerPrefix(IPAddress.Parse("10.40.0.3"), 32);
        var davePrefix = new InnerPrefix(IPAddress.Parse("10.40.0.9"), 32);
        var alice1 = new TransportPeer("alice", aliceKey, new[] { alicePrefix }, tag: "v1");
        var bob = new TransportPeer("bob", bobKey, new[] { bobPrefix });
        var dave = new TransportPeer("dave", daveKey);
        TransportPeerKeyring keyring1 = TransportPeerKeyring.Create(new[] { alice1, bob, dave });
        var serverOptions = new TransportOptions { Psk = [], ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), serverOptions, keyring1);
        var closed = new ConcurrentQueue<SessionEnded>();
        var received = new ConcurrentQueue<ServerDatagram>();
        server.SessionClosed += info => closed.Enqueue(info);
        server.DatagramReceived += d =>
        {
            received.Enqueue(d);
            try { _ = server.SendAsync(d.SessionId, d.Datagram.Payload); } catch { }
        };
        await server.StartAsync();

        await using var aliceClient = new UdpTransportClient(server.LocalEndPoint, ClientOptions(aliceKey, alicePrefix));
        await using var bobClient = new UdpTransportClient(server.LocalEndPoint, ClientOptions(bobKey, bobPrefix));
        await using var daveClient = new UdpTransportClient(server.LocalEndPoint, ClientOptions(daveKey, davePrefix));
        var aliceEcho = new ConcurrentQueue<RawIpDatagram>();
        aliceClient.DatagramReceived += d => aliceEcho.Enqueue(d);
        using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25)))
            await Task.WhenAll(aliceClient.StartAsync(cts.Token), bobClient.StartAsync(cts.Token), daveClient.StartAsync(cts.Token));
        await TestSupport.WaitUntilAsync(() => server.ActiveSessionCount == 3 && server.Sessions.All(s => s.IsEstablished), TimeSpan.FromSeconds(8), "three established sessions");
        await TestSupport.WaitUntilAsync(() => server.FindSessionByInnerAddress(alicePrefix.Address) == aliceClient.SessionId
            && server.FindSessionByInnerAddress(bobPrefix.Address) == bobClient.SessionId
            && server.FindSessionByInnerAddress(davePrefix.Address) == daveClient.SessionId, TimeSpan.FromSeconds(6), "all prefixes declared");

        var alice2 = new TransportPeer("alice", aliceKey, new[] { alicePrefix }, tag: "v2");
        var carol = new TransportPeer("carol", carolKey, new[] { davePrefix });
        TransportPeerKeyring keyring2 = TransportPeerKeyring.Create(new[] { alice2, carol });
        int closedCount = server.UpdatePeerKeyring(keyring2);
        Assert.Equal(2, closedCount);
        Assert.Equal(2, closed.Count);
        Assert.Equal(new[] { "bob", "dave" }, closed.Select(c => c.PeerName).OrderBy(n => n, StringComparer.Ordinal).ToArray());
        Assert.All(closed, c => Assert.Equal("peer key removed or changed", c.Reason));
        Assert.Equal(1, server.ActiveSessionCount);
        Assert.Equal("alice", server.Sessions.Single().PeerName);
        Assert.True(server.Sessions.Single().IsEstablished);
        Assert.Equal(alicePrefix, Assert.Single(server.Sessions.Single().ClientPrefixes));
        Assert.Equal(aliceClient.SessionId, server.Sessions.Single().SessionId);

        byte[] alicePacket = TestSupport.V4("10.40.0.2", "198.51.100.40", 52);
        await aliceClient.SendAsync(alicePacket);
        await TestSupport.WaitUntilAsync(() => aliceEcho.Any(d => d.Payload.SequenceEqual(alicePacket)), TimeSpan.FromSeconds(8), "kept alice echo after reload");
        Assert.Equal("alice", received.First(d => d.Datagram.Payload.SequenceEqual(alicePacket)).PeerName);

        await using var carolClient = new UdpTransportClient(server.LocalEndPoint, ClientOptions(carolKey, davePrefix));
        using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20))) await carolClient.StartAsync(cts.Token);
        await TestSupport.WaitUntilAsync(() => server.ActiveSessionCount == 2 && server.FindSessionByInnerAddress(davePrefix.Address) == carolClient.SessionId, TimeSpan.FromSeconds(5), "carol declared newly bound address");
        Assert.Contains(server.Sessions, s => s.PeerName == "carol" && s.SessionId == carolClient.SessionId);
        Assert.Equal(0, server.UpdatePeerKeyring(keyring2));
        Assert.Equal(2, server.ActiveSessionCount);
    }

    [Fact]
    public async Task Ipv6EnabledFalse_RejectsV6SendAndDeclaration_WhileV4StillEchoes()
    {
        var serverOptions = new TransportOptions { Psk = TestSupport.Psk, IPv6Enabled = false, ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), serverOptions);
        server.DatagramReceived += d => { try { _ = server.SendAsync(d.SessionId, d.Datagram.Payload); } catch { } };
        await server.StartAsync();
        var v4Prefix = new InnerPrefix(IPAddress.Parse("192.0.2.60"), 32);
        var v6Prefix = new InnerPrefix(IPAddress.Parse("2001:db8:60::1"), 128);
        var clientOptions = ClientOptions(TestSupport.Psk, v4Prefix, v6Prefix);
        clientOptions = clientOptions with { IPv6Enabled = false };
        await using var client = new UdpTransportClient(server.LocalEndPoint, clientOptions);
        var echoes = new ConcurrentQueue<RawIpDatagram>();
        client.DatagramReceived += d => echoes.Enqueue(d);
        using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20))) await client.StartAsync(cts.Token);
        byte[] v6 = TestSupport.V6("2001:db8:60::1", "2001:db8:60::99", 24);
        await Assert.ThrowsAsync<NotSupportedException>(() => client.SendAsync(v6));
        await TestSupport.WaitUntilAsync(() => server.Sessions.Count == 1 && server.Sessions[0].IsEstablished, TimeSpan.FromSeconds(5), "ipv6-disabled session");
        Assert.Throws<NotSupportedException>(() => { _ = server.SendAsync(server.Sessions[0].SessionId, v6); });
        byte[] v4 = TestSupport.V4("192.0.2.60", "198.51.100.60", 32);
        await client.SendAsync(v4);
        await TestSupport.WaitUntilAsync(() => echoes.Any(d => d.Payload.SequenceEqual(v4)), TimeSpan.FromSeconds(8), "v4 echo with v6 disabled");
        await TestSupport.WaitUntilAsync(() => server.Sessions[0].ClientPrefixes.Count == 1, TimeSpan.FromSeconds(5), "v6 declaration rejected");
        Assert.Equal(v4Prefix, Assert.Single(server.Sessions[0].ClientPrefixes));
        Assert.Null(server.FindSessionByInnerAddress(v6Prefix.Address));
        Assert.True(server.Statistics.PolicyDropped >= 1);
    }

    [Fact]
    public void Keyring_ValidatesCredentialsAndResolvesReservedAddresses()
    {
        byte[] key = Key(0x91), otherKey = Key(0x92), thirdKey = Key(0x93);
        var home = new InnerPrefix(IPAddress.Parse("10.50.0.10"), 32);
        var bound = new TransportPeer("bound", key, new[] { home });
        var unbound = new TransportPeer("unbound", otherKey);
        TransportPeerKeyring ring = TransportPeerKeyring.Create(new[] { bound, unbound });
        Assert.True(ring.TryAuthenticate(key, out TransportPeer? found));
        Assert.Same(bound, found);
        Assert.True(ring.TryAuthenticate(otherKey, out TransportPeer? foundOther));
        Assert.Same(unbound, foundOther);
        Assert.False(ring.TryAuthenticate(Key(0x94), out TransportPeer? missing));
        Assert.Null(missing);
        Assert.False(ring.TryAuthenticate(new byte[31], out _));
        Assert.False(ring.HasSharedKey);
        Assert.Equal(2, ring.Peers.Count);
        Assert.Equal(new[] { home }, ring.ReservedPrefixes.ToArray());
        Assert.True(ring.MayHoldAddress(bound, IPAddress.Parse("10.50.0.10")));
        Assert.False(ring.MayHoldAddress(bound, IPAddress.Parse("10.50.0.11")));
        Assert.False(ring.MayHoldAddress(unbound, IPAddress.Parse("10.50.0.10")));
        Assert.True(ring.MayHoldAddress(unbound, IPAddress.Parse("10.50.0.11")));

        var sharedRing = TransportPeerKeyring.Create(new[] { bound }, Key(0x95));
        Assert.True(sharedRing.HasSharedKey);
        Assert.Single(sharedRing.Peers);
        Assert.True(sharedRing.TryAuthenticate(Key(0x95), out TransportPeer? shared));
        Assert.Equal("", shared!.Name);
        Assert.False(shared.IsBound);
        Assert.False(sharedRing.MayHoldAddress(shared, IPAddress.Parse("10.50.0.10")));

        Assert.Throws<ArgumentException>(() => TransportPeerKeyring.Create(new[] { bound, new TransportPeer("other", key) }));
        Assert.Throws<ArgumentException>(() => TransportPeerKeyring.Create(new[] { bound, new TransportPeer("other", otherKey, new[] { home }) }));
        Assert.Throws<ArgumentException>(() => new TransportPeer("bad", key, streamsOnly: true, allowedClientPrefixes: new[] { home }));
        Assert.Throws<ArgumentException>(() => new TransportPeer("bad name", key));
        Assert.Throws<ArgumentException>(() => new TransportPeer("", key));
        Assert.Throws<ArgumentException>(() => new TransportPeer("short", new byte[31]));
        Assert.Throws<ArgumentException>(() => new TransportPeer("noncanonical", key, new[] { new InnerPrefix(IPAddress.Parse("10.50.0.1"), 24) }));
        Assert.Throws<ArgumentException>(() => TransportPeerKeyring.Create(new[] { bound, new TransportPeer("same", thirdKey, new[] { home }), new TransportPeer("same", otherKey, new[] { home }) }));
        TransportPeerKeyring sameName = TransportPeerKeyring.Create(new[] { new TransportPeer("same", key, new[] { home }), new TransportPeer("same", otherKey, new[] { home }) });
        Assert.Equal(2, sameName.Peers.Count);
        Assert.Throws<ArgumentException>(() => TransportPeerKeyring.Create());
    }
}
