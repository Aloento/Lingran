using System.Collections.Concurrent;
using System.Net;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class SeamTests
{
    [Fact]
    public void CapCarry_KeepsShortSessionEnvelopeButNeverShortensStreamFrames()
    {
        const uint sessionId = 0x10203040;
        byte[] c2s = Enumerable.Repeat((byte)0x11, 32).ToArray();
        byte[] s2c = Enumerable.Repeat((byte)0x22, 32).ToArray();
        ulong caps = LatestCapabilities.Offered | LatestCapabilities.CapStream | LatestCapabilities.CapCarry;
        var options = new TransportOptions
        {
            Psk = TestSupport.Psk, InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("10.9.0.2"), 32) },
            ReorderEnabled = false, StreamLaneEnabled = true, CapCarryEnabled = true,
            CarryStreamClassifier = (_, _) => false,
        };
        var peerOptions = options with { InnerPrefixes = Array.Empty<InnerPrefix>() };
        using var client = LatestSession.Adopt(new TransportNegotiatedSession(sessionId, isClient: true, caps, c2s, s2c), options, DateTime.UtcNow, TimeSpan.FromMilliseconds(10));
        using var server = LatestSession.Adopt(new TransportNegotiatedSession(sessionId, isClient: false, caps, c2s, s2c), peerOptions, DateTime.UtcNow, TimeSpan.FromMilliseconds(10));
        using var opener = new PacketLayer(sessionId, client: false, shortHeaders: true);
        opener.SetUpgradedKeys(c2s, s2c);

        byte[] raw = TestSupport.V4("10.9.0.2", "198.51.100.7", 80);
        byte[] dataWire = Assert.Single(client.SendRawIp(raw, DateTime.UtcNow));
        Assert.Equal(OpenResult.Ok, opener.TryOpen(dataWire, out int dataPhase, out _, out byte[]? dataPlain, out _));
        Assert.Equal(1, dataPhase);
        Assert.Equal(0x14, dataPlain![0] & 0x3F); // ShortData inside the Cap312 short session envelope.

        const uint token = 0x11223344;
        byte[] packet = { 1, 2, 3, 4, 5 };
        // The peer's STREAM reply teaches this sender that the token is heard, so a
        // non-CapCarry session would now switch to the two-byte STREAM frame form.
        byte[] peerWire = Assert.Single(server.SendStreamPacket(token, packet, 0, DateTime.UtcNow));
        client.HandleDatagram(peerWire, DateTime.UtcNow);
        Assert.Single(client.TakeReadyStreamPackets());
        byte[] streamWire = Assert.Single(client.SendStreamPacket(token, packet, 0, DateTime.UtcNow));
        Assert.Equal(OpenResult.Ok, opener.TryOpen(streamWire, out int streamPhase, out _, out byte[]? streamPlain, out _));
        Assert.Equal(1, streamPhase);
        Assert.Equal(0x0F, streamPlain![0] & 0x3F); // Long STREAM frame, still inside the short session envelope.
        Assert.NotEqual(0x13, streamPlain[0] & 0x3F);
    }

    [Fact]
    public void CapHopsAndCapCarry_AreOfferedOnlyWhenConfigured()
    {
        var defaults = new TransportOptions { Psk = TestSupport.Psk };
        Assert.Equal(LatestCapabilities.Offered | LatestCapabilities.CapProbed, LatestCapabilities.OfferedBy(defaults));
        var hops = defaults with { CapHopsEnabled = true };
        Assert.Equal(LatestCapabilities.Offered | LatestCapabilities.CapProbed | LatestCapabilities.CapHops, LatestCapabilities.OfferedBy(hops));
        var carry = defaults with { CapCarryEnabled = true };
        Assert.Equal(LatestCapabilities.Offered | LatestCapabilities.CapProbed | LatestCapabilities.CapCarry, LatestCapabilities.OfferedBy(carry));
        var all = defaults with
        {
            StreamLaneEnabled = true, StreamDatagramEnabled = true, StreamCap310Enabled = true,
            CapHopsEnabled = true, CapCarryEnabled = true, MeshEnabled = true, FecEnabled = true,
        };
        all.Validate();
        Assert.Equal(LatestCapabilities.Supported, LatestCapabilities.OfferedBy(all));
        Assert.Equal(1UL << 5, LatestCapabilities.CapCarry);
        Assert.Equal(1UL << 6, LatestCapabilities.CapHops);
        Assert.Equal(1UL << 37, LatestCapabilities.CapMesh);
        Assert.Equal(LatestCapabilities.Offered | LatestCapabilities.CapProbed | LatestCapabilities.CapMesh, LatestCapabilities.OfferedBy(defaults with { MeshEnabled = true }));
    }

    [Fact]
    public async Task CapHopsFieldsAndClassedCarryStreams_RoundTripBesideStreamConnectionTokens()
    {
        byte[] hopReply = new byte[13];
        for (int i = 0; i < hopReply.Length; i++) hopReply[i] = (byte)(i + 1);
        Func<uint, uint, bool> classifier = (_, token) => token == 0x1234;
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0),
            new TransportOptions
            {
                Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(5),
                StreamLaneEnabled = true, CapHopsEnabled = true, CapCarryEnabled = true,
                CarryStreamClassifier = classifier,
            });
        var serverFields = new ConcurrentQueue<ServerFields>();
        var serverCarry = new ConcurrentQueue<ServerCarryStreamPacket>();
        var serverStreams = new ConcurrentQueue<ServerStreamPacket>();
        var serverRaw = new ConcurrentQueue<ServerDatagram>();
        server.FieldsReceived += message =>
        {
            serverFields.Enqueue(message);
            if (message.Fields.Any(f => f.Tag == 0x03))
            {
                try { _ = server.SendFieldsAsync(message.SessionId, new[] { new TransportField(0x04, hopReply) }, message.PathId); }
                catch { }
            }
        };
        server.CarryStreamPacketReceived += packet =>
        {
            serverCarry.Enqueue(packet);
            try { _ = server.SendCarryStreamPacketAsync(packet.SessionId, packet.Channel, packet.Payload, packet.PathId); }
            catch { }
        };
        server.StreamPacketReceived += packet =>
        {
            serverStreams.Enqueue(packet);
            try { _ = server.SendStreamPacketAsync(packet.SessionId, packet.Token, packet.Payload, packet.PathId); }
            catch { }
        };
        server.DatagramReceived += d =>
        {
            serverRaw.Enqueue(d);
            try { _ = server.SendAsync(d.SessionId, d.Datagram.Payload); }
            catch { }
        };
        await server.StartAsync();

        var options = new TransportOptions
        {
            Psk = TestSupport.Psk, InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("10.9.0.2"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(5), ConnectTimeout = TimeSpan.FromSeconds(10),
            StreamLaneEnabled = true, CapHopsEnabled = true, CapCarryEnabled = true,
            CarryStreamClassifier = classifier,
        };
        await using var client = new UdpTransportClient(server.LocalEndPoint, options);
        var clientFields = new ConcurrentQueue<TransportFields>();
        var clientCarry = new ConcurrentQueue<TransportCarryStreamPacket>();
        var clientStreams = new ConcurrentQueue<TransportStreamPacket>();
        var clientRaw = new ConcurrentQueue<RawIpDatagram>();
        client.FieldsReceived += message => clientFields.Enqueue(message);
        client.CarryStreamPacketReceived += packet => clientCarry.Enqueue(packet);
        client.StreamPacketReceived += packet => clientStreams.Enqueue(packet);
        client.DatagramReceived += d => clientRaw.Enqueue(d);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);

        ulong offered = LatestCapabilities.Offered | LatestCapabilities.CapProbed | LatestCapabilities.CapStream | LatestCapabilities.CapWaits | LatestCapabilities.CapHops | LatestCapabilities.CapCarry;
        Assert.Equal(offered, client.NegotiatedCapabilities);
        Assert.Equal(offered, server.GetNegotiatedCapabilities(client.SessionId));
        Assert.True(client.SupportsCapHops);
        Assert.True(client.SupportsCapCarry);
        Assert.True(server.SupportsCapHops(client.SessionId));
        Assert.True(server.SupportsCapCarry(client.SessionId));

        await Assert.ThrowsAsync<ArgumentException>(async () => await client.SendFieldsAsync(new[] { new TransportField(0x01, new byte[] { 1 }) }));
        await Assert.ThrowsAsync<ArgumentException>(async () => await client.SendFieldsAsync(new[] { new TransportField(0x04, new byte[256]) }));
        byte[] requestValue = { 0xAA, 0xBB };
        await client.SendFieldsAsync(new[] { new TransportField(0x03, Array.Empty<byte>()), new TransportField(0x04, requestValue) });
        await TestSupport.WaitUntilAsync(() => clientFields.Count > 0 && serverFields.Count > 0, TimeSpan.FromSeconds(10), "raw hop fields");
        Assert.True(serverFields.TryDequeue(out ServerFields? gotFields));
        Assert.Equal(client.SessionId, gotFields!.SessionId);
        Assert.Equal((byte)0, gotFields.PathId);
        Assert.Equal(new byte[] { 0x03, 0x04 }, gotFields.Fields.Select(f => f.Tag).ToArray());
        Assert.Empty(gotFields.Fields[0].Value);
        Assert.Equal(requestValue, gotFields.Fields[1].Value);
        Assert.True(clientFields.TryDequeue(out TransportFields? gotReply));
        Assert.Equal((byte)0x04, Assert.Single(gotReply!.Fields).Tag);
        Assert.Equal(hopReply, gotReply.Fields[0].Value);

        byte[] normalPacket = { 1, 2, 3, 4, 5 };
        await client.SendStreamPacketAsync(0xABCDE, normalPacket);
        await TestSupport.WaitUntilAsync(() => clientStreams.Count > 0, TimeSpan.FromSeconds(10), "ordinary stream echo");
        Assert.True(serverStreams.TryDequeue(out ServerStreamPacket? gotStream));
        Assert.Equal(0xABCDEu, gotStream!.Token);
        Assert.Equal(normalPacket, gotStream.Payload);
        Assert.True(clientStreams.TryDequeue(out TransportStreamPacket? streamReply));
        Assert.Equal(0xABCDEu, streamReply!.Token);
        Assert.False(streamReply.ShortHeader);
        Assert.Empty(clientCarry);

        byte[] carried = { 9, 8, 7, 6, 5, 4 };
        await client.SendCarryStreamPacketAsync(0x1234, carried);
        await TestSupport.WaitUntilAsync(() => serverCarry.Count > 0 && clientCarry.Count > 0, TimeSpan.FromSeconds(10), "classed carry echo");
        Assert.True(serverCarry.TryDequeue(out ServerCarryStreamPacket? gotCarry));
        Assert.Equal(0x1234u, gotCarry!.Channel);
        Assert.Equal(carried, gotCarry.Payload);
        Assert.Equal((byte)0, gotCarry.PathId);
        Assert.True(clientCarry.TryDequeue(out TransportCarryStreamPacket? carryReply));
        Assert.Equal(0x1234u, carryReply!.Channel);
        Assert.Equal(carried, carryReply.Payload);
        Assert.Empty(clientStreams);

        byte[] raw = TestSupport.V4("10.9.0.2", "198.51.100.8", 88);
        await client.SendAsync(raw);
        await TestSupport.WaitUntilAsync(() => clientRaw.Count > 0, TimeSpan.FromSeconds(10), "raw-IP echo under carry");
        Assert.Equal(raw, Assert.Single(clientRaw).Payload);
    }

    [Fact]
    public async Task CapHopsAndCapCarry_AreUnavailableWhenServerDoesNotNegotiateThem()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0),
            new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(5) });
        server.DatagramReceived += d => { try { _ = server.SendAsync(d.SessionId, d.Datagram.Payload); } catch { } };
        await server.StartAsync();
        var options = new TransportOptions
        {
            Psk = TestSupport.Psk, InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("10.9.0.2"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(5), ConnectTimeout = TimeSpan.FromSeconds(10),
            CapHopsEnabled = true, CapCarryEnabled = true, CarryStreamClassifier = (_, _) => true,
        };
        await using var client = new UdpTransportClient(server.LocalEndPoint, options);
        var echoed = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        var carrySeen = false;
        client.DatagramReceived += d => echoed.TrySetResult(d);
        client.CarryStreamPacketReceived += _ => carrySeen = true;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);
        Assert.Equal(LatestCapabilities.Offered | LatestCapabilities.CapProbed, client.NegotiatedCapabilities);
        Assert.False(client.SupportsCapHops);
        Assert.False(client.SupportsCapCarry);
        Assert.False(server.SupportsCapHops(client.SessionId));
        Assert.False(server.SupportsCapCarry(client.SessionId));
        await Assert.ThrowsAsync<NotSupportedException>(async () => await client.SendFieldsAsync(new[] { new TransportField(0x03, Array.Empty<byte>()) }));
        await Assert.ThrowsAsync<NotSupportedException>(async () => await client.SendCarryStreamPacketAsync(7, new byte[] { 1, 2, 3 }));
        byte[] raw = TestSupport.V4("10.9.0.2", "198.51.100.9", 64);
        await client.SendAsync(raw);
        Assert.Equal(raw, (await TestSupport.WithTimeout(echoed.Task)).Payload);
        Assert.False(carrySeen);
    }

    [Fact]
    public async Task ResponderAnnouncedCapHops_AllowsDefaultInitiatorToAskWithoutSharingTheBit()
    {
        byte[] hopReply = new byte[13];
        for (int i = 0; i < hopReply.Length; i++) hopReply[i] = (byte)(0x40 + i);
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0),
            new TransportOptions
            {
                Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(5),
                CapHopsEnabled = true,
            });
        var serverFields = new ConcurrentQueue<ServerFields>();
        var serverRaw = new ConcurrentQueue<ServerDatagram>();
        server.FieldsReceived += message =>
        {
            serverFields.Enqueue(message);
            if (message.Fields.Any(f => f.Tag == 0x03))
            {
                try { _ = server.SendFieldsAsync(message.SessionId, new[] { new TransportField(0x04, hopReply) }, message.PathId); }
                catch { }
            }
        };
        server.DatagramReceived += d =>
        {
            serverRaw.Enqueue(d);
            try { _ = server.SendAsync(d.SessionId, d.Datagram.Payload); }
            catch { }
        };
        await server.StartAsync();

        // This initiator offers only the baseline: it does not announce CapHops.
        var options = new TransportOptions
        {
            Psk = TestSupport.Psk, InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("10.9.0.2"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(5), ConnectTimeout = TimeSpan.FromSeconds(10),
        };
        await using var client = new UdpTransportClient(server.LocalEndPoint, options);
        var clientFields = new ConcurrentQueue<TransportFields>();
        var clientRaw = new ConcurrentQueue<RawIpDatagram>();
        client.FieldsReceived += message => clientFields.Enqueue(message);
        client.DatagramReceived += d => clientRaw.Enqueue(d);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);

        Assert.Equal(LatestCapabilities.Offered | LatestCapabilities.CapProbed, client.NegotiatedCapabilities);
        Assert.Equal(LatestCapabilities.Offered | LatestCapabilities.CapProbed, server.GetNegotiatedCapabilities(client.SessionId));
        Assert.True(server.SupportsCapHops(client.SessionId));
        Assert.True(client.SupportsCapHops);
        Assert.False(client.SupportsCapCarry);
        Assert.False(server.SupportsCapCarry(client.SessionId));

        // The initiator can ask because the responder announced CapHops, despite the
        // intersection above not containing the bit. The responder can answer it.
        await client.SendFieldsAsync(new[] { new TransportField(0x03, Array.Empty<byte>()) });
        await TestSupport.WaitUntilAsync(() => clientFields.Count > 0 && serverFields.Count > 0, TimeSpan.FromSeconds(10), "responder-announced CapHops fields");
        Assert.True(serverFields.TryDequeue(out ServerFields? gotQuestion));
        Assert.Equal(client.SessionId, gotQuestion!.SessionId);
        Assert.Equal((byte)0x03, Assert.Single(gotQuestion.Fields).Tag);
        Assert.Empty(gotQuestion.Fields[0].Value);
        Assert.True(clientFields.TryDequeue(out TransportFields? gotReply));
        Assert.Equal((byte)0, gotReply!.PathId);
        Assert.Equal((byte)0x04, Assert.Single(gotReply.Fields).Tag);
        Assert.Equal(hopReply, gotReply.Fields[0].Value);

        // An initiator that omitted CapHops may still deliver Hops to the responder.
        byte[] initiatorHops = { 0, 0, 0, 7, 0, 0, 0x2A, 1 };
        await client.SendFieldsAsync(new[] { new TransportField(0x04, initiatorHops) });
        await TestSupport.WaitUntilAsync(() => serverFields.Count > 0, TimeSpan.FromSeconds(10), "initiator Hops delivered to responder");
        Assert.True(serverFields.TryDequeue(out ServerFields? gotIncomingHop));
        Assert.Equal((byte)0x04, Assert.Single(gotIncomingHop!.Fields).Tag);
        Assert.Equal(initiatorHops, gotIncomingHop.Fields[0].Value);

        byte[] raw = TestSupport.V4("10.9.0.2", "198.51.100.10", 72);
        await client.SendAsync(raw);
        await TestSupport.WaitUntilAsync(() => clientRaw.Count > 0, TimeSpan.FromSeconds(10), "raw-IP echo beside responder CapHops");
        Assert.Equal(raw, Assert.Single(clientRaw).Payload);
    }
}
