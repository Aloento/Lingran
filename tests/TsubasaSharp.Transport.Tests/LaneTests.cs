using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class LaneTests
{
    private static TransportOptions ClientOptions(params InnerPrefix[] prefixes) => new()
    {
        Psk = TestSupport.Psk,
        InnerPrefixes = prefixes,
        ReorderHold = TimeSpan.FromMilliseconds(5),
        ConnectTimeout = TimeSpan.FromSeconds(10),
    };

    [Fact]
    public void StreamTokens_KeepEightNewestDistinct_AndResolveLowByteNewestFirst()
    {
        var tokens = new StreamTokens();
        for (uint token = 1; token <= 8; token++) tokens.Add(token);
        for (uint token = 1; token <= 8; token++) Assert.True(tokens.Contains(token));
        tokens.Add(9);
        Assert.False(tokens.Contains(1));
        Assert.True(tokens.Contains(2));
        Assert.True(tokens.Contains(9));

        // Upstream tokens.add is a no-op when already present: it neither refreshes nor evicts.
        tokens.Add(2);
        tokens.Add(10);
        Assert.False(tokens.Contains(2));
        Assert.True(tokens.Contains(3));

        // Two live tokens with the same low byte: the most recently said one wins.
        tokens.Add(0x301);
        tokens.Add(0x201);
        Assert.True(tokens.TryEnding(1, out uint resolved));
        Assert.Equal(0x201u, resolved);

        // Token zero is never a valid resolution; the next matching non-zero token wins.
        tokens.Add(0);
        tokens.Add(0x100);
        Assert.True(tokens.TryEnding(0, out resolved));
        Assert.Equal(0x100u, resolved);
        Assert.False(tokens.TryEnding(0xFE, out _));
    }

    [Fact]
    public void StreamFrames_UseLatestLongAndCap312ShortLayouts_AndAllowTrailingLongPadding()
    {
        byte[] packet = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60 };
        const uint token = 0x11223344;
        byte[] longFrame = FrameCodec.BuildStream(token, packet, shortForm: false);
        Assert.Equal(0x0F, longFrame[0]);
        Assert.Equal((byte)0, longFrame[1]);
        Assert.Equal((byte)packet.Length, longFrame[2]);
        Assert.Equal(0x11, longFrame[3]); Assert.Equal(0x22, longFrame[4]);
        Assert.Equal(0x33, longFrame[5]); Assert.Equal(0x44, longFrame[6]);
        Assert.Equal(packet, longFrame[7..]);
        Assert.True(FrameCodec.TryParse(longFrame, false, shortAllowed: true, 0, 0, out ParsedFrame? parsed));
        Assert.Equal(FrameKind.Stream, parsed!.Kind);
        Assert.False(parsed.IsShort);
        Assert.Equal(token, parsed.StreamToken);
        Assert.Equal(packet, parsed.Data);

        byte[] padded = new byte[longFrame.Length + 3];
        longFrame.CopyTo(padded, 0);
        padded[^3] = 0xAA; padded[^2] = 0xBB; padded[^1] = 0xCC;
        Assert.True(FrameCodec.TryParse(padded, false, shortAllowed: true, 0, 0, out parsed));
        Assert.Equal(FrameKind.Stream, parsed!.Kind);
        Assert.Equal(packet, parsed.Data);

        byte[] shortFrame = FrameCodec.BuildStream(token, packet, shortForm: true);
        Assert.Equal(0x13, shortFrame[0]);
        Assert.Equal(0x44, shortFrame[1]);
        Assert.Equal(packet, shortFrame[2..]);
        Assert.True(FrameCodec.TryParse(shortFrame, false, shortAllowed: true, 0, 0, out parsed));
        Assert.Equal(FrameKind.Stream, parsed!.Kind);
        Assert.True(parsed.IsShort);
        Assert.Equal(0x44u, parsed.StreamToken);
        Assert.Equal(packet, parsed.Data);
        Assert.True(FrameCodec.TryParse(shortFrame, false, shortAllowed: false, 0, 0, out parsed));
        Assert.Equal(FrameKind.Unknown, parsed!.Kind);
        Assert.Throws<ArgumentOutOfRangeException>(() => FrameCodec.BuildStream(0, packet, shortForm: false));
        Assert.Throws<ArgumentOutOfRangeException>(() => FrameCodec.BuildStream(0, packet, shortForm: true));
    }

    [Fact]
    public void LaneOptions_RequireStreamLane_ForDatagramAndCap310Bits()
    {
        var datagramOnly = new TransportOptions { Psk = TestSupport.Psk, StreamDatagramEnabled = true };
        Assert.Throws<ArgumentException>(() => datagramOnly.Validate());
        var cap310Only = new TransportOptions { Psk = TestSupport.Psk, StreamCap310Enabled = true };
        Assert.Throws<ArgumentException>(() => cap310Only.Validate());
        var valid = new TransportOptions
        {
            Psk = TestSupport.Psk,
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            FecEnabled = true,
        };
        valid.Validate();
        Assert.Equal(LatestCapabilities.Offered | LatestCapabilities.CapProbed, LatestCapabilities.OfferedBy(new TransportOptions { Psk = TestSupport.Psk }));
        Assert.Equal(LatestCapabilities.Offered | LatestCapabilities.CapProbed | LatestCapabilities.CapStream | LatestCapabilities.CapWaits, LatestCapabilities.OfferedBy(new TransportOptions { Psk = TestSupport.Psk, StreamLaneEnabled = true }));
        Assert.Equal(LatestCapabilities.Offered | LatestCapabilities.CapProbed | LatestCapabilities.CapStream | LatestCapabilities.CapWaits | LatestCapabilities.CapDatagram | LatestCapabilities.CapDatagramPacket | LatestCapabilities.Cap310 | LatestCapabilities.CapAlong,
            LatestCapabilities.OfferedBy(valid));
    }

    [Fact]
    public async Task UdpStreamLane_IsUnavailableWhenServerDoesNotOfferIt_AndRawIpStillEchoes()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0),
            new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(5) });
        server.DatagramReceived += d => _ = server.SendAsync(d.SessionId, d.Datagram.Payload);
        await server.StartAsync();
        var options = ClientOptions(new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32)) with
        {
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
        };
        await using var client = new UdpTransportClient(server.LocalEndPoint, options);
        var echoed = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.DatagramReceived += d => echoed.TrySetResult(d);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);

        ulong baseline = LatestCapabilities.CapPq | LatestCapabilities.Cap312 | LatestCapabilities.CapProbed;
        Assert.Equal(baseline, client.NegotiatedCapabilities);
        Assert.Equal(baseline, server.GetNegotiatedCapabilities(client.SessionId));
        Assert.Equal(baseline, Assert.Single(server.Sessions).NegotiatedCapabilities);
        Assert.False(client.SupportsStream);
        Assert.False(client.SupportsStreamDatagrams);
        Assert.False(client.SupportsCap310);
        Assert.False(server.SupportsStream(client.SessionId));
        Assert.False(server.SupportsStreamDatagrams(client.SessionId));
        Assert.False(server.SupportsCap310(client.SessionId));
        await Assert.ThrowsAsync<NotSupportedException>(async () => await client.SendStreamPacketAsync(7, new byte[] { 1, 2, 3 }));
        await Assert.ThrowsAsync<NotSupportedException>(async () => await server.SendStreamPacketAsync(client.SessionId, 7, new byte[] { 1, 2, 3 }));

        byte[] raw = TestSupport.V4("192.0.2.10", "198.51.100.7", 96);
        await client.SendAsync(raw);
        RawIpDatagram echoedDatagram = await TestSupport.WithTimeout(echoed.Task);
        Assert.Equal(raw, echoedDatagram.Payload);
    }

    [Fact]
    public async Task UdpStreamLane_NegotiatesAllLatestCaps_AndLongThenShortTokensRoundTrip()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0),
            new TransportOptions
            {
                Psk = TestSupport.Psk,
                ReorderHold = TimeSpan.FromMilliseconds(5),
                StreamLaneEnabled = true,
                StreamDatagramEnabled = true,
                StreamCap310Enabled = true,
                // This test asserts a fixed frame-size bound; leave live PMTU sizing to its own tests.
                PathMtuCalibrationEnabled = false,
                PathMtuDiscoveryEnabled = false,
            });
        var serverStreams = new ConcurrentQueue<ServerStreamPacket>();
        server.StreamPacketReceived += packet =>
        {
            serverStreams.Enqueue(packet);
            try { _ = server.SendStreamPacketAsync(packet.SessionId, packet.Token, packet.Payload, packet.PathId); }
            catch { /* session closed while replying */ }
        };
        await server.StartAsync();
        var clientStreams = new ConcurrentQueue<TransportStreamPacket>();
        var options = ClientOptions(new InnerPrefix(IPAddress.Parse("10.9.0.2"), 32)) with
        {
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            PathMtuCalibrationEnabled = false,
            PathMtuDiscoveryEnabled = false,
        };
        await using var client = new UdpTransportClient(server.LocalEndPoint, options);
        client.StreamPacketReceived += packet => clientStreams.Enqueue(packet);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);

        ulong all = LatestCapabilities.Offered | LatestCapabilities.CapProbed | LatestCapabilities.CapStream | LatestCapabilities.CapWaits | LatestCapabilities.CapDatagram | LatestCapabilities.CapDatagramPacket | LatestCapabilities.Cap310;
        Assert.Equal(all, client.NegotiatedCapabilities);
        Assert.Equal(all, server.GetNegotiatedCapabilities(client.SessionId));
        Assert.Equal(all, Assert.Single(server.Sessions).NegotiatedCapabilities);
        Assert.True(client.SupportsStream);
        Assert.True(client.SupportsStreamDatagrams);
        Assert.True(client.SupportsCap310);
        Assert.True(server.SupportsStream(client.SessionId));
        Assert.True(server.SupportsStreamDatagrams(client.SessionId));
        Assert.True(server.SupportsCap310(client.SessionId));
        Assert.Equal(new byte[] { 0 }, client.GetActivePaths());
        Assert.Equal(new byte[] { 0 }, server.GetActivePaths(client.SessionId));

        const uint token = 0x01020304;
        byte[] first = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD };
        byte[] second = { 0xFE, 0xDC, 0xBA, 0x98, 0x76 };
        int maxPayload = client.GetMaxStreamPayload(token);
        Assert.InRange(maxPayload, 1, options.MaxWireDatagram);
        // The live frame budget can change when a field or size declaration is pending; an
        // absolute over-ceiling packet must be rejected regardless of that timing.
        await Assert.ThrowsAsync<ArgumentException>(async () => await client.SendStreamPacketAsync(token, new byte[options.MaxWireDatagram + 1]));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.SendStreamPacketAsync(token, first, path: 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => client.GetMaxStreamPayload(0));

        // First outbound token use is long: the client has not yet heard the token from the peer.
        await client.SendStreamPacketAsync(token, first, 0);
        await TestSupport.WaitUntilAsync(() => serverStreams.Count >= 1, TimeSpan.FromSeconds(5), "first server stream packet");
        ServerStreamPacket s1 = serverStreams.ElementAt(0);
        Assert.Equal(client.SessionId, s1.SessionId);
        Assert.Equal((byte)0, s1.PathId);
        Assert.Equal(token, s1.Token);
        Assert.False(s1.ShortHeader);
        Assert.Equal(first, s1.Payload);
        // The server has heard the token the client said, so its reply uses the Cap312 short form.
        await TestSupport.WaitUntilAsync(() => clientStreams.Count >= 1, TimeSpan.FromSeconds(5), "first client stream reply");
        TransportStreamPacket c1 = clientStreams.ElementAt(0);
        Assert.True(c1.ShortHeader);
        Assert.Equal(token, c1.Token);
        Assert.Equal(first, c1.Payload);

        // Now the client has heard the same token, so its second use is short and resolves via the server's said table.
        await client.SendStreamPacketAsync(token, second, 0);
        await TestSupport.WaitUntilAsync(() => serverStreams.Count >= 2, TimeSpan.FromSeconds(5), "second server stream packet");
        ServerStreamPacket s2 = serverStreams.ElementAt(1);
        Assert.True(s2.ShortHeader);
        Assert.Equal(token, s2.Token);
        Assert.Equal(second, s2.Payload);
        await TestSupport.WaitUntilAsync(() => clientStreams.Count >= 2, TimeSpan.FromSeconds(5), "second client stream reply");
        Assert.True(clientStreams.ElementAt(1).ShortHeader);
        Assert.Equal(second, clientStreams.ElementAt(1).Payload);

        // A fresh token first said by the server is long toward the client, then short on its return.
        const uint serverToken = 0x11112222;
        byte[] fresh = { 0x90, 0x91, 0x92, 0x93 };
        await server.SendStreamPacketAsync(client.SessionId, serverToken, fresh, 0);
        await TestSupport.WaitUntilAsync(() => clientStreams.Count >= 3, TimeSpan.FromSeconds(5), "server-originated long stream packet");
        TransportStreamPacket c3 = clientStreams.ElementAt(2);
        Assert.False(c3.ShortHeader);
        Assert.Equal(serverToken, c3.Token);
        Assert.Equal(fresh, c3.Payload);
        await client.SendStreamPacketAsync(serverToken, second, 0);
        await TestSupport.WaitUntilAsync(() => serverStreams.Count >= 3, TimeSpan.FromSeconds(5), "client short reply to server token");
        ServerStreamPacket s3 = serverStreams.ElementAt(2);
        Assert.Equal(serverToken, s3.Token);
        Assert.True(s3.ShortHeader);
        Assert.Equal(second, s3.Payload);

        TransportCounters clientCounters = client.Statistics;
        TransportCounters serverCounters = server.Statistics;
        Assert.True(clientCounters.StreamFramesSent >= 3, $"client stream sent={clientCounters.StreamFramesSent}");
        Assert.True(clientCounters.StreamFramesReceived >= 3, $"client stream received={clientCounters.StreamFramesReceived}");
        Assert.True(serverCounters.StreamFramesSent >= 3, $"server stream sent={serverCounters.StreamFramesSent}");
        Assert.True(serverCounters.StreamFramesReceived >= 3, $"server stream received={serverCounters.StreamFramesReceived}");
        Assert.Equal(0, clientCounters.FecSourcesSent);
        Assert.Equal(0, serverCounters.FecSourcesSent);
        Assert.True(clientCounters.MalformedFrames == 0, $"client malformed={clientCounters.MalformedFrames}");
        Assert.True(serverCounters.MalformedFrames == 0, $"server malformed={serverCounters.MalformedFrames}");
    }

    [Fact]
    public async Task UdpOpaquePayload_FragmentsEchoOnForcedPaths_AndRawIpStillUsesTypedLane()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0),
            new TransportOptions
            {
                Psk = TestSupport.Psk,
                AllowedClientPrefixes = new[] { new InnerPrefix(IPAddress.Parse("10.9.0.0"), 24) },
                ReorderHold = TimeSpan.FromMilliseconds(5),
                StreamLaneEnabled = true,
            });
        var serverDatagrams = new ConcurrentQueue<ServerDatagram>();
        var serverPayloads = new ConcurrentQueue<ServerPayload>();
        server.DatagramReceived += d =>
        {
            serverDatagrams.Enqueue(d);
            try { _ = server.SendAsync(d.SessionId, d.Datagram.Payload); } catch { }
        };
        server.PayloadReceived += p =>
        {
            serverPayloads.Enqueue(p);
            try { _ = server.SendPayloadAsync(p.SessionId, p.Payload, p.PathId); } catch { }
        };
        await server.StartAsync();
        await using var client = new UdpTransportClient(server.LocalEndPoint,
            ClientOptions(new InnerPrefix(IPAddress.Parse("10.9.0.2"), 32)) with { StreamLaneEnabled = true });
        var rawEchoes = new ConcurrentQueue<RawIpDatagram>();
        var payloadEchoes = new ConcurrentQueue<TransportPayload>();
        client.DatagramReceived += d => rawEchoes.Enqueue(d);
        client.PayloadReceived += p => payloadEchoes.Enqueue(p);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);
        await TestSupport.WaitUntilAsync(() => server.Sessions.Count == 1 && server.Sessions[0].ClientPrefixes.Count == 1, TimeSpan.FromSeconds(5), "client declaration");
        uint sessionId = client.SessionId;

        byte[] small = { 0x99, 0x01, 0x02, 0x03, 0xAA, 0xBB, 0xCC };
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.SendPayloadAsync(small, path: 1));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await server.SendPayloadAsync(sessionId, small, path: 1));
        await client.SendPayloadAsync(small, 0);
        await TestSupport.WaitUntilAsync(() => payloadEchoes.Count >= 1, TimeSpan.FromSeconds(5), "small payload echo");
        TransportPayload p1 = Assert.Single(payloadEchoes);
        Assert.Equal((byte)0, p1.PathId);
        Assert.Equal(small, p1.Payload);
        ServerPayload sp1 = Assert.Single(serverPayloads);
        Assert.Equal(sessionId, sp1.SessionId);
        Assert.Equal((byte)0, sp1.PathId);
        Assert.Equal(small, sp1.Payload);
        Assert.Empty(rawEchoes);

        // 5000 bytes is non-IP (first nibble 8) and spans several FRAG frames; it still rides FEC/HARQ/reorder.
        byte[] large = Enumerable.Range(0, 5000).Select(i => (byte)(0x80 | (i & 0x7F))).ToArray();
        await client.SendPayloadAsync(large, 0);
        await TestSupport.WaitUntilAsync(() => payloadEchoes.Count >= 2, TimeSpan.FromSeconds(5), "large fragmented payload echo");
        TransportPayload p2 = payloadEchoes.ElementAt(1);
        Assert.Equal((byte)0, p2.PathId);
        Assert.Equal(large, p2.Payload);
        Assert.True(client.Statistics.FragFramesSent >= 3);
        Assert.True(client.Statistics.FragmentsDropped == 0);
        Assert.True(client.Statistics.FragsReassembled >= 1);

        // Valid raw IPv4 still takes the typed raw-IP path and server prefix policy, not PayloadReceived.
        byte[] raw = TestSupport.V4("10.9.0.2", "198.51.100.7", 120);
        byte[] rogue = TestSupport.V4("10.9.0.99", "198.51.100.7", 120);
        await client.SendAsync(raw);
        await TestSupport.WaitUntilAsync(() => rawEchoes.Count >= 1, TimeSpan.FromSeconds(5), "raw IPv4 echo");
        Assert.Equal(raw, Assert.Single(rawEchoes).Payload);
        Assert.DoesNotContain(serverDatagrams, d => !d.Datagram.Payload.AsSpan().SequenceEqual(raw));
        // A non-IP payload is not filtered by raw-IP source policy; a forged raw-IP source is.
        await client.SendPayloadAsync(small, 0);
        await client.SendAsync(rogue);
        await TestSupport.WaitUntilAsync(() => payloadEchoes.Count >= 3, TimeSpan.FromSeconds(5), "third payload echo");
        await TestSupport.WaitUntilAsync(() => server.Statistics.PolicyDropped >= 1, TimeSpan.FromSeconds(5), "forged raw source dropped");
        Assert.Single(rawEchoes);
        Assert.Equal(0, client.Statistics.PolicyDropped);

        // Attach a real second UDP carrier; forced path 1 is usable immediately on both ends after auth.
        Assert.Equal((byte)1, await client.AddUdpPathAsync(cts.Token));
        Assert.Contains((byte)1, client.GetActivePaths());
        byte[] onPath1 = { 0x99, 0x77, 0x66, 0x55, 0x44 };
        int payloadBeforePath1 = payloadEchoes.Count;
        await client.SendPayloadAsync(onPath1, 1);
        await TestSupport.WaitUntilAsync(() => payloadEchoes.Count >= payloadBeforePath1 + 1, TimeSpan.FromSeconds(5), "payload echo on path 1");
        Assert.Equal(onPath1, payloadEchoes.ElementAt(payloadBeforePath1).Payload);
        Assert.Equal((byte)1, payloadEchoes.ElementAt(payloadBeforePath1).PathId);
        Assert.Equal((byte)1, Assert.Single(serverPayloads, p => p.Payload.AsSpan().SequenceEqual(onPath1)).PathId);
        Assert.Contains((byte)1, server.GetActivePaths(sessionId));
        int clientPayloads = payloadEchoes.Count;
        byte[] serverToPath1 = { 0x99, 0x11, 0x22, 0x33 };
        await server.SendPayloadAsync(sessionId, serverToPath1, 1);
        await TestSupport.WaitUntilAsync(() => payloadEchoes.Count >= clientPayloads + 1, TimeSpan.FromSeconds(5), "server payload on path 1");
        Assert.Equal(serverToPath1, payloadEchoes.ElementAt(clientPayloads).Payload);
        Assert.Equal((byte)1, payloadEchoes.ElementAt(clientPayloads).PathId);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.SendPayloadAsync(onPath1, path: 2));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await server.SendPayloadAsync(sessionId, onPath1, path: 2));
        TransportCounters after = client.Statistics;
        Assert.True(after.DataFramesSent > 0);
        Assert.True(after.FragFramesSent > 0);
        Assert.True(after.DataFramesReceived > 0);
        Assert.True(after.FragFramesReceived > 0);
    }

    [Fact]
    public async Task UdpOpaquePayload_WithOuterFec_ReassemblesOnForcedPath_AndStreamBypassesFec()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0),
            new TransportOptions
            {
                Psk = TestSupport.Psk,
                FecEnabled = true,
                FecGeneration = 4,
                FecRepairs = 1,
                FecFlushInterval = TimeSpan.FromMilliseconds(10),
                ReorderHold = TimeSpan.FromMilliseconds(5),
                StreamLaneEnabled = true,
            });
        var serverPayloads = new ConcurrentQueue<ServerPayload>();
        var serverStreams = new ConcurrentQueue<ServerStreamPacket>();
        server.PayloadReceived += p =>
        {
            serverPayloads.Enqueue(p);
            try { _ = server.SendPayloadAsync(p.SessionId, p.Payload, p.PathId); } catch { }
        };
        server.StreamPacketReceived += s =>
        {
            serverStreams.Enqueue(s);
            try { _ = server.SendStreamPacketAsync(s.SessionId, s.Token, s.Payload, s.PathId); } catch { }
        };
        await server.StartAsync();
        var clientOptions = ClientOptions(new InnerPrefix(IPAddress.Parse("10.8.0.2"), 32)) with
        {
            StreamLaneEnabled = true,
            FecEnabled = true,
            FecGeneration = 4,
            FecRepairs = 1,
            FecFlushInterval = TimeSpan.FromMilliseconds(10),
        };
        await using var client = new UdpTransportClient(server.LocalEndPoint, clientOptions);
        var clientPayloads = new ConcurrentQueue<TransportPayload>();
        var clientStreams = new ConcurrentQueue<TransportStreamPacket>();
        client.PayloadReceived += p => clientPayloads.Enqueue(p);
        client.StreamPacketReceived += p => clientStreams.Enqueue(p);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);
        Assert.Equal((byte)1, await client.AddUdpPathAsync(cts.Token));

        byte[][] payloads = Enumerable.Range(0, 6)
            .Select(i => new byte[] { 0x99, (byte)i, (byte)(i + 10), (byte)(i + 20), (byte)(i + 30) })
            .ToArray();
        foreach (byte[] payload in payloads) await client.SendPayloadAsync(payload, 1);
        await TestSupport.WaitUntilAsync(() => clientPayloads.Count >= payloads.Length, TimeSpan.FromSeconds(5), "FEC payload echoes on path 1");
        foreach (byte[] payload in payloads)
        {
            TransportPayload received = Assert.Single(clientPayloads, p => p.Payload.AsSpan().SequenceEqual(payload));
            Assert.Equal((byte)1, received.PathId);
            ServerPayload serverReceived = Assert.Single(serverPayloads, p => p.Payload.AsSpan().SequenceEqual(payload));
            Assert.Equal((byte)1, serverReceived.PathId);
        }
        Assert.True(client.Statistics.FecSourcesSent >= payloads.Length);
        Assert.True(server.Statistics.FecSourcesReceived >= payloads.Length);
        long clientFecBefore = client.Statistics.FecSourcesSent;
        long serverFecBefore = server.Statistics.FecSourcesSent;
        byte[] streamPacket = { 0x55, 0x66, 0x77, 0x88, 0x99 };
        const uint token = 0x99887766;
        await client.SendStreamPacketAsync(token, streamPacket, 1);
        await TestSupport.WaitUntilAsync(() => serverStreams.Count >= 1, TimeSpan.FromSeconds(5), "server stream on path 1 with FEC enabled");
        await TestSupport.WaitUntilAsync(() => clientStreams.Count >= 1, TimeSpan.FromSeconds(5), "client stream echo on path 1 with FEC enabled");
        ServerStreamPacket ss = Assert.Single(serverStreams);
        Assert.Equal((byte)1, ss.PathId);
        Assert.Equal(token, ss.Token);
        Assert.Equal(streamPacket, ss.Payload);
        TransportStreamPacket cs = Assert.Single(clientStreams);
        Assert.Equal((byte)1, cs.PathId);
        Assert.Equal(token, cs.Token);
        Assert.Equal(streamPacket, cs.Payload);
        Assert.Equal(clientFecBefore, client.Statistics.FecSourcesSent);
        Assert.Equal(serverFecBefore, server.Statistics.FecSourcesSent);
        Assert.Equal(1, client.Statistics.StreamFramesSent);
        Assert.Equal(1, client.Statistics.StreamFramesReceived);
        Assert.Equal(1, server.Statistics.StreamFramesReceived);
        Assert.Equal(1, server.Statistics.StreamFramesSent);
        Assert.Equal(0, client.Statistics.MalformedFrames);
        Assert.Equal(0, server.Statistics.MalformedFrames);
    }
}
