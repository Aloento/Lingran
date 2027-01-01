using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Net.Sockets;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class WireV3Tests
{
    [Fact]
    public void Compact_header_tag_report_and_auth_roundtrip()
    {
        StreamCoreSessionId sid = StreamCoreSessionId.CreateRandom();
        ulong tag = StreamCoreWire.DeriveSessionTag(sid);
        Assert.NotEqual(0UL, tag);
        Assert.Equal(tag, StreamCoreWire.DeriveSessionTag(sid));
        Assert.NotEqual(tag, StreamCoreWire.DeriveSessionTag(StreamCoreSessionId.CreateRandom()));
        Assert.Equal(StreamCoreWire.CompactHeaderBytes, 27);

        byte[] data = new byte[StreamCoreWire.CompactHeaderBytes + 1400];
        WireFormat.WriteCompactHeader(data, StreamCorePacketKind.Data, tag, 0, 7, 9, 1400, 3, 64, 2);
        Assert.True(WireFormat.TryParseHeader(data, out PacketHeader h));
        Assert.Equal(StreamCoreWire.Version3, h.Version);
        Assert.Equal(StreamCoreWire.CompactHeaderBytes, h.HeaderLength);
        Assert.Equal(StreamCorePacketKind.Data, h.Kind);
        Assert.Equal(7u, h.Seq);
        Assert.Equal(9u, h.BlockId);
        Assert.Equal(1400u, h.Aux);
        Assert.Equal((ushort)3, h.Index);
        Assert.Equal((byte)64, h.DataCount);
        Assert.Equal((byte)2, h.BaseParityRows);
        Assert.Equal(1400, h.PayloadLength);
        Assert.Equal(tag, h.SessionTag);
        Assert.True(StreamCoreWire.TryParsePacketInfoV3(data, out StreamCorePacketInfo info));
        Assert.Equal(StreamCoreWire.Version3, info.Version);
        Assert.Equal(tag, info.SessionTag);
        Assert.Equal(StreamCorePacketKind.Data, info.Kind);
        Assert.Equal(1400, info.PayloadLength);
        Assert.True(info.SessionId.IsZero);
        byte[] truncated = data.AsSpan(0, 26).ToArray();
        Assert.False(WireFormat.TryParseHeader(truncated, out _));
        byte[] zeroTag = (byte[])data.Clone();
        Array.Clear(zeroTag, 4, 8);
        Assert.False(WireFormat.TryParseHeader(zeroTag, out _));
        // v3 must never be used for handshake frames.
        byte[] handshake = new byte[StreamCoreWire.CompactHeaderBytes + 16];
        Assert.Throws<ArgumentException>(() => WireFormat.WriteCompactHeader(handshake, StreamCorePacketKind.Hello, tag, 0, 1, 0, 0, 0, 0, 0));
        handshake[0] = (byte)'T'; handshake[1] = (byte)'S'; handshake[2] = StreamCoreWire.Version3; handshake[3] = (byte)StreamCorePacketKind.Hello;
        BinaryPrimitives.WriteUInt64BigEndian(handshake.AsSpan(4, 8), tag);
        Assert.False(WireFormat.TryParseHeader(handshake, out _));
        Assert.False(StreamCoreWire.TryParsePacketInfoV3(handshake, out _));
    }

    [Fact]
    public void Default_1412_symbols_fit_mtu_and_parse_as_compact_v3_data()
    {
        var cfg = new ProtocolConfig();
        cfg.Validate();
        Assert.Equal(1412, cfg.SymbolBytes);
        Assert.Equal(1472, cfg.Stride);
        Assert.Equal(1452, cfg.PacketWireBytes);
        Assert.Equal(1480, cfg.DatagramBytes);
        Assert.Equal(1500, cfg.Ipv6DatagramBytes);
        Assert.Equal(90368, cfg.AppBytesPerBlock);
        Assert.Equal(1467, StreamCoreWire.CompactHeaderBytes + cfg.SymbolBytes + cfg.IpUdpHeaderBytes);
        Assert.Equal(1487, StreamCoreWire.CompactHeaderBytes + cfg.SymbolBytes + cfg.Ipv6UdpHeaderBytes);
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { SymbolBytes = 1413 }.Validate());
        StreamCoreSessionId sid = StreamCoreSessionId.CreateRandom();
        ulong tag = StreamCoreWire.DeriveSessionTag(sid);
        byte[] packet = new byte[StreamCoreWire.CompactHeaderBytes + cfg.SymbolBytes];
        WireFormat.WriteCompactHeader(packet, StreamCorePacketKind.Data, tag, 0, seq: 1, blockId: 0, aux: 1412, index: 0, dataCount: 1, baseParityRows: 2);
        Assert.True(WireFormat.TryParseHeader(packet, out PacketHeader header));
        Assert.Equal(StreamCoreWire.Version3, header.Version);
        Assert.Equal(1412, header.PayloadLength);
        Assert.Equal(tag, header.SessionTag);
        Assert.Equal(1439, packet.Length);
        // Receiver accepts a 1412-byte compact symbol with the new default block geometry.
        ProtocolConfig direct = TestSupport.DirectConfig(symbolBytes: 1412, symbolCount: 4, baseRows: 2, extraRows: 1);
        var receiver = new StreamReceiver(direct, new ByteRingBuffer(direct.MaxReceiveBufferBytes), new StreamCoreSessionContext(sid, StreamCoreRole.Responder));
        byte[] frame = new byte[StreamCoreWire.CompactHeaderBytes + direct.SymbolBytes];
        WireFormat.WriteCompactHeader(frame, StreamCorePacketKind.Data, tag, 0, seq: 2, blockId: 0, aux: 4 * 1412, index: 0, dataCount: 4, baseParityRows: 2);
        receiver.OnPacket(frame, 1000);
        Assert.Equal(1, receiver.ReceivedPackets);
        Assert.Equal(0, receiver.InvalidPackets);
        Assert.Equal(0, receiver.RejectedForeignPackets);
    }

    [Fact]
    public void Compact_report_entries_parse_and_authenticate_for_v2_and_v3()
    {
        StreamCoreSessionId sid = StreamCoreSessionId.CreateRandom();
        ulong tag = StreamCoreWire.DeriveSessionTag(sid);
        StreamCoreSessionContext context = new(sid, StreamCoreRole.Responder);
        const int entries = 2;
        byte[] report = new byte[StreamCoreWire.ReportLengthV3(entries) + StreamCoreWire.ReportAuthTagBytes];
        Span<byte> untagged = report.AsSpan(0, StreamCoreWire.ReportLengthV3(entries));
        WireFormat.WriteReportFixed(untagged, entries, context, 0, reportSeq: 5, largestPacketSeq: 100, receivedPackets: 180, deliveredBlockId: 3, deliveredAppBytes: 123456, StreamCoreWire.Version3, tag);
        WireFormat.WriteReportEntry(untagged, 0, new ReportEntry { BlockId = 4, DataCount = 64, ReceivedData = 3, ReceivedParity = 0, Flags = 0, ValidAppBytes = 89600, DataMask = 0b111UL, ParityMask = 0 });
        WireFormat.WriteReportEntry(untagged, 1, new ReportEntry { BlockId = 5, DataCount = 64, ReceivedData = 0, ReceivedParity = 0, Flags = WireFormat.EntryFlagGap, ValidAppBytes = 0, DataMask = 0, ParityMask = 0 });
        Assert.True(WireFormat.TryParseReport(untagged, out ReportData parsed));
        Assert.Equal(5u, parsed.ReportSeq);
        Assert.Equal(100u, parsed.LargestPacketSeq);
        Assert.Equal(180u, parsed.ReceivedPackets);
        Assert.Equal(3u, parsed.DeliveredBlockId);
        Assert.Equal(123456UL, parsed.DeliveredAppBytes);
        Assert.Equal(2u, parsed.EntryCount);
        ReportEntry e0 = WireFormat.ReadReportEntry(untagged, 0);
        Assert.Equal(4u, e0.BlockId); Assert.Equal(0b111UL, e0.DataMask); Assert.Equal(89600u, e0.ValidAppBytes);
        ReportEntry e1 = WireFormat.ReadReportEntry(untagged, 1);
        Assert.Equal(5u, e1.BlockId); Assert.Equal(WireFormat.EntryFlagGap, e1.Flags);
        // Auth flag for v3 lives in the low byte of aux (byte 20).
        Assert.False(WireFormat.IsReportAuthenticatedFlagged(untagged));
        byte[] key = RandomNumberGenerator.GetBytes(32);
        ReportAuthentication.SignReport(report, untagged.Length, key);
        Assert.True(WireFormat.IsReportAuthenticatedFlagged(report));
        Assert.True(ReportAuthentication.TryVerifyReport(report, key));
        Assert.True(WireFormat.TryParseReport(report, out ReportData signedParsed));
        Assert.Equal((byte)WireFormat.FlagReportAuthenticated, signedParsed.Flags);
        byte[] tampered = (byte[])report.Clone();
        tampered[12] ^= 1;
        Assert.False(ReportAuthentication.TryVerifyReport(tampered, key));
        Assert.False(ReportAuthentication.TryVerifyReport(report, RandomNumberGenerator.GetBytes(32)));

        // v2 report with HMAC keeps the previous layout.
        byte[] v2 = new byte[StreamCoreWire.ReportLength(entries) + StreamCoreWire.ReportAuthTagBytes];
        Span<byte> v2Untagged = v2.AsSpan(0, StreamCoreWire.ReportLength(entries));
        WireFormat.WriteReportFixed(v2Untagged, entries, context, 0, 9, 10, 20, 3, 123456);
        WireFormat.WriteReportEntry(v2Untagged, 0, new ReportEntry { BlockId = 4, DataCount = 64, ReceivedData = 3, ReceivedParity = 0, Flags = 0, ValidAppBytes = 89600, DataMask = 0b111UL, ParityMask = 0 });
        WireFormat.WriteReportEntry(v2Untagged, 1, new ReportEntry { BlockId = 5, DataCount = 64, ReceivedData = 0, ReceivedParity = 0, Flags = WireFormat.EntryFlagGap, ValidAppBytes = 0, DataMask = 0, ParityMask = 0 });
        ReportAuthentication.SignReport(v2, v2Untagged.Length, key);
        Assert.True(WireFormat.IsReportAuthenticatedFlagged(v2));
        Assert.True(ReportAuthentication.TryVerifyReport(v2, key));
        Assert.True(WireFormat.TryParseReport(v2, out ReportData v2Parsed));
        Assert.Equal(9u, v2Parsed.ReportSeq);
        Assert.Equal(2u, v2Parsed.EntryCount);
    }

    [Fact]
    public void Receiver_accepts_compact_data_only_with_derived_tag()
    {
        ProtocolConfig cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 4, baseRows: 2, extraRows: 1);
        StreamCoreSessionId sid = StreamCoreSessionId.CreateRandom();
        ulong tag = StreamCoreWire.DeriveSessionTag(sid);
        var receiverCtx = new StreamCoreSessionContext(sid, StreamCoreRole.Responder);
        var recvRing = new ByteRingBuffer(cfg.MaxReceiveBufferBytes);
        var receiver = new StreamReceiver(cfg, recvRing, receiverCtx);
        byte[] packet = new byte[StreamCoreWire.CompactHeaderBytes + cfg.SymbolBytes];
        WireFormat.WriteCompactHeader(packet, StreamCorePacketKind.Data, tag, 0, seq: 1, blockId: 0, aux: 350, index: 0, dataCount: 4, baseParityRows: 2);
        for (int i = StreamCoreWire.CompactHeaderBytes; i < packet.Length; i++) packet[i] = (byte)(i * 31);
        receiver.OnPacket(packet, 1000);
        Assert.Equal(1, receiver.ReceivedPackets);
        Assert.Equal(0, receiver.RejectedForeignPackets);
        Assert.Equal(0, receiver.InvalidPackets);

        byte[] wrongTag = (byte[])packet.Clone();
        BinaryPrimitives.WriteUInt64BigEndian(wrongTag.AsSpan(4, 8), tag ^ 1UL);
        receiver.OnPacket(wrongTag.AsSpan(0, 27 + 50), 2000);
        Assert.Equal(1, receiver.RejectedForeignPackets);
        Assert.Equal(1, receiver.ReceivedPackets);
        // Compact header whose implicit payload length differs from SymbolBytes is structurally invalid.
        receiver.OnPacket(packet.AsSpan(0, packet.Length - 1), 3000);
        Assert.Equal(1, receiver.InvalidPackets);
        Assert.Equal(1, receiver.ReceivedPackets);
    }

    private static async Task<(StreamCoreDuplexSession client, StreamCoreDuplexSession server)> CreatePairAsync(ProtocolConfig clientCfg, ProtocolConfig serverCfg)
    {
        var (a, b) = TestSupport.CreateUdpPair();
        Task<StreamCoreSessionContext> clientHs = StreamCoreHandshake.ConnectAsync(a);
        Task<StreamCoreSessionContext> serverHs = StreamCoreHandshake.AcceptAsync(b);
        StreamCoreSessionContext[] contexts = await Task.WhenAll(clientHs, serverHs);
        var client = new StreamCoreDuplexSession(a, contexts[0], clientCfg, leaveOpen: false);
        var server = new StreamCoreDuplexSession(b, contexts[1], serverCfg, leaveOpen: false);
        return (client, server);
    }

    private static async Task TransferAndAssertV3Async(ProtocolConfig clientCfg, ProtocolConfig serverCfg, bool expectV3)
    {
        var (client, server) = await CreatePairAsync(clientCfg, serverCfg);
        try
        {
            if (expectV3)
            {
                // Let the startup v2 KeepAlive capability announcements settle so the measured transfer uses the
                // negotiated direction from its first data packet.
                using var waitCts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                while (!waitCts.IsCancellationRequested && (!client.GetStats().PeerSupportsWireV3 || !server.GetStats().PeerSupportsWireV3))
                    await Task.Delay(10);
            }
            byte[] c2s = TestSupport.MakePattern(21, 120_000);
            byte[] s2c = TestSupport.MakePattern(22, 80_000);
            Task sendC = Task.Run(async () => { await client.Stream.WriteAsync(c2s); await client.Stream.CompleteWritingAsync(); });
            Task sendS = Task.Run(async () => { await server.Stream.WriteAsync(s2c); await server.Stream.CompleteWritingAsync(); });
            Task<byte[]> readC = Task.Run(() => TestSupport.ReadToEndAsync(client.Stream));
            Task<byte[]> readS = Task.Run(() => TestSupport.ReadToEndAsync(server.Stream));
            await Task.WhenAll(sendC, sendS).WaitAsync(TimeSpan.FromSeconds(20));
            Assert.Equal(c2s, await readS.WaitAsync(TimeSpan.FromSeconds(20)));
            Assert.Equal(s2c, await readC.WaitAsync(TimeSpan.FromSeconds(20)));
            StreamCoreSessionStats cs = client.GetStats();
            StreamCoreSessionStats ss = server.GetStats();
            Assert.Equal(0, cs.InvalidPackets + cs.DuplicatePackets + cs.InvalidReports + cs.RejectedForeignPackets + cs.RejectedVersion);
            Assert.Equal(0, ss.InvalidPackets + ss.DuplicatePackets + ss.InvalidReports + ss.RejectedForeignPackets + ss.RejectedVersion);
            if (expectV3)
            {
                Assert.True(cs.PeerSupportsWireV3, "client should learn v3 capability from server announcement");
                Assert.True(ss.PeerSupportsWireV3, $"server should learn v3 capability from client announcement: ss sent={ss.V3PacketsSent} recv={ss.V3PacketsReceived} kaRecv={ss.KeepAlivePacketsReceived} kaSent={ss.KeepAlivePacketsSent} invalid={ss.InvalidPackets} foreign={ss.RejectedForeignPackets} | cs sent={cs.V3PacketsSent} recv={cs.V3PacketsReceived} kaRecv={cs.KeepAlivePacketsReceived} kaSent={cs.KeepAlivePacketsSent}");
                Assert.True(cs.V3PacketsReceived > 20, $"client received {cs.V3PacketsReceived} v3 packets");
                Assert.True(ss.V3PacketsReceived > 20, $"server received {ss.V3PacketsReceived} v3 packets");
                Assert.True(cs.V3PacketsSent > 20, $"client sent {cs.V3PacketsSent} v3 packets");
                Assert.True(ss.V3PacketsSent > 20, $"server sent {ss.V3PacketsSent} v3 packets");
            }
            else
            {
                Assert.False(cs.PeerSupportsWireV3);
                Assert.False(ss.PeerSupportsWireV3);
                Assert.Equal(0L, cs.V3PacketsSent + ss.V3PacketsSent);
                Assert.Equal(0L, cs.V3PacketsReceived + ss.V3PacketsReceived);
            }
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public Task Negotiating_sessions_switch_both_directions_to_compact_v3()
        => TransferAndAssertV3Async(TestSupport.LoopbackConfig(), TestSupport.LoopbackConfig(), expectV3: true);

    [Fact]
    public Task V2_only_client_with_new_server_stays_on_v2()
        => TransferAndAssertV3Async(TestSupport.LoopbackConfig(enableWireV3: false), TestSupport.LoopbackConfig(), expectV3: false);

    [Fact]
    public Task New_client_with_v2_only_server_falls_back_to_v2()
        => TransferAndAssertV3Async(TestSupport.LoopbackConfig(), TestSupport.LoopbackConfig(enableWireV3: false), expectV3: false);
}