using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class ByteStreamAndTailTests
{
    private static byte[] Drain(ByteRingBuffer ring)
    {
        var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        while (true)
        {
            int n = ring.Read(buf);
            if (n == 0) break;
            ms.Write(buf, 0, n);
        }
        return ms.ToArray();
    }

    [Fact]
    public void ByteSourceDistinguishesDataNeedMoreDataAndEof()
    {
        var ring = new ByteRingBuffer(16);
        Span<byte> buf = stackalloc byte[8];
        Assert.Equal(StreamCoreReadStatus.NeedMoreData, ring.Poll(buf).Status);
        Assert.True(ring.TryAppend("ab"u8));
        StreamCoreReadResult data = ring.Poll(buf);
        Assert.Equal(StreamCoreReadStatus.Data, data.Status);
        Assert.Equal(2, data.BytesRead);
        Assert.Equal("ab", System.Text.Encoding.ASCII.GetString(buf.Slice(0, 2)));
        Assert.Equal(StreamCoreReadStatus.NeedMoreData, ring.Poll(buf).Status);
        ring.CompleteWriting();
        Assert.Equal(StreamCoreReadStatus.EndOfStream, ring.Poll(buf).Status);
    }

    [Fact]
    public void ShortPartialBlockTailFlushesWithoutTreatingAsEof()
    {
        var cfg = TestSupport.DirectConfig();
        var (sender, receiver, sendRing, recvRing, _, _) = TestSupport.CreateDirectPair(cfg);
        sendRing.Write("abc"u8);
        TestSupport.PumpOnce(sender, receiver, cfg, 0);
        Assert.Equal(0u, sender.SealedBlocks);
        Assert.Equal(0, receiver.DeliveredAppBytes);
        Assert.Equal(3, sender.PendingBufferedBytes);
        Assert.Equal(0, sendRing.Available);
        sendRing.Write("defgh"u8);
        TestSupport.PumpOnce(sender, receiver, cfg, 5_000);
        Assert.Equal(0u, sender.SealedBlocks);
        TestSupport.PumpOnce(sender, receiver, cfg, 11_000);
        Assert.Equal(1u, sender.SealedBlocks);
        Assert.Equal(1, sender.BlocksSealedPartial);
        Assert.Equal(8, receiver.DeliveredAppBytes);
        Assert.False(recvRing.IsCompleted);
        byte[] first = new byte[8];
        Assert.Equal(8, recvRing.Read(first));
        Assert.Equal("abcdefgh", System.Text.Encoding.ASCII.GetString(first));
        sendRing.Write("ijklmnopq"u8);
        TestSupport.PumpOnce(sender, receiver, cfg, 36_000);
        TestSupport.PumpOnce(sender, receiver, cfg, 47_000);
        Assert.Equal(2u, sender.SealedBlocks);
        sendRing.CompleteWriting();
        TestSupport.PumpUntil(sender, receiver, cfg, () => receiver.OutputCompleted && sender.IsFullyDelivered, startUs: 40_000);
        Assert.Equal(17, receiver.DeliveredAppBytes);
        Assert.Equal("ijklmnopq", System.Text.Encoding.ASCII.GetString(Drain(recvRing)));
        Assert.True(sender.EndAnnounced);
        Assert.True(sender.PeerEndAcknowledged);
        Assert.True(sender.IsFullyDelivered);
        Assert.Equal(0, receiver.InvalidPackets);
        Assert.Equal(0, receiver.DuplicatePackets);
        Assert.Equal(0, receiver.BlocksRecoveredWithFec);
    }

    [Fact]
    public void EmptyStreamHasExplicitEndAndEof()
    {
        var cfg = TestSupport.DirectConfig();
        var (sender, receiver, sendRing, recvRing, _, _) = TestSupport.CreateDirectPair(cfg);
        sendRing.CompleteWriting();
        TestSupport.PumpUntil(sender, receiver, cfg, () => sender.IsFullyDelivered && receiver.OutputCompleted);
        Assert.Equal(0u, sender.EndBlockIdExclusive);
        Assert.True(sender.EndAnnounced);
        Assert.Equal(0, receiver.DeliveredAppBytes);
        Assert.True(recvRing.IsCompleted);
        Assert.Equal(StreamCoreReadStatus.EndOfStream, recvRing.Poll(stackalloc byte[16]).Status);
        Assert.True(receiver.EndKnown);
        Assert.True(receiver.EndAcknowledged);
        Assert.True(sender.PeerEndAcknowledged);
        Assert.Equal(0, receiver.InvalidPackets + receiver.DuplicatePackets);
    }

    [Fact]
    public void FullyLostTailBlockAndFirstEndPacketsRecoveredByHarqEndGap()
    {
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 1, extraRows: 1, tailFlushMs: 1, flowWindowBytes: 1 << 20);
        var (sender, receiver, sendRing, recvRing, _, _) = TestSupport.CreateDirectPair(cfg);
        byte[] payload = TestSupport.MakePattern(7, 1200);
        sendRing.Write(payload);
        sendRing.CompleteWriting();
        int endDropped = 0;
        int finalBlockDropped = 0;
        bool sawEndKnown = false;
        bool finalWasDelivered = false;
        byte[] report = TestSupport.ReportBuffer(cfg);
        long nowUs = 0;
        bool Drop(OutgoingPacket p)
        {
            if (p.Kind == StreamCorePacketKind.End && endDropped < 5) { endDropped++; return true; }
            if (p.BlockId == 1 && finalBlockDropped < 40) { finalBlockDropped++; return true; }
            return false;
        }
        for (int i = 0; i < 20000 && !(sender.IsFullyDelivered && receiver.OutputCompleted); i++)
        {
            TestSupport.PumpOnce(sender, receiver, cfg, nowUs, Drop, deliverReports: true, reportBuffer: report);
            nowUs += 5000;
            if (!sawEndKnown && receiver.EndKnown)
            {
                sawEndKnown = true;
                Assert.Equal(1u, receiver.NextDeliverBlockId);
                Assert.Equal(800, receiver.DeliveredAppBytes);
                Assert.False(sender.IsFullyDelivered);
            }
            if (!finalWasDelivered && receiver.DeliveredAppBytes == 1200)
            {
                finalWasDelivered = true;
            }
        }
        Assert.True(sawEndKnown);
        Assert.True(sender.IsFullyDelivered);
        Assert.True(receiver.OutputCompleted);
        Assert.Equal(1200, receiver.DeliveredAppBytes);
        Assert.True(sender.HarqRepairPacketsSent > 0);
        Assert.True(endDropped == 5);
        Assert.Equal(40, finalBlockDropped);
        Assert.Equal(0, receiver.InvalidPackets + receiver.DuplicatePackets);
        Assert.Equal(payload, Drain(recvRing));
    }

    [Fact]
    public void LostReportsAndDataRecoveredWithFeclossReorderDuplicate()
    {
        var cfg = TestSupport.DirectConfig();
        var (sender, receiver, sendRing, recvRing, _, _) = TestSupport.CreateDirectPair(cfg);
        byte[] payload = TestSupport.MakePattern(42, 350_000);
        sendRing.Write(payload);
        sendRing.CompleteWriting();
        int packetNo = 0;
        int reportNo = 0;
        int reportsSent = 0;
        var pendingDuplicate = new List<(byte[] packet, int len)>();
        long nowUs = 0;
        var batch = new List<OutgoingPacket>();
        byte[] packet = new byte[cfg.PacketWireBytes];
        byte[] report = TestSupport.ReportBuffer(cfg);
        for (int i = 0; i < 30000 && !(sender.IsFullyDelivered && receiver.OutputCompleted); i++)
        {
            batch.Clear();
            sender.CollectSendBatch(nowUs, cfg.BurstPackets, batch);
            foreach (OutgoingPacket p in batch)
            {
                sender.WritePacket(p, packet);
                int len = StreamCoreWire.HeaderBytes + p.PayloadLength;
                packetNo++;
                // 5% deterministic loss, plus duplicates and occasional reorder.
                if (packetNo % 23 == 0) continue;
                if (packetNo % 31 == 0) pendingDuplicate.Add((packet.AsSpan(0, len).ToArray(), len));
                receiver.OnPacket(packet.AsSpan(0, len), nowUs);
                if (p.Kind != StreamCorePacketKind.End && packetNo % 19 == 0)
                {
                    receiver.OnPacket(packet.AsSpan(0, len), nowUs);
                }
                if (pendingDuplicate.Count > 0 && packetNo % 7 == 0)
                {
                    var dup = pendingDuplicate[0];
                    pendingDuplicate.RemoveAt(0);
                    receiver.OnPacket(dup.packet, nowUs);
                }
            }
            reportNo++;
            int rlen = receiver.BuildReport(report);
            if (reportNo % 5 != 0)
            {
                sender.ProcessReport(nowUs + 100, report.AsSpan(0, rlen));
                reportsSent++;
            }
            nowUs += 2000;
        }
        Assert.True(sender.IsFullyDelivered);
        Assert.True(receiver.OutputCompleted);
        Assert.Equal(payload.Length, receiver.DeliveredAppBytes);
        Assert.True(receiver.BlocksRecoveredWithFec > 0);
        Assert.True(receiver.DuplicatePackets > 0);
        Assert.True(receiver.LatePackets > 0);
        Assert.Equal(0, receiver.InvalidPackets);
        Assert.Equal(0, receiver.WindowEvictions);
        Assert.Equal(payload, Drain(recvRing));
        Assert.True(reportsSent > 0);
    }

    [Fact]
    public void HarqRepairsBeyondParityBudgetWithLostRepairsAndReports()
    {
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2, flowWindowBytes: 1 << 20);
        var (sender, receiver, sendRing, recvRing, _, _) = TestSupport.CreateDirectPair(cfg);
        byte[] expected = TestSupport.MakePattern(123, 1600);
        sendRing.Write(expected);
        sendRing.CompleteWriting();
        int droppedData = 0;
        int droppedRepair = 0;
        int reportNo = 0;
        long nowUs = 0;
        bool Drop(OutgoingPacket p)
        {
            if (p.BlockId == 0 && droppedData < 7 && p.Kind == StreamCorePacketKind.Data) { droppedData++; return true; }
            if (p.Kind == StreamCorePacketKind.RepairData && droppedRepair < 3) { droppedRepair++; return true; }
            return false;
        }
        var batch = new List<OutgoingPacket>();
        byte[] packet = new byte[cfg.PacketWireBytes];
        byte[] report = TestSupport.ReportBuffer(cfg);
        for (int i = 0; i < 30000 && !(sender.IsFullyDelivered && receiver.OutputCompleted); i++)
        {
            batch.Clear();
            sender.CollectSendBatch(nowUs, cfg.BurstPackets, batch);
            foreach (OutgoingPacket p in batch)
            {
                sender.WritePacket(p, packet);
                if (Drop(p)) continue;
                receiver.OnPacket(packet.AsSpan(0, StreamCoreWire.HeaderBytes + p.PayloadLength), nowUs);
            }
            reportNo++;
            int rlen = receiver.BuildReport(report);
            if (reportNo % 4 != 0) sender.ProcessReport(nowUs + 100, report.AsSpan(0, rlen));
            nowUs += 3000;
        }
        Assert.True(sender.IsFullyDelivered);
        Assert.True(receiver.OutputCompleted);
        Assert.Equal(7, droppedData);
        Assert.Equal(3, droppedRepair);
        Assert.True(sender.HarqRepairPacketsSent > 0);
        Assert.True(sender.ExtraRepairRowsSent > 0);
        Assert.Equal(0, receiver.InvalidPackets + receiver.DuplicatePackets + receiver.DecodeFailures);
        Assert.Equal(expected, Drain(recvRing));
    }

    [Fact]
    public void FlowWindowOneBlockStillDeliversAndAdvances()
    {
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2, flowWindowBytes: 800);
        byte[] payload = TestSupport.MakePattern(9, 5000);
        var (sender, receiver, sendRing, recvRing, _, _) = TestSupport.CreateDirectPair(cfg);
        sendRing.Write(payload);
        sendRing.CompleteWriting();
        TestSupport.PumpUntil(sender, receiver, cfg, () => sender.IsFullyDelivered && receiver.OutputCompleted, maxIterations: 40000);
        Assert.True(sender.FlowWindowBlockedCount > 0);
        Assert.Equal(payload.Length, receiver.DeliveredAppBytes);
        Assert.Equal(payload, Drain(recvRing));
        Assert.Equal(0, receiver.WindowEvictions);
    }

    [Fact]
    public void PartialBlockParityScaling_BoundsShortBlockRows_ButKeepsFullBlockProtection()
    {
        ProtocolConfig baseline = TestSupport.DirectConfig(symbolBytes: 1400, symbolCount: 64, baseRows: 8, extraRows: 8, tailFlushMs: 1,
            adaptiveParity: true, adaptiveInitialLossEstimate: 0.05, adaptiveBlockFailureTarget: 0.02, adaptiveMidLossMaxBaseRows: 20,
            adaptivePartialBlockParityScaling: false);
        Assert.Equal(8, baseline.InitialBaseParityRows);
        ProtocolConfig scaled = TestSupport.DirectConfig(symbolBytes: 1400, symbolCount: 64, baseRows: 8, extraRows: 8, tailFlushMs: 1,
            adaptiveParity: true, adaptiveInitialLossEstimate: 0.05, adaptiveBlockFailureTarget: 0.02, adaptiveMidLossMaxBaseRows: 20,
            adaptivePartialBlockParityScaling: true);
        byte[] shortPayload = TestSupport.MakePattern(31, 10 * 1400);
        var (baseSender, baseReceiver, baseSend, _, _, _) = TestSupport.CreateDirectPair(baseline);
        baseSend.Write(shortPayload);
        TestSupport.PumpOnce(baseSender, baseReceiver, baseline, 0);
        TestSupport.PumpOnce(baseSender, baseReceiver, baseline, 5_000);
        Assert.Equal(1u, baseSender.SealedBlocks);
        Assert.Equal(1, baseSender.BlocksSealedPartial);
        Assert.Equal(8, baseSender.ParityPacketsSent);
        Assert.Equal(shortPayload.Length, baseReceiver.DeliveredAppBytes);

        var (sender, receiver, sendRing, _, _, _) = TestSupport.CreateDirectPair(scaled);
        sendRing.Write(shortPayload);
        TestSupport.PumpOnce(sender, receiver, scaled, 0);
        TestSupport.PumpOnce(sender, receiver, scaled, 5_000);
        Assert.Equal(1u, sender.SealedBlocks);
        Assert.Equal(1, sender.BlocksSealedPartial);
        // ceil(8 * 10 / 64) = 2 parity rows instead of charging the full 64-symbol block's 8 rows.
        Assert.Equal(2, sender.ParityPacketsSent);
        Assert.Equal(shortPayload.Length, receiver.DeliveredAppBytes);
        Assert.Equal(0, receiver.InvalidPackets);

        byte[] fullPayload = TestSupport.MakePattern(37, 64 * 1400);
        var (fullSender, fullReceiver, fullSend, _, _, _) = TestSupport.CreateDirectPair(scaled);
        fullSend.Write(fullPayload);
        TestSupport.PumpOnce(fullSender, fullReceiver, scaled, 0);
        Assert.Equal(0, fullSender.BlocksSealedPartial);
        Assert.Equal(8, fullSender.ParityPacketsSent);
        Assert.Equal(fullPayload.Length, fullReceiver.DeliveredAppBytes);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EnableReportAuthentication_KeepsFullBaseParityForUnsealedPreAuthTail(bool drainIntoPendingBeforeEnable)
    {
        ProtocolConfig gated = TestSupport.DirectConfig(symbolBytes: 1400, symbolCount: 64, baseRows: 8, extraRows: 8, tailFlushMs: 1,
            adaptiveParity: true, adaptiveInitialLossEstimate: 0.05, adaptiveBlockFailureTarget: 0.02, adaptiveMidLossMaxBaseRows: 20,
            adaptivePartialBlockParityScaling: true);
        Assert.Equal(8, gated.InitialBaseParityRows);
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        var sendRing = new ByteRingBuffer(gated.MaxSendBufferBytes);
        var receiveRing = new ByteRingBuffer(gated.MaxReceiveBufferBytes);
        var reportAuth = new ReportAuthentication();
        var sender = new StreamSender(gated, sendRing, RateControllerFactory.Create(gated),
            new StreamCoreSessionContext(id, StreamCoreRole.Initiator), reportAuth, reportAuthenticationPending: true);
        var receiver = new StreamReceiver(gated, receiveRing, new StreamCoreSessionContext(id, StreamCoreRole.Responder));
        byte[] nonceTail = TestSupport.MakePattern(41, 32);
        sendRing.Write(nonceTail);
        if (drainIntoPendingBeforeEnable)
        {
            // The sender collected the tail but the 1 ms tail timer has not sealed it yet.
            TestSupport.PumpOnce(sender, receiver, gated, 0, deliverReports: false);
            Assert.Equal(0u, sender.SealedBlocks);
            Assert.Equal(nonceTail.Length, sender.PendingBufferedBytes);
        }
        sender.EnableReportAuthentication(Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray());
        Assert.True(reportAuth.IsEnabled);
        TestSupport.PumpOnce(sender, receiver, gated, 5_000, deliverReports: false);
        TestSupport.PumpOnce(sender, receiver, gated, 6_000, deliverReports: false);
        Assert.Equal(1u, sender.SealedBlocks);
        Assert.Equal(1, sender.BlocksSealedPartial);
        // 1 data symbol would scale to ceil(8 * 1 / 64) = 1 parity row, but the pre-auth tail queued before/at key
        // installation must keep all 8 rows until an authenticated REPORT actually enables HARQ recovery.
        Assert.Equal(8, sender.ParityPacketsSent);
        Assert.Equal(nonceTail.Length, receiver.DeliveredAppBytes);
        Assert.Equal(0, sender.ReportsReceived);
    }

    [Fact]
    public void ReportAuthenticationGatedSender_ResumesPartialParityScalingOnlyAfterAuthenticatedReport()
    {
        ProtocolConfig gated = TestSupport.DirectConfig(symbolBytes: 1400, symbolCount: 64, baseRows: 8, extraRows: 8, tailFlushMs: 1,
            adaptiveParity: true, adaptiveInitialLossEstimate: 0.05, adaptiveBlockFailureTarget: 0.02, adaptiveMidLossMaxBaseRows: 20,
            adaptivePartialBlockParityScaling: true);
        Assert.Equal(8, gated.InitialBaseParityRows);
        byte[] key = Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray();
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        var sendRing = new ByteRingBuffer(gated.MaxSendBufferBytes);
        var receiveRing = new ByteRingBuffer(gated.MaxReceiveBufferBytes);
        var reportAuth = new ReportAuthentication();
        var sender = new StreamSender(gated, sendRing, RateControllerFactory.Create(gated),
            new StreamCoreSessionContext(id, StreamCoreRole.Initiator), reportAuth, reportAuthenticationPending: true);
        var receiver = new StreamReceiver(gated, receiveRing, new StreamCoreSessionContext(id, StreamCoreRole.Responder));

        byte[] bootstrapPayload = TestSupport.MakePattern(41, 10 * 1400);
        sendRing.Write(bootstrapPayload);
        TestSupport.PumpOnce(sender, receiver, gated, 0, deliverReports: false);
        TestSupport.PumpOnce(sender, receiver, gated, 5_000, deliverReports: false);
        Assert.Equal(1u, sender.SealedBlocks);
        Assert.Equal(1, sender.BlocksSealedPartial);
        // 10 data symbols will scale to ceil(8 * 10 / 64) = 2 rows after authentication; while pending, 8 rows.
        Assert.Equal(8, sender.ParityPacketsSent);
        Assert.Equal(bootstrapPayload.Length, receiver.DeliveredAppBytes);
        Assert.False(reportAuth.IsEnabled);

        sender.EnableReportAuthentication(key);
        Assert.True(reportAuth.IsEnabled);
        // A partial block sealed after local key installation but before any authenticated peer REPORT still keeps
        // full base parity: the peer's post-TLS nonce/tail may be in exactly this situation.
        byte[] postEnablePayload = TestSupport.MakePattern(43, 10 * 1400);
        sendRing.Write(postEnablePayload);
        TestSupport.PumpOnce(sender, receiver, gated, 10_000, deliverReports: false);
        TestSupport.PumpOnce(sender, receiver, gated, 15_000, deliverReports: false);
        Assert.Equal(2u, sender.SealedBlocks);
        Assert.Equal(16, sender.ParityPacketsSent);
        Assert.Equal(bootstrapPayload.Length + postEnablePayload.Length, receiver.DeliveredAppBytes);

        // A tampered authenticated report must not lift the protection.
        byte[] report = new byte[StreamCoreWire.ReportLength(gated.MaxReportEntries) + StreamCoreWire.ReportAuthTagBytes];
        int reportLen = receiver.BuildReport(report);
        ReportAuthentication.SignReport(report, reportLen, key);
        int signedLength = reportLen + StreamCoreWire.ReportAuthTagBytes;
        int tagOffset = signedLength - 1;
        byte savedTag = report[tagOffset];
        report[tagOffset] ^= 0x01;
        sender.ProcessReport(16_000, report.AsSpan(0, signedLength));
        Assert.Equal(0, sender.ReportsReceived);
        Assert.Equal(1, sender.ReportAuthenticationFailures);
        report[tagOffset] = savedTag;
        sender.ProcessReport(16_001, report.AsSpan(0, signedLength));
        Assert.Equal(1, sender.ReportsReceived);
        // The earlier tampered attempt stays counted; the valid frame adds no new authentication failure.
        Assert.Equal(1, sender.ReportAuthenticationFailures);

        byte[] regularPayload = TestSupport.MakePattern(45, 10 * 1400);
        sendRing.Write(regularPayload);
        TestSupport.PumpOnce(sender, receiver, gated, 20_000, deliverReports: false);
        TestSupport.PumpOnce(sender, receiver, gated, 25_000, deliverReports: false);
        Assert.Equal(3u, sender.SealedBlocks);
        Assert.Equal(18, sender.ParityPacketsSent);
        Assert.Equal(bootstrapPayload.Length + postEnablePayload.Length + regularPayload.Length, receiver.DeliveredAppBytes);
    }
}
