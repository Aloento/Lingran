using System.Buffers.Binary;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class ReportSecurityTests
{
    private static (StreamSender sender, StreamReceiver receiver, ByteRingBuffer sendRing, ByteRingBuffer recvRing, StreamCoreSessionContext receiverCtx, ProtocolConfig cfg, uint largestSeq) ActiveSender(ProtocolConfig cfg, int payloadBytes = 4000)
    {
        var (sender, receiver, sendRing, recvRing, _, receiverCtx) = TestSupport.CreateDirectPair(cfg);
        sendRing.Write(TestSupport.MakePattern(5, payloadBytes));
        sendRing.CompleteWriting();
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(0, cfg.BurstPackets, batch);
        byte[] packet = new byte[cfg.PacketWireBytes];
        uint largest = 0;
        foreach (OutgoingPacket p in batch)
        {
            sender.WritePacket(p, packet);
            if (p.Kind != StreamCorePacketKind.End && p.Seq > largest) largest = p.Seq;
        }
        return (sender, receiver, sendRing, recvRing, receiverCtx, cfg, largest);
    }

    private static byte[] BuildReport(ProtocolConfig cfg, StreamCoreSessionContext receiverCtx, uint reportSeq, uint largestSeq, uint receivedPackets, uint deliveredBlockId, ulong deliveredAppBytes, byte flags, params ReportEntry[] entries)
    {
        byte[] report = new byte[StreamCoreWire.ReportLength(entries.Length)];
        WireFormat.WriteReportFixed(report, entries.Length, receiverCtx, flags, reportSeq, largestSeq, receivedPackets, deliveredBlockId, deliveredAppBytes);
        for (int i = 0; i < entries.Length; i++) WireFormat.WriteReportEntry(report, i, entries[i]);
        return report;
    }

    private static ReportEntry Gap(uint blockId, byte dataCount = 8) => new() { BlockId = blockId, DataCount = dataCount, Flags = WireFormat.EntryFlagGap };

    [Fact]
    public void MalformedAndSemanticallyInvalidReportsRejectedWithoutRepairs()
    {
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2, repairMaxPerReport: 4, repairBytesPerReport: 10 * 140, repairBytesPerSecond: 100 * 140);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg);
        byte[] good = BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0, Gap(0));
        var badPackets = new List<byte[]>
        {
            good.AsSpan(0, good.Length - 5).ToArray(), // truncated
            good.AsSpan(0, StreamCoreWire.HeaderBytes).ToArray(), // header-only, wrong payload length
            good.ToArray(), // mutated below: zero report seq
        };
        badPackets[2][24] = 0;
        badPackets[2][25] = 0; badPackets[2][26] = 0; badPackets[2][27] = 0;
        byte[] badFlags = good.ToArray(); badFlags[21] = 0x80; badPackets.Add(badFlags);
        byte[] badKind = good.ToArray(); badKind[3] = (byte)StreamCorePacketKind.Data; badPackets.Add(badKind);
        byte[] badReserved = good.ToArray(); badReserved[StreamCoreWire.HeaderBytes + 16] = 1; badPackets.Add(badReserved);
        byte[] badMask = good.ToArray(); badMask[StreamCoreWire.HeaderBytes + 20] = 0; badMask[StreamCoreWire.HeaderBytes + 24] = 0xFF; badPackets.Add(badMask);
        byte[] gapWithMask = good.ToArray(); gapWithMask[StreamCoreWire.HeaderBytes + 20 + 12] = 1; badPackets.Add(gapWithMask);
        byte[] badEntryCount = good.ToArray(); badEntryCount[38] = 2; badPackets.Add(badEntryCount);
        byte[] tooManyEntries = good.ToArray(); tooManyEntries[38] = 33; badPackets.Add(tooManyEntries);
        foreach (byte[] bad in badPackets) sender.ProcessReport(1000, bad);
        Assert.True(sender.InvalidReports >= badPackets.Count, $"invalid={sender.InvalidReports}, expected >= {badPackets.Count}");
        Assert.Equal(0, sender.RepairQueueCount);
        Assert.Equal(0, sender.RepairBytesQueued);
        // Structurally valid but semantically inconsistent with the active sender slot: wrong valid byte count.
        byte[] nonGap = BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, new ReportEntry { BlockId = 0, DataCount = 8, ReceivedData = 8, ValidAppBytes = 799, DataMask = 0xFF });
        sender.ProcessReport(1100, nonGap);
        Assert.True(sender.InvalidReports >= badPackets.Count + 1);
        Assert.Equal(0, sender.RepairQueueCount);
        // EndAck before any END has been announced is rejected.
        byte[] earlyAck = BuildReport(cfg, receiverCtx, 3, largest, largest, 10, 4000, WireFormat.FlagEndAcknowledged, Array.Empty<ReportEntry>());
        sender.ProcessReport(1200, earlyAck);
        Assert.True(sender.InvalidReports >= badPackets.Count + 2);
        Assert.False(sender.PeerEndAcknowledged);
        // Watermark beyond what was generated/sent is rejected.
        byte[] overAck = BuildReport(cfg, receiverCtx, 4, largest, largest, 0, 0, 0, Gap(0));
        overAck[28] = 0xFF; overAck[29] = 0xFF; // DeliveredBlockId huge? actually header blockId is largest seq; use body
        // Restore header largestSeq and mutate fixed DeliveredBlockId instead.
        BinaryPrimitives.WriteUInt32LittleEndian(overAck.AsSpan(28, 4), largest);
        BinaryPrimitives.WriteUInt32LittleEndian(overAck.AsSpan(StreamCoreWire.HeaderBytes + 4, 4), 0xFFFF);
        long before = sender.InvalidReports;
        sender.ProcessReport(1300, overAck);
        Assert.Equal(before + 1, sender.InvalidReports);
        Assert.Equal(0, sender.RepairQueueCount);
    }

    [Fact]
    public void ForgedAndReplayedReportsRespectReportAndSecondTokenBuckets()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2, repairMaxPerReport: 4, repairBytesPerReport: 2 * packet, repairBytesPerSecond: 10 * packet, maxRepairQueueItems: 100, maxRepairQueueBytes: 100 * packet);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg);
        // Prime the sender's RTT estimate at t=0; the settle guard waits one RTT-plus-margin after learning it.
        sender.ProcessReport(0, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        // Ten repair packets are allowed by the per-second bucket; each report may spend at most two.
        var reports = new[]
        {
            BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, Gap(0)),
            BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, Gap(1), Gap(2)),
            BuildReport(cfg, receiverCtx, 4, largest, largest, 0, 0, 0, Gap(3), Gap(4)),
            BuildReport(cfg, receiverCtx, 5, largest, largest, 0, 0, 0, Gap(0), Gap(1)),
            BuildReport(cfg, receiverCtx, 6, largest, largest, 0, 0, 0, Gap(2), Gap(3)),
            BuildReport(cfg, receiverCtx, 7, largest, largest, 0, 0, 0, Gap(4)),
        };
        long nowUs = 30_000;
        foreach (byte[] report in reports)
        {
            sender.ProcessReport(nowUs, report);
            nowUs += 30_000;
        }
        int queuedAfterSix = sender.RepairQueueCount;
        long bytesAfterSix = sender.RepairQueueBytes;
        long cumulativeAfterSix = sender.RepairBytesQueued;
        Assert.InRange(queuedAfterSix, 10, 12); // 10 repairs plus at most 2 packets of refill during 180 ms
        Assert.Equal((long)queuedAfterSix * packet, bytesAfterSix);
        Assert.Equal(bytesAfterSix, cumulativeAfterSix);
        byte[] overBudget = BuildReport(cfg, receiverCtx, 8, largest, largest, 0, 0, 0, Gap(0), Gap(1));
        sender.ProcessReport(nowUs, overBudget);
        Assert.True(sender.RepairBytesRateLimited > 0);
        int queuedAfterOver = sender.RepairQueueCount;
        long cumulativeAfterOver = sender.RepairBytesQueued;
        Assert.InRange(queuedAfterOver, queuedAfterSix, queuedAfterSix + 1);
        sender.ProcessReport(nowUs + 30_000, overBudget);
        Assert.Equal(1, sender.ReplayReports);
        Assert.Equal(queuedAfterOver, sender.RepairQueueCount);
        Assert.Equal(cumulativeAfterOver, sender.RepairBytesQueued);
        // Advance time so the per-second bucket refills, but replaying an old sequence still cannot enqueue.
        sender.ProcessReport(2_500_000, overBudget);
        Assert.Equal(2, sender.ReplayReports);
        Assert.Equal(queuedAfterOver, sender.RepairQueueCount);
        Assert.Equal(cumulativeAfterOver, sender.RepairBytesQueued);
        // A fresh report with a new sequence can use the refilled per-second bucket.
        byte[] fresh = BuildReport(cfg, receiverCtx, 9, largest, largest, 0, 0, 0, Gap(0), Gap(1));
        sender.ProcessReport(2_500_000, fresh);
        Assert.Equal(queuedAfterOver + 2, sender.RepairQueueCount);
        Assert.Equal(cumulativeAfterOver + 2 * packet, sender.RepairBytesQueued);
    }

    [Fact]
    public void RepairQueueBoundedByCountAndBytesAndDataPriorityNoStarvation()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2, repairMaxPerReport: 4, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet, maxRepairQueueItems: 4, maxRepairQueueBytes: 4 * packet);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg);
        long nowUs = 30_000;
        for (uint i = 0; i < 8; i++)
        {
            byte[] gap = BuildReport(cfg, receiverCtx, i + 1, largest, largest, 0, 0, 0, Gap(i % 5));
            sender.ProcessReport(nowUs, gap);
            nowUs += 100_000;
        }
        Assert.True(sender.RepairQueueCount <= cfg.MaxRepairQueueItems);
        Assert.True(sender.RepairQueueBytes <= cfg.MaxRepairQueueBytes);
        Assert.True(sender.RepairQueueHighWatermarkBytes <= cfg.MaxRepairQueueBytes);
        Assert.True(sender.RepairQueueDropped > 0);
        Assert.Equal(4, sender.RepairQueueHighWatermarkBytes / packet);
        // Drain the queue: all queued HARQ data repairs should come out as RepairData packets.
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(nowUs, cfg.BurstPackets, batch);
        var repairKinds = batch.Where(p => p.Kind is StreamCorePacketKind.RepairData or StreamCorePacketKind.Parity).Select(p => p.Kind).ToList();
        Assert.NotEmpty(repairKinds);
        Assert.All(repairKinds, k => Assert.Equal(StreamCorePacketKind.RepairData, k));
        Assert.Equal(0, sender.RepairQueueCount);
    }

    [Fact]
    public void DataRepairJumpsAheadOfParityButParityNotStarved()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 4, repairMaxPerReport: 4, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet, maxRepairQueueItems: 20, maxRepairQueueBytes: 20 * packet);
        cfg = new ProtocolConfig
        {
            K = 8, SymbolBytes = 100, BaseParityRows = 4, MaxExtraRepairRows = 4, AdaptiveParity = false, WindowBlocks = 512,
            FlowWindowBytes = 1 << 20, PrequeuePackets = 192, BurstPackets = 128, ReportIntervalMs = 5, MaxReportEntries = 32,
            InitialRateMbps = 10000, FloorMbps = 100, TailFlushMs = 10, KeepAliveIntervalMs = 1000, WarmupDurationMs = 0,
            MaxSendBufferBytes = 4 << 20, MaxReceiveBufferBytes = 4 << 20, RepairMaxPerReport = 4,
            RepairBytesPerReport = 20 * packet, RepairBytesPerSecond = 200 * packet, MaxRepairQueueItems = 20, MaxRepairQueueBytes = 20 * packet,
            MaxDataRepairsBeforeParity = 2, RepairMinIntervalMs = 1, CloseTimeoutMs = 800,
        };
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg);
        // Learn a zero-RTT baseline at t=0, then act after the 2*ReportIntervalMs settle floor.
        sender.ProcessReport(0, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        // Entry 0: block 0 has received nothing -> sender emits extra parity rows. Entry 1: block 1 is a gap -> HARQ data.
        ReportEntry parityTrigger = new() { BlockId = 0, DataCount = 8, ValidAppBytes = 800, DataMask = 0, ParityMask = 0, ReceivedData = 0, ReceivedParity = 0 };
        byte[] report = BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0, parityTrigger, Gap(1));
        // Entry 0 with no received parity/missing data is structurally valid (partial report masks), but DataMask 0 / dataCount 8 popcount mismatch is rejected.
        // Provide a structurally consistent missing-data entry: 1 received data, 0 parity; missing 7 > receivedParity 0 triggers extra parity.
        parityTrigger.DataMask = 1; parityTrigger.ReceivedData = 1;
        report = BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, parityTrigger, Gap(1));
        sender.ProcessReport(20_000, report);
        Assert.Equal(2, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(21_000, cfg.BurstPackets, batch);
        var repairs = batch.Where(p => p.Kind is StreamCorePacketKind.RepairData or StreamCorePacketKind.Parity).Select(p => p.Kind).ToList();
        Assert.Equal(2, repairs.Count);
        Assert.Equal(StreamCorePacketKind.RepairData, repairs[0]);
        Assert.Equal(StreamCorePacketKind.Parity, repairs[1]);
    }

    [Fact]
    public void SettleGuardWaitsForReorderingAndPreventsPrematureExtraParity()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2, repairMaxPerReport: 4, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg);
        sender.ProcessReport(0, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry partial = new() { BlockId = 0, DataCount = 8, ValidAppBytes = 800, DataMask = 1, ParityMask = 0, ReceivedData = 1, ReceivedParity = 0 };
        // The report overtakes reordered symbols before the one-RTT-plus-margin settle age: no repair yet.
        sender.ProcessReport(10_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, partial));
        Assert.Equal(0, sender.RepairQueueCount);
        Assert.Equal(0, sender.ExtraRepairRowsQueued);
        // Reordered symbols arrive before the guard expires: a complete report must not create an extra parity row.
        ReportEntry complete = new() { BlockId = 0, DataCount = 8, ValidAppBytes = 800, DataMask = 0xFF, ParityMask = 0, ReceivedData = 8, ReceivedParity = 0 };
        sender.ProcessReport(30_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, complete));
        Assert.Equal(0, sender.RepairQueueCount);
        Assert.Equal(0, sender.ExtraRepairRowsQueued);
        Assert.Equal(0, sender.HarqRepairPacketsSent);
        // After the guard, a still-missing symbol is genuinely lost and triggers a repair.
        sender.ProcessReport(40_000, BuildReport(cfg, receiverCtx, 4, largest, largest, 0, 0, 0, partial));
        Assert.Equal(1, sender.RepairQueueCount);
        Assert.Equal(1, sender.ExtraRepairRowsQueued);
    }

    [Fact]
    public void SettleGuardUsesBoundedSecondAgeWhenLargestSequenceNeverCoversLostTail()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2, repairMaxPerReport: 4, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg);
        sender.ProcessReport(0, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        // The receiver's watermark never reaches the block's last sequence (e.g. the final packet was lost).
        // Wait one guard, then a bounded second guard so the tail cannot stall forever.
        sender.ProcessReport(30_000, BuildReport(cfg, receiverCtx, 2, 1, 1, 0, 0, 0, Gap(0)));
        Assert.Equal(0, sender.RepairQueueCount);
        sender.ProcessReport(60_000, BuildReport(cfg, receiverCtx, 3, 1, 1, 0, 0, 0, Gap(0)));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(61_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        Assert.Contains(batch, p => p.Kind == StreamCorePacketKind.RepairData);
    }
}
