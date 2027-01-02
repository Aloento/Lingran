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
        Assert.Equal(4, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(21_000, cfg.BurstPackets, batch);
        var repairs = batch.Where(p => p.Kind is StreamCorePacketKind.RepairData or StreamCorePacketKind.Parity).Select(p => p.Kind).ToList();
        Assert.Equal(4, repairs.Count);
        Assert.Equal(StreamCorePacketKind.RepairData, repairs[0]);
        Assert.Equal(3, repairs.Count(k => k == StreamCorePacketKind.Parity));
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
        Assert.Equal(2, sender.RepairQueueCount);
        Assert.Equal(2, sender.ExtraRepairRowsQueued);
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

    [Fact]
    public void SettleGuardUsesConfiguredRttFractionForWatermarkCoveredRepairs()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2, repairMaxPerReport: 4, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg);
        // The block was sent at t=0; a report at t=100ms echoing the largest sent sequence yields a 100ms RTT sample.
        sender.ProcessReport(100_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry partial = new() { BlockId = 0, DataCount = 8, ValidAppBytes = 800, DataMask = 1, ParityMask = 0, ReceivedData = 1, ReceivedParity = 0 };
        // At a 120ms block age the old 1.25*SRTT guard (125ms) still suppressed repairs; the default 0.5*SRTT guard
        // (50ms) is settled because the report watermark covers the block, so both missing parity rows are queued.
        sender.ProcessReport(120_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, partial));
        Assert.Equal(2, sender.ExtraRepairRowsQueued);
        Assert.Equal(2, sender.RepairQueueCount);
        Assert.Equal(0, sender.HarqRepairPacketsSent);
    }

    [Fact]
    public void RepairSendDoesNotResetBaseBlockSettleWatermark()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 0, repairMaxPerReport: 1, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg);
        sender.ProcessReport(0, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        sender.ProcessReport(30_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, Gap(0)));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(31_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        // The next report still echoes the original base-packet watermark. Sending the first RepairData must not
        // advance the block watermark/timer and make the block look unsettled until another full RTT elapses.
        sender.ProcessReport(32_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, Gap(0)));
        Assert.Equal(1, sender.RepairQueueCount);
    }

    [Fact]
    public void HarqInFlightRetryWaitsForFullRttFeedback()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 1, extraRows: 0, repairMaxPerReport: 1, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg, payloadBytes: 800);
        // Learn a 100 ms RTT from a watermark-covered report.
        sender.ProcessReport(100_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry partial = new() { BlockId = 0, DataCount = 8, ValidAppBytes = 800, DataMask = 0x7F, ParityMask = 0, ReceivedData = 7, ReceivedParity = 0 };
        sender.ProcessReport(130_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, partial));
        Assert.Equal(1, sender.RepairQueueCount);
        Assert.Equal(0, sender.InvalidReports);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(131_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        // 79 ms later the repair cannot yet be reflected by a 100 ms RTT report; do not clear the in-flight mask
        // and emit a redundant RepairData copy (the old 0.75*SRTT retry interval did exactly that).
        sender.ProcessReport(210_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, partial));
        Assert.Equal(0, sender.RepairQueueCount);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        Assert.True(sender.RepairBytesReportLimited > 0);
        // After a full RTT plus report-timer/settle slack, an unacknowledged repair is retried once.
        sender.ProcessReport(300_000, BuildReport(cfg, receiverCtx, 4, largest, largest, 0, 0, 0, partial));
        Assert.Equal(1, sender.RepairQueueCount);
    }

    [Fact]
    public void HighRttHarqRepairProvenLostByWatermarkRetriesOnNextReport()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 1, extraRows: 0, repairMaxPerReport: 1, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet, adaptiveInitialLoss: 0.20);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg, payloadBytes: 800);
        sender.ProcessReport(100_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry partial = new() { BlockId = 0, DataCount = 8, ValidAppBytes = 800, DataMask = 0x7F, ParityMask = 0, ReceivedData = 7, ReceivedParity = 0 };
        sender.ProcessReport(130_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, partial));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(131_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        uint repairSeq = batch.Single(p => p.Kind == StreamCorePacketKind.RepairData).Seq;
        // A report 100 ms after the repair echoes its watermark while still missing the symbol, proving loss. It
        // must be retried immediately instead of waiting the full 1.25*SRTT+margin (~190 ms).
        sender.ProcessReport(231_000, BuildReport(cfg, receiverCtx, 3, repairSeq, repairSeq, 0, 0, 0, partial));
        Assert.Equal(1, sender.RepairQueueCount);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        // A report behind the repair sequence cannot prove loss and must not cause a duplicate retry.
        batch.Clear();
        sender.CollectSendBatch(232_000, cfg.BurstPackets, batch);
        uint retrySeq = batch.Single(p => p.Kind == StreamCorePacketKind.RepairData).Seq;
        sender.ProcessReport(233_000, BuildReport(cfg, receiverCtx, 4, largest, largest, 0, 0, 0, partial));
        Assert.Equal(0, sender.RepairQueueCount);
        // The retry's own watermark (after a full RTT) also clears the new in-flight repair when that too is lost.
        sender.ProcessReport(332_000, BuildReport(cfg, receiverCtx, 5, retrySeq, retrySeq, 0, 0, 0, partial));
        Assert.Equal(1, sender.RepairQueueCount);
    }

    [Fact]
    public void LowLossHarqRetryStillWaitsForReportTimeout()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 1, extraRows: 0, repairMaxPerReport: 1, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg, payloadBytes: 800);
        sender.ProcessReport(100_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry partial = new() { BlockId = 0, DataCount = 8, ValidAppBytes = 800, DataMask = 0x7F, ParityMask = 0, ReceivedData = 7, ReceivedParity = 0 };
        sender.ProcessReport(130_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, partial));
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(131_000, cfg.BurstPackets, batch);
        uint repairSeq = batch.Single(p => p.Kind == StreamCorePacketKind.RepairData).Seq;
        // At 2% estimated loss the high-loss watermark fast retry must stay disabled: a 100 ms report covering the
        // repair is still inside the normal full-RTT+margin retry interval, so no duplicate is queued yet.
        sender.ProcessReport(231_000, BuildReport(cfg, receiverCtx, 3, repairSeq, repairSeq, 0, 0, 0, partial));
        Assert.Equal(0, sender.RepairQueueCount);
        sender.ProcessReport(331_000, BuildReport(cfg, receiverCtx, 4, repairSeq, repairSeq, 0, 0, 0, partial));
        Assert.Equal(1, sender.RepairQueueCount);
    }

    [Fact]
    public void QueuedHarqRepairIsNotDuplicatedByInFlightTimeout()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 1, extraRows: 0, repairMaxPerReport: 1, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg, payloadBytes: 800);
        sender.ProcessReport(100_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry partial = new() { BlockId = 0, DataCount = 8, ValidAppBytes = 800, DataMask = 0x7F, ParityMask = 0, ReceivedData = 7, ReceivedParity = 0 };
        sender.ProcessReport(130_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, partial));
        Assert.Equal(1, sender.RepairQueueCount);
        Assert.Equal(1, sender.RepairBytesQueued / packet);
        // Never call CollectSendBatch: the repair is still queued when the full-RTT retry timeout elapses.
        sender.ProcessReport(400_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, partial));
        Assert.Equal(1, sender.RepairQueueCount);
        Assert.Equal(1, sender.RepairBytesQueued / packet);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(401_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        Assert.Equal(0, sender.RepairQueueCount);
    }

    [Fact]
    public void ExtraParityRowsBatchWithinPerReportAndPerBlockBudgets()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 6, repairMaxPerReport: 3, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg);
        sender.ProcessReport(0, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        // Seven data symbols missing, zero parity received: deficit 7, extra budget 6, per-report budget 3.
        ReportEntry partial = new() { BlockId = 0, DataCount = 8, ValidAppBytes = 800, DataMask = 1, ParityMask = 0, ReceivedData = 1, ReceivedParity = 0 };
        sender.ProcessReport(30_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, partial));
        Assert.Equal(3, sender.ExtraRepairRowsQueued);
        Assert.Equal(3, sender.RepairQueueCount);
        // The receiver acknowledges rows 4..6 (received parity 3, still 7 missing data): deficit 4 and 3 rows of
        // extra budget remain, so the second report queues all 3 remaining rows without waiting for another round.
        ReportEntry partial2 = new() { BlockId = 0, DataCount = 8, ValidAppBytes = 800, DataMask = 1, ParityMask = (1u << 4) | (1u << 5) | (1u << 6), ReceivedData = 1, ReceivedParity = 3 };
        sender.ProcessReport(35_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, partial2));
        Assert.Equal(6, sender.ExtraRepairRowsQueued);
        Assert.Equal(6, sender.RepairQueueCount);
        // With the extra-parity budget exhausted, the next report falls back to a selective data retransmit.
        sender.ProcessReport(40_000, BuildReport(cfg, receiverCtx, 4, largest, largest, 0, 0, 0, partial2));
        Assert.Equal(7, sender.RepairQueueCount);
        Assert.Equal(6, sender.ExtraRepairRowsQueued);
    }

    [Fact]
    public void ExtraParityRowInFlightIsNotRequeuedOnStaleReports()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 64, baseRows: 8, extraRows: 2, repairMaxPerReport: 4, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg, payloadBytes: 6400);
        sender.ProcessReport(0, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        // 55 of 64 data symbols and all 8 base parity rows received: missing 9, deficit 1.
        ReportEntry partial = new()
        {
            BlockId = 0, DataCount = 64, ValidAppBytes = 6400, DataMask = (1UL << 55) - 1UL,
            ParityMask = 0xFF, ReceivedData = 55, ReceivedParity = 8,
        };
        sender.ProcessReport(30_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, partial));
        Assert.Equal(1, sender.ExtraRepairRowsQueued);
        Assert.Equal(1, sender.RepairQueueCount);
        // Same stale mask before the repair arrives: the one in-flight extra row already covers the deficit, so no
        // duplicate row is queued. (Before in-flight accounting, every report re-emitted the whole deficit.)
        sender.ProcessReport(32_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, partial));
        Assert.Equal(1, sender.ExtraRepairRowsQueued);
        Assert.Equal(1, sender.RepairQueueCount);
        // If the repair is still unacknowledged after one RTT plus report margin, it is presumed lost and replaced.
        sender.ProcessReport(120_000, BuildReport(cfg, receiverCtx, 4, largest, largest, 0, 0, 0, partial));
        Assert.Equal(2, sender.ExtraRepairRowsQueued);
    }

    [Fact]
    public void SettleGuardDoesNotActOnStaleReportBeforeWatermarkCoversBlock()
    {
        const int packet = 140;
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2, repairMaxPerReport: 4, repairBytesPerReport: 20 * packet, repairBytesPerSecond: 200 * packet);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg);
        // t=120ms report echoing the block's largest sequence gives a 120ms RTT sample (all symbols sent at t=0).
        sender.ProcessReport(120_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry partial = new() { BlockId = 0, DataCount = 8, ValidAppBytes = 800, DataMask = 1, ParityMask = 0, ReceivedData = 1, ReceivedParity = 0 };
        // An early report built before the block's symbols arrived arrives one RTT after the send burst: its watermark
        // is only 1 while the block's last sent sequence is 12. At 130ms block age the short guard (60ms) is exceeded,
        // but the non-watermark fallback (max(2*60ms, 1.25*120ms + 2*5ms + 20ms) = 180ms) must suppress repairs.
        sender.ProcessReport(130_000, BuildReport(cfg, receiverCtx, 2, 1, 1, 0, 0, 0, partial));
        Assert.Equal(0, sender.ExtraRepairRowsQueued);
        Assert.Equal(0, sender.RepairQueueCount);
        // Once the bounded fallback age passes, the still-missing symbols trigger the batched extra parity rows.
        sender.ProcessReport(190_000, BuildReport(cfg, receiverCtx, 3, 1, 1, 0, 0, 0, partial));
        Assert.Equal(2, sender.ExtraRepairRowsQueued);
    }

    [Fact]
    public void AdaptiveLossWindowAccumulatesAcrossSteadyCadenceReports()
    {
        var cfg = new ProtocolConfig
        {
            K = 8, SymbolBytes = 100, BaseParityRows = 4, MaxExtraRepairRows = 2,
            AdaptiveParity = true, AdaptiveMaxBaseParityRows = 20, AdaptiveInitialLossEstimate = 0.05,
            AdaptiveLossEwmaAlpha = 0.10, AdaptiveMinDeltaPackets = 4, AdaptiveZeroLossBelow = 0.005,
            AdaptiveLowLossBelow = 0.02, AdaptiveMidLossBelow = 0.06, AdaptiveHighLossBelow = 0.12,
            AdaptiveZeroLossPacingMargin = 0.004,
            WindowBlocks = 512, FlowWindowBytes = 4 << 20, PrequeuePackets = 192, BurstPackets = 128,
            ReportIntervalMs = 5, MaxReportEntries = 32, InitialRateMbps = 10000, FloorMbps = 100,
            TailFlushMs = 10, KeepAliveIntervalMs = 1000, WarmupDurationMs = 0,
            MaxSendBufferBytes = 4 << 20, MaxReceiveBufferBytes = 4 << 20, CloseTimeoutMs = 800,
            RepairMaxPerReport = 4, RepairBytesPerReport = 8192, RepairBytesPerSecond = 8 << 20,
        };
        var (sender, _, _, _, receiverCtx, _, _) = ActiveSender(cfg, 20000);
        Assert.True(sender.CurrentBaseParityRows > 0);
        // Each report advances only 2 packets, below AdaptiveMinDeltaPackets=4. The estimator must keep the window
        // anchored until the threshold is met instead of resetting history every report; otherwise steady 5 ms
        // reports (about 8 packets each at 100 Mbps) never produce a single zero-loss sample and rows stay at 8.
        for (uint i = 1; i <= 60; i++)
        {
            uint seq = i * 2;
            sender.ProcessReport(i * 5_000, BuildReport(cfg, receiverCtx, i, seq, seq, 0, 0, 0));
        }
        Assert.Equal(0, sender.CurrentBaseParityRows);
        Assert.True(sender.AdaptiveLossEwma < 0.005, $"ewma={sender.AdaptiveLossEwma}");
    }

    private static ProtocolConfig RepairPacingConfig(double initialLoss, RateControlMode rateControlMode = RateControlMode.Fate) => TestSupport.DirectConfig(
        symbolBytes: 100, symbolCount: 8, baseRows: 1, extraRows: 0, repairMaxPerReport: 1,
        repairBytesPerReport: 20 * 140, repairBytesPerSecond: 200 * 140, adaptiveInitialLoss: initialLoss, rateControlMode: rateControlMode);

    private static ReportEntry Partial(uint blockId, ulong mask, byte receivedData) => new()
    {
        BlockId = blockId, DataCount = 8, ValidAppBytes = 800, DataMask = mask, ParityMask = 0,
        ReceivedData = receivedData, ReceivedParity = 0,
    };

    private static (StreamSender sender, StreamReceiver receiver, StreamCoreSessionContext receiverCtx, ProtocolConfig cfg, uint largest, BbrRateController controller) ActiveBbrSender(
        ProtocolConfig cfg, double? lossBaseline = 0.02, int payloadBytes = 800)
    {
        var (sender, receiver, sendRing, _, _, receiverCtx, rawController) = TestSupport.CreateDirectPairWithController(cfg);
        var controller = (BbrRateController)rawController;
        if (lossBaseline is double baseline)
        {
            // FinishLossBucket runs when the second sample arrives 100 ms after the first, seeding BBR's
            // long-term LossBaseline before StreamSender sees any reports.
            controller.AddLossSample(0, 1000, (long)Math.Round(baseline * 1000.0), highRate: true);
            controller.AddLossSample(100_000, 1, 0, highRate: true);
        }
        Assert.Equal(lossBaseline ?? 0.0, controller.LossBaseline, 6);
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
        return (sender, receiver, receiverCtx, cfg, largest, controller);
    }

    [Fact]
    public void LowRttHighLossKeepsLegacyRepairWatermark()
    {
        var cfg = RepairPacingConfig(0.20);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg, payloadBytes: 800);
        // 40 ms RTT sample -> HasRtt=true, MinRttUs=40ms; EWMA is already above .075 from config.
        sender.ProcessReport(40_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry missingTwo = Partial(0, 0x7E, 6);
        sender.ProcessReport(80_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, missingTwo));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(81_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        // Legacy repair watermark pacing: emitting the repair resets the base block watermark/timer, so a report
        // 1 ms later is unsettled and requests no second symbol. The fixed path would queue the other missing symbol.
        sender.ProcessReport(82_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, missingTwo));
        Assert.Equal(0, sender.RepairQueueCount);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        Assert.Equal(0, sender.InvalidReports);
    }

    [Fact]
    public void LowRttHighLossUsesLegacyShortInFlightRetryTimeout()
    {
        var cfg = RepairPacingConfig(0.20);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg, payloadBytes: 800);
        sender.ProcessReport(40_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry missingOne = Partial(0, 0x7F, 7);
        sender.ProcessReport(80_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, missingOne));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(81_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        uint repairSeq = batch.First(p => p.Kind == StreamCorePacketKind.RepairData).Seq;
        // 32 ms after the repair was queued (~39 ms SRTT) exceeds the legacy 0.75*SRTT retry interval (29 ms) but is
        // far below the full-RTT 1.25*SRTT+2*Report+30ms interval (~89 ms). The report echoes the repair seq, so the
        // block watermark is covered and the timeout is the only difference; legacy must requeue the in-flight symbol.
        sender.ProcessReport(112_000, BuildReport(cfg, receiverCtx, 3, repairSeq, repairSeq, 0, 0, 0, missingOne));
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        Assert.Equal(1, sender.RepairQueueCount);
        Assert.Equal(0, sender.InvalidReports);
    }

    [Theory]
    [InlineData(79_999L, 0.076, 0)] // just below 80ms MinRtt + high-loss EWMA -> legacy pacing
    [InlineData(80_000L, 0.076, 1)] // 80ms is not < 80ms -> fixed pacing (watermark not reset)
    [InlineData(40_000L, 0.075, 0)] // EWMA exactly at AdaptiveMidLossBelow -> legacy pacing
    [InlineData(40_000L, 0.074, 1)] // EWMA just below threshold -> fixed pacing
    [InlineData(40_000L, 0.02, 1)]  // default low loss -> fixed pacing
    public void MinRttAndLossGateSelectsLegacyRepairPacing(long rttUs, double initialLoss, int expectedQueued)
    {
        var cfg = RepairPacingConfig(initialLoss);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg, payloadBytes: 800);
        sender.ProcessReport(rttUs, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry missingTwo = Partial(0, 0x7E, 6);
        sender.ProcessReport(2 * rttUs, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, missingTwo));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(2 * rttUs + 1_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        // 1 ms after the repair: only the legacy watermark-reset path leaves the block unsettled and queues nothing.
        sender.ProcessReport(2 * rttUs + 2_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, missingTwo));
        Assert.Equal(expectedQueued, sender.RepairQueueCount);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        Assert.Equal(0, sender.InvalidReports);
    }

    [Theory]
    [InlineData(0.20)] // high loss
    [InlineData(0.02)] // low loss
    public void HighRttUsesFullRttRepairPacingForBothLossRegimes(double initialLoss)
    {
        var cfg = RepairPacingConfig(initialLoss);
        // Part 1: watermark stays anchored to the base block after a repair at 151 ms.
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg, payloadBytes: 800);
        sender.ProcessReport(120_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry missingTwo = Partial(0, 0x7E, 6);
        sender.ProcessReport(150_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, missingTwo));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(151_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        sender.ProcessReport(152_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, missingTwo));
        Assert.Equal(1, sender.RepairQueueCount); // second missing symbol queued: watermark was not reset
        // Part 2: a 96 ms wait after queuing exceeds the old 0.75*SRTT (90 ms) but not the full-RTT interval (190 ms).
        var (sender2, _, _, _, receiverCtx2, _, largest2) = ActiveSender(cfg, payloadBytes: 800);
        sender2.ProcessReport(120_000, BuildReport(cfg, receiverCtx2, 1, largest2, largest2, 0, 0, 0));
        ReportEntry missingOne = Partial(0, 0x7F, 7);
        sender2.ProcessReport(150_000, BuildReport(cfg, receiverCtx2, 2, largest2, largest2, 0, 0, 0, missingOne));
        Assert.Equal(1, sender2.RepairQueueCount);
        var batch2 = new List<OutgoingPacket>();
        sender2.CollectSendBatch(151_000, cfg.BurstPackets, batch2);
        Assert.Equal(1, sender2.HarqRepairPacketsSent);
        sender2.ProcessReport(246_000, BuildReport(cfg, receiverCtx2, 3, largest2, largest2, 0, 0, 0, missingOne));
        Assert.Equal(0, sender2.RepairQueueCount);
        Assert.Equal(1, sender2.HarqRepairPacketsSent);
        Assert.True(sender2.RepairBytesReportLimited > 0);
        Assert.Equal(0, sender.InvalidReports);
        Assert.Equal(0, sender2.InvalidReports);
    }

    [Fact]
    public void NoiseBeforeFirstRttSampleUsesFullRttRepairPacingEvenAtHighLoss()
    {
        var cfg = RepairPacingConfig(0.20);
        // Part 1: no RTT sample (LargestPacketSeq=0). High loss alone must not select the legacy watermark path.
        var (sender, _, _, _, receiverCtx, _, _) = ActiveSender(cfg, payloadBytes: 800);
        ReportEntry missingTwo = Partial(0, 0x7E, 6);
        sender.ProcessReport(60_000, BuildReport(cfg, receiverCtx, 1, 0, 0, 0, 0, 0, missingTwo));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(61_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        sender.ProcessReport(62_000, BuildReport(cfg, receiverCtx, 2, 0, 0, 0, 0, 0, missingTwo));
        Assert.Equal(1, sender.RepairQueueCount); // fixed watermark: second missing symbol queued
        Assert.True(sender.RttSampleCount == 0);
        // Part 2: without an RTT sample the full-RTT timeout floor is 2*ReportInterval+30ms = 40 ms; 32 ms must not retry.
        var (sender2, _, _, _, receiverCtx2, _, _) = ActiveSender(cfg, payloadBytes: 800);
        ReportEntry missingOne = Partial(0, 0x7F, 7);
        sender2.ProcessReport(60_000, BuildReport(cfg, receiverCtx2, 1, 0, 0, 0, 0, 0, missingOne));
        Assert.Equal(1, sender2.RepairQueueCount);
        var batch2 = new List<OutgoingPacket>();
        sender2.CollectSendBatch(61_000, cfg.BurstPackets, batch2);
        Assert.Equal(1, sender2.HarqRepairPacketsSent);
        sender2.ProcessReport(92_000, BuildReport(cfg, receiverCtx2, 2, 0, 0, 0, 0, 0, missingOne));
        Assert.Equal(0, sender2.RepairQueueCount);
        Assert.Equal(1, sender2.HarqRepairPacketsSent);
        Assert.True(sender2.RepairBytesReportLimited > 0);
        Assert.Equal(0, sender.InvalidReports);
        Assert.Equal(0, sender2.InvalidReports);
    }

    [Theory]
    [InlineData(0.20, 129_000L, 0)] // high-RTT BBR hybrid interval is SRTT(120)+Report(5)+5 = 130ms
    [InlineData(0.20, 131_000L, 1)]
    [InlineData(0.02, 131_000L, 1)] // BBR keeps the hybrid interval at low loss too
    public void BbrHighRttUsesShortHybridRetryInterval(double initialLoss, long elapsedUs, int expectedQueued)
    {
        var cfg = RepairPacingConfig(initialLoss, RateControlMode.Bbr);
        var (sender, _, receiverCtx, _, largest, _) = ActiveBbrSender(cfg, lossBaseline: 0.02, payloadBytes: 800);
        sender.ProcessReport(120_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry missingOne = Partial(0, 0x7F, 7);
        sender.ProcessReport(150_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, missingOne));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(151_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        // Re-echo the original base watermark (no new RTT sample): BBR uses the fixed watermark and a 130 ms timeout.
        sender.ProcessReport(150_000 + elapsedUs, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, missingOne));
        Assert.Equal(expectedQueued, sender.RepairQueueCount);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        Assert.Equal(0, sender.InvalidReports);
    }

    [Fact]
    public void BbrLowRttHighLossKeepsFixedRepairWatermarkUnlikeFate()
    {
        var cfg = RepairPacingConfig(0.20, RateControlMode.Bbr);
        var (sender, _, receiverCtx, _, largest, _) = ActiveBbrSender(cfg, lossBaseline: 0.02, payloadBytes: 800);
        sender.ProcessReport(40_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry missingTwo = Partial(0, 0x7E, 6);
        sender.ProcessReport(80_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, missingTwo));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(81_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        // BBR always keeps the fixed watermark (the Fate cond2 legacy watermark path must not leak into BBR):
        // the block stays settled and the second missing symbol is queued 1 ms later.
        sender.ProcessReport(82_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, missingTwo));
        Assert.Equal(1, sender.RepairQueueCount);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        Assert.Equal(0, sender.InvalidReports);
    }

    [Theory]
    [InlineData(29_000L, 0)] // < 0.75*SRTT(40ms)=30ms
    [InlineData(31_000L, 1)] // >= 30ms
    public void BbrLowRttRetryTimeoutUsesThreeQuarterSrtt(long elapsedUs, int expectedQueued)
    {
        var cfg = RepairPacingConfig(0.20, RateControlMode.Bbr);
        var (sender, _, receiverCtx, _, largest, _) = ActiveBbrSender(cfg, lossBaseline: 0.02, payloadBytes: 800);
        sender.ProcessReport(40_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry missingOne = Partial(0, 0x7F, 7);
        sender.ProcessReport(80_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, missingOne));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(81_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        sender.ProcessReport(80_000 + elapsedUs, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, missingOne));
        Assert.Equal(expectedQueued, sender.RepairQueueCount);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        Assert.Equal(0, sender.InvalidReports);
    }

    [Theory]
    [InlineData(79_999L, 1)] // 0.75*SRTT ~60ms < elapsed 70ms -> retry
    [InlineData(80_000L, 0)] // 80ms+Report+5ms = 90ms > elapsed 70ms -> no retry
    public void BbrRepairTimeoutSwitchesAt80MsSrtt(long rttUs, int expectedQueued)
    {
        var cfg = RepairPacingConfig(0.20, RateControlMode.Bbr);
        var (sender, _, receiverCtx, _, largest, _) = ActiveBbrSender(cfg, lossBaseline: 0.02, payloadBytes: 800);
        sender.ProcessReport(rttUs, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry missingOne = Partial(0, 0x7F, 7);
        sender.ProcessReport(2 * rttUs, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, missingOne));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(2 * rttUs + 1_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        sender.ProcessReport(2 * rttUs + 70_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, missingOne));
        Assert.Equal(expectedQueued, sender.RepairQueueCount);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        Assert.Equal(0, sender.InvalidReports);
    }

    [Theory]
    [InlineData(0.02)] // default low-loss Fate sender
    [InlineData(0.20)] // high-loss Fate sender
    public void DefaultFateConfigKeepsCond2FullRttTimeoutNotBbrShortTimeout(double initialLoss)
    {
        var defaults = new ProtocolConfig();
        Assert.Equal(RateControlMode.Fate, defaults.RateControlMode);
        Assert.Equal(0.075, defaults.AdaptiveMidLossBelow);
        var cfg = RepairPacingConfig(initialLoss);
        var (sender, _, _, _, receiverCtx, _, largest) = ActiveSender(cfg, payloadBytes: 800);
        sender.ProcessReport(120_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry missingOne = Partial(0, 0x7F, 7);
        sender.ProcessReport(150_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, missingOne));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(151_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        // 135 ms exceeds BBR's 130 ms hybrid interval but not Fate's full-RTT 190 ms interval: no Fate hybrid regression.
        sender.ProcessReport(285_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, missingOne));
        Assert.Equal(0, sender.RepairQueueCount);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        Assert.True(sender.RepairBytesReportLimited > 0);
        Assert.Equal(0, sender.InvalidReports);
    }

    [Theory]
    [InlineData(0.005, 0)] // startup queue-drop baseline below 1% -> full-RTT interval (190 ms > 135 ms)
    [InlineData(0.01, 1)]  // exactly at the gate -> BBR hybrid interval (130 ms <= 135 ms)
    [InlineData(0.02, 1)]  // 5%/120 random-loss baseline -> hybrid interval
    [InlineData(-1.0, 0)]  // no loss baseline observed yet -> full-RTT interval
    public void BbrShortRetryRequiresObservedLossBaseline(double baseline, int expectedQueued)
    {
        var cfg = RepairPacingConfig(0.20, RateControlMode.Bbr);
        var (sender, _, receiverCtx, _, largest, _) = ActiveBbrSender(cfg, lossBaseline: baseline < 0 ? null : baseline, payloadBytes: 800);
        sender.ProcessReport(120_000, BuildReport(cfg, receiverCtx, 1, largest, largest, 0, 0, 0));
        ReportEntry missingOne = Partial(0, 0x7F, 7);
        sender.ProcessReport(150_000, BuildReport(cfg, receiverCtx, 2, largest, largest, 0, 0, 0, missingOne));
        Assert.Equal(1, sender.RepairQueueCount);
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(151_000, cfg.BurstPackets, batch);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        sender.ProcessReport(285_000, BuildReport(cfg, receiverCtx, 3, largest, largest, 0, 0, 0, missingOne));
        Assert.Equal(expectedQueued, sender.RepairQueueCount);
        Assert.Equal(1, sender.HarqRepairPacketsSent);
        Assert.Equal(0, sender.InvalidReports);
    }
}
