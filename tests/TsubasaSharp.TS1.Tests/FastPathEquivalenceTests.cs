using TsubasaSharp.TS1.Coding;
using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public sealed class FastPathEquivalenceTests
{
    [Fact]
    public async Task Lazy_decoder_recovers_a_missing_direct_unit_from_block_repair()
    {
        var h = new Harness();
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();
        byte[] payload = new byte[256];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 37 + 11);
        for (int i = 0; i < 4; i++)
        {
            Assert.Equal(64, a.Write(payload.AsSpan(i * 64, 64)));
            await h.A.PumpAsync();
        }
        byte[][] packets = h.CarrierB.Inbox.ToArray();
        h.CarrierB.Inbox.Clear();
        int dropped = 0;
        foreach (byte[] packet in packets)
        {
            bool hasMissingUnit = PacketCodec.Decode(packet, h.Mps).Records
                .OfType<DataReliableRecord>().Any(r => r.FlowId == 0 && r.UnitSeq == 0);
            if (hasMissingUnit) { dropped++; continue; }
            h.B.OnPacketReceived(packet);
        }
        Assert.Equal(1, dropped);
        Assert.Equal(3, h.B.GetCounter("units_received"));
        Assert.Equal(0, b.ReadableBytes);

        byte[][] sources = Enumerable.Range(0, 4)
            .Select(i => payload.AsSpan(i * 64, 64).ToArray()).ToArray();
        byte[] coeff = [1, 1, 1, 1];
        var repair = new RepairReliableRecord(0, 0, 4, 1, 64, [64, 64, 64, 64], coeff,
            GfRepairEncoder.Encode(sources, coeff, 64));
        RawTestHelpers.DeliverRecords(h.B, h.Mps, repair);
        Assert.Equal(256, b.ReadableBytes);
        byte[] received = new byte[256];
        Assert.Equal(256, b.Read(received));
        Assert.Equal(payload, received);
        Assert.Equal(1, h.B.GetCounter("repairs_decoded_units"));
        Assert.Equal(1, h.B.GetCounter("repaired_units_recovered"));
        Assert.Equal(0, h.B.GetCounter("flow_resets_sent"));
        Assert.Equal(FlowPhase.Established, b.State);
    }

    [Fact]
    public async Task Sparse_ack_and_sack_sweep_only_the_reported_units_before_credit()
    {
        var h = new Harness();
        (ReliableBytesFlow a, ReliableBytesFlow _) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();
        Assert.Equal(512, a.Write(new byte[512]));
        await h.A.PumpAsync();
        Assert.Equal(8, h.A.GetCounter("data_units_sent"));

        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowReportRecord(
            0, 1000, 0, 0, ackUnit: 3, creditUnit: 3, creditBytes: 192,
            windowBytes: 512, windowUnits: 8, [new UnitRange(5, 7)]));
        Assert.Equal(5, h.A.GetCounter("units_acked"));
        Assert.Equal(3, h.A.GetCounter("units_credited"));
        Assert.Equal(320, a.PendingSendBytes);
        Assert.Equal(FlowPhase.Established, a.State);
        Assert.Equal(0, h.A.GetCounter("retransmits_queued"));

        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowReportRecord(
            0, 1001, 0, 0, ackUnit: 8, creditUnit: 8, creditBytes: 512,
            windowBytes: 512, windowUnits: 8, []));
        Assert.Equal(8, h.A.GetCounter("units_acked"));
        Assert.Equal(8, h.A.GetCounter("units_credited"));
        Assert.Equal(0, a.PendingSendBytes);
        Assert.Equal(FlowPhase.Established, a.State);
    }

    [Fact]
    public async Task Gap_evidence_counts_three_newer_acked_units_and_not_two()
    {
        var h = new Harness();
        (ReliableBytesFlow a, ReliableBytesFlow _) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();
        Assert.Equal(320, a.Write(new byte[320]));
        await h.A.PumpAsync();
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowReportRecord(
            0, 1000, 0, 0, ackUnit: 1, creditUnit: 0, creditBytes: 0,
            windowBytes: 512, windowUnits: 8, [new UnitRange(2, 4)]));
        Assert.Equal(3, h.A.GetCounter("units_acked"));
        Assert.Equal(0, h.A.GetCounter("retransmits_queued"));

        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowReportRecord(
            0, 1001, 0, 0, ackUnit: 1, creditUnit: 0, creditBytes: 0,
            windowBytes: 512, windowUnits: 8, [new UnitRange(2, 5)]));
        Assert.Equal(4, h.A.GetCounter("units_acked"));
        Assert.Equal(1, h.A.GetCounter("retransmits_queued"));
        await h.A.PumpAsync();
        Ts1Record only = Assert.Single(RawTestHelpers.SentRecords(h.CarrierA, h.Mps),
            r => r is DataReliableRecord d && d.FlowId == 0 && d.HeaderFlags == 1);
        DataReliableRecord retransmit = Assert.IsType<DataReliableRecord>(only);
        Assert.Equal(1UL, retransmit.UnitSeq);
        Assert.Equal(FlowPhase.Established, a.State);
    }

    [Fact]
    public async Task Rto_sweep_queues_remaining_units_in_ascending_sequence_order()
    {
        var h = new Harness(configure: o => o with { GapThreshold = 8 });
        (ReliableBytesFlow a, ReliableBytesFlow _) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();
        Assert.Equal(512, a.Write(new byte[512]));
        await h.A.PumpAsync();
        h.CarrierB.ClearInbox();
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowReportRecord(
            0, 1000, 0, 0, ackUnit: 0, creditUnit: 0, creditBytes: 0,
            windowBytes: 512, windowUnits: 8, [new UnitRange(2, 4), new UnitRange(6, 8)]));
        Assert.Equal(4, h.A.GetCounter("units_acked"));
        Assert.Equal(0, h.A.GetCounter("retransmits_queued"));

        h.Clock.Advance(2000);
        h.A.Tick();
        Assert.Equal(4, h.A.GetCounter("retransmits_queued"));
        await h.A.PumpAsync();
        ulong[] retransmitted = RawTestHelpers.SentRecords(h.CarrierA, h.Mps)
            .OfType<DataReliableRecord>().Where(r => r.FlowId == 0 && r.HeaderFlags == 1)
            .Select(r => r.UnitSeq).ToArray();
        Assert.Equal(new ulong[] { 0, 1, 4, 5 }, retransmitted);
        Assert.Equal(FlowPhase.Established, a.State);
    }

    [Fact]
    public async Task Cumulative_only_reports_skip_gap_inference_until_a_selective_ack_arrives()
    {
        var h = new Harness();
        (ReliableBytesFlow a, ReliableBytesFlow _) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();
        Assert.Equal(320, a.Write(new byte[320]));
        await h.A.PumpAsync();
        long scansBefore = h.A.GapInferenceScans;

        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowReportRecord(
            0, 1000, 0, 0, ackUnit: 1, creditUnit: 1, creditBytes: 64,
            windowBytes: 512, windowUnits: 8, []));
        Assert.Equal(scansBefore, h.A.GapInferenceScans);
        Assert.Equal(1, h.A.GetCounter("units_acked"));
        Assert.Equal(0, h.A.GetCounter("retransmits_queued"));

        // A selective acknowledgement is new higher-unit evidence. Keep running
        // gap inference after the first such report, including later ACK-only reports.
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowReportRecord(
            0, 1001, 0, 0, ackUnit: 1, creditUnit: 1, creditBytes: 64,
            windowBytes: 512, windowUnits: 8, [new UnitRange(2, 4)]));
        Assert.Equal(scansBefore + 1, h.A.GapInferenceScans);
        Assert.Equal(3, h.A.GetCounter("units_acked"));

        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowReportRecord(
            0, 1002, 0, 0, ackUnit: 5, creditUnit: 3, creditBytes: 192,
            windowBytes: 512, windowUnits: 8, []));
        Assert.Equal(scansBefore + 2, h.A.GapInferenceScans);
        Assert.Equal(FlowPhase.Established, a.State);
    }
}
