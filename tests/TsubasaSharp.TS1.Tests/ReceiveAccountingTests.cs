using TsubasaSharp.TS1.Coding;
using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public sealed class ReceiveAccountingTests
{
    [Fact]
    public async Task Tiny_unit_flood_is_bounded_by_metadata_charge_and_recovers_after_close()
    {
        var rx = new FlowReceiveParameters(65536, 1024, 64, 4, 0, 0);
        var h = new Harness(reliableRx: rx, configure: o => o with { SessionReceiveBufferBytes = 4096 });
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        for (int i = 0; i < 100; i++)
        {
            Assert.Equal(1, a.Write([1]));
        }

        for (int i = 0; i < 512 && b.State == FlowPhase.Established; i++)
        {
            await h.A.PumpAsync();
            h.CarrierB.DeliverTo(h.B);
        }

        // One-byte units cost 1 payload byte plus 160 deterministic metadata units.
        // The old payload-only budget accepted all 100 bytes and 100 dictionary entries.
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.Equal((ushort)Ts1ErrorCode.Limit, b.CloseReason);
        Assert.Equal(25, h.B.GetCounter("units_received"));
        Assert.Equal(0, h.B.SessionReceiveChargeBytes);
        Assert.Empty(b._rxReorder);
        Assert.Empty(b._rxKnownLens);

        await h.PumpAsync();
        (ReliableBytesFlow a2, ReliableBytesFlow b2) = await h.OpenReliableBytesAsync(flowId: 2);
        byte[] payload = [1, 2, 3, 4];
        Assert.Equal(payload.Length, a2.Write(payload));
        for (int i = 0; i < 64 && b2.ReadableBytes < payload.Length; i++)
        {
            await h.PumpAsync();
        }

        byte[] received = new byte[payload.Length];
        Assert.Equal(payload.Length, b2.Read(received));
        Assert.Equal(payload, received);
    }

    [Fact]
    public async Task Repair_flood_charges_decoder_and_length_metadata_before_allocation()
    {
        var rx = new FlowReceiveParameters(65536, 1024, 64, 4, 0, 0);
        var h = new Harness(reliableRx: rx, configure: o => o with { SessionReceiveBufferBytes = 4096 });
        (_, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();

        for (int i = 0; i < 100; i++)
        {
            var repair = new RepairReliableRecord(0, (ulong)(i * 4), 1, 1, 1, [1], [1], [1]);
            RawTestHelpers.DeliverRecords(h.B, h.Mps, repair);
        }

        // Each numbered block retains its known lengths, decoder arrays, equation buffers
        // and payload byte under the deterministic accounting weights (774 each here).
        Assert.Equal(FlowPhase.Established, b.State);
        Assert.Equal(5, b._rxDecoders.Count);
        Assert.Equal(5, h.B.GetCounter("repairs_applied"));
        Assert.Equal(95, h.B.GetCounter("repairs_dropped_limit"));
        Assert.Equal(5 * 774, h.B.SessionReceiveChargeBytes);
        Assert.True(h.B.SessionReceiveChargeBytes <= 4096);

        b.Reset(Ts1ErrorCode.Cancelled);
        Assert.Equal(0, h.B.SessionReceiveChargeBytes);
        Assert.Empty(b._rxDecoders);
        Assert.Empty(b._rxRepairChargeByBlock);
    }

    [Fact]
    public async Task Data_and_repair_share_one_budget_and_freed_data_admits_repair()
    {
        var rx = new FlowReceiveParameters(65536, 512, 200, 1, 0, 0);
        var h = new Harness(reliableRx: rx, configure: o => o with { SessionReceiveBufferBytes = 65500 });
        (_, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        for (int i = 0; i < 180; i++)
        {
            RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataReliableRecord(0, (ulong)i, new byte[200]));
        }

        // 180 units charge 360 each (200 payload + 64 length + 96 reorder).
        Assert.Equal(FlowPhase.Established, b.State);
        Assert.Equal(64800, h.B.SessionReceiveChargeBytes);
        Assert.Equal(180 * 200, b.ReadableBytes);
        Assert.Empty(b._rxDecoders);

        var repair = new RepairReliableRecord(0, 180, 1, 1, 1, [1], [1], [1]);
        RawTestHelpers.DeliverRecords(h.B, h.Mps, repair);
        Assert.Equal(FlowPhase.Established, b.State);
        Assert.Equal(1, h.B.GetCounter("repairs_dropped_limit"));
        Assert.Empty(b._rxDecoders);
        Assert.Equal(64800, h.B.SessionReceiveChargeBytes);

        // One consumed unit releases 360 accounting units. The same repair now fits.
        byte[] consumed = new byte[200];
        Assert.Equal(200, b.Read(consumed));
        Assert.Equal(64440, h.B.SessionReceiveChargeBytes);
        RawTestHelpers.DeliverRecords(h.B, h.Mps, repair);
        Assert.Equal(FlowPhase.Established, b.State);
        Assert.Single(b._rxDecoders);
        Assert.Equal(1, h.B.GetCounter("repairs_applied"));
        Assert.Equal(1, h.B.GetCounter("repairs_decoded_units"));
        Assert.True(h.B.SessionReceiveChargeBytes <= 65400);

        // Consuming the recovered unit retires both its decoder metadata and data charge.
        int remaining = b.ReadableBytes;
        byte[] all = new byte[remaining];
        Assert.Equal(remaining, b.Read(all));
        Assert.Empty(b._rxDecoders);
        Assert.Equal(0, h.B.SessionReceiveChargeBytes);
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataReliableRecord(0, 181, [7]));
        Assert.Equal(1, b.ReadableBytes);
        byte[] next = new byte[1];
        Assert.Equal(1, b.Read(next));
        Assert.Equal(7, next[0]);
        Assert.Equal(FlowPhase.Established, b.State);
    }

    [Fact]
    public async Task Receive_budget_is_shared_between_flows_and_released_by_consumption()
    {
        var rx = new FlowReceiveParameters(65536, 512, 64, 4, 0, 0);
        var h = new Harness(reliableRx: rx, configure: o => o with { SessionReceiveBufferBytes = 2048 });
        (ReliableBytesFlow firstLocal, ReliableBytesFlow first) = await h.OpenReliableBytesAsync();
        (ReliableBytesFlow secondLocal, ReliableBytesFlow second) = await h.OpenReliableBytesAsync(flowId: 2);
        for (int i = 0; i < 12; i++)
        {
            Assert.Equal(1, firstLocal.Write([1]));
        }

        Assert.Equal(1, secondLocal.Write([2]));
        await h.PumpAsync(4);
        Assert.Equal(FlowPhase.Established, first.State);
        Assert.Equal(12 * 161, h.B.SessionReceiveChargeBytes);
        Assert.Equal(FlowPhase.Closed, second.State);
        Assert.Equal((ushort)Ts1ErrorCode.Limit, second.CloseReason);

        byte[] consumed = new byte[12];
        Assert.Equal(12, first.Read(consumed));
        Assert.Equal(0, h.B.SessionReceiveChargeBytes);
        (_, ReliableBytesFlow third) = await h.OpenReliableBytesAsync(flowId: 4);
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataReliableRecord(4, 0, [9]));
        Assert.Equal(1, third.ReadableBytes);
        byte[] byteResult = new byte[1];
        Assert.Equal(1, third.Read(byteResult));
        Assert.Equal(9, byteResult[0]);
        Assert.Equal(FlowPhase.Established, first.State);
    }

    [Fact]
    public async Task Duplicate_pad_growth_is_rejected_before_growing_existing_basis_rows()
    {
        var rx = new FlowReceiveParameters(16 * 1024 * 1024, 1024, 4096, 255, 0, 0);
        var h = new Harness(mps: 8192, reliableRx: rx, configure: o => o with
        {
            SessionReceiveBufferBytes = 300_000,
            FlowRepairBufferBytes = 300_000,
        });
        (_, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        ushort[] lens = new ushort[254];
        Array.Fill(lens, (ushort)1);
        for (int i = 0; i < 254; i++)
        {
            byte[] coeff = new byte[254];
            coeff[i] = 1;
            RawTestHelpers.DeliverRecords(h.B, h.Mps,
                new RepairReliableRecord(0, 0, 254, 1, 1, lens, coeff, [1]));
            RepairBlockDecoder decoder = Assert.Single(b._rxDecoders).Value;
            Assert.True(h.B.SessionReceiveChargeBytes >= decoder.AccountingCharge);
        }

        RepairBlockDecoder d = Assert.Single(b._rxDecoders).Value;
        long charged = h.B.SessionReceiveChargeBytes;
        long accounting = d.AccountingCharge;
        byte[] duplicate = new byte[254];
        duplicate[0] = 1;
        RawTestHelpers.DeliverRecords(h.B, h.Mps,
            new RepairReliableRecord(0, 0, 254, 1, 4096, lens, duplicate, new byte[4096]));

        Assert.Equal(254, d.Rank);
        Assert.Equal(accounting, d.AccountingCharge);
        Assert.Equal(charged, h.B.SessionReceiveChargeBytes);
        Assert.Equal(1, h.B.GetCounter("repairs_dropped_limit"));
        Assert.True(d.AccountingCharge >= 254L * 255 + 254);
        Assert.True(h.B.SessionReceiveChargeBytes <= 300_000);
    }

    [Fact]
    public async Task Accepted_pad_growth_charges_every_retained_basis_row()
    {
        var rx = new FlowReceiveParameters(16 * 1024 * 1024, 1024, 4096, 255, 0, 0);
        var h = new Harness(mps: 8192, reliableRx: rx, configure: o => o with
        {
            SessionReceiveBufferBytes = 4 * 1024 * 1024,
            FlowRepairBufferBytes = 4 * 1024 * 1024,
        });
        (_, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        ushort[] lens = new ushort[254];
        Array.Fill(lens, (ushort)1);
        for (int i = 0; i < 254; i++)
        {
            byte[] coeff = new byte[254];
            coeff[i] = 1;
            RawTestHelpers.DeliverRecords(h.B, h.Mps,
                new RepairReliableRecord(0, 0, 254, 1, 1, lens, coeff, [1]));
        }
        RepairBlockDecoder d = Assert.Single(b._rxDecoders).Value;
        long charged = h.B.SessionReceiveChargeBytes;
        byte[] duplicate = new byte[254];
        duplicate[0] = 1;
        byte[] consistent = new byte[4096];
        consistent[0] = 1;
        RawTestHelpers.DeliverRecords(h.B, h.Mps,
            new RepairReliableRecord(0, 0, 254, 1, 4096, lens, duplicate, consistent));

        Assert.Equal(1, h.B.GetCounter("repairs_dropped_dependent"));
        Assert.Equal(FlowPhase.Established, b.State);
        Assert.True(h.B.SessionReceiveChargeBytes - charged >= 254L * 4095);
        Assert.True(d.AccountingCharge >= 254L * (255 + 4096));
        Assert.True(h.B.SessionReceiveChargeBytes >= d.AccountingCharge);
    }

    [Fact]
    public async Task Seeded_source_and_later_source_growth_are_charged_before_mutation()
    {
        var rx = new FlowReceiveParameters(65536, 64, 64, 4, 0, 0);
        var reject = new Harness(reliableRx: rx, configure: o => o with { SessionReceiveBufferBytes = 1070 });
        (_, ReliableBytesFlow r) = await reject.OpenReliableBytesAsync();
        RawTestHelpers.DeliverRecords(reject.B, reject.Mps, new DataReliableRecord(0, 0, [5]));
        Assert.Equal(161, reject.B.SessionReceiveChargeBytes);
        RawTestHelpers.DeliverRecords(reject.B, reject.Mps,
            new RepairReliableRecord(0, 0, 4, 1, 1, [1, 1, 1, 1], [1, 0, 0, 0], [1]));
        Assert.Equal(FlowPhase.Established, r.State);
        Assert.Equal(1, reject.B.GetCounter("repairs_dropped_limit"));
        Assert.Empty(r._rxDecoders);
        Assert.Equal(161, reject.B.SessionReceiveChargeBytes);

        var h = new Harness(reliableRx: rx, configure: o => o with { SessionReceiveBufferBytes = 1501 });
        (_, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataReliableRecord(0, 0, [5]));
        RawTestHelpers.DeliverRecords(h.B, h.Mps,
            new RepairReliableRecord(0, 0, 1, 1, 1, [1], [1], [5]));
        RepairBlockDecoder d = Assert.Single(b._rxDecoders).Value;
        Assert.Equal(1037, h.B.SessionReceiveChargeBytes);
        Assert.True(h.B.SessionReceiveChargeBytes >= d.AccountingCharge);

        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataReliableRecord(0, 1, new byte[64]));
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.Equal((ushort)Ts1ErrorCode.Limit, b.CloseReason);
        Assert.Equal(0, h.B.SessionReceiveChargeBytes);
    }
}
