using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public sealed class ResourceBoundTests
{
    [Fact]
    public async Task SessionControlQueue_Overflow_FailsClosedWithSingleLimitError()
    {
        Harness h = new(configure: o => o with { MaxPendingControlRecords = 4 });
        h.CarrierA.Allowance = 0;
        RawTestHelpers.DeliverRecords(h.A, h.Mps,
            new PingRecord(1), new PingRecord(2), new PingRecord(3), new PingRecord(4), new PingRecord(5));

        Assert.True(h.A.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.Limit, h.A.CloseReason);
        Assert.Equal(1L, h.A.GetCounter("control_queue_overflows"));
        Assert.Equal(0L, h.A.GetCounter("pongs_sent"));

        h.CarrierA.Allowance = 100_000;
        await h.A.PumpAsync();
        await h.A.PumpAsync();

        List<Ts1Record> sent = RawTestHelpers.SentRecords(h.CarrierA, h.Mps);
        ErrorRecord error = Assert.IsType<ErrorRecord>(Assert.Single(sent));
        Assert.Equal((ushort)Ts1ErrorCode.Limit, error.Code);
        Assert.Equal(0L, h.A.GetCounter("pongs_sent"));
    }

    [Fact]
    public async Task FlowControlQueue_Overflow_ResetsOnlyTheSaturatedFlow()
    {
        Harness h = new(configure: o => o with { MaxPendingFlowControlRecords = 1 });
        ReliableBytesFlow a = h.A.OpenReliableBytes(flowId: 0);
        await h.A.PumpAsync();
        Assert.Equal(1, h.CarrierB.DeliverTo(h.B));
        h.CarrierB.Allowance = 0;
        ReliableBytesFlow b = Assert.IsType<ReliableBytesFlow>(h.B.AcceptFlow(0));
        Assert.Equal(FlowPhase.Established, b.State);

        b.Finish();

        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.Equal((ushort)Ts1ErrorCode.Limit, b.CloseReason);
        Assert.Equal(1L, h.B.GetCounter("control_queue_overflows"));
        Assert.False(h.B.IsClosed);
        Assert.True(h.A.IsClosed == false && h.A.TryGetFlow(0, out _));

        h.CarrierB.Allowance = 100_000;
        await h.B.PumpAsync();
        Assert.Equal(1, h.CarrierA.DeliverTo(h.A));

        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal((ushort)Ts1ErrorCode.Limit, a.CloseReason);
        Assert.False(h.A.IsClosed);
    }

    [Fact]
    public async Task ValidButOversizeOpenerFragment_MarksAcceptorReadyAndIsDropped()
    {
        Harness h = new();
        UnreliableMessageFlow a = h.A.OpenUnreliableMessages(flowId: 0);
        await h.A.PumpAsync();
        Assert.Equal(1, h.CarrierB.DeliverTo(h.B));
        UnreliableMessageFlow b = Assert.IsType<UnreliableMessageFlow>(h.B.AcceptFlow(0));
        await h.B.PumpAsync();
        h.CarrierA.DeliverTo(h.A);
        Assert.Equal(FlowPhase.Established, a.State);
        Assert.False(b.CanSendNew);

        // Deliver a syntactically valid fragment whose declared message is larger than B's local limit.
        // It is still opener evidence for the accept handshake, but the fragment is dropped with a counter.
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataMessageRecord(0, 0, 0, 2049, new byte[] { 1 }));

        Assert.True(b.CanSendNew);
        Assert.Equal(1L, h.B.GetCounter("unreliable_oversize_drops"));
        Assert.False(b.TryReceiveMessage(out _));
    }

    [Fact]
    public async Task ProactiveRepairs_AreBoundedWhileCarrierAllowanceIsStalled()
    {
        Harness h = new(configure: o => o with { ProactiveRepairSymbolsPerBlock = 1000 });
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        h.CarrierA.Allowance = 0;
        byte[] payload = new byte[256];
        Assert.Equal(256, a.Write(payload));
        await h.A.PumpAsync();

        Assert.InRange(h.A.GetCounter("repairs_generated"), 1L, 8L);
        Assert.Equal(0L, h.A.GetCounter("repairs_sent"));

        h.CarrierA.Allowance = 100_000;
        await h.PumpAsync(6);
        byte[] read = new byte[256];
        int total = 0;
        while (total < read.Length)
        {
            int got = b.Read(read.AsSpan(total));
            if (got == 0) { break; }
            total += got;
        }

        Assert.Equal(256, total);
        Assert.Equal(payload, read);
        Assert.Equal(h.A.GetCounter("repairs_generated"), RawTestHelpers.SentRecords(h.CarrierA, h.Mps).OfType<RepairReliableRecord>().Count());
    }
}
