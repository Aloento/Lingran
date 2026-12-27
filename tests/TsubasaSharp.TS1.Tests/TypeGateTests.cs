using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public sealed class TypeGateTests
{
    [Fact]
    public async Task OpenSent_DataTypeMismatch_UsesStateGateBeforeTypeGate()
    {
        var reliable = new Harness();
        ReliableBytesFlow a = reliable.A.OpenReliableBytes(flowId: 0);
        RawTestHelpers.DeliverRecords(reliable.A, reliable.Mps, new DataMessageRecord(0, 1, 0, 1, [7]));
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal((ushort)Ts1ErrorCode.StreamStateError, a.CloseReason);

        var unreliable = new Harness();
        UnreliableMessageFlow u = unreliable.A.OpenUnreliableMessages(flowId: 0);
        RawTestHelpers.DeliverRecords(unreliable.A, unreliable.Mps, new DataReliableRecord(0, 0, [1]));
        Assert.Equal(FlowPhase.Closed, u.State);
        Assert.Equal((ushort)Ts1ErrorCode.StreamStateError, u.CloseReason);
        await Task.CompletedTask;
    }

    [Fact]
    public async Task Established_AcceptorMalformedAcceptAndRefuse_AreStateViolations()
    {
        var h = new Harness();
        (ReliableBytesFlow _, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();
        byte[] malformedAccept = RawTestHelpers.RawRecordPacket(RecordType.FlowAccept, RawTestHelpers.MalformedFlowRecordBody(0), h.Mps);
        h.B.OnPacketReceived(malformedAccept);
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.Equal((ushort)Ts1ErrorCode.StreamStateError, b.CloseReason);

        var h2 = new Harness();
        (ReliableBytesFlow _, ReliableBytesFlow b2) = await h2.OpenReliableBytesAsync();
        await h2.PumpAsync();
        RawTestHelpers.DeliverRecords(h2.B, h2.Mps, new FlowRefuseRecord(0, (byte)Ts1ErrorCode.Refused));
        Assert.Equal(FlowPhase.Closed, b2.State);
        Assert.Equal((ushort)Ts1ErrorCode.StreamStateError, b2.CloseReason);
        Assert.Equal(1, h2.B.GetCounter("flow_resets_sent"));
    }

    [Fact]
    public async Task Established_TypeGates_RejectWrongFlowKindWithFrameError()
    {
        var h = new Harness();
        (ReliableBytesFlow _, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataMessageRecord(0, 1, 0, 1, [7]));
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.Equal((ushort)Ts1ErrorCode.FrameError, b.CloseReason);

        var h2 = new Harness();
        var (_, u) = await h2.OpenUnreliableAsync();
        await h2.PumpAsync();
        RawTestHelpers.DeliverRecords(h2.B, h2.Mps, new DataReliableRecord(0, 0, [1]));
        Assert.Equal(FlowPhase.Closed, u.State);
        Assert.Equal((ushort)Ts1ErrorCode.FrameError, u.CloseReason);

        var h3 = new Harness();
        var (_, u3) = await h3.OpenUnreliableAsync();
        await h3.PumpAsync();
        RawTestHelpers.DeliverRecords(h3.B, h3.Mps, new FlowReportRecord(0, 7, 0, 0, 0, 0, 0, 0, 0, []));
        Assert.Equal(FlowPhase.Closed, u3.State);
        Assert.Equal((ushort)Ts1ErrorCode.FrameError, u3.CloseReason);
    }
}
