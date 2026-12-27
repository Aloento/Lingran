using System.Buffers.Binary;
using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public sealed class UnreliableEdgeTests
{
    [Fact]
    public async Task CompletedMessage_DuplicateFragment_IsSuppressedAndCounted()
    {
        var h = new Harness();
        var (_, b) = await h.OpenUnreliableAsync();
        await h.PumpAsync();
        var record = new DataMessageRecord(0, 9, 0, 3, [1, 2, 3]);
        RawTestHelpers.DeliverRecords(h.B, h.Mps, record);
        Assert.True(b.TryReceiveMessage(out byte[]? first));
        Assert.Equal([1, 2, 3], first);
        RawTestHelpers.DeliverRecords(h.B, h.Mps, record);
        Assert.Equal(1, h.B.GetCounter("unreliable_duplicate_after_completion"));
        Assert.False(b.TryReceiveMessage(out _));
        Assert.Equal(FlowPhase.Established, b.State);
    }

    [Fact]
    public async Task IncompleteAssembly_ExpiresAtTtl_LateFragmentIsDroppedAndCounted()
    {
        var h = new Harness();
        var (_, b) = await h.OpenUnreliableAsync();
        await h.PumpAsync();
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataMessageRecord(0, 10, 0, 300, new byte[100]));
        Assert.Equal(1, h.B.GetCounter("unreliable_assemblies_started"));
        h.Clock.Advance(499);
        h.B.Tick();
        Assert.Equal(0, h.B.GetCounter("unreliable_ttl_expired"));
        h.Clock.Advance(1);
        h.B.Tick();
        Assert.Equal(1, h.B.GetCounter("unreliable_ttl_expired"));

        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataMessageRecord(0, 10, 100, 300, new byte[100]));
        Assert.Equal(1, h.B.GetCounter("unreliable_late_after_expiry"));
        Assert.False(b.TryReceiveMessage(out _));
        Assert.Equal(FlowPhase.Established, b.State);
    }

    [Fact]
    public async Task DifferingOverlap_AndChangedTotalLength_ResetOnlyThatFlowWithFrameError()
    {
        var h = new Harness();
        var (_, b) = await h.OpenUnreliableAsync();
        await h.PumpAsync();
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataMessageRecord(0, 50, 0, 4, [1, 2]));
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataMessageRecord(0, 50, 1, 4, [9, 9]));
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.Equal((ushort)Ts1ErrorCode.FrameError, b.CloseReason);
        Assert.Equal(1, h.B.GetCounter("flow_resets_sent"));
        Assert.Equal(0, h.B.GetCounter("unreliable_bad_fragments"));

        var h2 = new Harness();
        var (_, b2) = await h2.OpenUnreliableAsync();
        await h2.PumpAsync();
        RawTestHelpers.DeliverRecords(h2.B, h2.Mps, new DataMessageRecord(0, 51, 0, 6, [1, 2]));
        RawTestHelpers.DeliverRecords(h2.B, h2.Mps, new DataMessageRecord(0, 51, 2, 7, [3]));
        Assert.Equal(FlowPhase.Closed, b2.State);
        Assert.Equal((ushort)Ts1ErrorCode.FrameError, b2.CloseReason);
        Assert.Equal(1, h2.B.GetCounter("flow_resets_sent"));
    }

    [Fact]
    public async Task MalformedFragmentGeometry_ResetsFlowAndCountsBadFragments()
    {
        var h = new Harness();
        var (_, b) = await h.OpenUnreliableAsync();
        await h.PumpAsync();
        byte[] body = new byte[18];
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(0, 4), 0u);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(4, 4), 1u);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(8, 4), 5u);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(12, 4), 6u);
        body[16] = 1;
        body[17] = 2;
        byte[] packet = RawTestHelpers.RawRecordPacket(RecordType.DataMessage, body, h.Mps);
        h.B.OnPacketReceived(packet);
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.Equal((ushort)Ts1ErrorCode.FrameError, b.CloseReason);
        Assert.Equal(1, h.B.GetCounter("unreliable_bad_fragments"));
        Assert.Equal(1, h.B.GetCounter("flow_resets_sent"));
    }

    [Fact]
    public async Task OversizeMessage_IsDroppedWithoutReset_AndLaterValidMessageIsDelivered()
    {
        var h = new Harness();
        var (_, b) = await h.OpenUnreliableAsync();
        await h.PumpAsync();
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataMessageRecord(0, 1, 0, 2049, [7]));
        Assert.Equal(1, h.B.GetCounter("unreliable_oversize_drops"));
        Assert.Equal(FlowPhase.Established, b.State);
        Assert.False(b.TryReceiveMessage(out _));

        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataMessageRecord(0, 2, 0, 3, [4, 5, 6]));
        Assert.True(b.TryReceiveMessage(out byte[]? got));
        Assert.Equal([4, 5, 6], got);
    }

    [Fact]
    public async Task ConcurrentAssemblyCap_DropsOnlyNewIncompleteMessage()
    {
        var h = new Harness(configure: o => o with { MaxUnreliableAssembliesPerFlow = 2 });
        var (_, b) = await h.OpenUnreliableAsync();
        await h.PumpAsync();
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataMessageRecord(0, 20, 0, 4, [1]));
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataMessageRecord(0, 21, 0, 4, [2]));
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataMessageRecord(0, 22, 0, 4, [3]));
        Assert.Equal(2, h.B.GetCounter("unreliable_assemblies_started"));
        Assert.Equal(1, h.B.GetCounter("unreliable_assembly_drops"));
        Assert.Equal(FlowPhase.Established, b.State);
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new DataMessageRecord(0, 22, 1, 4, [1]));
        Assert.Equal(2, h.B.GetCounter("unreliable_assembly_drops"));
    }
}
