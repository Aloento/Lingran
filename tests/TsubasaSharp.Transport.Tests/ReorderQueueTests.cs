using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class ReorderQueueTests
{
    private static TimeSpan Ms(double milliseconds) => TimeSpan.FromMilliseconds(milliseconds);
    private static byte[] P(byte value) => new[] { value };

    private static List<(byte Value, byte Path)> Collector() => new();

    private static void Collect(List<(byte Value, byte Path)> sink, byte[] data, byte path)
        => sink.Add((data[0], path));

    [Fact]
    public void InOrder_AndHeldDuplicates_KeepFirstArrivalAndPath()
    {
        var queue = new ReorderQueue(0, TimeSpan.Zero, TimeSpan.FromSeconds(1));
        var emitted = Collector();
        Assert.Equal(0, queue.Pending);
        Assert.Equal(TimeSpan.Zero, queue.Deadline);

        queue.Push(0, P(0), 3, Ms(100), (data, path) => Collect(emitted, data, path));
        Assert.Equal(new[] { ((byte)0, (byte)3) }, emitted);
        Assert.Equal(0, queue.Pending);

        queue.Push(2, P(2), 4, Ms(200), (data, path) => Collect(emitted, data, path));
        queue.Push(2, P(9), 8, Ms(201), (data, path) => Collect(emitted, data, path));
        Assert.Equal(1, queue.Pending);
        Assert.Equal(Ms(201), queue.Deadline);
        queue.Push(1, P(1), 5, Ms(202), (data, path) => Collect(emitted, data, path));
        Assert.Equal(new[] { ((byte)0, (byte)3), ((byte)1, (byte)5), ((byte)2, (byte)4) }, emitted);
        Assert.Equal(0, queue.Pending);
        Assert.Equal(TimeSpan.Zero, queue.Deadline);
    }

    [Fact]
    public void Release_GivesUpOnGapsAndRefreshesDeadlineFromRemainingArrival()
    {
        var queue = new ReorderQueue(8, Ms(10), TimeSpan.Zero);
        var emitted = Collector();
        void Emit(byte[] data, byte path) => Collect(emitted, data, path);

        queue.Push(2, P(2), 2, Ms(0), Emit);
        queue.Push(1, P(1), 1, Ms(5), Emit);
        queue.Push(4, P(4), 4, Ms(9), Emit);
        Assert.Equal(Ms(10), queue.Deadline);
        queue.Release(Ms(10), Emit);
        Assert.Equal(new[] { ((byte)1, (byte)1), ((byte)2, (byte)2) }, emitted);
        Assert.Equal(1, queue.Pending);
        Assert.Equal(Ms(19), queue.Deadline);
        queue.Release(Ms(18.999), Emit);
        Assert.Equal(2, emitted.Count);
        queue.Release(Ms(19), Emit);
        Assert.Equal(new[] { ((byte)1, (byte)1), ((byte)2, (byte)2), ((byte)4, (byte)4) }, emitted);
        Assert.Equal(0, queue.Pending);
        Assert.Equal(TimeSpan.Zero, queue.Deadline);
    }

    [Fact]
    public void FarAhead_SkipsAndCountsGaps_ThenHonorsLateWindowWithPath()
    {
        var queue = new ReorderQueue(8, Ms(10), Ms(1000));
        var emitted = Collector();
        void Emit(byte[] data, byte path) => Collect(emitted, data, path);

        queue.Push(2, P(2), 3, Ms(0), Emit);
        queue.Push(10, P(10), 4, Ms(1), Emit);
        Assert.Equal(new[] { ((byte)2, (byte)3) }, emitted);
        Assert.Equal(2, queue.Skipped);
        Assert.Equal(1, queue.Pending);
        Assert.Equal(0, queue.LateDelivered);

        queue.Push(0, P(0), 5, Ms(2), Emit);
        queue.Push(1, P(1), 6, Ms(2), Emit);
        queue.Push(2, P(99), 7, Ms(2), Emit);
        Assert.Equal(new[] { ((byte)2, (byte)3), ((byte)0, (byte)5), ((byte)1, (byte)6) }, emitted);
        Assert.Equal(2, queue.LateDelivered);
        Assert.Equal(1, queue.Pending);

        queue.Release(Ms(11), Emit);
        Assert.Equal(new[] { ((byte)2, (byte)3), ((byte)0, (byte)5), ((byte)1, (byte)6), ((byte)10, (byte)4) }, emitted);
        Assert.Equal(9, queue.Skipped);
        Assert.Equal(0, queue.Pending);
        queue.Push(3, P(3), 1, Ms(12), Emit);
        Assert.Equal(5, emitted.Count);
        Assert.Equal(((byte)3, (byte)1), emitted[4]);
        Assert.Equal(3, queue.LateDelivered);
    }

    [Fact]
    public void LateDisabled_CountsSkippedButDropsLatePayload()
    {
        var queue = new ReorderQueue(8, Ms(1000), TimeSpan.Zero);
        var emitted = Collector();
        void Emit(byte[] data, byte path) => Collect(emitted, data, path);

        queue.Push(10, P(10), 2, Ms(0), Emit);
        Assert.Equal(3, queue.Skipped);
        queue.Release(Ms(1000), Emit);
        Assert.Equal(new[] { ((byte)10, (byte)2) }, emitted);
        Assert.Equal(10, queue.Skipped);
        queue.Push(0, P(0), 9, Ms(1001), Emit);
        Assert.Single(emitted);
        Assert.Equal(0, queue.LateDelivered);
    }

    [Fact]
    public void PayloadlessOverload_UsesPathZeroAndReportsPayloadOnly()
    {
        var queue = new ReorderQueue(8, Ms(10), Ms(100));
        var emitted = new List<byte[]>();
        void CollectPayload(byte[] data) => emitted.Add(data);
        queue.Push(1, P(1), Ms(0), CollectPayload);
        Assert.Empty(emitted);
        queue.Release(Ms(10), CollectPayload);
        Assert.Equal(new[] { P(1) }, emitted);

        var paths = Collector();
        queue.Push(2, P(2), 7, Ms(20), (data, path) => Collect(paths, data, path));
        queue.Release(Ms(30), (data, path) => Collect(paths, data, path));
        Assert.Equal(new[] { ((byte)2, (byte)7) }, paths);
    }

    [Fact]
    public void SequenceWrap_OrdersAcrossZeroAndReleasesGaps()
    {
        var queue = new ReorderQueue(8, Ms(1000), TimeSpan.Zero);
        var emitted = new List<byte[]>();
        void CollectPayload(byte[] data) => emitted.Add(data);
        queue.Push(0x7FFFFFFA, P(1), Ms(0), CollectPayload);
        queue.Push(0xFFFFFFF0, P(2), Ms(1), CollectPayload);
        Assert.Equal(new[] { P(1) }, emitted);
        for (uint seq = 0xFFFFFFE9; seq <= 0xFFFFFFEF; seq++)
            queue.Push(seq, P(seq == 0xFFFFFFEF ? (byte)3 : (byte)0), Ms(2), CollectPayload);
        Assert.Equal(9, emitted.Count);
        Assert.Equal(P(2), emitted[8]);
        Assert.Equal(0, queue.Pending);

        // The cursor is now 0xFFFFFFF1. Parking at distance seven and then
        // jumping ahead flushes that slot; the replacement parks across zero.
        queue.Push(0xFFFFFFF8, P(4), Ms(3), CollectPayload);
        queue.Push(0xFFFFFFFF, P(5), Ms(4), CollectPayload);
        Assert.Equal(10, emitted.Count);
        Assert.Equal(P(4), emitted[9]);
        queue.Push(0, P(10), Ms(5), CollectPayload);
        for (uint seq = 0xFFFFFFF9; seq <= 0xFFFFFFFE; seq++)
            queue.Push(seq, P((byte)(seq & 0xFF)), Ms(6), CollectPayload);
        Assert.Equal(18, emitted.Count);
        Assert.Equal(P(5), emitted[16]);
        Assert.Equal(P(10), emitted[17]);
        Assert.Equal(0, queue.Pending);
        queue.Push(1, P(11), Ms(7), CollectPayload);
        Assert.Equal(19, emitted.Count);
        Assert.Equal(P(11), emitted[18]);
    }

    [Fact]
    public void Release_EmitsAllOverdueGroupsInOneCall()
    {
        var queue = new ReorderQueue(8, Ms(10), TimeSpan.Zero);
        var emitted = Collector();
        void Emit(byte[] data, byte path) => Collect(emitted, data, path);
        queue.Push(1, P(1), 1, Ms(0), Emit);
        queue.Push(3, P(3), 3, Ms(100), Emit);
        queue.Push(5, P(5), 5, Ms(105), Emit);
        queue.Release(Ms(200), Emit);
        Assert.Equal(new[] { ((byte)1, (byte)1), ((byte)3, (byte)3), ((byte)5, (byte)5) }, emitted);
        Assert.Equal(0, queue.Pending);
        queue.Release(Ms(1000), Emit);
        Assert.Equal(3, emitted.Count);
    }
}
