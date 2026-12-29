using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.MsQuic.Tests;

public sealed class MsQuicDatagramUnitTests
{
    [Fact]
    public void Router_splits_only_data_message_records_and_preserves_bytes_and_order()
    {
        var records = new Ts1Record[]
        {
            new PaddingRecord([1, 2, 3]),
            new DataMessageRecord(7, 9, 0, 3, [4, 5, 6]),
            new PaddingRecord([]),
            new DataMessageRecord(7, 10, 0, 2, [8, 9]),
        };
        const int mps = 512;
        byte[] packet = PacketCodec.Encode(new Ts1Packet(0x01020304, records), mps);
        // Preserve an undefined record-header flag bit through the split; the router must copy, not normalize.
        packet[9] = 0xA5;

        Assert.True(MsQuicTs1HybridPacketRouter.TryClassify(packet, mps, out bool hasReliable, out bool hasData));
        Assert.True(hasReliable);
        Assert.True(hasData);

        MsQuicTs1HybridPacketRouter.Split(packet, mps, out byte[]? reliablePacket, out byte[]? datagramPacket);
        Assert.NotNull(reliablePacket);
        Assert.NotNull(datagramPacket);
        Assert.True(reliablePacket.Length <= mps);
        Assert.True(datagramPacket!.Length <= mps);
        Assert.True(reliablePacket.AsSpan(0, 8).SequenceEqual(packet.AsSpan(0, 8)));
        Assert.True(datagramPacket.AsSpan(0, 8).SequenceEqual(packet.AsSpan(0, 8)));

        DecodedPacket reliable = PacketCodec.Decode(reliablePacket, mps);
        Assert.True(reliable.IsOk);
        var reliableRecords = reliable.Records.ToArray();
        Assert.Equal(2, reliableRecords.Length);
        PaddingRecord firstPadding = Assert.IsType<PaddingRecord>(reliableRecords[0]);
        Assert.Equal(new byte[] { 1, 2, 3 }, firstPadding.Data);
        Assert.Equal((byte)0xA5, firstPadding.HeaderFlags);
        PaddingRecord secondPadding = Assert.IsType<PaddingRecord>(reliableRecords[1]);
        Assert.Empty(secondPadding.Data);

        DecodedPacket datagram = PacketCodec.Decode(datagramPacket, mps);
        Assert.True(datagram.IsOk);
        var datagramRecords = datagram.Records.ToArray();
        Assert.Equal(2, datagramRecords.Length);
        DataMessageRecord firstMessage = Assert.IsType<DataMessageRecord>(datagramRecords[0]);
        Assert.Equal(7u, firstMessage.FlowId);
        Assert.Equal(9u, firstMessage.MessageId);
        Assert.Equal(3u, firstMessage.TotalLen);
        Assert.Equal(new byte[] { 4, 5, 6 }, firstMessage.Data);
        DataMessageRecord secondMessage = Assert.IsType<DataMessageRecord>(datagramRecords[1]);
        Assert.Equal(10u, secondMessage.MessageId);
        Assert.Equal(new byte[] { 8, 9 }, secondMessage.Data);
    }

    [Fact]
    public void Router_keeps_reliable_only_packets_on_the_stream_and_copies_data_only_packets()
    {
        const int mps = 256;
        byte[] reliableOnly = PacketCodec.Encode(new Ts1Packet(33, [PaddingRecord.Empty, PaddingRecord.Empty]), mps);
        Assert.True(MsQuicTs1HybridPacketRouter.TryClassify(reliableOnly, mps, out bool hasReliable, out bool hasData));
        Assert.True(hasReliable);
        Assert.False(hasData);
        MsQuicTs1HybridPacketRouter.Split(reliableOnly, mps, out byte[]? sameReliable, out byte[]? noDatagram);
        Assert.NotNull(sameReliable);
        Assert.Null(noDatagram);
        Assert.Equal(reliableOnly, sameReliable);

        byte[] dataOnly = PacketCodec.Encode(new Ts1Packet(44, [new DataMessageRecord(1, 2, 0, 1, [7])]), mps);
        Assert.True(MsQuicTs1HybridPacketRouter.TryClassify(dataOnly, mps, out hasReliable, out hasData));
        Assert.False(hasReliable);
        Assert.True(hasData);
        MsQuicTs1HybridPacketRouter.Split(dataOnly, mps, out byte[]? noReliable, out byte[]? allDatagram);
        Assert.Null(noReliable);
        Assert.Equal(dataOnly, allDatagram);

        byte[] empty = PacketCodec.Encode(new Ts1Packet(55, []), mps);
        Assert.True(MsQuicTs1HybridPacketRouter.TryClassify(empty, mps, out hasReliable, out hasData));
        Assert.False(hasReliable);
        Assert.False(hasData);
        MsQuicTs1HybridPacketRouter.Split(empty, mps, out byte[]? emptyReliable, out byte[]? emptyDatagram);
        Assert.Equal(empty, emptyReliable);
        Assert.Null(emptyDatagram);
    }

    [Fact]
    public void Router_rejects_malformed_packet_and_record_boundaries()
    {
        const int mps = 256;
        byte[] valid = PacketCodec.Encode(new Ts1Packet(1, [PaddingRecord.Empty]), mps);
        byte[] wrongVersion = (byte[])valid.Clone();
        wrongVersion[0] = 2;
        Assert.False(MsQuicTs1HybridPacketRouter.TryClassify(wrongVersion, mps, out _, out _));
        Assert.Throws<ArgumentException>(() => MsQuicTs1HybridPacketRouter.Split(wrongVersion, mps, out _, out _));

        Assert.False(MsQuicTs1HybridPacketRouter.TryClassify(valid, valid.Length - 1, out _, out _));
        Assert.False(MsQuicTs1HybridPacketRouter.TryClassify(valid.AsSpan(0, valid.Length - 1), mps, out _, out _));
        Assert.False(MsQuicTs1HybridPacketRouter.TryClassify(new byte[8], 0, out _, out _));
        Assert.Throws<ArgumentException>(() => MsQuicTs1HybridPacketRouter.Split(new byte[7], mps, out _, out _));
        Assert.Throws<ArgumentException>(() => MsQuicTs1HybridPacketRouter.Split(new byte[12], mps, out _, out _));

        List<Ts1Record> maxRecords = Enumerable.Repeat<Ts1Record>(PaddingRecord.Empty, 256).ToList();
        byte[] allowed = PacketCodec.Encode(new Ts1Packet(2, maxRecords), 2048);
        Assert.True(MsQuicTs1HybridPacketRouter.TryClassify(allowed, 2048, out _, out _));
        byte[] tooMany = [.. allowed, 0, 0, 0, 0];
        Assert.False(MsQuicTs1HybridPacketRouter.TryClassify(tooMany, 512, out _, out _));
        Assert.Throws<ArgumentException>(() => MsQuicTs1HybridPacketRouter.Split(tooMany, 512, out _, out _));
    }

    [Fact]
    public async Task Datagram_send_budget_bounds_bytes_and_operations_and_release_wakes_a_waiter()
    {
        var budget = new MsQuicDatagramSendBudget(256, 2);
        Assert.True(budget.TryReserve(150, out MsQuicDatagramSendLease? first));
        Assert.NotNull(first);
        Assert.Equal(150, budget.OutstandingBytes);
        Assert.Equal(1, budget.OutstandingSends);
        Assert.Equal(106, budget.GetAllowanceBytes(1200));
        Assert.False(budget.TryReserve(150, out _));

        Task waiting = budget.WaitForCapacityAsync(150, CancellationToken.None).AsTask();
        await Task.Delay(25);
        Assert.False(waiting.IsCompleted);
        first!.Release();
        first.Release();
        await waiting.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, budget.OutstandingBytes);
        Assert.Equal(0, budget.OutstandingSends);

        var oneAtATime = new MsQuicDatagramSendBudget(1024, 1);
        Assert.True(oneAtATime.TryReserve(10, out MsQuicDatagramSendLease? only));
        Assert.Equal(0, oneAtATime.GetAllowanceBytes(1200));
        Assert.False(oneAtATime.TryReserve(10, out _));
        Task operationWaiting = oneAtATime.WaitForCapacityAsync(10, CancellationToken.None).AsTask();
        await Task.Delay(25);
        Assert.False(operationWaiting.IsCompleted);
        only!.Release();
        await operationWaiting.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1024, oneAtATime.GetAllowanceBytes(1200));

        Assert.Throws<ArgumentOutOfRangeException>(() => budget.TryReserve(257, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => budget.TryReserve(0, out _));
    }

    [Fact]
    public async Task Datagram_send_budget_close_and_cancellation_wake_waiters_without_reservations()
    {
        var budget = new MsQuicDatagramSendBudget(64, 1);
        Assert.True(budget.TryReserve(64, out MsQuicDatagramSendLease? held));
        Assert.Equal(0, budget.GetAllowanceBytes(1200));
        Task waiting = budget.WaitForCapacityAsync(64, CancellationToken.None).AsTask();
        await Task.Delay(25);
        Assert.False(waiting.IsCompleted);
        budget.Close();
        await waiting.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(budget.IsClosed);
        Assert.Equal(0, budget.GetAllowanceBytes(1200));
        Assert.False(budget.TryReserve(64, out _));
        held!.Release();

        var cancelledBudget = new MsQuicDatagramSendBudget(64, 1);
        Assert.True(cancelledBudget.TryReserve(64, out MsQuicDatagramSendLease? released));
        using var cancellation = new CancellationTokenSource();
        Task cancelledWait = cancelledBudget.WaitForCapacityAsync(64, cancellation.Token).AsTask();
        await Task.Delay(25);
        Assert.False(cancelledWait.IsCompleted);
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelledWait);
        Assert.Equal(64, cancelledBudget.OutstandingBytes);
        released!.Release();
        Assert.Equal(64, cancelledBudget.GetAllowanceBytes(1200));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await cancelledBudget.WaitForCapacityAsync(64, cancellation.Token));
        cancelledBudget.Close();
        cancelledBudget.Close();
        Assert.True(cancelledBudget.IsClosed);
    }
}
