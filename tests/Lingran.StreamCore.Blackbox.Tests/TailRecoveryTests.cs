using Lingran.StreamCore;

namespace Lingran.StreamCore.Blackbox.Tests;

public sealed class TailRecoveryTests
{
    [Fact]
    public async Task FinalSmallChunk_IsFlushedAndExposedExactly_WithoutPadding()
    {
        await using SessionPair pair = SessionPair.Create(TestConfigs.Small());
        ProtocolConfig config = pair.Config;
        int fullBlock = checked(config.K * config.SymbolBytes);
        byte[] payload = StreamIo.RandomBytes(fullBlock * 2 + 1, 61);

        await StreamIo.WriteChunksAsync(pair.A.Stream, payload, [fullBlock, fullBlock, 1], TestWait.Default);
        await pair.A.CompleteWritingAsync().WithDeadline(TestWait.Short, "tail CompleteWritingAsync");

        byte[] received = await StreamIo.ReadExactlyAsync(pair.B.Stream, payload.Length, TestWait.Default);
        StreamIo.AssertBytesEqual(payload, received, "two full blocks plus 1-byte tail");
        Assert.Equal(0, await StreamIo.ReadEofAsync(pair.B.Stream, TestWait.Default));
        Assert.Equal(payload.Length, pair.A.GetStats().AppBytesSent);
        Assert.Equal(payload.Length, pair.B.GetStats().AppBytesReceived);
        Assert.True(pair.B.GetStats().EndReceived, "B must receive END after the 1-byte tail block.");
        await TestWait.UntilAsync(() => pair.B.GetStats().IsFullyDelivered, TestWait.Short, "B IsFullyDelivered for tail");
    }

    [Fact]
    public async Task EntireTailBlock_AllDataAndParityDropped_IsRecoveredByReportAndRepair()
    {
        ProtocolConfig config = TestConfigs.Small(repairMinIntervalMs: 5, reportIntervalMs: 2);
        SessionPair pair = SessionPair.Create(config, seed: 9);
        try
        {
            int fullBlock = checked(config.K * config.SymbolBytes);
            byte[] head = StreamIo.RandomBytes(fullBlock, 71);
            byte[] tail = StreamIo.RandomBytes(37, 72);

            await pair.A.Stream.WriteAsync(head.AsMemory());
            byte[] headReceived = await StreamIo.ReadExactlyAsync(pair.B.Stream, head.Length, TestWait.Default);
            StreamIo.AssertBytesEqual(head, headReceived, "first full block before tail loss");

            long droppedDataParity = 0;
            long repairDataPackets = 0;
            pair.TransportA.OutgoingTap = datagram =>
            {
                if (StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info)
                    && info.Direction == StreamCoreRole.Initiator
                    && info.Kind == StreamCorePacketKind.RepairData)
                {
                    Interlocked.Increment(ref repairDataPackets);
                }
            };
            pair.TransportA.DropOutgoing = datagram =>
            {
                if (!StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info)) return false;
                if (info.Direction != StreamCoreRole.Initiator) return false;
                if (info.Kind is StreamCorePacketKind.Data or StreamCorePacketKind.Parity)
                {
                    Interlocked.Increment(ref droppedDataParity);
                    return true;
                }
                return false;
            };

            await pair.A.Stream.WriteAsync(tail.AsMemory());
            await pair.A.CompleteWritingAsync().WithDeadline(TestWait.Default, "tail CompleteWritingAsync with lost tail");

            byte[] tailReceived = await StreamIo.ReadExactlyAsync(pair.B.Stream, tail.Length, TimeSpan.FromSeconds(20));
            StreamIo.AssertBytesEqual(tail, tailReceived, "tail recovered via Report+Repair");
            Assert.Equal(0, await StreamIo.ReadEofAsync(pair.B.Stream, TestWait.Default));

            Assert.True(Interlocked.Read(ref droppedDataParity) > 0, "No tail DATA/PARITY datagrams were dropped by the test transport.");
            Assert.True(Interlocked.Read(ref repairDataPackets) > 0, "Tail was not recovered through RepairData (FEC parity was also dropped).");
            Assert.Equal(fullBlock + tail.Length, pair.B.GetStats().AppBytesReceived);
            Assert.Equal(fullBlock + tail.Length, pair.A.GetStats().AppBytesSent);
            Assert.True(pair.A.GetStats().RepairBytesQueued > 0, "Sender must account queued repair bytes for the lost tail block.");
            Assert.True(pair.A.GetStats().EndAnnounced, "Sender must still announce END with the lost tail.");
            await TestWait.UntilAsync(() => pair.B.GetStats().EndReceived && pair.B.GetStats().IsFullyDelivered, TestWait.Short, "tail END delivery");
        }
        finally
        {
            await pair.DisposeAsync();
        }
        await pair.TransportA.WaitForQuiescenceAsync(TestWait.Short);
        await pair.TransportB.WaitForQuiescenceAsync(TestWait.Short);
    }

    [Fact]
    public async Task PermanentlyLostTail_ReadCancellationAndDisposeAreBounded_NoHang()
    {
        ProtocolConfig config = TestConfigs.Small(closeTimeoutMs: 500, repairMinIntervalMs: 5, reportIntervalMs: 2);
        SessionPair pair = SessionPair.Create(config, seed: 13);
        try
        {
            int fullBlock = checked(config.K * config.SymbolBytes);
            byte[] head = StreamIo.RandomBytes(fullBlock, 81);
            await pair.A.Stream.WriteAsync(head.AsMemory());
            byte[] headReceived = await StreamIo.ReadExactlyAsync(pair.B.Stream, head.Length, TestWait.Default);
            StreamIo.AssertBytesEqual(head, headReceived, "head before permanent tail loss");

            pair.TransportA.DropOutgoing = datagram =>
            {
                if (!StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info)) return false;
                return info.Direction == StreamCoreRole.Initiator
                    && info.Kind is StreamCorePacketKind.Data or StreamCorePacketKind.Parity or StreamCorePacketKind.RepairData;
            };

            byte[] tail = StreamIo.RandomBytes(23, 82);
            await pair.A.Stream.WriteAsync(tail.AsMemory());
            await pair.A.CompleteWritingAsync().WithDeadline(TimeSpan.FromSeconds(2), "CompleteWritingAsync must not wait for tail delivery");
            Assert.True(pair.A.GetStats().EndAnnounced);

            using var readCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(350));
            byte[] buffer = new byte[64];
            Task<int> readTask = pair.B.Stream.ReadAsync(buffer.AsMemory(), readCts.Token).AsTask();
            var readWatch = System.Diagnostics.Stopwatch.StartNew();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
                await readTask.WithDeadline(TimeSpan.FromSeconds(2), "cancelled read blocked on lost tail"));
            Assert.True(readWatch.Elapsed < TimeSpan.FromSeconds(1.5), $"Tail read cancellation took {readWatch.ElapsedMilliseconds} ms.");
            await Task.Delay(200);
            Assert.Equal(fullBlock, pair.B.GetStats().AppBytesReceived);
            Assert.False(pair.B.GetStats().IsFullyDelivered, "B must not claim full delivery while the tail block is permanently missing.");

            var disposeWatch = System.Diagnostics.Stopwatch.StartNew();
            Task disposeA = pair.A.DisposeAsync().AsTask();
            Task disposeB = pair.B.DisposeAsync().AsTask();
            await Task.WhenAll(disposeA, disposeB).WithDeadline(TimeSpan.FromSeconds(5), "dispose after permanently lost tail");
            Assert.True(disposeWatch.Elapsed < TimeSpan.FromSeconds(4), $"Dispose after lost tail took {disposeWatch.ElapsedMilliseconds} ms.");
        }
        finally
        {
            await pair.DisposeAsync();
        }
        await pair.TransportA.WaitForQuiescenceAsync(TestWait.Short);
        await pair.TransportB.WaitForQuiescenceAsync(TestWait.Short);
    }
}
