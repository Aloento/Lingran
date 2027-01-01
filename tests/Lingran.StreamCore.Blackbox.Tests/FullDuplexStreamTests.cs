using System.Diagnostics;
using Lingran.StreamCore;
using Xunit.Sdk;

namespace Lingran.StreamCore.Blackbox.Tests;

public sealed class FullDuplexStreamTests
{
    [Fact]
    public async Task ReadAsync_StaysPendingOnIdle_AndDeliversTinyWrites_ThenTailWithoutPadding()
    {
        await using SessionPair pair = SessionPair.Create(TestConfigs.Small());
        StreamCoreStream a = pair.A.Stream;
        StreamCoreStream b = pair.B.Stream;

        byte[] one = new byte[1];
        Task<int> pending = b.ReadAsync(one.AsMemory(), CancellationToken.None).AsTask();
        await Task.Delay(150);
        Assert.False(pending.IsCompleted, "ReadAsync returned while the stream was open and idle; NeedMoreData was misreported as EOF.");

        byte[] first = [0x42];
        await a.WriteAsync(first.AsMemory());
        int firstRead = await pending.WithDeadline(TestWait.Default, "first single-byte write to arrive");
        Assert.Equal(1, firstRead);
        Assert.Equal((byte)0x42, one[0]);

        byte[] hello = StreamIo.RandomBytes(180, 5);
        await a.WriteAsync(hello.AsMemory());
        byte[] receivedHello = await StreamIo.ReadExactlyAsync(b, hello.Length, TestWait.Default);
        StreamIo.AssertBytesEqual(hello, receivedHello, "TLS-ClientHello-sized write");

        Task<int> idleRead = b.ReadAsync(one.AsMemory(), CancellationToken.None).AsTask();
        await Task.Delay(150);
        Assert.False(idleRead.IsCompleted, "ReadAsync returned 0/bytes while no data was available and the stream was still open.");

        byte[] tail = StreamIo.RandomBytes(37, 6);
        await a.WriteAsync(tail.AsMemory());
        int firstTail = await idleRead.WithDeadline(TestWait.Default, "tail byte after idle");
        Assert.Equal(1, firstTail);
        byte[] tailRest = await StreamIo.ReadExactlyAsync(b, tail.Length - 1, TestWait.Default);
        byte[] wholeTail = new byte[tail.Length];
        wholeTail[0] = one[0];
        tailRest.CopyTo(wholeTail, 1);
        StreamIo.AssertBytesEqual(tail, wholeTail, "37-byte tail block");

        Task<int> openRead = b.ReadAsync(one.AsMemory(), CancellationToken.None).AsTask();
        await Task.Delay(150);
        Assert.False(openRead.IsCompleted, "ReadAsync returned before the peer half-closed; zero padding or premature EOF leaked.");

        await a.CompleteWritingAsync().WithDeadline(TestWait.Default, "CompleteWritingAsync");
        int eof = await openRead.WithDeadline(TestWait.Default, "EOF after peer half-close");
        Assert.Equal(0, eof);
        Assert.Equal(0, await StreamIo.ReadEofAsync(b, TestWait.Short));
        Assert.Equal(218, pair.B.GetStats().AppBytesReceived);
        Assert.True(pair.A.GetStats().EndAnnounced, "EndAnnounced must be set after CompleteWritingAsync.");
    }

    [Fact]
    public async Task HalfClose_LocalReaderStillDrainsPeerData_UntilPeerEof_BothDirectionsFinish()
    {
        await using SessionPair pair = SessionPair.Create(TestConfigs.Small());
        StreamCoreStream a = pair.A.Stream;
        StreamCoreStream b = pair.B.Stream;

        byte[] request = StreamIo.RandomBytes(300, 11);
        await a.WriteAsync(request.AsMemory());
        await a.CompleteWritingAsync().WithDeadline(TestWait.Short, "A CompleteWritingAsync returns when EOF is queued");
        Assert.True(pair.A.GetStats().EndAnnounced, "A must mark EndAnnounced after half-close.");

        byte[] requestReceived = await StreamIo.ReadExactlyAsync(b, request.Length, TestWait.Default);
        StreamIo.AssertBytesEqual(request, requestReceived, "request bytes");
        Assert.Equal(0, await StreamIo.ReadEofAsync(b, TestWait.Default));
        await TestWait.UntilAsync(() => pair.B.GetStats().EndReceived, TestWait.Short, "B EndReceived");

        byte[] one = new byte[1];
        Task<int> aReadWhileHalfClosed = a.ReadAsync(one.AsMemory(), CancellationToken.None).AsTask();
        await Task.Delay(100);
        Assert.False(aReadWhileHalfClosed.IsCompleted, "A's read side must stay open after A's write half-close.");

        byte[] reply = StreamIo.RandomBytes(4096, 12);
        await StreamIo.WriteChunksAsync(b, reply, StreamIo.Chunks(reply.Length, 13, 500), TestWait.Default);
        await b.CompleteWritingAsync().WithDeadline(TestWait.Short, "B CompleteWritingAsync");

        int firstReply = await aReadWhileHalfClosed.WithDeadline(TestWait.Default, "A reading reply after its own half-close");
        Assert.Equal(1, firstReply);
        byte[] restReply = await StreamIo.ReadExactlyAsync(a, reply.Length - 1, TestWait.Default);
        byte[] wholeReply = new byte[reply.Length];
        wholeReply[0] = one[0];
        restReply.CopyTo(wholeReply, 1);
        StreamIo.AssertBytesEqual(reply, wholeReply, "reply after A half-closed");
        Assert.Equal(0, await StreamIo.ReadEofAsync(a, TestWait.Default));

        await TestWait.UntilAsync(() => pair.A.GetStats().EndReceived, TestWait.Short, "A EndReceived");
        await TestWait.UntilAsync(() => pair.A.GetStats().IsFullyDelivered, TestWait.Short, "A IsFullyDelivered");
        await TestWait.UntilAsync(() => pair.B.GetStats().EndReceived, TestWait.Short, "B EndReceived after reply");
        await TestWait.UntilAsync(() => pair.B.GetStats().IsFullyDelivered, TestWait.Short, "B IsFullyDelivered");

        await a.CompleteWritingAsync().WithDeadline(TestWait.Short, "idempotent A CompleteWritingAsync");
        await a.CompleteWritingAsync().WithDeadline(TestWait.Short, "idempotent Stream.CompleteWritingAsync");

        await Assert.ThrowsAnyAsync<Exception>(async () => await a.WriteAsync(new byte[] { 1 }.AsMemory()).AsTask());
        Assert.Equal(request.Length, pair.A.GetStats().AppBytesSent);
        Assert.Equal(request.Length, pair.B.GetStats().AppBytesReceived);
        Assert.Equal(reply.Length, pair.B.GetStats().AppBytesSent);
        Assert.Equal(reply.Length, pair.A.GetStats().AppBytesReceived);
    }

    [Fact]
    public async Task SimultaneousBidirectionalTransfer_WithLossDuplicateReorderDelay_IsByteExact()
    {
        ProtocolConfig config = TestConfigs.Medium();
        SessionPair pair = SessionPair.Create(config, seed: 2026);
        try
        {
            pair.TransportA.DropProbability = 0.06;
            pair.TransportA.DuplicateProbability = 0.05;
            pair.TransportA.ReorderProbability = 0.20;
            pair.TransportA.MaxDelayMs = 8;
            pair.TransportB.DropProbability = 0.06;
            pair.TransportB.DuplicateProbability = 0.05;
            pair.TransportB.ReorderProbability = 0.20;
            pair.TransportB.MaxDelayMs = 8;

            byte[] fromA = StreamIo.RandomBytes(131_072, 21);
            byte[] fromB = StreamIo.RandomBytes(100_352, 22);

            Task writeA = Task.Run(async () =>
            {
                await StreamIo.WriteChunksAsync(pair.A.Stream, fromA, StreamIo.Chunks(fromA.Length, 31, 4096), TestWait.Long);
                await pair.A.CompleteWritingAsync().WithDeadline(TestWait.Default, "lossy A CompleteWritingAsync");
            });
            Task writeB = Task.Run(async () =>
            {
                await StreamIo.WriteChunksAsync(pair.B.Stream, fromB, StreamIo.Chunks(fromB.Length, 32, 4096), TestWait.Long);
                await pair.B.CompleteWritingAsync().WithDeadline(TestWait.Default, "lossy B CompleteWritingAsync");
            });
            Task readAtB = Task.Run(async () =>
            {
                byte[] got = await StreamIo.ReadExactlyAsync(pair.B.Stream, fromA.Length, TestWait.Long);
                StreamIo.AssertBytesEqual(fromA, got, "lossy A->B");
                Assert.Equal(0, await StreamIo.ReadEofAsync(pair.B.Stream, TestWait.Default));
            });
            Task readAtA = Task.Run(async () =>
            {
                byte[] got = await StreamIo.ReadExactlyAsync(pair.A.Stream, fromB.Length, TestWait.Long);
                StreamIo.AssertBytesEqual(fromB, got, "lossy B->A");
                Assert.Equal(0, await StreamIo.ReadEofAsync(pair.A.Stream, TestWait.Default));
            });

            await Task.WhenAll(writeA, writeB, readAtB, readAtA).WithDeadline(TestWait.Long, "lossy/duplicate/reordered simultaneous transfer");
            Assert.True(pair.TransportA.DroppedOutgoing + pair.TransportB.DroppedOutgoing > 0, "Loss injection did not drop any datagram.");
            Assert.Equal(fromA.Length, pair.B.GetStats().AppBytesReceived);
            Assert.Equal(fromB.Length, pair.A.GetStats().AppBytesReceived);
            Assert.True(pair.B.GetStats().DuplicatePackets > 0, "Duplicate injection did not deliver any duplicate packet to B.");
        }
        finally
        {
            await pair.DisposeAsync();
        }
        await pair.TransportA.WaitForQuiescenceAsync(TestWait.Short);
        await pair.TransportB.WaitForQuiescenceAsync(TestWait.Short);
    }

    [Fact]
    public async Task LargeSimultaneousBidirectionalTransfer_MultiMegabyte_IsByteExact()
    {
        ProtocolConfig config = TestConfigs.DefaultQuiet();
        SessionPair pair = SessionPair.Create(config, seed: 7);
        try
        {
            byte[] fromA = StreamIo.RandomBytes(3 * 1024 * 1024 + 123, 41);
            byte[] fromB = StreamIo.RandomBytes(3 * 1024 * 1024 + 777, 42);

            Task writeA = Task.Run(async () =>
            {
                await StreamIo.WriteChunksAsync(pair.A.Stream, fromA, StreamIo.Chunks(fromA.Length, 51, 65536), TestWait.Long);
                await pair.A.CompleteWritingAsync().WithDeadline(TestWait.Default, "large A CompleteWritingAsync");
            });
            Task writeB = Task.Run(async () =>
            {
                await StreamIo.WriteChunksAsync(pair.B.Stream, fromB, StreamIo.Chunks(fromB.Length, 52, 65536), TestWait.Long);
                await pair.B.CompleteWritingAsync().WithDeadline(TestWait.Default, "large B CompleteWritingAsync");
            });
            Task readAtB = Task.Run(async () =>
            {
                byte[] got = await StreamIo.ReadExactlyAsync(pair.B.Stream, fromA.Length, TestWait.Long);
                StreamIo.AssertBytesEqual(fromA, got, "large A->B");
                Assert.Equal(0, await StreamIo.ReadEofAsync(pair.B.Stream, TestWait.Default));
            });
            Task readAtA = Task.Run(async () =>
            {
                byte[] got = await StreamIo.ReadExactlyAsync(pair.A.Stream, fromB.Length, TestWait.Long);
                StreamIo.AssertBytesEqual(fromB, got, "large B->A");
                Assert.Equal(0, await StreamIo.ReadEofAsync(pair.A.Stream, TestWait.Default));
            });

            await Task.WhenAll(writeA, writeB, readAtB, readAtA).WithDeadline(TimeSpan.FromSeconds(90), "3 MiB simultaneous bidirectional transfer");
            Assert.Equal(fromA.Length, pair.A.GetStats().AppBytesSent);
            Assert.Equal(fromA.Length, pair.B.GetStats().AppBytesReceived);
            Assert.Equal(fromB.Length, pair.B.GetStats().AppBytesSent);
            Assert.Equal(fromB.Length, pair.A.GetStats().AppBytesReceived);
        }
        finally
        {
            await pair.DisposeAsync();
        }
        await pair.TransportA.WaitForQuiescenceAsync(TestWait.Short);
        await pair.TransportB.WaitForQuiescenceAsync(TestWait.Short);
    }

    [Fact]
    public async Task ReadCancellation_ConcurrentDispose_AndRepeatedDispose_AreBoundedAndIdempotent()
    {
        ProtocolConfig config = TestConfigs.Small(closeTimeoutMs: 500);
        SessionPair pair = SessionPair.Create(config);
        try
        {
            byte[] one = new byte[1];
            using (var cancelCts = new CancellationTokenSource())
            {
                Task<int> cancelledRead = pair.B.Stream.ReadAsync(one.AsMemory(), cancelCts.Token).AsTask();
                cancelCts.CancelAfter(80);
                await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
                    await cancelledRead.WithDeadline(TestWait.Short, "cancelled ReadAsync"));
            }

            byte[] stillWorks = StreamIo.RandomBytes(10, 3);
            await pair.A.Stream.WriteAsync(stillWorks.AsMemory());
            byte[] got = await StreamIo.ReadExactlyAsync(pair.B.Stream, stillWorks.Length, TestWait.Default);
            StreamIo.AssertBytesEqual(stillWorks, got, "session after read cancellation");

            Task<int> pendingRead = pair.B.Stream.ReadAsync(one.AsMemory(), CancellationToken.None).AsTask();
            await Task.Delay(80);
            Assert.False(pendingRead.IsCompleted);

            var stopwatch = Stopwatch.StartNew();
            Task disposeA = pair.A.DisposeAsync().AsTask();
            Task disposeB = pair.B.DisposeAsync().AsTask();
            await Task.WhenAll(disposeA, disposeB).WithDeadline(TimeSpan.FromSeconds(5), "concurrent DisposeAsync on both ends");
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4), $"Concurrent dispose took {stopwatch.ElapsedMilliseconds} ms.");

            await ObservePendingReadAfterDisposeAsync(pendingRead);
            await pair.A.DisposeAsync().WithDeadline(TestWait.Short, "second A DisposeAsync");
            await pair.B.DisposeAsync().WithDeadline(TestWait.Short, "second B DisposeAsync");
            await pair.A.Stream.DisposeAsync().WithDeadline(TestWait.Short, "second A Stream.DisposeAsync");
            await pair.B.Stream.DisposeAsync().WithDeadline(TestWait.Short, "second B Stream.DisposeAsync");
            await Task.Run(() =>
            {
                pair.A.Dispose();
                pair.B.Dispose();
            }).WithDeadline(TestWait.Short, "sync Dispose on both sessions");

            await pair.TransportA.WaitForQuiescenceAsync(TestWait.Short);
            await pair.TransportB.WaitForQuiescenceAsync(TestWait.Short);

            await Assert.ThrowsAnyAsync<Exception>(async () =>
                await pair.A.Stream.WriteAsync(new byte[] { 1 }.AsMemory()).AsTask());
            await Assert.ThrowsAnyAsync<Exception>(async () =>
                await pair.B.Stream.ReadAsync(one.AsMemory()).AsTask());
        }
        finally
        {
            await pair.DisposeAsync();
        }
    }

    private static async Task ObservePendingReadAfterDisposeAsync(Task<int> pendingRead)
    {
        try
        {
            int n = await pendingRead.WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal(0, n);
        }
        catch (TimeoutException)
        {
            throw new XunitException("A pending ReadAsync did not unblock within 2 s after both sessions were disposed.");
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (IOException)
        {
        }
    }
}
