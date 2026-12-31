using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TsubasaSharp.Auth;
using TsubasaSharp.Config;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic;
using TsubasaSharp.MsQuic.Hosting;

namespace TsubasaSharp.QuicStreams.Tests;

public sealed class QuicStreamDatagramUnitTests
{
    [Fact]
    public void Datagram_wire_constants_and_control_tag_match_the_profile()
    {
        Assert.Equal((byte)0x02, QuicStreamDatagramProtocol.ControlStreamTag);
        Assert.Equal((byte)1, QuicStreamDatagramProtocol.Version);
        Assert.Equal((byte)2, QuicStreamDatagramProtocol.DataKind);
        Assert.Equal(6, QuicStreamDatagramProtocol.DatagramHeaderLength);
        Assert.Equal(32, QuicStreamDatagramProtocol.ReceiveQueueCapacity);
        Assert.Equal(1, UdpExitProtocol.Version);
        Assert.Equal(2, UdpExitProtocol.DataKind);
    }

    [Fact]
    public void Control_open_is_one_tag_byte_followed_by_the_unchanged_udp_exit_open()
    {
        var v4 = new UdpExitRequest(IPAddress.Parse("203.0.113.10"), 5353);
        byte[] encoded4 = QuicStreamDatagramProtocol.EncodeControlOpen(v4);
        Assert.Equal(10, encoded4.Length);
        Assert.Equal(0x02, encoded4[0]);
        Assert.Equal(UdpExitProtocol.EncodeOpen(v4), encoded4[1..]);
        Assert.True(QuicStreamDatagramProtocol.TryDecodeControlOpen(encoded4, out UdpExitRequest? decoded4, out UdpExitProtocolError error4));
        Assert.Equal(UdpExitProtocolError.None, error4);
        Assert.NotNull(decoded4);
        Assert.Equal(v4.DestinationAddress, decoded4!.DestinationAddress);
        Assert.Equal(v4.DestinationPort, decoded4.DestinationPort);

        var v6 = new UdpExitRequest(IPAddress.Parse("2001:db8::53"), 443);
        byte[] encoded6 = QuicStreamDatagramProtocol.EncodeControlOpen(v6);
        Assert.Equal(22, encoded6.Length);
        Assert.Equal(UdpExitProtocol.EncodeOpen(v6), encoded6[1..]);
        Assert.True(QuicStreamDatagramProtocol.TryDecodeControlOpen(encoded6, out UdpExitRequest? decoded6, out _));
        Assert.Equal(v6.DestinationAddress, decoded6!.DestinationAddress);
        Assert.Equal(v6.DestinationPort, decoded6.DestinationPort);
    }

    [Fact]
    public void Control_open_decoder_rejects_bad_tag_malformed_and_trailing_bytes()
    {
        var request = new UdpExitRequest(IPAddress.Parse("198.51.100.7"), 53);
        byte[] valid = QuicStreamDatagramProtocol.EncodeControlOpen(request);
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen([], out _, out UdpExitProtocolError empty));
        Assert.Equal(UdpExitProtocolError.Truncated, empty);
        byte[] wrongTag = (byte[])valid.Clone();
        wrongTag[0] = 0x03;
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen(wrongTag, out _, out UdpExitProtocolError tagError));
        Assert.Equal(UdpExitProtocolError.InvalidKind, tagError);
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen(valid.AsSpan(0, valid.Length - 1), out _, out _));
        byte[] trailing = [.. valid, 0x00];
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen(trailing, out _, out UdpExitProtocolError trailingError));
        Assert.Equal(UdpExitProtocolError.TrailingData, trailingError);
        byte[] badVersion = (byte[])valid.Clone();
        badVersion[1] = 2;
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen(badVersion, out _, out _));
        byte[] dataKind = (byte[])valid.Clone();
        dataKind[2] = UdpExitProtocol.DataKind;
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen(dataKind, out _, out _));
        byte[] zeroPort = (byte[])valid.Clone();
        zeroPort[4] = 0;
        zeroPort[5] = 0;
        Assert.False(QuicStreamDatagramProtocol.TryDecodeControlOpen(zeroPort, out _, out _));
    }

    [Fact]
    public void Datagram_header_is_big_endian_flow_id_version_and_kind()
    {
        byte[] payload = [0xDE, 0xAD, 0xBE, 0xEF, 0x00];
        byte[] encoded = QuicStreamDatagramProtocol.EncodeDatagram(0x01020304u, payload);
        Assert.Equal(11, encoded.Length);
        Assert.Equal(new byte[] { 0x01, 0x02, 0x03, 0x04, 0x01, 0x02 }, encoded[..6]);
        Assert.Equal(payload, encoded[6..]);
        Assert.True(QuicStreamDatagramProtocol.TryDecodeDatagram(encoded, out uint flowId, out int offset));
        Assert.Equal(0x01020304u, flowId);
        Assert.Equal(6, offset);
        Assert.Equal(payload, encoded.AsSpan(offset).ToArray());

        byte[] empty = QuicStreamDatagramProtocol.EncodeDatagram(uint.MaxValue, []);
        Assert.Equal(6, empty.Length);
        Assert.True(QuicStreamDatagramProtocol.TryDecodeDatagram(empty, out uint emptyFlow, out int emptyOffset));
        Assert.Equal(uint.MaxValue, emptyFlow);
        Assert.Equal(6, emptyOffset);

        Assert.False(QuicStreamDatagramProtocol.TryDecodeDatagram(encoded.AsSpan(0, 5), out _, out _));
        byte[] badVersion = (byte[])encoded.Clone();
        badVersion[4] = 2;
        Assert.False(QuicStreamDatagramProtocol.TryDecodeDatagram(badVersion, out _, out _));
        byte[] badKind = (byte[])encoded.Clone();
        badKind[5] = 3;
        Assert.False(QuicStreamDatagramProtocol.TryDecodeDatagram(badKind, out _, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            QuicStreamDatagramProtocol.EncodeDatagram(1, new byte[UdpExitProtocol.MaxDatagramPayloadBytes + 1]));
    }

    [Fact]
    public void Datagram_header_writer_matches_the_encoder_without_allocating()
    {
        byte[] encoded = QuicStreamDatagramProtocol.EncodeDatagram(0xA1B2C3D4u, "payload"u8.ToArray());
        Span<byte> header = stackalloc byte[QuicStreamDatagramProtocol.DatagramHeaderLength];
        QuicStreamDatagramProtocol.WriteDatagramHeader(0xA1B2C3D4u, header);
        Assert.Equal(encoded[..6], header.ToArray());
        Assert.Throws<ArgumentException>(() =>
        {
            Span<byte> tooSmall = stackalloc byte[5];
            QuicStreamDatagramProtocol.WriteDatagramHeader(1, tooSmall);
        });
    }

    [Fact]
    public async Task Datagram_queue_bounds_drop_oldest_and_drains_after_completion()
    {
        var queue = new UdpDatagramQueue(2);
        Assert.True(queue.TryEnqueue([1], out bool droppedFirst));
        Assert.False(droppedFirst);
        Assert.True(queue.TryEnqueue([2], out bool droppedSecond));
        Assert.False(droppedSecond);
        Assert.True(queue.TryEnqueue([3], out bool droppedThird));
        Assert.True(droppedThird);
        Assert.Equal(1, queue.Dropped);

        EntryDatagram? first = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(first);
        Assert.Equal(new byte[] { 2 }, first!.Value.Payload.ToArray());
        queue.Complete();
        Assert.False(queue.TryEnqueue([4]));
        EntryDatagram? second = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(second);
        Assert.Equal(new byte[] { 3 }, second!.Value.Payload.ToArray());
        Assert.Null(await queue.ReceiveAsync(CancellationToken.None));
    }

    [Fact]
    public async Task Datagram_queue_wakes_waiter_handles_cancellation_and_rejects_second_waiter()
    {
        var queue = new UdpDatagramQueue(1);
        using (var cancelFirst = new CancellationTokenSource())
        {
            ValueTask<EntryDatagram?> canceled = queue.ReceiveAsync(cancelFirst.Token);
            Assert.Throws<InvalidOperationException>(() => queue.ReceiveAsync(CancellationToken.None));
            cancelFirst.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await canceled);
        }

        using var waitCancel = new CancellationTokenSource();
        ValueTask<EntryDatagram?> waiting = queue.ReceiveAsync(waitCancel.Token);
        Assert.False(waiting.IsCompleted);
        Assert.True(queue.TryEnqueue("wake"u8));
        EntryDatagram? item = await waiting;
        Assert.NotNull(item);
        Assert.Equal("wake"u8.ToArray(), item!.Value.Payload.ToArray());

        ValueTask<EntryDatagram?> completedWait = queue.ReceiveAsync(waitCancel.Token);
        queue.CompleteAndDrain();
        Assert.Null(await completedWait);
    }

    [Fact]
    public async Task Datagram_queue_reuses_small_buffers_and_recycles_dropped_oldest_payloads()
    {
        var queue = new UdpDatagramQueue(2);
        byte[] alpha = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        Assert.True(queue.TryEnqueue(alpha));
        EntryDatagram? first = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(first);
        Assert.Equal(alpha, first!.Value.Payload.ToArray());
        byte[] alphaBuffer = BufferOf(first.Value);

        Assert.True(queue.TryEnqueue("beta"u8));
        EntryDatagram? second = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(second);
        Assert.Equal("beta"u8.ToArray(), second!.Value.Payload.ToArray());
        byte[] betaBuffer = BufferOf(second.Value);
        Assert.NotSame(alphaBuffer, betaBuffer);

        // The previously delivered buffer is cached at the start of the next receive and reused by the next enqueue.
        Assert.True(queue.TryEnqueue("gamma"u8));
        EntryDatagram? third = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(third);
        Assert.Same(alphaBuffer, BufferOf(third!.Value));
        Assert.Equal("gamma"u8.ToArray(), third.Value.Payload.ToArray());

        Assert.True(queue.TryEnqueue("two"u8));
        Assert.True(queue.TryEnqueue("three"u8));
        Assert.True(queue.TryEnqueue("four"u8, out bool droppedOldest));
        Assert.True(droppedOldest);
        Assert.Equal(1, queue.Dropped);
        EntryDatagram? fourth = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(fourth);
        Assert.Equal("three"u8.ToArray(), fourth!.Value.Payload.ToArray());
        EntryDatagram? fifth = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(fifth);
        Assert.Same(betaBuffer, BufferOf(fifth!.Value));
        Assert.Equal("four"u8.ToArray(), fifth.Value.Payload.ToArray());

        queue.CompleteAndDrain();
        Assert.False(queue.TryEnqueue("closed"u8));
        Assert.Null(await queue.ReceiveAsync(CancellationToken.None));
    }

    [Fact]
    public async Task Datagram_queue_handles_payloads_larger_than_the_small_buffer_cache_and_replacement_when_oldest_is_too_small()
    {
        var queue = new UdpDatagramQueue(2);
        byte[] small = new byte[16];
        for (int i = 0; i < small.Length; i++) small[i] = (byte)(i * 7);
        byte[] large = new byte[5000];
        for (int i = 0; i < large.Length; i++) large[i] = (byte)(i * 31);

        Assert.True(queue.TryEnqueue(large));
        EntryDatagram? first = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(first);
        Assert.Equal(large, first!.Value.Payload.ToArray());

        Assert.True(queue.TryEnqueue(small));
        Assert.True(queue.TryEnqueue(large));
        EntryDatagram? second = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(second);
        Assert.Equal(small, second!.Value.Payload.ToArray());
        EntryDatagram? third = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(third);
        Assert.Equal(large, third!.Value.Payload.ToArray());

        // The oldest queued buffer is too small for the replacement, so the replacement rents a larger buffer.
        Assert.True(queue.TryEnqueue(small));
        Assert.True(queue.TryEnqueue(small));
        Assert.True(queue.TryEnqueue(large, out bool droppedOldest));
        Assert.True(droppedOldest);
        Assert.Equal(1, queue.Dropped);
        EntryDatagram? fourth = await queue.ReceiveAsync(CancellationToken.None);
        EntryDatagram? fifth = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(fourth);
        Assert.NotNull(fifth);
        Assert.Equal(small, fourth!.Value.Payload.ToArray());
        Assert.Equal(large, fifth!.Value.Payload.ToArray());

        queue.CompleteAndDrain();
        Assert.Null(await queue.ReceiveAsync(CancellationToken.None));
    }

    private static byte[] BufferOf(EntryDatagram datagram)
    {
        Assert.True(MemoryMarshal.TryGetArray(datagram.Payload, out ArraySegment<byte> segment));
        Assert.NotNull(segment.Array);
        return segment.Array!;
    }

    [Fact]
    public async Task Datagram_queue_only_resumes_an_inline_waiter_on_the_enqueuing_thread_when_requested()
    {
        var queue = new UdpDatagramQueue(1);
        SynchronizationContext? previousContext = SynchronizationContext.Current;
        SynchronizationContext.SetSynchronizationContext(null);
        try
        {
            ValueTask<EntryDatagram?> inlineWait = queue.ReceiveAsync(CancellationToken.None, allowInlineContinuation: true);
            int enqueueThread = Environment.CurrentManagedThreadId;
            Task<int> inlineTask = AwaitAndGetThread(inlineWait);
            Assert.False(inlineTask.IsCompleted);
            Assert.True(queue.TryEnqueue("inline"u8));
            Assert.True(inlineTask.IsCompleted);
            Assert.Equal(enqueueThread, await inlineTask);

            ValueTask<EntryDatagram?> asyncWait = queue.ReceiveAsync(CancellationToken.None);
            var asyncAwaiter = asyncWait.GetAwaiter();
            EntryDatagram? asyncItem = null;
            int completedDuringEnqueue = 0;
            var asyncCompleted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            asyncAwaiter.OnCompleted(() =>
            {
                if (t_enqueueInProgress)
                    Volatile.Write(ref completedDuringEnqueue, 1);
                try
                {
                    asyncItem = asyncAwaiter.GetResult();
                    asyncCompleted.TrySetResult();
                }
                catch (Exception exception)
                {
                    asyncCompleted.TrySetException(exception);
                }
            });
            t_enqueueInProgress = true;
            try
            {
                Assert.True(queue.TryEnqueue("async"u8));
            }
            finally
            {
                t_enqueueInProgress = false;
            }
            // RunContinuationsAsynchronously may finish on another thread before TryEnqueue returns,
            // so observe inline execution directly via the calling thread's scope rather than IsCompleted.
            Assert.Equal(0, Volatile.Read(ref completedDuringEnqueue));
            await asyncCompleted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.NotNull(asyncItem);
            Assert.Equal("async"u8.ToArray(), asyncItem!.Value.Payload.ToArray());
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(previousContext);
        }
    }

    [Fact]
    public async Task Datagram_queue_returns_the_previous_delivered_buffer_before_waiting_and_cancels_inline_waiters_asynchronously()
    {
        var queue = new UdpDatagramQueue(1);
        Assert.True(queue.TryEnqueue("first"u8));
        EntryDatagram? first = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(first);
        using var cancellation = new CancellationTokenSource();
        ValueTask<EntryDatagram?> canceledWait = queue.ReceiveAsync(cancellation.Token, allowInlineContinuation: true);
        Task canceledTask = AwaitEntry(canceledWait);
        Assert.False(canceledTask.IsCompleted);
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await canceledTask);
        Assert.True(queue.TryEnqueue("second"u8));
        EntryDatagram? second = null;
        for (int attempt = 0; second is null && attempt < 2; attempt++)
            second = await queue.ReceiveAsync(CancellationToken.None);
        Assert.NotNull(second);
        Assert.Equal("second"u8.ToArray(), second!.Value.Payload.ToArray());
    }

    [Fact]
    public async Task Socket_udp_exit_connection_receives_bursts_cancels_and_supports_concurrent_pending_receives()
    {
        using var peer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        peer.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        int peerPort = ((IPEndPoint)peer.LocalEndPoint!).Port;
        await using IUdpExitConnection connection = await new SocketUdpExitConnector().ConnectAsync(
            new UdpExitRequest(IPAddress.Loopback, peerPort), CancellationToken.None);
        var exitEndPoint = (IPEndPoint)connection.LocalEndPoint;

        // Two datagrams are already waiting when the first receive starts; the second receive starts
        // an asynchronous socket operation.
        peer.SendTo("one"u8, SocketFlags.None, exitEndPoint);
        peer.SendTo("two"u8, SocketFlags.None, exitEndPoint);
        byte[] buffer = new byte[2048];
        UdpExitReceiveResult first = await connection.ReceiveAsync(buffer, CancellationToken.None);
        Assert.False(first.Oversized);
        byte[] firstPayload = buffer.AsSpan(0, first.Length).ToArray();
        UdpExitReceiveResult second = await connection.ReceiveAsync(buffer, CancellationToken.None);
        Assert.False(second.Oversized);
        byte[] secondPayload = buffer.AsSpan(0, second.Length).ToArray();
        byte[][] burstPayloads = [.. new[] { firstPayload, secondPayload }.OrderBy(p => p[0])];
        Assert.Equal("one"u8.ToArray(), burstPayloads[0]);
        Assert.Equal("two"u8.ToArray(), burstPayloads[1]);

        using (var canceled = new CancellationTokenSource())
        {
            canceled.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
                await connection.ReceiveAsync(buffer, canceled.Token));
        }

        using (var pendingCancel = new CancellationTokenSource())
        {
            ValueTask<UdpExitReceiveResult> canceledReceive = connection.ReceiveAsync(buffer, pendingCancel.Token);
            Assert.False(canceledReceive.IsCompleted);
            pendingCancel.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await canceledReceive);
        }

        byte[] firstConcurrent = new byte[2048];
        byte[] secondConcurrent = new byte[2048];
        ValueTask<UdpExitReceiveResult> receiveA = connection.ReceiveAsync(firstConcurrent, CancellationToken.None);
        ValueTask<UdpExitReceiveResult> receiveB = connection.ReceiveAsync(secondConcurrent, CancellationToken.None);
        Assert.False(receiveA.IsCompleted);
        Assert.False(receiveB.IsCompleted);
        peer.SendTo("alpha"u8, SocketFlags.None, exitEndPoint);
        peer.SendTo("bravo"u8, SocketFlags.None, exitEndPoint);
        UdpExitReceiveResult resultA = await receiveA;
        UdpExitReceiveResult resultB = await receiveB;
        Assert.False(resultA.Oversized);
        Assert.False(resultB.Oversized);
        byte[][] concurrentPayloads = [.. new[] { firstConcurrent.AsSpan(0, resultA.Length).ToArray(), secondConcurrent.AsSpan(0, resultB.Length).ToArray() }.OrderBy(p => p[0])];
        Assert.Equal("alpha"u8.ToArray(), concurrentPayloads[0]);
        Assert.Equal("bravo"u8.ToArray(), concurrentPayloads[1]);
    }

    [Fact]
    public async Task Socket_udp_exit_connection_concurrent_receivers_drain_a_burst_with_cancellation()
    {
        using var peer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        peer.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        int peerPort = ((IPEndPoint)peer.LocalEndPoint!).Port;
        await using IUdpExitConnection connection = await new SocketUdpExitConnector().ConnectAsync(
            new UdpExitRequest(IPAddress.Loopback, peerPort), CancellationToken.None);
        var exitEndPoint = (IPEndPoint)connection.LocalEndPoint;
        const int receivers = 6;
        const int datagramsPerRound = 150;
        for (int round = 0; round < 3; round++)
        {
            int seen = 0;
            var seenIds = new HashSet<int>();
            var start = new ManualResetEventSlim(false);
            using var roundCts = new CancellationTokenSource();
            var tasks = new Task[receivers];
            for (int r = 0; r < receivers; r++)
            {
                tasks[r] = Task.Run(async () =>
                {
                    start.Wait();
                    byte[] buffer = new byte[2048];
                    while (true)
                    {
                        lock (seenIds)
                        {
                            if (seen >= datagramsPerRound) return;
                        }
                        using var receiveCts = CancellationTokenSource.CreateLinkedTokenSource(roundCts.Token);
                        receiveCts.CancelAfter(TimeSpan.FromSeconds(5));
                        UdpExitReceiveResult result;
                        try
                        {
                            result = await connection.ReceiveAsync(buffer, receiveCts.Token);
                        }
                        catch (OperationCanceledException) when (Volatile.Read(ref seen) >= datagramsPerRound)
                        {
                            return;
                        }
                        Assert.False(result.Oversized);
                        int id = int.Parse(Encoding.ASCII.GetString(buffer, 0, result.Length));
                        bool completeRound;
                        lock (seenIds)
                        {
                            Assert.True(seenIds.Add(id), $"duplicate datagram {id}");
                            seen++;
                            completeRound = seen >= datagramsPerRound;
                        }
                        if (completeRound) roundCts.Cancel();
                    }
                });
            }
            start.Set();
            await Task.Delay(25);
            for (int i = 0; i < datagramsPerRound; i++)
                peer.SendTo(Encoding.ASCII.GetBytes((round * 1000 + i).ToString()), SocketFlags.None, exitEndPoint);
            Task all = Task.WhenAll(tasks);
            try
            {
                await all.WaitAsync(TimeSpan.FromSeconds(20));
            }
            finally
            {
                if (!all.IsCompleted)
                {
                    roundCts.Cancel();
                    await connection.DisposeAsync();
                    try { await all.WaitAsync(TimeSpan.FromSeconds(3)); } catch (Exception) { }
                }
                _ = all.Exception; // Observe teardown faults so cleanup never leaves unobserved task exceptions.
            }
            Assert.Equal(datagramsPerRound, Volatile.Read(ref seen));
            Assert.Equal(datagramsPerRound, seenIds.Count);
        }
    }

    [Fact]
    public async Task Socket_udp_exit_connection_does_not_reuse_a_receive_slot_before_its_awaiter_consumes_the_canceled_result()
    {
        using var peer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        peer.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        int peerPort = ((IPEndPoint)peer.LocalEndPoint!).Port;
        await using IUdpExitConnection connection = await new SocketUdpExitConnector().ConnectAsync(
            new UdpExitRequest(IPAddress.Loopback, peerPort), CancellationToken.None);
        var exitEndPoint = (IPEndPoint)connection.LocalEndPoint;
        var blockingContext = new QueueingSynchronizationContext();
        byte[] firstBuffer = new byte[2048];
        var receiveStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstResult = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var firstCts = new CancellationTokenSource();

        var receiverThread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(blockingContext);
            ValueTask<UdpExitReceiveResult> pending = connection.ReceiveAsync(firstBuffer, firstCts.Token);
            pending.GetAwaiter().OnCompleted(() =>
            {
                try
                {
                    UdpExitReceiveResult result = pending.GetAwaiter().GetResult();
                    firstResult.TrySetResult(Encoding.ASCII.GetString(firstBuffer, 0, result.Length));
                }
                catch (OperationCanceledException)
                {
                    firstResult.TrySetResult("canceled");
                }
                catch (Exception exception)
                {
                    firstResult.TrySetException(exception);
                }
            });
            // OnCompleted has registered the awaiter under blockingContext before this signal.
            receiveStarted.TrySetResult();
        });
        receiverThread.Start();

        await receiveStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        firstCts.Cancel();
        await blockingContext.WaitForPostAsync(TimeSpan.FromSeconds(5)); // Socket completion queues Complete on blockingContext.
        Assert.True(blockingContext.TryRunOne()); // Complete runs and queues the canceled awaiter continuation without consuming it.
        await blockingContext.WaitForPostAsync(TimeSpan.FromSeconds(5)); // Canceled continuation is queued, but not consumed yet.

        using var secondCts = new CancellationTokenSource();
        byte[] secondBuffer = new byte[2048];
        ValueTask<UdpExitReceiveResult> second = connection.ReceiveAsync(secondBuffer, secondCts.Token);
        while (!firstResult.Task.IsCompleted)
        {
            if (!blockingContext.TryRunOne())
                await blockingContext.WaitForPostAsync(TimeSpan.FromSeconds(5));
        }
        Assert.Equal("canceled", await firstResult.Task);
        secondCts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await second);
    }

    [Fact]
    public void Canceled_receive_aborts_translate_to_operation_canceled_without_masking_other_socket_errors()
    {
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        using var notCanceled = new CancellationTokenSource();

        foreach (SocketError abort in new[] { SocketError.OperationAborted, SocketError.Interrupted, SocketError.NotSocket })
        {
            var original = new SocketException((int)abort);
            Exception translated = SocketUdpExitConnector.TranslateCanceledReceive(original, cancellation.Token);
            OperationCanceledException canceled = Assert.IsType<OperationCanceledException>(translated);
            Assert.Equal(cancellation.Token, canceled.CancellationToken);
            Assert.Same(original, canceled.InnerException);
            Assert.Same(original, SocketUdpExitConnector.TranslateCanceledReceive(original, notCanceled.Token));
        }

        foreach (SocketError unrelated in new[] { SocketError.ConnectionReset, SocketError.MessageSize, SocketError.TimedOut })
        {
            var original = new SocketException((int)unrelated);
            Assert.Same(original, SocketUdpExitConnector.TranslateCanceledReceive(original, cancellation.Token));
        }

        var nonSocket = new InvalidOperationException("not a socket failure");
        Assert.Same(nonSocket, SocketUdpExitConnector.TranslateCanceledReceive(nonSocket, cancellation.Token));
    }

    [Fact]
    public async Task Socket_udp_exit_connection_cancellation_racing_receive_setup_reports_operation_canceled()
    {
        const int workers = 4;
        const int iterationsPerWorker = 20_000;
        int aborted = 0;
        int canceled = 0;
        string firstAbort = string.Empty;
        Task[] tasks = new Task[workers];
        for (int worker = 0; worker < workers; worker++)
        {
            int seed = worker;
            tasks[worker] = Task.Run(async () =>
            {
                using var peer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                peer.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                int peerPort = ((IPEndPoint)peer.LocalEndPoint!).Port;
                await using IUdpExitConnection connection = await new SocketUdpExitConnector().ConnectAsync(
                    new UdpExitRequest(IPAddress.Loopback, peerPort), CancellationToken.None);
                var exitEndPoint = (IPEndPoint)connection.LocalEndPoint;
                byte[] buffer = new byte[2048];
                var random = new Random(0x5eed + seed);
                for (int i = 0; i < iterationsPerWorker; i++)
                {
                    using var receiveCts = new CancellationTokenSource();
                    CancellationToken token = receiveCts.Token;
                    using var gate = new ManualResetEventSlim(false);
                    Task canceller = Task.Run(() =>
                    {
                        gate.Wait();
                        int spin = random.Next(0, 4096);
                        if (spin > 0) Thread.SpinWait(spin);
                        receiveCts.Cancel();
                    });
                    gate.Set();
                    try
                    {
                        try
                        {
                            _ = await connection.ReceiveAsync(buffer, token);
                        }
                        catch (OperationCanceledException exception)
                        {
                            Assert.Equal(token, exception.CancellationToken);
                            Interlocked.Increment(ref canceled);
                        }
                        catch (SocketException exception)
                        {
                            if (Interlocked.Increment(ref aborted) == 1)
                                Volatile.Write(ref firstAbort, $"{exception.SocketErrorCode}: {exception.Message}");
                        }
                    }
                    finally
                    {
                        await canceller;
                    }
                }

                // A canceled race must not poison the socket or the pooled receive slots.
                peer.SendTo("after-race"u8, SocketFlags.None, exitEndPoint);
                UdpExitReceiveResult probe = await connection.ReceiveAsync(buffer, CancellationToken.None)
                    .AsTask().WaitAsync(TimeSpan.FromSeconds(5));
                Assert.Equal("after-race"u8.ToArray(), buffer.AsSpan(0, probe.Length).ToArray());
            });
        }
        await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(90));
        Assert.True(Volatile.Read(ref aborted) == 0, $"{aborted} canceled receives surfaced SocketException; first={firstAbort}");
        Assert.True(Volatile.Read(ref canceled) > 0, "The stress loop did not observe any canceled receives.");
    }

    private sealed class QueueingSynchronizationContext : SynchronizationContext
    {
        private readonly ConcurrentQueue<(SendOrPostCallback Callback, object? State)> _queue = new();
        private readonly SemaphoreSlim _posted = new(0);

        public override void Post(SendOrPostCallback d, object? state)
        {
            _queue.Enqueue((d, state));
            _posted.Release();
        }

        public async Task WaitForPostAsync(TimeSpan timeout)
        {
            Assert.True(await _posted.WaitAsync(timeout), "Timed out waiting for a posted synchronization-context callback.");
        }

        public bool TryRunOne()
        {
            if (!_queue.TryDequeue(out (SendOrPostCallback Callback, object? State) work))
                return false;
            SynchronizationContext? previous = Current;
            SetSynchronizationContext(this);
            try
            {
                work.Callback(work.State);
            }
            finally
            {
                SetSynchronizationContext(previous);
            }
            return true;
        }
    }

    [ThreadStatic]
    private static bool t_enqueueInProgress;

    private static async Task<int> AwaitAndGetThread(ValueTask<EntryDatagram?> wait)
    {
        EntryDatagram? item = await wait;
        Assert.NotNull(item);
        return Environment.CurrentManagedThreadId;
    }

    private static async Task AwaitEntry(ValueTask<EntryDatagram?> wait)
    {
        _ = await wait;
    }

    [Fact]
    public void Maximum_udp_payload_accounts_for_the_six_byte_header_and_65507_cap()
    {
        Assert.Equal(0, QuicStreamDatagramProtocol.GetMaxUdpPayload(0));
        Assert.Equal(0, QuicStreamDatagramProtocol.GetMaxUdpPayload(6));
        Assert.Equal(1, QuicStreamDatagramProtocol.GetMaxUdpPayload(7));
        Assert.Equal(1194, QuicStreamDatagramProtocol.GetMaxUdpPayload(1200));
        Assert.Equal(65507, QuicStreamDatagramProtocol.GetMaxUdpPayload(65513));
        Assert.Equal(65507, QuicStreamDatagramProtocol.GetMaxUdpPayload(65514));
        Assert.Equal(65507, QuicStreamDatagramProtocol.GetMaxUdpPayload(int.MaxValue));
    }

    [Fact]
    public async Task Socket_udp_exit_connector_defaults_to_explicit_4mib_and_validates_buffer_bounds()
    {
        var defaults = new SocketUdpExitConnector();
        Assert.Equal(4 * 1024 * 1024, defaults.SocketReceiveBufferBytes);
        var explicitConnector = new SocketUdpExitConnector(256 * 1024);
        Assert.Equal(256 * 1024, explicitConnector.SocketReceiveBufferBytes);
        Assert.Throws<ArgumentOutOfRangeException>(() => new SocketUdpExitConnector(64 * 1024 - 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SocketUdpExitConnector(16 * 1024 * 1024 + 1));

        await using IUdpExitConnection connection = await explicitConnector.ConnectAsync(
            new UdpExitRequest(IPAddress.Loopback, 9), CancellationToken.None);
        Assert.IsType<IPEndPoint>(connection.LocalEndPoint);
        await connection.DisposeAsync();
    }

    [Fact]
    public void Udp_options_defaults_match_retired_udp_exit_service_options_and_validate_bounds()
    {
        var options = new QuicStreamUdpOptions();
        Assert.Equal(65507, options.MaxDatagramPayloadBytes);
        Assert.Equal(16, options.MaxPendingDatagramsPerFlow);
        Assert.Equal(TimeSpan.FromSeconds(5), options.OpenTimeout);
        Assert.Equal(TimeSpan.FromSeconds(5), options.AuthorizationTimeout);
        Assert.Equal(TimeSpan.FromSeconds(10), options.ConnectTimeout);
        Assert.Equal(TimeSpan.FromMinutes(1), options.IdleTimeout);
        Assert.Equal(TimeSpan.FromMinutes(5), options.MaxFlowLifetime);
        Assert.Equal(TimeSpan.FromSeconds(5), options.CleanupTimeout);
        options.Validate();

        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { MaxDatagramPayloadBytes = 0 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { MaxDatagramPayloadBytes = 65508 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { MaxPendingDatagramsPerFlow = 0 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { MaxPendingDatagramsPerFlow = 1025 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { OpenTimeout = TimeSpan.Zero }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { AuthorizationTimeout = TimeSpan.Zero }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { ConnectTimeout = TimeSpan.Zero }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { IdleTimeout = TimeSpan.Zero }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { MaxFlowLifetime = TimeSpan.Zero }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (options with { CleanupTimeout = TimeSpan.Zero }).Validate());
        (options with { MaxDatagramPayloadBytes = 1, MaxPendingDatagramsPerFlow = 1024, IdleTimeout = TimeSpan.FromMilliseconds(250), MaxFlowLifetime = TimeSpan.FromMilliseconds(500) }).Validate();
    }

    [Fact]
    public void Server_and_client_options_default_udp_off_and_enable_datagram_negotiation_when_requested()
    {
        using var certificates = SyntheticCertFixture.Create("localhost");
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore());
        var server = new QuicStreamServerOptions
        {
            ServerCertificate = certificates.Leaf,
            Authenticator = tokens,
            EnableDatagrams = true,
            UdpOptions = new QuicStreamUdpOptions { MaxPendingDatagramsPerFlow = 4, IdleTimeout = TimeSpan.FromMilliseconds(700) },
            UdpAuthorizer = new TestUdpAuthorizer(),
            UdpConnector = new TestUdpExitConnector(),
        };
        server.Validate();
        Assert.Throws<ArgumentException>(() => (server with { Profile = QuicStreamProfile.Http3Exit }).Validate());
        (server with { Profile = QuicStreamProfile.Http3Exit, EnableDatagrams = false }).Validate();
        Assert.True(server.EnableDatagrams);
        Assert.False(new QuicStreamServerOptions().EnableDatagrams);
        Assert.False(new QuicStreamClientOptions().EnableDatagrams);
        Assert.Same(DenyAllUdpExitAuthorizer.Instance, new QuicStreamServerOptions().UdpAuthorizer);
        Assert.IsType<SocketUdpExitConnector>(new QuicStreamServerOptions().UdpConnector);
        Assert.Throws<ArgumentException>(() => (server with { UdpAuthorizer = null! }).Validate());
        Assert.Throws<ArgumentException>(() => (server with { UdpConnector = null! }).Validate());
        Assert.Throws<ArgumentException>(() => (server with { UdpOptions = null! }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (server with { UdpOptions = new QuicStreamUdpOptions { MaxPendingDatagramsPerFlow = 0 } }).Validate());

        var withCertificate = server.WithServerCertificate(certificates.Leaf, null);
        Assert.True(withCertificate.EnableDatagrams);
        Assert.Same(server.UdpOptions, withCertificate.UdpOptions);
        Assert.Same(server.UdpAuthorizer, withCertificate.UdpAuthorizer);
        Assert.Same(server.UdpConnector, withCertificate.UdpConnector);

        Meziantou.Framework.MsQuic.MsQuicServerConnectionOptions disabledServer = QuicStreamSessionServer.CreateConnectionOptions(new QuicStreamServerOptions
        {
            ServerCertificate = certificates.Leaf,
            Authenticator = tokens,
        });
        Assert.False(disabledServer.EnableDatagrams);
        Assert.Equal(32, disabledServer.ReceivedDatagramQueueCapacity);
        Meziantou.Framework.MsQuic.MsQuicServerConnectionOptions enabledServer = QuicStreamSessionServer.CreateConnectionOptions(server);
        Assert.True(enabledServer.EnableDatagrams);
        Assert.Equal(32, enabledServer.ReceivedDatagramQueueCapacity);

        var validator = new MsQuicStrictCertificateValidator([certificates.Root], "localhost", TimeProvider.System);
        var clientEnabled = new QuicStreamClientOptions { TrustRoots = [certificates.Root], EnableDatagrams = true };
        clientEnabled.Validate();
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, TrustRoots = [certificates.Root], EnableDatagrams = true }.Validate());
        new QuicStreamClientOptions { Profile = QuicStreamProfile.Http3Exit, TrustRoots = [certificates.Root] }.Validate();
        var remote = new IPEndPoint(IPAddress.Loopback, 4433);
        Meziantou.Framework.MsQuic.MsQuicClientConnectionOptions clientConnection = QuicStreamExitSession.CreateClientConnectionOptions(
            remote, "localhost", clientEnabled, validator);
        Assert.True(clientConnection.EnableDatagrams);
        Assert.Equal(32, clientConnection.ReceivedDatagramQueueCapacity);
        Meziantou.Framework.MsQuic.MsQuicClientConnectionOptions defaultClient = QuicStreamExitSession.CreateClientConnectionOptions(
            remote, "localhost", new QuicStreamClientOptions { TrustRoots = [certificates.Root] }, validator);
        Assert.False(defaultClient.EnableDatagrams);
        Assert.Throws<ArgumentException>(() => new QuicStreamClientOptions { UdpOptions = null! }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicStreamClientOptions
        {
            UdpOptions = new QuicStreamUdpOptions { MaxPendingDatagramsPerFlow = 0 },
        }.Validate());
    }

    [Theory]
    [InlineData(UdpExitStatus.Denied, EntryFlowFailure.Denied)]
    [InlineData(UdpExitStatus.ConnectFailed, EntryFlowFailure.Unavailable)]
    [InlineData(UdpExitStatus.Timeout, EntryFlowFailure.Timeout)]
    [InlineData(UdpExitStatus.LimitExceeded, EntryFlowFailure.Unavailable)]
    [InlineData(UdpExitStatus.InvalidRequest, EntryFlowFailure.InvalidTarget)]
    [InlineData(UdpExitStatus.Unreachable, EntryFlowFailure.Unavailable)]
    [InlineData(UdpExitStatus.SocketFailed, EntryFlowFailure.Unavailable)]
    [InlineData((UdpExitStatus)99, EntryFlowFailure.Unavailable)]
    public void Udp_exit_status_mapping_matches_the_entry_failure_contract(UdpExitStatus status, EntryFlowFailure expected)
    {
        EntryFlowDispatchException mapped = QuicStreamExitErrors.MapUdp(status);
        Assert.Equal(expected, mapped.Failure);
    }
}
