using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;

namespace Lingran.StreamCore.Carrier.Tests;

public sealed class StreamCoreSessionDatagramTransportTests
{
    private static readonly IPEndPoint Remote = new(IPAddress.Parse("127.0.0.1"), 44444);

    private static StreamCoreSessionDatagramTransport Create(
        int maxDatagrams = 8,
        int maxBytes = 1024,
        List<byte[]>? sent = null,
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask>? send = null,
        int maxOutboundDatagrams = 256,
        int maxOutboundBytes = 1 << 20,
        StreamCoreUdpCounters? counters = null)
    {
        return new StreamCoreSessionDatagramTransport(Remote, maxDatagrams, maxBytes, async (datagram, cancellationToken) =>
        {
            if (send is not null)
            {
                await send(datagram, cancellationToken).ConfigureAwait(false);
                return;
            }
            sent?.Add(datagram.ToArray());
        }, maxOutboundDatagrams, maxOutboundBytes, counters);
    }

    [Fact]
    public async Task Enqueue_rejects_packet_over_limit_and_preserves_fifo_order()
    {
        await using StreamCoreSessionDatagramTransport transport = Create(maxDatagrams: 2, maxBytes: 1024);
        byte[] first = [1, 2, 3];
        byte[] second = [4, 5];
        Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue(first));
        Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue(second));
        Assert.Equal(InboundEnqueueResult.FullPackets, transport.TryEnqueue([6]));
        Assert.Equal(2, transport.QueuedDatagrams);
        Assert.Equal(5, transport.QueuedBytes);
        Assert.Equal(1, transport.DroppedQueueFullPackets);
        Assert.Equal(2, transport.PeakQueuedDatagrams);
        Assert.Equal(5, transport.PeakQueuedBytes);
        byte[] buffer = new byte[16];
        Assert.Equal(3, await transport.ReceiveAsync(buffer, CancellationToken.None));
        Assert.Equal(first, buffer[..3].ToArray());
        Assert.Equal(2, await transport.ReceiveAsync(buffer, CancellationToken.None));
        Assert.Equal(second, buffer[..2].ToArray());
        Assert.Equal(0, transport.QueuedDatagrams);
        Assert.Equal(0, transport.QueuedBytes);
        Assert.Equal(2, transport.DequeuedDatagrams);
        Assert.Equal(5, transport.DequeuedBytes);
    }

    [Fact]
    public async Task Enqueue_rejects_packet_over_byte_limit()
    {
        await using StreamCoreSessionDatagramTransport transport = Create(maxDatagrams: 10, maxBytes: 10);
        Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue(new byte[6]));
        Assert.Equal(InboundEnqueueResult.FullBytes, transport.TryEnqueue(new byte[5]));
        Assert.Equal(InboundEnqueueResult.FullBytes, transport.TryEnqueue(new byte[11]));
        Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue(new byte[4]));
        Assert.Equal(InboundEnqueueResult.FullBytes, transport.TryEnqueue(new byte[1]));
        Assert.Equal(2, transport.QueuedDatagrams);
        Assert.Equal(10, transport.QueuedBytes);
        Assert.Equal(3, transport.DroppedQueueFullBytes);
        Assert.Equal(0, transport.DroppedQueueFullPackets);
    }

    [Fact]
    public async Task ReceiveAsync_waits_for_enqueue_and_honors_cancellation()
    {
        await using StreamCoreSessionDatagramTransport transport = Create();
        byte[] buffer = new byte[8];
        using var cts = new CancellationTokenSource();
        Task<int> pending = transport.ReceiveAsync(buffer, cts.Token).AsTask();
        await Task.Delay(50);
        Assert.False(pending.IsCompleted);
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue([7, 8]));
        int read = await transport.ReceiveAsync(buffer, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(2, read);
        Assert.Equal(new byte[] { 7, 8 }, buffer[..2].ToArray());
    }

    [Fact]
    public async Task Close_wakes_blocked_receiver_and_rejects_later_operations()
    {
        StreamCoreSessionDatagramTransport transport = Create();
        byte[] buffer = new byte[8];
        Task<int> blocked = transport.ReceiveAsync(buffer, CancellationToken.None).AsTask();
        await Task.Delay(30);
        Assert.False(blocked.IsCompleted);
        await transport.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => blocked.WaitAsync(TimeSpan.FromSeconds(5)));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => transport.ReceiveAsync(buffer, CancellationToken.None).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => transport.SendAsync(new byte[] { 1 }, CancellationToken.None).AsTask());
        Assert.Equal(InboundEnqueueResult.Closed, transport.TryEnqueue([1]));
        Assert.Equal(1, transport.DroppedAfterClose);
        await transport.DisposeAsync();
    }

    [Fact]
    public async Task SyncBatchReceive_drains_fifo_leases_and_tracks_counters()
    {
        await using StreamCoreSessionDatagramTransport transport = Create(maxDatagrams: 8, maxBytes: 1024);
        StreamCoreInboundDatagram[] batch = new StreamCoreInboundDatagram[3];
        Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue([1, 2, 3]));
        Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue([4, 5]));
        Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue([6, 7, 8, 9]));
        Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue([10]));
        Assert.Equal(3, transport.ReceiveBatch(batch, CancellationToken.None));
        byte[][] expected = [[1, 2, 3], [4, 5], [6, 7, 8, 9]];
        byte[]?[] identities = new byte[]?[3];
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(expected[i], batch[i].Span.ToArray());
            Assert.Equal(expected[i].Length, batch[i].Length);
            identities[i] = batch[i].Buffer;
            Assert.NotNull(identities[i]);
            batch[i].Release();
        }
        Assert.Equal(3, transport.DequeuedDatagrams);
        Assert.Equal(9, transport.DequeuedBytes);
        Assert.Equal(1, transport.QueuedDatagrams);
        Assert.Equal(1, transport.QueuedBytes);
        Assert.Equal(1, transport.ReceiveBatch(batch, CancellationToken.None));
        Assert.Equal(new byte[] { 10 }, batch[0].Span.ToArray());
        batch[0].Release();
        Assert.Equal(4, transport.DequeuedDatagrams);
        Assert.Equal(10, transport.DequeuedBytes);
        Assert.Equal(0, transport.QueuedDatagrams);
        Assert.Equal(0, transport.QueuedBytes);
        Assert.Throws<ArgumentException>(() => transport.ReceiveBatch([], CancellationToken.None));
    }

    [Fact]
    public async Task SyncBatchReceive_honors_cancellation_and_close()
    {
        StreamCoreSessionDatagramTransport transport = Create(maxDatagrams: 4, maxBytes: 64);
        StreamCoreInboundDatagram[] batch = new StreamCoreInboundDatagram[2];
        using var cts = new CancellationTokenSource();
        Task<int> canceled = Task.Run(() => transport.ReceiveBatch(batch, cts.Token));
        await Task.Delay(40);
        Assert.False(canceled.IsCompleted);
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue([7, 8]));
        Task<int> blocked = Task.Run(() => transport.ReceiveBatch(batch, CancellationToken.None));
        Assert.Equal(1, await blocked.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(new byte[] { 7, 8 }, batch[0].Span.ToArray());
        batch[0].Release();
        Task<int> again = Task.Run(() => transport.ReceiveBatch(batch, CancellationToken.None));
        await Task.Delay(40);
        Assert.False(again.IsCompleted);
        await transport.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => again.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Throws<ObjectDisposedException>(() => transport.ReceiveBatch(batch, CancellationToken.None));
    }

    [Fact]
    public async Task SyncBatchReceive_wakes_immediately_for_single_datagram_without_waiting_for_full_batch()
    {
        await using StreamCoreSessionDatagramTransport transport = Create(maxDatagrams: 64, maxBytes: 64 * 1024);
        var batch = new StreamCoreInboundDatagram[32];
        for (int i = 0; i < 5; i++)
        {
            Task<int> blocked = Task.Run(() => transport.ReceiveBatch(batch, CancellationToken.None));
            await Task.Delay(20);
            Assert.False(blocked.IsCompleted);
            var sw = Stopwatch.StartNew();
            Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue([(byte)(i + 1)]));
            Assert.Equal(1, await blocked.WaitAsync(TimeSpan.FromSeconds(2)));
            sw.Stop();
            Assert.True(sw.ElapsedMilliseconds < 1000, $"single-datagram ReceiveBatch wake took {sw.ElapsedMilliseconds} ms");
            Assert.Equal(new byte[] { (byte)(i + 1) }, batch[0].Span.ToArray());
            batch[0].Release();
        }
    }

    [Fact]
    public async Task Close_releases_queued_datagrams_and_keeps_peak_counters()
    {
        StreamCoreSessionDatagramTransport transport = Create(maxDatagrams: 4, maxBytes: 64);
        for (int i = 0; i < 3; i++)
            Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue([(byte)i, 1, 2]));
        Assert.Equal(3, transport.QueuedDatagrams);
        Assert.Equal(9, transport.QueuedBytes);
        await transport.DisposeAsync();
        Assert.Equal(0, transport.QueuedDatagrams);
        Assert.Equal(0, transport.QueuedBytes);
        Assert.Equal(3, transport.PeakQueuedDatagrams);
        Assert.Equal(9, transport.PeakQueuedBytes);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => transport.ReceiveAsync(new byte[8], CancellationToken.None).AsTask());
    }

    [Fact]
    public async Task SendAsync_forwards_through_injected_sender_and_honors_cancellation_and_close()
    {
        var sent = new List<byte[]>();
        StreamCoreSessionDatagramTransport transport = Create(sent: sent);
        byte[] payload = [9, 8, 7, 6];
        await transport.SendAsync(payload, CancellationToken.None);
        Assert.Single(sent);
        Assert.Equal(payload, sent[0]);
        Assert.Equal(44444, transport.RemoteEndPoint.Port);
        Assert.Equal(IPAddress.Loopback, transport.RemoteEndPoint.Address);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => transport.SendAsync(payload, cts.Token).AsTask());
        Assert.Single(sent);
        await transport.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => transport.SendAsync(payload, CancellationToken.None).AsTask());
    }

    [Fact]
    public async Task SendAsync_surfaces_synchronous_sender_failures_as_faulted_tasks()
    {
        await using var transport = new StreamCoreSessionDatagramTransport(Remote, 2, 64, (_, _) => throw new InvalidOperationException("boom"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => transport.SendAsync(new byte[] { 1 }, CancellationToken.None).AsTask());
    }

    [Fact]
    public async Task ReceiveAsync_drops_oversized_datagram_for_caller_buffer_and_returns_next()
    {
        await using StreamCoreSessionDatagramTransport transport = Create(maxDatagrams: 4, maxBytes: 64);
        Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue([1, 2, 3, 4, 5]));
        Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue([6, 7, 8]));
        byte[] small = new byte[4];
        int read = await transport.ReceiveAsync(small, CancellationToken.None);
        Assert.Equal(3, read);
        Assert.Equal(new byte[] { 6, 7, 8 }, small[..3].ToArray());
        Assert.Equal(1, transport.DroppedTooSmallBuffer);
        Assert.Equal(0, transport.QueuedDatagrams);
    }

    [Fact]
    public async Task Concurrent_receivers_each_receive_distinct_datagrams()
    {
        StreamCoreSessionDatagramTransport transport = Create(maxDatagrams: 64, maxBytes: 4096);
        const int total = 32;
        var received = new ConcurrentBag<byte>();
        var receivers = new Task[4];
        for (int r = 0; r < receivers.Length; r++)
        {
            receivers[r] = Task.Run(async () =>
            {
                byte[] buf = new byte[8];
                while (true)
                {
                    int n;
                    try { n = await transport.ReceiveAsync(buf, CancellationToken.None); }
                    catch (ObjectDisposedException) { return; }
                    if (n == 0) return;
                    received.Add(buf[0]);
                }
            });
        }
        for (int i = 0; i < total; i++)
            Assert.Equal(InboundEnqueueResult.Enqueued, transport.TryEnqueue([(byte)i]));
        await TestWait.UntilAsync(() => received.Count == total, 5000, "all concurrent receives");
        await transport.DisposeAsync();
        await Task.WhenAll(receivers).WaitAsync(TimeSpan.FromSeconds(5));
        byte[] expected = Enumerable.Range(0, total).Select(i => (byte)i).OrderBy(x => x).ToArray();
        byte[] actual = received.OrderBy(x => x).ToArray();
        Assert.Equal(expected, actual);
    }

    [Fact]
    public async Task Send_enqueues_without_blocking_and_pump_delivers_in_fifo_order()
    {
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sent = new ConcurrentQueue<byte[]>();
        int gate = 1;
        await using StreamCoreSessionDatagramTransport transport = Create(maxOutboundDatagrams: 8, maxOutboundBytes: 1024, send: async (datagram, cancellationToken) =>
        {
            if (Interlocked.Exchange(ref gate, 0) == 1)
            {
                entered.TrySetResult();
                await release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            sent.Enqueue(datagram.ToArray());
        });
        byte[] first = [1, 2, 3];
        byte[] second = [4, 5];
        byte[] third = [6, 7, 8, 9];
        transport.Send(first);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, transport.OutboundQueuedDatagrams);
        transport.Send(second);
        Task thirdSend = Task.Run(async () => { await transport.SendAsync(third, CancellationToken.None); });
        await TestWait.UntilAsync(() => transport.OutboundQueuedDatagrams == 3, 5000, "three accepted outbound datagrams");
        Assert.False(thirdSend.IsCompleted);
        Assert.Empty(sent);
        release.SetResult();
        await thirdSend.WaitAsync(TimeSpan.FromSeconds(5));
        await TestWait.UntilAsync(() => transport.OutboundSentDatagrams == 3 && transport.OutboundQueuedDatagrams == 0, 5000, "all sent");
        Assert.Equal(new[] { first, second, third }, sent.ToArray());
        Assert.Equal(3, transport.OutboundEnqueuedDatagrams);
        Assert.Equal(3, transport.OutboundSentDatagrams);
        Assert.Equal(0, transport.OutboundSendFailures);
        Assert.Equal(0, transport.OutboundDiscardedAfterClose);
        Assert.Equal(transport.OutboundEnqueuedDatagrams, transport.OutboundSentDatagrams + transport.OutboundSendFailures + transport.OutboundDiscardedAfterClose);
    }

    [Fact]
    public async Task Control_datagrams_bypass_queued_data_and_data_waits_at_soft_limit()
    {
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sent = new ConcurrentQueue<byte[]>();
        int gate = 1;
        await using StreamCoreSessionDatagramTransport transport = Create(maxOutboundDatagrams: 4, maxOutboundBytes: 1024, send: async (datagram, cancellationToken) =>
        {
            if (Interlocked.Exchange(ref gate, 0) == 1)
            {
                entered.TrySetResult();
                await release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            sent.Enqueue(datagram.ToArray());
        });
        StreamCoreSessionId id = TestWire.SessionId(3);
        byte[] data1 = TestWire.Packet(StreamCorePacketKind.Data, id, StreamCoreRole.Initiator, payloadLength: 8, sequence: 1);
        byte[] data2 = TestWire.Packet(StreamCorePacketKind.Data, id, StreamCoreRole.Initiator, payloadLength: 8, sequence: 2);
        byte[] data3 = TestWire.Packet(StreamCorePacketKind.Data, id, StreamCoreRole.Initiator, payloadLength: 8, sequence: 3);
        byte[] data4 = TestWire.Packet(StreamCorePacketKind.Data, id, StreamCoreRole.Initiator, payloadLength: 8, sequence: 4);
        byte[] report = TestWire.Packet(StreamCorePacketKind.Report, id, StreamCoreRole.Initiator, payloadLength: 16, sequence: 99);
        transport.Send(data1);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        transport.Send(data2);
        transport.Send(data3);
        Task<bool> fourth = Task.Run(() =>
        {
            transport.Send(data4);
            return true;
        });
        await TestWait.UntilAsync(() => transport.OutboundBackpressureEvents == 1, 5000, "fourth data datagram waits at the soft limit");
        Assert.False(fourth.IsCompleted);
        Assert.Equal(3, transport.OutboundQueuedDatagrams);
        transport.Send(report);
        Assert.Equal(4, transport.OutboundQueuedDatagrams);
        Assert.True(transport.OutboundPeakQueuedDatagrams <= 4);
        release.SetResult();
        await fourth.WaitAsync(TimeSpan.FromSeconds(5));
        await TestWait.UntilAsync(() => transport.OutboundSentDatagrams == 5 && transport.OutboundQueuedDatagrams == 0, 5000, "all sent");
        Assert.Equal(new[] { data1, report, data2, data3, data4 }, sent.ToArray());
        Assert.Equal(4, transport.OutboundPeakQueuedDatagrams);
        Assert.Equal(1, transport.OutboundBackpressureEvents);
    }

    [Fact]
    public async Task Blocked_session_does_not_delay_another_session()
    {
        var blockedEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var blockedRelease = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using StreamCoreSessionDatagramTransport blocked = Create(send: async (_, cancellationToken) =>
        {
            blockedEntered.TrySetResult();
            await blockedRelease.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        });
        await using StreamCoreSessionDatagramTransport healthy = Create();
        blocked.Send([1, 2, 3]);
        await blockedEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        healthy.Send([4, 5, 6]);
        await TestWait.UntilAsync(() => healthy.OutboundSentDatagrams == 1 && healthy.OutboundQueuedDatagrams == 0, 5000, "healthy session sends while peer sender is blocked");
        Assert.Equal(0, blocked.OutboundSentDatagrams);
        Assert.Equal(1, blocked.OutboundQueuedDatagrams);
        blockedRelease.SetResult();
        await TestWait.UntilAsync(() => blocked.OutboundSentDatagrams == 1, 5000, "blocked session drains after release");
        Assert.Equal(1, healthy.OutboundSentDatagrams);
        Assert.Equal(0, blocked.OutboundSendFailures);
        Assert.Equal(0, healthy.OutboundSendFailures);
    }

    [Fact]
    public async Task SendAsync_cancellation_while_waiting_for_capacity_does_not_enqueue()
    {
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sent = new ConcurrentQueue<byte[]>();
        int gate = 1;
        var counters = new StreamCoreUdpCounters();
        await using StreamCoreSessionDatagramTransport transport = Create(maxOutboundDatagrams: 1, maxOutboundBytes: 1024, counters: counters, send: async (datagram, cancellationToken) =>
        {
            if (Interlocked.Exchange(ref gate, 0) == 1)
            {
                entered.TrySetResult();
                await release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            sent.Enqueue(datagram.ToArray());
        });
        transport.Send([1]);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await transport.SendAsync(new byte[] { 2 }, cts.Token));
        Assert.Equal(1, transport.OutboundRejectedCanceled);
        Assert.Equal(1, transport.OutboundBackpressureEvents);
        Assert.Equal(1, counters.OutboundRejectedCanceledDatagrams);
        Assert.Equal(1, counters.OutboundBackpressureEvents);
        Assert.Equal(1, transport.OutboundQueuedDatagrams);
        release.SetResult();
        await TestWait.UntilAsync(() => transport.OutboundSentDatagrams == 1 && transport.OutboundQueuedDatagrams == 0, 5000, "first delivered");
        await transport.SendAsync(new byte[] { 3 }, CancellationToken.None);
        Assert.Equal(2, transport.OutboundSentDatagrams);
        Assert.Equal(2, transport.OutboundEnqueuedDatagrams);
        Assert.Equal(new byte[] { 1 }, Assert.Single(sent, item => item.Length == 1 && item[0] == 1));
        Assert.Contains(sent, item => item.SequenceEqual(new byte[] { 3 }));
    }

    [Fact]
    public async Task Concurrent_sync_sends_respect_queue_bound_and_deliver_all()
    {
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var delivered = new ConcurrentQueue<byte[]>();
        int gate = 1;
        await using StreamCoreSessionDatagramTransport transport = Create(maxOutboundDatagrams: 4, maxOutboundBytes: 4096, send: async (datagram, cancellationToken) =>
        {
            if (Interlocked.Exchange(ref gate, 0) == 1)
            {
                entered.TrySetResult();
                await release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            delivered.Enqueue(datagram.ToArray());
        });
        transport.Send([0]);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        const int total = 12;
        Task[] senders = new Task[total];
        for (int i = 0; i < total; i++)
        {
            int id = i + 1;
            senders[i] = Task.Run(() => transport.Send(new byte[] { (byte)id, 1, 2, 3 }));
        }
        await TestWait.UntilAsync(() => transport.OutboundBackpressureEvents >= 1, 5000, "senders wait for capacity");
        await Task.Delay(100);
        Assert.Equal(3, transport.OutboundQueuedDatagrams);
        Assert.True(transport.OutboundPeakQueuedDatagrams <= 3);
        release.SetResult();
        await Task.WhenAll(senders).WaitAsync(TimeSpan.FromSeconds(10));
        await TestWait.UntilAsync(() => transport.OutboundSentDatagrams == total + 1 && transport.OutboundQueuedDatagrams == 0, 5000, "all senders drain");
        Assert.Equal(total + 1, delivered.Count);
        Assert.Equal(0, transport.OutboundSendFailures);
        Assert.Equal(0, transport.OutboundDiscardedAfterClose);
        Assert.True(transport.OutboundBackpressureEvents >= 1);
        Assert.Equal(transport.OutboundEnqueuedDatagrams, transport.OutboundSentDatagrams + transport.OutboundSendFailures + transport.OutboundDiscardedAfterClose);
    }

    [Fact]
    public async Task Close_discards_queued_and_in_flight_datagrams_and_unblocks_waiters()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var counters = new StreamCoreUdpCounters();
        await using StreamCoreSessionDatagramTransport transport = Create(maxOutboundDatagrams: 4, maxOutboundBytes: 4096, counters: counters, send: async (_, cancellationToken) =>
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
        });
        byte[] data1 = [1, 1, 1];
        byte[] data2 = [2, 2, 2];
        byte[] data3 = [3, 3, 3];
        byte[] data4 = [4, 4, 4];
        transport.Send(data1);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        transport.Send(data2);
        transport.Send(data3);
        Task waiting = Task.Run(() => transport.Send(data4));
        await TestWait.UntilAsync(() => transport.OutboundBackpressureEvents == 1, 5000, "fourth Send blocks at soft limit");
        Assert.False(waiting.IsCompleted);
        await transport.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => waiting.WaitAsync(TimeSpan.FromSeconds(5)));
        await TestWait.UntilAsync(() => transport.OutboundQueuedDatagrams == 0 && transport.OutboundDiscardedAfterClose == 3, 5000, "queued and in-flight datagrams discarded");
        Assert.Equal(3, transport.OutboundDiscardedAfterClose);
        Assert.Equal(9, transport.OutboundDiscardedAfterCloseBytes);
        Assert.Equal(3, counters.OutboundDiscardedClosedDatagrams);
        Assert.Equal(9, counters.OutboundDiscardedClosedBytes);
        Assert.Equal(0, transport.OutboundSentDatagrams);
        Assert.Equal(0, transport.OutboundQueuedBytes);
        Assert.Throws<ObjectDisposedException>(() => transport.Send([9]));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => transport.SendAsync(new byte[] { 9 }, CancellationToken.None).AsTask());
        await transport.DisposeAsync();
        Assert.Equal(3, transport.OutboundDiscardedAfterClose);
        Assert.Equal(3, transport.OutboundEnqueuedDatagrams);
    }

    [Fact]
    public async Task Send_failures_are_counted_and_pump_continues()
    {
        var sent = new ConcurrentQueue<byte[]>();
        int calls = 0;
        await using StreamCoreSessionDatagramTransport transport = Create(send: (datagram, _) =>
        {
            if (Interlocked.Increment(ref calls) == 1) throw new InvalidOperationException("boom");
            sent.Enqueue(datagram.ToArray());
            return ValueTask.CompletedTask;
        });
        transport.Send([1]);
        await TestWait.UntilAsync(() => transport.OutboundSendFailures == 1 && transport.OutboundQueuedDatagrams == 0, 5000, "first send failure counted");
        transport.Send([2]);
        await TestWait.UntilAsync(() => transport.OutboundSentDatagrams == 1 && transport.OutboundQueuedDatagrams == 0, 5000, "pump continues after failure");
        Assert.Equal(new byte[] { 2 }, Assert.Single(sent));
        Assert.Equal(2, transport.OutboundEnqueuedDatagrams);
        Assert.Equal(1, transport.OutboundSendFailures);
        Assert.Equal(0, transport.OutboundDiscardedAfterClose);
        Assert.Equal(transport.OutboundEnqueuedDatagrams, transport.OutboundSentDatagrams + transport.OutboundSendFailures + transport.OutboundDiscardedAfterClose);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    public void Control_datagram_classification_recognizes_both_wire_versions(byte version)
    {
        int header = version == 3 ? StreamCoreWire.CompactHeaderBytes : StreamCoreWire.HeaderBytes;
        static byte[] Frame(int headerBytes, byte wireVersion, StreamCorePacketKind kind)
        {
            byte[] bytes = new byte[headerBytes];
            bytes[0] = (byte)'T';
            bytes[1] = (byte)'S';
            bytes[2] = wireVersion;
            bytes[3] = (byte)kind;
            return bytes;
        }
        foreach (StreamCorePacketKind kind in new[] { StreamCorePacketKind.Report, StreamCorePacketKind.End, StreamCorePacketKind.KeepAlive })
            Assert.True(StreamCoreSessionDatagramTransport.IsControlDatagram(Frame(header, version, kind)), $"{kind} v{version} must be control");
        foreach (StreamCorePacketKind kind in new[] { StreamCorePacketKind.Data, StreamCorePacketKind.Parity, StreamCorePacketKind.RepairData })
            Assert.False(StreamCoreSessionDatagramTransport.IsControlDatagram(Frame(header, version, kind)), $"{kind} v{version} must be data");
        Assert.False(StreamCoreSessionDatagramTransport.IsControlDatagram(Frame(header, version, StreamCorePacketKind.Report).AsSpan(0, header - 1)));
        Assert.False(StreamCoreSessionDatagramTransport.IsControlDatagram([(byte)'T', (byte)'S', 9, (byte)StreamCorePacketKind.Report, 0, 0, 0, 0]));
    }
}
