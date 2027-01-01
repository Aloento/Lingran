using System.Collections.Concurrent;
using System.Net;

namespace Lingran.StreamCore.Carrier.Tests;

public sealed class StreamCoreSessionDatagramTransportTests
{
    private static readonly IPEndPoint Remote = new(IPAddress.Parse("127.0.0.1"), 44444);

    private static StreamCoreSessionDatagramTransport Create(
        int maxDatagrams = 8,
        int maxBytes = 1024,
        List<byte[]>? sent = null,
        Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask>? send = null)
    {
        return new StreamCoreSessionDatagramTransport(Remote, maxDatagrams, maxBytes, async (datagram, cancellationToken) =>
        {
            if (send is not null)
            {
                await send(datagram, cancellationToken).ConfigureAwait(false);
                return;
            }
            sent?.Add(datagram.ToArray());
        });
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
    public void Send_uses_injected_synchronous_sender_and_not_the_async_path()
    {
        int asyncCalls = 0, syncCalls = 0;
        byte[] captured = [];
        StreamCoreSessionDatagramTransport transport = new(Remote, 2, 64,
            (_, _) => { asyncCalls++; return ValueTask.CompletedTask; },
            datagram => { syncCalls++; captured = datagram.ToArray(); });
        byte[] payload = [3, 1, 4, 1, 5];
        transport.Send(payload);
        Assert.Equal(1, syncCalls);
        Assert.Equal(0, asyncCalls);
        Assert.Equal(payload, captured);
    }

    [Fact]
    public async Task Send_without_injected_sync_sender_falls_back_to_async_delegate_and_throws_after_close()
    {
        var sent = new List<byte[]>();
        StreamCoreSessionDatagramTransport transport = Create(sent: sent);
        transport.Send([1, 2, 3]);
        Assert.Single(sent);
        Assert.Equal(new byte[] { 1, 2, 3 }, sent[0]);
        await transport.DisposeAsync();
        Assert.Throws<ObjectDisposedException>(() => transport.Send([4]));
        Assert.Single(sent);
    }

    [Fact]
    public async Task Send_surfaces_synchronous_sender_failures_directly()
    {
        await using var transport = new StreamCoreSessionDatagramTransport(Remote, 2, 64, (_, _) => ValueTask.CompletedTask, _ => throw new InvalidOperationException("sync-boom"));
        Assert.Throws<InvalidOperationException>(() => transport.Send([1]));
    }
}
