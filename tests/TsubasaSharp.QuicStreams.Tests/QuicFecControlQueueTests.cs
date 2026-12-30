namespace TsubasaSharp.QuicStreams.Tests;

public sealed class QuicFecControlQueueTests
{
    private static async Task WaitForWaiterAsync(QuicFecControlQueue queue)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (queue.WaitingWaitersForTest == 0)
        {
            timeout.Token.ThrowIfCancellationRequested();
            await Task.Delay(1, timeout.Token);
        }
    }

    [Fact]
    public async Task Control_drain_waiter_survives_report_enqueued_during_last_write()
    {
        var queue = new QuicFecControlQueue();
        queue.Enqueue([1]);
        using var waitCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task waiter = queue.WaitDrainedAsync(waitCts.Token).AsTask();
        await WaitForWaiterAsync(queue);

        // The pump dequeues the last frame and starts its reliable stream write.
        byte[] first = queue.Dequeue();
        Assert.Equal([1], first);
        Assert.False(waiter.IsCompleted);

        // A periodic/credit REPORT arrives while the previous write is still in flight and
        // the queue is empty. The old implementation replaced the drain TCS without waking
        // this waiter; it then waited forever on the abandoned completion source.
        queue.Enqueue([2]);
        queue.CompleteWrite();
        Assert.False(waiter.IsCompleted);

        byte[] second = queue.Dequeue();
        Assert.Equal([2], second);
        queue.CompleteWrite();
        await waiter.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(queue.IsDrained);
        Assert.Equal(0, queue.WaitingWaitersForTest);
    }

    [Fact]
    public async Task Control_drain_accounts_for_active_producers_and_inflight_writes()
    {
        var queue = new QuicFecControlQueue();
        Assert.True(queue.TryBeginProduce());
        using var waitCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task waiter = queue.WaitDrainedAsync(waitCts.Token).AsTask();
        await WaitForWaiterAsync(queue);
        Assert.False(waiter.IsCompleted);

        queue.Enqueue([10]);
        queue.EndProduce();
        byte[] frame = queue.Dequeue();
        Assert.Equal([10], frame);
        Assert.False(waiter.IsCompleted);

        queue.CompleteWrite();
        await waiter.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(queue.IsDrained);
    }

    [Fact]
    public async Task Sealing_a_drained_queue_blocks_late_producers_until_the_final_fin()
    {
        var queue = new QuicFecControlQueue();
        queue.Enqueue([1]);
        byte[] first = queue.Dequeue();
        Assert.Equal([1], first);
        Assert.False(queue.TrySealDrained());
        queue.CompleteWrite();
        Assert.True(queue.TrySealDrained());
        Assert.False(queue.TryBeginProduce());
        Assert.False(queue.TrySealDrained());
        Assert.True(queue.IsDrained);

        var idle = new QuicFecControlQueue();
        Assert.True(idle.TryBeginProduce());
        Assert.False(idle.TrySealDrained());
        idle.EndProduce();
        Assert.True(idle.TrySealDrained());
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await idle.WaitDrainedAsync(timeout.Token);
    }

    [Fact]
    public async Task Control_drain_wait_cancels_without_leaking_a_waiter()
    {
        var queue = new QuicFecControlQueue();
        queue.Enqueue([7]);
        using var waitCts = new CancellationTokenSource();
        Task waiter = queue.WaitDrainedAsync(waitCts.Token).AsTask();
        await WaitForWaiterAsync(queue);
        waitCts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiter);
        Assert.Equal(0, queue.WaitingWaitersForTest);
        byte[] frame = queue.Dequeue();
        queue.CompleteWrite();
        Assert.True(queue.IsDrained);
        Assert.Equal([7], frame);
    }
}
