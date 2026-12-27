using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

/// <summary>Deterministic FIFO batching, background handoff, accounting, and connection integration.</summary>
public sealed class StreamPacketBatchDispatcherTests
{
    private sealed class ManualBatchSender : IStreamPacketBatchSender
    {
        private readonly object _gate = new();
        private readonly List<StreamPacketBatch> _batches = new();
        private readonly List<TaskCompletionSource> _pending = new();
        private readonly List<(int Count, TaskCompletionSource Signal)> _waiters = new();

        public int BatchCount { get { lock (_gate) return _batches.Count; } }

        public StreamPacketBatch GetBatch(int index) { lock (_gate) return _batches[index]; }

        public ValueTask SendBatchAsync(StreamPacketBatch batch)
        {
            TaskCompletionSource pending = new(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_gate)
            {
                _batches.Add(batch);
                _pending.Add(pending);
                for (int i = _waiters.Count - 1; i >= 0; i--)
                {
                    if (_batches.Count < _waiters[i].Count) continue;
                    TaskCompletionSource waiter = _waiters[i].Signal;
                    _waiters.RemoveAt(i);
                    waiter.TrySetResult();
                }
            }
            return new ValueTask(pending.Task);
        }

        public Task WaitForCallsAsync(int count)
        {
            Task wait;
            lock (_gate)
            {
                if (_batches.Count >= count) return Task.CompletedTask;
                TaskCompletionSource signal = new(TaskCreationOptions.RunContinuationsAsynchronously);
                _waiters.Add((count, signal));
                wait = signal.Task;
            }
            return wait.WaitAsync(TimeSpan.FromSeconds(5));
        }

        public bool CompleteNext()
        {
            TaskCompletionSource? next;
            lock (_gate)
            {
                if (_pending.Count == 0) return false;
                next = _pending[0];
                _pending.RemoveAt(0);
            }
            return next.TrySetResult();
        }
    }

    private sealed class RecordingSyncSender : IStreamPacketBatchSender
    {
        private readonly object _gate = new();
        private readonly List<StreamPacketBatch> _batches = new();

        public List<StreamPacketBatch> Snapshot()
        {
            lock (_gate) return _batches.ToList();
        }

        public ValueTask SendBatchAsync(StreamPacketBatch batch)
        {
            lock (_gate) _batches.Add(batch);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FailingOnceSender : IStreamPacketBatchSender
    {
        private readonly object _gate = new();
        private int _calls;
        public readonly List<StreamPacketBatch> Batches = new();

        public ValueTask SendBatchAsync(StreamPacketBatch batch)
        {
            lock (_gate)
            {
                _calls++;
                Batches.Add(batch);
                if (_calls == 1) throw new InvalidOperationException("boom");
            }
            return ValueTask.CompletedTask;
        }
    }

    [Fact]
    public void CreateBatchesPreservesPathRunsFillerFlagsAndSplitsAtSixtyFour()
    {
        List<StreamPacketBatchItem> items = new();
        List<bool> expectedFillers = new();
        long expectedBytes = 0;
        for (int i = 0; i < 70; i++)
        {
            int length = (i % 7) + 1;
            bool filler = i % 3 == 0;
            items.Add(new StreamPacketBatchItem(0, new byte[length], filler));
            expectedFillers.Add(filler);
            expectedBytes += length;
        }
        items.Add(new StreamPacketBatchItem(1, new byte[9]));
        items.Add(new StreamPacketBatchItem(1, new byte[2], Filler: true));
        expectedFillers.Add(false);
        expectedFillers.Add(true);
        expectedBytes += 11;
        items.Add(new StreamPacketBatchItem(0, new byte[3]));
        expectedFillers.Add(false);
        expectedBytes += 3;

        IReadOnlyList<StreamPacketBatch> batches = StreamPacketBatchDispatcher.CreateBatches(items);
        Assert.Equal(new[] { 64, 6, 2, 1 }, batches.Select(batch => batch.Count));
        Assert.Equal(new byte[] { 0, 0, 1, 0 }, batches.Select(batch => batch.PathId));
        Assert.Equal(expectedFillers, batches.SelectMany(batch => batch.Filler));
        Assert.Equal(expectedBytes, batches.Sum(batch => batch.TotalBytes));
        for (int i = 0; i < items.Count; i++)
            Assert.Equal(items[i].Bytes.Length, batches.SelectMany(batch => batch.Packets).ElementAt(i).Length);
    }

    [Fact]
    public async Task IdleLoneBatchStartsInlineThenFurtherBatchesHandOffToFifoWorker()
    {
        ManualBatchSender sender = new();
        StreamPacketBatchDispatcher dispatcher = new(sender, maximumInFlightBatches: 2);
        Assert.Equal(2, dispatcher.MaximumInFlightBatches);
        dispatcher.Dispatch(new[] { new StreamPacketBatchItem(0, new byte[] { 1 }) });
        Assert.Equal(1, sender.BatchCount);
        StreamPacketBatchStatistics started = dispatcher.GetStatistics();
        Assert.Equal(1, started.BatchesHanded);
        Assert.Equal(1, started.PacketsHanded);
        Assert.Equal(1, started.OutstandingBatches);
        Assert.Equal(0, started.QueuedBatches);
        Assert.Equal(1, started.BytesHanded);
        Task drain = dispatcher.DrainAsync();
        Assert.False(drain.IsCompleted);

        dispatcher.Dispatch(new[]
        {
            new StreamPacketBatchItem(0, new byte[] { 2 }),
            new StreamPacketBatchItem(0, new byte[] { 3, 4 }, Filler: true),
        });
        await sender.WaitForCallsAsync(2);
        StreamPacketBatch second = sender.GetBatch(1);
        Assert.Equal(0, second.PathId);
        Assert.Equal(new byte[] { 2 }, second.Packets[0].ToArray());
        Assert.Equal(new byte[] { 3, 4 }, second.Packets[1].ToArray());
        Assert.Equal(new[] { false, true }, second.Filler);
        StreamPacketBatchStatistics outstanding = dispatcher.GetStatistics();
        Assert.Equal(2, outstanding.BatchesHanded);
        Assert.Equal(3, outstanding.PacketsHanded);
        Assert.Equal(2, outstanding.OutstandingBatches);
        Assert.Equal(4, outstanding.OutstandingBytes);
        Assert.Equal(0, outstanding.QueuedBatches);
        Assert.True(sender.CompleteNext());
        Assert.True(sender.CompleteNext());
        await drain.WaitAsync(TimeSpan.FromSeconds(5));
        StreamPacketBatchStatistics done = dispatcher.GetStatistics();
        Assert.Equal(2, done.BatchesCompleted);
        Assert.Equal(0, done.OutstandingBatches);
        Assert.Equal(0, done.QueuedBatches);
        Assert.True(dispatcher.IsIdle);
    }

    [Fact]
    public async Task MultiBatchDispatchQueuesWithoutBlockingAndWorkerSendsOneBatchAtATime()
    {
        ManualBatchSender sender = new();
        StreamPacketBatchDispatcher dispatcher = new(sender, maximumInFlightBatches: 3);
        List<StreamPacketBatchItem> items = new();
        for (int i = 0; i < 65; i++) items.Add(new StreamPacketBatchItem(2, new byte[] { (byte)i }));
        dispatcher.Dispatch(items);
        StreamPacketBatchStatistics handed = dispatcher.GetStatistics();
        Assert.Equal(2, handed.BatchesHanded);
        Assert.Equal(65, handed.PacketsHanded);
        Assert.Equal(65, handed.BytesHanded);
        Assert.Equal(2, handed.OutstandingBatches);
        Task drain = dispatcher.DrainAsync();
        await sender.WaitForCallsAsync(1);
        StreamPacketBatch first = sender.GetBatch(0);
        Assert.Equal(64, first.Count);
        Assert.Equal((byte)2, first.PathId);
        Assert.Equal(1, sender.BatchCount); // the worker waits for this batch instead of sending both concurrently
        Assert.Equal(1, dispatcher.GetStatistics().OutstandingBatches - dispatcher.GetStatistics().QueuedBatches);
        Assert.True(sender.CompleteNext());
        await sender.WaitForCallsAsync(2);
        Assert.Equal(1, sender.GetBatch(1).Count);
        Assert.True(sender.CompleteNext());
        await drain.WaitAsync(TimeSpan.FromSeconds(5));
        StreamPacketBatchStatistics done = dispatcher.GetStatistics();
        Assert.Equal(2, done.BatchesCompleted);
        Assert.Equal(0, done.BatchesFailed);
        Assert.Equal(0, done.OutstandingBatches);
    }

    [Fact]
    public async Task TransportFaultCountsFailedBatchAndLaterWorkerBatchesStillComplete()
    {
        FailingOnceSender sender = new();
        StreamPacketBatchDispatcher dispatcher = new(sender);
        List<StreamPacketBatchItem> items = new();
        for (int i = 0; i < 65; i++) items.Add(new StreamPacketBatchItem(0, new byte[] { 1, 2 }));
        dispatcher.Dispatch(items);
        await dispatcher.DrainAsync().WaitAsync(TimeSpan.FromSeconds(5));
        StreamPacketBatchStatistics stats = dispatcher.GetStatistics();
        Assert.Equal(2, stats.BatchesHanded);
        Assert.Equal(1, stats.BatchesFailed);
        Assert.Equal(1, stats.BatchesCompleted);
        Assert.Equal(64, stats.PacketsFailed);
        Assert.Equal(128, stats.BytesFailed);
        Assert.Equal(65, stats.PacketsHanded);
        Assert.Equal(0, stats.OutstandingBatches);
        Assert.Contains("boom", dispatcher.LastError);
        Assert.Equal(2, sender.Batches.Count);
        Assert.Equal(64, sender.Batches[0].Count);
        Assert.Equal(1, sender.Batches[1].Count);
    }

    [Fact]
    public async Task ConnectionRoutesBuiltPacketsThroughBatchSenderWithoutCallingFallbackSend()
    {
        RecordingSyncSender sender = new();
        long now = 0;
        StreamConnection connection = new(new StreamConnectionOptions
        {
            NowMilliseconds = () => now,
            BatchSender = sender,
            MaxPacketCopies = 0,
        }, _ => throw new InvalidOperationException("fallback send must be idle when a batch sender is configured"));
        StreamChannel channel = connection.Open("batch");
        byte[] payload = new byte[4096];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 7 + 1);
        await channel.WriteAsync(payload);
        StreamPacketBatchStatistics stats = connection.PacketBatchStatistics;
        Assert.True(stats.BatchesHanded >= 1);
        Assert.Equal(stats.BatchesHanded, stats.BatchesCompleted);
        Assert.Equal(0, stats.BatchesFailed);
        Assert.Equal(0, stats.OutstandingBatches);
        Assert.True(stats.PacketsHanded >= 2);
        await connection.DrainPacketBatchesAsync().WaitAsync(TimeSpan.FromSeconds(5));
        List<StreamPacketBatch> batches = sender.Snapshot();
        Assert.Equal(stats.BatchesHanded, batches.Count);
        Assert.All(batches, batch => Assert.Equal((byte)0, batch.PathId));
        Assert.Equal(stats.PacketsHanded, batches.Sum(batch => batch.Count));
        Assert.Equal(stats.BytesHanded, batches.Sum(batch => batch.TotalBytes));
        Assert.All(batches, batch => Assert.InRange(batch.Count, 1, StreamPacketBatchDispatcher.MaximumBatchPackets));
        List<byte[]> packets = batches.SelectMany(batch => batch.Packets).Select(packet => packet.ToArray()).ToList();
        Assert.All(packets, packet => Assert.True(packet.Length > 0));
    }
}
