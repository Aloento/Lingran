namespace TsubasaSharp.UpstreamStreams;

/// <summary>One already built numbered packet or standalone report on its way to a path transport.</summary>
public readonly record struct StreamPacketBatchItem(byte PathId, ReadOnlyMemory<byte> Bytes, bool Filler = false);

/// <summary>An ordered batch of packets for one path. Filler tells the transport these are copies or control-only traffic.</summary>
public sealed record StreamPacketBatch(
    byte PathId,
    IReadOnlyList<ReadOnlyMemory<byte>> Packets,
    IReadOnlyList<bool> Filler)
{
    /// <summary>Number of packets in this batch.</summary>
    public int Count => Packets.Count;

    /// <summary>Total stream-layer wire bytes held by this batch.</summary>
    public long TotalBytes
    {
        get
        {
            long total = 0;
            for (int i = 0; i < Packets.Count; i++) total += Packets[i].Length;
            return total;
        }
    }
}

/// <summary>A transport-facing asynchronous batch sender. Calls for one dispatcher are delivered in FIFO order.</summary>
public interface IStreamPacketBatchSender
{
    /// <summary>Sends all packets in the batch. A failure is accounted by the dispatcher rather than thrown to the caller.</summary>
    ValueTask SendBatchAsync(StreamPacketBatch batch);
}

/// <summary>Counters for handed, completed, and failed batches; outstanding work includes both queued and sending batches.</summary>
public readonly record struct StreamPacketBatchStatistics(
    long BatchesHanded,
    long PacketsHanded,
    long BytesHanded,
    long BatchesCompleted,
    long BatchesFailed,
    long PacketsFailed,
    long BytesFailed,
    int OutstandingBatches,
    int QueuedBatches,
    int OutstandingPackets,
    long OutstandingBytes);

/// <summary>
/// Groups built stream packets by destination path (up to 64 per batch) and hands them to an
/// asynchronous sender. A lone batch while idle is started directly so a transport that completes
/// synchronously adds no scheduling hop. Once a send is outstanding, or a turn built several
/// batches, the remaining batches go to one FIFO worker while the caller can continue building.
/// At most maximumInFlightBatches handed batches may be unfinished; excess Dispatch calls wait
/// for a completion slot. Handoff counters include queued work, and transport faults are counted
/// as failed batch packets without blocking later batches or throwing back into packet building.
/// </summary>
public sealed class StreamPacketBatchDispatcher
{
    /// <summary>Maximum packets one transport batch may contain.</summary>
    public const int MaximumBatchPackets = 64;

    private readonly IStreamPacketBatchSender _sender;
    private readonly SemaphoreSlim _slots;
    private readonly int _maximumInFlightBatches;
    private readonly object _gate = new();
    private readonly List<StreamPacketBatch> _queue = new();
    private TaskCompletionSource? _idle;
    private bool _workerRunning;
    private long _batchesHanded;
    private long _packetsHanded;
    private long _bytesHanded;
    private long _batchesCompleted;
    private long _batchesFailed;
    private long _packetsFailed;
    private long _bytesFailed;
    private int _outstandingBatches;
    private int _outstandingPackets;
    private long _outstandingBytes;
    private string? _lastError;

    public StreamPacketBatchDispatcher(IStreamPacketBatchSender sender, int maximumInFlightBatches = 3)
    {
        ArgumentNullException.ThrowIfNull(sender);
        if (maximumInFlightBatches < 1)
            throw new ArgumentOutOfRangeException(nameof(maximumInFlightBatches), "at least one batch must be allowed in flight");
        _sender = sender;
        _maximumInFlightBatches = maximumInFlightBatches;
        _slots = new SemaphoreSlim(maximumInFlightBatches, maximumInFlightBatches);
    }

    /// <summary>Number of completion slots available for handed batches.</summary>
    public int MaximumInFlightBatches => _maximumInFlightBatches;

    /// <summary>Most recent transport error text, or null before any batch failed.</summary>
    public string? LastError
    {
        get { lock (_gate) return _lastError; }
    }

    /// <summary>True when no handed batch is queued or sending.</summary>
    public bool IsIdle
    {
        get { lock (_gate) return _outstandingBatches == 0; }
    }

    /// <summary>Groups consecutive packets of the same path into batches of at most 64, preserving order and filler flags.</summary>
    public static IReadOnlyList<StreamPacketBatch> CreateBatches(IReadOnlyList<StreamPacketBatchItem> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        List<StreamPacketBatch> batches = new();
        List<ReadOnlyMemory<byte>> packets = new();
        List<bool> fillers = new();
        byte path = 0;
        for (int i = 0; i < items.Count; i++)
        {
            StreamPacketBatchItem item = items[i];
            if (packets.Count == MaximumBatchPackets || (packets.Count > 0 && item.PathId != path))
            {
                batches.Add(new StreamPacketBatch(path, packets.ToArray(), fillers.ToArray()));
                packets.Clear();
                fillers.Clear();
            }
            if (packets.Count == 0) path = item.PathId;
            packets.Add(item.Bytes);
            fillers.Add(item.Filler);
        }
        if (packets.Count > 0)
            batches.Add(new StreamPacketBatch(path, packets.ToArray(), fillers.ToArray()));
        return batches;
    }

    /// <summary>Hands packets to the transport without waiting for asynchronous sends to complete.</summary>
    public void Dispatch(IReadOnlyList<StreamPacketBatchItem> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        if (items.Count == 0) return;
        IReadOnlyList<StreamPacketBatch> batches = CreateBatches(items);
        if (batches.Count == 0) return;
        if (batches.Count == 1)
        {
            StreamPacketBatch single = batches[0];
            _slots.Wait();
            bool direct = false;
            bool startWorker = false;
            lock (_gate)
            {
                if (_outstandingBatches == 0 && _queue.Count == 0 && !_workerRunning)
                {
                    RecordHandedLocked(single);
                    direct = true;
                }
                else
                {
                    RecordHandedLocked(single);
                    _queue.Add(single);
                    if (!_workerRunning)
                    {
                        _workerRunning = true;
                        startWorker = true;
                    }
                }
            }
            if (direct)
            {
                // Start directly on the caller's flow. RunBatchAsync catches synchronous
                // sender faults in its own completion path and never escapes here.
                _ = RunBatchAsync(single);
                return;
            }
            if (startWorker) _ = Task.Run(WorkerLoopAsync);
            return;
        }

        bool launch = false;
        for (int i = 0; i < batches.Count; i++)
        {
            StreamPacketBatch batch = batches[i];
            _slots.Wait();
            lock (_gate)
            {
                RecordHandedLocked(batch);
                _queue.Add(batch);
                if (!_workerRunning)
                {
                    _workerRunning = true;
                    launch = true;
                }
            }
            if (launch)
            {
                _ = Task.Run(WorkerLoopAsync);
                launch = false;
            }
        }
    }

    /// <summary>Completes when every handed batch, including queued ones, has succeeded or failed.</summary>
    public Task DrainAsync()
    {
        lock (_gate)
        {
            if (_outstandingBatches == 0) return Task.CompletedTask;
            _idle ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            return _idle.Task;
        }
    }

    /// <summary>Returns a consistent snapshot of queue and completion counters.</summary>
    public StreamPacketBatchStatistics GetStatistics()
    {
        lock (_gate)
        {
            return new StreamPacketBatchStatistics(
                _batchesHanded,
                _packetsHanded,
                _bytesHanded,
                _batchesCompleted,
                _batchesFailed,
                _packetsFailed,
                _bytesFailed,
                _outstandingBatches,
                _queue.Count,
                _outstandingPackets,
                _outstandingBytes);
        }
    }

    private void RecordHandedLocked(StreamPacketBatch batch)
    {
        long bytes = batch.TotalBytes;
        _batchesHanded++;
        _packetsHanded += batch.Count;
        _bytesHanded += bytes;
        _outstandingBatches++;
        _outstandingPackets += batch.Count;
        _outstandingBytes += bytes;
    }

    private async Task RunBatchAsync(StreamPacketBatch batch)
    {
        bool failed = false;
        long bytes = batch.TotalBytes;
        try
        {
            await _sender.SendBatchAsync(batch).ConfigureAwait(false);
        }
        catch (Exception error)
        {
            failed = true;
            lock (_gate) _lastError = error.GetType().Name + ": " + error.Message;
        }
        finally
        {
            lock (_gate)
            {
                _outstandingBatches--;
                _outstandingPackets -= batch.Count;
                _outstandingBytes -= bytes;
                if (failed)
                {
                    _batchesFailed++;
                    _packetsFailed += batch.Count;
                    _bytesFailed += bytes;
                }
                else
                {
                    _batchesCompleted++;
                }
                if (_outstandingBatches == 0 && _idle is not null)
                {
                    TaskCompletionSource idle = _idle;
                    _idle = null;
                    idle.TrySetResult();
                }
            }
            _slots.Release();
        }
    }

    private async Task WorkerLoopAsync()
    {
        while (true)
        {
            StreamPacketBatch batch;
            lock (_gate)
            {
                if (_queue.Count == 0)
                {
                    _workerRunning = false;
                    return;
                }
                batch = _queue[0];
                _queue.RemoveAt(0);
            }
            await RunBatchAsync(batch).ConfigureAwait(false);
        }
    }
}
