namespace Lingran.FastTcp.Datagram;

/// <summary>
/// Bounded single-consumer datagram queue with drop-oldest admission and byte accounting. Producers never block;
/// a full queue evicts the oldest datagram and counts the drop so the newest traffic survives without stalling
/// other flows or the shared device pump.
/// </summary>
internal sealed class FastTcpDatagramQueue
{
    private readonly object _gate = new();
    private readonly Queue<byte[]> _items = new();
    private readonly int _capacity;
    private readonly long _maxBytes;
    private long _bytes;
    private long _dropped;
    private bool _completed;
    private TaskCompletionSource? _waiter;

    internal FastTcpDatagramQueue(int capacity, long maxBytes)
    {
        if (capacity < 1) throw new ArgumentOutOfRangeException(nameof(capacity));
        if (maxBytes < 1) throw new ArgumentOutOfRangeException(nameof(maxBytes));
        _capacity = capacity;
        _maxBytes = maxBytes;
    }

    internal long Dropped => Interlocked.Read(ref _dropped);
    internal int Count { get { lock (_gate) return _items.Count; } }

    internal bool TryEnqueue(byte[] item)
    {
        TaskCompletionSource? waiter = null;
        lock (_gate)
        {
            if (_completed) return false;
            if (item.Length > _maxBytes)
            {
                Interlocked.Increment(ref _dropped);
                return false;
            }
            while (_items.Count > 0 && (_items.Count >= _capacity || _bytes + item.Length > _maxBytes))
            {
                byte[] evicted = _items.Dequeue();
                _bytes -= evicted.Length;
                Interlocked.Increment(ref _dropped);
            }
            if (_items.Count >= _capacity || _bytes + item.Length > _maxBytes)
            {
                Interlocked.Increment(ref _dropped);
                return false;
            }
            _items.Enqueue(item);
            _bytes += item.Length;
            waiter = _waiter;
            _waiter = null;
        }
        waiter?.TrySetResult();
        return true;
    }

    internal async ValueTask<byte[]?> DequeueAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Task waitTask;
            lock (_gate)
            {
                if (_items.Count > 0)
                {
                    byte[] item = _items.Dequeue();
                    _bytes -= item.Length;
                    return item;
                }
                if (_completed) return null;
                _waiter ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                waitTask = _waiter.Task;
            }
            await waitTask.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    internal void Complete()
    {
        TaskCompletionSource? waiter;
        lock (_gate)
        {
            if (_completed) return;
            _completed = true;
            waiter = _waiter;
            _waiter = null;
        }
        waiter?.TrySetResult();
    }
}

/// <summary>Fixed one-second window limiter used per session and per association.</summary>
internal sealed class FastTcpDatagramRateLimiter
{
    private readonly object _gate = new();
    private readonly int _limit;
    private long _windowStart;
    private int _count;

    internal FastTcpDatagramRateLimiter(int limitPerSecond)
    {
        if (limitPerSecond < 1) throw new ArgumentOutOfRangeException(nameof(limitPerSecond));
        _limit = limitPerSecond;
    }

    internal bool TryAcquire(long nowMilliseconds)
    {
        lock (_gate)
        {
            if (nowMilliseconds - _windowStart >= 1000)
            {
                _windowStart = nowMilliseconds;
                _count = 0;
            }
            if (_count >= _limit) return false;
            _count++;
            return true;
        }
    }
}
