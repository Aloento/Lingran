namespace TsubasaSharp.MsQuic;

/// <summary>
/// A single-use reservation held until the wrapper's SendDatagramAsync task completes. Releasing
/// wakes the one shared allowance-change signal; it says nothing about peer receipt or ACK.
/// </summary>
internal sealed class MsQuicDatagramSendLease
{
    private readonly MsQuicDatagramSendBudget _budget;
    private int _released;
    internal long Bytes { get; }

    internal MsQuicDatagramSendLease(MsQuicDatagramSendBudget budget, long bytes)
    {
        _budget = budget;
        Bytes = bytes;
    }

    internal void Release()
    {
        if (Interlocked.Exchange(ref _released, 1) == 0) _budget.Release(Bytes);
    }
}

/// <summary>
/// Thread-safe bounded send budget for the experimental datagram path. A reservation is capacity,
/// not congestion credit: it becomes available again when the wrapper send task completes at the
/// native DATAGRAM_SEND_SENT state, which is below the peer ACK state.
/// </summary>
internal sealed class MsQuicDatagramSendBudget
{
    private readonly object _gate = new();
    private readonly long _windowBytes;
    private readonly int _maxOutstandingSends;
    private long _outstandingBytes;
    private int _outstandingSends;
    private bool _closed;
    private TaskCompletionSource _changed = NewSignal();

    internal MsQuicDatagramSendBudget(int windowBytes, int maxOutstandingSends)
    {
        if (windowBytes < MsQuicDatagramOptions.MinimumSendWindowBytes || windowBytes > MsQuicDatagramOptions.MaximumSendWindowBytes)
            throw new ArgumentOutOfRangeException(nameof(windowBytes));
        if (maxOutstandingSends is < 1 or > MsQuicDatagramOptions.MaximumOutstandingSends)
            throw new ArgumentOutOfRangeException(nameof(maxOutstandingSends));
        _windowBytes = windowBytes;
        _maxOutstandingSends = maxOutstandingSends;
    }

    internal int WindowBytes { get { lock (_gate) return checked((int)_windowBytes); } }
    internal int MaxOutstandingSends { get { lock (_gate) return _maxOutstandingSends; } }
    internal int OutstandingBytes { get { lock (_gate) return checked((int)_outstandingBytes); } }
    internal int OutstandingSends { get { lock (_gate) return _outstandingSends; } }
    internal bool IsClosed { get { lock (_gate) return _closed; } }

    internal int GetAllowanceBytes(int mps)
    {
        lock (_gate)
        {
            if (_closed || _outstandingSends >= _maxOutstandingSends) return 0;
            long remaining = _windowBytes - _outstandingBytes;
            if (remaining <= 0) return 0;
            return (int)Math.Min(mps, remaining);
        }
    }

    internal bool TryReserve(long bytes, out MsQuicDatagramSendLease? lease)
    {
        if (bytes <= 0 || bytes > _windowBytes) throw new ArgumentOutOfRangeException(nameof(bytes));
        lock (_gate)
        {
            if (_closed || _outstandingSends >= _maxOutstandingSends || _outstandingBytes + bytes > _windowBytes)
            {
                lease = null;
                return false;
            }
            _outstandingBytes += bytes;
            _outstandingSends++;
            lease = new MsQuicDatagramSendLease(this, bytes);
            return true;
        }
    }

    /// <summary>Waits until the budget can reserve <paramref name="bytes"/>, it closes, or cancellation is requested.</summary>
    internal async ValueTask WaitForCapacityAsync(long bytes, CancellationToken cancellationToken)
    {
        if (bytes <= 0 || bytes > _windowBytes) throw new ArgumentOutOfRangeException(nameof(bytes));
        cancellationToken.ThrowIfCancellationRequested();
        while (true)
        {
            Task changed;
            lock (_gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (_closed) return;
                if (_outstandingSends < _maxOutstandingSends && _outstandingBytes + bytes <= _windowBytes) return;
                changed = _changed.Task;
            }
            await changed.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    internal void Release(long bytes)
    {
        TaskCompletionSource signal;
        lock (_gate)
        {
            if (_outstandingSends > 0) _outstandingSends--;
            _outstandingBytes -= bytes;
            if (_outstandingBytes < 0) _outstandingBytes = 0;
            signal = SwapSignalLocked();
        }
        signal.TrySetResult();
    }

    internal void Close()
    {
        TaskCompletionSource signal;
        lock (_gate)
        {
            if (_closed) return;
            _closed = true;
            signal = SwapSignalLocked();
        }
        signal.TrySetResult();
    }

    // Capture the old shared task and replace it under the same lock that guards the capacity
    // condition. This prevents a lost wake between a waiter's check and its await.
    private TaskCompletionSource SwapSignalLocked()
    {
        TaskCompletionSource old = _changed;
        _changed = NewSignal();
        return old;
    }

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
}
