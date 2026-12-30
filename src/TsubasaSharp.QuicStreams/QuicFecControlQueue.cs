namespace TsubasaSharp.QuicStreams;

/// <summary>
/// Tracks reliable control-frame frames from producer entry through queued and in-flight writes.
/// The drain condition is evaluated and any wait is signaled under one gate, so a frame produced
/// while the previous write is in flight cannot strand a waiter on an obsolete completion source.
/// </summary>
internal sealed class QuicFecControlQueue
{
    private readonly object _gate = new();
    private readonly Queue<byte[]> _frames = new();
    private TaskCompletionSource _changed = NewCompletion();
    private int _producers;
    private int _writesInFlight;
    private int _waiters;
    private bool _sealed;

    private static TaskCompletionSource NewCompletion() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Number of queued frames that have not been dequeued by the write pump.</summary>
    public int Count
    {
        get { lock (_gate) return _frames.Count; }
    }

    /// <summary>True only when no producer is entering, no frame is queued and no write is in flight.</summary>
    public bool IsDrained
    {
        get { lock (_gate) return IsDrainedLocked(); }
    }

    /// <summary>Test/diagnostic count of waiters currently blocked in WaitDrainedAsync.</summary>
    public int WaitingWaitersForTest
    {
        get { lock (_gate) return _waiters; }
    }

    /// <summary>Marks a producer as active before it waits for a queue slot or enqueues a frame. Returns false once the queue is sealed for the final control FIN.</summary>
    public bool TryBeginProduce()
    {
        lock (_gate)
        {
            if (_sealed) return false;
            _producers++;
            SignalLocked();
            return true;
        }
    }

    /// <summary>Atomically seals control-frame production once the queue is drained so CompleteWrites cannot race a late frame.</summary>
    public bool TrySealDrained()
    {
        lock (_gate)
        {
            if (_sealed || !IsDrainedLocked()) return false;
            _sealed = true;
            SignalLocked();
            return true;
        }
    }

    /// <summary>Marks a producer as finished, including cancellation or failure before enqueue.</summary>
    public void EndProduce()
    {
        lock (_gate)
        {
            _producers--;
            SignalLocked();
        }
    }

    /// <summary>Enqueues an encoded control frame and wakes any drain waiter to recheck the queue.</summary>
    public void Enqueue(byte[] frame)
    {
        lock (_gate)
        {
            _frames.Enqueue(frame);
            SignalLocked();
        }
    }

    /// <summary>Removes the next frame and records that the pump is about to await its write.</summary>
    public byte[] Dequeue()
    {
        lock (_gate)
        {
            byte[] frame = _frames.Dequeue();
            _writesInFlight++;
            SignalLocked();
            return frame;
        }
    }

    /// <summary>Records that the in-flight reliable-stream write completed, successfully or not.</summary>
    public void CompleteWrite()
    {
        lock (_gate)
        {
            if (_writesInFlight > 0) _writesInFlight--;
            SignalLocked();
        }
    }

    /// <summary>Wakes drain waiters when the flow is cancelled or failed so they can observe cancellation.</summary>
    public void WakeWaiters()
    {
        lock (_gate) SignalLocked();
    }

    /// <summary>Waits until no producer is active, no frame is queued and no write is in flight.</summary>
    public async ValueTask WaitDrainedAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            Task signal;
            lock (_gate)
            {
                if (IsDrainedLocked()) return;
                signal = _changed.Task;
                _waiters++;
            }
            try
            {
                await signal.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                lock (_gate) _waiters--;
            }
        }
    }

    private bool IsDrainedLocked() => _frames.Count == 0 && _producers == 0 && _writesInFlight == 0;

    private void SignalLocked()
    {
        if (_waiters == 0) return;
        TaskCompletionSource previous = _changed;
        _changed = NewCompletion();
        previous.TrySetResult();
    }
}
