using System.Buffers;
using System.Threading.Tasks.Sources;

namespace TsubasaSharp.QuicStreams;

/// <summary>
/// Bounded single-reader best-effort datagram queue backed by pooled byte arrays. Enqueue copies the payload into a
/// pooled buffer and drops the oldest queued datagram when full. A waiting receive is completed directly by the next
/// enqueue through a reusable <see cref="ManualResetValueTaskSourceCore{TResult}"/> so the hot path allocates no
/// per-datagram task, semaphore node or byte array. Payloads stay valid until returned or until the next receive.
/// </summary>
internal sealed class UdpDatagramQueue : IValueTaskSource<(byte[] Buffer, int Length)?>
{
    private readonly int _capacity;
    private readonly object _gate = new();
    private readonly byte[]?[] _buffers;
    private readonly int[] _lengths;
    private ManualResetValueTaskSourceCore<(byte[] Buffer, int Length)?> _waitSource = new() { RunContinuationsAsynchronously = true };
    private CancellationTokenRegistration _registration;
    private CancellationToken _registeredToken;
    private CancellationToken _waitToken;
    private int _head;
    private int _tail;
    private int _count;
    private bool _completed;
    private bool _waitPending;
    private bool _hasRegistration;
    private long _dropped;

    internal UdpDatagramQueue(int capacity)
    {
        if (capacity < 1) throw new ArgumentOutOfRangeException(nameof(capacity));
        _capacity = capacity;
        _buffers = new byte[]?[capacity];
        _lengths = new int[capacity];
    }

    /// <summary>Number of queued datagrams replaced because the bounded queue was full.</summary>
    internal long Dropped => Volatile.Read(ref _dropped);

    internal bool TryEnqueue(ReadOnlySpan<byte> payload) => TryEnqueue(payload, out _);

    /// <summary>Copies a payload into the ring; returns false once the queue is completed.</summary>
    internal bool TryEnqueue(ReadOnlySpan<byte> payload, out bool droppedOldest)
    {
        droppedOldest = false;
        byte[] rented = ArrayPool<byte>.Shared.Rent(Math.Max(1, payload.Length));
        payload.CopyTo(rented);
        byte[]? dropped = null;
        bool enqueued;
        bool completeWaiter = false;
        (byte[] Buffer, int Length)? waiterItem = null;
        lock (_gate)
        {
            if (_completed)
            {
                dropped = rented;
                enqueued = false;
            }
            else if (_waitPending)
            {
                _waitPending = false;
                waiterItem = (rented, payload.Length);
                completeWaiter = true;
                enqueued = true;
            }
            else
            {
                if (_count == _capacity)
                {
                    dropped = _buffers[_head];
                    _buffers[_head] = null;
                    _head = (_head + 1) % _capacity;
                    _count--;
                    Interlocked.Increment(ref _dropped);
                    droppedOldest = true;
                }

                _buffers[_tail] = rented;
                _lengths[_tail] = payload.Length;
                _tail = (_tail + 1) % _capacity;
                _count++;
                enqueued = true;
            }
        }

        if (dropped is not null)
            ArrayPool<byte>.Shared.Return(dropped);
        if (completeWaiter)
            _waitSource.SetResult(waiterItem);
        return enqueued;
    }

    /// <summary>Returns a queued datagram immediately, or waits through a reusable value-task source until enqueued/canceled/completed.</summary>
    internal ValueTask<(byte[] Buffer, int Length)?> ReceiveAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        CancellationTokenRegistration previousRegistration = default;
        bool unregisterPrevious = false;
        ValueTask<(byte[] Buffer, int Length)?> result;
        lock (_gate)
        {
            if (_count > 0)
            {
                return new ValueTask<(byte[] Buffer, int Length)?>(PopLocked());
            }
            if (_completed)
            {
                return new ValueTask<(byte[] Buffer, int Length)?>(((byte[] Buffer, int Length)?)null);
            }
            if (_waitPending)
                throw new InvalidOperationException("Only one receive may wait on a datagram queue.");

            _waitSource.Reset();
            _waitPending = true;
            _waitToken = cancellationToken;
            short version = _waitSource.Version;
            if (cancellationToken.CanBeCanceled && (!_hasRegistration || _registeredToken != cancellationToken))
            {
                if (_hasRegistration)
                {
                    previousRegistration = _registration;
                    unregisterPrevious = true;
                    _registration = default;
                    _hasRegistration = false;
                }
                _registeredToken = cancellationToken;
                _registration = cancellationToken.Register(static state => ((UdpDatagramQueue)state!).OnCanceled(), this);
                _hasRegistration = true;
            }
            result = new ValueTask<(byte[] Buffer, int Length)?>(this, version);
        }
        // Unregister outside the lock: a cancellation callback may be waiting to acquire it.
        if (unregisterPrevious) previousRegistration.Unregister();
        return result;
    }

    private (byte[] Buffer, int Length) PopLocked()
    {
        byte[] buffer = _buffers[_head]!;
        int length = _lengths[_head];
        _buffers[_head] = null;
        _head = (_head + 1) % _capacity;
        _count--;
        return (buffer, length);
    }

    private void OnCanceled()
    {
        bool complete = false;
        OperationCanceledException? exception = null;
        lock (_gate)
        {
            if (_waitPending && _waitToken.IsCancellationRequested)
            {
                _waitPending = false;
                exception = new OperationCanceledException(_waitToken);
                complete = true;
            }
        }
        if (complete) _waitSource.SetException(exception!);
    }

    /// <summary>Prevents future enqueues and wakes a blocked reader with null; already queued datagrams remain drainable.</summary>
    internal void Complete()
    {
        bool wake = false;
        CancellationTokenRegistration registration = default;
        bool hasRegistration = false;
        lock (_gate)
        {
            if (_completed) return;
            _completed = true;
            if (_waitPending)
            {
                _waitPending = false;
                wake = true;
            }
            if (_hasRegistration)
            {
                registration = _registration;
                _registration = default;
                _hasRegistration = false;
                hasRegistration = true;
            }
        }
        if (wake) _waitSource.SetResult(((byte[] Buffer, int Length)?)null);
        if (hasRegistration) registration.Unregister();
    }

    /// <summary>Completes the queue, wakes a waiter and returns every still-queued pooled buffer.</summary>
    internal void CompleteAndDrain()
    {
        Complete();
        while (true)
        {
            byte[]? buffer = null;
            lock (_gate)
            {
                if (_count > 0)
                    buffer = PopLocked().Buffer;
            }
            if (buffer is null) return;
            Return(buffer);
        }
    }

    internal static void Return(byte[] buffer) => ArrayPool<byte>.Shared.Return(buffer);

    (byte[] Buffer, int Length)? IValueTaskSource<(byte[] Buffer, int Length)?>.GetResult(short token) => _waitSource.GetResult(token);
    ValueTaskSourceStatus IValueTaskSource<(byte[] Buffer, int Length)?>.GetStatus(short token) => _waitSource.GetStatus(token);
    void IValueTaskSource<(byte[] Buffer, int Length)?>.OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags) =>
        _waitSource.OnCompleted(continuation, state, token, flags);
}
