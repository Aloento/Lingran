using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Threading.Tasks.Sources;
using Lingran.Entry;

namespace Lingran.QuicStreams;

/// <summary>
/// Bounded single-reader best-effort datagram queue backed by pooled byte arrays. Enqueue copies the payload into a
/// pooled buffer and drops the oldest queued datagram when full, reusing that buffer for the replacement. Small
/// buffers are retained in a small per-queue cache to avoid cross-thread ArrayPool churn; larger buffers use the shared
/// pool directly. A waiting receive is completed directly by the next
/// enqueue through a reusable <see cref="ManualResetValueTaskSourceCore{TResult}"/> slot so the hot path allocates
/// no per-datagram task, semaphore node or byte array. The queue returns the previously delivered buffer on the next
/// receive or when drained, so payloads stay valid until the next receive call as the entry flow contract requires.
/// </summary>
internal sealed class UdpDatagramQueue
{
    private sealed class WaitSlot : IValueTaskSource<EntryDatagram?>
    {
        internal ManualResetValueTaskSourceCore<EntryDatagram?> Source = new() { RunContinuationsAsynchronously = true };
        internal int Busy;

        EntryDatagram? IValueTaskSource<EntryDatagram?>.GetResult(short token) => Source.GetResult(token);
        ValueTaskSourceStatus IValueTaskSource<EntryDatagram?>.GetStatus(short token) => Source.GetStatus(token);
        void IValueTaskSource<EntryDatagram?>.OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags) =>
            Source.OnCompleted(continuation, state, token, flags);
    }

    private readonly int _capacity;
    private readonly object _gate = new();
    private readonly byte[]?[] _buffers;
    private readonly int[] _lengths;
    private readonly List<byte[]> _freeBuffers = new();
    private readonly List<WaitSlot> _waitSlots = new();
    private WaitSlot? _waitSlot;
    private CancellationTokenRegistration _registration;
    private CancellationToken _registeredToken;
    private CancellationToken _waitToken;
    private int _head;
    private int _tail;
    private int _count;
    private bool _completed;
    private bool _waitPending;
    private bool _hasRegistration;
    private EntryDatagram? _delivered;
    private long _dropped;
    private const int MaxCachedBufferLength = 4096;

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
        int required = Math.Max(1, payload.Length);
        byte[]? returnToPool = null;
        bool enqueued;
        WaitSlot? waiterSlot = null;
        EntryDatagram? waiterItem = null;
        lock (_gate)
        {
            if (_completed)
            {
                enqueued = false;
            }
            else if (_waitPending)
            {
                byte[] buffer = AcquireBufferLocked(required);
                payload.CopyTo(buffer);
                _waitPending = false;
                waiterSlot = _waitSlot;
                _waitSlot = null;
                waiterItem = new EntryDatagram(new ReadOnlyMemory<byte>(buffer, 0, payload.Length));
                _delivered = waiterItem;
                enqueued = true;
            }
            else
            {
                byte[] buffer;
                if (_count == _capacity)
                {
                    byte[] oldest = _buffers[_head]!;
                    _buffers[_head] = null;
                    _head = (_head + 1) % _capacity;
                    _count--;
                    Interlocked.Increment(ref _dropped);
                    droppedOldest = true;
                    if (oldest.Length >= required)
                    {
                        buffer = oldest;
                    }
                    else
                    {
                        buffer = AcquireBufferLocked(required);
                        returnToPool = ReleaseBufferLocked(oldest);
                    }
                }
                else
                {
                    buffer = AcquireBufferLocked(required);
                }
                payload.CopyTo(buffer);
                _buffers[_tail] = buffer;
                _lengths[_tail] = payload.Length;
                _tail = (_tail + 1) % _capacity;
                _count++;
                enqueued = true;
            }
        }

        if (returnToPool is not null)
            ArrayPool<byte>.Shared.Return(returnToPool);
        if (waiterSlot is not null)
            CompleteSlot(waiterSlot, waiterItem, null);
        return enqueued;
    }

    // Must be called under _gate. Takes a fitting cached buffer if available, otherwise rents from the shared pool.
    private byte[] AcquireBufferLocked(int requiredLength)
    {
        for (int i = _freeBuffers.Count - 1; i >= 0; i--)
        {
            byte[] candidate = _freeBuffers[i];
            if (candidate.Length >= requiredLength)
            {
                _freeBuffers[i] = _freeBuffers[^1];
                _freeBuffers.RemoveAt(_freeBuffers.Count - 1);
                return candidate;
            }
        }
        return ArrayPool<byte>.Shared.Rent(requiredLength);
    }

    // Must be called under _gate. Returns an overflow buffer that the caller must return to the shared pool outside the lock.
    private byte[]? ReleaseBufferLocked(byte[] buffer)
    {
        if (buffer.Length <= MaxCachedBufferLength && _freeBuffers.Count < _capacity + 2)
        {
            _freeBuffers.Add(buffer);
            return null;
        }
        return buffer;
    }

    private static void CompleteSlot(WaitSlot slot, EntryDatagram? item, Exception? error)
    {
        try
        {
            if (error is null) slot.Source.SetResult(item);
            else slot.Source.SetException(error);
        }
        finally
        {
            Volatile.Write(ref slot.Busy, 0);
        }
    }

    /// <summary>Returns a queued datagram immediately, or waits through a reusable value-task source until enqueued/canceled/completed.</summary>
    internal ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken)
        => ReceiveCore(cancellationToken, allowInlineContinuation: false);

    /// <summary>Waits for a datagram; when <paramref name="allowInlineContinuation"/> is set, a delivered datagram may resume the caller on the producer thread.</summary>
    internal ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken, bool allowInlineContinuation)
        => ReceiveCore(cancellationToken, allowInlineContinuation);

    /// <summary>Non-waiting single-reader drain used to fill one Linux sendmmsg batch; returns false when no datagram is queued.</summary>
    internal bool TryReceiveOne(out EntryDatagram datagram)
    {
        byte[]? returnToPool = null;
        EntryDatagram? item = null;
        lock (_gate)
        {
            if (_waitPending)
            {
                datagram = default;
                return false;
            }
            if (_delivered is { } previous)
            {
                _delivered = null;
                if (TryGetBuffer(previous, out byte[]? previousBuffer))
                    returnToPool = ReleaseBufferLocked(previousBuffer);
            }
            if (_count > 0)
            {
                item = PopLocked();
                _delivered = item;
            }
        }
        if (returnToPool is not null) ArrayPool<byte>.Shared.Return(returnToPool);
        datagram = item.GetValueOrDefault();
        return item is not null;
    }

    private ValueTask<EntryDatagram?> ReceiveCore(CancellationToken cancellationToken, bool allowInlineContinuation)
    {
        cancellationToken.ThrowIfCancellationRequested();
        CancellationTokenRegistration previousRegistration = default;
        bool unregisterPrevious = false;
        byte[]? returnToPool = null;
        ValueTask<EntryDatagram?> result;
        lock (_gate)
        {
            if (_delivered is { } previous)
            {
                _delivered = null;
                if (TryGetBuffer(previous, out byte[]? previousBuffer))
                    returnToPool = ReleaseBufferLocked(previousBuffer);
            }
            if (_count > 0)
            {
                EntryDatagram item = PopLocked();
                _delivered = item;
                result = new ValueTask<EntryDatagram?>(item);
            }
            else if (_completed)
            {
                result = new ValueTask<EntryDatagram?>((EntryDatagram?)null);
            }
            else
            {
                if (_waitPending)
                    throw new InvalidOperationException("Only one receive may wait on a datagram queue.");

                WaitSlot? slot = null;
                for (int i = 0; i < _waitSlots.Count; i++)
                {
                    if (Volatile.Read(ref _waitSlots[i].Busy) == 0)
                    {
                        slot = _waitSlots[i];
                        break;
                    }
                }
                if (slot is null)
                {
                    slot = new WaitSlot();
                    _waitSlots.Add(slot);
                }
                Volatile.Write(ref slot.Busy, 1);
                slot.Source.RunContinuationsAsynchronously = !allowInlineContinuation;
                slot.Source.Reset();
                short version = slot.Source.Version;
                _waitPending = true;
                _waitSlot = slot;
                _waitToken = cancellationToken;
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
                result = new ValueTask<EntryDatagram?>(slot, version);
            }
        }
        if (returnToPool is not null) ArrayPool<byte>.Shared.Return(returnToPool);
        // Unregister outside the lock: a cancellation callback may be waiting to acquire it.
        if (unregisterPrevious) previousRegistration.Unregister();
        return result;
    }

    private EntryDatagram PopLocked()
    {
        byte[] buffer = _buffers[_head]!;
        int length = _lengths[_head];
        _buffers[_head] = null;
        _head = (_head + 1) % _capacity;
        _count--;
        return new EntryDatagram(new ReadOnlyMemory<byte>(buffer, 0, length));
    }

    private void OnCanceled()
    {
        WaitSlot? slot = null;
        OperationCanceledException? exception = null;
        lock (_gate)
        {
            if (_waitPending && _waitToken.IsCancellationRequested)
            {
                _waitPending = false;
                slot = _waitSlot;
                _waitSlot = null;
                exception = new OperationCanceledException(_waitToken);
            }
        }
        if (slot is not null)
        {
            slot.Source.RunContinuationsAsynchronously = true;
            CompleteSlot(slot, null, exception!);
        }
    }

    /// <summary>Prevents future enqueues and wakes a blocked reader with null; already queued datagrams remain drainable.</summary>
    internal void Complete()
    {
        WaitSlot? wakeSlot = null;
        CancellationTokenRegistration registration = default;
        bool hasRegistration = false;
        lock (_gate)
        {
            if (_completed) return;
            _completed = true;
            if (_waitPending)
            {
                _waitPending = false;
                wakeSlot = _waitSlot;
                _waitSlot = null;
            }
            if (_hasRegistration)
            {
                registration = _registration;
                _registration = default;
                _hasRegistration = false;
                hasRegistration = true;
            }
        }
        if (wakeSlot is not null)
        {
            wakeSlot.Source.RunContinuationsAsynchronously = true;
            CompleteSlot(wakeSlot, null, null);
        }
        if (hasRegistration) registration.Unregister();
    }

    /// <summary>Completes the queue, wakes a waiter and returns every still-queued pooled buffer.</summary>
    internal void CompleteAndDrain()
    {
        Complete();
        while (true)
        {
            EntryDatagram? item = null;
            lock (_gate)
            {
                if (_delivered is { } delivered)
                {
                    _delivered = null;
                    item = delivered;
                }
                else if (_count > 0)
                {
                    item = PopLocked();
                }
            }
            if (item is null)
            {
                List<byte[]>? freeBuffers = null;
                lock (_gate)
                {
                    if (_freeBuffers.Count > 0)
                    {
                        freeBuffers = new List<byte[]>(_freeBuffers);
                        _freeBuffers.Clear();
                    }
                }
                if (freeBuffers is not null)
                {
                    foreach (byte[] buffer in freeBuffers)
                        ArrayPool<byte>.Shared.Return(buffer);
                }
                return;
            }
            if (TryGetBuffer(item.Value, out byte[]? itemBuffer))
                ArrayPool<byte>.Shared.Return(itemBuffer);
        }
    }

    private static bool TryGetBuffer(EntryDatagram datagram, [NotNullWhen(true)] out byte[]? buffer)
    {
        if (MemoryMarshal.TryGetArray(datagram.Payload, out ArraySegment<byte> segment) && segment.Array is { } array)
        {
            buffer = array;
            return true;
        }
        buffer = null;
        return false;
    }
}
