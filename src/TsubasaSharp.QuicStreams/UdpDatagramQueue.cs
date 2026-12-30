using System.Buffers;
using System.Runtime.InteropServices;
using System.Threading.Tasks.Sources;
using TsubasaSharp.Entry;

namespace TsubasaSharp.QuicStreams;

/// <summary>
/// Bounded single-reader best-effort datagram queue backed by pooled byte arrays. Enqueue copies the payload into a
/// pooled buffer and drops the oldest queued datagram when full. A waiting receive is completed directly by the next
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
        WaitSlot? waiterSlot = null;
        EntryDatagram? waiterItem = null;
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
                waiterSlot = _waitSlot;
                _waitSlot = null;
                waiterItem = new EntryDatagram(new ReadOnlyMemory<byte>(rented, 0, payload.Length));
                _delivered = waiterItem;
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
        if (waiterSlot is not null)
            CompleteSlot(waiterSlot, waiterItem, null);
        return enqueued;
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

    private ValueTask<EntryDatagram?> ReceiveCore(CancellationToken cancellationToken, bool allowInlineContinuation)
    {
        cancellationToken.ThrowIfCancellationRequested();
        CancellationTokenRegistration previousRegistration = default;
        bool unregisterPrevious = false;
        EntryDatagram? previousDelivered;
        ValueTask<EntryDatagram?> result;
        lock (_gate)
        {
            previousDelivered = _delivered;
            _delivered = null;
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
        if (previousDelivered is { } previous) Return(previous);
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
            if (item is null) return;
            Return(item.Value);
        }
    }

    /// <summary>Returns the pooled backing array of a received datagram to the shared pool.</summary>
    private static void Return(EntryDatagram datagram)
    {
        if (MemoryMarshal.TryGetArray(datagram.Payload, out ArraySegment<byte> segment) && segment.Array is { } buffer)
            ArrayPool<byte>.Shared.Return(buffer);
    }
}
