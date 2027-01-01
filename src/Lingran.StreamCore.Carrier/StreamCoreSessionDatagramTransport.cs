using System.Buffers;
using System.Net;
using System.Net.Sockets;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Carrier;

internal enum InboundEnqueueResult
{
    Enqueued,
    Closed,
    FullPackets,
    FullBytes,
}

/// <summary>One queued outbound datagram viewed by the optional native batch sender.</summary>
internal readonly struct OutboundDatagramSegment
{
    internal OutboundDatagramSegment(byte[] buffer, int length)
    {
        Buffer = buffer;
        Length = length;
    }

    internal byte[] Buffer { get; }
    internal int Length { get; }
}

/// <summary>Sends up to a small batch of datagrams to one remote endpoint and returns the sent prefix count.</summary>
internal delegate int SessionSendBatchDelegate(IPEndPoint remoteEndPoint, IReadOnlyList<OutboundDatagramSegment> datagrams);

/// <summary>
/// Per-session <see cref="IStreamCoreDatagramTransport"/> adapter. Inbound wire datagrams are copied from shared-socket
/// receive buffers into a bounded FIFO (both packet count and byte limits are enforced before allocation). Outbound
/// datagrams are copied into a bounded per-session queue with separate control (Report/End/KeepAlive) and data FIFOs
/// drained by one async pump per session, so a stalled destination only backpressures its own session and never holds
/// a listener-wide send lock. Callers that find the queue full wait for capacity (with explicit backpressure counters)
/// or fail closed after close; nothing is silently dropped. Close/dispose is idempotent, releases queued buffers, wakes
/// blocked receivers/senders with <see cref="ObjectDisposedException"/> and makes later calls fail instead of hanging.
/// </summary>
public sealed class StreamCoreSessionDatagramTransport : IStreamCoreDatagramTransport, IStreamCoreSyncSendTransport, IStreamCoreSyncBatchReceiveTransport
{
    internal delegate ValueTask SessionSendDelegate(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken);
    private const int MaxOutboundBatch = 32;

    private readonly struct InboundItem
    {
        public InboundItem(byte[] buffer, int length)
        {
            Buffer = buffer;
            Length = length;
        }

        public byte[]? Buffer { get; }
        public int Length { get; }
    }

    private sealed class OutboundItem
    {
        public OutboundItem(byte[] buffer, int length, bool control, TaskCompletionSource? completion)
        {
            Buffer = buffer;
            Length = length;
            Control = control;
            Completion = completion;
        }

        public byte[] Buffer { get; }
        public int Length { get; }
        public bool Control { get; }
        public TaskCompletionSource? Completion { get; }
    }

    private readonly object _gate = new();
    private readonly Queue<InboundItem> _queue = new();
    private readonly int _maxDatagrams;
    private readonly int _maxBytes;
    private readonly IPEndPoint _remoteEndPoint;
    private readonly SessionSendDelegate _sendAsync;
    private readonly SessionSendBatchDelegate? _sendBatch;

    private bool _closed;
    private int _waiters;
    private int _blockingWaiters;
    private TaskCompletionSource? _waiterSignal;
    private int _queuedDatagrams;
    private int _queuedBytes;
    private int _peakQueuedDatagrams;
    private int _peakQueuedBytes;
    private long _enqueuedDatagrams;
    private long _enqueuedBytes;
    private long _dequeuedDatagrams;
    private long _dequeuedBytes;
    private long _droppedClosed;
    private long _droppedFullPackets;
    private long _droppedFullBytes;
    private long _droppedSmallBuffer;

    private readonly object _outboundGate = new();
    private readonly Queue<OutboundItem> _outboundControl = new();
    private readonly Queue<OutboundItem> _outboundData = new();
    private readonly List<OutboundItem> _outboundBatchItems = new();
    private readonly List<OutboundDatagramSegment> _outboundBatchSegments = new();
    private readonly int _maxOutboundDatagrams;
    private readonly int _maxOutboundBytes;
    private readonly int _outboundDataMaxDatagrams;
    private readonly long _outboundDataMaxBytes;
    private readonly CancellationTokenSource _outboundCts = new();
    private readonly StreamCoreUdpCounters? _counters;
    private readonly List<TaskCompletionSource> _outboundSpaceWaiters = new();
    private TaskCompletionSource? _outboundWake;
    private Task? _outboundPump;
    private bool _outboundClosed;
    private int _outboundClosedFlag;
    private int _outboundCount;
    private long _outboundBytes;
    private int _outboundPeakDatagrams;
    private long _outboundPeakBytes;
    private long _outboundEnqueuedDatagrams;
    private long _outboundEnqueuedBytes;
    private long _outboundSentDatagrams;
    private long _outboundSentBytes;
    private long _outboundSendFailures;
    private long _outboundDiscardedClosedDatagrams;
    private long _outboundDiscardedClosedBytes;
    private long _outboundBackpressureEvents;
    private long _outboundRejectedCanceled;

    internal StreamCoreSessionDatagramTransport(
        IPEndPoint remoteEndPoint,
        int maxDatagrams,
        int maxBytes,
        SessionSendDelegate sendAsync,
        int maxOutboundDatagrams = 256,
        int maxOutboundBytes = 1 << 20,
        StreamCoreUdpCounters? counters = null,
        SessionSendBatchDelegate? sendBatch = null)
    {
        ArgumentNullException.ThrowIfNull(remoteEndPoint);
        ArgumentNullException.ThrowIfNull(sendAsync);
        if (maxDatagrams < 1) throw new ArgumentOutOfRangeException(nameof(maxDatagrams));
        if (maxBytes < 1) throw new ArgumentOutOfRangeException(nameof(maxBytes));
        if (maxOutboundDatagrams < 1) throw new ArgumentOutOfRangeException(nameof(maxOutboundDatagrams));
        if (maxOutboundBytes < 1) throw new ArgumentOutOfRangeException(nameof(maxOutboundBytes));
        _remoteEndPoint = new IPEndPoint(remoteEndPoint.Address, remoteEndPoint.Port);
        _maxDatagrams = maxDatagrams;
        _maxBytes = maxBytes;
        _sendAsync = sendAsync;
        _maxOutboundDatagrams = maxOutboundDatagrams;
        _maxOutboundBytes = maxOutboundBytes;
        // Reserve a quarter of the outbound budget (at least one slot) so control datagrams do not queue behind a
        // data burst. Data may still use the first slot when the queue is empty, which guarantees progress even when
        // a single datagram is larger than the soft byte budget.
        _outboundDataMaxDatagrams = Math.Max(1, maxOutboundDatagrams - Math.Max(1, maxOutboundDatagrams / 4));
        _outboundDataMaxBytes = Math.Max(1L, maxOutboundBytes - Math.Max(1, maxOutboundBytes / 4));
        _counters = counters;
        _sendBatch = sendBatch;
    }

    /// <summary>Remote endpoint of the session (a defensive copy, not the caller's mutable instance).</summary>
    public IPEndPoint RemoteEndPoint => new(_remoteEndPoint.Address, _remoteEndPoint.Port);

    public int QueuedDatagrams => Volatile.Read(ref _queuedDatagrams);
    public int QueuedBytes => Volatile.Read(ref _queuedBytes);
    public int PeakQueuedDatagrams => Volatile.Read(ref _peakQueuedDatagrams);
    public int PeakQueuedBytes => Volatile.Read(ref _peakQueuedBytes);
    public long EnqueuedDatagrams => Interlocked.Read(ref _enqueuedDatagrams);
    public long EnqueuedBytes => Interlocked.Read(ref _enqueuedBytes);
    public long DequeuedDatagrams => Interlocked.Read(ref _dequeuedDatagrams);
    public long DequeuedBytes => Interlocked.Read(ref _dequeuedBytes);
    public long DroppedAfterClose => Interlocked.Read(ref _droppedClosed);
    public long DroppedQueueFullPackets => Interlocked.Read(ref _droppedFullPackets);
    public long DroppedQueueFullBytes => Interlocked.Read(ref _droppedFullBytes);
    public long DroppedTooSmallBuffer => Interlocked.Read(ref _droppedSmallBuffer);

    /// <summary>Outbound datagrams accepted but not yet completed (queued plus the one in flight).</summary>
    public int OutboundQueuedDatagrams => Volatile.Read(ref _outboundCount);
    public long OutboundQueuedBytes => Interlocked.Read(ref _outboundBytes);
    public int OutboundPeakQueuedDatagrams => Volatile.Read(ref _outboundPeakDatagrams);
    public long OutboundPeakQueuedBytes => Interlocked.Read(ref _outboundPeakBytes);
    public long OutboundEnqueuedDatagrams => Interlocked.Read(ref _outboundEnqueuedDatagrams);
    public long OutboundEnqueuedBytes => Interlocked.Read(ref _outboundEnqueuedBytes);
    /// <summary>Outbound datagrams whose shared-sender call completed successfully.</summary>
    public long OutboundSentDatagrams => Interlocked.Read(ref _outboundSentDatagrams);
    public long OutboundSentBytes => Interlocked.Read(ref _outboundSentBytes);
    /// <summary>Shared-sender failures (sender threw or faulted) that were not caused by transport close.</summary>
    public long OutboundSendFailures => Interlocked.Read(ref _outboundSendFailures);
    /// <summary>Accepted outbound datagrams discarded because the transport closed before or during their send.</summary>
    public long OutboundDiscardedAfterClose => Interlocked.Read(ref _outboundDiscardedClosedDatagrams);
    public long OutboundDiscardedAfterCloseBytes => Interlocked.Read(ref _outboundDiscardedClosedBytes);
    /// <summary>Number of Send/SendAsync calls that had to wait for outbound queue capacity.</summary>
    public long OutboundBackpressureEvents => Interlocked.Read(ref _outboundBackpressureEvents);
    /// <summary>SendAsync calls cancelled while waiting for outbound queue capacity; not accepted or queued.</summary>
    public long OutboundRejectedCanceled => Interlocked.Read(ref _outboundRejectedCanceled);

    internal InboundEnqueueResult TryEnqueue(ReadOnlySpan<byte> datagram)
    {
        TaskCompletionSource? signal = null;
        lock (_gate)
        {
            if (_closed)
            {
                Interlocked.Increment(ref _droppedClosed);
                return InboundEnqueueResult.Closed;
            }
            if (_queuedDatagrams >= _maxDatagrams)
            {
                Interlocked.Increment(ref _droppedFullPackets);
                return InboundEnqueueResult.FullPackets;
            }
            if (datagram.Length > _maxBytes - _queuedBytes)
            {
                Interlocked.Increment(ref _droppedFullBytes);
                return InboundEnqueueResult.FullBytes;
            }
            byte[] rented = ArrayPool<byte>.Shared.Rent(datagram.Length);
            datagram.CopyTo(rented);
            _queue.Enqueue(new InboundItem(rented, datagram.Length));
            _queuedDatagrams++;
            _queuedBytes += datagram.Length;
            if (_queuedDatagrams > _peakQueuedDatagrams) _peakQueuedDatagrams = _queuedDatagrams;
            if (_queuedBytes > _peakQueuedBytes) _peakQueuedBytes = _queuedBytes;
            Interlocked.Increment(ref _enqueuedDatagrams);
            Interlocked.Add(ref _enqueuedBytes, datagram.Length);
            if (_waiters > 0)
            {
                // Wake all currently waiting receivers; one takes the new item, the rest re-arm on the next loop.
                signal = _waiterSignal;
                _waiterSignal = null;
            }
            if (_blockingWaiters > 0) Monitor.PulseAll(_gate);
        }
        signal?.TrySetResult();
        return InboundEnqueueResult.Enqueued;
    }

    /// <summary>Synchronous zero-copy batched receive for the session receive thread. Blocks on the bounded inbound
    /// queue until at least one datagram is available, then moves up to destination.Length queued datagrams (FIFO,
    /// including whatever arrived while the caller was processing the previous batch) into destination without copying
    /// the payload. Every returned entry is a lease on a pooled buffer that the caller must release exactly once via
    /// <see cref="Release"/> (or <see cref="StreamCoreInboundDatagram.Release"/>). Same FIFO, byte accounting and close
    /// semantics as ReceiveAsync. Not used on any product path (see the interface remarks).</summary>
    public int ReceiveBatch(StreamCoreInboundDatagram[] destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (destination.Length == 0) throw new ArgumentException("Destination must hold at least one datagram.", nameof(destination));
        cancellationToken.ThrowIfCancellationRequested();
        // Fast path: data already queued (or closed) needs no cancellation registration at all.
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_closed, this);
            if (_queue.Count > 0) return DrainBatchLocked(destination);
        }
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // A blocked Monitor.Wait does not observe the token by itself: register a pulse so Cancel wakes the
            // waiter, then re-check the queue/cancellation under the lock (registration happens before the check so a
            // cancellation racing with the check cannot be lost). Dispose the registration only after releasing _gate
            // because Dispose waits for a running callback, which itself takes _gate.
            CancellationTokenRegistration registration = cancellationToken.CanBeCanceled
                ? cancellationToken.UnsafeRegister(static state => ((StreamCoreSessionDatagramTransport)state!).PulseBlockedReceivers(), this)
                : default;
            try
            {
                lock (_gate)
                {
                    ObjectDisposedException.ThrowIf(_closed, this);
                    if (_queue.Count > 0) return DrainBatchLocked(destination);
                    cancellationToken.ThrowIfCancellationRequested();
                    _blockingWaiters++;
                    try { Monitor.Wait(_gate); }
                    finally { _blockingWaiters--; }
                    ObjectDisposedException.ThrowIf(_closed, this);
                    if (_queue.Count > 0) return DrainBatchLocked(destination);
                }
            }
            finally
            {
                registration.Dispose();
            }
        }
    }

    private void PulseBlockedReceivers()
    {
        lock (_gate) Monitor.PulseAll(_gate);
    }

    private int DrainBatchLocked(StreamCoreInboundDatagram[] destination)
    {
        int count = 0;
        long bytes = 0;
        while (count < destination.Length && _queue.Count > 0)
        {
            InboundItem item = _queue.Dequeue();
            _queuedDatagrams--;
            _queuedBytes -= item.Length;
            destination[count++] = new StreamCoreInboundDatagram(this, item.Buffer!, item.Length);
            bytes += item.Length;
        }
        Interlocked.Add(ref _dequeuedDatagrams, count);
        Interlocked.Add(ref _dequeuedBytes, bytes);
        return count;
    }

    /// <summary>Returns the pooled buffer behind a lease from <see cref="ReceiveBatch"/> to the shared pool.</summary>
    public void Release(StreamCoreInboundDatagram datagram)
    {
        byte[]? buffer = datagram.Buffer;
        if (buffer is not null) ArrayPool<byte>.Shared.Return(buffer);
    }

    public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            InboundItem item = default;
            bool hasItem = false;
            Task? waitTask = null;
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_closed, this);
                if (_queue.Count > 0)
                {
                    item = _queue.Dequeue();
                    _queuedDatagrams--;
                    _queuedBytes -= item.Length;
                    hasItem = true;
                }
                else
                {
                    _waiters++;
                    _waiterSignal ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    waitTask = _waiterSignal.Task;
                }
            }
            if (hasItem)
            {
                try
                {
                    if (buffer.Length < item.Length)
                    {
                        // Datagram semantics fail closed: never hand a truncated packet to the protocol engine.
                        Interlocked.Increment(ref _droppedSmallBuffer);
                        continue;
                    }
                    item.Buffer!.AsSpan(0, item.Length).CopyTo(buffer.Span);
                    Interlocked.Increment(ref _dequeuedDatagrams);
                    Interlocked.Add(ref _dequeuedBytes, item.Length);
                    return item.Length;
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(item.Buffer!);
                }
            }

            try
            {
                await waitTask!.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                lock (_gate) { _waiters--; }
            }
        }
    }

    /// <summary>Async send through the same bounded outbound queue. Cancellation is honored before enqueue and while
    /// waiting for capacity; once accepted, the operation completes when the pump delivers the datagram or the
    /// transport closes.</summary>
    public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _outboundClosedFlag) != 0)
            throw new ObjectDisposedException(nameof(StreamCoreSessionDatagramTransport));
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfOutboundDatagramTooLarge(datagram.Length);
        bool control = IsControlDatagram(datagram.Span);
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool waited = false;
        while (true)
        {
            TaskCompletionSource? waiter = null;
            lock (_outboundGate)
            {
                if (_outboundClosed)
                    throw new ObjectDisposedException(nameof(StreamCoreSessionDatagramTransport));
                if (HasOutboundCapacityLocked(datagram.Length, control))
                {
                    byte[] rented = ArrayPool<byte>.Shared.Rent(Math.Max(1, datagram.Length));
                    datagram.Span.CopyTo(rented);
                    EnqueueOutboundLocked(new OutboundItem(rented, datagram.Length, control, completion));
                    break;
                }
                if (!waited)
                {
                    waited = true;
                    RecordOutboundBackpressure();
                }
                waiter = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _outboundSpaceWaiters.Add(waiter);
            }
            try
            {
                await waiter.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                lock (_outboundGate) { _outboundSpaceWaiters.Remove(waiter); }
                Interlocked.Increment(ref _outboundRejectedCanceled);
                if (_counters is not null) Interlocked.Increment(ref _counters.OutboundRejectedCanceledDatagrams);
                throw;
            }
        }
        EnsureOutboundPumpStarted();
        await completion.Task.ConfigureAwait(false);
    }

    /// <summary>Synchronous send used by the StreamCore engine send thread: copies the datagram into the bounded
    /// per-session outbound queue and returns once queued (waiting for capacity when full), never performing socket
    /// I/O inline. Queue overflow therefore backpressures only this session instead of blocking a shared send gate.
    /// Throws <see cref="ObjectDisposedException"/> after close and <see cref="IOException"/> if a single datagram
    /// exceeds the whole queue byte budget. Sender failures after acceptance are exposed through counters and
    /// <see cref="OutboundSendFailures"/>; use <see cref="SendAsync"/> to observe them as exceptions.</summary>
    public void Send(ReadOnlySpan<byte> datagram)
    {
        if (Volatile.Read(ref _outboundClosedFlag) != 0)
            throw new ObjectDisposedException(nameof(StreamCoreSessionDatagramTransport));
        ThrowIfOutboundDatagramTooLarge(datagram.Length);
        bool control = IsControlDatagram(datagram);
        bool waited = false;
        lock (_outboundGate)
        {
            while (true)
            {
                if (_outboundClosed)
                    throw new ObjectDisposedException(nameof(StreamCoreSessionDatagramTransport));
                if (HasOutboundCapacityLocked(datagram.Length, control)) break;
                if (!waited)
                {
                    waited = true;
                    RecordOutboundBackpressure();
                }
                Monitor.Wait(_outboundGate);
            }
            byte[] rented = ArrayPool<byte>.Shared.Rent(Math.Max(1, datagram.Length));
            datagram.CopyTo(rented);
            EnqueueOutboundLocked(new OutboundItem(rented, datagram.Length, control, null));
        }
        EnsureOutboundPumpStarted();
    }

    internal void Close()
    {
        TaskCompletionSource? signal = null;
        lock (_gate)
        {
            if (!_closed)
            {
                _closed = true;
                while (_queue.Count > 0)
                {
                    InboundItem item = _queue.Dequeue();
                    if (item.Buffer is not null) ArrayPool<byte>.Shared.Return(item.Buffer);
                }
                _queuedDatagrams = 0;
                _queuedBytes = 0;
                signal = _waiterSignal;
                _waiterSignal = null;
                if (_blockingWaiters > 0) Monitor.PulseAll(_gate);
            }
        }
        signal?.TrySetResult();
        CloseOutbound();
    }

    private void CloseOutbound()
    {
        List<OutboundItem>? discarded = null;
        TaskCompletionSource[]? waiters = null;
        TaskCompletionSource? wake;
        CancellationTokenSource? cts;
        lock (_outboundGate)
        {
            if (_outboundClosed) return;
            _outboundClosed = true;
            Volatile.Write(ref _outboundClosedFlag, 1);
            cts = _outboundCts;
            if (_outboundControl.Count > 0 || _outboundData.Count > 0)
            {
                discarded = new List<OutboundItem>(_outboundControl.Count + _outboundData.Count);
                while (_outboundControl.Count > 0) discarded.Add(_outboundControl.Dequeue());
                while (_outboundData.Count > 0) discarded.Add(_outboundData.Dequeue());
                foreach (OutboundItem item in discarded)
                {
                    _outboundCount--;
                    _outboundBytes -= item.Length;
                }
            }
            if (_outboundSpaceWaiters.Count > 0)
            {
                waiters = _outboundSpaceWaiters.ToArray();
                _outboundSpaceWaiters.Clear();
            }
            wake = _outboundWake;
            _outboundWake = null;
            Monitor.PulseAll(_outboundGate);
        }
        if (discarded is not null)
        {
            foreach (OutboundItem item in discarded)
            {
                ArrayPool<byte>.Shared.Return(item.Buffer);
                RecordOutboundDiscardedClosed(item.Length);
                item.Completion?.TrySetException(new ObjectDisposedException(nameof(StreamCoreSessionDatagramTransport)));
            }
        }
        if (waiters is not null)
        {
            foreach (TaskCompletionSource waiter in waiters) waiter.TrySetResult();
        }
        wake?.TrySetResult();
        try { cts.Cancel(); } catch (ObjectDisposedException) { }
    }

    public ValueTask DisposeAsync()
    {
        Close();
        return ValueTask.CompletedTask;
    }

    private void ThrowIfOutboundDatagramTooLarge(int length)
    {
        if (length > _maxOutboundBytes)
            throw new IOException("Datagram length exceeds the per-session outbound queue byte capacity.");
    }

    internal static bool IsControlDatagram(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length < 4 || datagram[0] != (byte)'T' || datagram[1] != (byte)'S') return false;
        byte version = datagram[2];
        int headerBytes;
        if (version == StreamCoreWire.Version) headerBytes = StreamCoreWire.HeaderBytes;
        else if (version == StreamCoreWire.Version3) headerBytes = StreamCoreWire.CompactHeaderBytes;
        else return false;
        if (datagram.Length < headerBytes) return false;
        byte kind = datagram[3];
        return kind == (byte)StreamCorePacketKind.Report
            || kind == (byte)StreamCorePacketKind.End
            || kind == (byte)StreamCorePacketKind.KeepAlive;
    }

    private bool HasOutboundCapacityLocked(int length, bool control)
    {
        if (_outboundCount >= _maxOutboundDatagrams) return false;
        if (length > _maxOutboundBytes - _outboundBytes) return false;
        if (control) return true;
        if (_outboundCount == 0) return true;
        return _outboundCount < _outboundDataMaxDatagrams && length <= _outboundDataMaxBytes - _outboundBytes;
    }

    private void EnqueueOutboundLocked(OutboundItem item)
    {
        if (item.Control) _outboundControl.Enqueue(item);
        else _outboundData.Enqueue(item);
        _outboundCount++;
        _outboundBytes += item.Length;
        if (_outboundCount > _outboundPeakDatagrams) _outboundPeakDatagrams = _outboundCount;
        if (_outboundBytes > _outboundPeakBytes) _outboundPeakBytes = _outboundBytes;
        Interlocked.Increment(ref _outboundEnqueuedDatagrams);
        Interlocked.Add(ref _outboundEnqueuedBytes, item.Length);
        if (_outboundWake is not null)
        {
            _outboundWake.TrySetResult();
            _outboundWake = null;
        }
    }

    private void RecordOutboundBackpressure()
    {
        Interlocked.Increment(ref _outboundBackpressureEvents);
        if (_counters is not null) Interlocked.Increment(ref _counters.OutboundBackpressureEvents);
    }

    private void RecordOutboundDiscardedClosed(int length)
    {
        Interlocked.Increment(ref _outboundDiscardedClosedDatagrams);
        Interlocked.Add(ref _outboundDiscardedClosedBytes, length);
        if (_counters is not null)
        {
            Interlocked.Increment(ref _counters.OutboundDiscardedClosedDatagrams);
            Interlocked.Add(ref _counters.OutboundDiscardedClosedBytes, length);
        }
    }

    private void EnsureOutboundPumpStarted()
    {
        lock (_outboundGate)
        {
            if (_outboundClosed || _outboundPump is not null) return;
            _outboundPump = Task.Run(PumpOutboundAsync);
        }
    }

    private async Task PumpOutboundAsync()
    {
        if (_sendBatch is not null)
        {
            await PumpOutboundBatchAsync(_sendBatch).ConfigureAwait(false);
            return;
        }
        while (true)
        {
            OutboundItem? item = null;
            Task? wake = null;
            lock (_outboundGate)
            {
                if (_outboundClosed) break;
                if (_outboundControl.Count > 0) item = _outboundControl.Dequeue();
                else if (_outboundData.Count > 0) item = _outboundData.Dequeue();
                else
                {
                    _outboundWake ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    wake = _outboundWake.Task;
                }
            }
            if (item is null)
            {
                try { await wake!.WaitAsync(_outboundCts.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { }
                catch (ObjectDisposedException) { }
                continue;
            }

            bool sent = false;
            Exception? failure = null;
            try
            {
                await _sendAsync(item.Buffer.AsMemory(0, item.Length), _outboundCts.Token).ConfigureAwait(false);
                sent = true;
            }
            catch (Exception ex)
            {
                failure = ex;
            }

            bool closed;
            TaskCompletionSource[]? waiters = null;
            lock (_outboundGate)
            {
                closed = _outboundClosed;
                _outboundCount--;
                _outboundBytes -= item.Length;
                if (_outboundSpaceWaiters.Count > 0)
                {
                    waiters = _outboundSpaceWaiters.ToArray();
                    _outboundSpaceWaiters.Clear();
                }
                Monitor.PulseAll(_outboundGate);
            }
            ArrayPool<byte>.Shared.Return(item.Buffer);
            if (waiters is not null)
            {
                foreach (TaskCompletionSource waiter in waiters) waiter.TrySetResult();
            }

            if (sent)
            {
                Interlocked.Increment(ref _outboundSentDatagrams);
                Interlocked.Add(ref _outboundSentBytes, item.Length);
                item.Completion?.TrySetResult();
            }
            else if (closed || failure is ObjectDisposedException or OperationCanceledException)
            {
                RecordOutboundDiscardedClosed(item.Length);
                item.Completion?.TrySetException(failure ?? new ObjectDisposedException(nameof(StreamCoreSessionDatagramTransport)));
            }
            else
            {
                Interlocked.Increment(ref _outboundSendFailures);
                item.Completion?.TrySetException(failure!);
            }
            if (closed) break;
        }
    }

    private async Task PumpOutboundBatchAsync(SessionSendBatchDelegate sendBatch)
    {
        while (true)
        {
            _outboundBatchItems.Clear();
            Task? wake = null;
            lock (_outboundGate)
            {
                if (_outboundClosed) break;
                while (_outboundBatchItems.Count < MaxOutboundBatch && (_outboundControl.Count > 0 || _outboundData.Count > 0))
                {
                    OutboundItem item = _outboundControl.Count > 0 ? _outboundControl.Dequeue() : _outboundData.Dequeue();
                    _outboundBatchItems.Add(item);
                }
                if (_outboundBatchItems.Count == 0)
                {
                    _outboundWake ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    wake = _outboundWake.Task;
                }
            }
            if (_outboundBatchItems.Count == 0)
            {
                try { await wake!.WaitAsync(_outboundCts.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { }
                catch (ObjectDisposedException) { }
                continue;
            }

            _outboundBatchSegments.Clear();
            foreach (OutboundItem item in _outboundBatchItems)
                _outboundBatchSegments.Add(new OutboundDatagramSegment(item.Buffer, item.Length));

            int sentCount = 0;
            Exception? failure = null;
            try
            {
                sentCount = sendBatch(_remoteEndPoint, _outboundBatchSegments);
                if (sentCount < 0 || sentCount > _outboundBatchItems.Count)
                    throw new IOException("The batch sender returned an invalid datagram count.");
            }
            catch (StreamCoreUdpBatchSendException ex)
            {
                sentCount = Math.Clamp(ex.DatagramsSent, 0, _outboundBatchItems.Count);
                failure = ex;
            }
            catch (Exception ex)
            {
                failure = ex;
            }

            bool closed;
            TaskCompletionSource[]? waiters = null;
            lock (_outboundGate)
            {
                closed = _outboundClosed;
                foreach (OutboundItem item in _outboundBatchItems)
                {
                    _outboundCount--;
                    _outboundBytes -= item.Length;
                }
                if (_outboundSpaceWaiters.Count > 0)
                {
                    waiters = _outboundSpaceWaiters.ToArray();
                    _outboundSpaceWaiters.Clear();
                }
                Monitor.PulseAll(_outboundGate);
            }
            for (int i = 0; i < _outboundBatchItems.Count; i++)
            {
                OutboundItem item = _outboundBatchItems[i];
                ArrayPool<byte>.Shared.Return(item.Buffer);
                if (i < sentCount)
                {
                    Interlocked.Increment(ref _outboundSentDatagrams);
                    Interlocked.Add(ref _outboundSentBytes, item.Length);
                    item.Completion?.TrySetResult();
                }
                else if (closed || failure is ObjectDisposedException or OperationCanceledException)
                {
                    RecordOutboundDiscardedClosed(item.Length);
                    item.Completion?.TrySetException(failure ?? new ObjectDisposedException(nameof(StreamCoreSessionDatagramTransport)));
                }
                else
                {
                    Interlocked.Increment(ref _outboundSendFailures);
                    item.Completion?.TrySetException(failure ?? new SocketException((int)System.Net.Sockets.SocketError.WouldBlock));
                }
            }
            if (waiters is not null)
            {
                foreach (TaskCompletionSource waiter in waiters) waiter.TrySetResult();
            }
            if (closed) break;
        }
    }
}
