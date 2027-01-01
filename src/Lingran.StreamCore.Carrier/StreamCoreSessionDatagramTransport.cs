using System.Buffers;
using System.Net;

namespace Lingran.StreamCore.Carrier;

internal enum InboundEnqueueResult
{
    Enqueued,
    Closed,
    FullPackets,
    FullBytes,
}

/// <summary>
/// Per-session <see cref="IStreamCoreDatagramTransport"/> adapter. Inbound wire datagrams are copied from shared-socket
/// receive buffers into a bounded FIFO (both packet count and byte limits are enforced before allocation). Outbound
/// datagrams are sent through the injected shared-socket sender; the adapter never owns a socket. Close/dispose is
/// idempotent, releases queued buffers, wakes blocked receivers with <see cref="ObjectDisposedException"/> and makes
/// later SendAsync/ReceiveAsync calls fail instead of hanging or enqueueing.
/// </summary>
public sealed class StreamCoreSessionDatagramTransport : IStreamCoreDatagramTransport, IStreamCoreSyncSendTransport
{
    internal delegate ValueTask SessionSendDelegate(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken);
    internal delegate void SessionSyncSendDelegate(ReadOnlySpan<byte> datagram);
    internal delegate void SessionDatagramSyncSender(IPEndPoint remoteEndPoint, ReadOnlySpan<byte> datagram);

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

    private readonly object _gate = new();
    private readonly Queue<InboundItem> _queue = new();
    private readonly int _maxDatagrams;
    private readonly int _maxBytes;
    private readonly IPEndPoint _remoteEndPoint;
    private readonly SessionSendDelegate _sendAsync;
    private readonly SessionSyncSendDelegate? _sendSync;

    private bool _closed;
    private int _closedFlag;
    private int _waiters;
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

    internal StreamCoreSessionDatagramTransport(IPEndPoint remoteEndPoint, int maxDatagrams, int maxBytes, SessionSendDelegate sendAsync, SessionSyncSendDelegate? sendSync = null)
    {
        ArgumentNullException.ThrowIfNull(remoteEndPoint);
        ArgumentNullException.ThrowIfNull(sendAsync);
        if (maxDatagrams < 1) throw new ArgumentOutOfRangeException(nameof(maxDatagrams));
        if (maxBytes < 1) throw new ArgumentOutOfRangeException(nameof(maxBytes));
        _remoteEndPoint = new IPEndPoint(remoteEndPoint.Address, remoteEndPoint.Port);
        _maxDatagrams = maxDatagrams;
        _maxBytes = maxBytes;
        _sendAsync = sendAsync;
        _sendSync = sendSync;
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
        }
        signal?.TrySetResult();
        return InboundEnqueueResult.Enqueued;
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

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _closedFlag) != 0)
            return ValueTask.FromException(new ObjectDisposedException(nameof(StreamCoreSessionDatagramTransport)));
        if (cancellationToken.IsCancellationRequested)
            return ValueTask.FromException(new OperationCanceledException(cancellationToken));
        try
        {
            return _sendAsync(datagram, cancellationToken);
        }
        catch (Exception ex)
        {
            return ValueTask.FromException(ex);
        }
    }

    internal void Close()
    {
        TaskCompletionSource? signal = null;
        lock (_gate)
        {
            if (_closed) return;
            _closed = true;
            Volatile.Write(ref _closedFlag, 1);
            while (_queue.Count > 0)
            {
                InboundItem item = _queue.Dequeue();
                if (item.Buffer is not null) ArrayPool<byte>.Shared.Return(item.Buffer);
            }
            _queuedDatagrams = 0;
            _queuedBytes = 0;
            signal = _waiterSignal;
            _waiterSignal = null;
        }
        signal?.TrySetResult();
    }

    /// <summary>Synchronous send fast path used by the StreamCore send thread through
    /// <see cref="IStreamCoreSyncSendTransport"/>: no per-datagram byte array copy or async state machine. Throws on
    /// failure like <see cref="SendAsync"/>; a transport built with an async sender only falls back to blocking on it.</summary>
    public void Send(ReadOnlySpan<byte> datagram)
    {
        if (Volatile.Read(ref _closedFlag) != 0)
            throw new ObjectDisposedException(nameof(StreamCoreSessionDatagramTransport));
        if (_sendSync is not null)
        {
            _sendSync(datagram);
            return;
        }
        _sendAsync(datagram.ToArray(), CancellationToken.None).GetAwaiter().GetResult();
    }

    public ValueTask DisposeAsync()
    {
        Close();
        return ValueTask.CompletedTask;
    }
}
