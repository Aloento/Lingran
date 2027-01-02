using System.Net.Sockets;
using System.Diagnostics;
using System.Threading.Channels;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.TunnelCore;

namespace Lingran.TlsTcp;

/// <summary>
/// Bounded, non-blocking FIFO of encoded protocol messages. Enqueueing never waits: when full, the oldest queued
/// message is dropped and counted. A single writer drains the queue asynchronously.
/// </summary>
internal sealed class TlsTcpBoundedMessageQueue : IDisposable
{
    private readonly object _gate = new();
    private readonly Queue<byte[]> _items;
    private readonly int _capacity;
    private readonly SemaphoreSlim _available;
    private long _dropped;
    private bool _disposed;

    public TlsTcpBoundedMessageQueue(int capacity)
    {
        if (capacity < 1) throw new ArgumentOutOfRangeException(nameof(capacity));
        _capacity = capacity;
        _items = new Queue<byte[]>(Math.Min(capacity, 256));
        _available = new SemaphoreSlim(0, capacity);
    }

    /// <summary>Returns false only when the queue has already been disposed.</summary>
    public bool Enqueue(byte[] message)
    {
        ArgumentNullException.ThrowIfNull(message);
        bool release = false;
        lock (_gate)
        {
            if (_disposed) return false;
            if (_items.Count == _capacity)
            {
                _items.Dequeue();
                Interlocked.Increment(ref _dropped);
            }
            else
            {
                release = true;
            }
            _items.Enqueue(message);
        }
        if (release)
        {
            try { _available.Release(); }
            catch (ObjectDisposedException) { return false; }
        }
        return true;
    }

    /// <summary>Waits asynchronously for the next queued message; the caller is the only consumer.</summary>
    public async ValueTask<byte[]> DequeueAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            await _available.WaitAsync(cancellationToken).ConfigureAwait(false);
            lock (_gate)
            {
                if (_items.Count > 0) return _items.Dequeue();
            }
        }
    }

    /// <summary>Returns the next queued message immediately, or false when the queue is empty or disposed.</summary>
    public bool TryDequeue(out byte[]? message)
    {
        try
        {
            if (!_available.Wait(0))
            {
                message = null;
                return false;
            }
        }
        catch (ObjectDisposedException)
        {
            message = null;
            return false;
        }
        lock (_gate)
        {
            if (_items.Count > 0)
            {
                message = _items.Dequeue();
                return true;
            }
        }
        message = null;
        return false;
    }

    /// <summary>Waits up to <paramref name="timeout"/> for the next message; null when none arrived in time.</summary>
    public async ValueTask<byte[]?> TryDequeueAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        if (TryDequeue(out byte[]? message)) return message;
        if (timeout <= TimeSpan.Zero) return null;
        if (!await _available.WaitAsync(timeout, cancellationToken).ConfigureAwait(false)) return null;
        lock (_gate)
        {
            if (_items.Count > 0) return _items.Dequeue();
        }
        return null;
    }

    public long Dropped => Interlocked.Read(ref _dropped);

    public int QueuedCount
    {
        get { lock (_gate) return _items.Count; }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _items.Clear();
        }
        _available.Dispose();
    }
}

/// <summary>
/// One UDP association carried as a message stream inside a single TLS-TCP tunnel flow. A dedicated writer
/// serializes outbound datagrams from a bounded queue; a dedicated reader dispatches inbound datagrams into a
/// bounded receive queue without ever blocking the shared TCP connection. Delivery is best-effort and ordered
/// per association; queue overflow drops are counted.
/// </summary>
internal sealed class TlsTcpUdpFlow : IEntryUdpFlow
{
    private readonly TunnelFlow _flow;
    private readonly TlsTcpBoundedMessageQueue _sendQueue;
    private readonly Channel<EntryDatagram> _received;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationToken _lifetimeToken;
    private readonly Task _writerTask;
    private readonly Task _readerTask;
    private const int MaxWriteBatchBytes = 64 * 1024;
    private const int WriteFlushThresholdBytes = 16 * 1024;
    private static readonly TimeSpan WriteCoalesceDelay = TimeSpan.FromMilliseconds(2);
    private static readonly TimeSpan RecentTrafficWindow = TimeSpan.FromMilliseconds(25);
    private long _receiveDropped;
    private long _lastWriteTimestamp;
    private long _writeBatches;
    private long _writtenMessages;
    private int _completed;
    private int _disposed;

    internal TlsTcpUdpFlow(TunnelFlow flow, int sendCapacity, int receiveCapacity)
    {
        _flow = flow;
        _sendQueue = new TlsTcpBoundedMessageQueue(sendCapacity);
        _received = Channel.CreateBounded<EntryDatagram>(new BoundedChannelOptions(receiveCapacity)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait,
        });
        _lifetimeToken = _lifetimeCts.Token;
        _writerTask = Task.Run(WriterLoopAsync);
        _readerTask = Task.Run(ReaderLoopAsync);
    }

    internal long SendDroppedCount => _sendQueue.Dropped;
    internal long ReceiveDroppedCount => Interlocked.Read(ref _receiveDropped);
    internal int SendQueuedCount => _sendQueue.QueuedCount;
    internal long WriteBatchCount => Interlocked.Read(ref _writeBatches);
    internal long WrittenMessageCount => Interlocked.Read(ref _writtenMessages);

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _completed) != 0)
            throw new IOException("The UDP flow is closed.");
        if (datagram.Length > UdpExitProtocol.MaxDatagramPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(datagram), "The UDP datagram exceeds the 65507-byte payload limit; it is never fragmented.");
        byte[] message = UdpExitProtocol.EncodeData(datagram.Span);
        if (!_sendQueue.Enqueue(message))
            throw new ObjectDisposedException(nameof(TlsTcpUdpFlow));
        return ValueTask.CompletedTask;
    }

    public async ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (_received.Reader.TryRead(out EntryDatagram item)) return item;
        while (await _received.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (_received.Reader.TryRead(out item)) return item;
        }
        return null;
    }

    private async Task WriterLoopAsync()
    {
        CancellationToken token = _lifetimeToken;
        byte[]? pending = null;
        using var batch = new TunnelMessageBatch(MaxWriteBatchBytes);
        try
        {
            while (!token.IsCancellationRequested)
            {
                byte[] first = pending ?? await _sendQueue.DequeueAsync(token).ConfigureAwait(false);
                pending = null;
                if (!batch.TryAppend(first))
                {
                    await FlushBatchAsync(batch, token).ConfigureAwait(false);
                    if (!batch.TryAppend(first)) throw new InvalidOperationException("The framed UDP message exceeds the write batch bound.");
                }
                DrainQueued(batch, ref pending);
                long now = Stopwatch.GetTimestamp();
                bool recentTraffic = _lastWriteTimestamp != 0
                    && Stopwatch.GetElapsedTime(_lastWriteTimestamp, now) < RecentTrafficWindow;
                if (pending is null && batch.Length < WriteFlushThresholdBytes && (recentTraffic || batch.Count > 1))
                {
                    long deadline = now + (long)(WriteCoalesceDelay.TotalSeconds * Stopwatch.Frequency);
                    while (pending is null && batch.Length < WriteFlushThresholdBytes)
                    {
                        TimeSpan remaining = Stopwatch.GetElapsedTime(Stopwatch.GetTimestamp(), deadline);
                        if (remaining <= TimeSpan.Zero) break;
                        byte[]? next = await _sendQueue.TryDequeueAsync(remaining, token).ConfigureAwait(false);
                        if (next is null) break;
                        if (!batch.TryAppend(next))
                        {
                            pending = next;
                            break;
                        }
                        DrainQueued(batch, ref pending);
                    }
                }
                await FlushBatchAsync(batch, token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception)
        {
            Complete();
        }
    }

    private void DrainQueued(TunnelMessageBatch batch, ref byte[]? pending)
    {
        while (batch.Length < batch.MaxBytes && _sendQueue.TryDequeue(out byte[]? queued))
        {
            if (batch.TryAppend(queued)) continue;
            pending = queued;
            return;
        }
    }

    private async ValueTask FlushBatchAsync(TunnelMessageBatch batch, CancellationToken token)
    {
        int messages = batch.Count;
        if (messages == 0) return;
        await batch.FlushAsync(_flow, token).ConfigureAwait(false);
        _lastWriteTimestamp = Stopwatch.GetTimestamp();
        Interlocked.Increment(ref _writeBatches);
        Interlocked.Add(ref _writtenMessages, messages);
    }

    private async Task ReaderLoopAsync()
    {
        CancellationToken token = _lifetimeToken;
        try
        {
            while (!token.IsCancellationRequested)
            {
                (TunnelMessageReadStatus readStatus, byte[]? message) = await TunnelMessageFraming.ReadMessageAsync(_flow, token).ConfigureAwait(false);
                if (readStatus is not TunnelMessageReadStatus.Message || message is null) break;
                if (!UdpExitProtocol.TryDecodeServerMessage(message, out UdpExitServerMessage? decoded, out _)) break;
                if (decoded is UdpExitServerMessage.Data data)
                {
                    if (data.Payload.Length > UdpExitProtocol.MaxDatagramPayloadBytes) break;
                    if (!_received.Writer.TryWrite(new EntryDatagram(data.Payload)))
                        Interlocked.Increment(ref _receiveDropped);
                }
                else
                {
                    break;
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception) { }
        finally
        {
            Complete();
        }
    }

    private void Complete()
    {
        if (Interlocked.Exchange(ref _completed, 1) != 0) return;
        try { _lifetimeCts.Cancel(); } catch (ObjectDisposedException) { }
        _received.Writer.TryComplete();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Complete();
        try { await Task.WhenAll(_writerTask, _readerTask).ConfigureAwait(false); } catch (Exception) { }
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
            await _flow.CompleteWritesAsync(cts.Token).ConfigureAwait(false);
        }
        catch (Exception) { }
        try { await _flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        _sendQueue.Dispose();
        _lifetimeCts.Dispose();
    }
}

/// <summary>
/// One ICMP/ICMPv6 echo destination carried inside a single TLS-TCP tunnel flow. Echo calls are serialized because
/// the protocol carries no request tag; a timeout closes the flow so a late reply can never be attributed to a later
/// request, and later calls return null.
/// </summary>
internal sealed class TlsTcpIcmpFlow : IEntryIcmpFlow
{
    private readonly TunnelFlow _flow;
    private readonly TimeSpan _echoTimeout;
    private readonly SemaphoreSlim _echoGate = new(1, 1);
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationToken _lifetimeToken;
    private int _completed;
    private int _disposed;

    internal TlsTcpIcmpFlow(TunnelFlow flow, TimeSpan echoTimeout)
    {
        _flow = flow;
        _echoTimeout = echoTimeout;
        _lifetimeToken = _lifetimeCts.Token;
    }

    public async ValueTask<ReadOnlyMemory<byte>?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (payload.Length > IcmpExitProtocol.MaxEchoPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(payload), "The echo payload exceeds the 65507-byte limit; it is never fragmented.");
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _completed) != 0) return null;
        using var gateCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken);
        bool acquired = false;
        try
        {
            try { await _echoGate.WaitAsync(gateCts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (OperationCanceledException) { return null; }
            acquired = true;
            if (Volatile.Read(ref _completed) != 0 || _lifetimeToken.IsCancellationRequested) return null;
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken);
            timeoutCts.CancelAfter(_echoTimeout);
            CancellationToken token = timeoutCts.Token;
            byte[] message = IcmpExitProtocol.EncodeData(payload.Span);
            await TunnelMessageFraming.WriteMessageAsync(_flow, message, token).ConfigureAwait(false);
            while (true)
            {
                (TunnelMessageReadStatus readStatus, byte[]? reply) = await TunnelMessageFraming.ReadMessageAsync(_flow, token).ConfigureAwait(false);
                if (readStatus is not TunnelMessageReadStatus.Message || reply is null)
                {
                    Complete();
                    return null;
                }
                if (!IcmpExitProtocol.TryDecodeServerMessage(reply, out IcmpExitServerMessage? decoded, out _))
                {
                    Complete();
                    return null;
                }
                if (decoded is IcmpExitServerMessage.Data data)
                    return data.Payload;
                if (decoded is IcmpExitServerMessage.StatusMessage)
                {
                    Complete();
                    return null;
                }
                Complete();
                return null;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (acquired) Complete();
            throw;
        }
        catch (OperationCanceledException)
        {
            if (acquired) Complete();
            return null;
        }
        catch (Exception)
        {
            if (acquired) Complete();
            return null;
        }
        finally
        {
            if (acquired) _echoGate.Release();
        }
    }

    private void Complete()
    {
        if (Interlocked.Exchange(ref _completed, 1) != 0) return;
        try { _lifetimeCts.Cancel(); } catch (ObjectDisposedException) { }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Complete();
        try { await _echoGate.WaitAsync().ConfigureAwait(false); } catch (Exception) { }
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
            await _flow.CompleteWritesAsync(cts.Token).ConfigureAwait(false);
        }
        catch (Exception) { }
        try { await _flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        _echoGate.Release();
        _echoGate.Dispose();
        _lifetimeCts.Dispose();
    }
}
