using System.Collections.Concurrent;
using Meziantou.Framework.MsQuic;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.QuicFec;

namespace Lingran.QuicStreams;

/// <summary>
/// One established client-side UDP association over QUIC-STREAM/1: a reliable control stream kept
/// open for association lifetime plus best-effort sibling DATAGRAM frames. Datagrams are queued in
/// a bounded per-flow queue; overflow datagrams are discarded, never retransmitted or split.
/// </summary>
internal sealed class QuicStreamUdpFlow : IEntryUdpFlow, IEntryUdpFlowInlineReceive, IEntryUdpFlowBatchReceive
{
    private readonly MsQuicConnection _connection;
    private readonly MsQuicStream _controlStream;
    private readonly QuicStreamClientOptions _options;
    private readonly ConcurrentDictionary<uint, QuicStreamUdpFlow> _registry;
    private readonly UdpDatagramQueue _pending;
    private readonly CancellationTokenSource _monitorCts;
    private readonly UdpFecSender? _fecSender;
    private readonly UdpFecReceiver? _fecReceiver;
    private readonly UdpFecSendCallback? _fecSendCallback;
    private int _closed;
    private int _disposed;

    internal QuicStreamUdpFlow(
        MsQuicConnection connection,
        MsQuicStream controlStream,
        uint flowId,
        QuicStreamClientOptions options,
        ConcurrentDictionary<uint, QuicStreamUdpFlow> registry,
        CancellationToken lifetimeToken,
        UdpFecOptions? udpFec = null,
        int srtMs = 0,
        Action<bool>? fecEnqueued = null,
        FecCapabilities negotiated = default,
        FecReceiveCredit? udpReceiveCredit = null)
    {
        _connection = connection;
        _controlStream = controlStream;
        FlowId = flowId;
        _options = options;
        _registry = registry;
        _pending = new UdpDatagramQueue(options.UdpOptions.MaxPendingDatagramsPerFlow);
        _monitorCts = CancellationTokenSource.CreateLinkedTokenSource(lifetimeToken);
        if (udpFec is not null)
        {
            FecReceiveCredit credit = udpReceiveCredit ?? new FecReceiveCredit(udpFec.ConnectionWindowBytes);
            _fecSender = new UdpFecSender(flowId, udpFec, negotiated, connection.MaxDatagramSendSize, initialLossProbability: 0.0, lossWindowBlocks: 8);
            _fecReceiver = new UdpFecReceiver(flowId, udpFec, negotiated, srtMs, credit, payload =>
            {
                if (Volatile.Read(ref _closed) != 0 || Volatile.Read(ref _disposed) != 0) return;
                if (payload.Length > _options.UdpOptions.MaxDatagramPayloadBytes) return;
                if (_pending.TryEnqueue(payload, out bool droppedOldest)) fecEnqueued?.Invoke(droppedOldest);
            });
            // Cache the instance-method callback once per flow: a method-group conversion inside
            // SendUdpFecAsync would allocate a fresh delegate on every datagram.
            _fecSendCallback = SendUdpFecSegments;
        }
    }

    internal uint FlowId { get; }

    internal MsQuicStream ControlStream => _controlStream;

    internal CancellationToken MonitorToken => _monitorCts.Token;

    internal UdpFecSender? UdpFecSender => _fecSender;

    internal UdpFecReceiver? UdpFecReceiver => _fecReceiver;

    internal bool OnDatagram(ReadOnlySpan<byte> payload, out bool droppedOldest)
    {
        droppedOldest = false;
        if (Volatile.Read(ref _closed) != 0 || Volatile.Read(ref _disposed) != 0) return false;
        if (payload.Length > _options.UdpOptions.MaxDatagramPayloadBytes) return false;
        return _pending.TryEnqueue(payload, out droppedOldest);
    }

    internal bool OnUdpFecDatagram(ReadOnlySpan<byte> datagram, long nowMs)
    {
        if (Volatile.Read(ref _closed) != 0 || Volatile.Read(ref _disposed) != 0) return false;
        if (_fecReceiver is null) return false;
        _fecReceiver.OnDatagram(datagram, nowMs);
        return true;
    }

    internal void ObserveUdpFecStats(int lost, int total, int srtMs)
    {
        _fecSender?.ObserveLossBlock(lost, total);
        _fecReceiver?.UpdateSmoothedRtt(srtMs);
    }

    internal void TickUdpFec(long nowMs)
    {
        if (Volatile.Read(ref _closed) != 0 || Volatile.Read(ref _disposed) != 0) return;
        _fecReceiver?.Tick(nowMs);
        _fecSender?.Tick(nowMs, _fecSendCallback!);
    }

    internal void MarkClosed(bool removeFromRegistry = false)
    {
        Interlocked.Exchange(ref _closed, 1);
        _pending.Complete();
        _fecReceiver?.Dispose();
        if (removeFromRegistry
            && _registry.TryGetValue(FlowId, out QuicStreamUdpFlow? existing)
            && ReferenceEquals(existing, this))
        {
            _registry.TryRemove(FlowId, out _);
        }
    }

    internal void CancelMonitor()
    {
        try { _monitorCts.Cancel(); } catch (Exception) { }
    }

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _closed) != 0)
            throw new IOException("The QUIC-STREAM/1 UDP association is closed.");

        if (_fecSender is not null)
            return SendUdpFecAsync(datagram, cancellationToken);

        int negotiated = QuicStreamDatagramProtocol.GetMaxUdpPayload(_connection.MaxDatagramSendSize);
        int maxPayload = Math.Min(negotiated, _options.UdpOptions.MaxDatagramPayloadBytes);
        if (datagram.Length > maxPayload)
            return ValueTask.CompletedTask; // Best effort: oversized payloads are discarded and never split.

        if (datagram.Length + QuicStreamDatagramProtocol.DatagramHeaderLength <= MsQuicConnection.DatagramSendPoolSlotCapacity)
        {
            Span<byte> header = stackalloc byte[QuicStreamDatagramProtocol.DatagramHeaderLength];
            QuicStreamDatagramProtocol.WriteDatagramHeader(FlowId, header);
            try
            {
                // Best-effort fire-and-forget: a full wrapper send pool drops this datagram without blocking ingestion.
                Interlocked.Increment(ref UdpRuntimeCounters.ClientSendCalls);
                if (!_connection.TrySendDatagram(header, datagram.Span))
                    Interlocked.Increment(ref UdpRuntimeCounters.ClientPoolFullDropped);
                return ValueTask.CompletedTask;
            }
            catch (MsQuicException exception) when (exception.Error == MsQuicError.DatagramTooLarge)
            {
                // Path MTU or peer DATAGRAM limits can shrink below the previous value; drop best effort.
                return ValueTask.CompletedTask;
            }
            catch (Exception exception) when (exception is MsQuicException or ObjectDisposedException or InvalidOperationException)
            {
                MarkClosed();
                throw new IOException("The QUIC-STREAM/1 UDP datagram could not be sent because the association closed.", exception);
            }
        }

        // Keep pooled slots bounded at 2 KiB; rare jumbo datagrams use the awaiting allocation path instead.
        return SendThroughAwaitablePathAsync(datagram, cancellationToken);
    }

    private async ValueTask SendThroughAwaitablePathAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        byte[] encoded;
        try
        {
            encoded = QuicStreamDatagramProtocol.EncodeDatagram(FlowId, datagram.Span);
        }
        catch (ArgumentOutOfRangeException)
        {
            return;
        }
        try
        {
            await _connection.SendDatagramAsync(encoded, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (MsQuicException exception) when (exception.Error == MsQuicError.DatagramTooLarge)
        {
        }
        catch (Exception exception) when (exception is MsQuicException or ObjectDisposedException or InvalidOperationException)
        {
            MarkClosed();
            throw new IOException("The QUIC-STREAM/1 UDP datagram could not be sent because the association closed.", exception);
        }
    }

    private ValueTask SendUdpFecAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        int maxPayload = QuicUdpFecSupport.GetMaxPlainPayload(
            _connection.MaxDatagramSendSize, _options.UdpOptions.MaxDatagramPayloadBytes);
        if (datagram.Length > maxPayload)
            return ValueTask.CompletedTask; // Best effort: oversized payloads are discarded and never split.
        if (datagram.Length + UdpFecProtocol.PlainHeaderLength > MsQuicConnection.DatagramSendPoolSlotCapacity)
            return SendUdpFecJumboAsync(datagram, cancellationToken);
        try
        {
            _fecSender!.Send(datagram.Span, Environment.TickCount64, _fecSendCallback!);
            return ValueTask.CompletedTask;
        }
        catch (MsQuicException exception) when (exception.Error == MsQuicError.DatagramTooLarge)
        {
            return ValueTask.CompletedTask;
        }
        catch (Exception exception) when (exception is MsQuicException or ObjectDisposedException or InvalidOperationException or IOException)
        {
            MarkClosed();
            throw new IOException("The QUIC-UDP-FEC/1 UDP datagram could not be sent because the association closed.", exception);
        }
    }

    private void SendUdpFecSegments(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        // Best-effort fire-and-forget: a full wrapper send pool drops this datagram without blocking ingestion.
        Interlocked.Increment(ref UdpRuntimeCounters.ClientSendCalls);
        if (!_connection.TrySendDatagram(first, second))
            Interlocked.Increment(ref UdpRuntimeCounters.ClientPoolFullDropped);
    }

    private async ValueTask SendUdpFecJumboAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        byte[] encoded = new byte[UdpFecProtocol.PlainHeaderLength + datagram.Length];
        UdpFecDatagramCodec.EncodePlain(FlowId, datagram.Span, encoded);
        try
        {
            await _connection.SendDatagramAsync(encoded, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (MsQuicException exception) when (exception.Error == MsQuicError.DatagramTooLarge)
        {
        }
        catch (Exception exception) when (exception is MsQuicException or ObjectDisposedException or InvalidOperationException)
        {
            MarkClosed();
            throw new IOException("The QUIC-UDP-FEC/1 UDP datagram could not be sent because the association closed.", exception);
        }
    }

    public ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        return _pending.ReceiveAsync(cancellationToken);
    }

    ValueTask<EntryDatagram?> IEntryUdpFlowInlineReceive.ReceiveInlineAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        return _pending.ReceiveAsync(cancellationToken, allowInlineContinuation: true);
    }

    bool IEntryUdpFlowBatchReceive.TryReceiveOne(out EntryDatagram datagram)
    {
        if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _closed) != 0)
        {
            datagram = default;
            return false;
        }
        return _pending.TryReceiveOne(out datagram);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        MarkClosed(removeFromRegistry: true);
        CancelMonitor();
        try { _controlStream.CompleteWrites(); } catch (Exception) { }
        try
        {
            await _controlStream.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch (Exception)
        {
            try { _controlStream.Abort(MsQuicAbortDirection.Both, QuicStreamProtocol.ClientAbortCode); } catch (Exception) { }
        }
        // EntryServer waits for its UDP pump before disposing the flow; draining returns any last delivered buffer.
        CompleteAndDrainPending();
        try { _monitorCts.Dispose(); } catch (Exception) { }
    }

    private void CompleteAndDrainPending() => _pending.CompleteAndDrain();
}
