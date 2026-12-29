using System.Collections.Concurrent;
using System.Threading.Channels;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;

namespace TsubasaSharp.QuicStreams;

/// <summary>
/// One established client-side UDP association over QUIC-STREAM/1: a reliable control stream kept
/// open for association lifetime plus best-effort sibling DATAGRAM frames. Datagrams are queued in
/// a bounded per-flow channel; overflow datagrams are discarded, never retransmitted or split.
/// </summary>
internal sealed class QuicStreamUdpFlow : IEntryUdpFlow
{
    private readonly MsQuicConnection _connection;
    private readonly MsQuicStream _controlStream;
    private readonly QuicStreamClientOptions _options;
    private readonly ConcurrentDictionary<uint, QuicStreamUdpFlow> _registry;
    private readonly Channel<ReadOnlyMemory<byte>> _pending;
    private readonly CancellationTokenSource _monitorCts;
    private int _closed;
    private int _disposed;

    internal QuicStreamUdpFlow(
        MsQuicConnection connection,
        MsQuicStream controlStream,
        uint flowId,
        QuicStreamClientOptions options,
        ConcurrentDictionary<uint, QuicStreamUdpFlow> registry,
        CancellationToken lifetimeToken)
    {
        _connection = connection;
        _controlStream = controlStream;
        FlowId = flowId;
        _options = options;
        _registry = registry;
        _pending = Channel.CreateBounded<ReadOnlyMemory<byte>>(new BoundedChannelOptions(options.UdpOptions.MaxPendingDatagramsPerFlow)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.DropOldest,
        });
        _monitorCts = CancellationTokenSource.CreateLinkedTokenSource(lifetimeToken);
    }

    internal uint FlowId { get; }

    internal MsQuicStream ControlStream => _controlStream;

    internal CancellationToken MonitorToken => _monitorCts.Token;

    internal void OnDatagram(ReadOnlyMemory<byte> payload)
    {
        if (Volatile.Read(ref _closed) != 0 || Volatile.Read(ref _disposed) != 0) return;
        if (payload.Length > _options.UdpOptions.MaxDatagramPayloadBytes) return;
        _pending.Writer.TryWrite(payload);
    }

    internal void MarkClosed(bool removeFromRegistry = false)
    {
        Interlocked.Exchange(ref _closed, 1);
        _pending.Writer.TryComplete();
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

    public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _closed) != 0)
            throw new IOException("The QUIC-STREAM/1 UDP association is closed.");

        int negotiated = QuicStreamDatagramProtocol.GetMaxUdpPayload(_connection.MaxDatagramSendSize);
        int maxPayload = Math.Min(negotiated, _options.UdpOptions.MaxDatagramPayloadBytes);
        if (datagram.Length > maxPayload)
            return; // Best effort: oversized payloads are discarded and never split.

        byte[] encoded = QuicStreamDatagramProtocol.EncodeDatagram(FlowId, datagram.Span);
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
            // Path MTU or peer DATAGRAM limits can shrink below the previous value; drop best effort.
        }
        catch (Exception exception) when (exception is MsQuicException or ObjectDisposedException or InvalidOperationException)
        {
            MarkClosed();
            throw new IOException("The QUIC-STREAM/1 UDP datagram could not be sent because the association closed.", exception);
        }
    }

    public async ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        while (await _pending.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (_pending.Reader.TryRead(out ReadOnlyMemory<byte> payload))
                return new EntryDatagram(payload);
        }
        return null;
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
        try { _monitorCts.Dispose(); } catch (Exception) { }
    }
}
