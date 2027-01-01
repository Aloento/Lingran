using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.StreamCore;

namespace Lingran.FastTcp.Appearance;

/// <summary>Configuration for one unreliable fake-TCP appearance session bound to a fixed pseudo 4-tuple.</summary>
public sealed class FakeTcpAppearanceSessionOptions
{
    public IPEndPoint LocalEndPoint { get; init; } = null!;
    public IPEndPoint RemoteEndPoint { get; init; } = null!;
    public uint InitialSendSequence { get; init; }
    public uint InitialAcknowledgmentSequence { get; init; }
    public ushort ReceiveWindow { get; init; } = FakeTcpAppearanceCodec.DefaultWindow;
    public int MaxSendQueueDatagrams { get; init; } = 4096;
    public int MaxInboundDatagrams { get; init; } = 4096;
    public long MaxInboundBytes { get; init; } = 8L << 20;
    /// <summary>Upper bound for one datagram payload; deliberately generic (not tied to 1400 or 1440 bytes).</summary>
    public int MaxDatagramBytes { get; init; } = 65000;

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(LocalEndPoint);
        ArgumentNullException.ThrowIfNull(RemoteEndPoint);
        if (LocalEndPoint.Address.AddressFamily != RemoteEndPoint.Address.AddressFamily)
            throw new ArgumentException("Local and remote endpoints must use the same address family.");
        if (LocalEndPoint.Port is < 1 or > 65535 || RemoteEndPoint.Port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(LocalEndPoint), "Pseudo-TCP ports must be in 1..65535.");
        if (MaxSendQueueDatagrams < 1) throw new ArgumentOutOfRangeException(nameof(MaxSendQueueDatagrams));
        if (MaxInboundDatagrams < 1) throw new ArgumentOutOfRangeException(nameof(MaxInboundDatagrams));
        if (MaxInboundBytes < 1) throw new ArgumentOutOfRangeException(nameof(MaxInboundBytes));
        if (MaxDatagramBytes is < 1 or > 65000) throw new ArgumentOutOfRangeException(nameof(MaxDatagramBytes));
    }
}

public sealed record FakeTcpAppearanceTransportStats(
    long DatagramsSent, long BytesSent, long DatagramsReceived, long BytesReceived,
    long DiscardedAcceptedDatagrams, long DiscardedAcceptedBytes, long RejectedSendQueueFull,
    long DroppedInboundQueueFull, long SendFailures, long WireBytesSent);

/// <summary>
/// Unreliable datagram transport that presents an existing StreamCore session as TCP-looking packets. Every accepted
/// datagram is one TCP segment; no TCP retransmission, congestion control, pacing, RACK or tail-loss probe exists here.
/// Loss is intentional and must be recovered above by StreamCore parity/HARQ/repair. The synchronous Send path is safe
/// for a single caller thread concurrently with the receive side and the internal ordered send pump.
/// </summary>
public sealed class FakeTcpAppearanceSessionTransport : IStreamCoreDatagramTransport, IStreamCoreSyncSendTransport,
    IStreamCoreFairRateRequiredTransport, IStreamCoreClosedAwareTransport
{
    private sealed record OutboundItem(byte[] Packet, int PayloadLength);

    private readonly FakeTcpAppearanceSessionOptions _options;
    private readonly Action<byte[]> _sendPacket;
    private readonly Channel<OutboundItem> _outbound;
    private readonly Task _pumpTask;
    private readonly CancellationTokenSource _pumpCts = new();
    private readonly CancellationTokenSource _receiveStop = new();
    private readonly object _sequenceGate = new();
    private readonly object _inboundGate = new();
    private readonly Queue<byte[]> _inbound = new();
    private readonly SemaphoreSlim _inboundSignal = new(0, int.MaxValue);
    private uint _sendSequence;
    private uint _acknowledgmentSequence;
    private long _inboundBytes;
    private int _disposed;
    private int _peerAborted;
    private Exception? _sendFault;
    private long _datagramsSent, _bytesSent, _wireBytesSent, _datagramsReceived, _bytesReceived;
    private long _discardedDatagrams, _discardedBytes, _rejectedQueueFull, _droppedInboundFull, _sendFailures;

    public FakeTcpAppearanceSessionTransport(FakeTcpAppearanceSessionOptions options, Action<byte[]> sendPacket)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(sendPacket);
        options.Validate();
        _options = options;
        _sendPacket = sendPacket;
        _sendSequence = options.InitialSendSequence;
        _acknowledgmentSequence = options.InitialAcknowledgmentSequence;
        _outbound = Channel.CreateBounded<OutboundItem>(new BoundedChannelOptions(options.MaxSendQueueDatagrams)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
        _pumpTask = Task.Run(PumpOutboundAsync);
    }

    public IPEndPoint LocalEndPoint => _options.LocalEndPoint;
    public IPEndPoint RemoteEndPoint => _options.RemoteEndPoint;
    public bool IsClosed => Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _peerAborted) != 0;
    public uint SendSequence { get { lock (_sequenceGate) return _sendSequence; } }
    public uint AcknowledgmentSequence { get { lock (_sequenceGate) return _acknowledgmentSequence; } }

    public FakeTcpAppearanceTransportStats GetStats() => new(
        Interlocked.Read(ref _datagramsSent), Interlocked.Read(ref _bytesSent),
        Interlocked.Read(ref _datagramsReceived), Interlocked.Read(ref _bytesReceived),
        Interlocked.Read(ref _discardedDatagrams), Interlocked.Read(ref _discardedBytes),
        Interlocked.Read(ref _rejectedQueueFull), Interlocked.Read(ref _droppedInboundFull),
        Interlocked.Read(ref _sendFailures), Interlocked.Read(ref _wireBytesSent));

    private OutboundItem BuildItem(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length > _options.MaxDatagramBytes)
            throw new ArgumentOutOfRangeException(nameof(datagram), "The datagram exceeds the appearance session maximum.");
        lock (_sequenceGate)
        {
            uint sequence = _sendSequence;
            uint acknowledgment = _acknowledgmentSequence;
            byte[] packet = datagram.Length == 0
                ? FakeTcpAppearanceCodec.BuildPacket(_options.LocalEndPoint, _options.RemoteEndPoint, sequence, acknowledgment,
                    FastTcpFlags.Ack, default, _options.ReceiveWindow)
                : FakeTcpAppearanceCodec.BuildData(_options.LocalEndPoint, _options.RemoteEndPoint, sequence, acknowledgment,
                    datagram, _options.ReceiveWindow);
            _sendSequence = unchecked(sequence + (uint)datagram.Length);
            return new OutboundItem(packet, datagram.Length);
        }
    }

    private void ThrowIfUnavailable()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Volatile.Read(ref _peerAborted) != 0) throw new IOException("The fake-TCP appearance session was reset by its peer.");
        if (Volatile.Read(ref _sendFault) is Exception fault) throw new IOException("The fake-TCP appearance send pump failed.", fault);
    }

    /// <summary>Synchronous fast path: accepts into a bounded ordered queue, throws when closed/full/faulted.</summary>
    public void Send(ReadOnlySpan<byte> datagram)
    {
        ThrowIfUnavailable();
        OutboundItem item = BuildItem(datagram);
        if (!_outbound.Writer.TryWrite(item))
        {
            Interlocked.Increment(ref _rejectedQueueFull);
            ThrowIfUnavailable();
            throw new InvalidOperationException("The fake-TCP appearance send queue is closed or full; the datagram was not accepted.");
        }
    }

    public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfUnavailable();
        OutboundItem item = BuildItem(datagram.Span);
        try
        {
            await _outbound.Writer.WriteAsync(item, cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException)
        {
            Interlocked.Increment(ref _rejectedQueueFull);
            ThrowIfUnavailable();
            throw;
        }
    }

    private async Task PumpOutboundAsync()
    {
        try
        {
            while (await _outbound.Reader.WaitToReadAsync(_pumpCts.Token).ConfigureAwait(false))
            {
                while (_outbound.Reader.TryRead(out OutboundItem? item))
                {
                    if (_pumpCts.IsCancellationRequested) { Discard(item); continue; }
                    try
                    {
                        _sendPacket(item.Packet);
                        Interlocked.Increment(ref _datagramsSent);
                        Interlocked.Add(ref _bytesSent, item.PayloadLength);
                        Interlocked.Add(ref _wireBytesSent, item.Packet.Length);
                    }
                    catch (Exception exception)
                    {
                        Interlocked.Increment(ref _sendFailures);
                        Volatile.Write(ref _sendFault, exception);
                        Discard(item);
                        DrainOutbound();
                        _outbound.Writer.TryComplete(exception);
                        return;
                    }
                }
            }
        }
        catch (OperationCanceledException) { }
        finally { DrainOutbound(); }
    }

    private void Discard(OutboundItem item)
    {
        Interlocked.Increment(ref _discardedDatagrams);
        Interlocked.Add(ref _discardedBytes, item.PayloadLength);
    }

    private void DrainOutbound()
    {
        while (_outbound.Reader.TryRead(out OutboundItem? item)) Discard(item);
    }

    private void ClearInbound()
    {
        lock (_inboundGate)
        {
            while (_inbound.Count > 0)
            {
                byte[] payload = _inbound.Dequeue();
                _inboundBytes -= payload.Length;
                Interlocked.Increment(ref _discardedDatagrams);
                Interlocked.Add(ref _discardedBytes, payload.Length);
            }
            _inboundBytes = 0;
        }
    }

    /// <summary>Delivers one parsed TCP payload into the bounded inbound datagram queue. Returns false when dropped.</summary>
    public bool DeliverPayload(ReadOnlySpan<byte> payload, uint sequenceNumber)
    {
        if (IsClosed) return false;
        lock (_sequenceGate) _acknowledgmentSequence = unchecked(sequenceNumber + (uint)payload.Length);
        if (payload.Length == 0) return true;
        lock (_inboundGate)
        {
            if (_inbound.Count >= _options.MaxInboundDatagrams || _inboundBytes + payload.Length > _options.MaxInboundBytes)
            {
                Interlocked.Increment(ref _droppedInboundFull);
                return false;
            }
            _inbound.Enqueue(payload.ToArray());
            _inboundBytes += payload.Length;
        }
        Interlocked.Increment(ref _datagramsReceived);
        Interlocked.Add(ref _bytesReceived, payload.Length);
        _inboundSignal.Release();
        return true;
    }

    public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Volatile.Read(ref _peerAborted) != 0) throw new IOException("The fake-TCP appearance session was reset by its peer.");
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _receiveStop.Token);
        while (true)
        {
            await _inboundSignal.WaitAsync(linked.Token).ConfigureAwait(false);
            byte[]? payload = null;
            lock (_inboundGate)
            {
                if (_inbound.Count > 0)
                {
                    payload = _inbound.Dequeue();
                    _inboundBytes -= payload.Length;
                }
            }
            if (payload is null) continue;
            if (payload.Length > buffer.Length)
                throw new InvalidOperationException($"The receive buffer ({buffer.Length} bytes) is smaller than the delivered datagram ({payload.Length} bytes).");
            payload.AsSpan().CopyTo(buffer.Span);
            return payload.Length;
        }
    }

    /// <summary>Marks a peer RST: buffered datagrams are discarded and waiting receives fail.</summary>
    public void AbortFromPeer()
    {
        if (Interlocked.Exchange(ref _peerAborted, 1) != 0) return;
        ClearInbound();
        _pumpCts.Cancel();
        _outbound.Writer.TryComplete(new IOException("The fake-TCP appearance session was reset by its peer."));
        _receiveStop.Cancel();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _outbound.Writer.TryComplete();
        _pumpCts.Cancel();
        try { await _pumpTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
        catch (Exception) { }
        DrainOutbound();
        ClearInbound();
        _receiveStop.Cancel();
    }
}
