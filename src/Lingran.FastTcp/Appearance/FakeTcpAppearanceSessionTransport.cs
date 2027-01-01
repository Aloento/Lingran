using System.Buffers;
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
    /// <summary>When non-null, each TCP payload is an outer TLS application-data record masking the inner datagram header.</summary>
    public byte[]? TlsRecordLookMaskKey { get; init; }
    /// <summary>IP MTU budget enforced on emitted packets and on record-look datagrams. Defaults to 1500 bytes.</summary>
    public int MtuBytes { get; init; } = FakeTcpTlsRecordLook.StandardMtuBytes;
    /// <summary>When true, every emitted data segment and pure ACK carries TCP timestamps (12 option bytes).</summary>
    public bool EnableTimestamps { get; init; }
    public uint InitialSendTimestamp { get; init; }
    public uint InitialPeerTimestamp { get; init; }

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
        if (MtuBytes is < 576 or > 65535) throw new ArgumentOutOfRangeException(nameof(MtuBytes));
        if (TlsRecordLookMaskKey is not null && TlsRecordLookMaskKey.Length < FakeTcpTlsRecordLook.MinimumMaskKeyBytes)
            throw new ArgumentException("The record-look mask key must be at least 16 bytes.", nameof(TlsRecordLookMaskKey));
    }
}

public sealed record FakeTcpAppearanceTransportStats(
    long DatagramsSent, long BytesSent, long DatagramsReceived, long BytesReceived,
    long DiscardedAcceptedDatagrams, long DiscardedAcceptedBytes, long RejectedSendQueueFull,
    long DroppedInboundQueueFull, long SendFailures, long WireBytesSent)
{
    /// <summary>TCP payloads rejected because they were not a valid record-look application-data record.</summary>
    public long RejectedRecordLookSegments { get; init; }
    /// <summary>TCP payload bytes rejected because they were not a valid record-look application-data record.</summary>
    public long RejectedRecordLookBytes { get; init; }
}

/// <summary>
/// Unreliable datagram transport that presents an existing StreamCore session as TCP-looking packets. Every accepted
/// datagram is one TCP segment; no TCP retransmission, congestion control, pacing, RACK or tail-loss probe exists here.
/// Loss is intentional and must be recovered above by StreamCore parity/HARQ/repair. The synchronous Send path is safe
/// for a single caller thread concurrently with the receive side and the internal ordered send pump.
/// </summary>
public sealed class FakeTcpAppearanceSessionTransport : IStreamCoreDatagramTransport, IStreamCoreSyncSendTransport,
    IStreamCoreFairRateRequiredTransport, IStreamCoreClosedAwareTransport, IStreamCoreSyncBatchReceiveTransport
{
    private sealed record OutboundItem(byte[] Packet, int PayloadLength);
    private readonly struct InboundItem
    {
        public InboundItem(byte[] buffer, int length) { Buffer = buffer; Length = length; }
        public byte[] Buffer { get; }
        public int Length { get; }
    }

    private readonly FakeTcpAppearanceSessionOptions _options;
    private readonly Action<byte[]> _sendPacket;
    private readonly byte[]? _recordLookKey;
    private readonly bool _isIpv6;
    private readonly Channel<OutboundItem> _outbound;
    private readonly Task _pumpTask;
    private readonly CancellationTokenSource _pumpCts = new();
    private readonly CancellationTokenSource _receiveStop = new();
    private readonly object _sequenceGate = new();
    private readonly object _inboundGate = new();
    private readonly Queue<InboundItem> _inbound = new();
    private int _inboundQueued;
    private readonly SemaphoreSlim _inboundSignal = new(0, int.MaxValue);
    private uint _sendSequence;
    private uint _acknowledgmentSequence;
    private uint _sendTimestamp;
    private uint _peerTimestamp;
    private long _lastTimestampTick;
    private long _inboundBytes;
    private int _disposed;
    private int _peerAborted;
    private Exception? _sendFault;
    private long _datagramsSent, _bytesSent, _wireBytesSent, _datagramsReceived, _bytesReceived;
    private long _discardedDatagrams, _discardedBytes, _rejectedQueueFull, _droppedInboundFull, _sendFailures;
    private long _rejectedRecordSegments, _rejectedRecordBytes;

    public FakeTcpAppearanceSessionTransport(FakeTcpAppearanceSessionOptions options, Action<byte[]> sendPacket)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(sendPacket);
        options.Validate();
        _options = options;
        _sendPacket = sendPacket;
        _recordLookKey = options.TlsRecordLookMaskKey is { } key ? key.ToArray() : null;
        _isIpv6 = options.LocalEndPoint.Address.AddressFamily == AddressFamily.InterNetworkV6;
        _sendSequence = options.InitialSendSequence;
        _acknowledgmentSequence = options.InitialAcknowledgmentSequence;
        _sendTimestamp = options.InitialSendTimestamp;
        _peerTimestamp = options.InitialPeerTimestamp;
        _lastTimestampTick = Environment.TickCount64;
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
    public bool RecordLookEnabled => _recordLookKey is not null;

    public FakeTcpAppearanceTransportStats GetStats() => new(
        Interlocked.Read(ref _datagramsSent), Interlocked.Read(ref _bytesSent),
        Interlocked.Read(ref _datagramsReceived), Interlocked.Read(ref _bytesReceived),
        Interlocked.Read(ref _discardedDatagrams), Interlocked.Read(ref _discardedBytes),
        Interlocked.Read(ref _rejectedQueueFull), Interlocked.Read(ref _droppedInboundFull),
        Interlocked.Read(ref _sendFailures), Interlocked.Read(ref _wireBytesSent))
    {
        RejectedRecordLookSegments = Interlocked.Read(ref _rejectedRecordSegments),
        RejectedRecordLookBytes = Interlocked.Read(ref _rejectedRecordBytes),
    };

    private OutboundItem BuildItem(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length > _options.MaxDatagramBytes)
            throw new ArgumentOutOfRangeException(nameof(datagram), "The datagram exceeds the appearance session maximum.");
        lock (_sequenceGate)
        {
            uint sequence = _sendSequence;
            uint acknowledgment = _acknowledgmentSequence;
            byte[]? timestampOptions = null;
            if (_options.EnableTimestamps)
            {
                long now = Environment.TickCount64;
                if (now > _lastTimestampTick) _sendTimestamp = unchecked(_sendTimestamp + (uint)(now - _lastTimestampTick));
                _lastTimestampTick = now;
                timestampOptions = FastTcpPacketWriter.BuildTimestampOptions(_sendTimestamp, _peerTimestamp);
            }
            ReadOnlySpan<byte> options = timestampOptions is null ? default : timestampOptions;
            byte[] packet;
            int wirePayloadLength;
            if (datagram.Length == 0)
            {
                packet = FakeTcpAppearanceCodec.BuildPacket(_options.LocalEndPoint, _options.RemoteEndPoint, sequence, acknowledgment,
                    FastTcpFlags.Ack, default, _options.ReceiveWindow, options);
                wirePayloadLength = 0;
            }
            else if (_recordLookKey is not null)
            {
                byte[] record = FakeTcpTlsRecordLook.Encode(datagram, _recordLookKey, _options.MtuBytes, _isIpv6, _options.EnableTimestamps);
                packet = FakeTcpAppearanceCodec.BuildPacket(_options.LocalEndPoint, _options.RemoteEndPoint, sequence, acknowledgment,
                    FastTcpFlags.Ack | FastTcpFlags.Psh, record, _options.ReceiveWindow, options);
                wirePayloadLength = record.Length;
            }
            else
            {
                packet = FakeTcpAppearanceCodec.BuildData(_options.LocalEndPoint, _options.RemoteEndPoint, sequence, acknowledgment,
                    datagram, _options.ReceiveWindow, options);
                wirePayloadLength = datagram.Length;
            }
            if (packet.Length > _options.MtuBytes)
                throw new ArgumentOutOfRangeException(nameof(datagram), $"Appearance packet of {packet.Length} bytes exceeds the configured MTU {_options.MtuBytes}.");
            _sendSequence = unchecked(sequence + (uint)wirePayloadLength);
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
            int discarded = 0;
            long discardedBytes = 0;
            while (_inbound.Count > 0)
            {
                InboundItem item = _inbound.Dequeue();
                ArrayPool<byte>.Shared.Return(item.Buffer);
                discarded++;
                discardedBytes += item.Length;
            }
            _inboundQueued = 0;
            _inboundBytes = 0;
            if (discarded > 0)
            {
                Interlocked.Add(ref _discardedDatagrams, discarded);
                Interlocked.Add(ref _discardedBytes, discardedBytes);
            }
        }
    }

    /// <summary>Delivers one parsed raw datagram payload (no record-look decoding). Returns false when dropped.</summary>
    public bool DeliverPayload(ReadOnlySpan<byte> payload, uint sequenceNumber)
    {
        if (IsClosed) return false;
        AdvanceAcknowledgment(sequenceNumber, payload.Length);
        if (payload.Length == 0) return true;
        return EnqueueDatagram(payload);
    }

    /// <summary>
    /// Decodes an optional outer TLS record look from TCP payload bytes and returns the inner datagram. When record
    /// look is disabled this copies the TCP payload unchanged. Invalid records are counted and return false.
    /// </summary>
    public bool TryDecodeSegment(ReadOnlySpan<byte> tcpPayload, out byte[] datagram)
    {
        if (_recordLookKey is null)
        {
            datagram = tcpPayload.ToArray();
            return true;
        }
        if (FakeTcpTlsRecordLook.TryDecode(tcpPayload, _recordLookKey, out datagram, out _)) return true;
        Interlocked.Increment(ref _rejectedRecordSegments);
        Interlocked.Add(ref _rejectedRecordBytes, tcpPayload.Length);
        return false;
    }

    /// <summary>Delivers one parsed TCP segment payload (decoding the record look when negotiated).</summary>
    public bool DeliverTcpPayload(ReadOnlySpan<byte> tcpPayload, uint sequenceNumber, uint? peerTimestampValue = null)
    {
        if (IsClosed) return false;
        if (peerTimestampValue.HasValue)
        {
            lock (_sequenceGate) _peerTimestamp = peerTimestampValue.Value;
        }
        AdvanceAcknowledgment(sequenceNumber, tcpPayload.Length);
        if (tcpPayload.Length == 0) return true;
        ReadOnlySpan<byte> datagram;
        byte[]? decoded = null;
        if (_recordLookKey is not null)
        {
            if (!FakeTcpTlsRecordLook.TryDecode(tcpPayload, _recordLookKey, out byte[] inner, out _))
            {
                Interlocked.Increment(ref _rejectedRecordSegments);
                Interlocked.Add(ref _rejectedRecordBytes, tcpPayload.Length);
                return false;
            }
            decoded = inner;
            datagram = inner;
        }
        else
        {
            datagram = tcpPayload;
        }
        _ = decoded;
        return EnqueueDatagram(datagram);
    }

    private void AdvanceAcknowledgment(uint sequenceNumber, int wireLength)
    {
        if (wireLength <= 0) return;
        uint candidate = unchecked(sequenceNumber + (uint)wireLength);
        lock (_sequenceGate)
        {
            if (unchecked((int)(candidate - _acknowledgmentSequence)) > 0) _acknowledgmentSequence = candidate;
        }
    }

    private bool EnqueueDatagram(ReadOnlySpan<byte> payload)
    {
        byte[] rented = ArrayPool<byte>.Shared.Rent(payload.Length);
        payload.CopyTo(rented);
        lock (_inboundGate)
        {
            if (IsClosed)
            {
                ArrayPool<byte>.Shared.Return(rented);
                return false;
            }
            if (_inboundQueued >= _options.MaxInboundDatagrams || _inboundBytes + payload.Length > _options.MaxInboundBytes)
            {
                ArrayPool<byte>.Shared.Return(rented);
                Interlocked.Increment(ref _droppedInboundFull);
                return false;
            }
            _inbound.Enqueue(new InboundItem(rented, payload.Length));
            _inboundQueued++;
            _inboundBytes += payload.Length;
        }
        Interlocked.Increment(ref _datagramsReceived);
        Interlocked.Add(ref _bytesReceived, payload.Length);
        _inboundSignal.Release();
        return true;
    }

    /// <summary>Marks a peer RST: buffered datagrams are discarded and waiting receives fail.</summary>
    public void AbortFromPeer()
    {
        if (Interlocked.Exchange(ref _peerAborted, 1) != 0) return;
        ClearInbound();
        _pumpCts.Cancel();
        _outbound.Writer.TryComplete(new IOException("The fake-TCP appearance session was reset by its peer."));
        _receiveStop.Cancel();
        // Wake synchronous batch receivers; they re-check the closed flags above before waiting again.
        _inboundSignal.Release(2);
    }

    /// <summary>Sends an explicit RST for this flow to the peer (used when a pending handshake expires).</summary>
    public void SendReset()
    {
        try
        {
            byte[] packet;
            lock (_sequenceGate)
            {
                packet = FakeTcpAppearanceCodec.BuildPacket(_options.LocalEndPoint, _options.RemoteEndPoint,
                    _sendSequence, _acknowledgmentSequence, FastTcpFlags.Rst | FastTcpFlags.Ack, default, _options.ReceiveWindow);
            }
            _sendPacket(packet);
        }
        catch (Exception) { }
    }

    public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Volatile.Read(ref _peerAborted) != 0) throw new IOException("The fake-TCP appearance session was reset by its peer.");
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _receiveStop.Token);
        while (true)
        {
            await _inboundSignal.WaitAsync(linked.Token).ConfigureAwait(false);
            InboundItem item = default;
            bool got = false;
            lock (_inboundGate)
            {
                if (_inbound.Count > 0)
                {
                    item = _inbound.Dequeue();
                    _inboundQueued--;
                    _inboundBytes -= item.Length;
                    got = true;
                }
            }
            if (!got) continue;
            try
            {
                if (item.Length > buffer.Length)
                    throw new InvalidOperationException($"The receive buffer ({buffer.Length} bytes) is smaller than the delivered datagram ({item.Length} bytes).");
                item.Buffer.AsSpan(0, item.Length).CopyTo(buffer.Span);
                return item.Length;
            }
            finally { ArrayPool<byte>.Shared.Return(item.Buffer); }
        }
    }

    /// <summary>
    /// Synchronous zero-copy batch receive for the StreamCore shared-batch loop. Returns pooled-buffer leases up to
    /// destination.Length; each lease must be released exactly once through <see cref="Release"/> or
    /// <see cref="StreamCoreInboundDatagram.Release"/>. Close/peer-RST wakes a blocked receiver and fails closed.
    /// </summary>
    public int ReceiveBatch(StreamCoreInboundDatagram[] destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (destination.Length == 0) throw new ArgumentException("Destination must hold at least one datagram.", nameof(destination));
        cancellationToken.ThrowIfCancellationRequested();
        while (true)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (Volatile.Read(ref _peerAborted) != 0) throw new IOException("The fake-TCP appearance session was reset by its peer.");
            int count = 0;
            lock (_inboundGate)
            {
                while (count < destination.Length && _inbound.Count > 0)
                {
                    InboundItem item = _inbound.Dequeue();
                    _inboundQueued--;
                    _inboundBytes -= item.Length;
                    destination[count++] = new StreamCoreInboundDatagram(this, item.Buffer, item.Length);
                }
            }
            if (count > 0) return count;
            _inboundSignal.Wait(cancellationToken);
        }
    }

    /// <summary>Returns the pooled buffer behind a batch-receive lease.</summary>
    public void Release(StreamCoreInboundDatagram datagram)
    {
        byte[]? buffer = datagram.Buffer;
        if (buffer is not null) ArrayPool<byte>.Shared.Return(buffer);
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
        _inboundSignal.Release(2);
    }
}
