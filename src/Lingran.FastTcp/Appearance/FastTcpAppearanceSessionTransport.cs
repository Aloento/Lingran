using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Lingran.StreamCore;

namespace Lingran.FastTcp.Appearance;

/// <summary>Allocation-free appearance hook invoked synchronously with a datagram before it enters the inbound FIFO.</summary>
internal delegate bool FastTcpAppearanceDataInterceptor(FastTcpAppearanceSessionTransport transport, ReadOnlySpan<byte> payload);

/// <summary>Configuration for one unreliable FastTCP appearance session bound to a fixed pseudo 4-tuple.</summary>
public sealed class FastTcpAppearanceSessionOptions
{
    public IPEndPoint LocalEndPoint { get; init; } = null!;
    public IPEndPoint RemoteEndPoint { get; init; } = null!;
    public uint InitialSendSequence { get; init; }
    public uint InitialAcknowledgmentSequence { get; init; }
    public ushort ReceiveWindow { get; init; } = FastTcpAppearanceCodec.DefaultWindow;
    public int MaxSendQueueDatagrams { get; init; } = 4096;
    public int MaxInboundDatagrams { get; init; } = 4096;
    public long MaxInboundBytes { get; init; } = 8L << 20;
    /// <summary>Upper bound for one datagram payload; deliberately generic (not tied to 1400, 1440 or 1412 bytes).</summary>
    public int MaxDatagramBytes { get; init; } = 65000;
    /// <summary>When non-null, each TCP payload is an outer TLS application-data record masking the inner datagram header.</summary>
    public byte[]? TlsRecordLookMaskKey { get; init; }
    /// <summary>IP MTU budget enforced on emitted packets and on record-look datagrams. Defaults to 1500 bytes.</summary>
    public int MtuBytes { get; init; } = FastTcpTlsRecordLook.StandardMtuBytes;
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
        if (TlsRecordLookMaskKey is not null && TlsRecordLookMaskKey.Length < FastTcpTlsRecordLook.MinimumMaskKeyBytes)
            throw new ArgumentException("The record-look mask key must be at least 16 bytes.", nameof(TlsRecordLookMaskKey));
    }
}

/// <summary>
/// Allocation-free packet sink for appearance endpoints. The packet span is owned by the transport and is only valid
/// during the synchronous call; the sink must consume it before returning and must not retain the span.
/// </summary>
public interface IFastTcpPacketSink
{
    void Send(ReadOnlySpan<byte> packet);
}

public sealed record FastTcpAppearanceTransportStats(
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
public sealed class FastTcpAppearanceSessionTransport : IStreamCoreDatagramTransport, IStreamCoreSyncSendTransport,
    IStreamCoreFairRateRequiredTransport, IStreamCoreClosedAwareTransport, IStreamCoreSyncBatchReceiveTransport
{
    private readonly struct InboundItem
    {
        public InboundItem(byte[] buffer, int length) { Buffer = buffer; Length = length; }
        public byte[] Buffer { get; }
        public int Length { get; }
    }

    private readonly struct OutboundSlot
    {
        public OutboundSlot(byte[] buffer, int length, int payloadLength, bool pooled)
        {
            Buffer = buffer; Length = length; PayloadLength = payloadLength; Pooled = pooled;
        }
        public byte[] Buffer { get; }
        public int Length { get; }
        public int PayloadLength { get; }
        public bool Pooled { get; }
    }

    private readonly FastTcpAppearanceSessionOptions _options;
    private readonly Action<byte[]>? _legacySendPacket;
    private readonly IFastTcpPacketSink? _packetSink;
    private readonly byte[] _localAddressBytes;
    private readonly byte[] _remoteAddressBytes;
    private readonly bool _isIpv6;
    private readonly int _ipHeaderLength;
    private readonly byte[]? _recordLookKey;
    private readonly FastTcpTlsRecordLook.Masker? _recordLookMasker;
    private readonly object _outboundGate = new();
    private readonly object _sequenceGate = new();
    private readonly Queue<OutboundSlot> _outbound = new();
    private readonly Queue<TaskCompletionSource> _spaceWaiters = new();
    private readonly Thread _pumpThread;
    private readonly object _inboundGate = new();
    private readonly Queue<InboundItem> _inbound = new();
    private TaskCompletionSource? _inboundPulse;
    private int _batchWaiters;
    private int _inboundQueued;
    private readonly int _sendQueueCapacity;
    private bool _pumpStopping;
    private int _sendSequence;
    private int _acknowledgmentSequence;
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
    private byte[]? _retainedPacket;
    private int _retainedPayloadLength;

    public FastTcpAppearanceSessionTransport(FastTcpAppearanceSessionOptions options, Action<byte[]> sendPacket)
        : this(options, sendPacket, (IFastTcpPacketSink?)null)
    {
    }

    /// <summary>Creates a transport whose send path reuses pooled packet buffers and calls the span sink inline.</summary>
    public FastTcpAppearanceSessionTransport(FastTcpAppearanceSessionOptions options, IFastTcpPacketSink sendPacket)
        : this(options, null, sendPacket)
    {
    }

    private FastTcpAppearanceSessionTransport(FastTcpAppearanceSessionOptions options, Action<byte[]>? legacySendPacket, IFastTcpPacketSink? packetSink)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (legacySendPacket is null && packetSink is null) throw new ArgumentNullException(nameof(packetSink));
        options.Validate();
        _options = options;
        _legacySendPacket = legacySendPacket;
        _packetSink = packetSink;
        _recordLookKey = options.TlsRecordLookMaskKey is { } key ? key.ToArray() : null;
        _recordLookMasker = _recordLookKey is not null ? new FastTcpTlsRecordLook.Masker(_recordLookKey) : null;
        _sendSequence = unchecked((int)options.InitialSendSequence);
        _acknowledgmentSequence = unchecked((int)options.InitialAcknowledgmentSequence);
        _sendTimestamp = options.InitialSendTimestamp;
        _peerTimestamp = options.InitialPeerTimestamp;
        _lastTimestampTick = Environment.TickCount64;
        _sendQueueCapacity = options.MaxSendQueueDatagrams;
        _isIpv6 = options.LocalEndPoint.Address.AddressFamily == AddressFamily.InterNetworkV6;
        int addressLength = _isIpv6 ? 16 : 4;
        _ipHeaderLength = _isIpv6 ? 40 : 20;
        _localAddressBytes = new byte[addressLength];
        _remoteAddressBytes = new byte[addressLength];
        if (!options.LocalEndPoint.Address.TryWriteBytes(_localAddressBytes, out _)
            || !options.RemoteEndPoint.Address.TryWriteBytes(_remoteAddressBytes, out _))
            throw new ArgumentException("The appearance endpoint address could not be encoded.");
        _pumpThread = new Thread(PumpOutbound) { IsBackground = true, Name = "FastTcpAppearance-send" };
        _pumpThread.Start();
    }

    public IPEndPoint LocalEndPoint => _options.LocalEndPoint;
    public IPEndPoint RemoteEndPoint => _options.RemoteEndPoint;
    public bool IsClosed => Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _peerAborted) != 0;
    public bool RecordLookEnabled => _recordLookKey is not null;
    /// <summary>The initial client-to-server pseudo-TCP sequence number of this appearance session.</summary>
    public uint InitialSendSequence => _options.InitialSendSequence;
    /// <summary>The initial server-to-client pseudo-TCP acknowledgment number of this appearance session.</summary>
    public uint InitialAcknowledgmentSequence => _options.InitialAcknowledgmentSequence;
    /// <summary>Configured IP MTU budget for emitted appearance packets.</summary>
    public int MtuBytes => _options.MtuBytes;
    /// <summary>True when emitted segments carry TCP timestamps.</summary>
    public bool EnableTimestamps => _options.EnableTimestamps;
    public uint SendSequence => unchecked((uint)Volatile.Read(ref _sendSequence));
    public uint AcknowledgmentSequence => unchecked((uint)Volatile.Read(ref _acknowledgmentSequence));
    /// <summary>Number of application datagrams accepted into the inbound FIFO so far.</summary>
    internal long DatagramsReceived => Interlocked.Read(ref _datagramsReceived);

    public FastTcpAppearanceTransportStats GetStats() => new(
        Interlocked.Read(ref _datagramsSent), Interlocked.Read(ref _bytesSent),
        Interlocked.Read(ref _datagramsReceived), Interlocked.Read(ref _bytesReceived),
        Interlocked.Read(ref _discardedDatagrams), Interlocked.Read(ref _discardedBytes),
        Interlocked.Read(ref _rejectedQueueFull), Interlocked.Read(ref _droppedInboundFull),
        Interlocked.Read(ref _sendFailures), Interlocked.Read(ref _wireBytesSent))
    {
        RejectedRecordLookSegments = Interlocked.Read(ref _rejectedRecordSegments),
        RejectedRecordLookBytes = Interlocked.Read(ref _rejectedRecordBytes),
    };

    private int GetPacketLength(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length > _options.MaxDatagramBytes)
            throw new ArgumentOutOfRangeException(nameof(datagram), "The datagram exceeds the appearance session maximum.");
        int payloadLength = datagram.Length == 0
            ? 0
            : _recordLookKey is not null ? FastTcpTlsRecordLook.GetEncodedLength(datagram.Length) : datagram.Length;
        int optionsLength = _options.EnableTimestamps ? 12 : 0;
        int packetLength = checked(_ipHeaderLength + 20 + optionsLength + payloadLength);
        if (packetLength > _options.MtuBytes)
            throw new ArgumentOutOfRangeException(nameof(datagram), $"Appearance packet of {packetLength} bytes exceeds the configured MTU {_options.MtuBytes}.");
        return packetLength;
    }

    /// <summary>Builds the IP/TCP packet and advances send sequence/timestamp state atomically, returning its exact length.</summary>
    private int BuildWirePacket(Span<byte> destination, ReadOnlySpan<byte> datagram, int expectedPacketLength)
    {
        lock (_sequenceGate)
        {
            uint sequence = unchecked((uint)_sendSequence);
            uint acknowledgment = unchecked((uint)_acknowledgmentSequence);
            Span<byte> options = stackalloc byte[12];
            int optionsLength = 0;
            if (_options.EnableTimestamps)
            {
                long now = Environment.TickCount64;
                if (now > _lastTimestampTick) _sendTimestamp = unchecked(_sendTimestamp + (uint)(now - _lastTimestampTick));
                _lastTimestampTick = now;
                options[0] = 1; options[1] = 1; options[2] = 8; options[3] = 10;
                BinaryPrimitives.WriteUInt32BigEndian(options.Slice(4, 4), _sendTimestamp);
                BinaryPrimitives.WriteUInt32BigEndian(options.Slice(8, 4), _peerTimestamp);
                optionsLength = 12;
            }
            if (datagram.Length == 0)
            {
                WriteDataPacket(destination, default, options.Slice(0, optionsLength), sequence, acknowledgment);
                return expectedPacketLength;
            }
            if (_recordLookKey is null)
            {
                WriteDataPacket(destination, datagram, options.Slice(0, optionsLength), sequence, acknowledgment);
                Volatile.Write(ref _sendSequence, unchecked((int)(sequence + (uint)datagram.Length)));
                return expectedPacketLength;
            }
            int encodedLength = FastTcpTlsRecordLook.GetEncodedLength(datagram.Length);
            if (encodedLength <= 2048)
            {
                Span<byte> recordBuffer = stackalloc byte[2048];
                FastTcpTlsRecordLook.EncodeInto(_recordLookMasker!, recordBuffer, datagram, _options.MtuBytes, _isIpv6, _options.EnableTimestamps, sequence);
                WriteDataPacket(destination, recordBuffer.Slice(0, encodedLength), options.Slice(0, optionsLength), sequence, acknowledgment);
            }
            else
            {
                byte[] rented = ArrayPool<byte>.Shared.Rent(encodedLength);
                try
                {
                    FastTcpTlsRecordLook.EncodeInto(_recordLookMasker!, rented, datagram, _options.MtuBytes, _isIpv6, _options.EnableTimestamps, sequence);
                    WriteDataPacket(destination, rented.AsSpan(0, encodedLength), options.Slice(0, optionsLength), sequence, acknowledgment);
                }
                finally { ArrayPool<byte>.Shared.Return(rented); }
            }
            Volatile.Write(ref _sendSequence, unchecked((int)(sequence + (uint)encodedLength)));
            return expectedPacketLength;
        }
    }

    private void WriteDataPacket(Span<byte> destination, ReadOnlySpan<byte> payload, Span<byte> options, uint sequence, uint acknowledgment)
    {
        FastTcpFlags flags = payload.Length == 0 ? FastTcpFlags.Ack : FastTcpFlags.Ack | FastTcpFlags.Psh;
        FastTcpPacketWriter.WritePreencoded(destination, _isIpv6, _localAddressBytes, _remoteAddressBytes,
            _options.LocalEndPoint.Port, _options.RemoteEndPoint.Port, sequence, acknowledgment, flags,
            _options.ReceiveWindow, payload, options, 0);
    }

    private void SendControlPacket(ReadOnlySpan<byte> packet)
    {
        if (_legacySendPacket is not null)
            _legacySendPacket(packet.ToArray());
        else
            _packetSink!.Send(packet);
    }

    private void ThrowIfUnavailable()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Volatile.Read(ref _peerAborted) != 0) throw new IOException("The FastTCP appearance session was reset by its peer.");
        if (Volatile.Read(ref _sendFault) is Exception fault) throw new IOException("The FastTCP appearance send pump failed.", fault);
    }

    private static void ReturnSlot(in OutboundSlot slot)
    {
        if (slot.Pooled) ArrayPool<byte>.Shared.Return(slot.Buffer);
    }

    /// <summary>Synchronous fast path: accepts into a bounded ordered queue, throws when closed/full/faulted.</summary>
    public void Send(ReadOnlySpan<byte> datagram)
    {
        ThrowIfUnavailable();
        int packetLength = GetPacketLength(datagram);
        byte[] packet;
        bool pooled;
        if (_legacySendPacket is not null)
        {
            packet = new byte[packetLength];
            pooled = false;
        }
        else
        {
            packet = ArrayPool<byte>.Shared.Rent(packetLength);
            pooled = true;
        }
        try
        {
            BuildWirePacket(packet.AsSpan(0, packetLength), datagram, packetLength);
        }
        catch
        {
            if (pooled) ArrayPool<byte>.Shared.Return(packet);
            throw;
        }
        bool enqueued = false;
        try
        {
            lock (_outboundGate)
            {
                if (!_pumpStopping && _outbound.Count < _sendQueueCapacity)
                {
                    _outbound.Enqueue(new OutboundSlot(packet, packetLength, datagram.Length, pooled));
                    enqueued = true;
                    Monitor.Pulse(_outboundGate);
                    return;
                }
            }
            Interlocked.Increment(ref _rejectedQueueFull);
            ThrowIfUnavailable();
            throw new InvalidOperationException("The FastTCP appearance send queue is closed or full; the datagram was not accepted.");
        }
        finally
        {
            if (!enqueued && pooled) ArrayPool<byte>.Shared.Return(packet);
        }
    }

    public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfUnavailable();
        int packetLength = GetPacketLength(datagram.Span);
        byte[] packet;
        bool pooled;
        if (_legacySendPacket is not null)
        {
            packet = new byte[packetLength];
            pooled = false;
        }
        else
        {
            packet = ArrayPool<byte>.Shared.Rent(packetLength);
            pooled = true;
        }
        try
        {
            BuildWirePacket(packet.AsSpan(0, packetLength), datagram.Span, packetLength);
        }
        catch
        {
            if (pooled) ArrayPool<byte>.Shared.Return(packet);
            throw;
        }
        bool enqueued = false;
        try
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                ThrowIfUnavailable();
                Task waitTask;
                lock (_outboundGate)
                {
                    if (!_pumpStopping && _outbound.Count < _sendQueueCapacity)
                    {
                        _outbound.Enqueue(new OutboundSlot(packet, packetLength, datagram.Length, pooled));
                        enqueued = true;
                        Monitor.Pulse(_outboundGate);
                        return;
                    }
                    var waiter = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    _spaceWaiters.Enqueue(waiter);
                    waitTask = waiter.Task;
                }
                await waitTask.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            if (!enqueued && pooled) ArrayPool<byte>.Shared.Return(packet);
        }
    }

    /// <summary>
    /// Sends one application datagram and retains the exact emitted wire packet so the caller can retransmit the same
    /// sequence range later (used for the bootstrap token record on lossy links). The retained copy is never mutated.
    /// </summary>
    internal void SendRetained(ReadOnlySpan<byte> datagram)
    {
        ThrowIfUnavailable();
        int packetLength = GetPacketLength(datagram);
        byte[] packet = new byte[packetLength];
        BuildWirePacket(packet.AsSpan(0, packetLength), datagram, packetLength);
        Volatile.Write(ref _retainedPayloadLength, datagram.Length);
        Volatile.Write(ref _retainedPacket, packet);
        lock (_outboundGate)
        {
            if (!_pumpStopping && _outbound.Count < _sendQueueCapacity)
            {
                _outbound.Enqueue(new OutboundSlot(packet, packetLength, datagram.Length, pooled: false));
                Monitor.Pulse(_outboundGate);
                return;
            }
        }
        Interlocked.Increment(ref _rejectedQueueFull);
        ThrowIfUnavailable();
        throw new InvalidOperationException("The FastTCP appearance send queue is closed or full; the datagram was not accepted.");
    }

    /// <summary>Re-emits the retained wire packet with its original sequence range, or returns false when closed/full.</summary>
    internal bool TryRetransmitRetained()
    {
        byte[]? packet = Volatile.Read(ref _retainedPacket);
        if (packet is null) return false;
        int payloadLength = Volatile.Read(ref _retainedPayloadLength);
        lock (_outboundGate)
        {
            if (_pumpStopping || Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _peerAborted) != 0
                || Volatile.Read(ref _sendFault) is not null || _outbound.Count >= _sendQueueCapacity)
                return false;
            _outbound.Enqueue(new OutboundSlot(packet, packet.Length, payloadLength, pooled: false));
            Monitor.Pulse(_outboundGate);
            return true;
        }
    }

    private void PumpOutbound()
    {
        try
        {
            while (true)
            {
                OutboundSlot slot;
                TaskCompletionSource? spaceWaiter = null;
                lock (_outboundGate)
                {
                    while (_outbound.Count == 0 && !_pumpStopping) Monitor.Wait(_outboundGate);
                    if (_outbound.Count == 0) return;
                    if (_pumpStopping) break;
                    slot = _outbound.Dequeue();
                    if (_spaceWaiters.Count > 0) spaceWaiter = _spaceWaiters.Dequeue();
                }
                spaceWaiter?.TrySetResult();
                try
                {
                    if (_legacySendPacket is not null)
                        _legacySendPacket(slot.Buffer);
                    else
                        _packetSink!.Send(slot.Buffer.AsSpan(0, slot.Length));
                    Interlocked.Increment(ref _datagramsSent);
                    Interlocked.Add(ref _bytesSent, slot.PayloadLength);
                    Interlocked.Add(ref _wireBytesSent, slot.Length);
                }
                catch (Exception exception)
                {
                    Interlocked.Increment(ref _sendFailures);
                    Volatile.Write(ref _sendFault, exception);
                    DiscardSlot(slot);
                    ReturnSlot(slot);
                    return;
                }
                ReturnSlot(slot);
            }
        }
        catch (Exception exception)
        {
            Volatile.Write(ref _sendFault, exception);
        }
        finally
        {
            DrainOutbound();
            FailSpaceWaiters();
        }
    }

    private void DiscardSlot(in OutboundSlot slot)
    {
        Interlocked.Increment(ref _discardedDatagrams);
        Interlocked.Add(ref _discardedBytes, slot.PayloadLength);
    }

    private void DrainOutbound()
    {
        List<OutboundSlot>? drained = null;
        lock (_outboundGate)
        {
            if (_outbound.Count > 0)
            {
                drained = new List<OutboundSlot>(_outbound.Count);
                while (_outbound.Count > 0) drained.Add(_outbound.Dequeue());
            }
        }
        if (drained is null) return;
        long bytes = 0;
        foreach (OutboundSlot slot in drained)
        {
            bytes += slot.PayloadLength;
            ReturnSlot(slot);
        }
        Interlocked.Add(ref _discardedDatagrams, drained.Count);
        Interlocked.Add(ref _discardedBytes, bytes);
    }

    private void FailSpaceWaiters()
    {
        List<TaskCompletionSource>? waiters = null;
        lock (_outboundGate)
        {
            if (_spaceWaiters.Count > 0)
            {
                waiters = new List<TaskCompletionSource>(_spaceWaiters.Count);
                while (_spaceWaiters.Count > 0) waiters.Add(_spaceWaiters.Dequeue());
            }
        }
        if (waiters is null) return;
        foreach (TaskCompletionSource waiter in waiters) waiter.TrySetResult();
    }

    private void StopOutbound()
    {
        lock (_outboundGate)
        {
            _pumpStopping = true;
            Monitor.PulseAll(_outboundGate);
        }
        FailSpaceWaiters();
    }

    private void ClearInbound()
    {
        long discardedBytes = 0;
        int discarded = 0;
        TaskCompletionSource? pulse;
        lock (_inboundGate)
        {
            while (_inbound.Count > 0)
            {
                InboundItem item = _inbound.Dequeue();
                ArrayPool<byte>.Shared.Return(item.Buffer);
                discarded++;
                discardedBytes += item.Length;
            }
            _inboundQueued = 0;
            _inboundBytes = 0;
            pulse = _inboundPulse;
            _inboundPulse = null;
            Monitor.PulseAll(_inboundGate);
        }
        if (discarded > 0)
        {
            Interlocked.Add(ref _discardedDatagrams, discarded);
            Interlocked.Add(ref _discardedBytes, discardedBytes);
        }
        pulse?.TrySetResult();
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
    public bool TryDecodeSegment(ReadOnlySpan<byte> tcpPayload, out byte[] datagram, uint sequenceNumber = 0)
    {
        if (_recordLookKey is null)
        {
            datagram = tcpPayload.ToArray();
            return true;
        }
        if (tcpPayload.Length > FastTcpTlsRecordLook.HeaderBytes && _recordLookMasker is not null)
        {
            byte[] decoded = new byte[tcpPayload.Length - FastTcpTlsRecordLook.HeaderBytes];
            if (FastTcpTlsRecordLook.TryDecodeInto(_recordLookMasker, tcpPayload, decoded, out _, out _, sequenceNumber))
            {
                datagram = decoded;
                return true;
            }
        }
        Interlocked.Increment(ref _rejectedRecordSegments);
        Interlocked.Add(ref _rejectedRecordBytes, tcpPayload.Length);
        datagram = [];
        return false;
    }

    /// <summary>Delivers one parsed TCP segment payload (decoding the record look when negotiated).</summary>
    public bool DeliverTcpPayload(ReadOnlySpan<byte> tcpPayload, uint sequenceNumber, uint? peerTimestampValue = null)
        => DeliverTcpPayload(tcpPayload, sequenceNumber, peerTimestampValue, null);

    internal bool DeliverTcpPayload(ReadOnlySpan<byte> tcpPayload, uint sequenceNumber, uint? peerTimestampValue,
        FastTcpAppearanceDataInterceptor? interceptor)
    {
        if (IsClosed) return false;
        if (peerTimestampValue.HasValue)
        {
            lock (_sequenceGate) _peerTimestamp = peerTimestampValue.Value;
        }
        AdvanceAcknowledgment(sequenceNumber, tcpPayload.Length);
        if (tcpPayload.Length == 0) return true;
        if (_recordLookKey is null)
        {
            if (interceptor is not null && interceptor(this, tcpPayload)) return true;
            return EnqueueDatagram(tcpPayload);
        }
        int innerLength = tcpPayload.Length - FastTcpTlsRecordLook.HeaderBytes;
        if (innerLength <= 0)
        {
            Interlocked.Increment(ref _rejectedRecordSegments);
            Interlocked.Add(ref _rejectedRecordBytes, tcpPayload.Length);
            return false;
        }
        byte[] rented = ArrayPool<byte>.Shared.Rent(innerLength);
        if (!FastTcpTlsRecordLook.TryDecodeInto(_recordLookMasker!, tcpPayload, rented, out int decodedLength, out _, sequenceNumber))
        {
            ArrayPool<byte>.Shared.Return(rented);
            Interlocked.Increment(ref _rejectedRecordSegments);
            Interlocked.Add(ref _rejectedRecordBytes, tcpPayload.Length);
            return false;
        }
        if (interceptor is not null && interceptor(this, rented.AsSpan(0, decodedLength)))
        {
            ArrayPool<byte>.Shared.Return(rented);
            return true;
        }
        return EnqueueRentedDatagram(rented, decodedLength);
    }

    private void AdvanceAcknowledgment(uint sequenceNumber, int wireLength)
    {
        if (wireLength <= 0) return;
        uint candidate = unchecked(sequenceNumber + (uint)wireLength);
        lock (_sequenceGate)
        {
            uint current = unchecked((uint)_acknowledgmentSequence);
            if (unchecked((int)(candidate - current)) > 0) _acknowledgmentSequence = unchecked((int)candidate);
        }
    }

    private bool EnqueueDatagram(ReadOnlySpan<byte> payload)
    {
        byte[] rented = ArrayPool<byte>.Shared.Rent(payload.Length);
        payload.CopyTo(rented);
        return EnqueueRentedDatagram(rented, payload.Length);
    }

    private bool EnqueueRentedDatagram(byte[] rented, int length)
    {
        TaskCompletionSource? pulse;
        bool accepted = false;
        lock (_inboundGate)
        {
            if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _peerAborted) != 0)
            {
                ArrayPool<byte>.Shared.Return(rented);
                return false;
            }
            if (_inboundQueued >= _options.MaxInboundDatagrams || _inboundBytes + length > _options.MaxInboundBytes)
            {
                ArrayPool<byte>.Shared.Return(rented);
                Interlocked.Increment(ref _droppedInboundFull);
                return false;
            }
            _inbound.Enqueue(new InboundItem(rented, length));
            _inboundQueued++;
            _inboundBytes += length;
            accepted = true;
            pulse = _inboundPulse;
            _inboundPulse = null;
            if (_batchWaiters > 0) Monitor.Pulse(_inboundGate);
        }
        Interlocked.Increment(ref _datagramsReceived);
        Interlocked.Add(ref _bytesReceived, length);
        if (pulse is not null) pulse.TrySetResult();
        return accepted;
    }

    /// <summary>Marks a peer RST: buffered datagrams are discarded and waiting receives fail.</summary>
    public void AbortFromPeer()
    {
        if (Interlocked.Exchange(ref _peerAborted, 1) != 0) return;
        StopOutbound();
        ClearInbound();
    }

    /// <summary>Sends an explicit RST for this flow to the peer (used when a pending handshake expires).</summary>
    public void SendReset()
    {
        try
        {
            Span<byte> packet = stackalloc byte[128];
            int length;
            lock (_sequenceGate)
            {
                FastTcpPacketWriter.WritePreencoded(packet, _isIpv6, _localAddressBytes, _remoteAddressBytes,
                    _options.LocalEndPoint.Port, _options.RemoteEndPoint.Port, unchecked((uint)_sendSequence),
                    unchecked((uint)_acknowledgmentSequence), FastTcpFlags.Rst | FastTcpFlags.Ack,
                    _options.ReceiveWindow, ReadOnlySpan<byte>.Empty, ReadOnlySpan<byte>.Empty, 0);
                length = _ipHeaderLength + 20;
            }
            SendControlPacket(packet[..length]);
        }
        catch (Exception) { }
    }

    public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Task waitTask;
            lock (_inboundGate)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                if (Volatile.Read(ref _peerAborted) != 0) throw new IOException("The FastTCP appearance session was reset by its peer.");
                if (_inbound.Count > 0)
                {
                    InboundItem item = _inbound.Dequeue();
                    _inboundQueued--;
                    _inboundBytes -= item.Length;
                    if (item.Length > buffer.Length)
                    {
                        ArrayPool<byte>.Shared.Return(item.Buffer);
                        throw new InvalidOperationException($"The receive buffer ({buffer.Length} bytes) is smaller than the delivered datagram ({item.Length} bytes).");
                    }
                    item.Buffer.AsSpan(0, item.Length).CopyTo(buffer.Span);
                    ArrayPool<byte>.Shared.Return(item.Buffer);
                    return item.Length;
                }
                _inboundPulse ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                waitTask = _inboundPulse.Task;
            }
            await waitTask.WaitAsync(cancellationToken).ConfigureAwait(false);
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
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CancellationTokenRegistration registration = default;
            lock (_inboundGate)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                if (Volatile.Read(ref _peerAborted) != 0) throw new IOException("The FastTCP appearance session was reset by its peer.");
                int count = 0;
                while (count < destination.Length && _inbound.Count > 0)
                {
                    InboundItem item = _inbound.Dequeue();
                    _inboundQueued--;
                    _inboundBytes -= item.Length;
                    destination[count++] = new StreamCoreInboundDatagram(this, item.Buffer, item.Length);
                }
                if (count > 0) return count;
                _batchWaiters++;
                try
                {
                    if (cancellationToken.CanBeCanceled)
                    {
                        registration = cancellationToken.UnsafeRegister(static state =>
                        {
                            var transport = (FastTcpAppearanceSessionTransport)state!;
                            lock (transport._inboundGate) Monitor.PulseAll(transport._inboundGate);
                        }, this);
                    }
                    while (_inbound.Count == 0 && Volatile.Read(ref _disposed) == 0 && Volatile.Read(ref _peerAborted) == 0 && !cancellationToken.IsCancellationRequested)
                        Monitor.Wait(_inboundGate);
                }
                finally
                {
                    _batchWaiters--;
                }
            }
            registration.Dispose();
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
        StopOutbound();
        try { _pumpThread.Join(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        DrainOutbound();
        ClearInbound();
        await ValueTask.CompletedTask.ConfigureAwait(false);
    }
}
