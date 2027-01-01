using System.Buffers;
using System.Net;
using System.Net.Sockets;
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
    /// <summary>Upper bound for one datagram payload; deliberately generic (not tied to 1400, 1440 or 1412 bytes).</summary>
    public int MaxDatagramBytes { get; init; } = 65000;
    /// <summary>Optional opaque outer framing bytes prepended to each non-empty wire payload (for example a future TLS-record look).</summary>
    public int OuterFramingBytes { get; init; }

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
        if (OuterFramingBytes is < 0 or > 64) throw new ArgumentOutOfRangeException(nameof(OuterFramingBytes));
    }
}

/// <summary>
/// Allocation-free packet sink for appearance endpoints. The packet span is owned by the transport and is only valid
/// during the synchronous call; the sink must consume it (for example copy it into its own wire buffer or send it on a
/// raw socket) before returning and must not retain the span. The payload carried inside the packet is opaque to this
/// layer, so future outer TLS-record framing can be inserted without changing batching or buffering.
/// </summary>
public interface IFakeTcpPacketSink
{
    void Send(ReadOnlySpan<byte> packet);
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

    private readonly FakeTcpAppearanceSessionOptions _options;
    private readonly Action<byte[]>? _legacySendPacket;
    private readonly IFakeTcpPacketSink? _packetSink;
    private readonly byte[] _localAddressBytes;
    private readonly byte[] _remoteAddressBytes;
    private readonly bool _isIpv6;
    private readonly int _ipHeaderLength;
    private readonly int _outerFramingBytes;
    private readonly object _outboundGate = new();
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
    private long _inboundBytes;
    private int _disposed;
    private int _peerAborted;
    private Exception? _sendFault;
    private long _datagramsSent, _bytesSent, _wireBytesSent, _datagramsReceived, _bytesReceived;
    private long _discardedDatagrams, _discardedBytes, _rejectedQueueFull, _droppedInboundFull, _sendFailures;

    public FakeTcpAppearanceSessionTransport(FakeTcpAppearanceSessionOptions options, Action<byte[]> sendPacket)
        : this(options, sendPacket, (IFakeTcpPacketSink?)null)
    {
    }

    /// <summary>Creates a transport whose send path reuses pooled packet buffers and calls the span sink inline.</summary>
    public FakeTcpAppearanceSessionTransport(FakeTcpAppearanceSessionOptions options, IFakeTcpPacketSink sendPacket)
        : this(options, null, sendPacket)
    {
    }

    private FakeTcpAppearanceSessionTransport(FakeTcpAppearanceSessionOptions options, Action<byte[]>? legacySendPacket, IFakeTcpPacketSink? packetSink)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (legacySendPacket is null && packetSink is null) throw new ArgumentNullException(nameof(packetSink));
        options.Validate();
        _options = options;
        _legacySendPacket = legacySendPacket;
        _packetSink = packetSink;
        _sendSequence = unchecked((int)options.InitialSendSequence);
        _acknowledgmentSequence = unchecked((int)options.InitialAcknowledgmentSequence);
        _sendQueueCapacity = options.MaxSendQueueDatagrams;
        _isIpv6 = options.LocalEndPoint.Address.AddressFamily == AddressFamily.InterNetworkV6;
        int addressLength = _isIpv6 ? 16 : 4;
        _ipHeaderLength = _isIpv6 ? 40 : 20;
        _outerFramingBytes = options.OuterFramingBytes;
        _localAddressBytes = new byte[addressLength];
        _remoteAddressBytes = new byte[addressLength];
        if (!options.LocalEndPoint.Address.TryWriteBytes(_localAddressBytes, out _)
            || !options.RemoteEndPoint.Address.TryWriteBytes(_remoteAddressBytes, out _))
            throw new ArgumentException("The appearance endpoint address could not be encoded.");
        _pumpThread = new Thread(PumpOutbound) { IsBackground = true, Name = "FakeTcpAppearance-send" };
        _pumpThread.Start();
    }

    public IPEndPoint LocalEndPoint => _options.LocalEndPoint;
    public IPEndPoint RemoteEndPoint => _options.RemoteEndPoint;
    public bool IsClosed => Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _peerAborted) != 0;
    public uint SendSequence => unchecked((uint)Volatile.Read(ref _sendSequence));
    public uint AcknowledgmentSequence => unchecked((uint)Volatile.Read(ref _acknowledgmentSequence));

    public FakeTcpAppearanceTransportStats GetStats() => new(
        Interlocked.Read(ref _datagramsSent), Interlocked.Read(ref _bytesSent),
        Interlocked.Read(ref _datagramsReceived), Interlocked.Read(ref _bytesReceived),
        Interlocked.Read(ref _discardedDatagrams), Interlocked.Read(ref _discardedBytes),
        Interlocked.Read(ref _rejectedQueueFull), Interlocked.Read(ref _droppedInboundFull),
        Interlocked.Read(ref _sendFailures), Interlocked.Read(ref _wireBytesSent));

    private int WritePacket(Span<byte> destination, uint sequence, uint acknowledgment, ReadOnlySpan<byte> payload, FastTcpFlags? flagsOverride = null)
    {
        FastTcpFlags flags = flagsOverride ?? (payload.Length == 0 ? FastTcpFlags.Ack : FastTcpFlags.Ack | FastTcpFlags.Psh);
        int outerFraming = flagsOverride is null && payload.Length > 0 ? _outerFramingBytes : 0;
        int packetLength = _ipHeaderLength + 20 + outerFraming + payload.Length;
        FastTcpPacketWriter.WritePreencoded(destination, _isIpv6, _localAddressBytes, _remoteAddressBytes,
            _options.LocalEndPoint.Port, _options.RemoteEndPoint.Port, sequence, acknowledgment, flags,
            _options.ReceiveWindow, payload, ReadOnlySpan<byte>.Empty, outerFraming);
        return packetLength;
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
        if (Volatile.Read(ref _peerAborted) != 0) throw new IOException("The fake-TCP appearance session was reset by its peer.");
        if (Volatile.Read(ref _sendFault) is Exception fault) throw new IOException("The fake-TCP appearance send pump failed.", fault);
    }

    private int ValidateAndMeasure(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length > _options.MaxDatagramBytes)
            throw new ArgumentOutOfRangeException(nameof(datagram), "The datagram exceeds the appearance session maximum.");
        int outerFraming = datagram.Length > 0 ? _outerFramingBytes : 0;
        if (_ipHeaderLength + 20 + outerFraming + datagram.Length > 65535)
            throw new ArgumentOutOfRangeException(nameof(datagram), "The framed datagram exceeds the IPv4/IPv6 packet size limit.");
        return _ipHeaderLength + 20 + outerFraming + datagram.Length;
    }

    private static void ReturnSlot(in OutboundSlot slot)
    {
        if (slot.Pooled) ArrayPool<byte>.Shared.Return(slot.Buffer);
    }

    /// <summary>Synchronous fast path: accepts into a bounded ordered queue, throws when closed/full/faulted.</summary>
    public void Send(ReadOnlySpan<byte> datagram)
    {
        ThrowIfUnavailable();
        int packetLength = ValidateAndMeasure(datagram);
        uint sequence = SendSequence;
        uint acknowledgment = AcknowledgmentSequence;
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
            WritePacket(packet.AsSpan(0, packetLength), sequence, acknowledgment, datagram);
        }
        catch
        {
            if (pooled) ArrayPool<byte>.Shared.Return(packet);
            throw;
        }
        // Preserve the previous sequence-advance semantics: a rejected queue write still consumes the sequence.
        int sequenceAdvance = datagram.Length > 0 ? datagram.Length + _outerFramingBytes : 0;
        Volatile.Write(ref _sendSequence, unchecked((int)(sequence + (uint)sequenceAdvance)));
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
            throw new InvalidOperationException("The fake-TCP appearance send queue is closed or full; the datagram was not accepted.");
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
        int packetLength = ValidateAndMeasure(datagram.Span);
        uint sequence = SendSequence;
        uint acknowledgment = AcknowledgmentSequence;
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
        WritePacket(packet.AsSpan(0, packetLength), sequence, acknowledgment, datagram.Span);
        int sequenceAdvance = datagram.Length > 0 ? datagram.Length + _outerFramingBytes : 0;
        Volatile.Write(ref _sendSequence, unchecked((int)(sequence + (uint)sequenceAdvance)));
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

    /// <summary>Delivers one parsed TCP payload into the bounded inbound datagram queue. Returns false when dropped.</summary>
    public bool DeliverPayload(ReadOnlySpan<byte> payload, uint sequenceNumber)
    {
        if (IsClosed) return false;
        Volatile.Write(ref _acknowledgmentSequence, unchecked((int)(sequenceNumber + (uint)payload.Length)));
        if (payload.Length == 0) return true;
        ReadOnlySpan<byte> datagram = payload;
        if (_outerFramingBytes > 0)
        {
            if (payload.Length <= _outerFramingBytes) return true;
            datagram = payload.Slice(_outerFramingBytes);
        }
        int length = datagram.Length;
        byte[] rented = ArrayPool<byte>.Shared.Rent(length);
        datagram.CopyTo(rented);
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
            int length = WritePacket(packet, SendSequence, AcknowledgmentSequence, ReadOnlySpan<byte>.Empty, FastTcpFlags.Rst | FastTcpFlags.Ack);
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
                if (Volatile.Read(ref _peerAborted) != 0) throw new IOException("The fake-TCP appearance session was reset by its peer.");
                if (_inbound.Count > 0)
                {
                    InboundItem item = _inbound.Dequeue();
                    _inboundQueued--;
                    _inboundBytes -= item.Length;
                    // Copy outside the lock is preferred, but dequeue under the lock and finish below.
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
                if (Volatile.Read(ref _peerAborted) != 0) throw new IOException("The fake-TCP appearance session was reset by its peer.");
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
                            var transport = (FakeTcpAppearanceSessionTransport)state!;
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
