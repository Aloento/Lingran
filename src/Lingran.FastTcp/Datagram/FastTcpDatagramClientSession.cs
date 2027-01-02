using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;

namespace Lingran.FastTcp.Datagram;

/// <summary>Bounds for one client-side native FastTCP datagram session.</summary>
public sealed class FastTcpDatagramSessionOptions
{
    /// <summary>Overall deadline for one association open, including retransmitted open requests.</summary>
    public TimeSpan OpenTimeout { get; init; } = TimeSpan.FromSeconds(5);
    /// <summary>Interval between repeated open requests while the server status has not arrived.</summary>
    public TimeSpan OpenRetryInterval { get; init; } = TimeSpan.FromMilliseconds(200);
    /// <summary>How long one ICMP echo waits for its matching reply before returning null.</summary>
    public TimeSpan EchoReplyTimeout { get; init; } = TimeSpan.FromSeconds(5);
    /// <summary>Per-association inbound datagram queue capacity (drop-oldest when full).</summary>
    public int ReceiveQueueCapacity { get; init; } = 256;
    /// <summary>Per-association inbound queue byte budget (drop-oldest when full).</summary>
    public long ReceiveQueueBytes { get; init; } = 1L << 20;
    /// <summary>Maximum simultaneous pending echo requests on one ICMP association.</summary>
    public int MaxPendingEchoes { get; init; } = 64;

    internal void Validate()
    {
        if (OpenTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(OpenTimeout));
        if (OpenRetryInterval <= TimeSpan.Zero || OpenRetryInterval > OpenTimeout) throw new ArgumentOutOfRangeException(nameof(OpenRetryInterval));
        if (EchoReplyTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(EchoReplyTimeout));
        if (ReceiveQueueCapacity is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(ReceiveQueueCapacity));
        if (ReceiveQueueBytes < 1) throw new ArgumentOutOfRangeException(nameof(ReceiveQueueBytes));
        if (MaxPendingEchoes is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(MaxPendingEchoes));
    }
}

/// <summary>Raised when the server refuses one datagram association open with a terminal status.</summary>
public sealed class FastTcpDatagramOpenException : Exception
{
    /// <summary>Creates an open failure carrying the server status.</summary>
    public FastTcpDatagramOpenException(FastTcpDatagramStatus status)
        : base($"The FastTCP datagram association was refused ({status}).") => Status = status;

    /// <summary>The status reported by the exit.</summary>
    public FastTcpDatagramStatus Status { get; }
}

/// <summary>Counters of one client-side native datagram session.</summary>
public sealed record FastTcpDatagramClientSessionStats(
    long FramesSent, long FramesReceived, long RejectedFrames, long AuthenticationFailures,
    long DroppedReplay, long DroppedSendQueueFull, long UnknownAssociations);

internal interface IFastTcpDatagramClientAssociation
{
    ulong AssociationId { get; }
    FastTcpDatagramReplayWindow Replay { get; }
    void OnData(byte flags, byte[] payload);
    void Complete();
}

/// <summary>One open UDP association carried natively by a <see cref="FastTcpDatagramClientSession"/>.</summary>
public sealed class FastTcpDatagramUdpFlow : IAsyncDisposable, IFastTcpDatagramClientAssociation
{
    private readonly FastTcpDatagramClientSession _session;
    private readonly ulong _associationId;
    private readonly int _maxPayloadBytes;
    private readonly FastTcpDatagramQueue _received;
    private int _closed;
    private int _disposed;

    internal FastTcpDatagramUdpFlow(FastTcpDatagramClientSession session, ulong associationId, int maxPayloadBytes, int capacity, long maxBytes)
    {
        _session = session;
        _associationId = associationId;
        _maxPayloadBytes = maxPayloadBytes;
        _received = new FastTcpDatagramQueue(capacity, maxBytes);
    }

    /// <summary>The server-issued association identifier.</summary>
    public ulong AssociationId => _associationId;
    /// <summary>Largest UDP payload this session can carry in one frame without IP fragmentation.</summary>
    public int MaxPayloadBytes => _maxPayloadBytes;
    /// <summary>True after the association was closed locally or by the exit.</summary>
    public bool IsClosed => Volatile.Read(ref _closed) != 0;
    /// <summary>Inbound datagrams evicted because the bounded queue was full.</summary>
    public long DroppedInbound => _received.Dropped;

    ulong IFastTcpDatagramClientAssociation.AssociationId => _associationId;
    FastTcpDatagramReplayWindow IFastTcpDatagramClientAssociation.Replay { get; } = new();
    void IFastTcpDatagramClientAssociation.OnData(byte flags, byte[] payload) => _received.TryEnqueue(payload);
    void IFastTcpDatagramClientAssociation.Complete()
    {
        if (Interlocked.Exchange(ref _closed, 1) == 0) _received.Complete();
    }

    /// <summary>Sends one complete UDP datagram; oversized payloads are rejected explicitly and never fragmented.</summary>
    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _closed) != 0) throw new IOException("The UDP association is closed.");
        if (datagram.Length > _maxPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(datagram), $"The UDP datagram exceeds the FastTCP datagram payload budget of {_maxPayloadBytes} bytes (no IP fragmentation).");
        if (!_session.SendData(_associationId, 0, datagram.Span) && !_session.IsAlive)
            throw new IOException("The FastTCP datagram session is closed.");
        return ValueTask.CompletedTask;
    }

    /// <summary>Waits for the next datagram; returns null after the association closed gracefully.</summary>
    public ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return _received.DequeueAsync(cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return ValueTask.CompletedTask;
        if (Interlocked.Exchange(ref _closed, 1) == 0) _received.Complete();
        _session.RemoveAssociation(_associationId, sendClose: true);
        return ValueTask.CompletedTask;
    }
}

/// <summary>One open ICMP or ICMPv6 echo association carried natively by a <see cref="FastTcpDatagramClientSession"/>.</summary>
public sealed class FastTcpDatagramIcmpFlow : IAsyncDisposable, IFastTcpDatagramClientAssociation
{
    private readonly FastTcpDatagramClientSession _session;
    private readonly ulong _associationId;
    private readonly int _maxPayloadBytes;
    private readonly int _maxPending;
    private readonly TimeSpan _replyTimeout;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly object _gate = new();
    private readonly Dictionary<uint, TaskCompletionSource<byte[]?>> _pending = new();
    private int _nextId;
    private int _closed;
    private int _disposed;

    internal FastTcpDatagramIcmpFlow(FastTcpDatagramClientSession session, ulong associationId, int maxPayloadBytes, int maxPending, TimeSpan replyTimeout)
    {
        _session = session;
        _associationId = associationId;
        _maxPayloadBytes = maxPayloadBytes;
        _maxPending = maxPending;
        _replyTimeout = replyTimeout;
    }

    /// <summary>The server-issued association identifier.</summary>
    public ulong AssociationId => _associationId;
    /// <summary>Largest echo payload (without the eight-byte echo header) this session can carry.</summary>
    public int MaxPayloadBytes => _maxPayloadBytes;
    /// <summary>True after the association was closed locally or by the exit.</summary>
    public bool IsClosed => Volatile.Read(ref _closed) != 0;

    ulong IFastTcpDatagramClientAssociation.AssociationId => _associationId;
    FastTcpDatagramReplayWindow IFastTcpDatagramClientAssociation.Replay { get; } = new();

    void IFastTcpDatagramClientAssociation.OnData(byte flags, byte[] payload)
    {
        if (payload.Length < FastTcpDatagramProtocol.CorrelationBytes) return;
        uint correlation = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(0, 4));
        byte[]? reply = (flags & FastTcpDatagramProtocol.NoReplyFlag) != 0 ? null : payload.AsSpan(4).ToArray();
        TaskCompletionSource<byte[]?>? completion;
        lock (_gate) _pending.Remove(correlation, out completion);
        completion?.TrySetResult(reply);
    }

    void IFastTcpDatagramClientAssociation.Complete()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        try { _lifetime.Cancel(); } catch (ObjectDisposedException) { }
        List<TaskCompletionSource<byte[]?>> pending;
        lock (_gate)
        {
            pending = [.. _pending.Values];
            _pending.Clear();
        }
        foreach (TaskCompletionSource<byte[]?> completion in pending) completion.TrySetResult(null);
    }

    /// <summary>Sends one echo payload and returns the matching reply payload, or null when no reply arrives in time.</summary>
    public async ValueTask<byte[]?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _closed) != 0) return null;
        if (payload.Length > _maxPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(payload), $"The echo payload exceeds the FastTCP datagram payload budget of {_maxPayloadBytes} bytes (no IP fragmentation).");
        uint correlation;
        do { correlation = unchecked((uint)Interlocked.Increment(ref _nextId)); } while (correlation == 0);
        var completion = new TaskCompletionSource<byte[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_gate)
        {
            if (Volatile.Read(ref _closed) != 0) return null;
            if (_pending.Count >= _maxPending) throw new InvalidOperationException("Too many pending echoes on the FastTCP ICMP association.");
            _pending[correlation] = completion;
        }
        byte[] request = new byte[FastTcpDatagramProtocol.CorrelationBytes + payload.Length];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(0, 4), correlation);
        payload.Span.CopyTo(request.AsSpan(4));
        try
        {
            if (!_session.SendData(_associationId, 0, request)) return null;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetime.Token);
            timeout.CancelAfter(_replyTimeout);
            try
            {
                return await completion.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                return null;
            }
        }
        finally
        {
            lock (_gate) _pending.Remove(correlation);
        }
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return ValueTask.CompletedTask;
        ((IFastTcpDatagramClientAssociation)this).Complete();
        _session.RemoveAssociation(_associationId, sendClose: true);
        try { _lifetime.Dispose(); } catch (Exception) { }
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// Client side of the native unreliable FastTCP datagram channel. It runs directly over one
/// <see cref="FastTcpAppearanceSessionTransport"/> (pseudo-TCP appearance plus record look), never over StreamCore,
/// TLS or TunnelCore. Control frames (open/close/status) use a dedicated key and counter; data frames use their
/// own key and monotonic counter. Bounded per-association queues drop the oldest datagram under pressure.
/// </summary>
public sealed class FastTcpDatagramClientSession : IAsyncDisposable
{
    private sealed class PendingOpen
    {
        public PendingOpen(bool isUdp) => IsUdp = isUdp;
        public bool IsUdp { get; }
        public TaskCompletionSource<OpenOutcome> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private readonly record struct OpenOutcome(FastTcpDatagramStatus Status, IFastTcpDatagramClientAssociation? Association);

    private readonly FastTcpAppearanceSessionTransport _transport;
    private readonly FastTcpDatagramKeys _keys;
    private readonly FastTcpDatagramSessionOptions _options;
    private readonly byte[] _receiveBuffer;
    private readonly byte[] _sendFrameBuffer;
    private readonly byte[] _receivePlaintext;
    private readonly AesGcm _sendControlCipher;
    private readonly AesGcm _sendDataCipher;
    private readonly AesGcm _receiveControlCipher;
    private readonly AesGcm _receiveDataCipher;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Task _receiveTask;
    private readonly object _sendGate = new();
    private readonly object _gate = new();
    private readonly Dictionary<ulong, IFastTcpDatagramClientAssociation> _associations = new();
    private readonly Dictionary<Guid, PendingOpen> _pendingOpens = new();
    private readonly FastTcpDatagramReplayWindow _controlReplay = new();
    private ulong _controlCounter;
    private ulong _dataCounter;
    private int _closed;
    private int _disposed;
    private long _framesSent, _framesReceived, _rejectedFrames, _authenticationFailures, _droppedReplay, _droppedSendQueueFull, _unknownAssociations;

    /// <summary>Creates a native datagram session over an already connected appearance transport; the session owns the transport.</summary>
    public FastTcpDatagramClientSession(FastTcpAppearanceSessionTransport transport, byte[] admissionKey, FastTcpDatagramSessionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(admissionKey);
        _options = options ?? new FastTcpDatagramSessionOptions();
        _options.Validate();
        if (!FastTcpDatagramProtocol.IsAdmissionKeyUsable(admissionKey))
            throw new ArgumentException("The FastTCP admission key is missing or too weak for native datagrams.", nameof(admissionKey));
        _transport = transport;
        uint clientIsn = unchecked(transport.InitialSendSequence - 1);
        uint serverIsn = unchecked(transport.InitialAcknowledgmentSequence - 1);
        _keys = FastTcpDatagramKeys.Derive(admissionKey, clientIsn, serverIsn, transport.LocalEndPoint, transport.RemoteEndPoint);
        bool isIpv6 = transport.LocalEndPoint.AddressFamily == AddressFamily.InterNetworkV6;
        MaxFrameBytes = FastTcpDatagramProtocol.GetMaxFrameBytes(transport.MtuBytes, isIpv6, transport.RecordLookEnabled, transport.EnableTimestamps);
        MaxPayloadBytes = FastTcpDatagramProtocol.GetMaxPayloadBytes(transport.MtuBytes, isIpv6, transport.RecordLookEnabled, transport.EnableTimestamps);
        _receiveBuffer = new byte[Math.Max(MaxFrameBytes, 256)];
        _sendFrameBuffer = new byte[MaxFrameBytes];
        _receivePlaintext = new byte[MaxPayloadBytes];
        _sendControlCipher = new AesGcm(_keys.ClientToServerControl.Span, FastTcpDatagramProtocol.AuthenticationTagBytes);
        _sendDataCipher = new AesGcm(_keys.ClientToServerData.Span, FastTcpDatagramProtocol.AuthenticationTagBytes);
        _receiveControlCipher = new AesGcm(_keys.ServerToClientControl.Span, FastTcpDatagramProtocol.AuthenticationTagBytes);
        _receiveDataCipher = new AesGcm(_keys.ServerToClientData.Span, FastTcpDatagramProtocol.AuthenticationTagBytes);
        _receiveTask = Task.Run(ReceiveLoopAsync);
    }

    /// <summary>Largest authenticated datagram frame this session accepts and emits.</summary>
    public int MaxFrameBytes { get; }
    /// <summary>Largest data payload (UDP datagram or ICMP correlation plus payload) carried in one frame.</summary>
    public int MaxPayloadBytes { get; }
    /// <summary>True while the appearance transport is open and the receive loop has not ended.</summary>
    public bool IsAlive => Volatile.Read(ref _closed) == 0 && !_transport.IsClosed;
    /// <summary>True when the SessionOptions bounds were validated and the session was created.</summary>
    public FastTcpDatagramSessionOptions Options => _options;

    /// <summary>Returns a consistent snapshot of this session's counters.</summary>
    public FastTcpDatagramClientSessionStats GetStats() => new(
        Interlocked.Read(ref _framesSent), Interlocked.Read(ref _framesReceived), Interlocked.Read(ref _rejectedFrames),
        Interlocked.Read(ref _authenticationFailures), Interlocked.Read(ref _droppedReplay),
        Interlocked.Read(ref _droppedSendQueueFull), Interlocked.Read(ref _unknownAssociations));

    private bool SendFrame(FastTcpDatagramFrameType type, byte flags, ulong associationId, ReadOnlySpan<byte> payload)
    {
        bool control = type != FastTcpDatagramFrameType.Data;
        bool sent = false;
        bool fatal = false;
        lock (_sendGate)
        {
            if (Volatile.Read(ref _closed) != 0) return false;
            ulong next;
            if (control)
            {
                if (_controlCounter == ulong.MaxValue) { fatal = true; return false; }
                next = ++_controlCounter;
            }
            else
            {
                if (_dataCounter == ulong.MaxValue) { fatal = true; return false; }
                next = ++_dataCounter;
            }
            AesGcm cipher = control ? _sendControlCipher : _sendDataCipher;
            int wireLength = FastTcpDatagramProtocol.EncodeInto(_sendFrameBuffer, cipher,
                FastTcpDatagramDirection.ClientToServer, type, flags, associationId, next, payload);
            try
            {
                _transport.Send(_sendFrameBuffer.AsSpan(0, wireLength));
                Interlocked.Increment(ref _framesSent);
                sent = true;
            }
            catch (InvalidOperationException)
            {
                if (_transport.IsClosed) fatal = true;
                else Interlocked.Increment(ref _droppedSendQueueFull);
            }
            catch (Exception exception) when (exception is IOException or ObjectDisposedException)
            {
                fatal = true;
            }
        }
        if (fatal) MarkClosed();
        return sent;
    }

    internal bool SendData(ulong associationId, byte flags, ReadOnlySpan<byte> payload)
        => SendFrame(FastTcpDatagramFrameType.Data, flags, associationId, payload);

    private async Task<IFastTcpDatagramClientAssociation> OpenAssociationAsync(FastTcpDatagramFrameType type, byte[] encodedOpen, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _closed) != 0 || _transport.IsClosed)
            throw new IOException("The FastTCP datagram session is closed.");
        if (MaxPayloadBytes < FastTcpDatagramProtocol.NonceBytes + encodedOpen.Length)
            throw new InvalidOperationException("The FastTCP datagram MTU budget cannot carry an association open request.");
        byte[] payload = new byte[FastTcpDatagramProtocol.NonceBytes + encodedOpen.Length];
        RandomNumberGenerator.Fill(payload.AsSpan(0, FastTcpDatagramProtocol.NonceBytes));
        encodedOpen.CopyTo(payload.AsSpan(FastTcpDatagramProtocol.NonceBytes));
        Guid key = new(payload.AsSpan(0, FastTcpDatagramProtocol.NonceBytes));
        var pending = new PendingOpen(type == FastTcpDatagramFrameType.OpenUdp);
        lock (_gate)
        {
            if (Volatile.Read(ref _closed) != 0) throw new IOException("The FastTCP datagram session is closed.");
            _pendingOpens[key] = pending;
        }
        OpenOutcome outcome;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetime.Token);
            timeout.CancelAfter(_options.OpenTimeout);
            while (true)
            {
                timeout.Token.ThrowIfCancellationRequested();
                if (!SendFrame(type, 0, 0, payload) && Volatile.Read(ref _closed) != 0)
                    throw new IOException("The FastTCP datagram session closed before the association opened.");
                try
                {
                    outcome = await pending.Completion.Task.WaitAsync(_options.OpenRetryInterval, timeout.Token).ConfigureAwait(false);
                    break;
                }
                catch (TimeoutException)
                {
                    // Retry with a fresh control counter; the server deduplicates by the correlation nonce.
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException) when (_lifetime.IsCancellationRequested || Volatile.Read(ref _closed) != 0)
        {
            throw new IOException("The FastTCP datagram session closed before the association opened.");
        }
        catch (OperationCanceledException)
        {
            throw new TimeoutException("The FastTCP datagram association open timed out.");
        }
        finally
        {
            lock (_gate) _pendingOpens.Remove(key);
        }
        if (outcome.Association is null) throw new FastTcpDatagramOpenException(outcome.Status);
        return outcome.Association;
    }

    /// <summary>Opens one native UDP association to the supplied numeric destination.</summary>
    public async ValueTask<FastTcpDatagramUdpFlow> OpenUdpAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        byte[] encoded = UdpExitProtocol.EncodeOpen(request);
        return (FastTcpDatagramUdpFlow)await OpenAssociationAsync(FastTcpDatagramFrameType.OpenUdp, encoded, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Opens one native ICMP or ICMPv6 echo association to the supplied numeric destination.</summary>
    public async ValueTask<FastTcpDatagramIcmpFlow> OpenIcmpAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        byte[] encoded = IcmpExitProtocol.EncodeOpen(request);
        return (FastTcpDatagramIcmpFlow)await OpenAssociationAsync(FastTcpDatagramFrameType.OpenIcmp, encoded, cancellationToken).ConfigureAwait(false);
    }

    internal void RemoveAssociation(ulong associationId, bool sendClose)
    {
        bool removed;
        lock (_gate) removed = _associations.Remove(associationId);
        if (removed && sendClose) SendFrame(FastTcpDatagramFrameType.Close, 0, associationId, ReadOnlySpan<byte>.Empty);
    }

    private void HandleOpenStatus(ReadOnlySpan<byte> payload, ulong counter, ulong associationId)
    {
        if (!_controlReplay.TryAccept(counter)) { Interlocked.Increment(ref _droppedReplay); return; }
        if (payload.Length < FastTcpDatagramProtocol.NonceBytes + 1) { Interlocked.Increment(ref _rejectedFrames); return; }
        var status = (FastTcpDatagramStatus)payload[FastTcpDatagramProtocol.NonceBytes];
        if (!Enum.IsDefined(status)) { Interlocked.Increment(ref _rejectedFrames); return; }
        Guid key = new(payload[..FastTcpDatagramProtocol.NonceBytes]);
        PendingOpen? pending;
        lock (_gate) _pendingOpens.TryGetValue(key, out pending);
        if (pending is null) return;
        if (status != FastTcpDatagramStatus.Success || associationId == 0)
        {
            lock (_gate) if (_pendingOpens.TryGetValue(key, out PendingOpen? current) && ReferenceEquals(current, pending)) _pendingOpens.Remove(key);
            pending.Completion.TrySetResult(new OpenOutcome(status, null));
            return;
        }
        IFastTcpDatagramClientAssociation association = pending.IsUdp
            ? new FastTcpDatagramUdpFlow(this, associationId, MaxPayloadBytes, _options.ReceiveQueueCapacity, _options.ReceiveQueueBytes)
            : new FastTcpDatagramIcmpFlow(this, associationId, MaxPayloadBytes - FastTcpDatagramProtocol.CorrelationBytes, _options.MaxPendingEchoes, _options.EchoReplyTimeout);
        bool added = false;
        lock (_gate)
        {
            if (_pendingOpens.TryGetValue(key, out PendingOpen? current) && ReferenceEquals(current, pending) && _pendingOpens.Remove(key)
                && Volatile.Read(ref _closed) == 0 && !_associations.ContainsKey(associationId))
            {
                _associations[associationId] = association;
                added = true;
            }
        }
        if (!added)
        {
            association.Complete();
            pending.Completion.TrySetResult(new OpenOutcome(FastTcpDatagramStatus.SocketFailed, null));
            return;
        }
        pending.Completion.TrySetResult(new OpenOutcome(FastTcpDatagramStatus.Success, association));
    }

    private async Task ReceiveLoopAsync()
    {
        CancellationToken cancellationToken = _lifetime.Token;
        byte[] buffer = _receiveBuffer;
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                int length = await _transport.ReceiveAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (length < FastTcpDatagramProtocol.HeaderLength) { Interlocked.Increment(ref _rejectedFrames); continue; }
                bool isData = buffer[5] == (byte)FastTcpDatagramFrameType.Data;
                AesGcm cipher = isData ? _receiveDataCipher : _receiveControlCipher;
                if (!FastTcpDatagramProtocol.TryOpen(buffer.AsSpan(0, length), cipher, FastTcpDatagramDirection.ServerToClient,
                        _receivePlaintext, out FastTcpDatagramFrameType type, out byte flags, out ulong associationId, out ulong counter,
                        out int payloadLength, out FastTcpDatagramProtocolError error))
                {
                    Interlocked.Increment(ref (error == FastTcpDatagramProtocolError.AuthenticationFailed ? ref _authenticationFailures : ref _rejectedFrames));
                    continue;
                }
                Interlocked.Increment(ref _framesReceived);
                ReadOnlySpan<byte> payload = _receivePlaintext.AsSpan(0, payloadLength);
                switch (type)
                {
                    case FastTcpDatagramFrameType.OpenStatus: HandleOpenStatus(payload, counter, associationId); break;
                    case FastTcpDatagramFrameType.Data: HandleData(associationId, counter, flags, payloadLength == 0 ? [] : payload.ToArray()); break;
                    case FastTcpDatagramFrameType.Close: HandleClose(associationId, counter); break;
                    default: Interlocked.Increment(ref _rejectedFrames); break;
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (Exception) { }
        finally { MarkClosed(); }
    }

    private void HandleData(ulong associationId, ulong counter, byte flags, byte[] payload)
    {
        IFastTcpDatagramClientAssociation? association;
        lock (_gate) _associations.TryGetValue(associationId, out association);
        if (association is null) { Interlocked.Increment(ref _unknownAssociations); return; }
        if (!association.Replay.TryAccept(counter)) { Interlocked.Increment(ref _droppedReplay); return; }
        association.OnData(flags, payload);
    }

    private void HandleClose(ulong associationId, ulong counter)
    {
        if (!_controlReplay.TryAccept(counter)) { Interlocked.Increment(ref _droppedReplay); return; }
        IFastTcpDatagramClientAssociation? association;
        lock (_gate)
        {
            _associations.TryGetValue(associationId, out association);
            if (association is not null) _associations.Remove(associationId);
        }
        association?.Complete();
    }

    private void MarkClosed()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        try { _lifetime.Cancel(); } catch (ObjectDisposedException) { }
        List<IFastTcpDatagramClientAssociation> associations;
        List<PendingOpen> opens;
        lock (_gate)
        {
            associations = [.. _associations.Values];
            _associations.Clear();
            opens = [.. _pendingOpens.Values];
            _pendingOpens.Clear();
        }
        foreach (IFastTcpDatagramClientAssociation association in associations) association.Complete();
        foreach (PendingOpen pending in opens) pending.Completion.TrySetResult(new OpenOutcome(FastTcpDatagramStatus.ConnectFailed, null));
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        List<ulong> ids;
        lock (_gate) ids = [.. _associations.Keys];
        foreach (ulong id in ids) SendFrame(FastTcpDatagramFrameType.Close, 0, id, ReadOnlySpan<byte>.Empty);
        MarkClosed();
        try { await _transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        try { await _receiveTask.ConfigureAwait(false); } catch (Exception) { }
        lock (_sendGate)
        {
            _sendControlCipher.Dispose();
            _sendDataCipher.Dispose();
        }
        _receiveControlCipher.Dispose();
        _receiveDataCipher.Dispose();
        try { _lifetime.Dispose(); } catch (Exception) { }
    }
}
