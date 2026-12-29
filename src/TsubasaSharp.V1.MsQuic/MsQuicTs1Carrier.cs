using Meziantou.Framework.MsQuic;
using TsubasaSharp.HttpLane;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.V1.MsQuic;

/// <summary>Transport class used by one direct-MsQuic TS1 carrier.</summary>
public enum MsQuicTs1CarrierTransport
{
    /// <summary>One TS1 packet per product TS1_PACKET frame on a QUIC bidirectional byte stream.</summary>
    ReliableStream,

    /// <summary>One TS1 packet per RFC 9221 QUIC DATAGRAM. Never truncated, never falls back to a stream.</summary>
    Datagram,
}

/// <summary>
/// Direct native MsQuic (TLS 1.3 / QUIC) carrier for a product TS1 session.
/// Reliable stream mode wraps every TS1 packet with the product <see cref="Ts1FrameCodec"/> on one
/// bidirectional QUIC stream. Datagram mode sends every TS1 packet in exactly one QUIC DATAGRAM.
/// </summary>
public sealed class MsQuicTs1Carrier : ITs1CarrierConnection
{
    private const int PreAttachPacketCapacity = 64;
    private readonly MsQuicConnection _connection;
    private readonly MsQuicStream? _stream;
    private readonly MsQuicTs1CarrierTransport _transport;
    private readonly Ts1FrameCodec? _codec;
    private readonly Ts1CarrierSecurityEvidence _security;
    private readonly int _mps;
    private readonly CancellationTokenSource _cts = new();
    private readonly object _lock = new();
    private readonly Queue<byte[]> _preAttach = new();
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private ITs1CarrierObserver? _observer;
    private Task? _receiveLoop;
    private Ts1CarrierClosure? _closure;
    private int _closed;
    private int _started;
    private int _disposed;
    private long _sentPackets;
    private long _receivedPackets;
    private long _sentBytes;
    private long _receivedBytes;
    private long _deniedPackets;
    private long _oversizeRejected;

    private MsQuicTs1Carrier(
        MsQuicConnection connection,
        MsQuicTs1CarrierTransport transport,
        MsQuicStream? stream,
        int mps,
        Ts1CarrierSecurityEvidence security)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (!security.IsProductionReady)
        {
            throw new ArgumentException("A direct MsQuic TS1 carrier requires verified TLS 1.3 transport security evidence.", nameof(security));
        }

        if (mps is < Ts1FrameCodec.MinimumMaxPacketSize or > Ts1FrameCodec.MaximumMaxPacketSize)
        {
            throw new ArgumentOutOfRangeException(nameof(mps), mps, "Mps must be 64..65535 bytes.");
        }

        if (transport == MsQuicTs1CarrierTransport.ReliableStream)
        {
            ArgumentNullException.ThrowIfNull(stream);
            _codec = new Ts1FrameCodec(mps);
        }
        else
        {
            if (stream is not null)
            {
                throw new ArgumentException("A datagram carrier has no byte stream.", nameof(stream));
            }

            if (connection.IsDatagramSendEnabled && connection.MaxDatagramSendSize < mps)
            {
                throw new InvalidOperationException(
                    $"Datagram carrier Mps {mps} exceeds the negotiated QUIC DATAGRAM send maximum {connection.MaxDatagramSendSize}.");
            }
        }

        _connection = connection;
        _stream = stream;
        _transport = transport;
        _mps = mps;
        _security = security;
    }

    /// <summary>Creates a carrier that frames each TS1 packet with <see cref="Ts1FrameCodec"/> on one bidirectional QUIC byte stream.</summary>
    public static MsQuicTs1Carrier CreateReliableStream(
        MsQuicConnection connection,
        MsQuicStream stream,
        int mps,
        Ts1CarrierSecurityEvidence security)
        => new(connection, MsQuicTs1CarrierTransport.ReliableStream, stream, mps, security);

    /// <summary>Creates a carrier that sends one TS1 packet per RFC 9221 QUIC DATAGRAM.</summary>
    public static MsQuicTs1Carrier CreateDatagram(
        MsQuicConnection connection,
        int mps,
        Ts1CarrierSecurityEvidence security)
        => new(connection, MsQuicTs1CarrierTransport.Datagram, null, mps, security);

    public Ts1CarrierKind Kind => Ts1CarrierKind.QuicNative;
    public int Mps => _mps;
    public Ts1CarrierSecurityEvidence Security => _security;
    public MsQuicTs1CarrierTransport Transport => _transport;
    public long SentPackets => Volatile.Read(ref _sentPackets);
    public long ReceivedPackets => Volatile.Read(ref _receivedPackets);
    public long SentBytes => Volatile.Read(ref _sentBytes);
    public long ReceivedBytes => Volatile.Read(ref _receivedBytes);
    public long DeniedPackets => Volatile.Read(ref _deniedPackets);
    public long OversizeRejected => Volatile.Read(ref _oversizeRejected);
    public bool IsClosed => Volatile.Read(ref _closed) != 0;

    /// <summary>Starts the single receive loop. Call after the session has attached its observer.</summary>
    public void StartReceiving()
    {
        if (Interlocked.Exchange(ref _started, 1) != 0)
        {
            throw new InvalidOperationException("Receive loop already started.");
        }

        _receiveLoop = Task.Run(ReceiveLoopAsync);
    }

    public void Attach(ITs1CarrierObserver observer)
    {
        ArgumentNullException.ThrowIfNull(observer);
        Ts1CarrierClosure? alreadyClosed = null;
        lock (_lock)
        {
            if (_observer is not null) throw new InvalidOperationException("A carrier connection has one observer.");
            _observer = observer;
            if (Volatile.Read(ref _closed) != 0)
            {
                alreadyClosed = _closure;
                _preAttach.Clear();
            }
            else
            {
                while (_preAttach.Count > 0) observer.OnPacket(_preAttach.Dequeue());
            }
        }

        if (alreadyClosed is { } closure) observer.OnClosed(closure);
    }

    public int GetTxAllowanceBytes() => Volatile.Read(ref _closed) == 0 ? _mps : 0;

    public ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.CompletedTask;
    }

    public async ValueTask<Ts1CarrierSendResult> SendPacketAsync(
        ReadOnlyMemory<byte> packet,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (packet.Length < Ts1FrameCodec.MinimumPacketSize || packet.Length > _mps)
        {
            throw new ArgumentOutOfRangeException(
                nameof(packet), packet.Length, $"TS1 packet length must be 8..{_mps}.");
        }

        if (Volatile.Read(ref _closed) != 0)
        {
            Interlocked.Increment(ref _deniedPackets);
            return Ts1CarrierSendResult.Closed;
        }

        try
        {
            if (_transport == MsQuicTs1CarrierTransport.ReliableStream)
            {
                byte[] frame = _codec!.EncodePacket(packet.Span);
                await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    await _stream!.WriteAsync(frame, completeWrites: false, cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    _writeGate.Release();
                }
            }
            else
            {
                if (!_connection.IsDatagramSendEnabled)
                {
                    Terminate(Ts1CarrierCloseReason.TransportFailure, "QUIC DATAGRAM was not negotiated.");
                    Interlocked.Increment(ref _deniedPackets);
                    return Ts1CarrierSendResult.Closed;
                }

                int peerMax = _connection.MaxDatagramSendSize;
                if (packet.Length > peerMax)
                {
                    // Fail closed: never truncate and never fall back to the reliable stream.
                    Interlocked.Increment(ref _oversizeRejected);
                    Terminate(Ts1CarrierCloseReason.ProtocolError,
                        $"TS1 datagram packet length {packet.Length} exceeds the peer QUIC DATAGRAM maximum {peerMax}; dropped without truncation or stream fallback.");
                    Interlocked.Increment(ref _deniedPackets);
                    return Ts1CarrierSendResult.Closed;
                }

                await _connection.SendDatagramAsync(packet, cancellationToken).ConfigureAwait(false);
            }

            Interlocked.Increment(ref _sentPackets);
            Interlocked.Add(ref _sentBytes, packet.Length);
            return Ts1CarrierSendResult.Accepted;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            Terminate(Ts1CarrierCloseReason.TransportFailure,
                $"QUIC {_transport} send failed: {ex.GetType().Name}: {ex.Message}");
            Interlocked.Increment(ref _deniedPackets);
            return Ts1CarrierSendResult.Closed;
        }
    }

    public void Abort() => Terminate(Ts1CarrierCloseReason.LocalClose, "local carrier abort", dropInbound: true);

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Terminate(Ts1CarrierCloseReason.LocalClose, "carrier disposed", dropInbound: true);
        if (_receiveLoop is not null)
        {
            try { await _receiveLoop.ConfigureAwait(false); } catch { }
        }

        try { _cts.Dispose(); } catch { }
        try { _writeGate.Dispose(); } catch { }
    }

    private async Task ReceiveLoopAsync()
    {
        try
        {
            if (_transport == MsQuicTs1CarrierTransport.ReliableStream)
            {
                Ts1FrameDecoder decoder = _codec!.CreateDecoder();
                byte[] buffer = new byte[64 * 1024];
                while (true)
                {
                    int n = await _stream!.ReadAsync(buffer, _cts.Token).ConfigureAwait(false);
                    if (n == 0)
                    {
                        try
                        {
                            decoder.Complete();
                        }
                        catch (Exception ex)
                        {
                            Terminate(Ts1CarrierCloseReason.ProtocolError,
                                $"QUIC bidi stream EOF with an invalid TS1 frame ending: {ex.Message}");
                            return;
                        }

                        Terminate(Ts1CarrierCloseReason.PeerClose,
                            "QUIC bidi stream EOF after a clean T1-frame decoder completion.");
                        return;
                    }

                    decoder.Feed(buffer.AsSpan(0, n), payload => Deliver(payload.ToArray()));
                }
            }
            else
            {
                while (true)
                {
                    ReadOnlyMemory<byte> datagram = await _connection.ReceiveDatagramAsync(_cts.Token).ConfigureAwait(false);
                    Deliver(datagram.ToArray());
                }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            bool peerClosed = _connection.Closed.IsCompleted;
            Terminate(peerClosed ? Ts1CarrierCloseReason.PeerClose : Ts1CarrierCloseReason.TransportFailure,
                $"QUIC {_transport} receive ended: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private void Deliver(byte[] packet)
    {
        Interlocked.Increment(ref _receivedPackets);
        Interlocked.Add(ref _receivedBytes, packet.Length);
        bool overflow = false;
        lock (_lock)
        {
            if (Volatile.Read(ref _closed) != 0) return;
            if (_observer is null)
            {
                if (_preAttach.Count >= PreAttachPacketCapacity) overflow = true;
                else _preAttach.Enqueue(packet);
            }
            else
            {
                _observer.OnPacket(packet);
            }
        }

        if (overflow)
        {
            Terminate(Ts1CarrierCloseReason.TransportFailure,
                "Carrier pre-attach inbound queue capacity was exhausted before Attach.", dropInbound: true);
        }
    }

    private void Terminate(Ts1CarrierCloseReason reason, string detail, bool dropInbound = false)
    {
        var closure = new Ts1CarrierClosure(reason, detail);
        ITs1CarrierObserver? observer;
        lock (_lock)
        {
            if (Volatile.Read(ref _closed) != 0) return;
            Volatile.Write(ref _closed, 1);
            _closure = closure;
            observer = _observer;
            if (dropInbound) _preAttach.Clear();
        }

        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        observer?.OnClosed(closure);
    }
}
