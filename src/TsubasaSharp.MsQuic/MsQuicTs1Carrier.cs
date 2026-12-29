using System.Diagnostics.CodeAnalysis;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.HttpLane;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.MsQuic;

/// <summary>Transport class used by one direct-MsQuic TS1 carrier.</summary>
public enum MsQuicTs1CarrierTransport
{
    /// <summary>One TS1 packet per product TS1_PACKET frame on a QUIC bidirectional byte stream.</summary>
    ReliableStream,

    /// <summary>One TS1 packet per RFC 9221 QUIC DATAGRAM. Never truncated, never falls back to a stream.</summary>
    Datagram,

    /// <summary>
    /// Experimental opt-in hybrid for TS1 UnreliableMessages: DataMessage records use RFC 9221
    /// QUIC DATAGRAM and every other record uses the framed bidirectional QUIC stream. It never
    /// truncates and never moves a required record onto the wrong carrier. The flow scheduler still
    /// gates a whole TS1 packet through the shared allowance, so datagram backpressure can briefly
    /// delay reliable work scheduled after it.
    /// </summary>
    UnreliableDatagram,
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
    private readonly MsQuicDatagramOptions? _datagramOptions;
    private readonly MsQuicDatagramSendBudget? _sendBudget;
    private readonly byte[]? _datagramAdmissionTag;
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
    private long _datagramPacketsSent;
    private long _datagramPacketsReceived;
    private long _datagramSendsCompleted;
    private long _datagramSendsFaulted;
    private long _datagramBackpressureWaits;
    private long _datagramProtocolViolations;

    private MsQuicTs1Carrier(
        MsQuicConnection connection,
        MsQuicTs1CarrierTransport transport,
        MsQuicStream? stream,
        int mps,
        Ts1CarrierSecurityEvidence security,
        MsQuicDatagramOptions? datagramOptions,
        byte[]? datagramAdmissionTag)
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
        else if (transport == MsQuicTs1CarrierTransport.Datagram)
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
        else
        {
            ArgumentNullException.ThrowIfNull(stream);
            if (!connection.IsDatagramSendEnabled)
            {
                throw new MsQuicDatagramUnavailableException(
                    MsQuicDatagramUnavailableReason.NotNegotiated,
                    "The hybrid TS1 carrier requires an explicitly negotiated QUIC DATAGRAM max_datagram_frame_size.");
            }
            if (datagramAdmissionTag is null || datagramAdmissionTag.Length != DatagramAdmissionTagLength)
            {
                throw new ArgumentException(
                    $"The hybrid TS1 carrier requires a {DatagramAdmissionTagLength}-byte session admission tag.",
                    nameof(datagramAdmissionTag));
            }
            if (connection.MaxDatagramSendSize < mps + DatagramAdmissionTagLength)
            {
                throw new MsQuicDatagramUnavailableException(
                    MsQuicDatagramUnavailableReason.MaximumTooSmall,
                    $"Hybrid carrier Mps {mps} plus the {DatagramAdmissionTagLength}-byte admission tag exceeds the negotiated QUIC DATAGRAM send maximum {connection.MaxDatagramSendSize}.");
            }
            _codec = new Ts1FrameCodec(mps);
            _datagramAdmissionTag = datagramAdmissionTag;
        }

        if (transport != MsQuicTs1CarrierTransport.ReliableStream)
        {
            _datagramOptions = datagramOptions ?? new MsQuicDatagramOptions();
            _datagramOptions.Validate();
            if (_datagramOptions.SendWindowBytes < mps)
            {
                throw new ArgumentOutOfRangeException(nameof(datagramOptions),
                    "Datagram SendWindowBytes must be at least the carrier Mps.");
            }
            _sendBudget = new MsQuicDatagramSendBudget(_datagramOptions.SendWindowBytes, _datagramOptions.MaxOutstandingSends);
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
        => new(connection, MsQuicTs1CarrierTransport.ReliableStream, stream, mps, security, null, null);

    /// <summary>Creates a carrier that sends one TS1 packet per RFC 9221 QUIC DATAGRAM.</summary>
    public static MsQuicTs1Carrier CreateDatagram(
        MsQuicConnection connection,
        int mps,
        Ts1CarrierSecurityEvidence security,
        MsQuicDatagramOptions? datagramOptions = null)
        => new(connection, MsQuicTs1CarrierTransport.Datagram, null, mps, security, datagramOptions, null);

    /// <summary>Number of leading bytes carrying the server-chosen admission tag in every hybrid QUIC DATAGRAM.</summary>
    public const int DatagramAdmissionTagLength = 16;

    /// <summary>
    /// Creates the experimental hybrid carrier. It requires a negotiated RFC 9221 DATAGRAM maximum
    /// at least equal to <paramref name="mps"/> plus the 16-byte admission tag, and throws
    /// <see cref="MsQuicDatagramUnavailableException"/> rather than downgrading when unavailable.
    /// Every wire datagram is tagged to reject stale or pre-admission datagrams.
    /// </summary>
    public static MsQuicTs1Carrier CreateUnreliableDatagram(
        MsQuicConnection connection,
        MsQuicStream stream,
        int mps,
        Ts1CarrierSecurityEvidence security,
        ReadOnlyMemory<byte> admissionTag,
        MsQuicDatagramOptions? datagramOptions = null)
        => new(connection, MsQuicTs1CarrierTransport.UnreliableDatagram, stream, mps, security, datagramOptions, admissionTag.ToArray());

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

    /// <summary>
    /// Captures a point-in-time diagnostic snapshot of the native QUIC connection statistics
    /// (<see cref="MsQuicConnection.GetStatistics"/>: round-trip time, bytes and packets,
    /// losses, drops, congestion events and congestion window). Diagnostics only; this does not
    /// affect the carrier. Returns <see langword="false"/> once the carrier is disposed or the
    /// statistics cannot be read, and never throws.
    /// </summary>
    public bool TryGetConnectionStatistics([NotNullWhen(true)] out MsQuicConnectionStatisticsSnapshot? snapshot)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            snapshot = null;
            return false;
        }

        try
        {
            snapshot = MsQuicConnectionStatisticsSnapshot.Capture(_connection.GetStatistics());
            return true;
        }
        catch (Exception)
        {
            snapshot = null;
            return false;
        }
    }

    /// <summary>Explicit bounds for the datagram-capable modes, or null for the default framed stream.</summary>
    public MsQuicDatagramOptions? DatagramOptions => _datagramOptions;
    /// <summary>Number of QUIC DATAGRAM send operations accepted by this carrier, including split DataMessage packets.</summary>
    public long DatagramPacketsSent => Volatile.Read(ref _datagramPacketsSent);
    /// <summary>Number of QUIC DATAGRAM payloads delivered to the observer.</summary>
    public long DatagramPacketsReceived => Volatile.Read(ref _datagramPacketsReceived);
    /// <summary>Send operations whose wrapper task completed at the native locally-sent point; this is not proof of peer receipt or ACK.</summary>
    public long DatagramSendsCompleted => Volatile.Read(ref _datagramSendsCompleted);
    /// <summary>Send operations whose wrapper task failed; these close the carrier.</summary>
    public long DatagramSendsFaulted => Volatile.Read(ref _datagramSendsFaulted);
    /// <summary>Wait operations that observed no sufficient datagram allowance and parked on the shared signal.</summary>
    public long DatagramBackpressureWaits => Volatile.Read(ref _datagramBackpressureWaits);
    /// <summary>Hybrid inbound datagrams rejected for a missing or wrong admission tag, or packets rejected because a DataMessage record crossed the stream or a non-DataMessage record crossed DATAGRAM.</summary>
    public long DatagramProtocolViolations => Volatile.Read(ref _datagramProtocolViolations);
    /// <summary>Full TS1 packet bytes reserved against the datagram send window until their send task completes.</summary>
    public int DatagramOutstandingBytes => _sendBudget?.OutstandingBytes ?? 0;
    /// <summary>Unresolved datagram send operations currently owning part of the send budget.</summary>
    public int DatagramOutstandingSends => _sendBudget?.OutstandingSends ?? 0;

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

    public int GetTxAllowanceBytes()
    {
        if (Volatile.Read(ref _closed) != 0) return 0;
        return _sendBudget is null ? _mps : _sendBudget.GetAllowanceBytes(_mps);
    }

    public ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _closed) != 0 || _sendBudget is null || _sendBudget.GetAllowanceBytes(_mps) >= _mps)
            return ValueTask.CompletedTask;
        return WaitForDatagramAllowanceAsync(cancellationToken);
    }

    private async ValueTask WaitForDatagramAllowanceAsync(CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _datagramBackpressureWaits);
        await _sendBudget!.WaitForCapacityAsync(_mps, cancellationToken).ConfigureAwait(false);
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
                return await SendReliableAsync(packet, cancellationToken).ConfigureAwait(false);
            if (_transport == MsQuicTs1CarrierTransport.Datagram)
                return await SendDatagramAsync(packet, cancellationToken).ConfigureAwait(false);
            return await SendHybridAsync(packet, cancellationToken).ConfigureAwait(false);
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

    private async ValueTask<Ts1CarrierSendResult> SendReliableAsync(
        ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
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

        Interlocked.Increment(ref _sentPackets);
        Interlocked.Add(ref _sentBytes, packet.Length);
        return Ts1CarrierSendResult.Accepted;
    }

    private bool EnsureDatagramSendAvailable(int packetLength, int framingBytes = 0)
    {
        if (!_connection.IsDatagramSendEnabled)
        {
            Terminate(Ts1CarrierCloseReason.TransportFailure, "QUIC DATAGRAM was not negotiated.");
            Interlocked.Increment(ref _deniedPackets);
            return false;
        }

        int peerMax = _connection.MaxDatagramSendSize;
        long wireLength = (long)packetLength + framingBytes;
        if (wireLength > peerMax)
        {
            // Fail closed: never truncate and never fall back to the reliable stream.
            Interlocked.Increment(ref _oversizeRejected);
            string measured = framingBytes == 0
                ? $"TS1 datagram packet length {packetLength}"
                : $"TS1 datagram packet length {packetLength} plus {framingBytes} admission-tag bytes ({wireLength})";
            Terminate(Ts1CarrierCloseReason.ProtocolError,
                $"{measured} exceeds the peer QUIC DATAGRAM maximum {peerMax}; dropped without truncation or stream fallback.");
            Interlocked.Increment(ref _deniedPackets);
            return false;
        }
        return true;
    }

    private async ValueTask<Ts1CarrierSendResult> SendDatagramAsync(
        ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
    {
        if (!EnsureDatagramSendAvailable(packet.Length)) return Ts1CarrierSendResult.Closed;

        byte[] datagram = packet.ToArray();
        MsQuicDatagramSendLease? lease = await AcquireDatagramLeaseAsync(datagram.Length, cancellationToken).ConfigureAwait(false);
        if (lease is null)
        {
            Interlocked.Increment(ref _deniedPackets);
            return Ts1CarrierSendResult.Closed;
        }

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            Task sendTask;
            try
            {
                sendTask = _connection.SendDatagramAsync(datagram, CancellationToken.None);
            }
            catch
            {
                lease.Release();
                throw;
            }

            Interlocked.Increment(ref _datagramPacketsSent);
            Interlocked.Increment(ref _sentPackets);
            Interlocked.Add(ref _sentBytes, packet.Length);
            _ = TrackDatagramSendAsync(sendTask, lease);
            lease = null;
            return Ts1CarrierSendResult.Accepted;
        }
        finally
        {
            lease?.Release();
        }
    }

    private async ValueTask<Ts1CarrierSendResult> SendHybridAsync(
        ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
    {
        if (!MsQuicTs1HybridPacketRouter.TryClassify(packet.Span, _mps, out _, out bool hasDataMessage))
        {
            Terminate(Ts1CarrierCloseReason.ProtocolError,
                "A hybrid TS1 carrier was asked to send a TS1 packet with invalid packet or record boundaries.");
            Interlocked.Increment(ref _deniedPackets);
            return Ts1CarrierSendResult.Closed;
        }

        if (!hasDataMessage) return await SendReliableAsync(packet, cancellationToken).ConfigureAwait(false);

        MsQuicTs1HybridPacketRouter.Split(packet.Span, _mps, out byte[]? reliablePacket, out byte[]? datagramPacket);
        if (datagramPacket is null) throw new InvalidOperationException("The datagram record split produced no datagram.");
        if (!EnsureDatagramSendAvailable(datagramPacket.Length, DatagramAdmissionTagLength)) return Ts1CarrierSendResult.Closed;

        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        MsQuicDatagramSendLease? lease = null;
        try
        {
            // The whole originating TS1 packet occupies the send window, not just its DataMessage
            // records. This makes GetTxAllowanceBytes conservative but keeps a pending packet that
            // passed the allowance check guaranteed to fit without another await in the actor.
            lease = await AcquireDatagramLeaseAsync(packet.Length, cancellationToken).ConfigureAwait(false);
            if (lease is null)
            {
                Interlocked.Increment(ref _deniedPackets);
                return Ts1CarrierSendResult.Closed;
            }

            cancellationToken.ThrowIfCancellationRequested();
            if (reliablePacket is not null)
            {
                byte[] frame = _codec!.EncodePacket(reliablePacket);
                await _stream!.WriteAsync(frame, completeWrites: false, cancellationToken).ConfigureAwait(false);
            }

            Task sendTask;
            try
            {
                byte[] taggedDatagram = new byte[DatagramAdmissionTagLength + datagramPacket.Length];
                _datagramAdmissionTag!.CopyTo(taggedDatagram, 0);
                datagramPacket.CopyTo(taggedDatagram, DatagramAdmissionTagLength);
                sendTask = _connection.SendDatagramAsync(taggedDatagram, CancellationToken.None);
            }
            catch
            {
                lease.Release();
                throw;
            }

            Interlocked.Increment(ref _datagramPacketsSent);
            Interlocked.Increment(ref _sentPackets);
            Interlocked.Add(ref _sentBytes, packet.Length);
            _ = TrackDatagramSendAsync(sendTask, lease);
            lease = null;
            return Ts1CarrierSendResult.Accepted;
        }
        finally
        {
            lease?.Release();
            _writeGate.Release();
        }
    }

    private async ValueTask<MsQuicDatagramSendLease?> AcquireDatagramLeaseAsync(
        long bytes, CancellationToken cancellationToken)
    {
        while (true)
        {
            if (Volatile.Read(ref _closed) != 0) return null;
            if (_sendBudget!.TryReserve(bytes, out MsQuicDatagramSendLease? lease)) return lease;
            Interlocked.Increment(ref _datagramBackpressureWaits);
            await _sendBudget.WaitForCapacityAsync(bytes, cancellationToken).ConfigureAwait(false);
            if (Volatile.Read(ref _closed) != 0) return null;
            cancellationToken.ThrowIfCancellationRequested();
        }
    }

    private async Task TrackDatagramSendAsync(Task sendTask, MsQuicDatagramSendLease lease)
    {
        try
        {
            await sendTask.ConfigureAwait(false);
            Interlocked.Increment(ref _datagramSendsCompleted);
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _datagramSendsFaulted);
            Terminate(Ts1CarrierCloseReason.TransportFailure,
                $"QUIC {_transport} datagram send failed: {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            // Release publishes the capacity increase through the budget's shared signal. This
            // wrapper task completes at locally-sent state, not at peer acknowledgement.
            lease.Release();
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
                await ReceiveStreamCoreAsync(hybrid: false).ConfigureAwait(false);
            }
            else if (_transport == MsQuicTs1CarrierTransport.Datagram)
            {
                await ReceiveDatagramCoreAsync(hybrid: false).ConfigureAwait(false);
            }
            else
            {
                await Task.WhenAll(
                    SuperviseReceiveAsync(() => ReceiveStreamCoreAsync(hybrid: true)),
                    SuperviseReceiveAsync(() => ReceiveDatagramCoreAsync(hybrid: true))).ConfigureAwait(false);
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

    private async Task SuperviseReceiveAsync(Func<Task> receive)
    {
        try
        {
            await receive().ConfigureAwait(false);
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

    private async Task ReceiveStreamCoreAsync(bool hybrid)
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

            decoder.Feed(buffer.AsSpan(0, n), payload =>
            {
                if (Volatile.Read(ref _closed) != 0) return;
                if (hybrid && MsQuicTs1HybridPacketRouter.TryClassify(payload, _mps, out _, out bool hasDataMessage) && hasDataMessage)
                {
                    Interlocked.Increment(ref _datagramProtocolViolations);
                    Terminate(Ts1CarrierCloseReason.ProtocolError,
                        "A hybrid TS1 stream frame contained a DataMessage record; unreliable records must use QUIC DATAGRAM.");
                    return;
                }
                Deliver(payload.ToArray());
            });

            if (Volatile.Read(ref _closed) != 0) return;
        }
    }

    private async Task ReceiveDatagramCoreAsync(bool hybrid)
    {
        while (true)
        {
            ReadOnlyMemory<byte> datagram = await _connection.ReceiveDatagramAsync(_cts.Token).ConfigureAwait(false);
            byte[] packet;
            if (hybrid)
            {
                if (datagram.Length < DatagramAdmissionTagLength ||
                    !System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
                        datagram.Span[..DatagramAdmissionTagLength], _datagramAdmissionTag))
                {
                    Interlocked.Increment(ref _datagramProtocolViolations);
                    Terminate(Ts1CarrierCloseReason.ProtocolError,
                        "A hybrid TS1 QUIC DATAGRAM did not carry this session's admission tag; a pre-admission or stale datagram was rejected without delivery.");
                    return;
                }
                packet = datagram[DatagramAdmissionTagLength..].ToArray();
            }
            else
            {
                packet = datagram.ToArray();
            }
            if (hybrid && (!MsQuicTs1HybridPacketRouter.TryClassify(packet, _mps, out bool hasReliableRecords, out bool hasDataMessage)
                || !hasDataMessage || hasReliableRecords))
            {
                Interlocked.Increment(ref _datagramProtocolViolations);
                Terminate(Ts1CarrierCloseReason.ProtocolError,
                    "A hybrid TS1 QUIC DATAGRAM must contain only structurally valid DataMessage records; reliable records and malformed payloads are rejected.");
                return;
            }

            Interlocked.Increment(ref _datagramPacketsReceived);
            Deliver(packet);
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
        _sendBudget?.Close();
        observer?.OnClosed(closure);
    }
}
