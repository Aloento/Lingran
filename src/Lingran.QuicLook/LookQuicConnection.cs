using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Collections.Concurrent;
using System.Threading.Channels;
using System.Buffers.Binary;
using Lingran.QuicLook.Probe;

namespace Lingran.QuicLook;

public sealed class LookQuicConnectionException : Exception
{
    public IReadOnlyList<CaptureDatagram> Trace { get; }
    public LookQuicConnectionException(string message, IReadOnlyList<CaptureDatagram> trace, Exception? innerException = null) : base(message, innerException) { Trace = trace; }
}

public sealed class LookQuicConnectionOptions
{
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>Maximum UDP payload the managed client emits after the handshake; never below 1200. The effective size is clamped to the peer's max_udp_payload_size once known, and stays at 1200 until then. U2Look transport parameters advertise 1472.</summary>
    public int MaxUdpPayloadSize { get; init; } = 1472;
    public bool RecordTrace { get; init; }
    public int MaxTraceDatagrams { get; init; } = 4096;

    internal void Validate()
    {
        if (HandshakeTimeout <= TimeSpan.Zero || HandshakeTimeout > TimeSpan.FromMinutes(2)) throw new ArgumentOutOfRangeException(nameof(HandshakeTimeout));
        if (IdleTimeout <= TimeSpan.Zero || IdleTimeout > TimeSpan.FromMinutes(10)) throw new ArgumentOutOfRangeException(nameof(IdleTimeout));
        if (MaxUdpPayloadSize < 1200 || MaxUdpPayloadSize > 65507) throw new ArgumentOutOfRangeException(nameof(MaxUdpPayloadSize));
        if (MaxTraceDatagrams < 0 || MaxTraceDatagrams > 1_000_000) throw new ArgumentOutOfRangeException(nameof(MaxTraceDatagrams));
    }
}

/// <summary>
/// Managed QUIC v1 connection using the U2 look ClientHello/Initial flight. It implements the transport core needed by
/// the HTTP/3 look client: stream multiplexing with reassembly, connection/stream flow control, ACK generation and
/// loss recovery, PTO retransmission and CUBIC congestion control. All stream flow-control wire values are the fixed
/// U2 invariants; peer limits are enforced internally from server transport parameters and updates.
/// </summary>
public sealed class LookQuicConnection : IAsyncDisposable, IDisposable
{
    private enum PacketLevel { Initial, Handshake, Application }

    private sealed class PacketSpace
    {
        private const int MaxRetainedAckRanges = 256;
        private const ulong MaxRetainedPacketAge = 8192;
        internal readonly List<QuicAckRange> ReceivedRanges = new();
        internal long LargestReceived = -1;
        internal ulong NextPacketNumber;
        internal bool AckPending;
        internal int AckElicitingSinceAck;
        internal double LastAckElicitingReceivedMs;
        internal SentPacket? OldestSent;
        internal SentPacket? NewestSent;
        internal int SentCount;

        internal void EnqueueSent(SentPacket packet)
        {
            packet.Older = NewestSent;
            packet.Newer = null;
            if (NewestSent is not null) NewestSent.Newer = packet;
            else OldestSent = packet;
            NewestSent = packet;
            SentCount++;
        }

        internal void RemoveSent(SentPacket packet)
        {
            if (packet.Older is not null) packet.Older.Newer = packet.Newer;
            else OldestSent = packet.Newer;
            if (packet.Newer is not null) packet.Newer.Older = packet.Older;
            else NewestSent = packet.Older;
            packet.Older = null;
            packet.Newer = null;
            SentCount--;
        }

        internal bool RecordReceived(ulong packetNumber)
        {
            if (LargestReceived >= 0 && (long)packetNumber < LargestReceived - (long)MaxRetainedPacketAge) return false;
            if ((long)packetNumber > LargestReceived) LargestReceived = (long)packetNumber;
            int index = 0;
            for (; index < ReceivedRanges.Count; index++)
            {
                QuicAckRange range = ReceivedRanges[index];
                if (packetNumber > range.Largest) break;
                if (packetNumber >= range.Smallest) return false;
            }
            bool mergePrevious = index > 0 && ReceivedRanges[index - 1].Smallest == packetNumber + 1;
            bool mergeNext = index < ReceivedRanges.Count && ReceivedRanges[index].Largest + 1 == packetNumber;
            if (mergePrevious && mergeNext)
            {
                ReceivedRanges[index - 1] = new QuicAckRange(ReceivedRanges[index].Smallest, ReceivedRanges[index - 1].Largest);
                ReceivedRanges.RemoveAt(index);
            }
            else if (mergePrevious)
            {
                ReceivedRanges[index - 1] = new QuicAckRange(packetNumber, ReceivedRanges[index - 1].Largest);
            }
            else if (mergeNext)
            {
                ReceivedRanges[index] = new QuicAckRange(ReceivedRanges[index].Smallest, packetNumber);
            }
            else
            {
                ReceivedRanges.Insert(index, new QuicAckRange(packetNumber, packetNumber));
            }
            while (ReceivedRanges.Count > MaxRetainedAckRanges || (ReceivedRanges.Count > 0 && ReceivedRanges[^1].Largest + MaxRetainedPacketAge < (ulong)LargestReceived))
                ReceivedRanges.RemoveAt(ReceivedRanges.Count - 1);
            return true;
        }
    }

    private sealed class SentPacket
    {
        internal required ulong PacketNumber { get; init; }
        internal double SentTimestampMs { get; set; }
        internal int Size { get; set; }
        internal required bool AckEliciting { get; init; }
        internal bool KeepAliveOnly { get; set; }
        internal bool CarriesKeepAlivePing { get; set; }
        internal List<LookQuicStream.StreamChunk>? Chunks { get; set; }
        internal List<byte[]>? ControlFrames { get; set; }
        internal SentPacket? Older;
        internal SentPacket? Newer;
    }

    private readonly struct AckRangeValue
    {
        internal AckRangeValue(ulong smallest, ulong largest) { Smallest = smallest; Largest = largest; }
        internal readonly ulong Smallest;
        internal readonly ulong Largest;
    }

    private struct FastAckFrame
    {
        internal ulong Largest;
        internal int RangeStart;
        internal int RangeCount;
    }

    private struct FastStreamFrame
    {
        internal ulong StreamId;
        internal ulong Offset;
        internal int DataStart;
        internal int DataLength;
        internal bool Fin;
    }

    private const int MaximumOutgoingDatagramSize = 1200;
    private const int MaximumStreamChunkBytes = 1400;
    private const double HandshakePtoMilliseconds = 500;
    private const double KeepAliveIntervalMilliseconds = 15000;
    private const int PacketLossThreshold = 3;
    private readonly object _gate = new();
    private readonly LookCertificateValidationOptions _validation;
    private readonly LookQuicConnectionOptions _options;
    private readonly Socket _socket;
    private readonly IPEndPoint _remote;
    private readonly ConcurrentQueue<OutboundDatagram> _outbound = new();
    private readonly AutoResetEvent _outboundSignal = new(false);
    private Thread? _sendThread;
    private bool _abortSends;
    private int _shutdownSends;
    private int _senderWaiting;
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly CancellationTokenSource _loopCts = new();
    private readonly List<CaptureDatagram> _trace = new();
    private readonly LookProfileMaterial _material;
    private readonly Tls13Handshake _tls;
    private readonly QuicInitialFirstFlight _firstFlight;
    private readonly byte[] _clientHello;
    private readonly byte[] _originalDestinationConnectionId;
    private QuicPacketProtectionKeys? _initialClientKeys;
    private QuicPacketProtectionKeys? _initialServerKeys;
    private QuicPacketProtectionKeys? _serverHandshakeKeys;
    private QuicPacketProtectionKeys? _clientHandshakeKeys;
    private readonly Tls13CipherSuiteInfo _initialSuite = Tls13CipherSuites.Resolve(Tls13CipherSuites.Aes128GcmSha256);
    private readonly CryptoReassembler _initialServerCrypto = new();
    private readonly CryptoReassembler _handshakeServerCrypto = new();
    private readonly PacketSpace _initialSpace = new();
    private readonly PacketSpace _handshakeSpace = new();
    private readonly PacketSpace _appSpace = new();
    private readonly QuicCubicCongestionController _controller;
    private readonly List<byte[]> _pendingControlFrames = new();
    private readonly Dictionary<ulong, LookQuicStream> _streams = new();
    // Server-initiated stream IDs are not derivable from local counters; remember a bounded window so late frames after disposal are ignored.
    private readonly HashSet<ulong> _retiredRemoteStreams = new();
    private readonly Queue<ulong> _retiredRemoteStreamOrder = new();
    private readonly Dictionary<ulong, RetiredReceiveState> _retiredReceiveStates = new();
    private readonly LinkedList<ulong> _retiredReceiveStateOrder = new();
    private const int MaximumRetiredRemoteStreams = 256;
    internal const int MaximumRetiredReceiveStates = 1024;

    // Compact receive-side flow-control state kept after a stream object is reclaimed, until the peer supplies a final size.
    private sealed class RetiredReceiveState
    {
        internal RetiredReceiveState(ulong highestReceived, ulong streamFlowLimit)
        {
            HighestReceived = highestReceived;
            StreamFlowLimit = streamFlowLimit;
        }
        internal ulong HighestReceived { get; set; }
        internal ulong StreamFlowLimit { get; }
        internal LinkedListNode<ulong>? OrderNode { get; set; }
    }
    private readonly Channel<LookQuicStream> _incomingUni = Channel.CreateUnbounded<LookQuicStream>();
    private readonly Channel<LookQuicStream> _incomingBidi = Channel.CreateUnbounded<LookQuicStream>();
    private readonly Channel<byte[]> _incomingDatagrams = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(64)
    {
        SingleReader = false, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait, AllowSynchronousContinuations = false,
    });
    private readonly TaskCompletionSource _handshakeTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private TaskCompletionSource? _change;
    private readonly byte[] _sendPlaintextBuffer;
    private readonly byte[] _sendPacketBuffer;
    private readonly byte[] _receivePlaintextBuffer = new byte[65535];
    private Task? _receiveTask;
    private Task? _timerTask;
    private byte[]? _serverConnectionId;
    private Tls13CipherSuiteInfo? _suite;
    private QuicTransportParameters? _peerTransportParameters;
    private QuicPacketProtectionKeys? _clientApplicationKeys;
    private QuicPacketProtectionKeys? _serverApplicationKeys;
    private bool _serverHelloReceived;
    private bool _transportParametersApplied;
    private bool _clientFinishedSent;
    private bool _handshakeDone;
    private bool _clientInitialAcknowledged;
    private bool _initialKeysDiscarded;
    private bool _handshakeKeysDiscarded;
    private bool _closed;
    private Exception? _failure;
    private double _lastInitialSendMs;
    private double _lastFinishedSendMs;
    private double _lastInitialAckSendMs;
    private double _lastActivityMs;
    private double _handshakeCompletedMs;
    private bool _keepAlivePingPending = false;
    private bool _keepAlivePingOutstanding = false;
    private int _keepAlivePingsSent = 0;
    private ulong _nextLocalBidiIndex;
    private ulong _nextLocalUniIndex;
    private ulong _peerMaxData;
    private ulong _peerMaxStreamsBidi;
    private ulong _peerMaxStreamsUni;
    private ulong _peerConnectionBytesSent;
    private ulong _localConnectionHighestReceived;
    private ulong _localConnectionConsumed;
    private ulong _localConnectionFlowLimit = U2LookSpec.InitialMaxData;
    private double _smoothedRttMs = 100;
    private double _rttVarMs = 50;
    private bool _rttInitialized;
    private int _clientInitialPackets;
    private int _clientHandshakePackets;
    private long _droppedInvalidDatagrams;
    private ulong _datagramFramesReceived;
    private ulong _datagramFramesQueued;
    private ulong _datagramFramesDropped;

    internal object Gate => _gate;
    internal int ActiveStreamCountForTests { get { lock (_gate) return _streams.Count; } }
    public IPEndPoint RemoteEndPoint => _remote;
    public ushort CipherSuiteId => _suite?.Id ?? throw new InvalidOperationException("ServerHello has not been received.");
    public string CipherSuiteName => _suite?.Name ?? "";
    public ushort? KeyShareGroup => _tls.KeyShareGroup;
    public TlsServerCertificateInfo? ServerCertificateInfo => _tls.ServerCertificateInfo;
    public QuicTransportParameters ServerTransportParameters => _peerTransportParameters ?? throw new InvalidOperationException("Server transport parameters are not available yet.");
    public byte[] DestinationConnectionId => _serverConnectionId?.ToArray() ?? throw new InvalidOperationException("Server connection ID is not available yet.");
    public byte[] OriginalDestinationConnectionId => _originalDestinationConnectionId.ToArray();
    public IReadOnlyList<byte[]> FirstFlightDatagrams => _firstFlight.Datagrams.ToArray();
    public IReadOnlyList<CaptureDatagram> FirstFlightCapture => _firstFlight.Datagrams.Select((d, i) => CaptureDatagram.FromBytes(i, "c2s", d)).ToArray();
    public bool IsClosed { get { lock (_gate) return _closed; } }
    public bool IsHandshakeDone { get { lock (_gate) return _handshakeDone; } }
    public bool ClientInitialAcknowledged { get { lock (_gate) return _clientInitialAcknowledged; } }
    public ulong CongestionWindow { get { lock (_gate) return _controller.CongestionWindow; } }
    public ulong BytesInFlight { get { lock (_gate) return _controller.BytesInFlight; } }
    public ulong SmoothedRttMicroseconds { get { lock (_gate) return (ulong)Math.Max(0, _smoothedRttMs * 1000); } }
    public ChannelReader<LookQuicStream> IncomingUnidirectionalStreams => _incomingUni.Reader;
    public ChannelReader<LookQuicStream> IncomingBidirectionalStreams => _incomingBidi.Reader;
    /// <summary>
    /// Payloads of received QUIC DATAGRAM frames. The U2 look fixes max_datagram_frame_size at 65536 on the wire,
    /// so incoming frames are delivered here (bounded to 64 queued payloads) rather than silently discarded; overflow
    /// and oversized frames are counted/rejected explicitly. DATAGRAM is unreliable: frames are not retransmitted.
    /// The Http3Exit carrier does not opt into UDP ASSOCIATE and never reads this channel.
    /// </summary>
    public ChannelReader<byte[]> IncomingDatagramPayloads => _incomingDatagrams.Reader;
    public ulong ReceivedDatagramFrameCount { get { lock (_gate) return _datagramFramesReceived; } }
    public ulong QueuedDatagramFrameCount { get { lock (_gate) return _datagramFramesQueued; } }
    public ulong DroppedDatagramFrameCount { get { lock (_gate) return _datagramFramesDropped; } }
    internal ulong PeerMaxDataForTests { get { lock (_gate) return _peerMaxData; } }
    internal ulong LocalConnectionConsumedBytesForTests { get { lock (_gate) return _localConnectionConsumed; } }
    internal ulong LocalConnectionHighestReceivedForTests { get { lock (_gate) return _localConnectionHighestReceived; } }
    internal int RetiredReceiveStateCountForTests { get { lock (_gate) return _retiredReceiveStates.Count; } }
    internal int RetiredReceiveStateLimitForTests => MaximumRetiredReceiveStates;
    internal ulong LocalConnectionFlowLimitForTests { get { lock (_gate) return _localConnectionFlowLimit; } }
    internal bool InitialKeysDiscardedForTests { get { lock (_gate) return _initialKeysDiscarded && _initialClientKeys is null && _initialServerKeys is null; } }
    internal bool HandshakeKeysDiscardedForTests { get { lock (_gate) return _handshakeKeysDiscarded && _clientHandshakeKeys is null && _serverHandshakeKeys is null; } }
    internal long DroppedInvalidDatagramsForTests { get { lock (_gate) return _droppedInvalidDatagrams; } }
    internal bool TlsHandshakeContextClearedForTests => _tls.HandshakeKeyContextClearedForTests;
    internal int EffectiveMaxUdpPayloadSizeForTests { get { lock (_gate) return EffectiveMaxUdpPayloadSizeLocked(); } }
    internal Exception? FailureForTests { get { lock (_gate) return _failure; } }
    internal int KeepAlivePingsSentForTests { get { lock (_gate) return _keepAlivePingsSent; } }
    internal bool KeepAlivePingOutstandingForTests { get { lock (_gate) return _keepAlivePingOutstanding; } }
    internal bool KeepAlivePingPendingForTests { get { lock (_gate) return _keepAlivePingPending; } }

    public IReadOnlyList<CaptureDatagram> GetTrace() { lock (_gate) return _trace.ToArray(); }

    public static async Task<LookQuicConnection> ConnectAsync(
        string host, int port, LookCertificateValidationOptions validationOptions,
        LookQuicConnectionOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        if (port <= 0 || port > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        if (!IPAddress.TryParse(host, out IPAddress? address) || address is null)
        {
            IPAddress[] addresses = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
            address = addresses.FirstOrDefault(static a => a.AddressFamily == AddressFamily.InterNetwork) ?? addresses.FirstOrDefault()
                ?? throw new SocketException((int)SocketError.HostNotFound);
        }
        return await ConnectAsync(address, port, validationOptions, options, cancellationToken).ConfigureAwait(false);
    }

    public static async Task<LookQuicConnection> ConnectAsync(
        IPAddress address, int port, LookCertificateValidationOptions validationOptions,
        LookQuicConnectionOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (port <= 0 || port > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        ArgumentNullException.ThrowIfNull(validationOptions);
        options ??= new LookQuicConnectionOptions();
        options.Validate();
        var connection = new LookQuicConnection(address, port, validationOptions, options);
        try
        {
            await connection.StartHandshakeAsync(cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private LookQuicConnection(IPAddress address, int port, LookCertificateValidationOptions validationOptions, LookQuicConnectionOptions options)
    {
        _validation = validationOptions;
        _options = options;
        _controller = new QuicCubicCongestionController(options.MaxUdpPayloadSize);
        int scratchSize = Math.Max(2048, options.MaxUdpPayloadSize + 64);
        _sendPlaintextBuffer = new byte[scratchSize];
        _sendPacketBuffer = new byte[scratchSize];
        _material = new LookProfile(validationOptions.ExpectedServerName).Generate();
        _tls = new Tls13Handshake(_material, validationOptions);
        _clientHello = ClientHelloBuilder.Build(_material);
        _firstFlight = QuicInitialPacketizer.CreateFirstFlight(_material, _clientHello);
        _originalDestinationConnectionId = _firstFlight.DestinationConnectionId;
        _initialClientKeys = Tls13KeySchedule.DeriveServerInitialKeys(_originalDestinationConnectionId, Tls13KeySchedule.ShuttleDirection.Client);
        _initialServerKeys = Tls13KeySchedule.DeriveServerInitialKeys(_originalDestinationConnectionId, Tls13KeySchedule.ShuttleDirection.Server);
        _initialSpace.NextPacketNumber = 2;
        _remote = new IPEndPoint(address, port);
        _socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            _socket.ReceiveBufferSize = 8 * 1024 * 1024;
            _socket.SendBufferSize = 8 * 1024 * 1024;
            _socket.Bind(new IPEndPoint(address.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
            _socket.Connect(_remote);
        }
        catch
        {
            _socket.Dispose();
            throw;
        }
    }

    private async Task StartHandshakeAsync(CancellationToken cancellationToken)
    {
        _sendThread = new Thread(SendLoop) { IsBackground = true, Name = "Lingran.QuicLook sender" };
        _sendThread.Start();
        lock (_gate)
        {
            double now = NowMsLocked();
            _lastActivityMs = now;
            _handshakeCompletedMs = now;
            foreach (byte[] datagram in _firstFlight.Datagrams)
            {
                SendDatagramLocked(datagram);
                _clientInitialPackets++;
            }
            _lastInitialSendMs = NowMsLocked();
            _lastActivityMs = _lastInitialSendMs;
        }
        _receiveTask = Task.Run(ReceiveLoopAsync);
        _timerTask = Task.Run(TimerLoopAsync);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_options.HandshakeTimeout);
        try
        {
            await _handshakeTcs.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            LookQuicConnectionException failure;
            lock (_gate)
            {
                string message = cancellationToken.IsCancellationRequested
                    ? "QUIC connection establishment was cancelled."
                    : "QUIC handshake timed out after " + _options.HandshakeTimeout.TotalMilliseconds.ToString("0", System.Globalization.CultureInfo.InvariantCulture) + " ms (serverHello=" + _serverHelloReceived + ", serverFinished=" + _tls.ServerHandshakeComplete + ", clientFinishedSent=" + _clientFinishedSent + ", handshakeDone=" + _handshakeDone + ").";
                failure = new LookQuicConnectionException(message, TraceSnapshotLocked());
                FailLocked(failure);
            }
            throw failure;
        }
    }

    private void SendLoop()
    {
        while (true)
        {
            if (Volatile.Read(ref _abortSends)) { DrainOutbound(); return; }
            if (_outbound.TryDequeue(out OutboundDatagram datagram))
            {
                try
                {
                    if (Volatile.Read(ref _abortSends)) continue;
                    int sent = _socket.Send(datagram.Buffer.AsSpan(0, datagram.Length), SocketFlags.None);
                    if (sent != datagram.Length) throw new IOException("UDP socket sent only " + sent + " of " + datagram.Length + " bytes.");
                }
                catch (Exception exception) when (exception is SocketException or ObjectDisposedException or IOException)
                {
                    if (!Volatile.Read(ref _abortSends))
                    {
                        lock (_gate) FailLocked(new IOException("The QUIC UDP socket failed: " + exception.Message, exception));
                    }
                    DrainOutbound();
                    return;
                }
                finally
                {
                    System.Buffers.ArrayPool<byte>.Shared.Return(datagram.Buffer);
                }
                continue;
            }
            if (Volatile.Read(ref _abortSends) || Volatile.Read(ref _shutdownSends) != 0) { DrainOutbound(); return; }
            for (int spin = 0; spin < 128 && _outbound.IsEmpty && !Volatile.Read(ref _abortSends) && Volatile.Read(ref _shutdownSends) == 0; spin++) Thread.SpinWait(64);
            if (!_outbound.IsEmpty) continue;
            if (Volatile.Read(ref _abortSends) || Volatile.Read(ref _shutdownSends) != 0) { DrainOutbound(); return; }
            Interlocked.Exchange(ref _senderWaiting, 1);
            if (!_outbound.IsEmpty || Volatile.Read(ref _abortSends) || Volatile.Read(ref _shutdownSends) != 0)
            {
                Interlocked.Exchange(ref _senderWaiting, 0);
                continue;
            }
            _outboundSignal.WaitOne(100);
            Interlocked.Exchange(ref _senderWaiting, 0);
        }
    }

    private void DrainOutbound()
    {
        while (_outbound.TryDequeue(out OutboundDatagram datagram))
            System.Buffers.ArrayPool<byte>.Shared.Return(datagram.Buffer);
    }

    private async Task ReceiveLoopAsync()
    {
        byte[] buffer = new byte[65535];
        CancellationToken cancellationToken = _loopCts.Token;
        while (!cancellationToken.IsCancellationRequested)
        {
            int received;
            try { received = await _socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException exception)
            {
                if (cancellationToken.IsCancellationRequested) break;
                lock (_gate) FailLocked(new IOException("The QUIC UDP socket failed: " + exception.Message, exception));
                break;
            }
            if (received <= 0) continue;
            ReadOnlySpan<byte> datagram = buffer.AsSpan(0, received);
            lock (_gate)
            {
                if (_closed) break;
                try
                {
                    _lastActivityMs = NowMsLocked();
                    RecordTraceLocked("s2c", datagram);
                    HandleDatagramLocked(datagram);
                    FlushLocked();
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    FailLocked(exception is LookQuicConnectionException ? exception : new QuicProtocolException("QUIC receive processing failed: " + exception.Message, exception));
                    break;
                }
            }
        }
    }

    private async Task TimerLoopAsync()
    {
        CancellationToken cancellationToken = _loopCts.Token;
        while (!cancellationToken.IsCancellationRequested)
        {
            try { await Task.Delay(10, cancellationToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            lock (_gate)
            {
                if (_closed) break;
                try
                {
                    CheckTimersLocked();
                    FlushLocked();
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    FailLocked(exception is LookQuicConnectionException ? exception : new QuicProtocolException("QUIC timer processing failed: " + exception.Message, exception));
                    break;
                }
            }
        }
    }

    private void HandleDatagramLocked(ReadOnlySpan<byte> datagram)
    {
        int offset = 0;
        while (offset < datagram.Length)
        {
            byte first = datagram[offset];
            if ((first & 0x80) != 0)
            {
                int typeBits = (first >> 4) & 0x03;
                if (datagram.Length - offset < 5)
                {
                    _droppedInvalidDatagrams++;
                    break;
                }
                uint version = BinaryPrimitives.ReadUInt32BigEndian(datagram.Slice(offset + 1, 4));
                if (version == 0)
                {
                    // Version Negotiation is unauthenticated and the u2Look profile fixes QUIC v1.
                    // Discard it (it has no Length field, so nothing after it is parseable) instead
                    // of letting an off-path packet kill an established connection.
                    _droppedInvalidDatagrams++;
                    break;
                }
                if (version != QuicPacketProtection.VersionOne)
                {
                    // Never negotiate down on a spoofed or unsupported version. Drop the datagram.
                    _droppedInvalidDatagrams++;
                    break;
                }
                if (typeBits == 3)
                {
                    // Retry is unauthenticated and unsupported by the look client. Ignore it rather
                    // than resetting the connection. Retry has no Length field, so discard the rest
                    // of the datagram without trying to parse further packets.
                    _droppedInvalidDatagrams++;
                    break;
                }
                if (typeBits == 1)
                {
                    // Servers never send 0-RTT packets. Discard this long-header packet and keep
                    // processing coalesced packets that follow its Length field.
                    _droppedInvalidDatagrams++;
                    if (!TrySkipLongHeaderPacket(datagram[offset..], out int skippedZeroRtt)) break;
                    offset += skippedZeroRtt;
                    continue;
                }
                if (typeBits == 0)
                {
                    if (_initialKeysDiscarded || _initialServerKeys is null)
                    {
                        if (!TrySkipLongHeaderPacket(datagram[offset..], out int skipped))
                        {
                            _droppedInvalidDatagrams++;
                            break;
                        }
                        offset += skipped;
                        continue;
                    }
                    QuicDecryptedLongHeaderPacket packet;
                    try
                    {
                        packet = QuicPacketProtection.UnprotectLongHeader(
                            datagram[offset..], _initialServerKeys, _initialSuite, _initialSpace.LargestReceived);
                    }
                    catch (Exception exception) when (IsDiscardablePacketProtectionException(exception))
                    {
                        _droppedInvalidDatagrams++;
                        break;
                    }
                    offset += packet.BytesConsumed;
                    if (packet.DestinationConnectionId.Length != 0)
                        throw new QuicProtocolException("Server Initial destination connection ID does not match the client's empty source connection ID.");
                    if (_serverConnectionId is null) _serverConnectionId = packet.SourceConnectionId.ToArray();
                    else if (!packet.SourceConnectionId.AsSpan().SequenceEqual(_serverConnectionId))
                        throw new QuicProtocolException("Server changed its source connection ID during the handshake.");
                    ProcessIncomingPacketLocked(PacketLevel.Initial, _initialSpace, packet.PacketNumber, packet.Plaintext);
                }
                else
                {
                    if (_handshakeKeysDiscarded || _serverHandshakeKeys is null || _tls.CipherSuiteId is null)
                    {
                        if (!TrySkipLongHeaderPacket(datagram[offset..], out int skipped))
                        {
                            _droppedInvalidDatagrams++;
                            break;
                        }
                        offset += skipped;
                        continue;
                    }
                    Tls13CipherSuiteInfo suite = Tls13CipherSuites.Resolve(_tls.CipherSuiteId.Value);
                    QuicDecryptedLongHeaderPacket packet;
                    try
                    {
                        packet = QuicPacketProtection.UnprotectLongHeader(
                            datagram[offset..], _serverHandshakeKeys, suite, _handshakeSpace.LargestReceived);
                    }
                    catch (Exception exception) when (IsDiscardablePacketProtectionException(exception))
                    {
                        _droppedInvalidDatagrams++;
                        break;
                    }
                    offset += packet.BytesConsumed;
                    if (packet.DestinationConnectionId.Length != 0)
                        throw new QuicProtocolException("Server Handshake destination connection ID does not match the client's empty source connection ID.");
                    if (_serverConnectionId is not null && packet.SourceConnectionId.Length > 0 && !packet.SourceConnectionId.AsSpan().SequenceEqual(_serverConnectionId))
                        throw new QuicProtocolException("Server changed its source connection ID during the handshake.");
                    ProcessIncomingPacketLocked(PacketLevel.Handshake, _handshakeSpace, packet.PacketNumber, packet.Plaintext);
                }
            }
            else
            {
                if (_serverApplicationKeys is null || _suite is null)
                    break;
                ulong packetNumber;
                int plaintextLength;
                try
                {
                    packetNumber = QuicPacketProtection.UnprotectShortHeaderInto(
                        datagram[offset..], 0, _serverApplicationKeys, _suite, _appSpace.LargestReceived, _receivePlaintextBuffer, out plaintextLength);
                }
                catch (Exception exception) when (IsDiscardablePacketProtectionException(exception))
                {
                    _droppedInvalidDatagrams++;
                    break;
                }
                ProcessApplicationPlaintextLocked(packetNumber, _receivePlaintextBuffer.AsSpan(0, plaintextLength));
                offset = datagram.Length;
            }
        }
    }

    private static bool IsDiscardablePacketProtectionException(Exception exception) =>
        exception is QuicProtocolException or InvalidDataException or CryptographicException or ArgumentException or OverflowException;

    private static (ulong Value, int NextOffset) ReadVarIntField(ReadOnlySpan<byte> plaintext, int position, string field)
    {
        try { return QuicVarInt.Read(plaintext, position); }
        catch (InvalidDataException ex) { throw new QuicProtocolException("Malformed QUIC " + field + " varint: " + ex.Message, ex); }
    }

    /// <summary>
    /// Allocation-free path for the common 1-RTT data packet shape (ACK/STREAM/PING/PADDING). Any other frame set falls back
    /// to the full parser before any side effects are applied, so protocol validation stays identical.
    /// </summary>
    private void ProcessApplicationPlaintextLocked(ulong packetNumber, ReadOnlySpan<byte> plaintext)
    {
        Span<AckRangeValue> ranges = stackalloc AckRangeValue[32];
        Span<FastAckFrame> ackFrames = stackalloc FastAckFrame[4];
        Span<FastStreamFrame> streamFrames = stackalloc FastStreamFrame[8];
        int rangeCount = 0;
        int ackFrameCount = 0;
        int streamFrameCount = 0;
        bool hasAckEliciting = false;
        int position = 0;
        while (position < plaintext.Length)
        {
            byte type = plaintext[position];
            if (type == 0x00)
            {
                while (position < plaintext.Length && plaintext[position] == 0x00) position++;
                continue;
            }
            position++;
            if (type == 0x01)
            {
                hasAckEliciting = true;
                continue;
            }
            if (type == 0x02 || type == 0x03)
            {
                if (ackFrameCount >= ackFrames.Length) goto Fallback;
                (ulong largest, int p1) = ReadVarIntField(plaintext, position, "ACK largest acknowledged"); position = p1;
                (ulong _, int p2) = ReadVarIntField(plaintext, position, "ACK delay"); position = p2;
                (ulong count, int p3) = ReadVarIntField(plaintext, position, "ACK range count"); position = p3;
                (ulong firstRange, int p4) = ReadVarIntField(plaintext, position, "ACK first range"); position = p4;
                if (count > 4096) throw new QuicProtocolException("QUIC ACK range count is unreasonably large.");
                if (firstRange > largest) throw new QuicProtocolException("QUIC ACK first range exceeds largest acknowledged.");
                if (rangeCount >= ranges.Length || count >= (ulong)(ranges.Length - rangeCount)) goto Fallback;
                int rangeStart = rangeCount;
                ulong smallest = checked(largest - firstRange);
                ranges[rangeCount++] = new AckRangeValue(smallest, largest);
                for (ulong i = 0; i < count; i++)
                {
                    (ulong gap, int p5) = ReadVarIntField(plaintext, position, "ACK gap"); position = p5;
                    (ulong additional, int p6) = ReadVarIntField(plaintext, position, "ACK additional range"); position = p6;
                    if (smallest < gap + 2) throw new QuicProtocolException("QUIC ACK gap underflows the packet number space.");
                    ulong nextLargest = smallest - gap - 2;
                    if (additional > nextLargest) throw new QuicProtocolException("QUIC ACK additional range underflows the packet number space.");
                    ulong nextSmallest = nextLargest - additional;
                    ranges[rangeCount++] = new AckRangeValue(nextSmallest, nextLargest);
                    smallest = nextSmallest;
                }
                if (type == 0x03)
                {
                    (ulong _, int p7) = ReadVarIntField(plaintext, position, "ACK ECN ect0"); position = p7;
                    (ulong _, int p8) = ReadVarIntField(plaintext, position, "ACK ECN ect1"); position = p8;
                    (ulong _, int p9) = ReadVarIntField(plaintext, position, "ACK ECN ce"); position = p9;
                }
                ackFrames[ackFrameCount++] = new FastAckFrame { Largest = largest, RangeStart = rangeStart, RangeCount = rangeCount - rangeStart };
                continue;
            }
            if (type >= 0x08 && type <= 0x0f)
            {
                if (streamFrameCount >= streamFrames.Length) goto Fallback;
                (ulong streamId, int p1) = ReadVarIntField(plaintext, position, "STREAM id"); position = p1;
                ulong offset = 0;
                if ((type & 0x04) != 0)
                {
                    (offset, position) = ReadVarIntField(plaintext, position, "STREAM offset");
                }
                ulong length;
                if ((type & 0x02) != 0)
                {
                    (length, position) = ReadVarIntField(plaintext, position, "STREAM length");
                    if (length > (ulong)(plaintext.Length - position)) throw new QuicProtocolException("Truncated QUIC STREAM frame.");
                }
                else length = (ulong)(plaintext.Length - position);
                streamFrames[streamFrameCount++] = new FastStreamFrame
                {
                    StreamId = streamId,
                    Offset = offset,
                    Fin = (type & 0x01) != 0,
                    DataStart = position,
                    DataLength = (int)length,
                };
                position += (int)length;
                hasAckEliciting = true;
                continue;
            }
            goto Fallback;
        }
        bool isNew = _appSpace.RecordReceived(packetNumber);
        if (!isNew)
        {
            if (hasAckEliciting)
            {
                _appSpace.AckPending = true;
                _appSpace.LastAckElicitingReceivedMs = NowMsLocked();
            }
            return;
        }
        for (int i = 0; i < ackFrameCount; i++)
            ProcessAckRangesLocked(_appSpace, ackFrames[i].Largest, ranges.Slice(ackFrames[i].RangeStart, ackFrames[i].RangeCount));
        for (int i = 0; i < streamFrameCount; i++)
            HandleStreamFrameLocked(streamFrames[i].StreamId, streamFrames[i].Offset, streamFrames[i].Fin, plaintext.Slice(streamFrames[i].DataStart, streamFrames[i].DataLength));
        if (hasAckEliciting)
        {
            _appSpace.LastAckElicitingReceivedMs = NowMsLocked();
            if (++_appSpace.AckElicitingSinceAck >= 2) _appSpace.AckPending = true;
        }
        return;
Fallback:
        ProcessIncomingPacketLocked(PacketLevel.Application, _appSpace, packetNumber, plaintext.ToArray());
    }

    private void ProcessIncomingPacketLocked(PacketLevel level, PacketSpace space, ulong packetNumber, byte[] plaintext)
    {
        IReadOnlyList<QuicFrame> frames = QuicFrameParser.Parse(plaintext);
        bool isNew = space.RecordReceived(packetNumber);
        if (!isNew)
        {
            if (frames.Any(frame => IsFramePermittedAtLevel(level, frame) && IsAckElicitingFrame(frame)))
            {
                space.AckPending = true;
                space.LastAckElicitingReceivedMs = NowMsLocked();
            }
            return;
        }
        bool ackEliciting = false;
        foreach (QuicFrame frame in frames)
        {
            if (!IsFramePermittedAtLevel(level, frame)) continue;
            if (frame is QuicAckFrame ack)
            {
                ProcessAckLocked(space, ack);
                continue;
            }
            ProcessFrameLocked(level, frame);
            if (IsAckElicitingFrame(frame)) ackEliciting = true;
        }
        if (ackEliciting)
        {
            space.LastAckElicitingReceivedMs = NowMsLocked();
            if (level != PacketLevel.Application) space.AckPending = true;
            else if (++space.AckElicitingSinceAck >= 2) space.AckPending = true;
        }
    }

    private static bool IsAckElicitingFrame(QuicFrame frame) => frame is not QuicAckFrame and not QuicPaddingFrame and not QuicConnectionCloseFrame;

    private static bool IsFramePermittedAtLevel(PacketLevel level, QuicFrame frame)
    {
        if (level == PacketLevel.Application) return true;
        return frame switch
        {
            QuicPaddingFrame or QuicPingFrame or QuicAckFrame or QuicCryptoFrame => true,
            QuicConnectionCloseFrame close => !close.IsApplication,
            _ => false,
        };
    }

    private static bool TrySkipLongHeaderPacket(ReadOnlySpan<byte> datagram, out int bytesConsumed)
    {
        bytesConsumed = 0;
        if (datagram.Length < 7 || (datagram[0] & 0x80) == 0) return false;
        int typeBits = (datagram[0] >> 4) & 0x03;
        int position = 5;
        if (position >= datagram.Length) return false;
        int dcidLength = datagram[position++];
        if (dcidLength > 20 || position + dcidLength >= datagram.Length) return false;
        position += dcidLength;
        int scidLength = datagram[position++];
        if (scidLength > 20 || position + scidLength >= datagram.Length) return false;
        position += scidLength;
        if (typeBits == 0)
        {
            ulong tokenLength;
            try { (tokenLength, position) = QuicVarInt.Read(datagram, position); }
            catch (InvalidDataException) { return false; }
            if (tokenLength > (ulong)(datagram.Length - position)) return false;
            position += (int)tokenLength;
        }
        ulong lengthValue;
        try { (lengthValue, position) = QuicVarInt.Read(datagram, position); }
        catch (InvalidDataException) { return false; }
        if (lengthValue > (ulong)(datagram.Length - position)) return false;
        int consumed = position + (int)lengthValue;
        if (consumed <= 0 || consumed > datagram.Length) return false;
        bytesConsumed = consumed;
        return true;
    }

    private void ProcessFrameLocked(PacketLevel level, QuicFrame frame)
    {
        if (!IsFramePermittedAtLevel(level, frame)) return;
        switch (frame)
        {
            case QuicDatagramFrame datagramFrame:
            {
                int frameSize = 1 + (datagramFrame.HasLength ? QuicVarInt.Encode((ulong)datagramFrame.Data.Length).Length : 0) + datagramFrame.Data.Length;
                if (frameSize > (int)U2LookSpec.MaxDatagramFrameSize)
                    throw new QuicProtocolException("Received QUIC DATAGRAM frame exceeds the advertised max_datagram_frame_size of " + U2LookSpec.MaxDatagramFrameSize + " bytes.");
                _datagramFramesReceived++;
                if (_incomingDatagrams.Writer.TryWrite(datagramFrame.Data)) _datagramFramesQueued++;
                else _datagramFramesDropped++;
                break;
            }
            case QuicPaddingFrame:
            case QuicPingFrame:
            case QuicNewConnectionIdFrame:
            case QuicPathFrame:
            case QuicOtherFrame:
            case QuicRetireConnectionIdFrame:
                break;
            case QuicCryptoFrame crypto:
                if (level == PacketLevel.Initial)
                {
                    byte[] fresh = _initialServerCrypto.Accept(crypto.Offset, crypto.Data);
                    if (fresh.Length > 0)
                    {
                        bool wasReceived = _tls.ServerHelloReceived;
                        _tls.AppendInitialCrypto(fresh);
                        if (!wasReceived && _tls.ServerHelloReceived) OnServerHelloLocked();
                    }
                }
                else if (level == PacketLevel.Handshake)
                {
                    byte[] fresh = _handshakeServerCrypto.Accept(crypto.Offset, crypto.Data);
                    if (fresh.Length > 0)
                    {
                        bool wasComplete = _tls.ServerHandshakeComplete;
                        _tls.AppendHandshakeCrypto(fresh);
                        if (!wasComplete && _tls.ServerHandshakeComplete) OnServerHandshakeCompleteLocked();
                    }
                }
                else break; // Post-handshake TLS messages such as NewSessionTicket are ignored; resumption is not implemented.
                break;
            case QuicStreamFrame streamFrame:
                HandleStreamFrameLocked(streamFrame);
                break;
            case QuicResetStreamFrame reset:
            {
                LookQuicStream? stream = GetExistingOrRetiredStreamLocked(reset.StreamId);
                if (stream is null) { HandleRetiredResetStreamLocked(reset.StreamId, reset.FinalSize); break; }
                stream.HandleResetStreamLocked(reset.ErrorCode, reset.FinalSize);
                SignalLocked();
                break;
            }
            case QuicStopSendingFrame stop:
            {
                LookQuicStream? stream = GetExistingOrRetiredStreamLocked(stop.StreamId);
                if (stream is null) break;
                stream.HandleStopSendingLocked(stop.ErrorCode);
                SignalLocked();
                break;
            }
            case QuicMaxDataFrame maxData:
                if (maxData.MaximumData > _peerMaxData) _peerMaxData = maxData.MaximumData;
                SignalLocked();
                break;
            case QuicMaxStreamDataFrame maxStreamData:
            {
                LookQuicStream? stream = GetExistingOrRetiredStreamLocked(maxStreamData.StreamId);
                if (stream is null) break;
                if (!stream.CanSend) throw new QuicProtocolException("MAX_STREAM_DATA received for a receive-only stream " + stream.Id + ".");
                if (maxStreamData.MaximumStreamData < stream.PeerStreamMaxData) throw new QuicProtocolException("MAX_STREAM_DATA decreased the send limit for stream " + stream.Id + " (new=" + maxStreamData.MaximumStreamData + ", current=" + stream.PeerStreamMaxData + ").");
                stream.PeerStreamMaxData = maxStreamData.MaximumStreamData;
                SignalLocked();
                break;
            }
            case QuicMaxStreamsFrame maxStreams:
            {
                if (maxStreams.MaximumStreams > (1UL << 60)) throw new QuicProtocolException("MAX_STREAMS exceeds 2^60.");
                if (maxStreams.Bidirectional)
                {
                    if (maxStreams.MaximumStreams < _peerMaxStreamsBidi) throw new QuicProtocolException("MAX_STREAMS decreased the bidirectional stream limit.");
                    _peerMaxStreamsBidi = maxStreams.MaximumStreams;
                }
                else
                {
                    if (maxStreams.MaximumStreams < _peerMaxStreamsUni) throw new QuicProtocolException("MAX_STREAMS decreased the unidirectional stream limit.");
                    _peerMaxStreamsUni = maxStreams.MaximumStreams;
                }
                SignalLocked();
                break;
            }
            case QuicDataBlockedFrame:
            case QuicStreamDataBlockedFrame:
            case QuicStreamsBlockedFrame:
                break;
            case QuicHandshakeDoneFrame:
                if (level != PacketLevel.Application) throw new QuicProtocolException("HANDSHAKE_DONE received at a non-application encryption level.");
                if (!_tls.ServerHandshakeComplete || !_clientFinishedSent) throw new QuicProtocolException("Server sent HANDSHAKE_DONE before the client Finished was sent.");
                if (!_handshakeDone)
                {
                    _handshakeDone = true;
                    _handshakeCompletedMs = NowMsLocked();
                    DiscardHandshakeKeysLocked();
                    _handshakeTcs.TrySetResult();
                    SignalLocked();
                }
                break;
            case QuicConnectionCloseFrame close:
            {
                string frameTypeText = close.FrameType is null ? "" : " frameType=" + close.FrameType.Value;
                string reason = string.IsNullOrEmpty(close.Reason) ? "" : " reason=\"" + close.Reason + "\"";
                throw new QuicProtocolException("Server closed the QUIC connection (" + (close.IsApplication ? "application" : "transport") + " error 0x" + close.ErrorCode.ToString("x") + frameTypeText + reason + ").");
            }
            default:
                throw new QuicProtocolException("Unsupported QUIC frame.");
        }
    }

    private void OnServerHelloLocked()
    {
        if (_serverHelloReceived) return;
        if (_tls.CipherSuiteId is not ushort cipherId) throw new QuicProtocolException("ServerHello did not select a cipher suite.");
        _suite = Tls13CipherSuites.Resolve(cipherId);
        _serverHandshakeKeys = _tls.ServerHandshakeKeys ?? throw new QuicProtocolException("ServerHandshake keys are unavailable after ServerHello.");
        _clientHandshakeKeys = _tls.ClientHandshakeKeys ?? throw new QuicProtocolException("ClientHandshake keys are unavailable after ServerHello.");
        _serverHelloReceived = true;
    }

    private void OnServerHandshakeCompleteLocked()
    {
        if (_transportParametersApplied) return;
        if (_tls.CipherSuiteId is not ushort cipherId) throw new QuicProtocolException("ServerHello did not select a cipher suite.");
        _suite = Tls13CipherSuites.Resolve(cipherId);
        _clientApplicationKeys = _tls.ClientApplicationKeys ?? throw new QuicProtocolException("Client application keys were not derived.");
        _serverApplicationKeys = _tls.ServerApplicationKeys ?? throw new QuicProtocolException("Server application keys were not derived.");
        QuicTransportParameters tp = _tls.ServerTransportParameters ?? throw new QuicProtocolException("Server did not send QUIC transport parameters.");
        ValidateTransportParametersLocked(tp);
        _peerTransportParameters = tp;
        _controller.UpdateMaximumDatagramSize(EffectiveMaxUdpPayloadSizeLocked());
        _peerMaxData = tp.InitialMaxData;
        _peerMaxStreamsBidi = tp.InitialMaxStreamsBidi;
        _peerMaxStreamsUni = tp.InitialMaxStreamsUni;
        _transportParametersApplied = true;
    }

    private void ValidateTransportParametersLocked(QuicTransportParameters tp)
    {
        if (tp.MaxUdpPayloadSize < 1200 || tp.MaxUdpPayloadSize > 65527)
            throw new QuicProtocolException("Server max_udp_payload_size must be in 1200..65527.");
        if (tp.AckDelayExponent > 20) throw new QuicProtocolException("Server ack_delay_exponent exceeds 20.");
        if (tp.MaxAckDelayMs > 16384) throw new QuicProtocolException("Server max_ack_delay exceeds 2^14 milliseconds.");
        if (tp.ActiveConnectionIdLimit < 2) throw new QuicProtocolException("Server active_connection_id_limit is below 2.");
        if (tp.OriginalDestinationConnectionId is null)
            throw new QuicProtocolException("Server omitted original_destination_connection_id.");
        if (!tp.OriginalDestinationConnectionId.AsSpan().SequenceEqual(_originalDestinationConnectionId))
            throw new QuicProtocolException("Server original_destination_connection_id does not match the client Initial destination connection ID.");
        if (tp.InitialSourceConnectionId is null)
            throw new QuicProtocolException("Server omitted initial_source_connection_id.");
        if (_serverConnectionId is null || !tp.InitialSourceConnectionId.AsSpan().SequenceEqual(_serverConnectionId))
            throw new QuicProtocolException("Server initial_source_connection_id does not match its Initial source connection ID.");
        if (tp.InitialMaxStreamsBidi > (1UL << 60) || tp.InitialMaxStreamsUni > (1UL << 60))
            throw new QuicProtocolException("Server initial stream limit exceeds 2^60.");
        if (tp.RetrySourceConnectionId is not null) throw new QuicProtocolException("Server sent retry_source_connection_id without Retry; Retry is not supported.");
    }

    private void ProcessAckLocked(PacketSpace space, QuicAckFrame ack)
    {
        if (!ReferenceEquals(space, _appSpace))
        {
            if (ReferenceEquals(space, _initialSpace) && ack.LargestAcknowledged >= 1) _clientInitialAcknowledged = true;
            return;
        }
        if (ack.Ranges is null)
        {
            ProcessAckRangesLocked(space, ack.LargestAcknowledged, new AckRangeValue(ack.LargestAcknowledged - ack.FirstRange, ack.LargestAcknowledged));
            return;
        }
        int count = ack.Ranges.Count;
        Span<AckRangeValue> converted = count <= 16 ? stackalloc AckRangeValue[16] : new AckRangeValue[count];
        for (int i = 0; i < count; i++)
        {
            QuicAckRange range = ack.Ranges[i];
            converted[i] = new AckRangeValue(range.Smallest, range.Largest);
        }
        ProcessAckRangesLocked(space, ack.LargestAcknowledged, converted.Slice(0, count));
    }

    private void ProcessAckRangesLocked(PacketSpace space, ulong largestAcknowledged, AckRangeValue singleRange)
    {
        ProcessAckRangesLocked(space, largestAcknowledged, System.Runtime.InteropServices.MemoryMarshal.CreateReadOnlySpan(ref singleRange, 1));
    }

    private void ProcessAckRangesLocked(PacketSpace space, ulong largestAcknowledged, ReadOnlySpan<AckRangeValue> ranges)
    {
        if (!ReferenceEquals(space, _appSpace))
        {
            if (ReferenceEquals(space, _initialSpace) && largestAcknowledged >= 1) _clientInitialAcknowledged = true;
            return;
        }
        double now = NowMsLocked();
        double? largestNewlyAckedTimestamp = null;
        SentPacket? packet = space.OldestSent;
        while (packet is not null && packet.PacketNumber <= largestAcknowledged)
        {
            SentPacket? next = packet.Newer;
            if (IsPacketAcknowledged(packet.PacketNumber, ranges))
            {
                space.RemoveSent(packet);
                if (packet.CarriesKeepAlivePing) _keepAlivePingOutstanding = false;
                if (packet.Chunks is not null)
                    foreach (LookQuicStream.StreamChunk chunk in packet.Chunks) chunk.ReturnData();
                _controller.OnPacketAcked(packet.Size, (long)now);
                if (packet.AckEliciting && (largestNewlyAckedTimestamp is null || packet.PacketNumber >= largestAcknowledged))
                {
                    if (packet.PacketNumber == largestAcknowledged || largestNewlyAckedTimestamp is null) largestNewlyAckedTimestamp = packet.SentTimestampMs;
                }
            }
            packet = next;
        }
        packet = space.OldestSent;
        while (packet is not null && packet.PacketNumber + (ulong)PacketLossThreshold <= largestAcknowledged)
        {
            SentPacket? next = packet.Newer;
            space.RemoveSent(packet);
            _controller.OnPacketLost(packet.Size, (long)now);
            RequeueSentPacketLocked(packet);
            packet = next;
        }
        if (largestNewlyAckedTimestamp is double sentAt)
        {
            double sample = Math.Max(0.5, now - sentAt);
            if (!_rttInitialized)
            {
                _smoothedRttMs = sample;
                _rttVarMs = sample / 2;
                _rttInitialized = true;
            }
            else
            {
                _rttVarMs = 0.75 * _rttVarMs + 0.25 * Math.Abs(_smoothedRttMs - sample);
                _smoothedRttMs = 0.875 * _smoothedRttMs + 0.125 * sample;
            }
        }
        SignalLocked();
    }

    private static bool IsPacketAcknowledged(ulong packetNumber, ReadOnlySpan<AckRangeValue> ranges)
    {
        for (int i = 0; i < ranges.Length; i++)
        {
            AckRangeValue range = ranges[i];
            if (packetNumber >= range.Smallest && packetNumber <= range.Largest) return true;
        }
        return false;
    }

    private void RequeueSentPacketLocked(SentPacket sent)
    {
        if (sent.CarriesKeepAlivePing) _keepAlivePingPending = true;
        if (sent.Chunks is not null)
        {
            foreach (LookQuicStream.StreamChunk chunk in sent.Chunks)
            {
                if (chunk.Stream.SendReset || !chunk.Stream.Retransmit.TryAdd(chunk.Offset, chunk)) chunk.ReturnData();
            }
        }
        if (sent.ControlFrames is not null)
            foreach (byte[] control in sent.ControlFrames) _pendingControlFrames.Add(control);
    }

    private void HandleStreamFrameLocked(QuicStreamFrame frame)
    {
        HandleStreamFrameLocked(frame.StreamId, frame.Offset, frame.Fin, frame.Data);
    }

    private void HandleStreamFrameLocked(ulong streamId, ulong offset, bool fin, ReadOnlySpan<byte> data)
    {
        if (!_streams.TryGetValue(streamId, out LookQuicStream? stream))
        {
            if (IsRetiredStreamLocked(streamId)) { HandleRetiredStreamFrameLocked(streamId, offset, fin, data.Length); return; }
            if ((streamId & 1UL) == 0)
                throw new QuicProtocolException("Server sent STREAM data for an unknown client-initiated stream " + streamId + ".");
            stream = GetOrCreateStreamLocked(streamId);
        }
        stream.ReceiveChunkLocked(offset, fin, data);
        SignalLocked();
    }

    private LookQuicStream? GetExistingOrRetiredStreamLocked(ulong streamId)
    {
        if (_streams.TryGetValue(streamId, out LookQuicStream? stream)) return stream;
        if (IsRetiredStreamLocked(streamId)) return null;
        throw new QuicProtocolException("Peer referenced an unknown stream " + streamId + ".");
    }

    private bool IsRetiredStreamLocked(ulong streamId)
    {
        if (_streams.ContainsKey(streamId)) return false;
        if ((streamId & 1UL) == 0)
        {
            ulong index = streamId >> 2;
            return (streamId & 2UL) == 0 ? index < _nextLocalBidiIndex : index < _nextLocalUniIndex;
        }
        return _retiredRemoteStreams.Contains(streamId);
    }

    internal void RemoveStreamLocked(LookQuicStream stream)
    {
        if (!_streams.TryGetValue(stream.Id, out LookQuicStream? current) || !ReferenceEquals(current, stream)) return;
        _streams.Remove(stream.Id);
        if (!_closed && stream.CanReceive && !stream.HasFinalSizeForFlowControl)
            AddRetiredReceiveStateLocked(stream);
        if ((stream.Id & 1UL) != 0 && _retiredRemoteStreams.Add(stream.Id))
        {
            _retiredRemoteStreamOrder.Enqueue(stream.Id);
            while (_retiredRemoteStreamOrder.Count > MaximumRetiredRemoteStreams)
                _retiredRemoteStreams.Remove(_retiredRemoteStreamOrder.Dequeue());
        }
        SignalLocked();
    }

    private void AddRetiredReceiveStateLocked(LookQuicStream stream)
    {
        var state = new RetiredReceiveState(stream.HighestReceivedForFlowControl, stream.StreamFlowLimitForFlowControl);
        state.OrderNode = _retiredReceiveStateOrder.AddLast(stream.Id);
        _retiredReceiveStates[stream.Id] = state;
        while (_retiredReceiveStates.Count > MaximumRetiredReceiveStates)
        {
            LinkedListNode<ulong> oldest = _retiredReceiveStateOrder.First!;
            _retiredReceiveStateOrder.RemoveFirst();
            if (_retiredReceiveStates.Remove(oldest.Value, out RetiredReceiveState? evicted)) evicted.OrderNode = null;
        }
    }

    private void RemoveRetiredReceiveStateLocked(ulong streamId)
    {
        if (_retiredReceiveStates.Remove(streamId, out RetiredReceiveState? state) && state.OrderNode is not null)
        {
            _retiredReceiveStateOrder.Remove(state.OrderNode);
            state.OrderNode = null;
        }
    }

    private void ClearRetiredStateLocked()
    {
        _retiredReceiveStates.Clear();
        _retiredReceiveStateOrder.Clear();
        _retiredRemoteStreams.Clear();
        _retiredRemoteStreamOrder.Clear();
    }

    private void HandleRetiredStreamFrameLocked(QuicStreamFrame frame)
    {
        HandleRetiredStreamFrameLocked(frame.StreamId, frame.Offset, frame.Fin, frame.Data.Length);
    }

    private void HandleRetiredStreamFrameLocked(ulong streamId, ulong offset, bool fin, int dataLength)
    {
        if (!_retiredReceiveStates.TryGetValue(streamId, out RetiredReceiveState? state)) return;
        ulong end = checked(offset + (ulong)dataLength);
        if (end > state.HighestReceived)
        {
            if (end > state.StreamFlowLimit)
                throw new QuicProtocolException("Peer exceeded the stream receive window on retired stream " + streamId + ".");
            ulong delta = end - state.HighestReceived;
            AccountConnectionReceiveDeltaLocked(streamId, delta);
            state.HighestReceived = end;
            NotifyStreamDiscardedLocked(delta);
        }
        if (fin)
        {
            if (end < state.HighestReceived)
                throw new QuicProtocolException("STREAM FIN final size is smaller than received data on retired stream " + streamId + ".");
            RemoveRetiredReceiveStateLocked(streamId);
        }
    }

    private void HandleRetiredResetStreamLocked(ulong streamId, ulong finalSize)
    {
        if (!_retiredReceiveStates.TryGetValue(streamId, out RetiredReceiveState? state)) return;
        if (finalSize < state.HighestReceived)
            throw new QuicProtocolException("RESET_STREAM final size is smaller than received data on retired stream " + streamId + ".");
        if (finalSize > state.StreamFlowLimit)
            throw new QuicProtocolException("RESET_STREAM final size exceeds the stream receive window on retired stream " + streamId + ".");
        if (finalSize > state.HighestReceived)
        {
            ulong delta = finalSize - state.HighestReceived;
            AccountConnectionReceiveDeltaLocked(streamId, delta);
            state.HighestReceived = finalSize;
            NotifyStreamDiscardedLocked(delta);
        }
        RemoveRetiredReceiveStateLocked(streamId);
    }

    private LookQuicStream GetOrCreateStreamLocked(ulong streamId)
    {
        if (_streams.TryGetValue(streamId, out LookQuicStream? existing)) return existing;
        if ((streamId & 1UL) == 0) throw new QuicProtocolException("Unknown client-initiated stream " + streamId + ".");
        ulong index = streamId >> 2;
        if ((streamId & 2UL) != 0)
        {
            if (index >= U2LookSpec.InitialMaxStreamsUni) throw new QuicProtocolException("Server exceeded the unidirectional stream limit.");
            var stream = new LookQuicStream(this, streamId, 0);
            _streams.Add(streamId, stream);
            _incomingUni.Writer.TryWrite(stream);
            return stream;
        }
        if (index >= U2LookSpec.InitialMaxStreamsBidi) throw new QuicProtocolException("Server exceeded the bidirectional stream limit.");
        var bidi = new LookQuicStream(this, streamId, _peerTransportParameters?.InitialMaxStreamDataBidiLocal ?? 0);
        _streams.Add(streamId, bidi);
        _incomingBidi.Writer.TryWrite(bidi);
        return bidi;
    }

    internal void AccountConnectionReceiveLocked(LookQuicStream stream, ulong delta)
        => AccountConnectionReceiveDeltaLocked(stream.Id, delta);

    private void AccountConnectionReceiveDeltaLocked(ulong streamId, ulong delta)
    {
        if (delta > _localConnectionFlowLimit || _localConnectionHighestReceived > _localConnectionFlowLimit - delta)
            throw new QuicProtocolException("Peer exceeded the connection receive flow-control window (stream " + streamId + ").");
        _localConnectionHighestReceived += delta;
    }

    internal void NotifyStreamConsumedLocked(LookQuicStream stream, int count)
    {
        _localConnectionConsumed += (ulong)count;
        ulong streamNewLimit = checked(stream.ConsumedBytes + (ulong)U2LookSpec.InitialMaxStreamData);
        if (streamNewLimit > stream.StreamFlowLimit && streamNewLimit - stream.StreamFlowLimit >= (ulong)U2LookSpec.InitialMaxStreamData / 4)
        {
            stream.StreamFlowLimit = streamNewLimit;
            _pendingControlFrames.Add(QuicFrameParser.BuildMaxStreamDataFrame(stream.Id, stream.StreamFlowLimit));
        }
        SendConnectionMaxDataIfNeededLocked();
        SignalLocked();
        FlushLocked();
    }

    internal void NotifyStreamDiscardedLocked(ulong count)
    {
        if (count == 0) return;
        _localConnectionConsumed += count;
        SendConnectionMaxDataIfNeededLocked();
        SignalLocked();
    }

    private void SendConnectionMaxDataIfNeededLocked()
    {
        ulong connectionNewLimit = checked(_localConnectionConsumed + (ulong)U2LookSpec.InitialMaxData);
        if (connectionNewLimit > _localConnectionFlowLimit && connectionNewLimit - _localConnectionFlowLimit >= (ulong)U2LookSpec.InitialMaxData / 4)
        {
            _localConnectionFlowLimit = connectionNewLimit;
            _pendingControlFrames.Add(QuicFrameParser.BuildMaxDataFrame(_localConnectionFlowLimit));
        }
    }

    internal void RequestResetStreamLocked(LookQuicStream stream, ulong errorCode)
    {
        if (!stream.CanSend || stream.SendReset) return;
        stream.SendReset = true;
        stream.SendResetErrorCode = errorCode;
        stream.WriteBuffer.Clear();
        stream.WriteBufferOffset = 0;
        stream.ClearRetransmit();
        _pendingControlFrames.Add(QuicFrameParser.BuildResetStreamFrame(stream.Id, errorCode, stream.NextNewOffset));
        SignalLocked();
    }

    internal void RequestStopSendingLocked(LookQuicStream stream, ulong errorCode)
    {
        if (!stream.CanReceive || stream.ReceiveStopped) return;
        stream.ReceiveStopped = true;
        _pendingControlFrames.Add(QuicFrameParser.BuildStopSendingFrame(stream.Id, errorCode));
        SignalLocked();
    }

    internal Task GetChangeTaskLocked() => (_change ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).Task;

    internal void SignalLocked()
    {
        TaskCompletionSource? previous = _change;
        if (previous is null) return;
        _change = null;
        previous.TrySetResult();
    }

    internal void ThrowIfClosedLocked()
    {
        if (_failure is not null) throw new LookQuicConnectionException(_failure.Message, TraceSnapshotLocked(), _failure);
        if (_closed) throw new ObjectDisposedException(nameof(LookQuicConnection), "The QUIC connection is closed.");
    }

    public async ValueTask<LookQuicStream> OpenBidirectionalStreamAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            Task? wait = null;
            lock (_gate)
            {
                ThrowIfClosedLocked();
                if (!_handshakeDone || !_transportParametersApplied) wait = GetChangeTaskLocked();
                else if (_nextLocalBidiIndex >= _peerMaxStreamsBidi) wait = GetChangeTaskLocked();
                else
                {
                    ulong id = checked(_nextLocalBidiIndex * 4);
                    _nextLocalBidiIndex++;
                    var stream = new LookQuicStream(this, id, _peerTransportParameters!.InitialMaxStreamDataBidiRemote);
                    _streams.Add(id, stream);
                    SignalLocked();
                    FlushLocked();
                    return stream;
                }
            }
            await wait!.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Opens a client-initiated bidirectional stream only while its stream ID stays below
    /// <paramref name="exclusiveStreamIdLimit"/>; returns null without consuming a stream ID when
    /// the limit has already been reached.
    /// </summary>
    public async ValueTask<LookQuicStream?> OpenBidirectionalStreamBelowAsync(ulong exclusiveStreamIdLimit, CancellationToken cancellationToken = default)
    {
        while (true)
        {
            Task? wait = null;
            lock (_gate)
            {
                ThrowIfClosedLocked();
                if (checked(_nextLocalBidiIndex * 4) >= exclusiveStreamIdLimit) return null;
                if (!_handshakeDone || !_transportParametersApplied) wait = GetChangeTaskLocked();
                else if (_nextLocalBidiIndex >= _peerMaxStreamsBidi) wait = GetChangeTaskLocked();
                else
                {
                    ulong id = checked(_nextLocalBidiIndex * 4);
                    _nextLocalBidiIndex++;
                    var stream = new LookQuicStream(this, id, _peerTransportParameters!.InitialMaxStreamDataBidiRemote);
                    _streams.Add(id, stream);
                    SignalLocked();
                    FlushLocked();
                    return stream;
                }
            }
            await wait!.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask<LookQuicStream> OpenUnidirectionalStreamAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            Task? wait = null;
            lock (_gate)
            {
                ThrowIfClosedLocked();
                if (!_handshakeDone || !_transportParametersApplied) wait = GetChangeTaskLocked();
                else if (_nextLocalUniIndex >= _peerMaxStreamsUni) wait = GetChangeTaskLocked();
                else
                {
                    ulong id = checked(2 + _nextLocalUniIndex * 4);
                    _nextLocalUniIndex++;
                    var stream = new LookQuicStream(this, id, _peerTransportParameters!.InitialMaxStreamDataUni);
                    _streams.Add(id, stream);
                    SignalLocked();
                    FlushLocked();
                    return stream;
                }
            }
            await wait!.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private void CheckTimersLocked()
    {
        double now = NowMsLocked();
        double idleTimeout = EffectiveIdleTimeoutMillisecondsLocked();
        if (now - _lastActivityMs >= idleTimeout)
        {
            FailLocked(new LookQuicConnectionException("QUIC connection idle timeout expired after " + Math.Round(now - _lastActivityMs) + " ms.", TraceSnapshotLocked()));
            return;
        }
        if (_handshakeDone && !_keepAlivePingPending && !_keepAlivePingOutstanding && _appSpace.SentCount == 0
            && _pendingControlFrames.Count == 0 && !HasSendableStreamDataLocked())
        {
            double keepAliveInterval = Math.Min(KeepAliveIntervalMilliseconds, idleTimeout / 2.0);
            if (now - _lastActivityMs >= keepAliveInterval) _keepAlivePingPending = true;
        }
        if (!_handshakeDone)
        {
            if (!_tls.ServerHelloReceived)
            {
                if (now - _lastInitialSendMs >= HandshakePtoMilliseconds) SendInitialCryptoRetransmitLocked();
            }
            else
            {
                if (_tls.ServerHandshakeComplete && _clientFinishedSent && !_handshakeKeysDiscarded && now - _lastFinishedSendMs >= HandshakePtoMilliseconds)
                    SendClientFinishedLocked(includeAck: _handshakeSpace.AckPending && _handshakeSpace.LargestReceived >= 0);
                else if (!_tls.ServerHandshakeComplete && now - _lastInitialAckSendMs >= HandshakePtoMilliseconds)
                {
                    if (!_initialKeysDiscarded && _initialSpace.LargestReceived >= 0) _initialSpace.AckPending = true;
                    if (!_handshakeKeysDiscarded && _handshakeSpace.LargestReceived >= 0) _handshakeSpace.AckPending = true;
                    _lastInitialAckSendMs = now;
                }
            }
        }
        else if (_appSpace.SentCount > 0)
        {
            double pto = PtoMillisecondsLocked();
            SentPacket? oldest = null;
            for (SentPacket? sent = _appSpace.OldestSent; sent is not null; sent = sent.Newer)
            {
                if (oldest is null || sent.SentTimestampMs < oldest.SentTimestampMs) oldest = sent;
            }
            if (oldest is not null && now - oldest.SentTimestampMs >= pto) PtoResendUnackedLocked();
        }
        if (_handshakeDone && _appSpace.AckElicitingSinceAck > 0 && !_appSpace.AckPending && _appSpace.LargestReceived >= 0 && now - _appSpace.LastAckElicitingReceivedMs >= 10.0)
            _appSpace.AckPending = true;
        _controller.OnRecoveryTimer((long)now, (uint)Math.Clamp(_smoothedRttMs, 1, 1000));
    }

    private double EffectiveIdleTimeoutMillisecondsLocked()
    {
        double idleTimeout = Math.Min(_options.IdleTimeout.TotalMilliseconds, U2LookSpec.MaxIdleTimeoutMilliseconds);
        if (_peerTransportParameters is { MaxIdleTimeoutMs: > 0 } peerTp) idleTimeout = Math.Min(idleTimeout, peerTp.MaxIdleTimeoutMs);
        return idleTimeout;
    }

    private double PtoMillisecondsLocked()
    {
        double maxAckDelay = _peerTransportParameters?.MaxAckDelayMs ?? 25;
        return Math.Max(200, _smoothedRttMs + Math.Max(4 * _rttVarMs, 10) + maxAckDelay);
    }

    private int EffectiveMaxUdpPayloadSizeLocked()
    {
        ulong peerLimit = _peerTransportParameters?.MaxUdpPayloadSize ?? MaximumOutgoingDatagramSize;
        ulong limit = Math.Min((ulong)_options.MaxUdpPayloadSize, peerLimit);
        return (int)Math.Clamp(limit, (ulong)MaximumOutgoingDatagramSize, 65507UL);
    }

    private void PtoResendUnackedLocked()
    {
        if (_appSpace.SentCount == 0) return;
        // RFC 9002 section 6.2.4: send probes without declaring every outstanding packet lost.
        SentPacket probe = _appSpace.OldestSent!;
        _appSpace.RemoveSent(probe);
        _controller.OnPacketDiscarded(probe.Size);
        RequeueSentPacketLocked(probe);
        _controller.OnTimeout((long)NowMsLocked());
        SignalLocked();
    }

    private void SendInitialCryptoRetransmitLocked()
    {
        const int chunkSize = 900;
        for (int offset = 0; offset < _clientHello.Length; offset += chunkSize)
        {
            int length = Math.Min(chunkSize, _clientHello.Length - offset);
            byte[] crypto = QuicFrameParser.BuildCryptoFrame((ulong)offset, _clientHello.AsSpan(offset, length).ToArray());
            SendPaddedInitialPacketLocked(crypto);
        }
        _lastInitialSendMs = NowMsLocked();
    }

    private void SendPaddedInitialPacketLocked(byte[] frameBytes)
    {
        if (_initialKeysDiscarded || _initialClientKeys is null)
            throw new QuicProtocolException("Cannot send an Initial packet after Initial keys were discarded.");
        if (_serverConnectionId is null && !_tls.ServerHelloReceived) { }
        byte[] destinationCid = _serverConnectionId ?? _originalDestinationConnectionId;
        ulong packetNumber = _initialSpace.NextPacketNumber;
        int packetNumberLength = PacketNumberLength(packetNumber);
        int plaintextLength = frameBytes.Length + 64;
        for (int attempt = 0; attempt < 16; attempt++)
        {
            if (plaintextLength < frameBytes.Length) break;
            byte[] plaintext = new byte[plaintextLength];
            frameBytes.CopyTo(plaintext, 0);
            byte[] packet = QuicPacketProtection.ProtectLongHeader(
                QuicLongHeaderPacketType.Initial, destinationCid, [], [], packetNumber, packetNumberLength, plaintext, _initialClientKeys, _initialSuite);
            if (packet.Length == 1200)
            {
                _initialSpace.NextPacketNumber++;
                _clientInitialPackets++;
                SendDatagramLocked(packet);
                _lastActivityMs = NowMsLocked();
                return;
            }
            plaintextLength += 1200 - packet.Length;
        }
        throw new QuicProtocolException("Could not size the padded Initial packet to 1200 bytes.");
    }

    private void SendClientFinishedLocked(bool includeAck)
    {
        if (!_tls.ServerHandshakeComplete || _tls.ClientFinishedMessage is null || _clientHandshakeKeys is null || _suite is null || _serverConnectionId is null || _handshakeKeysDiscarded)
            throw new QuicProtocolException("Cannot send client Finished before server Finished keys are available.");
        ulong packetNumber = _handshakeSpace.NextPacketNumber;
        int packetNumberLength = PacketNumberLength(packetNumber);
        byte[]? ackFrame = null;
        if (includeAck && _handshakeSpace.LargestReceived >= 0)
        {
            ackFrame = BuildAckFrameForSpaceLocked(_handshakeSpace);
            _handshakeSpace.AckPending = false;
        }
        byte[] crypto = QuicFrameParser.BuildCryptoFrame(0, _tls.ClientFinishedMessage);
        byte[] plaintext = new byte[(ackFrame?.Length ?? 0) + crypto.Length];
        int position = 0;
        if (ackFrame is not null) { ackFrame.CopyTo(plaintext, 0); position += ackFrame.Length; }
        crypto.CopyTo(plaintext, position);
        byte[] packet = QuicPacketProtection.ProtectLongHeader(
            QuicLongHeaderPacketType.Handshake, _serverConnectionId, [], [], packetNumber, packetNumberLength, plaintext, _clientHandshakeKeys, _suite);
        _handshakeSpace.NextPacketNumber++;
        _clientHandshakePackets++;
        _clientFinishedSent = true;
        _lastFinishedSendMs = NowMsLocked();
        SendDatagramLocked(packet);
        _lastActivityMs = NowMsLocked();
        DiscardInitialKeysLocked();
    }

    private void DiscardInitialKeysLocked()
    {
        if (_initialKeysDiscarded) return;
        _initialKeysDiscarded = true;
        _initialClientKeys?.Clear();
        _initialClientKeys = null;
        _initialServerKeys?.Clear();
        _initialServerKeys = null;
        _initialSpace.AckPending = false;
        _initialServerCrypto.Clear();
        _tls.ClearInitialHandshakeContext();
    }

    private void DiscardHandshakeKeysLocked()
    {
        if (_handshakeKeysDiscarded) return;
        _handshakeKeysDiscarded = true;
        _serverHandshakeKeys?.Clear();
        _serverHandshakeKeys = null;
        _clientHandshakeKeys?.Clear();
        _clientHandshakeKeys = null;
        _handshakeSpace.AckPending = false;
        _handshakeServerCrypto.Clear();
        _tls.ClearHandshakeKeyContext();
    }

    internal void FlushLocked()
    {
        if (_closed) return;
        FlushInitialLocked();
        FlushHandshakeLocked();
        FlushApplicationLocked();
    }

    private void FlushInitialLocked()
    {
        if (_initialKeysDiscarded || _initialClientKeys is null || !_initialSpace.AckPending || _initialSpace.LargestReceived < 0 || _serverConnectionId is null) return;
        byte[] ack = BuildAckFrameForSpaceLocked(_initialSpace);
        _initialSpace.AckPending = false;
        SendPaddedInitialPacketLocked(ack);
        _lastInitialAckSendMs = NowMsLocked();
    }

    private void FlushHandshakeLocked()
    {
        if (!_serverHelloReceived || _suite is null || _clientHandshakeKeys is null || _handshakeKeysDiscarded || _serverConnectionId is null) return;
        bool mustFinish = _tls.ServerHandshakeComplete && !_clientFinishedSent;
        bool ackPending = _handshakeSpace.AckPending && _handshakeSpace.LargestReceived >= 0;
        if (mustFinish)
        {
            SendClientFinishedLocked(includeAck: ackPending);
            return;
        }
        if (!ackPending) return;
        byte[] ack = BuildAckFrameForSpaceLocked(_handshakeSpace);
        _handshakeSpace.AckPending = false;
        ulong packetNumber = _handshakeSpace.NextPacketNumber;
        int packetNumberLength = PacketNumberLength(packetNumber);
        byte[] plaintext = EnsureMinimumPlaintextLength(ack, packetNumberLength);
        byte[] packet = QuicPacketProtection.ProtectLongHeader(
            QuicLongHeaderPacketType.Handshake, _serverConnectionId, [], [], packetNumber, packetNumberLength, plaintext, _clientHandshakeKeys, _suite);
        _handshakeSpace.NextPacketNumber++;
        _clientHandshakePackets++;
        SendDatagramLocked(packet);
        _lastActivityMs = NowMsLocked();
        DiscardInitialKeysLocked();
    }

    private byte[] EnsureMinimumPlaintextLength(byte[] plaintext, int packetNumberLength)
    {
        int minimum = Math.Max(1, 4 - packetNumberLength);
        if (plaintext.Length >= minimum) return plaintext;
        byte[] padded = new byte[minimum];
        plaintext.CopyTo(padded, 0);
        return padded;
    }

    private static int EnsureMinimumPlaintextLength(Span<byte> plaintext, int length, int packetNumberLength)
    {
        int minimum = Math.Max(1, 4 - packetNumberLength);
        if (length >= minimum) return length;
        plaintext.Slice(length, minimum - length).Clear();
        return minimum;
    }

    private byte[] BuildAckFrameForSpaceLocked(PacketSpace space, int maxFrameBytes = 0)
    {
        if (space.ReceivedRanges.Count == 0) throw new InvalidOperationException("No packets have been received in this packet number space.");
        return maxFrameBytes > 0
            ? QuicFrameParser.BuildBoundedAckFrame(space.ReceivedRanges, maxFrameBytes, ackDelay: 0)
            : QuicFrameParser.BuildAckFrame(space.ReceivedRanges, ackDelay: 0);
    }

    private int BuildAckFrameForSpaceIntoLocked(PacketSpace space, Span<byte> destination, int maxFrameBytes = 0)
    {
        if (space.ReceivedRanges.Count == 0) throw new InvalidOperationException("No packets have been received in this packet number space.");
        ReadOnlySpan<QuicAckRange> ranges = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(space.ReceivedRanges);
        return maxFrameBytes > 0
            ? QuicFrameParser.BuildBoundedAckFrameInto(destination, ranges, maxFrameBytes, ackDelay: 0)
            : QuicFrameParser.BuildAckFrameInto(destination, ranges, ackDelay: 0);
    }

    private static int StreamFrameWireLength(ulong streamId, ulong offset, int dataLength)
        => 1 + QuicVarInt.GetLength(streamId) + (offset != 0 ? QuicVarInt.GetLength(offset) : 0) + QuicVarInt.GetLength((ulong)dataLength) + dataLength;

    private static SentPacket NewSentPacket(ulong packetNumber) => new() { PacketNumber = packetNumber, AckEliciting = true };

    private void FlushApplicationLocked()
    {
        if (_suite is null || _clientApplicationKeys is null || _serverApplicationKeys is null || _serverConnectionId is null) return;
        bool allowAck = _clientFinishedSent && _serverApplicationKeys is not null;
        if (!allowAck) return;
        bool allowData = _handshakeDone;
        int packetBudget = 32;
        while (packetBudget-- > 0)
        {
            if (!allowData)
            {
                if (!_appSpace.AckPending || _appSpace.LargestReceived < 0) break;
                SendApplicationAckOnlyLocked();
                break;
            }
            bool hasPendingData = _pendingControlFrames.Count > 0 || _keepAlivePingPending || HasSendableStreamDataLocked();
            if (!hasPendingData && (!_appSpace.AckPending || _appSpace.LargestReceived < 0)) break;
            ulong nextPacketNumber = _appSpace.NextPacketNumber;
            int pnLength = PacketNumberLength(nextPacketNumber);
            int headerOverhead = 1 + _serverConnectionId.Length + pnLength + 16;
            int maxUdpPayloadSize = EffectiveMaxUdpPayloadSizeLocked();
            int maxPlaintext = maxUdpPayloadSize - headerOverhead;
            if (maxPlaintext <= 4) throw new QuicProtocolException("Configured UDP payload is too small for QUIC short headers.");
            if (!_controller.CanSend(maxUdpPayloadSize))
            {
                if (_appSpace.AckPending && _appSpace.LargestReceived >= 0) { SendApplicationAckOnlyLocked(); break; }
                break;
            }
            Span<byte> plaintext = _sendPlaintextBuffer;
            int plaintextLength = 0;
            bool ackIncluded = false;
            if (_appSpace.AckPending && _appSpace.LargestReceived >= 0)
            {
                plaintextLength = BuildAckFrameForSpaceIntoLocked(_appSpace, plaintext, maxPlaintext);
                ackIncluded = true;
                _appSpace.AckPending = false;
                _appSpace.AckElicitingSinceAck = 0;
            }
            SentPacket? sent = null;
            List<byte[]>? controlSent = null;
            while (plaintextLength < maxPlaintext && _pendingControlFrames.Count > 0)
            {
                byte[] control = _pendingControlFrames[0];
                if (plaintextLength + control.Length > maxPlaintext) break;
                _pendingControlFrames.RemoveAt(0);
                control.CopyTo(plaintext.Slice(plaintextLength));
                plaintextLength += control.Length;
                (controlSent ??= new List<byte[]>()).Add(control);
            }
            if (controlSent is not null) sent = NewSentPacket(nextPacketNumber);
            bool keepAliveFrameIncluded = false;
            if (_keepAlivePingPending && plaintextLength < maxPlaintext)
            {
                plaintext[plaintextLength++] = 0x01;
                _keepAlivePingPending = false;
                _keepAlivePingOutstanding = true;
                _keepAlivePingsSent++;
                keepAliveFrameIncluded = true;
                sent ??= NewSentPacket(nextPacketNumber);
            }
            bool progress = true;
            while (progress && plaintextLength < maxPlaintext)
            {
                progress = false;
                foreach (LookQuicStream stream in _streams.Values)
                {
                    if (!stream.CanSend || stream.SendReset || stream.Disposed) continue;
                    if (plaintextLength >= maxPlaintext) break;
                    for (int retransmitCount = 0; retransmitCount < 2 && stream.Retransmit.Count > 0; retransmitCount++)
                    {
                        KeyValuePair<ulong, LookQuicStream.StreamChunk> first = stream.Retransmit.First();
                        int frameLength = StreamFrameWireLength(stream.Id, first.Value.Offset, first.Value.Length);
                        if (plaintextLength + frameLength > maxPlaintext) break;
                        QuicFrameParser.BuildStreamFrameInto(plaintext.Slice(plaintextLength), stream.Id, first.Value.Offset, first.Value.Fin, first.Value.Data.AsSpan(0, first.Value.Length));
                        plaintextLength += frameLength;
                        stream.Retransmit.Remove(first.Key);
                        sent ??= NewSentPacket(nextPacketNumber);
                        (sent.Chunks ??= new List<LookQuicStream.StreamChunk>(2)).Add(first.Value);
                        progress = true;
                    }
                    if (plaintextLength >= maxPlaintext) continue;
                    ulong connectionAllowance = _peerMaxData > _peerConnectionBytesSent ? _peerMaxData - _peerConnectionBytesSent : 0;
                    ulong streamAllowance = stream.PeerStreamMaxData > stream.NextNewOffset ? stream.PeerStreamMaxData - stream.NextNewOffset : 0;
                    ulong allowance = Math.Min(connectionAllowance, streamAllowance);
                    if (stream.WriteBufferLength > 0 && allowance > 0)
                    {
                        int streamIdLength = QuicVarInt.GetLength(stream.Id);
                        int offsetLength = QuicVarInt.GetLength(stream.NextNewOffset);
                        // STREAM data chunks are capped so their varint length prefix needs two bytes.
                        int lengthPrefix = QuicVarInt.GetLength((ulong)Math.Min(MaximumStreamChunkBytes, stream.WriteBufferLength));
                        int frameOverhead = 1 + streamIdLength + (stream.NextNewOffset != 0 ? offsetLength : 0) + lengthPrefix;
                        int availableForData = maxPlaintext - plaintextLength - frameOverhead;
                        int take = (int)Math.Min(Math.Min((ulong)Math.Min(MaximumStreamChunkBytes, stream.WriteBufferLength), allowance), (ulong)Math.Max(0, availableForData));
                        if (take > 0)
                        {
                            byte[] data = System.Buffers.ArrayPool<byte>.Shared.Rent(take);
                            System.Runtime.InteropServices.CollectionsMarshal.AsSpan(stream.WriteBuffer).Slice(stream.WriteBufferOffset, take).CopyTo(data);
                            stream.AdvanceWriteBuffer(take);
                            ulong offset = stream.NextNewOffset;
                            stream.NextNewOffset += (ulong)take;
                            _peerConnectionBytesSent += (ulong)take;
                            bool fin = stream.FinRequested && stream.WriteBufferLength == 0;
                            if (fin) stream.FinSent = true;
                            int frameLength = QuicFrameParser.BuildStreamFrameInto(plaintext.Slice(plaintextLength), stream.Id, offset, fin, data.AsSpan(0, take));
                            plaintextLength += frameLength;
                            var chunk = new LookQuicStream.StreamChunk { Stream = stream, Offset = offset, Data = data, Length = take, Fin = fin, Pooled = true };
                            sent ??= NewSentPacket(nextPacketNumber);
                            (sent.Chunks ??= new List<LookQuicStream.StreamChunk>(2)).Add(chunk);
                            progress = true;
                            continue;
                        }
                    }
                    if (stream.WriteBufferLength == 0 && stream.FinRequested && !stream.FinSent && stream.Retransmit.Count == 0)
                    {
                        int overhead = 1 + QuicVarInt.GetLength(stream.Id) + QuicVarInt.GetLength(stream.NextNewOffset) + 1;
                        if (plaintextLength + overhead <= maxPlaintext)
                        {
                            int frameLength = StreamFrameWireLength(stream.Id, stream.NextNewOffset, 0);
                            QuicFrameParser.BuildStreamFrameInto(plaintext.Slice(plaintextLength), stream.Id, stream.NextNewOffset, true, []);
                            plaintextLength += frameLength;
                            var chunk = new LookQuicStream.StreamChunk { Stream = stream, Offset = stream.NextNewOffset, Data = [], Length = 0, Fin = true };
                            sent ??= NewSentPacket(nextPacketNumber);
                            (sent.Chunks ??= new List<LookQuicStream.StreamChunk>(2)).Add(chunk);
                            stream.FinSent = true;
                            progress = true;
                        }
                    }
                }
            }
            if (sent is null)
            {
                if (ackIncluded)
                {
                    plaintextLength = EnsureMinimumPlaintextLength(plaintext, plaintextLength, pnLength);
                    int ackPacketLength = QuicPacketProtection.ProtectShortHeaderInto(_sendPacketBuffer, _serverConnectionId, nextPacketNumber, pnLength, false, plaintext.Slice(0, plaintextLength), _clientApplicationKeys, _suite);
                    _appSpace.NextPacketNumber++;
                    SendDatagramLocked(_sendPacketBuffer.AsSpan(0, ackPacketLength));
                    _lastActivityMs = NowMsLocked();
                    break;
                }
                break;
            }
            if (controlSent is not null) sent.ControlFrames = controlSent;
            sent.CarriesKeepAlivePing = keepAliveFrameIncluded;
            sent.KeepAliveOnly = keepAliveFrameIncluded && controlSent is null && sent.Chunks is null;
            plaintextLength = EnsureMinimumPlaintextLength(plaintext, plaintextLength, pnLength);
            int packetLength = QuicPacketProtection.ProtectShortHeaderInto(_sendPacketBuffer, _serverConnectionId, nextPacketNumber, pnLength, false, plaintext.Slice(0, plaintextLength), _clientApplicationKeys, _suite);
            _appSpace.NextPacketNumber++;
            sent.Size = packetLength;
            sent.SentTimestampMs = NowMsLocked();
            _appSpace.EnqueueSent(sent);
            _controller.OnPacketSent(packetLength);
            SendDatagramLocked(_sendPacketBuffer.AsSpan(0, packetLength));
            if (!sent.KeepAliveOnly) _lastActivityMs = NowMsLocked();
        }
    }

    private void SendApplicationAckOnlyLocked()
    {
        if (_suite is null || _clientApplicationKeys is null || _serverConnectionId is null || _appSpace.LargestReceived < 0) return;
        ulong packetNumber = _appSpace.NextPacketNumber;
        int pnLength = PacketNumberLength(packetNumber);
        int maxPlaintext = EffectiveMaxUdpPayloadSizeLocked() - (1 + _serverConnectionId.Length + pnLength + 16);
        Span<byte> plaintext = _sendPlaintextBuffer;
        int plaintextLength = BuildAckFrameForSpaceIntoLocked(_appSpace, plaintext, maxPlaintext);
        _appSpace.AckPending = false;
        _appSpace.AckElicitingSinceAck = 0;
        plaintextLength = EnsureMinimumPlaintextLength(plaintext, plaintextLength, pnLength);
        int packetLength = QuicPacketProtection.ProtectShortHeaderInto(_sendPacketBuffer, _serverConnectionId, packetNumber, pnLength, false, plaintext.Slice(0, plaintextLength), _clientApplicationKeys, _suite);
        _appSpace.NextPacketNumber++;
        SendDatagramLocked(_sendPacketBuffer.AsSpan(0, packetLength));
        _lastActivityMs = NowMsLocked();
    }

    private bool HasSendableStreamDataLocked()
    {
        foreach (LookQuicStream stream in _streams.Values)
        {
            if (!stream.CanSend || stream.SendReset || stream.Disposed) continue;
            if (stream.Retransmit.Count > 0) return true;
            if (stream.WriteBufferLength > 0)
            {
                ulong connectionAllowance = _peerMaxData > _peerConnectionBytesSent ? _peerMaxData - _peerConnectionBytesSent : 0;
                ulong streamAllowance = stream.PeerStreamMaxData > stream.NextNewOffset ? stream.PeerStreamMaxData - stream.NextNewOffset : 0;
                if (Math.Min(connectionAllowance, streamAllowance) > 0) return true;
            }
            if (stream.WriteBufferLength == 0 && stream.FinRequested && !stream.FinSent && stream.Retransmit.Count == 0) return true;
        }
        return false;
    }

    private static int PacketNumberLength(ulong packetNumber) => packetNumber switch
    {
        <= 0xff => 1,
        <= 0xffff => 2,
        <= 0xffffff => 3,
        _ => 4,
    };

    private double NowMsLocked() => _clock.Elapsed.TotalMilliseconds;

    private void SendDatagramLocked(byte[] datagram)
    {
        SendDatagramLocked(datagram.AsSpan());
    }

    private void SendDatagramLocked(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length > 65507) throw new QuicProtocolException("QUIC datagram exceeds the UDP payload limit.");
        if (Volatile.Read(ref _abortSends)) return;
        byte[] buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(datagram.Length);
        datagram.CopyTo(buffer);
        _outbound.Enqueue(new OutboundDatagram(buffer, datagram.Length));
        if (Volatile.Read(ref _senderWaiting) != 0) _outboundSignal.Set();
        // Trace timestamps mark enqueue time; the sender transmits queued datagrams FIFO.
        RecordTraceLocked("c2s", datagram);
    }

    private void SendDatagramImmediateLocked(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length > 65507) throw new QuicProtocolException("QUIC datagram exceeds the UDP payload limit.");
        int sent = _socket.Send(datagram, SocketFlags.None);
        if (sent != datagram.Length) throw new IOException("UDP socket sent only " + sent + " of " + datagram.Length + " bytes.");
        RecordTraceLocked("c2s", datagram);
    }

    private void RecordTraceLocked(string direction, ReadOnlySpan<byte> datagram)
    {
        if (!_options.RecordTrace || _trace.Count >= _options.MaxTraceDatagrams) return;
        _trace.Add(CaptureDatagram.FromBytes(NowMsLocked(), direction, datagram.ToArray()));
    }

    private IReadOnlyList<CaptureDatagram> TraceSnapshotLocked() => _trace.ToArray();

    private void FailLocked(Exception exception)
    {
        if (_closed) return;
        _closed = true;
        Volatile.Write(ref _abortSends, true);
        _outboundSignal.Set();
        ClearRetiredStateLocked();
        LookQuicConnectionException failure = exception as LookQuicConnectionException
            ?? new LookQuicConnectionException(exception.Message, TraceSnapshotLocked(), exception);
        _failure = failure;
        _handshakeTcs.TrySetException(failure);
        _incomingUni.Writer.TryComplete(failure);
        _incomingBidi.Writer.TryComplete(failure);
        _incomingDatagrams.Writer.TryComplete(failure);
        SignalLocked();
        foreach (LookQuicStream stream in _streams.Values) stream.SignalLocked();
        try { _socket.Close(); } catch (Exception) { }
        try { _loopCts.Cancel(); } catch (Exception) { }
    }

    /// <summary>Terminates the connection because the HTTP/3 application layer detected a fatal error; best-effort sends CONNECTION_CLOSE first.</summary>
    internal void AbortApplication(ulong applicationErrorCode, string reason, Exception? failure = null)
    {
        lock (_gate)
        {
            if (_closed) return;
            TrySendConnectionCloseLocked(applicationErrorCode, reason, immediate: true);
            FailLocked(failure ?? new LookQuicConnectionException(reason, TraceSnapshotLocked()));
        }
    }

    private void TrySendConnectionCloseLocked(ulong applicationErrorCode, string reason, bool immediate = false)
    {
        try
        {
            if (!_handshakeDone || _suite is null || _clientApplicationKeys is null || _serverConnectionId is null) return;
            byte[] frame = QuicFrameParser.BuildConnectionCloseFrame(true, applicationErrorCode, null, reason);
            ulong packetNumber = _appSpace.NextPacketNumber;
            int pnLength = PacketNumberLength(packetNumber);
            byte[] plaintext = EnsureMinimumPlaintextLength(frame, pnLength);
            byte[] packet = QuicPacketProtection.ProtectShortHeader(_serverConnectionId, packetNumber, pnLength, false, plaintext, _clientApplicationKeys, _suite);
            _appSpace.NextPacketNumber++;
            if (immediate) SendDatagramImmediateLocked(packet);
            else SendDatagramLocked(packet);
        }
        catch (Exception) { }
    }

    public async ValueTask CloseAsync(ulong applicationErrorCode = 0x100, string reason = "")
    {
        Socket socket;
        Task? receiveTask;
        Task? timerTask;
        Thread? sendThread;
        lock (_gate)
        {
            if (_closed)
            {
                socket = _socket;
                receiveTask = _receiveTask;
                timerTask = _timerTask;
                sendThread = _sendThread;
            }
            else
            {
                // Queue CONNECTION_CLOSE behind any already-flushed stream data. The sender drains
                // this FIFO before CloseAsync closes the socket, so WriteAsync-then-CloseAsync cannot
                // drop the stream datagram or overtake it with CONNECTION_CLOSE.
                TrySendConnectionCloseLocked(applicationErrorCode, reason);
                _closed = true;
                Volatile.Write(ref _shutdownSends, 1);
                _outboundSignal.Set();
                _handshakeTcs.TrySetException(new ObjectDisposedException(nameof(LookQuicConnection), "The QUIC connection was closed by the caller."));
                _incomingUni.Writer.TryComplete();
                _incomingBidi.Writer.TryComplete();
                _incomingDatagrams.Writer.TryComplete();
                SignalLocked();
                foreach (LookQuicStream stream in _streams.Values) stream.SignalLocked();
                socket = _socket;
                receiveTask = _receiveTask;
                timerTask = _timerTask;
                sendThread = _sendThread;
                try { _loopCts.Cancel(); } catch (Exception) { }
            }
            ClearRetiredStateLocked();
        }
        // Let the sole outbound sender transmit everything already queued (including the close
        // frame) before the socket is closed. Only then abort any sends stranded by a timeout.
        if (sendThread is not null)
        {
            try { sendThread.Join(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        }
        Volatile.Write(ref _abortSends, true);
        _outboundSignal.Set();
        try { socket.Close(); } catch (Exception) { }
        Task[] tasks = [.. new[] { receiveTask, timerTask }.Where(static t => t is not null).Cast<Task>()];
        if (tasks.Length > 0)
        {
            try { await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
            catch (Exception) { }
        }
    }

    public ValueTask DisposeAsync() => CloseAsync();
    public void Dispose() => CloseAsync().AsTask().GetAwaiter().GetResult();

    private readonly struct OutboundDatagram
    {
        internal OutboundDatagram(byte[] buffer, int length) { Buffer = buffer; Length = length; }
        internal byte[] Buffer { get; }
        internal int Length { get; }
    }

    private sealed class CryptoReassembler
    {
        private readonly List<byte> _data = new();
        private readonly SortedDictionary<ulong, byte> _pending = new();

        public void Clear()
        {
            for (int i = 0; i < _data.Count; i++) _data[i] = 0;
            _data.Clear();
            _pending.Clear();
        }

        public byte[] Accept(ulong offset, byte[] chunk)
        {
            for (int i = 0; i < chunk.Length; i++)
            {
                ulong position = checked(offset + (ulong)i);
                if (position > (ulong)int.MaxValue) throw new QuicProtocolException("CRYPTO stream offset exceeds the supported range.");
                byte value = chunk[i];
                if (position < (ulong)_data.Count)
                {
                    if (_data[(int)position] != value) throw new QuicProtocolException("Conflicting retransmitted CRYPTO data at offset " + position + ".");
                    continue;
                }
                if (_pending.TryGetValue(position, out byte existing))
                {
                    if (existing != value) throw new QuicProtocolException("Conflicting pending CRYPTO data at offset " + position + ".");
                    continue;
                }
                _pending.Add(position, value);
            }
            int start = _data.Count;
            while (_pending.Remove((ulong)_data.Count, out byte next)) _data.Add(next);
            return start == _data.Count ? [] : _data.GetRange(start, _data.Count - start).ToArray();
        }
    }
}
