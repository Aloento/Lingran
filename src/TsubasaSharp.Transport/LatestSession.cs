using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using TsubasaSharp.Crypto;

namespace TsubasaSharp.Transport;

/// <summary>Latest v2 capabilities. Only these bits are ever offered or accepted.</summary>
public static class LatestCapabilities
{
    public const byte Version = 2;
    public const ulong CapPq = 1UL << 0;
    /// <summary>Opaque upstream stream-layer packets in outer STREAM frames (long 0x0F, Cap312 short 0x13).</summary>
    public const ulong CapStream = 1UL << 3;
    /// <summary>With CapStream: the stream layer may open UDP datagram connections (bit carried opaquely here).</summary>
    public const ulong CapDatagram = 1UL << 4;
    /// <summary>Latest CapCarry: this end carries sessions for others as authentic classed STREAM packets (raw relay seam only; lifecycle is the caller's).</summary>
    public const ulong CapCarry = 1UL << 5;
    /// <summary>Latest CapHops: this end answers raw relay hop-health fields (WantHops/Hops); no relay health state lives here.</summary>
    public const ulong CapHops = 1UL << 6;
    /// <summary>With CapStream: upstream Cap310 is the pair of bits 7 and 8.</summary>
    public const ulong Cap310 = (1UL << 7) | (1UL << 8);
    public const ulong Cap312 = 1UL << 15;
    /// <summary>Baseline latest capabilities offered by a raw-IP-only session.</summary>
    public const ulong Offered = CapPq | Cap312;
    public const ulong Required = CapPq | Cap312;
    /// <summary>All latest capabilities this transport knows how to carry.</summary>
    public const ulong Supported = CapPq | CapStream | CapDatagram | CapCarry | CapHops | Cap310 | Cap312;

    /// <summary>Capability bits advertised by a latest session configured with these transport options.</summary>
    public static ulong OfferedBy(TransportOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ulong offered = Offered;
        if (options.CapHopsEnabled) offered |= CapHops;
        if (options.CapCarryEnabled) offered |= CapCarry;
        if (options.StreamLaneEnabled)
        {
            offered |= CapStream;
            if (options.StreamDatagramEnabled) offered |= CapDatagram;
            if (options.StreamCap310Enabled) offered |= Cap310;
        }
        return offered;
    }
}

/// <summary>A validated raw IPv4/IPv6 datagram with the addresses in its IP header.</summary>
public sealed record RawIpDatagram(IPAddress Source, IPAddress Destination, byte[] Payload);

internal static class RawIp
{
    public static bool TryParse(ReadOnlySpan<byte> packet, out IPAddress source, out IPAddress destination)
    {
        source = IPAddress.None;
        destination = IPAddress.None;
        if (packet.Length < 20) return false;
        int version = packet[0] >> 4;
        if (version == 4)
        {
            int headerLength = (packet[0] & 0x0F) * 4;
            if (headerLength < 20 || headerLength > packet.Length) return false;
            int total = BinaryPrimitives.ReadUInt16BigEndian(packet[2..]);
            if (total < headerLength || total != packet.Length) return false;
            source = new IPAddress(packet.Slice(12, 4));
            destination = new IPAddress(packet.Slice(16, 4));
            return true;
        }
        if (version == 6)
        {
            if (packet.Length < 40) return false;
            int payload = BinaryPrimitives.ReadUInt16BigEndian(packet[4..]);
            if (payload + 40 != packet.Length) return false;
            source = new IPAddress(packet.Slice(8, 16));
            destination = new IPAddress(packet.Slice(24, 16));
            return true;
        }
        return false;
    }
}

/// <summary>
/// One latest upstream v2 session after the plain-UDP handshake: phase-0 PQ exchange (ML-KEM-768
/// symbols), phase-1 AEAD packets with Cap312 short headers, FEC/HARQ and reorder, carrying opaque
/// raw IPv4/IPv6 app datagrams as DATA/FRAG frames. No legacy or private machinery exists here.
/// Not thread-safe: the owning client/server serializes all calls.
/// </summary>
internal sealed class LatestSession : IDisposable
{
    private sealed class Declaration
    {
        public required byte[] Value { get; init; }
        public ushort Version { get; init; } = FieldCodec.DeclarationVersion;
        public bool Acked { get; set; }
    }

    private sealed class CongestionQueuedApp
    {
        public required byte[] Payload { get; init; }
        public required int Path { get; init; }
        public bool Delayed { get; set; }
    }

    private readonly TransportOptions _options;
    private readonly IReadOnlyList<InnerPrefix>? _credentialAllowedPrefixes;
    private readonly Func<IPAddress, bool>? _addressReserved;
    private readonly bool _rawIpDisabled;
    private readonly bool _isClient;
    private readonly PacketLayer _layer;
    private readonly bool _streamShortForms;
    private readonly PqExchange _pq;
    private readonly FecSender? _fecSender;
    private readonly FecReceiver? _fecReceiver;
    private readonly AdaptiveFecController? _adaptiveFec;
    private readonly ReorderQueue? _reorder;
    private readonly CongestionEstimator[]? _congestion;
    private readonly CongestionDatagramPacer? _congestionPacer;
    private readonly Queue<CongestionQueuedApp>? _congestionQueue;
    private readonly FragmentBuffer _fragments = new();
    private readonly DateTime _epoch;
    private readonly TimeSpan _rtt;
    private readonly Counters _counters = new();
    private readonly List<RawIpDatagram> _ready = new();
    private readonly List<TransportPayload> _readyPayloads = new();
    private readonly List<TransportStreamPacket> _readyStreams = new();
    private readonly List<TransportCarryStreamPacket> _readyCarryStreams = new();
    private readonly List<TransportFields> _readyFields = new();
    private readonly Func<uint, uint, bool>? _carryStreamClassifier;
    private readonly StreamTokens _said = new();
    private readonly StreamTokens _heard = new();
    private readonly SessionPaths _paths = new();
    private readonly Dictionary<byte, Declaration> _declarations = new();
    private readonly Dictionary<byte, ushort> _appliedVersions = new();
    private readonly HashSet<(byte Tag, ushort Version)> _seenToAck = new();
    private readonly List<InnerPrefix> _clientPrefixes = new();
    private readonly List<InnerPrefix> _peerV4 = new();
    private readonly List<InnerPrefix> _peerV6 = new();
    private byte[]? _chain;
    private const uint CongestionReportEveryMicros = 20_000;
    private long _congestionQueuedBytes;
    private static readonly List<byte[]> EmptySink = new(0);
    private List<byte[]>? _sink;
    private bool _sinkActive;
    private uint _nextSeq;
    private ushort _nextMsgId;
    private uint _fecAnchor;
    private bool _hasFecAnchor;
    private uint _peerSent;
    private bool _peerHarq;
    private ushort _fecVersion = FieldCodec.DeclarationVersion;
    private ushort _carryVersion;
    private bool _carryDeclared;
    private bool _carryAlone;
    private uint _peerEveryMicros;
    private DateTime _pqStartedAt;
    private DateTime _pqNextTickAt;
    private DateTime _lastSendAt;
    private DateTime _lastReceiveAt;
    private DateTime _lastFieldsSent = DateTime.MinValue;
    private long _reportedSkipped;
    private long _reportedLate;
    private long _reportedFecRecovered;
    private bool _closed;
    private bool _restExpired;
    private bool _disposed;
    private readonly bool _adoptedEstablished;
    private readonly bool _supportsCapHops;
    private string? _faultReason;

    public LatestSession(byte[] psk, bool isClient, uint sessionId, byte[] ephC, byte[] ephS, byte[] x25519SharedSecret,
        ulong localCapabilities, ulong peerCapabilities, TransportOptions options, DateTime now, TimeSpan roundTrip,
        IReadOnlyList<InnerPrefix>? credentialAllowedPrefixes = null, Func<IPAddress, bool>? addressReserved = null,
        bool rawIpDisabled = false, TransportNegotiatedSession? negotiatedSession = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate(requirePsk: false);
        if ((localCapabilities & ~LatestCapabilities.Supported) != 0)
            throw new ArgumentException("local capabilities contain bits outside the supported latest protocol", nameof(localCapabilities));
        ulong shared = localCapabilities & peerCapabilities;
        if ((shared & LatestCapabilities.Required) != LatestCapabilities.Required)
            throw new InvalidOperationException("peer does not offer the required latest capabilities (CapPq and Cap312)");
        if (negotiatedSession != null)
        {
            negotiatedSession.ValidateFor(options, isClient);
            if (negotiatedSession.SessionId != sessionId) throw new ArgumentException("negotiated session id does not match", nameof(sessionId));
            if (negotiatedSession.NegotiatedCapabilities != shared) throw new ArgumentException("negotiated capabilities do not match", nameof(peerCapabilities));
        }
        NegotiatedCapabilities = shared;
        // CapHops is responder-announced upstream, not a symmetric intersection: the
        // initiator asks whenever it sees the responder's bit, even though its own
        // initiator capabilities omit CapHops. Keep NegotiatedCapabilities as the wire
        // intersection, while availability answers the role-specific question.
        _supportsCapHops = isClient
            ? (peerCapabilities & LatestCapabilities.CapHops) != 0
            : (localCapabilities & LatestCapabilities.CapHops) != 0;
        _options = options;
        _credentialAllowedPrefixes = credentialAllowedPrefixes;
        _addressReserved = addressReserved;
        _rawIpDisabled = rawIpDisabled;
        _isClient = isClient;
        _epoch = now;
        _rtt = roundTrip > TimeSpan.Zero ? roundTrip : TimeSpan.FromMilliseconds(100);
        _lastSendAt = now;
        _lastReceiveAt = now;
        _pqStartedAt = now;
        _pqNextTickAt = now + PqWait();
        // Cap312 keeps short packet, DATA and FEC headers. CapCarry only suppresses short STREAM token frames.
        _layer = new PacketLayer(sessionId, isClient, shortHeaders: (shared & LatestCapabilities.Cap312) != 0);
        _streamShortForms = (shared & LatestCapabilities.CapCarry) == 0;
        _carryStreamClassifier = options.CarryStreamClassifier;
        _pq = new PqExchange(isClient);
        if (negotiatedSession != null)
        {
            _adoptedEstablished = true;
            _layer.SetUpgradedKeys(negotiatedSession.ClientToServerKey.Span, negotiatedSession.ServerToClientKey.Span);
            InitializeDeclarations();
            _lastFieldsSent = now - TimeSpan.FromMilliseconds(25);
        }
        else
        {
            InitialKeyMaterial initial = SessionKeySchedule.DeriveInitial(psk, x25519SharedSecret, ephC, ephS, LatestCapabilities.Version, shared);
            _chain = initial.Chain ?? throw new InvalidOperationException("latest key schedule returned no chain key");
            _layer.SetInitialKeys(initial.ClientToServer, initial.ServerToClient);
        }
        _fecSender = options.FecEnabled ? new FecSender(options.FecGeneration, options.FecRepairs, options.FecFlushInterval, options.HarqEnabled) : null;
        _fecReceiver = options.FecEnabled ? new FecReceiver(options.HarqEnabled) : null;
        if (options.FecEnabled) _adaptiveFec = new AdaptiveFecController(new AdaptiveFecOptions(), options.FecGeneration, options.FecFlushInterval, options.HarqEnabled);
        _reorder = options.ReorderEnabled ? new ReorderQueue(options.ReorderDepth, options.ReorderHold, TimeSpan.FromSeconds(1)) : null;
        if (options.CongestionControlEnabled)
        {
            _congestion = new CongestionEstimator[PacketLayer.MaxPaths];
            for (int i = 0; i < _congestion.Length; i++)
                _congestion[i] = new CongestionEstimator(CongestionEstimator.DefaultMss, _epoch);
            _congestionPacer = new CongestionDatagramPacer();
            _congestionQueue = new Queue<CongestionQueuedApp>();
            // Upstream seeds the initiator's handshake path; the responder seeds from its first
            // authenticated phase-one datagram when ProcessPhase1 sees it.
            if (isClient) _congestion[0].Seed(_rtt);
        }
    }

    public uint SessionId => _layer.SessionId;
    /// <summary>Capabilities agreed by both ends for this session.</summary>
    public ulong NegotiatedCapabilities { get; }
    public bool SupportsStream => (NegotiatedCapabilities & LatestCapabilities.CapStream) != 0;
    public bool SupportsStreamDatagrams => SupportsStream && (NegotiatedCapabilities & LatestCapabilities.CapDatagram) != 0;
    public bool SupportsCap310 => SupportsStream && (NegotiatedCapabilities & LatestCapabilities.Cap310) == LatestCapabilities.Cap310;
    public bool SupportsCapCarry => (NegotiatedCapabilities & LatestCapabilities.CapCarry) != 0;
    /// <summary>Whether raw WantHops/Hops fields may be sent and received: a responder announces CapHops, and an initiator may ask a responder that announced it without announcing it itself.</summary>
    public bool SupportsCapHops => _supportsCapHops;
    public bool IsClient => _isClient;
    public bool IsEstablished => _adoptedEstablished || _pq.Done;
    public bool IsClosed => _closed;
    public string? FaultReason => _faultReason;
    /// <summary>Rest lifecycle without wire signaling. Resting stops timers, sends and packet acceptance until a caller rebinds a fresh authenticated carrier.</summary>
    public TransportRestState RestState { get; private set; } = TransportRestState.Active;
    public bool IsResting => RestState == TransportRestState.Resting;
    /// <summary>True once the retention deadline expired and closed the session locally.</summary>
    public bool RestExpired => _restExpired;
    public DateTime? RestSinceUtc { get; private set; }
    public DateTime? RestUntilUtc { get; private set; }
    /// <summary>The authenticated path of the most recent datagram, or null when it was rejected or not opened.</summary>
    public byte? LastOpenedPath { get; private set; }
    public TransportOptions Options => _options;

    /// <summary>Adopts the phase-one keys agreed by a wire-compatible external handshake; no plain handshake or phase-0 exchange runs.</summary>
    public static LatestSession Adopt(TransportNegotiatedSession negotiatedSession, TransportOptions options, DateTime now, TimeSpan roundTrip,
        IReadOnlyList<InnerPrefix>? credentialAllowedPrefixes = null, Func<IPAddress, bool>? addressReserved = null, bool rawIpDisabled = false)
    {
        ArgumentNullException.ThrowIfNull(negotiatedSession);
        ArgumentNullException.ThrowIfNull(options);
        negotiatedSession.ValidateFor(options, negotiatedSession.IsClient);
        ulong caps = negotiatedSession.NegotiatedCapabilities;
        return new LatestSession(Array.Empty<byte>(), negotiatedSession.IsClient, negotiatedSession.SessionId,
            Array.Empty<byte>(), Array.Empty<byte>(), Array.Empty<byte>(), caps, caps, options, now, roundTrip,
            credentialAllowedPrefixes, addressReserved, rawIpDisabled, negotiatedSession);
    }
    public IReadOnlyList<InnerPrefix> ClientPrefixes => _clientPrefixes;
    public IReadOnlyList<InnerPrefix> PeerPrefixes => _isClient ? ConcatPeerPrefixes() : _clientPrefixes;
    public IReadOnlyList<TransportPathStatistics> PathStatistics => _paths.Snapshot();

    /// <summary>Makes a local path available for sending and probing (the owner attaches its carrier first).</summary>
    public bool EnablePath(byte path) => _paths.Enable(path);

    /// <summary>Stops sending or probing a path after its local carrier closed. Other paths keep the session alive.</summary>
    public bool DisablePath(byte path) => _paths.Disable(path);

    /// <summary>Preferred path for automatic DATA/FRAG sends; ignored while the path is disabled or dead.</summary>
    public byte? PreferredPath => _paths.PreferredPath;

    /// <summary>Pins automatic sends to one locally enabled, live path; null returns to the measured scheduler.</summary>
    public void SetPreferredPath(byte? path)
    {
        if (path is byte p && !IsActivePath(p))
            throw new InvalidOperationException("latest session path " + p + " is not active");
        _paths.SetPreferred(path);
    }

    /// <summary>Marks a path apart (fake-TCP under TCP headers). The measured scheduler excludes it unless alone is set or no other path is live.</summary>
    public void SetApartPath(byte? path)
    {
        if (path is byte p && p >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path));
        _paths.SetApart(path);
    }

    public void ClearApartPath() => _paths.SetApart(null);

    /// <summary>Puts automatic traffic on the apart path (true) or back on the other paths (false), with no wire field.</summary>
    public void SetApartAlone(bool alone) => _paths.SetAlone(alone);

    /// <summary>Client: tells the server its traffic should follow the apart path (latest FieldCarry, versioned declaration).</summary>
    public void DeclareCarryAlone(bool alone)
    {
        if (_carryDeclared && _carryAlone == alone) return;
        _carryDeclared = true;
        _carryAlone = alone;
        _carryVersion++;
        if (_carryVersion == 0) _carryVersion = 1;
        byte[] value = new byte[3];
        BinaryPrimitives.WriteUInt16BigEndian(value, _carryVersion);
        value[2] = alone ? (byte)0x80 : (byte)0;
        AddDeclaration(FieldTags.Carry, value);
    }

    /// <summary>A path is active when its carrier is enabled locally and peer reports/probes have not marked it dead.</summary>
    public bool IsActivePath(byte path) => !IsResting && path < PacketLayer.MaxPaths && _paths.IsEnabled(path) && !_paths[path].Dead;

    /// <summary>Snapshot of path ids in 0..15 currently usable for forced-path sends.</summary>
    public byte[] GetActivePaths()
    {
        var active = new List<byte>();
        for (byte path = 0; path < PacketLayer.MaxPaths; path++)
            if (IsActivePath(path)) active.Add(path);
        return active.ToArray();
    }

    private IReadOnlyList<InnerPrefix> ConcatPeerPrefixes()
    {
        var all = new List<InnerPrefix>(_peerV4.Count + _peerV6.Count);
        all.AddRange(_peerV4);
        all.AddRange(_peerV6);
        return all;
    }

    private TimeSpan PqWait()
    {
        double ms = Math.Clamp(_rtt.TotalMilliseconds * 1.25 + 20, 60, 1000);
        return TimeSpan.FromMilliseconds(ms);
    }

    /// <summary>Client only: starts the PQ exchange and returns the first phase-0 KEM datagrams.</summary>
    public List<byte[]> Begin(DateTime now)
    {
        var sink = new List<byte[]>();
        _sink = sink;
        _sinkActive = true;
        LastOpenedPath = null;
        try
        {
            if (_closed || _adoptedEstablished || !_pq.IsInitiator || _pq.Begun) return sink;
            _pqStartedAt = now;
            _pqNextTickAt = now + PqWait();
            List<byte[]>? frames = _pq.Initiate();
            if (frames != null) SendKemFrames(frames);
            return sink;
        }
        finally { _sink = null; _sinkActive = false; }
    }

    /// <summary>Opens one received UDP datagram, advances the session and returns any reply datagrams.</summary>
    public List<byte[]> HandleDatagram(byte[] wire, DateTime now)
    {
        ArgumentNullException.ThrowIfNull(wire);
        return HandleDatagram(wire.AsSpan(), now);
    }

    /// <summary>Opens one received datagram directly from a borrowed view; the view is not retained past the call.</summary>
    public List<byte[]> HandleDatagram(ReadOnlySpan<byte> wire, DateTime now)
    {
        _sink = null;
        _sinkActive = true;
        try
        {
            if (_closed || IsResting) return EmptySink;
            if (IsEstablished)
            {
                byte[] rented = ArrayPool<byte>.Shared.Rent(wire.Length);
                try
                {
                    OpenResult open = _layer.TryOpenInto(wire, rented, out int phase, out ulong counter, out int plaintextLength, out byte path);
                    if (open != OpenResult.Ok)
                    {
                        CountOpenFailure(open);
                        return EmptySink;
                    }
                    CompleteOpen(rented.AsSpan(0, plaintextLength), phase, counter, path, wire.Length, now);
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(rented);
                }
            }
            else
            {
                OpenResult open = _layer.TryOpen(wire, out int phase, out ulong counter, out byte[]? plaintext, out byte path);
                if (open != OpenResult.Ok || plaintext == null)
                {
                    CountOpenFailure(open);
                    return EmptySink;
                }
                CompleteOpen(plaintext, phase, counter, path, wire.Length, now);
            }
            List<byte[]> result = _sink ?? EmptySink;
            _sink = null;
            return result;
        }
        finally
        {
            _sink = null;
            _sinkActive = false;
            SyncDeferredCounters();
        }
    }

    private void CompleteOpen(ReadOnlySpan<byte> plaintext, int phase, ulong counter, byte path, int wireLength, DateTime now)
    {
        LastOpenedPath = path;
        _lastReceiveAt = now;
        Counters.Inc(ref _counters.DatagramsReceived);
        Counters.Add(ref _counters.BytesReceived, wireLength);
        _paths.NoteReceived(path, counter, wireLength, now);
        if (!IsEstablished)
        {
            if (phase != 0) Counters.Inc(ref _counters.WrongPhaseRejected);
            else ProcessPhase0(plaintext.ToArray(), now);
        }
        else if (phase != 1)
        {
            Counters.Inc(ref _counters.WrongPhaseRejected);
        }
        else
        {
            ProcessPhase1(plaintext, now, path);
        }
        // Declaration acknowledgements ride on the next outgoing frame (or the 25 ms tick
        // when the path is idle) instead of costing a separate sealed datagram each.
        if (!_closed && IsEstablished) FlushWantedReports(now);
    }

    private void CountOpenFailure(OpenResult open)
    {
        switch (open)
        {
            case OpenResult.AuthFailed: Counters.Inc(ref _counters.AuthFailures); break;
            case OpenResult.Replay: Counters.Inc(ref _counters.ReplayRejected); break;
            case OpenResult.WrongPhase: Counters.Inc(ref _counters.WrongPhaseRejected); break;
        }
    }

    /// <summary>Sends one opaque raw IPv4/IPv6 datagram, fragmenting it over FRAG when it does not fit one DATA frame.</summary>
    public List<byte[]> SendRawIp(byte[] rawIp, DateTime now)
    {
        ArgumentNullException.ThrowIfNull(rawIp);
        return SendRawIp(rawIp.AsSpan(), now);
    }

    /// <summary>Sends one opaque raw IPv4/IPv6 datagram directly from a caller-owned span without an intermediate copy.</summary>
    public List<byte[]> SendRawIp(ReadOnlySpan<byte> rawIp, DateTime now)
    {
        var sink = new List<byte[]>();
        _sink = sink;
        _sinkActive = true;
        try
        {
            if (_closed) throw new InvalidOperationException("session is closed" + (_faultReason != null ? ": " + _faultReason : ""));
            if (IsResting) throw new InvalidOperationException("session is resting; resume a carrier before sending");
            if (!IsEstablished) throw new InvalidOperationException("session is not established (post-quantum exchange pending)");
            if (!RawIp.TryParse(rawIp, out _, out _)) throw new ArgumentException("payload is not a valid raw IPv4/IPv6 datagram", nameof(rawIp));
            if (rawIp.Length > ushort.MaxValue) throw new ArgumentException("raw IP datagram exceeds 65535 bytes", nameof(rawIp));
            if (!_options.IPv6Enabled && (rawIp[0] >> 4) == 6) throw new NotSupportedException("IPv6 inner packets are disabled by TransportOptions.IPv6Enabled");
            if (_congestionQueue != null)
            {
                EnqueueCongestion(rawIp.ToArray(), -1, now);
                PumpCongestionQueue(now);
            }
            else SendAppCore(rawIp, now, -1);
            return sink;
        }
        finally
        {
            _sink = null;
            _sinkActive = false;
            SyncDeferredCounters();
        }
    }

    /// <summary>Sends one opaque non-IP payload on the forced active path using DATA/FRAG, FEC, HARQ and reorder.</summary>
    public List<byte[]> SendPayload(byte[] payload, byte path, DateTime now)
    {
        ArgumentNullException.ThrowIfNull(payload);
        var sink = new List<byte[]>();
        _sink = sink;
        _sinkActive = true;
        try
        {
            EnsureEstablishedForSend();
            if (payload.Length > ushort.MaxValue) throw new ArgumentException("payload exceeds 65535 bytes", nameof(payload));
            EnsureActivePath(path);
            if (_congestionQueue != null)
            {
                EnqueueCongestion((byte[])payload.Clone(), path, now);
                PumpCongestionQueue(now);
            }
            else SendAppCore(payload, now, path);
            return sink;
        }
        finally
        {
            _sink = null;
            _sinkActive = false;
            SyncDeferredCounters();
        }
    }

    /// <summary>Largest opaque stream-layer packet this token can put in one STREAM datagram right now (short form only after the peer has said the token).</summary>
    public int MaxStreamPayload(uint token)
    {
        EnsureEstablishedForSend();
        if (!SupportsStream) throw new NotSupportedException("CapStream was not negotiated by both endpoints");
        return MaxStreamPayloadCore(token);
    }

    public int MaxCarryStreamPayload(uint channel)
    {
        EnsureEstablishedForSend();
        if (!SupportsCapCarry) throw new NotSupportedException("CapCarry was not negotiated by both endpoints");
        return MaxStreamPayloadCore(channel);
    }

    private int MaxStreamPayloadCore(uint token)
    {
        if (token == 0) throw new ArgumentOutOfRangeException(nameof(token), "STREAM tokens are non-zero");
        int header = _streamShortForms && _heard.Contains(token) ? FrameTypes.ShortStreamHeaderSize : FrameTypes.StreamHeaderSize;
        int budget = _options.MaxWireDatagram - _layer.CurrentOverhead - PendingFieldsSize() - header;
        return Math.Max(0, budget);
    }

    /// <summary>Sends one raw CapCarry classed STREAM packet (a carried session's channel token and bytes) on a forced active path.</summary>
    public List<byte[]> SendCarryStreamPacket(uint channel, byte[] packet, byte path, DateTime now)
    {
        ArgumentNullException.ThrowIfNull(packet);
        var sink = new List<byte[]>();
        _sink = sink;
        _sinkActive = true;
        try
        {
            EnsureEstablishedForSend();
            if (!SupportsCapCarry) throw new NotSupportedException("CapCarry was not negotiated by both endpoints");
            if (channel == 0) throw new ArgumentOutOfRangeException(nameof(channel), "carried STREAM channels are non-zero");
            EnsureActivePath(path);
            int max = MaxStreamPayloadCore(channel);
            if (packet.Length > max)
                throw new ArgumentException("carried stream packet of " + packet.Length + " bytes does not fit one latest datagram (maximum " + max + ")", nameof(packet));
            byte[] frame = FrameCodec.BuildStream(channel, packet, shortForm: _streamShortForms && _heard.Contains(channel));
            _said.Add(channel);
            Counters.Inc(ref _counters.StreamFramesSent);
            SendPhase1Frame(frame, now, path);
            return sink;
        }
        finally
        {
            _sink = null;
            _sinkActive = false;
            SyncDeferredCounters();
        }
    }

    /// <summary>Sends a latest fields-only NONE frame carrying raw CapHops relay TLVs on a forced active path.</summary>
    public List<byte[]> SendFields(IReadOnlyList<TransportField> fields, byte path, DateTime now)
    {
        byte[] fieldBytes = RelayFieldCodec.Encode(fields);
        var sink = new List<byte[]>();
        _sink = sink;
        _sinkActive = true;
        try
        {
            EnsureEstablishedForSend();
            if (!SupportsCapHops) throw new NotSupportedException("CapHops is unavailable: it is announced by a relay responder and accepted from that responder");
            EnsureActivePath(path);
            byte[] joined = FrameCodec.JoinFields(FrameCodec.BuildNone(), fieldBytes);
            ulong number = _layer.NextSendNumber(1, path);
            byte[] wire = _layer.Seal(1, joined, path);
            _congestion?[path]?.OnSend(CongestionCounter(path, number), wire.Length, now, filler: true);
            Counters.Inc(ref _counters.DatagramsSent);
            Counters.Add(ref _counters.BytesSent, wire.Length);
            _paths.NoteSent(path, number, wire.Length, now, rotate: false);
            AddWire(wire);
            _lastSendAt = now;
            _lastFieldsSent = now;
            return sink;
        }
        finally
        {
            _sink = null;
            _sinkActive = false;
            SyncDeferredCounters();
        }
    }

    /// <summary>Sends one opaque upstream stream-layer packet as an outer STREAM frame on the forced active path. Bypasses outer FEC and app reorder like upstream.</summary>
    public List<byte[]> SendStreamPacket(uint token, byte[] packet, byte path, DateTime now)
    {
        ArgumentNullException.ThrowIfNull(packet);
        var sink = new List<byte[]>();
        _sink = sink;
        _sinkActive = true;
        try
        {
            EnsureEstablishedForSend();
            if (!SupportsStream) throw new NotSupportedException("CapStream was not negotiated by both endpoints");
            if (token == 0) throw new ArgumentOutOfRangeException(nameof(token), "STREAM tokens are non-zero");
            EnsureActivePath(path);
            int max = MaxStreamPayload(token);
            if (packet.Length > max)
                throw new ArgumentException("stream-layer packet of " + packet.Length + " bytes does not fit one latest datagram (maximum " + max + ")", nameof(packet));
            bool shortForm = _streamShortForms && _heard.Contains(token);
            byte[] frame = FrameCodec.BuildStream(token, packet, shortForm);
            _said.Add(token);
            Counters.Inc(ref _counters.StreamFramesSent);
            SendPhase1Frame(frame, now, path);
            return sink;
        }
        finally
        {
            _sink = null;
            _sinkActive = false;
            SyncDeferredCounters();
        }
    }

    private void EnsureEstablishedForSend()
    {
        if (_closed) throw new InvalidOperationException("session is closed" + (_faultReason != null ? ": " + _faultReason : ""));
        if (IsResting) throw new InvalidOperationException("session is resting; resume a carrier before sending");
        if (!IsEstablished) throw new InvalidOperationException("session is not established (post-quantum exchange pending)");
    }

    private void EnsureActivePath(byte path)
    {
        if (!IsActivePath(path)) throw new InvalidOperationException("latest session path " + path + " is not active");
    }

    private void SendAppCore(ReadOnlySpan<byte> data, DateTime now, int path)
    {
        int pending = PendingFieldsSize();
        int outer = _layer.CurrentOverhead;
        bool fec = _fecSender != null;
        bool shortHeaders = _layer.ShortHeaders;
        int fecOverhead = fec ? (shortHeaders ? FrameTypes.ShortFecDataHeaderSize : FrameTypes.FecDataHeaderSize) : 0;
        int overhead = outer + fecOverhead + pending;
        int dataHeader = shortHeaders ? FrameTypes.ShortDataHeaderSize : FrameTypes.DataHeaderSize;
        int dataBudget = _options.MaxWireDatagram - overhead - dataHeader;
        if (dataBudget < 1) dataBudget = _options.MaxWireDatagram - outer - fecOverhead - dataHeader;
        int fragBudget = _options.MaxWireDatagram - overhead - FrameTypes.FragHeaderSize;
        if (fragBudget < 1) fragBudget = _options.MaxWireDatagram - outer - fecOverhead - FrameTypes.FragHeaderSize;
        if (dataBudget < 1 || fragBudget < 1) throw new InvalidOperationException("MaxWireDatagram is too small for latest frame headers");
        uint seq = _nextSeq++;
        if (data.Length <= dataBudget)
        {
            if (fec)
            {
                byte[] inner = FrameCodec.BuildData(seq, data, shortForm: shortHeaders);
                Counters.Inc(ref _counters.DataFramesSent);
                SendDataBearing(inner, now, path);
            }
            else
            {
                byte[] frame = FrameCodec.BuildData(seq, data, shortForm: shortHeaders);
                Counters.Inc(ref _counters.DataFramesSent);
                SendPhase1Frame(frame, now, path);
            }
            return;
        }
        ushort messageId = _nextMsgId++;
        int offset = 0;
        int total = data.Length;
        while (offset < total)
        {
            int length = Math.Min(fragBudget, total - offset);
            byte[] inner = FrameCodec.BuildFrag(messageId, seq, offset, total, data.Slice(offset, length));
            Counters.Inc(ref _counters.FragFramesSent);
            if (fec) SendDataBearing(inner, now, path);
            else SendPhase1Frame(inner, now, path);
            offset += length;
        }
    }

    private void SendDataBearing(byte[] innerLongFrame, DateTime now, int path = -1)
    {
        FecSender? sender = _fecSender;
        if (sender == null)
        {
            SendPhase1Frame(innerLongFrame, now, path);
            return;
        }
        int before = sender.NextGeneration;
        List<FecRepairItem> repairs = sender.AddSource(innerLongFrame, now, out uint generation, out int index, out bool plain);
        if (plain)
        {
            // The peer said its path earned Rest: a little traffic goes as plain DATA.
            SendPhase1Frame(innerLongFrame, now, path);
            return;
        }
        int sealedCount = sender.NextGeneration - before;
        if (sealedCount > 0) Counters.Add(ref _counters.FecFlushes, sealedCount);
        byte[] frame = FrameCodec.BuildFecData(generation, index, innerLongFrame, shortForm: _layer.ShortHeaders);
        Counters.Inc(ref _counters.FecSourcesSent);
        SendPhase1Frame(frame, now, path);
        SendRepairs(repairs, now, path);
    }

    private void SendRepairs(List<FecRepairItem> items, DateTime now, int path = -1)
    {
        foreach (FecRepairItem item in items)
        {
            bool shortForm = _layer.ShortHeaders && item.Ordinal >= 0 && item.Ordinal <= 255;
            byte[] frame = FrameCodec.BuildFecRepair(item.Generation, item.K, item.Ordinal, item.Seed, item.Coded, shortForm);
            Counters.Inc(ref _counters.FecRepairsSent);
            SendPhase1Frame(frame, now, path);
        }
    }

    /// <summary>Runs timers: PQ retransmission, FEC flush, HARQ NACKs, reorder release, declarations, keepalive, idle.</summary>
    public List<byte[]> Tick(DateTime now)
    {
        var sink = new List<byte[]>();
        _sink = sink;
        _sinkActive = true;
        try
        {
            if (_closed) return sink;
            if (IsResting)
            {
                if (RestUntilUtc is DateTime until && now >= until)
                {
                    RestState = TransportRestState.Expired;
                    _restExpired = true;
                    _closed = true;
                    _faultReason = "rest retention expired";
                }
                return sink;
            }
            if (!IsEstablished)
            {
                if (now - _pqStartedAt > TimeSpan.FromSeconds(8))
                {
                    Fault("post-quantum exchange timed out");
                    return sink;
                }
                if (_pq.IsInitiator && _pq.Begun && now >= _pqNextTickAt)
                {
                    List<byte[]>? frames = _pq.Tick();
                    if (frames != null) SendKemFrames(frames);
                    _pqNextTickAt = now + PqWait();
                }
                return sink;
            }
            PumpCongestionQueue(now);
            if (_fecSender != null)
            {
                int before = _fecSender.NextGeneration;
                List<FecRepairItem> repairs = _fecSender.Tick(now);
                int sealedCount = _fecSender.NextGeneration - before;
                if (sealedCount > 0) Counters.Add(ref _counters.FecFlushes, sealedCount);
                SendRepairs(repairs, now);
            }
            if (_fecReceiver != null && _options.HarqEnabled && _peerHarq)
            {
                List<NackEntry> nacks = _fecReceiver.Tick(now, _rtt);
                for (int i = 0; i < nacks.Count; i += 32)
                {
                    int count = Math.Min(32, nacks.Count - i);
                    byte[] frame = FrameCodec.BuildNack(CollectionsMarshal.AsSpan(nacks.GetRange(i, count)));
                    Counters.Add(ref _counters.NacksSent, count);
                    SendPhase1Frame(frame, now);
                }
            }
            if (_adaptiveFec != null && _fecReceiver != null)
            {
                FecDeclarationUpdate? update = _adaptiveFec.Tick(now, _fecReceiver.InboundStats);
                if (update is FecDeclarationUpdate decision) DeclareFec(decision);
            }
            if (_reorder != null) _reorder.Release(now - _epoch, EmitAfterReorder);
            if ((_seenToAck.Count > 0 || HasUnackedDeclarations()) && now - _lastFieldsSent >= TimeSpan.FromMilliseconds(25))
                SendPhase1Frame(FrameCodec.BuildNone(), now);
            foreach (byte probePath in _paths.CollectProbes(now))
            {
                Counters.Inc(ref _counters.PathProbesSent);
                SendPhase1Frame(FrameCodec.BuildKeepalive(), now, probePath, wantsReport: true);
            }
            if (_options.KeepaliveInterval > TimeSpan.Zero && now - _lastSendAt >= _options.KeepaliveInterval)
            {
                Counters.Inc(ref _counters.KeepalivesSent);
                SendPhase1Frame(FrameCodec.BuildKeepalive(), now);
            }
            if (now - _lastReceiveAt > _options.SessionIdleTimeout) Fault("session idle timeout");
            return sink;
        }
        finally
        {
            _sink = null;
            _sinkActive = false;
            SyncDeferredCounters();
        }
    }

    /// <summary>Number of in-order, validated raw-IP datagrams ready to take.</summary>
    public int ReadyCount => _ready.Count;

    /// <summary>Number of ordered non-IP payloads ready to take.</summary>
    public int ReadyPayloadCount => _readyPayloads.Count;

    /// <summary>Number of outer STREAM packets ready to take.</summary>
    public int ReadyStreamCount => _readyStreams.Count;

    public int ReadyCarryStreamCount => _readyCarryStreams.Count;

    public int ReadyFieldsCount => _readyFields.Count;

    /// <summary>In-order raw-IP datagrams ready for the owner's drain loop; valid only while the session is not re-entered.</summary>
    internal List<RawIpDatagram> ReadyDatagrams => _ready;

    internal void ClearReadyDatagrams() => _ready.Clear();

    /// <summary>Removes and returns the in-order, validated raw-IP datagrams ready for the app/gateway.</summary>
    public List<RawIpDatagram> TakeReady()
    {
        var result = new List<RawIpDatagram>(_ready);
        _ready.Clear();
        return result;
    }

    /// <summary>Removes and returns ordered non-IP DATA/FRAG payloads ready for opaque-lane consumers.</summary>
    public List<TransportPayload> TakeReadyPayloads()
    {
        var result = new List<TransportPayload>(_readyPayloads);
        _readyPayloads.Clear();
        return result;
    }

    /// <summary>Removes and returns outer STREAM packets in arrival order (never held behind DATA reorder).</summary>
    public List<TransportStreamPacket> TakeReadyStreamPackets()
    {
        var result = new List<TransportStreamPacket>(_readyStreams);
        _readyStreams.Clear();
        return result;
    }

    public List<TransportCarryStreamPacket> TakeReadyCarryStreams()
    {
        var result = new List<TransportCarryStreamPacket>(_readyCarryStreams);
        _readyCarryStreams.Clear();
        return result;
    }

    public List<TransportFields> TakeReadyFields()
    {
        var result = new List<TransportFields>(_readyFields);
        _readyFields.Clear();
        return result;
    }

    public TransportCounters Statistics()
    {
        SyncDeferredCounters();
        return _counters.Snapshot();
    }

    public bool CongestionControlEnabled => _congestion != null;

    public TransportCongestionStatistics CongestionStatistics
    {
        get
        {
            if (_congestion == null)
                return new TransportCongestionStatistics { Enabled = false };
            var paths = new TransportCongestionPathStatistics[PacketLayer.MaxPaths];
            for (int i = 0; i < paths.Length; i++)
            {
                CongestionView view = _congestion[i].View();
                (double loss, bool hasLoss) = _congestion[i].Loss;
                paths[i] = new TransportCongestionPathStatistics
                {
                    Path = (byte)i,
                    PathEnabled = _paths.IsEnabled((byte)i),
                    HasReport = view.HaveReport,
                    HasLoss = hasLoss,
                    AppLimited = view.LimitedUntil > view.Delivered,
                    Mode = view.Rate.Mode.ToString(),
                    Round = view.Rate.Round,
                    InFlight = view.InFlight,
                    CongestionWindow = view.Window,
                    InitialWindow = view.InitialWindow,
                    Bdp = view.Bdp,
                    PacingRate = view.PacingRate,
                    Bandwidth = view.Bandwidth,
                    PacingGain = view.Rate.PacingGain,
                    CwndGain = view.Rate.CwndGain,
                    LossFactor = view.Rate.LossFactor,
                    Srtt = view.Srtt,
                    RttVar = view.RttVar,
                    MinRtt = view.MinRtt,
                    QueueDelay = view.Queue,
                    Loss = loss,
                    OwnLoss = view.OwnLoss,
                };
            }
            return new TransportCongestionStatistics
            {
                Enabled = true,
                QueuedDatagrams = _congestionQueue?.Count ?? 0,
                QueuedBytes = _congestionQueuedBytes,
                Paths = paths,
            };
        }
    }

    private void SyncDeferredCounters()
    {
        if (_reorder != null)
        {
            long skipped = _reorder.Skipped;
            if (skipped != _reportedSkipped)
            {
                Counters.Add(ref _counters.ReorderSkipped, skipped - _reportedSkipped);
                _reportedSkipped = skipped;
            }
            long late = _reorder.LateDelivered;
            if (late != _reportedLate)
            {
                Counters.Add(ref _counters.ReorderLateDelivered, late - _reportedLate);
                _reportedLate = late;
            }
        }
        if (_fecReceiver != null)
        {
            long recovered = _fecReceiver.Recovered;
            if (recovered != _reportedFecRecovered)
            {
                Counters.Add(ref _counters.FecRecovered, recovered - _reportedFecRecovered);
                _reportedFecRecovered = recovered;
            }
        }
    }

    private void Fault(string reason)
    {
        if (_closed) return;
        _closed = true;
        _faultReason = reason;
        ClearCongestionQueue();
    }

    /// <summary>Enters rest without touching keys, counters, replay windows or path measurements. No wire message is sent.</summary>
    internal void BeginRest(DateTime now, TimeSpan retention)
    {
        retention = TransportRestPolicy.ValidateRetention(retention);
        if (_closed) throw new InvalidOperationException("session is closed" + (_faultReason != null ? ": " + _faultReason : ""));
        if (!IsEstablished) throw new InvalidOperationException("session is not established");
        if (IsResting) throw new InvalidOperationException("session is already resting");
        // Detached carriers are never addressed by a sleeping session. The resume owner enables the fresh path.
        for (int path = 0; path < PacketLayer.MaxPaths; path++) _paths.Disable((byte)path);
        ClearCongestionQueue();
        _congestionPacer?.Reset();
        RestState = TransportRestState.Resting;
        RestSinceUtc = now;
        RestUntilUtc = now + retention;
        _restExpired = false;
    }

    /// <summary>Returns a resting session to service after its owner bound a fresh authenticated carrier.</summary>
    internal bool EndRest(DateTime now)
    {
        if (IsResting is false) return false;
        RestState = TransportRestState.Resumed;
        RestUntilUtc = null;
        _lastSendAt = now;
        _lastReceiveAt = now;
        return true;
    }

    internal void RestoreRestState(DateTime? since, DateTime? until)
    {
        if (RestState != TransportRestState.Resumed) return;
        RestState = TransportRestState.Resting;
        RestSinceUtc = since;
        RestUntilUtc = until;
    }

    /// <summary>Sends the first post-rest keepalive on the freshly bound path of a resumed session.</summary>
    internal List<byte[]> SendRestartKeepalive(byte path, DateTime now)
    {
        var sink = new List<byte[]>();
        _sink = sink;
        _sinkActive = true;
        try
        {
            EnsureEstablishedForSend();
            EnsureActivePath(path);
            Counters.Inc(ref _counters.KeepalivesSent);
            SendPhase1Frame(FrameCodec.BuildKeepalive(), now, path);
            return sink;
        }
        finally
        {
            _sink = null;
            _sinkActive = false;
            SyncDeferredCounters();
        }
    }

    /// <summary>Stops the session locally (no wire message).</summary>
    public void Close()
    {
        if (_closed) return;
        _closed = true;
        ClearCongestionQueue();
    }

    /// <summary>Stops the session locally with a reason visible through FaultReason and the server's SessionClosed event.</summary>
    public void Close(string reason) => Fault(reason);

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _closed = true;
        ClearCongestionQueue();
        _layer.Dispose();
        _ready.Clear();
        _readyPayloads.Clear();
        _readyStreams.Clear();
        _readyCarryStreams.Clear();
        _readyFields.Clear();
        _fragments.Clear();
    }

    private static ulong CongestionCounter(int path, ulong number) =>
        (1UL << 63) | ((ulong)(byte)path << 56) | (number & PacketLayer.NumberMask);

    private static bool IsCongestionCarryingFrame(int type) => type is
        FrameTypes.Data or FrameTypes.Frag or FrameTypes.FecData or FrameTypes.FecRepair or
        FrameTypes.Stream or FrameTypes.ShortStream or FrameTypes.ShortData or
        FrameTypes.ShortFecData or FrameTypes.ShortFecRepair;

    private void EnqueueCongestion(byte[] payload, int path, DateTime now)
    {
        if (_congestionQueue == null) return;
        if (_congestionQueue.Count >= _options.CongestionQueueMaxDatagrams ||
            _congestionQueuedBytes + payload.Length > _options.CongestionQueueMaxBytes)
        {
            Counters.Inc(ref _counters.CongestionQueueDropped);
            return;
        }
        _congestionQueue.Enqueue(new CongestionQueuedApp { Payload = payload, Path = path });
        _congestionQueuedBytes += payload.Length;
    }

    private void DequeueCongestion()
    {
        if (_congestionQueue == null || _congestionQueue.Count == 0) return;
        CongestionQueuedApp item = _congestionQueue.Dequeue();
        _congestionQueuedBytes -= item.Payload.Length;
    }

    private void ClearCongestionQueue()
    {
        _congestionQueue?.Clear();
        _congestionQueuedBytes = 0;
    }

    /// <summary>Paces queued application datagrams using the active paths' per-path estimators.</summary>
    private void PumpCongestionQueue(DateTime now)
    {
        if (_congestionQueue == null || _congestionPacer == null || _congestion == null || !_sinkActive) return;
        while (_congestionQueue.Count > 0)
        {
            CongestionQueuedApp item = _congestionQueue.Peek();
            if (item.Path >= 0 && !IsActivePath((byte)item.Path))
            {
                DequeueCongestion();
                Counters.Inc(ref _counters.CongestionPathDropped);
                continue;
            }
            bool anyActive = false;
            for (int i = 0; i < PacketLayer.MaxPaths; i++)
            {
                byte p = (byte)i;
                if (_paths.IsEnabled(p) && !_paths[p].Dead)
                {
                    anyActive = true;
                    // Offer once per app datagram attempt, as the upstream send loop does before
                    // pacing. A later tick is the continuation of a delayed attempt, not a new
                    // app-limited sample; calling Offer again there would hide the pacing delay.
                    if (!item.Delayed) _congestion[i].Offer(now);
                }
            }
            if (!anyActive) return;
            int chosenPath = item.Path >= 0 ? item.Path : _paths.Pick(now);
            double rate = 0;
            bool haveMinRttForAll = true;
            for (int i = 0; i < PacketLayer.MaxPaths; i++)
            {
                byte p = (byte)i;
                if (!_paths.IsEnabled(p) || _paths[p].Dead) continue;
                if (_congestion[i].MinRtt <= TimeSpan.Zero)
                {
                    haveMinRttForAll = false;
                    break;
                }
                rate += _congestion[i].PacingRate;
            }
            if (!haveMinRttForAll) rate = 0;
            CongestionPaceOutcome outcome = _congestionPacer.Begin(rate, item.Payload.Length, now,
                _options.CongestionMaxPacingWait, out _);
            if (outcome != CongestionPaceOutcome.Allowed)
            {
                for (int i = 0; i < PacketLayer.MaxPaths; i++)
                {
                    byte p = (byte)i;
                    if (_paths.IsEnabled(p) && !_paths[p].Dead) _congestion[i].Held(now);
                }
                if (outcome == CongestionPaceOutcome.Dropped)
                {
                    DequeueCongestion();
                    Counters.Inc(ref _counters.CongestionShed);
                    continue;
                }
                if (!item.Delayed)
                {
                    item.Delayed = true;
                    Counters.Inc(ref _counters.CongestionDelayed);
                }
                return;
            }
            int before = _sink!.Count;
            SendAppCore(item.Payload, now, chosenPath);
            int wireBytes = 0;
            for (int i = before; i < _sink.Count; i++) wireBytes += _sink[i].Length;
            int extra = wireBytes - item.Payload.Length;
            if (extra > 0) _congestionPacer.Spend(extra);
            DequeueCongestion();
        }
    }

    private void SendPhase1Frame(byte[] frame, DateTime now, int path = -1, bool wantsReport = false)
    {
        if (!_sinkActive) throw new InvalidOperationException("no outgoing sink is active");
        bool autoPath = path < 0;
        if (autoPath && !_paths.AnyEnabled) throw new InvalidOperationException("latest session has no enabled path");
        int chosenPath = autoPath ? _paths.Pick(now) : path;
        if (chosenPath is < 0 or >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path));
        byte[] withFields = AttachFields(frame, now, wantsReport);
        ulong number = _layer.NextSendNumber(1, chosenPath);
        byte[] wire = _layer.Seal(1, withFields, chosenPath);
        _congestion?[chosenPath]?.OnSend(CongestionCounter(chosenPath, number), wire.Length, now,
            filler: !IsCongestionCarryingFrame(withFields[0] & FrameTypes.TypeBits));
        Counters.Inc(ref _counters.DatagramsSent);
        Counters.Add(ref _counters.BytesSent, wire.Length);
        _paths.NoteSent((byte)chosenPath, number, wire.Length, now, rotate: autoPath);
        AddWire(wire);
        _lastSendAt = now;
    }

    private void SendKemFrames(List<byte[]> frames)
    {
        if (!_sinkActive) throw new InvalidOperationException("no outgoing sink is active");
        foreach (byte[] frame in frames)
        {
            byte[] plain;
            if (_layer.ShortHeaders)
            {
                plain = new byte[frame.Length + 4];
                frame.CopyTo(plain, 0);
            }
            else
            {
                plain = frame;
            }
            byte[] wire = _layer.Seal(0, plain);
            Counters.Inc(ref _counters.DatagramsSent);
            Counters.Add(ref _counters.BytesSent, wire.Length);
            AddWire(wire);
        }
    }

    private void AddWire(byte[] wire) => (_sink ??= new List<byte[]>()).Add(wire);

    private int PendingFieldsSize()
    {
        int size = 0;
        foreach (Declaration declaration in _declarations.Values)
            if (!declaration.Acked) size += 2 + declaration.Value.Length;
        if (_seenToAck.Count > 0) size += 2 + 3 * _seenToAck.Count;
        if (size > 0) size += 2;
        return size;
    }

    private bool HasUnackedDeclarations()
    {
        foreach (Declaration declaration in _declarations.Values)
            if (!declaration.Acked) return true;
        return false;
    }

    private byte[] AttachFields(byte[] frame, DateTime now, bool wantsReport = false)
    {
        if (_declarations.Count == 0 && _seenToAck.Count == 0)
        {
            if (!wantsReport) return frame;
            byte[] flagged = (byte[])frame.Clone();
            flagged[0] = (byte)((flagged[0] & FrameTypes.TypeBits) | FrameTypes.FlagWant);
            return flagged;
        }
        var fields = new List<byte>();
        foreach (var pair in _declarations)
        {
            if (pair.Value.Acked) continue;
            FieldCodec.Append(fields, pair.Key, pair.Value.Value);
        }
        bool hadSeen = false;
        if (_seenToAck.Count > 0)
        {
            var seen = new List<(byte Tag, ushort Version)>(_seenToAck);
            FieldCodec.Append(fields, FieldTags.Seen, FieldCodec.BuildSeen(seen));
            hadSeen = true;
        }
        if (fields.Count == 0)
        {
            if (!wantsReport) return frame;
            byte[] flagged = (byte[])frame.Clone();
            flagged[0] = (byte)((flagged[0] & FrameTypes.TypeBits) | FrameTypes.FlagWant);
            return flagged;
        }
        if (frame.Length + fields.Count + 2 > _options.MaxWireDatagram)
        {
            if (!wantsReport) return frame;
            byte[] flagged = (byte[])frame.Clone();
            flagged[0] = (byte)((flagged[0] & FrameTypes.TypeBits) | FrameTypes.FlagWant);
            return flagged;
        }
        byte[] joined = FrameCodec.JoinFields(frame, fields.ToArray(), wantsReport);
        if (hadSeen) _seenToAck.Clear();
        _lastFieldsSent = now;
        return joined;
    }

    private void AddDeclaration(byte tag, byte[] value)
    {
        _declarations[tag] = new Declaration { Value = value };
    }

    private void InitializeDeclarations()
    {
        if (_declarations.Count > 0) return;
        AddDeclaration(FieldTags.Every, FieldCodec.BuildEvery(_options.CongestionControlEnabled
            ? CongestionReportEveryMicros
            : SessionPaths.ReportEveryMicros));
        if (_options.FecEnabled) AddDeclaration(FieldTags.Fec, FieldCodec.BuildFecValue(_options.FecRepairs, _options.HarqEnabled));
        if (_isClient)
        {
            var v4 = new List<InnerPrefix>();
            var v6 = new List<InnerPrefix>();
            foreach (InnerPrefix prefix in _options.InnerPrefixes)
            {
                if (prefix.Address.AddressFamily == AddressFamily.InterNetwork) v4.Add(prefix);
                else v6.Add(prefix);
            }
            AddAddressDeclaration(FieldTags.Addrs4, v4, AddressFamily.InterNetwork);
            AddAddressDeclaration(FieldTags.Addrs6, v6, AddressFamily.InterNetworkV6);
        }
    }

    private void AddAddressDeclaration(byte tag, List<InnerPrefix> prefixes, AddressFamily family)
    {
        if (prefixes.Count == 0) return;
        byte[] body = FieldCodec.BuildAddressPayload(prefixes, family);
        var value = new byte[2 + body.Length];
        BinaryPrimitives.WriteUInt16BigEndian(value, FieldCodec.DeclarationVersion);
        body.CopyTo(value.AsSpan(2));
        AddDeclaration(tag, value);
    }

    private void InstallUpgrade(PqReceipt receipt, DateTime now)
    {
        if (_chain == null) return;
        if (receipt.SharedSecret == null || receipt.Transcript == null)
        {
            Fault("post-quantum exchange completed without key material");
            return;
        }
        UpgradedKeyMaterial upgraded = SessionKeySchedule.DeriveUpgradedFromTranscript(_chain, receipt.SharedSecret, receipt.Transcript);
        _layer.SetUpgradedKeys(upgraded.ClientToServer, upgraded.ServerToClient);
        _chain = null;
        InitializeDeclarations();
        _lastFieldsSent = now - TimeSpan.FromMilliseconds(25);
    }

    private void ProcessPhase0(byte[] plaintext, DateTime now)
    {
        if (!FrameCodec.TryParse(plaintext, wantsReport: false, shortAllowed: true, dataAnchor: _peerSent, fecAnchor: _fecAnchor, out ParsedFrame? frame) || frame == null)
        {
            Counters.Inc(ref _counters.MalformedFrames);
            return;
        }
        if (frame.Kind != FrameKind.Kem)
        {
            Counters.Inc(ref _counters.WrongPhaseRejected);
            return;
        }
        PqReceipt receipt = _pq.Handle(frame.KemKind, frame.KemN, frame.KemIdx, frame.KemSeed, frame.KemData);
        if (receipt.Failed)
        {
            Fault("post-quantum exchange failed: " + receipt.Error);
            return;
        }
        if (receipt.Upgrade) InstallUpgrade(receipt, now);
        if (_closed) return;
        if (receipt.InitialFrames.Count > 0) SendKemFrames(receipt.InitialFrames);
        foreach (byte[] confirmation in receipt.Phase1Frames) SendPhase1Frame(confirmation, now);
    }

    private void ProcessPhase1(ReadOnlySpan<byte> plaintext, DateTime now, byte path)
    {
        if (!_isClient) _congestion?[path]?.Seed(now - _epoch);
        if (!FrameCodec.TrySplitPlaintext(plaintext, out ReadOnlySpan<byte> body, out ReadOnlySpan<byte> fields))
        {
            Counters.Inc(ref _counters.MalformedFrames);
            return;
        }
        bool wantsReport = (plaintext[0] & FrameTypes.FlagWant) != 0;
        if (!FrameCodec.TryParse(body, wantsReport: wantsReport, shortAllowed: _layer.ShortHeaders, dataAnchor: _peerSent, fecAnchor: _fecAnchor, out ParsedFrame? frame) || frame == null)
        {
            Counters.Inc(ref _counters.MalformedFrames);
            return;
        }
        if (frame.WantsReport) _paths.MarkWant(path);
        if (frame.Kind != FrameKind.None && _paths.IsPeriodicReportDue(path, now, _peerEveryMicros)) _paths.MarkWant(path);
        if (fields.Length > 0) ProcessFields(fields, now, path);
        if (_closed) return;
        switch (frame.Kind)
        {
            case FrameKind.Data:
                Counters.Inc(ref _counters.DataFramesReceived);
                DeliverApp(frame.Seq, frame.Data, now, path);
                break;
            case FrameKind.Frag:
                Counters.Inc(ref _counters.FragFramesReceived);
                if (_fragments.TryPush(frame, out byte[]? message) && message != null)
                {
                    Counters.Inc(ref _counters.FragsReassembled);
                    DeliverApp(frame.Seq, message, now, path);
                }
                break;
            case FrameKind.FecData:
                Counters.Inc(ref _counters.FecSourcesReceived);
                NoteFecAnchor(frame.FecGeneration);
                if (_fecReceiver != null) _fecReceiver.HandleSource(frame.FecGeneration, frame.FecIndex, frame.Data, now, inner => RouteInner(inner, now, path));
                else RouteInner(frame.Data, now, path);
                break;
            case FrameKind.FecRepair:
                Counters.Inc(ref _counters.FecRepairsReceived);
                NoteFecAnchor(frame.FecGeneration);
                _fecReceiver?.HandleRepair(frame.FecGeneration, frame.FecK, frame.FecE, frame.FecSeed, frame.Coded, now, inner => RouteInner(inner, now, path));
                break;
            case FrameKind.Stream:
                HandleStreamFrame(frame, path);
                break;
            case FrameKind.Nack:
                Counters.Inc(ref _counters.NacksReceived);
                if (_fecSender != null && _options.HarqEnabled)
                {
                    List<FecRepairItem> repairs = _fecSender.AnswerNack(frame.Nacks, now);
                    Counters.Add(ref _counters.HarqRepairsSent, repairs.Count);
                    SendRepairs(repairs, now);
                }
                else
                {
                    Counters.Add(ref _counters.HarqRequestsIgnored, frame.Nacks.Length);
                }
                break;
            case FrameKind.None:
            case FrameKind.Keepalive:
            case FrameKind.Kem:
            default:
                break;
        }
    }

    private void HandleStreamFrame(ParsedFrame frame, byte path)
    {
        if (!SupportsStream && !SupportsCapCarry)
        {
            Counters.Inc(ref _counters.MalformedFrames);
            return;
        }
        uint token = frame.StreamToken;
        if (frame.IsShort && !_said.TryEnding((byte)token, out token))
        {
            Counters.Inc(ref _counters.MalformedFrames);
            return;
        }
        if (token == 0)
        {
            Counters.Inc(ref _counters.MalformedFrames);
            return;
        }
        _heard.Add(token);
        Counters.Inc(ref _counters.StreamFramesReceived);
        if (SupportsCapCarry && _carryStreamClassifier?.Invoke(SessionId, token) == true)
        {
            _readyCarryStreams.Add(new TransportCarryStreamPacket(path, token, frame.Data));
            return;
        }
        _readyStreams.Add(new TransportStreamPacket(path, token, frame.Data, frame.IsShort));
    }

    private void RouteInner(byte[] inner, DateTime now, byte path)
    {
        if (!FrameCodec.TryParse(inner, wantsReport: false, shortAllowed: _layer.ShortHeaders, dataAnchor: _peerSent, fecAnchor: _fecAnchor, out ParsedFrame? frame) || frame == null)
        {
            Counters.Inc(ref _counters.MalformedFrames);
            return;
        }
        switch (frame.Kind)
        {
            case FrameKind.Data:
                Counters.Inc(ref _counters.DataFramesReceived);
                DeliverApp(frame.Seq, frame.Data, now, path);
                break;
            case FrameKind.Frag:
                Counters.Inc(ref _counters.FragFramesReceived);
                if (_fragments.TryPush(frame, out byte[]? message) && message != null)
                {
                    Counters.Inc(ref _counters.FragsReassembled);
                    DeliverApp(frame.Seq, message, now, path);
                }
                break;
        }
    }

    private void NoteFecAnchor(uint generation)
    {
        if (!_hasFecAnchor || unchecked((int)(generation - _fecAnchor)) > 0)
        {
            _fecAnchor = generation;
            _hasFecAnchor = true;
        }
    }

    private void FlushWantedReports(DateTime now)
    {
        foreach (byte path in _paths.TakeWanted()) SendReport(path, now);
    }

    /// <summary>Answers the peer's FlagWant question with the latest FieldReport for that path.</summary>
    private void SendReport(byte path, DateTime now)
    {
        SessionPathState state = _paths[path];
        long receivedAt = Math.Max(0, (state.RecvHighAt - _epoch).Ticks / 10);
        long held = Math.Clamp((now - state.RecvHighAt).Ticks / 10, 0, uint.MaxValue);
        byte[] value = FieldCodec.BuildReport(path, state.RecvHighCounter, (ulong)state.RecvPackets, (ulong)state.RecvBytes,
            (ulong)receivedAt, (uint)held);
        var fields = new List<byte>(FieldCodec.ReportLength + 2);
        FieldCodec.Append(fields, FieldTags.Report, value);
        byte[] joined = FrameCodec.JoinFields(FrameCodec.BuildNone(), fields.ToArray());
        // The report describes the requested path, but an operator-preferred path pins the
        // outgoing carrier too. A queued answer must not escape on an otherwise pinned or
        // disabled data path.
        byte wirePath = path;
        if (_paths.PreferredPath is byte preferred && _paths[preferred].Enabled && !_paths[preferred].Dead)
            wirePath = preferred;
        ulong number = _layer.NextSendNumber(1, wirePath);
        byte[] wire = _layer.Seal(1, joined, wirePath);
        _congestion?[wirePath]?.OnSend(CongestionCounter(wirePath, number), wire.Length, now, filler: true);
        Counters.Inc(ref _counters.DatagramsSent);
        Counters.Add(ref _counters.BytesSent, wire.Length);
        Counters.Inc(ref _counters.PathReportsSent);
        _paths.NoteSent(wirePath, number, wire.Length, now, rotate: false);
        _paths.NoteReportSent(path, now);
        AddWire(wire);
        _lastSendAt = now;
        _lastFieldsSent = now;
    }

    private void DeliverApp(uint seq, byte[] payload, DateTime now, byte path)
    {
        int delta = unchecked((int)(seq + 1 - _peerSent));
        if (delta > 0) _peerSent = unchecked(_peerSent + (uint)delta);
        if (_reorder != null) _reorder.Push(seq, payload, path, now - _epoch, EmitAfterReorder);
        else EmitAfterReorder(payload, path);
    }

    private void EmitAfterReorder(byte[] payload, byte path)
    {
        if (!RawIp.TryParse(payload, out IPAddress source, out IPAddress destination))
        {
            // DATA/FRAG can carry opaque app datagrams. Valid raw IPv4/IPv6 keeps the RawIpDatagram
            // lane and policy; anything else is an ordered opaque payload with no source-address rule.
            _readyPayloads.Add(new TransportPayload(path, payload));
            return;
        }
        if (_rawIpDisabled)
        {
            Counters.Inc(ref _counters.PolicyDropped);
            return;
        }
        if (!_options.IPv6Enabled && destination.AddressFamily == AddressFamily.InterNetworkV6)
        {
            Counters.Inc(ref _counters.PolicyDropped);
            return;
        }
        if (!_isClient && _options.RequireDeclaredSource)
        {
            bool match = false;
            foreach (InnerPrefix prefix in _clientPrefixes)
            {
                if (prefix.Contains(source)) { match = true; break; }
            }
            if (!match)
            {
                Counters.Inc(ref _counters.PolicyDropped);
                return;
            }
        }
        _ready.Add(new RawIpDatagram(source, destination, payload));
    }

    private void ProcessFields(ReadOnlySpan<byte> fieldBytes, DateTime now, byte path)
    {
        var items = new List<FieldItem>();
        if (!FieldCodec.TryReadAll(fieldBytes, items))
        {
            Counters.Inc(ref _counters.MalformedFrames);
            return;
        }
        List<TransportField>? relayFields = null;
        foreach (FieldItem item in items)
        {
            if (item.Tag == FieldTags.Seen)
            {
                var seen = new List<(byte Tag, ushort Version)>();
                if (!FieldCodec.TryParseSeen(item.Value, seen))
                {
                    Counters.Inc(ref _counters.MalformedFrames);
                    continue;
                }
                foreach (var (tag, version) in seen)
                {
                    if (_declarations.TryGetValue(tag, out Declaration? declaration))
                    {
                        if (version >= declaration.Version) declaration.Acked = true;
                    }
                }
                continue;
            }
            if (item.Tag == FieldTags.Report)
            {
                if (FieldCodec.TryParseReport(item.Value, out FieldReport report))
                {
                    bool wasDead = _paths[report.Path].Dead;
                    _paths.NoteReportReceived(report, now);
                    if (_congestion != null)
                    {
                        if (wasDead) _congestion[report.Path].SkipOutage();
                        _congestion[report.Path].OnAck(new CongestionAck(
                            report.Counter, report.Counter & PacketLayer.NumberMask, report.Packets,
                            report.Bytes, report.ReceivedAtMicros, report.HoldMicros), now);
                    }
                    Counters.Inc(ref _counters.PathReportsReceived);
                }
                else
                {
                    Counters.Inc(ref _counters.MalformedFrames);
                }
                continue;
            }
            if (SupportsCapHops && item.Tag is FieldTags.WantHops or FieldTags.Hops)
            {
                (relayFields ??= new List<TransportField>()).Add(new TransportField(item.Tag, item.Value));
                continue;
            }
            if (item.Tag < 0x10) continue;
            if (!FieldCodec.TryGetVersioned(item.Value, out ushort declarationVersion, out _))
            {
                Counters.Inc(ref _counters.MalformedFrames);
                continue;
            }
            _seenToAck.Add((item.Tag, declarationVersion));
            if (_appliedVersions.TryGetValue(item.Tag, out ushort previous) && declarationVersion <= previous) continue;
            switch (item.Tag)
            {
                case FieldTags.Fec:
                    if (FieldCodec.TryParseFec(item.Value, out int redundancy, out int _, out byte flags))
                        ApplyFecDeclaration(redundancy, flags);
                    else
                        Counters.Inc(ref _counters.MalformedFrames);
                    break;
                case FieldTags.Addrs4:
                    ApplyAddressDeclaration(item.Value, AddressFamily.InterNetwork);
                    break;
                case FieldTags.Addrs6:
                    ApplyAddressDeclaration(item.Value, AddressFamily.InterNetworkV6);
                    break;
                case FieldTags.Every:
                    if (FieldCodec.TryParseEvery(item.Value, out uint everyMicros)) _peerEveryMicros = everyMicros;
                    else Counters.Inc(ref _counters.MalformedFrames);
                    break;
                case FieldTags.Carry:
                    if (!_isClient && FieldCodec.TryGetVersioned(item.Value, out _, out ReadOnlySpan<byte> carry) && carry.Length >= 1)
                        _paths.SetAlone((carry[0] & 0x80) != 0);
                    else if (!_isClient) Counters.Inc(ref _counters.MalformedFrames);
                    break;
            }
            _appliedVersions[item.Tag] = declarationVersion;
        }
        if (relayFields != null) _readyFields.Add(new TransportFields(path, relayFields.ToArray()));
        _ = now;
    }

    private void ApplyFecDeclaration(int redundancy, byte flags)
    {
        bool harq = (flags & FieldCodec.FecFlagHarq) != 0;
        _peerHarq = harq;
        if (_fecSender == null) return;
        bool keep = (flags & FieldCodec.FecFlagKeep) != 0;
        bool rest = (flags & FieldCodec.FecFlagRest) != 0;
        bool wide = (flags & (FieldCodec.FecFlagRest | FieldCodec.FecFlagWide)) != 0;
        _fecSender.ApplyPeerFecDeclaration(redundancy, harq, keep, rest, wide);
    }

    /// <summary>Re-declares the peer's asked redundancy under the next declaration version.</summary>
    private void DeclareFec(FecDeclarationUpdate decision)
    {
        _fecVersion++;
        if (_fecVersion == 0) _fecVersion = 1;
        byte[] value = FieldCodec.BuildFecValue(decision.Redundancy, decision.LossPpm, decision.Flags, _fecVersion);
        _declarations[FieldTags.Fec] = new Declaration { Value = value, Version = _fecVersion };
    }

    private void ApplyAddressDeclaration(ReadOnlySpan<byte> value, AddressFamily family)
    {
        var parsed = new List<InnerPrefix>();
        if (!FieldCodec.TryParseAddresses(value, family, parsed))
        {
            Counters.Inc(ref _counters.MalformedFrames);
            return;
        }
        if (_isClient)
        {
            List<InnerPrefix> target = family == AddressFamily.InterNetwork ? _peerV4 : _peerV6;
            target.Clear();
            target.AddRange(parsed);
            return;
        }
        int otherCount = family == AddressFamily.InterNetwork ? _peerV6.Count : _peerV4.Count;
        if (family == AddressFamily.InterNetworkV6 && !_options.IPv6Enabled)
        {
            Counters.Add(ref _counters.PolicyDropped, parsed.Count);
            return;
        }
        if (parsed.Count + otherCount > _options.MaxDeclaredPrefixesPerClient)
        {
            Counters.Add(ref _counters.PolicyDropped, parsed.Count);
            return;
        }
        if (_options.AllowedClientPrefixes != null)
        {
            foreach (InnerPrefix prefix in parsed)
            {
                if (!ListAllows(_options.AllowedClientPrefixes, family, prefix.Address))
                {
                    Counters.Add(ref _counters.PolicyDropped, parsed.Count);
                    return;
                }
            }
        }
        if (_credentialAllowedPrefixes != null)
        {
            foreach (InnerPrefix prefix in parsed)
            {
                if (!ListAllows(_credentialAllowedPrefixes, family, prefix.Address))
                {
                    Counters.Add(ref _counters.PolicyDropped, parsed.Count);
                    return;
                }
            }
        }
        if (_addressReserved != null)
        {
            foreach (InnerPrefix prefix in parsed)
            {
                if (_addressReserved(prefix.Address))
                {
                    Counters.Add(ref _counters.PolicyDropped, parsed.Count);
                    return;
                }
            }
        }
        List<InnerPrefix> accepted = family == AddressFamily.InterNetwork ? _peerV4 : _peerV6;
        accepted.Clear();
        accepted.AddRange(parsed);
        _clientPrefixes.Clear();
        _clientPrefixes.AddRange(_peerV4);
        _clientPrefixes.AddRange(_peerV6);
    }

    private static bool ListAllows(IReadOnlyList<InnerPrefix> candidates, AddressFamily family, IPAddress address)
    {
        foreach (InnerPrefix candidate in candidates)
        {
            if (candidate.Address.AddressFamily == family && candidate.Contains(address)) return true;
        }
        return false;
    }
}
