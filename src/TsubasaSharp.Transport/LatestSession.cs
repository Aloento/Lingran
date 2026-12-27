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
    /// <summary>Repairs among packets (SOURCE/REPAIR, came reports and bounded NACKs); offered only with FEC enabled.</summary>
    public const ulong CapAlong = 1UL << 17;
    /// <summary>v313 CapWaits: with CapStream, a silent initiator's session is kept for a day (day after last heard) instead of two minutes, and KEEPALIVE 2|anew ends a session gracefully.</summary>
    public const ulong CapWaits = 1UL << 18;
    /// <summary>
    /// TsubasaSharp private local CapMesh bit (37): opt-in mesh MAP/VIA frames and held/seen-from fields.
    /// Upstream v313.05 publishes no capability bit for section 10 mesh sessions, so this never travels
    /// unless TransportOptions.MeshEnabled is set; both endpoints must offer it to negotiate.
    /// </summary>
    public const ulong CapMesh = 1UL << 37;
    /// <summary>Stream datagrams travel as outer application DATA/FRAG instead of stream-layer DATAGRAM frames.</summary>
    public const ulong CapDatagramPacket = 1UL << 19;
    /// <summary>v313 CapProbed: reports carry a 128-packet came bitmap for PROBE frames; unsolicited probe rounds discover the path's largest passing wire size.</summary>
    public const ulong CapProbed = 1UL << 21;
    /// <summary>Baseline latest capabilities offered by a raw-IP-only session.</summary>
    public const ulong Offered = CapPq | Cap312;
    public const ulong Required = CapPq | Cap312;
    /// <summary>All latest capabilities this transport knows how to carry.</summary>
    public const ulong Supported = CapPq | CapStream | CapDatagram | CapCarry | CapHops | Cap310 | Cap312 | CapAlong | CapWaits | CapMesh | CapDatagramPacket | CapProbed;

    /// <summary>Capability bits advertised by a latest session configured with these transport options.</summary>
    public static ulong OfferedBy(TransportOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ulong offered = Offered;
        if (options.FecEnabled) offered |= CapAlong;
        if (options.CapHopsEnabled) offered |= CapHops;
        if (options.CapCarryEnabled) offered |= CapCarry;
        if (options.MeshEnabled) offered |= CapMesh;
        if (options.CapProbedEnabled) offered |= CapProbed;
        if (options.StreamLaneEnabled)
        {
            offered |= CapStream;
            if (options.StreamDatagramEnabled) offered |= CapDatagram | CapDatagramPacket;
            if (options.StreamCap310Enabled) offered |= Cap310;
            if (options.CapWaitsEnabled) offered |= CapWaits;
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
/// <summary>Consumes one sealed wire datagram synchronously; the memory is only valid for the duration of the call.</summary>
internal delegate void SessionWireEmitter(int path, ReadOnlyMemory<byte> wire);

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
        public bool AllowFragment { get; init; } = true;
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
    private readonly AlongFecSender? _alongSender;
    private readonly AlongFecReceiver? _alongReceiver;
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
    private readonly List<TransportFields> _readyMeshFields = new();
    private readonly List<TransportMeshFrame> _readyMeshFrames = new();
    private readonly Func<uint, uint, bool>? _carryStreamClassifier;
    private readonly StreamTokens _said = new();
    private readonly StreamTokens _heard = new();
    private readonly SessionPaths _paths = new();
    private readonly ReplayWindow _appReceived = new();
    private readonly HashSet<uint> _recoveredAppSeqs = new();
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
    private byte[]? _frameScratch;
    private byte[]? _wireScratch;
    private SessionWireEmitter? _syncEmit;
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
    private bool _waitingForPeer;
    private bool _waitsExpired;
    private DateTime? _waitUntilUtc;
    private DateTime _waitSinceUtc;
    private bool _sessionOverReceived;
    private bool _peerBeginsAnew;
    private bool _disposed;
    private readonly bool _adoptedEstablished;
    private readonly bool _hybridEstablished;
    private bool _hybridBegun;
    private readonly bool _supportsCapHops;
    private string? _faultReason;
    private readonly bool _pathMtuIpv6;
    private PathMtuShaper _pathMtuShaper = null!;
    private PathMtuProbeResponder _pathMtuResponder = null!;
    private PathMtuCalibrator? _pathMtuCalibrator;
    private PathMtuLossObserver? _pathMtuLoss;
    private DateTime _pathMtuNow;
    private DateTime _pathMtuReplyNow;
    private int _pathMtuReplyPath = -1;
    private ushort _pathMtuShapeVersion;
    private long _pathMtuRequestsSent;
    private long _pathMtuRequestsReceived;
    private long _pathMtuProbesSent;
    private long _pathMtuProbesReceived;
    private long _pathMtuLookNoticesSent;
    private long _pathMtuShapeDeclarations;
    private long _pathMtuShapeApplied;
    private long _pathMtuShapeRejected;
    private long _pathMtuCalibrationApplied;
    private long _pathMtuCalibrationRejected;
    private long _pathMtuLossLooks;
    private readonly ProbedPathTracker _probedTracker = new();
    private readonly int[] _probedVanishedStreak = new int[PacketLayer.MaxPaths];
    private readonly int[] _probedLastVanished = new int[PacketLayer.MaxPaths];
    private int _probedMaxWire;

    public LatestSession(byte[] psk, bool isClient, uint sessionId, byte[] ephC, byte[] ephS, byte[] x25519SharedSecret,
        ulong localCapabilities, ulong peerCapabilities, TransportOptions options, DateTime now, TimeSpan roundTrip,
        IReadOnlyList<InnerPrefix>? credentialAllowedPrefixes = null, Func<IPAddress, bool>? addressReserved = null,
        bool rawIpDisabled = false, TransportNegotiatedSession? negotiatedSession = null, bool ipv6Path = false,
        byte[]? hybridKemSharedSecret = null, byte[]? hybridEncapsulationKey = null, byte[]? hybridCiphertext = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate(requirePsk: false);
        if ((localCapabilities & ~LatestCapabilities.Supported) != 0)
            throw new ArgumentException("local capabilities contain bits outside the supported latest protocol", nameof(localCapabilities));
        ulong shared = localCapabilities & peerCapabilities;
        if ((shared & LatestCapabilities.Required) != LatestCapabilities.Required)
            throw new InvalidOperationException("peer does not offer the required latest capabilities (CapPq and Cap312)");
        bool hybrid = hybridKemSharedSecret is not null || hybridEncapsulationKey is not null || hybridCiphertext is not null;
        if (hybrid)
        {
            if (negotiatedSession != null) throw new ArgumentException("a hybrid in-pieces session cannot also be adopted", nameof(negotiatedSession));
            if (hybridKemSharedSecret is null || hybridEncapsulationKey is null || hybridCiphertext is null)
                throw new ArgumentException("hybrid in-pieces key material is incomplete");
            if (hybridKemSharedSecret.Length != 32 || hybridEncapsulationKey.Length != ProtocolV2.MlKem768EncapsulationKeySize
                || hybridCiphertext.Length != ProtocolV2.MlKem768CiphertextSize)
                throw new ArgumentException("hybrid in-pieces key material has the wrong length");
        }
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
        _pathMtuIpv6 = ipv6Path;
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
        }
        else
        {
            InitialKeyMaterial initial = SessionKeySchedule.DeriveInitial(psk, x25519SharedSecret, ephC, ephS, LatestCapabilities.Version, shared);
            _chain = initial.Chain ?? throw new InvalidOperationException("latest key schedule returned no chain key");
            if (hybrid)
            {
                // PROTOCOL.md 3.7/8.1: the base keys and chain include CapPq, then the hybrid
                // upgrade hashes "tsubasa-hybrid-v1|" || ek || ct. The session starts under the
                // second keys; no phase-0 keys are installed so no handshake-key packet can open.
                UpgradedKeyMaterial upgraded = SessionKeySchedule.DeriveHybridUpgraded(_chain, hybridKemSharedSecret!, hybridEncapsulationKey!, hybridCiphertext!);
                _layer.SetUpgradedKeys(upgraded.ClientToServer, upgraded.ServerToClient);
                _chain = null;
                _hybridEstablished = true;
            }
            else
            {
                _layer.SetInitialKeys(initial.ClientToServer, initial.ServerToClient);
            }
        }
        bool along = options.FecEnabled && (shared & LatestCapabilities.CapAlong) != 0;
        if (along)
        {
            _alongSender = new AlongFecSender();
            _alongReceiver = new AlongFecReceiver();
        }
        // The generation-based FEC and its tuning options remain for peers that have
        // not negotiated CapAlong. A new peer uses only the numbered, in-place code.
        _fecSender = options.FecEnabled && !along ? new FecSender(options.FecGeneration, options.FecRepairs, options.FecFlushInterval, options.HarqEnabled) : null;
        _fecReceiver = options.FecEnabled && !along ? new FecReceiver(options.HarqEnabled) : null;
        if (options.FecEnabled && !along) _adaptiveFec = new AdaptiveFecController(new AdaptiveFecOptions
        {
            MinRedundancy = options.FecMinRepairs,
            ResidualTarget = options.FecResidualTarget,
        }, options.FecGeneration, options.FecFlushInterval, options.HarqEnabled);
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
        InitializePathMtu();
        if (negotiatedSession != null || _hybridEstablished)
        {
            InitializeDeclarations();
            _lastFieldsSent = now - TimeSpan.FromMilliseconds(25);
        }
    }

    public uint SessionId => _layer.SessionId;
    /// <summary>Capabilities agreed by both ends for this session.</summary>
    public ulong NegotiatedCapabilities { get; }
    public bool SupportsStream => (NegotiatedCapabilities & LatestCapabilities.CapStream) != 0;
    public bool SupportsStreamDatagrams => SupportsStream && (NegotiatedCapabilities & LatestCapabilities.CapDatagram) != 0;
    public bool SupportsCap310 => SupportsStream && (NegotiatedCapabilities & LatestCapabilities.Cap310) == LatestCapabilities.Cap310;
    public bool SupportsCapCarry => (NegotiatedCapabilities & LatestCapabilities.CapCarry) != 0;
    public bool SupportsAlong => (NegotiatedCapabilities & LatestCapabilities.CapAlong) != 0;
    public bool SupportsCapDatagramPacket => SupportsStreamDatagrams && (NegotiatedCapabilities & LatestCapabilities.CapDatagramPacket) != 0;
    /// <summary>Whether raw WantHops/Hops fields may be sent and received: a responder announces CapHops, and an initiator may ask a responder that announced it without announcing it itself.</summary>
    public bool SupportsCapHops => _supportsCapHops;
    /// <summary>Whether both ends negotiated the opt-in local CapMesh bit for section 10 control frames and declarations.</summary>
    public bool SupportsMesh => (NegotiatedCapabilities & LatestCapabilities.CapMesh) != 0;
    public bool IsClient => _isClient;
    public bool IsEstablished => _adoptedEstablished || _hybridEstablished || _pq.Done;
    public bool IsClosed => _closed;
    public string? FaultReason => _faultReason;
    /// <summary>Rest lifecycle without wire signaling. Resting stops timers, sends and packet acceptance until a caller rebinds a fresh authenticated carrier.</summary>
    public TransportRestState RestState { get; private set; } = TransportRestState.Active;
    public bool IsResting => RestState == TransportRestState.Resting;
    /// <summary>True once the retention deadline expired and closed the session locally.</summary>
    public bool RestExpired => _restExpired;
    public DateTime? RestSinceUtc { get; private set; }
    public DateTime? RestUntilUtc { get; private set; }
    /// <summary>CapWaits is negotiated for this session (still meaningful only together with CapStream).</summary>
    public bool SupportsCapWaits => (NegotiatedCapabilities & LatestCapabilities.CapWaits) != 0;
    /// <summary>Both ends accepted CapProbed: reports carry probe came bitmaps and unsolicited rounds are enabled.</summary>
    public bool SupportsCapProbed => (NegotiatedCapabilities & LatestCapabilities.CapProbed) != 0;
    /// <summary>Both CapWaits and CapStream are negotiated, so silence enters the day-long wait instead of the old idle fault.</summary>
    public bool WaitsForSilentPeer => SupportsCapWaits && SupportsStream;
    /// <summary>True while an idle session is kept silently for the sleeping peer (no sends, authenticated packets resume it).</summary>
    public bool IsWaitingForPeer => _waitingForPeer;
    /// <summary>When the silent wait started (the idle timeout elapsed), or default when active.</summary>
    public DateTime WaitSinceUtc => _waitSinceUtc;
    /// <summary>End of the silent wait, one WaitsRetention after the peer was last heard; null when active.</summary>
    public DateTime? WaitUntilUtc => _waitUntilUtc;
    /// <summary>True once the silent wait ended the session because the peer stayed away too long.</summary>
    public bool WaitsExpired => _waitsExpired;
    /// <summary>Last authenticated packet from the peer; the silent wait is measured from here.</summary>
    public DateTime LastHeardUtc => _lastReceiveAt;
    /// <summary>Peer sent KEEPALIVE 2|anew after CapWaits was negotiated; no more packets are sent on this session.</summary>
    public bool SessionOverReceived => _sessionOverReceived;
    /// <summary>Peer's session-over byte was 1: ask the same server again rather than another.</summary>
    public bool PeerBeginsAnew => _peerBeginsAnew;
    /// <summary>The authenticated path of the most recent datagram, or null when it was rejected or not opened.</summary>
    public byte? LastOpenedPath { get; private set; }
    public TransportOptions Options => _options;

    /// <summary>Adaptive drop-window, probe and path-MTU state for this session at the time of reading.</summary>
    public TransportPathMtuStatistics PathMtuStatistics
    {
        get
        {
            PathMtuCalibrator? calibrator = _pathMtuCalibrator;
            PathMtuShaper shaper = _pathMtuShaper;
            PathMtuWindow window = shaper.Window;
            return new TransportPathMtuStatistics
            {
                Enabled = calibrator != null,
                DiscoveryEnabled = calibrator?.Settings.DiscoverMtu ?? _options.PathMtuDiscoveryEnabled,
                Ipv6Path = _pathMtuIpv6,
                Phase = calibrator?.Phase.ToString() ?? "Disabled",
                Found = calibrator?.Found ?? false,
                WindowActive = window.IsActive,
                WindowLow = window.Lo,
                WindowHigh = window.Hi,
                ConfiguredMaxWire = _options.MaxWireDatagram,
                MaxWire = shaper.MaxWire,
                EffectiveMaxWire = shaper.EffectiveMaxWire,
                FecReserve = shaper.FecReserve,
                SizingPolicy = shaper.Current.Policy,
                CompletedRuns = calibrator?.CompletedRuns ?? 0,
                NextDueUtc = calibrator?.NextDue is TimeSpan due ? _epoch + due : null,
                LastSendFailure = calibrator?.LastSendFailure?.Message,
                ProbeRequestsSent = _pathMtuRequestsSent,
                ProbeRequestsReceived = _pathMtuRequestsReceived,
                ProbesSent = _pathMtuProbesSent,
                ProbesReceived = _pathMtuProbesReceived,
                LookNoticesSent = _pathMtuLookNoticesSent,
                ShapeDeclarationsSent = _pathMtuShapeDeclarations,
                ShapeApplied = _pathMtuShapeApplied,
                ShapeRejected = _pathMtuShapeRejected,
                CalibrationApplied = _pathMtuCalibrationApplied,
                CalibrationRejected = _pathMtuCalibrationRejected,
                LossLooks = _pathMtuLossLooks,
            };
        }
    }

    /// <summary>Adopts the phase-one keys agreed by a wire-compatible external handshake; no plain handshake or phase-0 exchange runs.</summary>
    public static LatestSession Adopt(TransportNegotiatedSession negotiatedSession, TransportOptions options, DateTime now, TimeSpan roundTrip,
        IReadOnlyList<InnerPrefix>? credentialAllowedPrefixes = null, Func<IPAddress, bool>? addressReserved = null, bool rawIpDisabled = false, bool ipv6Path = false)
    {
        ArgumentNullException.ThrowIfNull(negotiatedSession);
        ArgumentNullException.ThrowIfNull(options);
        negotiatedSession.ValidateFor(options, negotiatedSession.IsClient);
        ulong caps = negotiatedSession.NegotiatedCapabilities;
        return new LatestSession(Array.Empty<byte>(), negotiatedSession.IsClient, negotiatedSession.SessionId,
            Array.Empty<byte>(), Array.Empty<byte>(), Array.Empty<byte>(), caps, caps, options, now, roundTrip,
            credentialAllowedPrefixes, addressReserved, rawIpDisabled, negotiatedSession, ipv6Path);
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
            if (_closed || _adoptedEstablished || !_pq.IsInitiator || _pq.Begun || _hybridBegun) return sink;
            if (_hybridEstablished)
            {
                // The first packet confirms the responder's in-pieces handshake state. It is
                // already under the phase-1 keys with the key-phase bit set; no KEM frame crosses.
                _hybridBegun = true;
                SendPhase1Frame(FrameCodec.BuildNone(), now);
                return sink;
            }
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
            ExpireWaitIfDue(now);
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
        if (_waitingForPeer)
        {
            // An authenticated packet from the peer wakes the same session: keys, sequence numbers,
            // paths and every stream opened on it carry on without a handshake.
            _waitingForPeer = false;
            _waitUntilUtc = null;
        }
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
        => SendRawIpCore(rawIp, now, emit: null);

    /// <summary>Sends one raw datagram and hands each sealed wire to <paramref name="emit"/> before returning, without retaining wire arrays.</summary>
    internal List<byte[]> SendRawIp(ReadOnlySpan<byte> rawIp, DateTime now, SessionWireEmitter emit)
    {
        ArgumentNullException.ThrowIfNull(emit);
        return SendRawIpCore(rawIp, now, emit);
    }

    private List<byte[]> SendRawIpCore(ReadOnlySpan<byte> rawIp, DateTime now, SessionWireEmitter? emit)
    {
        var sink = new List<byte[]>();
        bool inline = emit is not null && _congestionQueue == null;
        _sink = inline ? null : sink;
        _sinkActive = !inline;
        _syncEmit = inline ? emit : null;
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
            _syncEmit = null;
            SyncDeferredCounters();
        }
    }

    /// <summary>Sends one opaque non-IP payload on the forced active path using DATA/FRAG, FEC, HARQ and reorder.</summary>
    public List<byte[]> SendPayload(byte[] payload, byte path, DateTime now)
        => SendPayload(payload, path, now, allowFragment: true);

    /// <summary>Sends an opaque app payload, optionally dropping it when it would need FRAG frames.</summary>
    public List<byte[]> SendPayload(byte[] payload, byte path, DateTime now, bool allowFragment)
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
                EnqueueCongestion((byte[])payload.Clone(), path, now, allowFragment);
                PumpCongestionQueue(now);
            }
            else SendAppCore(payload, now, path, allowFragment);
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
        int budget = _pathMtuShaper.EffectiveMaxWire - _layer.CurrentOverhead - PendingFieldsSize() - header;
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
            if (_congestion == null) _pathMtuLoss?.OnSend(path, CongestionCounter(path, number), wire.Length);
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

    /// <summary>Sends one complete MAP or VIA control frame on the forced active path. Requires negotiated CapMesh.</summary>
    public List<byte[]> SendMeshFrame(byte[] frame, byte path, DateTime now)
    {
        ArgumentNullException.ThrowIfNull(frame);
        var sink = new List<byte[]>();
        _sink = sink;
        _sinkActive = true;
        try
        {
            EnsureEstablishedForSend();
            if (!SupportsMesh) throw new NotSupportedException("CapMesh was not negotiated by both endpoints");
            if (frame.Length == 0 || (frame[0] & 0xC0) != 0 || (frame[0] != FrameTypes.Map && frame[0] != FrameTypes.Via))
                throw new ArgumentException("a mesh control frame starts with bare MAP (0x11) or VIA (0x12)", nameof(frame));
            EnsureActivePath(path);
            int max = _pathMtuShaper.EffectiveMaxWire - _layer.CurrentOverhead - PendingFieldsSize();
            if (frame.Length > max)
                throw new ArgumentException("mesh control frame of " + frame.Length + " bytes does not fit one latest datagram (maximum " + Math.Max(0, max) + ")", nameof(frame));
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

    /// <summary>Sends mesh-only Held/SeenFrom declarations in an authenticated field trailer. Requires negotiated CapMesh.</summary>
    public List<byte[]> SendMeshFields(IReadOnlyList<TransportField> fields, byte path, DateTime now)
    {
        byte[] fieldBytes = MeshFieldCodec.Encode(fields);
        var sink = new List<byte[]>();
        _sink = sink;
        _sinkActive = true;
        try
        {
            EnsureEstablishedForSend();
            if (!SupportsMesh) throw new NotSupportedException("CapMesh was not negotiated by both endpoints");
            EnsureActivePath(path);
            byte[] joined = FrameCodec.JoinFields(FrameCodec.BuildNone(), fieldBytes);
            ulong number = _layer.NextSendNumber(1, path);
            byte[] wire = _layer.Seal(1, joined, path);
            _congestion?[path]?.OnSend(CongestionCounter(path, number), wire.Length, now, filler: true);
            if (_congestion == null) _pathMtuLoss?.OnSend(path, CongestionCounter(path, number), wire.Length);
            Counters.Inc(ref _counters.DatagramsSent);
            Counters.Add(ref _counters.BytesSent, wire.Length);
            _paths.NoteSent((byte)path, number, wire.Length, now, rotate: false);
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

    private void SendAppCore(ReadOnlySpan<byte> data, DateTime now, int path, bool allowFragment = true)
    {
        PathMtuSizingParams shape = _pathMtuShaper.Current;
        int reserve = _pathMtuShaper.FecReserve;
        int pending = PendingFieldsSize();
        PathMtuSizingParams plan = shape with { Overhead = shape.Overhead + pending, MaxWire = shape.MaxWire - reserve };
        try
        {
            plan.Validate();
        }
        catch (ArgumentException)
        {
            // A large unacknowledged declaration must not make the payload unsendable:
            // plan without fields; AttachFields drops them if they no longer fit.
            plan = shape with { MaxWire = shape.MaxWire - reserve };
            try { plan.Validate(); }
            catch (ArgumentException)
            {
                throw new InvalidOperationException("MaxWireDatagram is too small for latest frame headers");
            }
        }
        bool shortHeaders = _layer.ShortHeaders;
        IReadOnlyList<PathMtuChunk> chunks;
        bool shortForm = false;
        if (shortHeaders && _alongSender == null)
        {
            chunks = plan.Plan(data.Length);
            if (chunks.Count != 1 || chunks[0].Frag || chunks[0].PadTo == FrameTypes.ShortDataHeaderSize + data.Length)
            {
                shortForm = true;
            }
            else
            {
                // Short DATA has no padding; a single in-window datagram needs the long form.
                plan = plan with { DataHeader = FrameTypes.DataHeaderSize };
                chunks = plan.Plan(data.Length);
            }
        }
        else
        {
            chunks = plan.Plan(data.Length);
        }
        if (!allowFragment && (chunks.Count != 1 || chunks[0].Frag))
        {
            // A QUIC-bearing datagram (bit 6 of its UDP payload) is lost instead of
            // fragmented, which is how its sender learns the usable packet size.
            Counters.Inc(ref _counters.PolicyDropped);
            return;
        }
        uint seq = _nextSeq++;
        if (chunks.Count == 1 && !chunks[0].Frag)
        {
            PathMtuChunk chunk = chunks[0];
            Counters.Inc(ref _counters.DataFramesSent);
            if (_fecSender != null || _alongSender != null)
            {
                byte[] inner = shortForm
                    ? FrameCodec.BuildData(seq, data, shortForm: true)
                    : FrameCodec.BuildData(seq, data, shortForm: false, padTo: chunk.PadTo);
                SendDataBearing(inner, now, path);
            }
            else
            {
                byte[] scratch = FrameScratch(shortForm ? FrameTypes.ShortDataHeaderSize + data.Length : Math.Max(FrameTypes.DataHeaderSize + data.Length, chunk.PadTo));
                int frameLength = shortForm
                    ? FrameCodec.WriteData(scratch, seq, data, shortForm: true)
                    : FrameCodec.WriteData(scratch, seq, data, shortForm: false, padTo: chunk.PadTo);
                SendPhase1Frame(scratch.AsSpan(0, frameLength), now, path);
            }
            return;
        }
        ushort messageId = _nextMsgId++;
        int total = data.Length;
        for (int i = 0; i < chunks.Count; i++)
        {
            PathMtuChunk chunk = chunks[i];
            if (!chunk.Frag) throw new InvalidOperationException("a multi-chunk plan must use FRAG frames");
            // The first frame carries the pending declaration acknowledgements. Later
            // chunks of the same message see a smaller pending block; keep their padded
            // wire size on the planned target instead of letting them slip into the
            // drop window.
            int pendingNow = PendingFieldsSize();
            int padTo = chunk.PadTo + Math.Max(0, pending - pendingNow);
            byte[] inner = FrameCodec.BuildFrag(messageId, seq, chunk.Off, total, data.Slice(chunk.Off, chunk.Len), padTo: padTo);
            Counters.Inc(ref _counters.FragFramesSent);
            if (_fecSender != null || _alongSender != null) SendDataBearing(inner, now, path);
            else SendPhase1Frame(inner, now, path);
        }
    }

    private void SendDataBearing(byte[] innerLongFrame, DateTime now, int path = -1)
    {
        AlongFecSender? along = _alongSender;
        if (along != null)
        {
            List<AlongRepairItem> alongRepairs = along.AddSource(innerLongFrame, now, out uint sourceNumber);
            Counters.Inc(ref _counters.FecSourcesSent);
            SendPhase1Frame(FrameCodec.BuildSource(sourceNumber, innerLongFrame), now, path);
            SendAlongRepairs(alongRepairs, now, path);
            return;
        }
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
            // The peer said its path earned Rest: a little traffic goes as plain DATA
            // without the FEC source header. Repad that smaller wire out of the window.
            SendPhase1Frame(FitPlainFecFrame(innerLongFrame), now, path);
            return;
        }
        int sealedCount = sender.NextGeneration - before;
        if (sealedCount > 0) Counters.Add(ref _counters.FecFlushes, sealedCount);
        bool shortForm = _layer.ShortHeaders;
        byte[] scratch = FrameScratch((shortForm ? FrameTypes.ShortFecDataHeaderSize : FrameTypes.FecDataHeaderSize) + innerLongFrame.Length);
        int frameLength = FrameCodec.WriteFecData(scratch, generation, index, innerLongFrame, shortForm);
        Counters.Inc(ref _counters.FecSourcesSent);
        SendPhase1Frame(scratch.AsSpan(0, frameLength), now, path);
        SendRepairs(repairs, now, path);
    }

    private byte[] FitPlainFecFrame(byte[] frame)
    {
        PathMtuSizingParams shape = _pathMtuShaper.Current;
        PathMtuWindow window = shape.Window;
        if (!window.IsActive) return frame;
        int wire = _layer.CurrentOverhead + PendingFieldsSize() + frame.Length;
        if (!window.Contains(wire)) return frame;
        int target = window.Hi + 1;
        if (target > shape.MaxWire || target <= wire) return frame;
        byte[] padded = new byte[frame.Length + (target - wire)];
        frame.CopyTo(padded, 0);
        return padded;
    }

    private void SendRepairs(List<FecRepairItem> items, DateTime now, int path = -1)
    {
        foreach (FecRepairItem item in items)
        {
            int outer = _layer.CurrentOverhead + PendingFieldsSize();
            int rawMax = _pathMtuShaper.MaxWire;
            PathMtuWindow window = _pathMtuShaper.Window;
            bool shortForm = _layer.ShortHeaders && item.Ordinal >= 0 && item.Ordinal <= byte.MaxValue;
            int padTo = 0;
            if (shortForm)
            {
                // A short repair has no padding. Use it only when its exact size
                // is legal and outside the window; otherwise pad the long form.
                var shortParams = new PathMtuSizingParams(outer, FrameTypes.ShortFecRepairHeaderSize,
                    FrameTypes.FecRepairHeaderSize, rawMax, window, PathMtuPolicy.PadUp);
                IReadOnlyList<PathMtuChunk>? plan = null;
                try { plan = shortParams.Plan(item.Coded.Length); }
                catch (ArgumentException) { }
                catch (InvalidOperationException) { }
                if (plan != null && plan.Count == 1 && !plan[0].Frag &&
                    plan[0].PadTo == FrameTypes.ShortFecRepairHeaderSize + item.Coded.Length)
                {
                    byte[] shortScratch = FrameScratch(FrameTypes.ShortFecRepairHeaderSize + item.Coded.Length);
                    int shortLength = FrameCodec.WriteFecRepair(shortScratch, item.Generation, item.K, item.Ordinal, item.Seed, item.Coded, shortForm: true);
                    Counters.Inc(ref _counters.FecRepairsSent);
                    SendPhase1Frame(shortScratch.AsSpan(0, shortLength), now, path);
                    continue;
                }
            }
            try
            {
                var longParams = new PathMtuSizingParams(outer, FrameTypes.FecRepairHeaderSize,
                    FrameTypes.FecRepairHeaderSize, rawMax, window, PathMtuPolicy.PadUp);
                IReadOnlyList<PathMtuChunk> plan = longParams.Plan(item.Coded.Length);
                if (plan.Count == 1 && !plan[0].Frag) padTo = plan[0].PadTo;
            }
            catch (ArgumentException) { }
            catch (InvalidOperationException) { }
            byte[] repairScratch = FrameScratch(Math.Max(FrameTypes.FecRepairHeaderSize + item.Coded.Length, padTo));
            int frameLength = FrameCodec.WriteFecRepair(repairScratch, item.Generation, item.K, item.Ordinal, item.Seed, item.Coded, shortForm: false, padTo: padTo);
            Counters.Inc(ref _counters.FecRepairsSent);
            SendPhase1Frame(repairScratch.AsSpan(0, frameLength), now, path);
        }
    }

    /// <summary>Sends CapAlong REPAIR frames after their numbered sources, outside the path's forbidden size window.</summary>
    private void SendAlongRepairs(List<AlongRepairItem> items, DateTime now, int path = -1)
    {
        foreach (AlongRepairItem item in items)
        {
            int outer = _layer.CurrentOverhead + PendingFieldsSize();
            int rawMax = _pathMtuShaper.MaxWire;
            PathMtuWindow window = _pathMtuShaper.Window;
            int padTo = 0;
            try
            {
                var parameters = new PathMtuSizingParams(outer, FrameTypes.RepairHeaderSize,
                    FrameTypes.RepairHeaderSize, rawMax, window, PathMtuPolicy.PadUp);
                IReadOnlyList<PathMtuChunk> plan = parameters.Plan(item.Coded.Length);
                if (plan.Count == 1 && !plan[0].Frag) padTo = plan[0].PadTo;
            }
            catch (ArgumentException) { }
            catch (InvalidOperationException) { }
            byte[] frame = FrameCodec.BuildRepair(item.Last, item.How, item.Coded, padTo);
            if (frame.Length > rawMax - outer) continue;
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
            ExpireWaitIfDue(now);
            if (_closed) return sink;
            if (_waitingForPeer) return sink;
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
            if (now - _lastReceiveAt > _options.SessionIdleTimeout)
            {
                if (WaitsForSilentPeer) BeginWaitingForPeer(now);
                else Fault("session idle timeout");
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
            if (_alongSender != null) _alongSender.Tick(now);
            if (_alongReceiver != null)
            {
                List<AlongNackEntry> alongNacks = _alongReceiver.Tick(now, _rtt);
                for (int i = 0; i < alongNacks.Count; i += 32)
                {
                    int count = Math.Min(32, alongNacks.Count - i);
                    byte[] frame = FrameCodec.BuildAlongNack(CollectionsMarshal.AsSpan(alongNacks.GetRange(i, count)));
                    Counters.Add(ref _counters.NacksSent, count);
                    SendPhase1Frame(frame, now);
                }
            }
            if (_reorder != null) _reorder.Release(now - _epoch, EmitAfterReorder);
            _pathMtuNow = now;
            _pathMtuCalibrator?.Tick(now - _epoch);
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

    public int ReadyMeshFieldsCount => _readyMeshFields.Count;

    public int ReadyMeshFramesCount => _readyMeshFrames.Count;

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

    public List<TransportFields> TakeReadyMeshFields()
    {
        var result = new List<TransportFields>(_readyMeshFields);
        _readyMeshFields.Clear();
        return result;
    }

    public List<TransportMeshFrame> TakeReadyMeshFrames()
    {
        var result = new List<TransportMeshFrame>(_readyMeshFrames);
        _readyMeshFrames.Clear();
        return result;
    }

    public TransportCounters Statistics()
    {
        SyncDeferredCounters();
        return _counters.Snapshot() with { PeerApplicationDatagramsSent = _peerSent };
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
                    Knee = view.Rate.Knee,
                    Congested = view.Rate.Congested,
                    Filled = view.Rate.Filled,
                    Queues = view.Rate.Queues,
                    ProbeSkipped = view.Rate.SkipProbe,
                    GainCycles = view.Rate.Cycles,
                    FruitlessCycles = view.Rate.FruitlessCycles,
                    LossRounds = view.Rate.LossRounds,
                    LeastRtt = view.Rate.LeastRtt,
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

    /// <summary>Enters the CapWaits silent wait after SessionIdleTimeout without a peer packet, retaining the session until WaitsRetention after the last authenticated packet.</summary>
    private void BeginWaitingForPeer(DateTime now)
    {
        _waitingForPeer = true;
        _waitSinceUtc = now;
        _waitUntilUtc = _lastReceiveAt + _options.WaitsRetention;
        ClearCongestionQueue();
        if (now >= _waitUntilUtc.Value) ExpireWaitIfDue(now);
    }

    private void ExpireWaitIfDue(DateTime now)
    {
        if (!_waitingForPeer || _waitUntilUtc is not DateTime until || now < until) return;
        _waitingForPeer = false;
        _waitsExpired = true;
        _closed = true;
        _faultReason = "session wait retention expired";
        ClearCongestionQueue();
    }

    /// <summary>
    /// Sends KEEPALIVE 2|anew on every active path and closes this session without further sends
    /// (PROTOCOL.md 5.6). The caller delivers the returned wires before releasing the session.
    /// </summary>
    internal List<byte[]> EndSessionWithNotice(bool beginAnew, DateTime now)
    {
        var sink = new List<byte[]>();
        _sink = sink;
        _sinkActive = true;
        try
        {
            if (_closed || IsResting || !IsEstablished) return sink;
            _waitingForPeer = false;
            _waitUntilUtc = null;
            byte[] frame = FrameCodec.BuildKeepaliveSessionOver(beginAnew);
            foreach (byte path in GetActivePaths())
            {
                Counters.Inc(ref _counters.KeepalivesSent);
                SendPhase1Frame(frame, now, path);
            }
            _closed = true;
            _faultReason = beginAnew ? "session ended by server; begins anew" : "session ended by peer; choose another";
            ClearCongestionQueue();
            return sink;
        }
        finally
        {
            _sink = null;
            _sinkActive = false;
            SyncDeferredCounters();
        }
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
        _readyMeshFields.Clear();
        _readyMeshFrames.Clear();
        _fragments.Clear();
    }

    private static ulong CongestionCounter(int path, ulong number) =>
        (1UL << 63) | ((ulong)(byte)path << 56) | (number & PacketLayer.NumberMask);

    private static bool IsCongestionCarryingFrame(int type) => type is
        FrameTypes.Data or FrameTypes.Frag or FrameTypes.FecData or FrameTypes.FecRepair or
        FrameTypes.Stream or FrameTypes.ShortStream or FrameTypes.ShortData or
        FrameTypes.ShortFecData or FrameTypes.ShortFecRepair or FrameTypes.Source or FrameTypes.Repair;

    private void EnqueueCongestion(byte[] payload, int path, DateTime now, bool allowFragment = true)
    {
        if (_congestionQueue == null) return;
        if (_congestionQueue.Count >= _options.CongestionQueueMaxDatagrams ||
            _congestionQueuedBytes + payload.Length > _options.CongestionQueueMaxBytes)
        {
            Counters.Inc(ref _counters.CongestionQueueDropped);
            return;
        }
        _congestionQueue.Enqueue(new CongestionQueuedApp { Payload = payload, Path = path, AllowFragment = allowFragment });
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
            SendAppCore(item.Payload, now, chosenPath, item.AllowFragment);
            int wireBytes = 0;
            for (int i = before; i < _sink.Count; i++) wireBytes += _sink[i].Length;
            int extra = wireBytes - item.Payload.Length;
            if (extra > 0) _congestionPacer.Spend(extra);
            DequeueCongestion();
        }
    }

    private void InitializePathMtu()
    {
        bool shortHeaders = _layer.ShortHeaders;
        int outer = _layer.CurrentOverhead;
        int effectiveMax = PathMtuWire.MaxWireForFamily(_options.MaxWireDatagram, _pathMtuIpv6);
        bool along = _alongSender != null;
        bool fec = _fecSender != null;
        int fecHeader = along ? FrameTypes.SourceHeaderSize
            : fec ? (shortHeaders ? FrameTypes.ShortFecDataHeaderSize : FrameTypes.FecDataHeaderSize) : 0;
        int reserve = along ? FrameTypes.RepairHeaderSize - FrameTypes.SourceHeaderSize + 2 : fec
            ? (shortHeaders
                ? FrameTypes.ShortFecRepairHeaderSize - FrameTypes.ShortFecDataHeaderSize + 2
                : FrameTypes.FecRepairHeaderSize - FrameTypes.FecDataHeaderSize + 2)
            : 0;
        PathMtuWindow configuredWindow = _options.PathMtuWindowLow is { } low && _options.PathMtuWindowHigh is { } high
            ? new PathMtuWindow(low, high) : default;
        var configured = new PathMtuSizingParams(
            outer + fecHeader,
            shortHeaders && !along ? FrameTypes.ShortDataHeaderSize : FrameTypes.DataHeaderSize,
            FrameTypes.FragHeaderSize,
            effectiveMax,
            configuredWindow,
            _options.SizingPolicy);
        _pathMtuShaper = new PathMtuShaper(configured, reserve);
        _pathMtuLoss = _congestion == null ? new PathMtuLossObserver() : null;
        _pathMtuResponder = new PathMtuProbeResponder(
            plaintext => SendPathMtuProbePlain(plaintext, _pathMtuReplyNow, _pathMtuReplyPath),
            outer,
            PathMtuProbeResponder.DefaultMaxProbesPerRequest);
        if (_isClient && _options.PathMtuCalibrationEnabled)
        {
            _pathMtuCalibrator = new PathMtuCalibrator(
                new PathMtuCalibrationSettings
                {
                    MaxWire = effectiveMax,
                    DiscoverMtu = _options.PathMtuDiscoveryEnabled,
                    Watched = null,
                },
                SendPathMtuProbeRequest,
                ApplyPathMtuCalibration);
        }
    }

    private void ApplyPathMtuCalibration(PathMtuCalibrationResult result)
    {
        // A configured LO-HI window is a pin: calibration may still discover a path MTU but
        // must not replace the operator's selected drop window.
        PathMtuWindow window = _options.PathMtuWindowLow is { } low && _options.PathMtuWindowHigh is { } high
            ? new PathMtuWindow(low, high) : result.Window;
        if (TryApplyShaper(window, result.MaxWire))
        {
            _pathMtuCalibrationApplied++;
            DeclarePathMtuShape();
        }
        else
        {
            _pathMtuCalibrationRejected++;
        }
    }

    private void DeclarePathMtuShape()
    {
        _pathMtuShapeVersion++;
        if (_pathMtuShapeVersion == 0) _pathMtuShapeVersion = 1;
        byte[] value = PathMtuFields.BuildShapeValue(_pathMtuShaper.Window, _pathMtuShaper.MaxWire, _pathMtuShapeVersion);
        _declarations[PathMtuFields.ShapeTag] = new Declaration { Value = value, Version = _pathMtuShapeVersion };
        _pathMtuShapeDeclarations++;
        _lastFieldsSent = DateTime.MinValue;
    }

    private void SendPathMtuProbeRequest(uint generation, PathMtuProbeSpec[] specs)
    {
        _pathMtuRequestsSent++;
        SendPhase1Frame(PathMtuProbeCodec.BuildRequest(generation, specs), _pathMtuNow);
    }

    private void RespondPathMtuRequest(PathMtuProbeRequest request, DateTime now, byte path)
    {
        _pathMtuReplyNow = now;
        _pathMtuReplyPath = path;
        try
        {
            int emitted = _pathMtuResponder.Respond(request);
            _pathMtuProbesSent += emitted;
        }
        finally
        {
            _pathMtuReplyPath = -1;
        }
    }

    private void SendPathMtuLookNotices(DateTime now, byte path)
    {
        _pathMtuReplyNow = now;
        _pathMtuReplyPath = path;
        try
        {
            int emitted = _pathMtuResponder.SendLookNotice();
            _pathMtuLookNoticesSent += emitted;
        }
        finally
        {
            _pathMtuReplyPath = -1;
        }
    }

    private void SendPathMtuProbePlain(byte[] plaintext, DateTime now, int path)
    {
        if (!_sinkActive) return;
        int chosen = path;
        if (chosen < 0)
        {
            if (!_paths.AnyEnabled) return;
            chosen = _paths.Pick(now);
        }
        if (chosen < 0 || chosen >= PacketLayer.MaxPaths) return;
        ulong number = _layer.NextSendNumber(1, chosen);
        byte[] wire = _layer.Seal(1, plaintext, chosen);
        if (PathMtuProbeCodec.TryParseProbe(plaintext, out PathMtuProbeFrame? sentProbe) && sentProbe != null)
            _probedTracker.RecordProbe(chosen, CongestionCounter(chosen, number), wire.Length, sentProbe.Value.Generation);
        _congestion?[chosen]?.OnSend(CongestionCounter(chosen, number), wire.Length, now, filler: true);
        if (_congestion == null) _pathMtuLoss?.OnSend(chosen, CongestionCounter(chosen, number), wire.Length);
        Counters.Inc(ref _counters.DatagramsSent);
        Counters.Add(ref _counters.BytesSent, wire.Length);
        _pathMtuProbesSent++;
        AddWire(wire);
        _lastSendAt = now;
    }

    private void OnPathMtuVanished(DateTime now, byte path, int vanishedLength)
    {
        if (SupportsCapProbed)
        {
            TryStartProbedRound(now, path, vanishedLength);
        }
        else if ((uint)path < PacketLayer.MaxPaths && vanishedLength > 0)
        {
            if (_probedLastVanished[path] == vanishedLength) _probedVanishedStreak[path]++;
            else { _probedLastVanished[path] = vanishedLength; _probedVanishedStreak[path] = 1; }
            if (_probedVanishedStreak[path] >= 3)
            {
                int target = Math.Min(_pathMtuShaper.MaxWire, 1220);
                if (target > 0) ApplyProbedMaxWire(target);
            }
        }
        if (_isClient)
        {
            if (_pathMtuCalibrator != null)
            {
                _pathMtuLossLooks++;
                _pathMtuCalibrator.Look();
            }
        }
        else
        {
            SendPathMtuLookNotices(now, path);
        }
    }

    /// <summary>Starts one CapProbed unsolicited round of eight sizes and sends its probes on the reported path.</summary>
    private void TryStartProbedRound(DateTime now, byte path, int longestWire)
    {
        if (!SupportsCapProbed || path >= PacketLayer.MaxPaths || !_sinkActive) return;
        if (longestWire <= 0) longestWire = _pathMtuShaper.MaxWire;
        longestWire = Math.Min(longestWire, _pathMtuShaper.MaxWire);
        if (!_probedTracker.TryBeginRound(path, longestWire, now, out IReadOnlyList<int> sizes)) return;
        var frames = new List<byte[]>(sizes.Count);
        foreach (int size in sizes)
        {
            if (PathMtuProbeCodec.TryBuildProbeForWire(ProbedPathTracker.UnsolicitedRound, size, _layer.CurrentOverhead, out byte[] frame))
                frames.Add(frame);
        }
        if (frames.Count == 0) return;
        frames[^1][0] |= (byte)FrameTypes.FlagWant;
        foreach (byte[] frame in frames) SendPathMtuProbePlain(frame, now, path);
    }

    /// <summary>Applies a probe-discovered ceiling and asks the peer to honour it as our sizes largest.</summary>
    private void ApplyProbedMaxWire(int maxWire)
    {
        maxWire = Math.Min(maxWire, _pathMtuShaper.MaxWire);
        if (maxWire < 1) return;
        _probedMaxWire = _probedMaxWire == 0 ? maxWire : Math.Min(_probedMaxWire, maxWire);
        if (_probedMaxWire >= _pathMtuShaper.MaxWire) return;
        if (_pathMtuShaper.TryApply(_pathMtuShaper.Window, _probedMaxWire)) DeclarePathMtuShape();
    }

    private bool TryApplyShaper(PathMtuWindow window, int maxWire)
    {
        if (_probedMaxWire > 0 && (maxWire == 0 || maxWire > _probedMaxWire)) maxWire = _probedMaxWire;
        return _pathMtuShaper.TryApply(window, maxWire);
    }

    private byte[] FrameScratch(int minimum)
    {
        byte[]? scratch = _frameScratch;
        if (scratch == null || scratch.Length < minimum)
        {
            scratch = new byte[Math.Max(minimum, _options.MaxWireDatagram + 64)];
            _frameScratch = scratch;
        }
        return scratch;
    }

    // Transient frames may live in the session scratch buffer: AttachFields and Seal copy them before returning.
    private void SendPhase1Frame(ReadOnlySpan<byte> frame, DateTime now, int path = -1, bool wantsReport = false)
    {
        if (_waitingForPeer)
        {
            // Application-driven traffic wakes a wait; timers never reach here while waiting
            // because Tick returns before keepalives, probes and retransmissions.
            _waitingForPeer = false;
            _waitUntilUtc = null;
        }
        SessionWireEmitter? syncEmit = _syncEmit;
        if (!_sinkActive && syncEmit == null) throw new InvalidOperationException("no outgoing sink is active");
        bool autoPath = path < 0;
        if (autoPath && !_paths.AnyEnabled) throw new InvalidOperationException("latest session has no enabled path");
        int chosenPath = autoPath ? _paths.Pick(now) : path;
        if (chosenPath is < 0 or >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path));
        byte[]? withFields = null;
        byte firstType;
        if (!wantsReport && _seenToAck.Count == 0 && !HasUnackedDeclarations())
        {
            firstType = frame[0];
        }
        else
        {
            withFields = AttachFields(frame.ToArray(), now, wantsReport);
            firstType = withFields[0];
        }
        ulong number = _layer.NextSendNumber(1, chosenPath);
        ReadOnlySpan<byte> plaintext = withFields is null ? frame : withFields;
        byte[]? wire = null;
        byte[]? scratch = null;
        int wireLength;
        if (syncEmit != null)
        {
            int needed = plaintext.Length + _layer.CurrentOverhead;
            scratch = _wireScratch;
            if (scratch == null || scratch.Length < needed)
            {
                scratch = new byte[Math.Max(needed, _options.MaxWireDatagram + 64)];
                _wireScratch = scratch;
            }
            wireLength = _layer.SealInto(1, plaintext, scratch, chosenPath);
        }
        else
        {
            wire = _layer.Seal(1, plaintext, chosenPath);
            wireLength = wire.Length;
        }
        _congestion?[chosenPath]?.OnSend(CongestionCounter(chosenPath, number), wireLength, now,
            filler: !IsCongestionCarryingFrame((byte)(firstType & FrameTypes.TypeBits)));
        if (_congestion == null) _pathMtuLoss?.OnSend(chosenPath, CongestionCounter(chosenPath, number), wireLength);
        Counters.Inc(ref _counters.DatagramsSent);
        Counters.Add(ref _counters.BytesSent, wireLength);
        _paths.NoteSent((byte)chosenPath, number, wireLength, now, rotate: autoPath);
        if (_alongSender != null && (firstType & FrameTypes.TypeBits) is FrameTypes.Source or FrameTypes.Repair)
            _alongSender.NoteFrameSent((byte)chosenPath, number);
        if (syncEmit != null) syncEmit(chosenPath, scratch.AsMemory(0, wireLength));
        else AddWire(wire!);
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
        int fieldLimit = _pathMtuShaper.EffectiveMaxWire;
        if ((frame[0] & FrameTypes.TypeBits) is FrameTypes.FecRepair or FrameTypes.ShortFecRepair or FrameTypes.Repair)
            fieldLimit += _pathMtuShaper.FecReserve;
        if (frame.Length + fields.Count + 2 > fieldLimit)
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
        AddDeclaration(FieldTags.Every, FieldCodec.BuildEvery(_options.CongestionControlEnabled || _alongSender != null
            ? CongestionReportEveryMicros
            : SessionPaths.ReportEveryMicros));
        if (_options.FecEnabled && _alongSender == null) AddDeclaration(FieldTags.Fec, FieldCodec.BuildFecValue(_options.FecRepairs, _options.HarqEnabled));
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
        if (_isClient && _pathMtuIpv6) DeclarePathMtuShape();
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
        byte probeType = (byte)(body[0] & FrameTypes.TypeBits);
        if (probeType == PathMtuProbeCodec.RequestType)
        {
            if (!PathMtuProbeCodec.TryParseRequest(body, out PathMtuProbeRequest? request) || request == null)
            {
                Counters.Inc(ref _counters.MalformedFrames);
                return;
            }
            if (wantsReport) _paths.MarkWant(path);
            if (fields.Length > 0) ProcessFields(fields, now, path);
            if (_closed) return;
            _pathMtuRequestsReceived++;
            RespondPathMtuRequest(request, now, path);
            return;
        }
        if (probeType == PathMtuProbeCodec.ProbeType)
        {
            if (!PathMtuProbeCodec.TryParseProbe(body, out PathMtuProbeFrame? probe) || probe == null)
            {
                Counters.Inc(ref _counters.MalformedFrames);
                return;
            }
            if (wantsReport) _paths.MarkWant(path);
            if (fields.Length > 0) ProcessFields(fields, now, path);
            if (_closed) return;
            if (SupportsCapProbed) _paths[path].ProbeCamePending = true;
            _pathMtuProbesReceived++;
            if (_isClient) _pathMtuCalibrator?.OnProbe(probe.Value);
            return;
        }
        if (!FrameCodec.TryParse(body, wantsReport: wantsReport, shortAllowed: _layer.ShortHeaders, dataAnchor: _peerSent, fecAnchor: _fecAnchor, out ParsedFrame? frame, alongAllowed: SupportsAlong) || frame == null)
        {
            Counters.Inc(ref _counters.MalformedFrames);
            return;
        }
        if (frame.WantsReport) _paths.MarkWant(path);
        if (SupportsAlong && frame.Kind is FrameKind.Source or FrameKind.Repair) _paths[path].AlongCamePending = true;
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
                _fecReceiver?.HandleRepair(frame.FecGeneration, frame.FecK, frame.FecE, frame.FecSeed, frame.Coded, now, inner => RouteInner(inner, now, path, recovered: true));
                break;
            case FrameKind.Source:
                Counters.Inc(ref _counters.FecSourcesReceived);
                if (_alongReceiver != null)
                {
                    uint sourceNumber = _alongReceiver.ResolveSourceNumber(frame.SourceNumber);
                    _alongReceiver.HandleSource(sourceNumber, frame.Data, now, inner => RouteInner(inner, now, path));
                }
                break;
            case FrameKind.Repair:
                Counters.Inc(ref _counters.FecRepairsReceived);
                _alongReceiver?.HandleRepair(frame.RepairLast, frame.RepairHow, frame.Coded, now, inner => RouteInner(inner, now, path));
                break;
            case FrameKind.Stream:
                HandleStreamFrame(frame, path);
                break;
            case FrameKind.Nack:
                Counters.Inc(ref _counters.NacksReceived);
                if (_alongSender != null)
                {
                    List<AlongRepairItem> repairs = _alongSender.AnswerNack(frame.AlongNacks, now);
                    Counters.Add(ref _counters.HarqRepairsSent, repairs.Count);
                    SendAlongRepairs(repairs, now);
                }
                else if (_fecSender != null && _options.HarqEnabled)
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
                break;
            case FrameKind.Keepalive:
                if (frame.SessionOver && SupportsCapWaits)
                {
                    _sessionOverReceived = true;
                    _peerBeginsAnew = frame.PeerBeginsAnew;
                    _closed = true;
                    _faultReason = frame.PeerBeginsAnew
                        ? "peer ended the session; ask the same server again"
                        : "peer ended the session; choose another server";
                    _waitingForPeer = false;
                    _waitUntilUtc = null;
                    ClearCongestionQueue();
                }
                break;
            case FrameKind.Kem:
                break;
            case FrameKind.Unknown:
                if (SupportsMesh && frame.RawType is FrameTypes.Map or FrameTypes.Via)
                {
                    byte[] meshFrame = body.ToArray();
                    meshFrame[0] = frame.RawType;
                    if (frame.RawType == FrameTypes.Via && body.Length >= 3)
                    {
                        int datagramLength = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(1, 2));
                        int total = 12 + datagramLength;
                        if (datagramLength > 0 && total <= meshFrame.Length)
                        {
                            bool zeroPadding = true;
                            for (int i = total; i < meshFrame.Length; i++)
                                if (meshFrame[i] != 0) { zeroPadding = false; break; }
                            if (zeroPadding) Array.Resize(ref meshFrame, total);
                        }
                    }
                    _readyMeshFrames.Add(new TransportMeshFrame(path, (byte)frame.RawType, meshFrame));
                }
                break;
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

    private void RouteInner(byte[] inner, DateTime now, byte path, bool recovered = false)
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
                if (recovered) _recoveredAppSeqs.Add(frame.Seq);
                DeliverApp(frame.Seq, frame.Data, now, path);
                break;
            case FrameKind.Frag:
                Counters.Inc(ref _counters.FragFramesReceived);
                if (recovered) _recoveredAppSeqs.Add(frame.Seq);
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
        // The came words describe the last 128 authenticated packets. Include them when a
        // SOURCE/REPAIR (CapAlong) or PROBE (CapProbed) arrived since the previous report.
        byte[] value = (SupportsAlong && state.AlongCamePending) || (SupportsCapProbed && state.ProbeCamePending)
            ? FieldCodec.BuildReportWithCame(path, state.RecvHighCounter, (ulong)state.RecvPackets, (ulong)state.RecvBytes,
                (ulong)receivedAt, (uint)held, state.RecvCame, state.RecvCameOlder)
            : FieldCodec.BuildReport(path, state.RecvHighCounter, (ulong)state.RecvPackets, (ulong)state.RecvBytes,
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
        if (_congestion == null) _pathMtuLoss?.OnSend(wirePath, CongestionCounter(wirePath, number), wire.Length);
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
        if (_appReceived.Accept(seq))
        {
            Counters.Inc(ref _counters.ApplicationDatagramsReceived);
            if (_recoveredAppSeqs.Remove(seq)) Counters.Inc(ref _counters.ApplicationDatagramsRebuilt);
        }
        else _recoveredAppSeqs.Remove(seq);
        if (_recoveredAppSeqs.Count > 4096)
        {
            // A recovered fragment whose message never completes must not retain memory forever.
            _recoveredAppSeqs.RemoveWhere(id => unchecked((int)(_peerSent - id)) > 65536);
            if (_recoveredAppSeqs.Count > 8192) _recoveredAppSeqs.Clear();
        }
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
        List<TransportField>? meshFields = null;
        List<AlongRepairItem>? alongRepairs = null;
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
                if (FieldCodec.TryParseReport(item.Value, out FieldReport report, cameAllowed: SupportsAlong || SupportsCapProbed))
                {
                    bool wasDead = _paths[report.Path].Dead;
                    _paths.NoteReportReceived(report, now);
                    if (_alongSender != null)
                    {
                        List<AlongRepairItem> more = _alongSender.ObserveReport(report, now);
                        if (more.Count > 0) (alongRepairs ??= new List<AlongRepairItem>()).AddRange(more);
                    }
                    if (SupportsCapProbed)
                    {
                        ProbedReportOutcome probed = _probedTracker.OnReport(report.Path, report, now);
                        if (probed.CompletedRound && probed.AnyCame && probed.LongestCameWire > 0)
                            ApplyProbedMaxWire(probed.LongestCameWire);
                    }
                    var ack = new CongestionAck(report.Counter, report.Counter & PacketLayer.NumberMask, report.Packets,
                        report.Bytes, report.ReceivedAtMicros, report.HoldMicros);
                    if (_congestion != null)
                    {
                        if (wasDead) _congestion[report.Path].SkipOutage();
                        CongestionSample sample = _congestion[report.Path].OnAck(ack, now);
                        if (sample.VanishedLength > 0) OnPathMtuVanished(now, report.Path, sample.VanishedLength);
                    }
                    else if (_pathMtuLoss != null)
                    {
                        int vanished = _pathMtuLoss.OnAck(ack, report.Path, now);
                        if (vanished > 0) OnPathMtuVanished(now, report.Path, vanished);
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
            if (_appliedVersions.TryGetValue(item.Tag, out ushort previous) &&
                (item.Tag == PathMtuFields.ShapeTag ? !PathMtuFields.IsNewerVersion(declarationVersion, previous) : declarationVersion <= previous)) continue;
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
                case PathMtuFields.ShapeTag:
                    if (PathMtuFields.TryParseShapeValue(item.Value, out PathMtuWindow peerWindow, out int peerMaxWire, out _))
                    {
                        if (TryApplyShaper(peerWindow, peerMaxWire)) _pathMtuShapeApplied++;
                        else _pathMtuShapeRejected++;
                    }
                    else
                    {
                        Counters.Inc(ref _counters.MalformedFrames);
                    }
                    break;
                case FieldTags.Carry:
                    if (!_isClient && FieldCodec.TryGetVersioned(item.Value, out _, out ReadOnlySpan<byte> carry) && carry.Length >= 1)
                        _paths.SetAlone((carry[0] & 0x80) != 0);
                    else if (!_isClient) Counters.Inc(ref _counters.MalformedFrames);
                    break;
                case 0x18:
                case 0x19:
                    if (SupportsMesh) (meshFields ??= new List<TransportField>()).Add(new TransportField(item.Tag, item.Value));
                    break;
            }
            _appliedVersions[item.Tag] = declarationVersion;
        }
        if (relayFields != null) _readyFields.Add(new TransportFields(path, relayFields.ToArray()));
        if (meshFields != null) _readyMeshFields.Add(new TransportFields(path, meshFields.ToArray()));
        if (alongRepairs != null) SendAlongRepairs(alongRepairs, now);
        _ = now;
    }

    internal void ApplyFecDeclaration(int redundancy, byte flags)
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
