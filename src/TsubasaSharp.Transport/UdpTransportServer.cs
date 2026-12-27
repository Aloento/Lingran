using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using TsubasaSharp.Crypto;

namespace TsubasaSharp.Transport;

/// <summary>An authenticated raw-IP datagram delivered by a server session to the app gateway.</summary>
public sealed record ServerDatagram(uint SessionId, IPEndPoint RemoteEndPoint, RawIpDatagram Datagram, string PeerName = "");
/// <summary>Public view of one accepted server session; Name is empty for the shared credential.</summary>
public sealed record ServerSessionInfo(uint SessionId, IPEndPoint RemoteEndPoint, bool IsEstablished, IReadOnlyList<InnerPrefix> ClientPrefixes,
    string PeerName = "", DateTime OpenedAt = default, TransportCounters? Statistics = null, ulong NegotiatedCapabilities = 0);
/// <summary>Notifies that a server session ended; Reason is the local fault or "session closed".</summary>
public sealed record SessionEnded(uint SessionId, IPEndPoint RemoteEndPoint, string Reason, string PeerName = "");

/// <summary>
/// Real UDP server for latest-only raw-IP sessions: accepts any number of clients up to the
/// optional MaxSessions limit, runs the v2 handshake and PQ exchange per client, enforces
/// per-credential and declared-prefix policy and delivers validated, reordered datagrams to
/// DatagramReceived (or directly to another client when ClientToClient is on).
/// </summary>
public sealed class UdpTransportServer : IAsyncDisposable
{
    private sealed class SessionEntry
    {
        public required uint SessionId { get; init; }
        public required IPEndPoint RemoteEndPoint { get; set; }
        public required LatestSession Session { get; init; }
        public required TransportPeer Credential { get; init; }
        public required DateTime OpenedAt { get; init; }
        public SessionWireEmitter? InlineEmitter { get; set; }
        public Dictionary<byte, IPEndPoint> PathRemotes { get; } = new();
        public Dictionary<byte, CarrierLink> PathCarriers { get; } = new();
        /// <summary>Session output produced before a carrier exposed the path of its first authenticated packet.</summary>
        public Dictionary<byte, PendingCarrierOutput>? PendingCarrierOutputs { get; set; }
        /// <summary>Carriers that delivered in-pieces handshake datagrams and have not (yet) been bound to a session path.</summary>
        public HashSet<CarrierLink> HandshakeCarriers { get; } = new();
        public HashSet<byte> FakeTcpPaths { get; } = new();
        public bool LastEstablished { get; set; }
        public InnerPrefix[] LastReportedPrefixes { get; set; } = [];
    }

    private sealed class CachedHandshake
    {
        public required IPEndPoint RemoteEndPoint { get; init; }
        public required uint SessionId { get; init; }
        public required byte[] Response { get; init; }
        public required byte[] Fingerprint { get; init; }
        public required DateTime At { get; init; }
        public CarrierLink? Carrier { get; init; }
    }

    /// <summary>
    /// Bounded state of one in-pieces handshake (PROTOCOL.md 3.7), keyed by the initiator's ephC.
    /// Pieces are taken only from the address of the first one, on any port, and each which value
    /// is answered at most once. Responder keys and session are created only when the whole
    /// encapsulation key has been rebuilt.
    /// </summary>
    private sealed class PieceHandshake
    {
        public required DateTime At { get; init; }
        public DateTime LastAt { get; set; }
        public required IPAddress SourceAddress { get; init; }
        public required byte[] Fingerprint { get; init; }
        public required byte[] Ephemeral { get; init; }
        public required TransportPeer Credential { get; init; }
        public required ulong PeerCapabilities { get; init; }
        public required HandshakePieceAssembler Key { get; init; }
        public bool Complete { get; set; }
        public byte[]? ServerPublic { get; set; }
        public byte[][]? CiphertextSources { get; set; }
        public uint SessionId { get; set; }
        public HashSet<byte>? AnsweredWhich { get; set; }
        public int ResponsesSent { get; set; }
        /// <summary>Every ingress link that delivered an accepted piece for this handshake, for session-owned cleanup.</summary>
        public HashSet<CarrierLink> Carriers { get; } = new();
    }

    /// <summary>One accepted external carrier, serialized outbound and bound to at most one session path.</summary>
    private sealed class CarrierLink
    {
        private readonly UdpTransportServer _server;
        private readonly Channel<byte[]> _outbound = Channel.CreateUnbounded<byte[]>(
            new UnboundedChannelOptions { SingleReader = true, SingleWriter = false, AllowSynchronousContinuations = false });
        public readonly ITransportDatagramCarrier Carrier;
        public readonly TransportCarrierKind Kind;
        public readonly Task SendTask;
        public uint? BoundSessionId;
        public byte? BoundPath;
        public bool Closed;
        /// <summary>Handshake sessions created on this link that have not yet bound it; cleaned up when the link closes.</summary>
        public HashSet<uint>? PendingHandshakes;

        public CarrierLink(UdpTransportServer server, ITransportDatagramCarrier carrier, TransportCarrierKind kind)
        {
            _server = server;
            Carrier = carrier;
            Kind = kind;
            SendTask = carrier is UdpSocketDatagramCarrier ? Task.CompletedTask : RunSendLoopAsync();
        }

        public void Attach()
        {
            Carrier.DatagramReceived += OnDatagram;
            Carrier.Closed += OnClosed;
        }

        private void OnDatagram(ReadOnlyMemory<byte> datagram) => _server.HandleCarrierDatagram(this, datagram);
        private void OnClosed(Exception? error) => _server.HandleCarrierClosed(this, error);
        public void Enqueue(byte[] wire) => _outbound.Writer.TryWrite(wire);
        public void Send(byte[] wire)
        {
            if (Carrier is UdpSocketDatagramCarrier udp) { udp.TrySend(wire); return; }
            if (Carrier is ISynchronousDatagramCarrier synchronous && synchronous.TrySend(wire)) return;
            Enqueue(wire);
        }
        /// <summary>Sends a borrowed wire inline when the carrier consumes it synchronously, otherwise copies it for the send loop.</summary>
        public void SendInline(ReadOnlyMemory<byte> wire)
        {
            if (Carrier is UdpSocketDatagramCarrier udp) { udp.TrySend(wire); return; }
            if (Carrier is ISynchronousDatagramCarrier synchronous && synchronous.TrySend(wire)) return;
            Enqueue(wire.ToArray());
        }
        public void Complete() => _outbound.Writer.TryComplete();

        private async Task RunSendLoopAsync()
        {
            try
            {
                while (await _outbound.Reader.WaitToReadAsync().ConfigureAwait(false))
                {
                    while (_outbound.Reader.TryRead(out byte[]? wire))
                    {
                        try { await Carrier.SendAsync(wire).ConfigureAwait(false); }
                        catch (Exception ex)
                        {
                            _server.HandleCarrierClosed(this, ex);
                            return;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                _server.HandleCarrierClosed(this, ex);
            }
        }
    }

    private sealed class PendingCarrierOutput
    {
        public Queue<byte[]> Wires { get; } = new();
        public int Bytes { get; set; }
    }

    // A one-round-trip session is established as soon as its handshake completes, before the
    // client's first authenticated packet reveals which relay source port carries path zero.
    // Keep a bounded amount of that early session output until the carrier is known.
    private const int MaxPendingCarrierWiresPerPath = 64;
    private const int MaxPendingCarrierWireBytesPerPath = 256 * 1024;

    private readonly TransportOptions _options;
    private readonly Socket? _socket;
    private readonly IPEndPoint? _listenEndPoint;
    private readonly object _gate = new();
    private readonly Dictionary<uint, SessionEntry> _sessions = new();
    private readonly Dictionary<string, CachedHandshake> _handshakeCache = new();
    private readonly Dictionary<string, PieceHandshake> _pieceHandshakes = new();
    private readonly HashSet<CarrierLink> _carriers = new();
    private readonly Counters _serverCounters = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly Func<TransportPeer, TransportPeerAdmission>? _peerAdmission;
    private readonly StreamWireShaper? _streamShaper;
    private TransportPeerKeyring _keyring;
    private BlockingDatagramPump? _receivePump;
    private BlockingDatagramPump? _tickPump;
    private int _started;
    private bool _disposed;
    private const long SkewSeconds = 120;
    private const int MaxPieceHandshakes = 128;
    private const int MaxPieceResponses = 64;
    private static readonly TimeSpan PieceHandshakeLifetime = TimeSpan.FromSeconds(240);
    private static readonly TimeSpan PieceHandshakeIdle = TimeSpan.FromSeconds(30);
    private static readonly IPEndPoint UnspecifiedRemote = new(IPAddress.Any, 0);

    /// <summary>Single-PSK server: the shared key of options.Psk serves all clients, with options.AllowedClientPrefixes as policy.</summary>
    public UdpTransportServer(IPEndPoint listenEndPoint, TransportOptions options)
        : this(listenEndPoint, options, CreateSingleKeyring(options), null, null) { }

    /// <summary>Single-PSK server with an aggregate cap for STREAM traffic sent on its primary UDP socket, in bits per second (IP and UDP headers counted).</summary>
    public UdpTransportServer(IPEndPoint listenEndPoint, TransportOptions options, long maxStreamWireBitsPerSecond)
        : this(listenEndPoint, options, CreateSingleKeyring(options), null, maxStreamWireBitsPerSecond) { }

    /// <summary>Carrier-only single-PSK server: no UDP socket is opened; sessions arrive through AcceptCarrierAsync.</summary>
    public UdpTransportServer(TransportOptions options)
        : this(options, CreateSingleKeyring(options), null) { }

    private static TransportPeerKeyring CreateSingleKeyring(TransportOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        return TransportPeerKeyring.Create(null, options.Psk);
    }

    /// <summary>
    /// Keyring server: every client authenticates with one key from the supplied immutable ring;
    /// options.Psk is not used here (leave it empty). Refused and streams-only keys are answered in
    /// silence unless the optional admission hook allows them. The hook decides every authenticated
    /// key: return Allow to serve it or RefuseSilently to leave the handshake unanswered.
    /// </summary>
    public UdpTransportServer(IPEndPoint listenEndPoint, TransportOptions options, TransportPeerKeyring keyring,
        Func<TransportPeer, TransportPeerAdmission>? peerAdmission = null, long? maxStreamWireBitsPerSecond = null)
    {
        ArgumentNullException.ThrowIfNull(listenEndPoint);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keyring);
        if (listenEndPoint.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("listen endpoint must be IPv4 or IPv6", nameof(listenEndPoint));
        options.Validate(requirePsk: false);
        _options = options;
        _keyring = keyring;
        _peerAdmission = peerAdmission;
        _listenEndPoint = listenEndPoint;
        if (maxStreamWireBitsPerSecond is { } maxRate)
            _streamShaper = new StreamWireShaper(maxRate, SendShapedStreamWire);
        if (options.UdpListenerEnabled)
        {
            _socket = new Socket(listenEndPoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                UdpDatagramOptions.TryEnableDontFragment(_socket);
                // An IPv6 wildcard listen must also receive IPv4 on Windows, where a new IPv6 socket is v6-only by default.
                if (listenEndPoint.AddressFamily == AddressFamily.InterNetworkV6 && listenEndPoint.Address.Equals(IPAddress.IPv6Any))
                    _socket.DualMode = true;
                _socket.Bind(listenEndPoint);
            }
            catch { _socket.Dispose(); throw; }
        }
    }

    /// <summary>
    /// Strict carrier-only keyring server: no UDP primary socket is created or bound. External carriers
    /// accepted with AcceptCarrierAsync carry path 0 and any further latest paths of each session.
    /// </summary>
    public UdpTransportServer(TransportOptions options, TransportPeerKeyring keyring,
        Func<TransportPeer, TransportPeerAdmission>? peerAdmission = null,
        long? maxStreamWireBitsPerSecond = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keyring);
        options.Validate(requirePsk: false);
        _options = options;
        _keyring = keyring;
        _peerAdmission = peerAdmission;
        _listenEndPoint = null;
        _socket = null;
        if (maxStreamWireBitsPerSecond is { } maxRate)
            _streamShaper = new StreamWireShaper(maxRate, SendShapedStreamWire);
    }

    /// <summary>Raised on a background thread for each validated, in-order raw-IP datagram that is not client-to-client routed.</summary>
    public event Action<ServerDatagram>? DatagramReceived;
    /// <summary>Raised with each ordered non-IP DATA/FRAG payload for a session (raw IPv4/IPv6 stays on DatagramReceived).</summary>
    public event Action<ServerPayload>? PayloadReceived;
    /// <summary>Raised with each authenticated outer STREAM packet for a session; one token is one stream-layer connection.</summary>
    public event Action<ServerStreamPacket>? StreamPacketReceived;
    /// <summary>Raised with each classed STREAM packet whose Channel was selected by CarryStreamClassifier when CapCarry was negotiated.</summary>
    public event Action<ServerCarryStreamPacket>? CarryStreamPacketReceived;
    /// <summary>Raised with authenticated raw WantHops/Hops relay fields when CapHops was negotiated, in arrival order.</summary>
    public event Action<ServerFields>? FieldsReceived;
    /// <summary>Raised with authenticated MAP (0x11) and VIA (0x12) control frames when both ends negotiated the opt-in CapMesh bit.</summary>
    public event Action<ServerMeshFrame>? MeshFrameReceived;
    /// <summary>Raised with newer held (0x18) and seen-from (0x19) declaration fields when both ends negotiated the opt-in CapMesh bit.</summary>
    public event Action<ServerFields>? MeshFieldsReceived;
    /// <summary>Raised on a background thread when a handshake creates an admitted session (initially before its PQ exchange finishes).</summary>
    public event Action<ServerSessionInfo>? SessionOpened;
    /// <summary>Raised when a session's established state or declared inner prefixes change.</summary>
    public event Action<ServerSessionInfo>? SessionUpdated;
    /// <summary>Raised on a background thread when a session is removed after a fault, idle timeout, keyring update, rest expiry or local close.</summary>
    public event Action<SessionEnded>? SessionClosed;
    /// <summary>Raised outside the server lock on Resting, Resumed and Expired transitions (including retention-capacity expiry).</summary>
    public event Action<ServerRestStatus>? RestStateChanged;

    /// <summary>The bound UDP listener endpoint, or an unspecified zero address when this is a carrier-only server.</summary>
    public IPEndPoint LocalEndPoint => _socket?.LocalEndPoint is IPEndPoint bound ? bound
        : new IPEndPoint(_listenEndPoint?.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
    /// <summary>True when this server owns a bound UDP primary listener.</summary>
    public bool UdpListenerEnabled => _socket != null;
    /// <summary>Configured MaxSessions admission limit; 0 means unbounded.</summary>
    public int MaxSessions => _options.MaxSessions;
    /// <summary>Number of sessions currently admitted (including resting sessions and sessions still finishing the PQ exchange).</summary>
    public int ActiveSessionCount
    {
        get
        {
            lock (_gate) return _sessions.Count;
        }
    }

    /// <summary>Number of admitted sessions currently in rest; they still count against MaxSessions.</summary>
    public int RestingSessionCount
    {
        get
        {
            lock (_gate)
            {
                int count = 0;
                foreach (SessionEntry entry in _sessions.Values) if (entry.Session.IsResting) count++;
                return count;
            }
        }
    }

    /// <summary>Number of admitted sessions silently waiting for a sleeping initiator (CapWaits).</summary>
    public int WaitingSessionCount
    {
        get
        {
            lock (_gate)
            {
                int count = 0;
                foreach (SessionEntry entry in _sessions.Values) if (entry.Session.IsWaitingForPeer) count++;
                return count;
            }
        }
    }

    /// <summary>True when the session exists and is silently waiting for its peer (CapWaits); the same session and streams wake on an authenticated packet.</summary>
    public bool IsSessionWaiting(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) && entry.Session.IsWaitingForPeer;
    }

    /// <summary>End of the CapWaits silent wait for one session, or null when unknown or not waiting.</summary>
    public DateTime? GetWaitUntilUtc(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) ? entry.Session.WaitUntilUtc : null;
    }

    /// <summary>True while a session is known, active or resting; false after expiry/removal. This is the Here predicate for a look Back handshake.</summary>
    public bool HasSession(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) && !entry.Session.IsClosed;
    }

    /// <summary>True when the session exists and is sleeping with all carriers detached.</summary>
    public bool IsSessionResting(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) && entry.Session.IsResting;
    }

    /// <summary>Server rest status for a live active, resting, resumed or newly expired session; null when unknown.</summary>
    public ServerRestStatus? GetRestStatus(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) ? CaptureRestStatus(entry) : null;
    }

    /// <summary>
    /// Ends one session gracefully with KEEPALIVE 2|anew (PROTOCOL.md 5.6) on every active path.
    /// beginAnew asks a CapWaits client to reconnect to this same server; the caller still decides
    /// how to reconnect. Returns true when the session existed and closed. Sessions stay closed.
    /// </summary>
    public Task<bool> EndSessionAsync(uint sessionId, bool beginAnew = false, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        List<SessionEnded>? ended = null;
        List<CarrierLink>? retiredLinks = null;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) return Task.FromResult(false);
            List<byte[]> wires = entry.Session.EndSessionWithNotice(beginAnew, DateTime.UtcNow);
            SendToLocked(wires, entry);
            AddRetiredLinks(RemoveIfClosedLocked(entry, ref ended), ref retiredLinks);
        }
        RaiseEvents(null, null, null, ended);
        RetireCarriers(retiredLinks);
        return Task.FromResult(ended != null && ended.Count != 0);
    }

    public IReadOnlyList<ServerSessionInfo> Sessions
    {
        get
        {
            lock (_gate)
            {
                var result = new List<ServerSessionInfo>(_sessions.Count);
                foreach (SessionEntry entry in _sessions.Values) result.Add(CaptureInfo(entry));
                return result;
            }
        }
    }

    /// <summary>True when the session id is admitted and has finished its handshake.</summary>
    public bool IsSessionEstablished(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) && entry.Session.IsEstablished;
    }

    /// <summary>Adaptive drop-window, probe and path-MTU diagnostics for one session; an unknown session reports an empty snapshot.</summary>
    public TransportPathMtuStatistics GetPathMtuStatistics(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry)
            ? entry.Session.PathMtuStatistics : new TransportPathMtuStatistics();
    }

    /// <summary>Returns per-path delivery/measurement state for a live session (empty when the session is unknown).</summary>
    public IReadOnlyList<TransportPathStatistics> GetPathStatistics(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry)
            ? entry.Session.PathStatistics : Array.Empty<TransportPathStatistics>();
    }

    /// <summary>True when opt-in congestion control and pacing are active for one session.</summary>
    public bool IsCongestionControlEnabled(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) && entry.Session.CongestionControlEnabled;
    }

    /// <summary>Per-path send-side congestion diagnostics for one session; unknown sessions report no paths.</summary>
    public TransportCongestionStatistics GetCongestionStatistics(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry)
            ? entry.Session.CongestionStatistics : new TransportCongestionStatistics();
    }

    /// <summary>Latest capabilities agreed with one live session (0 when the session is unknown or not established).</summary>
    public ulong GetNegotiatedCapabilities(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) ? entry.Session.NegotiatedCapabilities : 0;
    }

    public bool SupportsStream(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) && entry.Session.SupportsStream;
    }

    public bool SupportsStreamDatagrams(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) && entry.Session.SupportsStreamDatagrams;
    }

    public bool SupportsCapDatagramPacket(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) && entry.Session.SupportsCapDatagramPacket;
    }

    public bool SupportsCap310(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) && entry.Session.SupportsCap310;
    }

    public bool SupportsCapHops(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) && entry.Session.SupportsCapHops;
    }

    public bool SupportsCapCarry(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) && entry.Session.SupportsCapCarry;
    }

    /// <summary>Path ids enabled locally and not marked dead by peer reports/probes for one session.</summary>
    public IReadOnlyList<byte> GetActivePaths(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) ? entry.Session.GetActivePaths() : Array.Empty<byte>();
    }

    /// <summary>Per-path statistics for one live session and path id, or null when unknown.</summary>
    public TransportPathStatistics? GetPathStatistics(uint sessionId, byte path)
    {
        lock (_gate)
        {
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) return null;
            foreach (TransportPathStatistics state in entry.Session.PathStatistics)
                if (state.Path == path) return state;
            return null;
        }
    }

    /// <summary>Carrier kind of a live path: FakeTcp or Udp for carriers with metadata, null for a plain session path.</summary>
    public TransportCarrierKind? GetCarrierKind(uint sessionId, byte path)
    {
        lock (_gate)
        {
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) return null;
            if (entry.PathCarriers.TryGetValue(path, out CarrierLink? link)) return link.Kind;
            return entry.PathRemotes.ContainsKey(path) ? TransportCarrierKind.Udp : null;
        }
    }

    /// <summary>
    /// Detaches every carrier and endpoint and puts an established session to rest without closing it.
    /// Keys, session id, packet counters, replay windows, negotiated capabilities and measured path state
    /// remain intact and no packets are sent while resting. On expiry the session closes with
    /// "rest retention expired". This is local lifecycle only: plain Transport never advertises CapBack.
    /// Calling it for an already resting session is idempotent and does not extend the deadline.
    /// </summary>
    public Task<ServerRestStatus> RetainSessionAsync(uint sessionId, TimeSpan? retention = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TimeSpan keep = TransportRestPolicy.ValidateRetention(retention ?? _options.RestRetention);
        ServerRestStatus status;
        List<ServerSessionInfo>? updated = null;
        List<SessionEnded>? ended = null;
        List<CarrierLink>? retiredLinks = null;
        List<ServerRestStatus>? restChanges = null;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (!entry.Session.IsEstablished) throw new InvalidOperationException("session " + sessionId + " is not established");
            if (entry.Session.IsResting) status = CaptureRestStatus(entry);
            else
            {
                DateTime now = DateTime.UtcNow;
                status = BeginRestLocked(entry, now, keep, ref ended, ref retiredLinks, ref restChanges);
            }
        }
        RaiseRestStateChanges(restChanges);
        RaiseEvents(null, updated, null, ended);
        RetireCarriers(retiredLinks);
        return Task.FromResult(status);
    }

    /// <summary>Resumes a resting session by binding an open carrier from a fresh authenticated look flow to one path.</summary>
    public Task<ServerSessionInfo> ResumeCarrierAsync(uint sessionId, byte path, ITransportDatagramCarrier carrier, CancellationToken cancellationToken = default)
        => ResumeCarrierAsync(sessionId, path, carrier, KindOf(carrier), cancellationToken);

    /// <summary>
    /// Rebinds a resting session to a fresh carrier with an explicit wire kind. No handshake, PQ exchange,
    /// admission, prefix declaration or capability renegotiation occurs: the existing session is reused,
    /// its old endpoints/carriers stay detached, only the chosen path becomes active, and the first packet
    /// is a post-rest keepalive encrypted with the preserved phase-one keys and counters. Replay protection
    /// from before rest stays in force. The carrier becomes owned by the server.
    /// </summary>
    public Task<ServerSessionInfo> ResumeCarrierAsync(uint sessionId, byte path, ITransportDatagramCarrier carrier, TransportCarrierKind kind, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        cancellationToken.ThrowIfCancellationRequested();
        if (path >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path));
        ServerSessionInfo info;
        ServerRestStatus status;
        Action<ServerRestStatus>? restHandler = RestStateChanged;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (!entry.Session.IsResting) throw new InvalidOperationException("session " + sessionId + " is not resting");
            DateTime now = DateTime.UtcNow;
            if (entry.Session.RestUntilUtc is DateTime until && now >= until)
                throw new InvalidOperationException("session " + sessionId + " rest retention has expired");
            if (!carrier.IsOpen) throw new InvalidOperationException("carrier is not open");
            foreach (CarrierLink existing in _carriers)
                if (ReferenceEquals(existing.Carrier, carrier)) throw new InvalidOperationException("carrier is already accepted by this server");
            DateTime? since = entry.Session.RestSinceUtc, previousUntil = entry.Session.RestUntilUtc;
            if (!entry.Session.EndRest(now)) throw new InvalidOperationException("session " + sessionId + " is not resting");
            var link = new CarrierLink(this, carrier, kind);
            _carriers.Add(link);
            try
            {
                link.Attach();
                if (!carrier.IsOpen || link.Closed) throw new InvalidOperationException("carrier closed while resuming the session");
                if (!BindCarrierPathLocked(entry, link, path)) throw new InvalidOperationException("carrier could not be bound to path " + path);
                entry.Session.EnablePath(path);
                if (carrier is ITransportCarrierInfo carrierInfo && carrierInfo.RemoteEndPoint is IPEndPoint remote)
                    entry.RemoteEndPoint = remote;
                SendToLocked(entry.Session.SendRestartKeepalive(path, now), entry);
                status = CaptureRestStatus(entry);
                info = CaptureInfo(entry);
            }
            catch
            {
                if (entry.PathCarriers.TryGetValue(path, out CarrierLink? current) && ReferenceEquals(current, link))
                {
                    entry.PathCarriers.Remove(path);
                    entry.FakeTcpPaths.Remove(path);
                }
                if (!link.Closed)
                {
                    link.Closed = true;
                    link.Complete();
                }
                _carriers.Remove(link);
                ApplyApartLocked(entry);
                entry.Session.DisablePath(path);
                entry.Session.RestoreRestState(since, previousUntil);
                throw;
            }
        }
        if (restHandler != null)
        {
            try { restHandler(status); } catch { }
        }
        return Task.FromResult(info);
    }

    /// <summary>Enables a known path (carrier or UDP endpoint) of one live session for sending/probing.</summary>
    public bool EnablePath(uint sessionId, byte path)
    {
        lock (_gate)
        {
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (!entry.PathCarriers.ContainsKey(path) && !entry.PathRemotes.ContainsKey(path))
                throw new InvalidOperationException("session " + sessionId + " has no path " + path);
            return entry.Session.EnablePath(path);
        }
    }

    /// <summary>Locally disables a path until EnablePath is called; authenticated incoming packets do not undo this.</summary>
    public bool DisablePath(uint sessionId, byte path)
    {
        if (path >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path));
        lock (_gate)
        {
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            return entry.Session.DisablePath(path);
        }
    }

    /// <summary>Pins automatic server sends for one session to a live path; null restores measured scheduling.</summary>
    public void SetPreferredPath(uint sessionId, byte? path)
    {
        lock (_gate)
        {
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (path is byte p && !entry.Session.IsActivePath(p)) throw new InvalidOperationException("latest session path " + p + " is not active");
            entry.Session.SetPreferredPath(path);
        }
    }

    public byte? PreferredPath(uint sessionId)
    {
        lock (_gate) return _sessions.TryGetValue(sessionId, out SessionEntry? entry) ? entry.Session.PreferredPath : null;
    }

    public TransportCounters Statistics
    {
        get
        {
            lock (_gate)
            {
                var total = new Counters();
                total.AddSnapshot(_serverCounters.Snapshot());
                foreach (SessionEntry entry in _sessions.Values) total.AddSnapshot(entry.Session.Statistics());
                return total.Snapshot();
            }
        }
    }

    /// <summary>Counters for the configured server-wide STREAM wire-rate shaper, including queue drops and full-wire bytes sent.</summary>
    public StreamWireShaperStatistics StreamWireShaperStatistics
        => _streamShaper?.Snapshot() ?? StreamWireShaperStatistics.Disabled;

    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("server already started");
            if (_socket != null)
            {
                _socket.ReceiveTimeout = 250;
                _receivePump = new BlockingDatagramPump("latest-udp-rx", ReceiveOnce, OnServerDatagram, 0, null, OnLoopFault);
                _receivePump.Start();
            }
            _tickPump = new BlockingDatagramPump("latest-udp-tick", null, null, 10, TickOnce, OnLoopFault);
            _tickPump.Start();
        }
        return Task.CompletedTask;
    }

    /// <summary>
    /// Accepts ownership of an open carrier from an external listener (for example a fakeTCP flow).
    /// An initiation datagram creates a session with path 0 bound to this carrier; an authenticated
    /// session datagram binds the carrier to the path carried in its header. Replies use the carrier
    /// after that binding. The server disposes the carrier when its bound session ends or when the
    /// server is disposed. Sessions carried only by external carriers report RemoteEndPoint 0.0.0.0:0.
    /// </summary>
    public Task AcceptCarrierAsync(ITransportDatagramCarrier carrier, CancellationToken cancellationToken = default)
        => AcceptCarrierAsync(carrier, KindOf(carrier), cancellationToken);

    /// <summary>Accepts an external carrier with an explicit wire kind (FakeTcp marks its path apart from UDP paths).</summary>
    public Task AcceptCarrierAsync(ITransportDatagramCarrier carrier, TransportCarrierKind kind, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        cancellationToken.ThrowIfCancellationRequested();
        CarrierLink link;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!carrier.IsOpen) throw new InvalidOperationException("carrier is not open");
            foreach (CarrierLink existing in _carriers)
                if (ReferenceEquals(existing.Carrier, carrier)) throw new InvalidOperationException("carrier is already accepted by this server");
            link = new CarrierLink(this, carrier, kind);
            _carriers.Add(link);
        }
        try { link.Attach(); }
        catch
        {
            HandleCarrierClosed(link, null);
            throw;
        }
        if (!carrier.IsOpen) HandleCarrierClosed(link, null);
        return Task.CompletedTask;
    }

    /// <summary>
    /// Admits a latest session already authenticated and key-agreed by a wire-compatible external
    /// handshake (for example Look). The supplied PSK is looked up in this server's keyring to apply
    /// its bound prefixes and admission policy; the supplied carrier becomes path 0 and is owned by
    /// the server when admitted. On failure ownership stays with the caller. No plain handshake or
    /// phase-0 ML-KEM exchange is sent or expected. The negotiated capabilities must fit this server's
    /// enabled TransportOptions lanes, the session id must be unused, and MaxSessions still applies.
    /// </summary>
    public Task<ServerSessionInfo> AdoptSessionAsync(TransportNegotiatedSession negotiatedSession, ReadOnlyMemory<byte> psk,
        ITransportDatagramCarrier carrier, CancellationToken cancellationToken = default)
        => AdoptSessionAsync(negotiatedSession, psk, carrier, KindOf(carrier), cancellationToken);

    /// <summary>Admits an externally negotiated session on a carrier with an explicit wire kind.</summary>
    public Task<ServerSessionInfo> AdoptSessionAsync(TransportNegotiatedSession negotiatedSession, ReadOnlyMemory<byte> psk,
        ITransportDatagramCarrier carrier, TransportCarrierKind carrierKind, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(negotiatedSession);
        ArgumentNullException.ThrowIfNull(carrier);
        cancellationToken.ThrowIfCancellationRequested();
        ServerSessionInfo opened;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!carrier.IsOpen) throw new InvalidOperationException("carrier is not open");
            negotiatedSession.ValidateFor(_options, isClient: false);
            if (!_keyring.TryAuthenticate(psk.Span, out TransportPeer? credential) || credential == null)
                throw new UnauthorizedAccessException("the negotiated session credential is not in this server's keyring");
            if (credential.IsRefused) throw new UnauthorizedAccessException("the negotiated session credential is refused by this server");
            TransportPeerAdmission admission;
            try
            {
                admission = _peerAdmission != null
                    ? _peerAdmission(credential)
                    : credential.StreamsOnly ? TransportPeerAdmission.RefuseSilently : TransportPeerAdmission.Allow;
            }
            catch { admission = TransportPeerAdmission.RefuseSilently; }
            if (admission != TransportPeerAdmission.Allow)
                throw new UnauthorizedAccessException("the negotiated session credential was refused by server admission policy");
            if (_options.MaxSessions > 0 && _sessions.Count >= _options.MaxSessions)
                throw new InvalidOperationException("the server is at MaxSessions capacity");
            if (_sessions.ContainsKey(negotiatedSession.SessionId))
                throw new InvalidOperationException("latest session " + negotiatedSession.SessionId + " is already active");
            foreach (CarrierLink existing in _carriers)
                if (ReferenceEquals(existing.Carrier, carrier)) throw new InvalidOperationException("carrier is already accepted by this server");
            DateTime now = DateTime.UtcNow;
            IReadOnlyList<InnerPrefix>? credentialAllowed = credential.StreamsOnly
                ? Array.Empty<InnerPrefix>()
                : credential.IsBound ? credential.AllowedClientPrefixes : null;
            Func<IPAddress, bool>? reservedCheck = !credential.StreamsOnly && !credential.IsBound
                ? address => _keyring.IsAddressReserved(address)
                : null;
            bool ipv6Path = carrier is ITransportCarrierInfo carrierInfo
                && carrierInfo.RemoteEndPoint is IPEndPoint adoptRemote
                && adoptRemote.AddressFamily == AddressFamily.InterNetworkV6;
            var session = LatestSession.Adopt(negotiatedSession, _options, now, TimeSpan.FromMilliseconds(100),
                credentialAllowed, reservedCheck, rawIpDisabled: credential.StreamsOnly, ipv6Path: ipv6Path);
            var link = new CarrierLink(this, carrier, carrierKind);
            _carriers.Add(link);
            try { link.Attach(); }
            catch
            {
                link.Closed = true;
                link.Complete();
                _carriers.Remove(link);
                session.Dispose();
                throw;
            }
            if (!carrier.IsOpen || link.Closed)
            {
                _carriers.Remove(link);
                session.Dispose();
                throw new InvalidOperationException("carrier closed while the session was being adopted");
            }
            var entry = new SessionEntry
            {
                SessionId = negotiatedSession.SessionId,
                RemoteEndPoint = carrier is ITransportCarrierInfo info && info.RemoteEndPoint is IPEndPoint carrierRemote ? carrierRemote : UnspecifiedRemote,
                Session = session,
                Credential = credential,
                OpenedAt = now,
                LastEstablished = true,
                LastReportedPrefixes = Array.Empty<InnerPrefix>(),
            };
            entry.InlineEmitter = (path, wire) => SendInlineWireLocked(entry, path, wire);
            _sessions[entry.SessionId] = entry;
            if (!BindCarrierPathLocked(entry, link, 0))
            {
                _sessions.Remove(entry.SessionId);
                link.Closed = true;
                link.Complete();
                _carriers.Remove(link);
                session.Dispose();
                throw new InvalidOperationException("the carrier could not be bound to path 0");
            }
            Counters.Inc(ref _serverCounters.HandshakesCompleted);
            Counters.Inc(ref _serverCounters.SessionsAccepted);
            opened = CaptureInfo(entry);
        }
        RaiseEvents(new List<ServerSessionInfo> { opened }, null, null, null);
        return Task.FromResult(opened);
    }

    private static TransportCarrierKind KindOf(ITransportDatagramCarrier carrier)
        => carrier is ITransportCarrierInfo info ? info.Kind : TransportCarrierKind.Other;

    /// <summary>Sends one raw IPv4/IPv6 datagram to the client of the given session.</summary>
    public Task SendAsync(uint sessionId, ReadOnlyMemory<byte> rawIp, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (!entry.Session.IsEstablished) throw new InvalidOperationException("session is not established");
            if (entry.Session.IsWaitingForPeer) return Task.CompletedTask;
            DateTime now = DateTime.UtcNow;
            List<byte[]> retained = entry.Session.SendRawIp(rawIp.Span, now, entry.InlineEmitter!);
            if (retained.Count != 0) SendToLocked(retained, entry);
        }
        return Task.CompletedTask;
    }

    /// <summary>
    /// Sends one opaque app payload to the given session on the forced active path as DATA/FRAG with FEC/HARQ/reorder.
    /// Valid raw IPv4/IPv6 reaches DatagramReceived at the client; other bytes reach PayloadReceived.
    /// </summary>
    public Task SendPayloadAsync(uint sessionId, ReadOnlyMemory<byte> payload, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (!entry.Session.IsEstablished) throw new InvalidOperationException("session is not established");
            if (entry.Session.IsWaitingForPeer) return Task.CompletedTask;
            List<byte[]> wires = entry.Session.SendPayload(payload.ToArray(), path, DateTime.UtcNow);
            SendToLocked(wires, entry);
        }
        return Task.CompletedTask;
    }

    /// <summary>Sends an application payload, optionally dropping it instead of fragmenting; returns false when dropped.</summary>
    public Task<bool> TrySendPayloadAsync(uint sessionId, ReadOnlyMemory<byte> payload, byte path, bool noFragment, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        bool sent;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (!entry.Session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = entry.Session.SendPayload(payload.ToArray(), path, DateTime.UtcNow, allowFragment: !noFragment);
            sent = wires.Count != 0;
            if (sent) SendToLocked(wires, entry);
        }
        return Task.FromResult(sent);
    }

    /// <summary>
    /// Sends one opaque upstream stream-layer packet to the given session in an outer latest STREAM frame
    /// on the forced active path. STREAM is single-datagram and bypasses outer FEC and application reorder.
    /// The non-zero token names the stream-layer connection and the peer must have negotiated CapStream.
    /// </summary>
    public Task SendStreamPacketAsync(uint sessionId, uint token, ReadOnlyMemory<byte> streamPacket, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (!entry.Session.IsEstablished) throw new InvalidOperationException("session is not established");
            if (entry.Session.IsWaitingForPeer) return Task.CompletedTask;
            List<byte[]> wires = entry.Session.SendStreamPacket(token, streamPacket.ToArray(), path, DateTime.UtcNow);
            SendStreamToLocked(wires, entry);
        }
        return Task.CompletedTask;
    }

    /// <summary>Sends one raw CapCarry classed STREAM packet (carried channel token and bytes) on the forced active path. Requires negotiated CapCarry.</summary>
    public Task SendCarryStreamPacketAsync(uint sessionId, uint channel, ReadOnlyMemory<byte> streamPacket, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (!entry.Session.IsEstablished) throw new InvalidOperationException("session is not established");
            if (entry.Session.IsWaitingForPeer) return Task.CompletedTask;
            List<byte[]> wires = entry.Session.SendCarryStreamPacket(channel, streamPacket.ToArray(), path, DateTime.UtcNow);
            SendStreamToLocked(wires, entry);
        }
        return Task.CompletedTask;
    }

    /// <summary>Sends a latest fields-only frame with raw WantHops/Hops values on the forced active path. Requires negotiated CapHops.</summary>
    public Task SendFieldsAsync(uint sessionId, IReadOnlyList<TransportField> fields, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (!entry.Session.IsEstablished) throw new InvalidOperationException("session is not established");
            if (entry.Session.IsWaitingForPeer) return Task.CompletedTask;
            List<byte[]> wires = entry.Session.SendFields(fields, path, DateTime.UtcNow);
            SendToLocked(wires, entry);
        }
        return Task.CompletedTask;
    }

    /// <summary>Sends one complete MAP or VIA control frame on the forced active path. Requires negotiated CapMesh.</summary>
    public Task SendMeshFrameAsync(uint sessionId, ReadOnlyMemory<byte> frame, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (!entry.Session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = entry.Session.SendMeshFrame(frame.ToArray(), path, DateTime.UtcNow);
            SendToLocked(wires, entry);
        }
        return Task.CompletedTask;
    }

    /// <summary>Sends mesh-only Held/SeenFrom declarations for a session that negotiated CapMesh.</summary>
    public Task SendMeshFieldsAsync(uint sessionId, IReadOnlyList<TransportField> fields, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (!entry.Session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = entry.Session.SendMeshFields(fields, path, DateTime.UtcNow);
            SendToLocked(wires, entry);
        }
        return Task.CompletedTask;
    }

    /// <summary>Finds the session that declared the given inner host address, if any.</summary>
    public uint? FindSessionByInnerAddress(IPAddress innerAddress)
    {
        ArgumentNullException.ThrowIfNull(innerAddress);
        lock (_gate)
        {
            foreach (SessionEntry entry in _sessions.Values)
            {
                foreach (InnerPrefix prefix in entry.Session.ClientPrefixes)
                    if (prefix.Contains(innerAddress)) return entry.SessionId;
            }
            return null;
        }
    }

    /// <summary>
    /// Atomically replaces the credential set. Sessions whose key was removed or redefined, and
    /// unbound sessions already holding an address a new bound peer reserves, are closed and
    /// reported through SessionClosed; other sessions continue. Handshake reply cache is dropped.
    /// Returns the number of sessions closed.
    /// </summary>
    public int UpdatePeerKeyring(TransportPeerKeyring keyring)
    {
        ArgumentNullException.ThrowIfNull(keyring);
        List<SessionEnded>? ended = null;
        List<CarrierLink>? retiredLinks = null;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _keyring = keyring;
            _handshakeCache.Clear();
            _pieceHandshakes.Clear();
            foreach (SessionEntry entry in new List<SessionEntry>(_sessions.Values))
            {
                if (!_sessions.ContainsKey(entry.SessionId)) continue;
                bool keep = keyring.ContainsDefinition(entry.Credential);
                if (keep && !entry.Credential.IsBound && !entry.Credential.StreamsOnly)
                {
                    foreach (InnerPrefix prefix in entry.Session.ClientPrefixes)
                    {
                        if (keyring.IsAddressReserved(prefix.Address)) { keep = false; break; }
                    }
                }
                if (!keep)
                {
                    entry.Session.Close("peer key removed or changed");
                    AddRetiredLinks(RemoveIfClosedLocked(entry, ref ended), ref retiredLinks);
                }
            }
        }
        RaiseEvents(null, null, null, ended);
        RetireCarriers(retiredLinks);
        return ended?.Count ?? 0;
    }

    private int ReceiveOnce(Span<byte> buffer, out EndPoint remote)
    {
        Socket socket = _socket!;
        EndPoint endpoint = new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        int received = socket.ReceiveFrom(buffer, SocketFlags.None, ref endpoint);
        remote = endpoint;
        return received;
    }

    private void OnServerDatagram(ReadOnlySpan<byte> datagram, EndPoint remote)
    {
        if (_disposed) return;
        HandleIncoming(datagram, (IPEndPoint)remote);
    }

    private void TickOnce()
    {
        List<ServerDatagram>? deliveries = null;
        List<ServerPayload>? payloads = null;
        List<ServerStreamPacket>? streams = null;
        List<ServerCarryStreamPacket>? carries = null;
        List<ServerFields>? fields = null;
        List<ServerMeshFrame>? meshFrames = null;
        List<ServerFields>? meshFields = null;
        List<ServerSessionInfo>? updated = null;
        List<SessionEnded>? ended = null;
        List<CarrierLink>? retiredLinks = null;
        List<ServerRestStatus>? restChanges = null;
        lock (_gate)
        {
            if (_disposed) return;
            DateTime now = DateTime.UtcNow;
            PruneCacheLocked(now);
            foreach (SessionEntry entry in new List<SessionEntry>(_sessions.Values))
            {
                if (!_sessions.ContainsKey(entry.SessionId)) continue;
                SendToLocked(entry.Session.Tick(now), entry);
                if (entry.Session.RestState == TransportRestState.Expired)
                {
                    restChanges ??= new List<ServerRestStatus>();
                    restChanges.Add(CaptureRestStatus(entry));
                }
                DrainReadyLocked(entry, now, ref deliveries);
                DrainLanesLocked(entry, ref payloads, ref streams, ref carries, ref fields, ref meshFrames, ref meshFields);
                CaptureUpdateLocked(entry, ref updated);
                AddRetiredLinks(RemoveIfClosedLocked(entry, ref ended), ref retiredLinks);
            }
            EnforceWaitingCapacityLocked(now, ref ended, ref retiredLinks);
        }
        RaiseRestStateChanges(restChanges);
        RaiseEvents(null, updated, deliveries, ended);
        Raise(PayloadReceived, payloads);
        Raise(StreamPacketReceived, streams);
        Raise(CarryStreamPacketReceived, carries);
        Raise(FieldsReceived, fields);
        Raise(MeshFrameReceived, meshFrames);
        Raise(MeshFieldsReceived, meshFields);
        RetireCarriers(retiredLinks);
    }

    private static void OnLoopFault(Exception ex) { _ = ex; }

    private void HandleIncoming(ReadOnlySpan<byte> datagram, IPEndPoint remote)
    {
        List<ServerDatagram>? deliveries = null;
        List<ServerPayload>? payloads = null;
        List<ServerStreamPacket>? streams = null;
        List<ServerCarryStreamPacket>? carries = null;
        List<ServerFields>? fields = null;
        List<ServerMeshFrame>? meshFrames = null;
        List<ServerFields>? meshFields = null;
        List<ServerSessionInfo>? opened = null;
        List<ServerSessionInfo>? updated = null;
        List<SessionEnded>? ended = null;
        List<CarrierLink>? retiredLinks = null;
        lock (_gate)
        {
            if (_disposed) return;
            DateTime now = DateTime.UtcNow;
            if (datagram.Length < 4) return;
            uint prefix = BinaryPrimitives.ReadUInt32BigEndian(datagram);
            if (prefix == 0)
            {
                HandleInitLocked(datagram.ToArray(), remote, carrier: null, now, ref opened, ref ended, ref retiredLinks);
            }
            else
            {
                if (datagram.Length < 12) return;
                if (!_sessions.TryGetValue(prefix, out SessionEntry? entry)) return;
                List<byte[]> replies = entry.Session.HandleDatagram(datagram, now);
                if (entry.Session.LastOpenedPath is byte receivedPath)
                {
                    entry.PathRemotes[receivedPath] = remote;
                    if (entry.PathCarriers.Remove(receivedPath, out CarrierLink? displaced))
                    {
                        entry.FakeTcpPaths.Remove(receivedPath);
                        displaced.Closed = true;
                        displaced.Complete();
                        _carriers.Remove(displaced);
                        retiredLinks ??= new List<CarrierLink>();
                        retiredLinks.Add(displaced);
                        ApplyApartLocked(entry);
                    }
                    if (receivedPath == 0) entry.RemoteEndPoint = remote;
                }
                SendToLocked(replies, entry);
                DrainReadyLocked(entry, now, ref deliveries);
                DrainLanesLocked(entry, ref payloads, ref streams, ref carries, ref fields, ref meshFrames, ref meshFields);
                CaptureUpdateLocked(entry, ref updated);
                AddRetiredLinks(RemoveIfClosedLocked(entry, ref ended), ref retiredLinks);
            }
        }
        RaiseEvents(opened, updated, deliveries, ended);
        Raise(PayloadReceived, payloads);
        Raise(StreamPacketReceived, streams);
        Raise(CarryStreamPacketReceived, carries);
        Raise(FieldsReceived, fields);
        Raise(MeshFrameReceived, meshFrames);
        Raise(MeshFieldsReceived, meshFields);
        RetireCarriers(retiredLinks);
    }

    private void HandleInitLocked(byte[] datagram, IPEndPoint? remote, CarrierLink? carrier, DateTime now, ref List<ServerSessionInfo>? opened,
        ref List<SessionEnded>? ended, ref List<CarrierLink>? retiredLinks)
    {
        if (datagram.Length < HandshakeCodec.MinDatagram) return;
        IPEndPoint replyRemote = remote ?? (carrier?.Carrier is ITransportCarrierInfo info && info.RemoteEndPoint is IPEndPoint carrierRemote
            ? carrierRemote : UnspecifiedRemote);
        // A relay UDP ingress presents one carrier per client source endpoint. In-pieces
        // handshakes carried by those links still share one source address across all of the
        // client's ports, exactly as on a bare UDP socket. Only UDP carriers that expose a
        // real remote endpoint take this path; other carrier handshakes keep their old flow.
        IPEndPoint? pieceRemote = remote ?? RemoteOfCarrier(carrier);
        bool pieceOverCarrier = carrier is { Kind: TransportCarrierKind.Udp } && pieceRemote != null;
        HandshakeInitMessage? hello = null;
        TransportPeer? credential = null;
        bool authFailed = false;
        foreach (TransportPeer candidate in _keyring.Keys)
        {
            HandshakeError error = HandshakeCodec.TryParseInit(datagram, candidate.PskSpan, out HandshakeInitMessage? parsed);
            if (error == HandshakeError.None && parsed != null)
            {
                if (hello == null) { hello = parsed; credential = candidate; }
            }
            else if (error == HandshakeError.AuthFailed)
            {
                authFailed = true;
            }
        }
        if (hello == null || credential == null)
        {
            if (authFailed) Counters.Inc(ref _serverCounters.AuthFailures);
            return;
        }
        if (credential.IsRefused)
        {
            Counters.Inc(ref _serverCounters.RefusedHandshakes);
            return;
        }
        TransportPeerAdmission admission;
        try
        {
            admission = _peerAdmission != null
                ? _peerAdmission(credential)
                : credential.StreamsOnly ? TransportPeerAdmission.RefuseSilently : TransportPeerAdmission.Allow;
        }
        catch
        {
            admission = TransportPeerAdmission.RefuseSilently;
        }
        if (admission != TransportPeerAdmission.Allow)
        {
            Counters.Inc(ref _serverCounters.RefusedHandshakes);
            return;
        }
        string key = Convert.ToHexString(hello.Ephemeral);
        byte[] fingerprint = credential.Fingerprint.ToArray();
        if (_handshakeCache.TryGetValue(key, out CachedHandshake? cached))
        {
            bool sameRoute = cached.Carrier != null
                ? ReferenceEquals(cached.Carrier, carrier)
                : carrier == null && remote != null && cached.RemoteEndPoint.Equals(remote);
            if (!sameRoute || !CryptographicOperations.FixedTimeEquals(cached.Fingerprint, fingerprint))
            {
                Counters.Inc(ref _serverCounters.ReplayRejected);
                return;
            }
            if (now - cached.At > TimeSpan.FromSeconds(SkewSeconds)) _handshakeCache.Remove(key);
            else
            {
                SendReplyLocked(new List<byte[]> { cached.Response }, cached.RemoteEndPoint, cached.Carrier);
                Counters.Inc(ref _serverCounters.HandshakeRetransmits);
                return;
            }
        }
        long nowSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        bool supportsLatest = hello.MinVersion <= LatestCapabilities.Version && hello.MaxVersion >= LatestCapabilities.Version;
        bool offersRequired = (hello.Capabilities & LatestCapabilities.Required) == LatestCapabilities.Required;
        // §3.7 in-pieces handshake: field 5 in an init carries part of the ML-KEM encapsulation
        // key. Without it, with the option off, or on a carrier with no addressable UDP remote,
        // this server behaves as a responder that knows nothing of pieces: it answers the first
        // init and §6 follows.
        if (hello.Piece != null && _options.HandshakeInPiecesEnabled && (remote != null || pieceOverCarrier))
        {
            if (carrier is { BoundSessionId: not null })
            {
                Counters.Inc(ref _serverCounters.ReplayRejected);
                return;
            }
            if (Math.Abs(nowSeconds - hello.TimestampSeconds) > SkewSeconds)
            {
                Counters.Inc(ref _serverCounters.SessionsRejected);
                return;
            }
            if (!supportsLatest || !offersRequired)
            {
                byte[] refusal = HandshakeCodec.BuildRefusal(credential.PskSpan, hello.Ephemeral, nowSeconds, LatestCapabilities.Version, LatestCapabilities.Version, LatestCapabilities.OfferedBy(_options));
                SendReplyLocked(new List<byte[]> { refusal }, pieceRemote!, carrier);
                Counters.Inc(ref _serverCounters.SessionsRejected);
                return;
            }
            HandlePieceInitLocked(hello, key, pieceRemote!, carrier, credential, fingerprint, now, nowSeconds, ref opened, ref ended, ref retiredLinks);
            return;
        }
        if (_pieceHandshakes.ContainsKey(key))
        {
            // A piece handshake that already got first pieces cannot restart as an ordinary
            // single-datagram handshake under the same ephC. Repeated piece inits are also
            // refused rather than being mistaken for an unaware old responder's retransmit cache.
            Counters.Inc(ref _serverCounters.ReplayRejected);
            return;
        }
        // A carrier is bound only by the first authenticated packet, so while a handshake is
        // pending the same link may carry several outstanding attempts (§3.6), each with its
        // own fresh ephC. Once bound, a further handshake on that link is refused as replay.
        if (carrier is { BoundSessionId: not null })
        {
            Counters.Inc(ref _serverCounters.ReplayRejected);
            return;
        }
        if (Math.Abs(nowSeconds - hello.TimestampSeconds) > SkewSeconds)
        {
            Counters.Inc(ref _serverCounters.SessionsRejected);
            return;
        }
        if (!supportsLatest || !offersRequired)
        {
            byte[] refusal = HandshakeCodec.BuildRefusal(credential.PskSpan, hello.Ephemeral, nowSeconds, LatestCapabilities.Version, LatestCapabilities.Version, LatestCapabilities.OfferedBy(_options));
            SendReplyLocked(new List<byte[]> { refusal }, replyRemote, carrier);
            Counters.Inc(ref _serverCounters.SessionsRejected);
            return;
        }
        EvictWaitingForHandshakeLocked(now, ref ended, ref retiredLinks);
        if (_options.MaxSessions > 0 && _sessions.Count >= _options.MaxSessions)
        {
            byte[] refusal = HandshakeCodec.BuildRefusal(credential.PskSpan, hello.Ephemeral, nowSeconds, LatestCapabilities.Version, LatestCapabilities.Version, LatestCapabilities.OfferedBy(_options));
            SendReplyLocked(new List<byte[]> { refusal }, replyRemote, carrier);
            Counters.Inc(ref _serverCounters.CapacityRejected);
            Counters.Inc(ref _serverCounters.SessionsRejected);
            return;
        }
        byte[] serverPrivate = new byte[32];
        byte[] serverPublic = new byte[32];
        X25519Agreement.GenerateKeyPair(serverPrivate, serverPublic);
        byte[] shared = X25519Agreement.DeriveSharedSecret(serverPrivate, hello.Ephemeral);
        uint sessionId;
        do { sessionId = BinaryPrimitives.ReadUInt32BigEndian(RandomNumberGenerator.GetBytes(4)); }
        while (sessionId == 0 || _sessions.ContainsKey(sessionId));
        byte[] response = HandshakeCodec.BuildResponse(credential.PskSpan, hello.Ephemeral, serverPublic, nowSeconds, sessionId,
            LatestCapabilities.Version, LatestCapabilities.OfferedBy(_options));
        IReadOnlyList<InnerPrefix>? credentialAllowed = credential.StreamsOnly
            ? Array.Empty<InnerPrefix>()
            : credential.IsBound ? credential.AllowedClientPrefixes : null;
        Func<IPAddress, bool>? reservedCheck = !credential.StreamsOnly && !credential.IsBound
            ? address => _keyring.IsAddressReserved(address)
            : null;
        var session = new LatestSession(credential.Psk.ToArray(), isClient: false, sessionId, hello.Ephemeral, serverPublic, shared,
            LatestCapabilities.OfferedBy(_options), hello.Capabilities, _options, now, TimeSpan.FromMilliseconds(100),
            credentialAllowed, reservedCheck, rawIpDisabled: credential.StreamsOnly,
            ipv6Path: replyRemote.AddressFamily == AddressFamily.InterNetworkV6);
        var entry = new SessionEntry
        {
            SessionId = sessionId,
            RemoteEndPoint = replyRemote,
            Session = session,
            Credential = credential,
            OpenedAt = now,
        };
        entry.InlineEmitter = (path, wire) => SendInlineWireLocked(entry, path, wire);
        _sessions[sessionId] = entry;
        if (remote != null) entry.PathRemotes[0] = remote;
        // The carrier stays unbound while this handshake is pending. The first authenticated
        // packet names its session and binds the link in HandleCarrierDatagram, so retries sent
        // with fresh ephCs on one persistent carrier (fake-TCP, carried channel) can coexist.
        if (carrier != null) (carrier.PendingHandshakes ??= new HashSet<uint>()).Add(sessionId);
        _handshakeCache[key] = new CachedHandshake { RemoteEndPoint = replyRemote, SessionId = sessionId, Response = response, Fingerprint = fingerprint, At = now, Carrier = carrier };
        PruneCacheLocked(now);
        Counters.Inc(ref _serverCounters.HandshakesCompleted);
        Counters.Inc(ref _serverCounters.SessionsAccepted);
        SendReplyLocked(new List<byte[]> { response }, replyRemote, carrier);
        opened ??= new List<ServerSessionInfo>();
        opened.Add(CaptureInfo(entry));
    }

    private void HandlePieceInitLocked(HandshakeInitMessage hello, string key, IPEndPoint remote, CarrierLink? carrier, TransportPeer credential,
        byte[] fingerprint, DateTime now, long nowSeconds, ref List<ServerSessionInfo>? opened, ref List<SessionEnded>? ended, ref List<CarrierLink>? retiredLinks)
    {
        HandshakePiece piece = hello.Piece!;
        if (!HandshakePieces.MatchesShape(piece, ProtocolV2.MlKem768EncapsulationKeySize))
        {
            Counters.Inc(ref _serverCounters.ReplayRejected);
            return;
        }
        if (!_pieceHandshakes.TryGetValue(key, out PieceHandshake? state))
        {
            EvictWaitingForHandshakeLocked(now, ref ended, ref retiredLinks);
            if (_options.MaxSessions > 0 && _sessions.Count >= _options.MaxSessions)
            {
                byte[] refusal = HandshakeCodec.BuildRefusal(credential.PskSpan, hello.Ephemeral, nowSeconds, LatestCapabilities.Version, LatestCapabilities.Version, LatestCapabilities.OfferedBy(_options));
                SendReplyLocked(new List<byte[]> { refusal }, remote, carrier);
                Counters.Inc(ref _serverCounters.CapacityRejected);
                Counters.Inc(ref _serverCounters.SessionsRejected);
                return;
            }
            PrunePieceHandshakesLocked(now);
            if (_pieceHandshakes.Count >= MaxPieceHandshakes) EvictPieceHandshakeLocked();
            state = new PieceHandshake
            {
                At = now,
                LastAt = now,
                SourceAddress = remote.Address,
                Fingerprint = fingerprint,
                Ephemeral = hello.Ephemeral,
                Credential = credential,
                PeerCapabilities = hello.Capabilities,
                Key = new HandshakePieceAssembler(ProtocolV2.MlKem768EncapsulationKeySize),
            };
            HandshakePieceResult first = state.Key.TryAdd(piece);
            if (first is HandshakePieceResult.Rejected or HandshakePieceResult.LimitReached)
            {
                Counters.Inc(ref _serverCounters.ReplayRejected);
                return;
            }
            // Nothing is answered before n independent pieces of the key have arrived.
            if (carrier != null) state.Carriers.Add(carrier);
            _pieceHandshakes[key] = state;
            return;
        }
        if (!CryptographicOperations.FixedTimeEquals(state.Fingerprint, fingerprint) || !ReferenceEquals(state.Credential, credential)
            || !state.SourceAddress.Equals(remote.Address) || piece.Sources != state.Key.Sources)
        {
            Counters.Inc(ref _serverCounters.ReplayRejected);
            return;
        }
        if (now - state.At > PieceHandshakeLifetime || (!state.Complete && now - state.LastAt > PieceHandshakeIdle))
        {
            _pieceHandshakes.Remove(key);
            Counters.Inc(ref _serverCounters.ReplayRejected);
            return;
        }
        state.LastAt = now;
        if (carrier != null)
        {
            if (!state.Complete) state.Carriers.Add(carrier);
            else if (_sessions.TryGetValue(state.SessionId, out SessionEntry? session) && !carrier.Closed)
                session.HandshakeCarriers.Add(carrier);
        }
        if (!state.Complete)
        {
            HandshakePieceResult result = state.Key.TryAdd(piece);
            if (result == HandshakePieceResult.Rejected)
            {
                Counters.Inc(ref _serverCounters.ReplayRejected);
                return;
            }
            if (result != HandshakePieceResult.Complete) return;
            CompletePieceHandshakeLocked(state, key, now, nowSeconds, remote, carrier, ref opened, ref ended, ref retiredLinks);
            return;
        }
        // After completion each new key piece (a new which) earns one further ciphertext piece
        // at the port it came from; recorded duplicates and anything beyond the bounded answer
        // budget are ignored without an answer.
        if (state.AnsweredWhich!.Contains(piece.Which)) return;
        if (state.ResponsesSent >= MaxPieceResponses) return;
        int sources = state.Key.Sources;
        byte[] ciphertextSource = piece.Which < sources
            ? state.CiphertextSources![piece.Which]
            : HandshakePieces.Repair((byte)sources, piece.Which, state.CiphertextSources!);
        byte[] response = HandshakeCodec.BuildResponse(state.Credential.PskSpan, state.Ephemeral, state.ServerPublic!, nowSeconds,
            state.SessionId, LatestCapabilities.Version, LatestCapabilities.OfferedBy(_options),
            HandshakePieces.EncodeField((byte)sources, piece.Which, ciphertextSource));
        state.AnsweredWhich.Add(piece.Which);
        state.ResponsesSent++;
        SendReplyLocked(new List<byte[]> { response }, remote, carrier);
    }

    private void CompletePieceHandshakeLocked(PieceHandshake state, string key, DateTime now, long nowSeconds, IPEndPoint remote, CarrierLink? carrier,
        ref List<ServerSessionInfo>? opened, ref List<SessionEnded>? ended, ref List<CarrierLink>? retiredLinks)
    {
        EvictWaitingForHandshakeLocked(now, ref ended, ref retiredLinks);
        if (_options.MaxSessions > 0 && _sessions.Count >= _options.MaxSessions)
        {
            _pieceHandshakes.Remove(key);
            byte[] refusal = HandshakeCodec.BuildRefusal(state.Credential.PskSpan, state.Ephemeral, nowSeconds, LatestCapabilities.Version, LatestCapabilities.Version, LatestCapabilities.OfferedBy(_options));
            SendReplyLocked(new List<byte[]> { refusal }, remote, carrier);
            Counters.Inc(ref _serverCounters.CapacityRejected);
            Counters.Inc(ref _serverCounters.SessionsRejected);
            return;
        }
        byte[] encapsulationKey = state.Key.Value!;
        MlKemEncapsulationResult encapsulated = MlKem768.Encapsulate(encapsulationKey);
        byte[] ciphertext = encapsulated.Ciphertext;
        TransportPeer credential = state.Credential;
        byte[] serverPrivate = new byte[32];
        byte[] serverPublic = new byte[32];
        X25519Agreement.GenerateKeyPair(serverPrivate, serverPublic);
        byte[] shared = X25519Agreement.DeriveSharedSecret(serverPrivate, state.Ephemeral);
        uint sessionId;
        do { sessionId = BinaryPrimitives.ReadUInt32BigEndian(RandomNumberGenerator.GetBytes(4)); }
        while (sessionId == 0 || _sessions.ContainsKey(sessionId));
        IReadOnlyList<InnerPrefix>? credentialAllowed = credential.StreamsOnly
            ? Array.Empty<InnerPrefix>()
            : credential.IsBound ? credential.AllowedClientPrefixes : null;
        Func<IPAddress, bool>? reservedCheck = !credential.StreamsOnly && !credential.IsBound
            ? address => _keyring.IsAddressReserved(address)
            : null;
        // §8.1 hybrid keys: both the X25519 shared secret and the ML-KEM shared secret from the
        // rebuilt in-pieces key feed the first derivation; the session starts directly under the
        // upgraded phase-one keys with the key-phase bit set, and no KEM frame ever crosses.
        var session = new LatestSession(credential.Psk.ToArray(), isClient: false, sessionId, state.Ephemeral, serverPublic, shared,
            LatestCapabilities.OfferedBy(_options), state.PeerCapabilities, _options, now, TimeSpan.FromMilliseconds(100),
            credentialAllowed, reservedCheck, rawIpDisabled: credential.StreamsOnly,
            ipv6Path: remote.AddressFamily == AddressFamily.InterNetworkV6,
            hybridKemSharedSecret: encapsulated.SharedSecret, hybridEncapsulationKey: encapsulationKey, hybridCiphertext: ciphertext);
        var entry = new SessionEntry
        {
            SessionId = sessionId,
            RemoteEndPoint = remote,
            Session = session,
            Credential = credential,
            OpenedAt = now,
        };
        entry.InlineEmitter = (path, wire) => SendInlineWireLocked(entry, path, wire);
        _sessions[sessionId] = entry;
        entry.PathRemotes[0] = remote;
        // Path 0 binds on the client's first authenticated session packet as on any carrier
        // handshake. Until then every ingress link that contributed a piece belongs to this
        // session; unbound ones must be retired with it rather than lingering in the front.
        foreach (CarrierLink link in state.Carriers)
            if (!link.Closed) entry.HandshakeCarriers.Add(link);
        byte sources = (byte)state.Key.Sources;
        byte[][] ciphertextSources = HandshakePieces.Split(ciphertext, sources);
        ulong offered = LatestCapabilities.OfferedBy(_options);
        var responses = new List<byte[]>(sources);
        var answered = new HashSet<byte>();
        for (int i = 0; i < sources; i++)
        {
            responses.Add(HandshakeCodec.BuildResponse(credential.PskSpan, state.Ephemeral, serverPublic, nowSeconds, sessionId,
                LatestCapabilities.Version, offered, HandshakePieces.EncodeField(sources, (byte)i, ciphertextSources[i])));
            answered.Add((byte)i);
        }
        state.Complete = true;
        state.ServerPublic = serverPublic;
        state.CiphertextSources = ciphertextSources;
        state.SessionId = sessionId;
        state.AnsweredWhich = answered;
        state.ResponsesSent = sources;
        state.LastAt = now;
        Counters.Inc(ref _serverCounters.HandshakesCompleted);
        Counters.Inc(ref _serverCounters.SessionsAccepted);
        SendReplyLocked(responses, remote, carrier);
        opened ??= new List<ServerSessionInfo>();
        opened.Add(CaptureInfo(entry));
    }

    private static bool IsPieceHandshakeExpired(PieceHandshake state, DateTime now)
        => now - state.At > PieceHandshakeLifetime || (!state.Complete && now - state.LastAt > PieceHandshakeIdle);

    private void PrunePieceHandshakesLocked(DateTime now)
    {
        List<string>? expired = null;
        foreach (var pair in _pieceHandshakes)
            if (IsPieceHandshakeExpired(pair.Value, now)) (expired ??= new List<string>()).Add(pair.Key);
        if (expired != null) foreach (string old in expired) _pieceHandshakes.Remove(old);
    }

    private void EvictPieceHandshakeLocked()
    {
        string? oldestIncomplete = null;
        DateTime oldestIncompleteAt = DateTime.MaxValue;
        string? oldestAny = null;
        DateTime oldestAnyAt = DateTime.MaxValue;
        foreach (var pair in _pieceHandshakes)
        {
            if (!pair.Value.Complete && pair.Value.LastAt < oldestIncompleteAt)
            {
                oldestIncompleteAt = pair.Value.LastAt;
                oldestIncomplete = pair.Key;
            }
            if (pair.Value.LastAt < oldestAnyAt)
            {
                oldestAnyAt = pair.Value.LastAt;
                oldestAny = pair.Key;
            }
        }
        string? victim = oldestIncomplete ?? oldestAny;
        if (victim != null) _pieceHandshakes.Remove(victim);
    }

    private void HandleCarrierDatagram(CarrierLink link, ReadOnlyMemory<byte> wire)
    {
        ReadOnlySpan<byte> datagram = wire.Span;
        List<ServerDatagram>? deliveries = null;
        List<ServerPayload>? payloads = null;
        List<ServerStreamPacket>? streams = null;
        List<ServerCarryStreamPacket>? carries = null;
        List<ServerFields>? fields = null;
        List<ServerMeshFrame>? meshFrames = null;
        List<ServerFields>? meshFields = null;
        List<ServerSessionInfo>? opened = null;
        List<ServerSessionInfo>? updated = null;
        List<SessionEnded>? ended = null;
        List<CarrierLink>? retiredLinks = null;
        lock (_gate)
        {
            if (_disposed || link.Closed) return;
            DateTime now = DateTime.UtcNow;
            if (datagram.Length < 4) return;
            uint prefix = BinaryPrimitives.ReadUInt32BigEndian(datagram);
            if (prefix == 0)
            {
                HandleInitLocked(wire.ToArray(), remote: null, link, now, ref opened, ref ended, ref retiredLinks);
            }
            else
            {
                if (datagram.Length < 12) return;
                if (!_sessions.TryGetValue(prefix, out SessionEntry? entry)) return;
                if (link.BoundSessionId is uint bound && bound != prefix) return;
                List<byte[]> replies = entry.Session.HandleDatagram(datagram, now);
                if (entry.Session.LastOpenedPath is byte receivedPath)
                    BindCarrierPathLocked(entry, link, receivedPath);
                SendToLocked(replies, entry);
                DrainReadyLocked(entry, now, ref deliveries);
                DrainLanesLocked(entry, ref payloads, ref streams, ref carries, ref fields, ref meshFrames, ref meshFields);
                CaptureUpdateLocked(entry, ref updated);
                AddRetiredLinks(RemoveIfClosedLocked(entry, ref ended), ref retiredLinks);
            }
        }
        RaiseEvents(opened, updated, deliveries, ended);
        Raise(PayloadReceived, payloads);
        Raise(StreamPacketReceived, streams);
        Raise(CarryStreamPacketReceived, carries);
        Raise(FieldsReceived, fields);
        Raise(MeshFrameReceived, meshFrames);
        Raise(MeshFieldsReceived, meshFields);
        RetireCarriers(retiredLinks);
    }

    private bool BindCarrierPathLocked(SessionEntry entry, CarrierLink link, byte path)
    {
        if (path >= PacketLayer.MaxPaths || link.Closed || !_carriers.Contains(link)) return false;
        if (link.BoundSessionId is uint bound && bound != entry.SessionId) return false;
        if (entry.PathCarriers.TryGetValue(path, out CarrierLink? existing) && !ReferenceEquals(existing, link)) return false;
        if (link.BoundPath is byte oldPath && oldPath != path
            && entry.PathCarriers.TryGetValue(oldPath, out CarrierLink? oldLink) && ReferenceEquals(oldLink, link))
        {
            entry.PathCarriers.Remove(oldPath);
            entry.FakeTcpPaths.Remove(oldPath);
        }
        link.BoundSessionId = entry.SessionId;
        link.BoundPath = path;
        link.PendingHandshakes?.Remove(entry.SessionId);
        entry.HandshakeCarriers.Remove(link);
        entry.PathCarriers[path] = link;
        entry.PathRemotes.Remove(path);
        if (link.Kind == TransportCarrierKind.FakeTcp) entry.FakeTcpPaths.Add(path);
        else entry.FakeTcpPaths.Remove(path);
        ApplyApartLocked(entry);
        if (entry.PendingCarrierOutputs is { } pendingOutputs
            && pendingOutputs.Remove(path, out PendingCarrierOutput? pending))
        {
            foreach (byte[] wire in pending.Wires) link.Send(wire);
        }
        return true;
    }

    private static IPEndPoint? RemoteOfCarrier(CarrierLink? carrier)
        => carrier?.Carrier is ITransportCarrierInfo info && info.RemoteEndPoint is IPEndPoint remote ? remote : null;

    private static void ApplyApartLocked(SessionEntry entry)
    {
        if (entry.FakeTcpPaths.Count == 1)
        {
            foreach (byte path in entry.FakeTcpPaths) entry.Session.SetApartPath(path);
        }
        else
        {
            entry.Session.ClearApartPath();
        }
    }

    private void HandleCarrierClosed(CarrierLink link, Exception? error)
    {
        List<ServerSessionInfo>? updated = null;
        List<SessionEnded>? ended = null;
        List<CarrierLink>? retiredLinks = null;
        List<ServerRestStatus>? restChanges = null;
        lock (_gate)
        {
            if (_disposed || link.Closed) return;
            link.Closed = true;
            link.Complete();
            _carriers.Remove(link);
            if (link.PendingHandshakes is { Count: > 0 })
            {
                foreach (uint pendingId in link.PendingHandshakes)
                {
                    if (!_sessions.TryGetValue(pendingId, out SessionEntry? pendingEntry)) continue;
                    if (pendingEntry.Session.IsEstablished) continue;
                    pendingEntry.Session.Close("handshake carrier closed" + (error != null ? ": " + error.Message : string.Empty));
                    AddRetiredLinks(RemoveIfClosedLocked(pendingEntry, ref ended), ref retiredLinks);
                }
                link.PendingHandshakes.Clear();
            }
            if (link.BoundSessionId is uint sessionId && _sessions.TryGetValue(sessionId, out SessionEntry? entry))
            {
                if (link.BoundPath is byte path && entry.PathCarriers.TryGetValue(path, out CarrierLink? current) && ReferenceEquals(current, link))
                {
                    entry.PathCarriers.Remove(path);
                    entry.FakeTcpPaths.Remove(path);
                    entry.Session.DisablePath(path);
                    ApplyApartLocked(entry);
                    if (entry.PathCarriers.Count == 0 && entry.PathRemotes.Count == 0)
                    {
                        if (_options.RestOnCarrierLoss && entry.Session.IsEstablished && !entry.Session.IsResting)
                            BeginRestLocked(entry, DateTime.UtcNow, _options.RestRetention, ref ended, ref retiredLinks, ref restChanges);
                        else
                            entry.Session.Close("all session carriers closed" + (error != null ? ": " + error.Message : string.Empty));
                    }
                }
                CaptureUpdateLocked(entry, ref updated);
                AddRetiredLinks(RemoveIfClosedLocked(entry, ref ended), ref retiredLinks);
            }
            retiredLinks ??= new List<CarrierLink>();
            retiredLinks.Add(link);
        }
        RaiseRestStateChanges(restChanges);
        RaiseEvents(null, updated, null, ended);
        RetireCarriers(retiredLinks);
    }

    private static ServerRestStatus CaptureRestStatus(SessionEntry entry)
        => new(entry.SessionId, entry.Credential.Name, entry.Session.RestState, entry.Session.RestSinceUtc, entry.Session.RestUntilUtc);

    private int EffectiveMaxWaitingSessions()
    {
        if (_options.MaxWaitingSessions > 0) return _options.MaxWaitingSessions;
        long memory = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
        if (memory <= 0) memory = 512L * 1024 * 1024;
        long budget = Math.Max(256L * 1024, memory / 8);
        return (int)Math.Clamp(budget / (256L * 1024), 1, int.MaxValue);
    }

    private SessionEntry? OldestWaitingSessionLocked()
    {
        SessionEntry? oldest = null;
        foreach (SessionEntry other in _sessions.Values)
        {
            if (!other.Session.IsWaitingForPeer) continue;
            if (oldest == null || other.Session.LastHeardUtc < oldest.Session.LastHeardUtc) oldest = other;
        }
        return oldest;
    }

    /// <summary>Keeps the number of CapWaits sleepers within MaxWaitingSessions (or the automatic memory budget), evicting the longest-silent first. Must run under _gate.</summary>
    private int EnforceWaitingCapacityLocked(DateTime now, ref List<SessionEnded>? ended, ref List<CarrierLink>? retiredLinks)
    {
        int max = EffectiveMaxWaitingSessions();
        int evicted = 0;
        while (true)
        {
            int waiting = 0;
            foreach (SessionEntry other in _sessions.Values) if (other.Session.IsWaitingForPeer) waiting++;
            if (waiting <= max) break;
            SessionEntry? oldest = OldestWaitingSessionLocked();
            if (oldest == null) break;
            oldest.Session.Close("wait retention capacity exceeded");
            AddRetiredLinks(RemoveIfClosedLocked(oldest, ref ended), ref retiredLinks);
            evicted++;
        }
        return evicted;
    }

    /// <summary>Makes room for a freshly admitted session by evicting waiting (not active) sessions, longest-silent first. Must run under _gate.</summary>
    private int EvictWaitingForHandshakeLocked(DateTime now, ref List<SessionEnded>? ended, ref List<CarrierLink>? retiredLinks)
    {
        if (_options.MaxSessions <= 0) return 0;
        int evicted = 0;
        while (_sessions.Count >= _options.MaxSessions)
        {
            SessionEntry? oldest = OldestWaitingSessionLocked();
            if (oldest == null) break;
            oldest.Session.Close("waiting session evicted for new session");
            AddRetiredLinks(RemoveIfClosedLocked(oldest, ref ended), ref retiredLinks);
            evicted++;
        }
        return evicted;
    }

    /// <summary>
    /// Puts an established entry to rest, detaches every carrier and endpoint and enforces
    /// MaxRetainedSessions by expiring the oldest other resting sessions. Must run under _gate.
    /// </summary>
    private ServerRestStatus BeginRestLocked(SessionEntry entry, DateTime now, TimeSpan retention,
        ref List<SessionEnded>? ended, ref List<CarrierLink>? retiredLinks, ref List<ServerRestStatus>? restChanges)
    {
        entry.Session.BeginRest(now, retention);
        var detached = new List<CarrierLink>();
        foreach (CarrierLink link in entry.PathCarriers.Values.Distinct())
        {
            if (link.Closed) continue;
            link.Closed = true;
            link.Complete();
            _carriers.Remove(link);
            detached.Add(link);
        }
        entry.PathCarriers.Clear();
        entry.FakeTcpPaths.Clear();
        entry.PathRemotes.Clear();
        AddRetiredLinks(detached.ToArray(), ref retiredLinks);
        ServerRestStatus resting = CaptureRestStatus(entry);
        restChanges ??= new List<ServerRestStatus>();
        restChanges.Add(resting);
        int max = _options.MaxRetainedSessions;
        while (max > 0)
        {
            int count = 0;
            SessionEntry? oldest = null;
            foreach (SessionEntry other in _sessions.Values)
            {
                if (!other.Session.IsResting) continue;
                count++;
                if (ReferenceEquals(other, entry)) continue;
                if (oldest == null || other.Session.RestSinceUtc.GetValueOrDefault(DateTime.MinValue) < oldest.Session.RestSinceUtc.GetValueOrDefault(DateTime.MinValue))
                    oldest = other;
            }
            if (count <= max || oldest == null) break;
            var expired = new ServerRestStatus(oldest.SessionId, oldest.Credential.Name, TransportRestState.Expired,
                oldest.Session.RestSinceUtc, oldest.Session.RestUntilUtc);
            restChanges.Add(expired);
            oldest.Session.Close("rest retention capacity exceeded");
            AddRetiredLinks(RemoveIfClosedLocked(oldest, ref ended), ref retiredLinks);
        }
        return resting;
    }

    private void RaiseRestStateChanges(List<ServerRestStatus>? changes) => Raise(RestStateChanged, changes);

    private static ServerSessionInfo CaptureInfo(SessionEntry entry)
    {
        return new ServerSessionInfo(entry.SessionId, entry.RemoteEndPoint, entry.Session.IsEstablished,
            entry.Session.ClientPrefixes.ToArray(), entry.Credential.Name, entry.OpenedAt, entry.Session.Statistics(), entry.Session.NegotiatedCapabilities);
    }

    private static void CaptureUpdateLocked(SessionEntry entry, ref List<ServerSessionInfo>? updated)
    {
        if (entry.Session.IsClosed) return;
        bool established = entry.Session.IsEstablished;
        IReadOnlyList<InnerPrefix> prefixes = entry.Session.ClientPrefixes;
        if (established == entry.LastEstablished && PrefixesEqual(prefixes, entry.LastReportedPrefixes)) return;
        entry.LastEstablished = established;
        entry.LastReportedPrefixes = prefixes.Count == 0 ? Array.Empty<InnerPrefix>() : prefixes.ToArray();
        updated ??= new List<ServerSessionInfo>();
        updated.Add(CaptureInfo(entry));
    }

    private static bool PrefixesEqual(IReadOnlyList<InnerPrefix> current, InnerPrefix[] last)
    {
        if (current.Count != last.Length) return false;
        for (int i = 0; i < last.Length; i++) if (!current[i].Equals(last[i])) return false;
        return true;
    }

    private void PruneCacheLocked(DateTime now)
    {
        PrunePieceHandshakesLocked(now);
        var expired = new List<string>();
        foreach (var pair in _handshakeCache)
            if (now - pair.Value.At > TimeSpan.FromSeconds(SkewSeconds)) expired.Add(pair.Key);
        foreach (string key in expired) _handshakeCache.Remove(key);
        while (_handshakeCache.Count > 256)
        {
            string? oldestKey = null;
            DateTime oldest = DateTime.MaxValue;
            foreach (var pair in _handshakeCache)
            {
                if (pair.Value.At < oldest) { oldest = pair.Value.At; oldestKey = pair.Key; }
            }
            if (oldestKey == null) break;
            _handshakeCache.Remove(oldestKey);
        }
    }

    private void DrainReadyLocked(SessionEntry entry, DateTime now, ref List<ServerDatagram>? deliveries)
    {
        if (entry.Session.ReadyCount == 0) return;
        List<RawIpDatagram> ready = entry.Session.ReadyDatagrams;
        foreach (RawIpDatagram datagram in ready)
        {
            if (_options.ClientToClient)
            {
                SessionEntry? target = null;
                foreach (SessionEntry other in _sessions.Values)
                {
                    if (ReferenceEquals(other, entry)) continue;
                    foreach (InnerPrefix prefix in other.Session.ClientPrefixes)
                    {
                        if (prefix.Contains(datagram.Destination)) { target = other; break; }
                    }
                    if (target != null) break;
                }
                if (target != null)
                {
                    try
                    {
                        if (target.Session.IsEstablished)
                            SendToLocked(target.Session.SendRawIp(datagram.Payload, now), target);
                    }
                    catch (InvalidOperationException)
                    {
                        // The target session closed between lookup and send; drop rather than misroute.
                    }
                    continue;
                }
            }
            deliveries ??= new List<ServerDatagram>();
            deliveries.Add(new ServerDatagram(entry.SessionId, entry.RemoteEndPoint, datagram, entry.Credential.Name));
        }
        ready.Clear();
    }

    private void DrainLanesLocked(SessionEntry entry, ref List<ServerPayload>? payloads, ref List<ServerStreamPacket>? streams,
        ref List<ServerCarryStreamPacket>? carries, ref List<ServerFields>? fields,
        ref List<ServerMeshFrame>? meshFrames, ref List<ServerFields>? meshFields)
    {
        if (entry.Session.ReadyPayloadCount > 0)
        {
            foreach (TransportPayload payload in entry.Session.TakeReadyPayloads())
            {
                payloads ??= new List<ServerPayload>();
                payloads.Add(new ServerPayload(entry.SessionId, entry.RemoteEndPoint, entry.Credential.Name,
                    payload.PathId, payload.Payload));
            }
        }
        if (entry.Session.ReadyStreamCount > 0)
        {
            foreach (TransportStreamPacket stream in entry.Session.TakeReadyStreamPackets())
            {
                streams ??= new List<ServerStreamPacket>();
                streams.Add(new ServerStreamPacket(entry.SessionId, entry.RemoteEndPoint, entry.Credential.Name,
                    stream.PathId, stream.Token, stream.Payload, stream.ShortHeader));
            }
        }
        if (entry.Session.ReadyCarryStreamCount > 0)
        {
            foreach (TransportCarryStreamPacket stream in entry.Session.TakeReadyCarryStreams())
            {
                carries ??= new List<ServerCarryStreamPacket>();
                carries.Add(new ServerCarryStreamPacket(entry.SessionId, entry.RemoteEndPoint, entry.Credential.Name,
                    stream.PathId, stream.Channel, stream.Payload));
            }
        }
        if (entry.Session.ReadyFieldsCount > 0)
        {
            foreach (TransportFields message in entry.Session.TakeReadyFields())
            {
                fields ??= new List<ServerFields>();
                fields.Add(new ServerFields(entry.SessionId, entry.RemoteEndPoint, entry.Credential.Name,
                    message.PathId, message.Fields));
            }
        }
        if (entry.Session.ReadyMeshFramesCount > 0)
        {
            foreach (TransportMeshFrame message in entry.Session.TakeReadyMeshFrames())
            {
                meshFrames ??= new List<ServerMeshFrame>();
                meshFrames.Add(new ServerMeshFrame(entry.SessionId, entry.RemoteEndPoint, entry.Credential.Name,
                    message.PathId, message.RawType, message.Frame));
            }
        }
        if (entry.Session.ReadyMeshFieldsCount > 0)
        {
            foreach (TransportFields message in entry.Session.TakeReadyMeshFields())
            {
                meshFields ??= new List<ServerFields>();
                meshFields.Add(new ServerFields(entry.SessionId, entry.RemoteEndPoint, entry.Credential.Name,
                    message.PathId, message.Fields));
            }
        }
    }

    private CarrierLink[]? RemoveIfClosedLocked(SessionEntry entry, ref List<SessionEnded>? ended)
    {
        if (!entry.Session.IsClosed) return null;
        _sessions.Remove(entry.SessionId);
        _streamShaper?.RemoveSession(entry.SessionId);
        string reason = entry.Session.FaultReason ?? "session closed";
        entry.Session.Dispose();
        ended ??= new List<SessionEnded>();
        ended.Add(new SessionEnded(entry.SessionId, entry.RemoteEndPoint, reason, entry.Credential.Name));
        List<CarrierLink>? carriers = null;
        foreach (CarrierLink link in entry.PathCarriers.Values.Distinct())
        {
            if (link.Closed) continue;
            link.Closed = true;
            link.Complete();
            _carriers.Remove(link);
            carriers ??= new List<CarrierLink>();
            carriers.Add(link);
        }
        entry.PathCarriers.Clear();
        foreach (CarrierLink link in entry.HandshakeCarriers)
        {
            if (link.Closed) continue;
            link.Closed = true;
            link.Complete();
            _carriers.Remove(link);
            carriers ??= new List<CarrierLink>();
            carriers.Add(link);
        }
        entry.HandshakeCarriers.Clear();
        return carriers?.ToArray();
    }

    private static void AddRetiredLinks(CarrierLink[]? links, ref List<CarrierLink>? target)
    {
        if (links == null || links.Length == 0) return;
        target ??= new List<CarrierLink>();
        target.AddRange(links);
    }

    private static async Task RetireCarrierLinkAsync(CarrierLink link)
    {
        try { await link.SendTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        try { await link.Carrier.DisposeAsync().ConfigureAwait(false); } catch { }
        try { await link.SendTask.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { }
    }

    private static void RetireCarriers(List<CarrierLink>? links)
    {
        if (links == null) return;
        foreach (CarrierLink link in links.Distinct()) _ = RetireCarrierLinkAsync(link);
    }

    private void SendToLocked(List<byte[]> wires, SessionEntry entry)
    {
        foreach (byte[] wire in wires)
        {
            byte path = wire.Length >= 5 ? (byte)(wire[4] & 0x7f) : (byte)0;
            if (entry.PathCarriers.TryGetValue(path, out CarrierLink? carrier))
            {
                carrier.Send(wire);
                continue;
            }
            if (_socket == null)
            {
                QueuePendingCarrierWireLocked(entry, path, wire);
                continue;
            }
            if (!entry.PathRemotes.TryGetValue(path, out IPEndPoint? remote)) remote = entry.RemoteEndPoint;
            try { _socket.SendTo(wire, SocketFlags.None, remote); }
            catch (SocketException) { /* the peer is gone; its session will idle out or be closed by fault */ }
            catch (ObjectDisposedException) { }
        }
    }

    private static void QueuePendingCarrierWireLocked(SessionEntry entry, byte path, byte[] wire)
    {
        entry.PendingCarrierOutputs ??= new Dictionary<byte, PendingCarrierOutput>();
        if (!entry.PendingCarrierOutputs.TryGetValue(path, out PendingCarrierOutput? pending))
            entry.PendingCarrierOutputs[path] = pending = new PendingCarrierOutput();
        pending.Wires.Enqueue(wire);
        pending.Bytes += wire.Length;
        while (pending.Wires.Count > MaxPendingCarrierWiresPerPath || pending.Bytes > MaxPendingCarrierWireBytesPerPath)
            pending.Bytes -= pending.Wires.Dequeue().Length;
        if (pending.Wires.Count == 0) entry.PendingCarrierOutputs.Remove(path);
    }

    /// <summary>
    /// Routes outbound STREAM wires. Primary-UDP paths go through the optional shared wire-rate shaper;
    /// external-carrier paths and profiles without a cap retain the direct send path. Called under _gate.
    /// </summary>
    private void SendStreamToLocked(List<byte[]> wires, SessionEntry entry)
    {
        if (_streamShaper is null)
        {
            SendToLocked(wires, entry);
            return;
        }
        foreach (byte[] wire in wires)
        {
            byte path = wire.Length >= 5 ? (byte)(wire[4] & 0x7f) : (byte)0;
            if (entry.PathCarriers.TryGetValue(path, out CarrierLink? carrier))
            {
                if (carrier.Carrier is IStreamDatagramCarrier streamCarrier)
                {
                    if (!streamCarrier.TryPrepareStream(wire, out byte[] datagram)) continue;
                    if (!entry.PathRemotes.TryGetValue(path, out IPEndPoint? carrierRemote)) carrierRemote = entry.RemoteEndPoint;
                    int carrierCount = StreamWireShaper.CountedWireBytes(datagram.Length, carrierRemote);
                    _streamShaper.Enqueue(entry.SessionId, datagram, carrierRemote, carrierCount, streamCarrier.SendPrepared);
                }
                else
                {
                    // The optional capability is the wire-aware path; generic carriers such as
                    // fake-TCP keep their existing send semantics rather than pretending a UDP
                    // header estimate is their wire rate.
                    carrier.Send(wire);
                }
                continue;
            }
            if (_socket == null) continue;
            if (!entry.PathRemotes.TryGetValue(path, out IPEndPoint? remote)) remote = entry.RemoteEndPoint;
            int counted = StreamWireShaper.CountedWireBytes(wire.Length, remote);
            _streamShaper.Enqueue(entry.SessionId, wire, remote, counted);
        }
    }

    /// <summary>Runs on the shaper worker, outside _gate: sends one paced, already-sealed primary-UDP STREAM wire.</summary>
    private void SendShapedStreamWire(byte[] wire, IPEndPoint remote)
    {
        Socket? socket = _socket;
        if (socket is null) return;
        try { socket.SendTo(wire, SocketFlags.None, remote); }
        catch (SocketException) { }
        catch (ObjectDisposedException) { }
    }

    /// <summary>Sends one already-sealed wire synchronously on the plain UDP path; the buffer is only borrowed for this call.</summary>
    private void SendInlineWireLocked(SessionEntry entry, int path, ReadOnlyMemory<byte> wire)
    {
        if (entry.PathCarriers.TryGetValue((byte)path, out CarrierLink? carrier))
        {
            carrier.SendInline(wire);
            return;
        }
        if (_socket == null) return;
        if (!entry.PathRemotes.TryGetValue((byte)path, out IPEndPoint? remote)) remote = entry.RemoteEndPoint;
        try { _socket.SendTo(wire.Span, SocketFlags.None, remote); }
        catch (SocketException) { /* the peer is gone; its session will idle out or be closed by fault */ }
        catch (ObjectDisposedException) { }
    }

    private void SendReplyLocked(List<byte[]> wires, IPEndPoint remote, CarrierLink? carrier)
    {
        if (carrier != null)
        {
            foreach (byte[] wire in wires) carrier.Send(wire);
            return;
        }
        SendToRemoteLocked(wires, remote);
    }

    private void SendToRemoteLocked(List<byte[]> wires, IPEndPoint remote)
    {
        if (_socket == null) return;
        foreach (byte[] wire in wires)
        {
            try { _socket.SendTo(wire, SocketFlags.None, remote); }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
        }
    }

    private static void Raise<T>(Action<T>? handler, List<T>? items)
    {
        if (handler == null || items == null) return;
        foreach (T item in items)
        {
            try { handler(item); }
            catch { /* a gateway callback must not kill the receive or timer loop */ }
        }
    }

    private void RaiseEvents(List<ServerSessionInfo>? opened, List<ServerSessionInfo>? updated,
        List<ServerDatagram>? deliveries, List<SessionEnded>? ended)
    {
        Raise(SessionOpened, opened);
        Raise(SessionUpdated, updated);
        Raise(DatagramReceived, deliveries);
        Raise(SessionClosed, ended);
    }

    public ValueTask DisposeAsync()
    {
        if (_disposed) return ValueTask.CompletedTask;
        List<CarrierLink> links;
        BlockingDatagramPump? receivePump;
        BlockingDatagramPump? tickPump;
        lock (_gate)
        {
            if (_disposed) return ValueTask.CompletedTask;
            _disposed = true;
            receivePump = _receivePump;
            tickPump = _tickPump;
            _receivePump = null;
            _tickPump = null;
            links = _carriers.ToList();
            foreach (CarrierLink link in links)
            {
                link.Closed = true;
                link.Complete();
            }
            _carriers.Clear();
            foreach (SessionEntry entry in _sessions.Values) entry.Session.Dispose();
            _sessions.Clear();
            _handshakeCache.Clear();
            _pieceHandshakes.Clear();
        }
        receivePump?.Stop();
        tickPump?.Stop();
        receivePump?.Dispose();
        tickPump?.Dispose();
        _streamShaper?.Dispose();
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        try { _socket?.Dispose(); } catch (ObjectDisposedException) { }
        foreach (CarrierLink link in links) RetireCarrierLinkAsync(link).GetAwaiter().GetResult();
        _cts.Dispose();
        return ValueTask.CompletedTask;
    }
}
