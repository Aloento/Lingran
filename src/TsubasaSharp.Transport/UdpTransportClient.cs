using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using TsubasaSharp.Crypto;

namespace TsubasaSharp.Transport;

/// <summary>A CapWaits peer ended the session with KEEPALIVE 2|anew; PeerBeginsAnew asks the caller to reconnect to the same server.</summary>
public sealed record TransportSessionOverNotice(uint SessionId, bool PeerBeginsAnew);

/// <summary>
/// Real latest-only raw-IP session client. The primary path can be ordinary UDP or any explicit
/// carrier (for example fake-TCP); AddCarrierAsync/AddUdpPathAsync add further path endpoints to the same latest session.
/// StartAsync completes the v2 handshake and ML-KEM exchange before returning. DatagramReceived
/// delivers validated, reordered inner IPv4/IPv6 datagrams; SendAsync sends DATA/FRAG frames.
/// </summary>
public sealed class UdpTransportClient : IAsyncDisposable
{
    private sealed class ClientCarrierPath
    {
        public readonly byte PathId;
        public readonly ITransportDatagramCarrier Carrier;
        private readonly Channel<byte[]> _outbound = Channel.CreateUnbounded<byte[]>(
            new UnboundedChannelOptions { SingleReader = true, SingleWriter = false, AllowSynchronousContinuations = false });
        public readonly Task SendTask;

        public ClientCarrierPath(byte pathId, ITransportDatagramCarrier carrier, Func<ClientCarrierPath, Task> sendLoop)
        {
            PathId = pathId;
            Carrier = carrier;
            SendTask = carrier is UdpSocketDatagramCarrier ? Task.CompletedTask : sendLoop(this);
        }

        // Subscribe only after the session and carrier map are ready: a carrier may already hold
        // datagrams produced by an external handshake and pump them as soon as it gets a subscriber.
        public void Attach(Action<ClientCarrierPath, ReadOnlyMemory<byte>> received, Action<ClientCarrierPath, Exception?> closed)
        {
            Carrier.DatagramReceived += datagram => received(this, datagram);
            Carrier.Closed += error => closed(this, error);
        }

        public bool Enqueue(byte[] wire) => _outbound.Writer.TryWrite(wire);
        public void Send(byte[] wire)
        {
            if (Carrier is UdpSocketDatagramCarrier udp) { udp.TrySend(wire); return; }
            if (Carrier is ISynchronousDatagramCarrier synchronous && synchronous.TrySend(wire)) return;
            Enqueue(wire);
        }
        public void Complete() => _outbound.Writer.TryComplete();
        public ChannelReader<byte[]> Reader => _outbound.Reader;
    }

    private readonly IPEndPoint _server;
    private readonly TransportOptions _options;
    private readonly ITransportDatagramCarrier _primaryCarrier;
    private readonly TransportCarrierKind _primaryCarrierKind;
    private readonly TransportNegotiatedSession? _negotiatedSession;
    private readonly IPEndPoint _localEndPoint;
    private readonly object _gate = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly TaskCompletionSource _established = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Dictionary<byte, ClientCarrierPath> _carrierPaths = new();
    private SessionWireEmitter? _udpInlineEmitter;
    private readonly Dictionary<byte, TransportCarrierKind> _carrierKinds = new();
    private ClientCarrierPath? _primaryPath;
    private readonly Dictionary<string, OutstandingHandshake> _outstandingHandshakes = new(StringComparer.Ordinal);
    private readonly List<UdpSocketDatagramCarrier> _handshakePorts = new();
    private readonly Action<Socket>? _configureSocket;
    private LatestSession? _session;
    private Exception? _failure;
    private DateTime _lastHelloAt;
    private TimeSpan _retry = TimeSpan.FromMilliseconds(250);
    private BlockingDatagramPump? _tickPump;
    private long _handshakeInitiations;
    private long _handshakeRetransmits;
    private long _handshakesCompleted;
    private bool _sessionOverRaised;
    private int _started;
    private int _nextPath = 1;
    private bool _disposed;
    private CarrierAutoWireController? _autoWire;
    private DateTime _autoLastStepAt;
    private bool _autoProbeWanted;
    private ulong _autoDeliveredBytes;
    private ulong _autoStreamBytes;
    private TransportRestState _restState = TransportRestState.Active;
    private DateTime? _restSinceUtc;
    private DateTime? _restUntilUtc;
    private const long SkewSeconds = 120;

    /// <summary>One client handshake attempt. Every retry is a new handshake with a fresh ephemeral key (§3.6), and responses are matched to the attempt whose ephC they name.</summary>
    private sealed class OutstandingHandshake
    {
        public required byte[] PrivateKey { get; init; }
        public required byte[] PublicKey { get; init; }
        public required DateTime SentAt { get; init; }
        public PieceHandshake? Pieces { get; init; }
    }

    /// <summary>One in-pieces attempt (PROTOCOL.md 3.7): an X25519 and an ML-KEM key, sent as n key pieces, and a bounded ciphertext reassembler.</summary>
    private sealed class PieceHandshake
    {
        public required MlKem768KeyPair Kem { get; init; }
        public required byte[] EncapsulationKey { get; init; }
        public required byte Sources { get; init; }
        public required byte[][] KeySources { get; init; }
        public required HandshakePieceAssembler Response { get; init; }
        public int LastAnswerPort { get; set; }
        public int NextRepairIndex { get; set; }
        public int BatchesSent { get; set; }
    }

    private const int MaxOutstandingHandshakes = 32;
    private static readonly TimeSpan OutstandingHandshakeLifetime = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan HandshakeRetryCap = TimeSpan.FromSeconds(5);

    public UdpTransportClient(IPEndPoint serverEndpoint, TransportOptions options)
        : this(serverEndpoint, options, configureSocket: null)
    {
    }

    /// <summary>
    /// Creates a client and invokes <paramref name="configureSocket"/> with the primary UDP socket immediately
    /// after it is created, before it is bound and before any handshake or data traffic. A host can use this
    /// hook to protect or otherwise configure the socket (for example with an Android VpnService descriptor);
    /// if the callback throws, the socket is disposed and construction fails.
    /// </summary>
    public UdpTransportClient(IPEndPoint serverEndpoint, TransportOptions options, Action<Socket>? configureSocket)
        : this(CreateUdpCarrier(serverEndpoint, options, configureSocket), serverEndpoint, options, TransportCarrierKind.Udp, null, configureSocket)
    {
    }

    private static ITransportDatagramCarrier CreateUdpCarrier(IPEndPoint serverEndpoint, TransportOptions options, Action<Socket>? configureSocket)
    {
        ArgumentNullException.ThrowIfNull(serverEndpoint);
        ArgumentNullException.ThrowIfNull(options);
        if (serverEndpoint.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("server endpoint must be IPv4 or IPv6", nameof(serverEndpoint));
        options.Validate();
        return new UdpSocketDatagramCarrier("udp-ipv4", serverEndpoint.AddressFamily, serverEndpoint, configureSocket);
    }

    /// <summary>
    /// Creates a client whose path 0 is the supplied open carrier (for example a FakeTcpDatagramCarrier).
    /// The client owns and disposes the carrier. No UDP socket is created or bound by the transport.
    /// </summary>
    public UdpTransportClient(ITransportDatagramCarrier initialCarrier, IPEndPoint serverEndpoint, TransportOptions options)
        : this(initialCarrier, serverEndpoint, options, initialCarrier is ITransportCarrierInfo info ? info.Kind : TransportCarrierKind.Other)
    {
    }

    /// <summary>
    /// Creates a client whose path 0 is the supplied open carrier and whose latest session was already
    /// negotiated by a wire-compatible external handshake (for example Look). StartAsync adopts the
    /// supplied phase-one keys and performs no plain handshake, hello, or phase-0 ML-KEM exchange.
    /// </summary>
    public UdpTransportClient(ITransportDatagramCarrier initialCarrier, IPEndPoint serverEndpoint, TransportOptions options,
        TransportNegotiatedSession negotiatedSession)
        : this(initialCarrier, serverEndpoint, options,
            initialCarrier is ITransportCarrierInfo info ? info.Kind : TransportCarrierKind.Other,
            negotiatedSession ?? throw new ArgumentNullException(nameof(negotiatedSession)))
    {
    }

    /// <summary>Adopted-session client with an explicit wire kind for a carrier lacking ITransportCarrierInfo.</summary>
    public UdpTransportClient(ITransportDatagramCarrier initialCarrier, IPEndPoint serverEndpoint, TransportOptions options,
        TransportNegotiatedSession negotiatedSession, TransportCarrierKind initialCarrierKind)
        : this(initialCarrier, serverEndpoint, options, initialCarrierKind,
            negotiatedSession ?? throw new ArgumentNullException(nameof(negotiatedSession)))
    {
    }

    /// <summary>Explicit-primary-host constructor with a carrier kind for carriers that do not expose ITransportCarrierInfo.</summary>
    public UdpTransportClient(ITransportDatagramCarrier initialCarrier, IPEndPoint serverEndpoint, TransportOptions options, TransportCarrierKind initialCarrierKind)
        : this(initialCarrier, serverEndpoint, options, initialCarrierKind, negotiatedSession: null)
    {
    }

    private UdpTransportClient(ITransportDatagramCarrier initialCarrier, IPEndPoint serverEndpoint, TransportOptions options, TransportCarrierKind initialCarrierKind,
        TransportNegotiatedSession? negotiatedSession, Action<Socket>? configureSocket = null)
    {
        ArgumentNullException.ThrowIfNull(initialCarrier);
        ArgumentNullException.ThrowIfNull(serverEndpoint);
        ArgumentNullException.ThrowIfNull(options);
        if (serverEndpoint.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("server endpoint must be IPv4 or IPv6", nameof(serverEndpoint));
        options.Validate();
        _server = serverEndpoint;
        _options = options;
        _primaryCarrier = initialCarrier;
        _primaryCarrierKind = initialCarrierKind;
        _configureSocket = configureSocket;
        negotiatedSession?.ValidateFor(options, isClient: true);
        _negotiatedSession = negotiatedSession;
        _localEndPoint = initialCarrier is ITransportCarrierInfo info
            ? info.LocalEndPoint
            : new IPEndPoint(serverEndpoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
    }

    /// <summary>Raised on a carrier thread with each validated, in-order raw-IP app datagram.</summary>
    public event Action<RawIpDatagram>? DatagramReceived;
    /// <summary>Raised with each ordered non-IP DATA/FRAG payload when its application framing is not raw IPv4/IPv6.</summary>
    public event Action<TransportPayload>? PayloadReceived;
    /// <summary>Raised with each authenticated outer STREAM packet, never held for DATA reorder. The token names a stream-layer connection.</summary>
    public event Action<TransportStreamPacket>? StreamPacketReceived;
    /// <summary>Raised with each classed STREAM packet whose Channel was selected by CarryStreamClassifier when CapCarry was negotiated.</summary>
    public event Action<TransportCarryStreamPacket>? CarryStreamPacketReceived;
    /// <summary>Raised with authenticated raw WantHops/Hops relay fields when CapHops was negotiated, in arrival order.</summary>
    public event Action<TransportFields>? FieldsReceived;
    /// <summary>Authenticated MAP (0x11) or VIA (0x12) frames delivered when both ends negotiated the opt-in CapMesh bit.</summary>
    public event Action<TransportMeshFrame>? MeshFrameReceived;
    /// <summary>Newer held (0x18) and seen-from (0x19) declaration fields delivered when both ends negotiated the opt-in CapMesh bit.</summary>
    public event Action<TransportFields>? MeshFieldsReceived;
    /// <summary>Raised when a path carrier closes (null is a graceful local close); remaining paths keep the session.</summary>
    public event Action<byte, Exception?>? PathClosed;
    /// <summary>Raised on Resting, Resumed and Expired transitions of the latest session (never a new session).</summary>
    public event Action<TransportRestStatus>? RestStateChanged;
    /// <summary>Raised once when the peer ends the session with KEEPALIVE 2|anew after CapWaits (and CapStream) was negotiated.</summary>
    public event Action<TransportSessionOverNotice>? SessionOver;

    /// <summary>Current rest lifecycle; SessionId is zero before StartAsync and keys/counters stay unchanged across Resting/Resumed.</summary>
    public TransportRestStatus RestStatus
    {
        get
        {
            lock (_gate) return new TransportRestStatus(_session?.SessionId ?? 0, _restState, _restSinceUtc, _restUntilUtc);
        }
    }

    /// <summary>True between a successful SuspendAsync and ResumeCarrierAsync (or retention expiry).</summary>
    public bool IsResting
    {
        get { lock (_gate) return _restState == TransportRestState.Resting; }
    }

    /// <summary>
    /// Completes when this transport session ends. It faults with the session failure, or completes
    /// successfully when the client is disposed without a failure. Callers can await it to observe faults
    /// that happen after <see cref="StartAsync"/> returns.
    /// </summary>
    public Task Completion => _completion.Task;

    public uint SessionId
    {
        get { lock (_gate) return _session?.SessionId ?? 0; }
    }

    public IPEndPoint LocalEndPoint => _localEndPoint;
    public IPEndPoint ServerEndPoint => _server;

    public bool IsEstablished
    {
        get { lock (_gate) return _session is { IsEstablished: true, IsClosed: false, IsResting: false } && _failure == null; }
    }

    /// <summary>Latest capabilities agreed with the server for the live session (0 before the handshake response).</summary>
    public ulong NegotiatedCapabilities
    {
        get { lock (_gate) return _session?.NegotiatedCapabilities ?? 0; }
    }

    public bool SupportsStream
    {
        get { lock (_gate) return _session?.SupportsStream == true; }
    }

    public bool SupportsStreamDatagrams
    {
        get { lock (_gate) return _session?.SupportsStreamDatagrams == true; }
    }

    /// <summary>True when the live session negotiated CapWaits together with CapStream (bit 3).</summary>
    public bool SupportsCapWaits
    {
        get { lock (_gate) return _session?.WaitsForSilentPeer == true; }
    }

    /// <summary>True while the client keeps the session and its open streams silently for the sleeping server side.</summary>
    public bool IsWaitingForPeer
    {
        get { lock (_gate) return _session?.IsWaitingForPeer == true; }
    }

    /// <summary>End of the current silent wait (WaitsRetention after the last packet from the peer), or null when active.</summary>
    public DateTime? WaitUntilUtc
    {
        get { lock (_gate) return _session?.WaitUntilUtc; }
    }

    /// <summary>True after a silent wait expired and the session closed; the server would need a fresh handshake and the open streams are reset.</summary>
    public bool WaitsExpired
    {
        get { lock (_gate) return _session?.WaitsExpired == true; }
    }

    /// <summary>True when the peer ended this session with KEEPALIVE 2|anew (the Completion task then faults with the reason).</summary>
    public bool SessionOverReceived
    {
        get { lock (_gate) return _session?.SessionOverReceived == true; }
    }

    /// <summary>When SessionOverReceived is true, the peer's anew byte: true means ask the same server again.</summary>
    public bool PeerBeginsAnew
    {
        get { lock (_gate) return _session?.PeerBeginsAnew == true; }
    }

    public bool SupportsCapDatagramPacket
    {
        get { lock (_gate) return _session?.SupportsCapDatagramPacket == true; }
    }

    public bool SupportsCap310
    {
        get { lock (_gate) return _session?.SupportsCap310 == true; }
    }

    public bool SupportsCapHops
    {
        get { lock (_gate) return _session?.SupportsCapHops == true; }
    }

    public bool SupportsCapCarry
    {
        get { lock (_gate) return _session?.SupportsCapCarry == true; }
    }

    /// <summary>Whether both ends negotiated the opt-in local CapMesh bit for section 10 control frames and declarations.</summary>
    public bool SupportsMesh
    {
        get { lock (_gate) return _session?.SupportsMesh == true; }
    }

    /// <summary>Path ids whose local carrier is enabled and which peer reports/probes have not marked dead.</summary>
    public IReadOnlyList<byte> GetActivePaths()
    {
        lock (_gate) return _session?.GetActivePaths() ?? Array.Empty<byte>();
    }

    /// <summary>Enables an attached, open carrier path for automatic sends and probes.</summary>
    public bool EnablePath(byte path)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCanAddPathsLocked();
            if (!_carrierPaths.TryGetValue(path, out ClientCarrierPath? entry) || !entry.Carrier.IsOpen)
                throw new InvalidOperationException("client has no open carrier for path " + path);
            return _session!.EnablePath(path);
        }
    }

    /// <summary>Locally disables a path until EnablePath is called again; authenticated incoming packets do not undo this.</summary>
    public bool DisablePath(byte path)
    {
        if (path >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path));
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCanAddPathsLocked();
            return _session!.DisablePath(path);
        }
    }

    /// <summary>Pins automatic sends to one live attached path; null restores the measured round-robin scheduler.</summary>
    public void SetPreferredPath(byte? path)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCanAddPathsLocked();
            if (path is byte p)
            {
                if (!_carrierPaths.TryGetValue(p, out ClientCarrierPath? entry) || !entry.Carrier.IsOpen)
                    throw new InvalidOperationException("client has no open carrier for path " + p);
                if (!_session!.IsActivePath(p)) throw new InvalidOperationException("latest session path " + p + " is not active");
            }
            _session!.SetPreferredPath(path);
        }
    }

    public void ClearPreferredPath() => SetPreferredPath(null);

    public byte? PreferredPath
    {
        get { lock (_gate) return _session?.PreferredPath; }
    }

    /// <summary>Carrier kind of a locally attached path, when known (udp, faketcp or an explicit host tag).</summary>
    public TransportCarrierKind? GetCarrierKind(byte path)
    {
        lock (_gate) return _carrierKinds.TryGetValue(path, out TransportCarrierKind kind) ? kind : null;
    }

    /// <summary>
    /// Starts the latest-auto carrier judge for one UDP path and one fake-TCP path already attached to
    /// this established session. Traffic follows the measured winner; the server is told with FieldCarry.
    /// Start on fake-TCP when it carried a session that UDP did not answer: UDP then takes over as soon as it answers.
    /// </summary>
    public void EnableCarrierAutoSelection(byte udpPath, byte fakeTcpPath, bool startsOnFakeTcp = false)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCanAddPathsLocked();
            if (_autoWire != null) throw new InvalidOperationException("carrier auto selection is already enabled");
            if (udpPath == fakeTcpPath) throw new ArgumentException("the UDP and fake-TCP paths must be different");
            if (udpPath >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(udpPath));
            if (fakeTcpPath >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(fakeTcpPath));
            if (!_carrierPaths.TryGetValue(udpPath, out ClientCarrierPath? udp) || !udp.Carrier.IsOpen)
                throw new InvalidOperationException("client has no open carrier for UDP path " + udpPath);
            if (!_carrierPaths.TryGetValue(fakeTcpPath, out ClientCarrierPath? tcp) || !tcp.Carrier.IsOpen)
                throw new InvalidOperationException("client has no open carrier for fake-TCP path " + fakeTcpPath);
            var controller = new CarrierAutoWireController(udpPath, fakeTcpPath, startsOnFakeTcp);
            LatestSession session = _session!;
            session.SetApartPath(fakeTcpPath);
            session.SetApartAlone(controller.OnFakeTcp);
            session.DeclareCarryAlone(controller.OnFakeTcp);
            _autoWire = controller;
            _autoLastStepAt = DateTime.UtcNow;
            _autoProbeWanted = false;
        }
    }

    /// <summary>Auto selection for the usual single UDP and single FakeTcp carrier, detected through carrier metadata.</summary>
    public void EnableCarrierAutoSelection(bool startsOnFakeTcp = false)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCanAddPathsLocked();
            byte? udpPath = null, fakeTcpPath = null;
            foreach (var pair in _carrierKinds)
            {
                if (pair.Value == TransportCarrierKind.Udp) udpPath = udpPath.HasValue ? throw new InvalidOperationException("more than one UDP path; use EnableCarrierAutoSelection(udpPath, fakeTcpPath)") : pair.Key;
                else if (pair.Value == TransportCarrierKind.FakeTcp) fakeTcpPath = fakeTcpPath.HasValue ? throw new InvalidOperationException("more than one fake-TCP path; use EnableCarrierAutoSelection(udpPath, fakeTcpPath)") : pair.Key;
            }
            if (!udpPath.HasValue || !fakeTcpPath.HasValue) throw new InvalidOperationException("carrier auto selection needs one UDP and one fake-TCP carrier");
            EnableCarrierAutoSelection(udpPath.Value, fakeTcpPath.Value, startsOnFakeTcp);
        }
    }

    /// <summary>Stops the auto judge and returns the session to the ordinary measured multi-path scheduler.</summary>
    public void DisableCarrierAutoSelection()
    {
        lock (_gate)
        {
            if (_autoWire == null) return;
            _autoWire = null;
            _autoProbeWanted = false;
            if (_session != null)
            {
                _session.ClearApartPath();
                _session.SetApartAlone(false);
                _session.DeclareCarryAlone(false);
            }
        }
    }

    public bool CarrierAutoSelectionEnabled { get { lock (_gate) return _autoWire != null; } }
    public byte? CarrierAutoSelectedPath { get { lock (_gate) return _autoWire?.SelectedPath; } }
    public AutoWireSnapshot? CarrierAutoWireState { get { lock (_gate) return _autoWire?.Snapshot(); } }
    public bool CarrierAutoProbeWanted { get { lock (_gate) return _autoProbeWanted; } }

    /// <summary>Largest single stream-layer packet for this token at this instant (changes as fields and token familiarity change).</summary>
    public int GetMaxStreamPayload(uint token)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_session == null) throw new InvalidOperationException("client is not started");
            return _session.MaxStreamPayload(token);
        }
    }

    /// <summary>Largest single raw CapCarry STREAM packet for this channel at this instant.</summary>
    public int GetMaxCarryStreamPayload(uint channel)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_session == null) throw new InvalidOperationException("client is not started");
            return _session.MaxCarryStreamPayload(channel);
        }
    }

    public string? LastError
    {
        get { lock (_gate) return _failure?.Message; }
    }

    /// <summary>Adaptive drop-window, probe and path-MTU diagnostics; a disabled or pre-session client reports an empty snapshot.</summary>
    public TransportPathMtuStatistics PathMtuStatistics
    {
        get { lock (_gate) return _session?.PathMtuStatistics ?? new TransportPathMtuStatistics(); }
    }

    /// <summary>Per-path measurements and delivery counters for this session.</summary>
    public IReadOnlyList<TransportPathStatistics> PathStatistics
    {
        get { lock (_gate) return _session?.PathStatistics ?? Array.Empty<TransportPathStatistics>(); }
    }

    /// <summary>True when opt-in congestion control and pacing are active for this established session.</summary>
    public bool CongestionControlEnabled
    {
        get { lock (_gate) return _session?.CongestionControlEnabled == true; }
    }

    /// <summary>Per-path send-side congestion diagnostics; disabled or pre-session snapshots report no paths.</summary>
    public TransportCongestionStatistics CongestionStatistics
    {
        get
        {
            lock (_gate) return _session?.CongestionStatistics ?? new TransportCongestionStatistics();
        }
    }

    public TransportCounters Statistics
    {
        get
        {
            lock (_gate)
            {
                TransportCounters snapshot = _session != null ? _session.Statistics() : new TransportCounters();
                return snapshot with
                {
                    HandshakeInitiations = Interlocked.Read(ref _handshakeInitiations),
                    HandshakeRetransmits = Interlocked.Read(ref _handshakeRetransmits),
                    HandshakesCompleted = Interlocked.Read(ref _handshakesCompleted),
                };
            }
        }
    }

    /// <summary>Runs the handshake and the PQ exchange; returns once the session is established or throws.</summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("client already started");
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_primaryCarrier.IsOpen) throw new InvalidOperationException("primary carrier is already closed");
            var primary = new ClientCarrierPath(0, _primaryCarrier, RunCarrierSendLoopAsync);
            _primaryPath = primary;
            _carrierPaths.Add(0, primary);
            _carrierKinds[0] = _primaryCarrierKind;
            if (_negotiatedSession != null)
            {
                _session = LatestSession.Adopt(_negotiatedSession, _options, DateTime.UtcNow, TimeSpan.FromMilliseconds(100),
                    ipv6Path: _server.Address.AddressFamily == AddressFamily.InterNetworkV6);
                Interlocked.Exchange(ref _handshakesCompleted, 1);
                _established.TrySetResult();
            }
            else
            {
                _retry = TimeSpan.FromMilliseconds(250);
                Interlocked.Increment(ref _handshakeInitiations);
            }
            primary.Attach(OnCarrierDatagram, OnCarrierClosed);
            if (_primaryCarrier is UdpSocketDatagramCarrier primaryUdp) primaryUdp.Start();
            if (_negotiatedSession == null)
            {
                CreateHandshakePortsLocked();
                SendHelloLocked(DateTime.UtcNow);
            }
            _tickPump = new BlockingDatagramPump("latest-client", null, null, 10, TickOnce, OnTickFault);
            _tickPump.Start();
        }
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_options.ConnectTimeout);
        try
        {
            await _established.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            Exception timeout = new TimeoutException("transport session was not established within " + _options.ConnectTimeout);
            lock (_gate) FailLocked(timeout.Message, timeout);
            throw timeout;
        }
        catch (OperationCanceledException)
        {
            lock (_gate) FailLocked("client start was cancelled");
            throw;
        }
    }

    /// <summary>Sends one raw IPv4/IPv6 datagram (already carrying its IP header).</summary>
    public Task SendAsync(ReadOnlyMemory<byte> rawIp, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null) throw new InvalidOperationException("client is not started");
            if (_session.IsResting) throw new InvalidOperationException("session is resting; resume a carrier before sending");
            if (!_session.IsEstablished) throw new InvalidOperationException("session is not established");
            bool inlineUdp = _carrierPaths.Count != 0;
            foreach (ClientCarrierPath candidate in _carrierPaths.Values)
                if (candidate.Carrier is not UdpSocketDatagramCarrier) { inlineUdp = false; break; }
            List<byte[]> wires = inlineUdp
                ? _session.SendRawIp(rawIp.Span, DateTime.UtcNow, _udpInlineEmitter ??= EmitInlineWire)
                : _session.SendRawIp(rawIp.Span, DateTime.UtcNow);
            _autoDeliveredBytes = unchecked(_autoDeliveredBytes + (ulong)rawIp.Length);
            CheckSessionFaultLocked(_session);
            if (wires.Count != 0) DispatchWiresLocked(wires);
        }
        return Task.CompletedTask;
    }

    /// <summary>
    /// Sends one opaque app payload on the forced active path as DATA/FRAG, with outer FEC/HARQ/reorder.
    /// A payload that parses as raw IPv4/IPv6 is delivered at the peer as DatagramReceived; other bytes arrive as PayloadReceived.
    /// </summary>
    public Task SendPayloadAsync(ReadOnlyMemory<byte> payload, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null) throw new InvalidOperationException("client is not started");
            if (_session.IsResting) throw new InvalidOperationException("session is resting; resume a carrier before sending");
            if (!_session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = _session.SendPayload(payload.ToArray(), path, DateTime.UtcNow);
            _autoDeliveredBytes = unchecked(_autoDeliveredBytes + (ulong)payload.Length);
            CheckSessionFaultLocked(_session);
            DispatchWiresLocked(wires);
        }
        return Task.CompletedTask;
    }

    /// <summary>
    /// Sends an application payload without fragmentation when <paramref name="noFragment"/> is set.
    /// Returns false when the payload was dropped because it would not fit one DATA frame.
    /// </summary>
    public Task<bool> TrySendPayloadAsync(ReadOnlyMemory<byte> payload, byte path, bool noFragment, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        bool sent;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null) throw new InvalidOperationException("client is not started");
            if (_session.IsResting) throw new InvalidOperationException("session is resting; resume a carrier before sending");
            if (!_session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = _session.SendPayload(payload.ToArray(), path, DateTime.UtcNow, allowFragment: !noFragment);
            sent = wires.Count != 0;
            if (sent)
            {
                _autoDeliveredBytes = unchecked(_autoDeliveredBytes + (ulong)payload.Length);
                CheckSessionFaultLocked(_session);
                DispatchWiresLocked(wires);
            }
        }
        return Task.FromResult(sent);
    }

    /// <summary>
    /// Sends one opaque upstream stream-layer packet in an outer latest STREAM frame on the forced active path.
    /// STREAM is single-datagram, bypasses outer FEC and application reorder, and requires negotiated CapStream.
    /// The token is a non-zero StreamConnection token: the first use is long, later ones become short once the peer has said it.
    /// </summary>
    public Task SendStreamPacketAsync(uint token, ReadOnlyMemory<byte> streamPacket, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null) throw new InvalidOperationException("client is not started");
            if (_session.IsResting) throw new InvalidOperationException("session is resting; resume a carrier before sending");
            if (!_session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = _session.SendStreamPacket(token, streamPacket.ToArray(), path, DateTime.UtcNow);
            _autoDeliveredBytes = unchecked(_autoDeliveredBytes + (ulong)streamPacket.Length);
            _autoStreamBytes = unchecked(_autoStreamBytes + (ulong)streamPacket.Length);
            CheckSessionFaultLocked(_session);
            DispatchWiresLocked(wires);
        }
        return Task.CompletedTask;
    }

    /// <summary>
    /// Sends one raw CapCarry classed STREAM packet (a carried session's channel token and bytes) on the forced active path.
    /// Requires negotiated CapCarry. CapCarry sessions use latest long headers/frames; the caller owns all carried-session state.
    /// </summary>
    public Task SendCarryStreamPacketAsync(uint channel, ReadOnlyMemory<byte> streamPacket, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null) throw new InvalidOperationException("client is not started");
            if (_session.IsResting) throw new InvalidOperationException("session is resting; resume a carrier before sending");
            if (!_session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = _session.SendCarryStreamPacket(channel, streamPacket.ToArray(), path, DateTime.UtcNow);
            CheckSessionFaultLocked(_session);
            DispatchWiresLocked(wires);
        }
        return Task.CompletedTask;
    }

    /// <summary>Sends a latest fields-only frame with raw WantHops/Hops values on the forced active path. Requires negotiated CapHops.</summary>
    public Task SendFieldsAsync(IReadOnlyList<TransportField> fields, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null) throw new InvalidOperationException("client is not started");
            if (_session.IsResting) throw new InvalidOperationException("session is resting; resume a carrier before sending");
            if (!_session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = _session.SendFields(fields, path, DateTime.UtcNow);
            CheckSessionFaultLocked(_session);
            DispatchWiresLocked(wires);
        }
        return Task.CompletedTask;
    }

    /// <summary>Sends one complete MAP or VIA control frame on the forced active path. Requires negotiated CapMesh.</summary>
    public Task SendMeshFrameAsync(ReadOnlyMemory<byte> frame, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null) throw new InvalidOperationException("client is not started");
            if (_session.IsResting) throw new InvalidOperationException("session is resting; resume a carrier before sending");
            if (!_session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = _session.SendMeshFrame(frame.ToArray(), path, DateTime.UtcNow);
            CheckSessionFaultLocked(_session);
            DispatchWiresLocked(wires);
        }
        return Task.CompletedTask;
    }

    /// <summary>Sends mesh-only Held/SeenFrom declarations. Requires negotiated CapMesh.</summary>
    public Task SendMeshFieldsAsync(IReadOnlyList<TransportField> fields, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null) throw new InvalidOperationException("client is not started");
            if (_session.IsResting) throw new InvalidOperationException("session is resting; resume a carrier before sending");
            if (!_session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = _session.SendMeshFields(fields, path, DateTime.UtcNow);
            CheckSessionFaultLocked(_session);
            DispatchWiresLocked(wires);
        }
        return Task.CompletedTask;
    }

    /// <summary>
    /// Adds an independent UDP socket bound to an ephemeral local port as the next latest session path.
    /// The peer learns the path from the authenticated session packet header and replies to this endpoint.
    /// </summary>
    public async Task<byte> AddUdpPathAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCanAddPathsLocked();
        }
        ITransportDatagramCarrier carrier = CreateUdpPathCarrier();
        try
        {
            return await AddCarrierAsync(carrier, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await carrier.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Adds an open carrier as the next free path (path 1..15) of this established session.</summary>
    public Task<byte> AddCarrierAsync(ITransportDatagramCarrier carrier, CancellationToken cancellationToken = default)
        => AddCarrierAsync(carrier, KindOf(carrier), cancellationToken);

    /// <summary>Adds an open carrier tagged with its wire kind as the next free path (path 1..15).</summary>
    public Task<byte> AddCarrierAsync(ITransportDatagramCarrier carrier, TransportCarrierKind kind, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCanAddPathsLocked();
            byte path = 0;
            bool found = false;
            for (int candidate = 1; candidate < PacketLayer.MaxPaths; candidate++)
            {
                if (_carrierPaths.ContainsKey((byte)candidate)) continue;
                path = (byte)candidate;
                found = true;
                break;
            }
            if (!found) throw new InvalidOperationException("latest v2 session already has the maximum of 16 paths");
            if (path >= _nextPath) _nextPath = path + 1;
            AttachCarrierLocked(path, carrier, kind);
            return Task.FromResult(path);
        }
    }

    /// <summary>
    /// Attaches a carrier for an implicitly chosen path id (1..15) after its path has been negotiated
    /// out of band, for example a handshake-carried PathJoin. Fails if that path id is already in use.
    /// </summary>
    public Task AttachCarrierAsync(byte path, ITransportDatagramCarrier carrier, CancellationToken cancellationToken = default)
        => AttachCarrierAsync(path, carrier, KindOf(carrier), cancellationToken);

    /// <summary>Attaches a carrier at an explicit path id (1..15) with its wire kind.</summary>
    public Task AttachCarrierAsync(byte path, ITransportDatagramCarrier carrier, TransportCarrierKind kind, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCanAddPathsLocked();
            if (path is 0 or >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path), "new carrier paths must be 1..15; path 0 is the primary carrier");
            if (_carrierPaths.ContainsKey(path)) throw new InvalidOperationException("session path " + path + " is already attached");
            AttachCarrierLocked(path, carrier, kind);
            return Task.CompletedTask;
        }
    }

    /// <summary>
    /// Creates an unstarted independent UDP carrier for an additional path of this client. Pass it to
    /// <see cref="AttachCarriersAsync"/> to join several prepared paths together, or to
    /// <see cref="AddCarrierAsync(ITransportDatagramCarrier, CancellationToken)"/> for one.
    /// </summary>
    public ITransportDatagramCarrier CreateUdpPathCarrier()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return new UdpSocketDatagramCarrier("udp-ipv4", _server.AddressFamily, _server);
        }
    }

    /// <summary>
    /// Attaches a batch of already-negotiated carriers at explicit path ids in one step. The whole
    /// batch is validated before any path is enabled, and all paths become visible to the session's
    /// periodic tick together, so the tick probes every new path in one round instead of probing one
    /// path while later joins are still being prepared.
    /// </summary>
    public Task AttachCarriersAsync(
        IReadOnlyList<(byte Path, ITransportDatagramCarrier Carrier, TransportCarrierKind Kind)> carriers,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(carriers);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCanAddPathsLocked();
            var batchPaths = new HashSet<byte>();
            foreach (var carrier in carriers)
            {
                ArgumentNullException.ThrowIfNull(carrier.Carrier);
                if (carrier.Path is 0 or >= PacketLayer.MaxPaths)
                    throw new ArgumentOutOfRangeException(nameof(carriers), "new carrier paths must be 1..15; path 0 is the primary carrier");
                if (_carrierPaths.ContainsKey(carrier.Path) || !batchPaths.Add(carrier.Path))
                    throw new InvalidOperationException("session path " + carrier.Path + " is already attached");
                if (!carrier.Carrier.IsOpen)
                    throw new InvalidOperationException("carrier is not open");
            }
            var attachedPaths = new List<byte>(carriers.Count);
            try
            {
                foreach (var carrier in carriers)
                {
                    AttachCarrierLocked(carrier.Path, carrier.Carrier, carrier.Kind);
                    attachedPaths.Add(carrier.Path);
                }
            }
            catch
            {
                // Nothing in an invalid batch may stay enabled: undo the paths already attached
                // before the fault so the session never sees a partial join.
                foreach (byte path in attachedPaths)
                {
                    if (!_carrierPaths.Remove(path, out ClientCarrierPath? entry)) continue;
                    _carrierKinds.Remove(path);
                    entry.Complete();
                    _session!.DisablePath(path);
                }
                throw;
            }
        }
        return Task.CompletedTask;
    }

    /// <summary>
    /// Puts an established session to rest once its owner has no open streams or datagram flows.
    /// The transition preserves the session id, phase-one keys, packet counters, replay windows
    /// and path measurements, completes every current carrier without a client failure, and stops
    /// all timers, probes and sends. Call <see cref="ResumeCarrierAsync(byte, ITransportDatagramCarrier, TransportCarrierKind, CancellationToken)"/> after a fresh authenticated look Back handshake.
    /// </summary>
    public async Task<TransportRestStatus> SuspendAsync(TimeSpan? retention = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TimeSpan keep = TransportRestPolicy.ValidateRetention(retention ?? _options.RestRetention);
        TransportRestStatus status;
        List<ClientCarrierPath> paths;
        Action<TransportRestStatus>? handler = RestStateChanged;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null || !_session.IsEstablished || _session.IsClosed)
                throw new InvalidOperationException("client session is not established");
            if (_session.IsResting) throw new InvalidOperationException("session is already resting");
            DateTime now = DateTime.UtcNow;
            _session.BeginRest(now, keep);
            _restState = TransportRestState.Resting;
            _restSinceUtc = now;
            _restUntilUtc = now + keep;
            paths = new List<ClientCarrierPath>(_carrierPaths.Values);
            _carrierPaths.Clear();
            _carrierKinds.Clear();
            _primaryPath = null;
            _autoProbeWanted = false;
            foreach (ClientCarrierPath path in paths)
            {
                path.Complete();
                while (path.Reader.TryRead(out _)) { }
            }
            status = new TransportRestStatus(_session.SessionId, TransportRestState.Resting, _restSinceUtc, _restUntilUtc);
        }
        RaiseRestState(handler, status);
        // Do not hold _gate while disposing a carrier: its Closed event can arrive concurrently.
        foreach (ClientCarrierPath path in paths)
        {
            try { await path.SendTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
            try { await path.Carrier.DisposeAsync().ConfigureAwait(false); } catch { }
        }
        return status;
    }

    /// <summary>Binds an already look-shaped carrier to this resting client session, reusing its existing phase-one session.</summary>
    public Task<TransportRestStatus> ResumeCarrierAsync(byte path, ITransportDatagramCarrier carrier, CancellationToken cancellationToken = default)
        => ResumeCarrierAsync(path, carrier, KindOf(carrier), cancellationToken);

    /// <summary>
    /// Rebinds a fresh, already-authenticated and shaped carrier at path 0..15 to a resting latest
    /// session. No new session is adopted and negotiated capabilities, keys, counters, replay
    /// windows and path measurements are unchanged. The first resumed wire is a keepalive on the chosen path.
    /// </summary>
    public Task<TransportRestStatus> ResumeCarrierAsync(byte path, ITransportDatagramCarrier carrier, TransportCarrierKind kind, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        cancellationToken.ThrowIfCancellationRequested();
        if (path >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path));
        TransportRestStatus status;
        Action<TransportRestStatus>? handler = RestStateChanged;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null || !_session.IsEstablished || _session.IsClosed)
                throw new InvalidOperationException("client session is not established");
            if (!_session.IsResting) throw new InvalidOperationException("session is not resting; use AttachCarrierAsync for an active session");
            if (!carrier.IsOpen) throw new InvalidOperationException("carrier is not open");
            foreach (ClientCarrierPath existing in _carrierPaths.Values)
                if (ReferenceEquals(existing.Carrier, carrier)) throw new InvalidOperationException("carrier is already attached to this client");
            DateTime? since = _restSinceUtc, until = _restUntilUtc;
            DateTime now = DateTime.UtcNow;
            if (!_session.EndRest(now)) throw new InvalidOperationException("session is not resting");
            _restState = TransportRestState.Resumed;
            _restUntilUtc = null;
            var entry = new ClientCarrierPath(path, carrier, RunCarrierSendLoopAsync);
            _carrierPaths.Add(path, entry);
            _carrierKinds[path] = kind;
            try
            {
                entry.Attach(OnCarrierDatagram, OnCarrierClosed);
                if (carrier is UdpSocketDatagramCarrier udp) udp.Start();
                _session.EnablePath(path);
                List<byte[]> wake = _session.SendRestartKeepalive(path, now);
                DispatchWiresLocked(wake);
            }
            catch
            {
                _carrierPaths.Remove(path);
                _carrierKinds.Remove(path);
                entry.Complete();
                _session.DisablePath(path);
                _session.RestoreRestState(since, until);
                _restState = TransportRestState.Resting;
                _restUntilUtc = until;
                throw;
            }
            status = new TransportRestStatus(_session.SessionId, TransportRestState.Resumed, since, null);
        }
        RaiseRestState(handler, status);
        return Task.FromResult(status);
    }

    private static void RaiseRestState(Action<TransportRestStatus>? handler, TransportRestStatus status)
    {
        if (handler == null) return;
        try { handler(status); } catch { }
    }

    private static TransportCarrierKind KindOf(ITransportDatagramCarrier carrier)
        => carrier is ITransportCarrierInfo info ? info.Kind : TransportCarrierKind.Other;

    private void EnsureCanAddPathsLocked()
    {
        if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
        if (_session == null || !_session.IsEstablished || _session.IsClosed) throw new InvalidOperationException("client session is not established");
        if (_session.IsResting) throw new InvalidOperationException("session is resting; use ResumeCarrierAsync instead of attaching to a resting session");
    }

    private void AttachCarrierLocked(byte path, ITransportDatagramCarrier carrier, TransportCarrierKind kind)
    {
        if (!carrier.IsOpen) throw new InvalidOperationException("carrier is not open");
        var entry = new ClientCarrierPath(path, carrier, RunCarrierSendLoopAsync);
        _carrierPaths.Add(path, entry);
        _carrierKinds[path] = kind;
        try
        {
            entry.Attach(OnCarrierDatagram, OnCarrierClosed);
            if (carrier is UdpSocketDatagramCarrier udp) udp.Start();
        }
        catch
        {
            _carrierPaths.Remove(path);
            _carrierKinds.Remove(path);
            entry.Complete();
            throw;
        }
        _session!.EnablePath(path);
    }

    private void OnCarrierDatagram(ClientCarrierPath source, ReadOnlyMemory<byte> wire)
    {
        byte expectedPath = source.PathId;
        List<RawIpDatagram>? ready = null;
        List<TransportPayload>? payloads = null;
        List<TransportStreamPacket>? streams = null;
        List<TransportCarryStreamPacket>? carries = null;
        List<TransportFields>? fields = null;
        List<TransportFields>? meshFields = null;
        List<TransportMeshFrame>? meshFrames = null;
        bool becameEstablished = false;
        TransportSessionOverNotice? sessionOver = null;
        lock (_gate)
        {
            if (_disposed || _failure != null) return;
            if (!_carrierPaths.TryGetValue(expectedPath, out ClientCarrierPath? current) || !ReferenceEquals(current, source)) return;
            DateTime now = DateTime.UtcNow;
            if (_session == null)
            {
                if (expectedPath != 0) return;
                HandleHandshakeResponseLocked(wire.ToArray(), now);
            }
            else
            {
                ReadOnlySpan<byte> datagram = wire.Span;
                if (PacketLayer.PathOf(datagram) != expectedPath) return;
                LatestSession session = _session;
                DispatchWiresLocked(session.HandleDatagram(datagram, now));
                CheckSessionFaultLocked(session);
                sessionOver = TakeSessionOverNoticeLocked(session);
                if (session.ReadyCount > 0) ready = session.TakeReady();
                if (session.ReadyPayloadCount > 0) payloads = session.TakeReadyPayloads();
                if (session.ReadyStreamCount > 0) streams = session.TakeReadyStreamPackets();
                if (session.ReadyCarryStreamCount > 0) carries = session.TakeReadyCarryStreams();
                if (session.ReadyFieldsCount > 0) fields = session.TakeReadyFields();
            if (session.ReadyMeshFieldsCount > 0) meshFields = session.TakeReadyMeshFields();
            if (session.ReadyMeshFramesCount > 0) meshFrames = session.TakeReadyMeshFrames();
                AddAutoDelivered(ready, payloads, streams);
                if (session.IsEstablished && Interlocked.Read(ref _handshakesCompleted) == 0)
                {
                    Interlocked.Exchange(ref _handshakesCompleted, 1);
                    becameEstablished = true;
                }
            }
        }
        if (becameEstablished) _established.TrySetResult();
        RaiseReady(ready);
        RaisePayloads(payloads);
        RaiseStreams(streams);
        RaiseCarryStreams(carries);
        RaiseFields(fields);
        if (sessionOver != null) RaiseSessionOver(sessionOver);
        RaiseMeshFields(meshFields);
        RaiseMeshFrames(meshFrames);
    }

    private void OnCarrierClosed(ClientCarrierPath entry, Exception? error)
    {
        Action<byte, Exception?>? handler = PathClosed;
        byte path = entry.PathId;
        lock (_gate)
        {
            if (_disposed) return;
            if (!_carrierPaths.TryGetValue(path, out ClientCarrierPath? current) || !ReferenceEquals(current, entry)) return;
            _carrierPaths.Remove(path);
            _carrierKinds.Remove(path);
            entry.Complete();
            _session?.DisablePath(path);
            if (_session == null && path == 0 && _failure == null)
                FailLocked("primary carrier closed before handshake" + (error != null ? ": " + error.Message : string.Empty), error);
            else if (_carrierPaths.Count == 0 && _session != null && _failure == null && !_session.IsClosed && !_session.IsResting)
                FailLocked("all session carriers closed" + (error != null ? ": " + error.Message : string.Empty), error);
        }
        if (handler != null)
        {
            try { handler(path, error); } catch { }
        }
    }

    private async Task RunCarrierSendLoopAsync(ClientCarrierPath path)
    {
        try
        {
            while (await path.Reader.WaitToReadAsync(_cts.Token).ConfigureAwait(false))
            {
                while (path.Reader.TryRead(out byte[]? wire))
                {
                    try
                    {
                        await path.Carrier.SendAsync(wire, _cts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (_cts.IsCancellationRequested) { return; }
                    catch (Exception ex)
                    {
                        OnCarrierClosed(path, ex);
                        return;
                    }
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (ChannelClosedException) { }
        catch (Exception ex)
        {
            OnCarrierClosed(path, ex);
        }
    }

    private void DispatchWiresLocked(List<byte[]> wires)
    {
        foreach (byte[] wire in wires) DispatchWireLocked(wire);
    }

    /// <summary>Sends one sealed wire directly on its UDP carrier; the buffer is only borrowed for the call.</summary>
    private void EmitInlineWire(int path, ReadOnlyMemory<byte> wire)
    {
        if (_carrierPaths.TryGetValue((byte)path, out ClientCarrierPath? entry) && entry.Carrier is UdpSocketDatagramCarrier udp)
            udp.TrySend(wire.Span);
    }

    private void DispatchWireLocked(byte[] wire)
    {
        byte path = wire.Length >= 5 ? (byte)(wire[4] & 0x7f) : (byte)0;
        if (_carrierPaths.TryGetValue(path, out ClientCarrierPath? entry)) entry.Send(wire);
    }

    private bool CanSendInPieces => _options.HandshakeInPiecesEnabled && _primaryCarrierKind == TransportCarrierKind.Udp
        && _primaryCarrier is UdpSocketDatagramCarrier;

    /// <summary>Creates up to three extra local UDP sockets so key and ciphertext pieces leave and arrive on several ports, as §3.7 describes.</summary>
    private void CreateHandshakePortsLocked()
    {
        if (!CanSendInPieces) return;
        int wanted = Math.Min(Math.Max(_options.HandshakeInPiecesPorts, 1), 4) - 1;
        for (int i = 0; i < wanted; i++)
        {
            int portIndex = i + 1;
            UdpSocketDatagramCarrier? carrier = null;
            try
            {
                carrier = new UdpSocketDatagramCarrier("udp-pieces-" + portIndex, _server.AddressFamily, _server, _configureSocket);
                carrier.DatagramReceived += data => OnAuxiliaryHandshakeDatagram(portIndex, data);
                carrier.Start();
                _handshakePorts.Add(carrier);
            }
            catch
            {
                if (carrier != null) _ = carrier.DisposeAsync();
                break;
            }
        }
    }

    private void OnAuxiliaryHandshakeDatagram(int portIndex, ReadOnlyMemory<byte> wire)
    {
        lock (_gate)
        {
            if (_disposed || _failure != null || _session != null) return;
            HandleHandshakeResponseLocked(wire.ToArray(), DateTime.UtcNow, portIndex);
        }
    }

    private void SendHandshakeDatagramLocked(int portIndex, byte[] wire)
    {
        if (_primaryPath == null) throw new InvalidOperationException("primary carrier path is not attached");
        if (portIndex > 0 && portIndex - 1 < _handshakePorts.Count)
        {
            UdpSocketDatagramCarrier auxiliary = _handshakePorts[portIndex - 1];
            if (auxiliary.IsOpen && auxiliary.TrySend(wire)) return;
        }
        _primaryPath.Send(wire);
    }

    private void SendHelloLocked(DateTime now)
    {
        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        ulong offered = LatestCapabilities.OfferedBy(_options);
        // §3.6: every init, retries included, is a new handshake with a fresh ephemeral key.
        byte[] privateKey = new byte[32];
        byte[] publicKey = new byte[32];
        X25519Agreement.GenerateKeyPair(privateKey, publicKey);
        OutstandingHandshake attempt;
        if (CanSendInPieces)
        {
            // §3.7: the whole ML-KEM-768 encapsulation key travels split into n equal, zero-padded
            // sources in field 5. Each datagram is a fresh handshake (nonce, padding length) around
            // the same ephC; the server answers only once it has every source.
            MlKem768KeyPair kem = MlKem768.GenerateKeyPair();
            byte[] ek = kem.EncapsulationKey;
            byte sources = (byte)Random.Shared.Next(HandshakePieces.MinSources, HandshakePieces.MaxSources + 1);
            byte[][] pieces = HandshakePieces.Split(ek, sources);
            int portCount = 1 + _handshakePorts.Count;
            for (int i = 0; i < sources; i++)
            {
                byte[] field = HandshakePieces.EncodeField(sources, (byte)i, pieces[i]);
                byte[] hello = HandshakeCodec.BuildInit(_options.Psk, publicKey, timestamp, LatestCapabilities.Version, LatestCapabilities.Version, offered, field);
                SendHandshakeDatagramLocked(i % portCount, hello);
            }
            attempt = new OutstandingHandshake
            {
                PrivateKey = privateKey,
                PublicKey = publicKey,
                SentAt = now,
                Pieces = new PieceHandshake
                {
                    Kem = kem,
                    EncapsulationKey = ek,
                    Sources = sources,
                    KeySources = pieces,
                    Response = new HandshakePieceAssembler(ProtocolV2.MlKem768CiphertextSize),
                },
            };
        }
        else
        {
            byte[] hello = HandshakeCodec.BuildInit(_options.Psk, publicKey, timestamp, LatestCapabilities.Version, LatestCapabilities.Version, offered);
            SendHandshakeDatagramLocked(0, hello);
            attempt = new OutstandingHandshake { PrivateKey = privateKey, PublicKey = publicKey, SentAt = now };
        }
        _lastHelloAt = now;
        PruneOutstandingHandshakesLocked(now);
        _outstandingHandshakes[Convert.ToHexString(publicKey)] = attempt;
    }

    /// <summary>Sends one batch of repaired key pieces for the partial attempt that has received the most ciphertext pieces.</summary>
    private bool TrySendMoreKeyPiecesLocked(DateTime now)
    {
        OutstandingHandshake? target = null;
        PieceHandshake? best = null;
        foreach (OutstandingHandshake candidate in _outstandingHandshakes.Values)
        {
            PieceHandshake? pieces = candidate.Pieces;
            if (pieces == null || pieces.Response.ReceivedCount == 0 || pieces.Response.IsComplete) continue;
            if (best == null || pieces.Response.ReceivedCount > best.Response.ReceivedCount)
            {
                target = candidate;
                best = pieces;
            }
        }
        if (target == null || best == null) return false;
        int missing = best.Sources - best.Response.KnownSources;
        if (missing <= 0) return false;
        int batch = Math.Clamp(missing, 1, 4);
        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        ulong offered = LatestCapabilities.OfferedBy(_options);
        int sent = 0;
        for (int i = 0; i < batch; i++)
        {
            if (best.Sources + best.NextRepairIndex > byte.MaxValue) break;
            byte which = (byte)(best.Sources + best.NextRepairIndex);
            byte[] repair = HandshakePieces.Repair(best.Sources, which, best.KeySources);
            byte[] field = HandshakePieces.EncodeField(best.Sources, which, repair);
            byte[] hello = HandshakeCodec.BuildInit(_options.Psk, target.PublicKey, timestamp, LatestCapabilities.Version, LatestCapabilities.Version, offered, field);
            SendHandshakeDatagramLocked(best.LastAnswerPort, hello);
            best.NextRepairIndex++;
            sent++;
        }
        if (sent == 0) return false;
        best.BatchesSent++;
        _lastHelloAt = now;
        return true;
    }

    private bool HasStalePartialLocked()
    {
        foreach (OutstandingHandshake candidate in _outstandingHandshakes.Values)
        {
            PieceHandshake? pieces = candidate.Pieces;
            if (pieces != null && pieces.BatchesSent >= 3 && pieces.Response.ReceivedCount > 0 && !pieces.Response.IsComplete) return true;
        }
        return false;
    }

    private void PruneOutstandingHandshakesLocked(DateTime now)
    {
        List<string>? expired = null;
        foreach (var pair in _outstandingHandshakes)
        {
            if (now - pair.Value.SentAt > OutstandingHandshakeLifetime) (expired ??= new List<string>()).Add(pair.Key);
        }
        if (expired != null) foreach (string key in expired) _outstandingHandshakes.Remove(key);
        while (_outstandingHandshakes.Count >= MaxOutstandingHandshakes)
        {
            string? oldestKey = null;
            DateTime oldest = DateTime.MaxValue;
            foreach (var pair in _outstandingHandshakes)
            {
                if (pair.Value.SentAt < oldest) { oldest = pair.Value.SentAt; oldestKey = pair.Key; }
            }
            if (oldestKey == null) break;
            _outstandingHandshakes.Remove(oldestKey);
        }
    }

    private void FailLocked(string message, Exception? error = null)
    {
        if (_disposed) return;
        _failure ??= error ?? new InvalidOperationException(message);
        _established.TrySetException(_failure);
        _completion.TrySetException(_failure);
        _session?.Close();
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
    }

    private void CheckSessionFaultLocked(LatestSession session)
    {
        if (session.FaultReason != null && _failure == null) FailLocked("session failed: " + session.FaultReason);
    }

    private TransportSessionOverNotice? TakeSessionOverNoticeLocked(LatestSession session)
    {
        if (_sessionOverRaised || !session.SessionOverReceived) return null;
        _sessionOverRaised = true;
        return new TransportSessionOverNotice(session.SessionId, session.PeerBeginsAnew);
    }

    private void RaiseSessionOver(TransportSessionOverNotice notice)
    {
        Action<TransportSessionOverNotice>? handler = SessionOver;
        if (handler == null) return;
        try { handler(notice); } catch { }
    }

    private void HandleHandshakeResponseLocked(byte[] datagram, DateTime now, int answerPort = 0)
    {
        // Responses are sealed under the ephC they answer; any outstanding attempt may finish the handshake.
        OutstandingHandshake? matched = null;
        HandshakeResponseMessage? message = null;
        foreach (OutstandingHandshake candidate in _outstandingHandshakes.Values)
        {
            HandshakeError tryError = HandshakeCodec.TryParseResponse(datagram, _options.Psk, candidate.PublicKey, out HandshakeResponseMessage? parsed);
            if (tryError == HandshakeError.None && parsed != null)
            {
                matched = candidate;
                message = parsed;
                break;
            }
        }
        if (matched == null || message == null) return;
        long nowSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (Math.Abs(nowSeconds - message.TimestampSeconds) > SkewSeconds)
        {
            FailLocked("handshake response timestamp is outside the allowed skew");
            return;
        }
        if (message.SessionId == 0)
        {
            FailLocked("server refused the handshake (versions " + string.Join(",", message.Versions) + ")");
            return;
        }
        if (message.Versions.Length != 1 || message.Versions[0] != LatestCapabilities.Version)
        {
            FailLocked("server did not select latest protocol version 2");
            return;
        }
        if ((message.Capabilities & LatestCapabilities.Required) != LatestCapabilities.Required)
        {
            FailLocked("server does not offer both CapPq and Cap312");
            return;
        }
        if (message.Ephemeral.Length != 32) return;
        byte[]? kemShared = null;
        byte[]? encapsulationKey = null;
        byte[]? ciphertext = null;
        PieceHandshake? pieces = matched.Pieces;
        if (message.Piece != null)
        {
            // Only an in-pieces attempt can hold a ciphertext piece. Keep collecting until any n
            // independent pieces of the 1088-byte ciphertext rebuild it; do not start the session early.
            if (pieces == null) return;
            HandshakePieceResult added = pieces.Response.TryAdd(message.Piece);
            if (added == HandshakePieceResult.Added)
            {
                pieces.LastAnswerPort = answerPort;
                return;
            }
            if (added != HandshakePieceResult.Complete) return;
            pieces.LastAnswerPort = answerPort;
            ciphertext = pieces.Response.Value!;
            encapsulationKey = pieces.EncapsulationKey;
            try { kemShared = pieces.Kem.Decapsulate(ciphertext); }
            catch (CryptographicException) { return; }
        }
        byte[] shared = X25519Agreement.DeriveSharedSecret(matched.PrivateKey, message.Ephemeral);
        TimeSpan rtt = now - matched.SentAt;
        if (rtt < TimeSpan.FromMilliseconds(1)) rtt = TimeSpan.FromMilliseconds(100);
        if (rtt > TimeSpan.FromSeconds(2)) rtt = TimeSpan.FromSeconds(2);
        var session = new LatestSession(_options.Psk, isClient: true, message.SessionId, matched.PublicKey, message.Ephemeral, shared,
            LatestCapabilities.OfferedBy(_options), message.Capabilities, _options, now, rtt,
            ipv6Path: _server.Address.AddressFamily == AddressFamily.InterNetworkV6,
            hybridKemSharedSecret: kemShared, hybridEncapsulationKey: encapsulationKey, hybridCiphertext: ciphertext);
        _session = session;
        _sessionOverRaised = false;
        _outstandingHandshakes.Clear();
        DispatchWiresLocked(session.Begin(now));
        if (session.IsEstablished)
        {
            Interlocked.Exchange(ref _handshakesCompleted, 1);
            _established.TrySetResult();
        }
    }

    private void TickOnce()
    {
        List<RawIpDatagram>? ready = null;
        List<TransportPayload>? payloads = null;
        List<TransportStreamPacket>? streams = null;
        List<TransportCarryStreamPacket>? carries = null;
        List<TransportFields>? fields = null;
        List<TransportFields>? meshFields = null;
        List<TransportMeshFrame>? meshFrames = null;
        bool becameEstablished = false;
        TransportRestStatus? expiredRest = null;
        TransportSessionOverNotice? sessionOver = null;
        Action<TransportRestStatus>? restHandler = null;
        lock (_gate)
        {
            if (_disposed || _failure != null) return;
            DateTime now = DateTime.UtcNow;
            if (_session == null)
            {
                if (_outstandingHandshakes.Count != 0 && now - _lastHelloAt >= _retry)
                {
                    // A partial ciphertext answer first gets repaired key pieces for the existing
                    // ephC (best attempt). Otherwise, or once that has been tried repeatedly, a fresh
                    // handshake with a new ephC goes out and both attempts remain outstanding.
                    bool sentMore = TrySendMoreKeyPiecesLocked(now);
                    if (!sentMore || HasStalePartialLocked()) SendHelloLocked(now);
                    Interlocked.Increment(ref _handshakeRetransmits);
                    TimeSpan doubled = TimeSpan.FromTicks(_retry.Ticks * 2);
                    _retry = doubled > HandshakeRetryCap ? HandshakeRetryCap : doubled;
                }
                return;
            }
            LatestSession session = _session;
            if (_autoWire != null && !session.IsResting && !session.IsWaitingForPeer) UpdateAutoWireLocked(session, now);
            List<byte[]> ticked = session.Tick(now);
            if (session.RestState == TransportRestState.Expired && _restState != TransportRestState.Expired)
            {
                _restState = TransportRestState.Expired;
                _restUntilUtc = session.RestUntilUtc;
                expiredRest = new TransportRestStatus(session.SessionId, _restState, _restSinceUtc, _restUntilUtc);
                restHandler = RestStateChanged;
            }
            DispatchWiresLocked(ticked);
            CheckSessionFaultLocked(session);
            sessionOver = TakeSessionOverNoticeLocked(session);
            if (session.ReadyCount > 0) ready = session.TakeReady();
            if (session.ReadyPayloadCount > 0) payloads = session.TakeReadyPayloads();
            if (session.ReadyStreamCount > 0) streams = session.TakeReadyStreamPackets();
            if (session.ReadyCarryStreamCount > 0) carries = session.TakeReadyCarryStreams();
            if (session.ReadyFieldsCount > 0) fields = session.TakeReadyFields();
            if (session.ReadyMeshFieldsCount > 0) meshFields = session.TakeReadyMeshFields();
            if (session.ReadyMeshFramesCount > 0) meshFrames = session.TakeReadyMeshFrames();
            AddAutoDelivered(ready, payloads, streams);
            if (session.IsEstablished && Interlocked.Read(ref _handshakesCompleted) == 0)
            {
                Interlocked.Exchange(ref _handshakesCompleted, 1);
                becameEstablished = true;
            }
        }
        if (becameEstablished) _established.TrySetResult();
        if (expiredRest != null) RaiseRestState(restHandler, expiredRest);
        if (sessionOver != null) RaiseSessionOver(sessionOver);
        RaiseReady(ready);
        RaisePayloads(payloads);
        RaiseStreams(streams);
        RaiseCarryStreams(carries);
        RaiseFields(fields);
        RaiseMeshFields(meshFields);
        RaiseMeshFrames(meshFrames);
    }

    private void OnTickFault(Exception ex)
    {
        lock (_gate) { if (!_disposed) FailLocked("client tick loop failed: " + ex.Message, ex); }
    }

    private void AddAutoDelivered(List<RawIpDatagram>? ready, List<TransportPayload>? payloads, List<TransportStreamPacket>? streams)
    {
        ulong bytes = 0, streamBytes = 0;
        if (ready != null) foreach (RawIpDatagram datagram in ready) bytes += (ulong)datagram.Payload.Length;
        if (payloads != null) foreach (TransportPayload payload in payloads) bytes += (ulong)payload.Payload.Length;
        if (streams != null)
        {
            foreach (TransportStreamPacket stream in streams)
            {
                bytes += (ulong)stream.Payload.Length;
                streamBytes += (ulong)stream.Payload.Length;
            }
        }
        _autoDeliveredBytes = unchecked(_autoDeliveredBytes + bytes);
        _autoStreamBytes = unchecked(_autoStreamBytes + streamBytes);
    }

    private CarrierAutoWireObservation BuildAutoObservationLocked(LatestSession session, TimeSpan took)
    {
        CarrierAutoWireController auto = _autoWire!;
        IReadOnlyList<TransportPathStatistics> stats = session.PathStatistics;
        TransportPathStatistics? udp = null, tcp = null;
        double maxRtt = 0;
        bool lossy = false;
        foreach (TransportPathStatistics state in stats)
        {
            if (state.Path == auto.UdpPath) udp = state;
            if (state.Path == auto.FakeTcpPath) tcp = state;
            if (!state.Enabled || state.Dead) continue;
            if (state.HasReport && state.RttMilliseconds is double rtt && rtt > maxRtt) maxRtt = rtt;
            if (state.HasLoss && state.Loss is double loss && AutoWireJudge.IsLossSignal(loss, state.SentPackets)) lossy = true;
        }
        bool CarrierOpen(byte path) => _carrierPaths.TryGetValue(path, out ClientCarrierPath? entry) && entry.Carrier.IsOpen;
        bool Alive(TransportPathStatistics? state, byte path) => state != null && state.Enabled && !state.Dead && CarrierOpen(path);
        bool udpAlive = Alive(udp, auto.UdpPath);
        bool tcpAlive = Alive(tcp, auto.FakeTcpPath);
        bool silent, back, probeUp;
        if (auto.OnFakeTcp)
        {
            silent = !tcpAlive;
            back = udpAlive;
            probeUp = false;
        }
        else
        {
            silent = !udpAlive;
            back = false;
            probeUp = tcpAlive;
        }
        return new CarrierAutoWireObservation(_autoDeliveredBytes, _autoStreamBytes, took,
            maxRtt > 0 ? TimeSpan.FromMilliseconds(maxRtt) : TimeSpan.Zero, lossy, silent, back, probeUp);
    }

    private void UpdateAutoWireLocked(LatestSession session, DateTime now)
    {
        CarrierAutoWireController auto = _autoWire!;
        TimeSpan took = now - _autoLastStepAt;
        CarrierAutoWireObservation observation = BuildAutoObservationLocked(session, took);
        bool due = took >= AutoWireJudge.TickInterval
            || (auto.Phase == AutoWirePhase.Steady && (observation.Silent || (auto.Snapshot().PeerUnanswered && observation.Back)));
        if (!due) return;
        _autoLastStepAt = now;
        AutoWireAction action = auto.Step(observation);
        switch (action)
        {
            case AutoWireAction.UseFakeTcp:
                session.SetApartAlone(true);
                session.DeclareCarryAlone(true);
                _autoProbeWanted = false;
                break;
            case AutoWireAction.UseUdp:
                session.SetApartAlone(false);
                session.DeclareCarryAlone(false);
                _autoProbeWanted = false;
                break;
            case AutoWireAction.StartProbe:
                _autoProbeWanted = true;
                break;
            case AutoWireAction.StopProbe:
                _autoProbeWanted = false;
                break;
        }
    }

    private void RaiseReady(List<RawIpDatagram>? ready)
    {
        if (ready == null || ready.Count == 0) return;
        Action<RawIpDatagram>? handler = DatagramReceived;
        if (handler == null) return;
        foreach (RawIpDatagram datagram in ready)
        {
            try { handler(datagram); }
            catch { /* a consumer callback must not kill the receive loop */ }
        }
    }

    private void RaisePayloads(List<TransportPayload>? payloads)
    {
        if (payloads == null || payloads.Count == 0) return;
        Action<TransportPayload>? handler = PayloadReceived;
        if (handler == null) return;
        foreach (TransportPayload payload in payloads)
        {
            try { handler(payload); }
            catch { /* a consumer callback must not kill the receive loop */ }
        }
    }

    private void RaiseStreams(List<TransportStreamPacket>? streams)
    {
        if (streams == null || streams.Count == 0) return;
        Action<TransportStreamPacket>? handler = StreamPacketReceived;
        if (handler == null) return;
        foreach (TransportStreamPacket packet in streams)
        {
            try { handler(packet); }
            catch { /* a consumer callback must not kill the receive loop */ }
        }
    }

    private void RaiseCarryStreams(List<TransportCarryStreamPacket>? streams)
    {
        if (streams == null || streams.Count == 0) return;
        Action<TransportCarryStreamPacket>? handler = CarryStreamPacketReceived;
        if (handler == null) return;
        foreach (TransportCarryStreamPacket packet in streams)
        {
            try { handler(packet); }
            catch { /* a consumer callback must not kill the receive loop */ }
        }
    }

    private void RaiseFields(List<TransportFields>? fields)
    {
        if (fields == null || fields.Count == 0) return;
        Action<TransportFields>? handler = FieldsReceived;
        if (handler == null) return;
        foreach (TransportFields message in fields)
        {
            try { handler(message); }
            catch { /* a consumer callback must not kill the receive loop */ }
        }
    }

    private void RaiseMeshFields(List<TransportFields>? fields)
    {
        if (fields == null || fields.Count == 0) return;
        Action<TransportFields>? handler = MeshFieldsReceived;
        if (handler == null) return;
        foreach (TransportFields message in fields)
        {
            try { handler(message); }
            catch { /* a consumer callback must not kill the receive loop */ }
        }
    }

    private void RaiseMeshFrames(List<TransportMeshFrame>? frames)
    {
        if (frames == null || frames.Count == 0) return;
        Action<TransportMeshFrame>? handler = MeshFrameReceived;
        if (handler == null) return;
        foreach (TransportMeshFrame frame in frames)
        {
            try { handler(frame); }
            catch { /* a consumer callback must not kill the receive loop */ }
        }
    }

    public async ValueTask DisposeAsync()
    {
        List<ClientCarrierPath> paths;
        List<UdpSocketDatagramCarrier> handshakePorts;
        BlockingDatagramPump? tickPump;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            paths = new List<ClientCarrierPath>(_carrierPaths.Values);
            _carrierPaths.Clear();
            handshakePorts = new List<UdpSocketDatagramCarrier>(_handshakePorts);
            _handshakePorts.Clear();
            _outstandingHandshakes.Clear();
            tickPump = _tickPump;
            _tickPump = null;
            try { _cts.Cancel(); } catch (ObjectDisposedException) { }
            if (Volatile.Read(ref _started) == 1)
                _established.TrySetException(new ObjectDisposedException(nameof(UdpTransportClient)));
            _session?.Dispose();
            _session = null;
        }
        if (tickPump != null)
        {
            tickPump.Stop();
            tickPump.Dispose();
        }
        var tasks = new List<Task>();
        foreach (ClientCarrierPath path in paths)
        {
            path.Complete();
            tasks.Add(path.SendTask);
        }
        foreach (ClientCarrierPath path in paths)
        {
            try { await path.Carrier.DisposeAsync().ConfigureAwait(false); } catch { }
        }
        foreach (UdpSocketDatagramCarrier carrier in handshakePorts)
        {
            try { await carrier.DisposeAsync().ConfigureAwait(false); } catch { }
        }
        try { await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        _completion.TrySetResult();
    }
}
