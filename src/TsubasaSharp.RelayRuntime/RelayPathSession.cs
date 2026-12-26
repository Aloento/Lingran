using TsubasaSharp.RelayPaths;

namespace TsubasaSharp.RelayRuntime;

/// <summary>
/// IO-free runtime for one latest relay link: authenticated counter/replay handling, path endpoint
/// learning, reports and declarations, declarations' semantic dispatch, hop chain, dead path
/// probing, and a simple measured multipath send choice. The host owns sockets, the clock and
/// key agreement; Send wires are passed to an injected transport and Receive is called only by
/// the host. It composes RelayPaths types without replacing their wire contract.
/// </summary>
public sealed class RelayPathSession : IDisposable
{
    private sealed class PathRuntime
    {
        public RelayEndpoint? Local;
        public RelayEndpoint? Remote;
        public int SourceSocket;
        public bool Dead;
        public bool HasAuthenticated;
        public TimeSpan LastAuthenticatedAt;
        public bool HasReport;
        public TimeSpan LastPeerReportAt;
        public PathReport Report;
        public bool HasTransmitted;
        public TimeSpan LastTransmittedAt;
        public bool HasProbe;
        public TimeSpan LastProbeAt;
        public TimeSpan BaselineAt;
        public RelayPathMovement LastMovement;
        public ulong SentPackets;
        public ulong SentBytes;
        public bool HasRoute => Local.HasValue && Remote.HasValue;
    }

    private readonly RelayRuntimeOptions _options;
    private readonly IRelayDatagramTransport _transport;
    private readonly PathRuntime[] _paths = new PathRuntime[RelayWireConstants.MaxPaths];
    private readonly bool[] _sendKeyReady = new bool[2];
    private Func<IReadOnlyList<HopStatus>>? _hopsProvider;
    private HopStatus? _ownHop;
    private uint _roundRobin;
    private int _activePathLimit;
    private long _sentDatagrams;
    private bool _disposed;

    public RelayPathSession(RelayRuntimeOptions options, IRelayDatagramTransport transport)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(transport);
        if (options.SessionId == 0) throw new ArgumentOutOfRangeException(nameof(options), "SessionId must be non-zero.");
        if (options.HandshakeRtt < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "HandshakeRtt must not be negative.");
        if (options.MaxDatagramBytes is < 64 or > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(options), "MaxDatagramBytes must be in 64..65535.");
        if (options.PathDeadAfter <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "PathDeadAfter must be positive.");
        if (options.ProbeEvery <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "ProbeEvery must be positive.");
        if (options.ReportInterval is { } report && report <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "ReportInterval must be positive.");
        if (options.ActivePathLimit is < 0 or > 63) throw new ArgumentOutOfRangeException(nameof(options), "ActivePathLimit must be in 0..63.");
        _options = options;
        _transport = transport;
        Cipher = new RelaySessionCipher(options.SessionId);
        if (options.ShortHeaders) Cipher.EnableShortHeaders();
        Controller = new RelayFieldController(options.HandshakeRtt);
        Paths = new RelayPathTable();
        PortDirectory = new RelayPortDirectory();
        HopChain = new RelayHopChain();
        Carry = new CarryPort();
        ActivePathLimit = options.ActivePathLimit;
        for (int i = 0; i < _paths.Length; i++) _paths[i] = new PathRuntime();
        Controller.HopsFrom = DefaultHops;
        if (options.ReportInterval is { } interval) Controller.WantReports(interval, TimeSpan.Zero);
    }

    public RelayRuntimeOptions Options => _options;
    public RelaySessionCipher Cipher { get; }
    public RelayFieldController Controller { get; }
    public RelayPathTable Paths { get; }
    public RelayPortDirectory PortDirectory { get; }
    public RelayHopChain HopChain { get; }
    public CarryPort Carry { get; }
    public uint SessionId => Cipher.SessionId;
    public bool IsDisposed => _disposed;

    /// <summary>Most paths used by <see cref='SelectPath'/> locally (0..63); zero falls back to the peer's Carry limit.</summary>
    public int ActivePathLimit
    {
        get => _activePathLimit;
        set
        {
            ThrowIfDisposed();
            if ((uint)value > 63) throw new ArgumentOutOfRangeException(nameof(value), "ActivePathLimit must be in 0..63.");
            _activePathLimit = value;
        }
    }

    /// <summary>Latest peer Carry declaration, or null before one was received.</summary>
    public RelayCarryDeclaration? PeerCarry { get; private set; }

    /// <summary>Latest peer Ports declaration, or null before one was received.</summary>
    public IReadOnlyList<ushort>? PeerPorts { get; private set; }

    /// <summary>Latest peer address declarations, IPv4 followed by IPv6, or null before either was received.</summary>
    public IReadOnlyList<RelayAddressPrefix>? PeerAddresses { get; private set; }

    /// <summary>Latest peer Every declaration in microseconds (zero means report only on request).</summary>
    public long PeerReportIntervalMicroseconds => Controller.PeerWantsReportsMicroseconds;

    public HopStatus? OwnHop => _ownHop;
    public IReadOnlyList<HopStatus> Hops => HopChain.Snapshot(_ownHop);
    public int EffectivePathLimit => ActivePathLimit != 0 ? ActivePathLimit : (PeerCarry?.PathLimit ?? 0);

    /// <summary>Install one phase's send/receive AES-256-GCM keys; this class never derives them.</summary>
    public void InstallKeys(int phase, ReadOnlySpan<byte> sendKey, ReadOnlySpan<byte> receiveKey)
    {
        ThrowIfDisposed();
        Cipher.InstallKeys(phase, sendKey, receiveKey);
        _sendKeyReady[phase] = true;
    }

    public int SendPhase
    {
        get => Cipher.SendPhase;
        set
        {
            if ((uint)value >= 2) throw new ArgumentOutOfRangeException(nameof(value));
            ThrowIfDisposed();
            Cipher.SendPhase = value;
        }
    }

    /// <summary>Sets the local and remote endpoint and socket for an outgoing path (client side or a handshake path 0).</summary>
    public void ConfigurePath(int path, RelayEndpoint local, RelayEndpoint remote, TimeSpan now, int socket = 0)
    {
        ThrowIfDisposed();
        CheckPath(path);
        CheckSocket(socket);
        PathRuntime state = _paths[path];
        state.Local = local;
        state.Remote = remote;
        state.SourceSocket = socket;
        state.BaselineAt = now;
        state.Dead = false;
    }

    /// <summary>Stops using a configured/learned route for sends; a later authenticated packet may learn a server path again.</summary>
    public bool RemovePath(int path)
    {
        ThrowIfDisposed();
        CheckPath(path);
        PathRuntime state = _paths[path];
        bool had = state.HasRoute;
        state.Local = null;
        state.Remote = null;
        state.SourceSocket = 0;
        state.Dead = false;
        return had;
    }

    /// <summary>Sets a local HopStatus (hop zero) to include as this endpoint's segment in hop replies.</summary>
    public void SetOwnHop(HopStatus? own)
    {
        ThrowIfDisposed();
        if (own is { } status && status.Hop != 0) throw new ArgumentOutOfRangeException(nameof(own), "The local segment is hop zero.");
        _ownHop = own;
    }

    /// <summary>Overrides the hop reply provider; null restores the cached chain plus OwnHop.</summary>
    public void SetHopsProvider(Func<IReadOnlyList<HopStatus>>? provider)
    {
        ThrowIfDisposed();
        _hopsProvider = provider;
        Controller.HopsFrom = provider ?? DefaultHops;
    }

    private IReadOnlyList<HopStatus> DefaultHops() => HopChain.Snapshot(_ownHop);

    // ---- local declarations ----

    public bool DeclareCarry(RelayCarryDeclaration declaration, TimeSpan now)
    {
        ThrowIfDisposed();
        if (!Controller.Declare(RelayFieldTag.Carry, [declaration.Raw], now)) return false;
        ActivePathLimit = declaration.PathLimit;
        return true;
    }

    public bool DeclareCarry(int pathLimit, TimeSpan now, bool alone = false, bool few = false)
        => DeclareCarry(RelayCarryDeclaration.FromOptions(alone, few, pathLimit), now);

    public bool DeclarePorts(IReadOnlyList<ushort> ports, TimeSpan now)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(ports);
        if (ports.Count > RelayWireConstants.MaxPorts) throw new ArgumentOutOfRangeException(nameof(ports), "At most 64 ports fit one declaration.");
        return Controller.Declare(RelayFieldTag.Ports, RelayWireCodec.EncodePorts(ports), now);
    }

    /// <summary>Declares both address families, replacing each family's whole set as latest does.</summary>
    public bool DeclareAddresses(IReadOnlyList<RelayAddressPrefix> addresses, TimeSpan now)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(addresses);
        List<RelayAddressPrefix> v4 = addresses.Where(a => a.IsIPv4).ToList();
        List<RelayAddressPrefix> v6 = addresses.Where(a => !a.IsIPv4).ToList();
        bool changed = Controller.Declare(RelayFieldTag.Addresses4, RelayWireCodec.EncodeReceivedAddresses(RelayFieldTag.Addresses4, v4), now);
        bool changed6 = Controller.Declare(RelayFieldTag.Addresses6, RelayWireCodec.EncodeReceivedAddresses(RelayFieldTag.Addresses6, v6), now);
        return changed || changed6;
    }

    public bool DeclarePlace(ReadOnlySpan<byte> proof, TimeSpan now)
    {
        ThrowIfDisposed();
        return Controller.Declare(RelayFieldTag.Place, proof, now);
    }

    public bool DeclareEvery(uint microseconds, TimeSpan now)
    {
        ThrowIfDisposed();
        return Controller.Declare(RelayFieldTag.Every, RelayWireCodec.EncodeEveryMicroseconds(microseconds), now);
    }

    public bool WantReports(TimeSpan interval, TimeSpan now)
    {
        ThrowIfDisposed();
        return Controller.WantReports(interval, now);
    }

    public bool AskHops(TimeSpan now)
    {
        ThrowIfDisposed();
        return Controller.AskHops(now);
    }

    // ---- receive ----

    /// <summary>
    /// Opens one sealed wire datagram, authenticates and admits its counter, learns an endpoint
    /// only from a newer authenticated counter, processes fields, extracts a STREAM payload,
    /// and answers due control on the same path. Rejections never learn, report or revive anything.
    /// </summary>
    public RelayReceiveResult Receive(ReadOnlySpan<byte> wire, RelayEndpoint remote, RelayEndpoint local, TimeSpan now, int sourceSocket = 0)
    {
        ThrowIfDisposed();
        CheckSocket(sourceSocket);
        var result = new RelayReceiveResult();
        if (!Cipher.TryOpen(wire, out OpenedRelayPacket? packet, out RelayOpenError error) || packet is null)
        {
            result.Error = MapError(error);
            return result;
        }

        result.Packet = packet;
        result.Path = packet.Path;
        DecodedRelayFrame? frame = RelayFrameFieldCodec.Split(packet.Plaintext);
        if (frame is null)
        {
            result.Error = RelayReceiveError.MalformedFrame;
            return result;
        }

        result.Frame = frame;
        result.WantsReport = frame.WantsReport;
        result.Error = RelayReceiveError.None;
        int path = packet.Path;
        PathRuntime state = _paths[path];
        RelayPathUpdate update = Paths.ObserveAuthenticated(path, remote, packet.Counter);
        result.PathUpdate = update;
        state.Local = local;
        if (state.Remote is null || (_options.LearnsRemoteRoutes && update.Movement != RelayPathMovement.None))
            state.Remote = remote;
        if (!state.HasAuthenticated || update.Movement != RelayPathMovement.None) state.LastMovement = update.Movement;
        if (sourceSocket != 0) state.SourceSocket = sourceSocket;
        state.HasAuthenticated = true;
        state.LastAuthenticatedAt = now;
        Revive(state, path, result.Events);
        PortDirectory.NoteAuthenticated(remote, sourceSocket, now);
        Controller.RecordArrival(path, packet.Counter, wire.Length, frame.FrameType, frame.WantsReport, now);

        if (frame.Fields.Length != 0)
        {
            RelayIncomingResult incoming = Controller.ProcessFields(FieldBlockCodec.Encode(DecodeFields(frame.Fields)), now);
            result.Fresh = incoming.Fresh;
            result.Repeat = incoming.Repeat;
            foreach (RelayControlEvent control in incoming.Events)
            {
                result.ControlEvents.Add(control);
                DispatchControl(control, now, result.Events);
            }
        }

        if (frame.FrameType is 0x0F or 0x13 && RelayOuterFrameCodec.TryReadStreamPayload(frame.Body, out byte[] stream, out uint token, out bool shortForm))
        {
            result.StreamPayload = stream;
            result.StreamToken = token;
            result.StreamIsShort = shortForm;
        }

        if ((_options.AnswerWantReport && frame.WantsReport) || Controller.Due)
        {
            result.ReplySent = SendFrame(path, RelayOuterFrameCodec.BuildNoneBody(), now, wantReport: false, requireFields: true, isProbe: false);
        }

        return result;
    }

    private static IReadOnlyList<RelayWireField> DecodeFields(byte[] fieldBlock)
        => FieldBlockCodec.Decode(fieldBlock, out _);

    private void DispatchControl(RelayControlEvent control, TimeSpan now, List<RelayRuntimeEvent> events)
    {
        if (control is PathReportReceivedEvent reportEvent)
        {
            PathReport report = reportEvent.Report;
            PathRuntime target = _paths[report.Path];
            target.HasReport = true;
            target.Report = report;
            target.LastPeerReportAt = now;
            Revive(target, report.Path, events);
            return;
        }

        if (control is HopsReportedEvent hops)
        {
            HopChain.ReplaceBeyond(hops.Hops);
            return;
        }

        if (control is not PeerDeclarationEvent declaration) return;
        switch (declaration.Tag)
        {
            case RelayFieldTag.Carry:
                if (declaration.Payload.Length > 0)
                {
                    PeerCarry = new RelayCarryDeclaration(declaration.Payload[0]);
                    events.Add(new PeerCarryEvent(PeerCarry.Value));
                }
                break;
            case RelayFieldTag.Ports:
                PeerPorts = RelayWireCodec.DecodePorts(declaration.Payload);
                events.Add(new PeerPortsEvent(PeerPorts));
                break;
            case RelayFieldTag.Addresses4:
            case RelayFieldTag.Addresses6:
                IReadOnlyList<RelayAddressPrefix> decoded = RelayWireCodec.DecodeReceivedAddresses(declaration.Tag, declaration.Payload);
                if (declaration.Tag == RelayFieldTag.Addresses4)
                {
                    _peerAddresses4 = decoded.ToList();
                }
                else
                {
                    _peerAddresses6 = decoded.ToList();
                }
                PeerAddresses = [.. _peerAddresses4, .. _peerAddresses6];
                events.Add(new PeerAddressesEvent(declaration.Tag == RelayFieldTag.Addresses6, decoded));
                break;
            case RelayFieldTag.Place:
                events.Add(new PeerPlaceEvent([.. declaration.Payload]));
                break;
            case RelayFieldTag.Every:
                if (RelayWireCodec.TryReadEveryMicroseconds(declaration.Payload, out uint every))
                    events.Add(new PeerEveryEvent(every));
                break;
            default:
                events.Add(new PeerOtherDeclarationEvent(declaration.Tag, declaration.Version, [.. declaration.Payload]));
                break;
        }
    }

    private List<RelayAddressPrefix> _peerAddresses4 = [];
    private List<RelayAddressPrefix> _peerAddresses6 = [];

    // ---- tick and sending ----

    /// <summary>
    /// Advances liveness: marks used paths dead after PathDeadAfter without authenticated progress,
    /// emits due reports/declarations and hop answers, and sends due idle/dead path probes with
    /// WantReport. Returns path lifecycle events. It never reads the network.
    /// </summary>
    public RelayTickResult Tick(TimeSpan now)
    {
        ThrowIfDisposed();
        var result = new RelayTickResult();
        long before = _sentDatagrams;
        if (!_sendKeyReady[Cipher.SendPhase]) return result;

        for (int path = 0; path < _paths.Length; path++)
        {
            PathRuntime state = _paths[path];
            if (!state.Dead && state.HasTransmitted && state.HasRoute && now - LatestProgress(state) >= _options.PathDeadAfter)
            {
                state.Dead = true;
                result.Events.Add(new RelayDeadPathEvent(path));
            }
        }

        int owed = Controller.ReportsOwedMask;
        for (int path = 0; path < _paths.Length; path++)
        {
            if ((owed & (1 << path)) != 0 && _paths[path].HasRoute)
                SendFrame(path, RelayOuterFrameCodec.BuildNoneBody(), now, wantReport: false, requireFields: true, isProbe: false);
        }

        if (Controller.Due)
        {
            int controlPath = ChooseControlPath();
            if (controlPath >= 0)
                SendFrame(controlPath, RelayOuterFrameCodec.BuildNoneBody(), now, wantReport: false, requireFields: true, isProbe: false);
        }

        for (int path = 0; path < _paths.Length; path++)
        {
            PathRuntime state = _paths[path];
            if (!state.HasRoute) continue;
            bool probeDue;
            if (state.Dead)
                probeDue = !state.HasProbe || now - state.LastProbeAt >= _options.ProbeEvery;
            else
                probeDue = _options.ProbeIdlePaths
                    && now - LatestProgress(state) >= _options.ProbeEvery
                    && (!state.HasProbe || now - state.LastProbeAt >= _options.ProbeEvery);
            if (probeDue)
                SendFrame(path, RelayOuterFrameCodec.BuildNoneBody(), now, wantReport: true, requireFields: false, isProbe: true);
        }

        result.DatagramsSent = checked((int)(_sentDatagrams - before));
        return result;
    }

    /// <summary>Wraps one inner StreamConnection packet as a latest STREAM frame and sends it on a live path.</summary>
    public bool SendStreamPacket(ReadOnlySpan<byte> innerPacket, TimeSpan now, int? path = null, uint? token = null)
    {
        ThrowIfDisposed();
        int chosen = path ?? SelectPath();
        if (chosen < 0) return false;
        uint chosenToken = token ?? _options.StreamToken;
        byte[] body;
        if (_options.UseShortStreamFrames && chosenToken <= byte.MaxValue)
            body = RelayOuterFrameCodec.BuildStreamShortBody(innerPacket, (byte)chosenToken);
        else
            body = RelayOuterFrameCodec.BuildStreamBody(innerPacket, chosenToken);
        return SendFrame(chosen, body, now, wantReport: false, requireFields: false, isProbe: false);
    }

    /// <summary>Wraps one inner stream packet in the short STREAM body with an explicit one-byte token.</summary>
    public bool SendShortStreamPacket(ReadOnlySpan<byte> innerPacket, byte token, TimeSpan now, int? path = null)
    {
        ThrowIfDisposed();
        int chosen = path ?? SelectPath();
        if (chosen < 0) return false;
        return SendFrame(chosen, RelayOuterFrameCodec.BuildStreamShortBody(innerPacket, token), now, wantReport: false, requireFields: false, isProbe: false);
    }

    /// <summary>Chooses a live route, preferring the lowest reported delivery loss, then rotating within EffectivePathLimit.</summary>
    public int SelectPath()
    {
        ThrowIfDisposed();
        var candidates = new List<(int Path, double Loss)>();
        for (int path = 0; path < _paths.Length; path++)
        {
            PathRuntime state = _paths[path];
            if (!state.HasRoute || state.Dead) continue;
            double loss = state.HasReport ? DeliveryLoss(state) : 2.0;
            candidates.Add((path, loss));
        }

        if (candidates.Count == 0) return -1;
        candidates.Sort((a, b) => a.Loss != b.Loss ? a.Loss.CompareTo(b.Loss) : a.Path.CompareTo(b.Path));
        int limit = EffectivePathLimit;
        if (limit > 0 && limit < candidates.Count) candidates.RemoveRange(limit, candidates.Count - limit);
        int pick = (int)(_roundRobin++ % (uint)candidates.Count);
        return candidates[pick].Path;
    }

    private static double DeliveryLoss(PathRuntime state)
    {
        // Simple measured choice only: peer reports give cumulative delivered packets for this
        // path while SentPackets counts stream sends. Tiny samples are intentionally clamped.
        if (state.SentPackets == 0) return 0;
        double delivered = Math.Min((double)state.Report.Packets, state.SentPackets);
        return Math.Clamp(1.0 - delivered / state.SentPackets, 0.0, 1.0);
    }

    private int ChooseControlPath()
    {
        int chosen = SelectPath();
        if (chosen >= 0) return chosen;
        for (int path = 0; path < _paths.Length; path++) if (_paths[path].HasRoute) return path;
        return -1;
    }

    private bool SendFrame(int path, byte[] body, TimeSpan now, bool wantReport, bool requireFields, bool isProbe)
    {
        CheckPath(path);
        PathRuntime state = _paths[path];
        if (!_sendKeyReady[Cipher.SendPhase] || !state.HasRoute) return false;
        if (state.Dead && !isProbe) return false;
        if (body.Length == 0) throw new ArgumentException("A frame body needs its type byte.", nameof(body));
        int maxPlaintext = _options.MaxDatagramBytes - Cipher.HeaderLength - RelaySessionCipher.TagLength;
        if (body.Length > maxPlaintext)
            throw new InvalidOperationException("The frame body does not fit one datagram's plaintext budget.");

        byte[] prepared = body.ToArray();
        byte frameType = (byte)(prepared[0] & RelayWireConstants.FrameTypeMask);
        if (wantReport) prepared[0] |= RelayWireConstants.WantReportFlag;
        int room = maxPlaintext - prepared.Length - 2;
        byte[] fields = room >= 2 ? Controller.Gather(path, now, room, alone: frameType == RelayWireConstants.FrameTypeNone) : [];
        if (requireFields && fields.Length == 0) return false;
        byte[] plaintext = fields.Length == 0 ? prepared : RelayFrameFieldCodec.Join(prepared, fields);
        byte[] wire = Cipher.Seal(path, plaintext);
        RelayEndpoint destination = state.Remote!.Value;
        int socket = PortDirectory.GetSocket(destination, now);
        if (socket == 0) socket = state.SourceSocket;
        if (!state.HasAuthenticated && !state.HasReport && !state.HasTransmitted) state.BaselineAt = now;
        state.HasTransmitted = true;
        state.LastTransmittedAt = now;
        if (isProbe)
        {
            state.HasProbe = true;
            state.LastProbeAt = now;
        }
        if (frameType != RelayWireConstants.FrameTypeNone)
        {
            state.SentPackets++;
            state.SentBytes += (ulong)wire.Length;
        }
        _sentDatagrams++;
        _transport.Send(new RelayDatagram(path, state.Local!.Value, destination, socket, wire));
        return true;
    }

    // ---- helpers ----

    private static TimeSpan LatestProgress(PathRuntime state)
    {
        TimeSpan progress = state.BaselineAt;
        if (state.HasAuthenticated && state.LastAuthenticatedAt > progress) progress = state.LastAuthenticatedAt;
        if (state.HasReport && state.LastPeerReportAt > progress) progress = state.LastPeerReportAt;
        return progress;
    }

    private static void Revive(PathRuntime state, int path, List<RelayRuntimeEvent> events)
    {
        if (!state.Dead) return;
        state.Dead = false;
        events.Add(new RelayRevivedPathEvent(path));
    }

    private static RelayReceiveError MapError(RelayOpenError error) => error switch
    {
        RelayOpenError.None => RelayReceiveError.None,
        RelayOpenError.ShortPacket => RelayReceiveError.ShortPacket,
        RelayOpenError.WrongSession => RelayReceiveError.WrongSession,
        RelayOpenError.InvalidPath => RelayReceiveError.InvalidPath,
        RelayOpenError.KeyUnavailable => RelayReceiveError.KeyUnavailable,
        RelayOpenError.AuthenticationFailed => RelayReceiveError.AuthenticationFailed,
        RelayOpenError.ReplayDuplicate => RelayReceiveError.ReplayDuplicate,
        RelayOpenError.ReplayTooOld => RelayReceiveError.ReplayTooOld,
        _ => RelayReceiveError.AuthenticationFailed,
    };

    public RelayPathRuntimeSnapshot Snapshot(int path)
    {
        CheckPath(path);
        PathRuntime state = _paths[path];
        return new RelayPathRuntimeSnapshot(
            path,
            state.Local,
            state.Remote,
            state.SourceSocket,
            state.HasRoute,
            state.Dead,
            state.HasAuthenticated,
            state.HasAuthenticated ? state.LastAuthenticatedAt : null,
            state.HasTransmitted ? state.LastTransmittedAt : null,
            state.HasReport ? state.LastPeerReportAt : null,
            state.LastMovement,
            state.SentPackets,
            state.SentBytes,
            state.HasReport ? state.Report : null,
            Controller.Paths.Snapshot(path));
    }

    public IReadOnlyList<RelayPathRuntimeSnapshot> Snapshots()
    {
        var snapshots = new RelayPathRuntimeSnapshot[RelayWireConstants.MaxPaths];
        for (int i = 0; i < snapshots.Length; i++) snapshots[i] = Snapshot(i);
        return snapshots;
    }

    private static void CheckPath(int path)
    {
        if ((uint)path >= RelayWireConstants.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path));
    }

    private static void CheckSocket(int socket)
    {
        if ((uint)socket >= RelayPortDirectory.MaxSockets) throw new ArgumentOutOfRangeException(nameof(socket));
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Cipher.Dispose();
        Carry.Close();
    }
}
