using System.Globalization;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Carrier;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Look;
using TsubasaSharp.Obfs;
using TsubasaSharp.Protocol;
using TsubasaSharp.Socks5;
using TsubasaSharp.Transport;
using TsubasaSharp.UpstreamStreams;
using UpstreamStreamResetException = TsubasaSharp.UpstreamStreams.StreamResetException;

namespace TsubasaSharp.Cli;

/// <summary>Ordered next-hop and transport settings for a relay middle; the PSK authenticates only onward sessions.</summary>
internal sealed record RelayMiddleOptions(IReadOnlyList<IPEndPoint> NextHops, ReadOnlyMemory<byte> Psk,
    CarrierSelectionMode UpstreamCarrier = CarrierSelectionMode.Udp, int Paths = 1)
{
    /// <summary>Compatibility constructor for one next hop.</summary>
    public RelayMiddleOptions(IPEndPoint nextHop, ReadOnlyMemory<byte> psk)
        : this(new[] { nextHop }, psk) { }
    /// <summary>First configured next hop, for single-hop diagnostics and compatibility.</summary>
    public IPEndPoint NextHop => NextHops[0];
}

/// <summary>
/// Latest-only relay stream host. One UdpTransportServer owns all latest sessions and paths; each
/// session multiplexes opaque outer STREAM tokens onto independent upstream StreamConnections. Each
/// accepted StreamChannel dials one TCP target or a udp: datagram-only target. No legacy Session,
/// TSMS/1 mux, private relay datagram or private Layer 3 path is used.
/// </summary>
internal sealed class RelayTransportHost : IAsyncDisposable
{
    public const ulong PublicCapabilities = ProtocolV2.CapPq | ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap310 | ProtocolV2.Cap312 | ProtocolV2.CapDatagramPacket;
    private sealed class SessionState
    {
        public readonly uint Id;
        public readonly CancellationTokenSource Stop;
        public readonly Dictionary<uint, StreamState> Streams = new();
        public bool LoggedEstablished;
        public ulong Capabilities;
        public bool LookComesBack;
        public bool LookRestPending;
        public long LastRelayActivity;
        public Task<RelayStreamClient>? MiddleUpstreamTask;
        public RelayStreamClient? MiddleClient;
        public int MiddleUpstreamIndex = -1;
        public Task<RelayCarriedLink>? MiddleCarryTask;
        public RelayCarriedLink? MiddleCarryLink;
        public int MiddleCarryIndex = -1;
        public SessionState(uint id, CancellationToken hostToken)
        {
            Id = id;
            Stop = CancellationTokenSource.CreateLinkedTokenSource(hostToken);
        }
    }

    private sealed class StreamState
    {
        public readonly SessionState Session;
        public readonly uint Token;
        public readonly StreamConnection Connection;
        public StreamState(SessionState session, uint token, RelayTransportHost host)
        {
            Session = session;
            Token = token;
            Connection = new StreamConnection(new StreamConnectionOptions
            {
                IsClient = false,
                Reads312 = true,
                Reads310 = true,
                StreamWindow = host._streamWindow,
                ConnectionWindow = host._connectionWindow,
                TailRepairEnabled = host._tailRepairEnabled,
                PathProvider = () => host.GetPaths(session.Id, token),
                PacketDatagramSender = (streamId, datagram) => host.SendPacketDatagram(session.Id, token, streamId, datagram),
                PacketDatagramEnabled = () => host.CanSendPacketDatagrams(session.Id),
            }, packet => host.SendStream(session.Id, token, packet, 0));
        }
    }

    private readonly UdpTransportServer _server;
    private readonly RelayUdpFront? _front;
    private readonly RelayFakeTcpLookFront? _fakeTcpLook;
    private readonly RelayFakeTcpCarrierFront? _fakeTcpPlain;
    private readonly ObfsCodec? _ownedObfs;
    private readonly CancellationTokenSource _stop = new();
    private readonly object _gate = new();
    private readonly Dictionary<uint, SessionState> _sessions = new();
    private readonly PeerTaskTracker _tasks;
    private readonly Action<uint>? _onSessionClosed;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _lookRestSilence;
    private readonly Task _tickTask;
    private readonly RelayMiddleOptions? _middle;
    private readonly ulong _streamWindow;
    private readonly ulong _connectionWindow;
    private readonly bool _tailRepairEnabled;
    private int _disposed;

    public RelayTransportHost(IPEndPoint listen, ReadOnlyMemory<byte> psk, int maxPeers, PeerTaskTracker? tasks,
        Action<uint>? onSessionClosed, ObfsCodec? obfs = null, IPEndPoint? lookSite = null,
        LookFirstFlightShape? lookShape = null, TimeProvider? timeProvider = null, CarrierSelectionMode carrier = CarrierSelectionMode.Udp,
        TimeSpan? lookRestSilence = null, RelayMiddleOptions? middle = null, TuningOptions? tuning = null)
    {
        if (listen.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("relay listen endpoint must be IPv4 or IPv6", nameof(listen));
        if (maxPeers < 1) throw new ArgumentOutOfRangeException(nameof(maxPeers));
        if (psk.Length != 32) throw new ArgumentException("PSK must be exactly 32 bytes", nameof(psk));
        _tasks = tasks ?? new PeerTaskTracker();
        _onSessionClosed = onSessionClosed;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _lookRestSilence = lookRestSilence ?? TimeSpan.FromMilliseconds(30812.5);
        if (tuning is not null) tuning.Validate();
        _streamWindow = (ulong)(tuning?.StreamWindowBytes ?? 32L * 1024 * 1024);
        _connectionWindow = (ulong)(tuning?.ConnectionWindowBytes ?? 64L * 1024 * 1024);
        _tailRepairEnabled = tuning?.TailRepairEnabled ?? true;
        if (_lookRestSilence <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(lookRestSilence));
        if (middle is not null)
        {
            if (middle.NextHops is null || middle.NextHops.Count is < 1 or > EndpointSpecs.MaxClientEndpoints)
                throw new ArgumentException($"middle next hops must contain 1..{EndpointSpecs.MaxClientEndpoints} endpoints", nameof(middle));
            foreach (IPEndPoint endpoint in middle.NextHops)
            {
                if (endpoint is null) throw new ArgumentException("middle next hop cannot be null", nameof(middle));
                if (endpoint.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                    throw new ArgumentException("middle next hop must be IPv4 or IPv6", nameof(middle));
                if (endpoint.Port is < 1 or > 65535) throw new ArgumentException("middle next hop port must be 1..65535", nameof(middle));
            }
            if (middle.Psk.Length != 32) throw new ArgumentException("middle upstream PSK must be exactly 32 bytes", nameof(middle));
            if (middle.UpstreamCarrier is not (CarrierSelectionMode.Udp or CarrierSelectionMode.FakeTcp or CarrierSelectionMode.Auto))
                throw new ArgumentOutOfRangeException(nameof(middle), "middle upstream carrier must be udp, fake-tcp or auto");
            if (middle.Paths is < 1 or > 16) throw new ArgumentOutOfRangeException(nameof(middle), "middle upstream paths must be 1..16");
            _middle = middle with { NextHops = middle.NextHops.ToArray(), Psk = middle.Psk.ToArray() };
        }
        bool fakeTcpLook = carrier == CarrierSelectionMode.FakeTcp && lookSite is not null;
        var options = new TransportOptions
        {
            Psk = psk.ToArray(),
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            FecEnabled = false,
            ReorderEnabled = true,
            MaxSessions = maxPeers,
            RequireDeclaredSource = false,
            CapHopsEnabled = _middle is not null,
            CapCarryEnabled = _middle is not null,
            CarryStreamClassifier = _middle is null ? null : (_, _) => true,
            // A fake-TCP look carrier reports its close. The Transport only suspends on that loss;
            // UDP has no close signal, so this host retires idle look sessions explicitly below.
            RestOnCarrierLoss = fakeTcpLook,
        };
        _server = new UdpTransportServer(options);
        try
        {
            ObfsCodec ingressObfs = obfs ?? (_ownedObfs = new ObfsCodec(psk.Span));
            ulong lookOffered = (lookSite is not null ? ProtocolV2.LookImplementedCapabilities : 0UL) | LatestCapabilities.OfferedBy(options);
            _front = new RelayUdpFront(listen, _server, ingressObfs, psk, lookSite, lookShape, timeProvider,
                lookOffered, OnLookSessionAdopted);
            if (carrier == CarrierSelectionMode.FakeTcp && lookSite is not null)
            {
                _fakeTcpLook = new RelayFakeTcpLookFront(
                    new IPEndPoint(_front.LocalEndPoint.Address, _front.LocalEndPoint.Port), _server, psk,
                    lookOffered, _timeProvider, OnLookSessionAdopted);
            }
            else if (carrier is CarrierSelectionMode.Auto or CarrierSelectionMode.FakeTcp)
            {
                FakeTcpCapability capability = FakeTcpCapabilities.Probe(_front.LocalEndPoint.AddressFamily);
                if (capability.Supported)
                {
                    _fakeTcpPlain = new RelayFakeTcpCarrierFront(
                        new IPEndPoint(_front.LocalEndPoint.Address, _front.LocalEndPoint.Port), _server, psk,
                        LatestCapabilities.OfferedBy(options), timeProvider);
                }
                else if (carrier == CarrierSelectionMode.FakeTcp)
                {
                    throw new PlatformNotSupportedException("fake-TCP relay ingress is unavailable: " + capability.Detail);
                }
                else
                {
                    CliLog.Info("relay", $"carrier auto: fake-TCP unavailable ({capability.Detail}); serving UDP only");
                }
            }
        }
        catch
        {
            _ownedObfs?.Dispose();
            _ = _server.DisposeAsync();
            throw;
        }
        _server.SessionOpened += OnSessionOpened;
        _server.SessionUpdated += OnSessionUpdated;
        _server.SessionClosed += OnSessionClosed;
        _server.StreamPacketReceived += OnStreamPacket;
        _server.PayloadReceived += OnServerPayload;
        if (_middle is not null)
        {
            _server.FieldsReceived += OnFieldsReceived;
            _server.DatagramReceived += OnServerDatagram;
            _server.CarryStreamPacketReceived += OnServerCarryStream;
        }
        _tickTask = Task.Run(TickLoopAsync);
    }

    /// <summary>
    /// Attaches the relay stream engine to an already constructed UdpTransportServer owned by another
    /// runtime (for example the raw-IP gateway). No UDP socket, obfs or fake-TCP ingress is created or
    /// started here. The caller starts and disposes the server; this host only unsubscribes and disposes
    /// its own stream connections, sessions and tick loop.
    /// </summary>
    internal RelayTransportHost(UdpTransportServer server, PeerTaskTracker? tasks = null,
        Action<uint>? onSessionClosed = null, TimeProvider? timeProvider = null, TuningOptions? tuning = null)
    {
        ArgumentNullException.ThrowIfNull(server);
        _server = server;
        _tasks = tasks ?? new PeerTaskTracker();
        _onSessionClosed = onSessionClosed;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _lookRestSilence = TimeSpan.FromSeconds(29);
        if (tuning is not null) tuning.Validate();
        _streamWindow = (ulong)(tuning?.StreamWindowBytes ?? 32L * 1024 * 1024);
        _connectionWindow = (ulong)(tuning?.ConnectionWindowBytes ?? 64L * 1024 * 1024);
        _tailRepairEnabled = tuning?.TailRepairEnabled ?? true;
        _server.SessionOpened += OnSessionOpened;
        _server.SessionUpdated += OnSessionUpdated;
        _server.SessionClosed += OnSessionClosed;
        _server.StreamPacketReceived += OnStreamPacket;
        _server.PayloadReceived += OnServerPayload;
        _tickTask = Task.Run(TickLoopAsync);
    }

    public IPEndPoint LocalEndPoint => _front?.LocalEndPoint ?? _server.LocalEndPoint;
    internal string CarrierSummary => _fakeTcpLook is not null || _fakeTcpPlain is not null ? "udp,fake-tcp" : "udp";
    internal bool FakeTcpIngressEnabled => _fakeTcpLook is not null || _fakeTcpPlain is not null;
    public int ActiveSessions => _server.ActiveSessionCount;
    internal IReadOnlyList<byte> GetActivePaths(uint sessionId) => _server.GetActivePaths(sessionId);
    internal IReadOnlyList<TransportPathStatistics> GetPathStatistics(uint sessionId) => _server.GetPathStatistics(sessionId);
    internal bool IsSessionResting(uint sessionId) => _server.IsSessionResting(sessionId);
    internal ServerRestStatus? GetRestStatus(uint sessionId) => _server.GetRestStatus(sessionId);
    internal TimeSpan LookRestSilence => _lookRestSilence;

    public async Task StartAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_front is null) return;
        await _server.StartAsync(ct).ConfigureAwait(false);
        _front.Start(ct);
        _fakeTcpLook?.Start(ct);
        _fakeTcpPlain?.Start(ct);
    }

    private SessionState GetOrCreateSessionLocked(uint sessionId)
    {
        if (!_sessions.TryGetValue(sessionId, out SessionState? session))
        {
            session = new SessionState(sessionId, _stop.Token);
            _sessions.Add(sessionId, session);
        }
        return session;
    }

    private bool CanSendPacketDatagrams(uint sessionId) =>
        _server.SupportsCapDatagramPacket(sessionId) && !_server.IsCongestionControlEnabled(sessionId);

    private StreamState GetOrCreateStreamLocked(SessionState session, uint token)
    {
        if (session.Streams.TryGetValue(token, out StreamState? stream)) return stream;
        stream = new StreamState(session, token, this);
        session.Streams.Add(token, stream);
        Task accept = AcceptLoopAsync(session, stream);
        _tasks.Add(accept);
        _ = ObserveLoopAsync(accept, $"stream token {token:x8} accept loop");
        return stream;
    }

    private void OnSessionOpened(ServerSessionInfo info)
    {
        if (info.IsEstablished)
        {
            MarkEstablished(info);
            return;
        }
        lock (_gate) _ = GetOrCreateSessionLocked(info.SessionId);
    }

    private void OnSessionUpdated(ServerSessionInfo info)
    {
        if (!info.IsEstablished) return;
        MarkEstablished(info);
    }

    private void MarkEstablished(ServerSessionInfo info)
    {
        bool log = false;
        lock (_gate)
        {
            SessionState session = GetOrCreateSessionLocked(info.SessionId);
            session.Capabilities = info.NegotiatedCapabilities;
            if (!session.LoggedEstablished) { session.LoggedEstablished = true; log = true; }
        }
        if (log)
        {
            CliLog.Info("relay", $"session {info.SessionId:x8}: post-quantum exchange complete; keys installed");
            CliLog.Info("relay", $"session {info.SessionId:x8} established peer={info.RemoteEndPoint} caps=0x{info.NegotiatedCapabilities:x} stream=upstream udp=stream");
        }
    }

    private void OnSessionClosed(SessionEnded ended)
    {
        SessionState? session;
        List<StreamState> streams = new();
        lock (_gate)
        {
            if (_sessions.Remove(ended.SessionId, out session)) streams.AddRange(session.Streams.Values);
            else session = null;
        }
        if (session is null) return;
        try { session.Stop.Cancel(); } catch (ObjectDisposedException) { }
        foreach (StreamState stream in streams)
        {
            try { stream.Connection.Close(); } catch { }
        }
        if (session.MiddleClient is not null || session.MiddleUpstreamTask is not null)
        {
            Task cleanup = DisposeMiddleSessionAsync(session, session.MiddleClient, session.MiddleUpstreamTask);
            _tasks.Add(cleanup);
            _ = ObserveLoopAsync(cleanup, $"middle session {session.Id:x8} cleanup");
        }
        if (session.MiddleCarryLink is not null || session.MiddleCarryTask is not null)
        {
            Task cleanupCarry = DisposeMiddleCarryAsync(session, session.MiddleCarryLink, session.MiddleCarryTask);
            _tasks.Add(cleanupCarry);
            _ = ObserveLoopAsync(cleanupCarry, $"middle session {session.Id:x8} carry cleanup");
        }
        CliLog.Info("relay", $"session {ended.SessionId:x8} closed: {ended.Reason}");
        try { _onSessionClosed?.Invoke(ended.SessionId); }
        catch (Exception ex) { CliLog.Error("relay", $"session {ended.SessionId:x8} closed callback failed: {ex.Message}"); }
    }

    /// <summary>Marks a look session whose handshake negotiated the relay-owned CapBack rest lifecycle.</summary>
    private void OnLookSessionAdopted(uint sessionId, bool comesBack)
    {
        long now = _timeProvider.GetTimestamp();
        lock (_gate)
        {
            SessionState session = GetOrCreateSessionLocked(sessionId);
            session.LookComesBack = comesBack;
            session.LastRelayActivity = now;
        }
    }

    private void TouchRelayActivity(uint sessionId)
    {
        long now = _timeProvider.GetTimestamp();
        lock (_gate)
        {
            if (_sessions.TryGetValue(sessionId, out SessionState? session))
            {
                session.LastRelayActivity = now;
                session.LookRestPending = false;
            }
        }
    }

    private void OnStreamPacket(ServerStreamPacket packet)
    {
        StreamState? stream;
        TouchRelayActivity(packet.SessionId);
        lock (_gate)
        {
            if (_sessions.TryGetValue(packet.SessionId, out SessionState? session) == false)
            {
                // Session events and stream packets originate on the server loop; tolerate either order.
                session = GetOrCreateSessionLocked(packet.SessionId);
                session.Capabilities = _server.GetNegotiatedCapabilities(packet.SessionId);
            }
            stream = GetOrCreateStreamLocked(session, packet.Token);
        }
        try { stream.Connection.ReceivePacket(packet.PathId, packet.Payload); }
        catch (Exception ex) { CliLog.Error("relay", $"stream token {packet.Token:x8} receive failed: {ex.Message}"); }
    }

    private Task<RelayStreamClient> GetMiddleUpstreamTask(SessionState session)
    {
        lock (_gate)
        {
            if (session.MiddleClient is { IsAlive: true } active) return Task.FromResult(active);
            if (session.MiddleUpstreamTask is { IsCompleted: false } pending) return pending;
            session.MiddleClient = null;
            Task<RelayStreamClient> task = ConnectMiddleUpstreamAsync(session);
            session.MiddleUpstreamTask = task;
            return task;
        }
    }

    private async Task<RelayStreamClient> ConnectMiddleUpstreamAsync(SessionState session)
    {
        if (_middle is null) throw new InvalidOperationException("this relay is not a middle");
        CancellationToken ct = session.Stop.Token;
        var options = new RelayStreamClientOptions
        {
            Carrier = _middle.UpstreamCarrier,
            Paths = _middle.Paths,
            ConnectionReceiveWindowBytes = (long)_connectionWindow,
            StreamReceiveWindowBytes = (long)_streamWindow,
            EnableHopMetrics = true,
            RequireStreamLane = false,
            HandshakeTimeout = TimeSpan.FromSeconds(15),
            TailRepairEnabled = _tailRepairEnabled,
        };
        int failedIndex = session.MiddleUpstreamIndex;
        int round = 0;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            IEnumerable<int> candidates = round == 0
                ? (failedIndex < 0 ? Enumerable.Range(0, _middle.NextHops.Count) : OrderedEndpointFailover.FailoverOrder(_middle.NextHops.Count, failedIndex))
                : Enumerable.Range(0, _middle.NextHops.Count);
            foreach (int index in candidates)
            {
                IPEndPoint endpoint = _middle.NextHops[index];
                RelayStreamClient? upstream = null;
                try
                {
                    upstream = await RelayStreamClient.ConnectAsync(endpoint, _middle.Psk, options: options, ct: ct).ConfigureAwait(false);
                    RelayStreamClient ready = upstream;
                    ready.RawIpDatagramReceived += datagram => OnMiddleUpstreamDatagram(session, ready, datagram);
                    bool keep;
                    lock (_gate)
                    {
                        keep = !ct.IsCancellationRequested && _sessions.TryGetValue(session.Id, out SessionState? current) && ReferenceEquals(current, session);
                        if (keep)
                        {
                            session.MiddleClient = upstream;
                            session.MiddleUpstreamIndex = index;
                        }
                    }
                    if (!keep) throw new OperationCanceledException(ct);
                    CliLog.Info("relay", $"middle session {session.Id:x8} upstream ready next={endpoint} index={index}/{_middle.NextHops.Count} carrier={_middle.UpstreamCarrier} paths={_middle.Paths} caps=0x{upstream.NegotiatedCapabilities:x} hops={upstream.SupportsCapHops}");
                    Task monitor = MonitorMiddleUpstreamAsync(session, ready);
                    _tasks.Add(monitor);
                    _ = ObserveLoopAsync(monitor, $"middle session {session.Id:x8} upstream monitor");
                    return ready;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    if (upstream is not null) await upstream.DisposeAsync().ConfigureAwait(false);
                    throw;
                }
                catch (Exception ex)
                {
                    if (upstream is not null) await upstream.DisposeAsync().ConfigureAwait(false);
                    CliLog.Info("relay", $"middle session {session.Id:x8} next={endpoint} index={index} unavailable ({ex.GetType().Name}: {ex.Message}); trying the next ordered next hop");
                }
            }
            round++;
            await Task.Delay(TimeSpan.FromSeconds(1), ct).ConfigureAwait(false);
        }
    }

    private async Task MonitorMiddleUpstreamAsync(SessionState session, RelayStreamClient upstream)
    {
        try { await upstream.Completion.WaitAsync(session.Stop.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (session.Stop.IsCancellationRequested) { return; }
        catch (Exception) { }
        bool reconnect = false;
        lock (_gate)
        {
            if (session.Stop.IsCancellationRequested || Volatile.Read(ref _disposed) != 0) return;
            if (ReferenceEquals(session.MiddleClient, upstream))
            {
                session.MiddleClient = null;
                if (session.MiddleUpstreamTask is null || session.MiddleUpstreamTask.IsCompleted)
                    session.MiddleUpstreamTask = null;
                reconnect = true;
            }
        }
        if (!reconnect) return;
        CliLog.Info("relay", $"middle session {session.Id:x8} upstream next hop was lost; reconnecting to the ordered next-hop list");
        try { await upstream.DisposeAsync().ConfigureAwait(false); }
        catch (Exception) { }
        try { await GetMiddleUpstreamTask(session).ConfigureAwait(false); }
        catch (OperationCanceledException) when (session.Stop.IsCancellationRequested) { }
        catch (Exception ex) { CliLog.Error("relay", $"middle session {session.Id:x8} upstream reconnect failed: {ex.Message}"); }
    }

    private async Task DisposeMiddleSessionAsync(SessionState session, RelayStreamClient? client, Task<RelayStreamClient>? pending)
    {
        if (client is null && pending is not null)
        {
            try { client = await pending.ConfigureAwait(false); }
            catch { }
        }
        if (client is null) return;
        try { await client.DisposeAsync().ConfigureAwait(false); }
        catch (Exception ex) { CliLog.Error("relay", $"middle session {session.Id:x8} upstream cleanup: {ex.Message}"); }
    }

    private async Task ForwardMiddleRawAsync(SessionState session, byte[] packet)
    {
        try
        {
            RelayStreamClient upstream = await GetMiddleUpstreamTask(session).WaitAsync(session.Stop.Token).ConfigureAwait(false);
            await upstream.SendRawIpDatagramAsync(packet, session.Stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (session.Stop.IsCancellationRequested) { }
        catch (ObjectDisposedException) when (session.Stop.IsCancellationRequested) { }
        catch (Exception ex) { CliLog.Error("relay", $"middle session {session.Id:x8} raw datagram forward failed: {ex.Message}"); }
    }

    private void OnServerDatagram(ServerDatagram packet)
    {
        if (_middle is null || Volatile.Read(ref _disposed) != 0) return;
        SessionState? session;
        lock (_gate) _sessions.TryGetValue(packet.SessionId, out session);
        if (session is null) return;
        _ = ForwardMiddleRawAsync(session, packet.Datagram.Payload);
    }

    private Task<RelayCarriedLink> GetMiddleCarryTask(SessionState session)
    {
        lock (_gate)
        {
            if (session.MiddleCarryLink is { IsAlive: true } active) return Task.FromResult(active);
            if (session.MiddleCarryTask is { IsCompleted: false } pending) return pending;
            session.MiddleCarryLink = null;
            Task<RelayCarriedLink> task = ConnectMiddleCarryAsync(session);
            session.MiddleCarryTask = task;
            return task;
        }
    }

    private async Task<RelayCarriedLink> ConnectMiddleCarryAsync(SessionState session)
    {
        if (_middle is null) throw new InvalidOperationException("this relay is not a middle");
        CancellationToken ct = session.Stop.Token;
        int failedIndex = session.MiddleCarryIndex;
        int round = 0;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            IEnumerable<int> candidates = round == 0
                ? (failedIndex < 0 ? Enumerable.Range(0, _middle.NextHops.Count) : OrderedEndpointFailover.FailoverOrder(_middle.NextHops.Count, failedIndex))
                : Enumerable.Range(0, _middle.NextHops.Count);
            foreach (int index in candidates)
            {
                IPEndPoint endpoint = _middle.NextHops[index];
                RelayCarriedLink? link = null;
                try
                {
                    // Existing CapCarry links are plain UDP; --up-transport applies to the ordinary onward client.
                    link = await RelayCarriedLink.ConnectAsync(endpoint, _middle.Psk, null, _timeProvider,
                        TimeSpan.FromSeconds(15), CarrierSelectionMode.Udp, _middle.Paths, ct).ConfigureAwait(false);
                    RelayCarriedLink ready = link;
                    ready.ChannelReceived += packet => { _ = ForwardMiddleCarriedFromHopAsync(session, ready, packet); };
                    ready.Closed += error => OnMiddleCarryClosed(session, ready, error);
                    bool keep;
                    lock (_gate)
                    {
                        keep = !ct.IsCancellationRequested && _sessions.TryGetValue(session.Id, out SessionState? current) && ReferenceEquals(current, session);
                        if (keep)
                        {
                            session.MiddleCarryLink = link;
                            session.MiddleCarryIndex = index;
                        }
                    }
                    if (!keep) throw new OperationCanceledException(ct);
                    CliLog.Info("relay", $"middle session {session.Id:x8} carry hop ready next={endpoint} index={index}/{_middle.NextHops.Count} paths={_middle.Paths} caps=0x{ready.NegotiatedCapabilities:x} carry={ready.SupportsCapCarry}");
                    return ready;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    if (link is not null) await link.DisposeAsync().ConfigureAwait(false);
                    throw;
                }
                catch (Exception ex)
                {
                    if (link is not null) await link.DisposeAsync().ConfigureAwait(false);
                    CliLog.Info("relay", $"middle session {session.Id:x8} carry next={endpoint} index={index} unavailable ({ex.GetType().Name}: {ex.Message}); trying the next ordered next hop");
                }
            }
            round++;
            await Task.Delay(TimeSpan.FromSeconds(1), ct).ConfigureAwait(false);
        }
    }

    private void OnMiddleCarryClosed(SessionState session, RelayCarriedLink link, Exception? error)
    {
        bool reconnect = false;
        lock (_gate)
        {
            if (session.Stop.IsCancellationRequested || Volatile.Read(ref _disposed) != 0) return;
            if (ReferenceEquals(session.MiddleCarryLink, link))
            {
                session.MiddleCarryLink = null;
                if (session.MiddleCarryTask is null || session.MiddleCarryTask.IsCompleted)
                    session.MiddleCarryTask = null;
                reconnect = true;
            }
        }
        if (!reconnect) return;
        CliLog.Info("relay", $"middle session {session.Id:x8} carry next hop was lost ({error?.Message ?? "closed"}); reconnecting to the ordered list");
        Task task = ReconnectMiddleCarryAsync(session, link);
        _tasks.Add(task);
        _ = ObserveLoopAsync(task, $"middle session {session.Id:x8} carry reconnect");
    }

    private async Task ReconnectMiddleCarryAsync(SessionState session, RelayCarriedLink lostLink)
    {
        try { await lostLink.DisposeAsync().ConfigureAwait(false); }
        catch (Exception) { }
        try { await GetMiddleCarryTask(session).ConfigureAwait(false); }
        catch (OperationCanceledException) when (session.Stop.IsCancellationRequested) { }
        catch (Exception ex) { CliLog.Error("relay", $"middle session {session.Id:x8} carry reconnect failed: {ex.Message}"); }
    }

    private async Task DisposeMiddleCarryAsync(SessionState session, RelayCarriedLink? link, Task<RelayCarriedLink>? pending)
    {
        if (link is null && pending is not null)
        {
            try { link = await pending.ConfigureAwait(false); } catch { }
        }
        if (link is null) return;
        try { await link.DisposeAsync().ConfigureAwait(false); }
        catch (Exception ex) { CliLog.Error("relay", $"middle session {session.Id:x8} carry hop cleanup: {ex.Message}"); }
    }

    private void OnServerCarryStream(ServerCarryStreamPacket packet)
    {
        if (_middle is null || Volatile.Read(ref _disposed) != 0) return;
        SessionState? session;
        lock (_gate) _sessions.TryGetValue(packet.SessionId, out session);
        if (session is null) return;
        _ = ForwardMiddleCarriedToHopAsync(session, packet.PathId, packet.Channel, packet.Payload);
    }

    private void OnServerPayload(ServerPayload packet)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        SessionState? session = null;
        StreamState? stream = null;
        bool packetDatagrams = false;
        StreamPacketDatagram datagram = default;
        lock (_gate)
        {
            if (!_sessions.TryGetValue(packet.SessionId, out session)) return;
            packetDatagrams = (session.Capabilities & ProtocolV2.CapDatagramPacket) != 0;
            if (packetDatagrams && StreamDatagramCodec.TryParse(packet.Payload, out datagram))
                stream = GetOrCreateStreamLocked(session, datagram.Token);
        }
        if (packetDatagrams)
        {
            if (stream is null) return;
            try { stream.Connection.ReceiveDatagram(datagram.StreamId, datagram.Datagram); }
            catch (Exception ex) { CliLog.Error("relay", $"stream token {stream.Token:x8} packet datagram receive failed: {ex.Message}"); }
            return;
        }
        if (_middle is null || session is null) return;
        _ = ForwardMiddlePayloadToHopAsync(session, packet.PathId, packet.Payload);
    }

    private async Task ForwardMiddleCarriedToHopAsync(SessionState session, byte path, uint channel, byte[] payload)
    {
        try
        {
            RelayCarriedLink link = await GetMiddleCarryTask(session).WaitAsync(session.Stop.Token).ConfigureAwait(false);
            await link.SendAsync(channel, payload, path, bare: true, session.Stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (session.Stop.IsCancellationRequested) { }
        catch (ObjectDisposedException) when (session.Stop.IsCancellationRequested) { }
        catch (Exception ex) { CliLog.Error("relay", $"middle session {session.Id:x8} carried channel forward failed: {ex.Message}"); }
    }

    private async Task ForwardMiddlePayloadToHopAsync(SessionState session, byte path, byte[] payload)
    {
        try
        {
            RelayCarriedLink link = await GetMiddleCarryTask(session).WaitAsync(session.Stop.Token).ConfigureAwait(false);
            await link.SendPayloadAsync(payload, path, session.Stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (session.Stop.IsCancellationRequested) { }
        catch (ObjectDisposedException) when (session.Stop.IsCancellationRequested) { }
        catch (Exception ex) { CliLog.Error("relay", $"middle session {session.Id:x8} payload forward failed: {ex.Message}"); }
    }

    private byte ResolveServerPath(uint sessionId, byte preferred)
    {
        IReadOnlyList<byte> active = _server.GetActivePaths(sessionId);
        if (active.Count == 0) throw new IOException("downstream session has no active paths");
        bool hasPrimary = false;
        foreach (byte path in active)
        {
            if (path == preferred) return preferred;
            if (path == 0) hasPrimary = true;
        }
        if (preferred == 0 || (preferred < 16 && hasPrimary)) return 0;
        return active[0];
    }

    private async Task ForwardMiddleCarriedFromHopAsync(SessionState session, RelayCarriedLink link, CarriedChannelPacket packet)
    {
        if (session.Stop.IsCancellationRequested || Volatile.Read(ref _disposed) != 0) return;
        lock (_gate)
            if (!ReferenceEquals(session.MiddleCarryLink, link)) return;
        try
        {
            byte path = ResolveServerPath(session.Id, packet.PathId);
            if (packet.Bare && _server.SupportsCapCarry(session.Id))
            {
                Task send = _server.SendCarryStreamPacketAsync(session.Id, packet.Channel, packet.Payload, path, session.Stop.Token);
                if (!send.IsCompletedSuccessfully) await send.ConfigureAwait(false);
                return;
            }
            byte[] framed = new byte[2 + packet.Payload.Length];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)packet.Channel);
            packet.Payload.AsSpan().CopyTo(framed.AsSpan(2));
            Task reply = _server.SendPayloadAsync(session.Id, framed, path, session.Stop.Token);
            if (!reply.IsCompletedSuccessfully) await reply.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (session.Stop.IsCancellationRequested) { }
        catch (ObjectDisposedException) when (session.Stop.IsCancellationRequested) { }
        catch (Exception ex) { CliLog.Error("relay", $"middle session {session.Id:x8} carried channel back failed: {ex.Message}"); }
    }

    private void OnMiddleUpstreamDatagram(SessionState session, RelayStreamClient upstream, RawIpDatagram datagram)
    {
        if (session.Stop.IsCancellationRequested || Volatile.Read(ref _disposed) != 0) return;
        lock (_gate)
            if (!ReferenceEquals(session.MiddleClient, upstream)) return;
        try
        {
            Task send = _server.SendAsync(session.Id, datagram.Payload, session.Stop.Token);
            if (!send.IsCompletedSuccessfully) _ = ObserveMiddleDatagramSendAsync(session.Id, send);
        }
        catch (Exception ex) when (!session.Stop.IsCancellationRequested)
        {
            CliLog.Error("relay", $"middle session {session.Id:x8} raw datagram back failed: {ex.Message}");
        }
    }

    private async Task ObserveMiddleDatagramSendAsync(uint sessionId, Task send)
    {
        try { await send.ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (Volatile.Read(ref _disposed) == 0)
        {
            CliLog.Error("relay", $"middle session {sessionId:x8} raw datagram back failed: {ex.Message}");
        }
    }

    private void OnFieldsReceived(ServerFields packet)
    {
        if (_middle is null || Volatile.Read(ref _disposed) != 0 || !RelayHopFields.ContainsRequest(packet.Fields)) return;
        SessionState? session;
        lock (_gate) _sessions.TryGetValue(packet.SessionId, out session);
        if (session is null) return;
        Task reply = ReplyMiddleHopsAsync(session, packet.PathId);
        _tasks.Add(reply);
        _ = ObserveLoopAsync(reply, $"middle session {session.Id:x8} hop reply");
    }

    private async Task ReplyMiddleHopsAsync(SessionState session, byte path)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(session.Stop.Token);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        CancellationToken ct = timeout.Token;
        RelayStreamClient upstream = await GetMiddleUpstreamTask(session).WaitAsync(ct).ConfigureAwait(false);
        try { _ = await upstream.QueryHopsAsync(ct).ConfigureAwait(false); }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or TimeoutException or OperationCanceledException or ObjectDisposedException) { }
        var hops = upstream.HopStatuses;
        var fields = RelayHopFields.ReplyTransportFields(hops);
        await _server.SendFieldsAsync(session.Id, fields, path, ct).ConfigureAwait(false);
    }

    private async Task AcceptLoopAsync(SessionState session, StreamState stream)
    {
        CancellationToken ct = session.Stop.Token;
        while (!ct.IsCancellationRequested && !stream.Connection.IsClosed)
        {
            StreamChannel channel;
            try { channel = await stream.Connection.AcceptAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (StreamConnectionClosedException) { break; }
            catch (ObjectDisposedException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                if (!ct.IsCancellationRequested) CliLog.Error("relay", $"stream token {stream.Token:x8} accept failed: {ex.Message}");
                break;
            }
            Task serve = ServeChannelAsync(session, stream, channel, ct);
            _tasks.Add(serve);
            _ = ObserveLoopAsync(serve, $"stream id {channel.Id}");
        }
    }

    private static async Task ObserveLoopAsync(Task task, string label)
    {
        try { await task.ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        catch (Exception ex) { CliLog.Error("relay", $"{label} loop ended: {ex.Message}"); }
    }

    private IReadOnlyList<StreamPathEndpoint> GetPaths(uint sessionId, uint token)
    {
        IReadOnlyList<byte> ids = _server.GetActivePaths(sessionId);
        if (ids.Count == 0) return Array.Empty<StreamPathEndpoint>();
        var paths = new StreamPathEndpoint[ids.Count];
        for (int i = 0; i < ids.Count; i++)
        {
            byte path = ids[i];
            paths[i] = new StreamPathEndpoint(path, packet => SendStream(sessionId, token, packet, path));
        }
        return paths;
    }

    private void SendStream(uint sessionId, uint token, ReadOnlyMemory<byte> packet, byte path)
    {
        TouchRelayActivity(sessionId);
        try
        {
            Task send = _server.SendStreamPacketAsync(sessionId, token, packet, path);
            if (!send.IsCompletedSuccessfully) _ = ObserveSendAsync(send, sessionId, token, path);
        }
        catch (Exception ex) { OnStreamSendFailure(ex, sessionId, token, path); }
    }

    private async Task ObserveSendAsync(Task send, uint sessionId, uint token, byte path)
    {
        try { await send.ConfigureAwait(false); }
        catch (Exception ex) { OnStreamSendFailure(ex, sessionId, token, path); }
    }

    private void OnStreamSendFailure(Exception ex, uint sessionId, uint token, byte path)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        if (ex is InvalidOperationException or ArgumentException && !_server.GetActivePaths(sessionId).Contains(path)) return;
        CliLog.Error("relay", $"session {sessionId:x8} stream token {token:x8} send path={path} failed: {ex.Message}");
    }

    private void SendPacketDatagram(uint sessionId, uint token, ulong streamId, ReadOnlyMemory<byte> datagram)
    {
        TouchRelayActivity(sessionId);
        IReadOnlyList<byte> active = _server.GetActivePaths(sessionId);
        byte path = active.Count > 0 ? active[0] : (byte)0;
        try
        {
            byte[] framed = StreamDatagramCodec.Build(token, streamId, datagram.Span);
            bool noFragment = !datagram.IsEmpty && (datagram.Span[0] & 0x40) != 0;
            Task send = noFragment
                ? (Task)_server.TrySendPayloadAsync(sessionId, framed, path, noFragment: true)
                : _server.SendPayloadAsync(sessionId, framed, path);
            if (!send.IsCompletedSuccessfully) _ = ObservePayloadSendAsync(send, sessionId, token, path);
        }
        catch (Exception ex) { OnPayloadSendFailure(ex, sessionId, token, path); }
    }

    private async Task ObservePayloadSendAsync(Task send, uint sessionId, uint token, byte path)
    {
        try { await send.ConfigureAwait(false); }
        catch (Exception ex) { OnPayloadSendFailure(ex, sessionId, token, path); }
    }

    private void OnPayloadSendFailure(Exception ex, uint sessionId, uint token, byte path)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        if (ex is InvalidOperationException or ArgumentException && !_server.GetActivePaths(sessionId).Contains(path)) return;
        CliLog.Error("relay", $"session {sessionId:x8} stream token {token:x8} packet datagram path={path} failed: {ex.Message}");
    }

    private async Task TickLoopAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(5));
        try
        {
            while (await timer.WaitForNextTickAsync(_stop.Token).ConfigureAwait(false))
            {
                List<StreamConnection> connections = new();
                lock (_gate)
                {
                    foreach (SessionState session in _sessions.Values)
                        foreach (StreamState stream in session.Streams.Values)
                            connections.Add(stream.Connection);
                }
                foreach (StreamConnection connection in connections)
                {
                    try { if (!connection.IsClosed) connection.Tick(); }
                    catch (Exception ex) { CliLog.Error("relay", $"stream tick failed: {ex.Message}"); }
                }
                List<uint> restCandidates = new();
                long now = _timeProvider.GetTimestamp();
                lock (_gate)
                {
                    foreach (SessionState session in _sessions.Values)
                    {
                        if (!session.LookComesBack || session.LookRestPending || !session.LoggedEstablished || session.LastRelayActivity == 0) continue;
                        if (_timeProvider.GetElapsedTime(session.LastRelayActivity, now) < _lookRestSilence) continue;
                        session.LookRestPending = true;
                        restCandidates.Add(session.Id);
                    }
                }
                foreach (uint sessionId in restCandidates)
                {
                    try
                    {
                        ServerRestStatus status = await _server.RetainSessionAsync(sessionId, cancellationToken: _stop.Token).ConfigureAwait(false);
                        CliLog.Info("relay", $"look session {sessionId:x8} resting until {status.UntilUtc:o}");
                    }
                    catch (OperationCanceledException) when (_stop.IsCancellationRequested) { break; }
                    catch (InvalidOperationException)
                    {
                        lock (_gate) if (_sessions.TryGetValue(sessionId, out SessionState? session)) session.LookRestPending = false;
                    }
                    catch (Exception ex)
                    {
                        lock (_gate) if (_sessions.TryGetValue(sessionId, out SessionState? session)) session.LookRestPending = false;
                        CliLog.Error("relay", $"look session {sessionId:x8} could not rest: {ex.Message}");
                    }
                }
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
    }

    private async Task ServeChannelAsync(SessionState session, StreamState stream, StreamChannel channel, CancellationToken ct)
    {
        string address = channel.Address;
        if (!TryParseUpstreamAddress(address, out string host, out int port, out bool datagram))
        {
            try { channel.Reset(StreamResetCodes.DialFailed); } catch { }
            CliLog.Info("relay", $"stream id={channel.Id} rejected malformed target address");
            return;
        }
        if (_middle is not null)
        {
            await ServeMiddleChannelAsync(session, stream, channel, host, port, datagram, ct).ConfigureAwait(false);
            return;
        }
        if (datagram)
        {
            if (!_server.SupportsStreamDatagrams(session.Id))
            {
                try { channel.Reset(StreamResetCodes.DialFailed); } catch { }
                CliLog.Info("relay", $"stream id={channel.Id} rejected udp: target without CapDatagram");
                return;
            }
            CliLog.Info("relay", $"stream id={channel.Id} accepted target=udp:{host}:{port}");
            await UpstreamDatagramRelay.RunAsync(channel, host, port, stream.Connection.MaxDatagramSize, ct).ConfigureAwait(false);
            return;
        }
        if (string.Equals(host, "health.tsubasa.invalid", StringComparison.Ordinal) && port == 1)
        {
            try { channel.Reset(StreamResetCodes.DialFailed); } catch { }
            return;
        }
        ISocks5Connection? exit = null;
        RelayStreamConnection? local = null;
        bool accepted = false;
        try
        {
            var target = new Socks5Target(AddressTypeFor(host), host, port);
            exit = await TcpSocks5Connection.ConnectAsync(target, ct).ConfigureAwait(false);
            accepted = true;
            local = new RelayStreamConnection(new StreamChannelStream(channel));
            CliLog.Info("relay", $"stream id={channel.Id} accepted target={host}:{port}");
            using var abort = CancellationTokenSource.CreateLinkedTokenSource(ct);
            Task up = PumpAsync(local, exit, abort, abort.Token);
            Task down = PumpAsync(exit, local, abort, abort.Token);
            await Task.WhenAll(up, down).ConfigureAwait(false);
            CliLog.Info("relay", $"stream id={channel.Id} closed target={host}:{port}");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (SocketException ex)
        {
            if (!accepted)
            {
                try { channel.Reset(StreamResetCodes.DialFailed); } catch { }
                CliLog.Info("relay", $"stream id={channel.Id} target={host}:{port} rejected ({ex.SocketErrorCode})");
            }
            else
            {
                try { channel.Reset(StreamResetCodes.Stopped); } catch { }
                CliLog.Info("relay", $"stream id={channel.Id} reset after socket error {ex.SocketErrorCode}");
            }
        }
        catch (Exception ex)
        {
            if (!accepted)
            {
                try { channel.Reset(StreamResetCodes.DialFailed); } catch { }
                CliLog.Info("relay", $"stream id={channel.Id} open failed: {ex.Message}");
            }
            else
            {
                try { channel.Reset(StreamResetCodes.Stopped); } catch { }
                CliLog.Info("relay", $"stream id={channel.Id} failed: {ex.Message}");
            }
        }
        finally
        {
            if (exit is not null)
            {
                try { await exit.DisposeAsync().ConfigureAwait(false); }
                catch (Exception ex) { CliLog.Error("relay", $"stream id={channel.Id}: exit cleanup: {ex.Message}"); }
            }
            try
            {
                if (local is not null) await local.DisposeAsync().ConfigureAwait(false);
                else channel.Reset(StreamResetCodes.Stopped);
            }
            catch (Exception ex) { CliLog.Error("relay", $"stream id={channel.Id} stream cleanup: {ex.Message}"); }
        }
    }

    private async Task ServeMiddleChannelAsync(SessionState session, StreamState stream, StreamChannel channel, string host, int port, bool datagram, CancellationToken ct)
    {
        if (datagram && !_server.SupportsStreamDatagrams(session.Id))
        {
            try { channel.Reset(StreamResetCodes.DialFailed); } catch { }
            CliLog.Info("relay", $"stream id={channel.Id} rejected udp: target without CapDatagram");
            return;
        }
        if (datagram)
        {
            await ServeMiddleDatagramAsync(session, channel, host, port, ct).ConfigureAwait(false);
            return;
        }
        RelayStreamConnection? local = null;
        RelayStreamConnection? remote = null;
        bool opened = false;
        try
        {
            RelayStreamClient upstream = await GetMiddleUpstreamTask(session).WaitAsync(ct).ConfigureAwait(false);
            Stream onward = await upstream.OpenStreamAsync(host, port, ct).ConfigureAwait(false);
            opened = true;
            local = new RelayStreamConnection(new StreamChannelStream(channel));
            remote = new RelayStreamConnection(onward);
            CliLog.Info("relay", $"stream id={channel.Id} accepted middle target={host}:{port}");
            using var abort = CancellationTokenSource.CreateLinkedTokenSource(ct);
            Task up = PumpAsync(local, remote, abort, abort.Token);
            Task down = PumpAsync(remote, local, abort, abort.Token);
            await Task.WhenAll(up, down).ConfigureAwait(false);
            CliLog.Info("relay", $"stream id={channel.Id} middle closed target={host}:{port}");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception ex)
        {
            try { channel.Reset(opened ? StreamResetCodes.Stopped : StreamResetCodes.DialFailed); } catch { }
            CliLog.Info("relay", $"stream id={channel.Id} middle open/forward failed: {ex.Message}");
        }
        finally
        {
            if (remote is not null) { try { await remote.DisposeAsync().ConfigureAwait(false); } catch { } }
            try
            {
                if (local is not null) await local.DisposeAsync().ConfigureAwait(false);
                else channel.Reset(StreamResetCodes.Stopped);
            }
            catch { }
        }
    }

    private async Task ServeMiddleDatagramAsync(SessionState session, StreamChannel channel, string host, int port, CancellationToken ct)
    {
        RelayUdpFlow? remote = null;
        bool opened = false;
        try
        {
            RelayStreamClient upstream = await GetMiddleUpstreamTask(session).WaitAsync(ct).ConfigureAwait(false);
            remote = await upstream.OpenUdpAsync(host, port, ct).ConfigureAwait(false);
            opened = true;
            CliLog.Info("relay", $"stream id={channel.Id} accepted middle target=udp:{host}:{port}");
            using var abort = CancellationTokenSource.CreateLinkedTokenSource(ct);
            Task toHop = PumpMiddleDatagramsToHopAsync(channel, remote, abort.Token);
            Task toPeer = PumpMiddleDatagramsToPeerAsync(remote, channel, abort.Token);
            Task first = await Task.WhenAny(toHop, toPeer).ConfigureAwait(false);
            abort.Cancel();
            try { await Task.WhenAll(toHop, toPeer).ConfigureAwait(false); }
            catch (OperationCanceledException) { }
            CliLog.Info("relay", $"stream id={channel.Id} middle udp closed target={host}:{port}");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception ex)
        {
            try { channel.Reset(opened ? StreamResetCodes.Stopped : StreamResetCodes.DialFailed); } catch { }
            CliLog.Info("relay", $"stream id={channel.Id} middle udp failed: {ex.Message}");
        }
        finally
        {
            if (remote is not null) { try { await remote.DisposeAsync().ConfigureAwait(false); } catch { } }
            try { channel.Reset(StreamResetCodes.Stopped); } catch { }
        }
    }

    private static async Task PumpMiddleDatagramsToHopAsync(StreamChannel channel, RelayUdpFlow remote, CancellationToken ct)
    {
        while (true)
        {
            byte[]? datagram = await channel.ReadDatagramAsync(ct).ConfigureAwait(false);
            if (datagram is null) return;
            await remote.SendAsync(datagram, ct).ConfigureAwait(false);
        }
    }

    private static async Task PumpMiddleDatagramsToPeerAsync(RelayUdpFlow remote, StreamChannel channel, CancellationToken ct)
    {
        while (true)
        {
            RelayUdpDatagram? datagram = await remote.ReceiveAsync(ct).ConfigureAwait(false);
            if (datagram is null) return;
            channel.SendDatagram(datagram.Value.Payload);
        }
    }

    private static byte AddressTypeFor(string host)
    {
        if (!IPAddress.TryParse(host, out IPAddress? address)) return 3;
        return address.AddressFamily == AddressFamily.InterNetwork ? (byte)1 : (byte)4;
    }

    private static async Task PumpAsync(ISocks5Connection source, ISocks5Connection destination, CancellationTokenSource abort, CancellationToken ct)
    {
        byte[] buffer = new byte[16 * 1024];
        try
        {
            while (true)
            {
                int read = await source.ReadAsync(buffer, ct).ConfigureAwait(false);
                if (read == 0)
                {
                    await destination.CompleteWritesAsync(ct).ConfigureAwait(false);
                    return;
                }
                if (read < 0 || read > buffer.Length) throw new IOException("stream connection returned an invalid byte count");
                await destination.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
            }
        }
        catch
        {
            try { abort.Cancel(); } catch (AggregateException) { }
            throw;
        }
    }

    internal static bool TryParseUpstreamAddress(string address, out string host, out int port, out bool datagram)
    {
        host = string.Empty;
        port = 0;
        datagram = false;
        if (string.IsNullOrEmpty(address)) return false;
        if (address.StartsWith("udp:", StringComparison.Ordinal))
        {
            datagram = true;
            address = address.Substring(4);
            if (address.Length == 0) return false;
        }
        string hostPart;
        string portPart;
        if (address[0] == '[')
        {
            int close = address.IndexOf(']');
            if (close < 2 || close + 1 >= address.Length || address[close + 1] != ':') return false;
            hostPart = address.Substring(1, close - 1);
            portPart = address.Substring(close + 2);
        }
        else
        {
            int colon = address.LastIndexOf(':');
            if (colon <= 0 || colon == address.Length - 1) return false;
            hostPart = address.Substring(0, colon);
            portPart = address.Substring(colon + 1);
            if (hostPart.Contains(':')) return false;
        }
        if (!int.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedPort) || parsedPort is < 1 or > 65535) return false;
        host = hostPart;
        port = parsedPort;
        return true;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _stop.Cancel();
        List<SessionState> sessions;
        lock (_gate)
        {
            sessions = new List<SessionState>(_sessions.Values);
            _sessions.Clear();
        }
        foreach (SessionState session in sessions)
        {
            try { session.Stop.Cancel(); } catch { }
            foreach (StreamState stream in session.Streams.Values)
            {
                try { stream.Connection.Close(); } catch { }
            }
        }
        foreach (SessionState session in sessions)
        {
            await DisposeMiddleSessionAsync(session, session.MiddleClient, session.MiddleUpstreamTask).ConfigureAwait(false);
            await DisposeMiddleCarryAsync(session, session.MiddleCarryLink, session.MiddleCarryTask).ConfigureAwait(false);
        }
        _server.SessionOpened -= OnSessionOpened;
        _server.SessionUpdated -= OnSessionUpdated;
        _server.SessionClosed -= OnSessionClosed;
        _server.StreamPacketReceived -= OnStreamPacket;
        _server.PayloadReceived -= OnServerPayload;
        if (_middle is not null)
        {
            _server.FieldsReceived -= OnFieldsReceived;
            _server.DatagramReceived -= OnServerDatagram;
            _server.CarryStreamPacketReceived -= OnServerCarryStream;
        }
        if (_front is not null)
        {
            try { await _server.DisposeAsync().ConfigureAwait(false); } catch { }
            try { await _front.DisposeAsync().ConfigureAwait(false); } catch { }
        }
        if (_fakeTcpLook is not null) { try { await _fakeTcpLook.DisposeAsync().ConfigureAwait(false); } catch { } }
        if (_fakeTcpPlain is not null) { try { await _fakeTcpPlain.DisposeAsync().ConfigureAwait(false); } catch { } }
        try { await _tickTask.ConfigureAwait(false); } catch { }
        Task[] pending = _tasks.Snapshot();
        try { await Task.WhenAll(pending).ConfigureAwait(false); } catch { }
        _stop.Dispose();
        foreach (SessionState session in sessions)
        {
            foreach (StreamState stream in session.Streams.Values)
            {
                try { stream.Connection.Close(); } catch { }
            }
            try { session.Stop.Dispose(); } catch { }
        }
        _ownedObfs?.Dispose();
    }
}
