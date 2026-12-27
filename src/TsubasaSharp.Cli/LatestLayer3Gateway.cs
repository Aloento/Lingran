using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Threading.Channels;
using TsubasaSharp.Carrier;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Crypto;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.KernelGateway;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Transport;
using TsubasaSharp.Tun.Runtime;

namespace TsubasaSharp.Cli;

/// <summary>Point-in-time counters and transport totals for a running latest-only Layer 3 gateway.</summary>
internal sealed record LatestLayer3GatewayStatistics(
    long DatagramsReceived,
    long Forwarded,
    long EchoReplies,
    long IcmpErrors,
    long Dropped,
    long Malformed,
    long QueueDropped,
    long SendFailures,
    long ForwarderErrors,
    long OwnershipConflicts,
    long UnauthorizedSources,
    int ActiveSessions,
    TransportCounters Transport,
    StreamWireShaperStatistics? StreamShaper = null);

/// <summary>
/// Latest-only unified server core. One keyring-backed UdpTransportServer authenticates raw-IP
/// gateway clients and, when enabled, the upstream stream relay. This class enforces declared-address
/// ownership, answers gateway-local ICMP echo, and hands allowed raw packets to the neutral
/// IPv4/IPv6 TCP/UDP NAT forwarder. Replies are routed by the session that owns the destination
/// source address of the original packet; the attached RelayTransportHost owns accepted streams.
/// </summary>
internal sealed class LatestLayer3Gateway : IAsyncDisposable
{
    private const int QueueCapacity = 512;
    private readonly UdpTransportServer _server;
    private readonly List<RelayUdpFront> _udpFronts = new();
    private readonly RelayTransportHost? _streams;
    private readonly List<RelayFakeTcpAutoFront> _fakeTcpFronts = new();
    private readonly TaskCompletionSource<Exception> _runtimeFailure = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly L3VpnUserspaceForwarder _forwarder;
    private readonly ServerGatewayConfigFile _config;
    private readonly KernelGatewayNetworks _networkPolicy;
    private readonly KernelGatewayActivation _gatewayActivation;
    private readonly IKernelGatewayRuntime? _kernelRuntime;
    private readonly L3VpnCidr[] _allowedNetworks;
    private readonly HashSet<IPAddress> _localAddresses;
    private readonly DatagramQueue _queue;
    private readonly CancellationTokenSource _cts = new();
    private readonly Dictionary<(uint SessionId, IPAddress Source), GatewayReturnPath> _returnPaths = new();
    private readonly object _ownershipGate = new();
    private readonly Dictionary<uint, long> _sessionOrder = new();
    private readonly Dictionary<uint, ServerSessionInfo> _sessionSnapshots = new();
    private readonly Dictionary<IPAddress, uint> _sourceOwners = new();
    private readonly Dictionary<uint, SessionByteCounters> _sessionBytes = new();
    private long _nextSessionOrder;
    private Task? _worker;
    private int _started;
    private int _disposed;
    private long _datagramsReceived;
    private long _forwarded;
    private long _echoReplies;
    private long _icmpErrors;
    private long _dropped;
    private long _malformed;
    private long _queueDropped;
    private long _sendFailures;
    private long _forwarderErrors;
    private long _ownershipConflicts;
    private long _unauthorizedSources;

    /// <summary>Binds the UDP socket and prepares forwarding; call <see cref="StartAsync"/> to begin serving.</summary>
    /// <param name="congestionControl">Enable opt-in per-session latest-transport congestion control and pacing.</param>
    /// <param name="meshEnabled">Offer the private opt-in mesh control capability; requires mesh credentials from the caller.</param>
    public LatestLayer3Gateway(IPEndPoint listenEndPoint, ServerConfigFile config, ServerCredentialSet credentials, bool congestionControl = false,
        long? maxStreamWireBitsPerSecond = null, bool? tailRepairEnabled = null, KernelGatewayActivation? gatewayActivation = null,
        bool meshEnabled = false)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(listenEndPoint);
        _config = config.Gateway;
        L3VpnUserspaceForwarderOptions forwarderOptions = _config.ToForwarderOptions();
        _networkPolicy = _config.ToKernelNetworks();
        _gatewayActivation = gatewayActivation ?? KernelGatewayActivationSelector.Select(_config.GatewayMode, _config.Kernel, _networkPolicy);
        if ((_gatewayActivation.Backend == KernelGatewayBackend.Kernel) != (_gatewayActivation.Runtime is not null))
            throw new ArgumentException("Kernel gateway activation has an inconsistent runtime.", nameof(gatewayActivation));
        _kernelRuntime = _gatewayActivation.Runtime;
        _allowedNetworks = forwarderOptions.AllowedNetworks.ToArray();
        _localAddresses = forwarderOptions.LocalAddresses.ToHashSet();
        CarrierSelectionMode carrierMode = config.CarrierMode;
        TransportOptions transportOptions = config.ToTransportOptions();
        // The userspace transport can short-circuit raw IP between client sessions. Kernel mode must
        // pass every packet through the gateway so policy, ownership, conntrack and hairpin NAT apply.
        if (_gatewayActivation.Backend == KernelGatewayBackend.Kernel)
            transportOptions = transportOptions with { ClientToClient = false };
        if (congestionControl) transportOptions = transportOptions with { CongestionControlEnabled = true };
        if (meshEnabled) transportOptions = transportOptions with { MeshEnabled = true };
        TuningOptions tuning = config.Tuning with { TailRepairEnabled = tailRepairEnabled ?? config.Tuning.TailRepairEnabled };
        _server = new UdpTransportServer(transportOptions, credentials.Keyring, null, maxStreamWireBitsPerSecond);
        RelayTransportHost? streams = null;
        try
        {
            _forwarder = new L3VpnUserspaceForwarder(forwarderOptions);
            // An explicit constructor endpoint can differ from the config (tests use an ephemeral port).
            // Otherwise serve every port in the config's same-service range.
            IPEndPoint[] listenEndPoints = listenEndPoint.Port == config.ListenPort
                ? config.ListenEndpoints.ToArray()
                : new[] { listenEndPoint };
            foreach (IPEndPoint endpoint in listenEndPoints)
            {
                RelayUdpFront? udpFront = null;
                if (carrierMode != CarrierSelectionMode.FakeTcp)
                {
                    RelayUdpFrontKey[] keys = credentials.DerivedPsks
                        .Select((psk, index) => new RelayUdpFrontKey(psk, credentials.HasSharedKey && index == 0))
                        .ToArray();
                    ulong lookOffered = ProtocolV2.LookImplementedCapabilities | LatestCapabilities.OfferedBy(transportOptions);
                    udpFront = new RelayUdpFront(endpoint, _server, keys, lookOfferedCapabilities: lookOffered);
                    _udpFronts.Add(udpFront);
                }
                if (carrierMode != CarrierSelectionMode.Udp)
                {
                    int port = carrierMode == CarrierSelectionMode.Auto && udpFront is not null
                        ? udpFront.LocalEndPoint.Port
                        : endpoint.Port;
                    if (port is < 1 or > 65535)
                        throw new ArgumentOutOfRangeException(nameof(listenEndPoint), "a fake-TCP listener requires an explicit port in 1..65535.");
                    BindFakeTcpFronts(endpoint.Address, port, credentials.DerivedPsks, transportOptions);
                }
            }
            if (config.Streams) streams = new RelayTransportHost(_server, tuning: tuning);
            _streams = streams;
        }
        catch
        {
            if (streams is not null) streams.DisposeAsync().AsTask().GetAwaiter().GetResult();
            foreach (RelayUdpFront front in _udpFronts) front.DisposeAsync().AsTask().GetAwaiter().GetResult();
            DisposeBoundFakeTcpFrontsAsync().AsTask().GetAwaiter().GetResult();
            _server.DisposeAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
        _queue = new DatagramQueue(QueueCapacity);
        _server.DatagramReceived += OnDatagramReceived;
        _server.SessionOpened += OnSessionChanged;
        _server.SessionUpdated += OnSessionChanged;
        _server.SessionClosed += OnSessionClosed;
        _server.MeshFrameReceived += OnMeshFrameReceived;
        _server.MeshFieldsReceived += OnMeshFieldsReceived;
    }

    /// <summary>The bound UDP or fake-TCP listener, including the assigned ephemeral port when one was requested.</summary>
    public IPEndPoint LocalEndPoint
    {
        get
        {
            if (_udpFronts.Count > 0) return _udpFronts[0].LocalEndPoint;
            return _fakeTcpFronts.Count > 0 ? _fakeTcpFronts[0].LocalEndPoint : _server.LocalEndPoint;
        }
    }
    /// <summary>Completes with the listener fault that stopped a running gateway.</summary>
    public Task<Exception> RuntimeFailure => _runtimeFailure.Task;
    /// <summary>The selected forwarding backend, requested mode, capability probe, and fallback reason.</summary>
    internal KernelGatewayActivation GatewayActivation => _gatewayActivation;
    /// <summary>TUN stat counters when the kernel backend is active; zero for the userspace backend.</summary>
    internal long KernelPacketsWritten => _kernelRuntime?.PacketsWritten ?? 0;
    internal long KernelPacketsRead => _kernelRuntime?.PacketsRead ?? 0;
    public int ActiveSessionCount => _server.ActiveSessionCount;
    public IReadOnlyList<ServerSessionInfo> Sessions => _server.Sessions;
    /// <summary>Whether congestion control and pacing are active on this established session.</summary>
    internal bool IsCongestionControlEnabled(uint sessionId) => _server.IsCongestionControlEnabled(sessionId);
    /// <summary>Returns the session's per-path estimator snapshot; valid only for a congestion-enabled session.</summary>
    internal TransportCongestionStatistics GetCongestionStatistics(uint sessionId) => _server.GetCongestionStatistics(sessionId);

    /// <summary>Replaces the transport keyring in place and returns how many sessions were closed.</summary>
    internal int UpdatePeerKeyring(TransportPeerKeyring keyring) => _server.UpdatePeerKeyring(keyring);

    /// <summary>Raised after a session snapshot changed, outside the ownership lock.</summary>
    internal event Action<ServerSessionInfo>? SessionChanged;

    /// <summary>Raised once a session ended, outside the ownership lock, with its raw-IP byte totals.</summary>
    internal event Action<uint, ulong, ulong>? SessionEnded;

    /// <summary>Raised for a MAP/VIA frame on a session that negotiated the private mesh capability.</summary>
    internal event Action<ServerMeshFrame>? MeshFrameReceived;

    /// <summary>Raised for held/seen-from declaration fields on a session that negotiated mesh.</summary>
    internal event Action<ServerFields>? MeshFieldsReceived;

    /// <summary>True only when both ends negotiated the private opt-in mesh capability for this session.</summary>
    internal bool IsMeshNegotiated(uint sessionId) =>
        (_server.GetNegotiatedCapabilities(sessionId) & LatestCapabilities.CapMesh) != 0;

    /// <summary>Sends one MAP/VIA control frame to a mesh-negotiated session.</summary>
    internal Task SendMeshFrameAsync(uint sessionId, byte[] frame, CancellationToken cancellationToken = default) =>
        _server.SendMeshFrameAsync(sessionId, frame, 0, cancellationToken);

    /// <summary>Sends held/seen-from declaration fields to a mesh-negotiated session.</summary>
    internal Task SendMeshFieldsAsync(uint sessionId, IReadOnlyList<TransportField> fields, CancellationToken cancellationToken = default) =>
        _server.SendMeshFieldsAsync(sessionId, fields, 0, cancellationToken);

    /// <summary>Starts the transport receive loops and the single ordered forwarding worker.</summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("gateway already started");
        try
        {
            if (_kernelRuntime is not null)
            {
                await _kernelRuntime.StartAsync(OnKernelPacketAsync, cancellationToken).ConfigureAwait(false);
                _ = ObserveKernelRuntimeFailureAsync(_kernelRuntime);
            }
            await _server.StartAsync(cancellationToken).ConfigureAwait(false);
            if (_streams is not null) await _streams.StartAsync(cancellationToken).ConfigureAwait(false);
            foreach (RelayUdpFront front in _udpFronts) front.Start(cancellationToken);
            _worker = Task.Factory.StartNew(WorkerLoop, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            foreach (RelayFakeTcpAutoFront front in _fakeTcpFronts) front.Start(cancellationToken);
        }
        catch
        {
            Interlocked.Exchange(ref _started, 0);
            throw;
        }
    }

    /// <summary>Returns a consistent snapshot of gateway and transport counters.</summary>
    public LatestLayer3GatewayStatistics GetStatistics() => new(
        Interlocked.Read(ref _datagramsReceived),
        Interlocked.Read(ref _forwarded),
        Interlocked.Read(ref _echoReplies),
        Interlocked.Read(ref _icmpErrors),
        Interlocked.Read(ref _dropped),
        Interlocked.Read(ref _malformed),
        Interlocked.Read(ref _queueDropped),
        Interlocked.Read(ref _sendFailures),
        Interlocked.Read(ref _forwarderErrors),
        Interlocked.Read(ref _ownershipConflicts),
        Interlocked.Read(ref _unauthorizedSources),
        _server.ActiveSessionCount,
        _server.Statistics,
        _server.StreamWireShaperStatistics);

    private void BindFakeTcpFronts(IPAddress address, int port, IReadOnlyList<byte[]> psks, TransportOptions transportOptions)
    {
        if (psks.Count == 0) throw new InvalidOperationException("fake-TCP requires at least one configured credential.");
        ulong offered = LatestCapabilities.OfferedBy(transportOptions);
        ulong lookOffered = ProtocolV2.LookImplementedCapabilities | offered;
        void Bind(IPAddress localAddress)
        {
            _fakeTcpFronts.Add(new RelayFakeTcpAutoFront(new IPEndPoint(localAddress, port), _server, psks,
                offered, lookOffered, onRuntimeFailure: ex => _runtimeFailure.TrySetResult(ex)));
        }
        if (address.Equals(IPAddress.IPv6Any))
        {
            Bind(IPAddress.IPv6Any);
            Bind(IPAddress.Any);
        }
        else
        {
            Bind(address);
        }
    }

    private async ValueTask DisposeBoundFakeTcpFrontsAsync()
    {
        RelayFakeTcpAutoFront[] fronts = _fakeTcpFronts.ToArray();
        _fakeTcpFronts.Clear();
        foreach (RelayFakeTcpAutoFront front in fronts)
            await front.DisposeAsync().ConfigureAwait(false);
    }

    private void OnDatagramReceived(ServerDatagram datagram)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        if (!_queue.TryAdd(datagram)) Interlocked.Increment(ref _queueDropped);
    }

    private void OnSessionChanged(ServerSessionInfo session)
    {
        lock (_ownershipGate)
        {
            if (!_sessionOrder.ContainsKey(session.SessionId)) _sessionOrder.Add(session.SessionId, _nextSessionOrder++);
            _sessionSnapshots[session.SessionId] = session;
            _sessionBytes.TryAdd(session.SessionId, new SessionByteCounters());
            ReconcileOwnersLocked();
        }
        RaiseSessionChanged(session);
    }

    private void OnSessionClosed(SessionEnded session)
    {
        ulong fromClient;
        ulong toClient;
        lock (_ownershipGate)
        {
            _sessionSnapshots.Remove(session.SessionId);
            _sessionOrder.Remove(session.SessionId);
            if (_sessionBytes.Remove(session.SessionId, out SessionByteCounters? counters))
            {
                fromClient = ToUnsigned(counters.FromClient);
                toClient = ToUnsigned(counters.ToClient);
            }
            else
            {
                fromClient = 0;
                toClient = 0;
            }
            ReconcileOwnersLocked();
        }
        RaiseSessionEnded(session.SessionId, fromClient, toClient);
    }

    /// <summary>Reads the raw-IP bytes moved for a live session; false when the session is no longer tracked.</summary>
    internal bool TryReadSessionBytes(uint sessionId, out ulong fromClient, out ulong toClient)
    {
        lock (_ownershipGate)
        {
            if (_sessionBytes.TryGetValue(sessionId, out SessionByteCounters? counters))
            {
                fromClient = ToUnsigned(counters.FromClient);
                toClient = ToUnsigned(counters.ToClient);
                return true;
            }
        }
        fromClient = 0;
        toClient = 0;
        return false;
    }

    private void RaiseSessionChanged(ServerSessionInfo session)
    {
        Action<ServerSessionInfo>? handlers = SessionChanged;
        if (handlers is null) return;
        foreach (Action<ServerSessionInfo> handler in handlers.GetInvocationList())
        {
            try { handler(session); }
            catch (Exception) { }
        }
    }

    private void OnMeshFrameReceived(ServerMeshFrame frame) => RaiseMeshFrameReceived(frame);

    private void OnMeshFieldsReceived(ServerFields fields)
    {
        Action<ServerFields>? handlers = MeshFieldsReceived;
        if (handlers is null) return;
        foreach (Action<ServerFields> handler in handlers.GetInvocationList())
        {
            try { handler(fields); }
            catch (Exception) { }
        }
    }

    private void RaiseMeshFrameReceived(ServerMeshFrame frame)
    {
        Action<ServerMeshFrame>? handlers = MeshFrameReceived;
        if (handlers is null) return;
        foreach (Action<ServerMeshFrame> handler in handlers.GetInvocationList())
        {
            try { handler(frame); }
            catch (Exception) { }
        }
    }

    private void RaiseSessionEnded(uint sessionId, ulong fromClient, ulong toClient)
    {
        Action<uint, ulong, ulong>? handlers = SessionEnded;
        if (handlers is null) return;
        foreach (Action<uint, ulong, ulong> handler in handlers.GetInvocationList())
        {
            try { handler(sessionId, fromClient, toClient); }
            catch (Exception) { }
        }
    }

    private void AddFromClient(uint sessionId, int bytes)
    {
        if (bytes <= 0) return;
        lock (_ownershipGate)
        {
            if (_sessionBytes.TryGetValue(sessionId, out SessionByteCounters? counters))
                counters.FromClient = SaturatingAdd(counters.FromClient, bytes);
        }
    }

    private Task SendToSessionAsync(uint sessionId, ReadOnlyMemory<byte> packet)
    {
        Task send = _server.SendAsync(sessionId, packet);
        if (!send.IsCompletedSuccessfully) return FinishSendToSessionAsync(send, sessionId, packet.Length);
        AddToClient(sessionId, packet.Length);
        return Task.CompletedTask;
    }

    private async Task FinishSendToSessionAsync(Task send, uint sessionId, int bytes)
    {
        await send.ConfigureAwait(false);
        AddToClient(sessionId, bytes);
    }

    private void AddToClient(uint sessionId, int bytes)
    {
        if (bytes <= 0) return;
        lock (_ownershipGate)
        {
            if (_sessionBytes.TryGetValue(sessionId, out SessionByteCounters? counters))
                counters.ToClient = SaturatingAdd(counters.ToClient, bytes);
        }
    }

    private static long SaturatingAdd(long value, int bytes) =>
        value > long.MaxValue - bytes ? long.MaxValue : value + bytes;

    private static ulong ToUnsigned(long value) => value > 0 ? (ulong)value : 0;

    private void ReconcileOwnersLocked()
    {
        var declared = new Dictionary<IPAddress, List<uint>>();
        foreach (ServerSessionInfo session in _sessionSnapshots.Values)
        {
            if (!session.IsEstablished) continue;
            foreach (InnerPrefix prefix in session.ClientPrefixes)
            {
                if (!prefix.IsHostRoute) continue;
                if (!declared.TryGetValue(prefix.Address, out List<uint>? sessions))
                {
                    sessions = new List<uint>();
                    declared.Add(prefix.Address, sessions);
                }
                sessions.Add(session.SessionId);
            }
        }
        foreach ((IPAddress address, uint owner) in _sourceOwners.ToArray())
        {
            if (!declared.TryGetValue(address, out List<uint>? sessions) || !sessions.Contains(owner))
                _sourceOwners.Remove(address);
        }
        foreach ((IPAddress address, List<uint> sessions) in declared)
        {
            if (_sourceOwners.ContainsKey(address)) continue;
            uint earliest = sessions[0];
            for (int index = 1; index < sessions.Count; index++)
                if (_sessionOrder[sessions[index]] < _sessionOrder[earliest]) earliest = sessions[index];
            _sourceOwners.Add(address, earliest);
        }
    }

    private void WorkerLoop()
    {
        CancellationToken cancellationToken = _cts.Token;
        while (!cancellationToken.IsCancellationRequested && _queue.TryTake(out ServerDatagram datagram, cancellationToken))
        {
            try
            {
                Task processing = ProcessDatagramAsync(datagram, cancellationToken);
                if (!processing.IsCompletedSuccessfully)
                    processing.GetAwaiter().GetResult();
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _forwarderErrors);
            }
        }
    }

    /// <summary>Single-consumer bounded queue that parks its worker thread instead of the thread pool.</summary>
    private sealed class DatagramQueue
    {
        private readonly object _gate = new();
        private readonly Queue<ServerDatagram> _items = new();
        private readonly int _capacity;
        private bool _completed;

        public DatagramQueue(int capacity) => _capacity = capacity;

        public bool TryAdd(ServerDatagram datagram)
        {
            lock (_gate)
            {
                if (_completed || _items.Count >= _capacity) return false;
                _items.Enqueue(datagram);
                Monitor.Pulse(_gate);
                return true;
            }
        }

        public void Complete()
        {
            lock (_gate)
            {
                _completed = true;
                Monitor.PulseAll(_gate);
            }
        }

        public bool TryTake(out ServerDatagram datagram, CancellationToken cancellationToken)
        {
            lock (_gate)
            {
                while (_items.Count == 0)
                {
                    if (_completed || cancellationToken.IsCancellationRequested)
                    {
                        datagram = null!;
                        return false;
                    }
                    Monitor.Wait(_gate, 50);
                }
                datagram = _items.Dequeue();
                return true;
            }
        }
    }

    private async Task ProcessDatagramAsync(ServerDatagram delivery, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _datagramsReceived);
        if (!_server.IsSessionEstablished(delivery.SessionId)) { Interlocked.Increment(ref _dropped); return; }

        byte[] packet = delivery.Datagram.Payload;
        AddFromClient(delivery.SessionId, packet.Length);
        if (packet.Length == 0 || packet.Length > _config.MaxPacketBytes ||
            !L3VpnPacketCodec.TryParse(packet, out L3VpnPacket parsed, out _))
        {
            Interlocked.Increment(ref _malformed);
            return;
        }
        if (parsed.AddressFamily == AddressFamily.InterNetworkV6 && !_config.EnableIpv6)
        {
            Interlocked.Increment(ref _dropped);
            return;
        }
        if (!parsed.Source.Equals(delivery.Datagram.Source) || !parsed.Destination.Equals(delivery.Datagram.Destination))
        {
            Interlocked.Increment(ref _malformed);
            return;
        }

        SourceOwnership ownership = ClassifySource(delivery.SessionId, delivery.Datagram.Source);
        if (ownership == SourceOwnership.Unowned) { Interlocked.Increment(ref _unauthorizedSources); Interlocked.Increment(ref _dropped); return; }
        if (ownership == SourceOwnership.Conflict) { Interlocked.Increment(ref _ownershipConflicts); return; }

        bool localDestination = _localAddresses.Contains(delivery.Datagram.Destination);
        bool kernelClientPacket = _kernelRuntime is not null && !localDestination;
        if (kernelClientPacket)
        {
            if (!L3VpnPacketCodec.IsUnicast(delivery.Datagram.Destination) || !IsKernelDestinationAllowed(delivery.Datagram.Destination))
            {
                Interlocked.Increment(ref _dropped);
                return;
            }
            Interlocked.Increment(ref _forwarded);
            try
            {
                // The kernel owns forwarding, hop-limit decrement, conntrack, NAT and policy for this path.
                await _kernelRuntime!.WritePacketAsync(packet, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _forwarderErrors);
            }
            return;
        }

        if (!L3VpnPacketCodec.IsUnicast(delivery.Datagram.Destination) || !IsAllowedDestination(delivery.Datagram.Destination))
        {
            Interlocked.Increment(ref _dropped);
            return;
        }

        GatewayReturnPath returnPath = GetReturnPath(delivery.SessionId, delivery.Datagram.Source);
        if (_localAddresses.Contains(delivery.Datagram.Destination) && parsed.IsIcmpEchoRequest)
        {
            if (L3VpnPacketCodec.TryCreateIcmpEchoReply(packet, out byte[] reply))
            {
                bool sent = await TrySendAsync(returnPath, reply, cancellationToken).ConfigureAwait(false);
                if (sent) Interlocked.Increment(ref _echoReplies);
            }
            else
            {
                Interlocked.Increment(ref _dropped);
            }
            return;
        }

        byte[] forwarded = packet;
        if (parsed.HopLimit <= 1 || !L3VpnPacketCodec.TryDecrementHopLimitInPlace(packet, parsed))
        {
            if (parsed.HopLimit <= 1 && !L3VpnPacketCodec.IsIcmpError(packet, parsed) &&
                L3VpnPacketCodec.TryCreateIcmpError(packet, L3VpnIcmpErrorKind.TimeExceeded, out byte[] timeExceeded))
            {
                if (await TrySendAsync(returnPath, timeExceeded, cancellationToken).ConfigureAwait(false))
                    Interlocked.Increment(ref _icmpErrors);
            }
            else
            {
                Interlocked.Increment(ref _dropped);
            }
            return;
        }

        Interlocked.Increment(ref _forwarded);
        try
        {
            await _forwarder.ForwardParsedAsync(forwarded, parsed, returnPath, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _forwarderErrors);
        }
    }

    private SourceOwnership ClassifySource(uint sendingSession, IPAddress source)
    {
        lock (_ownershipGate)
        {
            if (!_sourceOwners.TryGetValue(source, out uint owner)) return SourceOwnership.Unowned;
            return owner == sendingSession ? SourceOwnership.Owned : SourceOwnership.Conflict;
        }
    }

    private bool IsAllowedDestination(IPAddress destination)
    {
        foreach (L3VpnCidr network in _allowedNetworks)
            if (network.Contains(destination)) return true;
        return false;
    }

    private bool IsClientNetwork(IPAddress destination)
    {
        foreach (L3VpnCidr network in _networkPolicy.ClientNetworks)
            if (network.Contains(destination)) return true;
        return false;
    }

    /// <summary>Client-originated kernel destinations: allowed egress, or a client network only with client-to-client enabled.</summary>
    private bool IsKernelDestinationAllowed(IPAddress destination)
        => _networkPolicy.IsKernelClientDestinationAllowed(destination, _config.Kernel.UdpFullCone);

    /// <summary>Kernel TUN ingress: deliver only to the session that exclusively owns the destination host address.</summary>
    private async ValueTask OnKernelPacketAsync(ReadOnlyMemory<byte> packet)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        if (packet.Length == 0 || packet.Length > _config.MaxPacketBytes ||
            !L3VpnPacketCodec.TryParse(packet.Span, out L3VpnPacket parsed, out _))
        {
            Interlocked.Increment(ref _malformed);
            return;
        }
        if (parsed.AddressFamily == AddressFamily.InterNetworkV6 && !_config.EnableIpv6)
        {
            Interlocked.Increment(ref _dropped);
            return;
        }
        IPAddress destination = parsed.Destination;
        if (!L3VpnPacketCodec.IsUnicast(destination) || !IsClientNetwork(destination))
        {
            Interlocked.Increment(ref _dropped);
            return;
        }
        uint owner;
        bool deliverable;
        lock (_ownershipGate)
        {
            deliverable = _sourceOwners.TryGetValue(destination, out owner) &&
                _sessionSnapshots.TryGetValue(owner, out ServerSessionInfo? session) && session.IsEstablished;
        }
        if (!deliverable)
        {
            Interlocked.Increment(ref _dropped);
            return;
        }
        try
        {
            // The runtime reuses its read buffer; SendAsync may complete after this callback returns.
            await SendToSessionAsync(owner, packet.ToArray()).ConfigureAwait(false);
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _sendFailures);
        }
    }

    private async Task ObserveKernelRuntimeFailureAsync(IKernelGatewayRuntime runtime)
    {
        try
        {
            Exception failure = await runtime.RuntimeFailure.ConfigureAwait(false);
            _runtimeFailure.TrySetResult(failure);
        }
        catch (Exception ex)
        {
            _runtimeFailure.TrySetResult(ex);
        }
    }

    private GatewayReturnPath GetReturnPath(uint sessionId, IPAddress source)
    {
        (uint SessionId, IPAddress Source) key = (sessionId, source);
        if (!_returnPaths.TryGetValue(key, out GatewayReturnPath? path))
        {
            uint id = sessionId;
            IPAddress ownedSource = source;
            Func<ReadOnlyMemory<byte>, Task> send = packet => SendToSessionAsync(id, packet);
            path = source.AddressFamily == AddressFamily.InterNetwork
                ? new GatewayReturnPath(source, null, () => IsCurrentOwner(id, ownedSource), send)
                : new GatewayReturnPath(IPAddress.Any, source, () => IsCurrentOwner(id, ownedSource), send);
            _returnPaths.Add(key, path);
        }
        return path;
    }

    private bool IsCurrentOwner(uint sessionId, IPAddress source)
    {
        lock (_ownershipGate)
        {
            return _sourceOwners.TryGetValue(source, out uint owner) && owner == sessionId &&
                _sessionSnapshots.TryGetValue(sessionId, out ServerSessionInfo? session) && session.IsEstablished;
        }
    }

    private async ValueTask<bool> TrySendAsync(GatewayReturnPath path, ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
    {
        try
        {
            bool sent = await path.TrySendPacketAsync(packet, cancellationToken).ConfigureAwait(false);
            if (!sent) Interlocked.Increment(ref _sendFailures);
            return sent;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _sendFailures);
            return false;
        }
    }

    /// <summary>Stops forwarding, then releases the transport socket and forwarder resources.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _server.DatagramReceived -= OnDatagramReceived;
        _server.SessionOpened -= OnSessionChanged;
        _server.SessionUpdated -= OnSessionChanged;
        _server.SessionClosed -= OnSessionClosed;
        _server.MeshFrameReceived -= OnMeshFrameReceived;
        _server.MeshFieldsReceived -= OnMeshFieldsReceived;
        SessionChanged = null;
        SessionEnded = null;
        MeshFrameReceived = null;
        MeshFieldsReceived = null;
        _cts.Cancel();
        if (_streams is not null)
        {
            try { await _streams.DisposeAsync().ConfigureAwait(false); }
            catch (Exception) { }
        }
        foreach (RelayUdpFront front in _udpFronts)
        {
            try { await front.DisposeAsync().ConfigureAwait(false); }
            catch (Exception) { }
        }
        _queue.Complete();
        Task? worker = _worker;
        if (worker is not null)
        {
            try
            {
                await worker.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
        Exception? kernelDisposeFailure = null;
        if (_kernelRuntime is not null)
        {
            try { await _kernelRuntime.DisposeAsync().ConfigureAwait(false); }
            catch (Exception ex) { kernelDisposeFailure = ex; }
        }
        await DisposeBoundFakeTcpFrontsAsync().ConfigureAwait(false);
        await _forwarder.DisposeAsync().ConfigureAwait(false);
        await _server.DisposeAsync().ConfigureAwait(false);
        _cts.Dispose();
        if (kernelDisposeFailure is not null) ExceptionDispatchInfo.Capture(kernelDisposeFailure).Throw();
    }

    private enum SourceOwnership
    {
        Unowned,
        Owned,
        Conflict,
    }

    private sealed class SessionByteCounters
    {
        public long FromClient;
        public long ToClient;
    }

    private sealed class GatewayReturnPath : IL3VpnReturnPath
    {
        private readonly Func<bool> _isAccepting;
        private readonly Func<ReadOnlyMemory<byte>, Task> _send;

        public GatewayReturnPath(IPAddress ipv4Address, IPAddress? ipv6Address,
            Func<bool> isAccepting, Func<ReadOnlyMemory<byte>, Task> send)
        {
            IPv4Address = ipv4Address;
            IPv6Address = ipv6Address;
            _isAccepting = isAccepting;
            _send = send;
        }

        public IPAddress IPv4Address { get; }
        public IPAddress? IPv6Address { get; }
        public bool IsAccepting => _isAccepting();

        public ValueTask<bool> TrySendPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        {
            if (!IsAccepting) return new ValueTask<bool>(false);
            if (cancellationToken.IsCancellationRequested) return new ValueTask<bool>(Task.FromCanceled<bool>(cancellationToken));
            Task send;
            try
            {
                send = _send(packet);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return new ValueTask<bool>(Task.FromCanceled<bool>(cancellationToken));
            }
            catch (Exception)
            {
                return new ValueTask<bool>(false);
            }
            if (send.IsCompletedSuccessfully) return new ValueTask<bool>(true);
            return AwaitSendAsync(send, cancellationToken);
        }

        private static async ValueTask<bool> AwaitSendAsync(Task send, CancellationToken cancellationToken)
        {
            try
            {
                await send.ConfigureAwait(false);
                return true;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                return false;
            }
        }
    }
}
