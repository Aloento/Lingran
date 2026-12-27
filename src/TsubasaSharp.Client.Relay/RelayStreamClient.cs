using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using TsubasaSharp.Carrier;
using TsubasaSharp.Crypto;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Obfs;
using TsubasaSharp.Protocol;
using TsubasaSharp.RelayPaths;
using TsubasaSharp.Streams;
using TsubasaSharp.Transport;
using TsubasaSharp.UpstreamStreams;

namespace TsubasaSharp.Client.Relay;

/// <summary>
/// Relay client for the latest public Tsubasa wire. It owns one latest UDP transport session with
/// CapPq, Cap312, CapStream, CapDatagram and Cap310, one upstream StreamConnection, and all channels opened
/// on it. Reliable TCP targets use OpenStreamAsync; UDP targets use OpenUdpAsync and datagram-only
/// upstream streams. Legacy TSMS/1, private Layer 3 and private relay-datagram rails are not offered.
/// </summary>
public sealed class RelayStreamClient : IAsyncDisposable
{
    internal const ulong PublicStreamCapabilities = ProtocolV2.CapPq | ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap310 | ProtocolV2.Cap312 | ProtocolV2.CapWaits | ProtocolV2.CapDatagramPacket | ProtocolV2.CapProbed;
    private readonly UdpTransportClient _transport;
    private readonly StreamConnection _streams;
    private readonly uint _streamToken;
    private readonly IPEndPoint _remoteEndPoint;
    private readonly TimeProvider _timeProvider;
    private readonly RelayStreamClientOptions? _options;
    private readonly byte[]? _psk;
    private readonly ulong _lookNegotiatedCapabilities;
    private readonly bool _lookRests;
    private readonly RelayCarriedTransport? _carriedTransport;
    private readonly RelayHopTracker _hopTracker = new();
    private readonly RelayHopSampler _hopSampler = new();
    private readonly SemaphoreSlim _hopQueryGate = new(1, 1);
    private TaskCompletionSource<IReadOnlyList<HopStatus>>? _hopQuery;
    private readonly SemaphoreSlim _restGate = new(1, 1);
    private long _lastActivityTimestamp;
    private int _activeApplications;
    private readonly CancellationTokenSource _tickCancellation = new();
    private Task? _autoAttachTask;
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly object _stateGate = new();
    private readonly object _disposeGate = new();
    private Exception? _fault;
    private Task? _tickTask;
    private Task? _disposeTask;
    private int _disposed;
    private int _terminal;
    private bool _autoStartedOnFakeTcp;

    internal static ulong RequiredCapabilities(RelayStreamClientOptions options, CarrierKind carrier) =>
        ProtocolV2.Cap312 | (options.RequireStreamLane ? ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap310 : 0UL);

    internal static ulong OfferedCapabilities(RelayStreamClientOptions options, CarrierKind carrier, bool autoSelection = false) =>
        PublicStreamCapabilities | (options.EnableHopMetrics ? ProtocolV2.CapHops : 0);

    internal static ulong LookOfferedCapabilities(RelayStreamClientOptions options) =>
        (options is { LookRests: true, LookName: not null } ? ProtocolV2.LookImplementedCapabilities : PublicStreamCapabilities) |
        (options.LookName is not null ? ProtocolV2.CapTwoKeys | ProtocolV2.CapAnyCut : 0UL) |
        ProtocolV2.CapDatagramPacket |
        (options.EnableHopMetrics ? ProtocolV2.CapHops : 0);

    internal RelayStreamClient(UdpTransportClient transport, uint streamToken, IPEndPoint remoteEndPoint, TimeProvider timeProvider,
        RelayStreamClientOptions? options = null, ReadOnlyMemory<byte> psk = default, ulong lookNegotiatedCapabilities = 0,
        RelayCarriedTransport? carriedTransport = null)
    {
        _transport = transport;
        _streamToken = streamToken;
        _remoteEndPoint = remoteEndPoint;
        _timeProvider = timeProvider;
        _options = options;
        _psk = psk.IsEmpty ? null : psk.ToArray();
        _lookNegotiatedCapabilities = lookNegotiatedCapabilities;
        _carriedTransport = carriedTransport;
        _lookRests = options is { LookRests: true, LookName: not null } &&
            (lookNegotiatedCapabilities & ProtocolV2.CapBack) != 0;
        _streams = new StreamConnection(new StreamConnectionOptions
        {
            IsClient = true,
            Reads312 = true,
            Reads310 = true,
            StreamWindow = (ulong)(options?.StreamReceiveWindowBytes ?? 32L * 1024 * 1024),
            ConnectionWindow = (ulong)(options?.ConnectionReceiveWindowBytes ?? 64L * 1024 * 1024),
            TailRepairEnabled = options?.TailRepairEnabled ?? true,
            PathProvider = GetStreamPaths,
            PacketDatagramSender = SendPacketDatagram,
            PacketDatagramEnabled = () => _transport.SupportsCapDatagramPacket && !_transport.CongestionControlEnabled,
        }, packet => SendStreamPacket(packet, 0));
        _transport.StreamPacketReceived += OnStreamPacketReceived;
        _transport.PayloadReceived += OnTransportPayload;
        _transport.FieldsReceived += OnFieldsReceived;
        _transport.DatagramReceived += datagram => RawIpDatagramReceived?.Invoke(datagram);
        _transport.PathClosed += OnPathClosed;
    }

    /// <summary>Latest session identifier assigned by the relay.</summary>
    public uint SessionId { get; private set; }

    /// <summary>Capabilities agreed with the relay. Ordinary sessions negotiate the public Transport mask; a resting-capable look session also includes the look-owned CapBack bit, which is not installed into Transport.</summary>
    public ulong NegotiatedCapabilities { get; private set; }

    /// <summary>True when both ends negotiated the mandatory Cap312 short wire.</summary>
    public bool SupportsCap312 => (NegotiatedCapabilities & ProtocolV2.Cap312) == ProtocolV2.Cap312;

    /// <summary>True when both ends negotiated CapDatagram; UDP stream targets require it.</summary>
    public bool SupportsCapStream => (NegotiatedCapabilities & ProtocolV2.CapStream) == ProtocolV2.CapStream;
    public bool SupportsCapDatagram => (NegotiatedCapabilities & ProtocolV2.CapDatagram) == ProtocolV2.CapDatagram;

    /// <summary>True when both ends negotiated CapDatagramPacket: stream datagrams travel as outer application data.</summary>
    public bool SupportsCapDatagramPacket => _transport.SupportsCapDatagramPacket;

    /// <summary>True when this proxy session rides inside a CapCarry outer hop that negotiated the capability with its first relay. Ordinary direct sessions are false.</summary>
    public bool SupportsCapCarry => _carriedTransport is not null && (_carriedTransport.OuterNegotiatedCapabilities & ProtocolV2.CapCarry) != 0;

    /// <summary>Capabilities negotiated by the explicit CapCarry outer hop to the first relay; zero for an ordinary direct session.</summary>
    public ulong OuterNegotiatedCapabilities => _carriedTransport?.OuterNegotiatedCapabilities ?? 0;

    /// <summary>True when this client explicitly requested relay hop reports and the upstream responder announced latest CapHops. Upstream treats CapHops as responder-announced, so it need not appear in the intersection of offered bits.</summary>
    public bool SupportsCapHops => _options?.EnableHopMetrics == true && _transport.SupportsCapHops;

    /// <summary>Own measured hop 0 and the latest relay-relative hops, each shifted outward by one relay.</summary>
    public IReadOnlyList<HopStatus> HopStatuses => _hopTracker.Snapshot();

    /// <summary>True when a look handshake negotiated CapBack and this client enables resting; next application work resumes the same session.</summary>
    public bool SupportsCapBack => _lookRests && (NegotiatedCapabilities & ProtocolV2.CapBack) == ProtocolV2.CapBack;

    /// <summary>True while the session is asleep with no carriers and can be resumed by opening the next stream or UDP flow.</summary>
    public bool IsResting => _transport.IsResting;

    /// <summary>Path ids currently enabled and not declared dead by the latest transport.</summary>
    public IReadOnlyList<byte> ActivePaths => _transport.GetActivePaths();

    /// <summary>Per-path transport measurements, including any RTT, variation, queue and loss before repair.</summary>
    public IReadOnlyList<TransportPathStatistics> PathStatistics => _transport.PathStatistics;

    /// <summary>Session transport counters used by the client scorecard and diagnostics.</summary>
    public TransportCounters Statistics => _transport.Statistics;

    /// <summary>Opt-in application-datagram congestion and pacing diagnostics; empty when disabled or before the session starts.</summary>
    public TransportCongestionStatistics CongestionStatistics => _transport.CongestionStatistics;

    /// <summary>Path discovery/drop-window diagnostics from the latest transport.</summary>
    public TransportPathMtuStatistics PathMtuStatistics => _transport.PathMtuStatistics;

    /// <summary>True when this relay client's application datagrams use the congestion-controlled pacing queue.</summary>
    public bool CongestionControlEnabled => _transport.CongestionControlEnabled;

    /// <summary>Always true: ordinary relay sessions use only upstream reliable streams.</summary>
    public bool UsesUpstreamStreams => true;

    /// <summary>Always false: the retired private relay datagram extension is never advertised or accepted.</summary>
    public bool SupportsRelayDatagram => false;

    /// <summary>Always false: the retired private Layer 3 stream rail is never advertised or accepted.</summary>
    public bool SupportsL3Vpn => false;

    /// <summary>Always false: raw IP is handled by the latest raw-IP transport, not this relay stream client.</summary>
    public bool SupportsL3Datagrams => false;

    /// <summary>Always null: the private Layer 3 channel is retired.</summary>
    public IL3VpnDatagramChannel? L3DatagramChannel => null;

    /// <summary>The carrier currently selected for relay traffic: the primary kind until automatic carrier selection moves it, or fake-TCP after a measured move.</summary>
    public CarrierKind SelectedCarrier
    {
        get
        {
            if (_transport.CarrierAutoSelectionEnabled &&
                _transport.CarrierAutoSelectedPath is byte selected &&
                _transport.GetCarrierKind(selected) == TransportCarrierKind.FakeTcp)
                return CarrierKind.FakeTcp;
            return _transport.GetCarrierKind(0) == TransportCarrierKind.FakeTcp ? CarrierKind.FakeTcp : CarrierKind.Udp;
        }
    }

    /// <summary>True while this session has both UDP and fake-TCP carriers and the Transport auto judge is running.</summary>
    public bool CarrierAutoSelectionEnabled => _transport.CarrierAutoSelectionEnabled;

    /// <summary>The path chosen by the Transport automatic carrier judge, or null when auto selection is not active.</summary>
    public byte? CarrierAutoSelectedPath => _transport.CarrierAutoSelectedPath;

    /// <summary>The latest immutable automatic carrier judge snapshot, including measured transfer ticks.</summary>
    public TsubasaSharp.Transport.AutoWireSnapshot? CarrierAutoWireState => _transport.CarrierAutoWireState;

    /// <summary>True when the automatic carrier judge is asking for its other wire to be kept alive for a probe.</summary>
    public bool CarrierAutoProbeWanted => _transport.CarrierAutoProbeWanted;

    /// <summary>True only for a fallback session that established on fake-TCP and is asking UDP to take over once it answers.</summary>
    internal bool AutoStartedOnFakeTcp => _autoStartedOnFakeTcp;

    /// <summary>Internal access for deterministic in-memory automatic-carrier tests.</summary>
    internal UdpTransportClient Transport => _transport;

    /// <summary>Always null: live carrier migration is managed by the latest transport paths.</summary>
    public CarrierSnapshot? CarrierState => null;

    /// <summary>The relay endpoint, returned as a copy.</summary>
    public IPEndPoint RemoteEndPoint => new(_remoteEndPoint.Address, _remoteEndPoint.Port);

    /// <summary>True until disposed, faulted, or the latest transport session has ended.</summary>
    public bool IsAlive
    {
        get
        {
            lock (_stateGate)
                return Volatile.Read(ref _disposed) == 0 && _fault is null && !_completion.Task.IsCompleted;
        }
    }

    /// <summary>Completes successfully on clean disposal and faulted when the session or a stream codec fails.</summary>
    public Task Completion => _completion.Task;

    /// <summary>The terminal fault, or null while alive or after clean disposal.</summary>
    public Exception? FaultException
    {
        get { lock (_stateGate) return _fault; }
    }

    /// <summary>Raised once when the client ends, with the terminal fault or null for clean disposal.</summary>
    public event Action<Exception?>? Faulted;

    /// <summary>Raw IPv4/IPv6 datagrams delivered by the upstream transport; used by a relay middle forwarding a raw-IP downstream session.</summary>
    public event Action<RawIpDatagram>? RawIpDatagramReceived;

    /// <summary>Sends one complete raw IPv4/IPv6 datagram over the upstream transport (for relay middle forwarding).</summary>
    public Task SendRawIpDatagramAsync(ReadOnlyMemory<byte> rawIp, CancellationToken ct = default)
    {
        ThrowIfUnavailable();
        return _transport.SendAsync(rawIp, ct);
    }

    /// <summary>Connects to a latest relay and installs the public upstream stream lane.</summary>
    /// <remarks><see cref="CarrierSelectionMode.Auto"/> starts on UDP and, where the raw fake-TCP probe succeeds, adds a second plain fake-TCP carrier for measured fallback. Auto look/obfs sessions remain UDP-only to preserve their wrappers. <see cref="CarrierSelectionMode.FakeTcp"/> without look uses plain fake-TCP as path 0 and rejects obfs. With <see cref="RelayStreamClientOptions.LookName"/> it runs the TLS-record look instead. Retired private Layer 3 options are rejected.</remarks>
    public static async ValueTask<RelayStreamClient> ConnectAsync(IPEndPoint server, ReadOnlyMemory<byte> psk, ObfsCodec? obfs = null, RelayStreamClientOptions? options = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(server);
        if (server.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("relay endpoint must be IPv4 or IPv6", nameof(server));
        if (server.Port is < 1 or > 65535) throw new ArgumentException("relay endpoint port must be between 1 and 65535", nameof(server));
        if (psk.Length != 32) throw new ArgumentException("PSK must be exactly 32 bytes", nameof(psk));
        options ??= new RelayStreamClientOptions();
        ValidateOptions(options);
        if (options.L3Datagrams is not null) throw new NotSupportedException("Private Layer 3 relay datagrams are retired; use the latest raw-IP transport instead.");
        if (options.LookName is not null && obfs is not null) throw new ArgumentException("QUIC look cannot be combined with obfuscation.", nameof(obfs));
        if (options.LookName is null && obfs is not null && options.Carrier == CarrierSelectionMode.FakeTcp)
            throw new NotSupportedException("Obfuscation is not supported over fake-TCP relay carriers.");
        if (options.PostQuantum == PostQuantumPolicy.Disabled) throw new NotSupportedException("Latest relay sessions require CapPq; PostQuantumPolicy.Disabled is not supported.");
        ct.ThrowIfCancellationRequested();

        TimeSpan connectTimeout = options.HandshakeTimeout == Timeout.InfiniteTimeSpan
            ? TimeSpan.FromDays(45)
            : options.HandshakeTimeout;
        var transportOptions = new TransportOptions
        {
            Psk = psk.ToArray(),
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            CapHopsEnabled = options.EnableHopMetrics,
            FecEnabled = false,
            ReorderEnabled = true,
            ConnectTimeout = connectTimeout,
            KeepaliveInterval = TimeSpan.FromSeconds(15),
            CongestionControlEnabled = options.CongestionControlEnabled,
        };
        bool plainAuto = options.Carrier == CarrierSelectionMode.Auto && options.LookName is null && obfs is null;
        bool autoSupported = plainAuto && FakeTcpCapabilities.Probe(server.AddressFamily).Supported;
        if (plainAuto && autoSupported)
            return await ConnectPlainAutoAsync(server, psk, options, transportOptions, connectTimeout, ct).ConfigureAwait(false);

        UdpTransportClient transport;
        ulong lookNegotiatedCapabilities = 0;
        if (options.LookName is not null)
        {
            LookClientConnection look = options.Carrier == CarrierSelectionMode.FakeTcp
                ? await TlsLookClientConnector.ConnectAsync(server, psk, transportOptions, LookOfferedCapabilities(options), options.LookName,
                    options.TimeProvider, options.HandshakeTimeout, options.LookReturning, ct).ConfigureAwait(false)
                : await QuicLookClientConnector.ConnectAsync(server, psk, transportOptions, LookOfferedCapabilities(options), options.LookName,
                    options.TimeProvider, options.HandshakeTimeout, options.LookReturning, ct).ConfigureAwait(false);
            transport = look.Transport;
            lookNegotiatedCapabilities = look.NegotiatedCapabilities;
        }
        else if (obfs is not null)
        {
            var socket = new RelayUdpSocketCarrier("udp-obfs", server.Address.AddressFamily, server);
            var wrapped = new ObfsDatagramCarrier(socket, obfs);
            transport = new UdpTransportClient(wrapped, server, transportOptions, TransportCarrierKind.Udp);
        }
        else if (options.Carrier == CarrierSelectionMode.FakeTcp)
        {
            FakeTcpCapability capability = FakeTcpCapabilities.Probe(server.AddressFamily);
            if (!capability.Supported)
                throw new PlatformNotSupportedException("fake-TCP relay carrier is unavailable: " + capability.Detail);
            FakeTcpDatagramCarrier fake = await DialFakeTcpAsync(server, psk, options, connectTimeout, ct).ConfigureAwait(false);
            try { transport = new UdpTransportClient(fake, server, transportOptions, TransportCarrierKind.FakeTcp); }
            catch
            {
                await fake.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
        else
        {
            transport = new UdpTransportClient(server, transportOptions);
        }
        var client = new RelayStreamClient(transport, CreateStreamToken(), server, options.TimeProvider, options, psk, lookNegotiatedCapabilities);
        bool connected = false;
        try
        {
            await client.StartAsync(ct).ConfigureAwait(false);
            // Establishing extra look paths can take longer than the idle-rest delay on a slow
            // scheduler. Treat connection setup as application work so an explicit PathJoin is
            // never sent to a transport that has already started resting.
            client.RegisterApplication();
            try { await client.AttachAdditionalPathsAsync(server, psk, obfs, options, transportOptions, ct).ConfigureAwait(false); }
            finally { client.OnApplicationClosed(); }
            if (autoSupported) client.StartAutoFakeAttach(server, psk, options, connectTimeout);
            connected = true;
            return client;
        }
        finally
        {
            if (!connected) await client.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Connects a local proxy session through an explicit CapCarry chain. The outer latest session to
    /// <paramref name="via"/> uses <paramref name="viaPsk"/> and offers CapCarry (plain or obfuscated
    /// UDP outer hop with the supplied path count); the inner public Stream/Datagram/Cap310 session rides
    /// in channel 1 under <paramref name="psk"/> and is served by the final relay's carry listener.
    /// </summary>
    public static async ValueTask<RelayStreamClient> ConnectCarriedAsync(IPEndPoint via, ReadOnlyMemory<byte> viaPsk,
        ReadOnlyMemory<byte> psk, ObfsCodec? obfs = null, RelayStreamClientOptions? options = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(via);
        if (via.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("via endpoint must be IPv4 or IPv6", nameof(via));
        if (via.Port is < 1 or > 65535) throw new ArgumentException("via endpoint port must be between 1 and 65535", nameof(via));
        if (viaPsk.Length != 32) throw new ArgumentException("via PSK must be exactly 32 bytes", nameof(viaPsk));
        if (psk.Length != 32) throw new ArgumentException("PSK must be exactly 32 bytes", nameof(psk));
        options ??= new RelayStreamClientOptions();
        ValidateOptions(options);
        if (options.PostQuantum == PostQuantumPolicy.Disabled)
            throw new NotSupportedException("Latest carried relay sessions require CapPq; PostQuantumPolicy.Disabled is not supported.");
        ct.ThrowIfCancellationRequested();
        RelayCarriedTransport carried = await RelayCarriedTransport.ConnectAsync(via, viaPsk, psk, obfs, options, ct).ConfigureAwait(false);
        RelayStreamClient? client = null;
        try
        {
            client = new RelayStreamClient(carried.Inner, CreateStreamToken(), via, options.TimeProvider, options, psk,
                carriedTransport: carried);
            await client.StartAsync(ct).ConfigureAwait(false);
            return client;
        }
        catch
        {
            if (client is not null) await client.DisposeAsync().ConfigureAwait(false);
            else await carried.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async ValueTask<FakeTcpDatagramCarrier> DialFakeTcpAsync(IPEndPoint server, ReadOnlyMemory<byte> psk,
        RelayStreamClientOptions options, TimeSpan connectTimeout, CancellationToken ct)
    {
        TimeSpan dialBudget = options.FakeTcpConnectTimeout < connectTimeout ? options.FakeTcpConnectTimeout : connectTimeout;
        return await FakeTcpDatagramCarrier.ConnectAsync(server, psk, new FakeTcpDatagramCarrierOptions
        {
            DialTimeout = dialBudget,
            UsesCap312 = true,
            Connection = new DatagramTcpConnectionOptions { TimeProvider = options.TimeProvider },
        }, ct).ConfigureAwait(false);
    }

    private static async ValueTask<RelayStreamClient> ConnectPlainAutoAsync(IPEndPoint server, ReadOnlyMemory<byte> psk,
        RelayStreamClientOptions options, TransportOptions transportOptions, TimeSpan connectTimeout, CancellationToken ct)
    {
        TimeSpan udpBudget = options.UdpFallbackDelay < connectTimeout ? options.UdpFallbackDelay : connectTimeout;
        var udpTransport = new UdpTransportClient(server, transportOptions);
        var udpClient = new RelayStreamClient(udpTransport, CreateStreamToken(), server, options.TimeProvider, options, psk);
        Exception? udpFailure = null;
        using (var attempt = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            attempt.CancelAfter(udpBudget);
            try { await udpClient.StartAsync(attempt.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                udpFailure = new TimeoutException($"UDP carrier did not establish within {udpBudget}.");
            }
            catch (Exception ex) when (!(ex is OperationCanceledException && ct.IsCancellationRequested))
            {
                udpFailure = ex;
            }
        }
        if (udpFailure is null)
        {
            try { await udpClient.AttachAdditionalPathsAsync(server, psk, null, options, transportOptions, ct).ConfigureAwait(false); }
            catch
            {
                await udpClient.DisposeAsync().ConfigureAwait(false);
                throw;
            }
            udpClient.StartAutoFakeAttach(server, psk, options, connectTimeout);
            return udpClient;
        }
        await udpClient.DisposeAsync().ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();

        FakeTcpDatagramCarrier? fake;
        try { fake = await DialFakeTcpAsync(server, psk, options, connectTimeout, ct).ConfigureAwait(false); }
        catch (Exception ex) when (!(ex is OperationCanceledException && ct.IsCancellationRequested))
        {
            throw new TimeoutException($"automatic carrier selection could not establish UDP ({udpFailure.Message}) or fake-TCP ({ex.Message})", new AggregateException(udpFailure, ex));
        }
        UdpTransportClient fakeTransport;
        try { fakeTransport = new UdpTransportClient(fake, server, transportOptions, TransportCarrierKind.FakeTcp); }
        catch
        {
            await fake.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        var fakeClient = new RelayStreamClient(fakeTransport, CreateStreamToken(), server, options.TimeProvider, options, psk);
        bool success = false;
        try
        {
            await fakeClient.StartAsync(ct).ConfigureAwait(false);
            await fakeClient.AttachAdditionalPathsAsync(server, psk, null, options, transportOptions, ct).ConfigureAwait(false);
            if (!await fakeClient.EnableAutoFromFakePrimaryAsync(null, ct).ConfigureAwait(false))
                throw new InvalidOperationException("fake-TCP fallback session could not enable measured UDP takeover.");
            success = true;
            return fakeClient;
        }
        finally
        {
            if (!success) await fakeClient.DisposeAsync().ConfigureAwait(false);
        }
    }

    private void StartAutoFakeAttach(IPEndPoint server, ReadOnlyMemory<byte> psk, RelayStreamClientOptions options, TimeSpan connectTimeout)
    {
        CancellationToken ct = _tickCancellation.Token;
        Task task = AttachAutoFakeCoreAsync(server, psk, options, connectTimeout, ct);
        lock (_stateGate) _autoAttachTask = task;
    }

    private async Task AttachAutoFakeCoreAsync(IPEndPoint server, ReadOnlyMemory<byte> psk, RelayStreamClientOptions options,
        TimeSpan connectTimeout, CancellationToken ct)
    {
        try
        {
            FakeTcpDatagramCarrier carrier = await DialFakeTcpAsync(server, psk, options, connectTimeout, ct).ConfigureAwait(false);
            await AttachAutoFakeCarrierAsync(carrier, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch { }
    }

    /// <summary>Adds an open fake-TCP carrier after UDP is established and starts the Transport judge. The helper always owns and disposes the carrier on failure.</summary>
    internal async Task<bool> AttachAutoFakeCarrierAsync(ITransportDatagramCarrier carrier, CancellationToken ct)
    {
        bool success = false;
        try
        {
            byte path = await _transport.AddCarrierAsync(carrier, TransportCarrierKind.FakeTcp, ct).ConfigureAwait(false);
            if (ct.IsCancellationRequested) return false;
            _transport.EnableCarrierAutoSelection(0, path, startsOnFakeTcp: false);
            _autoStartedOnFakeTcp = false;
            success = true;
            return true;
        }
        finally
        {
            if (!success)
            {
                try { await carrier.DisposeAsync().ConfigureAwait(false); } catch { }
            }
        }
    }

    /// <summary>After a fake-TCP primary session, adds (or reuses) a UDP path and enables measured takeover. With null, a new UDP path is added through Transport.</summary>
    internal async Task<bool> EnableAutoFromFakePrimaryAsync(ITransportDatagramCarrier? udpRecovery, CancellationToken ct)
    {
        bool success = false;
        try
        {
            byte udpPath = 0;
            if (udpRecovery is not null)
                udpPath = await _transport.AddCarrierAsync(udpRecovery, TransportCarrierKind.Udp, ct).ConfigureAwait(false);
            else
            {
                foreach (byte path in _transport.GetActivePaths())
                    if (path != 0 && _transport.GetCarrierKind(path) == TransportCarrierKind.Udp) { udpPath = path; break; }
                if (udpPath == 0) udpPath = await _transport.AddUdpPathAsync(ct).ConfigureAwait(false);
            }
            if (ct.IsCancellationRequested) return false;
            _transport.EnableCarrierAutoSelection(udpPath, 0, startsOnFakeTcp: true);
            _autoStartedOnFakeTcp = true;
            success = true;
            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { return false; }
        catch { return false; }
        finally
        {
            if (!success && udpRecovery is not null)
            {
                try { await udpRecovery.DisposeAsync().ConfigureAwait(false); } catch { }
            }
        }
    }

    internal async Task StartAsync(CancellationToken ct)
    {
        await _transport.StartAsync(ct).ConfigureAwait(false);
        ulong negotiated = _transport.NegotiatedCapabilities;
        bool requireStreams = _options?.RequireStreamLane ?? true;
        ulong required = ProtocolV2.CapPq | ProtocolV2.Cap312 |
            (requireStreams ? ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap310 : 0UL);
        if ((negotiated & required) != required)
        {
            string missing = (negotiated & ProtocolV2.Cap312) == 0 ? "Cap312 short wire capability"
                : (negotiated & ProtocolV2.CapPq) == 0 ? "CapPq post-quantum capability"
                : (negotiated & ProtocolV2.CapStream) == 0 ? "CapStream upstream stream capability"
                : (negotiated & ProtocolV2.CapDatagram) == 0 ? "CapDatagram UDP stream capability"
                : "Cap310 stream loss-recovery capability";
            throw new InvalidOperationException($"relay did not negotiate the {missing} (negotiated=0x{negotiated:x})");
        }
        NegotiatedCapabilities = _lookNegotiatedCapabilities != 0 ? _lookNegotiatedCapabilities : negotiated;
        SessionId = _transport.SessionId;
        RefreshOwnHop();
        _lastActivityTimestamp = _timeProvider.GetTimestamp();
        lock (_stateGate)
        {
            _tickTask = Task.Run(TickLoopAsync);
            _ = ObserveTransportAsync();
        }
    }

    private async Task AttachAdditionalPathsAsync(IPEndPoint server, ReadOnlyMemory<byte> psk, ObfsCodec? obfs,
        RelayStreamClientOptions options, TransportOptions transportOptions, CancellationToken ct)
    {
        if (options.Paths <= 1) return;
        var attachments = new List<(byte Path, ITransportDatagramCarrier Carrier, TransportCarrierKind Kind)>(options.Paths - 1);
        try
        {
            for (byte path = 1; path < options.Paths; path++)
            {
                ct.ThrowIfCancellationRequested();
                if (options.LookName is not null)
                {
                    if (options.Carrier == CarrierSelectionMode.FakeTcp)
                    {
                        TlsRecordDatagramCarrier tlsCarrier = await TlsLookClientConnector.ConnectPathAsync(
                            server, psk, transportOptions, LookOfferedCapabilities(options), options.LookName, SessionId, path,
                            options.TimeProvider, options.HandshakeTimeout, ct).ConfigureAwait(false);
                        attachments.Add((path, tlsCarrier, TransportCarrierKind.FakeTcp));
                        continue;
                    }
                    // With CapBack negotiated, further Look paths are Back flows (flow-specific
                    // connection ids), matching the Look path-join model upstream clients follow.
                    LookDatagramCarrier carrier = await (SupportsCapBack
                        ? QuicLookClientConnector.ConnectBackAsync(server, psk, LookOfferedCapabilities(options), options.LookName, SessionId, path, options.TimeProvider, options.HandshakeTimeout, ct)
                        : QuicLookClientConnector.ConnectPathAsync(server, psk, LookOfferedCapabilities(options), options.LookName, SessionId, path, options.TimeProvider, options.HandshakeTimeout, ct)).ConfigureAwait(false);
                    attachments.Add((path, carrier, TransportCarrierKind.Udp));
                }
                else if (obfs is not null)
                {
                    var socket = new RelayUdpSocketCarrier("udp-obfs", server.Address.AddressFamily, server);
                    attachments.Add((path, new ObfsDatagramCarrier(socket, obfs), TransportCarrierKind.Udp));
                }
                else
                {
                    attachments.Add((path, _transport.CreateUdpPathCarrier(), TransportCarrierKind.Udp));
                }
            }
            // Enable every joined path together. Enabling them one at a time let the transport's
            // 10 ms tick probe path 1 before path 2 was attached, so the peer learned and measured
            // the extra paths separately instead of as one multipath join.
            await _transport.AttachCarriersAsync(attachments, ct).ConfigureAwait(false);
            attachments.Clear();
        }
        finally
        {
            foreach (var attachment in attachments)
                await attachment.Carrier.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static uint CreateStreamToken()
    {
        Span<byte> bytes = stackalloc byte[4];
        RandomNumberGenerator.Fill(bytes);
        uint token = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(bytes);
        token |= 0x80000000u;
        if ((byte)token == 0) token = (token & 0xffffff00u) | 1u;
        return token;
    }

    private void RegisterApplication()
    {
        lock (_stateGate)
        {
            _activeApplications++;
            _lastActivityTimestamp = _timeProvider.GetTimestamp();
        }
    }

    private void OnApplicationActivity()
    {
        long now = _timeProvider.GetTimestamp();
        lock (_stateGate) _lastActivityTimestamp = now;
    }

    private void OnApplicationClosed()
    {
        long now = _timeProvider.GetTimestamp();
        lock (_stateGate)
        {
            _activeApplications--;
            _lastActivityTimestamp = now;
        }
    }

    private bool IsRestDue(long now)
    {
        if (_options is null || _activeApplications != 0) return false;
        return _timeProvider.GetElapsedTime(_lastActivityTimestamp, now) >= _options.LookRestDelay;
    }

    private async Task TryRestAsync()
    {
        if (!_lookRests || !_transport.IsEstablished) return;
        lock (_stateGate) if (!IsRestDue(_timeProvider.GetTimestamp())) return;
        if (!_restGate.Wait(0)) return;
        try
        {
            lock (_stateGate) if (!IsRestDue(_timeProvider.GetTimestamp()) || !_transport.IsEstablished) return;
            await _transport.SuspendAsync(_options!.LookRestRetention, _tickCancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_tickCancellation.IsCancellationRequested) { }
        catch (InvalidOperationException) when (!_transport.IsEstablished && !_transport.IsResting) { }
        finally { _restGate.Release(); }
    }

    private async Task EnsureAwakeCoreLockedAsync(CancellationToken ct)
    {
        if (_transport.RestStatus.State == TransportRestState.Expired)
            throw new IOException($"relay look session {SessionId:x8} expired while resting.");
        if (_transport.IsResting)
        {
            try { await ResumeLookSessionLockedAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is not IOException)
            {
                throw new IOException($"relay look session {SessionId:x8} could not come back: {ex.Message}", ex);
            }
        }
        ThrowIfUnavailable();
        if (!_transport.IsEstablished)
            throw new IOException($"relay look session {SessionId:x8} is not established after resume.");
        OnApplicationActivity();
    }

    /// <summary>Runs fresh authenticated Back look flows on newly bound carriers and rebinds them to the preserved Transport session.</summary>
    private async Task ResumeLookSessionLockedAsync(CancellationToken ct)
    {
        if (_options is not { LookName: { } serverName } options || _psk is null)
            throw new InvalidOperationException("this relay session has no rest-resumable look configuration");
        ulong lookCapabilities = LookOfferedCapabilities(options);
        bool fakeTcp = options.Carrier == CarrierSelectionMode.FakeTcp;
        TransportCarrierKind kind = fakeTcp ? TransportCarrierKind.FakeTcp : TransportCarrierKind.Udp;
        if (fakeTcp)
        {
            TlsRecordDatagramCarrier primary = await TlsLookClientConnector.ResumePathAsync(_remoteEndPoint, _psk,
                CreateResumeTransportOptions(), lookCapabilities, serverName, SessionId, 0, _timeProvider,
                options.HandshakeTimeout, ct).ConfigureAwait(false);
            try { await _transport.ResumeCarrierAsync(0, primary, kind, ct).ConfigureAwait(false); }
            catch { await primary.DisposeAsync().ConfigureAwait(false); throw; }
            for (byte path = 1; path < options.Paths; path++)
            {
                try
                {
                    TlsRecordDatagramCarrier carrier = await TlsLookClientConnector.ResumePathAsync(_remoteEndPoint, _psk,
                        CreateResumeTransportOptions(), lookCapabilities, serverName, SessionId, path, _timeProvider,
                        options.HandshakeTimeout, ct).ConfigureAwait(false);
                    try { await _transport.AttachCarrierAsync(path, carrier, kind, ct).ConfigureAwait(false); }
                    catch { await carrier.DisposeAsync().ConfigureAwait(false); if (ct.IsCancellationRequested) throw; }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch { }
            }
            return;
        }
        LookDatagramCarrier quicPrimary = await QuicLookClientConnector.ConnectBackAsync(_remoteEndPoint, _psk,
            lookCapabilities, serverName, SessionId, 0, _timeProvider, options.HandshakeTimeout, ct).ConfigureAwait(false);
        try { await _transport.ResumeCarrierAsync(0, quicPrimary, kind, ct).ConfigureAwait(false); }
        catch { await quicPrimary.DisposeAsync().ConfigureAwait(false); throw; }
        for (byte path = 1; path < options.Paths; path++)
        {
            try
            {
                LookDatagramCarrier carrier = await QuicLookClientConnector.ConnectBackAsync(_remoteEndPoint, _psk,
                    lookCapabilities, serverName, SessionId, path, _timeProvider, options.HandshakeTimeout, ct).ConfigureAwait(false);
                try { await _transport.AttachCarrierAsync(path, carrier, kind, ct).ConfigureAwait(false); }
                catch { await carrier.DisposeAsync().ConfigureAwait(false); if (ct.IsCancellationRequested) throw; }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { }
        }
    }

    private TransportOptions CreateResumeTransportOptions() => new()
    {
        Psk = _psk!.ToArray(),
        StreamLaneEnabled = true,
        StreamDatagramEnabled = true,
        StreamCap310Enabled = true,
        CapHopsEnabled = _options?.EnableHopMetrics == true,
        FecEnabled = false,
        ReorderEnabled = true,
        CongestionControlEnabled = _options?.CongestionControlEnabled == true,
    };

    private IReadOnlyList<StreamPathEndpoint> GetStreamPaths()
    {
        IReadOnlyList<byte> ids = _transport.GetActivePaths();
        if (ids.Count == 0) return Array.Empty<StreamPathEndpoint>();
        var result = new StreamPathEndpoint[ids.Count];
        for (int i = 0; i < ids.Count; i++)
        {
            byte path = ids[i];
            result[i] = new StreamPathEndpoint(path, packet => SendStreamPacket(packet, path));
        }
        return result;
    }

    private void SendStreamPacket(ReadOnlyMemory<byte> packet, byte path)
    {
        try
        {
            Task pending = _transport.SendStreamPacketAsync(_streamToken, packet, path);
            if (!pending.IsCompletedSuccessfully) _ = ObserveSendAsync(pending, path);
        }
        catch (Exception ex)
        {
            OnStreamSendFailure(ex, path);
        }
    }

    private void SendPacketDatagram(ulong streamId, ReadOnlyMemory<byte> datagram)
    {
        IReadOnlyList<byte> active = _transport.GetActivePaths();
        byte path = active.Count > 0 ? active[0] : (byte)0;
        try
        {
            byte[] framed = StreamDatagramCodec.Build(_streamToken, streamId, datagram.Span);
            bool noFragment = !datagram.IsEmpty && (datagram.Span[0] & 0x40) != 0;
            Task pending = noFragment
                ? _transport.TrySendPayloadAsync(framed, path, noFragment: true)
                : _transport.SendPayloadAsync(framed, path);
            if (!pending.IsCompletedSuccessfully) _ = ObserveSendAsync(pending, path);
        }
        catch (Exception ex) { OnStreamSendFailure(ex, path); }
    }

    private void OnTransportPayload(TransportPayload payload)
    {
        if (!_transport.SupportsCapDatagramPacket) return;
        if (!StreamDatagramCodec.TryParse(payload.Payload, out StreamPacketDatagram datagram) || datagram.Token != _streamToken) return;
        try { _streams.ReceiveDatagram(datagram.StreamId, datagram.Datagram); }
        catch (Exception ex) { SignalFault(ex); }
    }

    private async Task ObserveSendAsync(Task pending, byte path)
    {
        try { await pending.ConfigureAwait(false); }
        catch (Exception ex) { OnStreamSendFailure(ex, path); }
    }

    private void OnStreamSendFailure(Exception exception, byte path)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        bool stalePath = exception is InvalidOperationException or ArgumentException && _transport.IsEstablished && !_transport.GetActivePaths().Contains(path);
        if (stalePath) return;
        SignalFault(exception);
    }

    private void OnStreamPacketReceived(TransportStreamPacket packet)
    {
        if (packet.Token != _streamToken) return;
        try { _streams.ReceivePacket(packet.PathId, packet.Payload); }
        catch (Exception ex) { SignalFault(ex); }
    }

    private void OnFieldsReceived(TransportFields packet)
    {
        if (!SupportsCapHops) return;
        bool updated = false;
        foreach (TransportField field in packet.Fields)
        {
            if (field.Tag != RelayHopFields.Hops) continue;
            _hopTracker.ReplacePeerReply(field.Value);
            updated = true;
        }
        if (updated) _hopQuery?.TrySetResult(_hopTracker.Snapshot());
    }

    private void RefreshOwnHop()
    {
        if (Volatile.Read(ref _disposed) != 0 || !_transport.IsEstablished) return;
        _hopTracker.SetOwn(_hopSampler.Sample(_transport.PathStatistics, _timeProvider.GetUtcNow().UtcDateTime));
    }

    /// <summary>Asks a CapHops relay for its relative hop picture. The reply arrives asynchronously and updates HopStatuses.</summary>
    public async ValueTask RequestHopsAsync(CancellationToken ct = default)
    {
        if (!SupportsCapHops || !_transport.IsEstablished || _transport.IsResting) return;
        await _transport.SendFieldsAsync(RelayHopFields.RequestTransportFields(), 0, ct).ConfigureAwait(false);
    }

    /// <summary>Asks for a fresh hop picture and waits for the peer's authenticated Hops reply, or returns local state for a peer without CapHops.</summary>
    public async ValueTask<IReadOnlyList<HopStatus>> QueryHopsAsync(CancellationToken ct)
    {
        if (!SupportsCapHops || !_transport.IsEstablished || _transport.IsResting) return HopStatuses;
        await _hopQueryGate.WaitAsync(ct).ConfigureAwait(false);
        var waiter = new TaskCompletionSource<IReadOnlyList<HopStatus>>(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            _hopQuery = waiter;
            await _transport.SendFieldsAsync(RelayHopFields.RequestTransportFields(), 0, ct).ConfigureAwait(false);
            return await waiter.Task.WaitAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            if (ReferenceEquals(_hopQuery, waiter)) _hopQuery = null;
            _hopQueryGate.Release();
        }
    }

    private void AskHops()
    {
        if (!SupportsCapHops || !_transport.IsEstablished || _transport.IsResting) return;
        try
        {
            Task send = _transport.SendFieldsAsync(RelayHopFields.RequestTransportFields(), 0, _tickCancellation.Token);
            if (!send.IsCompletedSuccessfully) _ = ObserveHopsSendAsync(send);
        }
        catch { }
    }

    private async Task ObserveHopsSendAsync(Task send)
    {
        try { await send.ConfigureAwait(false); } catch { }
    }

    private void OnPathClosed(byte path, Exception? error)
    {
        if (error is null || Volatile.Read(ref _disposed) != 0) return;
        if (_transport.IsEstablished && _transport.GetActivePaths().Contains(path)) return;
        if (_transport.GetActivePaths().Count == 0) SignalFault(new IOException($"latest relay path {path} closed: {error.Message}", error));
    }

    private async Task TickLoopAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(5));
        try
        {
            while (await timer.WaitForNextTickAsync(_tickCancellation.Token).ConfigureAwait(false))
            {
                if (_transport.RestStatus.State == TransportRestState.Expired)
                    throw new TimeoutException($"relay look session {SessionId:x8} expired while resting.");
                if (_transport.IsResting) continue;
                if (!_transport.IsEstablished) break;
                RefreshOwnHop();
                _streams.Tick();
                await TryRestAsync().ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (_tickCancellation.IsCancellationRequested) { }
        catch (Exception ex) when (Volatile.Read(ref _disposed) == 0) { SignalFault(ex); }
    }

    private async Task ObserveTransportAsync()
    {
        Exception? failure = null;
        try { await _transport.Completion.ConfigureAwait(false); }
        catch (Exception ex) { failure = ex; }
        if (Volatile.Read(ref _disposed) != 0) return;
        failure ??= new IOException("latest relay transport ended unexpectedly");
        SignalFault(failure);
    }

    private void SignalFault(Exception exception)
    {
        lock (_stateGate)
        {
            if (Volatile.Read(ref _disposed) != 0 || _fault is not null || _completion.Task.IsCompleted) return;
            _fault = exception;
        }
        try { _streams.Close(); } catch { }
        CompleteTerminal(exception);
        _ = Task.Run(async () =>
        {
            try { await _transport.DisposeAsync().ConfigureAwait(false); } catch { }
        });
    }

    private void CompleteTerminal(Exception? exception)
    {
        if (Interlocked.Exchange(ref _terminal, 1) != 0) return;
        if (exception is null) _completion.TrySetResult();
        else _completion.TrySetException(exception);
        try { Faulted?.Invoke(exception); } catch { }
    }

    private void ThrowIfUnavailable()
    {
        ObjectDisposedException? disposed = null;
        InvalidOperationException? unavailable = null;
        lock (_stateGate)
        {
            if (Volatile.Read(ref _disposed) != 0) disposed = new ObjectDisposedException(nameof(RelayStreamClient));
            else if (_fault is { } fault) unavailable = new InvalidOperationException($"The relay stream client is faulted: {fault.Message}", fault);
            else if (_completion.Task.IsCompleted) unavailable = new InvalidOperationException("The relay stream client is no longer running.");
        }
        if (disposed is not null) throw disposed;
        if (unavailable is not null) throw unavailable;
    }

    private Exception CreateUnavailableException(Exception original)
    {
        lock (_stateGate)
        {
            if (Volatile.Read(ref _disposed) != 0) return new ObjectDisposedException(nameof(RelayStreamClient));
            if (_fault is { } fault) return new InvalidOperationException($"The relay stream client is faulted: {fault.Message}", fault);
            return new InvalidOperationException("The relay stream client is no longer running.", original);
        }
    }

    /// <summary>Opens one reliable upstream TCP-target stream. The caller owns and disposes the returned stream.</summary>
    public async ValueTask<Stream> OpenStreamAsync(string host, int port, CancellationToken ct = default)
    {
        ValidateTarget(host, port);
        ThrowIfUnavailable();
        ct.ThrowIfCancellationRequested();
        await _restGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await EnsureAwakeCoreLockedAsync(ct).ConfigureAwait(false);
            if (!SupportsCapStream)
                throw new InvalidOperationException($"relay did not negotiate the CapStream upstream stream capability (negotiated=0x{NegotiatedCapabilities:x})");
            try
            {
                StreamChannel channel = _streams.Open(FormatUpstreamAddress(host, port));
                var tracked = new RelayTrackedStream(new StreamChannelStream(channel), OnApplicationActivity, OnApplicationClosed);
                RegisterApplication();
                return tracked;
            }
            catch (Exception ex) when (ex is not OperationCanceledException && !IsAlive)
            {
                throw CreateUnavailableException(ex);
            }
        }
        finally { _restGate.Release(); }
    }

    /// <summary>The private TSMS/1 mux is retired; reliable relay streams always use OpenStreamAsync.</summary>
    public ValueTask<MuxStream> OpenTcpAsync(string host, int port, CancellationToken ct = default) =>
        throw new NotSupportedException("TSMS/1 is retired; use OpenStreamAsync for latest upstream relay streams.");

    /// <summary>The private Layer 3 TSMS/1 control stream is retired; use the latest raw-IP transport instead.</summary>
    public ValueTask<MuxStream> OpenL3VpnAsync(CancellationToken ct = default) =>
        throw new NotSupportedException("Private Layer 3 relay streams are retired; use the latest raw-IP transport instead.");

    /// <summary>The private Layer 3 raw-IP rail is retired; use the latest raw-IP transport instead.</summary>
    public ValueTask<bool> SendRawIpAsync(ReadOnlyMemory<byte> packet, CancellationToken ct = default) =>
        throw new NotSupportedException("Private Layer 3 relay datagrams are retired; use the latest raw-IP transport instead.");

    /// <summary>The private Layer 3 raw-IP rail is retired; use the latest raw-IP transport instead.</summary>
    public ValueTask<byte[]?> ReceiveRawIpAsync(CancellationToken ct = default) =>
        throw new NotSupportedException("Private Layer 3 relay datagrams are retired; use the latest raw-IP transport instead.");

    /// <summary>Opens one UDP target as an upstream datagram-only stream prefixed with udp:.</summary>
    public async ValueTask<RelayUdpFlow> OpenUdpAsync(string host, int port, CancellationToken ct = default)
    {
        ValidateTarget(host, port);
        ThrowIfUnavailable();
        ct.ThrowIfCancellationRequested();
        await _restGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await EnsureAwakeCoreLockedAsync(ct).ConfigureAwait(false);
            if (!SupportsCapDatagram)
                throw new InvalidOperationException($"relay did not negotiate the CapDatagram UDP stream capability (negotiated=0x{NegotiatedCapabilities:x}, required=0x{ProtocolV2.CapDatagram:x})");
            try
            {
                StreamChannel channel = _streams.Open("udp:" + FormatUpstreamAddress(host, port));
                RegisterApplication();
                try
                {
                    return new RelayUdpFlow(channel, host, port, _streams.MaxDatagramSize, _timeProvider,
                        OnApplicationActivity, OnApplicationClosed);
                }
                catch
                {
                    OnApplicationClosed();
                    throw;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException && !IsAlive)
            {
                throw CreateUnavailableException(ex);
            }
        }
        finally { _restGate.Release(); }
    }

    /// <summary>Closes this client's streams and transport. Idempotent and safe to call concurrently.</summary>
    public ValueTask DisposeAsync()
    {
        lock (_disposeGate)
        {
            if (_disposeTask is null)
            {
                Volatile.Write(ref _disposed, 1);
                _disposeTask = Task.Run(DisposeCoreAsync);
            }
            return new ValueTask(_disposeTask);
        }
    }

    private async Task DisposeCoreAsync()
    {
        _tickCancellation.Cancel();
        Task? autoAttach;
        lock (_stateGate) autoAttach = _autoAttachTask;
        if (autoAttach is not null)
        {
            try { await autoAttach.ConfigureAwait(false); } catch { }
        }
        try { _streams.Close(); } catch { }
        try { await _transport.DisposeAsync().ConfigureAwait(false); } catch { }
        try { await _transport.Completion.ConfigureAwait(false); } catch { }
        if (_carriedTransport is not null)
        {
            try { await _carriedTransport.DisposeAsync().ConfigureAwait(false); } catch { }
        }
        Task? ticks = _tickTask;
        if (ticks is not null) { try { await ticks.ConfigureAwait(false); } catch { } }
        if (_psk is not null) CryptographicOperations.ZeroMemory(_psk);
        _tickCancellation.Dispose();
        CompleteTerminal(null);
    }

    private static string FormatUpstreamAddress(string host, int port)
    {
        if (host.StartsWith('[') && host.EndsWith(']')) return host + ":" + port;
        if (host.Contains(':')) return "[" + host + "]:" + port;
        return host + ":" + port;
    }

    private static void ValidateTarget(string? host, int port)
    {
        ArgumentNullException.ThrowIfNull(host);
        bool valid = host.Length is > 0 and <= 255;
        if (valid)
        {
            foreach (char c in host)
                if (char.IsControl(c) || char.IsWhiteSpace(c)) { valid = false; break; }
        }
        if (valid)
        {
            try
            {
                int count = new System.Text.UTF8Encoding(false, true).GetByteCount(host);
                valid = count is > 0 and <= 255;
            }
            catch (System.Text.EncoderFallbackException) { valid = false; }
        }
        if (!valid) throw new ArgumentException("Host must be 1..255 UTF-8 bytes of valid text without control or whitespace characters.", nameof(host));
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port), port, "Port must be between 1 and 65535.");
    }

    private static void ValidateOptions(RelayStreamClientOptions options)
    {
        if (options.TimeProvider is null) throw new ArgumentException("TimeProvider must not be null.", nameof(options));
        if (options.HandshakeInitialTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "HandshakeInitialTimeout must be positive.");
        if (options.HandshakeMaxTimeout < options.HandshakeInitialTimeout) throw new ArgumentOutOfRangeException(nameof(options), "HandshakeMaxTimeout must be at least HandshakeInitialTimeout.");
        if (options.HandshakeTimeout != Timeout.InfiniteTimeSpan && options.HandshakeTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "HandshakeTimeout must be positive or Timeout.InfiniteTimeSpan.");
        if (options.Carrier is not (CarrierSelectionMode.Auto or CarrierSelectionMode.Udp or CarrierSelectionMode.FakeTcp))
            throw new ArgumentOutOfRangeException(nameof(options), "Carrier must be auto, udp, or fake-tcp.");
        if (options.UdpFallbackDelay <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "UdpFallbackDelay must be positive.");
        if (options.FakeTcpConnectTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "FakeTcpConnectTimeout must be positive.");
        if (options.PostQuantum is not (PostQuantumPolicy.Disabled or PostQuantumPolicy.Opportunistic or PostQuantumPolicy.Required))
            throw new ArgumentOutOfRangeException(nameof(options), "PostQuantum must be off, auto, or require.");
        if (options.LookName is not null && !QuicLookClientConnector.IsValidServerName(options.LookName))
            throw new ArgumentException("LookName must be a valid DNS host name.", nameof(options));
        if (options.Paths is < 1 or > 16)
            throw new ArgumentOutOfRangeException(nameof(options), "Paths must be between 1 and 16.");
        if (options.StreamReceiveWindowBytes is < 1 or > 1024L * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(options), "StreamReceiveWindowBytes must be in 1..1073741824.");
        if (options.ConnectionReceiveWindowBytes is < 1 or > 1024L * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(options), "ConnectionReceiveWindowBytes must be in 1..1073741824.");
        if (options.LookRestDelay <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "LookRestDelay must be positive.");
        if (options.LookRestRetention < TimeSpan.FromSeconds(1) || options.LookRestRetention > TimeSpan.FromDays(7))
            throw new ArgumentOutOfRangeException(nameof(options), "LookRestRetention must be between one second and seven days.");
        options.UdpOptions?.Validate();
        options.L3Datagrams?.Validate();
    }
}
