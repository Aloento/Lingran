using System.Net;
using System.Security.Cryptography.X509Certificates;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.StreamCore.Client;

/// <summary>Explicit options for the raw-packet FastTCP StreamCore exit carrier.</summary>
public sealed class FastTcpRawExitOptions
{
    /// <summary>Configured node id this exit belongs to.</summary>
    public string NodeId { get; init; } = string.Empty;

    /// <summary>Explicit TLS server name / SNI validated against the StreamCore certificate.</summary>
    public string ServerName { get; init; } = string.Empty;

    /// <summary>Explicit trust roots used to validate the StreamCore TLS 1.3 certificate.</summary>
    public IReadOnlyList<X509Certificate2> TrustRoots { get; init; } = [];

    /// <summary>Bearer credential for TS1Q admission. Ignored when ClientHost FastTcpBootstrap is retained; needed only for direct standalone use without bootstrap.</summary>
    public string? BearerToken { get; init; }

    /// <summary>Raw packet device selection (Linux TUN or operator-supplied WinDivert).</summary>
    public FastTcpRawDeviceOptions Device { get; init; } = new();

    /// <summary>StreamCore TLS backend; <see cref="StreamCoreTlsBackend.Auto"/> uses the native TLS 1.3 stack when available.</summary>
    public StreamCoreTlsBackend TlsBackend { get; init; } = StreamCoreTlsBackend.Auto;

    /// <summary>Time source used for appearance handshake timing and certificate/credential checks.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>TLS 1.3 handshake timeout per flow.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>TS1Q admission timeout per flow.</summary>
    public TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>Optional StreamCore protocol config factory receiving the MTU-geometry symbol budget.</summary>
    public Func<int, ProtocolConfig>? ProtocolConfigFactory { get; init; }

    /// <summary>Explicit opt-in protocol tuning profile. Ignored only when no factory is supplied; a non-default profile and a custom factory are mutually exclusive.</summary>
    public FastTcpRawProtocolProfile ProtocolProfile { get; init; } = FastTcpRawProtocolProfile.Default;

    internal void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(NodeId);
        ArgumentException.ThrowIfNullOrWhiteSpace(ServerName);
        ArgumentNullException.ThrowIfNull(TrustRoots);
        if (TrustRoots.Count == 0) throw new ArgumentException("At least one explicit TLS trust root is required.", nameof(TrustRoots));
        ArgumentNullException.ThrowIfNull(Device);
        ArgumentNullException.ThrowIfNull(TimeProvider);
        if (HandshakeTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(HandshakeTimeout));
        if (AdmissionTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(AdmissionTimeout));
        if (!Enum.IsDefined(ProtocolProfile)) throw new ArgumentOutOfRangeException(nameof(ProtocolProfile));
        if (ProtocolProfile != FastTcpRawProtocolProfile.Default && ProtocolConfigFactory is not null)
            throw new ArgumentException("A non-default ProtocolProfile cannot be combined with ProtocolConfigFactory; the factory must supply complete tuning.", nameof(ProtocolConfigFactory));
    }
}

/// <summary>
/// Raw-packet FastTCP carrier for one configured node: opens an explicit TUN/WinDivert device, performs
/// the OS-shaped appearance TCP handshake plus record-look framing, then TLS 1.3 + TS1Q + TcpExit open
/// header per proxied TCP flow. The bootstrap token is placed only inside the first appearance payload;
/// when ClientHost supplied FastTcpBootstrap options, each flow fetches a fresh one-time token first.
/// </summary>
public sealed class FastTcpRawExitSession : IClientHostDirectTcpExit, IClientHostDirectExitEndpoint, IClientHostFastTcpCarrier
{
    private readonly string _nodeId;
    private readonly FastTcpRawExitOptions _options;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationToken _lifetimeToken;
    private FastTcpAppearanceClientOptions? _appearance;
    private ClientHostFastTcpBootstrapOptions? _bootstrapOptions;
    private string? _initialBootstrapToken;
    private readonly object _initialTokenGate = new();
    private IFastTcpPacketDevice? _device;
    private FastTcpRawCarrier? _carrier;
    private IPEndPoint? _connectedRemoteEndPoint;
    private int _state = (int)ClientRuntimeState.Idle;
    private int _started;
    private int _disposed;
    private int _closing;

    /// <summary>Creates a raw FastTCP exit for one configured node; no device or socket is opened until StartAsync.</summary>
    public FastTcpRawExitSession(string nodeId, FastTcpRawExitOptions options)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nodeId);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (!string.Equals(nodeId, options.NodeId, StringComparison.Ordinal))
            throw new ArgumentException("The raw FastTCP exit options belong to a different node.", nameof(options));
        _nodeId = nodeId;
        _options = options;
        _lifetimeToken = _lifetimeCts.Token;
    }

    /// <inheritdoc />
    public string NodeId => _nodeId;

    /// <inheritdoc />
    public IPEndPoint? ConnectedRemoteEndPoint => Volatile.Read(ref _connectedRemoteEndPoint);

    /// <inheritdoc />
    public ClientCarrierKind CarrierKind => ClientCarrierKind.FastTcpRaw;

    /// <inheritdoc />
    public ClientRuntimeState State => (ClientRuntimeState)Volatile.Read(ref _state);

    /// <summary>Retains the ClientHost bootstrap result; later flows re-acquire fresh one-time tokens from the retained source options.</summary>
    public ValueTask ConfigureFastTcpAsync(ClientHostFastTcpBootstrapContext context, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(context);
        if (Volatile.Read(ref _started) != 0) throw new InvalidOperationException("The raw FastTCP exit has already started.");
        _appearance = context.AppearanceOptions ?? throw new ArgumentException("Appearance options are required.", nameof(context));
        _bootstrapOptions = context.BootstrapOptions;
        lock (_initialTokenGate) _initialBootstrapToken = _appearance.BootstrapToken;
        return ValueTask.CompletedTask;
    }

    /// <summary>Opens the configured raw packet device and starts its receive/send pump.</summary>
    public ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("The raw FastTCP exit can only be started once.");
        StateSet(ClientRuntimeState.Connecting);
        if (_appearance is null)
        {
            StateSet(ClientRuntimeState.Unavailable);
            return ValueTask.CompletedTask;
        }
        try
        {
            _device = _options.Device.Open();
            _carrier = new FastTcpRawCarrier(_device, _appearance);
            _device = null;
            Volatile.Write(ref _connectedRemoteEndPoint, _appearance.ServerEndPoint);
            StateSet(ClientRuntimeState.Connected);
        }
        catch (Exception exception) when (exception is FastTcpRawDeviceException or ArgumentException or InvalidOperationException)
        {
            StateSet(ClientRuntimeState.Unavailable);
        }
        return ValueTask.CompletedTask;
    }

    /// <summary>Opens one raw-packet FastTCP + TLS 1.3 + TS1Q + TcpExit flow for the requested numeric TCP destination.</summary>
    public async ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (State != ClientRuntimeState.Connected || _carrier is null || _appearance is null)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit is not connected.");
        if (_lifetimeToken.IsCancellationRequested)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit closed before the TCP flow was established.");
        using var openCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken);
        CancellationToken flowToken = openCts.Token;
        Exception? lastFailure = null;
        bool securityFailure = false;
        StreamCoreTlsFailureKind securityKind = default;
        try
        {
            FastTcpAppearanceClientOptions appearance = _appearance;
            string? bearer = _options.BearerToken;
            string? overrideToken = null;
            bool overrideBootstrapToken = false;
            if (_bootstrapOptions is { } bootstrap)
            {
                string? initialToken;
                lock (_initialTokenGate)
                {
                    initialToken = _initialBootstrapToken;
                    _initialBootstrapToken = null;
                }
                if (initialToken is not null)
                {
                    overrideToken = initialToken;
                    overrideBootstrapToken = true;
                }
                else
                {
                    ClientHostFastTcpBootstrapContext fresh = await ClientHostFastTcpBootstrap.AcquireAsync(bootstrap, flowToken).ConfigureAwait(false);
                    appearance = fresh.AppearanceOptions;
                    overrideToken = appearance.BootstrapToken;
                    overrideBootstrapToken = true;
                }
                bearer = bootstrap.BearerToken;
            }
            if (string.IsNullOrWhiteSpace(bearer))
                throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The raw FastTCP exit has no TS1Q bearer credential.");
            byte[] open;
            try { open = TcpExitProtocol.EncodeRequest(request); }
            catch (ArgumentException exception)
            {
                throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TCP destination is not a supported numeric unicast endpoint.", exception);
            }
            ProtocolConfig protocol = appearance.CreateSessionProtocolConfig(symbolBytes =>
                CreateRawProtocol(symbolBytes, appearance.MtuBytes, _options.ProtocolProfile, _options.ProtocolConfigFactory));
            StreamCoreTlsSession? session = null;
            FastTcpAppearanceSessionTransport? transport = null;
            try
            {
                transport = overrideBootstrapToken
                    ? await _carrier.ConnectWithBootstrapTokenAsync(0, overrideToken, flowToken).ConfigureAwait(false)
                    : await _carrier.ConnectAsync(0, flowToken).ConfigureAwait(false);
                var tlsOptions = new StreamCoreTlsClientOptions
                {
                    TargetHost = _options.ServerName,
                    TrustRoots = new X509Certificate2Collection(_options.TrustRoots.ToArray()),
                    BearerToken = bearer,
                    HandshakeTimeout = _options.HandshakeTimeout,
                    AdmissionTimeout = _options.AdmissionTimeout,
                    TimeProvider = _options.TimeProvider,
                    ProtocolConfig = protocol,
                    TlsBackend = _options.TlsBackend,
                };
                session = await StreamCoreTlsSecurity.CreateClientAsync(transport, tlsOptions, flowToken).ConfigureAwait(false);
                transport = null;
                if (_options.ProtocolProfile == FastTcpRawProtocolProfile.LossyWan)
                {
                    TunnelClientSession muxSession = TunnelClientSession.CreateAdmitted(
                        session, TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile());
                    session = null;
                    try
                    {
                        TunnelFlow tunnelFlow = await muxSession.OpenFlowAsync(open, flowToken).ConfigureAwait(false);
                        Volatile.Write(ref _connectedRemoteEndPoint, appearance.ServerEndPoint);
                        return new AdmittedTunnelTcpFlow(tunnelFlow, muxSession);
                    }
                    catch (TunnelOpenRejectedException rejected)
                    {
                        throw StreamCoreExitErrors.Map(rejected.Status);
                    }
                    catch
                    {
                        try { await muxSession.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                        throw;
                    }
                }
                await session.WriteAsync(open, flowToken).ConfigureAwait(false);
                await session.FlushAsync(flowToken).ConfigureAwait(false);
                byte[] response = new byte[TcpExitProtocol.ResponseLength];
                int got = 0;
                while (got < response.Length)
                {
                    int read = await session.ReadAsync(response.AsMemory(got), flowToken).ConfigureAwait(false);
                    if (read == 0) throw new IOException("The raw FastTCP exit ended the flow before confirming the TCP destination.");
                    got += read;
                }
                if (!TcpExitProtocol.TryDecodeResponse(response, out TcpExitStatus status, out _))
                    throw new IOException("The raw FastTCP exit returned a malformed TCP exit status header.");
                if (status != TcpExitStatus.Success)
                {
                    StreamCoreTlsSession failed = session;
                    session = null;
                    await DisposeQuietlyAsync(failed).ConfigureAwait(false);
                    throw StreamCoreExitErrors.Map(status);
                }
                var flow = new StreamCoreTcpFlow(session);
                session = null;
                Volatile.Write(ref _connectedRemoteEndPoint, appearance.ServerEndPoint);
                return flow;
            }
            finally
            {
                if (session is not null) await DisposeQuietlyAsync(session).ConfigureAwait(false);
                else if (transport is not null)
                {
                    try { await transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                }
            }
        }
        catch (EntryFlowDispatchException)
        {
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException) when (_lifetimeToken.IsCancellationRequested)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit closed before the TCP flow was established.");
        }
        catch (StreamCoreTlsException exception)
        {
            lastFailure = exception;
            securityFailure = StreamCoreExitSession.IsSecurityFailure(exception.Kind);
            securityKind = exception.Kind;
        }
        catch (Exception exception) when (exception is IOException or TimeoutException or System.Net.Sockets.SocketException or ArgumentException or InvalidOperationException or HttpRequestException)
        {
            lastFailure = exception;
        }
        if (securityFailure)
        {
            if (Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Faulted);
            if (securityKind == StreamCoreTlsFailureKind.AdmissionRejected)
                throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The raw FastTCP exit rejected the bearer credential.", lastFailure);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit failed TLS/ALPN/admission authentication.", lastFailure);
        }
        if (Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Unavailable);
        throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit could not establish a TCP flow.", lastFailure);
    }

    /// <inheritdoc />
    public ValueTask CloseAsync()
    {
        if (Interlocked.Exchange(ref _closing, 1) != 0) return ValueTask.CompletedTask;
        StateSet(ClientRuntimeState.Closed);
        try { _lifetimeCts.Cancel(); } catch (ObjectDisposedException) { }
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Interlocked.Exchange(ref _closing, 1);
        StateSet(ClientRuntimeState.Closed);
        try { _lifetimeCts.Cancel(); } catch (ObjectDisposedException) { }
        if (_carrier is not null) { try { await _carrier.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
        if (_device is not null) { try { await _device.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
    }

    private sealed class AdmittedTunnelTcpFlow : IEntryTcpFlow
    {
        private readonly TunnelFlow _flow;
        private readonly TunnelClientSession _session;
        private int _disposed;

        internal AdmittedTunnelTcpFlow(TunnelFlow flow, TunnelClientSession session)
        {
            _flow = flow;
            _session = session;
        }

        public ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
            => _flow.ReadAsync(destination, cancellationToken);

        public ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
            => _flow.WriteAsync(source, cancellationToken);

        public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
            => _flow.CompleteWritesAsync(cancellationToken);

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { await _flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { await _session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private static async ValueTask DisposeQuietlyAsync(StreamCoreTlsSession session)
    {
        try { await session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private void StateSet(ClientRuntimeState state)
    {
        if (Volatile.Read(ref _closing) != 0 && state is not (ClientRuntimeState.Closed or ClientRuntimeState.Faulted)) return;
        Volatile.Write(ref _state, (int)state);
    }

    /// <summary>Builds the raw FastTCP protocol config from the geometry symbol budget and the explicit profile; default preserves legacy defaults exactly.</summary>
    internal static ProtocolConfig CreateRawProtocol(int symbolBytes, int mtuBytes, FastTcpRawProtocolProfile profile,
        Func<int, ProtocolConfig>? factory = null)
    {
        if (!Enum.IsDefined(profile)) throw new ArgumentOutOfRangeException(nameof(profile));
        if (factory is not null)
        {
            if (profile != FastTcpRawProtocolProfile.Default)
                throw new ArgumentException("A non-default ProtocolProfile cannot be combined with ProtocolConfigFactory.", nameof(factory));
            return factory(symbolBytes);
        }
        if (profile == FastTcpRawProtocolProfile.Default)
            return new ProtocolConfig { K = 64, SymbolBytes = symbolBytes, MtuBytes = mtuBytes };
        if (profile != FastTcpRawProtocolProfile.LossyWan)
            throw new ArgumentOutOfRangeException(nameof(profile));
        var defaults = new ProtocolConfig();
        return new ProtocolConfig
        {
            K = 64,
            SymbolBytes = symbolBytes,
            MtuBytes = mtuBytes,
            RateControlMode = RateControlMode.Bbr,
            InitialRateMbps = 100.0,
            AdaptiveMidLossMaxBaseRows = Math.Min(20, defaults.AdaptiveMaxBaseParityRows),
            AdaptiveBlockFailureTarget = 0.02,
            AdaptiveInitialLossEstimate = 0.05,
            AdaptiveLossEwmaAlpha = 0.10,
            AdaptivePartialBlockParityScaling = true,
            AdaptiveParitySuppressCongestionExpansion = false,
            BbrStartupRateGuardMbps = 0.0,
            BbrIgnoreCongestedLossBaseline = true,
        };
    }
}
