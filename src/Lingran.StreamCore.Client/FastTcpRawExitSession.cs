using System.Net;
using System.Security.Cryptography.X509Certificates;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Datagram;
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

    /// <summary>Bearer credential for StreamCore admission. Ignored when ClientHost FastTcpBootstrap is retained; needed only for direct standalone use without bootstrap.</summary>
    public string? BearerToken { get; init; }

    /// <summary>Raw packet device selection (Linux TUN or WinDivert, bundled with Windows archives unless overridden).</summary>
    public FastTcpRawDeviceOptions Device { get; init; } = new();

    /// <summary>StreamCore TLS backend; <see cref="StreamCoreTlsBackend.Auto"/> uses the native TLS 1.3 stack when available.</summary>
    public StreamCoreTlsBackend TlsBackend { get; init; } = StreamCoreTlsBackend.Auto;

    /// <summary>Time source used for appearance handshake timing and certificate/credential checks.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>TLS 1.3 handshake timeout per direct flow or shared-session establishment.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>StreamCore admission timeout per direct flow or shared-session establishment.</summary>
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
/// Raw-packet FastTCP carrier for one configured node: opens an explicit TUN/WinDivert device once. The
/// legacy <see cref="FastTcpRawProtocolProfile.Default"/> path performs an appearance/TLS 1.3/admission/TcpExit
/// handshake per proxied TCP flow. The <see cref="FastTcpRawProtocolProfile.LossyWan"/> path establishes one
/// long-lived admitted <see cref="TunnelClientSession"/> per raw exit and multiplexes TCP flows as TunnelCore
/// logical flows over that session, rebuilding it only for a future flow after the shared session fails.
/// Bootstrap tokens are placed only inside the first appearance payload.
/// </summary>
public sealed class FastTcpRawExitSession : IClientHostDirectTcpExit, IClientHostDirectUdpExit, IClientHostDirectIcmpExit, IClientHostDirectExitEndpoint, IClientHostFastTcpCarrier
{
    private readonly string _nodeId;
    private readonly FastTcpRawExitOptions _options;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationToken _lifetimeToken;
    private FastTcpAppearanceClientOptions? _appearance;
    private ClientHostFastTcpBootstrapOptions? _bootstrapOptions;
    private string? _initialBootstrapToken;
    private readonly object _initialTokenGate = new();
    private readonly SemaphoreSlim _sessionGate = new(1, 1);
    private readonly SemaphoreSlim _datagramGate = new(1, 1);
    private TunnelClientSession? _sharedSession;
    private FastTcpDatagramClientSession? _datagramSession;
    private bool _standaloneAppearanceConnected;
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

    /// <summary>Retains the ClientHost bootstrap result; the initial token is used for the first shared session and later session rebuilds re-acquire a fresh one-time token from the retained source options.</summary>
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

    /// <summary>True when this connected raw exit can open native FastTCP UDP associations with its configured admission key.</summary>
    public bool IsUdpEnabled => IsNativeDatagramAvailable();

    /// <summary>True when this connected raw exit can open native FastTCP ICMP/ICMPv6 echo associations with its configured admission key.</summary>
    public bool IsIcmpEnabled => IsNativeDatagramAvailable();

    private bool IsNativeDatagramAvailable()
    {
        if (State != ClientRuntimeState.Connected || _carrier is null || _appearance is null) return false;
        if (Volatile.Read(ref _closing) != 0 || Volatile.Read(ref _disposed) != 0) return false;
        return FastTcpDatagramProtocol.IsAdmissionKeyUsable(_appearance.AdmissionKey);
    }

    /// <summary>Opens one UDP association carried natively by an unreliable FastTCP appearance session, never over the reliable TCP mux or a TCP stream.</summary>
    public async ValueTask<IEntryUdpFlow> OpenUdpExitAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        using var openCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken);
        CancellationToken flowToken = openCts.Token;
        try
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                FastTcpDatagramClientSession session = await EnsureDatagramSessionAsync(flowToken).ConfigureAwait(false);
                try
                {
                    FastTcpDatagramUdpFlow flow = await session.OpenUdpAsync(request, flowToken).ConfigureAwait(false);
                    Volatile.Write(ref _connectedRemoteEndPoint, _appearance!.ServerEndPoint);
                    return new AdmittedDatagramUdpFlow(flow);
                }
                catch (FastTcpDatagramOpenException exception)
                {
                    throw MapDatagramOpenFailure(exception);
                }
                catch (Exception exception) when (attempt == 0 && !session.IsAlive && IsRecoverableSharedSessionFailure(exception, cancellationToken))
                {
                    await InvalidateDatagramSessionAsync(session).ConfigureAwait(false);
                }
            }
            throw new InvalidOperationException("The native FastTCP UDP association open did not complete.");
        }
        catch (EntryFlowDispatchException) { throw; }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) when (_lifetimeToken.IsCancellationRequested)
        { throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit closed before the UDP association was established."); }
        catch (ArgumentException exception)
        { throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The UDP destination is not a supported numeric unicast endpoint.", exception); }
        catch (TimeoutException exception)
        { throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The raw FastTCP exit timed out opening the UDP association.", exception); }
        catch (Exception exception) when (exception is IOException or InvalidOperationException or ObjectDisposedException or System.Net.Sockets.SocketException)
        { throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit could not establish a UDP association.", exception); }
    }

    /// <summary>Opens one ICMP or ICMPv6 echo association carried natively by an unreliable FastTCP appearance session, never over the reliable TCP mux or a TCP stream.</summary>
    public async ValueTask<IEntryIcmpFlow> OpenIcmpExitAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        using var openCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken);
        CancellationToken flowToken = openCts.Token;
        try
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                FastTcpDatagramClientSession session = await EnsureDatagramSessionAsync(flowToken).ConfigureAwait(false);
                try
                {
                    FastTcpDatagramIcmpFlow flow = await session.OpenIcmpAsync(request, flowToken).ConfigureAwait(false);
                    Volatile.Write(ref _connectedRemoteEndPoint, _appearance!.ServerEndPoint);
                    return new AdmittedDatagramIcmpFlow(flow);
                }
                catch (FastTcpDatagramOpenException exception)
                {
                    throw MapDatagramOpenFailure(exception);
                }
                catch (Exception exception) when (attempt == 0 && !session.IsAlive && IsRecoverableSharedSessionFailure(exception, cancellationToken))
                {
                    await InvalidateDatagramSessionAsync(session).ConfigureAwait(false);
                }
            }
            throw new InvalidOperationException("The native FastTCP ICMP association open did not complete.");
        }
        catch (EntryFlowDispatchException) { throw; }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) when (_lifetimeToken.IsCancellationRequested)
        { throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit closed before the ICMP association was established."); }
        catch (ArgumentException exception)
        { throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The ICMP destination is not a supported numeric unicast endpoint.", exception); }
        catch (TimeoutException exception)
        { throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The raw FastTCP exit timed out opening the ICMP association.", exception); }
        catch (Exception exception) when (exception is IOException or InvalidOperationException or ObjectDisposedException or System.Net.Sockets.SocketException)
        { throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit could not establish an ICMP association.", exception); }
    }

    private static EntryFlowDispatchException MapDatagramOpenFailure(FastTcpDatagramOpenException exception)
    {
        EntryFlowFailure failure = exception.Status switch
        {
            FastTcpDatagramStatus.Denied => EntryFlowFailure.Denied,
            FastTcpDatagramStatus.InvalidRequest => EntryFlowFailure.InvalidTarget,
            FastTcpDatagramStatus.Timeout => EntryFlowFailure.Timeout,
            FastTcpDatagramStatus.Success => EntryFlowFailure.Failed,
            _ => EntryFlowFailure.Unavailable,
        };
        return new EntryFlowDispatchException(failure, "The raw FastTCP exit refused the native datagram association.", exception);
    }

    private async ValueTask<FastTcpDatagramClientSession> EnsureDatagramSessionAsync(CancellationToken flowToken)
    {
        await _datagramGate.WaitAsync(flowToken).ConfigureAwait(false);
        try
        {
            if (_lifetimeToken.IsCancellationRequested)
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit closed before the datagram association was established.");
            if (State != ClientRuntimeState.Connected || _carrier is null || _appearance is null)
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit is not connected.");
            FastTcpDatagramClientSession? current = Volatile.Read(ref _datagramSession);
            if (current is not null && current.IsAlive) return current;
            if (current is not null)
            {
                Volatile.Write(ref _datagramSession, null);
                await DisposeQuietlyAsync(current).ConfigureAwait(false);
            }
            FastTcpDatagramClientSession created = await CreateDatagramSessionAsync(flowToken).ConfigureAwait(false);
            if (_lifetimeToken.IsCancellationRequested)
            {
                await DisposeQuietlyAsync(created).ConfigureAwait(false);
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit closed before the datagram association was established.");
            }
            Volatile.Write(ref _datagramSession, created);
            return created;
        }
        finally
        {
            _datagramGate.Release();
        }
    }

    private async ValueTask<FastTcpDatagramClientSession> CreateDatagramSessionAsync(CancellationToken flowToken)
    {
        FastTcpAppearanceClientOptions appearance = _appearance!;
        string? bootstrapToken = null;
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
                bootstrapToken = initialToken;
                overrideBootstrapToken = true;
            }
            else
            {
                ClientHostFastTcpBootstrapContext fresh = await ClientHostFastTcpBootstrap.AcquireAsync(bootstrap, flowToken).ConfigureAwait(false);
                appearance = fresh.AppearanceOptions;
                bootstrapToken = appearance.BootstrapToken;
                overrideBootstrapToken = true;
            }
        }
        else
        {
            lock (_initialTokenGate)
            {
                if (_standaloneAppearanceConnected)
                {
                    // Never replay the one initial appearance token on a replacement session.
                    bootstrapToken = null;
                    overrideBootstrapToken = true;
                }
                _standaloneAppearanceConnected = true;
            }
        }
        if (!FastTcpDatagramProtocol.IsAdmissionKeyUsable(appearance.AdmissionKey))
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The raw FastTCP exit has no usable admission key for native datagrams.");
        FastTcpAppearanceSessionTransport? transport = null;
        try
        {
            transport = overrideBootstrapToken
                ? await _carrier!.ConnectWithBootstrapTokenAsync(0, bootstrapToken, flowToken).ConfigureAwait(false)
                : await _carrier!.ConnectAsync(0, flowToken).ConfigureAwait(false);
            var session = new FastTcpDatagramClientSession(transport, appearance.AdmissionKey!);
            transport = null;
            Volatile.Write(ref _connectedRemoteEndPoint, appearance.ServerEndPoint);
            return session;
        }
        finally
        {
            if (transport is not null)
            {
                try { await transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
        }
    }

    private async ValueTask InvalidateDatagramSessionAsync(FastTcpDatagramClientSession failed)
    {
        await _datagramGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (ReferenceEquals(Volatile.Read(ref _datagramSession), failed))
            {
                Volatile.Write(ref _datagramSession, null);
                await DisposeQuietlyAsync(failed).ConfigureAwait(false);
            }
        }
        finally
        {
            _datagramGate.Release();
        }
    }

    private static async ValueTask DisposeQuietlyAsync(FastTcpDatagramClientSession session)
    {
        try { await session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    internal FastTcpDatagramClientSession? DatagramSessionForTesting => Volatile.Read(ref _datagramSession);

    /// <summary>Opens one proxied TCP flow for the requested numeric TCP destination over the direct or shared raw-session path.</summary>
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
            if (_options.ProtocolProfile == FastTcpRawProtocolProfile.LossyWan)
            {
                string? sharedBearer = _bootstrapOptions is { } sharedBootstrap
                    ? sharedBootstrap.BearerToken
                    : _options.BearerToken;
                if (string.IsNullOrWhiteSpace(sharedBearer))
                    throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The raw FastTCP exit has no StreamCore bearer credential.");
                byte[] sharedOpen;
                try { sharedOpen = TcpExitProtocol.EncodeRequest(request); }
                catch (ArgumentException exception)
                {
                    throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TCP destination is not a supported numeric unicast endpoint.", exception);
                }
                return await OpenSharedMuxFlowAsync(sharedOpen, cancellationToken, flowToken).ConfigureAwait(false);
            }

            // Legacy default profile: keep the direct per-flow appearance/TLS/admission/TcpExit wire behavior unchanged.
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
                throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The raw FastTCP exit has no StreamCore bearer credential.");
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

    private async ValueTask<IEntryTcpFlow> OpenSharedMuxFlowAsync(byte[] open, CancellationToken cancellationToken, CancellationToken flowToken)
    {
        for (int attempt = 0; attempt < 2; attempt++)
        {
            TunnelClientSession session = await EnsureSharedSessionAsync(flowToken).ConfigureAwait(false);
            TunnelFlow flow;
            try
            {
                flow = await session.OpenFlowAsync(open, flowToken).ConfigureAwait(false);
            }
            catch (TunnelOpenRejectedException rejected)
            {
                // A TcpExit status is scoped to this flow; keep the shared session and its other flows alive.
                throw StreamCoreExitErrors.Map(rejected.Status);
            }
            catch (Exception exception) when (attempt == 0 && IsRecoverableSharedSessionFailure(exception, cancellationToken))
            {
                // A definitively failed shared session is replaced at most once for this new flow.
                await InvalidateSharedSessionAsync(session).ConfigureAwait(false);
                continue;
            }
            Volatile.Write(ref _connectedRemoteEndPoint, _appearance!.ServerEndPoint);
            return new AdmittedTunnelTcpFlow(flow);
        }
        throw new InvalidOperationException("The shared tunnel flow open did not complete.");
    }

    private bool IsRecoverableSharedSessionFailure(Exception exception, CancellationToken cancellationToken)
    {
        if (_lifetimeToken.IsCancellationRequested || cancellationToken.IsCancellationRequested) return false;
        return exception is IOException or InvalidOperationException;
    }

    private static bool IsSharedSessionUsable(TunnelClientSession session)
        => session.Mux is not null && !session.Completion.IsCompleted && session.Failure is null;

    private async ValueTask<TunnelClientSession> EnsureSharedSessionAsync(CancellationToken flowToken)
    {
        await _sessionGate.WaitAsync(flowToken).ConfigureAwait(false);
        try
        {
            if (_lifetimeToken.IsCancellationRequested)
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit closed before the TCP flow was established.");
            if (State != ClientRuntimeState.Connected || _carrier is null || _appearance is null)
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit is not connected.");
            TunnelClientSession? current = Volatile.Read(ref _sharedSession);
            if (current is not null && IsSharedSessionUsable(current))
                return current;
            if (current is not null)
            {
                Volatile.Write(ref _sharedSession, null);
                await DisposeSharedSessionQuietlyAsync(current).ConfigureAwait(false);
            }
            TunnelClientSession created = await CreateSharedSessionAsync(flowToken).ConfigureAwait(false);
            if (_lifetimeToken.IsCancellationRequested)
            {
                await DisposeSharedSessionQuietlyAsync(created).ConfigureAwait(false);
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The raw FastTCP exit closed before the TCP flow was established.");
            }
            Volatile.Write(ref _sharedSession, created);
            return created;
        }
        finally
        {
            _sessionGate.Release();
        }
    }

    private async ValueTask<TunnelClientSession> CreateSharedSessionAsync(CancellationToken flowToken)
    {
        FastTcpAppearanceClientOptions appearance = _appearance!;
        string? bearer = _options.BearerToken;
        string? bootstrapToken = null;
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
                bootstrapToken = initialToken;
                overrideBootstrapToken = true;
            }
            else
            {
                ClientHostFastTcpBootstrapContext fresh = await ClientHostFastTcpBootstrap.AcquireAsync(bootstrap, flowToken).ConfigureAwait(false);
                appearance = fresh.AppearanceOptions;
                bootstrapToken = appearance.BootstrapToken;
                overrideBootstrapToken = true;
            }
            bearer = bootstrap.BearerToken;
        }
        else
        {
            lock (_initialTokenGate)
            {
                if (_standaloneAppearanceConnected)
                {
                    // Never replay the one initial appearance token on a replacement session.
                    bootstrapToken = null;
                    overrideBootstrapToken = true;
                }
                _standaloneAppearanceConnected = true;
            }
        }
        if (string.IsNullOrWhiteSpace(bearer))
            throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The raw FastTCP exit has no StreamCore bearer credential.");
        ProtocolConfig protocol = appearance.CreateSessionProtocolConfig(symbolBytes =>
            CreateRawProtocol(symbolBytes, appearance.MtuBytes, _options.ProtocolProfile, _options.ProtocolConfigFactory));
        FastTcpAppearanceSessionTransport? transport = null;
        StreamCoreTlsSession? session = null;
        try
        {
            transport = overrideBootstrapToken
                ? await _carrier!.ConnectWithBootstrapTokenAsync(0, bootstrapToken, flowToken).ConfigureAwait(false)
                : await _carrier!.ConnectAsync(0, flowToken).ConfigureAwait(false);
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
            TunnelClientSession muxSession = TunnelClientSession.CreateAdmitted(
                session, TunnelFlowMuxOptions.CreateLossyWanAdaptiveFlowWindowProfile());
            session = null;
            Volatile.Write(ref _connectedRemoteEndPoint, appearance.ServerEndPoint);
            return muxSession;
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

    private async ValueTask InvalidateSharedSessionAsync(TunnelClientSession failed)
    {
        await _sessionGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (ReferenceEquals(Volatile.Read(ref _sharedSession), failed))
            {
                Volatile.Write(ref _sharedSession, null);
                await DisposeSharedSessionQuietlyAsync(failed).ConfigureAwait(false);
            }
        }
        finally
        {
            _sessionGate.Release();
        }
    }

    private static async ValueTask DisposeSharedSessionQuietlyAsync(TunnelClientSession session)
    {
        try { await session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    internal TunnelClientSession? SharedTunnelSessionForTesting => Volatile.Read(ref _sharedSession);

    private async ValueTask ReleaseResourcesAsync()
    {
        await _sessionGate.WaitAsync().ConfigureAwait(false);
        try
        {
            TunnelClientSession? shared = Interlocked.Exchange(ref _sharedSession, null);
            if (shared is not null) await DisposeSharedSessionQuietlyAsync(shared).ConfigureAwait(false);
            await _datagramGate.WaitAsync().ConfigureAwait(false);
            try
            {
                FastTcpDatagramClientSession? datagrams = Interlocked.Exchange(ref _datagramSession, null);
                if (datagrams is not null) await DisposeQuietlyAsync(datagrams).ConfigureAwait(false);
            }
            finally { _datagramGate.Release(); }
            FastTcpRawCarrier? carrier = Interlocked.Exchange(ref _carrier, null);
            if (carrier is not null)
            {
                try { await carrier.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            IFastTcpPacketDevice? device = Interlocked.Exchange(ref _device, null);
            if (device is not null)
            {
                try { await device.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
        }
        finally
        {
            _sessionGate.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask CloseAsync()
    {
        if (Interlocked.Exchange(ref _closing, 1) != 0) return;
        StateSet(ClientRuntimeState.Closed);
        try { _lifetimeCts.Cancel(); } catch (ObjectDisposedException) { }
        await ReleaseResourcesAsync().ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Interlocked.Exchange(ref _closing, 1);
        StateSet(ClientRuntimeState.Closed);
        try { _lifetimeCts.Cancel(); } catch (ObjectDisposedException) { }
        await ReleaseResourcesAsync().ConfigureAwait(false);
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
    }

    private sealed class AdmittedTunnelTcpFlow : IEntryTcpFlow
    {
        private readonly TunnelFlow _flow;
        private int _disposed;

        internal AdmittedTunnelTcpFlow(TunnelFlow flow) => _flow = flow;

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
        }
    }

    private sealed class AdmittedDatagramUdpFlow : IEntryUdpFlow
    {
        private readonly FastTcpDatagramUdpFlow _flow;

        internal AdmittedDatagramUdpFlow(FastTcpDatagramUdpFlow flow) => _flow = flow;

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
            => _flow.SendAsync(datagram, cancellationToken);

        public async ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
        {
            byte[]? payload = await _flow.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            if (payload is null) return null;
            return new EntryDatagram(payload);
        }

        public ValueTask DisposeAsync() => _flow.DisposeAsync();
    }

    private sealed class AdmittedDatagramIcmpFlow : IEntryIcmpFlow
    {
        private readonly FastTcpDatagramIcmpFlow _flow;

        internal AdmittedDatagramIcmpFlow(FastTcpDatagramIcmpFlow flow) => _flow = flow;

        public async ValueTask<ReadOnlyMemory<byte>?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            byte[]? reply = await _flow.EchoAsync(payload, cancellationToken).ConfigureAwait(false);
            if (reply is null) return null;
            return new ReadOnlyMemory<byte>(reply);
        }

        public ValueTask DisposeAsync() => _flow.DisposeAsync();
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
