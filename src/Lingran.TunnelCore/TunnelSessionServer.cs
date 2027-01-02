using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using Lingran.Auth;
using Lingran.Exit;
using Lingran.StreamCore.Security;

namespace Lingran.TunnelCore;

/// <summary>Performs the carrier-neutral TLS 1.3 server handshake over an accepted byte transport.</summary>
public delegate ValueTask<Stream> TunnelTlsServerAuthenticator(ITunnelByteTransport transport, CancellationToken cancellationToken);

/// <summary>Immutable diagnostic snapshot of one shared <see cref="TunnelSessionServer"/> instance.</summary>
public sealed record TunnelServerSessionStats(
    long AcceptedSessions,
    long ActiveSessions,
    long RefusedSessions,
    long HandshakeFailures,
    long AdmissionFailures,
    long ProtocolViolations,
    long TransportFailures,
    long FlowsOpened,
    long FlowsRefused,
    long ActiveFlows,
    long BytesToExit,
    long BytesToClient)
{
    /// <summary>Sender-side waits for peer flow-window credit, summed over current and completed sessions.</summary>
    public long FlowWindowStalls { get; init; }
    /// <summary>Total sender wait time for peer flow-window credit in milliseconds, summed over sessions.</summary>
    public double FlowWindowStallMilliseconds { get; init; }
}

/// <summary>
/// Bounded options for the shared server session engine. TLS 1.3 certificate material/backend is supplied by the
/// carrier adapter through <see cref="AuthenticateAsync"/>; StreamCore admission, flow multiplexing and TcpExit
/// authorization/connection/relay are owned here and reused by both TLS-TCP and FastTCP.
/// </summary>
public sealed class TunnelServerSessionOptions
{
    /// <summary>Runs the TLS 1.3 server handshake and returns the TLS stream that owns the raw transport stream.</summary>
    public required TunnelTlsServerAuthenticator AuthenticateAsync { get; init; }
    /// <summary>Existing product bearer-token authenticator used for StreamCore admission inside TLS.</summary>
    public required BearerTokenService Authenticator { get; init; }
    public required ITcpExitAuthorizer Authorizer { get; init; }
    public required ITcpExitConnector Connector { get; init; }
    /// <summary>UDP destination policy hook; defaults to deny-all.</summary>
    public IUdpExitAuthorizer UdpAuthorizer { get; init; } = DenyAllUdpExitAuthorizer.Instance;
    /// <summary>UDP upstream socket connector; null fails closed with ConnectFailed.</summary>
    public IUdpExitConnector? UdpConnector { get; init; }
    /// <summary>ICMP/ICMPv6 echo destination policy hook; defaults to deny-all.</summary>
    public IIcmpExitAuthorizer IcmpAuthorizer { get; init; } = DenyAllIcmpExitAuthorizer.Instance;
    /// <summary>ICMP/ICMPv6 echo upstream connector; null fails closed with ConnectFailed.</summary>
    public IIcmpExitConnector? IcmpConnector { get; init; }
    public TimeSpan DatagramFlowIdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    public TimeSpan DatagramFlowLifetimeTimeout { get; init; } = TimeSpan.FromMinutes(10);
    public TimeSpan IcmpEchoTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public int IcmpMaxConcurrentEchoes { get; init; } = 64;
    public TimeSpan IcmpMinEchoInterval { get; init; } = TimeSpan.FromMilliseconds(50);
    /// <summary>Per-connection mux bounds; <see cref="TunnelFlowMuxOptions.MaxConcurrentFlows"/> is per-connection.</summary>
    public required TunnelFlowMuxOptions MuxOptions { get; init; }
    public int MaxConcurrentSessions { get; init; } = 4;
    /// <summary>Global concurrent-flow limit across all sessions of this server engine.</summary>
    public int MaxConcurrentFlows { get; init; } = 64;
    public int RelayBufferSize { get; init; } = 256 * 1024;
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    public void Validate()
    {
        if (AuthenticateAsync is null) throw new ArgumentNullException(nameof(AuthenticateAsync));
        if (Authenticator is null) throw new ArgumentNullException(nameof(Authenticator));
        if (Authorizer is null) throw new ArgumentNullException(nameof(Authorizer));
        if (Connector is null) throw new ArgumentNullException(nameof(Connector));
        if (UdpAuthorizer is null) throw new ArgumentNullException(nameof(UdpAuthorizer));
        if (IcmpAuthorizer is null) throw new ArgumentNullException(nameof(IcmpAuthorizer));
        if (DatagramFlowIdleTimeout <= TimeSpan.Zero || DatagramFlowIdleTimeout > TimeSpan.FromHours(1))
            throw new ArgumentOutOfRangeException(nameof(DatagramFlowIdleTimeout));
        if (DatagramFlowLifetimeTimeout <= TimeSpan.Zero || DatagramFlowLifetimeTimeout > TimeSpan.FromHours(24))
            throw new ArgumentOutOfRangeException(nameof(DatagramFlowLifetimeTimeout));
        if (IcmpEchoTimeout <= TimeSpan.Zero || IcmpEchoTimeout > TimeSpan.FromSeconds(60))
            throw new ArgumentOutOfRangeException(nameof(IcmpEchoTimeout));
        if (IcmpMaxConcurrentEchoes is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(IcmpMaxConcurrentEchoes));
        if (IcmpMinEchoInterval < TimeSpan.Zero || IcmpMinEchoInterval > TimeSpan.FromSeconds(5))
            throw new ArgumentOutOfRangeException(nameof(IcmpMinEchoInterval));
        if (MuxOptions is null) throw new ArgumentNullException(nameof(MuxOptions));
        MuxOptions.Validate();
        if (MaxConcurrentSessions is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(MaxConcurrentSessions));
        if (MaxConcurrentFlows is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows));
        if (RelayBufferSize is < 512 or > 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(RelayBufferSize));
        TunnelClientSessionOptions.ValidateTimeout(HandshakeTimeout, nameof(HandshakeTimeout));
        TunnelClientSessionOptions.ValidateTimeout(AdmissionTimeout, nameof(AdmissionTimeout));
        TunnelClientSessionOptions.ValidateTimeout(ConnectTimeout, nameof(ConnectTimeout));
    }
}

/// <summary>
/// Shared server session engine over carrier-neutral byte transports: TLS 1.3 handshake (injected), StreamCore admission
/// inside TLS, credit-windowed flow mux, TcpExit authorization/connection, pooled relay buffers and counters. The
/// carrier adapter owns only its listener/accept loop and supplies each connected <see cref="ITunnelByteTransport"/>;
/// this engine owns session lifetime, limits, counters and cleanup. It adds no reliability, FEC, HARQ, pacing or
/// congestion control above the carrier byte stream.
/// </summary>
public sealed class TunnelSessionServer : IAsyncDisposable
{
    private readonly TunnelTlsServerAuthenticator? _authenticateAsync;
    private readonly BearerTokenService? _authenticator;
    private readonly ITcpExitAuthorizer _authorizer;
    private readonly ITcpExitConnector _connector;
    private readonly IUdpExitAuthorizer _udpAuthorizer;
    private readonly IUdpExitConnector? _udpConnector;
    private readonly IIcmpExitAuthorizer _icmpAuthorizer;
    private readonly IIcmpExitConnector? _icmpConnector;
    private readonly TimeSpan _datagramIdleTimeout;
    private readonly TimeSpan _datagramLifetimeTimeout;
    private readonly TimeSpan _icmpEchoTimeout;
    private readonly TimeSpan _icmpMinEchoInterval;
    private readonly SemaphoreSlim _icmpEchoGate;
    private readonly TunnelFlowMuxOptions _muxOptions;
    private readonly int _maxConcurrentSessions;
    private readonly int _maxConcurrentFlows;
    private readonly int _relayBufferSize;
    private readonly TimeSpan _handshakeTimeout;
    private readonly TimeSpan _admissionTimeout;
    private readonly TimeSpan _connectTimeout;
    private readonly CancellationTokenSource _stopCts = new();
    private readonly ConcurrentDictionary<long, Task> _sessions = new();
    private readonly ConcurrentDictionary<TunnelFlowMuxConnection, byte> _activeMuxes = new();
    private readonly object _windowGate = new();
    private readonly object _admissionGate = new();
    private long _nextSessionId;
    private int _disposed;
    private long _acceptedSessions;
    private long _activeSessions;
    private long _refusedSessions;
    private long _handshakeFailures;
    private long _admissionFailures;
    private long _protocolViolations;
    private long _transportFailures;
    private long _flowsOpened;
    private long _flowsRefused;
    private long _activeFlows;
    private long _bytesToExit;
    private long _bytesToClient;
    private long _completedWindowStalls;
    private double _completedWindowStallMilliseconds;

    public TunnelSessionServer(TunnelServerSessionOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _authenticateAsync = options.AuthenticateAsync;
        _authenticator = options.Authenticator;
        _authorizer = options.Authorizer;
        _connector = options.Connector;
        _udpAuthorizer = options.UdpAuthorizer;
        _udpConnector = options.UdpConnector;
        _icmpAuthorizer = options.IcmpAuthorizer;
        _icmpConnector = options.IcmpConnector;
        _datagramIdleTimeout = options.DatagramFlowIdleTimeout;
        _datagramLifetimeTimeout = options.DatagramFlowLifetimeTimeout;
        _icmpEchoTimeout = options.IcmpEchoTimeout;
        _icmpMinEchoInterval = options.IcmpMinEchoInterval;
        _icmpEchoGate = new SemaphoreSlim(options.IcmpMaxConcurrentEchoes, options.IcmpMaxConcurrentEchoes);
        _muxOptions = options.MuxOptions;
        _maxConcurrentSessions = options.MaxConcurrentSessions;
        _maxConcurrentFlows = options.MaxConcurrentFlows;
        _relayBufferSize = options.RelayBufferSize;
        _handshakeTimeout = options.HandshakeTimeout;
        _admissionTimeout = options.AdmissionTimeout;
        _connectTimeout = options.ConnectTimeout;
    }

    /// <summary>
    /// Creates a server engine that only accepts StreamCore TLS sessions already authenticated (TLS 1.3,
    /// ALPN h3, StreamCore admission and REPORT authentication) by the caller's datagram carrier. The raw byte-transport
    /// entry point is unavailable; flow multiplexing, TcpExit authorization/relay, buffering, limits and all
    /// counters are shared with the raw-transport server path.
    /// </summary>
    public TunnelSessionServer(TunnelEstablishedServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _authorizer = options.Authorizer;
        _connector = options.Connector;
        _udpAuthorizer = options.UdpAuthorizer;
        _udpConnector = options.UdpConnector;
        _icmpAuthorizer = options.IcmpAuthorizer;
        _icmpConnector = options.IcmpConnector;
        _datagramIdleTimeout = options.DatagramFlowIdleTimeout;
        _datagramLifetimeTimeout = options.DatagramFlowLifetimeTimeout;
        _icmpEchoTimeout = options.IcmpEchoTimeout;
        _icmpMinEchoInterval = options.IcmpMinEchoInterval;
        _icmpEchoGate = new SemaphoreSlim(options.IcmpMaxConcurrentEchoes, options.IcmpMaxConcurrentEchoes);
        _muxOptions = options.MuxOptions;
        _maxConcurrentSessions = options.MaxConcurrentSessions;
        _maxConcurrentFlows = options.MaxConcurrentFlows;
        _relayBufferSize = options.RelayBufferSize;
        _connectTimeout = options.ConnectTimeout;
    }

    /// <summary>
    /// Admits an accepted transport if the session limit allows and starts its tracked session task. Returns false
    /// after refusing and disposing the transport when the session limit is reached or the engine is stopping.
    /// </summary>
    public bool TryStartSession(ITunnelByteTransport transport)
    {
        ArgumentNullException.ThrowIfNull(transport);
        if (_authenticateAsync is null || _authenticator is null)
        {
            DisposeTransportQuietly(transport);
            throw new InvalidOperationException("This tunnel server only accepts already authenticated StreamCore TLS sessions.");
        }
        lock (_admissionGate)
        {
            if (Volatile.Read(ref _disposed) != 0 || _stopCts.IsCancellationRequested)
            {
                DisposeTransportQuietly(transport);
                return false;
            }
            long active = Interlocked.Increment(ref _activeSessions);
            if (active > _maxConcurrentSessions)
            {
                Interlocked.Decrement(ref _activeSessions);
                Interlocked.Increment(ref _refusedSessions);
                DisposeTransportQuietly(transport);
                return false;
            }
            long id = Interlocked.Increment(ref _nextSessionId);
            Task task = RunSessionTrackedAsync(id, transport, _stopCts.Token);
            _sessions[id] = task;
            if (task.IsCompleted) _sessions.TryRemove(id, out _);
            return true;
        }
    }

    /// <summary>
    /// Takes ownership of one already authenticated StreamCore TLS session and starts its tracked multi-flow mux
    /// and TcpExit relay engine. Returns false after disposing the session when the engine is stopping or the
    /// session limit is reached. DisposeAsync waits for all accepted sessions and their in-flight relays to finish.
    /// </summary>
    public bool TryStartAdmittedSession(StreamCoreTlsSession tlsSession)
    {
        ArgumentNullException.ThrowIfNull(tlsSession);
        lock (_admissionGate)
        {
            if (Volatile.Read(ref _disposed) != 0 || _stopCts.IsCancellationRequested)
            {
                DisposeTlsSessionQuietly(tlsSession);
                return false;
            }
            long active = Interlocked.Increment(ref _activeSessions);
            if (active > _maxConcurrentSessions)
            {
                Interlocked.Decrement(ref _activeSessions);
                Interlocked.Increment(ref _refusedSessions);
                DisposeTlsSessionQuietly(tlsSession);
                return false;
            }
            long id = Interlocked.Increment(ref _nextSessionId);
            Task task = RunAdmittedSessionTrackedAsync(id, tlsSession, _stopCts.Token);
            _sessions[id] = task;
            if (task.IsCompleted) _sessions.TryRemove(id, out _);
            return true;
        }
    }

    private async Task RunAdmittedSessionTrackedAsync(long id, StreamCoreTlsSession tlsSession, CancellationToken stoppingToken)
    {
        try
        {
            await RunAdmittedSessionAsync(tlsSession, stoppingToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _transportFailures);
        }
        finally
        {
            Interlocked.Decrement(ref _activeSessions);
            _sessions.TryRemove(id, out _);
        }
    }

    private async Task RunAdmittedSessionAsync(StreamCoreTlsSession tlsSession, CancellationToken stoppingToken)
    {
        var lifetime = new AdmittedSessionLifetime(tlsSession);
        TunnelFlowMuxConnection? mux = null;
        try
        {
            var created = new TunnelFlowMuxConnection(
                tlsSession.Stream,
                isClient: false,
                _muxOptions,
                HandleOpenAsync,
                OnMuxClosed,
                () => { _ = lifetime.DisposeQuietlyAsync(); },
                statsProvider: () => tlsSession.GetStreamCoreStats(),
                envelopeOpenHandler: HandleEnvelopeOpenAsync);
            mux = created;
            _activeMuxes[mux] = 0;
            Interlocked.Increment(ref _acceptedSessions);
            mux.Start();
            try
            {
                await mux.Completion.WaitAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _transportFailures);
        }
        finally
        {
            if (mux is not null)
            {
                _activeMuxes.TryRemove(mux, out _);
                lock (_windowGate)
                {
                    _completedWindowStalls += mux.FlowWindowStalls;
                    _completedWindowStallMilliseconds += mux.FlowWindowStallMilliseconds;
                }
                try { await mux.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            try { await lifetime.DisposeQuietlyAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private static void DisposeTlsSessionQuietly(StreamCoreTlsSession session)
    {
        _ = DisposeTlsSessionCoreAsync(session);
    }

    private static async Task DisposeTlsSessionCoreAsync(StreamCoreTlsSession session)
    {
        try { await session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private async Task RunSessionTrackedAsync(long id, ITunnelByteTransport transport, CancellationToken stoppingToken)
    {
        try
        {
            await RunSessionAsync(transport, stoppingToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _transportFailures);
        }
        finally
        {
            Interlocked.Decrement(ref _activeSessions);
            _sessions.TryRemove(id, out _);
        }
    }

    private async Task RunSessionAsync(ITunnelByteTransport transport, CancellationToken stoppingToken)
    {
        Stream? tlsStream = null;
        TunnelFlowMuxConnection? mux = null;
        try
        {
            using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                handshakeCts.CancelAfter(_handshakeTimeout);
                try
                {
                    tlsStream = await _authenticateAsync!(transport, handshakeCts.Token).ConfigureAwait(false);
                    ArgumentNullException.ThrowIfNull(tlsStream);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception)
                {
                    Interlocked.Increment(ref _handshakeFailures);
                    return;
                }
            }
            using (var admissionCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                admissionCts.CancelAfter(_admissionTimeout);
                try
                {
                    _ = await StreamCoreTlsAdmission.AcceptAsync(tlsStream, _authenticator!, admissionCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception)
                {
                    Interlocked.Increment(ref _admissionFailures);
                    return;
                }
            }
            Interlocked.Increment(ref _acceptedSessions);
            Stream ownedTls = tlsStream;
            mux = new TunnelFlowMuxConnection(ownedTls, isClient: false, _muxOptions, HandleOpenAsync, OnMuxClosed, () => SafeDispose(ownedTls), envelopeOpenHandler: HandleEnvelopeOpenAsync);
            _activeMuxes[mux] = 0;
            mux.Start();
            try
            {
                await mux.Completion.WaitAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _transportFailures);
        }
        finally
        {
            if (mux is not null)
            {
                _activeMuxes.TryRemove(mux, out _);
                lock (_windowGate)
                {
                    _completedWindowStalls += mux.FlowWindowStalls;
                    _completedWindowStallMilliseconds += mux.FlowWindowStallMilliseconds;
                }
                try { await mux.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            else if (tlsStream is not null)
            {
                SafeDispose(tlsStream);
            }
            try { await transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private void OnMuxClosed(Exception? exception)
    {
        if (exception is TunnelProtocolException) Interlocked.Increment(ref _protocolViolations);
        else if (exception is not null) Interlocked.Increment(ref _transportFailures);
    }

    private static void SafeDispose(IDisposable disposable)
    {
        try { disposable.Dispose(); } catch (Exception) { }
    }

    private static void DisposeTransportQuietly(ITunnelByteTransport transport)
    {
        _ = DisposeTransportCoreAsync(transport);
    }

    private static async Task DisposeTransportCoreAsync(ITunnelByteTransport transport)
    {
        try { await transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private async ValueTask<TunnelServerOpenOutcome> HandleOpenAsync(TunnelFlow flow, uint flowId, TcpExitRequest request)
    {
        bool allowed;
        try
        {
            allowed = await _authorizer.AuthorizeAsync(new TcpExitAuthorizationContext(flowId, request), flow.ClosedToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            allowed = false;
        }
        if (!allowed)
        {
            Interlocked.Increment(ref _flowsRefused);
            return TunnelServerOpenOutcome.Rejected(TcpExitStatus.Denied);
        }
        if (flow.ClosedToken.IsCancellationRequested) return TunnelServerOpenOutcome.Rejected(TcpExitStatus.Unavailable);
        if (Interlocked.Increment(ref _activeFlows) > _maxConcurrentFlows)
        {
            Interlocked.Decrement(ref _activeFlows);
            Interlocked.Increment(ref _flowsRefused);
            return TunnelServerOpenOutcome.Rejected(TcpExitStatus.LimitExceeded);
        }
        flow.RegisterClosed(() => Interlocked.Decrement(ref _activeFlows));
        ITcpExitConnection? connection = null;
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(flow.ClosedToken);
            connectCts.CancelAfter(_connectTimeout);
            connection = await _connector.ConnectAsync(request, connectCts.Token).ConfigureAwait(false);
            if (connection is null)
            {
                Interlocked.Increment(ref _flowsRefused);
                return TunnelServerOpenOutcome.Rejected(TcpExitStatus.ConnectFailed);
            }
            Interlocked.Increment(ref _flowsOpened);
            ITcpExitConnection owned = connection;
            int released = 0;
            ValueTask ReleaseAsync()
            {
                if (Interlocked.Exchange(ref released, 1) != 0) return ValueTask.CompletedTask;
                return SafeDisposeConnectionAsync(owned);
            }
            return new TunnelServerOpenOutcome(TcpExitStatus.Success, (openedFlow, ct) => RelayAsync(openedFlow, owned, ct), ReleaseAsync);
        }
        catch (OperationCanceledException)
        {
            Interlocked.Increment(ref _flowsRefused);
            return TunnelServerOpenOutcome.Rejected(flow.ClosedToken.IsCancellationRequested ? TcpExitStatus.Unavailable : TcpExitStatus.Timeout);
        }
        catch (SocketException exception)
        {
            Interlocked.Increment(ref _flowsRefused);
            return TunnelServerOpenOutcome.Rejected(exception.SocketErrorCode == SocketError.ConnectionRefused ? TcpExitStatus.ConnectionRefused : TcpExitStatus.ConnectFailed);
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _flowsRefused);
            return TunnelServerOpenOutcome.Rejected(TcpExitStatus.ConnectFailed);
        }
    }

    private ValueTask<TunnelServerOpenOutcome> HandleEnvelopeOpenAsync(TunnelFlow flow, uint flowId, TunnelFlowOpenRequest request)
    {
        return request.Kind switch
        {
            TunnelFlowKind.Udp when request.Udp is not null => OpenUdpAsync(flow, flowId, request.Udp),
            TunnelFlowKind.Icmp when request.Icmp is not null => OpenIcmpAsync(flow, flowId, request.Icmp),
            TunnelFlowKind.Tcp when request.Tcp is not null => HandleOpenAsync(flow, flowId, request.Tcp),
            _ => ValueTask.FromResult(TunnelServerOpenOutcome.Rejected(TcpExitStatus.InvalidRequest)),
        };
    }

    private TunnelServerOpenOutcome CreateDatagramStatusOutcome(bool udp, UdpExitStatus status)
    {
        return new TunnelServerOpenOutcome(TcpExitStatus.Success, async (openedFlow, cancellationToken) =>
        {
            using var statusCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, openedFlow.ClosedToken);
            statusCts.CancelAfter(TimeSpan.FromSeconds(2));
            bool sent = await TryWriteDatagramStatusAsync(openedFlow, udp, status, statusCts.Token).ConfigureAwait(false);
            await TryCompleteWritesAsync(openedFlow).ConfigureAwait(false);
            if (sent) await DrainAfterTerminalStatusAsync(openedFlow, cancellationToken).ConfigureAwait(false);
        });
    }

    private async ValueTask<TunnelServerOpenOutcome> OpenUdpAsync(TunnelFlow flow, uint flowId, UdpExitRequest request)
    {
        bool allowed;
        try
        {
            allowed = await _udpAuthorizer.AuthorizeAsync(new UdpExitAuthorizationContext(flowId, request), flow.ClosedToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            allowed = false;
        }
        if (!allowed)
        {
            Interlocked.Increment(ref _flowsRefused);
            return CreateDatagramStatusOutcome(udp: true, UdpExitStatus.Denied);
        }
        if (flow.ClosedToken.IsCancellationRequested) return TunnelServerOpenOutcome.Rejected(TcpExitStatus.Unavailable);
        if (_udpConnector is null)
        {
            Interlocked.Increment(ref _flowsRefused);
            return CreateDatagramStatusOutcome(udp: true, UdpExitStatus.ConnectFailed);
        }
        if (Interlocked.Increment(ref _activeFlows) > _maxConcurrentFlows)
        {
            Interlocked.Decrement(ref _activeFlows);
            Interlocked.Increment(ref _flowsRefused);
            return CreateDatagramStatusOutcome(udp: true, UdpExitStatus.LimitExceeded);
        }
        flow.RegisterClosed(() => Interlocked.Decrement(ref _activeFlows));
        IUdpExitConnection? connection = null;
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(flow.ClosedToken);
            connectCts.CancelAfter(_connectTimeout);
            connection = await _udpConnector.ConnectAsync(request, connectCts.Token).ConfigureAwait(false);
            if (connection is null)
            {
                Interlocked.Increment(ref _flowsRefused);
                return CreateDatagramStatusOutcome(udp: true, UdpExitStatus.ConnectFailed);
            }
            Interlocked.Increment(ref _flowsOpened);
            IUdpExitConnection owned = connection;
            connection = null;
            int released = 0;
            ValueTask ReleaseAsync()
            {
                if (Interlocked.Exchange(ref released, 1) != 0) return ValueTask.CompletedTask;
                return SafeDisposeUdpConnectionAsync(owned);
            }
            return new TunnelServerOpenOutcome(TcpExitStatus.Success, (openedFlow, token) => RelayUdpAsync(openedFlow, owned, token), ReleaseAsync);
        }
        catch (OperationCanceledException)
        {
            Interlocked.Increment(ref _flowsRefused);
            return CreateDatagramStatusOutcome(udp: true, UdpExitStatus.Timeout);
        }
        catch (SocketException exception)
        {
            Interlocked.Increment(ref _flowsRefused);
            return CreateDatagramStatusOutcome(udp: true, exception.SocketErrorCode == SocketError.ConnectionRefused ? UdpExitStatus.Unreachable : UdpExitStatus.ConnectFailed);
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _flowsRefused);
            return CreateDatagramStatusOutcome(udp: true, UdpExitStatus.ConnectFailed);
        }
        finally
        {
            if (connection is not null) await SafeDisposeUdpConnectionAsync(connection).ConfigureAwait(false);
        }
    }

    private async ValueTask<TunnelServerOpenOutcome> OpenIcmpAsync(TunnelFlow flow, uint flowId, IcmpExitRequest request)
    {
        bool allowed;
        try
        {
            allowed = await _icmpAuthorizer.AuthorizeAsync(new IcmpExitAuthorizationContext(flowId, request), flow.ClosedToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            allowed = false;
        }
        if (!allowed)
        {
            Interlocked.Increment(ref _flowsRefused);
            return CreateDatagramStatusOutcome(udp: false, UdpExitStatus.Denied);
        }
        if (flow.ClosedToken.IsCancellationRequested) return TunnelServerOpenOutcome.Rejected(TcpExitStatus.Unavailable);
        if (_icmpConnector is null)
        {
            Interlocked.Increment(ref _flowsRefused);
            return CreateDatagramStatusOutcome(udp: false, UdpExitStatus.ConnectFailed);
        }
        if (Interlocked.Increment(ref _activeFlows) > _maxConcurrentFlows)
        {
            Interlocked.Decrement(ref _activeFlows);
            Interlocked.Increment(ref _flowsRefused);
            return CreateDatagramStatusOutcome(udp: false, UdpExitStatus.LimitExceeded);
        }
        flow.RegisterClosed(() => Interlocked.Decrement(ref _activeFlows));
        IIcmpExitConnection? connection = null;
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(flow.ClosedToken);
            connectCts.CancelAfter(_connectTimeout);
            connection = await _icmpConnector.ConnectAsync(request, connectCts.Token).ConfigureAwait(false);
            if (connection is null)
            {
                Interlocked.Increment(ref _flowsRefused);
                return CreateDatagramStatusOutcome(udp: false, UdpExitStatus.ConnectFailed);
            }
            Interlocked.Increment(ref _flowsOpened);
            IIcmpExitConnection owned = connection;
            connection = null;
            int released = 0;
            ValueTask ReleaseAsync()
            {
                if (Interlocked.Exchange(ref released, 1) != 0) return ValueTask.CompletedTask;
                return SafeDisposeIcmpConnectionAsync(owned);
            }
            return new TunnelServerOpenOutcome(TcpExitStatus.Success, (openedFlow, token) => RelayIcmpAsync(openedFlow, owned, token), ReleaseAsync);
        }
        catch (OperationCanceledException)
        {
            Interlocked.Increment(ref _flowsRefused);
            return CreateDatagramStatusOutcome(udp: false, UdpExitStatus.Timeout);
        }
        catch (SocketException exception)
        {
            Interlocked.Increment(ref _flowsRefused);
            return CreateDatagramStatusOutcome(udp: false, exception.SocketErrorCode == SocketError.ConnectionRefused ? UdpExitStatus.Unreachable : UdpExitStatus.ConnectFailed);
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _flowsRefused);
            return CreateDatagramStatusOutcome(udp: false, UdpExitStatus.ConnectFailed);
        }
        finally
        {
            if (connection is not null) await SafeDisposeIcmpConnectionAsync(connection).ConfigureAwait(false);
        }
    }

    private static async ValueTask SafeDisposeUdpConnectionAsync(IUdpExitConnection connection)
    {
        try { await connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private static async ValueTask SafeDisposeIcmpConnectionAsync(IIcmpExitConnection connection)
    {
        try { await connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private sealed class DatagramActivity
    {
        private readonly long _startedTicks = Stopwatch.GetTimestamp();
        private long _lastTicks = Stopwatch.GetTimestamp();
        public void Touch() => Interlocked.Exchange(ref _lastTicks, Stopwatch.GetTimestamp());
        public TimeSpan Idle => Stopwatch.GetElapsedTime(Interlocked.Read(ref _lastTicks));
        public TimeSpan Age => Stopwatch.GetElapsedTime(_startedTicks);
    }

    private sealed class DatagramTerminal
    {
        private int _status = -1;
        public bool TimedOut;
        public void TrySet(UdpExitStatus status) => Interlocked.CompareExchange(ref _status, (int)status, -1);
        public UdpExitStatus? Status => _status < 0 ? null : (UdpExitStatus)_status;
    }

    private async Task WatchDatagramLifetimeAsync(CancellationTokenSource relayCts, DatagramActivity activity, DatagramTerminal terminal, CancellationToken token)
    {
        double shortestMs = Math.Min(_datagramIdleTimeout.TotalMilliseconds, _datagramLifetimeTimeout.TotalMilliseconds);
        TimeSpan interval = TimeSpan.FromMilliseconds(Math.Clamp(shortestMs / 4.0, 10.0, 250.0));
        try
        {
            while (!token.IsCancellationRequested)
            {
                if (activity.Age >= _datagramLifetimeTimeout || activity.Idle >= _datagramIdleTimeout)
                {
                    terminal.TimedOut = true;
                    try { await relayCts.CancelAsync().ConfigureAwait(false); } catch (ObjectDisposedException) { }
                    return;
                }
                await Task.Delay(interval, token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
    }

    private async Task RelayUdpAsync(TunnelFlow flow, IUdpExitConnection connection, CancellationToken connectionToken)
    {
        using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(connectionToken, flow.ClosedToken);
        var activity = new DatagramActivity();
        var terminal = new DatagramTerminal();
        try
        {
            await TunnelMessageFraming.WriteMessageAsync(flow, UdpExitProtocol.EncodeStatus(UdpExitStatus.Success), relayCts.Token).ConfigureAwait(false);
            activity.Touch();
        }
        catch (Exception)
        {
            return;
        }
        Task watchdog = WatchDatagramLifetimeAsync(relayCts, activity, terminal, relayCts.Token);
        try
        {
            Task toExit = PumpUdpFlowToExitAsync(flow, connection, relayCts, activity, terminal);
            Task toClient = PumpUdpExitToFlowAsync(flow, connection, relayCts, activity, terminal);
            await Task.WhenAll(toExit, toClient).ConfigureAwait(false);
        }
        finally
        {
            if (!relayCts.IsCancellationRequested)
            {
                try { await relayCts.CancelAsync().ConfigureAwait(false); } catch (ObjectDisposedException) { }
            }
            try { await watchdog.ConfigureAwait(false); } catch (Exception) { }
        }
        UdpExitStatus? status = terminal.TimedOut ? UdpExitStatus.Timeout : terminal.Status;
        bool sentStatus = false;
        if (status is not null)
        {
            using var statusCts = CancellationTokenSource.CreateLinkedTokenSource(flow.ClosedToken);
            statusCts.CancelAfter(TimeSpan.FromMilliseconds(500));
            sentStatus = await TryWriteDatagramStatusAsync(flow, udp: true, status.Value, statusCts.Token).ConfigureAwait(false);
        }
        await TryCompleteWritesAsync(flow).ConfigureAwait(false);
        if (sentStatus) await DrainAfterTerminalStatusAsync(flow, connectionToken).ConfigureAwait(false);
    }

    private async Task PumpUdpFlowToExitAsync(TunnelFlow flow, IUdpExitConnection connection, CancellationTokenSource relayCts, DatagramActivity activity, DatagramTerminal terminal)
    {
        CancellationToken token = relayCts.Token;
        try
        {
            while (!token.IsCancellationRequested)
            {
                (TunnelMessageReadStatus readStatus, byte[]? message) = await TunnelMessageFraming.ReadMessageAsync(flow, token).ConfigureAwait(false);
                if (readStatus is TunnelMessageReadStatus.EndOfStream)
                {
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                if (readStatus is TunnelMessageReadStatus.Truncated or TunnelMessageReadStatus.InvalidLength)
                {
                    terminal.TrySet(UdpExitStatus.InvalidRequest);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                if (readStatus is TunnelMessageReadStatus.Oversized)
                {
                    terminal.TrySet(UdpExitStatus.LimitExceeded);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                activity.Touch();
                if (!UdpExitProtocol.TryDecodeClientMessage(message, out UdpExitClientMessage? decoded, out UdpExitProtocolError error))
                {
                    terminal.TrySet(error == UdpExitProtocolError.Oversized ? UdpExitStatus.LimitExceeded : UdpExitStatus.InvalidRequest);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                switch (decoded)
                {
                    case UdpExitClientMessage.Close:
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        return;
                    case UdpExitClientMessage.Data data:
                        if (data.Payload.Length > UdpExitProtocol.MaxDatagramPayloadBytes)
                        {
                            terminal.TrySet(UdpExitStatus.LimitExceeded);
                            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                            return;
                        }
                        await connection.SendAsync(data.Payload, token).ConfigureAwait(false);
                        Interlocked.Add(ref _bytesToExit, data.Payload.Length);
                        activity.Touch();
                        break;
                    default:
                        terminal.TrySet(UdpExitStatus.InvalidRequest);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        return;
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (SocketException exception)
        {
            terminal.TrySet(exception.SocketErrorCode == SocketError.ConnectionRefused ? UdpExitStatus.Unreachable : UdpExitStatus.SocketFailed);
            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
        }
        catch (Exception)
        {
            terminal.TrySet(UdpExitStatus.SocketFailed);
            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
        }
    }

    // A batch holds up to two maximum-sized UDP replies so a reply always fits after a flush; the linger is only
    // used while a reply stream is active and stops once one TLS-record-sized batch is ready.
    private const int UdpWriteBatchBytes = 2 * (TunnelMessageFraming.LengthPrefixBytes + UdpExitProtocol.MaxDataMessageLength);
    private const int UdpWriteFlushThresholdBytes = 16 * 1024;
    private static readonly TimeSpan UdpWriteCoalesceDelay = TimeSpan.FromMilliseconds(2);
    private static readonly TimeSpan UdpRecentTrafficWindow = TimeSpan.FromMilliseconds(25);

    private static UdpExitStatus? ValidateUdpReply(UdpExitReceiveResult result)
    {
        if (result.Oversized) return UdpExitStatus.LimitExceeded;
        if (result.Length < 0 || result.Length > UdpExitProtocol.MaxDatagramPayloadBytes) return UdpExitStatus.SocketFailed;
        return null;
    }

    private static bool TryAppendUdpReply(TunnelMessageBatch batch, ReadOnlySpan<byte> payload)
        => batch.TryAppend(UdpExitProtocol.EncodeData(payload));

    private static async ValueTask<bool> TryFlushUdpRepliesAsync(TunnelFlow flow, TunnelMessageBatch batch, CancellationToken token)
    {
        try
        {
            await batch.FlushAsync(flow, token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException) { return false; }
        catch (Exception) { return false; }
    }

    private async Task PumpUdpExitToFlowAsync(TunnelFlow flow, IUdpExitConnection connection, CancellationTokenSource relayCts, DatagramActivity activity, DatagramTerminal terminal)
    {
        CancellationToken token = relayCts.Token;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(UdpExitProtocol.MaxDatagramPayloadBytes);
        using var batch = new TunnelMessageBatch(UdpWriteBatchBytes);
        Task<UdpExitReceiveResult>? pendingReceive = null;
        long lastFlushTimestamp = 0;
        int pendingPayloadBytes = 0;
        try
        {
            while (!token.IsCancellationRequested)
            {
                UdpExitReceiveResult result;
                try
                {
                    Task<UdpExitReceiveResult> receive = pendingReceive
                        ?? connection.ReceiveAsync(buffer.AsMemory(0, UdpExitProtocol.MaxDatagramPayloadBytes), token).AsTask();
                    pendingReceive = null;
                    result = await receive.ConfigureAwait(false);
                }
                catch (OperationCanceledException) { return; }
                catch (SocketException exception)
                {
                    terminal.TrySet(exception.SocketErrorCode == SocketError.ConnectionRefused ? UdpExitStatus.Unreachable : UdpExitStatus.SocketFailed);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                catch (Exception)
                {
                    terminal.TrySet(UdpExitStatus.SocketFailed);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                UdpExitStatus? invalid = ValidateUdpReply(result);
                if (invalid is not null)
                {
                    terminal.TrySet(invalid.Value);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                activity.Touch();
                if (!TryAppendUdpReply(batch, buffer.AsSpan(0, result.Length)))
                {
                    if (!await TryFlushUdpRepliesAsync(flow, batch, token).ConfigureAwait(false)) return;
                    Interlocked.Add(ref _bytesToClient, pendingPayloadBytes);
                    pendingPayloadBytes = 0;
                    lastFlushTimestamp = Stopwatch.GetTimestamp();
                    activity.Touch();
                    if (!TryAppendUdpReply(batch, buffer.AsSpan(0, result.Length)))
                    {
                        terminal.TrySet(UdpExitStatus.SocketFailed);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        return;
                    }
                }
                pendingPayloadBytes += result.Length;
                long now = Stopwatch.GetTimestamp();
                bool recentTraffic = lastFlushTimestamp != 0
                    && Stopwatch.GetElapsedTime(lastFlushTimestamp, now) < UdpRecentTrafficWindow;
                if (batch.Length < UdpWriteFlushThresholdBytes && (recentTraffic || batch.Count > 1))
                {
                    long deadline = now + (long)(UdpWriteCoalesceDelay.TotalSeconds * Stopwatch.Frequency);
                    while (batch.Length < UdpWriteFlushThresholdBytes)
                    {
                        TimeSpan remaining = Stopwatch.GetElapsedTime(Stopwatch.GetTimestamp(), deadline);
                        if (remaining <= TimeSpan.Zero) break;
                        Task<UdpExitReceiveResult> next = connection.ReceiveAsync(buffer.AsMemory(0, UdpExitProtocol.MaxDatagramPayloadBytes), token).AsTask();
                        Task completed = await Task.WhenAny(next, Task.Delay(remaining, token)).ConfigureAwait(false);
                        if (!ReferenceEquals(completed, next))
                        {
                            token.ThrowIfCancellationRequested();
                            pendingReceive = next;
                            break;
                        }
                        UdpExitReceiveResult extra;
                        try { extra = await next.ConfigureAwait(false); }
                        catch (OperationCanceledException) { return; }
                        catch (SocketException exception)
                        {
                            terminal.TrySet(exception.SocketErrorCode == SocketError.ConnectionRefused ? UdpExitStatus.Unreachable : UdpExitStatus.SocketFailed);
                            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                            return;
                        }
                        catch (Exception)
                        {
                            terminal.TrySet(UdpExitStatus.SocketFailed);
                            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                            return;
                        }
                        UdpExitStatus? extraInvalid = ValidateUdpReply(extra);
                        if (extraInvalid is not null)
                        {
                            terminal.TrySet(extraInvalid.Value);
                            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                            return;
                        }
                        activity.Touch();
                        if (!TryAppendUdpReply(batch, buffer.AsSpan(0, extra.Length)))
                        {
                            if (!await TryFlushUdpRepliesAsync(flow, batch, token).ConfigureAwait(false)) return;
                            Interlocked.Add(ref _bytesToClient, pendingPayloadBytes);
                            pendingPayloadBytes = 0;
                            lastFlushTimestamp = Stopwatch.GetTimestamp();
                            activity.Touch();
                            if (!TryAppendUdpReply(batch, buffer.AsSpan(0, extra.Length)))
                            {
                                terminal.TrySet(UdpExitStatus.SocketFailed);
                                await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                                return;
                            }
                        }
                        pendingPayloadBytes += extra.Length;
                    }
                }
                if (!await TryFlushUdpRepliesAsync(flow, batch, token).ConfigureAwait(false)) return;
                Interlocked.Add(ref _bytesToClient, pendingPayloadBytes);
                pendingPayloadBytes = 0;
                lastFlushTimestamp = Stopwatch.GetTimestamp();
                activity.Touch();
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            // A reply receive left pending by the coalescing window still owns the receive buffer; only return it
            // once that receive has observed cancellation.
            bool canReturnBuffer = true;
            if (pendingReceive is not null)
            {
                try { await pendingReceive.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
                catch (Exception) { }
                canReturnBuffer = pendingReceive.IsCompleted;
            }
            if (canReturnBuffer) ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task RelayIcmpAsync(TunnelFlow flow, IIcmpExitConnection connection, CancellationToken connectionToken)
    {
        using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(connectionToken, flow.ClosedToken);
        var activity = new DatagramActivity();
        var terminal = new DatagramTerminal();
        try
        {
            await TunnelMessageFraming.WriteMessageAsync(flow, IcmpExitProtocol.EncodeStatus(UdpExitStatus.Success), relayCts.Token).ConfigureAwait(false);
            activity.Touch();
        }
        catch (Exception)
        {
            return;
        }
        Task watchdog = WatchDatagramLifetimeAsync(relayCts, activity, terminal, relayCts.Token);
        try
        {
            long lastEchoTicks = 0;
            while (!relayCts.IsCancellationRequested)
            {
                (TunnelMessageReadStatus readStatus, byte[]? message) = await TunnelMessageFraming.ReadMessageAsync(flow, relayCts.Token).ConfigureAwait(false);
                if (readStatus is not TunnelMessageReadStatus.Message)
                {
                    if (readStatus is TunnelMessageReadStatus.Oversized) terminal.TrySet(UdpExitStatus.LimitExceeded);
                    else if (readStatus is TunnelMessageReadStatus.InvalidLength or TunnelMessageReadStatus.Truncated) terminal.TrySet(UdpExitStatus.InvalidRequest);
                    break;
                }
                activity.Touch();
                if (!IcmpExitProtocol.TryDecodeClientMessage(message, out IcmpExitClientMessage? decoded, out IcmpExitProtocolError error))
                {
                    terminal.TrySet(error == IcmpExitProtocolError.Oversized ? UdpExitStatus.LimitExceeded : UdpExitStatus.InvalidRequest);
                    break;
                }
                if (decoded is IcmpExitClientMessage.Close) break;
                if (decoded is not IcmpExitClientMessage.Data data)
                {
                    terminal.TrySet(UdpExitStatus.InvalidRequest);
                    break;
                }
                if (_icmpMinEchoInterval > TimeSpan.Zero && lastEchoTicks != 0)
                {
                    TimeSpan elapsed = Stopwatch.GetElapsedTime(lastEchoTicks);
                    if (elapsed < _icmpMinEchoInterval)
                        await Task.Delay(_icmpMinEchoInterval - elapsed, relayCts.Token).ConfigureAwait(false);
                }
                lastEchoTicks = Stopwatch.GetTimestamp();
                bool acquired = false;
                IcmpEchoReply reply = default;
                bool connectorFailed = false;
                try
                {
                    await _icmpEchoGate.WaitAsync(relayCts.Token).ConfigureAwait(false);
                    acquired = true;
                    using var echoCts = CancellationTokenSource.CreateLinkedTokenSource(relayCts.Token);
                    echoCts.CancelAfter(_icmpEchoTimeout);
                    reply = await connection.EchoAsync(data.Payload, echoCts.Token).AsTask().WaitAsync(echoCts.Token).ConfigureAwait(false);
                    Interlocked.Add(ref _bytesToExit, data.Payload.Length);
                }
                catch (OperationCanceledException) when (!relayCts.IsCancellationRequested)
                {
                    reply = default;
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception)
                {
                    connectorFailed = true;
                }
                finally
                {
                    if (acquired) _icmpEchoGate.Release();
                }
                if (reply.Received)
                {
                    if (reply.Payload.Length > IcmpExitProtocol.MaxEchoPayloadBytes)
                    {
                        terminal.TrySet(UdpExitStatus.LimitExceeded);
                        break;
                    }
                    try
                    {
                        await TunnelMessageFraming.WriteMessageAsync(flow, IcmpExitProtocol.EncodeData(reply.Payload.Span), relayCts.Token).ConfigureAwait(false);
                        Interlocked.Add(ref _bytesToClient, reply.Payload.Length);
                    }
                    catch (OperationCanceledException) { break; }
                    activity.Touch();
                }
                else
                {
                    try
                    {
                        await TunnelMessageFraming.WriteMessageAsync(flow, IcmpExitProtocol.EncodeStatus(UdpExitStatus.Unreachable), relayCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) { break; }
                }
                if (connectorFailed) break;
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception)
        {
            terminal.TrySet(UdpExitStatus.SocketFailed);
        }
        finally
        {
            if (!relayCts.IsCancellationRequested)
            {
                try { await relayCts.CancelAsync().ConfigureAwait(false); } catch (ObjectDisposedException) { }
            }
            try { await watchdog.ConfigureAwait(false); } catch (Exception) { }
        }
        UdpExitStatus? status = terminal.TimedOut ? UdpExitStatus.Timeout : terminal.Status;
        bool sentStatus = false;
        if (status is not null)
        {
            using var statusCts = CancellationTokenSource.CreateLinkedTokenSource(flow.ClosedToken);
            statusCts.CancelAfter(TimeSpan.FromMilliseconds(500));
            sentStatus = await TryWriteDatagramStatusAsync(flow, udp: false, status.Value, statusCts.Token).ConfigureAwait(false);
        }
        await TryCompleteWritesAsync(flow).ConfigureAwait(false);
        if (sentStatus) await DrainAfterTerminalStatusAsync(flow, connectionToken).ConfigureAwait(false);
    }

    private static async Task<bool> TryWriteDatagramStatusAsync(TunnelFlow flow, bool udp, UdpExitStatus status, CancellationToken cancellationToken)
    {
        try
        {
            byte[] message = udp ? UdpExitProtocol.EncodeStatus(status) : IcmpExitProtocol.EncodeStatus(status);
            await TunnelMessageFraming.WriteMessageAsync(flow, message, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static async Task TryCompleteWritesAsync(TunnelFlow flow)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
            await flow.CompleteWritesAsync(cts.Token).ConfigureAwait(false);
        }
        catch (Exception) { }
    }

    private static async Task DrainAfterTerminalStatusAsync(TunnelFlow flow, CancellationToken cancellationToken)
    {
        using var drainCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        drainCts.CancelAfter(TimeSpan.FromMilliseconds(500));
        byte[] buffer = new byte[64];
        try
        {
            while (await flow.ReadAsync(buffer, drainCts.Token).ConfigureAwait(false) > 0) { }
        }
        catch (Exception) { }
    }

    private static async ValueTask SafeDisposeConnectionAsync(ITcpExitConnection connection)
    {
        try { await connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private async Task RelayAsync(TunnelFlow flow, ITcpExitConnection connection, CancellationToken connectionToken)
    {
        using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(connectionToken, flow.ClosedToken);
        Task toExit = PumpFlowToExitAsync(flow, connection, relayCts);
        Task toClient = PumpExitToFlowAsync(connection, flow, relayCts);
        await Task.WhenAll(toExit, toClient).ConfigureAwait(false);
    }

    private async Task PumpFlowToExitAsync(TunnelFlow flow, ITcpExitConnection connection, CancellationTokenSource relayCts)
    {
        CancellationToken token = relayCts.Token;
        int bufferSize = _relayBufferSize;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
        try
        {
            while (!token.IsCancellationRequested)
            {
                int read;
                try { read = await flow.ReadAsync(buffer.AsMemory(0, bufferSize), token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
                catch (Exception) { await CancelQuietlyAsync(relayCts).ConfigureAwait(false); return; }
                if (read == 0)
                {
                    try { await connection.CompleteWritesAsync(token).ConfigureAwait(false); }
                    catch (OperationCanceledException) { }
                    catch (Exception) { await CancelQuietlyAsync(relayCts).ConfigureAwait(false); }
                    return;
                }
                Interlocked.Add(ref _bytesToExit, read);
                int offset = 0;
                while (offset < read)
                {
                    int written;
                    try { written = await connection.WriteAsync(buffer.AsMemory(offset, read - offset), token).ConfigureAwait(false); }
                    catch (OperationCanceledException) { return; }
                    catch (Exception) { await CancelQuietlyAsync(relayCts).ConfigureAwait(false); return; }
                    if (written <= 0) { await CancelQuietlyAsync(relayCts).ConfigureAwait(false); return; }
                    offset += written;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task PumpExitToFlowAsync(ITcpExitConnection connection, TunnelFlow flow, CancellationTokenSource relayCts)
    {
        CancellationToken token = relayCts.Token;
        int bufferSize = _relayBufferSize;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
        try
        {
            while (!token.IsCancellationRequested)
            {
                int read;
                try { read = await connection.ReadAsync(buffer.AsMemory(0, bufferSize), token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
                catch (Exception) { await CancelQuietlyAsync(relayCts).ConfigureAwait(false); return; }
                if (read == 0)
                {
                    try { await flow.CompleteWritesAsync(token).ConfigureAwait(false); }
                    catch (OperationCanceledException) { }
                    catch (Exception) { await CancelQuietlyAsync(relayCts).ConfigureAwait(false); }
                    return;
                }
                Interlocked.Add(ref _bytesToClient, read);
                try { await flow.WriteAsync(buffer.AsMemory(0, read), token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
                catch (Exception) { await CancelQuietlyAsync(relayCts).ConfigureAwait(false); return; }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async ValueTask CancelQuietlyAsync(CancellationTokenSource source)
    {
        try { await source.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    /// <summary>Returns a consistent snapshot of engine-owned counters.</summary>
    public TunnelServerSessionStats GetStats()
    {
        long windowStalls;
        double windowStallMs;
        lock (_windowGate)
        {
            windowStalls = Interlocked.Read(ref _completedWindowStalls);
            windowStallMs = _completedWindowStallMilliseconds;
        }
        foreach (TunnelFlowMuxConnection mux in _activeMuxes.Keys)
        {
            windowStalls += mux.FlowWindowStalls;
            windowStallMs += mux.FlowWindowStallMilliseconds;
        }
        return new TunnelServerSessionStats(
            Interlocked.Read(ref _acceptedSessions),
            Interlocked.Read(ref _activeSessions),
            Interlocked.Read(ref _refusedSessions),
            Interlocked.Read(ref _handshakeFailures),
            Interlocked.Read(ref _admissionFailures),
            Interlocked.Read(ref _protocolViolations),
            Interlocked.Read(ref _transportFailures),
            Interlocked.Read(ref _flowsOpened),
            Interlocked.Read(ref _flowsRefused),
            Interlocked.Read(ref _activeFlows),
            Interlocked.Read(ref _bytesToExit),
            Interlocked.Read(ref _bytesToClient))
        {
            FlowWindowStalls = windowStalls,
            FlowWindowStallMilliseconds = windowStallMs,
        };
    }

    /// <summary>Stops admitting, cancels every tracked session and waits for them to finish. Idempotent.</summary>
    public async ValueTask DisposeAsync()
    {
        lock (_admissionGate)
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        }
        var failures = new List<Exception>();
        try { await _stopCts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        Task[] sessions = _sessions.Values.ToArray();
        if (sessions.Length > 0)
        {
            try { await Task.WhenAll(sessions).ConfigureAwait(false); }
            catch (Exception exception) { failures.Add(exception); }
        }
        try { _stopCts.Dispose(); } catch (Exception) { }
        if (failures.Count == 1) ExceptionDispatchInfo.Capture(failures[0]).Throw();
        if (failures.Count > 1) throw new AggregateException("Disposing the shared tunnel server failed.", failures);
    }
}
