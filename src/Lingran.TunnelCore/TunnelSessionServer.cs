using System.Buffers;
using System.Collections.Concurrent;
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
                statsProvider: () => tlsSession.GetStreamCoreStats());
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
            mux = new TunnelFlowMuxConnection(ownedTls, isClient: false, _muxOptions, HandleOpenAsync, OnMuxClosed, () => SafeDispose(ownedTls));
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
