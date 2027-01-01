using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using Lingran.Auth;
using Lingran.Exit;
using Lingran.StreamCore.Security;

namespace Lingran.TlsTcp;

/// <summary>Immutable diagnostic snapshot of one <see cref="TlsTcpServer"/> instance.</summary>
public sealed record TlsTcpServerStats(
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
/// Explicit T1 server engine: a real TCP listener whose connections are authenticated by TLS 1.3 with ALPN
/// ts1-tls-tcp/1 (through the injected <see cref="ITlsTcpStreamFactory"/>), admitted once with the existing TS1Q
/// bearer protocol inside TLS, and multiplexed with <see cref="TlsTcpMuxConnection"/>. Each admitted flow is
/// authorized by the existing <see cref="ITcpExitAuthorizer"/> and connected by the existing <see cref="ITcpExitConnector"/>
/// with the unchanged TcpExit request format. It carries TCP exit flows only (no UDP exit, no DATAGRAM); a
/// failed handshake, admission or protocol violation closes that TCP/TLS connection without any fallback.
/// </summary>
public sealed class TlsTcpServer : IAsyncDisposable
{
    private readonly TlsTcpServerOptions _options;
    private readonly BearerTokenService _authenticator;
    private readonly ITcpExitAuthorizer _authorizer;
    private readonly ITcpExitConnector _connector;
    private readonly CancellationTokenSource _stopCts = new();
    private readonly ConcurrentDictionary<long, Task> _sessions = new();
    private TcpListener? _listener;
    private Task? _acceptTask;
    private IPEndPoint? _localEndPoint;
    private long _nextSessionId;
    private int _started;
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
    private readonly ConcurrentDictionary<TlsTcpMuxConnection, byte> _activeMuxes = new();
    private long _completedWindowStalls;
    private double _completedWindowStallMilliseconds;

    public TlsTcpServer(TlsTcpServerOptions options, BearerTokenService authenticator, ITcpExitAuthorizer authorizer, ITcpExitConnector connector)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(authenticator);
        ArgumentNullException.ThrowIfNull(authorizer);
        ArgumentNullException.ThrowIfNull(connector);
        options.Validate();
        _options = options;
        _authenticator = authenticator;
        _authorizer = authorizer;
        _connector = connector;
    }

    /// <summary>The bound listener endpoint after <see cref="StartAsync"/>; null before start and after dispose.</summary>
    public IPEndPoint? LocalEndPoint => Volatile.Read(ref _localEndPoint);

    /// <summary>Binds the real TCP listener and starts accepting connections. Can be called only once.</summary>
    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The T1 server can only be started once.");
        cancellationToken.ThrowIfCancellationRequested();
        var listener = new TcpListener(_options.BindAddress, _options.Port);
        try
        {
            listener.Start(backlog: 512);
            _listener = listener;
            Volatile.Write(ref _localEndPoint, (IPEndPoint)listener.LocalEndpoint);
            _acceptTask = Task.Run(AcceptLoopAsync);
            return Task.CompletedTask;
        }
        catch
        {
            listener.Stop();
            throw;
        }
    }

    private async Task AcceptLoopAsync()
    {
        CancellationToken token = _stopCts.Token;
        TcpListener listener = _listener!;
        while (!token.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                return;
            }
            catch (ObjectDisposedException) when (token.IsCancellationRequested)
            {
                return;
            }
            catch (SocketException) when (token.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                if (token.IsCancellationRequested) return;
                continue;
            }
            long active = Interlocked.Increment(ref _activeSessions);
            if (active > _options.MaxConcurrentSessions)
            {
                Interlocked.Decrement(ref _activeSessions);
                Interlocked.Increment(ref _refusedSessions);
                try { client.Dispose(); } catch (Exception) { }
                continue;
            }
            long id = Interlocked.Increment(ref _nextSessionId);
            Task task = RunSessionTrackedAsync(id, client);
            _sessions[id] = task;
            if (task.IsCompleted) _sessions.TryRemove(id, out _);
        }
    }

    private async Task RunSessionTrackedAsync(long id, TcpClient client)
    {
        try
        {
            await RunSessionAsync(client, _stopCts.Token).ConfigureAwait(false);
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

    private async Task RunSessionAsync(TcpClient client, CancellationToken stoppingToken)
    {
        Stream? stream = null;
        TlsTcpMuxConnection? mux = null;
        try
        {
            client.NoDelay = true;
            Stream transport = client.GetStream();
            using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                handshakeCts.CancelAfter(_options.HandshakeTimeout);
                try
                {
                    TlsTcpServerCertificate material = await _options.CertificateProvider(handshakeCts.Token).ConfigureAwait(false);
                    ArgumentNullException.ThrowIfNull(material);
                    if (material.Certificate is null || !material.Certificate.HasPrivateKey)
                        throw new TlsTcpAuthenticationException("server.certificate_invalid", "The T1 server certificate lacks its private key.");
                    stream = await _options.StreamFactory.AuthenticateAsServerAsync(transport,
                        new TlsTcpServerAuthenticationOptions
                        {
                            ServerCertificate = material.Certificate,
                            IntermediateCertificates = material.IntermediateCertificates ?? [],
                            ServerCertificateContext = material.ServerCertificateContext,
                        }, handshakeCts.Token).ConfigureAwait(false);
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
                admissionCts.CancelAfter(_options.AdmissionTimeout);
                try
                {
                    _ = await StreamCoreTlsAdmission.AcceptAsync(stream, _authenticator, admissionCts.Token).ConfigureAwait(false);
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
            var muxOptions = new TlsTcpMuxOptions
            {
                FlowReceiveWindowBytes = _options.FlowReceiveWindowBytes,
                MaxConcurrentFlows = _options.MaxConcurrentFlowsPerConnection,
                IdleTimeout = _options.IdleTimeout,
                FlowOpenTimeout = TimeSpan.FromSeconds(10),
            };
            mux = new TlsTcpMuxConnection(stream, false, muxOptions, HandleOpenAsync, OnMuxClosed, () => SafeDispose(stream));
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
                _completedWindowStalls += mux.FlowWindowStalls;
                _completedWindowStallMilliseconds += mux.FlowWindowStallMilliseconds;
                try { await mux.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            else if (stream is not null)
            {
                SafeDispose(stream);
            }
            try { client.Dispose(); } catch (Exception) { }
        }
    }

    private void OnMuxClosed(Exception? exception)
    {
        if (exception is TlsTcpProtocolException) Interlocked.Increment(ref _protocolViolations);
        else if (exception is not null) Interlocked.Increment(ref _transportFailures);
    }

    private static void SafeDispose(IDisposable disposable)
    {
        try { disposable.Dispose(); } catch (Exception) { }
    }

    private async ValueTask<TlsTcpServerOpenOutcome> HandleOpenAsync(TlsTcpMuxFlow flow, uint flowId, TcpExitRequest request)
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
            return TlsTcpServerOpenOutcome.Rejected(TcpExitStatus.Denied);
        }
        if (flow.ClosedToken.IsCancellationRequested) return TlsTcpServerOpenOutcome.Rejected(TcpExitStatus.Unavailable);
        if (Interlocked.Increment(ref _activeFlows) > _options.MaxConcurrentFlows)
        {
            Interlocked.Decrement(ref _activeFlows);
            Interlocked.Increment(ref _flowsRefused);
            return TlsTcpServerOpenOutcome.Rejected(TcpExitStatus.LimitExceeded);
        }
        flow.RegisterClosed(() => Interlocked.Decrement(ref _activeFlows));
        ITcpExitConnection? connection = null;
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(flow.ClosedToken);
            connectCts.CancelAfter(_options.ConnectTimeout);
            connection = await _connector.ConnectAsync(request, connectCts.Token).ConfigureAwait(false);
            if (connection is null)
            {
                Interlocked.Increment(ref _flowsRefused);
                return TlsTcpServerOpenOutcome.Rejected(TcpExitStatus.ConnectFailed);
            }
            Interlocked.Increment(ref _flowsOpened);
            ITcpExitConnection owned = connection;
            int released = 0;
            ValueTask ReleaseAsync()
            {
                if (Interlocked.Exchange(ref released, 1) != 0) return ValueTask.CompletedTask;
                return SafeDisposeConnectionAsync(owned);
            }
            return new TlsTcpServerOpenOutcome(TcpExitStatus.Success, (openedFlow, ct) => RelayAsync(openedFlow, owned, ct), ReleaseAsync);
        }
        catch (OperationCanceledException)
        {
            Interlocked.Increment(ref _flowsRefused);
            return TlsTcpServerOpenOutcome.Rejected(flow.ClosedToken.IsCancellationRequested ? TcpExitStatus.Unavailable : TcpExitStatus.Timeout);
        }
        catch (SocketException exception)
        {
            Interlocked.Increment(ref _flowsRefused);
            return TlsTcpServerOpenOutcome.Rejected(exception.SocketErrorCode == SocketError.ConnectionRefused ? TcpExitStatus.ConnectionRefused : TcpExitStatus.ConnectFailed);
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _flowsRefused);
            return TlsTcpServerOpenOutcome.Rejected(TcpExitStatus.ConnectFailed);
        }
    }

    private static async ValueTask SafeDisposeConnectionAsync(ITcpExitConnection connection)
    {
        try { await connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private async Task RelayAsync(TlsTcpMuxFlow flow, ITcpExitConnection connection, CancellationToken connectionToken)
    {
        using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(connectionToken, flow.ClosedToken);
        Task toExit = PumpFlowToExitAsync(flow, connection, relayCts);
        Task toClient = PumpExitToFlowAsync(connection, flow, relayCts);
        await Task.WhenAll(toExit, toClient).ConfigureAwait(false);
    }

    private async Task PumpFlowToExitAsync(TlsTcpMuxFlow flow, ITcpExitConnection connection, CancellationTokenSource relayCts)
    {
        CancellationToken token = relayCts.Token;
        int bufferSize = _options.RelayBufferSize;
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

    private async Task PumpExitToFlowAsync(ITcpExitConnection connection, TlsTcpMuxFlow flow, CancellationTokenSource relayCts)
    {
        CancellationToken token = relayCts.Token;
        int bufferSize = _options.RelayBufferSize;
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
    public TlsTcpServerStats GetStats()
    {
        long windowStalls = Interlocked.Read(ref _completedWindowStalls);
        double windowStallMs = _completedWindowStallMilliseconds;
        foreach (TlsTcpMuxConnection mux in _activeMuxes.Keys)
        {
            windowStalls += mux.FlowWindowStalls;
            windowStallMs += mux.FlowWindowStallMilliseconds;
        }
        return new TlsTcpServerStats(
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

    /// <summary>Stops accepting, cancels sessions, closes every socket and waits for owned tasks to finish.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        var failures = new List<Exception>();
        try { await _stopCts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        try { _listener?.Stop(); } catch (Exception) { }
        Task? accept = _acceptTask;
        if (accept is not null)
        {
            try { await accept.ConfigureAwait(false); } catch (Exception) { }
        }
        Task[] sessions = _sessions.Values.ToArray();
        if (sessions.Length > 0)
        {
            try { await Task.WhenAll(sessions).ConfigureAwait(false); }
            catch (Exception exception) { failures.Add(exception); }
        }
        Volatile.Write(ref _localEndPoint, null);
        try { _stopCts.Dispose(); } catch (Exception) { }
        if (failures.Count == 1) ExceptionDispatchInfo.Capture(failures[0]).Throw();
        if (failures.Count > 1) throw new AggregateException("Disposing the T1 server failed.", failures);
    }
}
