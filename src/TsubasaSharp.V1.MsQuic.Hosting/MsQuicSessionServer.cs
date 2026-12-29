using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.Session;

namespace TsubasaSharp.V1.MsQuic.Hosting;

/// <summary>
/// Direct, opt-in MsQuic TS1 server: a TLS 1.3 QUIC stream is admitted by a bounded bearer preamble
/// authenticated with the existing <see cref="BearerTokenService"/> before a TS1 session exists.
/// No HTTP/3 cover, alternate carrier or unauthenticated carrier path is offered.
/// </summary>
public sealed class MsQuicSessionServer : IAsyncDisposable
{
    private sealed class ConnectionRun(MsQuicConnection connection)
    {
        internal MsQuicConnection Connection { get; } = connection;
        internal MsQuicHostConnection? Carrier { get; set; }
    }

    private readonly MsQuicServerOptions _options;
    private readonly MsQuicListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly ConcurrentDictionary<ConnectionRun, byte> _runs = new();
    private readonly ConcurrentDictionary<Task, byte> _tasks = new();
    private int _liveConnections;
    private int _acceptedSessions;
    private int _deniedConnections;
    private int _activeSessions;
    private int _disposed;
    private Exception? _acceptLoopFailure;

    private MsQuicSessionServer(MsQuicServerOptions options, MsQuicListener listener)
    {
        _options = options;
        _listener = listener;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    /// <summary>Starts a direct MsQuic listener and its authenticated TS1 session accept loop.</summary>
    /// <exception cref="MsQuicHostRuntimeException">The loaded native MsQuic runtime is missing, unsupported or uses Schannel.</exception>
    /// <exception cref="ArgumentException">The supplied options are invalid.</exception>
    public static async Task<MsQuicSessionServer> StartAsync(MsQuicServerOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        MsQuicHostRuntime.EnsureSupported();
        var listenerOptions = new MsQuicListenerOptions
        {
            ListenEndPoint = options.ListenEndPoint,
            ConnectionOptionsCallback = (_, _) => ValueTask.FromResult(CreateConnectionOptions(options)),
        };
        listenerOptions.ApplicationProtocols.Add(MsQuicHostProtocol.Alpn);
        MsQuicListener listener = await MsQuicListener.ListenAsync(listenerOptions, cancellationToken).ConfigureAwait(false);
        return new MsQuicSessionServer(options, listener);
    }

    /// <summary>The actual listener endpoint, including the assigned port when port 0 was requested.</summary>
    public IPEndPoint LocalEndPoint => _listener.LocalEndPoint;

    /// <summary>Number of connections that completed bearer admission and entered a TS1 session.</summary>
    public int AcceptedSessions => Volatile.Read(ref _acceptedSessions);

    /// <summary>Number of connections denied before TS1 admission (bad credential, protocol violation, capacity or timeout).</summary>
    public int DeniedConnections => Volatile.Read(ref _deniedConnections);

    /// <summary>Number of admitted sessions whose handler is currently running.</summary>
    public int ActiveSessions => Volatile.Read(ref _activeSessions);

    internal Exception? AcceptLoopFailure => Volatile.Read(ref _acceptLoopFailure);

    /// <summary>Stops the listener, cancels active authenticated sessions and releases owned Quic connections.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        try { await _listener.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception) { }

        ConnectionRun[] runs = _runs.Keys.ToArray();
        foreach (ConnectionRun run in runs)
        {
            try { run.Carrier?.Abort(); } catch (Exception) { }
        }
        Task[] closes = runs.Select(static run => CloseSafelyAsync(run.Connection, MsQuicHostProtocol.ServerShutdownCloseCode).AsTask()).ToArray();
        try
        {
            if (closes.Length != 0) await Task.WhenAll(closes).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch (Exception) { }

        Task[] tasks = _tasks.Keys.ToArray();
        try
        {
            if (tasks.Length != 0) await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (Exception) { }
    }

    private static MsQuicServerConnectionOptions CreateConnectionOptions(MsQuicServerOptions options)
    {
        return new MsQuicServerConnectionOptions
        {
            EnableDatagrams = false,
            IdleTimeout = options.IdleTimeout,
            ServerAuthenticationOptions = new SslServerAuthenticationOptions
            {
                ServerCertificate = options.ServerCertificate!,
                ServerCertificateContext = options.ServerCertificateContext,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [MsQuicHostProtocol.Alpn],
            },
        };
    }

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                MsQuicConnection connection;
                try
                {
                    connection = await _listener.AcceptConnectionAsync(_cts.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (_cts.IsCancellationRequested || ex is ObjectDisposedException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Volatile.Write(ref _acceptLoopFailure, ex);
                    break;
                }

                if (_cts.IsCancellationRequested)
                {
                    await CloseSafelyAsync(connection, MsQuicHostProtocol.ServerShutdownCloseCode).ConfigureAwait(false);
                    break;
                }

                int live = Interlocked.Increment(ref _liveConnections);
                if (live > _options.MaxConcurrentSessions)
                {
                    Interlocked.Decrement(ref _liveConnections);
                    Interlocked.Increment(ref _deniedConnections);
                    await CloseSafelyAsync(connection, MsQuicHostProtocol.CapacityExceededCloseCode).ConfigureAwait(false);
                    continue;
                }

                var run = new ConnectionRun(connection);
                _runs.TryAdd(run, 0);
                Task task = RunConnectionAsync(run);
                _tasks.TryAdd(task, 0);
                _ = task.ContinueWith(static (completed, state) => ((ConcurrentDictionary<Task, byte>)state!).TryRemove(completed, out _), _tasks, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (Exception ex)
        {
            Volatile.Write(ref _acceptLoopFailure, ex);
        }
    }

    private async Task RunConnectionAsync(ConnectionRun run)
    {
        try
        {
            await HandleConnectionAsync(run).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // The connection-scoped handler has already performed cleanup when possible. A failure here
            // must remain contained to this connection and must not fault the accept loop.
        }
        finally
        {
            _runs.TryRemove(run, out _);
            Interlocked.Decrement(ref _liveConnections);
        }
    }

    private async Task HandleConnectionAsync(ConnectionRun run)
    {
        MsQuicConnection connection = run.Connection;
        MsQuicStream? stream = null;
        MsQuicHostConnection? carrier = null;
        Ts1Session? session = null;
        using var connectionCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        bool authSucceeded = false;
        long closeCode = MsQuicHostProtocol.ProtocolViolationCloseCode;

        try
        {
            if (!string.Equals(connection.NegotiatedApplicationProtocol.ToString(), MsQuicHostProtocol.AlpnText, StringComparison.Ordinal))
            {
                Interlocked.Increment(ref _deniedConnections);
                return;
            }

            try
            {
                using var admissionCts = CancellationTokenSource.CreateLinkedTokenSource(connectionCts.Token);
                admissionCts.CancelAfter(_options.AuthenticationTimeout);
                stream = await connection.AcceptInboundStreamAsync(admissionCts.Token).ConfigureAwait(false);
                string token = await MsQuicHostProtocol.ReadAdmissionRequestAsync(stream, admissionCts.Token).ConfigureAwait(false);
                BearerTokenAuthenticationResult authentication = await _options.Authenticator!.AuthenticateAsync(token, admissionCts.Token).ConfigureAwait(false);
                if (!authentication.Succeeded)
                {
                    Interlocked.Increment(ref _deniedConnections);
                    closeCode = MsQuicHostProtocol.AuthenticationRejectedCloseCode;
                    await TryRejectAdmissionAsync(stream).ConfigureAwait(false);
                    return;
                }

                MsQuicTs1Carrier rawCarrier = MsQuicTs1Carrier.CreateReliableStream(
                    connection, stream, _options.MaxPacketSize, Ts1CarrierSecurityEvidence.Tls13Authenticated);
                carrier = new MsQuicHostConnection(rawCarrier);
                run.Carrier = carrier;
                session = Ts1ServerSession.Create(carrier, _options.SessionOptions, tickIntervalMs: _options.TickIntervalMs);
                await MsQuicHostProtocol.WriteAdmissionResponseAsync(stream, MsQuicHostProtocol.Accepted, admissionCts.Token).ConfigureAwait(false);
                authSucceeded = true;
                closeCode = 0;
            }
            catch (OperationCanceledException) when (connectionCts.IsCancellationRequested)
            {
                return;
            }
            catch (OperationCanceledException)
            {
                Interlocked.Increment(ref _deniedConnections);
                closeCode = MsQuicHostProtocol.ProtocolViolationCloseCode;
                await TryRejectAdmissionAsync(stream).ConfigureAwait(false);
                return;
            }
            catch (MsQuicHostProtocolException)
            {
                Interlocked.Increment(ref _deniedConnections);
                closeCode = MsQuicHostProtocol.ProtocolViolationCloseCode;
                await TryRejectAdmissionAsync(stream).ConfigureAwait(false);
                return;
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _deniedConnections);
                closeCode = MsQuicHostProtocol.ProtocolViolationCloseCode;
                await TryRejectAdmissionAsync(stream).ConfigureAwait(false);
                return;
            }

            Interlocked.Increment(ref _acceptedSessions);
            Interlocked.Increment(ref _activeSessions);
            try
            {
                await _options.Handler!(session, connectionCts.Token).ConfigureAwait(false);
                if (_cts.IsCancellationRequested) closeCode = MsQuicHostProtocol.ServerShutdownCloseCode;
            }
            catch (OperationCanceledException) when (connectionCts.IsCancellationRequested)
            {
                closeCode = _cts.IsCancellationRequested ? MsQuicHostProtocol.ServerShutdownCloseCode : MsQuicHostProtocol.HandlerFailureCloseCode;
            }
            catch (Exception)
            {
                closeCode = _cts.IsCancellationRequested ? MsQuicHostProtocol.ServerShutdownCloseCode : MsQuicHostProtocol.HandlerFailureCloseCode;
            }
            finally
            {
                Interlocked.Decrement(ref _activeSessions);
            }
        }
        finally
        {
            if (_cts.IsCancellationRequested) closeCode = MsQuicHostProtocol.ServerShutdownCloseCode;
            if (authSucceeded && stream is not null)
            {
                try { stream.CompleteWrites(); } catch (Exception) { }
            }
            if (session is not null)
            {
                try { await session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            else if (carrier is not null)
            {
                try { await carrier.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (stream is not null)
            {
                try { await stream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            try { await connection.CloseAsync(closeCode, CancellationToken.None).ConfigureAwait(false); } catch (Exception) { }
            try { await connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private static async ValueTask TryRejectAdmissionAsync(MsQuicStream? stream)
    {
        if (stream is null) return;
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await MsQuicHostProtocol.WriteAdmissionResponseAsync(stream, MsQuicHostProtocol.Rejected, timeout.Token).ConfigureAwait(false);
            try { stream.CompleteWrites(); } catch (Exception) { }
        }
        catch (Exception) { }
    }

    private static async ValueTask CloseSafelyAsync(MsQuicConnection connection, long closeCode)
    {
        try { await connection.CloseAsync(closeCode, CancellationToken.None).ConfigureAwait(false); } catch (Exception) { }
        try { await connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }
}