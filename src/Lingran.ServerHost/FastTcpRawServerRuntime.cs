using System.Collections.Concurrent;
using System.Net.Security;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.ServerHost;

/// <summary>
/// Owns the explicitly opted-in raw FastTCP listener for a streamCoreV1 host: accepts raw-carried appearance
/// sessions from FastTcpRawListener, authenticates TLS 1.3 + ALPN ts1-streamcore/1 + TS1Q with the same cover
/// certificate and bearer store as the UDP/T1 listeners, then hands the authenticated session to the shared
/// TcpExit relay (allow-list + connector). No raw provider is opened when this runtime is not constructed.
/// </summary>
internal sealed class FastTcpRawServerRuntime : IAsyncDisposable
{
    private static readonly bool RawDiag = string.Equals(Environment.GetEnvironmentVariable("LINGRAN_FASTTCP_RAW_DIAG"), "1", StringComparison.Ordinal);
    private static void Diag(string message)
    {
        if (RawDiag) Console.Error.WriteLine("raw-fasttcp-diag[" + Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture) + "]: " + message);
    }

    private readonly FastTcpRawListener _listener;
    private readonly StreamCoreServerHost.SessionProcessor _processor;
    private readonly StreamCoreServerSettings _settings;
    private readonly StreamCoreCoverCertificateSource _certificateSource;
    private readonly ProtocolConfig _protocolConfig;
    private readonly TunnelSessionServer? _muxServer;
    private readonly CancellationTokenSource _stopCts = new();
    private readonly Task _acceptLoop;
    private readonly ConcurrentDictionary<Task, byte> _sessions = new();
    private readonly int _maxConcurrentSessions;
    private int _activeSessions;
    private long _acceptedSessions;
    private long _rejectedSessions;
    private int _disposed;
    private Exception? _lastAcceptError;
    private Exception? _lastSessionError;

    internal FastTcpRawServerRuntime(
        FastTcpRawListener listener,
        StreamCoreServerHost.SessionProcessor processor,
        StreamCoreServerSettings settings,
        StreamCoreCoverCertificateSource certificateSource,
        ProtocolConfig protocolConfig,
        int maxConcurrentSessions,
        FastTcpRawProtocolProfile protocolProfile)
    {
        _listener = listener ?? throw new ArgumentNullException(nameof(listener));
        _processor = processor ?? throw new ArgumentNullException(nameof(processor));
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _certificateSource = certificateSource ?? throw new ArgumentNullException(nameof(certificateSource));
        _protocolConfig = protocolConfig ?? throw new ArgumentNullException(nameof(protocolConfig));
        _maxConcurrentSessions = maxConcurrentSessions;
        if (protocolProfile == FastTcpRawProtocolProfile.LossyWan)
        {
            _muxServer = new TunnelSessionServer(new TunnelEstablishedServerOptions
            {
                Authorizer = settings.Authorizer,
                Connector = RawDiag ? new DiagConnector(settings.Connector) : settings.Connector,
                MuxOptions = TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile(settings.MaxConcurrentFlowsPerConnection),
                MaxConcurrentSessions = maxConcurrentSessions,
                MaxConcurrentFlows = settings.MaxConcurrentFlows,
                RelayBufferSize = 256 * 1024,
                ConnectTimeout = settings.ConnectTimeout,
            });
        }
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    internal FastTcpRawListener Listener => _listener;
    internal TunnelSessionServer? MuxServer => _muxServer;
    internal int ActiveSessions => Volatile.Read(ref _activeSessions);
    internal long AcceptedSessions => Interlocked.Read(ref _acceptedSessions);
    internal long RejectedSessions => Interlocked.Read(ref _rejectedSessions);
    internal Exception? LastAcceptError => Volatile.Read(ref _lastAcceptError);
    internal Exception? LastSessionError => Volatile.Read(ref _lastSessionError);

    private async Task AcceptLoopAsync()
    {
        CancellationToken token = _stopCts.Token;
        try
        {
            while (!token.IsCancellationRequested)
            {
                FakeTcpStreamCoreAcceptedSession accepted = await _listener.AcceptAsync(token).ConfigureAwait(false);
                if (Interlocked.Increment(ref _activeSessions) > _maxConcurrentSessions)
                {
                    Interlocked.Decrement(ref _activeSessions);
                    Interlocked.Increment(ref _rejectedSessions);
                    try { await accepted.Transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    continue;
                }
                Interlocked.Increment(ref _acceptedSessions);
                Diag("accept-loop session accepted active=" + Volatile.Read(ref _activeSessions) + " accepted=" + Interlocked.Read(ref _acceptedSessions) + " rejected=" + Interlocked.Read(ref _rejectedSessions));
                Task sessionTask = Task.Run(() => HandleSessionAsync(accepted), CancellationToken.None);
                _sessions.TryAdd(sessionTask, 0);
                _ = sessionTask.ContinueWith(completed =>
                {
                    _sessions.TryRemove(completed, out _);
                    Interlocked.Decrement(ref _activeSessions);
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            Volatile.Write(ref _lastAcceptError, exception);
            Diag("accept-loop failed error=" + exception.GetType().Name + ": " + exception.Message + " inner=" + (exception.InnerException?.GetType().Name + ": " + exception.InnerException?.Message));
        }
    }

    private async Task HandleSessionAsync(FakeTcpStreamCoreAcceptedSession accepted)
    {
        CancellationToken token = _stopCts.Token;
        StreamCoreTlsSession? tlsSession = null;
        string diagStage = "certificate";
        try
        {
            Diag("session handler start");
            StreamCoreServerCertificate certificate = await _certificateSource.GetCurrentAsync(token).ConfigureAwait(false);
            diagStage = "tls-admission";
            StreamCoreTlsServerOptions tlsOptions = new()
            {
                ServerCertificate = certificate.Certificate,
                ServerCertificateContext = certificate.Context,
                ServerIntermediateCertificates = certificate.Chain
                    .Where(item => !item.RawDataMemory.Span.SequenceEqual(certificate.Certificate.RawDataMemory.Span)).ToArray(),
                TlsBackend = _settings.TlsBackend,
                Authenticator = _settings.Authenticator,
                HandshakeTimeout = _settings.HandshakeTimeout,
                AdmissionTimeout = _settings.AdmissionTimeout,
                ProtocolConfig = _protocolConfig,
            };
            Diag("session tls-admission start tlsBackend=" + _settings.TlsBackend + " handshakeTimeout=" + _settings.HandshakeTimeout + " admissionTimeout=" + _settings.AdmissionTimeout);
            tlsSession = await StreamCoreTlsSecurity.CreateServerAsync(
                accepted.Transport, accepted.Context, tlsOptions, token).ConfigureAwait(false);
            Diag("session tls-admission ok mux=" + (_muxServer is not null));
            if (_muxServer is not null)
            {
                // The admitted tunnel server owns the TLS session from here on (on both success and refusal).
                TunnelSessionServer muxServer = _muxServer;
                StreamCoreTlsSession admitted = tlsSession;
                tlsSession = null;
                bool started = muxServer.TryStartAdmittedSession(admitted);
                Diag("session mux handoff started=" + started);
                return;
            }
            diagStage = "processor-serve";
            await _processor.ServeSessionAsync(new StreamCoreTlsHostSession(tlsSession), token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            Volatile.Write(ref _lastSessionError, exception);
            Diag("session failed at=" + diagStage + " error=" + exception.GetType().Name + ": " + exception.Message + " inner=" + (exception.InnerException?.GetType().Name + ": " + exception.InnerException?.Message));
        }
        finally
        {
            if (tlsSession is not null)
            {
                try { await tlsSession.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
        }
    }

    private sealed class DiagConnector(ITcpExitConnector inner) : ITcpExitConnector
    {
        public async ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
        {
            Diag("server target-connect start " + request.DestinationAddress + ":" + request.DestinationPort);
            try
            {
                ITcpExitConnection connection = await inner.ConnectAsync(request, cancellationToken).ConfigureAwait(false);
                Diag("server target-connect ok " + request.DestinationAddress + ":" + request.DestinationPort);
                return connection;
            }
            catch (Exception exception)
            {
                Diag("server target-connect failed " + request.DestinationAddress + ":" + request.DestinationPort + " error=" + exception.GetType().Name + ": " + exception.Message);
                throw;
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { await _stopCts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        try { await _listener.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        try { await _acceptLoop.ConfigureAwait(false); } catch (Exception) { }
        Task[] active = _sessions.Keys.ToArray();
        if (active.Length != 0)
        {
            Task all = Task.WhenAll(active);
            await Task.WhenAny(all, Task.Delay(TimeSpan.FromSeconds(2))).ConfigureAwait(false);
        }
        if (_muxServer is not null)
        {
            try { await _muxServer.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        _stopCts.Dispose();
    }
}
