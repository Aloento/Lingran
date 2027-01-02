using System.Collections.Concurrent;
using System.Net.Security;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Datagram;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.ServerHost;

/// <summary>
/// Owns the explicitly opted-in raw FastTCP listener for a streamCore host: accepts raw-carried appearance
/// sessions from FastTcpRawListener, authenticates TLS 1.3 + ALPN h3 + StreamCore admission with the same cover
/// certificate and bearer store as the UDP/TLS-TCP listeners, then hands the authenticated session to the shared
/// TcpExit relay (allow-list + connector). No raw provider is opened when this runtime is not constructed.
/// </summary>
internal sealed class FastTcpRawServerRuntime : IAsyncDisposable
{
    private readonly FastTcpRawListener _listener;
    private readonly StreamCoreServerHost.SessionProcessor _processor;
    private readonly StreamCoreServerSettings _settings;
    private readonly StreamCoreCoverCertificateSource _certificateSource;
    private readonly ProtocolConfig _protocolConfig;
    private readonly TunnelSessionServer? _muxServer;
    private readonly FastTcpDatagramServer _datagramServer;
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
        FastTcpRawProtocolProfile protocolProfile,
        ServerHostFastTcpRawOptions rawOptions,
        FastTcpAppearanceServerOptions appearanceOptions)
    {
        _listener = listener ?? throw new ArgumentNullException(nameof(listener));
        _processor = processor ?? throw new ArgumentNullException(nameof(processor));
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _certificateSource = certificateSource ?? throw new ArgumentNullException(nameof(certificateSource));
        _protocolConfig = protocolConfig ?? throw new ArgumentNullException(nameof(protocolConfig));
        ArgumentNullException.ThrowIfNull(rawOptions);
        ArgumentNullException.ThrowIfNull(appearanceOptions);
        _maxConcurrentSessions = maxConcurrentSessions;
        var datagramOptions = new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = rawOptions.UdpAuthorizer ?? settings.UdpAuthorizer,
            UdpConnector = rawOptions.UdpConnector ?? settings.UdpConnector,
            IcmpAuthorizer = rawOptions.IcmpAuthorizer ?? settings.IcmpAuthorizer,
            IcmpConnector = rawOptions.IcmpConnector ?? settings.IcmpConnector,
            ConnectTimeout = rawOptions.DatagramConnectTimeout ?? settings.ConnectTimeout,
            IdleTimeout = rawOptions.DatagramIdleTimeout,
            IcmpEchoTimeout = rawOptions.DatagramIcmpEchoTimeout,
            MaxAssociationsPerFlow = rawOptions.DatagramMaxAssociations,
            MaxAssociationsPerIp = rawOptions.DatagramMaxAssociations,
        };
        _datagramServer = new FastTcpDatagramServer(appearanceOptions, datagramOptions);
        _listener.Server.NativeDatagramHandler = _datagramServer.Accept;
        if (protocolProfile == FastTcpRawProtocolProfile.LossyWan)
        {
            _muxServer = new TunnelSessionServer(new TunnelEstablishedServerOptions
            {
                Authorizer = settings.Authorizer,
                Connector = settings.Connector,
                MuxOptions = TunnelFlowMuxOptions.CreateLossyWanAdaptiveFlowWindowProfile(settings.MaxConcurrentFlowsPerConnection),
                MaxConcurrentSessions = maxConcurrentSessions,
                MaxConcurrentFlows = settings.MaxConcurrentFlows,
                RelayBufferSize = 256 * 1024,
                ConnectTimeout = settings.ConnectTimeout,
            });
        }
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    internal FastTcpRawListener Listener => _listener;
    internal FastTcpDatagramServer DatagramServer => _datagramServer;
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
                FastTcpStreamCoreAcceptedSession accepted = await _listener.AcceptAsync(token).ConfigureAwait(false);
                if (Interlocked.Increment(ref _activeSessions) > _maxConcurrentSessions)
                {
                    Interlocked.Decrement(ref _activeSessions);
                    Interlocked.Increment(ref _rejectedSessions);
                    try { await accepted.Transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    continue;
                }
                Interlocked.Increment(ref _acceptedSessions);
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
        }
    }

    private async Task HandleSessionAsync(FastTcpStreamCoreAcceptedSession accepted)
    {
        CancellationToken token = _stopCts.Token;
        StreamCoreTlsSession? tlsSession = null;
        try
        {
            StreamCoreServerCertificate certificate = await _certificateSource.GetCurrentAsync(token).ConfigureAwait(false);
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
            tlsSession = await StreamCoreTlsSecurity.CreateServerAsync(
                accepted.Transport, accepted.Context, tlsOptions, token).ConfigureAwait(false);
            if (_muxServer is not null)
            {
                // The admitted tunnel server owns the TLS session from here on (on both success and refusal).
                TunnelSessionServer muxServer = _muxServer;
                StreamCoreTlsSession admitted = tlsSession;
                tlsSession = null;
                _ = muxServer.TryStartAdmittedSession(admitted);
                return;
            }
            await _processor.ServeSessionAsync(new StreamCoreTlsHostSession(tlsSession), token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            Volatile.Write(ref _lastSessionError, exception);
        }
        finally
        {
            if (tlsSession is not null)
            {
                try { await tlsSession.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { await _stopCts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        _listener.Server.NativeDatagramHandler = null;
        try { await _datagramServer.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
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
