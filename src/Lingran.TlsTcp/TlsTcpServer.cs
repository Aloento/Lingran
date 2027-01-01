using System.Net;
using System.Net.Sockets;
using Lingran.Auth;
using Lingran.Exit;
using Lingran.TunnelCore;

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
/// bearer protocol inside TLS, and multiplexed with the shared <see cref="TunnelFlowMuxConnection"/>. Each admitted
/// flow is authorized by the existing <see cref="ITcpExitAuthorizer"/> and connected by the existing
/// <see cref="ITcpExitConnector"/> with the unchanged TcpExit request format through the shared
/// <see cref="TunnelSessionServer"/>. This class owns only the TCP listener and accept loop; TLS/TS1Q/mux/relay
/// and all flow statistics are owned by the shared core.
/// </summary>
public sealed class TlsTcpServer : IAsyncDisposable
{
    private readonly TlsTcpServerOptions _options;
    private readonly TunnelSessionServer _sessions;
    private readonly CancellationTokenSource _stopCts = new();
    private TcpListener? _listener;
    private Task? _acceptTask;
    private IPEndPoint? _localEndPoint;
    private int _started;
    private int _disposed;

    public TlsTcpServer(TlsTcpServerOptions options, BearerTokenService authenticator, ITcpExitAuthorizer authorizer, ITcpExitConnector connector)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(authenticator);
        ArgumentNullException.ThrowIfNull(authorizer);
        ArgumentNullException.ThrowIfNull(connector);
        options.Validate();
        _options = options;
        var muxOptions = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = options.FlowReceiveWindowBytes,
            WindowUpdateThresholdBytes = TlsTcpFlowTuning.WindowUpdateThresholdBytes(options.FlowReceiveWindowBytes),
            MaxConcurrentFlows = options.MaxConcurrentFlowsPerConnection,
            IdleTimeout = options.IdleTimeout,
            FlowOpenTimeout = TimeSpan.FromSeconds(10),
        };
        _sessions = new TunnelSessionServer(new TunnelServerSessionOptions
        {
            AuthenticateAsync = AuthenticateAsync,
            Authenticator = authenticator,
            Authorizer = authorizer,
            Connector = connector,
            MuxOptions = muxOptions,
            MaxConcurrentSessions = options.MaxConcurrentSessions,
            MaxConcurrentFlows = options.MaxConcurrentFlows,
            RelayBufferSize = options.RelayBufferSize,
            HandshakeTimeout = options.HandshakeTimeout,
            AdmissionTimeout = options.AdmissionTimeout,
            ConnectTimeout = options.ConnectTimeout,
        });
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
            // Opt-in buffer hooks must be on the listener before start so Linux negotiates the receive-window
            // scale from the configured receive buffer; accepted sockets inherit the listener options.
            TlsTcpSocketTuning.ApplyListener(listener);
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
            catch (OperationCanceledException) when (token.IsCancellationRequested) { return; }
            catch (ObjectDisposedException) when (token.IsCancellationRequested) { return; }
            catch (SocketException) when (token.IsCancellationRequested) { return; }
            catch (Exception)
            {
                if (token.IsCancellationRequested) return;
                continue;
            }
            try
            {
                client.NoDelay = true;
                TlsTcpSocketTuning.Apply(client);
                Stream stream = client.GetStream();
                TcpClient ownedClient = client;
                var transport = new StreamTunnelByteTransport(stream, disposeAsync: () => { ownedClient.Dispose(); return ValueTask.CompletedTask; });
                _sessions.TryStartSession(transport);
            }
            catch (Exception)
            {
                try { client.Dispose(); } catch (Exception) { }
            }
        }
    }

    private async ValueTask<Stream> AuthenticateAsync(ITunnelByteTransport transport, CancellationToken cancellationToken)
    {
        TlsTcpServerCertificate material = await _options.CertificateProvider(cancellationToken).ConfigureAwait(false);
        ArgumentNullException.ThrowIfNull(material);
        if (material.Certificate is null || !material.Certificate.HasPrivateKey)
            throw new TlsTcpAuthenticationException("server.certificate_invalid", "The T1 server certificate lacks its private key.");
        return await _options.StreamFactory.AuthenticateAsServerAsync(transport.Stream,
            new TlsTcpServerAuthenticationOptions
            {
                ServerCertificate = material.Certificate,
                IntermediateCertificates = material.IntermediateCertificates ?? [],
                ServerCertificateContext = material.ServerCertificateContext,
            }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Returns a consistent snapshot of engine-owned counters.</summary>
    public TlsTcpServerStats GetStats()
    {
        TunnelServerSessionStats stats = _sessions.GetStats();
        return new TlsTcpServerStats(
            stats.AcceptedSessions,
            stats.ActiveSessions,
            stats.RefusedSessions,
            stats.HandshakeFailures,
            stats.AdmissionFailures,
            stats.ProtocolViolations,
            stats.TransportFailures,
            stats.FlowsOpened,
            stats.FlowsRefused,
            stats.ActiveFlows,
            stats.BytesToExit,
            stats.BytesToClient)
        {
            FlowWindowStalls = stats.FlowWindowStalls,
            FlowWindowStallMilliseconds = stats.FlowWindowStallMilliseconds,
        };
    }

    /// <summary>Stops accepting, cancels sessions, closes every socket and waits for owned tasks to finish.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { await _stopCts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        try { _listener?.Stop(); } catch (Exception) { }
        Task? accept = _acceptTask;
        if (accept is not null)
        {
            try { await accept.ConfigureAwait(false); } catch (Exception) { }
        }
        try { await _sessions.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        Volatile.Write(ref _localEndPoint, null);
        try { _stopCts.Dispose(); } catch (Exception) { }
    }
}
