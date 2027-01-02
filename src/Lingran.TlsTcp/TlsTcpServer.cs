using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Globalization;
using Lingran.Auth;
using Lingran.Exit;
using Lingran.StreamCore.Security;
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
    /// <summary>Unauthenticated connections relayed to the configured real TLS cover listener.</summary>
    public long CoverFallbacks { get; init; }
    /// <summary>Cover-fallback relays that could not reach or authenticate the real cover upstream.</summary>
    public long CoverFallbackFailures { get; init; }
}

/// <summary>
/// Explicit TLS-TCP server engine: a real TCP listener whose connections are authenticated by TLS 1.3 with the standard HTTPS ALPN
/// (h2 for tunnel clients; the same ALPN list as the real cover listener when a cover fallback is configured), admitted once
/// with the existing StreamCore admission bearer protocol inside TLS, and multiplexed with the shared
/// <see cref="TunnelFlowMuxConnection"/>. Each admitted flow is authorized by the existing <see cref="ITcpExitAuthorizer"/>
/// and connected by the existing <see cref="ITcpExitConnector"/> with the unchanged TcpExit request format through the
/// shared <see cref="TunnelSessionServer"/>. This class owns only the TCP listener and accept loop; TLS/admission/mux/relay
/// and all flow statistics are owned by the shared core. One protocol is supported: the current LTB1 carrier preamble
/// followed by one StreamCore admission frame. When a <see cref="TlsTcpCoverFallback"/> is configured, every connection
/// that is not an authenticated tunnel (ordinary HTTP/1.1 or HTTP/2 probes, clients without ALPN, wrong or missing
/// bearer, malformed or partial preambles) is transparently relayed to the real cover listener instead of being closed
/// or answered with tunnel protocol bytes; a connection only enters the tunnel engine after its bearer credential has
/// been verified.
/// </summary>
public sealed class TlsTcpServer : IAsyncDisposable
{
    private readonly TlsTcpServerOptions _options;
    private readonly TunnelSessionServer _sessions;
    private readonly BearerTokenService _authenticator;
    private readonly IReadOnlyList<string> _serverApplicationProtocols;
    private long _handshakeFailures;
    private long _admissionFailures;
    private long _coverFallbacks;
    private long _coverFallbackFailures;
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
        _authenticator = authenticator;
        _serverApplicationProtocols = options.CoverFallback is null
            ? [TlsTcpProtocol.Alpn]
            : TlsTcpProtocol.CoverParityApplicationProtocols;
        int receiveWindowBytes = TlsTcpFlowTuning.FlowReceiveWindowBytes(options.FlowReceiveWindowBytes, Environment.GetEnvironmentVariable, log: true, out _);
        int maxConcurrentFlows = TlsTcpFlowTuning.ServerMaxConcurrentFlows(options.MaxConcurrentFlows, Environment.GetEnvironmentVariable, log: true, out _);
        int maxConcurrentFlowsPerConnection = TlsTcpFlowTuning.ServerMaxConcurrentFlows(options.MaxConcurrentFlowsPerConnection, Environment.GetEnvironmentVariable, log: true, out _);
        TlsTcpFlowTuning.ValidateServerReceiveWindowBudget(receiveWindowBytes, maxConcurrentFlows, options.MaxConcurrentSessions, maxConcurrentFlowsPerConnection);
        var muxOptions = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = receiveWindowBytes,
            WindowUpdateThresholdBytes = TlsTcpFlowTuning.WindowUpdateThresholdBytes(receiveWindowBytes),
            MaxConcurrentFlows = maxConcurrentFlowsPerConnection,
            IdleTimeout = options.IdleTimeout,
            FlowOpenTimeout = TimeSpan.FromSeconds(10),
        };
        _sessions = new TunnelSessionServer(new TunnelServerSessionOptions
        {
            // TLS 1.3, the LTB1 carrier preamble and bearer admission happen in the accept loop before a session slot is used.
            AuthenticateAsync = static (transport, _) => ValueTask.FromResult(transport.Stream),
            Authenticator = authenticator,
            Authorizer = authorizer,
            Connector = connector,
            MuxOptions = muxOptions,
            MaxConcurrentSessions = options.MaxConcurrentSessions,
            MaxConcurrentFlows = maxConcurrentFlows,
            RelayBufferSize = options.RelayBufferSize,
            HandshakeTimeout = options.HandshakeTimeout,
            AdmissionTimeout = options.AdmissionTimeout,
            ConnectTimeout = options.ConnectTimeout,
            UdpAuthorizer = options.UdpAuthorizer,
            UdpConnector = options.UdpConnector,
            IcmpAuthorizer = options.IcmpAuthorizer,
            IcmpConnector = options.IcmpConnector,
            DatagramFlowIdleTimeout = options.DatagramFlowIdleTimeout,
            DatagramFlowLifetimeTimeout = options.DatagramFlowLifetimeTimeout,
            IcmpEchoTimeout = options.IcmpEchoTimeout,
            IcmpMaxConcurrentEchoes = options.IcmpMaxConcurrentEchoes,
            IcmpMinEchoInterval = options.IcmpMinEchoInterval,
        });
    }

    /// <summary>The bound listener endpoint after <see cref="StartAsync"/>; null before start and after dispose.</summary>
    public IPEndPoint? LocalEndPoint => Volatile.Read(ref _localEndPoint);

    /// <summary>Binds the real TCP listener and starts accepting connections. Can be called only once.</summary>
    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The TLS-TCP server can only be started once.");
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
            _ = HandleAcceptedConnectionAsync(client, token);
        }
    }

    private TlsTcpServerAuthenticationOptions BuildServerAuthenticationOptions(TlsTcpServerCertificate material)
        => new()
        {
            ServerCertificate = material.Certificate,
            IntermediateCertificates = material.IntermediateCertificates ?? [],
            ServerCertificateContext = material.ServerCertificateContext,
            ApplicationProtocols = _serverApplicationProtocols,
            AllowNoApplicationProtocol = _options.CoverFallback is not null,
        };

    private async Task HandleAcceptedConnectionAsync(TcpClient client, CancellationToken token)
    {
        try
        {
            client.NoDelay = true;
            TlsTcpSocketTuning.Apply(client);
            Stream raw = client.GetStream();
            TlsTcpServerCertificate material = await _options.CertificateProvider(token).ConfigureAwait(false);
            ArgumentNullException.ThrowIfNull(material);
            if (material.Certificate is null || !material.Certificate.HasPrivateKey)
                throw new TlsTcpAuthenticationException("server.certificate_invalid", "The TLS-TCP server certificate lacks its private key.");

            using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                handshakeCts.CancelAfter(_options.HandshakeTimeout);
                Stream tls = await _options.StreamFactory.AuthenticateAsServerAsync(raw, BuildServerAuthenticationOptions(material), handshakeCts.Token).ConfigureAwait(false);
                CarrierAcceptance acceptance = await ClassifyCarrierAsync(tls, token, handshakeCts.Token).ConfigureAwait(false);
                if (acceptance.Cover is { } cover)
                {
                    try
                    {
                        await RelayCoverAsync(cover, material, token).ConfigureAwait(false);
                    }
                    finally
                    {
                        try { await tls.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                        try { client.Dispose(); } catch (Exception) { }
                    }
                    return;
                }
                if (acceptance.TunnelStream is null)
                {
                    try { await tls.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    try { client.Dispose(); } catch (Exception) { }
                    return;
                }
                TcpClient tunnelClient = client;
                var transport = new StreamTunnelByteTransport(acceptance.TunnelStream, disposeAsync: () => { tunnelClient.Dispose(); return ValueTask.CompletedTask; });
                _sessions.TryStartPreAdmittedSession(transport);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            try { client.Dispose(); } catch (Exception) { }
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _handshakeFailures);
            try { client.Dispose(); } catch (Exception) { }
        }
    }

    private readonly record struct CarrierAcceptance(Stream? TunnelStream, bool PreAdmitted, CoverRelayRequest? Cover);
    private sealed record CoverRelayRequest(Stream TlsStream, byte[] BufferedPrefix, string NegotiatedAlpn);

    private CarrierAcceptance Unauthenticated(Stream tls, byte[] bufferedPrefix, string negotiatedAlpn)
    {
        if (_options.CoverFallback is null) return default;
        return new CarrierAcceptance(null, false, new CoverRelayRequest(tls, bufferedPrefix, negotiatedAlpn));
    }

    /// <summary>
    /// Classifies one TLS connection using the single current protocol. Only a complete 24-byte LTB1 preamble
    /// followed by a valid StreamCore admission frame with a valid bearer credential enters the tunnel; the Accepted
    /// byte is written here and the session engine is started pre-admitted. Every other outcome (HTTP/1.1 or HTTP/2
    /// probes, wrong, malformed, partial or missing preamble/admission, wrong, missing or replayed credentials) is
    /// returned as a cover relay request that replays at most the recorded prefix (24-byte preamble plus at most one
    /// 51-byte admission frame) and then streams live bytes, or closed when no cover fallback is configured.
    /// </summary>
    private async ValueTask<CarrierAcceptance> ClassifyCarrierAsync(Stream tls, CancellationToken stopToken, CancellationToken cancellationToken)
    {
        string negotiatedAlpn = TlsTcpStreamNegotiation.NegotiatedApplicationProtocol(tls);
        byte[] preamble = new byte[TlsTcpCarrierPreamble.Length];
        int preambleRead = 0;
        try
        {
            while (preambleRead < preamble.Length)
            {
                int read = await tls.ReadAsync(preamble.AsMemory(preambleRead, preamble.Length - preambleRead), cancellationToken).ConfigureAwait(false);
                if (read <= 0) break;
                preambleRead += read;
            }
        }
        catch (OperationCanceledException) when (!stopToken.IsCancellationRequested)
        {
            return preambleRead == 0 ? default : Unauthenticated(tls, preamble.AsSpan(0, preambleRead).ToArray(), negotiatedAlpn);
        }
        if (preambleRead == 0) return default;
        if (preambleRead < preamble.Length) return Unauthenticated(tls, preamble.AsSpan(0, preambleRead).ToArray(), negotiatedAlpn);
        if (!TlsTcpCarrierPreamble.TryDecode(preamble, out _)) return Unauthenticated(tls, preamble, negotiatedAlpn);

        int recordingLimit = preamble.Length + StreamCoreTlsAdmission.MaximumFrameBytes;
        var recording = new TlsTcpRecordingReadStream(tls, recordingLimit, preamble);
        try
        {
            string token = await StreamCoreTlsAdmission.ReadRequestAsync(recording, cancellationToken).ConfigureAwait(false);
            if (await AuthenticateTokenAsync(token, cancellationToken).ConfigureAwait(false))
            {
                await StreamCoreTlsAdmission.WriteResponseAsync(tls, StreamCoreTlsAdmission.Accepted, cancellationToken).ConfigureAwait(false);
                return new CarrierAcceptance(tls, PreAdmitted: true, Cover: null);
            }
            Interlocked.Increment(ref _admissionFailures);
            return Unauthenticated(tls, recording.GetRecordedBytes(), negotiatedAlpn);
        }
        catch (OperationCanceledException) when (!stopToken.IsCancellationRequested)
        {
            Interlocked.Increment(ref _admissionFailures);
            return Unauthenticated(tls, recording.GetRecordedBytes(), negotiatedAlpn);
        }
        catch (Exception exception) when (exception is StreamCoreTlsException or IOException or EndOfStreamException)
        {
            Interlocked.Increment(ref _admissionFailures);
            return Unauthenticated(tls, recording.GetRecordedBytes(), negotiatedAlpn);
        }
    }

    private async ValueTask<bool> AuthenticateTokenAsync(string token, CancellationToken cancellationToken)
    {
        try
        {
            BearerTokenAuthenticationResult result = await _authenticator.AuthenticateAsync(token, cancellationToken).ConfigureAwait(false);
            return result.Succeeded && result.Identity is not null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private async Task RelayCoverAsync(CoverRelayRequest request, TlsTcpServerCertificate material, CancellationToken stopToken)
    {
        Interlocked.Increment(ref _coverFallbacks);
        Stream? upstream = null;
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(stopToken);
            connectCts.CancelAfter(_options.HandshakeTimeout);
            try
            {
                upstream = await _options.CoverFallback!.ConnectAsync(material.Certificate, request.NegotiatedAlpn, connectCts.Token).ConfigureAwait(false);
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _coverFallbackFailures);
                return;
            }

            using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(stopToken);
            long lastActivityTicks = Environment.TickCount64;
            long idleMilliseconds = (long)_options.CoverFallbackIdleTimeout.TotalMilliseconds;
            Task watchdog = Task.Run(async () =>
            {
                try
                {
                    while (!relayCts.IsCancellationRequested)
                    {
                        await Task.Delay(TimeSpan.FromSeconds(2), relayCts.Token).ConfigureAwait(false);
                        if (Environment.TickCount64 - Volatile.Read(ref lastActivityTicks) > idleMilliseconds)
                        {
                            try { relayCts.Cancel(); } catch (ObjectDisposedException) { }
                            return;
                        }
                    }
                }
                catch (OperationCanceledException) { }
                catch (ObjectDisposedException) { }
            });
            try
            {
                if (request.BufferedPrefix.Length > 0)
                {
                    await upstream.WriteAsync(request.BufferedPrefix, relayCts.Token).ConfigureAwait(false);
                    await upstream.FlushAsync(relayCts.Token).ConfigureAwait(false);
                    Volatile.Write(ref lastActivityTicks, Environment.TickCount64);
                }
                byte[] clientToCover = new byte[16 * 1024];
                byte[] coverToClient = new byte[16 * 1024];
                Task toUpstream = PumpAsync(request.TlsStream, upstream, clientToCover, () => Volatile.Write(ref lastActivityTicks, Environment.TickCount64), relayCts.Token);
                Task toClient = PumpAsync(upstream, request.TlsStream, coverToClient, () => Volatile.Write(ref lastActivityTicks, Environment.TickCount64), relayCts.Token);
                Task firstCompleted = await Task.WhenAny(toUpstream, toClient).ConfigureAwait(false);
                if (ReferenceEquals(firstCompleted, toUpstream) && !firstCompleted.IsFaulted && !firstCompleted.IsCanceled)
                {
                    // The client finished sending its request: signal end-of-stream to the real cover listener and
                    // keep relaying the response (HTTP/1.1 Connection: close and half-closed probes included).
                    try { if (upstream is SslStream sslUpstream) await sslUpstream.ShutdownAsync().ConfigureAwait(false); } catch (Exception) { }
                    try { await Task.WhenAny(toClient, Task.Delay(Timeout.InfiniteTimeSpan, relayCts.Token)).ConfigureAwait(false); } catch (Exception) { }
                }
                else
                {
                    // The real cover closed its response side, or a pump failed: stop the opposite direction so the
                    // client observes the real response followed by close, never a half-open dangling relay.
                    try { relayCts.Cancel(); } catch (ObjectDisposedException) { }
                }
                try { await Task.WhenAll(toUpstream, toClient).ConfigureAwait(false); } catch (Exception) { }
            }
            catch (Exception)
            {
            }
            finally
            {
                try { relayCts.Cancel(); } catch (ObjectDisposedException) { }
                try { await watchdog.ConfigureAwait(false); } catch (Exception) { }
            }
        }
        finally
        {
            if (upstream is not null)
            {
                try { await upstream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
        }
    }

    private static async Task PumpAsync(Stream source, Stream destination, byte[] buffer, Action onActivity, CancellationToken cancellationToken)
    {
        while (true)
        {
            int read = await source.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false);
            if (read <= 0) return;
            await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            onActivity();
        }
    }

    /// <summary>Returns a consistent snapshot of engine-owned counters.</summary>
    public TlsTcpServerStats GetStats()
    {
        TunnelServerSessionStats stats = _sessions.GetStats();
        return new TlsTcpServerStats(
            stats.AcceptedSessions,
            stats.ActiveSessions,
            stats.RefusedSessions,
            stats.HandshakeFailures + Interlocked.Read(ref _handshakeFailures),
            stats.AdmissionFailures + Interlocked.Read(ref _admissionFailures),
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
            CoverFallbacks = Interlocked.Read(ref _coverFallbacks),
            CoverFallbackFailures = Interlocked.Read(ref _coverFallbackFailures),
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
