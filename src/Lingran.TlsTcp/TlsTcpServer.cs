using System.Net;
using System.Net.Sockets;
using System.Collections.Concurrent;
using System.Globalization;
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
/// Explicit TLS-TCP server engine: a real TCP listener whose connections are authenticated by TLS 1.3 with ALPN
/// the standard HTTPS ALPN h2 (through the injected <see cref="ITlsTcpStreamFactory"/>), admitted once with the existing StreamCore admission
/// bearer protocol inside TLS, and multiplexed with the shared <see cref="TunnelFlowMuxConnection"/>. Each admitted
/// flow is authorized by the existing <see cref="ITcpExitAuthorizer"/> and connected by the existing
/// <see cref="ITcpExitConnector"/> with the unchanged TcpExit request format through the shared
/// <see cref="TunnelSessionServer"/>. This class owns only the TCP listener and accept loop; TLS/admission/mux/relay
/// and all flow statistics are owned by the shared core.
/// </summary>
public sealed class TlsTcpServer : IAsyncDisposable
{
    private readonly TlsTcpServerOptions _options;
    private readonly TunnelSessionServer _sessions;
    private readonly ConcurrentDictionary<Guid, ServerBundle> _bundles = new();
    private long _handshakeFailures;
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
        int receiveWindowBytes = TlsTcpFlowTuning.FlowReceiveWindowBytes(options.FlowReceiveWindowBytes, Environment.GetEnvironmentVariable, log: true, out _);
        // Auto-high HB tier uses 24 MiB windows; cap both server flow limits at 8 so 8 x 24 MiB = 192 MiB <= 256 MiB.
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
            // TLS 1.3 and bundle assembly happen in the accept loop before a session slot or admission is used.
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
            // Handle each connection independently so a primary bundle carrier waiting for its siblings cannot
            // block the accept loop from accepting those siblings.
            _ = HandleAcceptedConnectionAsync(client, token);
        }
    }

    private async Task HandleAcceptedConnectionAsync(TcpClient client, CancellationToken token)
    {
        try
        {
            client.NoDelay = true;
            TlsTcpSocketTuning.Apply(client);
            Stream raw = client.GetStream();
            Stream? stream;
            using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                handshakeCts.CancelAfter(_options.HandshakeTimeout);
                stream = await AcceptTlsCarrierAsync(raw, client, handshakeCts.Token).ConfigureAwait(false);
            }
            // A non-primary bundle carrier was attached to a bundle and is owned by that bundle's striped stream:
            // it never consumes a TunnelSessionServer session slot or admission attempt.
            if (stream is null) return;
            TcpClient ownedClient = client;
            var transport = new StreamTunnelByteTransport(stream, disposeAsync: () => { ownedClient.Dispose(); return ValueTask.CompletedTask; });
            _sessions.TryStartSession(transport);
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

    private async ValueTask<Stream?> AcceptTlsCarrierAsync(Stream raw, TcpClient client, CancellationToken cancellationToken)
    {
        TlsTcpServerCertificate material = await _options.CertificateProvider(cancellationToken).ConfigureAwait(false);
        ArgumentNullException.ThrowIfNull(material);
        if (material.Certificate is null || !material.Certificate.HasPrivateKey)
            throw new TlsTcpAuthenticationException("server.certificate_invalid", "The TLS-TCP server certificate lacks its private key.");
        Stream tls = await _options.StreamFactory.AuthenticateAsServerAsync(raw,
            new TlsTcpServerAuthenticationOptions
            {
                ServerCertificate = material.Certificate,
                IntermediateCertificates = material.IntermediateCertificates ?? [],
                ServerCertificateContext = material.ServerCertificateContext,
            }, cancellationToken).ConfigureAwait(false);
        return await AcceptCarrierStreamAsync(tls, client, cancellationToken).ConfigureAwait(false);
    }

    private sealed class ServerBundle
    {
        public int ExpectedCount;
        public bool PrimaryStarted;
        public readonly object Gate = new();
        public readonly List<(Stream Stream, Action? Release)> Carriers = new();
        public readonly TaskCompletionSource AllAttached = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly TaskCompletionSource SessionEnded = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private static async ValueTask ReadExactlyAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], cancellationToken).ConfigureAwait(false);
            if (read <= 0) throw new EndOfStreamException("The carrier stream ended before the bundle preamble was complete.");
            offset += read;
        }
    }

    private async Task ExpireBundleAsync(Guid bundleId, ServerBundle bundle)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(30), _stopCts.Token).ConfigureAwait(false); } catch (Exception) { return; }
        bool expired = false;
        lock (bundle.Gate) expired = !bundle.PrimaryStarted && ReferenceEquals(bundle, _bundles.TryGetValue(bundleId, out ServerBundle? current) ? current : null);
        if (!expired) return;
        _bundles.TryRemove(bundleId, out _);
        DisposeBundleCarriers(bundle);
    }

    private static void DisposeBundleCarriers(ServerBundle bundle)
    {
        (Stream Stream, Action? Release)[] carriers;
        lock (bundle.Gate)
        {
            carriers = bundle.Carriers.ToArray();
            bundle.Carriers.Clear();
        }
        bundle.SessionEnded.TrySetResult();
        foreach ((Stream Stream, Action? Release) carrier in carriers)
        {
            try { carrier.Release?.Invoke(); } catch (Exception) { }
            try { carrier.Stream.Dispose(); } catch (Exception) { }
        }
    }

    /// <summary>
    /// After the per-connection TLS 1.3 handshake, reads the in-TLS bundle preamble. A legacy peer (no magic) keeps
    /// the historical single-connection path via a replay wrapper. For a bundle preamble each carrier attaches once;
    /// when all are present the primary connection receives the ordered striped stream for admission/mux, while
    /// non-primary connections return null immediately (their TLS stream and socket are owned by the bundle).
    /// Incomplete bundles are failed closed after a short timeout. Any failure fails closed.
    /// </summary>
    private async ValueTask<Stream?> AcceptCarrierStreamAsync(Stream tls, TcpClient client, CancellationToken cancellationToken)
    {
        byte[] magic = new byte[4];
        await ReadExactlyAsync(tls, magic, cancellationToken).ConfigureAwait(false);
        if (!magic.AsSpan().SequenceEqual(TlsTcpBundleProtocol.Magic))
            return new TlsTcpPrefixedStream(tls, magic);
        byte[] tail = new byte[TlsTcpBundleProtocol.PreambleLength - 4];
        await ReadExactlyAsync(tls, tail, cancellationToken).ConfigureAwait(false);
        byte[] preamble = new byte[TlsTcpBundleProtocol.PreambleLength];
        magic.CopyTo(preamble, 0);
        tail.CopyTo(preamble, 4);
        if (!TlsTcpBundleProtocol.TryDecodePreamble(preamble, out int index, out int count, out Guid bundleId, out int version))
            throw new IOException("The TLS-TCP bundle preamble is invalid.");
        Console.Error.WriteLine("tls-tcp-bundle: count=" + count.ToString(CultureInfo.InvariantCulture) + " index=" + index.ToString(CultureInfo.InvariantCulture));
        if (version == TlsTcpBundleProtocol.RawSingleCarrierVersion)
            return tls;
        if (count == 1)
            return new TlsTcpStripedStream([(tls, (Action?)(() => client.Dispose()))]);

        ServerBundle fresh = new() { ExpectedCount = count };
        ServerBundle bundle = _bundles.GetOrAdd(bundleId, fresh);
        if (ReferenceEquals(bundle, fresh))
            _ = ExpireBundleAsync(bundleId, bundle);
        if (!ReferenceEquals(bundle, fresh) && bundle.ExpectedCount != count)
            throw new IOException("The TLS-TCP bundle carrier count does not match the other carriers.");
        Action? release = index == 0 ? null : () => client.Dispose();
        lock (bundle.Gate)
        {
            if (bundle.SessionEnded.Task.IsCompleted || bundle.Carriers.Count >= bundle.ExpectedCount)
                throw new IOException("The TLS-TCP bundle is already complete or closed.");
            bundle.Carriers.Add((tls, release));
            if (bundle.Carriers.Count == bundle.ExpectedCount)
                bundle.AllAttached.TrySetResult();
        }

        if (index == 0)
        {
            try
            {
                await bundle.AllAttached.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                _bundles.TryRemove(bundleId, out _);
                DisposeBundleCarriers(bundle);
                throw;
            }
            (Stream Stream, Action? Release)[] carriers;
            lock (bundle.Gate)
            {
                if (bundle.SessionEnded.Task.IsCompleted)
                {
                    carriers = [];
                }
                else
                {
                    bundle.PrimaryStarted = true;
                    carriers = bundle.Carriers.ToArray();
                }
            }
            if (carriers.Length == 0) throw new IOException("The TLS-TCP bundle closed while its session was starting.");
            return new TlsTcpStripedStream(carriers, onDispose: () =>
            {
                _bundles.TryRemove(bundleId, out _);
                bundle.SessionEnded.TrySetResult();
            });
        }

        // Non-primary carrier: attached; its TLS stream and socket are owned by the bundle's striped stream.
        return null;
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
