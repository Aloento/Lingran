using System.Net;
using System.Net.Security;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Http;
using Lingran.Config;
using Lingran.Cover;
using Lingran.Cover.Certificates;
using Lingran.MsQuic;
using Lingran.MsQuic.Hosting;
using Lingran.ServerHost;
using Lingran.TlsTcp;
using Lingran.TlsTcp.Portable;
using ServerHostType = Lingran.ServerHost.ServerHost;

namespace Lingran.QuicStreams;

/// <summary>
/// Opt-in host-level composition of the real <see cref="ServerHost"/> with a QUIC-STREAM/1 TCP-exit listener
/// (ALPN <c>ts1-quic-stream/1</c>). The thin listener is separate from the cover HTTPS endpoint: it has no
/// HTTP/3 cover, requires a real TS1Q bearer admission on client stream 0 and starts only when this wrapper is
/// explicitly constructed. The supplied <see cref="QuicStreamServerOptions"/> are validated (including the
/// receive-window budget) before the cover host is started, so an invalid configuration fails closed at startup.
/// Each new QUIC handshake selects the cover host's current certificate snapshot, so a cover certificate reload
/// is visible on UDP without restarting the listener; established connections keep their negotiated certificate.
/// The default is off: nothing in the ordinary server host starts this listener.
/// </summary>
public sealed class QuicStreamServerHost : IAsyncDisposable
{
    private readonly CoverCertificateSource? _certificateSource;
    private readonly Http3ExitTunnelHandler? _http3Handler;
    private readonly IPEndPoint? _http3TunnelEndpoint;
    private readonly TlsTcpServer? _tlsTcpFallback;
    private readonly TlsTcpCoverCertificateSource? _tlsTcpCertificateSource;
    private int _disposed;

    private QuicStreamServerHost(
        ServerHostType host, QuicStreamServerOptions suppliedOptions, QuicStreamSessionServer? directServer,
        CoverCertificateSource? certificateSource, Http3ExitTunnelHandler? http3Handler = null,
        IPEndPoint? http3TunnelEndpoint = null, TlsTcpServer? tlsTcpFallback = null,
        TlsTcpCoverCertificateSource? tlsTcpCertificateSource = null)
    {
        Host = host;
        SuppliedOptions = suppliedOptions;
        DirectServer = directServer;
        _certificateSource = certificateSource;
        _http3Handler = http3Handler;
        _http3TunnelEndpoint = http3TunnelEndpoint;
        _tlsTcpFallback = tlsTcpFallback;
        _tlsTcpCertificateSource = tlsTcpCertificateSource;
    }

    /// <summary>The real cover-composed server host started by <see cref="StartAsync"/>.</summary>
    public ServerHostType Host { get; }

    /// <summary>The legacy dedicated QUIC-STREAM/1 listener, or null in <c>Http3Exit</c> mode where the tunnel runs on the cover Kestrel HTTP/3 listener.</summary>
    public QuicStreamSessionServer? DirectServer { get; }

    /// <summary>True when this host serves the HTTP/3 exit profile on the public cover listener.</summary>
    public bool IsHttp3Exit => _http3Handler is not null;

    /// <summary>The opt-in T1/TLS-TCP fallback listener started next to legacy QUIC when TcpFallback is true; otherwise null.</summary>
    public TlsTcpServer? TlsTcpFallbackServer => _tlsTcpFallback;

    /// <summary>The actual bound TCP/TLS endpoint of the T1 fallback listener, or null when it is not enabled.</summary>
    public IPEndPoint? TlsTcpFallbackEndpoint => _tlsTcpFallback?.LocalEndPoint;

    /// <summary>Engine-owned T1 fallback listener and session counters, or null when it is not enabled.</summary>
    public TlsTcpServerStats? GetTlsTcpFallbackStats() => _tlsTcpFallback?.GetStats();

    /// <summary>The actual QUIC exit endpoint: the H3 cover listener or the legacy dedicated listener.</summary>
    public IPEndPoint TunnelEndpoint => DirectServer?.LocalEndPoint
        ?? _http3TunnelEndpoint
        ?? throw new InvalidOperationException("The QUIC exit endpoint is not available before the host starts.");

    internal Http3ExitTunnelHandler? Http3Handler => _http3Handler;

    /// <summary>The options supplied by the caller; the certificate fields remain unset because the host owns the copy.</summary>
    public QuicStreamServerOptions SuppliedOptions { get; }

    /// <summary>Forwards to <see cref="QuicStreamSessionServer.GetConnectionStatisticsSnapshots"/>.</summary>
    public IReadOnlyList<MsQuicConnectionStatisticsSnapshot> GetConnectionStatisticsSnapshots() =>
        DirectServer?.GetConnectionStatisticsSnapshots() ?? [];

    /// <summary>Lowercase SHA-256 fingerprint of the certificate currently selected for new QUIC handshakes.</summary>
    public string? CurrentCertificateFingerprint =>
        _certificateSource?.CurrentFingerprint ?? Host.CoverServer.CurrentCertificateSnapshot?.Sha256Fingerprint;

    /// <summary>
    /// Reloads the cover host certificate from its configured source. On success the next QUIC handshake
    /// uses the same new certificate as the cover HTTPS listeners; existing QUIC connections keep the
    /// certificate they negotiated with. A failed reload keeps the previous certificate active.
    /// </summary>
    public Task<CertificateStatus> ReloadCertificateAsync(CancellationToken cancellationToken = default)
        => Host.ReloadCertificateAsync(cancellationToken);

    /// <summary>
    /// Validates the receive settings, windows, timeouts and required dependencies, starts the cover host, copies
    /// its current certificate snapshot and starts the QUIC-STREAM/1 listener. A failure cleans up both.
    /// </summary>
    /// <exception cref="MsQuicHostRuntimeException">The loaded native MsQuic runtime is missing, incompatible or uses Schannel.</exception>
    /// <exception cref="InvalidOperationException">The server configuration was rejected or no current server certificate could be cloned.</exception>
    /// <exception cref="ArgumentException">The QUIC-STREAM/1 options are missing, invalid or exceed the receive-window budget.</exception>
    public static async Task<QuicStreamServerHost> StartAsync(
        ServerConfig configuration, QuicStreamServerOptions directOptions, ServerHostOptions? hostOptions = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(directOptions);
        directOptions.Validate(requireCertificate: false);
        bool http3 = directOptions.Profile == QuicStreamProfile.Http3Exit;
        if (http3) Http3NativeRuntime.EnsureSupported();
        else MsQuicHostRuntime.EnsureSupported();

        Http3ExitTunnelHandler? http3Handler = null;
        ServerHostCreateResult result;
        if (http3)
        {
            http3Handler = new Http3ExitTunnelHandler(directOptions);
            result = await ServerHostType.CreateWithHttp3TunnelAsync(
                configuration, hostOptions, http3Handler.HandleAsync, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            result = await ServerHostType.CreateAsync(configuration, hostOptions, cancellationToken).ConfigureAwait(false);
        }
        if (!result.Succeeded)
        {
            throw new InvalidOperationException(
                "The ServerHost configuration was rejected: " + string.Join(" | ", result.Diagnostics.Select(static d => d.Code + ": " + d.Message)));
        }

        ServerHostType host = result.Host!;
        CoverCertificateSource? certificateSource = null;
        QuicStreamSessionServer? directServer = null;
        TlsTcpServer? tlsTcpFallback = null;
        TlsTcpCoverCertificateSource? tlsTcpCertificateSource = null;
        try
        {
            await host.StartAsync(cancellationToken).ConfigureAwait(false);
            if (http3)
            {
                CoverListenerStatus? h3Listener = host.BoundListeners.FirstOrDefault(
                    static listener => listener.HttpProtocols.Contains("HTTP/3", StringComparer.Ordinal));
                if (h3Listener is null)
                    throw new InvalidOperationException("The cover host did not start the HTTP/3 exit listener.");
                var endpoint = new IPEndPoint(IPAddress.Parse(h3Listener.ListenAddress), h3Listener.ListenPort);
                return new QuicStreamServerHost(host, directOptions, null, null, http3Handler, endpoint);
            }
            certificateSource = new CoverCertificateSource(host.CoverServer);
            _ = await certificateSource.GetCurrentAsync(cancellationToken).ConfigureAwait(false);
            var withCertificateSource = directOptions.WithCertificateSource(certificateSource.GetCurrentAsync);
            directServer = await QuicStreamSessionServer.StartAsync(withCertificateSource, cancellationToken).ConfigureAwait(false);
            if (directOptions.TcpFallback)
            {
                tlsTcpCertificateSource = new TlsTcpCoverCertificateSource(host.CoverServer);
                _ = await tlsTcpCertificateSource.GetCurrentAsync(cancellationToken).ConfigureAwait(false);
                int numericPort = directOptions.ListenEndPoint.Port == 0
                    ? directServer.LocalEndPoint!.Port
                    : directOptions.ListenEndPoint.Port;
                var tcpOptions = new TlsTcpServerOptions
                {
                    BindAddress = directOptions.ListenEndPoint.Address,
                    Port = numericPort,
                    MaxConcurrentSessions = directOptions.MaxConcurrentSessions,
                    MaxConcurrentFlowsPerConnection = directOptions.MaxConcurrentFlowsPerConnection,
                    MaxConcurrentFlows = directOptions.MaxConcurrentFlows,
                    FlowReceiveWindowBytes = directOptions.TlsTcpFlowWindowBytes,
                    HandshakeTimeout = directOptions.HandshakeTimeout,
                    AdmissionTimeout = directOptions.AuthenticationTimeout,
                    ConnectTimeout = directOptions.ConnectTimeout,
                    IdleTimeout = directOptions.IdleTimeout,
                    RelayBufferSize = Math.Max(64 * 1024, directOptions.StreamBufferSize),
                    CertificateProvider = async token => (await tlsTcpCertificateSource.GetCurrentAsync(token).ConfigureAwait(false)).Material,
                    StreamFactory = hostOptions?.TlsTcpStreamFactory ?? PortableTlsTcpStreamFactory.CreateForCurrentPlatform(),
                };
                tlsTcpFallback = new TlsTcpServer(tcpOptions, directOptions.Authenticator!, directOptions.Authorizer, directOptions.Connector);
                await tlsTcpFallback.StartAsync(cancellationToken).ConfigureAwait(false);
            }
            return new QuicStreamServerHost(host, directOptions, directServer, certificateSource,
                tlsTcpFallback: tlsTcpFallback, tlsTcpCertificateSource: tlsTcpCertificateSource);
        }
        catch
        {
            if (tlsTcpFallback is not null)
            {
                try { await tlsTcpFallback.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (tlsTcpCertificateSource is not null)
            {
                try { await tlsTcpCertificateSource.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (directServer is not null)
            {
                try { await directServer.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (certificateSource is not null)
            {
                try { await certificateSource.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            try { await host.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            throw;
        }
    }

    /// <summary>
    /// Stops the QUIC-STREAM/1 listener (closing active connections with 0x1004 or the configured shutdown path)
    /// and then the real cover host, and releases the host-owned certificate clones.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        var failures = new List<Exception>(5);
        if (_tlsTcpFallback is not null)
        {
            try { await _tlsTcpFallback.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        }
        if (_tlsTcpCertificateSource is not null)
        {
            try { await _tlsTcpCertificateSource.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        }
        if (DirectServer is not null)
        {
            try { await DirectServer.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        }
        if (_certificateSource is not null)
        {
            try { await _certificateSource.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        }
        try { await Host.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        if (failures.Count == 1) ExceptionDispatchInfo.Capture(failures[0]).Throw();
        if (failures.Count > 1) throw new AggregateException("Disposing the QUIC-STREAM/1 server host failed.", failures);
    }

    /// <summary>
    /// Clones the cover host's current certificate snapshot lazily for new QUIC handshakes. The
    /// snapshot fingerprint is checked before cloning, so an unchanged certificate adds no per-connection
    /// chain-building work; retired clones are kept alive until the listener is disposed so an in-flight
    /// handshake can never observe a disposed certificate.
    /// </summary>
    private sealed class CoverCertificateSource : IAsyncDisposable
    {
        private readonly CoverServer _coverServer;
        private readonly SemaphoreSlim _gate = new(1, 1);
        private readonly List<X509Certificate2> _owned = [];
        private QuicStreamServerCertificate? _current;
        private bool _disposed;

        internal CoverCertificateSource(CoverServer coverServer) => _coverServer = coverServer;

        internal string? CurrentFingerprint =>
            _coverServer.CurrentCertificateSnapshot?.Sha256Fingerprint ?? Volatile.Read(ref _current)?.Fingerprint;

        internal async ValueTask<QuicStreamServerCertificate> GetCurrentAsync(CancellationToken cancellationToken)
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                CertificateSnapshot? snapshot = _coverServer.CurrentCertificateSnapshot;
                if (snapshot is null)
                {
                    return _current ?? throw new InvalidOperationException(
                        "The cover host has no current server certificate to use for the QUIC-STREAM/1 listener.");
                }
                if (_current is not null
                    && string.Equals(_current.Fingerprint, snapshot.Sha256Fingerprint, StringComparison.OrdinalIgnoreCase))
                {
                    return _current;
                }
                if (!_coverServer.TryCopyCurrentServerCertificate(out X509Certificate2? leaf, out IReadOnlyList<X509Certificate2> chain, out SslStreamCertificateContext? context)
                    || leaf is null || context is null)
                {
                    return _current ?? throw new InvalidOperationException(
                        "The cover host has no current server certificate to use for the QUIC-STREAM/1 listener.");
                }
                try
                {
                    var candidate = new QuicStreamServerCertificate(leaf, context);
                    if (_current is not null && string.Equals(_current.Fingerprint, candidate.Fingerprint, StringComparison.Ordinal))
                    {
                        leaf.Dispose();
                        foreach (X509Certificate2 item in chain) item.Dispose();
                        return _current;
                    }
                    _owned.Add(leaf);
                    foreach (X509Certificate2 item in chain) _owned.Add(item);
                    _current = candidate;
                    return candidate;
                }
                catch
                {
                    leaf.Dispose();
                    foreach (X509Certificate2 item in chain) item.Dispose();
                    throw;
                }
            }
            finally
            {
                _gate.Release();
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (_disposed) return;
                _disposed = true;
                Interlocked.Exchange(ref _current, null);
                foreach (X509Certificate2 item in _owned)
                {
                    try { item.Dispose(); } catch (Exception) { }
                }
                _owned.Clear();
            }
            finally
            {
                _gate.Release();
                _gate.Dispose();
            }
        }
    }
}
