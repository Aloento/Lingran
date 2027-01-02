using System.Net;
using System.Net.Security;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography.X509Certificates;
using Lingran.Config;
using Lingran.Cover;
using Lingran.Cover.Certificates;
using Lingran.TlsTcp;
using Lingran.TlsTcp.Portable;
using ServerHostType = Lingran.ServerHost.ServerHost;

namespace Lingran.ServerHost;

/// <summary>One lazily cloned cover certificate snapshot owned by the TLS-TCP listener until disposal.</summary>
internal sealed class TlsTcpOwnedCertificate : IDisposable
{
    private readonly X509Certificate2 _leaf;
    private readonly IReadOnlyList<X509Certificate2> _all;

    internal TlsTcpOwnedCertificate(X509Certificate2 leaf, IReadOnlyList<X509Certificate2> all, SslStreamCertificateContext context, string fingerprint)
    {
        _leaf = leaf;
        _all = all;
        Fingerprint = fingerprint;
        Material = new TlsTcpServerCertificate
        {
            Certificate = leaf,
            IntermediateCertificates = all.Where(certificate => !certificate.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span)).ToArray(),
            ServerCertificateContext = context,
        };
    }

    internal TlsTcpServerCertificate Material { get; }
    internal string Fingerprint { get; }

    public void Dispose()
    {
        try { _leaf.Dispose(); } catch (Exception) { }
        foreach (X509Certificate2 item in _all)
        {
            try { item.Dispose(); } catch (Exception) { }
        }
    }
}

/// <summary>
/// Lazily clones the cover host current certificate snapshot for new TLS-TCP handshakes. Unchanged snapshots
/// share one clone; retired clones stay alive until listener disposal so an in-flight handshake never sees a
/// disposed certificate. A cover reload becomes visible to the next TLS-TCP handshake without restarting the listener.
/// </summary>
internal sealed class TlsTcpCoverCertificateSource : IAsyncDisposable
{
    private readonly CoverServer _coverServer;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly List<TlsTcpOwnedCertificate> _owned = [];
    private TlsTcpOwnedCertificate? _current;
    private bool _disposed;

    internal TlsTcpCoverCertificateSource(CoverServer coverServer) => _coverServer = coverServer;

    internal string? CurrentFingerprint => Volatile.Read(ref _current)?.Fingerprint;

    internal async ValueTask<TlsTcpOwnedCertificate> GetCurrentAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            CertificateSnapshot? snapshot = _coverServer.CurrentCertificateSnapshot;
            if (snapshot is null)
                return _current ?? throw new InvalidOperationException("The cover host has no current server certificate to use for the TLS-TCP listener.");
            if (_current is not null
                && string.Equals(_current.Fingerprint, snapshot.Sha256Fingerprint, StringComparison.OrdinalIgnoreCase))
                return _current;
            if (!_coverServer.TryCopyCurrentServerCertificate(out X509Certificate2? leaf,
                    out IReadOnlyList<X509Certificate2> chain, out SslStreamCertificateContext? context)
                || leaf is null || context is null)
                return _current ?? throw new InvalidOperationException("The cover host has no current server certificate to use for the TLS-TCP listener.");
            TlsTcpOwnedCertificate candidate;
            try
            {
                candidate = new TlsTcpOwnedCertificate(leaf, chain, context, snapshot.Sha256Fingerprint);
            }
            catch
            {
                leaf.Dispose();
                foreach (X509Certificate2 item in chain) item.Dispose();
                throw;
            }
            if (_current is not null && string.Equals(_current.Fingerprint, candidate.Fingerprint, StringComparison.Ordinal))
            {
                candidate.Dispose();
                return _current;
            }
            _owned.Add(candidate);
            _current = candidate;
            return candidate;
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
            foreach (TlsTcpOwnedCertificate item in _owned)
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

/// <summary>
/// Explicit opt-in host composition of the real cover <see cref="ServerHostType"/> with a real TCP listener
/// carrying TLS 1.3 TLS-TCP flows (standard ALPN h2 for tunnel clients, StreamCore admission inside TLS). Unauthenticated
/// connections on this listener transparently fall back to the real cover HTTPS endpoint so browser and curl probes
/// observe the genuine cover site; no HTTP/3 cover, no QUIC, no UDP exit, no DATAGRAM, no FEC. Each admitted TLS session
/// multiplexes TCP exit flows mapped to existing bearer authentication, destination allow-list and TCP connector.
/// TLS-TCP carries TCP exit flows only. The ordinary server host never starts this listener implicitly.
/// </summary>
public sealed class TlsTcpServerHost : IAsyncDisposable
{
    private readonly TlsTcpCoverCertificateSource _certificateSource;
    private int _disposed;

    private TlsTcpServerHost(ServerHostType host, TlsTcpServer server, TlsTcpCoverCertificateSource certificateSource)
    {
        Host = host;
        Server = server;
        _certificateSource = certificateSource;
    }

    /// <summary>The real cover-composed server host started by <see cref="StartAsync"/>.</summary>
    public ServerHostType Host { get; }
    /// <summary>The TLS-TCP TCP/TLS listener owned by this host.</summary>
    public TlsTcpServer Server { get; }
    /// <summary>The actual bound TLS-TCP TCP endpoint.</summary>
    public IPEndPoint TunnelEndpoint => Server.LocalEndPoint ?? throw new InvalidOperationException("The TLS-TCP listener is not running.");
    /// <summary>Lowercase SHA-256 fingerprint of the certificate clone last selected for TLS-TCP handshakes.</summary>
    public string? CurrentCertificateFingerprint => _certificateSource.CurrentFingerprint;
    /// <summary>Reloads the cover host certificate; the next TLS-TCP handshake uses the same new certificate.</summary>
    public Task<CertificateStatus> ReloadCertificateAsync(CancellationToken cancellationToken = default)
        => Host.ReloadCertificateAsync(cancellationToken);
    /// <summary>Engine-owned listener and session counters for diagnostics and tests.</summary>
    public TlsTcpServerStats GetStats() => Server.GetStats();

    /// <summary>
    /// Validates the explicit tlsTcp configuration, starts the cover host, clones its current certificate
    /// snapshot and binds the real TCP listener. A failure cleans up all partially started resources.
    /// </summary>
    public static async Task<TlsTcpServerHost> StartAsync(
        ServerConfig configuration, ServerHostOptions? hostOptions = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        hostOptions ??= new ServerHostOptions();
        if (configuration.QuicStream is not { Profile: QuicStreamProfile.TlsTcp })
            throw new ArgumentException("The server configuration must contain a quicStream section with profile tlsTcp.", nameof(configuration));
        TlsTcpConfiguredSettings mapped = await TlsTcpServerConfiguration.CreateAsync(configuration, hostOptions, cancellationToken).ConfigureAwait(false);
        if (!mapped.Succeeded)
            throw new InvalidOperationException("The TLS-TCP server configuration was rejected: "
                + string.Join(" | ", mapped.Diagnostics.Select(static d => d.Code + ": " + d.Message)));
        TlsTcpServerSettings settings = mapped.Settings!;
        ServerHostCreateResult result = await ServerHostType.CreateAsync(configuration, hostOptions, cancellationToken).ConfigureAwait(false);
        if (!result.Succeeded)
            throw new InvalidOperationException("The ServerHost configuration was rejected: "
                + string.Join(" | ", result.Diagnostics.Select(static d => d.Code + ": " + d.Message)));
        ServerHostType host = result.Host!;
        TlsTcpCoverCertificateSource? certificateSource = null;
        TlsTcpServer? server = null;
        try
        {
            await host.StartAsync(cancellationToken).ConfigureAwait(false);
            certificateSource = new TlsTcpCoverCertificateSource(host.CoverServer);
            _ = await certificateSource.GetCurrentAsync(cancellationToken).ConfigureAwait(false);
            var serverOptions = new TlsTcpServerOptions
            {
                BindAddress = settings.BindAddress,
                Port = settings.Port,
                MaxConcurrentSessions = settings.MaxConcurrentSessions,
                MaxConcurrentFlowsPerConnection = settings.MaxConcurrentFlowsPerConnection,
                MaxConcurrentFlows = settings.MaxConcurrentFlows,
                FlowReceiveWindowBytes = settings.FlowReceiveWindowBytes,
                HandshakeTimeout = settings.HandshakeTimeout,
                AdmissionTimeout = settings.AdmissionTimeout,
                ConnectTimeout = settings.ConnectTimeout,
                IdleTimeout = settings.IdleTimeout,
                RelayBufferSize = settings.RelayBufferSize,
                CertificateProvider = async token => (await certificateSource.GetCurrentAsync(token).ConfigureAwait(false)).Material,
                StreamFactory = hostOptions.TlsTcpStreamFactory ?? PortableTlsTcpStreamFactory.CreateForCurrentPlatform(),
                CoverFallback = TlsTcpCoverUpstream.TryCreate(host.CoverServer),
                UdpAuthorizer = settings.UdpAuthorizer,
                UdpConnector = settings.UdpConnector,
                IcmpAuthorizer = settings.IcmpAuthorizer,
                IcmpConnector = settings.IcmpConnector,
            };
            server = new TlsTcpServer(serverOptions, settings.Authenticator, settings.Authorizer, settings.Connector);
            await server.StartAsync(cancellationToken).ConfigureAwait(false);
            return new TlsTcpServerHost(host, server, certificateSource);
        }
        catch
        {
            if (server is not null)
            {
                try { await server.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (certificateSource is not null)
            {
                try { await certificateSource.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            try { await host.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            throw;
        }
    }

    /// <summary>Stops the TLS-TCP listener and its sessions, releases certificate clones, then disposes the cover host.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        var failures = new List<Exception>(3);
        try { await Server.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        try { await _certificateSource.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        try { await Host.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        if (failures.Count == 1) ExceptionDispatchInfo.Capture(failures[0]).Throw();
        if (failures.Count > 1) throw new AggregateException("Disposing the TLS-TCP server host failed.", failures);
    }
}
