using System.Net;
using System.Net.Security;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Config;
using TsubasaSharp.MsQuic;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.ServerHost;
using ServerHostType = TsubasaSharp.ServerHost.ServerHost;

namespace TsubasaSharp.QuicStreams;

/// <summary>
/// Opt-in host-level composition of the real <see cref="ServerHost"/> with a QUIC-STREAM/1 TCP-exit listener
/// (ALPN <c>ts1-quic-stream/1</c>). The thin listener is separate from the cover HTTPS endpoint: it has no
/// HTTP/3 cover, requires a real TS1Q bearer admission on client stream 0 and starts only when this wrapper is
/// explicitly constructed. The supplied <see cref="QuicStreamServerOptions"/> are validated (including the
/// receive-window budget) before the cover host is started, so an invalid configuration fails closed at startup.
/// The default is off: nothing in the ordinary server host starts this listener.
/// </summary>
public sealed class QuicStreamServerHost : IAsyncDisposable
{
    private readonly X509Certificate2 _serverCertificate;
    private readonly IReadOnlyList<X509Certificate2> _serverChain;
    private readonly SslStreamCertificateContext _serverCertificateContext;
    private int _disposed;

    private QuicStreamServerHost(
        ServerHostType host, QuicStreamServerOptions suppliedOptions, QuicStreamSessionServer directServer,
        X509Certificate2 serverCertificate, IReadOnlyList<X509Certificate2> serverChain,
        SslStreamCertificateContext serverCertificateContext)
    {
        Host = host;
        SuppliedOptions = suppliedOptions;
        DirectServer = directServer;
        _serverCertificate = serverCertificate;
        _serverChain = serverChain;
        _serverCertificateContext = serverCertificateContext;
    }

    /// <summary>The real cover-composed server host started by <see cref="StartAsync"/>.</summary>
    public ServerHostType Host { get; }

    /// <summary>The QUIC-STREAM/1 listener and authenticated TCP exit server started beside the cover host.</summary>
    public QuicStreamSessionServer DirectServer { get; }

    /// <summary>The actual QUIC-STREAM/1 endpoint, including the assigned port for an ephemeral listener.</summary>
    public IPEndPoint DirectEndPoint => DirectServer.LocalEndPoint;

    /// <summary>The options supplied by the caller; the certificate fields remain unset because the host owns the copy.</summary>
    public QuicStreamServerOptions SuppliedOptions { get; }

    /// <summary>Forwards to <see cref="QuicStreamSessionServer.GetConnectionStatisticsSnapshots"/>.</summary>
    public IReadOnlyList<MsQuicConnectionStatisticsSnapshot> GetConnectionStatisticsSnapshots() =>
        DirectServer.GetConnectionStatisticsSnapshots();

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
        MsQuicHostRuntime.EnsureSupported();

        ServerHostCreateResult result = await ServerHostType.CreateAsync(configuration, hostOptions, cancellationToken).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            throw new InvalidOperationException(
                "The ServerHost configuration was rejected: " + string.Join(" | ", result.Diagnostics.Select(static d => d.Code + ": " + d.Message)));
        }

        ServerHostType host = result.Host!;
        X509Certificate2? certificate = null;
        IReadOnlyList<X509Certificate2>? chain = null;
        SslStreamCertificateContext? context = null;
        try
        {
            await host.StartAsync(cancellationToken).ConfigureAwait(false);
            if (!host.CoverServer.TryCopyCurrentServerCertificate(out certificate, out chain, out context)
                || certificate is null || context is null)
            {
                throw new InvalidOperationException("The cover host has no current server certificate to use for the QUIC-STREAM/1 listener.");
            }
            var withCertificate = directOptions.WithServerCertificate(certificate, context);
            QuicStreamSessionServer directServer = await QuicStreamSessionServer.StartAsync(withCertificate, cancellationToken).ConfigureAwait(false);
            return new QuicStreamServerHost(host, directOptions, directServer, certificate, chain!, context);
        }
        catch
        {
            try { await host.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { certificate?.Dispose(); } catch (Exception) { }
            if (chain is not null)
            {
                foreach (X509Certificate2 item in chain) { try { item.Dispose(); } catch (Exception) { } }
            }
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
        var failures = new List<Exception>(2);
        try { await DirectServer.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        try { await Host.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        try { _serverCertificate.Dispose(); } catch (Exception ex) { failures.Add(ex); }
        foreach (X509Certificate2 item in _serverChain) { try { item.Dispose(); } catch (Exception ex) { failures.Add(ex); } }
        GC.KeepAlive(_serverCertificateContext);
        if (failures.Count == 1) ExceptionDispatchInfo.Capture(failures[0]).Throw();
        if (failures.Count > 1) throw new AggregateException("Disposing the QUIC-STREAM/1 server host failed.", failures);
    }
}
