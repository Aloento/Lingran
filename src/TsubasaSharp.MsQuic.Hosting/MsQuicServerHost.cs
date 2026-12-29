using System.Net;
using System.Net.Security;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Config;
using TsubasaSharp.ServerHost;
using ServerHostType = TsubasaSharp.ServerHost.ServerHost;

namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>
/// Opt-in host-level composition of the real <see cref="ServerHost"/> with a direct MsQuic TS1 listener.
/// The direct listener is separate from the cover HTTPS endpoint: it has no HTTP/3 cover, requires a
/// real bearer admission preamble and starts only when this wrapper is explicitly constructed.
/// </summary>
public sealed class MsQuicServerHost : IAsyncDisposable
{
    private readonly X509Certificate2 _serverCertificate;
    private readonly IReadOnlyList<X509Certificate2> _serverChain;
    private readonly SslStreamCertificateContext _serverCertificateContext;
    private int _disposed;

    private MsQuicServerHost(
        ServerHostType host, MsQuicServerOptions suppliedOptions, MsQuicSessionServer directServer,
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

    /// <summary>The direct MsQuic listener and authenticated session server started beside the cover host.</summary>
    public MsQuicSessionServer DirectServer { get; }

    /// <summary>The actual direct QUIC endpoint, including the assigned port for an ephemeral listener.</summary>
    public IPEndPoint DirectEndPoint => DirectServer.LocalEndPoint;

    /// <summary>The options supplied by the caller; the certificate fields remain unset because the host owns the copy.</summary>
    public MsQuicServerOptions SuppliedOptions { get; }

    /// <summary>
    /// Forwards to <see cref="MsQuicSessionServer.GetConnectionStatisticsSnapshots"/>: one diagnostic
    /// snapshot of the native QUIC connection statistics per currently tracked server connection.
    /// Never throws; returns an empty list after the host is disposed.
    /// </summary>
    public IReadOnlyList<MsQuicConnectionStatisticsSnapshot> GetConnectionStatisticsSnapshots() =>
        DirectServer.GetConnectionStatisticsSnapshots();

    /// <summary>
    /// Validates the real server configuration and direct MsQuic options, starts the cover host, copies its
    /// current certificate snapshot, and starts the direct authenticated listener. A failure cleans up both.
    /// </summary>
    /// <exception cref="MsQuicHostRuntimeException">The loaded native MsQuic runtime is missing, incompatible or uses Schannel.</exception>
    /// <exception cref="InvalidOperationException">The server configuration was rejected or no current server certificate could be cloned.</exception>
    public static async Task<MsQuicServerHost> StartAsync(
        ServerConfig configuration, MsQuicServerOptions directOptions, ServerHostOptions? hostOptions = null,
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
                throw new InvalidOperationException("The cover host has no current server certificate to use for the direct MsQuic listener.");
            }
            var withCertificate = directOptions.WithServerCertificate(certificate, context);
            MsQuicSessionServer directServer = await MsQuicSessionServer.StartAsync(withCertificate, cancellationToken).ConfigureAwait(false);
            return new MsQuicServerHost(host, directOptions, directServer, certificate, chain!, context);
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
    /// Stops the direct listener and its authenticated sessions, then the real cover host, and releases the
    /// host-owned certificate clones. This does not live-reload the direct listener certificate; restart
    /// the wrapper after a cover certificate reload.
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
        if (failures.Count > 1) throw new AggregateException("Disposing the direct MsQuic server host failed.", failures);
    }
}