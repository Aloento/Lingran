using System.Net;
using System.Runtime.ExceptionServices;
using Microsoft.AspNetCore.Http;
using Lingran.Config;
using Lingran.Cover;
using Lingran.Cover.Certificates;
using Lingran.MsQuic.Hosting;
using Lingran.ServerHost;
using ServerHostType = Lingran.ServerHost.ServerHost;

namespace Lingran.QuicStreams;

/// <summary>
/// Explicit opt-in host-level composition of the real <see cref="ServerHost"/> with the HTTP/3 exit
/// cover/anti-detection tunnel handler on the public cover listener (ALPN <c>h3</c>). The former
/// QUIC-STREAM/1 dedicated MsQuic listener, QUIC-FEC/QUIC-UDP-FEC and legacy T1 fallback have been
/// removed. This profile is never the default data plane and is never a speed candidate. The supplied
/// <see cref="QuicStreamServerOptions"/> are validated before the cover host is started, so an invalid
/// configuration fails closed at startup.
/// </summary>
public sealed class QuicStreamServerHost : IAsyncDisposable
{
    private readonly Http3ExitTunnelHandler _http3Handler;
    private readonly IPEndPoint _http3TunnelEndpoint;
    private int _disposed;

    private QuicStreamServerHost(ServerHostType host, QuicStreamServerOptions suppliedOptions,
        Http3ExitTunnelHandler http3Handler, IPEndPoint http3TunnelEndpoint)
    {
        Host = host;
        SuppliedOptions = suppliedOptions;
        _http3Handler = http3Handler;
        _http3TunnelEndpoint = http3TunnelEndpoint;
    }

    /// <summary>The real cover-composed server host started by <see cref="StartAsync"/>.</summary>
    public ServerHostType Host { get; }

    /// <summary>True: this host always serves the explicit opt-in HTTP/3 exit cover profile.</summary>
    public bool IsHttp3Exit => true;

    /// <summary>The actual bound HTTP/3 cover endpoint.</summary>
    public IPEndPoint TunnelEndpoint => _http3TunnelEndpoint;

    internal Http3ExitTunnelHandler Http3Handler => _http3Handler;

    /// <summary>The options supplied by the caller; the certificate fields remain unset because the cover host owns TLS.</summary>
    public QuicStreamServerOptions SuppliedOptions { get; }

    /// <summary>Lowercase SHA-256 fingerprint of the certificate currently selected by the cover host.</summary>
    public string? CurrentCertificateFingerprint => Host.CoverServer.CurrentCertificateSnapshot?.Sha256Fingerprint;

    /// <summary>Reloads the cover host certificate from its configured source.</summary>
    public Task<CertificateStatus> ReloadCertificateAsync(CancellationToken cancellationToken = default)
        => Host.ReloadCertificateAsync(cancellationToken);

    /// <summary>
    /// Validates the HTTP/3 tunnel options, starts the real cover host with the embedded tunnel handler and
    /// returns the bound HTTP/3 cover endpoint. A failure disposes the host.
    /// </summary>
    public static async Task<QuicStreamServerHost> StartAsync(
        ServerConfig configuration, QuicStreamServerOptions directOptions, ServerHostOptions? hostOptions = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(directOptions);
        directOptions.Validate(requireCertificate: false);
        if (directOptions.Profile != QuicStreamProfile.Http3Exit)
            throw new ArgumentException("QuicStreamServerHost only serves the explicit http3Exit cover profile.", nameof(directOptions));
        Http3NativeRuntime.EnsureSupported();
        var http3Handler = new Http3ExitTunnelHandler(directOptions);
        ServerHostCreateResult result = await ServerHostType.CreateWithHttp3TunnelAsync(
            configuration, hostOptions, http3Handler.HandleAsync, cancellationToken).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            throw new InvalidOperationException(
                "The ServerHost configuration was rejected: " + string.Join(" | ", result.Diagnostics.Select(static d => d.Code + ": " + d.Message)));
        }
        ServerHostType host = result.Host!;
        try
        {
            await host.StartAsync(cancellationToken).ConfigureAwait(false);
            CoverListenerStatus? h3Listener = host.BoundListeners.FirstOrDefault(
                static listener => listener.HttpProtocols.Contains("HTTP/3", StringComparer.Ordinal));
            if (h3Listener is null)
                throw new InvalidOperationException("The cover host did not start the HTTP/3 exit listener.");
            var endpoint = new IPEndPoint(IPAddress.Parse(h3Listener.ListenAddress), h3Listener.ListenPort);
            return new QuicStreamServerHost(host, directOptions, http3Handler, endpoint);
        }
        catch
        {
            try { await host.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            throw;
        }
    }

    /// <summary>Stops the embedded tunnel handler and the cover host.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { await Host.DisposeAsync().ConfigureAwait(false); }
        catch (Exception) { }
    }
}
