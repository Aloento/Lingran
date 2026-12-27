using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Logging;

namespace TsubasaSharp.Acme.Hosting;

public static class AcmeTlsListenerExtensions
{
    /// <summary>
    /// Configures Kestrel HTTPS without a fixed certificate: every new handshake reads
    /// <see cref="TlsCertificateHolder.Current"/> and serves the current leaf only when it covers the
    /// SNI name. Certificates installed through the holder become visible to the next handshake with
    /// no listener restart; already-established connections continue with their negotiated TLS state.
    /// The caller owns binding, HTTP routing, HTTP/3/QUIC policy and certificate path validation.
    /// </summary>
    public static ListenOptions UseAcmeCertificate(this ListenOptions listenOptions, TlsCertificateHolder holder)
    {
        ArgumentNullException.ThrowIfNull(listenOptions);
        ArgumentNullException.ThrowIfNull(holder);
        return listenOptions.UseHttps(options =>
        {
            options.ServerCertificateSelector = (_, serverName) => AcmeCertificateSelector.Select(holder.Current, serverName);
            options.ClientCertificateMode = ClientCertificateMode.NoCertificate;
            options.CheckCertificateRevocation = false;
        });
    }
}

/// <summary>
/// Small Kestrel endpoint that demonstrates certificate hot reload on any caller-chosen IP address and
/// port (including 0 for an ephemeral port). It answers GET/HEAD '/' with 'ok' over HTTPS and serves 404
/// elsewhere. It is suitable for a dedicated VPN or administrative TLS port: install replacements
/// through the supplied <see cref="TlsCertificateHolder"/> and new handshakes immediately use them.
/// It binds only the explicitly supplied address; it does not configure firewalls, VPN routing,
/// QUIC/HTTP3, or a public HTTPS site. No request logging is enabled.
/// </summary>
public sealed class AcmeHttpsEndpoint : IAsyncDisposable
{
    private WebApplication? _application;
    private IPEndPoint[] _endpoints = [];

    private AcmeHttpsEndpoint(WebApplication application, IPEndPoint[] endpoints)
    {
        _application = application;
        _endpoints = endpoints;
    }

    public bool IsRunning => _application is not null;

    public IReadOnlyList<IPEndPoint> Endpoints => _endpoints;

    public static async Task<AcmeHttpsEndpoint> StartAsync(
        IPAddress listenAddress,
        int port,
        TlsCertificateHolder holder,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listenAddress);
        ArgumentNullException.ThrowIfNull(holder);
        if (port is < 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), "port must be between 0 and 65535.");
        }

        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            Args = [],
            EnvironmentName = "Production",
            ApplicationName = typeof(AcmeHttpsEndpoint).Assembly.GetName().Name,
        });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;
            options.Listen(listenAddress, port, listenOptions => listenOptions.UseAcmeCertificate(holder));
        });

        WebApplication app = builder.Build();
        app.Run(async context =>
        {
            if ((HttpMethods.IsGet(context.Request.Method) || HttpMethods.IsHead(context.Request.Method)) && context.Request.Path == "/")
            {
                context.Response.StatusCode = StatusCodes.Status200OK;
                context.Response.ContentType = "text/plain; charset=utf-8";
                if (HttpMethods.IsGet(context.Request.Method))
                {
                    context.Response.ContentLength = 2;
                    await context.Response.WriteAsync("ok", context.RequestAborted).ConfigureAwait(false);
                }

                return;
            }

            context.Response.StatusCode = StatusCodes.Status404NotFound;
        });

        try
        {
            await app.StartAsync(cancellationToken).ConfigureAwait(false);
            IPEndPoint[] endpoints = AcmeHostingUtilities.ReadEndpoints(app);
            return new AcmeHttpsEndpoint(app, endpoints);
        }
        catch
        {
            await app.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        WebApplication? app = Interlocked.Exchange(ref _application, null);
        _endpoints = [];
        if (app is null)
        {
            return;
        }

        try
        {
            await app.StopAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await app.DisposeAsync().ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }
}
