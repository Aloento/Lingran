using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using TsubasaSharp.V1.Cover;

namespace TsubasaSharp.V1.ServerHost;

/// <summary>Private plaintext loopback origin for h3-edge; it serves the same configured cover handlers as CoverServer.</summary>
internal sealed class H3OriginServer : IAsyncDisposable
{
    private readonly CoverServerOptions _options;
    private WebApplication? _app;
    private MirrorProxyHandler? _mirror;

    public H3OriginServer(CoverServerOptions options) => _options = options;

    public Uri? Endpoint { get; private set; }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Production,
            ApplicationName = "TsubasaSharp.V1.ServerHost.H3Origin",
        });
        builder.WebHost.UseKestrelCore();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            // Match the public cover listener policy. h3-edge is also given the
            // same request-body bound so the private hop does not widen it.
            kestrel.Limits.MaxRequestBodySize = 64 * 1024;
            kestrel.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(30);
            kestrel.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(120);
            kestrel.Limits.MaxRequestHeadersTotalSize = 32 * 1024;
            kestrel.Limits.MaxRequestHeaderCount = 100;
            kestrel.Limits.MaxRequestLineSize = 8 * 1024;
            kestrel.Listen(IPAddress.Loopback, 0, listen => listen.Protocols = HttpProtocols.Http1);
        });
        builder.Services.AddLogging();
        WebApplication app = builder.Build();
        RequestDelegate handler = _options.Mode switch
        {
            CoverSiteMode.Welcome => new WelcomeSiteHandler(_options.Welcome).HandleAsync,
            CoverSiteMode.Static => new StaticSiteHandler(_options.Static!).HandleAsync,
            CoverSiteMode.Mirror => StartMirror(),
            _ => throw new InvalidOperationException("Unsupported cover mode."),
        };
        app.Run(handler);
        try
        {
            await app.StartAsync(cancellationToken).ConfigureAwait(false);
            var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()?.Addresses ?? [];
            string? address = addresses.FirstOrDefault(static value => value.StartsWith("http://127.0.0.1:", StringComparison.Ordinal));
            if (address is null || !Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) || uri.Port <= 0)
                throw new InvalidOperationException("The private HTTP origin did not report a loopback address.");
            _app = app;
            Endpoint = new Uri(FormattableString.Invariant($"http://127.0.0.1:{uri.Port}/"));
        }
        catch
        {
            await StopApplicationAsync(app).ConfigureAwait(false);
            _mirror?.Dispose();
            _mirror = null;
            throw;
        }
    }

    private RequestDelegate StartMirror()
    {
        _mirror = new MirrorProxyHandler(_options.Mirror!);
        return _mirror.HandleAsync;
    }

    public async ValueTask DisposeAsync()
    {
        WebApplication? app = Interlocked.Exchange(ref _app, null);
        if (app is not null) await StopApplicationAsync(app).ConfigureAwait(false);
        _mirror?.Dispose();
        _mirror = null;
        Endpoint = null;
    }

    private static async Task StopApplicationAsync(WebApplication app)
    {
        try { await app.StopAsync(CancellationToken.None).ConfigureAwait(false); } catch { }
        try { await app.DisposeAsync().ConfigureAwait(false); } catch { }
    }
}