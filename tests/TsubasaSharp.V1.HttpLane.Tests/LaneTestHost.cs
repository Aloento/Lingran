using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using TsubasaSharp.V1.Auth;

namespace TsubasaSharp.V1.HttpLane.Tests;

/// <summary>Real loopback Kestrel host (HTTP/2 without TLS) with the existing opaque bearer auth registered.</summary>
internal sealed class LaneTestHost : IAsyncDisposable
{
    private readonly WebApplication _application;
    private readonly IssuedBearerToken _issued;

    public HttpLaneServer Server { get; }
    public IBearerTokenStore Store { get; }
    public BearerTokenService Tokens { get; }
    public string Token { get; }
    public Guid TokenId { get; }
    public Guid DeviceId { get; }
    public string DeviceLabel { get; }
    public Uri Endpoint { get; }

    public LaneTestHost(
        HttpLaneServer server,
        Func<HttpContext, Task>? fallback = null,
        Action<IServiceCollection>? configureServices = null,
        Action<KestrelServerOptions>? configureKestrel = null,
        TimeProvider? timeProvider = null,
        IBearerTokenStore? tokenStore = null,
        BearerTokenServiceOptions? tokenServiceOptions = null)
    {
        Server = server;
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, 0, listen => listen.Protocols = HttpProtocols.Http2);
            options.AddServerHeader = false;
            configureKestrel?.Invoke(options);
        });
        Store = tokenStore ?? new InMemoryBearerTokenStore();
        builder.Services.AddSingleton<IBearerTokenStore>(Store);
        if (timeProvider is not null) builder.Services.AddSingleton<TimeProvider>(timeProvider);
        builder.Services.AddOpaqueBearerToken();
        builder.Services.AddAuthorization();
        configureServices?.Invoke(builder.Services);
        _application = builder.Build();
        _application.Run(async context =>
        {
            if (await Server.TryHandleAsync(context))
            {
                return;
            }

            if (fallback is not null)
            {
                await fallback(context);
                return;
            }

            context.Response.StatusCode = StatusCodes.Status404NotFound;
            context.Response.ContentType = "text/plain; charset=utf-8";
            context.Response.Headers["X-Test-Fallback"] = "1";
            await context.Response.WriteAsync("not a lane path");
        });

        using (IServiceScope scope = _application.Services.CreateScope())
        {
            Tokens = scope.ServiceProvider.GetRequiredService<BearerTokenService>();
            _issued = Tokens.IssueAsync("http-lane integration test").AsTask().GetAwaiter().GetResult();
            Token = _issued.RevealSecret();
            TokenId = _issued.TokenId;
            DeviceId = _issued.DeviceId;
            DeviceLabel = _issued.Label;
        }

        try
        {
            _application.StartAsync().GetAwaiter().GetResult();
            string address = _application.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()!.Addresses.Single();
            var baseUri = new Uri(address, UriKind.Absolute);
            Endpoint = new UriBuilder(baseUri.Scheme, baseUri.Host, baseUri.Port, "/api/stream").Uri;
        }
        catch
        {
            _issued.Dispose();
            _application.DisposeAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await _application.StopAsync().WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        }
        finally
        {
            await _application.DisposeAsync().ConfigureAwait(false);
            _issued.Dispose();
        }
    }
}
