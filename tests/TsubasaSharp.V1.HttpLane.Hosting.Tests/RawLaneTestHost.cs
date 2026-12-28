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

namespace TsubasaSharp.V1.HttpLane.Hosting.Tests;

/// <summary>Real loopback Kestrel h2c host serving one raw lane, used to observe transport backpressure.</summary>
internal sealed class RawLaneTestHost : IAsyncDisposable
{
    private readonly WebApplication _application;
    private readonly IssuedBearerToken _issued;

    public Uri Endpoint { get; }
    public string Token { get; }

    private RawLaneTestHost(WebApplication application, IssuedBearerToken issued, Uri endpoint)
    {
        _application = application;
        _issued = issued;
        Endpoint = endpoint;
        Token = issued.RevealSecret();
    }

    public static async Task<RawLaneTestHost> StartAsync(HttpLaneServer server, Action<KestrelServerOptions>? configureKestrel = null)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, 0, listen => listen.Protocols = HttpProtocols.Http2);
            options.AddServerHeader = false;
            configureKestrel?.Invoke(options);
        });
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        builder.Services.AddSingleton<IBearerTokenStore>(store);
        builder.Services.AddOpaqueBearerToken();
        WebApplication application = builder.Build();
        application.Run(async context =>
        {
            if (!await server.TryHandleAsync(context).ConfigureAwait(false))
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
            }
        });
        IssuedBearerToken issued = await tokens.IssueAsync("http-lane adapter backpressure test").ConfigureAwait(false);
        try
        {
            await application.StartAsync().ConfigureAwait(false);
            string address = application.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()!.Addresses.Single();
            var baseUri = new Uri(address, UriKind.Absolute);
            var endpoint = new UriBuilder(baseUri.Scheme, baseUri.Host, baseUri.Port, "/api/stream").Uri;
            return new RawLaneTestHost(application, issued, endpoint);
        }
        catch
        {
            issued.Dispose();
            await application.DisposeAsync().ConfigureAwait(false);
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