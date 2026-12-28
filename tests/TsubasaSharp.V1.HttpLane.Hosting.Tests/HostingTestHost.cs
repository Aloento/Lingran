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
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.HttpLane.Hosting;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.HttpLane.Hosting.Tests;

/// <summary>
/// Real loopback Kestrel HTTP/2 (h2c) endpoint hosting HttpLaneSessionServer with opaque bearer auth.
/// This is a functional carrier test; h2c has no TLS 1.3 evidence and uses the internal Session test seam.
/// </summary>
internal sealed class HostingTestHost : IAsyncDisposable
{
    private readonly WebApplication _application;
    private readonly IssuedBearerToken _issued;
    private int _disposed;

    public HttpLaneSessionServer Sessions { get; }
    public InMemoryBearerTokenStore Store { get; }
    public BearerTokenService Tokens { get; }
    public Uri Endpoint { get; }
    public string Token { get; }
    public Guid TokenId { get; }
    public Guid DeviceId { get; }
    public string DeviceLabel { get; }

    private HostingTestHost(
        WebApplication application,
        IssuedBearerToken issued,
        HttpLaneSessionServer sessions,
        Uri endpoint,
        InMemoryBearerTokenStore store,
        BearerTokenService tokens)
    {
        _application = application;
        _issued = issued;
        Sessions = sessions;
        Store = store;
        Tokens = tokens;
        Endpoint = endpoint;
        Token = issued.RevealSecret();
        TokenId = issued.TokenId;
        DeviceId = issued.DeviceId;
        DeviceLabel = issued.Label;
    }

    public static async Task<HostingTestHost> StartAsync(
        HttpLaneSessionHandler handler,
        bool productionSessionFactory = false,
        Ts1SessionOptions? sessionOptions = null,
        int maxPacketSize = 16384,
        int outboundQueueCapacity = 32,
        int maxConcurrentLanes = 4,
        bool requireHttps = false,
        Action<KestrelServerOptions>? configureKestrel = null,
        TimeProvider? timeProvider = null,
        TimeSpan? tokenRevalidationInterval = null,
        BearerTokenServiceOptions? tokenServiceOptions = null)
    {
        ArgumentNullException.ThrowIfNull(handler);
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, 0, listen => listen.Protocols = HttpProtocols.Http2);
            options.AddServerHeader = false;
            configureKestrel?.Invoke(options);
        });

        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store, timeProvider, tokenServiceOptions);
        builder.Services.AddSingleton<IBearerTokenStore>(store);
        if (timeProvider is not null) builder.Services.AddSingleton<TimeProvider>(timeProvider);
        builder.Services.AddOpaqueBearerToken();

        var options = new HttpLaneServerOptions
        {
            Path = "/api/stream",
            MaxPacketSize = maxPacketSize,
            OutboundQueueCapacity = outboundQueueCapacity,
            MaxConcurrentLanes = maxConcurrentLanes,
            RequireHttps = requireHttps,
            TokenRevalidationInterval = tokenRevalidationInterval ?? TimeSpan.FromSeconds(1),
        };
        HttpLaneSessionServer sessions = productionSessionFactory
            ? new HttpLaneSessionServer(options, handler)
            : new HttpLaneSessionServer(options, handler, connection => Ts1ServerSession.CreateForFunctionalTest(connection, sessionOptions));
        IssuedBearerToken issued = await tokens.IssueAsync("http-lane hosting integration test").ConfigureAwait(false);
        WebApplication? application = null;
        try
        {
            application = builder.Build();
            application.Run(async context =>
            {
                if (!await sessions.Lane.TryHandleAsync(context).ConfigureAwait(false))
                {
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                    await context.Response.WriteAsync("not a lane path").ConfigureAwait(false);
                }
            });
            await application.StartAsync().ConfigureAwait(false);
            string address = application.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()!.Addresses.Single();
            var baseUri = new Uri(address, UriKind.Absolute);
            var endpoint = new UriBuilder(baseUri.Scheme, baseUri.Host, baseUri.Port, "/api/stream").Uri;
            return new HostingTestHost(application, issued, sessions, endpoint, store, tokens);
        }
        catch
        {
            issued.Dispose();
            await sessions.DisposeAsync().ConfigureAwait(false);
            if (application is not null) await application.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public HttpLaneClientOptions ClientOptions(string? token = null, int maxPacketSize = 16384, int outboundQueueCapacity = 32) => new()
    {
        Endpoint = Endpoint,
        BearerToken = token ?? Token,
        AllowInsecureLoopback = true,
        MaxPacketSize = maxPacketSize,
        OutboundQueueCapacity = outboundQueueCapacity,
    };

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try
        {
            await Sessions.DisposeAsync().ConfigureAwait(false);
        }
        finally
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
}

internal sealed class AllowAllAuthenticationGate : ITs1AuthenticationGate
{
    public int Calls;

    public ValueTask AuthorizeAsync(Ts1AuthenticationContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref Calls);
        return ValueTask.CompletedTask;
    }
}
