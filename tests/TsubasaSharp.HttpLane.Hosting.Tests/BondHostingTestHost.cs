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
using TsubasaSharp.Auth;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;
using TsubasaSharp.HttpLane.Bond;
using TsubasaSharp.HttpLane.Hosting;

namespace TsubasaSharp.HttpLane.Hosting.Tests;

/// <summary>Real loopback Kestrel HTTP/2 (h2c) host for the internal grouped carrier functional seam.</summary>
internal sealed class BondHostingTestHost : IAsyncDisposable
{
    private readonly WebApplication _application;
    private readonly IssuedBearerToken _issued;
    private int _disposed;

    public HttpLaneBondSessionServer Server { get; }
    public InMemoryBearerTokenStore Store { get; }
    public BearerTokenService Tokens { get; }
    public Uri Endpoint { get; }
    public string Token { get; }
    public Guid TokenId { get; }
    public Guid DeviceId { get; }
    public string DeviceLabel { get; }
    public int LaneCount { get; }

    private BondHostingTestHost(WebApplication application, IssuedBearerToken issued, HttpLaneBondSessionServer server, Uri endpoint, InMemoryBearerTokenStore store, BearerTokenService tokens, int laneCount)
    {
        _application = application;
        _issued = issued;
        Server = server;
        Endpoint = endpoint;
        Store = store;
        Tokens = tokens;
        Token = issued.RevealSecret();
        TokenId = issued.TokenId;
        DeviceId = issued.DeviceId;
        DeviceLabel = issued.Label;
        LaneCount = laneCount;
    }

    public static async Task<BondHostingTestHost> StartAsync(
        HttpLaneSessionHandler handler,
        int laneCount,
        Ts1SessionOptions? sessionOptions = null,
        TimeSpan? formationTimeout = null,
        int maxPendingGroups = 16,
        BondCarrierOptions? bondOptions = null)
    {
        ArgumentNullException.ThrowIfNull(handler);
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, 0, listen => listen.Protocols = HttpProtocols.Http2);
            options.AddServerHeader = false;
        });

        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        builder.Services.AddSingleton<IBearerTokenStore>(store);
        builder.Services.AddOpaqueBearerToken();

        var options = new HttpLaneServerOptions
        {
            Path = "/api/stream",
            MaxPacketSize = 16384,
            OutboundQueueCapacity = 32,
            MaxConcurrentLanes = Math.Max(16, laneCount * 4),
            RequireHttps = false,
            AllowGroupedLanes = true,
            TokenRevalidationInterval = TimeSpan.FromSeconds(1),
        };
        bondOptions ??= new BondCarrierOptions { LaneCount = laneCount, InboundWindowPackets = 64 };
        if (bondOptions.LaneCount != laneCount)
            throw new ArgumentException("The supplied bond policy must match laneCount.", nameof(bondOptions));
        var server = new HttpLaneBondSessionServer(
            options,
            bondOptions,
            handler,
            connection => Ts1ServerSession.CreateForFunctionalTest(connection, sessionOptions),
            formationTimeout,
            maxPendingGroups);
        IssuedBearerToken issued = await tokens.IssueAsync("bonded hosting integration test").ConfigureAwait(false);
        WebApplication? application = null;
        try
        {
            application = builder.Build();
            application.Run(async context =>
            {
                if (!await server.Lane.TryHandleAsync(context).ConfigureAwait(false))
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
            return new BondHostingTestHost(application, issued, server, endpoint, store, tokens, laneCount);
        }
        catch
        {
            issued.Dispose();
            await server.DisposeAsync().ConfigureAwait(false);
            if (application is not null) await application.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public HttpLaneClientOptions ClientOptions(string? token = null) => new()
    {
        Endpoint = Endpoint,
        BearerToken = token ?? Token,
        AllowInsecureLoopback = true,
        MaxPacketSize = 16384,
        OutboundQueueCapacity = 32,
    };

    public HttpLaneClientOptions ClientOptions(string token, HttpLaneGroupAdmission group) => new()
    {
        Endpoint = Endpoint,
        BearerToken = token,
        AllowInsecureLoopback = true,
        MaxPacketSize = 16384,
        OutboundQueueCapacity = 32,
        Group = group,
    };

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try
        {
            await Server.DisposeAsync().ConfigureAwait(false);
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
