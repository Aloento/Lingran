using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace TsubasaSharp.Acme.Hosting;

/// <summary>
/// Small loopback-friendly HTTP-01 responder backed by Kestrel. It serves only GET/HEAD requests for
/// exactly the active tokens in <see cref="AcmeChallengeRegistry"/> on the well-known path; every
/// other request gets 404, and non-GET/HEAD methods get 405. It binds the supplied IP address on the
/// supplied port (default 0 = ephemeral); read <see cref="Endpoints"/> after start to learn the bound port.
/// It logs nothing and is not intended to replace a public reverse proxy. For real validation the
/// host must make the bound port reachable at port 80 for the requested identifiers (or arrange
/// forwarding), which is deliberately the caller's deployment decision.
/// </summary>
public sealed class AcmeHttp01Server : IAsyncDisposable
{
    private readonly AcmeChallengeRegistry _challenges;
    private readonly IPAddress _listenAddress;
    private readonly int _port;
    private WebApplication? _application;
    private IPEndPoint[] _endpoints = [];

    public AcmeHttp01Server(AcmeChallengeRegistry challenges, IPAddress? listenAddress = null, int port = 0)
    {
        ArgumentNullException.ThrowIfNull(challenges);
        ArgumentOutOfRangeException.ThrowIfNegative(port);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535);
        _challenges = challenges;
        _listenAddress = listenAddress ?? IPAddress.Loopback;
        _port = port;
    }

    public bool IsRunning => _application is not null;

    public IPAddress ListenAddress => _listenAddress;

    /// <summary>Bound endpoints after a successful start; empty before start and after stop.</summary>
    public IReadOnlyList<IPEndPoint> Endpoints => _endpoints;

    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        if (_application is not null)
        {
            throw new InvalidOperationException("The HTTP-01 server is already running.");
        }

        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            Args = [],
            EnvironmentName = "Production",
            ApplicationName = typeof(AcmeHttp01Server).Assembly.GetName().Name,
        });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;
            options.Listen(_listenAddress, _port);
        });

        WebApplication app = builder.Build();
        app.Run(HandleAsync);
        try
        {
            await app.StartAsync(cancellationToken).ConfigureAwait(false);
            IPEndPoint[] endpoints = AcmeHostingUtilities.ReadEndpoints(app);
            _endpoints = endpoints;
            _application = app;
        }
        catch
        {
            await app.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async Task HandleAsync(HttpContext context)
    {
        string path = context.Request.Path.Value ?? string.Empty;
        bool isGet = HttpMethods.IsGet(context.Request.Method);
        bool isHead = HttpMethods.IsHead(context.Request.Method);
        if (!isGet && !isHead)
        {
            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            context.Response.Headers.Allow = "GET, HEAD";
            context.Response.Headers.CacheControl = "no-store";
            return;
        }

        if (!_challenges.TryGetResponse("GET", path, out Http01ChallengeResponse? response) || response is null)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            context.Response.Headers.CacheControl = "no-store";
            return;
        }

        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = response.ContentType;
        context.Response.ContentLength = Encoding.UTF8.GetByteCount(response.Body);
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";
        if (isGet)
        {
            await context.Response.WriteAsync(response.Body, Encoding.UTF8, context.RequestAborted).ConfigureAwait(false);
        }
    }

    public async Task StopAsync()
    {
        WebApplication? app = Interlocked.Exchange(ref _application, null);
        _endpoints = [];
        if (app is null)
        {
            return;
        }

        try
        {
            await app.StopAsync().ConfigureAwait(false);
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