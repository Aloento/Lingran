using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using Microsoft.AspNetCore.Connections.Features;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace TsubasaSharp.V1.Auth.Tests;

/// <summary>Ephemeral loopback Kestrel host for transport, front-door and admin tests.</summary>
internal sealed class TestHost : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly X509Certificate2? _certificate;

    private TestHost(WebApplication app, HttpClient client, string baseUrl, ManualTimeProvider time, CapturingLoggerProvider logs, X509Certificate2? certificate)
    {
        _app = app;
        Client = client;
        BaseUrl = baseUrl;
        Time = time;
        Logs = logs;
        _certificate = certificate;
    }

    public HttpClient Client { get; }

    public string BaseUrl { get; }

    public ManualTimeProvider Time { get; }

    public CapturingLoggerProvider Logs { get; }

    public IServiceProvider Services => _app.Services;

    public BearerTokenService Tokens => _app.Services.GetRequiredService<BearerTokenService>();

    public static async Task<TestHost> StartAsync(
        bool useHttps,
        SslProtocols serverProtocols,
        Action<WebApplicationBuilder> configureBuilder,
        Action<WebApplication> configureApp,
        SslProtocols? clientProtocols = null)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Production,
            ApplicationName = "TsubasaSharp.V1.Auth.Tests",
        });
        CapturingLoggerProvider logs = new();
        builder.Logging.ClearProviders();
        builder.Logging.AddProvider(logs);
        builder.Logging.SetMinimumLevel(LogLevel.Trace);
        ManualTimeProvider time = new(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero));
        builder.Services.AddSingleton<TimeProvider>(time);

        X509Certificate2? certificate = null;
        if (useHttps)
        {
            certificate = CreateCertificate();
            builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(https =>
            {
                https.ServerCertificate = certificate;
                https.SslProtocols = serverProtocols;
            })));
        }
        else
        {
            builder.WebHost.UseUrls("http://127.0.0.1:0");
        }

        configureBuilder(builder);
        WebApplication app = builder.Build();
        configureApp(app);
        await app.StartAsync();

        IServer server = app.Services.GetRequiredService<IServer>();
        string baseUrl = server.Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        SocketsHttpHandler handler = new()
        {
            UseCookies = false,
            AllowAutoRedirect = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = static (_, _, _, _) => true,
                EnabledSslProtocols = useHttps ? clientProtocols ?? serverProtocols : SslProtocols.None,
            },
        };
        HttpClient client = new(handler)
        {
            BaseAddress = new Uri(baseUrl),
            Timeout = TimeSpan.FromSeconds(30),
        };
        return new TestHost(app, client, baseUrl, time, logs, certificate);
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await _app.StopAsync();
        await _app.DisposeAsync();
        _certificate?.Dispose();
    }

    private static X509Certificate2 CreateCertificate()
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        byte[] pfx = ephemeral.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
    }
}

/// <summary>Simulates a Cover dispatch loop: protected routes run only through the front-door adapter; all others fall through to a public page.</summary>
internal sealed class FrontDoorTestApp : IAsyncDisposable
{
    private readonly TestHost _host;
    private readonly FrontDoorState _state;

    private FrontDoorTestApp(TestHost host, BearerTokenFrontDoor frontDoor, FrontDoorState state)
    {
        _host = host;
        FrontDoor = frontDoor;
        _state = state;
    }

    public BearerTokenFrontDoor FrontDoor { get; }

    public HttpClient Client => _host.Client;

    public ManualTimeProvider Time => _host.Time;

    public CapturingLoggerProvider Logs => _host.Logs;

    public BearerTokenService Tokens => _host.Services.GetRequiredService<BearerTokenService>();

    public int RouteCalls => Volatile.Read(ref _state.RouteCalls);

    public static async Task<FrontDoorTestApp> StartAsync(bool simulatedTls13, bool withProtectedGet = true, bool withProtectedPost = true)
    {
        FrontDoorState state = new();
        BearerTokenFrontDoor? frontDoor = null;
        TestHost host = await TestHost.StartAsync(
            useHttps: false,
            SslProtocols.None,
            builder =>
            {
                builder.Services.AddOpaqueBearerToken();
                builder.Services.AddAuthorization();
            },
            app =>
            {
                if (simulatedTls13)
                {
                    app.UseSimulatedTlsForTests(SslProtocols.Tls13);
                }

                frontDoor = BearerTokenFrontDoor.Create(app.Services, routes =>
                {
                    if (withProtectedGet)
                    {
                        routes.AddGet("/api/session", context =>
                        {
                            Interlocked.Increment(ref state.RouteCalls);
                            string tokenId = context.User.FindFirst(BearerTokenClaimTypes.TokenId)?.Value ?? "missing";
                            string deviceId = context.User.FindFirst(BearerTokenClaimTypes.DeviceId)?.Value ?? "missing";
                            return context.Response.WriteAsync($"protected|{tokenId}|{deviceId}|{context.User.Identity?.IsAuthenticated}");
                        });
                    }

                    if (withProtectedPost)
                    {
                        routes.AddPost("/api/session", context =>
                        {
                            Interlocked.Increment(ref state.RouteCalls);
                            return context.Response.WriteAsync("protected-post");
                        });
                    }
                });
                app.Run(async context =>
                {
                    if (await frontDoor.HandleAsync(context, context.RequestAborted).ConfigureAwait(false))
                    {
                        return;
                    }

                    context.Response.StatusCode = StatusCodes.Status200OK;
                    await context.Response.WriteAsync("cover").ConfigureAwait(false);
                });
            });
        return new FrontDoorTestApp(host, frontDoor!, state);
    }

    public async ValueTask DisposeAsync() => await _host.DisposeAsync();

    private sealed class FrontDoorState
    {
        public int RouteCalls;
    }
}

/// <summary>Test-only stand-in for a TLS handshake that Schannel on this host cannot negotiate.</summary>
internal static class SimulatedTlsTestExtensions
{
    public static IApplicationBuilder UseSimulatedTlsForTests(this IApplicationBuilder app, SslProtocols protocol)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Use(async (context, next) =>
        {
            context.Request.Scheme = "https";
            context.Features.Set<ITlsHandshakeFeature>(new SimulatedTlsHandshakeFeature(protocol));
            await next(context).ConfigureAwait(false);
        });
    }

#pragma warning disable SYSLIB0058 // The interface still requires these legacy algorithm members; tests only set Protocol.
    private sealed class SimulatedTlsHandshakeFeature(SslProtocols protocol) : ITlsHandshakeFeature
    {
        public SslProtocols Protocol { get; } = protocol;

        public CipherAlgorithmType CipherAlgorithm => default;

        public int CipherStrength => 0;

        public HashAlgorithmType HashAlgorithm => default;

        public int HashStrength => 0;

        public ExchangeAlgorithmType KeyExchangeAlgorithm => default;

        public int KeyExchangeStrength => 0;
    }
#pragma warning restore SYSLIB0058
}
