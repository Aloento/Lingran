using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace TsubasaSharp.V1.Auth.Tests;

/// <summary>Runs the real handler on Kestrel over loopback with an ephemeral port and a manual clock.</summary>
internal sealed class AuthTestHost : IAsyncDisposable
{
    private readonly WebApplication _app;

    private AuthTestHost(WebApplication app, HttpClient client, string baseUrl, ManualTimeProvider time, CapturingLoggerProvider logs)
    {
        _app = app;
        Client = client;
        BaseUrl = baseUrl;
        Time = time;
        Logs = logs;
    }

    public HttpClient Client { get; }

    public string BaseUrl { get; }

    public ManualTimeProvider Time { get; }

    public CapturingLoggerProvider Logs { get; }

    public BearerTokenService Tokens => _app.Services.GetRequiredService<BearerTokenService>();

    public static async Task<AuthTestHost> CreateAsync(string? realm = null, IBearerTokenStore? store = null)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Production,
            ApplicationName = "TsubasaSharp.V1.Auth.Tests",
        });
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        CapturingLoggerProvider logs = new();
        builder.Logging.AddProvider(logs);
        builder.Logging.SetMinimumLevel(LogLevel.Trace);
        ManualTimeProvider time = new(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero));
        builder.Services.AddSingleton<TimeProvider>(time);
        if (store is not null)
        {
            builder.Services.AddSingleton(store);
        }

        builder.Services.AddOpaqueBearerToken(options => options.Realm = realm);
        builder.Services.AddAuthorization();

        WebApplication app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/protected", (HttpContext context) =>
        {
            ClaimsPrincipal user = context.User;
            string deviceId = user.FindFirstValue(ClaimTypes.NameIdentifier) ?? string.Empty;
            string name = user.FindFirstValue(ClaimTypes.Name) ?? string.Empty;
            string tokenId = user.FindFirstValue(BearerTokenClaimTypes.TokenId) ?? string.Empty;
            string deviceClaim = user.FindFirstValue(BearerTokenClaimTypes.DeviceId) ?? string.Empty;
            string label = user.FindFirstValue(BearerTokenClaimTypes.DeviceLabel) ?? string.Empty;
            return $"{deviceId}|{name}|{tokenId}|{deviceClaim}|{label}|{user.Identity?.IsAuthenticated ?? false}";
        }).RequireAuthorization();
        app.MapGet("/forbid", () => Results.Forbid()).RequireAuthorization();
        app.MapGet("/anonymous", () => "anonymous-ok");
        await app.StartAsync();

        string baseUrl = app.Urls.Single();
        HttpClient client = new()
        {
            BaseAddress = new Uri(baseUrl),
            Timeout = TimeSpan.FromSeconds(30),
        };
        return new AuthTestHost(app, client, baseUrl, time, logs);
    }

    public static HttpRequestMessage CreateRequest(string path, params string[] headers)
    {
        HttpRequestMessage request = new(HttpMethod.Get, path);
        foreach (string header in headers)
        {
            request.Headers.TryAddWithoutValidation("Authorization", header);
        }

        return request;
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}
