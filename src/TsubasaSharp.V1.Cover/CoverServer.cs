using System.Net;
using System.Runtime.ExceptionServices;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.Cover;

/// <summary>Thrown when HTTPS cannot start because no valid certificate is available.</summary>
public sealed class CoverServerStartupException : Exception
{
    public CoverServerStartupException(string message) : base(message) { }

    public CoverServerStartupException(string message, Exception innerException) : base(message, innerException) { }
}

/// <summary>
/// Hosts one HTTPS cover listener (welcome, static directory or public reverse proxy) on a
/// configurable local address and port using Kestrel, with TLS 1.3/1.2, HTTP/1.1 and HTTP/2.
/// Certificates come only from the configured <see cref="ICertificateSource"/>; the server never
/// generates a self-signed certificate implicitly. Certificate reloads keep the previous
/// certificate active on failure and are picked up per TLS handshake. An optional loopback-only
/// HTTP status listener exposes <c>/health</c> and <c>/status</c>, fully separated from the
/// public site. This class is a single server prototype; it is not an authentication or VPN
/// data-plane implementation.
/// </summary>
public sealed class CoverServer : IAsyncDisposable
{
    private const string JsonContentType = "application/json; charset=utf-8";
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly JsonSerializerOptions StatusJsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly CoverServerOptions _options;
    private readonly CertificateManager _certificates;
    private readonly WelcomeSiteHandler? _welcome;
    private readonly StaticSiteHandler? _static;
    private readonly MirrorProxyHandler? _mirror;
    private readonly ILogger<CoverServer> _logger;
    private readonly ILoggerFactory? _loggerFactory;
    private readonly object _sync = new();
    private WebApplication? _app;
    private int _state; // 0 = created, 1 = starting, 2 = running, 3 = stopped/faulted
    private bool _disposed;
    private int _boundPort;
    private int? _boundManagementPort;

    public CoverServer(CoverServerOptions options, ILoggerFactory? loggerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _loggerFactory = loggerFactory;
        _logger = loggerFactory?.CreateLogger<CoverServer>() ?? NullLogger<CoverServer>.Instance;

        if (options.Certificates is null) throw new ArgumentException("Certificates options must be configured.", nameof(options));
        if (options.Certificates.Source is null)
            throw new ArgumentException("CoverCertificateOptions.Source is required. The cover server never generates or falls back to a self-signed certificate implicitly.", nameof(options));
        if (options.ListenAddress is null) throw new ArgumentException("ListenAddress must be configured.", nameof(options));
        if (options.ListenPort is < 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(options), "ListenPort must be between 0 and 65535.");
        if (options.ManagementPort is < 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(options), "ManagementPort must be between 0 and 65535.");
        if (options.ManagementPort is int managementPort && options.ListenPort != 0 && managementPort == options.ListenPort)
            throw new ArgumentException("ManagementPort must differ from the public ListenPort.", nameof(options));
        if (!options.EnableHttp1 && !options.EnableHttp2) throw new ArgumentException("At least one of EnableHttp1 or EnableHttp2 must be true.", nameof(options));
        const SslProtocols allowedTls = SslProtocols.Tls12 | SslProtocols.Tls13;
        if (options.TlsProtocols == SslProtocols.None || (options.TlsProtocols & ~allowedTls) != 0)
            throw new ArgumentException("TlsProtocols must contain TLS 1.2 and/or TLS 1.3 only; older SSL/TLS versions are not supported.", nameof(options));

        _certificates = new CertificateManager(options.Certificates, loggerFactory?.CreateLogger<CertificateManager>());
        try
        {
            switch (options.Mode)
            {
                case CoverSiteMode.Welcome:
                    _welcome = new WelcomeSiteHandler(options.Welcome);
                    break;
                case CoverSiteMode.Static:
                    if (options.Static is null) throw new ArgumentException("StaticSiteOptions must be configured in Static mode.", nameof(options));
                    _static = new StaticSiteHandler(options.Static);
                    break;
                case CoverSiteMode.Mirror:
                    if (options.Mirror is null) throw new ArgumentException("MirrorSiteOptions must be configured in Mirror mode.", nameof(options));
                    _mirror = new MirrorProxyHandler(options.Mirror);
                    break;
                default:
                    throw new ArgumentException("Unsupported cover site mode.", nameof(options));
            }
        }
        catch
        {
            _certificates.DisposeAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
    }

    /// <summary>Actual public HTTPS port after start (resolves ephemeral port 0).</summary>
    public int BoundPort => _boundPort;

    /// <summary>Actual loopback management port when enabled, otherwise null.</summary>
    public int? BoundManagementPort => _boundManagementPort;

    /// <summary>Latest certificate health snapshot. Self-signed warnings persist in this status.</summary>
    public CertificateStatus CertificateStatus => _certificates.Status;

    /// <summary>Starts the certificate source watcher and the Kestrel listeners. Can be called once.</summary>
    /// <exception cref="CoverServerStartupException">No valid certificate is available; nothing was started.</exception>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_state != 0) throw new InvalidOperationException("The cover server can only be started once.");
            _state = 1;
        }

        WebApplication? app = null;
        try
        {
            var status = await _certificates.InitializeAsync(cancellationToken).ConfigureAwait(false);
            if (_certificates.Current is null)
            {
                var reason = status.LastReloadError ?? "the certificate source returned no certificate";
                throw new CoverServerStartupException("HTTPS cannot start because no valid certificate is available (" + reason + "). " +
                    "No certificate was generated implicitly. Configure a valid PEM/PFX certificate, an ACME source, or explicitly opt in to the self-signed mode.");
            }
            _certificates.StartWatching();
            app = BuildApplication();
            await app.StartAsync(cancellationToken).ConfigureAwait(false);
            var reportedAddresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()?.Addresses ?? [];
            var publicPort = _options.ListenPort == 0 ? FindBoundPort(reportedAddresses, "https") : _options.ListenPort;
            if (publicPort is null or 0) throw new InvalidOperationException("Kestrel did not report the bound HTTPS port for the ephemeral listener.");
            int? managementPort = null;
            if (_options.ManagementPort is int requestedManagementPort)
            {
                managementPort = requestedManagementPort == 0 ? FindBoundPort(reportedAddresses, "http") : requestedManagementPort;
                if (managementPort is null or 0) throw new InvalidOperationException("Kestrel did not report the bound HTTP port for the ephemeral management listener.");
            }
            _boundPort = publicPort.Value;
            _boundManagementPort = managementPort;
            _app = app;
            app = null;
            lock (_sync) { _state = 2; }
            LogStartup(reportedAddresses);
        }
        catch
        {
            if (app is not null) await app.DisposeAsync().ConfigureAwait(false);
            await _certificates.DisposeAsync().ConfigureAwait(false);
            lock (_sync) { _state = 3; }
            throw;
        }
    }

    /// <summary>Requests a certificate reload and returns the resulting status. Failures keep the previous certificate active.</summary>
    public async Task<CertificateStatus> ReloadCertificateAsync(CancellationToken cancellationToken = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_state != 2) throw new InvalidOperationException("The cover server is not running.");
        }
        var status = await _certificates.ReloadAsync(cancellationToken).ConfigureAwait(false);
        if (status.LastReloadError is not null)
            _logger.LogWarning("Cover certificate reload request failed; the previous certificate remains active if one was loaded.");
        return status;
    }

    /// <summary>Stops the listeners and disposes certificate resources. Safe to call more than once.</summary>
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        WebApplication? app;
        lock (_sync)
        {
            if (_state == 3) return;
            if (_state == 1) throw new InvalidOperationException("The cover server cannot be stopped while it is starting.");
            app = _app;
            _app = null;
            _state = 3;
        }
        Exception? firstFailure = null;
        if (app is not null)
        {
            try { await app.StopAsync(cancellationToken).ConfigureAwait(false); } catch (Exception exception) { firstFailure = exception; }
            try { await app.DisposeAsync().ConfigureAwait(false); } catch (Exception exception) { firstFailure ??= exception; }
        }
        try { await _certificates.DisposeAsync().ConfigureAwait(false); } catch (Exception exception) { firstFailure ??= exception; }
        if (firstFailure is not null) ExceptionDispatchInfo.Capture(firstFailure).Throw();
    }

    public async ValueTask DisposeAsync()
    {
        lock (_sync) { _disposed = true; }
        await StopAsync().ConfigureAwait(false);
    }

    /// <summary>Returns a JSON-serializable status snapshot, including persistent certificate warnings.</summary>
    public CoverServerStatus GetStatus()
    {
        var certificate = _certificates.Status;
        var httpProtocols = new List<string>(2);
        if (_options.EnableHttp1) httpProtocols.Add("HTTP/1.1");
        if (_options.EnableHttp2) httpProtocols.Add("HTTP/2");
        var tlsProtocols = new List<string>(2);
        if ((_options.TlsProtocols & SslProtocols.Tls13) != 0) tlsProtocols.Add("TLS 1.3");
        if ((_options.TlsProtocols & SslProtocols.Tls12) != 0) tlsProtocols.Add("TLS 1.2");
        return new CoverServerStatus
        {
            Running = Volatile.Read(ref _state) == 2,
            Mode = _options.Mode,
            ListenAddress = _options.ListenAddress.ToString(),
            ListenPort = _boundPort != 0 ? _boundPort : _options.ListenPort,
            ManagementPort = _boundManagementPort,
            HttpProtocols = httpProtocols,
            TlsProtocols = tlsProtocols,
            Certificate = certificate,
            AntiDetectionEligible = certificate.HasActiveCertificate && certificate.AntiDetectionEligible,
            HighRiskSelfSignedInUse = certificate.HighRiskSelfSignedInUse,
            Warnings = certificate.Warnings.Select(warning => warning.Message).ToArray(),
        };
    }

    private WebApplication BuildApplication()
    {
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Production,
            ApplicationName = "TsubasaSharp.V1.Cover",
        });
        builder.WebHost.UseKestrelCore();
        builder.Services.AddLogging();
        _options.ConfigureServices?.Invoke(builder.Services);
        if (_loggerFactory is not null)
        {
            // Route Kestrel and hosting diagnostics through the caller-supplied factory so TLS,
            // certificate reload and request failures are visible alongside cover warnings.
            builder.Logging.ClearProviders();
            builder.Logging.AddProvider(new ForwardingLoggerProvider(_loggerFactory));
        }
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = 64 * 1024;
            kestrel.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(30);
            kestrel.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(120);
            kestrel.Limits.MaxRequestHeadersTotalSize = 32 * 1024;
            kestrel.Limits.MaxRequestHeaderCount = 100;
            kestrel.Limits.MaxRequestLineSize = 8 * 1024;

            var protocols = GetHttpProtocols();
            kestrel.Listen(_options.ListenAddress, _options.ListenPort, listen =>
            {
                listen.Protocols = protocols;
                listen.UseHttps(https =>
                {
                    // Certificate selection happens per TLS handshake through OnAuthenticate so the
                    // SslStreamCertificateContext can carry intermediates to clients. Do not also set
                    // ServerCertificateSelector: Kestrel would install a competing selection callback.
                    https.OnAuthenticate = (_, sslOptions) =>
                    {
                        var snapshot = _certificates.Current;
                        if (snapshot is null) return;
                        if (snapshot.ServerCertificateContext is not null) sslOptions.ServerCertificateContext = snapshot.ServerCertificateContext;
                        else sslOptions.ServerCertificate = snapshot.Certificate;
                    };
                    https.SslProtocols = _options.TlsProtocols;
                    https.ClientCertificateMode = ClientCertificateMode.NoCertificate;
                    https.HandshakeTimeout = TimeSpan.FromSeconds(10);
                });
            });
            if (_options.ManagementPort is int managementPort)
            {
                kestrel.Listen(IPAddress.Loopback, managementPort, listen =>
                {
                    listen.Protocols = HttpProtocols.Http1;
                });
            }
        });
        var app = builder.Build();
        app.Run(DispatchAsync);
        return app;
    }

    private sealed class ForwardingLoggerProvider(ILoggerFactory loggerFactory) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => loggerFactory.CreateLogger(categoryName);

        public void Dispose()
        {
        }
    }

    private HttpProtocols GetHttpProtocols()
    {
        if (_options.EnableHttp1 && _options.EnableHttp2) return HttpProtocols.Http1AndHttp2;
        return _options.EnableHttp2 ? HttpProtocols.Http2 : HttpProtocols.Http1;
    }

    private static int? FindBoundPort(IEnumerable<string> addresses, string scheme)
    {
        foreach (var address in addresses)
        {
            if (Uri.TryCreate(address, UriKind.Absolute, out var uri) && string.Equals(uri.Scheme, scheme, StringComparison.OrdinalIgnoreCase) && uri.Port > 0) return uri.Port;
        }
        return null;
    }

    private async Task DispatchAsync(HttpContext context)
    {
        try
        {
            if (_boundManagementPort is int managementPort && context.Connection.LocalPort == managementPort)
            {
                if (!IPAddress.IsLoopback(context.Connection.RemoteIpAddress ?? IPAddress.None))
                {
                    await WritePlainAsync(context, StatusCodes.Status404NotFound, "Not found.").ConfigureAwait(false);
                    return;
                }
                await HandleManagementAsync(context).ConfigureAwait(false);
                return;
            }
            if (_options.Preprocessor is not null)
            {
                var handled = await _options.Preprocessor(context, context.RequestAborted).ConfigureAwait(false);
                if (handled) return;
            }
            switch (_options.Mode)
            {
                case CoverSiteMode.Welcome: await _welcome!.HandleAsync(context).ConfigureAwait(false); break;
                case CoverSiteMode.Static: await _static!.HandleAsync(context).ConfigureAwait(false); break;
                case CoverSiteMode.Mirror: await _mirror!.HandleAsync(context).ConfigureAwait(false); break;
                default: await WritePlainAsync(context, StatusCodes.Status404NotFound, "Not found.").ConfigureAwait(false); break;
            }
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            _logger.LogError("Unhandled cover request failure. ExceptionType={ExceptionType}", exception.GetType().FullName);
            if (!context.Response.HasStarted)
            {
                try { await WritePlainAsync(context, StatusCodes.Status500InternalServerError, "Internal server error.").ConfigureAwait(false); }
                catch (Exception) { context.Abort(); }
            }
            else
            {
                context.Abort();
            }
        }
    }

    private async Task HandleManagementAsync(HttpContext context)
    {
        if (!HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method))
        {
            context.Response.Headers.Allow = "GET, HEAD";
            await WriteManagementJsonAsync(context, StatusCodes.Status405MethodNotAllowed, "{\"error\":\"method_not_allowed\"}").ConfigureAwait(false);
            return;
        }
        switch (context.Request.Path.Value)
        {
            case "/health":
                await WriteManagementJsonAsync(context, StatusCodes.Status200OK, "{\"status\":\"ok\"}").ConfigureAwait(false);
                return;
            case "/status":
                var json = JsonSerializer.Serialize(GetStatus(), StatusJsonOptions);
                await WriteManagementJsonAsync(context, StatusCodes.Status200OK, json).ConfigureAwait(false);
                return;
            default:
                await WriteManagementJsonAsync(context, StatusCodes.Status404NotFound, "{\"error\":\"not_found\"}").ConfigureAwait(false);
                return;
        }
    }

    private static async Task WriteManagementJsonAsync(HttpContext context, int statusCode, string json)
    {
        var bytes = Utf8NoBom.GetBytes(json);
        var response = context.Response;
        response.StatusCode = statusCode;
        response.ContentType = JsonContentType;
        response.Headers["Cache-Control"] = "no-store";
        response.Headers["X-Content-Type-Options"] = "nosniff";
        response.Headers["Referrer-Policy"] = "no-referrer";
        response.ContentLength = bytes.Length;
        if (HttpMethods.IsHead(context.Request.Method)) return;
        await response.Body.WriteAsync(bytes, context.RequestAborted).ConfigureAwait(false);
    }

    private static async Task WritePlainAsync(HttpContext context, int statusCode, string message)
    {
        if (context.Response.HasStarted)
        {
            context.Abort();
            return;
        }
        var bytes = Utf8NoBom.GetBytes(message);
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "text/plain; charset=utf-8";
        context.Response.Headers["Cache-Control"] = "no-store";
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.ContentLength = bytes.Length;
        if (HttpMethods.IsHead(context.Request.Method)) return;
        await context.Response.Body.WriteAsync(bytes, context.RequestAborted).ConfigureAwait(false);
    }

    private void LogStartup(ICollection<string> reportedAddresses)
    {
        _logger.LogInformation(
            "Cover server listening. Mode={Mode}; Address={Address}; Port={Port}; ManagementPort={ManagementPort}; HTTP={HttpProtocols}; TLS={TlsProtocols}; CertificateSource={CertificateSource}; Trust={TrustLevel}; AntiDetectionEligible={AntiDetectionEligible}; ReportedEndpoints={ReportedEndpoints}",
            _options.Mode, _options.ListenAddress, _boundPort, _boundManagementPort, string.Join(",", GetStatus().HttpProtocols), string.Join(",", GetStatus().TlsProtocols),
            _certificates.Status.SourceName, _certificates.Status.TrustLevel, _certificates.Status.AntiDetectionEligible, reportedAddresses.Count);
        if (_certificates.Status.HighRiskSelfSignedInUse)
        {
            _logger.LogWarning(
                "Cover server HIGH RISK: a self-signed certificate is in use. This is not anti-detection eligible and browsers or active probes can distinguish it from a publicly trusted certificate. Clients must explicitly trust this certificate or CA and keep certificate validation enabled.");
        }
    }
}
