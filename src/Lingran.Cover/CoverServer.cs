using System.Net;
using System.Net.Security;
using System.Runtime.ExceptionServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Lingran.Cover.Certificates;
using Lingran.MsQuic.Hosting;

namespace Lingran.Cover;

/// <summary>Thrown when HTTPS cannot start because no valid certificate is available.</summary>
public sealed class CoverServerStartupException : Exception
{
    public CoverServerStartupException(string message) : base(message) { }

    public CoverServerStartupException(string message, Exception innerException) : base(message, innerException) { }
}

/// <summary>
/// Hosts public HTTPS cover listeners (welcome, static directory or public reverse proxy) on
/// configurable local addresses and ports using Kestrel, with HTTP/1.1 and HTTP/2. TLS 1.3 is
/// the default; TLS 1.2 is available only as an explicit compatibility mode.
/// Certificates come only from the configured <see cref="ICertificateSource"/>; the server never
/// generates a self-signed certificate implicitly. Certificate reloads keep the previous
/// certificate active on failure and are picked up per TLS handshake. An optional loopback-only
/// HTTP status listener exposes <c>/health</c> and <c>/status</c>, fully separated from the
/// public site. This library is not an authentication or VPN data-plane implementation.
/// </summary>
public sealed class CoverServer : IAsyncDisposable
{
    internal const string Tls12CompatibilityWarning =
        "TLS 1.2 is explicitly enabled for legacy or test compatibility. Public HTTPS requires TLS 1.3 only; this configuration is not anti-detection eligible.";
    /// <summary>HSTS header value sent on public HTTPS responses when the active certificate is publicly trusted and TLS 1.2 is disabled.</summary>
    internal const string HstsHeaderValue = "max-age=31536000";
    private const string JsonContentType = "application/json; charset=utf-8";
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly JsonSerializerOptions StatusJsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly CoverServerOptions _options;
    private readonly IReadOnlyList<CoverListenerOptions> _listeners;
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
    private IReadOnlyList<CoverListenerStatus>? _boundListeners;

    public CoverServer(CoverServerOptions options, ILoggerFactory? loggerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _loggerFactory = loggerFactory;
        _logger = loggerFactory?.CreateLogger<CoverServer>() ?? NullLogger<CoverServer>.Instance;

        if (options.Certificates is null) throw new ArgumentException("Certificates options must be configured.", nameof(options));
        if (options.Certificates.Source is null)
            throw new ArgumentException("CoverCertificateOptions.Source is required. The cover server never generates or falls back to a self-signed certificate implicitly.", nameof(options));
        if (options.ManagementPort is < 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(options), "ManagementPort must be between 0 and 65535.");
        const SslProtocols allowedTls = SslProtocols.Tls12 | SslProtocols.Tls13;
        if (options.TlsProtocols == SslProtocols.None || (options.TlsProtocols & ~allowedTls) != 0)
            throw new ArgumentException("TlsProtocols must contain TLS 1.2 and/or TLS 1.3 only; older SSL/TLS versions are not supported.", nameof(options));
        _listeners = BuildListeners(options);
        if (_listeners.Any(static listener => listener.EnableHttp3) && (options.TlsProtocols & SslProtocols.Tls13) == 0)
            throw new ArgumentException("HTTP/3 requires TLS 1.3.", nameof(options));
        if (options.ManagementPort is int managementPort && managementPort != 0
            && _listeners.Any(listener => listener.ListenPort == managementPort))
            throw new ArgumentException("ManagementPort must differ from every enabled public listen port.", nameof(options));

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

    /// <summary>All enabled public listeners with their actual bound ports after start; planned ports before start.</summary>
    public IReadOnlyList<CoverListenerStatus> BoundListeners =>
        _boundListeners ?? _listeners.Select(listener => CreateListenerStatus(listener, listener.ListenPort)).ToArray();

    /// <summary>Latest certificate health snapshot. Self-signed warnings persist in this status.</summary>
    public CertificateStatus CertificateStatus => _certificates.Status;

    // Borrowed manager-owned snapshot and options for the host's opt-in HTTP/3 sidecar.
    // Callers must not dispose the snapshot; it remains valid for the snapshot grace period.
    internal CertificateSnapshot? CurrentCertificateSnapshot => _certificates.Current;
    internal CoverServerOptions Options => _options;

    /// <summary>
    /// Copies the current active server certificate leaf, its supplied chain, and a matching
    /// server-authentication context for a same-process opt-in consumer such as a direct QUIC
    /// listener. The returned leaf and chain certificates are caller-owned read-only clones;
    /// dispose the leaf and every chain certificate after the consumer stops. This server keeps
    /// its own snapshot untouched. Returns false when no current certificate snapshot is available.
    /// </summary>
    public bool TryCopyCurrentServerCertificate(
        out X509Certificate2? certificate,
        out IReadOnlyList<X509Certificate2> chain,
        out SslStreamCertificateContext? context)
    {
        certificate = null;
        chain = Array.Empty<X509Certificate2>();
        context = null;
        CertificateSnapshot? snapshot = _certificates.Current;
        if (snapshot is null) return false;

        X509Certificate2? leaf = null;
        X509Certificate2[]? copies = null;
        try
        {
            leaf = new X509Certificate2(snapshot.Certificate);
            copies = new X509Certificate2[snapshot.Chain.Count];
            var intermediates = new X509Certificate2Collection();
            for (int index = 0; index < copies.Length; index++)
            {
                copies[index] = new X509Certificate2(snapshot.Chain[index]);
                if (index == copies.Length - 1 && CertificateInspection.IsSelfIssued(copies[index])) continue;
                intermediates.Add(copies[index]);
            }
            context = SslStreamCertificateContext.Create(leaf, intermediates, offline: true);
            certificate = leaf;
            chain = Array.AsReadOnly(copies);
            return true;
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException or NotSupportedException)
        {
            leaf?.Dispose();
            if (copies is not null)
            {
                foreach (X509Certificate2 item in copies) item?.Dispose();
            }
            throw new InvalidOperationException("The current server certificate could not be cloned for a direct TLS listener.", exception);
        }
    }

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
            if (_listeners.Any(static listener => listener.EnableHttp3))
                Http3NativeRuntime.EnsureSupported();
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
            var reportedHttpsPorts = FindBoundPorts(reportedAddresses, "https");
            if (reportedHttpsPorts.Count < _listeners.Count)
                throw new InvalidOperationException("Kestrel did not report a bound HTTPS port for every listener.");
            var boundListeners = new List<CoverListenerStatus>(_listeners.Count);
            for (var index = 0; index < _listeners.Count; index++)
            {
                var listener = _listeners[index];
                var port = listener.ListenPort;
                if (port == 0)
                {
                    // Kestrel reports bound addresses in listener configuration order, including
                    // duplicate port numbers on distinct local addresses.
                    port = reportedHttpsPorts[index];
                }
                if (port is <= 0 or > 65535)
                    throw new InvalidOperationException("Kestrel reported an invalid HTTPS port.");
                boundListeners.Add(CreateListenerStatus(listener, port));
            }
            int? managementPort = null;
            if (_options.ManagementPort is int requestedManagementPort)
            {
                managementPort = requestedManagementPort == 0 ? FindBoundPort(reportedAddresses, "http") : requestedManagementPort;
                if (managementPort is null or 0) throw new InvalidOperationException("Kestrel did not report the bound HTTP port for the ephemeral management listener.");
            }
            _boundPort = boundListeners[0].ListenPort;
            _boundManagementPort = managementPort;
            _boundListeners = boundListeners;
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
        var tlsProtocols = new List<string>(2);
        if ((_options.TlsProtocols & SslProtocols.Tls13) != 0) tlsProtocols.Add("TLS 1.3");
        if ((_options.TlsProtocols & SslProtocols.Tls12) != 0) tlsProtocols.Add("TLS 1.2");
        var tls12Enabled = (_options.TlsProtocols & SslProtocols.Tls12) != 0;
        var listeners = BoundListeners;
        var primary = listeners[0];
        var warnings = certificate.Warnings.Select(warning => warning.Message).ToList();
        if (tls12Enabled) warnings.Add(Tls12CompatibilityWarning);
        return new CoverServerStatus
        {
            Running = Volatile.Read(ref _state) == 2,
            Mode = _options.Mode,
            ListenAddress = primary.ListenAddress,
            ListenPort = primary.ListenPort,
            ManagementPort = _boundManagementPort,
            HttpProtocols = primary.HttpProtocols,
            TlsProtocols = tlsProtocols,
            Listeners = listeners,
            Certificate = certificate,
            AntiDetectionEligible = certificate.HasActiveCertificate && certificate.AntiDetectionEligible && !tls12Enabled,
            HighRiskSelfSignedInUse = certificate.HighRiskSelfSignedInUse,
            Warnings = warnings,
        };
    }


    private WebApplication BuildApplication()
    {
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Production,
            ApplicationName = "Lingran.Cover",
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
        // UseHttps(Action<...>) validates ServerCertificate/ServerCertificateSelector during
        // configuration, before OnAuthenticate ever runs. Seed it from the accepted snapshot so
        // startup never depends on Kestrel finding a developer certificate. OnAuthenticate replaces
        // both fields from the live snapshot for every handshake, including after certificate reload.
        var initialCertificate = _certificates.Current?.Certificate
            ?? throw new InvalidOperationException("HTTPS cannot start without a currently accepted certificate.");
        if (_listeners.Any(static listener => listener.EnableHttp3))
        {
            builder.WebHost.UseQuic();
            var quicDescriptors = builder.Services
                .Where(static descriptor => descriptor.ServiceType == typeof(IMultiplexedConnectionListenerFactory))
                .ToArray();
            Type? quicTransportType = quicDescriptors
                .Select(static descriptor => descriptor.ImplementationType)
                .FirstOrDefault(static type => type is not null && type.Name.Contains("QuicTransportFactory", StringComparison.Ordinal));
            if (quicTransportType is null)
                throw new InvalidOperationException("Kestrel's HTTP/3 QUIC transport factory is unavailable.");
            builder.Services.RemoveAll<IMultiplexedConnectionListenerFactory>();
            builder.Services.AddSingleton<IMultiplexedConnectionListenerFactory>(serviceProvider =>
                new CertificateSelectingMultiplexedConnectionListenerFactory(
                    (IMultiplexedConnectionListenerFactory)ActivatorUtilities.CreateInstance(serviceProvider, quicTransportType),
                    _certificates,
                    _options.TlsProtocols));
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

            foreach (var listener in _listeners)
            {
                kestrel.Listen(listener.ListenAddress, listener.ListenPort, listen =>
                {
                    listen.Protocols = GetHttpProtocols(listener);
                    if (listener.EnableHttp3) listen.DisableAltSvcHeader = true;
                    listen.UseHttps(https =>
                    {
                        // Passes Kestrel's configuration-time certificate requirement without invoking its
                        // development-certificate fallback. OnAuthenticate below is the sole per-handshake
                        // selector; ServerCertificateSelector would install a competing selection callback.
                        https.ServerCertificate = initialCertificate;
                        if (listener.EnableHttp3)
                        {
                            // Kestrel rejects OnAuthenticate when HTTP/3 is enabled. The selector runs per
                            // TCP TLS handshake; the QUIC transport wrapper below performs the equivalent
                            // atomic snapshot read and supplies the full SslStreamCertificateContext per
                            // HTTP/3 handshake. Refreshing the chain beside the selector keeps both
                            // transports on the live snapshot across reloads.
                            https.ServerCertificateChain = CreateServerCertificateChain(_certificates.Current!);
                            https.ServerCertificateSelector = (_, _) =>
                            {
                                CertificateSnapshot? snapshot = _certificates.Current;
                                if (snapshot is null) return initialCertificate;
                                https.ServerCertificateChain = CreateServerCertificateChain(snapshot);
                                return snapshot.Certificate;
                            };
                        }
                        else
                        {
                            https.OnAuthenticate = (_, sslOptions) =>
                            {
                                var snapshot = _certificates.Current;
                                if (snapshot is null) return;
                                // Always replace both values: Kestrel seeds both from initialCertificate, and
                                // reloads must switch cleanly between context-backed and leaf-only certificates.
                                sslOptions.ServerCertificate = snapshot.Certificate;
                                sslOptions.ServerCertificateContext = snapshot.ServerCertificateContext;
                            };
                        }
                        https.SslProtocols = _options.TlsProtocols;
                        https.ClientCertificateMode = ClientCertificateMode.NoCertificate;
                        https.HandshakeTimeout = TimeSpan.FromSeconds(10);
                    });
                });
            }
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

    private static HttpProtocols GetHttpProtocols(CoverListenerOptions listener)
    {
        if (listener.EnableHttp3) return HttpProtocols.Http1AndHttp2AndHttp3;
        if (listener.EnableHttp1 && listener.EnableHttp2) return HttpProtocols.Http1AndHttp2;
        return listener.EnableHttp2 ? HttpProtocols.Http2 : HttpProtocols.Http1;
    }

    private static X509Certificate2Collection CreateServerCertificateChain(CertificateSnapshot snapshot)
    {
        var chain = new X509Certificate2Collection();
        for (int index = 0; index < snapshot.Chain.Count; index++)
        {
            X509Certificate2 certificate = snapshot.Chain[index];
            if (index == snapshot.Chain.Count - 1 && CertificateInspection.IsSelfIssued(certificate)) continue;
            chain.Add(certificate);
        }
        return chain;
    }

    private static int? FindBoundPort(IEnumerable<string> addresses, string scheme)
    {
        var ports = FindBoundPorts(addresses, scheme);
        return ports.Count == 0 ? null : ports[0];
    }

    private static List<int> FindBoundPorts(IEnumerable<string> addresses, string scheme)
    {
        var ports = new List<int>();
        foreach (var address in addresses)
        {
            if (Uri.TryCreate(address, UriKind.Absolute, out var uri)
                && string.Equals(uri.Scheme, scheme, StringComparison.OrdinalIgnoreCase)
                && uri.Port > 0) ports.Add(uri.Port);
        }
        return ports;
    }

    private static CoverListenerStatus CreateListenerStatus(CoverListenerOptions listener, int port) => new()
    {
        Id = listener.Id,
        ListenAddress = listener.ListenAddress.ToString(),
        ListenPort = port,
        HttpProtocols = DescribeHttpProtocols(listener),
        PublicHostNames = listener.PublicHostNames.ToArray(),
    };

    private static IReadOnlyList<string> DescribeHttpProtocols(CoverListenerOptions listener)
    {
        var protocols = new List<string>(2);
        if (listener.EnableHttp1) protocols.Add("HTTP/1.1");
        if (listener.EnableHttp2) protocols.Add("HTTP/2");
        if (listener.EnableHttp3) protocols.Add("HTTP/3");
        return protocols;
    }

    private static IReadOnlyList<CoverListenerOptions> BuildListeners(CoverServerOptions options)
    {
        IReadOnlyList<CoverListenerOptions> source;
        if (options.Listeners is not null)
        {
            source = options.Listeners;
        }
        else
        {
            if (options.ListenAddress is null) throw new ArgumentException("ListenAddress must be configured.", nameof(options));
            source =
            [
                new CoverListenerOptions
                {
                    Id = "public",
                    ListenAddress = options.ListenAddress,
                    ListenPort = options.ListenPort,
                    EnableHttp1 = options.EnableHttp1,
                    EnableHttp2 = options.EnableHttp2,
                    EnableHttp3 = options.EnableHttp3,
                },
            ];
        }

        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var endpoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var normalized = new List<CoverListenerOptions>(source.Count);
        var enabledCount = 0;
        foreach (var listener in source)
        {
            if (listener is null) throw new ArgumentException("Listener entries must not be null.", nameof(options));
            var id = listener.Id?.Trim();
            if (string.IsNullOrEmpty(id) || id.Length > 64 || id.Any(character => char.IsControl(character) || char.IsWhiteSpace(character)))
                throw new ArgumentException("Every listener requires an Id of at most 64 characters without whitespace or control characters.", nameof(options));
            if (!ids.Add(id)) throw new ArgumentException("Listener Id values must be unique (comparison is case-insensitive).", nameof(options));
            if (listener.ListenAddress is null) throw new ArgumentException("Every listener requires a ListenAddress.", nameof(options));
            if (listener.ListenPort is < 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(options), "Every listener ListenPort must be between 0 and 65535.");
            if (!listener.EnableHttp1 && !listener.EnableHttp2) throw new ArgumentException("Every listener must enable HTTP/1.1, HTTP/2 or both.", nameof(options));
            if (listener.Enabled && listener.EnableHttp3)
            {
                if (!listener.EnableHttp1 || !listener.EnableHttp2)
                    throw new ArgumentException("An HTTP/3 listener must also enable HTTP/1.1 and HTTP/2 on the same address and port.", nameof(options));
                if (listener.ListenPort == 0)
                    throw new ArgumentException("HTTP/3 requires a concrete shared TCP/UDP port; an ephemeral listener port of 0 cannot be used.", nameof(options));
            }
            var hostNames = ValidatePublicHostNames(listener.PublicHostNames, id);
            if (listener.Enabled)
            {
                enabledCount++;
                if (listener.ListenPort != 0)
                {
                    var endpoint = listener.ListenAddress + "|" + listener.ListenPort.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    if (!endpoints.Add(endpoint)) throw new ArgumentException("Enabled listeners must not bind the same address and port.", nameof(options));
                }
            }
            normalized.Add(new CoverListenerOptions
            {
                Id = id,
                ListenAddress = listener.ListenAddress,
                ListenPort = listener.ListenPort,
                Enabled = listener.Enabled,
                EnableHttp1 = listener.EnableHttp1,
                EnableHttp2 = listener.EnableHttp2,
                EnableHttp3 = listener.EnableHttp3,
                PublicHostNames = hostNames,
            });
        }
        if (enabledCount == 0) throw new ArgumentException("At least one public listener must be enabled.", nameof(options));
        return normalized.Where(listener => listener.Enabled).ToArray();
    }

    private static string[] ValidatePublicHostNames(IReadOnlyList<string>? declared, string listenerId)
    {
        if (declared is null) throw new ArgumentException("Listener PublicHostNames must be a non-null collection (use an empty collection when none are declared).", nameof(declared));
        var result = new string[declared.Count];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var index = 0; index < declared.Count; index++)
        {
            var host = declared[index]?.Trim();
            if (string.IsNullOrEmpty(host) || host.Length > 253 || !host.Contains('.') || host.StartsWith('.') || host.EndsWith('.')
                || host.Split('.').Any(label => label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-'
                    || !label.All(character => char.IsAsciiLetterOrDigit(character) || character == '-')))
                throw new ArgumentException("Listener '" + listenerId + "' declares an invalid public host name. Use a plain DNS name such as cover.example.", nameof(declared));
            if (!seen.Add(host)) throw new ArgumentException("Listener '" + listenerId + "' declares the same public host name more than once.", nameof(declared));
            result[index] = host;
        }
        return result;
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
                await HandleManagementAsync(context, managementPort).ConfigureAwait(false);
                return;
            }
            if (IsHttp3EnabledListenerPort(context.Connection.LocalPort))
            {
                string altSvc = "h3=\":" + context.Connection.LocalPort.ToString(System.Globalization.CultureInfo.InvariantCulture) + "\"; ma=86400";
                // Register at response start so handlers that call Response.Clear() on error/empty
                // responses still advertise HTTP/3 on the same port with the required ma=86400.
                context.Response.OnStarting(
                    static state =>
                    {
                        var (response, value) = ((HttpResponse, string))state;
                        response.Headers["Alt-Svc"] = value;
                        return Task.CompletedTask;
                    },
                    (context.Response, altSvc));
                if (!context.Response.HasStarted) context.Response.Headers["Alt-Svc"] = altSvc;
            }
            // Announce HSTS only for a genuinely public HTTPS deployment: a publicly trusted certificate and
            // TLS 1.3-only listeners. Self-signed/private-CA deployments and explicit TLS 1.2 compatibility mode
            // must not pin a host that browsers would then refuse to reach past a certificate warning.
            bool tls12Enabled = (_options.TlsProtocols & SslProtocols.Tls12) != 0;
            if (context.Request.IsHttps && !tls12Enabled
                && _certificates.Status.TrustLevel == CertificateTrustLevel.PubliclyTrusted)
            {
                context.Response.OnStarting(static state =>
                {
                    ((HttpResponse)state).Headers["Strict-Transport-Security"] = HstsHeaderValue;
                    return Task.CompletedTask;
                }, context.Response);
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

    private bool IsHttp3EnabledListenerPort(int localPort)
    {
        IReadOnlyList<CoverListenerStatus> bound = BoundListeners;
        for (int index = 0; index < _listeners.Count && index < bound.Count; index++)
        {
            if (_listeners[index].EnableHttp3 && bound[index].ListenPort == localPort) return true;
        }
        return false;
    }

    private async Task HandleManagementAsync(HttpContext context, int managementPort)
    {
        // Bind the browser boundary before routing: every management endpoint and method,
        // including unknown paths, must reject a foreign Host or cross-origin Origin.
        switch (ManagementRequestPolicy.Validate(context, managementPort))
        {
            case ManagementRequestRejection.InvalidHost:
                await WriteManagementJsonAsync(context, StatusCodes.Status400BadRequest, "{\"error\":\"invalid_host\"}").ConfigureAwait(false);
                return;
            case ManagementRequestRejection.InvalidOrigin:
                await WriteManagementJsonAsync(context, StatusCodes.Status403Forbidden, "{\"error\":\"invalid_origin\"}").ConfigureAwait(false);
                return;
        }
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
        var status = GetStatus();
        _logger.LogInformation(
            "Cover server listening. Mode={Mode}; Address={Address}; Port={Port}; ManagementPort={ManagementPort}; HTTP={HttpProtocols}; TLS={TlsProtocols}; CertificateSource={CertificateSource}; Trust={TrustLevel}; AntiDetectionEligible={AntiDetectionEligible}; ReportedEndpoints={ReportedEndpoints}",
            status.Mode, status.ListenAddress, status.ListenPort, status.ManagementPort, string.Join(",", status.HttpProtocols), string.Join(",", status.TlsProtocols),
            status.Certificate.SourceName, status.Certificate.TrustLevel, status.AntiDetectionEligible, reportedAddresses.Count);
        foreach (var warning in status.Warnings)
        {
            if (_loggerFactory is null)
            {
                // With no logging configured, stderr is the process's main diagnostic output. The
                // warning must still be visible when the process starts in that default mode.
                Console.Error.WriteLine("Cover server WARNING: " + warning);
            }
            else
            {
                _logger.LogWarning("{Warning}", warning);
            }
        }
    }
}
