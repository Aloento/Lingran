using System.Net;
using System.Security.Authentication;
using Microsoft.Extensions.DependencyInjection;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover;
using TsubasaSharp.V1.Cover.Certificates;
using TsubasaSharp.V1.Exit;
using TsubasaSharp.V1.Exit.Hosting;
using TsubasaSharp.V1.HttpLane;
using TsubasaSharp.V1.HttpLane.Hosting;

namespace TsubasaSharp.V1.ServerHost;

internal sealed class ServerHostPlan
{
    public ServerConfig? Configuration { get; init; }
    public ServerHostOptions? Options { get; init; }
    public CoverServerOptions? CoverOptions { get; init; }
    public HttpLaneSessionServer? HttpLaneSessions { get; init; }
    public AcmeHostCertificateCoordinator? Acme { get; init; }
    public IReadOnlyList<HostDiagnostic> Diagnostics { get; init; } = [];
    public bool Succeeded => CoverOptions is not null && Diagnostics.Count == 0;
}

/// <summary>Pure host-owned planning: validate, check policy, build certificate material, map options.</summary>
internal static class ServerHostPlanBuilder
{
    public static async Task<ServerHostPlan> BuildAsync(
        ServerConfig configuration, ServerHostOptions? options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        options ??= new ServerHostOptions();
        cancellationToken.ThrowIfCancellationRequested();

        var validation = ConfigValidator.Validate(configuration);
        if (validation.Count != 0)
        {
            return Failure(validation.Select(MapConfigDiagnostic).ToArray());
        }

        if (configuration.HttpLane is { } configuredHttpLane)
        {
            if (options.HttpLane is not null)
                return Failure(InvalidHttpLaneOption("$.httpLane",
                    "HTTP lane is configured both in the server configuration and in host options; specify only one."));
            if (options.AllowTls12Compatibility)
                return Failure(new HostDiagnostic(HostErrorCodes.HttpLaneTls12Conflict, "$.httpLane",
                    "HTTP lane hosting requires a TLS 1.3-only listener; disable AllowTls12Compatibility or omit HttpLane."));

            var configured = await CreateConfiguredHttpLaneAsync(configuredHttpLane, cancellationToken).ConfigureAwait(false);
            if (configured.Diagnostic is not null) return Failure(configured.Diagnostic);
            options = WithHttpLane(options, configured.Options!);
        }

        if (configuration.H3 is { } configuredH3)
        {
            if (options.H3 is not null)
                return Failure(InvalidH3Option("$.h3",
                    "HTTP/3 is configured both in the server configuration and in host options; specify only one."));
            if (options.AllowTls12Compatibility)
                return Failure(new HostDiagnostic(HostErrorCodes.H3Tls12Conflict, "$.h3",
                    "HTTP/3 hosting requires TLS 1.3; disable AllowTls12Compatibility or omit H3."));
            if (configuration.Certificate is AcmeCertificateConfig)
                return Failure(new HostDiagnostic(HostErrorCodes.H3AcmeConflict, "$.h3",
                    "HTTP/3 hosting currently uses a certificate snapshot and cannot be combined with ACME certificate rotation."));

            var configured = await CreateConfiguredH3Async(configuredH3, cancellationToken).ConfigureAwait(false);
            if (configured.Diagnostic is not null) return Failure(configured.Diagnostic);
            options = WithH3(options, configured.Options!);
        }

        var h3Diagnostic = ValidateH3Options(configuration, options);
        if (h3Diagnostic is not null) return Failure(h3Diagnostic);

        var httpLaneDiagnostic = ValidateHttpLaneOptions(options);
        if (httpLaneDiagnostic is not null) return Failure(httpLaneDiagnostic);

        if (configuration.Certificate is AcmeCertificateConfig acmeConfig)
        {
            return await BuildAcmePlanAsync(configuration, options, acmeConfig, cancellationToken).ConfigureAwait(false);
        }

        var policy = CertificateMaterialPolicy.CheckExternalFilesAllowed(
            configuration.Certificate, options.AllowExternalCertificateFiles);
        if (policy.Count != 0) return Failure(policy);

        var provider = options.CertificateMaterialProvider ?? new DefaultCertificateMaterialProvider();
        var request = new CertificateMaterialRequest
        {
            Certificate = configuration.Certificate,
            Domains = configuration.Domains.ToArray(),
            AllowExternalCertificateFiles = options.AllowExternalCertificateFiles,
            ResolveSecretAsync = (reference, token) => ResolveSecretAsync(reference, options, token),
        };

        CertificateMaterialResult? material;
        try
        {
            material = await provider.CreateAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        { throw; }
        catch (Exception exception)
        {
            return Failure(new HostDiagnostic(HostErrorCodes.CertificateProviderFailed, "$.certificate",
                "The certificate material provider failed (" + exception.GetType().Name + ")."));
        }

        if (material is null)
        {
            return Failure(new HostDiagnostic(HostErrorCodes.CertificateProviderFailed, "$.certificate",
                "The certificate material provider returned no result."));
        }
        if (material.Diagnostics.Count != 0)
        {
            if (material.Source is not null) await DisposeQuietlyAsync(material.Source).ConfigureAwait(false);
            return Failure(material.Diagnostics);
        }
        if (material.Source is null)
        {
            return Failure(new HostDiagnostic(HostErrorCodes.CertificateProviderFailed, "$.certificate",
                "The certificate material provider returned no certificate source."));
        }

        var source = material.Source;
        var expectedKind = configuration.Certificate switch
        {
            ManualPemCertificateConfig => CertificateSourceKind.ManualPem,
            ManualPfxCertificateConfig => CertificateSourceKind.ManualPfx,
            SelfSignedCertificateConfig => CertificateSourceKind.SelfSigned,
            AcmeCertificateConfig => CertificateSourceKind.Acme,
            _ => CertificateSourceKind.Other,
        };
        if (source.Kind != expectedKind)
        {
            await DisposeQuietlyAsync(source).ConfigureAwait(false);
            return Failure(new HostDiagnostic(HostErrorCodes.CertificateSourceKindMismatch, "$.certificate",
                "The certificate material source kind does not match the configured certificate kind."));
        }

        HttpLaneSessionServer? httpLaneSessions = null;
        if (options.HttpLane is not null)
        {
            try
            {
                httpLaneSessions = CreateHttpLaneSessionServer(options.HttpLane);
            }
            catch (Exception exception)
            {
                await DisposeQuietlyAsync(source).ConfigureAwait(false);
                return Failure(new HostDiagnostic(HostErrorCodes.HttpLaneOptionsInvalid, "$.httpLane.laneOptions",
                    "The HTTP lane options were rejected (" + exception.GetType().Name + ")."));
            }
        }

        CoverServerOptions coverOptions;
        try
        {
            coverOptions = CreateCoverOptions(configuration, options, source, httpLaneSessions);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await DisposeQuietlyAsync(source).ConfigureAwait(false);
            if (httpLaneSessions is not null) await DisposeQuietlyAsync(httpLaneSessions).ConfigureAwait(false);
            throw;
        }
        catch (Exception exception)
        {
            await DisposeQuietlyAsync(source).ConfigureAwait(false);
            if (httpLaneSessions is not null) await DisposeQuietlyAsync(httpLaneSessions).ConfigureAwait(false);
            return Failure(new HostDiagnostic(HostErrorCodes.CoverOptionsRejected, "$",
                "The configuration could not be mapped to cover server options (" + exception.GetType().Name + ")."));
        }

        return new ServerHostPlan { Configuration = configuration, Options = options, CoverOptions = coverOptions, HttpLaneSessions = httpLaneSessions };
    }

    private static async ValueTask<(ServerHostHttpLaneOptions? Options, HostDiagnostic? Diagnostic)>
        CreateConfiguredHttpLaneAsync(ServerHttpLaneConfig configured, CancellationToken cancellationToken)
    {
        var storeDirectory = configured.TokenStoreDirectory;
        try
        {
            if (!Path.IsPathFullyQualified(storeDirectory) || !Directory.Exists(storeDirectory))
            {
                return (null, new HostDiagnostic(HostErrorCodes.HttpLaneCredentialStoreUnavailable,
                    "$.httpLane.tokenStoreDirectory",
                    "The configured bearer credential store directory must already exist; no directory was created."));
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception)
        {
            return (null, StoreUnavailable(exception));
        }

        JsonFileBearerTokenStore store;
        try
        {
            store = new JsonFileBearerTokenStore(storeDirectory);
            await store.ListAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception)
        {
            return (null, StoreUnavailable(exception));
        }

        ServerHostHttpLaneOptions httpLane;
        var httpExitPolicyPath = configured.UdpExit is null ? "$.httpLane.allow" : "$.httpLane.udpExit";
        try
        {
            var exitHandlers = CreateConfiguredExitHandlers(configured.Allow, configured.UdpExit);
            httpLane = new ServerHostHttpLaneOptions
            {
                Handler = exitHandlers.Http,
                BearerTokenStore = store,
                LaneOptions = new HttpLaneServerOptions
                {
                    Path = configured.Path ?? "/api/stream",
                    RequireHttps = true,
                },
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception)
        {
            return (null, new HostDiagnostic(HostErrorCodes.HttpLaneOptionsInvalid, httpExitPolicyPath,
                "The HTTP lane TCP/UDP exit policy or handler could not be created (" + exception.GetType().Name + ")."));
        }

        return (httpLane, null);
    }

    private static HostDiagnostic StoreUnavailable(Exception exception)
        => new(HostErrorCodes.HttpLaneCredentialStoreUnavailable, "$.httpLane.tokenStoreDirectory",
            "The configured bearer credential store could not be opened or read (" + exception.GetType().Name + ").");

    private static ServerHostOptions WithHttpLane(ServerHostOptions options, ServerHostHttpLaneOptions httpLane)
        => new()
        {
            AllowExternalCertificateFiles = options.AllowExternalCertificateFiles,
            AllowTls12Compatibility = options.AllowTls12Compatibility,
            UseEphemeralPortsForTesting = options.UseEphemeralPortsForTesting,
            EnvironmentSecretResolver = options.EnvironmentSecretResolver,
            FileSecretResolver = options.FileSecretResolver,
            CertificateMaterialProvider = options.CertificateMaterialProvider,
            LoggerFactory = options.LoggerFactory,
            HttpLane = httpLane,
            H3 = options.H3,
            Acme = options.Acme,
        };

    private static async ValueTask<(ServerHostH3Options? Options, HostDiagnostic? Diagnostic)>
        CreateConfiguredH3Async(ServerH3Config configured, CancellationToken cancellationToken)
    {
        var storeDirectory = configured.TokenStoreDirectory;
        try
        {
            if (!Path.IsPathFullyQualified(storeDirectory) || !Directory.Exists(storeDirectory))
            {
                return (null, new HostDiagnostic(HostErrorCodes.H3CredentialStoreUnavailable,
                    "$.h3.tokenStoreDirectory",
                    "The configured bearer credential store directory must already exist; no directory was created."));
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception) { return (null, H3StoreUnavailable(exception)); }

        JsonFileBearerTokenStore store;
        try
        {
            store = new JsonFileBearerTokenStore(storeDirectory);
            await store.ListAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception) { return (null, H3StoreUnavailable(exception)); }

        var h3ExitPolicyPath = configured.UdpExit is null ? "$.h3.allow" : "$.h3.udpExit";
        try
        {
            var exitHandlers = CreateConfiguredExitHandlers(configured.Allow, configured.UdpExit);
            return (new ServerHostH3Options
            {
                EdgeExecutablePath = configured.EdgeExecutablePath,
                ListenerId = configured.ListenerId,
                Port = configured.Port,
                Handler = exitHandlers.H3,
                BearerTokenStore = store,
            }, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception)
        {
            return (null, new HostDiagnostic(HostErrorCodes.H3OptionsInvalid, h3ExitPolicyPath,
                "The HTTP/3 lane TCP/UDP exit policy or handler could not be created (" + exception.GetType().Name + ")."));
        }
    }

    private static HostDiagnostic H3StoreUnavailable(Exception exception)
        => new(HostErrorCodes.H3CredentialStoreUnavailable, "$.h3.tokenStoreDirectory",
            "The configured bearer credential store could not be opened or read (" + exception.GetType().Name + ").");

    private static (HttpLaneSessionHandler Http, ServerHostH3SessionHandler H3) CreateConfiguredExitHandlers(
        IReadOnlyList<HttpLaneAllowRuleConfig> allow, HttpLaneUdpExitConfig? udpExit)
    {
        var tcpAuthorizer = new HttpLaneTcpExitAllowlistAuthorizer(allow);
        var tcpConnector = new SocketTcpExitConnector();
        if (udpExit is null)
        {
            var tcpOnly = new TcpExitHttpLaneSessionHandler(tcpAuthorizer, tcpConnector);
            HttpLaneSessionHandler tcpHttpHandler = tcpOnly.HandleAsync;
            ServerHostH3SessionHandler tcpH3Handler =
                (session, _, cancellationToken) => tcpOnly.RunAsync(session, cancellationToken);
            return (tcpHttpHandler, tcpH3Handler);
        }

        // Construct the one composite handler that owns both services for each admitted session. Its
        // RunAsync constructs both services before starting either accept loop; UDP remains an explicit,
        // independent opt-in and is never authorized by the TCP allowlist.
        var udpAuthorizer = new HttpLaneUdpExitAllowlistAuthorizer(udpExit.Allow);
        var tcpAndUdp = new TcpUdpExitHttpLaneSessionHandler(
            tcpAuthorizer, tcpConnector, udpAuthorizer, new SocketUdpExitConnector());
        HttpLaneSessionHandler httpHandler = tcpAndUdp.HandleAsync;
        ServerHostH3SessionHandler h3Handler =
            (session, _, cancellationToken) => tcpAndUdp.RunAsync(session, cancellationToken);
        return (httpHandler, h3Handler);
    }

    private static ServerHostOptions WithH3(ServerHostOptions options, ServerHostH3Options h3)
        => new()
        {
            AllowExternalCertificateFiles = options.AllowExternalCertificateFiles,
            AllowTls12Compatibility = options.AllowTls12Compatibility,
            UseEphemeralPortsForTesting = options.UseEphemeralPortsForTesting,
            EnvironmentSecretResolver = options.EnvironmentSecretResolver,
            FileSecretResolver = options.FileSecretResolver,
            CertificateMaterialProvider = options.CertificateMaterialProvider,
            LoggerFactory = options.LoggerFactory,
            HttpLane = options.HttpLane,
            H3 = h3,
            Acme = options.Acme,
        };

    private static async Task<ServerHostPlan> BuildAcmePlanAsync(
        ServerConfig configuration, ServerHostOptions options, AcmeCertificateConfig acmeConfig, CancellationToken cancellationToken)
    {
        AcmeHostCertificateCoordinator coordinator;
        try
        {
            coordinator = await AcmeHostCertificateCoordinator.CreateAsync(
                acmeConfig, configuration.Domains, options.Acme,
                (reference, token) => ResolveSecretAsync(reference, options, token), cancellationToken).ConfigureAwait(false);
        }
        catch (AcmeHostDiagnosticException exception)
        {
            return Failure(exception.Diagnostic);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            return Failure(new HostDiagnostic(HostErrorCodes.AcmeInitializationFailed, "$.certificate",
                "The ACME certificate source could not be initialized (" + exception.GetType().Name + ")."));
        }

        HttpLaneSessionServer? httpLaneSessions = null;
        if (options.HttpLane is not null)
        {
            try { httpLaneSessions = CreateHttpLaneSessionServer(options.HttpLane); }
            catch (Exception exception)
            {
                await DisposeQuietlyAsync(coordinator).ConfigureAwait(false);
                return Failure(new HostDiagnostic(HostErrorCodes.HttpLaneOptionsInvalid, "$.httpLane.laneOptions",
                    "The HTTP lane options were rejected (" + exception.GetType().Name + ")."));
            }
        }

        try
        {
            var coverOptions = CreateCoverOptions(configuration, options, coordinator, httpLaneSessions);
            return new ServerHostPlan
            {
                Configuration = configuration,
                Options = options,
                CoverOptions = coverOptions,
                HttpLaneSessions = httpLaneSessions,
                Acme = coordinator,
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await DisposeQuietlyAsync(coordinator).ConfigureAwait(false);
            if (httpLaneSessions is not null) await DisposeQuietlyAsync(httpLaneSessions).ConfigureAwait(false);
            throw;
        }
        catch (Exception exception)
        {
            await DisposeQuietlyAsync(coordinator).ConfigureAwait(false);
            if (httpLaneSessions is not null) await DisposeQuietlyAsync(httpLaneSessions).ConfigureAwait(false);
            return Failure(new HostDiagnostic(HostErrorCodes.CoverOptionsRejected, "$",
                "The configuration could not be mapped to cover server options (" + exception.GetType().Name + ")."));
        }
    }

    internal static HostDiagnostic MapConfigDiagnostic(ConfigDiagnostic diagnostic)
        => new(
            diagnostic.Code == ConfigErrorCodes.SelfSignedRiskNotAcknowledged
                ? HostErrorCodes.SelfSignedNotAcknowledged
                : diagnostic.Code,
            diagnostic.Path,
            diagnostic.Message);

    private static async ValueTask<SecretResolution> ResolveSecretAsync(
        SecretReference reference, ServerHostOptions options, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            switch (reference.Kind)
            {
                case SecretReferenceKind.Environment:
                    return options.EnvironmentSecretResolver is null
                        ? SecretResolution.Fail(SecretResolutionFailure.ResolverNotConfigured)
                        : await options.EnvironmentSecretResolver.ResolveAsync(reference, cancellationToken).ConfigureAwait(false);
                case SecretReferenceKind.File:
                    return options.FileSecretResolver is null
                        ? SecretResolution.Fail(SecretResolutionFailure.ResolverNotConfigured)
                        : await options.FileSecretResolver.ResolveAsync(reference, cancellationToken).ConfigureAwait(false);
                default:
                    return SecretResolution.Fail(SecretResolutionFailure.UnsupportedKind);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        { throw; }
        catch (Exception)
        {
            return SecretResolution.Fail(SecretResolutionFailure.Unavailable);
        }
    }

    private static CoverServerOptions CreateCoverOptions(
        ServerConfig configuration, ServerHostOptions options, ICertificateSource source,
        HttpLaneSessionServer? httpLaneSessions)
    {
        var mode = configuration.Cover.Mode switch
        {
            CoverMode.Welcome => CoverSiteMode.Welcome,
            CoverMode.Static => CoverSiteMode.Static,
            CoverMode.Mirror => CoverSiteMode.Mirror,
            _ => throw new ArgumentOutOfRangeException(nameof(configuration), "Unsupported cover mode."),
        };

        WelcomeSiteOptions? welcome = null;
        StaticSiteOptions? staticSite = null;
        MirrorSiteOptions? mirror = null;
        switch (configuration.Cover.Mode)
        {
            case CoverMode.Welcome:
            {
                var configured = configuration.Cover.Welcome ?? throw new InvalidOperationException("The welcome cover section is missing.");
                var defaults = new WelcomeSiteOptions();
                welcome = new WelcomeSiteOptions
                {
                    BrandName = configured.BrandName ?? defaults.BrandName,
                    Tagline = configured.Tagline ?? defaults.Tagline,
                    Description = configured.Description ?? defaults.Description,
                    ContactEmail = configured.ContactEmail ?? defaults.ContactEmail,
                    HtmlLanguage = configured.Language ?? defaults.HtmlLanguage,
                    AboutTitle = defaults.AboutTitle,
                    AboutParagraphs = defaults.AboutParagraphs,
                    FooterText = defaults.FooterText,
                };
                break;
            }
            case CoverMode.Static:
            {
                var configured = configuration.Cover.Static ?? throw new InvalidOperationException("The static cover section is missing.");
                staticSite = new StaticSiteOptions { RootDirectory = configured.RootDirectory };
                break;
            }
            case CoverMode.Mirror:
            {
                var configured = configuration.Cover.Mirror ?? throw new InvalidOperationException("The mirror cover section is missing.");
                mirror = new MirrorSiteOptions { Upstream = new Uri(configured.UpstreamUrl, UriKind.Absolute) };
                break;
            }
        }

        var listeners = new CoverListenerOptions[configuration.Listeners.Length];
        for (var index = 0; index < listeners.Length; index++)
        {
            var configured = configuration.Listeners[index];
            listeners[index] = new CoverListenerOptions
            {
                Id = configured.Id,
                ListenAddress = IPAddress.Parse(configured.Bind),
                ListenPort = options.UseEphemeralPortsForTesting ? 0 : configured.Port,
                Enabled = true,
                EnableHttp1 = true,
                EnableHttp2 = true,
                PublicHostNames = [],
            };
        }

        return new CoverServerOptions
        {
            Mode = mode,
            Welcome = welcome,
            Static = staticSite,
            Mirror = mirror,
            Listeners = listeners,
            TlsProtocols = options.AllowTls12Compatibility
                ? SslProtocols.Tls12 | SslProtocols.Tls13
                : SslProtocols.Tls13,
            Certificates = new CoverCertificateOptions
            {
                Source = source,
                Domains = configuration.Domains.ToArray(),
                ExplicitlyAllowSelfSigned = configuration.Certificate is SelfSignedCertificateConfig { AcknowledgeRisk: true },
            },
            ManagementPort = null,
            Preprocessor = httpLaneSessions is null ? null : httpLaneSessions.Lane.TryHandleAsync,
            ConfigureServices = httpLaneSessions is null
                ? null
                : services => ConfigureHttpLaneServices(services, options.HttpLane!),
        };
    }

    private static void ConfigureHttpLaneServices(IServiceCollection services, ServerHostHttpLaneOptions httpLane)
    {
        services.AddSingleton<IBearerTokenStore>(httpLane.BearerTokenStore!);
        services.AddOpaqueBearerToken();
    }

    private static HttpLaneSessionServer CreateHttpLaneSessionServer(ServerHostHttpLaneOptions httpLane)
    {
        var configured = httpLane.LaneOptions!;
        var laneOptions = new HttpLaneServerOptions
        {
            Path = configured.Path,
            MaxPacketSize = configured.MaxPacketSize,
            MaxConcurrentLanes = configured.MaxConcurrentLanes,
            OutboundQueueCapacity = configured.OutboundQueueCapacity,
            TokenRevalidationInterval = configured.TokenRevalidationInterval,
            RequireHttps = true,
            OnLaneStartedAsync = null,
        };
        return new HttpLaneSessionServer(laneOptions, httpLane.Handler!);
    }

    private static HostDiagnostic? ValidateHttpLaneOptions(ServerHostOptions options)
    {
        if (options.HttpLane is not { } httpLane) return null;

        if (httpLane.Handler is null)
            return new HostDiagnostic(HostErrorCodes.HttpLaneHandlerRequired, "$.httpLane.handler",
                "HTTP lane hosting requires a session handler. Omit HttpLane to run cover only.");
        if (httpLane.BearerTokenStore is null)
            return new HostDiagnostic(HostErrorCodes.HttpLaneBearerTokenStoreRequired, "$.httpLane.bearerTokenStore",
                "HTTP lane hosting requires a caller-owned bearer token store.");
        if (httpLane.LaneOptions is not { } laneOptions)
            return InvalidHttpLaneOption("$.httpLane.laneOptions", "The HTTP lane options are required when HttpLane is configured.");
        if (laneOptions.OnLaneStartedAsync is not null)
            return InvalidHttpLaneOption("$.httpLane.laneOptions.onLaneStartedAsync",
                "OnLaneStartedAsync is owned by HttpLaneSessionServer; configure a session handler instead.");
        if (!laneOptions.RequireHttps)
            return InvalidHttpLaneOption("$.httpLane.laneOptions.requireHttps",
                "HTTP lane hosting requires HTTPS with TLS 1.3 admission; RequireHttps cannot be disabled.");
        if (options.AllowTls12Compatibility)
            return new HostDiagnostic(HostErrorCodes.HttpLaneTls12Conflict, "$.httpLane",
                "HTTP lane hosting requires a TLS 1.3-only listener; disable AllowTls12Compatibility or omit HttpLane.");

        var path = laneOptions.Path;
        if (string.IsNullOrEmpty(path) || path[0] != '/' || path.Length > 2048
            || path.Contains('?', StringComparison.Ordinal) || path.Contains('#', StringComparison.Ordinal)
            || path.Any(char.IsControl))
        {
            return InvalidHttpLaneOption("$.httpLane.laneOptions.path",
                "The HTTP lane path must be an absolute origin-form path (start with '/', at most 2048 characters, with no query, fragment, or control characters).");
        }
        if (laneOptions.MaxPacketSize is < Ts1FrameCodec.MinimumMaxPacketSize or > Ts1FrameCodec.MaximumMaxPacketSize)
        {
            return InvalidHttpLaneOption("$.httpLane.laneOptions.maxPacketSize",
                "MaxPacketSize must be between " + Ts1FrameCodec.MinimumMaxPacketSize + " and " + Ts1FrameCodec.MaximumMaxPacketSize + " bytes.");
        }
        if (laneOptions.MaxConcurrentLanes is < 1 or > 1024)
            return InvalidHttpLaneOption("$.httpLane.laneOptions.maxConcurrentLanes", "MaxConcurrentLanes must be between 1 and 1024.");
        if (laneOptions.OutboundQueueCapacity is < 1 or > 1024)
            return InvalidHttpLaneOption("$.httpLane.laneOptions.outboundQueueCapacity", "OutboundQueueCapacity must be between 1 and 1024.");
        if (laneOptions.TokenRevalidationInterval < TimeSpan.FromMilliseconds(50)
            || laneOptions.TokenRevalidationInterval > TimeSpan.FromMinutes(5))
        {
            return InvalidHttpLaneOption("$.httpLane.laneOptions.tokenRevalidationInterval",
                "TokenRevalidationInterval must be between 50 milliseconds and five minutes.");
        }
        return null;
    }

    private static HostDiagnostic? ValidateH3Options(ServerConfig configuration, ServerHostOptions options)
    {
        if (options.H3 is not { } h3) return null;
        if (h3.Handler is null)
            return new HostDiagnostic(HostErrorCodes.H3HandlerRequired, "$.h3.handler",
                "HTTP/3 TS1 hosting requires a session handler. Omit H3 to run cover only.");
        if (h3.BearerTokenStore is null)
            return new HostDiagnostic(HostErrorCodes.H3BearerTokenStoreRequired, "$.h3.bearerTokenStore",
                "HTTP/3 TS1 hosting requires a caller-owned bearer token store.");
        if (options.AllowTls12Compatibility)
            return new HostDiagnostic(HostErrorCodes.H3Tls12Conflict, "$.h3",
                "HTTP/3 hosting requires TLS 1.3; disable AllowTls12Compatibility or omit H3.");
        if (configuration.Certificate is AcmeCertificateConfig)
            return new HostDiagnostic(HostErrorCodes.H3AcmeConflict, "$.h3",
                "HTTP/3 hosting currently uses a certificate snapshot and cannot be combined with ACME certificate rotation.");
        if (string.IsNullOrWhiteSpace(h3.EdgeExecutablePath) || !Path.IsPathFullyQualified(h3.EdgeExecutablePath))
            return InvalidH3Option("$.h3.edgeExecutablePath", "EdgeExecutablePath must be a fully qualified path to the installed h3-edge executable.");
        try
        {
            if (!File.Exists(h3.EdgeExecutablePath))
                return InvalidH3Option("$.h3.edgeExecutablePath", "The configured h3-edge executable does not exist.");
        }
        catch (Exception exception) when (exception is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return InvalidH3Option("$.h3.edgeExecutablePath", "The configured h3-edge executable path is invalid.");
        }
        if (string.IsNullOrWhiteSpace(h3.ListenerId) || configuration.Listeners.Count(listener => listener.Id == h3.ListenerId) != 1)
            return InvalidH3Option("$.h3.listenerId", "ListenerId must identify exactly one configured TLS listener.");
        ListenerConfig selected = configuration.Listeners.Single(listener => listener.Id == h3.ListenerId);
        if (string.IsNullOrWhiteSpace(selected.Bind) || selected.Bind.Contains('%', StringComparison.Ordinal) || !IPAddress.TryParse(selected.Bind, out _))
            return InvalidH3Option("$.h3.listenerId", "The selected listener must bind an IP literal without a scope identifier for HTTP/3.");
        if (h3.Port is < 0 or > 65535)
            return InvalidH3Option("$.h3.port", "The HTTP/3 UDP port must be zero (reuse the selected TCP port number) or between 1 and 65535.");
        if (h3.MaxConnections is < 1 or > 1024)
            return InvalidH3Option("$.h3.maxConnections", "MaxConnections must be between 1 and 1024.");
        if (h3.MaxConcurrentLanes is < 1 or > 512)
            return InvalidH3Option("$.h3.maxConcurrentLanes", "MaxConcurrentLanes must be between 1 and 512.");
        if (h3.MaxDatagramPayload is < 1200 or > 2048)
            return InvalidH3Option("$.h3.maxDatagramPayload", "MaxDatagramPayload must be between 1200 and 2048 bytes.");
        if (h3.RevalidateInterval < TimeSpan.FromMilliseconds(50) || h3.RevalidateInterval > TimeSpan.FromMinutes(5))
            return InvalidH3Option("$.h3.revalidateInterval", "RevalidateInterval must be between 50 milliseconds and five minutes.");
        return null;
    }

    private static HostDiagnostic InvalidH3Option(string path, string message)
        => new(HostErrorCodes.H3OptionsInvalid, path, message);

    private static HostDiagnostic InvalidHttpLaneOption(string path, string message)
        => new(HostErrorCodes.HttpLaneOptionsInvalid, path, message);

    internal static async ValueTask DisposeQuietlyAsync(ICertificateSource source)
    {
        try { await source.DisposeAsync().ConfigureAwait(false); }
        catch (Exception) { /* Best-effort cleanup; do not mask the primary diagnostic. */ }
    }

    internal static async ValueTask DisposeQuietlyAsync(HttpLaneSessionServer httpLaneSessions)
    {
        try { await httpLaneSessions.DisposeAsync().ConfigureAwait(false); }
        catch (Exception) { /* Best-effort cleanup; do not mask the primary diagnostic. */ }
    }

    private static ServerHostPlan Failure(IReadOnlyList<HostDiagnostic> diagnostics)
        => new() { Diagnostics = diagnostics };

    private static ServerHostPlan Failure(HostDiagnostic diagnostic)
        => new() { Diagnostics = [diagnostic] };
}
