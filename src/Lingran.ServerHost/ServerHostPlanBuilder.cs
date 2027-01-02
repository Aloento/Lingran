using System.Net;
using System.Security.Authentication;
using Microsoft.AspNetCore.Http;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Cover;
using Lingran.Cover.Certificates;
using Lingran.FastTcp.Appearance;
using Lingran.MsQuic.Hosting;
using Lingran.StreamCore;

namespace Lingran.ServerHost;

internal sealed class ServerHostPlan
{
    public ServerConfig? Configuration { get; init; }
    public ServerHostOptions? Options { get; init; }
    public CoverServerOptions? CoverOptions { get; init; }
    public AcmeHostCertificateCoordinator? Acme { get; init; }
    /// <summary>Test-only reservation held until the cover host binds its HTTP/3 port.</summary>
    public IDisposable? TestingPortLease { get; init; }
    public IReadOnlyList<HostDiagnostic> Diagnostics { get; init; } = [];
    public IReadOnlyList<string> Warnings { get; init; } = [];
    public bool Succeeded => CoverOptions is not null && Diagnostics.Count == 0;
}

/// <summary>Pure host-owned planning: validate, check policy, build certificate material, map options.</summary>
internal static class ServerHostPlanBuilder
{
    public static async Task<ServerHostPlan> BuildAsync(
        ServerConfig configuration, ServerHostOptions? options, CancellationToken cancellationToken = default)
        => await BuildAsync(configuration, options, http3TunnelHandler: null, cancellationToken).ConfigureAwait(false);

    public static async Task<ServerHostPlan> BuildAsync(
        ServerConfig configuration, ServerHostOptions? options,
        Func<HttpContext, CancellationToken, ValueTask<bool>>? http3TunnelHandler,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        options ??= new ServerHostOptions();
        cancellationToken.ThrowIfCancellationRequested();
        var warnings = new List<string>();

        if (options.FastTcpRaw is null && configuration.QuicStream is { } quicForRaw
            && quicForRaw.Profile == QuicStreamProfile.StreamCore && quicForRaw.FastTcpRawEnabled)
        {
            ServerFastTcpRawConfig? configuredRaw = quicForRaw.FastTcpRaw;
            bool required = configuredRaw?.Enabled == true;
            ServerHostFastTcpRawResolution rawResolution = ServerHostFastTcpRawDefaults.Resolve(
                configuration, configuredRaw, required,
                options.RawEnvironmentReader, options.RawPlatformOverride,
                options.RawWinDivertSearchRoots, options.RawLinuxSysClassNetRoot);
            if (rawResolution.IsAvailable)
            {
                options = WithFastTcpRaw(options, rawResolution.Options!);
            }
            else if (required)
            {
                return Failure(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.quicStream.fastTcpRaw",
                    rawResolution.SkipReason ?? "Raw FastTCP is enabled but unavailable."));
            }
            else
            {
                warnings.Add(rawResolution.SkipReason ?? "Raw FastTCP was skipped; StreamCore and TLS-TCP remain available.");
            }
        }

        if (options.FastTcpRaw is { } rawOptions)
        {
            try { rawOptions.Validate(); }
            catch (ArgumentException exception)
            {
                return Failure(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw", exception.Message));
            }
            if (rawOptions.ProtocolProfile == FastTcpRawProtocolProfile.LossyWan &&
                options.StreamCoreRateControlMode is { } rawRateMode && rawRateMode != RateControlMode.Bbr)
            {
                return Failure(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw.protocolProfile",
                    "The raw FastTCP lossyWan protocol profile selects BBR; omit --streamcore-rate-control or select bbr."));
            }
            if (options.AllowTls12Compatibility && options.FastTcpBootstrap?.AllowTls12CompatibilityForTesting != true)
            {
                return Failure(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw",
                    "Raw FastTCP requires TLS 1.3-only listeners; TLS 1.2 compatibility is not permitted."));
            }
            if (configuration.QuicStream is not { Profile: QuicStreamProfile.StreamCore })
            {
                return Failure(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw",
                    "Raw FastTCP requires quicStream.profile=streamCore so it can share the cover certificate, StreamCore admission and TCP exit policy."));
            }
            if (options.FastTcpBootstrap is null)
            {
                // Zero-configuration default: the raw listener mounts its bootstrap authority on the same real
                // Cover front door and reuses the quicStream Bearer credential store. No short-lived token or
                // bootstrap HMAC key needs to be configured by the operator; the existing Bearer plan credential
                // remains the only authentication boundary.
                string directory = configuration.QuicStream.TokenStoreDirectory;
                if (!Path.IsPathFullyQualified(directory) || !Directory.Exists(directory))
                {
                    return Failure(new HostDiagnostic(HostErrorCodes.QuicStreamCredentialStoreUnavailable,
                        "$.quicStream.tokenStoreDirectory",
                        "Raw FastTCP auto bootstrap requires the configured bearer credential store directory to already exist; no directory was created."));
                }
                try
                {
                    var store = new JsonFileBearerTokenStore(directory);
                    options = WithAutoBootstrap(options, rawOptions.Authority, rawOptions.Port ?? configuration.QuicStream.Port, store);
                }
                catch (Exception exception) when (exception is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException)
                {
                    return Failure(new HostDiagnostic(HostErrorCodes.QuicStreamCredentialStoreUnavailable,
                        "$.quicStream.tokenStoreDirectory",
                        "Raw FastTCP auto bootstrap could not open the configured bearer credential store (" + exception.GetType().Name + ")."));
                }
            }
            if (options.FastTcpBootstrap is null || !ReferenceEquals(options.FastTcpBootstrap.Authority, rawOptions.Authority))
            {
                return Failure(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw",
                    "Raw FastTCP requires the same bootstrap authority mounted on the Cover front door."));
            }
            int rawPort = rawOptions.Port ?? configuration.QuicStream.Port;
            if (rawOptions.Port is int explicitRawPort && explicitRawPort == configuration.QuicStream.Port)
            {
                return Failure(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw.port",
                    "fastTcpRaw.port must differ from quicStream.port so the raw FastTCP listener and the kernel UDP/TLS-TCP listeners stay separate."));
            }
            if (configuration.QuicStream.TcpFallbackEnabled && rawOptions.Port is null)
            {
                return Failure(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw.port",
                    "Raw FastTCP with quicStream.tcpFallback=true (three-tier StreamCore → FastTCP → TLS-TCP) requires an explicit fastTcpRaw.port distinct from quicStream.port; legacy raw-only mode requires tcpFallback=false."));
            }
            if (options.UseEphemeralPortsForTesting)
            {
                return Failure(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw",
                    "Raw FastTCP requires concrete listen and bootstrap target ports; ephemeral test ports are not supported."));
            }
            if (options.FastTcpBootstrap.TargetPort != rawPort)
            {
                return Failure(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw",
                    "The bootstrap target port must equal the raw FastTCP listen port (fastTcpRaw.port when set, otherwise quicStream.port)."));
            }
        }

        var validation = ConfigValidator.Validate(configuration);
        if (validation.Count != 0)
        {
            return Failure(validation.Select(MapConfigDiagnostic).ToArray());
        }


        if (configuration.QuicStream is not null && options.AllowTls12Compatibility)
        {
            return Failure(new HostDiagnostic(HostErrorCodes.QuicStreamTls12Conflict, "$.quicStream",
                    "http3Exit requires TLS 1.3; disable AllowTls12Compatibility or omit quicStream."));
        }
        if (configuration.QuicStream?.Profile == QuicStreamProfile.Http3Exit)
        {
            try
            {
                Http3NativeRuntime.EnsureSupported();
            }
            catch (MsQuicHostRuntimeException exception)
            {
                return Failure(new HostDiagnostic(HostErrorCodes.QuicStreamRuntimeUnavailable, "$.quicStream",
                    "The HTTP/3 exit profile requires the approved app-local MsQuic 2.6.5 OpenSSL runtime (" + exception.Code + ")."));
            }
        }

        if (configuration.Certificate is AcmeCertificateConfig acmeConfig)
        {
            return await BuildAcmePlanAsync(configuration, options, acmeConfig, http3TunnelHandler, warnings, cancellationToken).ConfigureAwait(false);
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

        CoverServerOptions coverOptions;
        IDisposable? testingPortLease = null;
        try
        {
            coverOptions = CreateCoverOptions(configuration, options, source, http3TunnelHandler, out testingPortLease);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            testingPortLease?.Dispose();
            await DisposeQuietlyAsync(source).ConfigureAwait(false);
            throw;
        }
        catch (Exception exception)
        {
            testingPortLease?.Dispose();
            await DisposeQuietlyAsync(source).ConfigureAwait(false);
            return Failure(new HostDiagnostic(HostErrorCodes.CoverOptionsRejected, "$",
                "The configuration could not be mapped to cover server options (" + exception.GetType().Name + ")."));
        }

        return new ServerHostPlan
        {
            Configuration = configuration,
            Options = options,
            CoverOptions = coverOptions,
            TestingPortLease = testingPortLease,
            Warnings = warnings,
        };
    }

    private static ServerHostOptions WithFastTcpRaw(ServerHostOptions options, ServerHostFastTcpRawOptions raw)
        => CloneOptions(options, options.FastTcpBootstrap, raw);

    private static ServerHostOptions WithAutoBootstrap(ServerHostOptions options,
        FastTcpBootstrapTokenAuthority authority, int targetPort, Lingran.Auth.IBearerTokenStore bearerTokenStore)
        => CloneOptions(options,
            new ServerHostFastTcpBootstrapOptions
            {
                Authority = authority,
                TargetPort = targetPort,
                Path = Lingran.Auth.FastTcpBootstrapEndpoint.DefaultPath,
                BearerTokenStore = bearerTokenStore,
                AutoMounted = true,
            },
            options.FastTcpRaw);

    private static ServerHostOptions CloneOptions(ServerHostOptions options,
        ServerHostFastTcpBootstrapOptions? bootstrap, ServerHostFastTcpRawOptions? raw)
        => new()
        {
            AllowExternalCertificateFiles = options.AllowExternalCertificateFiles,
            AllowTls12Compatibility = options.AllowTls12Compatibility,
            UseEphemeralPortsForTesting = options.UseEphemeralPortsForTesting,
            StreamCoreRateControlMode = options.StreamCoreRateControlMode,
            StreamCoreBrutalRateMbps = options.StreamCoreBrutalRateMbps,
            StreamCoreUdpOffload = options.StreamCoreUdpOffload,
            EnvironmentSecretResolver = options.EnvironmentSecretResolver,
            FileSecretResolver = options.FileSecretResolver,
            CertificateMaterialProvider = options.CertificateMaterialProvider,
            LoggerFactory = options.LoggerFactory,
            Acme = options.Acme,
            L3GatewayBackendFactory = options.L3GatewayBackendFactory,
            L3MacOsGatewayBackendFactory = options.L3MacOsGatewayBackendFactory,
            L3WindowsGatewayBackendFactory = options.L3WindowsGatewayBackendFactory,
            StreamCoreSessionFactory = options.StreamCoreSessionFactory,
            TlsTcpStreamFactory = options.TlsTcpStreamFactory,
            FastTcpBootstrap = bootstrap,
            FastTcpRaw = raw,
            RawEnvironmentReader = options.RawEnvironmentReader,
            RawPlatformOverride = options.RawPlatformOverride,
            RawWinDivertSearchRoots = options.RawWinDivertSearchRoots,
            RawLinuxSysClassNetRoot = options.RawLinuxSysClassNetRoot,
        };

    private static async Task<ServerHostPlan> BuildAcmePlanAsync(
        ServerConfig configuration, ServerHostOptions options, AcmeCertificateConfig acmeConfig,
        Func<HttpContext, CancellationToken, ValueTask<bool>>? http3TunnelHandler, IReadOnlyList<string> warnings, CancellationToken cancellationToken)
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

        IDisposable? testingPortLease = null;
        try
        {
            var coverOptions = CreateCoverOptions(configuration, options, coordinator, http3TunnelHandler, out testingPortLease);
            return new ServerHostPlan
            {
                Configuration = configuration,
                Options = options,
                CoverOptions = coverOptions,
                Acme = coordinator,
                TestingPortLease = testingPortLease,
                Warnings = warnings,
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            testingPortLease?.Dispose();
            await DisposeQuietlyAsync(coordinator).ConfigureAwait(false);
            throw;
        }
        catch (Exception exception)
        {
            testingPortLease?.Dispose();
            await DisposeQuietlyAsync(coordinator).ConfigureAwait(false);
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
        Func<HttpContext, CancellationToken, ValueTask<bool>>? http3TunnelHandler,
        out IDisposable? testingPortLease)
    {
        testingPortLease = null;
        var leases = new List<TestingDualProtocolPortLease>();
        try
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
            bool http3Profile = configuration.QuicStream?.Profile == QuicStreamProfile.Http3Exit;
            for (var index = 0; index < listeners.Length; index++)
            {
                var configured = configuration.Listeners[index];
                IPAddress bindAddress = IPAddress.Parse(configured.Bind);
                bool http3Listener = http3Profile && configuration.QuicStream is { } quicStream
                    && quicStream.Port == configured.Port
                    && IPAddress.TryParse(quicStream.Bind, out IPAddress? quicBind)
                    && bindAddress.Equals(quicBind);
                int listenPort = configured.Port;
                if (options.UseEphemeralPortsForTesting)
                {
                    if (http3Listener)
                    {
                        TestingDualProtocolPortLease lease = TestingDualProtocolPortLease.Acquire(bindAddress);
                        leases.Add(lease);
                        listenPort = lease.Port;
                    }
                    else
                    {
                        listenPort = 0;
                    }
                }
                listeners[index] = new CoverListenerOptions
                {
                    Id = configured.Id,
                    ListenAddress = bindAddress,
                    ListenPort = listenPort,
                    Enabled = true,
                    EnableHttp1 = true,
                    EnableHttp2 = true,
                    EnableHttp3 = http3Listener,
                    PublicHostNames = [],
                };
            }

            var coverOptions = new CoverServerOptions
            {
                Mode = mode,
                Welcome = welcome,
                Static = staticSite,
                Mirror = mirror,
                Listeners = listeners,
                TlsProtocols = options.AllowTls12Compatibility
                    ? SslProtocols.Tls12 | SslProtocols.Tls13
                    : SslProtocols.Tls13,
                Http3TunnelHandler = http3Profile ? http3TunnelHandler : null,
                Certificates = new CoverCertificateOptions
                {
                    Source = source,
                    Domains = configuration.Domains.ToArray(),
                    ExplicitlyAllowSelfSigned = configuration.Certificate is SelfSignedCertificateConfig { AcknowledgeRisk: true },
                },
                ManagementPort = null,
            };
            if (options.FastTcpBootstrap is { } fastTcpBootstrap)
            {
                if (fastTcpBootstrap.Authority is null)
                    throw new ArgumentException("FastTcpBootstrap.Authority must not be null.");
                if (options.AllowTls12Compatibility && !fastTcpBootstrap.AllowTls12CompatibilityForTesting)
                    throw new ArgumentException("FastTcpBootstrap requires a TLS 1.3-only listener; TLS 1.2 compatibility is not permitted for production front-door wiring.");
                coverOptions = FastTcpBootstrapCoverFrontDoor.AddFastTcpBootstrap(
                    coverOptions, fastTcpBootstrap.Authority, fastTcpBootstrap.TargetPort,
                    fastTcpBootstrap.TimeProvider, fastTcpBootstrap.Path, fastTcpBootstrap.BearerTokenStore);
            }
            testingPortLease = leases.Count switch
            {
                0 => null,
                1 => leases[0],
                _ => new MultipleTestingPortLeases(leases.ToArray()),
            };
            return coverOptions;
        }
        catch
        {
            foreach (TestingDualProtocolPortLease lease in leases) lease.Dispose();
            throw;
        }
    }

    private sealed class MultipleTestingPortLeases(TestingDualProtocolPortLease[] leases) : IDisposable
    {
        public void Dispose()
        {
            foreach (TestingDualProtocolPortLease lease in leases) lease.Dispose();
        }
    }

    internal static async ValueTask DisposeQuietlyAsync(ICertificateSource source)
    {
        try { await source.DisposeAsync().ConfigureAwait(false); }
        catch (Exception) { /* Best-effort cleanup; do not mask the primary diagnostic. */ }
    }

    private static ServerHostPlan Failure(IReadOnlyList<HostDiagnostic> diagnostics)
        => new() { Diagnostics = diagnostics };

    private static ServerHostPlan Failure(HostDiagnostic diagnostic)
        => new() { Diagnostics = [diagnostic] };
}