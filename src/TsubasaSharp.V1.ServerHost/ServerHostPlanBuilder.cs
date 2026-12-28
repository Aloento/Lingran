using System.Net;
using System.Security.Authentication;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.ServerHost;

internal sealed class ServerHostPlan
{
    public ServerConfig? Configuration { get; init; }
    public CoverServerOptions? CoverOptions { get; init; }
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

        if (configuration.Certificate is AcmeCertificateConfig)
        {
            return Failure(new HostDiagnostic(HostErrorCodes.AcmeUnsupported, "$.certificate",
                "ACME certificate issuance is not implemented by this host. No account, challenge, or certificate request is started."));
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
            _ => CertificateSourceKind.Other,
        };
        if (source.Kind != expectedKind)
        {
            await DisposeQuietlyAsync(source).ConfigureAwait(false);
            return Failure(new HostDiagnostic(HostErrorCodes.CertificateSourceKindMismatch, "$.certificate",
                "The certificate material source kind does not match the configured certificate kind."));
        }

        CoverServerOptions coverOptions;
        try
        {
            coverOptions = CreateCoverOptions(configuration, options, source);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await DisposeQuietlyAsync(source).ConfigureAwait(false);
            throw;
        }
        catch (Exception exception)
        {
            await DisposeQuietlyAsync(source).ConfigureAwait(false);
            return Failure(new HostDiagnostic(HostErrorCodes.CoverOptionsRejected, "$",
                "The configuration could not be mapped to cover server options (" + exception.GetType().Name + ")."));
        }

        return new ServerHostPlan { Configuration = configuration, CoverOptions = coverOptions };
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
        ServerConfig configuration, ServerHostOptions options, ICertificateSource source)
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
        };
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
