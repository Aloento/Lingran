using Microsoft.Extensions.Logging;
using TsubasaSharp.Auth;
using TsubasaSharp.Config;
using TsubasaSharp.Cover.Certificates;
using TsubasaSharp.HttpLane;
using TsubasaSharp.HttpLane.Hosting;
using TsubasaSharp.HttpLane.Bond;

namespace TsubasaSharp.ServerHost;

/// <summary>Host-owned integration settings. All sensitive or filesystem access is opt-in.</summary>
public sealed class ServerHostOptions
{
    /// <summary>Permit manual PEM/PFX references to be resolved (path or secret). Default false.</summary>
    public bool AllowExternalCertificateFiles { get; init; }

    /// <summary>Enable TLS 1.2 in addition to TLS 1.3 for legacy or test interoperability only.</summary>
    public bool AllowTls12Compatibility { get; init; }

    /// <summary>Testing only: force every configured listener to port 0.</summary>
    public bool UseEphemeralPortsForTesting { get; init; }

    /// <summary>Resolver for SecretReferenceKind.Environment. Null reports resolver-not-configured.</summary>
    public IEnvironmentSecretResolver? EnvironmentSecretResolver { get; init; } = new EnvironmentSecretResolver();

    /// <summary>Resolver for SecretReferenceKind.File. Null reports resolver-not-configured.</summary>
    public IFileSecretResolver? FileSecretResolver { get; init; }

    /// <summary>Optional certificate-material seam. Null uses <see cref="DefaultCertificateMaterialProvider"/>.</summary>
    public ICertificateMaterialProvider? CertificateMaterialProvider { get; init; }

    /// <summary>Optional logging for Cover certificate warnings and lifecycle events.</summary>
    public ILoggerFactory? LoggerFactory { get; init; }

    /// <summary>
    /// Explicit opt-in to host TS1 over an authenticated HTTP/2 lane on the existing public HTTPS
    /// listener, beside the cover site. Null (the default) keeps the host cover-only. When set, both
    /// the session handler and the caller-owned bearer token store are required. The host never mints,
    /// persists, logs, or prints bearer tokens.
    /// </summary>
    public ServerHostHttpLaneOptions? HttpLane { get; init; }

    /// <summary>
    /// Optional test seams and process-local collaborators for an ACME certificate source. Configuration
    /// alone (including allowIssuance) opts in; this object never contains credentials.
    /// </summary>
    public ServerHostAcmeOptions? Acme { get; init; }
}

/// <summary>
/// Explicit opt-in settings for the HTTP lane hosted beside cover. The handler is the application
/// exit for an admitted TS1 session; bearer tokens are owned and supplied by the caller.
/// </summary>
public sealed class ServerHostHttpLaneOptions
{
    /// <summary>Application handler for each authenticated, TLS 1.3-admitted TS1 session. Required.</summary>
    public HttpLaneSessionHandler? Handler { get; init; }

    /// <summary>
    /// Caller-owned opaque bearer token store, registered in the cover host's private container.
    /// The host never issues, persists, logs, or prints bearer tokens. Required.
    /// </summary>
    public IBearerTokenStore? BearerTokenStore { get; init; }

    /// <summary>
    /// HTTP lane admission, path and framing settings. Defaults to the lane defaults (path
    /// <c>/api/stream</c>, HTTPS required). This host requires <see cref="HttpLaneServerOptions.RequireHttps"/>
    /// to remain true and <see cref="HttpLaneServerOptions.OnLaneStartedAsync"/> to be null; the session
    /// server owns that callback.
    /// </summary>
    public HttpLaneServerOptions? LaneOptions { get; init; } = new();

    /// <summary>
    /// Experimental explicit opt-in to grouped HTTP lanes. Null (the default) composes the ordinary
    /// single-lane <see cref="HttpLaneSessionServer"/> unchanged. When set, this host composes a
    /// <see cref="HttpLaneBondSessionServer"/> with TLS 1.3 required and the exact validated
    /// <see cref="BondCarrierOptions"/> (fixed 2/4/8 lanes, bounded reorder byte/packet windows and optional
    /// GapExpiryMs/RetireFailedLanes). It is a programmatic host option only; no configuration-file/CLI setting
    /// is added by this experimental path.
    /// </summary>
    public BondCarrierOptions? BondOptions { get; init; }
}

/// <summary>Input supplied to an <see cref="ICertificateMaterialProvider"/> after config validation.</summary>
public sealed class CertificateMaterialRequest
{
    public CertificateConfig Certificate { get; init; } = null!;
    public IReadOnlyList<string> Domains { get; init; } = [];
    public bool AllowExternalCertificateFiles { get; init; }

    /// <summary>Host-owned secret dispatcher. Implementations must not log or format the returned value.</summary>
    public Func<SecretReference, CancellationToken, ValueTask<SecretResolution>> ResolveSecretAsync { get; init; }
        = static (_, _) => ValueTask.FromResult(SecretResolution.Fail(SecretResolutionFailure.ResolverNotConfigured));
}

/// <summary>Result of certificate-material construction. The caller owns a returned source.</summary>
public sealed class CertificateMaterialResult
{
    public ICertificateSource? Source { get; init; }
    public IReadOnlyList<HostDiagnostic> Diagnostics { get; init; } = [];
    public bool Succeeded => Source is not null && Diagnostics.Count == 0;

    public static CertificateMaterialResult Success(ICertificateSource source)
    {
        ArgumentNullException.ThrowIfNull(source);
        return new CertificateMaterialResult { Source = source };
    }

    public static CertificateMaterialResult Failure(IEnumerable<HostDiagnostic> diagnostics)
    {
        ArgumentNullException.ThrowIfNull(diagnostics);
        var copy = diagnostics.ToArray();
        if (copy.Length == 0) throw new ArgumentException("A failure requires at least one diagnostic.", nameof(diagnostics));
        return new CertificateMaterialResult { Diagnostics = copy };
    }

    public static CertificateMaterialResult Failure(string code, string path, string message)
        => Failure([new HostDiagnostic(code, path, message)]);
}

/// <summary>
/// Turns validated certificate configuration into a Cover certificate source. Implementations receive
/// a host-owned secret dispatcher and must return value-free diagnostics; log only code/path/message.
/// </summary>
public interface ICertificateMaterialProvider
{
    ValueTask<CertificateMaterialResult> CreateAsync(CertificateMaterialRequest request, CancellationToken cancellationToken = default);
}
