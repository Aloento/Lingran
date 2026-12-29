using System.Collections.Immutable;

namespace TsubasaSharp.Config;

/// <summary>The source of the server TLS certificate.</summary>
public enum CertificateKind
{
    ManualPem,
    ManualPfx,
    SelfSigned,
    Acme,
}

/// <summary>What the plain HTTP cover endpoint serves.</summary>
public enum CoverMode
{
    Welcome,
    Static,
    Mirror,
}

/// <summary>A TLS certificate source. Sources never embed private key material.</summary>
public abstract record CertificateConfig
{
    public abstract CertificateKind Kind { get; }
}

/// <summary>
/// A certificate and private key pair referenced outside the configuration
/// document. The optional password is itself a secret reference.
/// </summary>
public sealed record ManualPemCertificateConfig : CertificateConfig
{
    public override CertificateKind Kind => CertificateKind.ManualPem;

    public required ExternalReference Certificate { get; init; }

    public required ExternalReference PrivateKey { get; init; }

    public SecretReference? PrivateKeyPassword { get; init; }
}

/// <summary>A PKCS#12/PFX archive referenced outside the configuration document.</summary>
public sealed record ManualPfxCertificateConfig : CertificateConfig
{
    public override CertificateKind Kind => CertificateKind.ManualPfx;

    public required ExternalReference File { get; init; }

    public SecretReference? Password { get; init; }
}

/// <summary>
/// A placeholder self-signed certificate. <see cref="AcknowledgeRisk"/> must be
/// true, making the choice explicit; the host shows a continuing warning.
/// </summary>
public sealed record SelfSignedCertificateConfig : CertificateConfig
{
    public override CertificateKind Kind => CertificateKind.SelfSigned;

    public bool AcknowledgeRisk { get; init; }
}

/// <summary>
/// ACME v2 certificate lifecycle. The account private key is an external secret
/// reference; this document carries only public configuration and the explicit
/// consent flags. Directory URL, contact and state path are never inferred.
/// </summary>
public sealed record AcmeCertificateConfig : CertificateConfig
{
    public override CertificateKind Kind => CertificateKind.Acme;

    /// <summary>Secret reference to the ES256 account private key (PKCS#8 PEM or base64).</summary>
    public required SecretReference Account { get; init; }

    public required string DirectoryUrl { get; init; }

    public string? ContactEmail { get; init; }

    public bool TermsOfServiceAgreed { get; init; }

    /// <summary>Explicitly permits this host to contact the configured CA and request certificates.</summary>
    public bool AllowIssuance { get; init; }

    /// <summary>Absolute path to a host-private directory for pending-order and certificate state.</summary>
    public required string StateDirectory { get; init; }

    public required AcmeChallengeConfig Challenges { get; init; }

    public required AcmeRenewalConfig Renewal { get; init; }
}

/// <summary>ACME challenge listeners and DNS provider. At least one section is required.</summary>
public sealed record AcmeChallengeConfig
{
    public AcmeHttp01ChallengeConfig? Http01 { get; init; }

    public AcmeTlsAlpn01ChallengeConfig? TlsAlpn01 { get; init; }

    public AcmeDns01ChallengeConfig? Dns01 { get; init; }
}

public sealed record AcmeHttp01ChallengeConfig
{
    public required string Bind { get; init; }

    public int Port { get; init; }
}

public sealed record AcmeTlsAlpn01ChallengeConfig
{
    public required string Bind { get; init; }

    public int Port { get; init; }
}

public enum AcmeDnsProviderKind
{
    Manual,
    Cloudflare,
}

public sealed record AcmeDns01ChallengeConfig
{
    public AcmeDnsProviderKind Provider { get; init; }

    /// <summary>Credential secret for provider-backed DNS. Required for Cloudflare; forbidden for Manual.</summary>
    public SecretReference? Credential { get; init; }
}

public sealed record AcmeRenewalConfig
{
    /// <summary>Seconds between renewal checks (1–86400).</summary>
    public int CheckIntervalSeconds { get; init; }

    /// <summary>Begin renewal when this fraction of the certificate lifetime remains. Default one third.</summary>
    public double RenewBeforeFraction { get; init; } = 1.0 / 3.0;
}

/// <summary>
/// A reference to external data: exactly one of an absolute file system
/// <see cref="Path"/> or a <see cref="Secret"/> handle. The target is never read
/// or resolved by this library.
/// </summary>
public sealed record ExternalReference
{
    public string? Path { get; init; }

    public SecretReference? Secret { get; init; }
}

/// <summary>The HTTP listener's high-level cover page settings.</summary>
public sealed record CoverConfig
{
    public CoverMode Mode { get; init; }

    public WelcomeCoverConfig? Welcome { get; init; }

    public StaticCoverConfig? Static { get; init; }

    public MirrorCoverConfig? Mirror { get; init; }
}

/// <summary>Optional static text shown by a welcome cover page.</summary>
public sealed record WelcomeCoverConfig
{
    public string? BrandName { get; init; }

    public string? Tagline { get; init; }

    public string? Description { get; init; }

    public string? ContactEmail { get; init; }

    public string? Language { get; init; }
}

/// <summary>A local directory whose static files form the cover page.</summary>
public sealed record StaticCoverConfig
{
    public required string RootDirectory { get; init; }
}

/// <summary>An HTTPS upstream used to mirror a cover page.</summary>
public sealed record MirrorCoverConfig
{
    public required string UpstreamUrl { get; init; }
}

/// <summary>
/// One TCP listener address. <see cref="Bind"/> is an IP literal. Ports are
/// project-wide product defaults only; every valid TCP port is accepted.
/// </summary>
public sealed record ListenerConfig
{
    public required string Id { get; init; }

    public required string Bind { get; init; }

    public int Port { get; init; }
}

/// <summary>
/// The server document (schema version 1). Separate from <see cref="ClientConfig"/>.
/// Contains only high-level fields; data-plane tuning, protocol internals and
/// authentication service storage are owned by other modules.
/// </summary>
public sealed record ServerConfig
{
    public int Version { get; init; } = ConfigDefaults.SchemaVersion;

    public ImmutableArray<string> Domains { get; init; } = [];

    public ImmutableArray<ListenerConfig> Listeners { get; init; } = [];

    public required CertificateConfig Certificate { get; init; }

    public required CoverConfig Cover { get; init; }

    /// <summary>
    /// Opt-in authenticated TS1 HTTP application lane and TCP exit allowlist. When null,
    /// the server is cover-only. When present, the host requires a real token store and
    /// an explicitly configured destination allowlist.
    /// </summary>
    public ServerHttpLaneConfig? HttpLane { get; init; }

    /// <summary>
    /// Opt-in QUIC-STREAM/1 TCP exit listener beside the cover host. When null, no thin QUIC
    /// listener is started. When present, the listener requires its own bind endpoint, real
    /// bearer token store and explicit TCP destination allowlist.
    /// </summary>
    public ServerQuicStreamConfig? QuicStream { get; init; }

    /// <summary>Log-safe representation; secret-bearing fields are masked.</summary>
    public override string ToString() => ConfigRedactedText.ForServer(this);

    public bool Equals(ServerConfig? other) =>
        other is not null
        && Version == other.Version
        && ConfigModelEquality.SequenceEqual(Domains, other.Domains)
        && ConfigModelEquality.SequenceEqual(Listeners, other.Listeners)
        && Equals(Certificate, other.Certificate)
        && Equals(Cover, other.Cover)
        && Equals(HttpLane, other.HttpLane)
        && Equals(QuicStream, other.QuicStream);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Version);
        hash.Add(ConfigModelEquality.SequenceHash(Domains));
        hash.Add(ConfigModelEquality.SequenceHash(Listeners));
        hash.Add(Certificate);
        hash.Add(Cover);
        hash.Add(HttpLane);
        hash.Add(QuicStream);
        return hash.ToHashCode();
    }
}
