using System.Collections.Immutable;

namespace TsubasaSharp.V1.Config;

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
/// ACME certificate issuance. Only a handle to an account configuration is
/// stored; credentials, account keys and contact data stay outside this document.
/// </summary>
public sealed record AcmeCertificateConfig : CertificateConfig
{
    public override CertificateKind Kind => CertificateKind.Acme;

    public required SecretReference Account { get; init; }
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

    /// <summary>Log-safe representation; secret-bearing fields are masked.</summary>
    public override string ToString() => ConfigRedactedText.ForServer(this);

    public bool Equals(ServerConfig? other) =>
        other is not null
        && Version == other.Version
        && ConfigModelEquality.SequenceEqual(Domains, other.Domains)
        && ConfigModelEquality.SequenceEqual(Listeners, other.Listeners)
        && Equals(Certificate, other.Certificate)
        && Equals(Cover, other.Cover);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Version);
        hash.Add(ConfigModelEquality.SequenceHash(Domains));
        hash.Add(ConfigModelEquality.SequenceHash(Listeners));
        hash.Add(Certificate);
        hash.Add(Cover);
        return hash.ToHashCode();
    }
}
