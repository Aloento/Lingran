namespace TsubasaSharp.V1.Cover.Certificates;

/// <summary>Certificate selection and validation policy for a cover server.</summary>
public sealed class CoverCertificateOptions
{
    /// <summary>Certificate supply. When null, startup fails: there is no implicit self-signed fallback.</summary>
    public ICertificateSource? Source { get; init; }

    /// <summary>Published DNS names or IP addresses that the leaf certificate must cover via subject alternative names.</summary>
    public IReadOnlyList<string> Domains { get; init; } = [];

    /// <summary>
    /// Explicit acknowledgment required before a self-signed certificate is served. It can never be
    /// inferred from a source or enabled by default; see <see cref="CertificateStatus.HighRiskSelfSignedInUse"/> and
    /// <see cref="CertificateStatus.AntiDetectionEligible"/> for the persistent risk flags.
    /// </summary>
    public bool ExplicitlyAllowSelfSigned { get; init; }

    /// <summary>Emit an expiry warning when the remaining lifetime is at most this value.</summary>
    public TimeSpan ExpiryWarningWindow { get; init; } = TimeSpan.FromDays(14);

    /// <summary>Tolerance for certificates that become valid slightly in the future due to clock skew.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);
}
