namespace TsubasaSharp.V1.Cover.Certificates;

public enum CertificateTrustLevel
{
    SelfSigned,
    UntrustedChain,
    PubliclyTrusted,
}

public enum CertificateWarningCode
{
    SelfSignedInUse,
    UntrustedChain,
    ExpiringSoon,
    ReloadFailed,
}

/// <summary>Persistent, local-only risk or health information about the certificate currently in use.</summary>
public sealed record CertificateWarning(CertificateWarningCode Code, string Message);

/// <summary>
/// Snapshot of certificate health. UIs, <c>--check</c>-style preflight and log writers should render
/// <see cref="Warnings"/> and <see cref="LastReloadError"/> on every status refresh; they stay populated
/// for as long as the condition exists. A self-signed certificate never becomes anti-detection eligible.
/// </summary>
public sealed record CertificateStatus
{
    public bool HasActiveCertificate { get; init; }
    public DateTimeOffset? LoadedAt { get; init; }
    public DateTimeOffset? NotBefore { get; init; }
    public DateTimeOffset? NotAfter { get; init; }
    public string? Subject { get; init; }
    public string? Sha256Fingerprint { get; init; }
    public string SourceName { get; init; } = string.Empty;
    public CertificateSourceKind SourceKind { get; init; }
    public CertificateTrustLevel? TrustLevel { get; init; }
    public bool AntiDetectionEligible { get; init; }
    public bool HighRiskSelfSignedInUse { get; init; }
    public IReadOnlyList<CertificateWarning> Warnings { get; init; } = [];
    public string? LastReloadError { get; init; }
    public DateTimeOffset? LastReloadAttemptAt { get; init; }
    public int ConsecutiveReloadFailures { get; init; }
}
