using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.Cover.Certificates;

/// <summary>Immutable, owned view of an accepted certificate and its chain.</summary>
public sealed class CertificateSnapshot : IDisposable
{
    private readonly X509Certificate2[] _owned;
    private int _disposed;

    internal CertificateSnapshot(
        X509Certificate2 certificate,
        X509Certificate2[] chain,
        string sourceName,
        CertificateSourceKind sourceKind,
        CertificateTrustLevel trustLevel,
        IReadOnlyList<string> coveredDomains,
        DateTimeOffset loadedAt)
    {
        Certificate = certificate;
        Chain = Array.AsReadOnly(chain);
        _owned = [certificate, .. chain];
        SourceName = sourceName;
        SourceKind = sourceKind;
        TrustLevel = trustLevel;
        CoveredDomains = coveredDomains;
        LoadedAt = loadedAt;
        Subject = certificate.Subject;
        NotBefore = new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        NotAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        Sha256Fingerprint = Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));
    }

    /// <summary>Leaf certificate with private key, in a form usable by Kestrel on this platform.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>Intermediate (and optionally root) certificates supplied with the leaf.</summary>
    public IReadOnlyList<X509Certificate2> Chain { get; }

    public string SourceName { get; }
    public CertificateSourceKind SourceKind { get; }
    public CertificateTrustLevel TrustLevel { get; }
    public IReadOnlyList<string> CoveredDomains { get; }
    public DateTimeOffset LoadedAt { get; }
    public string Subject { get; }
    public DateTimeOffset NotBefore { get; }
    public DateTimeOffset NotAfter { get; }
    public string Sha256Fingerprint { get; }

    public bool IsSelfSigned => TrustLevel == CertificateTrustLevel.SelfSigned;
    public bool IsPubliclyTrusted => TrustLevel == CertificateTrustLevel.PubliclyTrusted;

    /// <summary>Only a currently valid, operating-system-trusted chain is eligible; self-signed and private-CA chains are not.</summary>
    public bool AntiDetectionEligible => IsPubliclyTrusted;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        foreach (var certificate in _owned) certificate.Dispose();
    }
}
