using System.Net.Security;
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
        // Present intermediates (not the root) with the leaf so clients can build the chain.
        // The handshake layer prefers this context over the bare leaf certificate.
        try
        {
            var intermediates = new X509Certificate2Collection();
            for (var index = 0; index < chain.Length; index++)
            {
                if (index == chain.Length - 1 && CertificateInspection.IsSelfIssued(chain[index])) continue;
                intermediates.Add(chain[index]);
            }
            ServerCertificateContext = SslStreamCertificateContext.Create(certificate, intermediates, offline: true);
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException or NotSupportedException)
        {
            ServerCertificateContext = null;
        }
    }

    /// <summary>Leaf certificate with private key, in a form usable by Kestrel on this platform.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>Intermediate (and optionally root) certificates supplied with the leaf.</summary>
    public IReadOnlyList<X509Certificate2> Chain { get; }

    /// <summary>Handshake context carrying the leaf and its intermediates; null when the platform could not build one.</summary>
    public SslStreamCertificateContext? ServerCertificateContext { get; }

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
