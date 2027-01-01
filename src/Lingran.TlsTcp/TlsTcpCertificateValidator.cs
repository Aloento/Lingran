using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Lingran.TlsTcp;

/// <summary>Strict client-side server certificate validation against explicit roots, host name and serverAuth EKU.</summary>
internal sealed class TlsTcpCertificateValidator
{
    internal const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    private readonly X509Certificate2[] _roots;
    private readonly string _expectedHost;
    private readonly TimeProvider _timeProvider;

    internal TlsTcpCertificateValidator(IReadOnlyList<X509Certificate2> roots, string expectedHost, TimeProvider timeProvider)
    {
        _roots = roots.ToArray();
        _expectedHost = expectedHost;
        _timeProvider = timeProvider;
    }

    internal bool Validate(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        if ((errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0) return false;
        if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) return false;
        if (certificate is not X509Certificate2 leaf) return false;
        List<X509Certificate2>? intermediates = null;
        if (chain is not null)
        {
            foreach (X509ChainElement element in chain.ChainElements)
            {
                if (!ReferenceEquals(element.Certificate, leaf)
                    && !element.Certificate.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span))
                {
                    (intermediates ??= []).Add(element.Certificate);
                }
            }
        }
        return Validate(leaf, intermediates);
    }

    /// <summary>
    /// Validates a peer leaf and optional intermediates that were extracted by a native TLS backend. The same
    /// rules as the SslStream callback apply: explicit roots only, exact host, serverAuth EKU and supplied time.
    /// </summary>
    internal bool Validate(X509Certificate2? leaf, IReadOnlyList<X509Certificate2>? intermediates)
    {
        if (leaf is null) return false;
        if (!leaf.MatchesHostname(_expectedHost)) return false;
        if (!HasServerAuthUsage(leaf)) return false;
        try
        {
            using var customChain = new X509Chain();
            customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            customChain.ChainPolicy.VerificationTime = _timeProvider.GetUtcNow().UtcDateTime;
            customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            customChain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            customChain.ChainPolicy.DisableCertificateDownloads = true;
            customChain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthOid));
            foreach (X509Certificate2 root in _roots)
            {
                customChain.ChainPolicy.CustomTrustStore.Add(root);
                customChain.ChainPolicy.ExtraStore.Add(root);
            }
            if (intermediates is not null)
            {
                foreach (X509Certificate2 certificate in intermediates)
                    customChain.ChainPolicy.ExtraStore.Add(certificate);
            }
            return customChain.Build(leaf);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    internal static bool HasServerAuthUsage(X509Certificate2 leaf)
    {
        foreach (X509Extension extension in leaf.Extensions)
        {
            if (!string.Equals(extension.Oid?.Value, "2.5.29." + "37", StringComparison.Ordinal))
                continue;
            X509EnhancedKeyUsageExtension enhanced = extension as X509EnhancedKeyUsageExtension
                ?? new X509EnhancedKeyUsageExtension(new AsnEncodedData(extension.Oid, extension.RawData), extension.Critical);
            foreach (Oid usage in enhanced.EnhancedKeyUsages)
            {
                if (string.Equals(usage.Value, ServerAuthOid, StringComparison.Ordinal))
                    return true;
            }
            return false;
        }
        return true;
    }
}
