using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Lingran.FastTcp.Appearance;

/// <summary>
/// Strict client-side server certificate validation for the built-in bootstrap HTTPS handler when caller-supplied
/// trust roots are configured. The operating-system trust store is replaced by the explicit roots; host name
/// (DNS or IP SAN), validity time, serverAuth EKU and the TLS chain are all required to pass.
/// </summary>
internal sealed class FastTcpBootstrapCertificateValidator
{
    internal const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    private readonly X509Certificate2[] _roots;
    private readonly string _expectedHost;
    private readonly TimeProvider _timeProvider;

    internal FastTcpBootstrapCertificateValidator(IReadOnlyList<X509Certificate2> roots, string expectedHost, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(roots);
        if (roots.Count == 0) throw new ArgumentException("At least one explicit trust root is required.", nameof(roots));
        foreach (X509Certificate2? root in roots)
        {
            if (root is null) throw new ArgumentException("TrustRoots must not contain null entries.", nameof(roots));
        }
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedHost);
        _roots = roots.ToArray();
        _expectedHost = expectedHost;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    internal string ExpectedHost => _expectedHost;

    internal bool Validate(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
        => ValidateDetailed(certificate, chain, errors);

    internal bool ValidateDetailed(X509Certificate? certificate, X509Chain? presentedChain, SslPolicyErrors errors = SslPolicyErrors.None)
    {
        if (certificate is not X509Certificate2 leaf) return false;
        if ((errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0) return false;
        if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0 || !leaf.MatchesHostname(_expectedHost)) return false;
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
            if (presentedChain is not null)
            {
                foreach (X509ChainElement element in presentedChain.ChainElements)
                {
                    if (!ReferenceEquals(element.Certificate, leaf)
                        && !element.Certificate.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span))
                    {
                        customChain.ChainPolicy.ExtraStore.Add(element.Certificate);
                    }
                }
            }
            return customChain.Build(leaf);
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    internal static bool HasServerAuthUsage(X509Certificate2 leaf)
    {
        foreach (X509Extension extension in leaf.Extensions)
        {
            if (!string.Equals(extension.Oid?.Value, "2.5.29.37", StringComparison.Ordinal))
                continue;
            X509EnhancedKeyUsageExtension enhanced = extension as X509EnhancedKeyUsageExtension
                ?? new X509EnhancedKeyUsageExtension(new AsnEncodedData(extension.Oid, extension.RawData), extension.Critical);
            foreach (Oid usage in enhanced.EnhancedKeyUsages)
            {
                if (string.Equals(usage.Value, ServerAuthOid, StringComparison.Ordinal))
                    return true;
            }
            // An explicit EKU extension that omits serverAuth is rejected.
            return false;
        }
        // RFC 5280: an absent EKU does not restrict usage; the chain ApplicationPolicy still requires serverAuth.
        return true;
    }
}
