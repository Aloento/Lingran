using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Lingran.StreamCore.Security;

/// <summary>Strict client-side server certificate validation against explicit roots, host name and serverAuth EKU.</summary>
internal sealed class ServerCertificateValidator
{
    private readonly X509Certificate2[] _roots;
    private readonly string _expectedHost;
    private readonly TimeProvider _timeProvider;
    private StreamCoreTlsFailureKind? _failure;

    internal ServerCertificateValidator(IReadOnlyList<X509Certificate2> roots, string expectedHost, TimeProvider timeProvider)
    {
        _roots = roots.ToArray();
        _expectedHost = expectedHost;
        _timeProvider = timeProvider;
    }

    internal StreamCoreTlsFailureKind? Failure => _failure;

    /// <summary>Builds the chain policy handed to SslStream for the platform chain step; system roots are replaced.</summary>
    internal X509ChainPolicy CreateChainPolicy()
    {
        X509ChainPolicy policy = NewPolicy();
        foreach (X509Certificate2 root in _roots)
        {
            policy.CustomTrustStore.Add(root);
            policy.ExtraStore.Add(root);
        }
        return policy;
    }

    /// <summary>SslStream callback. Returns true only when host, explicit-root chain and serverAuth usage all pass.</summary>
    internal bool Validate(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        StreamCoreTlsFailureKind? failure = ValidateDetailed(certificate, chain, errors);
        _failure = failure;
        return failure is null;
    }

    /// <summary>Exposed to tests for backend-independent trust checks.</summary>
    internal StreamCoreTlsFailureKind? ValidateDetailed(
        X509Certificate? certificate,
        X509Chain? presentedChain,
        SslPolicyErrors errors = SslPolicyErrors.None)
    {
        if (certificate is not X509Certificate2 leaf)
            return StreamCoreTlsFailureKind.CertificateInvalid;
        if ((errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
            return StreamCoreTlsFailureKind.CertificateInvalid;

        if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0 || !leaf.MatchesHostname(_expectedHost))
            return StreamCoreTlsFailureKind.HostnameMismatch;

        if (!HasServerAuthUsage(leaf))
            return StreamCoreTlsFailureKind.CertificateInvalid;

        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.VerificationTime = _timeProvider.GetUtcNow().UtcDateTime;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid(StreamCoreTlsProtocol.ServerAuthOid));
            foreach (X509Certificate2 root in _roots)
            {
                chain.ChainPolicy.CustomTrustStore.Add(root);
                chain.ChainPolicy.ExtraStore.Add(root);
            }
            if (presentedChain is not null)
            {
                foreach (X509ChainElement element in presentedChain.ChainElements)
                {
                    if (!ReferenceEquals(element.Certificate, leaf)
                        && !element.Certificate.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span))
                    {
                        chain.ChainPolicy.ExtraStore.Add(element.Certificate);
                    }
                }
            }
            if (chain.Build(leaf))
                return null;

            bool sawStatus = false;
            bool onlyTrustFailure = true;
            foreach (X509ChainStatus status in chain.ChainStatus)
            {
                sawStatus = true;
                if (status.Status is X509ChainStatusFlags.UntrustedRoot or X509ChainStatusFlags.PartialChain)
                    continue;
                onlyTrustFailure = false;
                break;
            }
            if (!sawStatus)
                return StreamCoreTlsFailureKind.CertificateInvalid;
            return onlyTrustFailure
                ? StreamCoreTlsFailureKind.CertificateUntrusted
                : StreamCoreTlsFailureKind.CertificateInvalid;
        }
        catch (CryptographicException)
        {
            return StreamCoreTlsFailureKind.CertificateInvalid;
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
                if (string.Equals(usage.Value, StreamCoreTlsProtocol.ServerAuthOid, StringComparison.Ordinal))
                    return true;
            }
            // An explicit EKU extension that omits serverAuth is rejected.
            return false;
        }
        // RFC 5280: an absent EKU extension does not restrict usage; chainPolicy.ApplicationPolicy still requires serverAuth.
        return true;
    }

    private X509ChainPolicy NewPolicy()
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            VerificationTime = _timeProvider.GetUtcNow().UtcDateTime,
            RevocationMode = X509RevocationMode.NoCheck,
            VerificationFlags = X509VerificationFlags.NoFlag,
            DisableCertificateDownloads = true,
        };
        policy.ApplicationPolicy.Add(new Oid(StreamCoreTlsProtocol.ServerAuthOid));
        return policy;
    }
}