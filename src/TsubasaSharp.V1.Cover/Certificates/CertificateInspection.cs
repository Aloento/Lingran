using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.Cover.Certificates;

internal static class CertificateInspection
{
    private const string SubjectAlternativeNameOid = "2.5.29.17";

    public static DateTimeOffset AsUtc(DateTime value)
    {
        var utc = value.Kind == DateTimeKind.Utc ? value : value.ToUniversalTime();
        return new DateTimeOffset(DateTime.SpecifyKind(utc, DateTimeKind.Utc), TimeSpan.Zero);
    }

    public static bool RawEquals(X509Certificate2 left, X509Certificate2 right)
        => left.RawDataMemory.Span.SequenceEqual(right.RawDataMemory.Span);

    public static bool IsSelfIssued(X509Certificate2 certificate)
        => certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);

    public static IReadOnlyList<string> GetDnsNames(X509Certificate2 certificate)
    {
        var names = new List<string>();
        foreach (var extension in certificate.Extensions)
        {
            if (!string.Equals(extension.Oid?.Value, SubjectAlternativeNameOid, StringComparison.Ordinal)) continue;
            try
            {
                var san = new X509SubjectAlternativeNameExtension(extension.RawData, extension.Critical);
                names.AddRange(san.EnumerateDnsNames());
            }
            catch (CryptographicException)
            {
                // A malformed SAN cannot cover any name.
            }
        }
        return names;
    }

    public static IReadOnlyList<IPAddress> GetIpAddresses(X509Certificate2 certificate)
    {
        var addresses = new List<IPAddress>();
        foreach (var extension in certificate.Extensions)
        {
            if (!string.Equals(extension.Oid?.Value, SubjectAlternativeNameOid, StringComparison.Ordinal)) continue;
            try
            {
                var san = new X509SubjectAlternativeNameExtension(extension.RawData, extension.Critical);
                addresses.AddRange(san.EnumerateIPAddresses());
            }
            catch (CryptographicException)
            {
                // A malformed SAN cannot cover any name.
            }
        }
        return addresses;
    }

    public static string NormalizeHost(string host) => host.Trim().TrimEnd('.').ToLowerInvariant();

    public static bool MatchesDnsPattern(string pattern, string host)
    {
        pattern = NormalizeHost(pattern);
        host = NormalizeHost(host);
        if (pattern.Length == 0 || host.Length == 0) return false;
        if (string.Equals(pattern, host, StringComparison.Ordinal)) return true;
        if (!pattern.StartsWith("*.", StringComparison.Ordinal)) return false;
        var suffix = pattern[2..];
        if (suffix.Length == 0 || suffix.Contains('*')) return false;
        var requiredSuffix = "." + suffix;
        if (!host.EndsWith(requiredSuffix, StringComparison.Ordinal)) return false;
        var label = host[..^requiredSuffix.Length];
        return label.Length > 0 && !label.Contains('.');
    }

    public static IReadOnlyList<string> FindUncoveredDomains(X509Certificate2 certificate, IReadOnlyList<string> domains)
    {
        var dnsNames = GetDnsNames(certificate);
        var ipAddresses = GetIpAddresses(certificate);
        var missing = new List<string>();
        foreach (var rawDomain in domains)
        {
            var domain = NormalizeHost(rawDomain);
            if (domain.Length == 0) { missing.Add(rawDomain); continue; }
            bool covered;
            if (IPAddress.TryParse(domain, out var ip))
            {
                covered = ipAddresses.Any(address => address.Equals(ip) || (ip.IsIPv4MappedToIPv6 && address.Equals(ip.MapToIPv4())));
            }
            else
            {
                covered = dnsNames.Any(pattern => MatchesDnsPattern(pattern, domain));
            }
            if (!covered) missing.Add(rawDomain);
        }
        return missing;
    }

    /// <summary>Checks that <paramref name="certificate"/> was issued by <paramref name="issuer"/> (signature and issuance constraints).</summary>
    public static bool IsIssuedBy(X509Certificate2 certificate, X509Certificate2 issuer)
    {
        if (RawEquals(certificate, issuer)) return IsSelfIssued(certificate);
        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(issuer);
            chain.ChainPolicy.ExtraStore.Add(certificate);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            // Validity windows are enforced separately by CertificateManager (including clock skew);
            // this check is about issuer signature and chain structure only.
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority | X509VerificationFlags.IgnoreNotTimeValid;
            if (!chain.Build(certificate)) return false;
            var elements = chain.ChainElements;
            return elements.Count == 2
                && RawEquals(elements[0].Certificate, certificate)
                && RawEquals(elements[1].Certificate, issuer);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public static bool ValidateChainOrder(X509Certificate2 leaf, IReadOnlyList<X509Certificate2> chain, out string? error)
    {
        error = null;
        // An empty chain is valid input: the leaf may be self-signed or issued directly by a root
        // that is not sent over TLS (roots live in trust stores). Trust classification and system
        // chain building decide whether such a leaf is accepted as publicly trusted or warned as
        // untrusted. Any supplied chain entries must still form the exact leaf-to-root order.
        if (chain.Count == 0) return true;
        X509Certificate2 issuer = leaf;
        for (var index = 0; index < chain.Count; index++)
        {
            var candidate = chain[index];
            if (!IsIssuedBy(issuer, candidate))
            {
                error = "The supplied certificate chain is not ordered from leaf to root, or an issuer certificate is missing.";
                return false;
            }
            if (index < chain.Count - 1 && IsSelfIssued(candidate))
            {
                error = "The supplied certificate chain contains a root certificate before the end of the chain.";
                return false;
            }
            issuer = candidate;
        }
        return true;
    }

    public static bool IsTrustedBySystem(X509Certificate2 leaf, IReadOnlyList<X509Certificate2> chain)
    {
        try
        {
            using var engine = new X509Chain();
            engine.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            engine.ChainPolicy.DisableCertificateDownloads = true;
            engine.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            foreach (var certificate in chain) engine.ChainPolicy.ExtraStore.Add(certificate);
            return engine.Build(leaf);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
