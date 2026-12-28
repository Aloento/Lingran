using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace TsubasaSharp.Acme;

public enum AcmeChallengeType
{
    Unknown,
    Http01,
    Dns01,
    TlsAlpn01,
}

public static class AcmeChallengeTypes
{
    public static string ToWire(this AcmeChallengeType type) => type switch
    {
        AcmeChallengeType.Http01 => "http-01",
        AcmeChallengeType.Dns01 => "dns-01",
        AcmeChallengeType.TlsAlpn01 => "tls-alpn-01",
        _ => throw new ArgumentOutOfRangeException(nameof(type), type, "Unknown ACME challenge type."),
    };

    public static bool TryParse(string? wire, out AcmeChallengeType type)
    {
        switch (wire?.ToLowerInvariant())
        {
            case "http-01":
                type = AcmeChallengeType.Http01;
                return true;
            case "dns-01":
                type = AcmeChallengeType.Dns01;
                return true;
            case "tls-alpn-01":
                type = AcmeChallengeType.TlsAlpn01;
                return true;
            default:
                type = AcmeChallengeType.Unknown;
                return false;
        }
    }
}

/// <summary>Normalization and validation of DNS identifiers used in ACME orders.</summary>
public static class AcmeDnsNames
{
    /// <summary>
    /// Returns a lowercase, punycode (IDN) host name. A single leading "*." wildcard is preserved.
    /// Trailing root dots are dropped. At least two labels, valid LDH labels and a total length of
    /// at most 253 characters are required.
    /// </summary>
    public static string Normalize(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("A DNS name is required.", nameof(name));
        }

        string trimmed = name.Trim();
        if (trimmed.EndsWith('.'))
        {
            trimmed = trimmed[..^1];
        }

        bool wildcard = false;
        if (trimmed.StartsWith("*.", StringComparison.Ordinal))
        {
            wildcard = true;
            trimmed = trimmed[2..];
        }

        if (trimmed.Length == 0 || trimmed.Contains('*') || trimmed.StartsWith('.') || trimmed.EndsWith('.') || trimmed.Contains("..", StringComparison.Ordinal))
        {
            throw new ArgumentException($"DNS name '{name}' is not a valid host name.", nameof(name));
        }

        string ascii;
        try
        {
            ascii = new IdnMapping().GetAscii(trimmed).ToLowerInvariant();
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException($"DNS name '{name}' is not a valid host name.", nameof(name), ex);
        }

        if (ascii.Length > 253)
        {
            throw new ArgumentException($"DNS name '{name}' exceeds 253 characters.", nameof(name));
        }

        string[] labels = ascii.Split('.');
        if (labels.Length < 2)
        {
            throw new ArgumentException($"DNS name '{name}' must contain at least two labels.", nameof(name));
        }

        foreach (string label in labels)
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-')
            {
                throw new ArgumentException($"DNS name '{name}' contains an invalid label.", nameof(name));
            }

            foreach (char c in label)
            {
                bool allowed = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
                if (!allowed)
                {
                    throw new ArgumentException($"DNS name '{name}' contains an invalid character.", nameof(name));
                }
            }
        }

        return wildcard ? "*." + ascii : ascii;
    }

    public static IReadOnlyList<string> NormalizeDistinct(IEnumerable<string> names)
    {
        ArgumentNullException.ThrowIfNull(names);
        List<string> result = [];
        HashSet<string> seen = new(StringComparer.Ordinal);
        foreach (string name in names)
        {
            string normalized = Normalize(name);
            if (seen.Add(normalized))
            {
                result.Add(normalized);
            }
        }

        if (result.Count == 0)
        {
            throw new ArgumentException("At least one DNS identifier is required.", nameof(names));
        }

        return result;
    }

    public static bool IsWildcard(string normalizedName) => normalizedName.StartsWith("*.", StringComparison.Ordinal);

    public static string BaseDomain(string normalizedName) => IsWildcard(normalizedName) ? normalizedName[2..] : normalizedName;

    /// <summary>
    /// RFC 6125-style single-label matching for a certificate identifier against a requested name.
    /// A wildcard identifier covers exactly one left-most label below its base name, never the apex
    /// and never a multi-label descendant. Wildcard-to-wildcard matches only identical names.
    /// </summary>
    public static bool Covers(string certificateIdentifier, string requestedName)
    {
        string certificate = Normalize(certificateIdentifier);
        string requested = Normalize(requestedName);
        if (string.Equals(certificate, requested, StringComparison.Ordinal))
        {
            return true;
        }

        if (!IsWildcard(certificate) || IsWildcard(requested))
        {
            return false;
        }

        string baseDomain = BaseDomain(certificate);
        if (requested.Length <= baseDomain.Length + 1 || !requested.EndsWith("." + baseDomain, StringComparison.Ordinal))
        {
            return false;
        }

        return !requested[..^(baseDomain.Length + 1)].Contains('.', StringComparison.Ordinal);
    }

    /// <summary>True when any identifier in the certificate's domain set covers the requested name.</summary>
    public static bool CertificateCovers(IEnumerable<string> certificateDomains, string requestedName)
    {
        ArgumentNullException.ThrowIfNull(certificateDomains);
        string requested = Normalize(requestedName);
        foreach (string domain in certificateDomains)
        {
            if (Covers(domain, requested))
            {
                return true;
            }
        }

        return false;
    }
}

public static class AcmeKeyAuthorization
{
    public static string Create(AcmeAccountKey accountKey, string token)
    {
        ArgumentNullException.ThrowIfNull(accountKey);
        if (!Base64Url.IsValid(token) || token.Length > 256)
        {
            throw new ArgumentException("The ACME challenge token is not a valid base64url value.", nameof(token));
        }

        return token + "." + accountKey.Thumbprint;
    }

    public static string CreateTxtValue(string keyAuthorization)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyAuthorization);
        return Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(keyAuthorization)));
    }
}

/// <summary>DNS-01 TXT record (RFC 8555 section 8.4). The record name has no trailing dot.</summary>
public sealed record Dns01ChallengeRecord(string RecordName, string RecordValue)
{
    public static Dns01ChallengeRecord Create(string baseDomain, string keyAuthorization)
    {
        string normalized = AcmeDnsNames.Normalize(baseDomain);
        string apex = AcmeDnsNames.BaseDomain(normalized);
        return new Dns01ChallengeRecord("_acme-challenge." + apex, AcmeKeyAuthorization.CreateTxtValue(keyAuthorization));
    }
}

/// <summary>HTTP-01 well-known resource (RFC 8555 section 8.3). Serve the exact body at the exact path.</summary>
public sealed record Http01ChallengeResponse(string Path, string Body, string ContentType)
{
    public const string WellKnownPrefix = "/.well-known/acme-challenge/";

    public static Http01ChallengeResponse Create(string token, string keyAuthorization)
    {
        if (!Base64Url.IsValid(token) || token.Length > 256)
        {
            throw new ArgumentException("The ACME challenge token is not a valid base64url value.", nameof(token));
        }

        return new Http01ChallengeResponse(WellKnownPrefix + token, keyAuthorization, "text/plain; charset=utf-8");
    }
}

/// <summary>
/// TLS-ALPN-01 artifact model (RFC 8737): a self-signed validation certificate carrying the
/// critical acmeIdentifier extension. Real listener integration is deliberately out of scope here.
/// </summary>
public static class AcmeTlsAlpn01
{
    public const string AlpnProtocol = "acme-tls/1";
    public const string ValidationExtensionOid = "1.3.6.1.5.5.7.1.31";

    /// <summary>SHA-256(keyAuthorization) wrapped as DER OCTET STRING (04 20 || hash).</summary>
    public static byte[] EncodeValidationExtensionValue(string keyAuthorization)
    {
        byte[] digest = SHA256.HashData(Encoding.ASCII.GetBytes(keyAuthorization));
        byte[] value = new byte[2 + digest.Length];
        value[0] = 0x04;
        value[1] = 0x20;
        digest.CopyTo(value, 2);
        return value;
    }

    /// <summary>
    /// Builds an ephemeral self-signed P-256 certificate with a dNSName SAN and the critical
    /// acmeIdentifier extension. The caller owns the returned certificate (including its key).
    /// </summary>
    public static X509Certificate2 CreateValidationCertificate(string domain, string keyAuthorization)
    {
        string normalized = AcmeDnsNames.Normalize(domain);
        if (AcmeDnsNames.IsWildcard(normalized))
        {
            throw new ArgumentException("TLS-ALPN-01 cannot validate a wildcard identifier.", nameof(domain));
        }

        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            CertificateRequest request = new("CN=" + normalized, key, HashAlgorithmName.SHA256);
            SubjectAlternativeNameBuilder san = new();
            san.AddDnsName(normalized);
            request.CertificateExtensions.Add(san.Build());
            request.CertificateExtensions.Add(new X509Extension(ValidationExtensionOid, EncodeValidationExtensionValue(keyAuthorization), critical: true));
            DateTimeOffset now = DateTimeOffset.UtcNow;
            X509Certificate2 certificate = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(1));
            try
            {
                return TlsServerCertificateFactory.MakeServerCredential(certificate);
            }
            catch
            {
                certificate.Dispose();
                throw;
            }
        }
        finally
        {
            key.Dispose();
        }
    }
}
