using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;

namespace Lingran.TlsPortable;

/// <summary>
/// Strict client-side validation of the server certificate chain. Only the explicit trust roots are
/// trusted (system trust anchors are never consulted); host name, validity, serverAuth EKU and the
/// TLS 1.3 digitalSignature key usage are all required.
/// </summary>
internal sealed class ServerCertificateValidator
{
    private const string EnhancedKeyUsageOid = "2.5.29." + "37";
    private const string KeyUsageOid = "2.5.29." + "15";

    private readonly string _targetHost;
    private readonly X509Certificate2[] _trustRoots;
    private readonly TimeProvider _timeProvider;

    public ServerCertificateValidator(string targetHost, IReadOnlyList<X509Certificate2> trustRoots, TimeProvider timeProvider)
    {
        _targetHost = targetHost;
        _trustRoots = trustRoots.ToArray();
        _timeProvider = timeProvider;
    }

    public void Validate(Certificate? peerCertificate)
    {
        if (peerCertificate is null || peerCertificate.IsEmpty)
            throw Failure(PortableTls13FailureKind.CertificateInvalid, "The server did not present a TLS certificate chain.");

        TlsCertificate[] chainCertificates = peerCertificate.GetCertificateList();
        if (chainCertificates is null || chainCertificates.Length == 0)
            throw Failure(PortableTls13FailureKind.CertificateInvalid, "The server did not present a TLS certificate chain.");

        var parsed = new List<X509Certificate2>(chainCertificates.Length);
        try
        {
            foreach (TlsCertificate certificate in chainCertificates)
            {
                byte[] encoded = certificate.GetEncoded();
                parsed.Add(X509CertificateLoader.LoadCertificate(encoded));
            }

            X509Certificate2 leaf = parsed[0];
            DateTimeOffset now = _timeProvider.GetUtcNow();
            ValidateValidity(leaf, now.UtcDateTime);
            ValidateExtensions(leaf);
            ValidateHostname(leaf);
            ValidateChain(leaf, parsed, now.UtcDateTime);
        }
        catch (AuthenticationException)
        {
            throw;
        }
        catch (CryptographicException exception)
        {
            throw Failure(PortableTls13FailureKind.CertificateInvalid, "The server certificate chain could not be parsed or validated.", exception);
        }
        finally
        {
            foreach (X509Certificate2 certificate in parsed)
                certificate.Dispose();
        }
    }

    private static void ValidateValidity(X509Certificate2 leaf, DateTime utcNow)
    {
        if (utcNow < leaf.NotBefore.ToUniversalTime())
            throw Failure(PortableTls13FailureKind.CertificateInvalid, "The server certificate is not yet valid.");
        if (utcNow > leaf.NotAfter.ToUniversalTime())
            throw Failure(PortableTls13FailureKind.CertificateInvalid, "The server certificate has expired.");
    }

    private static void ValidateExtensions(X509Certificate2 leaf)
    {
        X509EnhancedKeyUsageExtension? enhancedKeyUsage = FindExtension<X509EnhancedKeyUsageExtension>(leaf, EnhancedKeyUsageOid);
        if (enhancedKeyUsage is null)
            throw Failure(PortableTls13FailureKind.CertificateInvalid, "The server certificate is missing the serverAuth extended key usage.");

        bool hasServerAuth = false;
        foreach (Oid usage in enhancedKeyUsage.EnhancedKeyUsages)
        {
            if (string.Equals(usage.Value, Tls13Policy.ServerAuthOid, StringComparison.Ordinal))
            {
                hasServerAuth = true;
                break;
            }
        }
        if (!hasServerAuth)
            throw Failure(PortableTls13FailureKind.CertificateInvalid, "The server certificate does not allow the serverAuth extended key usage.");

        X509KeyUsageExtension? keyUsage = FindExtension<X509KeyUsageExtension>(leaf, KeyUsageOid);
        if (keyUsage is null || (keyUsage.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)
        {
            throw Failure(PortableTls13FailureKind.CertificateInvalid,
                "The server certificate does not allow the digitalSignature key usage required by TLS 1.3.");
        }
    }

    private void ValidateHostname(X509Certificate2 leaf)
    {
        if (!leaf.MatchesHostname(_targetHost, allowWildcards: true, allowCommonName: false))
            throw Failure(PortableTls13FailureKind.HostnameMismatch, $"The server certificate is not valid for host '{_targetHost}'.");
    }

    private void ValidateChain(X509Certificate2 leaf, List<X509Certificate2> presentedChain, DateTime utcNow)
    {
        using var chain = new X509Chain();
        X509ChainPolicy policy = chain.ChainPolicy;
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.RevocationMode = X509RevocationMode.NoCheck;
        policy.VerificationFlags = X509VerificationFlags.NoFlag;
        policy.VerificationTime = utcNow;
        policy.VerificationTimeIgnored = false;
        policy.DisableCertificateDownloads = true;
        policy.ApplicationPolicy.Add(new Oid(Tls13Policy.ServerAuthOid));

        foreach (X509Certificate2 root in _trustRoots)
            policy.CustomTrustStore.Add(root);
        for (int index = 1; index < presentedChain.Count; index++)
            policy.ExtraStore.Add(presentedChain[index]);

        bool built;
        try
        {
            built = chain.Build(leaf);
        }
        catch (CryptographicException exception)
        {
            throw Failure(PortableTls13FailureKind.CertificateInvalid, "Server certificate chain validation failed.", exception);
        }

        if (built)
        {
            foreach (X509ChainStatus status in chain.ChainStatus)
            {
                if (status.Status != X509ChainStatusFlags.NoError)
                    built = false;
            }
        }
        if (built)
            return;

        var failures = new List<string>();
        foreach (X509ChainStatus status in chain.ChainStatus)
        {
            if (status.Status == X509ChainStatusFlags.NoError)
                continue;
            string name = status.Status.ToString();
            if (!failures.Contains(name, StringComparer.Ordinal))
                failures.Add(name);
        }
        string detail = failures.Count == 0 ? "unknown validation error" : string.Join(", ", failures);
        bool untrusted = failures.Count > 0;
        foreach (X509ChainStatus status in chain.ChainStatus)
        {
            if (status.Status is X509ChainStatusFlags.NoError or X509ChainStatusFlags.UntrustedRoot or X509ChainStatusFlags.PartialChain)
                continue;
            untrusted = false;
        }
        throw Failure(untrusted ? PortableTls13FailureKind.CertificateUntrusted : PortableTls13FailureKind.CertificateInvalid,
            $"Server certificate chain validation failed: {detail}.");
    }

    private static AuthenticationException Failure(PortableTls13FailureKind kind, string message, Exception? innerException = null)
        => PortableTls13FailureInfo.CreateAuthenticationException(kind, message, innerException);

    private static TExtension? FindExtension<TExtension>(X509Certificate2 certificate, string oid)
        where TExtension : X509Extension
    {
        foreach (X509Extension extension in certificate.Extensions)
        {
            if (!string.Equals(extension.Oid?.Value, oid, StringComparison.Ordinal))
                continue;
            if (extension is TExtension typed)
                return typed;
            var encoded = new AsnEncodedData(extension.Oid, extension.RawData);
            if (typeof(TExtension) == typeof(X509EnhancedKeyUsageExtension))
                return (TExtension)(object)new X509EnhancedKeyUsageExtension(encoded, extension.Critical);
            if (typeof(TExtension) == typeof(X509KeyUsageExtension))
                return (TExtension)(object)new X509KeyUsageExtension(encoded, extension.Critical);
            return null;
        }
        return null;
    }
}