using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace TsubasaSharp.QuicLook;

public sealed class LookCertificateValidationException : Exception
{
    public LookCertificateValidationException(string message) : base(message) { }
    public LookCertificateValidationException(string message, Exception innerException) : base(message, innerException) { }
}

public sealed class LookCertificateValidationOptions
{
    public X509Certificate2Collection TrustRoots { get; init; } = [];
    public string ExpectedServerName { get; init; } = "";
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>Strict TLS 1.3 server certificate chain, hostname, CertificateVerify and Finished helpers.</summary>
public static class LookCertificateValidator
{
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    public static X509Certificate2Collection LoadTrustRootsFromPemFile(string path)
    {
        string pem = File.ReadAllText(path);
        var roots = new X509Certificate2Collection();
        int position = 0;
        while (true)
        {
            int begin = pem.IndexOf("-----BEGIN CERTIFICATE-----", position, StringComparison.Ordinal);
            if (begin < 0) break;
            int end = pem.IndexOf("-----END CERTIFICATE-----", begin, StringComparison.Ordinal);
            if (end < 0) throw new LookCertificateValidationException("Trust-root PEM file has a certificate block without an END marker.");
            int endMarker = end + "-----END CERTIFICATE-----".Length;
            roots.Add(X509Certificate2.CreateFromPem(pem.AsSpan(begin, endMarker - begin)));
            position = endMarker;
        }
        if (roots.Count == 0) throw new LookCertificateValidationException("Trust-root PEM file contains no certificates.");
        return roots;
    }

    public static X509Certificate2 ValidateServerChain(X509Certificate2Collection presented, LookCertificateValidationOptions options)
    {
        ArgumentNullException.ThrowIfNull(presented);
        ArgumentNullException.ThrowIfNull(options);
        if (presented.Count == 0) throw new LookCertificateValidationException("Server sent an empty certificate chain.");
        if (options.TrustRoots.Count == 0) throw new LookCertificateValidationException("No trust roots configured.");
        if (string.IsNullOrWhiteSpace(options.ExpectedServerName)) throw new LookCertificateValidationException("Expected server name is required.");
        X509Certificate2 leaf = presented[0];
        if (!MatchesHostName(leaf, options.ExpectedServerName))
            throw new LookCertificateValidationException("Server certificate SAN does not match '" + options.ExpectedServerName + "'.");
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(options.TrustRoots);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.VerificationTime = options.TimeProvider.GetUtcNow().UtcDateTime;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthOid));
        for (int i = 1; i < presented.Count; i++) chain.ChainPolicy.ExtraStore.Add(presented[i]);
        if (!chain.Build(leaf))
        {
            string details = string.Join("; ", chain.ChainStatus.Select(status => status.Status + ": " + status.StatusInformation.Trim()));
            throw new LookCertificateValidationException("Server certificate chain validation failed: " + details);
        }
        foreach (X509ChainElement element in chain.ChainElements)
        {
            if (element.ChainElementStatus.Length != 0)
                throw new LookCertificateValidationException("Server certificate chain contains an invalid element: " + string.Join(",", element.ChainElementStatus.Select(s => s.Status)));
        }
        foreach (X509Extension extension in leaf.Extensions)
        {
            // privacy-scan: allow-next-line ip.public reason="X.509 KeyUsage OID, not an IP address"
            if (extension.Oid?.Value != "2.5.29.15") continue;
            X509KeyUsageExtension keyUsage = extension as X509KeyUsageExtension ?? new X509KeyUsageExtension(extension, extension.Critical);
            if ((keyUsage.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)
                // privacy-scan: allow-next-line ip.public reason="RFC 8446 section citation in error text, not an IP address"
                throw new LookCertificateValidationException("Server certificate KeyUsage does not permit digitalSignature, which RFC 8446 section 4.4.2.2 requires for TLS 1.3 server authentication.");
            break;
        }
        return leaf;
    }

    public static void VerifyCertificateVerify(X509Certificate2 leaf, ushort signatureScheme, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> transcriptHash)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        if (!U2LookSpec.SignatureAlgorithms.Contains(signatureScheme))
            throw new LookCertificateValidationException("Server chose signature scheme 0x" + signatureScheme.ToString("x4") + " that was not offered.");
        byte[] label = Encoding.ASCII.GetBytes("TLS 1.3, server CertificateVerify");
        byte[] content = new byte[64 + label.Length + 1 + transcriptHash.Length];
        content.AsSpan(0, 64).Fill(0x20);
        label.CopyTo(content, 64);
        content[64 + label.Length] = 0;
        transcriptHash.CopyTo(content.AsSpan(64 + label.Length + 1));
        switch (signatureScheme)
        {
            case 0x0403:
            case 0x0503:
            {
                using ECDsa? ecdsa = leaf.GetECDsaPublicKey();
                if (ecdsa is null) throw new LookCertificateValidationException("Server chose an ECDSA CertificateVerify scheme but the certificate key is not ECDSA.");
                int expectedBits = signatureScheme == 0x0403 ? 256 : 384;
                if (ecdsa.KeySize != expectedBits) throw new LookCertificateValidationException("ECDSA certificate key size " + ecdsa.KeySize + " does not match scheme 0x" + signatureScheme.ToString("x4") + ".");
                HashAlgorithmName hash = signatureScheme == 0x0403 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384;
                if (!ecdsa.VerifyData(content, signature.ToArray(), hash, DSASignatureFormat.Rfc3279DerSequence))
                    throw new LookCertificateValidationException("TLS CertificateVerify ECDSA signature is invalid.");
                return;
            }
            case 0x0401:
            case 0x0501:
            case 0x0601:
                throw new LookCertificateValidationException("TLS 1.3 CertificateVerify must use RSA-PSS, not legacy PKCS#1 scheme 0x" + signatureScheme.ToString("x4") + ".");
            case 0x0804:
            case 0x0805:
            case 0x0806:
            {
                using RSA? rsa = leaf.GetRSAPublicKey();
                if (rsa is null) throw new LookCertificateValidationException("Server chose an RSA CertificateVerify scheme but the certificate key is not RSA.");
                HashAlgorithmName hash = signatureScheme == 0x0804 ? HashAlgorithmName.SHA256
                    : signatureScheme == 0x0805 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA512;
                if (!rsa.VerifyData(content, signature.ToArray(), hash, RSASignaturePadding.Pss))
                    throw new LookCertificateValidationException("TLS CertificateVerify RSA signature is invalid.");
                return;
            }
            default:
                throw new LookCertificateValidationException("Unsupported CertificateVerify signature scheme 0x" + signatureScheme.ToString("x4") + ".");
        }
    }

    public static bool VerifyFinished(ReadOnlySpan<byte> trafficSecret, Tls13CipherSuiteInfo suite, ReadOnlySpan<byte> transcriptHash, ReadOnlySpan<byte> receivedVerifyData)
    {
        if (receivedVerifyData.Length != suite.HashLength) return false;
        byte[] finishedKey = Tls13KeySchedule.ExpandLabel(suite.HashAlgorithm, trafficSecret, "finished", [], suite.HashLength);
        using HMAC hmac = suite.HashAlgorithm == HashAlgorithmName.SHA384 ? new HMACSHA384(finishedKey) : new HMACSHA256(finishedKey);
        byte[] expected = hmac.ComputeHash(transcriptHash.ToArray());
        CryptographicOperations.ZeroMemory(finishedKey);
        return CryptographicOperations.FixedTimeEquals(expected, receivedVerifyData);
    }

    public static byte[] ComputeFinished(ReadOnlySpan<byte> trafficSecret, Tls13CipherSuiteInfo suite, ReadOnlySpan<byte> transcriptHash)
    {
        byte[] finishedKey = Tls13KeySchedule.ExpandLabel(suite.HashAlgorithm, trafficSecret, "finished", [], suite.HashLength);
        using HMAC hmac = suite.HashAlgorithm == HashAlgorithmName.SHA384 ? new HMACSHA384(finishedKey) : new HMACSHA256(finishedKey);
        byte[] verifyData = hmac.ComputeHash(transcriptHash.ToArray());
        CryptographicOperations.ZeroMemory(finishedKey);
        return verifyData;
    }

    private static bool MatchesHostName(X509Certificate2 certificate, string expectedHostName)
    {
        bool isIp = IPAddress.TryParse(expectedHostName, out IPAddress? expectedIp);
        foreach (X509Extension extension in certificate.Extensions)
        {
            if (extension is not X509SubjectAlternativeNameExtension san) continue;
            if (isIp)
            {
                if (san.EnumerateIPAddresses().Any(address => address.Equals(expectedIp))) return true;
            }
            else
            {
                foreach (string dnsName in san.EnumerateDnsNames())
                {
                    if (DnsNameMatches(dnsName, expectedHostName)) return true;
                }
            }
        }
        return false;
    }

    private static bool DnsNameMatches(string pattern, string hostName)
    {
        if (pattern.StartsWith("*.", StringComparison.Ordinal))
        {
            string suffix = pattern[2..];
            if (suffix.Length == 0 || hostName.Length <= suffix.Length + 1) return false;
            if (!hostName.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase)) return false;
            string label = hostName[..^(suffix.Length + 1)];
            return label.Length > 0 && !label.Contains('.', StringComparison.Ordinal);
        }
        return string.Equals(pattern, hostName, StringComparison.OrdinalIgnoreCase);
    }
}
