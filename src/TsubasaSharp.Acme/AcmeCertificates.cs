using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Acme;

/// <summary>Ephemeral ECDSA P-256 certificate key and matching PKCS#10 CSR (DER).</summary>
public sealed class AcmeCertificateKeyPair : IDisposable
{
    private AcmeCertificateKeyPair(ECDsa privateKey, byte[] csrDer, IReadOnlyList<string> domains)
    {
        PrivateKey = privateKey;
        CsrDer = csrDer;
        Domains = domains;
    }

    public ECDsa PrivateKey { get; }

    public byte[] CsrDer { get; }

    public IReadOnlyList<string> Domains { get; }

    public static AcmeCertificateKeyPair Create(IReadOnlyList<string> normalizedDomains)
    {
        ArgumentNullException.ThrowIfNull(normalizedDomains);
        if (normalizedDomains.Count == 0)
        {
            throw new ArgumentException("At least one domain is required for a certificate.", nameof(normalizedDomains));
        }

        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            byte[] csr = CreateCsr(key, normalizedDomains);
            return new AcmeCertificateKeyPair(key, csr, normalizedDomains.ToArray());
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    public static byte[] CreateCsr(ECDsa key, IReadOnlyList<string> normalizedDomains)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(normalizedDomains);
        if (normalizedDomains.Count == 0)
        {
            throw new ArgumentException("At least one domain is required for a CSR.", nameof(normalizedDomains));
        }

        string commonName = normalizedDomains[0].Length <= 64 ? normalizedDomains[0] : normalizedDomains[0][..64];
        CertificateRequest request = new("CN=" + commonName, key, HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder san = new();
        foreach (string domain in normalizedDomains)
        {
            san.AddDnsName(domain);
        }

        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        return request.CreateSigningRequest();
    }

    public void Dispose() => PrivateKey.Dispose();
}

public sealed class CertificateValidationException : Exception
{
    public CertificateValidationException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Validated certificate chain plus its in-memory private key. The bundle owns the key once created;
/// it is safe to hand to an installer but must never be serialized or logged. ToString is redacted.
/// </summary>
public sealed class TlsCertificateBundle : IDisposable
{
    private readonly X509Certificate2 _leaf;
    private readonly X509Certificate2[] _intermediates;
    private readonly ECDsa _privateKey;

    internal TlsCertificateBundle(X509Certificate2 leaf, X509Certificate2[] intermediates, ECDsa privateKey, string certificateChainPem, IReadOnlyList<string> domains)
    {
        _leaf = leaf;
        _intermediates = intermediates;
        _privateKey = privateKey;
        CertificateChainPem = certificateChainPem;
        Domains = domains;
        NotBefore = new DateTimeOffset(leaf.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        NotAfter = new DateTimeOffset(leaf.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        Sha256Fingerprint = Convert.ToHexString(leaf.GetCertHash(HashAlgorithmName.SHA256));
        LeafPem = leaf.ExportCertificatePem();
        IntermediatePem = string.Concat(intermediates.Select(static certificate => certificate.ExportCertificatePem() + "\n"));
    }

    /// <summary>PEM chain exactly as returned by the CA (leaf first). Contains no private key.</summary>
    public string CertificateChainPem { get; }

    public string LeafPem { get; }

    public string IntermediatePem { get; }

    public IReadOnlyList<string> Domains { get; }

    public DateTimeOffset NotBefore { get; }

    public DateTimeOffset NotAfter { get; }

    public string Sha256Fingerprint { get; }

    /// <summary>Certificate object owned by this bundle. Do not dispose it separately.</summary>
    public X509Certificate2 LeafCertificate => _leaf;

    /// <summary>Intermediate certificates owned by this bundle. Do not dispose them separately.</summary>
    public IReadOnlyList<X509Certificate2> IntermediateCertificates => _intermediates;

    /// <summary>The private key handed to the TLS installer callback. Never log or serialize it.</summary>
    public ECDsa PrivateKey => _privateKey;

    public override string ToString()
    {
        return $"TlsCertificateBundle(domains=[{string.Join(",", Domains)}], notAfter={NotAfter:O}, sha256={Sha256Fingerprint}, privateKey=redacted)";
    }

    public void Dispose()
    {
        _leaf.Dispose();
        foreach (X509Certificate2 intermediate in _intermediates)
        {
            intermediate.Dispose();
        }

        _privateKey.Dispose();
    }
}

/// <summary>
/// Atomic certificate installation callback. The application supplies an implementation that
/// publishes the bundle to Kestrel or another TLS stack. Returning Installed means the complete
/// new bundle is active; any exception or rejection keeps the previous certificate active.
/// </summary>
public interface ITlsCertificateInstaller
{
    ValueTask<CertificateInstallResult> InstallAsync(TlsCertificateBundle certificate, CancellationToken cancellationToken = default);
}

public sealed record CertificateInstallResult
{
    public bool Installed { get; init; }
    public string? Error { get; init; }

    public static CertificateInstallResult Success() => new() { Installed = true };

    public static CertificateInstallResult Rejected(string error) => new() { Installed = false, Error = error };
}

/// <summary>
/// Stand-in for a TLS listener's active certificate slot. Readers observe an immutable bundle
/// reference through Current; InstallAsync swaps one reference atomically. Superseded bundles are
/// retired until Dispose so in-flight handshakes are not disrupted (a production listener should
/// release retired bundles after a grace period).
/// </summary>
public sealed class TlsCertificateHolder : ITlsCertificateInstaller, IDisposable
{
    private readonly object _sync = new();
    private readonly List<TlsCertificateBundle> _retired = [];
    private TlsCertificateBundle? _current;
    private long _generation;
    private bool _disposed;

    public TlsCertificateBundle? Current => Volatile.Read(ref _current);

    public long Generation => Interlocked.Read(ref _generation);

    /// <summary>Optional listener hint invoked after a successful swap. Exceptions here do not undo the swap.</summary>
    public event Action<TlsCertificateBundle>? CertificateInstalled;

    public ValueTask<CertificateInstallResult> InstallAsync(TlsCertificateBundle certificate, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled<CertificateInstallResult>(cancellationToken);
        }

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (ReferenceEquals(_current, certificate))
            {
                return ValueTask.FromResult(CertificateInstallResult.Rejected("The same certificate instance is already active."));
            }

            TlsCertificateBundle? previous = _current;
            Volatile.Write(ref _current, certificate);
            if (previous is not null)
            {
                _retired.Add(previous);
            }

            _generation++;
        }

        Action<TlsCertificateBundle>? handler = CertificateInstalled;
        if (handler is not null)
        {
            try
            {
                handler(certificate);
            }
            catch
            {
                // The swap already happened atomically; observer failures are reported through their own logs.
            }
        }

        return ValueTask.FromResult(CertificateInstallResult.Success());
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            TlsCertificateBundle? current = _current;
            Volatile.Write(ref _current, null);
            current?.Dispose();
            foreach (TlsCertificateBundle retired in _retired)
            {
                retired.Dispose();
            }

            _retired.Clear();
        }
    }
}

public static class CertificateBundleValidator
{
    /// <summary>
    /// Validates a PEM chain and creates a bundle. On success the bundle takes ownership of
    /// privateKey and the parsed certificates; on failure privateKey remains owned by the caller.
    /// trustedRoots = null uses the OS trust store; a non-null collection pins explicit test roots
    /// (used only for isolated test CAs).
    /// </summary>
    public static TlsCertificateBundle CreateAndValidate(
        string certificateChainPem,
        IReadOnlyList<string> requestedDomains,
        ECDsa privateKey,
        DateTimeOffset now,
        X509Certificate2Collection? trustedRoots = null,
        TimeSpan? clockSkew = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(certificateChainPem);
        ArgumentNullException.ThrowIfNull(requestedDomains);
        ArgumentNullException.ThrowIfNull(privateKey);
        if (requestedDomains.Count == 0)
        {
            throw new ArgumentException("At least one requested domain is required.", nameof(requestedDomains));
        }

        X509Certificate2Collection parsed = new();
        try
        {
            parsed.ImportFromPem(certificateChainPem);
        }
        catch (CryptographicException ex)
        {
            throw new CertificateValidationException("The certificate chain is not valid PEM.", ex);
        }

        try
        {
            if (parsed.Count == 0)
            {
                throw new CertificateValidationException("The certificate chain is empty or not valid PEM.");
            }

            X509Certificate2 leaf = parsed[0];
            X509Certificate2[] intermediates = parsed.Skip(1).ToArray();
            DateTimeOffset notBefore = new(leaf.NotBefore.ToUniversalTime(), TimeSpan.Zero);
            DateTimeOffset notAfter = new(leaf.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            TimeSpan skew = clockSkew ?? TimeSpan.FromMinutes(5);
            if (notAfter <= now)
            {
                throw new CertificateValidationException($"The leaf certificate expired at {notAfter:O}.");
            }

            if (notBefore > now + skew)
            {
                throw new CertificateValidationException($"The leaf certificate is not valid before {notBefore:O}.");
            }

            using (ECDsa? publicKey = leaf.GetECDsaPublicKey())
            {
                if (publicKey is null)
                {
                    throw new CertificateValidationException("The leaf certificate does not contain an ECDSA public key; this prototype issues P-256 ECDSA certificates.");
                }

                byte[] certSpki = publicKey.ExportSubjectPublicKeyInfo();
                byte[] keySpki = privateKey.ExportSubjectPublicKeyInfo();
                if (!CryptographicOperations.FixedTimeEquals(certSpki, keySpki))
                {
                    throw new CertificateValidationException("The certificate public key does not match the generated private key.");
                }
            }

            X509SubjectAlternativeNameExtension? san = FindSubjectAlternativeName(leaf);
            if (san is null)
            {
                throw new CertificateValidationException("The leaf certificate has no Subject Alternative Name extension.");
            }

            HashSet<string> certificateNames = new(StringComparer.Ordinal);
            foreach (string dnsName in san.EnumerateDnsNames())
            {
                certificateNames.Add(dnsName.TrimEnd('.').ToLowerInvariant());
            }

            List<string> missing = [];
            foreach (string requested in requestedDomains)
            {
                string normalized = AcmeDnsNames.Normalize(requested).ToLowerInvariant();
                if (!certificateNames.Contains(normalized))
                {
                    missing.Add(normalized);
                }
            }

            if (missing.Count > 0)
            {
                throw new CertificateValidationException($"The certificate does not cover the requested identifier(s): {string.Join(", ", missing)}.");
            }

            using X509Chain chain = new();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            // Validate the chain at the injected time rather than the machine clock so that renewal
            // workflows tested with a moving clock (and hosts with an injected TimeProvider) agree.
            chain.ChainPolicy.VerificationTime = now.UtcDateTime;
            if (trustedRoots is not null)
            {
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                foreach (X509Certificate2 root in trustedRoots)
                {
                    chain.ChainPolicy.CustomTrustStore.Add(root);
                }
            }

            foreach (X509Certificate2 intermediate in intermediates)
            {
                chain.ChainPolicy.ExtraStore.Add(intermediate);
            }

            if (!chain.Build(leaf))
            {
                string statuses = string.Join(", ", chain.ChainStatus.Select(static status => status.Status.ToString()).Distinct());
                throw new CertificateValidationException($"Certificate chain verification failed: {statuses}.");
            }

            // LeafCertificate is the certificate handed to TLS listeners. A public-only PEM
            // import cannot complete a TLS handshake on its own, so attach the validated
            // private key to the leaf owned by the bundle. Keep the original parsed leaf
            // in the catch-owned collection so a failure in bundle construction disposes it.
            X509Certificate2 tlsLeaf = TlsServerCertificateFactory.AttachPrivateKey(leaf, privateKey);
            parsed.Add(tlsLeaf);
            return new TlsCertificateBundle(
                tlsLeaf,
                intermediates,
                privateKey,
                certificateChainPem.TrimEnd() + "\n",
                requestedDomains.ToArray());
        }
        catch
        {
            foreach (X509Certificate2 certificate in parsed)
            {
                certificate.Dispose();
            }

            throw;
        }
    }

    private static X509SubjectAlternativeNameExtension? FindSubjectAlternativeName(X509Certificate2 certificate)
    {
        foreach (X509Extension extension in certificate.Extensions)
        {
            if (string.Equals(extension.Oid?.Value, "2.5.29.17", StringComparison.Ordinal))
            {
                return extension as X509SubjectAlternativeNameExtension ?? new X509SubjectAlternativeNameExtension(extension.RawData, extension.Critical);
            }
        }

        return null;
    }
}
