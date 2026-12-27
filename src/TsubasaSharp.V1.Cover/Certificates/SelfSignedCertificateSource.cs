using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.Cover.Certificates;

/// <summary>
/// Generates a self-signed site certificate on demand. This source never bypasses the manager:
/// the deployment must explicitly acknowledge self-signed mode via <see cref="CoverCertificateOptions.ExplicitlyAllowSelfSigned"/>;
/// the resulting status is always flagged high-risk and is not anti-detection eligible.
/// </summary>
public sealed class SelfSignedCertificateSource : ICertificateSource
{
    private readonly string[] _domains;
    private readonly TimeSpan _lifetime;
    private int _disposed;

    private SelfSignedCertificateSource(string[] domains, TimeSpan lifetime)
    {
        _domains = domains;
        _lifetime = lifetime;
    }

    public string Name => "self-signed";

    public CertificateSourceKind Kind => CertificateSourceKind.SelfSigned;

    public static SelfSignedCertificateSource Create(IEnumerable<string> domains, TimeSpan? lifetime = null)
    {
        ArgumentNullException.ThrowIfNull(domains);
        var list = domains
            .Select(domain => domain.Trim())
            .Where(domain => domain.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (list.Length == 0) throw new ArgumentException("At least one domain or IP address is required for a self-signed certificate.", nameof(domains));
        foreach (var domain in list)
        {
            if (IPAddress.TryParse(domain, out _)) continue;
            if (!IsValidDnsName(domain)) throw new ArgumentException("Invalid DNS name for a self-signed certificate: " + domain, nameof(domains));
        }
        var validFor = lifetime ?? TimeSpan.FromDays(30);
        if (validFor < TimeSpan.FromMinutes(5) || validFor > TimeSpan.FromDays(397))
            throw new ArgumentOutOfRangeException(nameof(lifetime), "The self-signed lifetime must be between 5 minutes and 397 days.");
        return new SelfSignedCertificateSource(list, validFor);
    }

    public ValueTask<CertificateLoadResult> LoadAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            var now = DateTimeOffset.UtcNow;
            using var rsa = RSA.Create(2048);
            var commonName = _domains[0].Length > 64 ? _domains[0][..64] : _domains[0];
            var request = new CertificateRequest("CN=" + commonName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            var alternativeNames = new SubjectAlternativeNameBuilder();
            foreach (var domain in _domains)
            {
                if (IPAddress.TryParse(domain, out var address)) alternativeNames.AddIpAddress(address);
                else alternativeNames.AddDnsName(domain);
            }
            request.CertificateExtensions.Add(alternativeNames.Build());
            var certificate = request.CreateSelfSigned(now.AddMinutes(-5), now.Add(_lifetime));
            return ValueTask.FromResult(CertificateLoadResult.Success(certificate));
        }
        catch (CryptographicException)
        {
            return ValueTask.FromResult(CertificateLoadResult.Failure("A self-signed certificate could not be generated on this platform."));
        }
    }

    public IAsyncEnumerable<CertificateReloadSignal> WatchAsync(CancellationToken cancellationToken)
        => CertificateSignalHelpers.EmptyAsync<CertificateReloadSignal>();

    public ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _disposed, 1);
        return ValueTask.CompletedTask;
    }

    private static bool IsValidDnsName(string name)
    {
        var normalized = name.TrimEnd('.');
        if (normalized.Length is 0 or > 253) return false;
        foreach (var label in normalized.Split('.'))
        {
            if (label.Length is 0 or > 63) return false;
            if (label[0] == '-' || label[^1] == '-') return false;
            foreach (var character in label)
            {
                if (!(char.IsAsciiLetterOrDigit(character) || character == '-')) return false;
            }
        }
        return true;
    }
}
