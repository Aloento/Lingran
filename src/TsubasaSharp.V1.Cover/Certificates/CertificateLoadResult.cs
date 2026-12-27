using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.Cover.Certificates;

/// <summary>Result of one source load. The manager takes ownership of the returned certificates.</summary>
public sealed class CertificateLoadResult
{
    private CertificateLoadResult() { }

    /// <summary>Leaf certificate including its private key.</summary>
    public X509Certificate2? Certificate { get; private init; }

    /// <summary>Additional chain certificates in leaf-to-root order (they should not include the leaf).</summary>
    public X509Certificate2Collection Chain { get; private init; } = [];

    /// <summary>Sanitized, operator-readable failure description (never contains key material or passwords).</summary>
    public string? Error { get; private init; }

    [MemberNotNullWhen(true, nameof(Certificate))]
    public bool Succeeded => Certificate is not null && Error is null;

    public static CertificateLoadResult Success(X509Certificate2 certificate, X509Certificate2Collection? chain = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return new CertificateLoadResult { Certificate = certificate, Chain = chain ?? [] };
    }

    public static CertificateLoadResult Failure(string error) => new() { Error = error };
}
