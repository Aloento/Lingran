using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.QuicStreams;

/// <summary>
/// One certificate selection returned by a per-handshake certificate supplier. The supplier owns
/// the certificate and context instances and must keep them alive while the listener may use them;
/// the server only compares <see cref="Fingerprint"/> to reuse a cached MsQuic configuration.
/// </summary>
public sealed class QuicStreamServerCertificate
{
    /// <summary>Creates a certificate selection for a QUIC-STREAM/1 server handshake.</summary>
    /// <param name="certificate">Leaf certificate with its private key.</param>
    /// <param name="certificateContext">Optional handshake context carrying intermediates for <paramref name="certificate"/>.</param>
    public QuicStreamServerCertificate(X509Certificate2 certificate, SslStreamCertificateContext? certificateContext = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!certificate.HasPrivateKey)
            throw new ArgumentException("The server certificate must include its private key.", nameof(certificate));
        Certificate = certificate;
        CertificateContext = certificateContext;
        Fingerprint = Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));
    }

    /// <summary>Leaf certificate with its private key.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>Optional handshake context carrying the intermediate certificates of <see cref="Certificate"/>.</summary>
    public SslStreamCertificateContext? CertificateContext { get; }

    /// <summary>Lowercase SHA-256 fingerprint of the leaf DER bytes.</summary>
    public string Fingerprint { get; }
}
