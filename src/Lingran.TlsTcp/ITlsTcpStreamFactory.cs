using System.Security.Cryptography.X509Certificates;

namespace Lingran.TlsTcp;

/// <summary>Inputs for the client side of the TLS 1.3 TLS-TCP handshake. Roots are explicit caller-supplied trust anchors.</summary>
public sealed class TlsTcpClientAuthenticationOptions
{
    public required string TargetHost { get; init; }
    public required IReadOnlyList<X509Certificate2> TrustRoots { get; init; }
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>Inputs for the server side of the TLS 1.3 TLS-TCP handshake.</summary>
public sealed class TlsTcpServerAuthenticationOptions
{
    public required X509Certificate2 ServerCertificate { get; init; }
    public required IReadOnlyList<X509Certificate2> IntermediateCertificates { get; init; }
    /// <summary>Optional platform context; portable backends may ignore it and use the leaf plus chain.</summary>
    public System.Net.Security.SslStreamCertificateContext? ServerCertificateContext { get; init; }
}

/// <summary>
/// Pluggable TLS 1.3 stream backend for TLS-TCP. Implementations wrap an already connected TCP stream and must:
/// (1) negotiate TLS 1.3 only and reject any lower version; (2) negotiate ALPN exactly <see cref="TlsTcpProtocol.Alpn"/>
/// and fail otherwise; (3) disable 0-RTT, renegotiation and session downgrade; (4) on the client validate the presented
/// chain against only the supplied trust roots at the supplied time, the exact target host name and serverAuth EKU.
/// The returned stream is bidirectional and owns the transport. Failures throw <see cref="TlsTcpAuthenticationException"/>
/// for TLS/ALPN/certificate rejection; network I/O errors may surface as IOException.
/// </summary>
public interface ITlsTcpStreamFactory
{
    ValueTask<Stream> AuthenticateAsClientAsync(Stream transport, TlsTcpClientAuthenticationOptions options, CancellationToken cancellationToken);
    ValueTask<Stream> AuthenticateAsServerAsync(Stream transport, TlsTcpServerAuthenticationOptions options, CancellationToken cancellationToken);
}
