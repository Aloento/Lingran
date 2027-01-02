using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Lingran.Auth;

namespace Lingran.StreamCore.Security;

/// <summary>Explicit server configuration for a TLS 1.3-only StreamCore session with StreamCore admission.</summary>
public sealed class StreamCoreTlsServerOptions
{
    /// <summary>Server leaf certificate with its private key. Required.</summary>
    public X509Certificate2? ServerCertificate { get; init; }

    /// <summary>Optional handshake context carrying intermediate certificates for <see cref="ServerCertificate"/>.</summary>
    public SslStreamCertificateContext? ServerCertificateContext { get; init; }

    /// <summary>
    /// Optional intermediate certificates ordered from the leaf issuer upward. Used by the portable TLS 1.3 backend
    /// (and by callers that do not supply an <see cref="ServerCertificateContext"/>). The platform SslStream backend
    /// uses <see cref="ServerCertificateContext"/> and ignores this list. For the portable backend the leaf private key
    /// must be exportable RSA (&gt;= 2048 bits) or ECDSA P-256/P-384/P-521.
    /// </summary>
    public IReadOnlyList<X509Certificate2>? ServerIntermediateCertificates { get; init; }

    /// <summary>Existing product token service used to authenticate the StreamCore bearer token. Required unless <see cref="TokenAuthenticator"/> is set.</summary>
    public BearerTokenService? Authenticator { get; init; }

    /// <summary>
    /// Custom authorization seam. When set this takes precedence over <see cref="Authenticator"/>.
    /// The delegate receives a canonical 43-character token from inside TLS and returns the existing
    /// <see cref="BearerTokenAuthenticationResult"/> contract; any non-cancellation exception fails closed.
    /// </summary>
    public Func<string, CancellationToken, ValueTask<BearerTokenAuthenticationResult>>? TokenAuthenticator { get; init; }

    /// <summary>Optional StreamCore protocol configuration passed to the duplex session.</summary>
    public ProtocolConfig? ProtocolConfig { get; init; }

    /// <summary>Deadline for the TLS 1.3 handshake. Default 10 seconds.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Deadline for reading the StreamCore admission request, authenticating the bearer token and writing the response. Default 10 seconds.</summary>
    public TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// TLS 1.3 backend selection. <see cref="StreamCoreTlsBackend.Auto"/> (the default) uses native SslStream where the
    /// platform supports TLS 1.3 and automatically uses the portable pure C# TLS 1.3 backend on Windows 10 (build &lt; 22000).
    /// Every backend requires TLS 1.3 and the exact ALPN; no backend or peer can downgrade to TLS 1.2. For the portable
    /// backend, handshake deadlines above five minutes are capped at five minutes.
    /// </summary>
    public StreamCoreTlsBackend TlsBackend { get; init; } = StreamCoreTlsBackend.Auto;

    internal void Validate()
    {
        if (!Enum.IsDefined(TlsBackend))
            throw new ArgumentOutOfRangeException(nameof(TlsBackend), TlsBackend, "TlsBackend must be Auto, Platform or Portable.");
        if (ServerCertificate is null)
            throw new ArgumentException("ServerCertificate is required.", nameof(ServerCertificate));
        if (!ServerCertificate.HasPrivateKey)
            throw new ArgumentException("ServerCertificate must include its private key.", nameof(ServerCertificate));
        if (ServerIntermediateCertificates is not null)
        {
            foreach (X509Certificate2? intermediate in ServerIntermediateCertificates)
            {
                if (intermediate is null)
                    throw new ArgumentException("ServerIntermediateCertificates must not contain null entries.", nameof(ServerIntermediateCertificates));
            }
        }
        if (Authenticator is null && TokenAuthenticator is null)
            throw new ArgumentException("Configure Authenticator or TokenAuthenticator for StreamCore admission.", nameof(Authenticator));
        TlsOptionsValidation.ValidateTimeout(HandshakeTimeout, nameof(HandshakeTimeout));
        TlsOptionsValidation.ValidateTimeout(AdmissionTimeout, nameof(AdmissionTimeout));
    }

    internal Func<string, CancellationToken, ValueTask<BearerTokenAuthenticationResult>> ResolveAuthenticator()
    {
        if (TokenAuthenticator is not null)
            return TokenAuthenticator;
        BearerTokenService service = Authenticator!;
        return (token, cancellationToken) => service.AuthenticateAsync(token, cancellationToken);
    }
}
