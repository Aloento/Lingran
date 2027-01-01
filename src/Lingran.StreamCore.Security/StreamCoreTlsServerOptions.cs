using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Lingran.Auth;

namespace Lingran.StreamCore.Security;

/// <summary>Explicit server configuration for a TLS 1.3-only StreamCore session with TS1Q admission.</summary>
public sealed class StreamCoreTlsServerOptions
{
    /// <summary>Server leaf certificate with its private key. Required.</summary>
    public X509Certificate2? ServerCertificate { get; init; }

    /// <summary>Optional handshake context carrying intermediate certificates for <see cref="ServerCertificate"/>.</summary>
    public SslStreamCertificateContext? ServerCertificateContext { get; init; }

    /// <summary>Existing product token service used to authenticate the TS1Q bearer token. Required unless <see cref="TokenAuthenticator"/> is set.</summary>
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

    /// <summary>Deadline for reading the TS1Q request, authenticating the bearer token and writing the response. Default 10 seconds.</summary>
    public TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(10);

    internal void Validate()
    {
        if (ServerCertificate is null)
            throw new ArgumentException("ServerCertificate is required.", nameof(ServerCertificate));
        if (!ServerCertificate.HasPrivateKey)
            throw new ArgumentException("ServerCertificate must include its private key.", nameof(ServerCertificate));
        if (Authenticator is null && TokenAuthenticator is null)
            throw new ArgumentException("Configure Authenticator or TokenAuthenticator for TS1Q admission.", nameof(Authenticator));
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