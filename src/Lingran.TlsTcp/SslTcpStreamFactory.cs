using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Lingran.TlsTcp;

/// <summary>
/// Default T1 TLS backend using the platform <see cref="SslStream"/> with TLS 1.3 only and the standard HTTPS ALPN h2.
/// This requires a platform Schannel/OpenSSL that actually implements TLS 1.3 (for example Windows 11 /
/// Server 2022+ or a modern OpenSSL); hosts that cannot negotiate TLS 1.3 fail closed here and can inject a
/// portable TLS 1.3 factory instead. TLS 1.2 is never attempted.
/// </summary>
public sealed class SslTcpStreamFactory : ITlsTcpStreamFactory
{
    public static SslTcpStreamFactory Instance { get; } = new();

    public async ValueTask<Stream> AuthenticateAsClientAsync(Stream transport, TlsTcpClientAuthenticationOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        var ssl = new SslStream(transport, leaveInnerStreamOpen: false);
        try
        {
            var validator = new TlsTcpCertificateValidator(options.TrustRoots, options.TargetHost, options.TimeProvider);
            var authentication = new SslClientAuthenticationOptions
            {
                TargetHost = options.TargetHost,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [TlsTcpProtocol.ApplicationProtocol],
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowRenegotiation = false,
                RemoteCertificateValidationCallback = validator.Validate,
            };
            await ssl.AuthenticateAsClientAsync(authentication, cancellationToken).ConfigureAwait(false);
            if (ssl.SslProtocol != SslProtocols.Tls13)
                throw new TlsTcpAuthenticationException("tls.version_rejected", "The T1 TLS peer did not negotiate TLS 1.3.");
            if (ssl.NegotiatedApplicationProtocol != TlsTcpProtocol.ApplicationProtocol)
                throw new TlsTcpAuthenticationException("tls.alpn_mismatch", $"The TLS-TCP peer did not negotiate ALPN {TlsTcpProtocol.Alpn}.");
            return ssl;
        }
        catch (OperationCanceledException)
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        catch (TlsTcpAuthenticationException)
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        catch (AuthenticationException exception)
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw new TlsTcpAuthenticationException("tls.handshake_failed", "The T1 TLS 1.3 client handshake failed.", exception);
        }
        catch
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async ValueTask<Stream> AuthenticateAsServerAsync(Stream transport, TlsTcpServerAuthenticationOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        var ssl = new SslStream(transport, leaveInnerStreamOpen: false);
        try
        {
            var authentication = new SslServerAuthenticationOptions
            {
                ServerCertificate = options.ServerCertificate,
                ServerCertificateContext = options.ServerCertificateContext,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [TlsTcpProtocol.ApplicationProtocol],
                ClientCertificateRequired = false,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowRenegotiation = false,
            };
            await ssl.AuthenticateAsServerAsync(authentication, cancellationToken).ConfigureAwait(false);
            if (ssl.SslProtocol != SslProtocols.Tls13)
                throw new TlsTcpAuthenticationException("tls.version_rejected", "The T1 TLS peer did not negotiate TLS 1.3.");
            if (ssl.NegotiatedApplicationProtocol != TlsTcpProtocol.ApplicationProtocol)
                throw new TlsTcpAuthenticationException("tls.alpn_mismatch", $"The TLS-TCP peer did not negotiate ALPN {TlsTcpProtocol.Alpn}.");
            return ssl;
        }
        catch (OperationCanceledException)
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        catch (TlsTcpAuthenticationException)
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        catch (AuthenticationException exception)
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw new TlsTcpAuthenticationException("tls.handshake_failed", "The T1 TLS 1.3 server handshake failed.", exception);
        }
        catch
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
