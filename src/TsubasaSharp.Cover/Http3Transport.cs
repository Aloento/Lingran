using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Http.Features;
using TsubasaSharp.Cover.Certificates;

namespace TsubasaSharp.Cover;

/// <summary>
/// Wraps Kestrel's QUIC transport so every HTTP/3 handshake selects the live cover certificate
/// snapshot (leaf plus full intermediate context) atomically, matching the TCP selector. Kestrel's
/// HTTP/3 certificate selector ignores <c>ServerCertificateChain</c>, so this callback supplies
/// <see cref="SslServerAuthenticationOptions.ServerCertificateContext"/> directly per handshake.
/// </summary>
internal sealed class CertificateSelectingMultiplexedConnectionListenerFactory : IMultiplexedConnectionListenerFactory
{
    private readonly IMultiplexedConnectionListenerFactory _inner;
    private readonly CertificateManager _certificates;
    private readonly SslProtocols _tlsProtocols;

    internal CertificateSelectingMultiplexedConnectionListenerFactory(
        IMultiplexedConnectionListenerFactory inner, CertificateManager certificates, SslProtocols tlsProtocols)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentNullException.ThrowIfNull(certificates);
        _inner = inner;
        _certificates = certificates;
        _tlsProtocols = tlsProtocols;
    }

    public ValueTask<IMultiplexedConnectionListener> BindAsync(
        EndPoint endpoint, IFeatureCollection? features = null, CancellationToken cancellationToken = default)
    {
        if (features?.Get<TlsConnectionCallbackOptions>() is { } tls)
        {
            features.Set(new TlsConnectionCallbackOptions
            {
                ApplicationProtocols = tls.ApplicationProtocols.ToList(),
                OnConnection = (_, _) =>
                {
                    CertificateSnapshot? snapshot = _certificates.Current
                        ?? throw new InvalidOperationException("No accepted cover certificate snapshot is available for an HTTP/3 handshake.");
                    return ValueTask.FromResult(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = snapshot.Certificate,
                        ServerCertificateContext = snapshot.ServerCertificateContext,
                        ApplicationProtocols = tls.ApplicationProtocols.ToList(),
                        EnabledSslProtocols = _tlsProtocols & (SslProtocols.Tls12 | SslProtocols.Tls13),
                        ClientCertificateRequired = false,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    });
                },
            });
        }
        return _inner.BindAsync(endpoint, features, cancellationToken);
    }
}
