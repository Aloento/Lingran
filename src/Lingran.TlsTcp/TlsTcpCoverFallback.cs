using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Lingran.TlsTcp;

/// <summary>
/// Real TLS cover listener that unauthenticated TLS-TCP connections are transparently relayed to. The upstream is
/// spoken to with an ordinary client TLS handshake over loopback and the presented certificate must be byte-for-byte
/// the same cover certificate the TLS-TCP listener presents; a local process that takes over the port cannot
/// impersonate the cover site. No tunnel state, credential or payload is ever sent upstream.
/// </summary>
public sealed class TlsTcpCoverFallback
{
    public TlsTcpCoverFallback(string host, int port, string targetHost = "localhost")
    {
        if (string.IsNullOrWhiteSpace(host) || host.Length > 253) throw new ArgumentException("A cover fallback host is required.", nameof(host));
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        if (string.IsNullOrWhiteSpace(targetHost) || targetHost.Length > 253) throw new ArgumentException("A cover fallback target host is required.", nameof(targetHost));
        Host = host;
        Port = port;
        TargetHost = targetHost;
    }

    /// <summary>Host of the real cover TLS listener (normally the loopback address of the local Kestrel cover).</summary>
    public string Host { get; }
    /// <summary>TCP port of the real cover TLS listener.</summary>
    public int Port { get; }
    /// <summary>SNI/host name presented in the inner TLS handshake; certificate identity is pinned to the outer cover leaf.</summary>
    public string TargetHost { get; }

    internal async ValueTask<Stream> ConnectAsync(X509Certificate2 expectedCoverCertificate, string negotiatedApplicationProtocol, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(expectedCoverCertificate);
        ArgumentNullException.ThrowIfNull(negotiatedApplicationProtocol);
        byte[] expectedLeaf = expectedCoverCertificate.RawData;
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(Host, Port, cancellationToken).ConfigureAwait(false);
            var network = new NetworkStream(socket, ownsSocket: true);
            var ssl = new SslStream(network, leaveInnerStreamOpen: false, (_, certificate, _, _) =>
            {
                if (certificate is null) return false;
                byte[] presented = certificate.GetRawCertData();
                return presented.AsSpan().SequenceEqual(expectedLeaf);
            });
            var authentication = new SslClientAuthenticationOptions
            {
                TargetHost = TargetHost,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ApplicationProtocols = negotiatedApplicationProtocol.Length == 0
                    ? []
                    : [new SslApplicationProtocol(negotiatedApplicationProtocol)],
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowRenegotiation = false,
            };
            try
            {
                await ssl.AuthenticateAsClientAsync(authentication, cancellationToken).ConfigureAwait(false);
                return ssl;
            }
            catch
            {
                await ssl.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
