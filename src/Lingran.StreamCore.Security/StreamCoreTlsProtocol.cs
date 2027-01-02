using System.Net.Security;
using System.Security.Authentication;

namespace Lingran.StreamCore.Security;

/// <summary>Protocol constants for the TLS 1.3-only StreamCore security profile.</summary>
public static class StreamCoreTlsProtocol
{
    /// <summary>The standard ALPN token advertised and accepted by StreamCore security sessions.</summary>
    public const string AlpnText = "h3";

    /// <summary>The standard ALPN value for StreamCore security sessions.</summary>
    public static readonly SslApplicationProtocol Alpn = new(AlpnText);

    /// <summary>The only accepted TLS protocol version. TLS 1.2, TLS 1.1 and older are never offered or accepted.</summary>
    public const SslProtocols RequiredTlsProtocol = SslProtocols.Tls13;

    /// <summary>Extended Key Usage OID for server authentication (id-kp-serverAuth).</summary>
    public const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
}
