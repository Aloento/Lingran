using System.Net;
using Lingran.Cover;
using Lingran.TlsTcp;

namespace Lingran.ServerHost;

/// <summary>
/// Derives the TLS-TCP cover fallback from the real, already-bound cover host: the primary public cover listener
/// on a loopback-reachable address. Unauthenticated TLS-TCP connections are relayed there after their outer TLS
/// 1.3 handshake with the same cover certificate, so a probe observes the genuine Kestrel cover site.
/// </summary>
internal static class TlsTcpCoverUpstream
{
    internal static TlsTcpCoverFallback? TryCreate(CoverServer? coverServer)
    {
        if (coverServer is null) return null;
        IReadOnlyList<CoverListenerStatus> listeners = coverServer.BoundListeners;
        if (listeners.Count == 0) return null;
        CoverListenerStatus primary = listeners[0];
        if (primary.ListenPort is < 1 or > 65535) return null;
        if (!IPAddress.TryParse(primary.ListenAddress, out IPAddress? address) || address is null) return null;
        IPAddress target = address.Equals(IPAddress.Any) ? IPAddress.Loopback
            : address.Equals(IPAddress.IPv6Any) ? IPAddress.IPv6Loopback
            : address;
        return new TlsTcpCoverFallback(target.ToString(), primary.ListenPort);
    }
}
