using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.TunnelHost;

/// <summary>
/// Platform backend selection for <see cref="TunnelPlatformFactory"/> and shared tunnel address helpers.
/// </summary>
public sealed class TunnelHostOptions
{
    public const int MinimumMtu = 576;
    public const int MaximumMtu = 65535;

    /// <summary>OS ownership seam; defaults to the platform selected for this OS.</summary>
    public ITunnelPlatform? Platform { get; init; }

    /// <summary>Process seam used by the default platform implementation.</summary>
    public ITunnelProcessRunner? ProcessRunner { get; init; }

    /// <summary>Linux DNS backend. Defaults to resolvectl; ResolvConf atomically manages /etc/resolv.conf.</summary>
    public LinuxDnsBackend LinuxDnsBackend { get; init; } = LinuxDnsBackend.Resolvectl;

    /// <summary>
    /// Returns the other usable host address of an IPv4 or IPv6 tunnel subnet, preferring the tunnel
    /// address + 1. The CLI uses this as its default in-tunnel DNS sink. Returns null when no usable
    /// peer host exists. IPv4 prefixes are 1..30 and IPv6 prefixes are 1..127; IPv6 /127 treats both
    /// addresses as usable on-link endpoints, while other IPv6 prefixes reserve the all-zero network address.
    /// </summary>
    public static IPAddress? GetTunnelPeerAddress(IPAddress tunnelAddress, int prefixLength) =>
        TsubasaSharp.Client.Core.Tunneling.TunnelSubnetPeer.Find(tunnelAddress, prefixLength);

}
