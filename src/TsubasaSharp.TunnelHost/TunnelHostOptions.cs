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
    public static IPAddress? GetTunnelPeerAddress(IPAddress tunnelAddress, int prefixLength)
    {
        ArgumentNullException.ThrowIfNull(tunnelAddress);
        if (tunnelAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            if (prefixLength is < 1 or > 30)
                throw new ArgumentOutOfRangeException(nameof(prefixLength), prefixLength, "PrefixLength must be in 1..30.");
            uint value = BinaryPrimitives.ReadUInt32BigEndian(tunnelAddress.GetAddressBytes());
            uint mask = uint.MaxValue << (32 - prefixLength);
            uint network = value & mask;
            uint broadcast = network | ~mask;
            if (value == network || value == broadcast)
                return null;
            uint candidate = value + 1;
            if (candidate >= broadcast)
                candidate = value - 1;
            if (candidate <= network || candidate >= broadcast)
                return null;
            Span<byte> bytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(bytes, candidate);
            return new IPAddress(bytes);
        }
        if (tunnelAddress.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (prefixLength is < 1 or > 127)
                throw new ArgumentOutOfRangeException(nameof(prefixLength), prefixLength, "IPv6 PrefixLength must be in 1..127.");
            UInt128 value = BinaryPrimitives.ReadUInt128BigEndian(tunnelAddress.GetAddressBytes());
            UInt128 mask = UInt128.MaxValue << (128 - prefixLength);
            UInt128 network = value & mask;
            UInt128 last = network | ~mask;
            bool IsUsableHost(UInt128 candidate) =>
                candidate != UInt128.Zero
                && candidate >= network
                && candidate <= last
                && (prefixLength == 127 || candidate != network);
            if (!IsUsableHost(value))
                return null;
            UInt128 other = value < last ? value + 1 : value - 1;
            if (!IsUsableHost(other))
                return null;
            Span<byte> bytes = stackalloc byte[16];
            BinaryPrimitives.WriteUInt128BigEndian(bytes, other);
            return new IPAddress(bytes);
        }
        throw new ArgumentException("An IPv4 or IPv6 tunnel address is required.", nameof(tunnelAddress));
    }
}
