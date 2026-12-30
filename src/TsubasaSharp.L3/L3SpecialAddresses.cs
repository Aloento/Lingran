using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.L3;

public enum L3SpecialAddressKind
{
    None = 0,
    ThisNetwork,
    Private,
    SharedAddressSpace,
    Loopback,
    LinkLocal,
    SiteLocal,
    Documentation,
    Benchmarking,
    Multicast,
    Broadcast,
    Unspecified,
    Reserved,
    IetfProtocolAssignment,
    Translation,
    Deprecated,
    DiscardOnly,
}

/// <summary>
/// Conservative special-purpose destination registry used by the public-only v1 policy.
/// Sources: IANA IPv4/IPv6 Special-Purpose Address Registries and the L3 baseline section 7.5.
/// The list deliberately errs on the side of treating an address as special.
/// </summary>
public static class L3SpecialAddresses
{
    private readonly record struct Block(L3IpPrefix Prefix, L3SpecialAddressKind Kind);

    private static readonly Block[] Blocks = CreateBlocks();

    public static bool IsSpecial(IPAddress address) => Classify(address) != L3SpecialAddressKind.None;

    /// <summary>Snapshot of all special-purpose prefix blocks (IPv4 and IPv6) for kernel rule generation.</summary>
    public static IReadOnlyList<L3IpPrefix> GetSpecialPrefixes()
    {
        L3IpPrefix[] result = new L3IpPrefix[Blocks.Length];
        for (int i = 0; i < Blocks.Length; i++) result[i] = Blocks[i].Prefix;
        return result;
    }

    public static L3SpecialAddressKind Classify(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily is not AddressFamily.InterNetwork and not AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException("Only IPv4 and IPv6 addresses are supported.", nameof(address));
        }

        foreach (Block block in Blocks)
        {
            if (block.Prefix.Contains(address))
            {
                return block.Kind;
            }
        }

        return L3SpecialAddressKind.None;
    }

    /// <summary>True when the union of special-purpose blocks covers every address in the prefix.</summary>
    internal static bool IsPrefixEntirelySpecial(L3IpPrefix prefix)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        bool ipv6 = prefix.Network.AddressFamily == AddressFamily.InterNetworkV6;
        int width = ipv6 ? 128 : 32;
        UInt128 targetStart = ipv6 ? L3IpAddressMath.ToUInt128(prefix.Network) : L3IpAddressMath.ToUInt32(prefix.Network);
        UInt128 targetEnd = targetStart + HostMask(width, prefix.PrefixLength);
        List<(UInt128 Start, UInt128 End)> ranges = [];
        foreach (Block block in Blocks)
        {
            if ((block.Prefix.Network.AddressFamily == AddressFamily.InterNetworkV6) != ipv6) continue;
            UInt128 start = ipv6 ? L3IpAddressMath.ToUInt128(block.Prefix.Network) : L3IpAddressMath.ToUInt32(block.Prefix.Network);
            ranges.Add((start, start + HostMask(width, block.Prefix.PrefixLength)));
        }
        ranges.Sort(static (left, right) => left.Start.CompareTo(right.Start));
        UInt128 cursor = targetStart;
        foreach ((UInt128 start, UInt128 end) in ranges)
        {
            if (end < cursor) continue;
            if (start > cursor) return false;
            if (end >= targetEnd) return true;
            cursor = end + 1;
        }
        return false;
    }

    private static UInt128 HostMask(int width, int prefixLength)
    {
        if (prefixLength == 0) return width == 32 ? uint.MaxValue : UInt128.MaxValue;
        return (UInt128.One << (width - prefixLength)) - 1;
    }

    private static Block[] CreateBlocks()
    {
        static Block B(string cidr, L3SpecialAddressKind kind)
        {
            int slash = cidr.IndexOf((char)47, StringComparison.Ordinal);
            return new Block(
                new L3IpPrefix(IPAddress.Parse(cidr.AsSpan(0, slash)), int.Parse(cidr.AsSpan(slash + 1), System.Globalization.CultureInfo.InvariantCulture)),
                kind);
        }

        return
        [
            // IPv4. More specific blocks precede broader ones.
            B("255.255.255.255/32", L3SpecialAddressKind.Broadcast),
            B("0.0.0.0/8", L3SpecialAddressKind.ThisNetwork),
            B("10.0.0.0/8", L3SpecialAddressKind.Private),
            B("100.64.0.0/10", L3SpecialAddressKind.SharedAddressSpace),
            B("127.0.0.0/8", L3SpecialAddressKind.Loopback),
            B("169.254.0.0/16", L3SpecialAddressKind.LinkLocal),
            B("172.16.0.0/12", L3SpecialAddressKind.Private),
            B("192.0.0.0/24", L3SpecialAddressKind.IetfProtocolAssignment),
            B("192.0.2.0/24", L3SpecialAddressKind.Documentation),
            B("192.31.196.0/24", L3SpecialAddressKind.IetfProtocolAssignment),
            B("192.52.193.0/24", L3SpecialAddressKind.IetfProtocolAssignment),
            B("192.88.99.0/24", L3SpecialAddressKind.Deprecated),
            B("192.168.0.0/16", L3SpecialAddressKind.Private),
            B("192.175.48.0/24", L3SpecialAddressKind.IetfProtocolAssignment),
            B("198.18.0.0/15", L3SpecialAddressKind.Benchmarking),
            B("198.51.100.0/24", L3SpecialAddressKind.Documentation),
            B("203.0.113.0/24", L3SpecialAddressKind.Documentation),
            B("224.0.0.0/4", L3SpecialAddressKind.Multicast),
            B("240.0.0.0/4", L3SpecialAddressKind.Reserved),

            // IPv6.
            B("::/128", L3SpecialAddressKind.Unspecified),
            B("::1/128", L3SpecialAddressKind.Loopback),
            B("::ffff:0:0/96", L3SpecialAddressKind.Translation),
            B("::/96", L3SpecialAddressKind.Deprecated),
            B("64:ff9b::/96", L3SpecialAddressKind.Translation),
            B("64:ff9b:1::/48", L3SpecialAddressKind.Translation),
            B("100::/64", L3SpecialAddressKind.DiscardOnly),
            B("2001::/23", L3SpecialAddressKind.IetfProtocolAssignment),
            B("2001:db8::/32", L3SpecialAddressKind.Documentation),
            B("2002::/16", L3SpecialAddressKind.Deprecated),
            B("2620:4f:8000::/48", L3SpecialAddressKind.IetfProtocolAssignment),
            B("3fff::/20", L3SpecialAddressKind.Documentation),
            B("5f00::/16", L3SpecialAddressKind.Reserved),
            B("fc00::/7", L3SpecialAddressKind.Private),
            B("fe80::/10", L3SpecialAddressKind.LinkLocal),
            B("fec0::/10", L3SpecialAddressKind.SiteLocal),
            B("ff00::/8", L3SpecialAddressKind.Multicast),
        ];
    }
}
