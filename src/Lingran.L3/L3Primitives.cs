namespace Lingran.L3;

/// <summary>Shared TUN packet-size limits.</summary>
public static class L3Protocol
{
    /// <summary>Minimum supported IPv4/IPv6 tunnel MTU.</summary>
    public const int MinMtu = 1280;
    /// <summary>Maximum supported IPv4/IPv6 tunnel MTU.</summary>
    public const int MaxMtu = 1500;
    /// <summary>Default IPv4/IPv6 tunnel MTU.</summary>
    public const int DefaultMtu = 1500;
}

/// <summary>Address-family bits used by mobile tunnel plans.</summary>
public static class L3AddressFamilies
{
    /// <summary>IPv4 family bit.</summary>
    public const byte IPv4 = 0x01;
    /// <summary>IPv6 family bit.</summary>
    public const byte IPv6 = 0x02;
    /// <summary>Both address families.</summary>
    public const byte All = IPv4 | IPv6;
    /// <summary>Returns true when the mask selects only known families and is non-empty.</summary>
    public static bool IsValidMask(byte mask) => mask != 0 && (mask & ~All) == 0;
    /// <summary>Returns true when the mask contains the given family bit.</summary>
    public static bool Contains(byte mask, byte familyBit) => (mask & familyBit) != 0;
}

/// <summary>Lifecycle state of a mobile tunnel address lease.</summary>
public enum L3LeaseState
{
    /// <summary>Lease is reserved before confirmation.</summary>
    Reserved,
    /// <summary>Lease is active and usable.</summary>
    Active,
    /// <summary>Lease is being revoked.</summary>
    Revoking,
    /// <summary>Lease is being flushed.</summary>
    Flushing,
    /// <summary>Lease is quarantined before address reuse.</summary>
    Quarantined,
}

/// <summary>Immutable description of the tunnel addresses handed to a platform VPN builder.</summary>
public readonly record struct L3LeaseSnapshot(
    ulong LeaseId,
    L3LeaseState State,
    byte FamilyMask,
    ushort Mtu,
    ushort TtlSeconds,
    System.Net.IPAddress Ipv4Address,
    System.Net.IPAddress Ipv6Address,
    System.TimeSpan CreatedAt,
    System.TimeSpan ExpiresAt);

/// <summary>Address classification used by mobile tunnel plans.</summary>
public static class L3IpPacket
{
    /// <summary>Rejects unspecified, multicast, broadcast/reserved, and IPv4-mapped addresses.</summary>
    public static bool IsUnicast(System.Net.IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            Span<byte> bytes = stackalloc byte[4];
            if (!address.TryWriteBytes(bytes, out int written) || written != 4) return false;
            return bytes[0] != 0 && bytes[0] < 224;
        }
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            return !address.Equals(System.Net.IPAddress.IPv6Any) && !address.IsIPv6Multicast && !address.IsIPv4MappedToIPv6;
        }
        return false;
    }
}
