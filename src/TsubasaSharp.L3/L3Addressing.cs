using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.L3;

/// <summary>Canonical, validated IPv4/IPv6 CIDR prefix (host bits must be zero).</summary>
public sealed class L3IpPrefix : IEquatable<L3IpPrefix>
{
    public L3IpPrefix(IPAddress network, int prefixLength)
    {
        ArgumentNullException.ThrowIfNull(network);
        int maxPrefix = network.AddressFamily switch
        {
            AddressFamily.InterNetwork => 32,
            AddressFamily.InterNetworkV6 => 128,
            _ => throw new ArgumentException("Only IPv4 and IPv6 prefixes are supported.", nameof(network)),
        };
        if (prefixLength < 0 || prefixLength > maxPrefix)
        {
            throw new ArgumentOutOfRangeException(nameof(prefixLength));
        }

        if (!IsCanonical(network, prefixLength))
        {
            throw new ArgumentException("Prefix network address has non-zero host bits.", nameof(network));
        }

        Network = network;
        PrefixLength = prefixLength;
    }

    public IPAddress Network { get; }

    public int PrefixLength { get; }

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != Network.AddressFamily)
        {
            return false;
        }

        if (Network.AddressFamily == AddressFamily.InterNetwork)
        {
            uint mask = L3IpAddressMath.MaskV4(PrefixLength);
            return (L3IpAddressMath.ToUInt32(address) & mask) == L3IpAddressMath.ToUInt32(Network);
        }

        UInt128 mask6 = L3IpAddressMath.MaskV6(PrefixLength);
        return (L3IpAddressMath.ToUInt128(address) & mask6) == L3IpAddressMath.ToUInt128(Network);
    }

    /// <summary>True when <paramref name="other"/> is equal to or entirely inside this prefix.</summary>
    public bool Contains(L3IpPrefix other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return other.Network.AddressFamily == Network.AddressFamily
            && other.PrefixLength >= PrefixLength
            && Contains(other.Network);
    }

    public bool Equals(L3IpPrefix? other)
    {
        return other is not null
            && PrefixLength == other.PrefixLength
            && Network.AddressFamily == other.Network.AddressFamily
            && Network.Equals(other.Network);
    }

    public override bool Equals(object? obj) => Equals(obj as L3IpPrefix);

    public override int GetHashCode() => HashCode.Combine(Network, PrefixLength);

    public override string ToString() => Network + "/" + PrefixLength.ToString(System.Globalization.CultureInfo.InvariantCulture);

    private static bool IsCanonical(IPAddress address, int prefixLength)
    {
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return (L3IpAddressMath.ToUInt32(address) & L3IpAddressMath.MaskV4(prefixLength)) == L3IpAddressMath.ToUInt32(address);
        }

        return (L3IpAddressMath.ToUInt128(address) & L3IpAddressMath.MaskV6(prefixLength)) == L3IpAddressMath.ToUInt128(address);
    }
}

internal static class L3IpAddressMath
{
    public static uint ToUInt32(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        if (!address.TryWriteBytes(bytes, out int written) || written != 4)
        {
            throw new ArgumentException("Expected an IPv4 address.", nameof(address));
        }

        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    public static IPAddress FromUInt32(uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return new IPAddress(bytes);
    }

    public static UInt128 ToUInt128(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out int written) || written != 16)
        {
            throw new ArgumentException("Expected an IPv6 address.", nameof(address));
        }

        UInt128 value = UInt128.Zero;
        foreach (byte b in bytes)
        {
            value = (value << 8) | b;
        }

        return value;
    }

    public static IPAddress FromUInt128(UInt128 value)
    {
        Span<byte> bytes = stackalloc byte[16];
        for (int i = 15; i >= 0; i--)
        {
            bytes[i] = (byte)value;
            value >>= 8;
        }

        return new IPAddress(bytes);
    }

    public static uint MaskV4(int prefixLength)
    {
        if (prefixLength == 0)
        {
            return 0;
        }

        return uint.MaxValue << (32 - prefixLength);
    }

    public static UInt128 MaskV6(int prefixLength)
    {
        if (prefixLength == 0)
        {
            return UInt128.Zero;
        }

        if (prefixLength == 128)
        {
            return UInt128.MaxValue;
        }

        return UInt128.MaxValue << (128 - prefixLength);
    }
}
