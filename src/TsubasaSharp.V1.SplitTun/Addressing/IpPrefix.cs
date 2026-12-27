using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.SplitTun.Addressing;

/// <summary>Normalizes IPv4-mapped IPv6 inputs and compares addresses by their address bits.</summary>
public static class IpAddressNormalizer
{
    public static IPAddress Normalize(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }
        return address;
    }

    public static bool IsIPv4Mapped(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6;
    }

    public static bool AreSame(IPAddress left, IPAddress right)
    {
        IPAddress a = Normalize(left);
        IPAddress b = Normalize(right);
        return a.AddressFamily == b.AddressFamily && a.GetAddressBytes().AsSpan().SequenceEqual(b.GetAddressBytes());
    }

    /// <summary>Returns a scope-independent key made of the normalized address bytes.</summary>
    public static string Key(IPAddress address)
    {
        return Convert.ToHexString(Normalize(address).GetAddressBytes());
    }
}

/// <summary>An IPv4 or IPv6 CIDR prefix. Construction canonicalizes host bits and mapped IPv4 prefixes.</summary>
public readonly record struct IpPrefix
{
    public IPAddress Network { get; }
    public int PrefixLength { get; }
    public AddressFamily Family => Network?.AddressFamily ?? AddressFamily.Unknown;
    public bool IsIPv4 => Family == AddressFamily.InterNetwork;
    public bool IsIPv6 => Family == AddressFamily.InterNetworkV6;
    public int AddressBitLength => IsIPv4 ? 32 : 128;
    public int HostBitLength => AddressBitLength - PrefixLength;

    public static IpPrefix IPv4All => Create(IPAddress.Any, 0);
    public static IpPrefix IPv6All => Create(IPAddress.IPv6Any, 0);

    internal IpPrefix(IPAddress network, int prefixLength)
    {
        Network = network;
        PrefixLength = prefixLength;
    }

    public static IpPrefix Create(IPAddress address, int prefixLength)
    {
        ArgumentNullException.ThrowIfNull(address);
        AddressFamily family = address.AddressFamily;
        if (family != AddressFamily.InterNetwork && family != AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException("Only IPv4 and IPv6 addresses are supported.", nameof(address));
        }
        int maxLength = family == AddressFamily.InterNetwork ? 32 : 128;
        if (prefixLength < 0 || prefixLength > maxLength)
        {
            throw new ArgumentOutOfRangeException(nameof(prefixLength), prefixLength, "Prefix length is outside the address family range.");
        }

        if (family == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6 && prefixLength >= 96)
        {
            address = address.MapToIPv4();
            prefixLength -= 96;
            family = AddressFamily.InterNetwork;
            maxLength = 32;
        }

        byte[] bytes = address.GetAddressBytes();
        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;
        if (remainingBits != 0)
        {
            bytes[fullBytes] &= (byte)(0xFF << (8 - remainingBits));
            fullBytes++;
        }
        for (int i = fullBytes; i < bytes.Length; i++)
        {
            bytes[i] = 0;
        }
        return new IpPrefix(new IPAddress(bytes), prefixLength);
    }

    public static IpPrefix Parse(string text)
    {
        if (!TryParse(text, out IpPrefix prefix))
        {
            throw new FormatException($"'{text}' is not a valid CIDR prefix (address/prefix-length).");
        }
        return prefix;
    }

    public static bool TryParse(string? text, out IpPrefix prefix)
    {
        prefix = default;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }
        string value = text.Trim();
        int slash = value.LastIndexOf('/');
        if (slash <= 0 || slash == value.Length - 1)
        {
            return false;
        }
        string addressText = value[..slash].Trim();
        string lengthText = value[(slash + 1)..].Trim();
        if (addressText.Contains('%', StringComparison.Ordinal) || lengthText.Contains('%', StringComparison.Ordinal))
        {
            return false;
        }
        if (!IPAddress.TryParse(addressText, out IPAddress? address))
        {
            return false;
        }
        if (address.AddressFamily != AddressFamily.InterNetwork && address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return false;
        }
        if (!int.TryParse(lengthText, NumberStyles.None, CultureInfo.InvariantCulture, out int length))
        {
            return false;
        }
        int max = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (length < 0 || length > max)
        {
            return false;
        }
        try
        {
            prefix = Create(address, length);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (Network is null)
        {
            return false;
        }
        IPAddress candidate = IpAddressNormalizer.Normalize(address);
        if (candidate.AddressFamily != Family)
        {
            return false;
        }
        byte[] bytes = candidate.GetAddressBytes();
        byte[] network = Network.GetAddressBytes();
        int fullBytes = PrefixLength / 8;
        int remainingBits = PrefixLength % 8;
        if (!bytes.AsSpan(0, fullBytes).SequenceEqual(network.AsSpan(0, fullBytes)))
        {
            return false;
        }
        if (remainingBits == 0)
        {
            return true;
        }
        int mask = 0xFF << (8 - remainingBits);
        return (bytes[fullBytes] & mask) == (network[fullBytes] & mask);
    }

    public bool Contains(ReadOnlySpan<byte> addressBytes)
    {
        if (Network is null)
        {
            return false;
        }
        int expectedLength = IsIPv4 ? 4 : 16;
        if (addressBytes.Length != expectedLength)
        {
            return false;
        }
        byte[] network = Network.GetAddressBytes();
        int fullBytes = PrefixLength / 8;
        int remainingBits = PrefixLength % 8;
        if (!addressBytes[..fullBytes].SequenceEqual(network.AsSpan(0, fullBytes)))
        {
            return false;
        }
        if (remainingBits == 0)
        {
            return true;
        }
        int mask = 0xFF << (8 - remainingBits);
        return (addressBytes[fullBytes] & mask) == (network[fullBytes] & mask);
    }

    public bool IsSupersetOf(IpPrefix other)
    {
        if (Network is null || other.Network is null || Family != other.Family || PrefixLength > other.PrefixLength)
        {
            return false;
        }
        return Contains(other.Network.GetAddressBytes());
    }

    public bool IsSubnetOf(IpPrefix other) => other.IsSupersetOf(this);

    public bool Overlaps(IpPrefix other) => IsSupersetOf(other) || other.IsSupersetOf(this);

    public override string ToString() => $"{Network}/{PrefixLength}";
}
