using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Dns;

/// <summary>An IPv4 or IPv6 CIDR prefix. The network address is normalized by clearing host bits.</summary>
public sealed class IpPrefix : IEquatable<IpPrefix>
{
    private readonly byte[] _networkBytes;

    public IpPrefix(IPAddress networkAddress, int prefixLength)
    {
        ArgumentNullException.ThrowIfNull(networkAddress);
        int maxBits = networkAddress.AddressFamily switch
        {
            AddressFamily.InterNetwork => 32,
            AddressFamily.InterNetworkV6 => 128,
            _ => throw new ArgumentException("Only IPv4 and IPv6 prefixes are supported.", nameof(networkAddress)),
        };
        if (prefixLength < 0 || prefixLength > maxBits)
        {
            throw new ArgumentOutOfRangeException(nameof(prefixLength));
        }

        byte[] bytes = networkAddress.GetAddressBytes();
        ApplyMask(bytes, prefixLength);
        _networkBytes = bytes;
        PrefixLength = prefixLength;
    }

    public static IpPrefix DefaultFakeIpv4 { get; } = new(IPAddress.Parse("198.18.0.0"), 15);

    public IPAddress NetworkAddress => new(_networkBytes);

    public int PrefixLength { get; }

    public AddressFamily AddressFamily => _networkBytes.Length == 4 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;

    public int AddressBits => _networkBytes.Length * 8;

    public static IpPrefix Parse(string cidr)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cidr);
        string text = cidr.Trim();
        int slash = text.IndexOf('/');
        if (slash <= 0 || slash != text.LastIndexOf('/'))
        {
            throw new FormatException($"'{cidr}' is not a CIDR prefix (expected address/prefix-length).");
        }

        if (!IPAddress.TryParse(text[..slash], out IPAddress? address))
        {
            throw new FormatException($"'{cidr}' does not contain a valid IP address.");
        }

        if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            throw new FormatException("Only IPv4 and IPv6 prefixes are supported.");
        }

        if (!int.TryParse(text[(slash + 1)..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int length))
        {
            throw new FormatException($"'{cidr}' has an invalid prefix length.");
        }

        int maxBits = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (length > maxBits)
        {
            throw new FormatException($"Prefix length {length} exceeds {maxBits} bits for {address.AddressFamily}.");
        }

        return new IpPrefix(address, length);
    }

    public static bool TryParse(string? cidr, out IpPrefix? prefix)
    {
        try
        {
            prefix = cidr is null ? null : Parse(cidr);
            return prefix is not null;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            prefix = null;
            return false;
        }
    }

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        IPAddress normalized = Normalize(address);
        if (normalized.AddressFamily != AddressFamily)
        {
            return false;
        }

        byte[] candidate = normalized.GetAddressBytes();
        int wholeBytes = PrefixLength / 8;
        int remainder = PrefixLength % 8;
        for (int i = 0; i < wholeBytes; i++)
        {
            if (candidate[i] != _networkBytes[i])
            {
                return false;
            }
        }

        if (remainder != 0)
        {
            int mask = 0xff << (8 - remainder) & 0xff;
            if ((candidate[wholeBytes] & mask) != (_networkBytes[wholeBytes] & mask))
            {
                return false;
            }
        }

        return true;
    }

    public bool Overlaps(IpPrefix other)
    {
        ArgumentNullException.ThrowIfNull(other);
        if (AddressFamily != other.AddressFamily)
        {
            return false;
        }

        return PrefixLength <= other.PrefixLength
            ? Contains(other.NetworkAddress)
            : other.Contains(NetworkAddress);
    }

    public bool Equals(IpPrefix? other)
    {
        return other is not null && PrefixLength == other.PrefixLength && _networkBytes.AsSpan().SequenceEqual(other._networkBytes);
    }

    public override bool Equals(object? obj) => Equals(obj as IpPrefix);

    public override int GetHashCode() => HashCode.Combine(PrefixLength, Convert.ToHexString(_networkBytes));

    public override string ToString() => $"{NetworkAddress}/{PrefixLength}";

    internal static IPAddress Normalize(IPAddress address)
    {
        IPAddress normalized = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        if (normalized.AddressFamily == AddressFamily.InterNetworkV6 && normalized.ScopeId != 0)
        {
            byte[] bytes = normalized.GetAddressBytes();
            normalized = new IPAddress(bytes);
        }

        return normalized;
    }

    private static void ApplyMask(byte[] bytes, int prefixLength)
    {
        int wholeBytes = prefixLength / 8;
        int remainder = prefixLength % 8;
        if (remainder != 0)
        {
            bytes[wholeBytes] &= (byte)(0xff << (8 - remainder));
            wholeBytes++;
        }

        for (int i = wholeBytes; i < bytes.Length; i++)
        {
            bytes[i] = 0;
        }
    }
}
