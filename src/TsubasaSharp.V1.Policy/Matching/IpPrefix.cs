using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Policy;

/// <summary>An IPv4 or IPv6 CIDR prefix with canonical network bytes and mapped-IPv4 normalization.</summary>
public sealed class IpPrefix : IEquatable<IpPrefix>
{
    private readonly byte[] _networkBytes;

    private IpPrefix(IPAddress network, int prefixLength)
    {
        Network = network;
        PrefixLength = prefixLength;
        _networkBytes = network.GetAddressBytes();
    }

    public IPAddress Network { get; }
    public int PrefixLength { get; }
    public AddressFamily AddressFamily => Network.AddressFamily;
    public int AddressBits => AddressFamily == AddressFamily.InterNetwork ? 32 : 128;

    public static bool TryParse(string? text, out IpPrefix? prefix)
    {
        prefix = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string s = text.Trim();
        int slash = s.IndexOf('/', StringComparison.Ordinal);
        if (slash <= 0 || slash != s.LastIndexOf('/') || slash == s.Length - 1)
        {
            return false;
        }

        string addressText = s[..slash];
        string prefixText = s[(slash + 1)..];
        IPAddress address;
        if (addressText.Contains(':', StringComparison.Ordinal))
        {
            // Keep mapped IPv6 form long enough to validate an IPv6 prefix length, then fold to IPv4 below.
            if (addressText.Contains('%', StringComparison.Ordinal)
                || !IPAddress.TryParse(addressText, out IPAddress? parsedV6)
                || parsedV6.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return false;
            }

            address = parsedV6;
        }
        else if (!IpAddressNormalizer.TryParse(addressText, out address))
        {
            return false;
        }

        int maxBits = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (!TryParsePrefixLength(prefixText, maxBits, out int prefixLength))
        {
            return false;
        }

        // ::ffff:0:0/96 and narrower IPv4-mapped ranges are IPv4 prefixes for matching purposes.
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && prefixLength >= 96 && address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
            prefixLength -= 96;
        }

        byte[] bytes = address.GetAddressBytes();
        Mask(bytes, prefixLength);
        prefix = new IpPrefix(new IPAddress(bytes), prefixLength);
        return true;
    }

    public static IpPrefix Parse(string text) =>
        TryParse(text, out IpPrefix? prefix) && prefix is not null
            ? prefix
            : throw new FormatException($"Invalid CIDR prefix: '{text}'.");

    /// <summary>Returns true when the address (after normalization) belongs to this prefix.</summary>
    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        IPAddress normalized = IpAddressNormalizer.Normalize(address);
        if (normalized.AddressFamily != AddressFamily)
        {
            return false;
        }

        byte[] candidate = normalized.GetAddressBytes();
        byte[] masked = (byte[])candidate.Clone();
        Mask(masked, PrefixLength);
        return masked.AsSpan().SequenceEqual(_networkBytes);
    }

    public override string ToString() => $"{Network}/{PrefixLength}";

    public bool Equals(IpPrefix? other) =>
        other is not null && PrefixLength == other.PrefixLength && _networkBytes.AsSpan().SequenceEqual(other._networkBytes);

    public override bool Equals(object? obj) => Equals(obj as IpPrefix);

    public override int GetHashCode()
    {
        HashCode hash = new();
        hash.Add(PrefixLength);
        hash.AddBytes(_networkBytes);
        return hash.ToHashCode();
    }

    private static bool TryParsePrefixLength(string text, int maxBits, out int length)
    {
        length = 0;
        if (text.Length is 0 or > 3)
        {
            return false;
        }

        foreach (char c in text)
        {
            if (c < '0' || c > '9')
            {
                return false;
            }

            length = (length * 10) + (c - '0');
        }

        return length <= maxBits;
    }

    private static void Mask(byte[] bytes, int prefixLength)
    {
        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;
        for (int i = fullBytes; i < bytes.Length; i++)
        {
            if (i == fullBytes && remainingBits != 0)
            {
                bytes[i] &= (byte)(0xFF << (8 - remainingBits));
            }
            else
            {
                bytes[i] = 0;
            }
        }
    }
}
