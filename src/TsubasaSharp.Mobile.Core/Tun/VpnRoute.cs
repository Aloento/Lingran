using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Mobile.Core.Tun;

/// <summary>One canonical IPv4 or IPv6 route installed into the Android VPN interface.</summary>
public sealed record VpnRoute
{
    /// <summary>Network address with all host bits clear.</summary>
    public required IPAddress Network { get; init; }

    /// <summary>Prefix length: 0..32 for IPv4, 0..128 for IPv6.</summary>
    public int PrefixLength { get; init; }

    public AddressFamily Family => Network.AddressFamily;
    public string Cidr => Network.ToString() + "/" + PrefixLength.ToString(CultureInfo.InvariantCulture);

    public static VpnRoute IPv4Default { get; } = new() { Network = IPAddress.Any, PrefixLength = 0 };
    public static VpnRoute IPv6Default { get; } = new() { Network = IPAddress.IPv6Any, PrefixLength = 0 };

    /// <summary>Parses a canonical CIDR prefix; host bits, brackets and non-canonical forms are rejected.</summary>
    public static VpnRoute Parse(string cidr)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cidr);
        ReadOnlySpan<char> text = cidr.AsSpan();
        int slash = text.IndexOf('/');
        if (slash <= 0 || slash != text.LastIndexOf('/'))
            throw new ArgumentException("A route must be an IPv4 or IPv6 CIDR prefix.", nameof(cidr));
        if (!IPAddress.TryParse(text[..slash], out IPAddress? network) || network is null
            || !int.TryParse(text[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int prefixLength))
            throw new ArgumentException("A route must be an IPv4 or IPv6 CIDR prefix.", nameof(cidr));
        var route = new VpnRoute { Network = network, PrefixLength = prefixLength }.Validate();
        if (!string.Equals(route.Cidr, cidr, StringComparison.Ordinal))
            throw new ArgumentException("A route must be a canonical IPv4 or IPv6 CIDR prefix.", nameof(cidr));
        return route;
    }

    /// <summary>Validates the address family, prefix length and zero host bits, returning this route.</summary>
    public VpnRoute Validate()
    {
        if (Network is null) throw new ArgumentException("A route requires a network address.", nameof(Network));
        int bits;
        if (Network.AddressFamily == AddressFamily.InterNetwork)
        {
            bits = 32;
        }
        else if (Network.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (Network.IsIPv4MappedToIPv6)
                throw new ArgumentException("An IPv4-mapped IPv6 route is not allowed.", nameof(Network));
            bits = 128;
        }
        else
        {
            throw new ArgumentException("A route must be IPv4 or IPv6.", nameof(Network));
        }
        if (PrefixLength < 0 || PrefixLength > bits)
            throw new ArgumentOutOfRangeException(nameof(PrefixLength));
        byte[] bytes = Network.GetAddressBytes();
        int fullBytes = PrefixLength / 8;
        int remainingBits = PrefixLength % 8;
        if (remainingBits != 0)
        {
            byte mask = (byte)(0xFF << (8 - remainingBits));
            if ((bytes[fullBytes] & mask) != 0)
                throw new ArgumentException("A route must not carry host bits.", nameof(Network));
            fullBytes++;
        }
        for (int index = fullBytes; index < bytes.Length; index++)
            if (bytes[index] != 0)
                throw new ArgumentException("A route must not carry host bits.", nameof(Network));
        return this;
    }

    public override string ToString() => Cidr;
}
