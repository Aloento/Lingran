using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Policy;

/// <summary>Normalizes IP addresses before they become facts or prefixes.</summary>
public static class IpAddressNormalizer
{
    /// <summary>
    /// IPv4-mapped IPv6 addresses become IPv4. An IPv6 scope id is dropped; policy matching never routes packets.
    /// </summary>
    public static IPAddress Normalize(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
        {
            return new IPAddress(address.GetAddressBytes());
        }

        return address;
    }

    /// <summary>Strict textual parse. Zoned IPv6 literals and shorthand IPv4 are rejected.</summary>
    public static bool TryParse(string? text, out IPAddress address)
    {
        address = IPAddress.None;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string s = text.Trim();
        if (s.Contains('%', StringComparison.Ordinal))
        {
            return false;
        }

        if (!IPAddress.TryParse(s, out IPAddress? parsed))
        {
            return false;
        }

        if (parsed.AddressFamily == AddressFamily.InterNetwork)
        {
            if (!IsStrictDottedQuad(s))
            {
                return false;
            }
        }
        else if (parsed.AddressFamily != AddressFamily.InterNetworkV6 || !s.Contains(':', StringComparison.Ordinal))
        {
            return false;
        }

        address = Normalize(parsed);
        return true;
    }

    public static IPAddress Parse(string text) =>
        TryParse(text, out IPAddress address)
            ? address
            : throw new FormatException($"Invalid IP address: '{text}'.");

    private static bool IsStrictDottedQuad(string s)
    {
        string[] parts = s.Split('.');
        if (parts.Length != 4)
        {
            return false;
        }

        foreach (string part in parts)
        {
            if (part.Length is 0 or > 3)
            {
                return false;
            }

            if (part.Length > 1 && part[0] == '0')
            {
                return false;
            }

            int value = 0;
            foreach (char c in part)
            {
                if (c < '0' || c > '9')
                {
                    return false;
                }

                value = (value * 10) + (c - '0');
            }

            if (value > 255)
            {
                return false;
            }
        }

        return true;
    }
}
