using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Diagnostics.Host;

/// <summary>
/// Strict address-rule helpers for config diagnostic facts. They mirror the
/// public validation semantics without exposing or depending on Config internals.
/// </summary>
internal static class ConfigFactAddressRules
{
    public static bool TryParseIp(string? value, [NotNullWhen(true)] out IPAddress? address)
    {
        address = null;
        if (string.IsNullOrEmpty(value) || value.Length > 64) return false;
        if (value.Contains(':'))
        {
            if (value.Any(char.IsWhiteSpace)) return false;
            if (IPAddress.TryParse(value, out var parsed) && parsed.AddressFamily == AddressFamily.InterNetworkV6)
            {
                address = parsed;
                return true;
            }

            return false;
        }

        return TryParseIPv4Strict(value, out address);
    }

    private static bool TryParseIPv4Strict(string value, [NotNullWhen(true)] out IPAddress? address)
    {
        address = null;
        var parts = value.Split('.');
        if (parts.Length != 4) return false;
        Span<byte> bytes = stackalloc byte[4];
        for (var i = 0; i < parts.Length; i++)
        {
            var part = parts[i];
            if (part.Length is 0 or > 3) return false;
            if (part.Length > 1 && part[0] == '0') return false;
            var number = 0;
            foreach (var c in part)
            {
                if (c is < '0' or > '9') return false;
                number = (number * 10) + (c - '0');
            }

            if (number > 255) return false;
            bytes[i] = (byte)number;
        }

        address = new IPAddress(bytes);
        return true;
    }

    public static bool IsLoopbackAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return IPAddress.IsLoopback(address);
    }

    public static bool TryParseCidr(string? value, [NotNullWhen(true)] out IPAddress? address, out int prefixLength)
    {
        address = null;
        prefixLength = 0;
        if (string.IsNullOrEmpty(value) || value.Length > 64) return false;
        var slash = value.IndexOf('/');
        if (slash <= 0 || slash != value.LastIndexOf('/')) return false;
        var ipPart = value[..slash];
        var prefixPart = value[(slash + 1)..];
        if (prefixPart.Length is 0 or > 3) return false;
        if (prefixPart.Length > 1 && prefixPart[0] == '0') return false;
        if (!TryParseIp(ipPart, out var parsed)) return false;
        var number = 0;
        foreach (var c in prefixPart)
        {
            if (c is < '0' or > '9') return false;
            number = (number * 10) + (c - '0');
        }

        var max = parsed!.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
        if (number > max) return false;
        address = parsed;
        prefixLength = number;
        return true;
    }

    public static bool CidrsOverlap(IPAddress first, int firstPrefix, IPAddress second, int secondPrefix)
    {
        if (first.AddressFamily != second.AddressFamily) return false;
        var a = first.GetAddressBytes();
        var b = second.GetAddressBytes();
        var sharedPrefix = Math.Min(firstPrefix, secondPrefix);
        var fullBytes = sharedPrefix / 8;
        for (var i = 0; i < fullBytes; i++)
        {
            if (a[i] != b[i]) return false;
        }

        var remainingBits = sharedPrefix % 8;
        if (remainingBits != 0)
        {
            var mask = (byte)(0xFF << (8 - remainingBits));
            if ((a[fullBytes] & mask) != (b[fullBytes] & mask)) return false;
        }

        return true;
    }
}
