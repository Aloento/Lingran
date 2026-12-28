using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Config;

internal static class ConfigRules
{
    public static bool IsValidId(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > ConfigLimits.MaxIdLength)
        {
            return false;
        }

        if (!IsAsciiLetterOrDigit(value[0]))
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!IsAsciiLetterOrDigit(c) && c is not '.' and not '_' and not '-')
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsValidHostname(string? value, bool lowercaseOnly)
    {
        if (string.IsNullOrEmpty(value) || value.Length > ConfigLimits.MaxHostnameLength)
        {
            return false;
        }

        if (value.EndsWith('.'))
        {
            return false;
        }

        if (lowercaseOnly && value.Any(char.IsUpper))
        {
            return false;
        }

        var labels = value.Split('.');
        foreach (var label in labels)
        {
            if (label.Length is 0 or > 63)
            {
                return false;
            }

            if (label[0] == '-' || label[^1] == '-')
            {
                return false;
            }

            foreach (var c in label)
            {
                if (!IsAsciiLetterOrDigit(c) && c != '-')
                {
                    return false;
                }

                if (lowercaseOnly && c is >= 'A' and <= 'Z')
                {
                    return false;
                }
            }
        }

        return !TryParseIp(value, out _);
    }

    public static bool IsValidHostnameOrIpAddress(string? value)
    {
        return TryParseIp(value, out _) || IsValidHostname(value, lowercaseOnly: false);
    }

    public static bool TryParseIp(string? value, [NotNullWhen(true)] out IPAddress? address)
    {
        address = null;
        if (string.IsNullOrEmpty(value) || value.Length > 64)
        {
            return false;
        }

        if (value.Contains(':'))
        {
            if (value.Any(char.IsWhiteSpace))
            {
                return false;
            }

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
        if (parts.Length != 4)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[4];
        for (var i = 0; i < parts.Length; i++)
        {
            var part = parts[i];
            if (part.Length is 0 or > 3)
            {
                return false;
            }

            if (part.Length > 1 && part[0] == '0')
            {
                return false;
            }

            var number = 0;
            foreach (var c in part)
            {
                if (c is < '0' or > '9')
                {
                    return false;
                }

                number = (number * 10) + (c - '0');
            }

            if (number > 255)
            {
                return false;
            }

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

    public static bool IsAnyAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
    }

    /// <summary>Same port plus equal address or any wildcard address is treated as a conflict.</summary>
    public static bool AddressesOverlap(IPAddress left, IPAddress right)
    {
        return left.Equals(right) || IsAnyAddress(left) || IsAnyAddress(right);
    }

    public static bool TryParseCidr(string? value, [NotNullWhen(true)] out IPAddress? address, out int prefixLength)
    {
        address = null;
        prefixLength = 0;
        if (string.IsNullOrEmpty(value) || value.Length > 64)
        {
            return false;
        }

        var slash = value.IndexOf('/');
        if (slash <= 0 || slash != value.LastIndexOf('/'))
        {
            return false;
        }

        var ipPart = value[..slash];
        var prefixPart = value[(slash + 1)..];
        if (prefixPart.Length is 0 or > 3)
        {
            return false;
        }

        if (prefixPart.Length > 1 && prefixPart[0] == '0')
        {
            return false;
        }

        if (!TryParseIp(ipPart, out var parsed))
        {
            return false;
        }

        var number = 0;
        foreach (var c in prefixPart)
        {
            if (c is < '0' or > '9')
            {
                return false;
            }

            number = (number * 10) + (c - '0');
        }

        var max = parsed.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
        if (number > max)
        {
            return false;
        }

        address = parsed;
        prefixLength = number;
        return true;
    }

    public static bool CidrsOverlap(IPAddress first, int firstPrefix, IPAddress second, int secondPrefix)
    {
        if (first.AddressFamily != second.AddressFamily)
        {
            return false;
        }

        var a = first.GetAddressBytes();
        var b = second.GetAddressBytes();
        var sharedPrefix = Math.Min(firstPrefix, secondPrefix);
        var fullBytes = sharedPrefix / 8;
        for (var i = 0; i < fullBytes; i++)
        {
            if (a[i] != b[i])
            {
                return false;
            }
        }

        var remainingBits = sharedPrefix % 8;
        if (remainingBits != 0)
        {
            var mask = (byte)(0xFF << (8 - remainingBits));
            if ((a[fullBytes] & mask) != (b[fullBytes] & mask))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsAbsolutePath(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > ConfigLimits.MaxPathLength || value.Any(char.IsControl))
        {
            return false;
        }

        if (value[0] == '/')
        {
            return true;
        }

        if (value.Length >= 3 && IsAsciiLetter(value[0]) && value[1] == ':' && (value[2] == '\\' || value[2] == '/'))
        {
            return true;
        }

        return value.StartsWith("\\\\", StringComparison.Ordinal);
    }

    /// <summary>Returns an error code, or null when the value is usable optional text.</summary>
    public static string? CheckText(string? value, int maxLength = ConfigLimits.MaxStringLength)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return ConfigErrorCodes.EmptyString;
        }

        if (value.Length > maxLength)
        {
            return ConfigErrorCodes.StringTooLong;
        }

        foreach (var c in value)
        {
            if (char.IsControl(c))
            {
                return ConfigErrorCodes.InvalidText;
            }
        }

        return null;
    }

    public static bool IsValidSecretName(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > ConfigLimits.MaxSecretNameLength)
        {
            return false;
        }

        if (value.Length != value.Trim().Length)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (char.IsControl(c))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsValidEmail(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 254 || value.Any(char.IsWhiteSpace))
        {
            return false;
        }

        var at = value.IndexOf('@');
        if (at <= 0 || at != value.LastIndexOf('@') || at == value.Length - 1)
        {
            return false;
        }

        var local = value[..at];
        var host = value[(at + 1)..];
        if (local.Length > 64 || local[0] == '.' || local[^1] == '.' || local.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (var c in local)
        {
            if (!IsAsciiLetterOrDigit(c) && ".!#$%&'*+/=?^_`{|}~-".IndexOf(c) < 0)
            {
                return false;
            }
        }

        return IsValidHostname(host, lowercaseOnly: false) && host.Contains('.');
    }

    public static bool IsValidLanguageTag(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 64)
        {
            return false;
        }

        var parts = value.Split('-');
        if (parts[0].Length is < 2 or > 8 || !parts[0].All(IsAsciiLetter))
        {
            return false;
        }

        for (var i = 1; i < parts.Length; i++)
        {
            var part = parts[i];
            if (part.Length is < 1 or > 8 || !part.All(IsAsciiLetterOrDigit))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsHttpsUrl(string? value) => CheckHttpsUrl(value) is null;

    public static bool IsHttpsUrl(string? value, [NotNullWhen(true)] out Uri? uri)
    {
        uri = CheckHttpsUrl(value) is null ? new Uri(value!, UriKind.Absolute) : null;
        return uri is not null;
    }

    /// <summary>Returns null when the value is an allowed HTTPS endpoint, otherwise a diagnostic code.</summary>
    public static string? CheckHttpsUrl(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > ConfigLimits.MaxUrlLength || value.Any(char.IsControl))
        {
            return ConfigErrorCodes.InvalidUrl;
        }

        if (!Uri.TryCreate(value, UriKind.Absolute, out var parsed) || parsed.Host.Length == 0)
        {
            return ConfigErrorCodes.InvalidUrl;
        }

        if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return ConfigErrorCodes.InsecureUrl;
        }

        if (parsed.UserInfo.Length != 0)
        {
            return ConfigErrorCodes.UrlUserInfoForbidden;
        }

        if (value.Contains('?', StringComparison.Ordinal) || value.Contains('#', StringComparison.Ordinal))
        {
            return ConfigErrorCodes.UrlComponentNotAllowed;
        }

        return null;
    }

    /// <summary>Returns null when the mirror URL is allowed, otherwise a diagnostic code.</summary>
    public static string? CheckMirrorUrl(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > ConfigLimits.MaxUrlLength || value.Any(char.IsControl))
        {
            return ConfigErrorCodes.InvalidUrl;
        }

        if (value.Contains('?', StringComparison.Ordinal) || value.Contains('#', StringComparison.Ordinal))
        {
            return ConfigErrorCodes.UrlComponentNotAllowed;
        }

        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Host.Length == 0)
        {
            return ConfigErrorCodes.InvalidUrl;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return ConfigErrorCodes.InsecureUrl;
        }

        if (uri.UserInfo.Length != 0)
        {
            return ConfigErrorCodes.UrlUserInfoForbidden;
        }

        var host = uri.DnsSafeHost.Trim('[', ']');
        if (TryParseIp(host, out var address))
        {
            return IsPublicInternetAddress(address) ? null : ConfigErrorCodes.RestrictedNetworkTarget;
        }

        return IsRestrictedHostname(host) ? ConfigErrorCodes.RestrictedNetworkTarget : null;
    }

    private static bool IsRestrictedHostname(string host)
    {
        var normalized = host.TrimEnd('.').ToLowerInvariant();
        // privacy-scan: allow-next-line domain.internal reason="explicit deny-list for cloud-metadata hostnames and internal suffixes; not a deployment address"
        if (normalized is "localhost" or "metadata" or "metadata.google.internal" or "instance-data" or "instance-data.ec2.internal")
        {
            return true;
        }

        foreach (var suffix in new[] { ".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet" })
        {
            if (normalized.EndsWith(suffix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return !normalized.Contains('.');
    }

    public static bool IsPublicInternetAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv4MappedToIPv6)
            {
                return IsPublicInternetAddress(address.MapToIPv4());
            }

            if (address.Equals(IPAddress.IPv6None) || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.IPv6Loopback))
            {
                return false;
            }

            var b = address.GetAddressBytes();
            if (address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.IsIPv6SiteLocal || address.IsIPv6UniqueLocal || address.IsIPv6Teredo)
            {
                return false;
            }

            if ((b[0] & 0xFE) == 0xFC || b[0] == 0xFF || b[0] == 0x00)
            {
                return false;
            }

            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8)
            {
                return false;
            }

            if (b[0] == 0x20 && b[1] == 0x02)
            {
                return false;
            }

            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00)
            {
                return false;
            }

            return true;
        }

        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var octets = address.GetAddressBytes();
        if (octets[0] is 0 or 10 or 127 || (octets[0] == 100 && octets[1] is >= 64 and <= 127) || octets[0] >= 224)
        {
            return false;
        }

        if (octets[0] == 169 && octets[1] == 254)
        {
            return false;
        }

        if (octets[0] == 172 && octets[1] is >= 16 and <= 31)
        {
            return false;
        }

        if (octets[0] == 192 && octets[1] == 168)
        {
            return false;
        }

        if (octets[0] == 192 && octets[1] == 0 && (octets[2] is 0 or 2))
        {
            return false;
        }

        if (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        {
            return false;
        }

        if (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        {
            return false;
        }

        if (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        {
            return false;
        }

        if (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        {
            return false;
        }

        return true;
    }

    private static bool IsAsciiLetter(char c) => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z';

    private static bool IsAsciiLetterOrDigit(char c) => IsAsciiLetter(c) || c is >= '0' and <= '9';
}
