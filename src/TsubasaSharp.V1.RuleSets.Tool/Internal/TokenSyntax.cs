using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.RuleSets.Tool;

internal static class SetIdSyntax
{
    public const int MaxLength = 64;

    public static bool IsValid(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > MaxLength)
        {
            return false;
        }

        if (!IsLowerAlphanumeric(value[0]) || !IsLowerAlphanumeric(value[^1]))
        {
            return false;
        }

        foreach (var character in value)
        {
            if (!IsLowerAlphanumeric(character) && character != '-')
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsLowerAlphanumeric(char value) =>
        (value >= 'a' && value <= 'z') || (value >= '0' && value <= '9');
}

internal static class ReleaseLabelSyntax
{
    public const int MaxLength = 128;

    public static bool IsValid(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > MaxLength)
        {
            return false;
        }

        foreach (var character in value)
        {
            if (char.IsWhiteSpace(character) || char.IsControl(character))
            {
                return false;
            }
        }

        return true;
    }
}

internal static class Sha256Syntax
{
    public static bool IsLowerHex(string? value)
    {
        if (value is null || value.Length != 64)
        {
            return false;
        }

        foreach (var character in value)
        {
            if (!((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')))
            {
                return false;
            }
        }

        return true;
    }
}

internal static class CidrSyntax
{
    /// <summary>
    /// Accepts dotted-quad IPv4 and IPv6 CIDRs with an explicit prefix length.
    /// The value is validated in place and is never canonicalized or rewritten.
    /// </summary>
    public static bool IsValid(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        var slash = value.IndexOf('/');
        if (slash <= 0 || slash == value.Length - 1 || value.IndexOf('/', slash + 1) >= 0)
        {
            return false;
        }

        var address = value.AsSpan(0, slash);
        var prefixText = value.AsSpan(slash + 1);
        if (!TryParsePrefix(prefixText, out var prefix))
        {
            return false;
        }

        if (address.IndexOf(':') >= 0)
        {
            if (prefix > 128)
            {
                return false;
            }

            foreach (var character in address)
            {
                if (!Uri.IsHexDigit(character) && character != ':' && character != '.')
                {
                    return false;
                }
            }

            return IPAddress.TryParse(address, out var parsed) &&
                   parsed.AddressFamily == AddressFamily.InterNetworkV6;
        }

        return prefix <= 32 && IsStrictIPv4(address);
    }

    private static bool TryParsePrefix(ReadOnlySpan<char> text, out int prefix)
    {
        prefix = 0;
        if (text.Length == 0 || text.Length > 3)
        {
            return false;
        }

        foreach (var character in text)
        {
            if (character < '0' || character > '9')
            {
                return false;
            }

            prefix = (prefix * 10) + (character - '0');
        }

        return true;
    }

    private static bool IsStrictIPv4(ReadOnlySpan<char> address)
    {
        var partCount = 0;
        var index = 0;
        while (true)
        {
            var relativeDot = address[index..].IndexOf('.');
            var part = relativeDot < 0 ? address[index..] : address[index..(index + relativeDot)];
            if (part.Length is 0 or > 3)
            {
                return false;
            }

            if (part.Length > 1 && part[0] == '0')
            {
                return false;
            }

            var octet = 0;
            foreach (var character in part)
            {
                if (character < '0' || character > '9')
                {
                    return false;
                }

                octet = (octet * 10) + (character - '0');
            }

            if (octet > 255)
            {
                return false;
            }

            partCount++;
            if (relativeDot < 0)
            {
                break;
            }

            index += relativeDot + 1;
        }

        return partCount == 4;
    }
}
