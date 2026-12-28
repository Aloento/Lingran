using System.Globalization;
using System.Net;

namespace TsubasaSharp.V1.Policy;

/// <summary>Canonical domain normalization: trim, IDN to ASCII, lower-case, drop a trailing dot.</summary>
public static class DomainName
{
    private static readonly IdnMapping Idn = new() { AllowUnassigned = false, UseStd3AsciiRules = false };

    public static bool TryNormalize(string? value, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        string s = value.Trim();
        if (s.EndsWith('.', StringComparison.Ordinal))
        {
            s = s.TrimEnd('.');
        }

        if (s.Length == 0 || s.Length > 253)
        {
            return false;
        }

        if (s.IndexOfAny([' ', '\t', '\r', '\n', '/', '\\', ':', '@', '[', ']', '*', '?', '#']) >= 0)
        {
            return false;
        }

        // IP literals belong in IP facts, not in the domain fact.
        if (IPAddress.TryParse(s, out _))
        {
            return false;
        }

        string ascii;
        try
        {
            ascii = Idn.GetAscii(s);
        }
        catch (ArgumentException)
        {
            return false;
        }

        ascii = ascii.ToLowerInvariant();
        if (ascii.Length == 0 || ascii.Length > 253)
        {
            return false;
        }

        foreach (string label in ascii.Split('.'))
        {
            if (label.Length is 0 or > 63)
            {
                return false;
            }

            foreach (char c in label)
            {
                bool allowed = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
                if (!allowed)
                {
                    return false;
                }
            }
        }

        normalized = ascii;
        return true;
    }

    public static string Normalize(string value) =>
        TryNormalize(value, out string normalized)
            ? normalized
            : throw new FormatException($"Invalid domain name: '{value}'.");

    /// <summary>Normalizes a domain suffix. Leading dots are ignored; a suffix matches the apex and subdomains.</summary>
    public static bool TryNormalizeSuffix(string? value, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        string s = value.Trim().TrimStart('.');
        return TryNormalize(s, out normalized);
    }
}
