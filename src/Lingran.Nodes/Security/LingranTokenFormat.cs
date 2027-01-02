using System.Globalization;
using System.Security.Cryptography;

namespace Lingran.Nodes;

/// <summary>Validation for the opaque Base64url access tokens described by Lingran (at least 256 random bits).</summary>
public static class LingranTokenFormat
{
    /// <summary>Minimum decoded token size in bytes (256 bits).</summary>
    public const int MinimumBytes = 32;

    /// <summary>Minimum canonical unpadded Base64url length.</summary>
    public const int MinimumCharacters = 43;

    /// <summary>Maximum canonical unpadded Base64url length.</summary>
    public const int MaximumCharacters = LingranLimits.MaxTokenCharacters;

    /// <summary>Returns whether a string is a canonical unpadded Base64url token of at least 32 decoded bytes.</summary>
    public static bool IsValid(string? token)
    {
        if (token is null) return false;
        return TryDecode(token, out _);
    }

    /// <summary>Encodes bytes as canonical unpadded Base64url.</summary>
    public static string Encode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Validates a canonical Base64url token and returns an owned secret containing its decoded bytes.</summary>
    public static Secret Decode(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (!TryDecode(token, out byte[]? decoded) || decoded is null)
        {
            throw new LingranFormatException("invalid_token", "$.token");
        }

        try
        {
            return new Secret(decoded);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(decoded);
        }
    }

    internal static bool IsValidUtf8(ReadOnlySpan<byte> tokenUtf8)
    {
        foreach (byte value in tokenUtf8)
        {
            if (value > 0x7F) return false;
        }

        return TryDecode(System.Text.Encoding.ASCII.GetString(tokenUtf8), out _);
    }

    internal static bool TryDecode(string token, out byte[]? bytes)
    {
        bytes = null;
        if (token.Length < MinimumCharacters || token.Length > MaximumCharacters) return false;
        if (token.Length % 4 == 1) return false;
        foreach (char c in token)
        {
            if (!IsBase64UrlChar(c)) return false;
        }

        string padded = token.Replace('-', '+').Replace('_', '/');
        padded += new string('=', (4 - (padded.Length % 4)) % 4);
        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(padded);
        }
        catch (FormatException)
        {
            return false;
        }

        if (decoded.Length < MinimumBytes) return false;
        if (!string.Equals(Encode(decoded), token, StringComparison.Ordinal)) return false;
        bytes = decoded;
        return true;
    }

    private static bool IsBase64UrlChar(char c) =>
        c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_';
}
