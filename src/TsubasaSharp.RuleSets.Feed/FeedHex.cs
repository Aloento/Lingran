using System.Security.Cryptography;

namespace TsubasaSharp.RuleSets.Feed;

internal static class FeedHex
{
    public static bool IsSha256(string? value)
    {
        if (value is not { Length: 64 }) return false;
        foreach (char c in value)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    public static string Sha256(ReadOnlySpan<byte> bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
}
