using System.Security.Cryptography;

namespace TsubasaSharp.V1.RuleSets.Tool;

internal static class Sha256Utility
{
    public static string HashHex(ReadOnlySpan<byte> bytes)
    {
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(bytes, hash);
        return Convert.ToHexStringLower(hash);
    }
}
