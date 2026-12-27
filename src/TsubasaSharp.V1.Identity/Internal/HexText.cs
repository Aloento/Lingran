using System.Security.Cryptography;

namespace TsubasaSharp.V1.Identity;

internal static class HexText
{
    public static bool IsCanonical(string? value, int length)
    {
        if (value is null || value.Length != length)
        {
            return false;
        }

        foreach (char character in value)
        {
            if (!((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    public static string New(int byteLength) =>
        Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(byteLength));

    public static string FromBytes(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(bytes);
}
