using System.Security.Cryptography;

namespace TsubasaSharp.V1.Auth;

/// <summary>
/// Describes the fixed wire format of an opaque bearer token: exactly 256 bits from a
/// cryptographic random source, encoded as unpadded canonical Base64url (RFC 4648 section 5).
/// </summary>
public static class BearerTokenFormat
{
    /// <summary>The number of random bytes in a bearer token secret (256 bits).</summary>
    public const int SecretByteLength = 32;

    /// <summary>The number of characters in the unpadded Base64url encoding of a bearer token secret.</summary>
    public const int EncodedSecretLength = 43;

    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    /// <summary>
    /// Returns true only when <paramref name="token"/> is exactly 43 Base64url characters and is the
    /// canonical encoding of 32 bytes. Padded, standard-Base64, whitespace and non-canonical forms are rejected.
    /// </summary>
    public static bool IsWellFormed(ReadOnlySpan<char> token)
    {
        Span<byte> decoded = stackalloc byte[SecretByteLength];
        return TryDecode(token, decoded);
    }

    internal static string Encode(ReadOnlySpan<byte> secret)
    {
        if (secret.Length != SecretByteLength)
        {
            throw new ArgumentException($"A bearer token secret must be exactly {SecretByteLength} bytes.", nameof(secret));
        }

        return Convert.ToBase64String(secret).Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }

    internal static bool TryDecode(ReadOnlySpan<char> token, Span<byte> destination)
    {
        if (destination.Length < SecretByteLength)
        {
            throw new ArgumentException($"The destination must hold at least {SecretByteLength} bytes.", nameof(destination));
        }

        if (token.Length != EncodedSecretLength)
        {
            return false;
        }

        for (int index = 0; index < token.Length; index++)
        {
            if (Alphabet.IndexOf(token[index]) < 0)
            {
                return false;
            }
        }

        Span<char> standard = stackalloc char[EncodedSecretLength + 1];
        for (int index = 0; index < token.Length; index++)
        {
            standard[index] = token[index] switch
            {
                '-' => '+',
                '_' => '/',
                _ => token[index],
            };
        }

        standard[EncodedSecretLength] = '=';
        Span<byte> scratch = stackalloc byte[SecretByteLength];
        try
        {
            if (!Convert.TryFromBase64Chars(standard, scratch, out int written) || written != SecretByteLength)
            {
                return false;
            }

            // Reject non-canonical encodings with non-zero unused trailing bits by requiring a round trip.
            if (!Encode(scratch).AsSpan().SequenceEqual(token))
            {
                return false;
            }

            scratch.CopyTo(destination);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(scratch);
        }
    }
}
