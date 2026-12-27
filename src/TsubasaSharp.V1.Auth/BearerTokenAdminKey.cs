using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.V1.Auth;

/// <summary>
/// Independent loopback administration credential. Supply a canonical 256-bit Base64url key obtained from
/// the operating system secret store or process environment at runtime; never reuse a data-plane bearer
/// token as this key. The verifier retains only a SHA-256 digest of the key, compares in constant time,
/// and never includes key material in exceptions or <see cref="ToString"/>. This key grants full token
/// administration and MUST NOT be reachable from a public listener.
/// </summary>
public sealed class BearerTokenAdminKey
{
    private readonly byte[] _digest;

    private BearerTokenAdminKey(byte[] digest) => _digest = digest;

    /// <summary>Creates a verifier from the 43-character unpadded Base64url admin key.</summary>
    /// <exception cref="ArgumentException">The key is not the canonical 256-bit Base64url format.</exception>
    public static BearerTokenAdminKey FromBase64Url(string encodedKey)
    {
        ArgumentNullException.ThrowIfNull(encodedKey);
        if (!BearerTokenFormat.IsWellFormed(encodedKey.AsSpan()))
        {
            throw new ArgumentException("The administration key must be 43 canonical unpadded Base64url characters encoding 256 bits.", nameof(encodedKey));
        }

        Span<byte> encoded = stackalloc byte[BearerTokenFormat.EncodedSecretLength];
        Span<byte> digest = stackalloc byte[32];
        Encoding.ASCII.GetBytes(encodedKey.AsSpan(), encoded);
        try
        {
            SHA256.HashData(encoded, digest);
            return new BearerTokenAdminKey(digest.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encoded);
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    /// <summary>Verifies a presented admin key without branching on the digest contents.</summary>
    public bool Verify(string? encodedKey)
    {
        if (encodedKey is null || !BearerTokenFormat.IsWellFormed(encodedKey.AsSpan()))
        {
            return false;
        }

        Span<byte> encoded = stackalloc byte[BearerTokenFormat.EncodedSecretLength];
        Span<byte> digest = stackalloc byte[32];
        Encoding.ASCII.GetBytes(encodedKey.AsSpan(), encoded);
        try
        {
            SHA256.HashData(encoded, digest);
            return CryptographicOperations.FixedTimeEquals(digest, _digest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encoded);
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    /// <summary>Returns a diagnostic string with key material redacted.</summary>
    public override string ToString() => "BearerTokenAdminKey { Key = [redacted] }";
}
