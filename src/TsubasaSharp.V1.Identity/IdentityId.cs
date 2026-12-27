using System.Security.Cryptography;

namespace TsubasaSharp.V1.Identity;

/// <summary>
/// Identifier of one key identity: the SHA-256 digest of the canonical P-256 public point under a
/// fixed domain separator. Node and member identities use the same representation; a node identity is
/// the identity of a node key and a member identity is the identity of a membership key. No account,
/// e-mail address or registry is implied.
/// </summary>
public readonly record struct IdentityId
{
    /// <summary>The number of raw bytes represented by an identity identifier.</summary>
    public const int ByteLength = 32;

    /// <summary>The number of lowercase hexadecimal characters in an identity identifier.</summary>
    public const int HexLength = ByteLength * 2;

    internal const string HashDomain = "TsubasaSharp.V1.Identity/identity-id/1";

    private readonly string? _value;

    private IdentityId(string value) => _value = value;

    /// <summary>True for the default value, which contains no identifier and must not be used.</summary>
    public bool IsEmpty => _value is null;

    /// <summary>The canonical lowercase hexadecimal identifier, or the empty string for the default value.</summary>
    public string Value => _value ?? string.Empty;

    internal byte[] CopyBytes() => _value is null ? [] : Convert.FromHexString(_value);

    /// <summary>Derives the identifier of a P-256 public key.</summary>
    /// <param name="publicKey">A non-empty P-256 public key.</param>
    /// <returns>The identity whose identifier is derived from the key.</returns>
    public static IdentityId FromPublicKey(IdentityPublicKey publicKey)
    {
        if (publicKey.IsEmpty)
        {
            throw new ArgumentException("A default public key has no identity.", nameof(publicKey));
        }

        return FromBytes(IdentityHash.Sha256(HashDomain, publicKey.AsSpan()));
    }

    /// <summary>Creates an identifier from exactly 32 bytes.</summary>
    /// <param name="bytes">The raw identity digest.</param>
    public static IdentityId FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ByteLength)
        {
            throw new ArgumentException("An identity identifier must be exactly 32 bytes.", nameof(bytes));
        }

        return new IdentityId(HexText.FromBytes(bytes));
    }

    /// <summary>Parses exactly 64 canonical lowercase hexadecimal characters.</summary>
    /// <param name="value">The textual identifier.</param>
    public static IdentityId Parse(string value)
    {
        return TryParse(value, out IdentityId parsed)
            ? parsed
            : throw new FormatException("An identity identifier must be exactly 64 lowercase hexadecimal characters.");
    }

    /// <summary>Tries to parse exactly 64 canonical lowercase hexadecimal characters.</summary>
    /// <param name="value">The textual identifier.</param>
    /// <param name="result">The parsed identifier when this method returns true.</param>
    public static bool TryParse(string? value, out IdentityId result)
    {
        if (!HexText.IsCanonical(value, HexLength))
        {
            result = default;
            return false;
        }

        result = new IdentityId(value!);
        return true;
    }

    /// <inheritdoc />
    public override string ToString() => Value;
}
