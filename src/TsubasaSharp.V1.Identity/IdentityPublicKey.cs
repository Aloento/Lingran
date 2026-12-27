using System.Buffers.Binary;
using System.Security.Cryptography;

namespace TsubasaSharp.V1.Identity;

/// <summary>
/// An immutable P-256 public key stored as the standard 65-byte uncompressed point
/// (0x04 || X || Y). Construction validates that the point is on the NIST P-256 curve. This type
/// only represents a key; trust is established by signed membership records, not by a key alone.
/// </summary>
public readonly struct IdentityPublicKey : IEquatable<IdentityPublicKey>
{
    /// <summary>The encoded length of an uncompressed P-256 public key, in bytes.</summary>
    public const int EncodedLength = 65;

    private const byte UncompressedPointPrefix = 0x04;
    private readonly byte[]? _point;

    private IdentityPublicKey(byte[] point) => _point = point;

    /// <summary>True for the default value, which contains no key and must never verify anything.</summary>
    public bool IsEmpty => _point is null;

    /// <summary>The identity identifier derived from this public key (the default identity for the default value).</summary>
    public IdentityId Id => IsEmpty ? default : IdentityId.FromPublicKey(this);

    /// <summary>Returns a read-only view of the 65-byte uncompressed point, or an empty span for the default value.</summary>
    public ReadOnlySpan<byte> AsSpan() => _point ?? ReadOnlySpan<byte>.Empty;

    /// <summary>Returns a copy of the 65-byte uncompressed point (empty for the default value).</summary>
    public byte[] ToArray() => _point is null ? [] : _point.ToArray();

    /// <summary>Validates and wraps a standard 65-byte uncompressed P-256 point.</summary>
    /// <param name="point">The candidate point, starting with 0x04.</param>
    /// <exception cref="ArgumentException">The point is not a valid P-256 public key.</exception>
    public static IdentityPublicKey FromPoint(ReadOnlySpan<byte> point)
    {
        if (point.Length != EncodedLength || point[0] != UncompressedPointPrefix)
        {
            throw new ArgumentException("A P-256 public key must be a 65-byte uncompressed point starting with 0x04.", nameof(point));
        }

        try
        {
            using ECDsa ecdsa = ECDsa.Create();
            ecdsa.ImportParameters(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = point.Slice(1, 32).ToArray(), Y = point.Slice(33, 32).ToArray() },
            });
            ECParameters exported = ecdsa.ExportParameters(includePrivateParameters: false);
            if (exported.Q.X is null || exported.Q.Y is null
                || !exported.Q.X.AsSpan().SequenceEqual(point.Slice(1, 32))
                || !exported.Q.Y.AsSpan().SequenceEqual(point.Slice(33, 32)))
            {
                throw new ArgumentException("The point is not the canonical P-256 encoding of a public key.", nameof(point));
            }
        }
        catch (CryptographicException exception)
        {
            throw new ArgumentException("The point is not a valid P-256 public key.", nameof(point), exception);
        }

        return new IdentityPublicKey(point.ToArray());
    }

    /// <summary>Verifies a P-256 ECDSA/SHA-256 signature in IEEE P1363 fixed-field format (64 bytes).</summary>
    /// <param name="data">The signed bytes.</param>
    /// <param name="signature">The candidate 64-byte signature.</param>
    /// <returns>True only when the signature is valid for this key.</returns>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (IsEmpty || signature.Length != IdentityKeyPair.SignatureLength)
        {
            return false;
        }

        try
        {
            using ECDsa ecdsa = ECDsa.Create();
            ecdsa.ImportParameters(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = _point!.AsSpan(1, 32).ToArray(), Y = _point.AsSpan(33, 32).ToArray() },
            });
            return ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <inheritdoc />
    public bool Equals(IdentityPublicKey other) => AsSpan().SequenceEqual(other.AsSpan());

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is IdentityPublicKey other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode()
    {
        ReadOnlySpan<byte> point = AsSpan();
        if (point.IsEmpty)
        {
            return 0;
        }

        return HashCode.Combine(
            BinaryPrimitives.ReadInt32LittleEndian(point),
            BinaryPrimitives.ReadInt32LittleEndian(point[4..]));
    }

    /// <summary>Compares two public keys byte for byte.</summary>
    public static bool operator ==(IdentityPublicKey left, IdentityPublicKey right) => left.Equals(right);

    /// <summary>Compares two public keys byte for byte.</summary>
    public static bool operator !=(IdentityPublicKey left, IdentityPublicKey right) => !left.Equals(right);

    /// <inheritdoc />
    public override string ToString() => IsEmpty ? string.Empty : Convert.ToHexString(AsSpan());
}
