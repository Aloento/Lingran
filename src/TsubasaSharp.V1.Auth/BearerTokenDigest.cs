using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TsubasaSharp.V1.Auth;

/// <summary>
/// A 32-byte SHA-256 digest of the encoded bearer token. This is the only form of a token that may be
/// persisted. Equality compares all 32 bytes with <see cref="CryptographicOperations.FixedTimeEquals(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>.
/// </summary>
[JsonConverter(typeof(BearerTokenDigestJsonConverter))]
public readonly struct BearerTokenDigest : IEquatable<BearerTokenDigest>
{
    /// <summary>The size of a SHA-256 digest in bytes.</summary>
    public const int ByteLength = 32;

    private readonly byte[]? _bytes;

    private BearerTokenDigest(byte[] bytes) => _bytes = bytes;

    /// <summary>True for the default value, which contains no digest and must never authenticate.</summary>
    public bool IsEmpty => _bytes is null;

    /// <summary>Returns a read-only view of the digest (32 bytes, or empty for the default value).</summary>
    public ReadOnlySpan<byte> AsSpan() => _bytes ?? ReadOnlySpan<byte>.Empty;

    /// <summary>Creates a digest value from exactly 32 bytes. The input is copied.</summary>
    public static BearerTokenDigest FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ByteLength)
        {
            throw new ArgumentException($"A bearer token digest must be exactly {ByteLength} bytes.", nameof(bytes));
        }

        return new BearerTokenDigest(bytes.ToArray());
    }

    /// <summary>Returns a copy of the digest bytes (empty for the default value).</summary>
    public byte[] ToArray() => _bytes is null ? [] : _bytes.ToArray();

    /// <summary>Compares this digest with <paramref name="other"/> using a constant-time comparison.</summary>
    public bool FixedTimeEquals(BearerTokenDigest other) => CryptographicOperations.FixedTimeEquals(AsSpan(), other.AsSpan());

    /// <inheritdoc />
    public bool Equals(BearerTokenDigest other) => FixedTimeEquals(other);

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is BearerTokenDigest other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode()
    {
        ReadOnlySpan<byte> bytes = AsSpan();
        if (bytes.IsEmpty)
        {
            return 0;
        }

        return HashCode.Combine(
            BinaryPrimitives.ReadInt32LittleEndian(bytes),
            BinaryPrimitives.ReadInt32LittleEndian(bytes[4..]));
    }

    /// <summary>Returns the digest as uppercase hexadecimal text.</summary>
    public override string ToString() => Convert.ToHexString(AsSpan());

    /// <summary>Constant-time equality.</summary>
    public static bool operator ==(BearerTokenDigest left, BearerTokenDigest right) => left.Equals(right);

    /// <summary>Constant-time inequality.</summary>
    public static bool operator !=(BearerTokenDigest left, BearerTokenDigest right) => !left.Equals(right);
}

/// <summary>Serializes a bearer token digest as 64 hexadecimal characters and rejects malformed input.</summary>
public sealed class BearerTokenDigestJsonConverter : JsonConverter<BearerTokenDigest>
{
    /// <inheritdoc />
    public override BearerTokenDigest Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String)
        {
            throw new JsonException("A bearer token digest must be a hexadecimal string.");
        }

        string? hex = reader.GetString();
        if (hex is null || hex.Length != BearerTokenDigest.ByteLength * 2)
        {
            throw new JsonException("A bearer token digest must be exactly 64 hexadecimal characters.");
        }

        byte[] bytes;
        try
        {
            bytes = Convert.FromHexString(hex);
        }
        catch (FormatException exception)
        {
            throw new JsonException("A bearer token digest must be hexadecimal.", exception);
        }

        try
        {
            if (bytes.Length != BearerTokenDigest.ByteLength)
            {
                throw new JsonException("A bearer token digest must be exactly 32 bytes.");
            }

            return BearerTokenDigest.FromBytes(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <inheritdoc />
    public override void Write(Utf8JsonWriter writer, BearerTokenDigest value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(Convert.ToHexString(value.AsSpan()));
    }
}
