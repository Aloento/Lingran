using System.Diagnostics.CodeAnalysis;

namespace TsubasaSharp.V1.Relay;

/// <summary>A configured relay route identifier. The 16-byte value is written in big-endian wire order.</summary>
public readonly record struct RelayRouteId(Guid Value)
{
    /// <summary>Creates a new random route identifier.</summary>
    public static RelayRouteId New() => new(Guid.NewGuid());

    /// <summary>True for the default, unusable identifier.</summary>
    public bool IsEmpty => Value == Guid.Empty;

    /// <summary>Decodes exactly 16 bytes as a big-endian GUID and rejects the all-zero identifier.</summary>
    public static RelayRouteId FromBytes(ReadOnlySpan<byte> bytes) =>
        TryFromBytes(bytes, out RelayRouteId id)
            ? id
            : throw new ArgumentException("A relay route identifier must be 16 non-zero bytes.", nameof(bytes));

    /// <summary>Tries to decode exactly 16 big-endian bytes.</summary>
    public static bool TryFromBytes(ReadOnlySpan<byte> bytes, out RelayRouteId id)
    {
        if (bytes.Length != RelayIdentifierWire.ByteLength || !RelayIdentifierWire.TryRead(bytes, out Guid value))
        {
            id = default;
            return false;
        }

        id = new RelayRouteId(value);
        return true;
    }

    /// <summary>Writes the identifier as exactly 16 big-endian bytes.</summary>
    public void WriteTo(Span<byte> destination) => RelayIdentifierWire.Write(destination, Value);

    /// <summary>Returns the 16-byte big-endian representation.</summary>
    public byte[] ToByteArray() => RelayIdentifierWire.ToArray(Value);

    /// <summary>Parses 32 hexadecimal digits.</summary>
    public static RelayRouteId Parse(string text) =>
        TryParse(text, out RelayRouteId id) ? id : throw new FormatException("A relay route identifier must be 32 hexadecimal digits.");

    /// <summary>Tries to parse 32 hexadecimal digits.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, out RelayRouteId id)
    {
        if (RelayIdentifierWire.TryParse(text, out Guid value))
        {
            id = new RelayRouteId(value);
            return true;
        }

        id = default;
        return false;
    }

    /// <inheritdoc />
    public override string ToString() => Value.ToString("N");
}


/// <summary>A relay node identifier from the same 16-byte wire form as <see cref="RelayRouteId"/>.</summary>
public readonly record struct RelayNodeId(Guid Value)
{
    /// <summary>Creates a new random node identifier.</summary>
    public static RelayNodeId New() => new(Guid.NewGuid());

    /// <summary>True for the default, unusable identifier.</summary>
    public bool IsEmpty => Value == Guid.Empty;

    /// <summary>Decodes exactly 16 bytes as a big-endian GUID and rejects the all-zero identifier.</summary>
    public static RelayNodeId FromBytes(ReadOnlySpan<byte> bytes) =>
        TryFromBytes(bytes, out RelayNodeId id)
            ? id
            : throw new ArgumentException("A relay node identifier must be 16 non-zero bytes.", nameof(bytes));

    /// <summary>Tries to decode exactly 16 big-endian bytes.</summary>
    public static bool TryFromBytes(ReadOnlySpan<byte> bytes, out RelayNodeId id)
    {
        if (bytes.Length != RelayIdentifierWire.ByteLength || !RelayIdentifierWire.TryRead(bytes, out Guid value))
        {
            id = default;
            return false;
        }

        id = new RelayNodeId(value);
        return true;
    }

    /// <summary>Writes the identifier as exactly 16 big-endian bytes.</summary>
    public void WriteTo(Span<byte> destination) => RelayIdentifierWire.Write(destination, Value);

    /// <summary>Returns the 16-byte big-endian representation.</summary>
    public byte[] ToByteArray() => RelayIdentifierWire.ToArray(Value);

    /// <summary>Parses 32 hexadecimal digits.</summary>
    public static RelayNodeId Parse(string text) =>
        TryParse(text, out RelayNodeId id) ? id : throw new FormatException("A relay node identifier must be 32 hexadecimal digits.");

    /// <summary>Tries to parse 32 hexadecimal digits.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, out RelayNodeId id)
    {
        if (RelayIdentifierWire.TryParse(text, out Guid value))
        {
            id = new RelayNodeId(value);
            return true;
        }

        id = default;
        return false;
    }

    /// <inheritdoc />
    public override string ToString() => Value.ToString("N");
}

internal static class RelayIdentifierWire
{
    public const int ByteLength = 16;

    public static bool TryRead(ReadOnlySpan<byte> bytes, out Guid value)
    {
        value = new Guid(bytes, bigEndian: true);
        return value != Guid.Empty;
    }

    public static void Write(Span<byte> destination, Guid value)
    {
        if (destination.Length < ByteLength)
        {
            throw new ArgumentException("The destination must contain 16 bytes.", nameof(destination));
        }

        if (value == Guid.Empty || !value.TryWriteBytes(destination[..ByteLength], bigEndian: true, out _))
        {
            throw new ArgumentException("The identifier must be non-empty.", nameof(value));
        }
    }

    public static byte[] ToArray(Guid value)
    {
        byte[] result = new byte[ByteLength];
        Write(result, value);
        return result;
    }

    public static bool TryParse(string? text, out Guid value)
    {
        if (text is not null && Guid.TryParseExact(text, "N", out value) && value != Guid.Empty)
        {
            return true;
        }

        value = default;
        return false;
    }
}
