using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.V1.Identity;

internal sealed class CanonicalWriter
{
    private readonly ArrayBufferWriter<byte> _buffer = new();

    public void WriteByte(byte value)
    {
        Span<byte> span = _buffer.GetSpan(1);
        span[0] = value;
        _buffer.Advance(1);
    }

    public void WriteUInt32(uint value)
    {
        Span<byte> span = _buffer.GetSpan(sizeof(uint));
        BinaryPrimitives.WriteUInt32BigEndian(span, value);
        _buffer.Advance(sizeof(uint));
    }

    public void WriteInt32(int value)
    {
        Span<byte> span = _buffer.GetSpan(sizeof(int));
        BinaryPrimitives.WriteInt32BigEndian(span, value);
        _buffer.Advance(sizeof(int));
    }

    public void WriteUInt64(ulong value)
    {
        Span<byte> span = _buffer.GetSpan(sizeof(ulong));
        BinaryPrimitives.WriteUInt64BigEndian(span, value);
        _buffer.Advance(sizeof(ulong));
    }

    public void WriteInt64(long value)
    {
        Span<byte> span = _buffer.GetSpan(sizeof(long));
        BinaryPrimitives.WriteInt64BigEndian(span, value);
        _buffer.Advance(sizeof(long));
    }

    public void WriteFixed(ReadOnlySpan<byte> value)
    {
        Span<byte> span = _buffer.GetSpan(value.Length);
        value.CopyTo(span);
        _buffer.Advance(value.Length);
    }

    public void WriteBytes(ReadOnlySpan<byte> value)
    {
        WriteUInt32(checked((uint)value.Length));
        WriteFixed(value);
    }

    public void WriteString(string value)
    {
        WriteBytes(IdentityText.Utf8.GetBytes(value));
    }

    public void WriteDomain(string domain)
    {
        WriteFixed(Encoding.ASCII.GetBytes(domain));
        WriteByte(0);
    }

    public byte[] ToArray() => _buffer.WrittenSpan.ToArray();
}

internal ref struct CanonicalReader
{
    private readonly ReadOnlySpan<byte> _data;
    private int _offset;

    public CanonicalReader(ReadOnlySpan<byte> data)
    {
        _data = data;
        _offset = 0;
    }

    public readonly int Remaining => _data.Length - _offset;

    public byte ReadByte()
    {
        ReadOnlySpan<byte> bytes = ReadFixed(1);
        return bytes[0];
    }

    public uint ReadUInt32()
    {
        ReadOnlySpan<byte> bytes = ReadFixed(sizeof(uint));
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    public int ReadInt32()
    {
        ReadOnlySpan<byte> bytes = ReadFixed(sizeof(int));
        return BinaryPrimitives.ReadInt32BigEndian(bytes);
    }

    public ulong ReadUInt64()
    {
        ReadOnlySpan<byte> bytes = ReadFixed(sizeof(ulong));
        return BinaryPrimitives.ReadUInt64BigEndian(bytes);
    }

    public long ReadInt64()
    {
        ReadOnlySpan<byte> bytes = ReadFixed(sizeof(long));
        return BinaryPrimitives.ReadInt64BigEndian(bytes);
    }

    public ReadOnlySpan<byte> ReadFixed(int length)
    {
        if (length < 0 || length > Remaining)
        {
            throw new IdentityFormatException("The encoded identity object is truncated.");
        }

        ReadOnlySpan<byte> slice = _data.Slice(_offset, length);
        _offset += length;
        return slice;
    }

    public ReadOnlySpan<byte> ReadBytes(int maximumLength)
    {
        uint length = ReadUInt32();
        if (length > (uint)maximumLength)
        {
            throw new IdentityFormatException("A length-prefixed field exceeds its allowed size.");
        }

        return ReadFixed((int)length);
    }

    public string ReadString(int maximumUtf8Bytes)
    {
        ReadOnlySpan<byte> bytes = ReadBytes(maximumUtf8Bytes);
        try
        {
            return IdentityText.Utf8.GetString(bytes);
        }
        catch (DecoderFallbackException exception)
        {
            throw new IdentityFormatException("A text field is not valid UTF-8.", exception);
        }
    }

    public void ReadDomain(string expected)
    {
        byte[] prefix = Encoding.ASCII.GetBytes(expected);
        ReadOnlySpan<byte> actual = ReadFixed(prefix.Length + 1);
        if (!actual[..prefix.Length].SequenceEqual(prefix) || actual[^1] != 0)
        {
            throw new IdentityFormatException("The encoded object does not start with the expected domain separator.");
        }
    }

    public void EnsureEnd()
    {
        if (Remaining != 0)
        {
            throw new IdentityFormatException("The encoded identity object has trailing bytes.");
        }
    }
}

internal static class IdentityHash
{
    public static byte[] Sha256(string domain, ReadOnlySpan<byte> payload)
    {
        byte[] prefix = Encoding.ASCII.GetBytes(domain);
        byte[] buffer = new byte[prefix.Length + 1 + payload.Length];
        prefix.CopyTo(buffer, 0);
        buffer[prefix.Length] = 0;
        payload.CopyTo(buffer.AsSpan(prefix.Length + 1));
        try
        {
            return SHA256.HashData(buffer);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
}

internal static class IdentityText
{
    public static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static bool IsValidDisplayName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 128 || name.Length != name.Trim().Length)
        {
            return false;
        }

        foreach (char character in name)
        {
            if (char.IsControl(character))
            {
                return false;
            }
        }

        try
        {
            _ = Utf8.GetByteCount(name);
            return true;
        }
        catch (EncoderFallbackException)
        {
            return false;
        }
    }

    public static DateTimeOffset ReadUtcDateTimeOffset(ref CanonicalReader reader)
    {
        long ticks = reader.ReadInt64();
        if (ticks < DateTimeOffset.MinValue.UtcTicks || ticks > DateTimeOffset.MaxValue.UtcTicks)
        {
            throw new IdentityFormatException("A timestamp is outside the representable range.");
        }

        return new DateTimeOffset(ticks, TimeSpan.Zero);
    }
}
