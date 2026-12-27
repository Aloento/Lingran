using System.Buffers.Binary;
using System.Text;

namespace TsubasaSharp.V1.RuleSets.Tool.V5;

/// <summary>Writes the small, explicitly selected subset of primitive encodings used by SRS v5.</summary>
internal sealed class SrsByteWriter
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private readonly MemoryStream stream = new();

    public void WriteByte(byte value) => stream.WriteByte(value);

    public void WriteAscii(string value)
    {
        foreach (var character in value)
        {
            if (character > 0x7f)
            {
                throw new ArgumentException("value must be ASCII", nameof(value));
            }
        }

        WriteBytes(Encoding.ASCII.GetBytes(value));
    }

    public void WriteBytes(ReadOnlySpan<byte> value) => stream.Write(value);

    public void WriteUtf8(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var count = StrictUtf8.GetByteCount(value);
        var bytes = count == 0 ? [] : new byte[count];
        if (count != 0)
        {
            StrictUtf8.GetBytes(value, 0, value.Length, bytes, 0);
        }

        WriteBytes(bytes);
    }

    public void WriteVarUInt(ulong value)
    {
        while (value >= 0x80)
        {
            WriteByte((byte)((value & 0x7f) | 0x80));
            value >>= 7;
        }

        WriteByte((byte)value);
    }

    public void WriteUInt64BigEndian(ulong value)
    {
        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, value);
        WriteBytes(bytes);
    }

    public byte[] ToArray() => stream.ToArray();
}
