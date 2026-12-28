using System.Buffers.Binary;

namespace TsubasaSharp.V1.Dns.Host.Tests;

internal static class TestWire
{
    public static byte[] Name(string name)
    {
        var bytes = new List<byte>();
        foreach (string label in name.TrimEnd('.').Split('.'))
        {
            byte[] encoded = System.Text.Encoding.ASCII.GetBytes(label);
            if (encoded.Length is 0 or > 63) throw new ArgumentException("Synthetic test name has an invalid label length.", nameof(name));
            bytes.Add((byte)encoded.Length);
            bytes.AddRange(encoded);
        }
        bytes.Add(0);
        return [.. bytes];
    }

    public static byte[] Concat(params byte[][] parts)
    {
        var result = new byte[parts.Sum(static p => p.Length)];
        int offset = 0;
        foreach (byte[] part in parts)
        {
            part.CopyTo(result, offset);
            offset += part.Length;
        }

        return result;
    }

    public static byte[] BigEndian32(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return bytes;
    }

    public static byte[] SoaRData(string mname, string rname, uint serial, uint refresh, uint retry, uint expire, uint minimum)
    {
        return Concat(
            Name(mname),
            Name(rname),
            BigEndian32(serial),
            BigEndian32(refresh),
            BigEndian32(retry),
            BigEndian32(expire),
            BigEndian32(minimum));
    }
}

internal sealed class WireBuilder
{
    private readonly List<byte> _bytes = [];

    public int Position => _bytes.Count;

    public WireBuilder Bytes(params byte[] data)
    {
        _bytes.AddRange(data);
        return this;
    }

    public WireBuilder Name(string name)
    {
        _bytes.AddRange(TestWire.Name(name));
        return this;
    }

    public WireBuilder Label(string label)
    {
        byte[] bytes = System.Text.Encoding.ASCII.GetBytes(label);
        _bytes.Add((byte)bytes.Length);
        _bytes.AddRange(bytes);
        return this;
    }

    public WireBuilder Pointer(int offset)
    {
        if (offset < 0 || offset > 0x3FFF)
        {
            throw new ArgumentOutOfRangeException(nameof(offset));
        }

        _bytes.Add((byte)(0xC0 | (offset >> 8)));
        _bytes.Add((byte)offset);
        return this;
    }

    public WireBuilder U16(ushort value)
    {
        _bytes.Add((byte)(value >> 8));
        _bytes.Add((byte)value);
        return this;
    }

    public WireBuilder U32(uint value)
    {
        _bytes.Add((byte)(value >> 24));
        _bytes.Add((byte)(value >> 16));
        _bytes.Add((byte)(value >> 8));
        _bytes.Add((byte)value);
        return this;
    }

    public WireBuilder Header(ushort id, ushort flags, ushort questions, ushort answers, ushort authority, ushort additional)
    {
        U16(id).U16(flags).U16(questions).U16(answers).U16(authority).U16(additional);
        return this;
    }

    public byte[] ToArray() => [.. _bytes];
}
