using System.Buffers.Binary;

namespace TsubasaSharp.Mesh;

internal struct MeshWriter
{
    private byte[] _buffer;
    private int _position;

    public MeshWriter(int capacity = 256)
    {
        _buffer = new byte[Math.Max(16, capacity)];
        _position = 0;
    }

    public int Length => _position;

    private void Ensure(int count)
    {
        int needed = _position + count;
        if (needed < 0) throw new MeshFormatException("message length overflow");
        if (needed > MeshFormat.MaxMessageBytes) throw new ArgumentException("mesh message exceeds the format limit");
        if (needed <= _buffer.Length) return;
        int capacity = _buffer.Length;
        while (capacity < needed) capacity *= 2;
        Array.Resize(ref _buffer, capacity);
    }

    public void U8(byte value)
    {
        Ensure(1);
        _buffer[_position++] = value;
    }

    public void U16(ushort value)
    {
        Ensure(2);
        BinaryPrimitives.WriteUInt16BigEndian(_buffer.AsSpan(_position, 2), value);
        _position += 2;
    }

    public void U32(uint value)
    {
        Ensure(4);
        BinaryPrimitives.WriteUInt32BigEndian(_buffer.AsSpan(_position, 4), value);
        _position += 4;
    }

    public void Bytes(ReadOnlySpan<byte> bytes)
    {
        Ensure(bytes.Length);
        bytes.CopyTo(_buffer.AsSpan(_position));
        _position += bytes.Length;
    }

    public void U8LengthBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > MeshFormat.MaxCollectionCount) throw new ArgumentException("a length-prefixed u8 field holds at most 255 bytes");
        U8((byte)bytes.Length);
        Bytes(bytes);
    }

    public void WriteNodeId(NodeId id)
    {
        Ensure(MeshFormat.NodeIdSize);
        id.WriteTo(_buffer.AsSpan(_position, MeshFormat.NodeIdSize));
        _position += MeshFormat.NodeIdSize;
    }

    public void WriteAddress(ReadOnlySpan<byte> address)
    {
        U8LengthBytes(address);
    }

    public byte[] ToArray() => _buffer.AsSpan(0, _position).ToArray();
}

internal ref struct MeshReader
{
    private readonly ReadOnlySpan<byte> _data;
    private int _position;

    public MeshReader(ReadOnlySpan<byte> data)
    {
        _data = data;
        _position = 0;
    }

    public int Remaining => _data.Length - _position;
    public bool AtEnd => _position == _data.Length;

    public byte U8()
    {
        if (Remaining < 1) throw new MeshFormatException("truncated mesh message");
        return _data[_position++];
    }

    public ushort U16()
    {
        if (Remaining < 2) throw new MeshFormatException("truncated mesh message");
        ushort value = BinaryPrimitives.ReadUInt16BigEndian(_data.Slice(_position, 2));
        _position += 2;
        return value;
    }

    public uint U32()
    {
        if (Remaining < 4) throw new MeshFormatException("truncated mesh message");
        uint value = BinaryPrimitives.ReadUInt32BigEndian(_data.Slice(_position, 4));
        _position += 4;
        return value;
    }

    public ReadOnlySpan<byte> Bytes(int count)
    {
        if (count < 0 || Remaining < count) throw new MeshFormatException("truncated mesh message");
        var result = _data.Slice(_position, count);
        _position += count;
        return result;
    }

    public byte[] U8LengthBytes()
    {
        int count = U8();
        return Bytes(count).ToArray();
    }

    public NodeId ReadNodeId() => NodeId.FromBytes(Bytes(MeshFormat.NodeIdSize));

    public byte[] ReadAddressBytes(bool allowEmpty)
    {
        int length = U8();
        if (length == 0 && allowEmpty) return [];
        if (length != MeshFormat.AddressV4Size && length != MeshFormat.AddressV6Size)
            throw new MeshFormatException("address length must be 4 or 16");
        return Bytes(length).ToArray();
    }
}
