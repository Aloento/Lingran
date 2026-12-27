using System.Buffers.Binary;

namespace TsubasaSharp.Mesh;

/// <summary>
/// Names, tags and bounds from PROTOCOL.md v313.05 sections 5 and 10 for the mesh
/// carrier frames and declaration fields. All integers are big-endian.
/// </summary>
public static class MeshWireConstants
{
    /// <summary>MAP frame type: length-prefixed mesh messages.</summary>
    public const byte MapFrameType = 0x11;
    /// <summary>VIA frame type: a datagram of another session, optionally passed on.</summary>
    public const byte ViaFrameType = 0x12;

    /// <summary>Field tag 0x02: declarations of the peer that have been taken, each tag u8 + version u16.</summary>
    public const byte SeenFieldTag = 0x02;
    /// <summary>Field tag 0x18: the held-map digest and the sender's talk half.</summary>
    public const byte HeldFieldTag = 0x18;
    /// <summary>Field tag 0x19: where the sender sees the peer's path 0 packets come from.</summary>
    public const byte SeenFromFieldTag = 0x19;

    /// <summary>Largest frame body accepted here (the protocol's maximum frame payload).</summary>
    public const int MaxFrameBytes = 65_535;
    /// <summary>Maximum value of a field length byte.</summary>
    public const int MaxFieldValueBytes = 255;

    /// <summary>VIA how bit 0: the datagram is for the end that made the session.</summary>
    public const byte ViaHowForInitiator = 0x01;
    /// <summary>VIA how bit 1: the datagram has already been passed on and must not be passed on again.</summary>
    public const byte ViaHowForwarded = 0x02;
    /// <summary>All VIA how bits defined by the public protocol.</summary>
    public const byte ViaHowKnownMask = ViaHowForInitiator | ViaHowForwarded;

    /// <summary>Bytes in a held declaration value: version u16, digest[8], half u32.</summary>
    public const int HeldValueBytes = 2 + 8 + 4;
    /// <summary>Largest number of acknowledgements in one seen field: (255 - count byte) / 3.</summary>
    public const int MaxSeenAcks = (MaxFieldValueBytes - 1) / 3;
    /// <summary>Largest VIA datagram: 65535 - type(1) - length(2) - node(8) - how(1).</summary>
    public const int MaxViaDatagramBytes = MaxFrameBytes - 12;
    /// <summary>Largest single message in a MAP frame: 65535 - type(1) - length(2).</summary>
    public const int MaxMapMessageBytes = MaxFrameBytes - 3;
}

/// <summary>A parsed MAP frame body: one or more length-prefixed opaque mesh messages.</summary>
public sealed class MeshMapFrame
{
    private readonly byte[][] _messages;

    public MeshMapFrame(IEnumerable<byte[]> messages)
    {
        ArgumentNullException.ThrowIfNull(messages);
        var list = new List<byte[]>();
        foreach (byte[] message in messages)
        {
            if (message is null) throw new ArgumentException("MAP messages must not be null", nameof(messages));
            if (message.Length == 0) throw new ArgumentException("MAP messages must not be empty", nameof(messages));
            if (message.Length > ushort.MaxValue) throw new ArgumentException("a MAP message is at most 65535 bytes", nameof(messages));
            list.Add((byte[])message.Clone());
        }
        _messages = list.ToArray();
    }

    public IReadOnlyList<byte[]> Messages => _messages;
    public int Count => _messages.Length;
    public int TotalMessageBytes
    {
        get
        {
            int total = 0;
            foreach (byte[] message in _messages) total += message.Length;
            return total;
        }
    }
    public byte[] Encode() => MeshMapFrameCodec.Encode(_messages);
}

/// <summary>
/// Clean-room codec for the MAP frame (type 0x11). Wire body:
/// type(0x11) | (length u16 | message[length])... . A zero length ends the
/// messages; the remaining bytes must then be zero padding. A frame may also end
/// directly after a message or after zero padding (one or more zero bytes).
/// </summary>
public static class MeshMapFrameCodec
{
    public static byte[] Encode(IEnumerable<byte[]> messages)
    {
        ArgumentNullException.ThrowIfNull(messages);
        var list = new List<byte[]>(messages is ICollection<byte[]> c ? c.Count : 0);
        long total = 1;
        foreach (byte[] message in messages)
        {
            if (message is null) throw new ArgumentException("MAP messages must not be null", nameof(messages));
            if (message.Length == 0) throw new ArgumentException("MAP messages must not be empty", nameof(messages));
            if (message.Length > ushort.MaxValue) throw new ArgumentException("a MAP message is at most 65535 bytes", nameof(messages));
            total += 2L + message.Length;
            if (total > MeshWireConstants.MaxFrameBytes) throw new ArgumentException("a MAP frame body is at most 65535 bytes", nameof(messages));
            list.Add(message);
        }

        var output = new byte[(int)total];
        output[0] = MeshWireConstants.MapFrameType;
        int position = 1;
        foreach (byte[] message in list)
        {
            BinaryPrimitives.WriteUInt16BigEndian(output.AsSpan(position, 2), (ushort)message.Length);
            position += 2;
            message.CopyTo(output.AsSpan(position));
            position += message.Length;
        }
        return output;
    }

    public static MeshMapFrame Decode(ReadOnlySpan<byte> frame)
    {
        if (!TryDecode(frame, out MeshMapFrame? result)) throw new MeshFormatException("malformed mesh MAP frame");
        return result!;
    }

    /// <summary>Strict parse of a complete MAP frame body; never throws for malformed input.</summary>
    public static bool TryDecode(ReadOnlySpan<byte> frame, out MeshMapFrame? result)
    {
        result = null;
        if (frame.Length == 0 || frame.Length > MeshWireConstants.MaxFrameBytes) return false;
        if (frame[0] != MeshWireConstants.MapFrameType) return false;
        var messages = new List<byte[]>();
        int position = 1;
        while (position < frame.Length)
        {
            int remaining = frame.Length - position;
            if (remaining == 1)
            {
                // Zero padding may follow the last message without a zero length prefix.
                if (frame[position] != 0) return false;
                break;
            }
            int length = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(position, 2));
            if (length == 0)
            {
                // Zero length is the terminator; only zero padding may follow it.
                for (int i = position + 2; i < frame.Length; i++)
                    if (frame[i] != 0) return false;
                break;
            }
            position += 2;
            if (length > frame.Length - position) return false;
            messages.Add(frame.Slice(position, length).ToArray());
            position += length;
        }
        result = new MeshMapFrame(messages);
        return true;
    }
}

/// <summary>A VIA frame: a datagram of another node session, addressed to Node.</summary>
public sealed class MeshViaFrame
{
    public NodeId Node { get; init; }
    public byte How { get; init; }
    public byte[] Datagram { get; init; } = [];

    /// <summary>Bit 0: the datagram is for the end that made the session.</summary>
    public bool IsForInitiator => (How & MeshWireConstants.ViaHowForInitiator) != 0;
    /// <summary>Bit 1: already passed on by one node and must not be passed on again.</summary>
    public bool IsForwarded => (How & MeshWireConstants.ViaHowForwarded) != 0;

    /// <summary>Constructs a direct (not yet forwarded) VIA frame with how 0 or bit 0.</summary>
    public static MeshViaFrame Create(NodeId node, ReadOnlySpan<byte> datagram, bool forInitiator = false) => new()
    {
        Node = node,
        How = forInitiator ? MeshWireConstants.ViaHowForInitiator : (byte)0,
        Datagram = datagram.ToArray(),
    };

    /// <summary>
    /// The same datagram as passed on by <paramref name="forwarder"/>: bit 1 is set
    /// and bit 0 is preserved. A frame that already has bit 1 set cannot be forwarded again.
    /// </summary>
    public MeshViaFrame ForwardedBy(NodeId forwarder)
    {
        if (IsForwarded) throw new InvalidOperationException("a VIA frame with the forwarded bit set is not passed on again");
        return new MeshViaFrame
        {
            Node = forwarder,
            How = (byte)(How | MeshWireConstants.ViaHowForwarded),
            Datagram = (byte[])Datagram.Clone(),
        };
    }
}

/// <summary>
/// Clean-room codec for the VIA frame (type 0x12):
/// type(0x12) | length u16 | node[8] | how u8 | datagram[length].
/// The length counts only datagram bytes. Reserved how bits are rejected with
/// unknown node ID zero and an empty datagram; these are strict v1 bounds.
/// </summary>
public static class MeshViaFrameCodec
{
    public static byte[] Encode(MeshViaFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);
        if (frame.Node.IsZero) throw new ArgumentException("a VIA frame needs a non-zero destination node", nameof(frame));
        if ((frame.How & ~MeshWireConstants.ViaHowKnownMask) != 0) throw new ArgumentException("VIA how has reserved bits set", nameof(frame));
        byte[] datagram = frame.Datagram ?? [];
        if (datagram.Length == 0) throw new ArgumentException("a VIA datagram must not be empty", nameof(frame));
        if (datagram.Length > MeshWireConstants.MaxViaDatagramBytes) throw new ArgumentException("a VIA datagram is at most 65523 bytes", nameof(frame));

        var output = new byte[12 + datagram.Length];
        output[0] = MeshWireConstants.ViaFrameType;
        BinaryPrimitives.WriteUInt16BigEndian(output.AsSpan(1, 2), (ushort)datagram.Length);
        frame.Node.WriteTo(output.AsSpan(3, 8));
        output[11] = frame.How;
        datagram.CopyTo(output.AsSpan(12));
        return output;
    }

    public static MeshViaFrame Decode(ReadOnlySpan<byte> frame)
    {
        if (!TryDecode(frame, out MeshViaFrame? result)) throw new MeshFormatException("malformed mesh VIA frame");
        return result!;
    }

    public static bool TryDecode(ReadOnlySpan<byte> frame, out MeshViaFrame? result)
    {
        result = null;
        if (frame.Length < 13 || frame.Length > MeshWireConstants.MaxFrameBytes) return false;
        if (frame[0] != MeshWireConstants.ViaFrameType) return false;
        int length = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(1, 2));
        if (length == 0 || length != frame.Length - 12) return false;
        NodeId node = NodeId.FromBytes(frame.Slice(3, 8));
        if (node.IsZero) return false;
        byte how = frame[11];
        if ((how & ~MeshWireConstants.ViaHowKnownMask) != 0) return false;
        result = new MeshViaFrame { Node = node, How = how, Datagram = frame[12..].ToArray() };
        return true;
    }
}

/// <summary>A field trailer TLV: tag u8 | length u8 | value[length].</summary>
public readonly record struct MeshTunnelField(byte Tag, byte[] Value);

/// <summary>Strict codec for the TLV field list that follows a tunnel frame (PROTOCOL.md 5.2).</summary>
public static class MeshFieldCodec
{
    public static byte[] EncodeField(byte tag, ReadOnlySpan<byte> value)
    {
        if (value.Length > MeshWireConstants.MaxFieldValueBytes) throw new ArgumentException("a field value is at most 255 bytes", nameof(value));
        var output = new byte[2 + value.Length];
        output[0] = tag;
        output[1] = (byte)value.Length;
        value.CopyTo(output.AsSpan(2));
        return output;
    }

    public static byte[] Encode(IEnumerable<MeshTunnelField> fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        using var stream = new MemoryStream();
        foreach (MeshTunnelField field in fields)
        {
            if (field.Value is null) throw new ArgumentException("a field value must not be null", nameof(fields));
            byte[] encoded = EncodeField(field.Tag, field.Value);
            stream.Write(encoded);
        }
        return stream.ToArray();
    }

    public static MeshTunnelField[] Decode(ReadOnlySpan<byte> bytes)
    {
        if (!TryDecode(bytes, out MeshTunnelField[]? result)) throw new MeshFormatException("malformed mesh field list");
        return result!;
    }

    public static bool TryDecode(ReadOnlySpan<byte> bytes, out MeshTunnelField[]? fields)
    {
        fields = null;
        var list = new List<MeshTunnelField>();
        int position = 0;
        while (position < bytes.Length)
        {
            if (bytes.Length - position < 2) return false;
            int length = bytes[position + 1];
            if (length > bytes.Length - position - 2) return false;
            list.Add(new MeshTunnelField(bytes[position], bytes.Slice(position + 2, length).ToArray()));
            position += 2 + length;
        }
        fields = list.ToArray();
        return true;
    }
}

/// <summary>A held field declaration (tag 0x18): version u16 | digest[8] | half u32.</summary>
public sealed class MeshHeldDeclaration
{
    private readonly byte[] _digest;

    public MeshHeldDeclaration(ushort version, ReadOnlySpan<byte> digest, uint half)
    {
        if (digest.Length != 8) throw new ArgumentException("a held digest is 8 bytes", nameof(digest));
        Version = version;
        _digest = digest.ToArray();
        Half = half;
    }

    public ushort Version { get; }
    public uint Half { get; }
    public byte[] Digest => (byte[])_digest.Clone();
    public ReadOnlySpan<byte> DigestSpan => _digest;

    public byte[] EncodeValue()
    {
        var output = new byte[MeshWireConstants.HeldValueBytes];
        BinaryPrimitives.WriteUInt16BigEndian(output.AsSpan(0, 2), Version);
        _digest.CopyTo(output.AsSpan(2, 8));
        BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(10, 4), Half);
        return output;
    }

    /// <summary>The complete field including tag 0x18 and length byte 14.</summary>
    public byte[] EncodeField() => MeshFieldCodec.EncodeField(MeshWireConstants.HeldFieldTag, EncodeValue());

    public static MeshHeldDeclaration DecodeValue(ReadOnlySpan<byte> value)
    {
        if (!TryDecodeValue(value, out MeshHeldDeclaration? result)) throw new MeshFormatException("malformed held declaration");
        return result!;
    }

    public static bool TryDecodeValue(ReadOnlySpan<byte> value, out MeshHeldDeclaration? result)
    {
        result = null;
        if (value.Length != MeshWireConstants.HeldValueBytes) return false;
        ushort version = BinaryPrimitives.ReadUInt16BigEndian(value.Slice(0, 2));
        uint half = BinaryPrimitives.ReadUInt32BigEndian(value.Slice(10, 4));
        result = new MeshHeldDeclaration(version, value.Slice(2, 8), half);
        return true;
    }

    public static MeshHeldDeclaration DecodeField(ReadOnlySpan<byte> field)
    {
        if (!TryDecodeField(field, out MeshHeldDeclaration? result)) throw new MeshFormatException("malformed held field");
        return result!;
    }

    public static bool TryDecodeField(ReadOnlySpan<byte> field, out MeshHeldDeclaration? result)
    {
        result = null;
        if (!TryReadSingleField(field, MeshWireConstants.HeldFieldTag, MeshWireConstants.HeldValueBytes, out ReadOnlySpan<byte> value)) return false;
        return TryDecodeValue(value, out result);
    }

    internal static bool TryReadSingleField(ReadOnlySpan<byte> field, byte tag, int expectedLength, out ReadOnlySpan<byte> value)
    {
        value = default;
        if (field.Length < 2 || field[0] != tag || field[1] != field.Length - 2 || field[1] != expectedLength) return false;
        value = field.Slice(2);
        return true;
    }
}

/// <summary>Where the sender sees the peer's path 0 packets come from (field tag 0x19).</summary>
public sealed class MeshSeenFromDeclaration
{
    public MeshSeenFromDeclaration(ushort version, MeshAddress address, ushort port)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.Length != 4 && address.Length != 16) throw new ArgumentException("a seen-from address is 4 or 16 bytes", nameof(address));
        Version = version;
        Address = address;
        Port = port;
    }

    public ushort Version { get; }
    public MeshAddress Address { get; }
    public ushort Port { get; }

    public byte[] EncodeValue()
    {
        var output = new byte[5 + Address.Length];
        BinaryPrimitives.WriteUInt16BigEndian(output.AsSpan(0, 2), Version);
        output[2] = (byte)Address.Length;
        Address.Span.CopyTo(output.AsSpan(3));
        BinaryPrimitives.WriteUInt16BigEndian(output.AsSpan(3 + Address.Length, 2), Port);
        return output;
    }

    public byte[] EncodeField() => MeshFieldCodec.EncodeField(MeshWireConstants.SeenFromFieldTag, EncodeValue());

    public static MeshSeenFromDeclaration DecodeValue(ReadOnlySpan<byte> value)
    {
        if (!TryDecodeValue(value, out MeshSeenFromDeclaration? result)) throw new MeshFormatException("malformed seen-from declaration");
        return result!;
    }

    public static bool TryDecodeValue(ReadOnlySpan<byte> value, out MeshSeenFromDeclaration? result)
    {
        result = null;
        if (value.Length < 7) return false;
        int addressLength = value[2];
        if (addressLength != 4 && addressLength != 16) return false;
        if (value.Length != 5 + addressLength) return false;
        ushort version = BinaryPrimitives.ReadUInt16BigEndian(value.Slice(0, 2));
        var address = new MeshAddress(value.Slice(3, addressLength));
        ushort port = BinaryPrimitives.ReadUInt16BigEndian(value.Slice(3 + addressLength, 2));
        result = new MeshSeenFromDeclaration(version, address, port);
        return true;
    }

    public static MeshSeenFromDeclaration DecodeField(ReadOnlySpan<byte> field)
    {
        if (!TryDecodeField(field, out MeshSeenFromDeclaration? result)) throw new MeshFormatException("malformed seen-from field");
        return result!;
    }

    public static bool TryDecodeField(ReadOnlySpan<byte> field, out MeshSeenFromDeclaration? result)
    {
        result = null;
        if (field.Length < 2 || field[0] != MeshWireConstants.SeenFromFieldTag || field[1] != field.Length - 2) return false;
        return TryDecodeValue(field.Slice(2), out result);
    }
}

/// <summary>One acknowledgement in a seen field: declaration tag and the version taken.</summary>
public readonly record struct MeshSeenAck(byte Tag, ushort Version);

/// <summary>The seen field (tag 0x02): count u8, then count x (tag u8 | version u16).</summary>
public sealed class MeshSeenDeclaration
{
    private readonly MeshSeenAck[] _acks;

    public MeshSeenDeclaration(IEnumerable<MeshSeenAck> acks)
    {
        ArgumentNullException.ThrowIfNull(acks);
        var list = new List<MeshSeenAck>();
        var tags = new HashSet<byte>();
        foreach (MeshSeenAck ack in acks)
        {
            if (!tags.Add(ack.Tag)) throw new ArgumentException("a seen field names each declaration tag at most once", nameof(acks));
            list.Add(ack);
        }
        if (list.Count > MeshWireConstants.MaxSeenAcks) throw new ArgumentException("a seen field holds at most 84 acknowledgements", nameof(acks));
        _acks = list.ToArray();
    }

    public static MeshSeenDeclaration Empty { get; } = new(Array.Empty<MeshSeenAck>());
    public IReadOnlyList<MeshSeenAck> Acks => _acks;
    public int Count => _acks.Length;

    public byte[] EncodeValue()
    {
        var output = new byte[1 + 3 * _acks.Length];
        output[0] = (byte)_acks.Length;
        int position = 1;
        foreach (MeshSeenAck ack in _acks)
        {
            output[position] = ack.Tag;
            BinaryPrimitives.WriteUInt16BigEndian(output.AsSpan(position + 1, 2), ack.Version);
            position += 3;
        }
        return output;
    }

    public byte[] EncodeField() => MeshFieldCodec.EncodeField(MeshWireConstants.SeenFieldTag, EncodeValue());

    public static MeshSeenDeclaration DecodeValue(ReadOnlySpan<byte> value)
    {
        if (!TryDecodeValue(value, out MeshSeenDeclaration? result)) throw new MeshFormatException("malformed seen declaration");
        return result!;
    }

    public static bool TryDecodeValue(ReadOnlySpan<byte> value, out MeshSeenDeclaration? result)
    {
        result = null;
        if (value.Length < 1) return false;
        int count = value[0];
        if (count > MeshWireConstants.MaxSeenAcks || value.Length != 1 + 3 * count) return false;
        var acks = new MeshSeenAck[count];
        var tags = new HashSet<byte>();
        int position = 1;
        for (int i = 0; i < count; i++)
        {
            byte tag = value[position];
            if (!tags.Add(tag)) return false;
            ushort version = BinaryPrimitives.ReadUInt16BigEndian(value.Slice(position + 1, 2));
            acks[i] = new MeshSeenAck(tag, version);
            position += 3;
        }
        result = new MeshSeenDeclaration(acks);
        return true;
    }

    public static MeshSeenDeclaration DecodeField(ReadOnlySpan<byte> field)
    {
        if (!TryDecodeField(field, out MeshSeenDeclaration? result)) throw new MeshFormatException("malformed seen field");
        return result!;
    }

    public static bool TryDecodeField(ReadOnlySpan<byte> field, out MeshSeenDeclaration? result)
    {
        result = null;
        if (field.Length < 2 || field[0] != MeshWireConstants.SeenFieldTag || field[1] != field.Length - 2) return false;
        return TryDecodeValue(field.Slice(2), out result);
    }
}

/// <summary>Declaration version arithmetic (PROTOCOL.md 5.2): newer when the signed 16-bit difference is above zero.</summary>
public static class MeshDeclarationVersions
{
    public static bool IsNewer(ushort candidate, ushort known) => unchecked((short)(candidate - known)) > 0;
    public static ushort Next(ushort current) => unchecked((ushort)(current + 1));
}
