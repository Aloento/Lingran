using System.Buffers.Binary;
using System.Security.Cryptography;

namespace TsubasaSharp.Mesh.Tests;

public class MeshWireTests
{
    private static string Hex(byte[] bytes) => Convert.ToHexString(bytes);

    private static byte[] Bytes(params byte[] values) => values;

    [Fact]
    public void MapFrame_KnownAnswer_RoundTrip_AndZeroPadding()
    {
        byte[] frame = MeshMapFrameCodec.Encode(new[] { Bytes(0xAA, 0xBB, 0xCC), Bytes(0xDE, 0xAD) });
        Assert.Equal("110003AABBCC0002DEAD", Hex(frame));
        MeshMapFrame decoded = MeshMapFrameCodec.Decode(frame);
        Assert.Equal(2, decoded.Count);
        Assert.Equal(Bytes(0xAA, 0xBB, 0xCC), decoded.Messages[0]);
        Assert.Equal(Bytes(0xDE, 0xAD), decoded.Messages[1]);
        Assert.Equal(5, decoded.TotalMessageBytes);
        Assert.Equal(frame, decoded.Encode());

        // An empty MAP body is just its type byte.
        byte[] empty = MeshMapFrameCodec.Encode(Array.Empty<byte[]>());
        Assert.Equal(Bytes(0x11), empty);
        Assert.Empty(MeshMapFrameCodec.Decode(empty).Messages);

        // A zero length ends the messages; the rest of the body is zero padding.
        Assert.Single(MeshMapFrameCodec.Decode(Bytes(0x11, 0, 1, 0x42, 0, 0, 0, 0, 0)).Messages);
        Assert.Empty(MeshMapFrameCodec.Decode(Bytes(0x11, 0, 0, 0)).Messages);
        // Arbitrary zero padding may also follow the last message without a terminator.
        byte[] padded = Bytes(0x11, 0, 1, 0x42, 0);
        Assert.Equal(Bytes(0x42), Assert.Single(MeshMapFrameCodec.Decode(padded).Messages));

        byte[] maxMessage = new byte[MeshWireConstants.MaxMapMessageBytes];
        Array.Fill(maxMessage, (byte)0x5A);
        byte[] maxFrame = MeshMapFrameCodec.Encode(new[] { maxMessage });
        Assert.Equal(MeshWireConstants.MaxFrameBytes, maxFrame.Length);
        Assert.Equal(maxMessage, Assert.Single(MeshMapFrameCodec.Decode(maxFrame).Messages));
    }

    [Fact]
    public void MapFrame_RejectsMalformedAndOverflow()
    {
        Assert.False(MeshMapFrameCodec.TryDecode(ReadOnlySpan<byte>.Empty, out _));
        Assert.False(MeshMapFrameCodec.TryDecode(Bytes(0x10, 0, 1, 0x42), out _));
        Assert.False(MeshMapFrameCodec.TryDecode(Bytes(0x11, 0, 5, 1, 2), out _));
        Assert.False(MeshMapFrameCodec.TryDecode(Bytes(0x11, 0, 1, 0x42, 1), out _));
        Assert.False(MeshMapFrameCodec.TryDecode(Bytes(0x11, 0, 0, 1), out _));
        Assert.False(MeshMapFrameCodec.TryDecode(Bytes(0x11, 1), out _));
        byte[] tooLong = new byte[MeshWireConstants.MaxFrameBytes + 1];
        tooLong[0] = 0x11;
        Assert.False(MeshMapFrameCodec.TryDecode(tooLong, out _));

        Assert.Throws<ArgumentException>(() => MeshMapFrameCodec.Encode(new[] { Array.Empty<byte>() }));
        Assert.Throws<ArgumentException>(() => MeshMapFrameCodec.Encode(new byte[][] { null! }));
        Assert.Throws<ArgumentException>(() => MeshMapFrameCodec.Encode(new[] { new byte[MeshWireConstants.MaxMapMessageBytes + 1] }));
        Assert.Throws<ArgumentException>(() => MeshMapFrameCodec.Encode(new[] { new byte[40000], new byte[40000] }));
        Assert.Throws<ArgumentException>(() => new MeshMapFrame(new[] { Array.Empty<byte>() }));
    }

    [Fact]
    public void ViaFrame_KnownAnswer_RoundTrip_AndForwarding()
    {
        NodeId node = NodeId.FromBytes(Bytes(1, 2, 3, 4, 5, 6, 7, 8));
        MeshViaFrame created = MeshViaFrame.Create(node, Bytes(0x10, 0x20, 0x30), forInitiator: true);
        byte[] frame = MeshViaFrameCodec.Encode(created);
        Assert.Equal("120003010203040506070801102030", Hex(frame));
        MeshViaFrame decoded = MeshViaFrameCodec.Decode(frame);
        Assert.Equal(node, decoded.Node);
        Assert.Equal(0x01, decoded.How);
        Assert.True(decoded.IsForInitiator);
        Assert.False(decoded.IsForwarded);
        Assert.Equal(Bytes(0x10, 0x20, 0x30), decoded.Datagram);
        Assert.Equal(frame, MeshViaFrameCodec.Encode(decoded));

        NodeId other = NodeId.FromBytes(Bytes(8, 7, 6, 5, 4, 3, 2, 1));
        MeshViaFrame forwarded = decoded.ForwardedBy(other);
        Assert.Equal(other, forwarded.Node);
        Assert.Equal(0x03, forwarded.How);
        Assert.True(forwarded.IsForInitiator);
        Assert.True(forwarded.IsForwarded);
        Assert.Equal(decoded.Datagram, forwarded.Datagram);
        Assert.Throws<InvalidOperationException>(() => forwarded.ForwardedBy(node));
        Assert.Equal(0x00, MeshViaFrameCodec.Decode(MeshViaFrameCodec.Encode(MeshViaFrame.Create(node, Bytes(1)))).How);

        byte[] maxDatagram = new byte[MeshWireConstants.MaxViaDatagramBytes];
        Array.Fill(maxDatagram, (byte)0x7E);
        byte[] maxFrame = MeshViaFrameCodec.Encode(MeshViaFrame.Create(node, maxDatagram));
        Assert.Equal(MeshWireConstants.MaxFrameBytes, maxFrame.Length);
        Assert.Equal(maxDatagram, MeshViaFrameCodec.Decode(maxFrame).Datagram);
    }

    [Fact]
    public void ViaFrame_RejectsMalformedAndOverflow()
    {
        NodeId node = NodeId.FromBytes(Bytes(1, 2, 3, 4, 5, 6, 7, 8));
        Assert.False(MeshViaFrameCodec.TryDecode(ReadOnlySpan<byte>.Empty, out _));
        Assert.False(MeshViaFrameCodec.TryDecode(Bytes(0x11, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x42), out _));
        Assert.False(MeshViaFrameCodec.TryDecode(Bytes(0x12, 0, 2, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x42), out _));
        Assert.False(MeshViaFrameCodec.TryDecode(Bytes(0x12, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x42, 0), out _));
        Assert.False(MeshViaFrameCodec.TryDecode(Bytes(0x12, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0), out _));
        Assert.False(MeshViaFrameCodec.TryDecode(Bytes(0x12, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 4, 0x42), out _));
        Assert.False(MeshViaFrameCodec.TryDecode(Bytes(0x12, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42), out _));
        byte[] truncated = MeshViaFrameCodec.Encode(MeshViaFrame.Create(node, Bytes(1, 2, 3)));
        Assert.False(MeshViaFrameCodec.TryDecode(truncated.AsSpan(0, truncated.Length - 1), out _));

        Assert.Throws<ArgumentException>(() => MeshViaFrameCodec.Encode(MeshViaFrame.Create(node, ReadOnlySpan<byte>.Empty)));
        Assert.Throws<ArgumentException>(() => MeshViaFrameCodec.Encode(MeshViaFrame.Create(NodeId.Zero, Bytes(1))));
        Assert.Throws<ArgumentException>(() => MeshViaFrameCodec.Encode(new MeshViaFrame { Node = node, How = 0x04, Datagram = Bytes(1) }));
        Assert.Throws<ArgumentException>(() => MeshViaFrameCodec.Encode(MeshViaFrame.Create(node, new byte[MeshWireConstants.MaxViaDatagramBytes + 1])));
    }

    [Fact]
    public void HeldDeclaration_KnownAnswerFieldAndValue()
    {
        byte[] digest = Bytes(0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7);
        var held = new MeshHeldDeclaration(0x0102, digest, 0x11223344);
        byte[] value = held.EncodeValue();
        Assert.Equal("0102A0A1A2A3A4A5A6A711223344", Hex(value));
        Assert.Equal("180E0102A0A1A2A3A4A5A6A711223344", Hex(held.EncodeField()));

        MeshHeldDeclaration decoded = MeshHeldDeclaration.DecodeField(Convert.FromHexString("180E0102A0A1A2A3A4A5A6A711223344"));
        Assert.Equal((ushort)0x0102, decoded.Version);
        Assert.Equal(digest, decoded.Digest);
        Assert.Equal(0x11223344u, decoded.Half);
        Assert.Equal(value, decoded.EncodeValue());
        Assert.True(MeshHeldDeclaration.TryDecodeValue(value, out MeshHeldDeclaration? valueDecoded));
        Assert.Equal((ushort)0x0102, valueDecoded!.Version);

        decoded.Digest[0] = 0;
        Assert.Equal((byte)0xA0, decoded.DigestSpan[0]);
        Assert.False(MeshHeldDeclaration.TryDecodeValue(value.AsSpan(0, 13), out _));
        Assert.False(MeshHeldDeclaration.TryDecodeField(Bytes(0x19, 14, 1, 2, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0x11, 0x22, 0x33, 0x44), out _));
        Assert.False(MeshHeldDeclaration.TryDecodeField(Bytes(0x18, 13, 1, 2, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0x11, 0x22, 0x33, 0x44), out _));
        Assert.Throws<ArgumentException>(() => new MeshHeldDeclaration(1, new byte[7], 0));
    }

    [Fact]
    public void SeenFromDeclaration_KnownAnswers_IPv4AndIPv6()
    {
        var v4 = new MeshSeenFromDeclaration(2, new MeshAddress(Bytes(192, 0, 2, 9)), 8080);
        Assert.Equal("000204C00002091F90", Hex(v4.EncodeValue()));
        Assert.Equal("1909000204C00002091F90", Hex(v4.EncodeField()));
        MeshSeenFromDeclaration decoded4 = MeshSeenFromDeclaration.DecodeField(v4.EncodeField());
        Assert.Equal((ushort)2, decoded4.Version);
        Assert.Equal(v4.Address, decoded4.Address);
        Assert.Equal((ushort)8080, decoded4.Port);

        byte[] v6Bytes = new byte[16];
        for (int i = 0; i < v6Bytes.Length; i++) v6Bytes[i] = (byte)(0x20 + i);
        var v6 = new MeshSeenFromDeclaration(0x1234, new MeshAddress(v6Bytes), 443);
        Assert.Equal("123410202122232425262728292A2B2C2D2E2F01BB", Hex(v6.EncodeValue()));
        Assert.Equal("1915123410202122232425262728292A2B2C2D2E2F01BB", Hex(v6.EncodeField()));
        Assert.Equal(v6.Address, MeshSeenFromDeclaration.DecodeField(v6.EncodeField()).Address);
        Assert.Equal((ushort)443, MeshSeenFromDeclaration.DecodeField(v6.EncodeField()).Port);

        Assert.False(MeshSeenFromDeclaration.TryDecodeValue(Bytes(0, 1, 5, 1, 2, 3, 4, 5, 0, 80), out _));
        Assert.False(MeshSeenFromDeclaration.TryDecodeValue(Bytes(0, 1, 0, 0, 80), out _));
        Assert.False(MeshSeenFromDeclaration.TryDecodeValue(v4.EncodeValue().AsSpan(0, 8), out _));
        Assert.False(MeshSeenFromDeclaration.TryDecodeField(Bytes(0x18, 9, 0, 2, 4, 192, 0, 2, 9, 0x1F, 0x90), out _));
        Assert.False(MeshSeenFromDeclaration.TryDecodeField(Bytes(0x19, 8, 0, 2, 4, 192, 0, 2, 9, 0x1F, 0x90), out _));
    }

    [Fact]
    public void SeenDeclaration_KnownAnswer_AndAckLimits()
    {
        var seen = new MeshSeenDeclaration(new[]
        {
            new MeshSeenAck(0x18, 1),
            new MeshSeenAck(0x19, 0x0102),
            new MeshSeenAck(0x01, 0xFFFF),
        });
        Assert.Equal("020918000119010201FFFF", Hex(seen.EncodeField()));
        MeshSeenDeclaration decoded = MeshSeenDeclaration.DecodeField(seen.EncodeField());
        Assert.Equal(3, decoded.Count);
        Assert.Equal(new MeshSeenAck(0x19, 0x0102), decoded.Acks[1]);
        Assert.Equal(seen.EncodeValue(), decoded.EncodeValue());
        Assert.Equal("0200", Hex(MeshSeenDeclaration.Empty.EncodeField()));

        var max = new List<MeshSeenAck>();
        for (int i = 0; i < MeshWireConstants.MaxSeenAcks; i++) max.Add(new MeshSeenAck((byte)i, (ushort)(i + 1)));
        var maxSeen = new MeshSeenDeclaration(max);
        byte[] maxField = maxSeen.EncodeField();
        Assert.Equal(3 * MeshWireConstants.MaxSeenAcks, maxField[1]);
        Assert.Equal(255, maxField[1]);
        Assert.Equal(MeshWireConstants.MaxSeenAcks, MeshSeenDeclaration.DecodeField(maxField).Count);
        max.Add(new MeshSeenAck(200, 1));
        Assert.Throws<ArgumentException>(() => new MeshSeenDeclaration(max));
        Assert.Throws<ArgumentException>(() => new MeshSeenDeclaration(new[] { new MeshSeenAck(0x18, 1), new MeshSeenAck(0x18, 2) }));
        Assert.False(MeshSeenDeclaration.TryDecodeValue(Bytes(0x18, 0, 1, 0x18, 0, 2), out _));
        Assert.False(MeshSeenDeclaration.TryDecodeValue(Bytes(0x18, 0), out _));
        Assert.False(MeshSeenDeclaration.TryDecodeValue(Bytes(1, 0, 0x18, 0, 1), out _));
        Assert.False(MeshSeenDeclaration.TryDecodeField(Bytes(0x02, 2, 0x18, 0, 1), out _));
        Assert.False(MeshSeenDeclaration.TryDecodeValue(Bytes(0, 0), out _));
        Assert.False(MeshSeenDeclaration.TryDecodeField(Bytes(0x19, 1, 0), out _));
    }

    [Fact]
    public void FieldList_MultipleFields_RoundTrip_PreservesUnknownTags()
    {
        var held = new MeshHeldDeclaration(9, Bytes(1, 2, 3, 4, 5, 6, 7, 8), 0xAABBCCDD);
        var seenFrom = new MeshSeenFromDeclaration(3, new MeshAddress(Bytes(127, 0, 0, 1)), 1234);
        var seen = new MeshSeenDeclaration(new[] { new MeshSeenAck(0x18, 9), new MeshSeenAck(0x19, 3) });
        var fields = new[]
        {
            new MeshTunnelField(MeshWireConstants.HeldFieldTag, held.EncodeValue()),
            new MeshTunnelField(0x7F, Bytes(0xAA)),
            new MeshTunnelField(MeshWireConstants.SeenFromFieldTag, seenFrom.EncodeValue()),
            new MeshTunnelField(MeshWireConstants.SeenFieldTag, seen.EncodeValue()),
        };
        byte[] encoded = MeshFieldCodec.Encode(fields);
        MeshTunnelField[] decoded = MeshFieldCodec.Decode(encoded);
        Assert.Equal(4, decoded.Length);
        Assert.Equal((byte)0x7F, decoded[1].Tag);
        Assert.Equal(Bytes(0xAA), decoded[1].Value);
        MeshHeldDeclaration decodedHeld = MeshHeldDeclaration.DecodeField(MeshFieldCodec.EncodeField(decoded[0].Tag, decoded[0].Value));
        Assert.Equal((ushort)9, decodedHeld.Version);
        Assert.Equal(0xAABBCCDDu, decodedHeld.Half);

        Assert.False(MeshFieldCodec.TryDecode(encoded.AsSpan(0, encoded.Length - 1), out _));
        Assert.False(MeshFieldCodec.TryDecode(Bytes(0x18, 3, 1, 2), out _));
        Assert.Empty(MeshFieldCodec.Decode(ReadOnlySpan<byte>.Empty));
        byte[] maxValue = new byte[255];
        Assert.Equal(257, MeshFieldCodec.EncodeField(0x7F, maxValue).Length);
        Assert.Throws<ArgumentException>(() => MeshFieldCodec.EncodeField(0x7F, new byte[256]));
    }

    [Fact]
    public void DeclarationVersions_CompareAsSigned16BitSerialNumbers()
    {
        Assert.True(MeshDeclarationVersions.IsNewer(2, 1));
        Assert.False(MeshDeclarationVersions.IsNewer(1, 1));
        Assert.False(MeshDeclarationVersions.IsNewer(1, 2));
        Assert.True(MeshDeclarationVersions.IsNewer(0, 65535));
        Assert.False(MeshDeclarationVersions.IsNewer(65535, 0));
        Assert.True(MeshDeclarationVersions.IsNewer(32767, 0));
        Assert.False(MeshDeclarationVersions.IsNewer(32768, 0));
        Assert.False(MeshDeclarationVersions.IsNewer(0, 32768));
        Assert.False(MeshDeclarationVersions.IsNewer(0x8000, 0));
        Assert.Equal((ushort)0, MeshDeclarationVersions.Next(65535));
        Assert.Equal((ushort)2, MeshDeclarationVersions.Next(1));
    }

    [Fact]
    public void WireCodecs_TryDecode_FuzzNeverThrows()
    {
        var random = new Random(0x51A7);
        byte[] validVia = MeshViaFrameCodec.Encode(MeshViaFrame.Create(NodeId.FromBytes(Bytes(1, 2, 3, 4, 5, 6, 7, 8)), Bytes(9, 8, 7)));
        byte[] validHeld = new MeshHeldDeclaration(1, new byte[8], 2).EncodeField();
        byte[] validSeenFrom = new MeshSeenFromDeclaration(1, new MeshAddress(Bytes(10, 0, 0, 1)), 80).EncodeField();
        byte[] validSeen = new MeshSeenDeclaration(new[] { new MeshSeenAck(0x18, 1) }).EncodeField();

        for (int i = 0; i < 600; i++)
        {
            byte[] bytes = new byte[random.Next(0, 80)];
            random.NextBytes(bytes);
            switch (i % 6)
            {
                case 0:
                    bytes = (byte[])validVia.Clone();
                    if (bytes.Length > 0 && random.Next(2) == 0) bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
                    if (bytes.Length > 1 && random.Next(3) == 0) bytes = bytes[..random.Next(bytes.Length)];
                    break;
                case 1:
                    bytes = (byte[])validHeld.Clone();
                    if (random.Next(2) == 0) bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
                    break;
                case 2:
                    bytes = (byte[])validSeenFrom.Clone();
                    if (random.Next(2) == 0) bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
                    break;
                case 3:
                    bytes = (byte[])validSeen.Clone();
                    if (random.Next(2) == 0) bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
                    break;
                case 4:
                    bytes = Bytes(0x11, 0, (byte)random.Next(256));
                    break;
            }
            if (MeshMapFrameCodec.TryDecode(bytes, out MeshMapFrame? mapFrame))
            {
                Assert.True(MeshMapFrameCodec.TryDecode(mapFrame!.Encode(), out _));
            }
            MeshViaFrameCodec.TryDecode(bytes, out _);
            MeshHeldDeclaration.TryDecodeValue(bytes, out _);
            MeshHeldDeclaration.TryDecodeField(bytes, out _);
            MeshSeenFromDeclaration.TryDecodeValue(bytes, out _);
            MeshSeenFromDeclaration.TryDecodeField(bytes, out _);
            MeshSeenDeclaration.TryDecodeValue(bytes, out _);
            MeshSeenDeclaration.TryDecodeField(bytes, out _);
            MeshFieldCodec.TryDecode(bytes, out _);
        }

        // Every valid prefix with arbitrary trailing bytes must be rejected by strict decoders.
        byte[][] valid = { validVia, validHeld, validSeenFrom, validSeen };
        foreach (byte[] prefix in valid)
        {
            for (int extra = 1; extra <= 4; extra++)
            {
                byte[] extended = new byte[prefix.Length + extra];
                prefix.CopyTo(extended, 0);
                random.NextBytes(extended.AsSpan(prefix.Length));
                Assert.False(MeshViaFrameCodec.TryDecode(extended, out _));
                Assert.False(MeshHeldDeclaration.TryDecodeField(extended, out _));
                Assert.False(MeshSeenFromDeclaration.TryDecodeField(extended, out _));
                Assert.False(MeshSeenDeclaration.TryDecodeField(extended, out _));
            }
        }
    }
}
