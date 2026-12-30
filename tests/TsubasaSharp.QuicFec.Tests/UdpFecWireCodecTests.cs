using System.Buffers.Binary;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicFec.Tests;

public sealed class UdpFecWireCodecTests
{
    [Fact]
    public void Protocol_constants_match_the_udp_fec_contract()
    {
        Assert.Equal("ts1-quic-udp-fec/1", UdpFecProtocol.AlpnText);
        Assert.Equal("ts1-quic-udp-fec/1", UdpFecProtocol.Alpn.ToString());
        Assert.Equal(4, UdpFecProtocol.PlainHeaderLength);
        Assert.Equal(12, UdpFecProtocol.CodedHeaderLength);
        Assert.Equal(14, UdpFecProtocol.DataHeaderLength);
        Assert.Equal(0x00FFFFFFu, UdpFecProtocol.MaxFlowTag);
        Assert.Equal(256, UdpFecProtocol.ReceiveQueueCapacity);
        Assert.Equal(76, UdpFecProtocol.MinDatagramSendSize);
        Assert.Equal(85, UdpFecProtocol.GetTailDeadlineMs(60));
        Assert.Equal(145, UdpFecProtocol.GetTailDeadlineMs(120));
        Assert.Equal(255, UdpFecProtocol.GetTailDeadlineMs(230));
        Assert.Equal(50, UdpFecProtocol.GetTailDeadlineMs(0));
        Assert.Equal(300, UdpFecProtocol.GetTailDeadlineMs(500));
        Assert.Equal(600, UdpFecProtocol.GetFlowTagQuarantineMs(1000));
        Assert.Equal(100, UdpFecProtocol.GetFlowTagQuarantineMs(0));
    }

    [Fact]
    public void Plain_header_layout_and_roundtrip()
    {
        byte[] datagram = new byte[4 + 5];
        int total = UdpFecDatagramCodec.EncodePlain(0xA1B2C3, new byte[] { 1, 2, 3, 4, 5 }, datagram);
        Assert.Equal(9, total);
        Assert.Equal(new byte[] { 0x00, 0xA1, 0xB2, 0xC3, 1, 2, 3, 4, 5 }, datagram);
        Assert.True(UdpFecDatagramCodec.TryDecode(datagram, out UdpFecDatagramHeader header, out int offset, out UdpFecProtocolError error));
        Assert.Equal(UdpFecProtocolError.None, error);
        Assert.Equal(4, offset);
        Assert.Equal(0, header.Kind);
        Assert.Equal(0xA1B2C3u, header.FlowTag);
        Assert.Equal(0u, header.BlockId);
        Assert.Equal(0UL, header.InnerLength);
    }

    [Fact]
    public void Data_header_layout_and_roundtrip()
    {
        byte[] datagram = new byte[64];
        int total = UdpFecDatagramCodec.EncodeData(0xA1B2C3, 0x01020304, 2, 4, 10, new byte[] { 9, 8, 7, 6, 5 }, datagram);
        Assert.Equal(19, total);
        Assert.Equal(1, datagram[0]);
        Assert.Equal(new byte[] { 0xA1, 0xB2, 0xC3 }, datagram[1..4]);
        Assert.Equal(0x01020304u, BinaryPrimitives.ReadUInt32BigEndian(datagram.AsSpan(4, 4)));
        Assert.Equal(2, datagram[8]);
        Assert.Equal(4, datagram[9]);
        Assert.Equal(10, BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(10, 2)));
        Assert.Equal(5, BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(12, 2)));
        Assert.Equal(new byte[] { 9, 8, 7, 6, 5 }, datagram[14..19]);
        Assert.True(UdpFecDatagramCodec.TryDecode(datagram.AsSpan(0, total), out UdpFecDatagramHeader header, out int offset, out UdpFecProtocolError error));
        Assert.Equal(UdpFecProtocolError.None, error);
        Assert.Equal(14, offset);
        Assert.Equal(new UdpFecDatagramHeader(1, 0xA1B2C3, 0x01020304, 2, 4, 10, 5), header);
    }

    [Fact]
    public void Data_allows_unknown_k_and_w_only_together()
    {
        byte[] datagram = new byte[14 + 3];
        int total = UdpFecDatagramCodec.EncodeData(0x00FFFFFF, 7, 3, 0, 0, new byte[] { 4, 5, 6 }, datagram);
        Assert.Equal(17, total);
        Assert.Equal(0, datagram[9]);
        Assert.Equal(0, datagram[10]);
        Assert.Equal(0, datagram[11]);
        Assert.True(UdpFecDatagramCodec.TryDecode(datagram, out UdpFecDatagramHeader header, out _, out _));
        Assert.Equal(3, header.SymbolIndex);
        Assert.Equal(0, header.BlockK);
        Assert.Equal(0, header.BlockW);
        Assert.Equal(3, header.InnerLength);
    }

    [Fact]
    public void Repair_header_layout_and_roundtrip()
    {
        byte[] datagram = new byte[12 + 6];
        byte[] symbol = new byte[] { 1, 2, 3, 4, 5, 6 };
        int total = UdpFecDatagramCodec.EncodeRepair(0x123456, 0xDEADBEEF, 3, 4, 6, symbol, datagram);
        Assert.Equal(18, total);
        Assert.Equal(2, datagram[0]);
        Assert.Equal(new byte[] { 0x12, 0x34, 0x56 }, datagram[1..4]);
        Assert.Equal(0xDEADBEEFu, BinaryPrimitives.ReadUInt32BigEndian(datagram.AsSpan(4, 4)));
        Assert.Equal(3, datagram[8]);
        Assert.Equal(4, datagram[9]);
        Assert.Equal(6, BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(10, 2)));
        Assert.Equal(symbol, datagram[12..18]);
        Assert.True(UdpFecDatagramCodec.TryDecode(datagram, out UdpFecDatagramHeader header, out int offset, out UdpFecProtocolError error));
        Assert.Equal(UdpFecProtocolError.None, error);
        Assert.Equal(12, offset);
        Assert.Equal(new UdpFecDatagramHeader(2, 0x123456, 0xDEADBEEF, 3, 4, 6, 0), header);
    }

    public static TheoryData<byte[]> MalformedDatagrams => new()
    {
        Array.Empty<byte>(),
        new byte[] { 0, 1, 2 },
        new byte[] { 3, 0, 0, 0, 0 },
        new byte[] { 255, 0, 0, 0 },
        new byte[] { 2, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 2 },
        new byte[] { 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0 },
        new byte[] { 1, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0 },
        new byte[] { 1, 0, 0, 1, 0, 0, 0, 0, 0, 65, 0, 2, 0, 0 },
        new byte[] { 1, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0 },
        new byte[] { 1, 0, 0, 1, 0, 0, 0, 0, 0, 2, 5, 121, 0, 0 },
        new byte[] { 1, 0, 0, 1, 0, 0, 0, 0, 2, 2, 0, 2, 0, 0 },
        new byte[] { 1, 0, 0, 1, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0 },
        new byte[] { 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 5, 0, 4, 1 },
        new byte[] { 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 5, 0, 4, 1, 2, 3 },
        new byte[] { 2, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0 },
        new byte[] { 2, 0, 0, 1, 0, 0, 0, 0, 0, 65, 0, 2, 0, 0 },
        new byte[] { 2, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0 },
        new byte[] { 2, 0, 0, 1, 0, 0, 0, 0, 0, 2, 5, 121, 0, 0 },
        new byte[] { 2, 0, 0, 1, 0, 0, 0, 0, 96, 2, 0, 2, 0, 0 },
        new byte[] { 2, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 2, 0 },
        new byte[] { 2, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 2, 0, 0, 0 }
    };

    [Theory]
    [MemberData(nameof(MalformedDatagrams))]
    public void Malformed_datagrams_are_rejected_without_throwing(byte[] datagram)
    {
        Assert.False(UdpFecDatagramCodec.TryDecode(datagram, out _, out _, out UdpFecProtocolError error));
        Assert.NotEqual(UdpFecProtocolError.None, error);
    }

    [Fact]
    public void Writers_reject_out_of_range_or_inconsistent_fields()
    {
        byte[] buffer = new byte[32];
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpFecDatagramCodec.WritePlainHeader(buffer, 0x01000000));
        Assert.Throws<ArgumentException>(() => UdpFecDatagramCodec.WritePlainHeader(buffer.AsSpan(0, 3), 1));
        Assert.Throws<ArgumentException>(() => UdpFecDatagramCodec.WriteDataHeader(buffer, 1, 0, 0, 0, 4, 0));
        Assert.Throws<ArgumentException>(() => UdpFecDatagramCodec.WriteDataHeader(buffer, 1, 0, 0, 4, 0, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpFecDatagramCodec.WriteDataHeader(buffer, 1, 0, 4, 4, 4, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpFecDatagramCodec.WriteDataHeader(buffer, 1, 0, 0, 1, 2, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpFecDatagramCodec.WriteDataHeader(buffer, 1, 0, 0, 65, 4, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpFecDatagramCodec.WriteDataHeader(buffer, 1, 0, 0, 1, 1401, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpFecDatagramCodec.WriteRepairHeader(buffer, 1, 0, 0, 0, 2));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpFecDatagramCodec.WriteRepairHeader(buffer, 1, 0, 0, 1, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpFecDatagramCodec.WriteRepairHeader(buffer, 1, 0, 96, 1, 2));
        Assert.Throws<ArgumentException>(() => UdpFecDatagramCodec.EncodeRepair(1, 0, 0, 1, 4, new byte[3], buffer));
        Assert.Throws<ArgumentException>(() => UdpFecDatagramCodec.EncodePlain(1, new byte[5], buffer.AsSpan(0, 8)));
        Assert.Throws<ArgumentOutOfRangeException>(() => UdpFecDatagramCodec.EncodePlain(1, new byte[65508], new byte[65512]));
    }
}