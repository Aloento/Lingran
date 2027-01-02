using System.Buffers.Binary;
using Lingran.FastTcp.Linux;

namespace Lingran.FastTcp.Tests;

public sealed class LinuxPacketRingTests
{
    [Fact]
    public void DefaultConfiguration_IsAccepted()
    {
        LinuxPacketRingLayout.ValidateConfiguration("lr0", LinuxPacketRingLayout.DefaultBlockSize, LinuxPacketRingLayout.DefaultBlockCount, LinuxPacketRingLayout.DefaultFrameSize, LinuxPacketRingLayout.DefaultRetireBlockTimeoutMs);
        Assert.Equal(8UL * 1024 * 1024, LinuxPacketRingLayout.ComputeRingBytes(LinuxPacketRingLayout.DefaultBlockSize, LinuxPacketRingLayout.DefaultBlockCount));
    }

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("two words")]
    [InlineData("bad/slash")]
    [InlineData("bad;cmd")]
    [InlineData("toolonginterface1")]
    [InlineData("十六字接口名字测试")]
    public void InvalidInterfaceNames_AreRejected(string name)
    {
        Assert.Throws<ArgumentException>(() => LinuxPacketRingLayout.ValidateConfiguration(name, 1 << 20, 8, 2048, 100));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4095)]
    [InlineData(4097)]
    [InlineData(-4096)]
    public void InvalidBlockSizes_AreRejected(int blockSize)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxPacketRingLayout.ValidateConfiguration("lr0", blockSize, 8, 2048, 100));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1025)]
    public void InvalidBlockCounts_AreRejected(int blockCount)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxPacketRingLayout.ValidateConfiguration("lr0", 1 << 20, blockCount, 2048, 100));
    }

    [Fact]
    public void RingSizeCap_IsEnforced()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxPacketRingLayout.ValidateConfiguration("lr0", 1 << 20, 257, 2048, 100));
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxPacketRingLayout.ValidateConfiguration("lr0", 1 << 20, 64, 64, 100));
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxPacketRingLayout.ValidateConfiguration("lr0", 1 << 20, 8, 2048, 60001));
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxPacketRingLayout.ValidateConfiguration("lr0", 1 << 20, 8, 2049, 100));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(64)]
    [InlineData(256)]
    public void ValidBatchSizes_AreAccepted(int batchSize)
    {
        LinuxPacketRingLayout.ValidateBatchSize(batchSize);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(257)]
    [InlineData(-1)]
    public void InvalidBatchSizes_AreRejected(int batchSize)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxPacketRingLayout.ValidateBatchSize(batchSize));
    }

    [Fact]
    public void BlockDescriptorParser_ReadsKnownOffsetsAndStatusBit()
    {
        byte[] block = new byte[LinuxPacketRingLayout.TpacketBlockDescBytes];
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(8, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(12, 4), 7);
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(16, 4), 48);
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(20, 4), 512);
        BinaryPrimitives.WriteUInt64LittleEndian(block.AsSpan(24, 8), 0x0102030405060708UL);
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(32, 4), 10);
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(36, 4), 20);
        Assert.True(LinuxPacketRingLayout.TryReadBlockSummary(block, out LinuxPacketBlockSummary summary));
        Assert.True(LinuxPacketRingLayout.IsBlockUserOwned(summary.BlockStatus));
        Assert.Equal(7u, summary.NumPackets);
        Assert.Equal(48u, summary.OffsetToFirstPacket);
        Assert.Equal(512u, summary.BlockLength);
        Assert.Equal(0x0102030405060708UL, summary.SequenceNumber);
        Assert.Equal(10u, summary.FirstPacketTimestampSec);
        Assert.Equal(20u, summary.FirstPacketTimestampNsec);
        Assert.False(LinuxPacketRingLayout.IsBlockUserOwned(0));
        Assert.False(LinuxPacketRingLayout.IsBlockUserOwned(2));
        Assert.False(LinuxPacketRingLayout.TryReadBlockSummary(new byte[39], out _));
    }

    [Fact]
    public void PacketHeaderParser_ReadsKnownOffsets()
    {
        byte[] header = new byte[LinuxPacketRingLayout.Tpacket3HeaderBytes];
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(0, 4), 80);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(4, 4), 123);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(8, 4), 456);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(12, 4), 1400);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(16, 4), 1442);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(20, 4), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(24, 2), 32);
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(26, 2), 46);
        Assert.True(LinuxPacketRingLayout.TryReadPacketHeader(header, out LinuxPacketHeaderInfo info));
        Assert.Equal(80u, info.NextOffset);
        Assert.Equal(123u, info.TimestampSec);
        Assert.Equal(456u, info.TimestampNsec);
        Assert.Equal(1400u, info.SnapLength);
        Assert.Equal(1442u, info.OriginalLength);
        Assert.Equal(1u, info.Status);
        Assert.Equal((ushort)32, info.MacOffset);
        Assert.Equal((ushort)46, info.NetworkOffset);
        Assert.False(LinuxPacketRingLayout.TryReadPacketHeader(new byte[27], out _));
    }

    [Fact]
    public void EthernetUdpBuilder_ProducesValidHeadersAndChecksum()
    {
        byte[] destinationMac = [0x02, 0, 0, 0, 0, 1];
        byte[] sourceMac = [0x02, 0, 0, 0, 0, 2];
        byte[] sourceIp = [192, 0, 2, 2];
        byte[] destinationIp = [192, 0, 2, 1];
        byte[] payload = new byte[100];
        for (int index = 0; index < payload.Length; index++) payload[index] = (byte)index;
        byte[] frame = new byte[LinuxRawUdpPacket.MaxEthernetFrameBytes];
        int written = LinuxRawUdpPacket.BuildEthernetUdpFrame(frame, destinationMac, sourceMac, sourceIp, destinationIp, 40000, 40001, payload);
        Assert.Equal(14 + 20 + 8 + 100, written);
        Assert.Equal(destinationMac, frame[..6]);
        Assert.Equal(sourceMac, frame[6..12]);
        Assert.Equal(0x0800, BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(12, 2)));
        ReadOnlySpan<byte> ip = frame.AsSpan(14, 20);
        Assert.Equal(0x45, ip[0]);
        Assert.Equal(written - 14, BinaryPrimitives.ReadUInt16BigEndian(ip[2..4]));
        Assert.Equal(17, ip[9]);
        Assert.Equal(sourceIp, ip[12..16].ToArray());
        Assert.Equal(destinationIp, ip[16..20].ToArray());
        Assert.True(LinuxRawUdpPacket.IsValidIpv4HeaderChecksum(ip));
        ReadOnlySpan<byte> udp = frame.AsSpan(34, 8);
        Assert.Equal(40000, BinaryPrimitives.ReadUInt16BigEndian(udp[0..2]));
        Assert.Equal(40001, BinaryPrimitives.ReadUInt16BigEndian(udp[2..4]));
        Assert.Equal(108, BinaryPrimitives.ReadUInt16BigEndian(udp[4..6]));
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(udp[6..8]));
        Assert.Equal(payload, frame.AsSpan(42, 100).ToArray());
    }

    [Fact]
    public void RawIpv4UdpBuilder_UsesBareIpHeaderForTun()
    {
        byte[] packet = new byte[LinuxRawUdpPacket.MaxPayloadBytes + LinuxRawUdpPacket.IpUdpHeaderBytes];
        byte[] payload = new byte[16];
        int written = LinuxRawUdpPacket.BuildIpv4UdpPacket(packet, [198, 18, 0, 2], [198, 18, 0, 1], 1234, 5678, payload);
        Assert.Equal(44, written);
        Assert.Equal(0x45, packet[0]);
        Assert.Equal(written, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(2, 2)));
        Assert.Equal(17, packet[9]);
        Assert.True(LinuxRawUdpPacket.IsValidIpv4HeaderChecksum(packet.AsSpan(0, 20)));
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(26, 2)));
    }

    [Fact]
    public void PacketBuilders_RejectTooLongOrTooShortPayloadsAndSmallBuffers()
    {
        byte[] payload = new byte[LinuxRawUdpPacket.MaxPayloadBytes + 1];
        byte[] packet = new byte[LinuxRawUdpPacket.MaxEthernetFrameBytes + 100];
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxRawUdpPacket.BuildIpv4UdpPacket(packet, [198, 18, 0, 2], [198, 18, 0, 1], 1, 2, payload));
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxRawUdpPacket.BuildIpv4UdpPacket(packet, [198, 18, 0, 2], [198, 18, 0, 1], 1, 2, new byte[15]));
        Assert.Throws<ArgumentException>(() => LinuxRawUdpPacket.BuildEthernetUdpFrame(new byte[10], [0, 0, 0, 0, 0, 1], [0, 0, 0, 0, 0, 2], [198, 18, 0, 2], [198, 18, 0, 1], 1, 2, new byte[16]));
        Assert.Throws<ArgumentException>(() => LinuxRawUdpPacket.BuildIpv4UdpPacket(packet, [198, 18, 0], [198, 18, 0, 1], 1, 2, new byte[16]));
    }
}
