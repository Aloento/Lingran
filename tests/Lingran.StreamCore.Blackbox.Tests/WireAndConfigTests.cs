using System.Buffers.Binary;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Blackbox.Tests;

public sealed class WireAndConfigTests
{
    private static StreamCoreSessionId Id(byte first = 0x11)
    {
        byte[] bytes = new byte[StreamCoreWire.SessionIdBytes];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = (byte)(first + i);
        return new StreamCoreSessionId(bytes);
    }

    [Fact]
    public void TryParsePacketInfo_RoundTripsAllFieldsForEveryKnownKind()
    {
        StreamCoreSessionId sessionId = Id();
        StreamCorePacketKind[] kinds =
        [
            StreamCorePacketKind.Data,
            StreamCorePacketKind.Parity,
            StreamCorePacketKind.Report,
            StreamCorePacketKind.RepairData,
            StreamCorePacketKind.End,
            StreamCorePacketKind.KeepAlive,
            StreamCorePacketKind.Hello,
            StreamCorePacketKind.Retry,
            StreamCorePacketKind.Accept,
        ];

        foreach (StreamCorePacketKind kind in kinds)
        {
            byte[] datagram = WireTestPackets.HeaderOnly(
                kind,
                sessionId,
                StreamCoreRole.Responder,
                payloadLength: 13,
                flags: 0x5A,
                sequence: 0x11223344,
                blockId: 0x55667788,
                aux: 0x99AABBCC,
                index: 0x1234,
                dataCount: 7,
                baseParityRows: 3);
            datagram.AsSpan(StreamCoreWire.HeaderBytes).Fill(0xC3);

            Assert.True(StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info), $"Known kind {kind} must parse.");
            Assert.Equal(StreamCoreWire.Version, info.Version);
            Assert.Equal(kind, info.Kind);
            Assert.Equal(sessionId, info.SessionId);
            Assert.Equal(StreamCoreRole.Responder, info.Direction);
            Assert.Equal((byte)0x5A, info.Flags);
            Assert.Equal((ushort)13, info.PayloadLength);
            Assert.Equal(0x11223344u, info.Sequence);
            Assert.Equal(0x55667788u, info.BlockId);
            Assert.Equal(0x99AABBCCu, info.Aux);
            Assert.Equal((ushort)0x1234, info.Index);
            Assert.Equal((byte)7, info.DataCount);
            Assert.Equal((byte)3, info.BaseParityRows);
            Assert.Equal(datagram.Length, info.DatagramLength);
        }
    }

    [Fact]
    public void TryParsePacketInfo_RejectsShortAndHeaderOnlyWrongLengthPackets()
    {
        StreamCoreSessionId sessionId = Id();
        byte[] valid = WireTestPackets.HeaderOnly(StreamCorePacketKind.Data, sessionId, StreamCoreRole.Initiator, payloadLength: 8);

        for (int length = 0; length < StreamCoreWire.HeaderBytes; length++)
        {
            Assert.False(StreamCoreWire.TryParsePacketInfo(valid.AsSpan(0, length), out StreamCorePacketInfo info), $"Length {length} must be rejected.");
            Assert.Equal(default, info);
        }

        Assert.True(StreamCoreWire.TryParsePacketInfo(valid, out StreamCorePacketInfo parsed));
        Assert.Equal(48, parsed.DatagramLength);

        byte[] exactHeader = WireTestPackets.HeaderOnly(StreamCorePacketKind.KeepAlive, sessionId, StreamCoreRole.Initiator, payloadLength: 0);
        Assert.True(StreamCoreWire.TryParsePacketInfo(exactHeader, out StreamCorePacketInfo headerOnly));
        Assert.Equal(StreamCoreWire.HeaderBytes, headerOnly.DatagramLength);
        Assert.Equal((ushort)0, headerOnly.PayloadLength);
    }

    [Fact]
    public void TryParsePacketInfo_RejectsBadMagicVersionKindDirectionAndPayloadLength()
    {
        StreamCoreSessionId sessionId = Id();
        byte[] valid = WireTestPackets.HeaderOnly(StreamCorePacketKind.Report, sessionId, StreamCoreRole.Initiator, payloadLength: 20);
        Assert.True(StreamCoreWire.TryParsePacketInfo(valid, out _));

        byte[] badMagicT = valid.ToArray();
        badMagicT[0] = (byte)'X';
        Assert.False(StreamCoreWire.TryParsePacketInfo(badMagicT, out _));

        byte[] badMagicS = valid.ToArray();
        badMagicS[1] = (byte)'X';
        Assert.False(StreamCoreWire.TryParsePacketInfo(badMagicS, out _));

        foreach (byte version in new byte[] { 0, 1, 3, 4, 0x7F, 0xFF })
        {
            byte[] badVersion = valid.ToArray();
            badVersion[2] = version;
            Assert.False(StreamCoreWire.TryParsePacketInfo(badVersion, out _), $"Version {version} must be rejected.");
        }

        foreach (byte kind in new byte[] { 0x00, 0x20, 0x27, 0x28, 0x2F, 0x33, 0x40, 0x7F, 0xFF })
        {
            byte[] badKind = valid.ToArray();
            badKind[3] = kind;
            Assert.False(StreamCoreWire.TryParsePacketInfo(badKind, out _), $"Kind 0x{kind:X2} must be rejected.");
        }

        foreach (byte direction in new byte[] { 2, 3, 0x7F, 0xFF })
        {
            byte[] badDirection = valid.ToArray();
            badDirection[20] = direction;
            Assert.False(StreamCoreWire.TryParsePacketInfo(badDirection, out _), $"Direction {direction} must be rejected.");
        }

        byte[] wrongDeclared = valid.ToArray();
        BinaryPrimitives.WriteUInt16LittleEndian(wrongDeclared.AsSpan(22, 2), 19);
        Assert.False(StreamCoreWire.TryParsePacketInfo(wrongDeclared, out _));

        byte[] longerDeclared = valid.ToArray();
        BinaryPrimitives.WriteUInt16LittleEndian(longerDeclared.AsSpan(22, 2), 21);
        Assert.False(StreamCoreWire.TryParsePacketInfo(longerDeclared, out _));

        Assert.False(StreamCoreWire.TryParsePacketInfo(valid.AsSpan(0, valid.Length - 1), out _));
        Assert.False(StreamCoreWire.TryParsePacketInfo([.. valid, 0], out _));
    }

    [Fact]
    public void TryParsePacketInfo_PayloadBoundariesAtUInt16Max()
    {
        StreamCoreSessionId sessionId = Id();
        byte[] max = WireTestPackets.HeaderOnly(StreamCorePacketKind.Data, sessionId, StreamCoreRole.Responder, payloadLength: ushort.MaxValue);
        Assert.True(StreamCoreWire.TryParsePacketInfo(max, out StreamCorePacketInfo maxInfo));
        Assert.Equal(ushort.MaxValue, maxInfo.PayloadLength);
        Assert.Equal(StreamCoreWire.HeaderBytes + ushort.MaxValue, maxInfo.DatagramLength);

        byte[] overflow = [.. max, 0];
        Assert.False(StreamCoreWire.TryParsePacketInfo(overflow, out _));

        byte[] truncated = max.AsSpan(0, max.Length - 1).ToArray();
        Assert.False(StreamCoreWire.TryParsePacketInfo(truncated, out _));
    }

    [Fact]
    public void WireConstants_And_ReportLength_MatchV2Layout()
    {
        Assert.Equal(40, StreamCoreWire.HeaderBytes);
        Assert.Equal((byte)2, StreamCoreWire.Version);
        Assert.Equal(16, StreamCoreWire.SessionIdBytes);
        Assert.Equal(20, StreamCoreWire.ReportFixedBytes);
        Assert.Equal(24, StreamCoreWire.ReportEntryBytes);
        Assert.Equal(32, StreamCoreWire.MaxReportEntries);
        Assert.Equal((byte)0x01, StreamCoreWire.FlagEndAcknowledged);
        Assert.Equal((byte)0x01, StreamCoreWire.EntryFlagGap);
        Assert.Equal(60, StreamCoreWire.ReportLength(0));
        Assert.Equal(84, StreamCoreWire.ReportLength(1));
        Assert.Equal(828, StreamCoreWire.ReportLength(32));
    }

    [Fact]
    public void StreamCoreSessionId_AndContext_ValidateZeroAndRole()
    {
        var zero = new StreamCoreSessionId(new byte[16]);
        Assert.True(zero.IsZero);
        Assert.Equal(zero, default);
        Assert.Throws<ArgumentException>(() => new StreamCoreSessionId(new byte[15]));
        Assert.Throws<ArgumentException>(() => new StreamCoreSessionId(new byte[17]));

        StreamCoreSessionId random = StreamCoreSessionId.CreateRandom();
        Assert.False(random.IsZero);
        Span<byte> written = stackalloc byte[16];
        random.WriteTo(written);
        var roundTrip = new StreamCoreSessionId(written);
        Assert.Equal(random, roundTrip);
        Assert.Equal(random.GetHashCode(), roundTrip.GetHashCode());
        Assert.NotEqual(random, zero);
        Assert.Equal(32, random.ToString().Length);

        Assert.Throws<ArgumentException>(() => new StreamCoreSessionContext(zero, StreamCoreRole.Initiator).Validate());
        var initiator = new StreamCoreSessionContext(random, StreamCoreRole.Initiator);
        var responder = new StreamCoreSessionContext(random, StreamCoreRole.Responder);
        initiator.Validate();
        responder.Validate();
        Assert.Equal(StreamCoreRole.Responder, initiator.PeerRole);
        Assert.Equal(StreamCoreRole.Initiator, responder.PeerRole);
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreSessionContext(random, (StreamCoreRole)2).Validate());
    }

    [Fact]
    public void ProtocolConfig_DefaultsAndDerivedValues()
    {
        var config = new ProtocolConfig();
        config.Validate();
        Assert.Equal(64, config.K);
        Assert.Equal(1412, config.SymbolBytes);
        Assert.Equal(1500, config.MtuBytes);
        Assert.Equal(12, config.BaseParityRows);
        Assert.Equal(8, config.MaxExtraRepairRows);
        Assert.Equal(512, config.WindowBlocks);
        Assert.Equal(32L << 20, config.FlowWindowBytes);
        Assert.Equal(28, config.TotalParityRows);
        // 2% initial loss with half the 0.30 block-failure target: the binomial tail for K=64 reaches <=0.15 at 2 rows.
        Assert.Equal(2, config.InitialBaseParityRows);
        Assert.Equal(1472, config.Stride);
        Assert.Equal(1452, config.PacketWireBytes);
        Assert.Equal(28, config.IpUdpHeaderBytes);
        Assert.Equal(1480, config.DatagramBytes);
        Assert.Equal(1494, config.EthernetFrameBytes);
        Assert.Equal(90368, config.AppBytesPerBlock);
        // v3 compact framing: IPv4 27+1412+28=1467, IPv6 27+1412+48=1487; v2 IPv6 is exactly the 1500 MTU.
        Assert.Equal(1467, StreamCoreWire.CompactHeaderBytes + config.SymbolBytes + config.IpUdpHeaderBytes);
        Assert.Equal(1487, StreamCoreWire.CompactHeaderBytes + config.SymbolBytes + config.Ipv6UdpHeaderBytes);
        Assert.Equal(1500, config.Ipv6DatagramBytes);
        Assert.Equal(1500, config.MtuBytes);
        Assert.Equal(10, config.TailFlushMs);
        Assert.Equal(20, config.KeepAliveIntervalMs);
        Assert.Equal(2000, config.CloseTimeoutMs);
        Assert.Equal(32 << 10, config.RepairBytesPerReport);
        Assert.Equal(32 << 20, config.RepairBytesPerSecond);
        Assert.Equal(2 << 20, config.MaxRepairQueueBytes);
        Assert.Equal(1024, config.MaxRepairQueueItems);
    }

    [Fact]
    public void ProtocolConfig_ValidateRejectsOutOfRangeInputs()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { K = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { K = 65 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { SymbolBytes = 31 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { SymbolBytes = 1413 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { SymbolBytes = 1412, K = 16, MtuBytes = 1499 }.Validate());
        new ProtocolConfig { SymbolBytes = 1412, K = 16, MtuBytes = 1500 }.Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { MtuBytes = 575 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { MtuBytes = 1467 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { MtuBytes = 9001 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { BaseParityRows = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { BaseParityRows = 33 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { MaxExtraRepairRows = 33 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { AdaptiveParity = false, BaseParityRows = 20, MaxExtraRepairRows = 13 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { WindowBlocks = 3 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { WindowBlocks = 6 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { FlowWindowBytes = 1024 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { ReportIntervalMs = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { ReportIntervalMs = 1001 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { MaxReportEntries = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { MaxReportEntries = 33 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { TailFlushMs = -1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { TailFlushMs = 5001 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { CloseTimeoutMs = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { CloseTimeoutMs = 60001 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { MaxRepairQueueBytes = 100 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { RepairBytesPerReport = 100 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { RepairBytesPerSecond = 100 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { AdaptiveParity = true, AdaptiveZeroLossBelow = 0.2, AdaptiveLowLossBelow = 0.1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { AdaptiveParity = true, AdaptiveLossEwmaAlpha = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { AdaptiveParity = true, AdaptiveLossEwmaAlpha = 0.6 }.Validate());
    }
}
