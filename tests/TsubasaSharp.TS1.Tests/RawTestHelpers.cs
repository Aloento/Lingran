using TsubasaSharp.TS1.Wire;
using System.Buffers.Binary;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

internal static class RawTestHelpers
{
    public static byte[] RawPacket(int mps, params Ts1Record[] records)
        => PacketCodec.Encode(new Ts1Packet(0, records), mps);

    public static void DeliverRecords(FabricSession session, int mps, params Ts1Record[] records)
        => session.OnPacketReceived(RawPacket(mps, records));

    public static List<Ts1Record> SentRecords(LoopbackCarrier carrier, int mps)
        => carrier.Sent.SelectMany(p => PacketCodec.Decode(p, mps).Records).ToList();

    public static List<DecodedPacket> SentPackets(LoopbackCarrier carrier, int mps)
        => carrier.Sent.Select(p => PacketCodec.Decode(p, mps)).ToList();

    public static byte[] RawRecordPacket(RecordType type, byte[] body, int mps = 256, byte flags = 0, ushort reserved = 0)
    {
        int total = Ts1Limits.PacketHeaderSize + Ts1Limits.RecordHeaderSize + body.Length;
        Assert.True(total <= mps);
        byte[] packet = new byte[total];
        packet[0] = Ts1Limits.ProtocolVersion;
        packet[8] = (byte)type;
        packet[9] = flags;
        packet[10] = (byte)(body.Length >> 8);
        packet[11] = (byte)body.Length;
        body.CopyTo(packet, 12);
        _ = reserved;
        return packet;
    }

    public static byte[] RawFlowOpenBody(uint flowId, byte flowType, byte priority, FlowReceiveParameters rx, byte bodyFlags = 0, ushort reserved = 0, ushort reserved2 = 0)
    {
        byte[] body = new byte[28];
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(0, 4), flowId);
        body[4] = flowType;
        body[5] = priority;
        body[6] = bodyFlags;
        body[7] = (byte)reserved;
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(8, 4), rx.WindowBytes);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(12, 4), rx.WindowUnits);
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(16, 2), rx.SymbolSize);
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(18, 2), rx.BlockSymbols);
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(20, 4), rx.MaxMessageSize);
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(24, 2), rx.MessageTtlMs);
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(26, 2), reserved2);
        return body;
    }

    public static byte[] RawFlowOpenPacket(uint flowId, byte flowType, byte priority, FlowReceiveParameters rx, int mps = 256)
        => RawRecordPacket(RecordType.FlowOpen, RawFlowOpenBody(flowId, flowType, priority, rx), mps);

    public static byte[] MalformedFlowRecordBody(uint flowId)
    {
        byte[] body = new byte[5];
        body[0] = (byte)(flowId >> 24);
        body[1] = (byte)(flowId >> 16);
        body[2] = (byte)(flowId >> 8);
        body[3] = (byte)flowId;
        return body;
    }
}