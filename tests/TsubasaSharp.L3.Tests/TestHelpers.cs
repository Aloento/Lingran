using System.Buffers.Binary;
using System.Net;

namespace TsubasaSharp.L3.Tests;

internal static class TestHex
{
    public static byte[] Bytes(string hex) => Convert.FromHexString(hex);

    public static string Text(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes).ToLowerInvariant();
}

internal static class TestPackets
{
    public static ushort Checksum(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        for (int i = 0; i < bytes.Length; i += 2)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(i, 2));
        }

        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)~sum;
    }

    public static void FixIpv4Checksum(byte[] packet)
    {
        int ihl = (packet[0] & 0x0F) * 4;
        packet[10] = 0;
        packet[11] = 0;
        ushort checksum = Checksum(packet.AsSpan(0, ihl));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), checksum);
    }

    public static byte[] Ipv4(
        int totalLength = 1500,
        string source = "100.64.10.2",
        string destination = "8.8.8.8",
        byte protocol = 6,
        byte ttl = 64,
        ushort identification = 0x1234,
        ushort flagsAndOffset = 0x4000,
        int ihl = 20,
        ReadOnlySpan<byte> payload = default)
    {
        byte[] packet = new byte[totalLength];
        packet[0] = (byte)(0x40 | (ihl / 4));
        packet[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)totalLength);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), identification);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), flagsAndOffset);
        packet[8] = ttl;
        packet[9] = protocol;
        IPAddress.Parse(source).GetAddressBytes().CopyTo(packet, 12);
        IPAddress.Parse(destination).GetAddressBytes().CopyTo(packet, 16);
        for (int i = ihl; i < packet.Length; i++)
        {
            packet[i] = (byte)((i * 31 + 7) & 0xFF);
        }

        if (!payload.IsEmpty)
        {
            payload.CopyTo(packet.AsSpan(ihl));
        }

        FixIpv4Checksum(packet);
        return packet;
    }

    public static byte[] Ipv6(
        int totalLength = 56,
        string source = "fd00:10::2",
        string destination = "2606:4700:4700::1111",
        byte nextHeader = 58,
        byte hopLimit = 64,
        ReadOnlySpan<byte> payload = default)
    {
        byte[] packet = new byte[totalLength];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)(totalLength - 40));
        packet[6] = nextHeader;
        packet[7] = hopLimit;
        IPAddress.Parse(source).GetAddressBytes().CopyTo(packet, 8);
        IPAddress.Parse(destination).GetAddressBytes().CopyTo(packet, 24);
        for (int i = 40; i < packet.Length; i++)
        {
            packet[i] = (byte)((0xA0 + i - 40) & 0xFF);
        }

        if (!payload.IsEmpty)
        {
            payload.CopyTo(packet.AsSpan(40));
        }

        return packet;
    }

    public static byte[][] Fragments(byte[] packet, ulong packetId = 1, int maxDatagramSendSize = 512, int mtu = 1500)
    {
        Assert.True(L3PacketFragmenter.TryFragment(packet, packetId, maxDatagramSendSize, mtu, out L3FragmentPlan? plan, out L3ProtocolError error), error.ToString());
        return [.. plan!.Datagrams];
    }
}
