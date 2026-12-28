using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.Tun.Packets;

namespace TsubasaSharp.V1.Tun.Tests;

internal static class PacketBuilder
{
    public static byte[] Ipv4(byte protocol, byte[] payload, string source = "192.0.2.10", string destination = "192.0.2.20", byte ttl = 64, ushort identification = 0x1234, Ipv4FragmentFlags flags = Ipv4FragmentFlags.None, ushort fragmentOffsetBytes = 0, int optionsLength = 0, ushort? totalLengthOverride = null)
    {
        if (optionsLength % 4 != 0 || optionsLength > 40) throw new ArgumentException("IPv4 options must be 0..40 bytes in 4-byte units.");
        int headerLength = 20 + optionsLength;
        if (fragmentOffsetBytes % 8 != 0 || fragmentOffsetBytes / 8 > 0x1FFF) throw new ArgumentException("Invalid fragment offset.");
        byte[] packet = new byte[headerLength + payload.Length];
        packet[0] = (byte)(0x40 | (headerLength / 4));
        packet[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), totalLengthOverride ?? checked((ushort)packet.Length));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), identification);
        ushort flagsAndOffset = (ushort)((ushort)flags | (ushort)(fragmentOffsetBytes / 8));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6), flagsAndOffset);
        packet[8] = ttl;
        packet[9] = protocol;
        IPAddress.Parse(source).GetAddressBytes().CopyTo(packet, 12);
        IPAddress.Parse(destination).GetAddressBytes().CopyTo(packet, 16);
        for (int i = 0; i < optionsLength; i++) packet[20 + i] = (byte)(i == 0 ? 1 : 0);
        payload.CopyTo(packet, headerLength);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10), Checksum(packet.AsSpan(0, headerLength)));
        return packet;
    }

    public static byte[] Ipv6(byte nextHeader, byte[] payload, string source = "2001:db8::10", string destination = "2001:db8::20", byte hopLimit = 64, byte trafficClass = 0, uint flowLabel = 0, ushort? payloadLengthOverride = null)
    {
        byte[] packet = new byte[40 + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(0), (6u << 28) | ((uint)(trafficClass & 0xFF) << 20) | (flowLabel & 0xFFFFFu));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), payloadLengthOverride ?? checked((ushort)payload.Length));
        packet[6] = nextHeader;
        packet[7] = hopLimit;
        IPAddress.Parse(source).GetAddressBytes().CopyTo(packet, 8);
        IPAddress.Parse(destination).GetAddressBytes().CopyTo(packet, 24);
        payload.CopyTo(packet, 40);
        return packet;
    }

    public static byte[] Udp(ushort sourcePort = 40000, ushort destinationPort = 53535, byte[]? data = null, bool zeroChecksum = false)
    {
        data ??= [1, 2, 3, 4, 5];
        byte[] segment = new byte[8 + data.Length];
        BinaryPrimitives.WriteUInt16BigEndian(segment.AsSpan(0), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(segment.AsSpan(2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(segment.AsSpan(4), (ushort)segment.Length);
        data.CopyTo(segment, 8);
        if (!zeroChecksum) BinaryPrimitives.WriteUInt16BigEndian(segment.AsSpan(6), 0xBEEF);
        return segment;
    }

    public static byte[] Extension(byte nextHeader, params byte[] contents)
    {
        if ((contents.Length + 2) % 8 != 0) throw new ArgumentException("Extension header (2 fixed bytes plus contents) must be a multiple of 8.");
        byte[] extension = new byte[2 + contents.Length];
        extension[0] = nextHeader;
        extension[1] = (byte)(((contents.Length + 2) / 8) - 1);
        contents.CopyTo(extension, 2);
        return extension;
    }

    public static byte[] Fragment(byte nextHeader, ushort offsetBytes, bool moreFragments, uint identification, params byte[]? trailing)
    {
        trailing ??= [];
        if (offsetBytes % 8 != 0) throw new ArgumentException("Fragment offset must be a multiple of 8.");
        byte[] fragment = new byte[8 + trailing.Length];
        fragment[0] = nextHeader;
        fragment[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(fragment.AsSpan(2), (ushort)((offsetBytes / 8) << 3 | (moreFragments ? 1 : 0)));
        BinaryPrimitives.WriteUInt32BigEndian(fragment.AsSpan(4), identification);
        trailing.CopyTo(fragment, 8);
        return fragment;
    }

    public static byte[] Concat(params byte[][] parts) => parts.SelectMany(part => part).ToArray();

    private static ushort Checksum(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        for (int index = 0; index < data.Length; index += 2)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(data[index..]);
        }
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }
}
