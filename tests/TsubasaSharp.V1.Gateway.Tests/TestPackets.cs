using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Gateway.Tests;

/// <summary>Synthetic packet builder used only by tests. No external host or socket is involved.</summary>
internal static class TestPackets
{
    public static byte[] TcpV4(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[]? payload = null)
        => BuildIP(source, destination, 6, TcpSegment(AddressFamily.InterNetwork, source, destination, sourcePort, destinationPort, payload));

    public static byte[] TcpV6(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[]? payload = null)
        => BuildIP(source, destination, 6, TcpSegment(AddressFamily.InterNetworkV6, source, destination, sourcePort, destinationPort, payload));

    public static byte[] UdpV4(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[]? payload = null)
        => BuildIP(source, destination, 17, UdpDatagram(AddressFamily.InterNetwork, source, destination, sourcePort, destinationPort, payload));

    public static byte[] UdpV6(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[]? payload = null)
        => BuildIP(source, destination, 17, UdpDatagram(AddressFamily.InterNetworkV6, source, destination, sourcePort, destinationPort, payload));

    public static byte[] IcmpEchoV4(IPAddress source, IPAddress destination, ushort identifier = 0x1234, ushort sequence = 1)
        => BuildIP(source, destination, 1, IcmpEcho(AddressFamily.InterNetwork, source, destination, identifier, sequence));

    public static byte[] IcmpEchoV6(IPAddress source, IPAddress destination, ushort identifier = 0x1234, ushort sequence = 1)
        => BuildIP(source, destination, 58, IcmpEcho(AddressFamily.InterNetworkV6, source, destination, identifier, sequence));

    public static void FixIPv4HeaderChecksum(byte[] packet)
    {
        int headerLength = (packet[0] & 0x0f) * 4;
        packet[10] = 0;
        packet[11] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), Checksum(packet.AsSpan(0, headerLength)));
    }

    private static byte[] TcpSegment(AddressFamily family, IPAddress source, IPAddress destination,
        ushort sourcePort, ushort destinationPort, byte[]? payload)
    {
        payload ??= [];
        byte[] tcp = new byte[20 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(0, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(4, 4), 0x11223344);
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(14, 2), 8192);
        payload.CopyTo(tcp, 20);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(16, 2), TransportChecksum(family, 6, source, destination, tcp));
        return tcp;
    }

    private static byte[] UdpDatagram(AddressFamily family, IPAddress source, IPAddress destination,
        ushort sourcePort, ushort destinationPort, byte[]? payload)
    {
        payload ??= [];
        byte[] udp = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(0, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4, 2), (ushort)udp.Length);
        payload.CopyTo(udp, 8);
        ushort checksum = TransportChecksum(family, 17, source, destination, udp);
        if (checksum == 0) checksum = 0xffff;
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(6, 2), checksum);
        return udp;
    }

    private static byte[] IcmpEcho(AddressFamily family, IPAddress source, IPAddress destination, ushort identifier, ushort sequence)
    {
        byte[] icmp = new byte[12];
        icmp[0] = family == AddressFamily.InterNetwork ? (byte)8 : (byte)128;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4, 2), identifier);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6, 2), sequence);
        icmp[8] = (byte)'p';
        icmp[9] = (byte)'i';
        icmp[10] = (byte)'n';
        icmp[11] = (byte)'g';
        ushort checksum = family == AddressFamily.InterNetwork ? Checksum(icmp) : TransportChecksum(family, 58, source, destination, icmp);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), checksum);
        return icmp;
    }

    private static byte[] BuildIP(IPAddress source, IPAddress destination, byte protocol, byte[] payload)
        => source.AddressFamily == AddressFamily.InterNetwork
            ? BuildIPv4(source, destination, protocol, payload)
            : BuildIPv6(source, destination, protocol, payload);

    private static byte[] BuildIPv4(IPAddress source, IPAddress destination, byte protocol, byte[] payload)
    {
        byte[] packet = new byte[20 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 0x1234);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), 0x4000);
        packet[8] = 64;
        packet[9] = protocol;
        source.GetAddressBytes().CopyTo(packet, 12);
        destination.GetAddressBytes().CopyTo(packet, 16);
        payload.CopyTo(packet, 20);
        FixIPv4HeaderChecksum(packet);
        return packet;
    }

    private static byte[] BuildIPv6(IPAddress source, IPAddress destination, byte protocol, byte[] payload)
    {
        byte[] packet = new byte[40 + payload.Length];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)payload.Length);
        packet[6] = protocol;
        packet[7] = 64;
        source.GetAddressBytes().CopyTo(packet, 8);
        destination.GetAddressBytes().CopyTo(packet, 24);
        payload.CopyTo(packet, 40);
        return packet;
    }

    private static ushort TransportChecksum(AddressFamily family, byte protocol, IPAddress source, IPAddress destination, ReadOnlySpan<byte> transport)
    {
        int addressLength = source.GetAddressBytes().Length;
        byte[] pseudo = new byte[addressLength * 2 + 8 + transport.Length];
        source.GetAddressBytes().CopyTo(pseudo, 0);
        destination.GetAddressBytes().CopyTo(pseudo, addressLength);
        int offset = addressLength * 2;
        if (family == AddressFamily.InterNetwork)
        {
            pseudo[offset + 1] = protocol;
            BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(offset + 2, 2), (ushort)transport.Length);
        }
        else
        {
            BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(offset, 4), (uint)transport.Length);
            pseudo[offset + 7] = protocol;
        }
        transport.CopyTo(pseudo.AsSpan(addressLength * 2 + 8));
        return Checksum(pseudo);
    }

    public static ushort Checksum(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        int index = 0;
        for (; index + 1 < data.Length; index += 2)
            sum += (uint)((data[index] << 8) | data[index + 1]);
        if (index < data.Length) sum += (uint)(data[index] << 8);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)~sum;
    }
}
