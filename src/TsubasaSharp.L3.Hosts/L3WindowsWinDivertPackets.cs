using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.L3.Hosts;

/// <summary>Parsed IPv4/IPv6 packet metadata produced by <see cref="L3WinDivertPackets.TryParse"/>.</summary>
internal sealed class L3WinDivertPacketInfo
{
    public bool Ipv6 { get; set; }
    public int IpHeaderLength { get; set; }
    public int L4Offset { get; set; }
    public byte Protocol { get; set; }
    public IPAddress Source { get; set; } = IPAddress.None;
    public IPAddress Destination { get; set; } = IPAddress.None;
    public int TotalLength { get; set; }
    public int DeclaredLength { get; set; }
    public bool DontFragment { get; set; }
    public int ExtensionHeaderCount { get; set; }
    public int AddressOffset(bool ipv6) => ipv6 ? 8 : 12;
    public int DestinationOffset => Ipv6 ? 24 : 16;
}

/// <summary>
/// Pure packet parsing, translation checksum and incremental checksum helpers for the WinDivert NAT engine. All
/// methods are allocation-free where practical and unit-testable without elevation or WinDivert.
/// </summary>
internal static class L3WinDivertPackets
{
    public const byte ProtocolIcmp = 1;
    public const byte ProtocolTcp = 6;
    public const byte ProtocolUdp = 17;
    public const byte ProtocolIcmpv6 = 58;

    public static bool TryParse(ReadOnlySpan<byte> buffer, out L3WinDivertPacketInfo? info, out bool isFragment, out bool isUnsupportedExtension, bool allowTruncated = false)
    {
        info = null; isFragment = false; isUnsupportedExtension = false;
        if (buffer.Length < 20) return false;
        int version = buffer[0] >> 4;
        if (version == 4)
        {
            int ihl = (buffer[0] & 0x0f) * 4;
            if (ihl < 20 || buffer.Length < ihl) return false;
            int declared = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(2, 2));
            if (declared < ihl || (!allowTruncated && declared > buffer.Length)) return false;
            int total = Math.Min(declared, buffer.Length);
            if (total < ihl) return false;
            ushort fragment = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(6, 2));
            if ((fragment & 0x3fff) != 0) { isFragment = true; return false; }
            byte protocol = buffer[9];
            if (protocol == 50 || protocol == 51) { isUnsupportedExtension = true; return false; }
            info = new L3WinDivertPacketInfo
            {
                Ipv6 = false,
                IpHeaderLength = ihl,
                L4Offset = ihl,
                Protocol = protocol,
                Source = new IPAddress(buffer.Slice(12, 4)),
                Destination = new IPAddress(buffer.Slice(16, 4)),
                TotalLength = total,
                DeclaredLength = declared,
                DontFragment = (fragment & 0x4000) != 0,
            };
            return true;
        }
        if (version == 6)
        {
            if (buffer.Length < 40) return false;
            int payloadLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(4, 2));
            int declared = 40 + payloadLength;
            if (!allowTruncated && declared > buffer.Length) return false;
            int total = Math.Min(declared, buffer.Length);
            if (total < 40) return false;
            int next = buffer[6];
            int offset = 40;
            int extensionCount = 0;
            // Walk a bounded chain of Hop-by-Hop (0) and Destination Options (60). Routing (43), Fragment (44),
            // AH (51) and ESP (50) are rejected fail-closed because their embedded addresses/ICV cannot be safely
            // translated here; unknown chains are also rejected rather than guessed.
            while (next is 0 or 43 or 44 or 60 or 51 or 50)
            {
                if (next == 44) { isFragment = true; return false; }
                if (next is 43 or 51 or 50) { isUnsupportedExtension = true; return false; }
                if (++extensionCount > 8 || offset + 2 > total) { isUnsupportedExtension = true; return false; }
                int upper = buffer[offset];
                int headerLength = (buffer[offset + 1] + 1) * 8;
                if (headerLength < 8 || offset + headerLength > total) { isUnsupportedExtension = true; return false; }
                offset += headerLength;
                next = upper;
            }
            if (next == 59) { isUnsupportedExtension = true; return false; }
            if (offset > total) { isUnsupportedExtension = true; return false; }
            info = new L3WinDivertPacketInfo
            {
                Ipv6 = true,
                IpHeaderLength = 40,
                L4Offset = offset,
                Protocol = (byte)next,
                Source = new IPAddress(buffer.Slice(8, 16)),
                Destination = new IPAddress(buffer.Slice(24, 16)),
                TotalLength = total,
                DeclaredLength = declared,
                ExtensionHeaderCount = extensionCount,
            };
            return true;
        }
        return false;
    }

    public static int TransportHeaderMinimum(byte protocol) => protocol switch
    {
        ProtocolTcp => 20,
        ProtocolUdp => 8,
        ProtocolIcmp or ProtocolIcmpv6 => 8,
        _ => 0,
    };

    /// <summary>Minimum embedded L4 bytes required inside an ICMP error (RFC 792/4443: 8 bytes of transport header).</summary>
    public static int EmbeddedTransportMinimum(byte protocol) => protocol switch
    {
        ProtocolTcp or ProtocolUdp => 8,
        ProtocolIcmp or ProtocolIcmpv6 => 8,
        _ => 0,
    };

    public static bool VerifyIpv4HeaderChecksum(ReadOnlySpan<byte> packet, int ipHeaderLength)
    {
        if (ipHeaderLength < 20 || packet.Length < ipHeaderLength) return false;
        return Fold(packet.Slice(0, ipHeaderLength)) == 0;
    }

    public static void WriteIpv4HeaderChecksum(byte[] packet, int ipOffset)
    {
        int ihl = (packet[ipOffset] & 0x0f) * 4;
        if (ihl < 20 || ipOffset + ihl > packet.Length) return;
        packet[ipOffset + 10] = 0; packet[ipOffset + 11] = 0;
        ushort checksum = Fold(packet.AsSpan(ipOffset, ihl));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(ipOffset + 10, 2), checksum);
    }

    public static void WriteIcmpv4Checksums(byte[] packet, int icmpOffset)
    {
        WriteIpv4HeaderChecksum(packet, 0);
        int total = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(2, 2));
        if (total < icmpOffset + 8) return;
        packet[icmpOffset + 2] = 0; packet[icmpOffset + 3] = 0;
        ushort checksum = Fold(packet.AsSpan(icmpOffset, total - icmpOffset));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(icmpOffset + 2, 2), checksum);
    }

    public static void WriteIcmpv4PacketChecksums(byte[] packet, L3WinDivertPacketInfo info)
    {
        WriteIpv4HeaderChecksum(packet, 0);
        int icmpOffset = info.L4Offset;
        packet[icmpOffset + 2] = 0; packet[icmpOffset + 3] = 0;
        ushort checksum = Fold(packet.AsSpan(icmpOffset, info.TotalLength - icmpOffset));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(icmpOffset + 2, 2), checksum);
    }

    public static void WriteIcmpv6Checksum(byte[] packet, int icmpOffset)
    {
        if (packet.Length < 40 || icmpOffset + 8 > packet.Length) return;
        int total = 40 + BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(4, 2));
        if (total > packet.Length || total < icmpOffset + 8) return;
        int l4Length = total - icmpOffset;
        packet[icmpOffset + 2] = 0; packet[icmpOffset + 3] = 0;
        uint sum = 0;
        AddWords(packet.AsSpan(8, 32), ref sum);
        AddUInt32((uint)l4Length, ref sum);
        AddUInt32(ProtocolIcmpv6, ref sum);
        AddWords(packet.AsSpan(icmpOffset, l4Length), ref sum);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(icmpOffset + 2, 2), (ushort)~sum);
    }

    public static void WriteTcpUdpChecksum(byte[] packet, L3WinDivertPacketInfo info, int checksumOffsetInL4, bool preserveZeroUdp = false)
    {
        int l4Length = info.TotalLength - info.L4Offset;
        int checksumOffset = info.L4Offset + checksumOffsetInL4;
        ushort previous = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(checksumOffset, 2));
        packet[checksumOffset] = 0; packet[checksumOffset + 1] = 0;
        uint sum = 0;
        if (info.Ipv6)
        {
            AddWords(packet.AsSpan(8, 32), ref sum);
            AddUInt32((uint)l4Length, ref sum);
            AddUInt32(info.Protocol, ref sum);
        }
        else
        {
            AddWords(packet.AsSpan(12, 8), ref sum);
            sum += info.Protocol;
            sum += (uint)l4Length;
        }
        AddWords(packet.AsSpan(info.L4Offset, l4Length), ref sum);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        ushort checksum = (ushort)~sum;
        // When translating an existing IPv4 UDP packet whose checksum was 0 ("not computed"), preserve 0; callers
        // computing a fresh checksum leave preserveZeroUdp=false. IPv6 UDP 0 is transmitted as 0xffff.
        if (preserveZeroUdp && !info.Ipv6 && info.Protocol == ProtocolUdp && previous == 0) checksum = 0;
        else if (info.Ipv6 && info.Protocol == ProtocolUdp && checksum == 0) checksum = 0xffff;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(checksumOffset, 2), checksum);
    }

    public static bool VerifyTcpUdpChecksum(byte[] packet, L3WinDivertPacketInfo info, int checksumOffsetInL4)
    {
        int l4Length = info.TotalLength - info.L4Offset;
        int checksumOffset = info.L4Offset + checksumOffsetInL4;
        ushort stored = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(checksumOffset, 2));
        if (!info.Ipv6 && info.Protocol == ProtocolUdp && stored == 0) return true;
        uint sum = 0;
        if (info.Ipv6)
        {
            AddWords(packet.AsSpan(8, 32), ref sum);
            AddUInt32((uint)l4Length, ref sum);
            AddUInt32(info.Protocol, ref sum);
        }
        else
        {
            AddWords(packet.AsSpan(12, 8), ref sum);
            sum += info.Protocol;
            sum += (uint)l4Length;
        }
        AddWords(packet.AsSpan(info.L4Offset, l4Length), ref sum);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)sum == 0xffff;
    }

    public static bool VerifyIcmpv6Checksum(byte[] packet, int icmpOffset)
    {
        if (packet.Length < 40 || icmpOffset + 8 > packet.Length) return false;
        int total = 40 + BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(4, 2));
        if (total > packet.Length || total < icmpOffset + 8) return false;
        int l4Length = total - icmpOffset;
        uint sum = 0;
        AddWords(packet.AsSpan(8, 32), ref sum);
        AddUInt32((uint)l4Length, ref sum);
        AddUInt32(ProtocolIcmpv6, ref sum);
        AddWords(packet.AsSpan(icmpOffset, l4Length), ref sum);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)sum == 0xffff;
    }

    public static bool VerifyIcmpv4Checksums(byte[] packet, int icmpOffset)
    {
        if (packet.Length < 20 || icmpOffset < 20 || icmpOffset + 8 > packet.Length) return false;
        if (Fold(packet.AsSpan(0, icmpOffset)) != 0) return false;
        int total = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(2, 2));
        if (total < icmpOffset + 8 || total > packet.Length) return false;
        return Fold(packet.AsSpan(icmpOffset, total - icmpOffset)) == 0;
    }

    /// <summary>
    /// Incrementally updates a one's-complement checksum after replacing equally sized byte ranges (RFC 1624 style).
    /// Used for embedded transport headers carried inside translated ICMP error packets, where the original payload is
    /// not present so a full recomputation is impossible.
    /// </summary>
    public static ushort IncrementalChecksum(ushort oldChecksum, ReadOnlySpan<byte> oldBytes, ReadOnlySpan<byte> newBytes)
    {
        if (oldBytes.Length != newBytes.Length || (oldBytes.Length & 1) != 0) throw new ArgumentException("Incremental checksum ranges must be equally sized and even.");
        if (oldChecksum == 0) return 0; // IPv4 UDP zero checksum stays zero
        uint sum = ((uint)~oldChecksum) & 0xffffu;
        sum = OnesAdd(sum, (~FoldSum(oldBytes)) & 0xffffu);
        sum = OnesAdd(sum, FoldSum(newBytes));
        ushort result = (ushort)~sum;
        return result;
    }

    private static uint FoldSum(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        AddWords(data, ref sum);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return sum;
    }

    private static uint OnesAdd(uint left, uint right)
    {
        uint sum = (left & 0xffffu) + (right & 0xffffu);
        sum = (sum & 0xffffu) + (sum >> 16);
        if (sum == 0xffffu) sum = 0;
        return sum;
    }

    internal static ushort Fold(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        AddWords(data, ref sum);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)~sum;
    }

    internal static void AddWords(ReadOnlySpan<byte> data, ref uint sum)
    {
        int i = 0;
        for (; i + 1 < data.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(i, 2));
        if (i < data.Length) sum += (uint)data[i] << 8;
    }

    internal static void AddUInt32(uint value, ref uint sum)
    {
        sum += value >> 16;
        sum += value & 0xffff;
    }
}
