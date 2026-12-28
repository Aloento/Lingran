using System.Buffers.Binary;
using System.Net;

namespace TsubasaSharp.V1.Tun.Packets;

/// <summary>
/// Strict single-packet boundary parser. The caller must supply exactly one complete IP packet and no trailing
/// bytes. There is deliberately no implicit batch or "first packet" mode: buffers containing more than one packet,
/// padding, or a partial packet are rejected. Returned bytes are an owned copy of the input.
/// </summary>
public static class IpPacketParser
{
    public static ParsedIpPacket ParseSingle(ReadOnlySpan<byte> buffer)
    {
        if (buffer.IsEmpty)
        {
            throw Fail(PacketBoundaryError.Empty, "The buffer is empty; a single complete IP packet is required.");
        }

        int version = buffer[0] >> 4;
        return version switch
        {
            4 => ParseIpv4(buffer),
            6 => ParseIpv6(buffer),
            _ => throw Fail(PacketBoundaryError.NotIp, $"IP version nibble {version} is not IPv4 (4) or IPv6 (6)."),
        };
    }

    private static ParsedIpPacket ParseIpv4(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < 20)
        {
            throw Fail(PacketBoundaryError.Truncated, "The IPv4 fixed header needs 20 bytes.");
        }

        int headerLength = (buffer[0] & 0x0F) * 4;
        if (headerLength < 20)
        {
            throw Fail(PacketBoundaryError.InvalidIpv4HeaderLength, $"IPv4 IHL declares {headerLength} bytes, fewer than the fixed 20-byte header.");
        }
        if (buffer.Length < headerLength)
        {
            throw Fail(PacketBoundaryError.Truncated, $"The IPv4 header declares {headerLength} bytes but the buffer has only {buffer.Length}.");
        }

        int totalLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(2, 2));
        if (totalLength < headerLength)
        {
            throw Fail(PacketBoundaryError.InvalidIpv4TotalLength, $"IPv4 total length {totalLength} is smaller than the {headerLength}-byte header.");
        }
        if (buffer.Length < totalLength)
        {
            throw Fail(PacketBoundaryError.Truncated, $"IPv4 total length is {totalLength} but only {buffer.Length} bytes are present.");
        }
        if (buffer.Length > totalLength)
        {
            throw Fail(PacketBoundaryError.TrailingBytes, $"IPv4 total length is {totalLength} but the buffer has {buffer.Length} bytes; trailing bytes or multiple packets are rejected.");
        }

        ReadOnlySpan<byte> header = buffer.Slice(0, headerLength);
        if (HeaderChecksum(header) != 0xFFFF)
        {
            throw Fail(PacketBoundaryError.InvalidIpv4Checksum, "The IPv4 header checksum does not validate; the packet is rejected without rewriting it.");
        }

        ushort flagsAndOffset = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(6, 2));
        Ipv4FragmentFlags flags = (Ipv4FragmentFlags)(flagsAndOffset & 0x6000);
        int fragmentOffsetBytes = (flagsAndOffset & 0x1FFF) * 8;
        bool moreFragments = (flags & Ipv4FragmentFlags.MoreFragments) != 0;
        byte[] owned = buffer.ToArray();
        return new ParsedIpPacket(owned)
        {
            Version = IpVersion.IPv4,
            TotalLength = totalLength,
            HeaderLength = headerLength,
            Protocol = buffer[9],
            TrafficClass = buffer[1],
            HopLimit = buffer[8],
            Source = new IPAddress(buffer.Slice(12, 4)),
            Destination = new IPAddress(buffer.Slice(16, 4)),
            Ipv4Identification = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(4, 2)),
            Ipv4FlagsAndFragmentOffset = flagsAndOffset,
            Ipv4FragmentFlags = flags,
            Ipv4HeaderChecksum = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(10, 2)),
            FragmentOffsetBytes = fragmentOffsetBytes,
            IsFragmented = fragmentOffsetBytes != 0 || moreFragments,
            TransportHeaderOffset = headerLength,
            CanInspectTransportHeader = fragmentOffsetBytes == 0,
        };
    }

    private static ParsedIpPacket ParseIpv6(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < 40)
        {
            throw Fail(PacketBoundaryError.Truncated, "The IPv6 fixed header needs 40 bytes.");
        }

        int payloadLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(4, 2));
        if (payloadLength == 0 && buffer.Length > 40)
        {
            throw Fail(PacketBoundaryError.UnsupportedIpv6Jumbogram, "IPv6 payload length zero with bytes beyond the fixed header is not supported; jumbograms require an explicit extension-header option parser.");
        }
        int totalLength = 40 + payloadLength;
        if (buffer.Length < totalLength)
        {
            throw Fail(PacketBoundaryError.Truncated, $"IPv6 declares a {totalLength}-byte packet but only {buffer.Length} bytes are present.");
        }
        if (buffer.Length > totalLength)
        {
            throw Fail(PacketBoundaryError.TrailingBytes, $"IPv6 declares a {totalLength}-byte packet but the buffer has {buffer.Length} bytes; trailing bytes or multiple packets are rejected.");
        }

        byte baseNextHeader = buffer[6];
        byte next = baseNextHeader;
        int offset = 40;
        bool hasExtensionHeader = false;
        bool hasFragmentHeader = false;
        uint fragmentIdentification = 0;
        int fragmentOffsetBytes = 0;
        bool moreFragments = false;
        bool stopAtFragment = false;

        while (true)
        {
            switch (next)
            {
                case 0: // Hop-by-Hop Options
                case 43: // Routing
                case 60: // Destination Options
                {
                    hasExtensionHeader = true;
                    EnsureExtensionBytes(buffer, offset, 2, next, totalLength);
                    int extensionLength = (buffer[offset + 1] + 1) * 8;
                    EnsureExtensionBytes(buffer, offset, extensionLength, next, totalLength);
                    next = buffer[offset];
                    offset += extensionLength;
                    continue;
                }
                case 44: // Fragment
                {
                    if (hasFragmentHeader)
                    {
                        throw Fail(PacketBoundaryError.InvalidIpv6ExtensionHeader, "More than one IPv6 Fragment header appears in one packet.");
                    }
                    hasExtensionHeader = true;
                    EnsureExtensionBytes(buffer, offset, 8, next, totalLength);
                    hasFragmentHeader = true;
                    next = buffer[offset];
                    ushort offsetAndFlags = BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(offset + 2, 2));
                    fragmentOffsetBytes = (offsetAndFlags >> 3) * 8;
                    moreFragments = (offsetAndFlags & 0x0001) != 0;
                    fragmentIdentification = BinaryPrimitives.ReadUInt32BigEndian(buffer.Slice(offset + 4, 4));
                    offset += 8;
                    if (fragmentOffsetBytes != 0)
                    {
                        // Later fragments do not begin with the first fragment's transport header. Do not inspect
                        // arbitrary fragment bytes as ports or as an extension-header chain.
                        stopAtFragment = true;
                    }
                    break;
                }
                case 51: // Authentication Header
                {
                    hasExtensionHeader = true;
                    EnsureExtensionBytes(buffer, offset, 2, next, totalLength);
                    int headerLength = (buffer[offset + 1] + 2) * 4;
                    if (headerLength < 12)
                    {
                        throw Fail(PacketBoundaryError.InvalidIpv6ExtensionHeader, $"IPv6 Authentication Header length {headerLength} is smaller than its minimum.");
                    }
                    EnsureExtensionBytes(buffer, offset, headerLength, next, totalLength);
                    next = buffer[offset];
                    offset += headerLength;
                    break;
                }
                default:
                    stopAtFragment = true;
                    break;
            }
            if (stopAtFragment)
            {
                break;
            }
        }

        bool inspectablePayload = next is not (50 or 59); // ESP is opaque; No Next Header has no upper layer.
        bool firstFragment = fragmentOffsetBytes == 0;
        byte[] owned = buffer.ToArray();
        return new ParsedIpPacket(owned)
        {
            Version = IpVersion.IPv6,
            TotalLength = totalLength,
            HeaderLength = 40,
            Protocol = next,
            TrafficClass = (byte)((buffer[0] << 4) | (buffer[1] >> 4)),
            HopLimit = buffer[7],
            Source = new IPAddress(buffer.Slice(8, 16)),
            Destination = new IPAddress(buffer.Slice(24, 16)),
            Ipv6BaseNextHeader = baseNextHeader,
            HasIpv6ExtensionHeaders = hasExtensionHeader,
            Ipv6FragmentHeaderPresent = hasFragmentHeader,
            Ipv6Identification = fragmentIdentification,
            Ipv6MoreFragments = moreFragments,
            FragmentOffsetBytes = fragmentOffsetBytes,
            IsFragmented = hasFragmentHeader && (fragmentOffsetBytes != 0 || moreFragments),
            TransportHeaderOffset = offset,
            CanInspectTransportHeader = firstFragment && inspectablePayload,
        };
    }

    private static void EnsureExtensionBytes(ReadOnlySpan<byte> buffer, int offset, int length, byte nextHeader, int totalLength)
    {
        if (length <= 0 || offset > totalLength - length)
        {
            throw Fail(PacketBoundaryError.InvalidIpv6ExtensionHeader, $"IPv6 extension header {nextHeader} at offset {offset} extends past the {totalLength}-byte packet.");
        }
    }

    private static int HeaderChecksum(ReadOnlySpan<byte> header)
    {
        uint sum = 0;
        for (int index = 0; index < header.Length; index += 2)
        {
            sum += (uint)((header[index] << 8) | header[index + 1]);
        }
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return (int)sum;
    }

    private static TunPacketFormatException Fail(PacketBoundaryError error, string message) => new(error, message);
}
