using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.L3;

public readonly record struct L3IpValidationContext(
    int Mtu,
    byte EnabledFamilies,
    IPAddress? RequiredSource = null,
    IPAddress? RequiredDestination = null,
    bool RequireUnicast = true);

public readonly record struct L3IpPacketInfo(
    byte Version,
    IPAddress Source,
    IPAddress Destination,
    int HeaderLength,
    int TotalLength,
    byte NextHeader,
    byte HopLimit,
    bool IsFragment,
    int FragmentOffset,
    bool MoreFragments);

public enum L3IpPacketError
{
    None,
    InvalidContext,
    TooShort,
    TooLarge,
    UnsupportedVersion,
    FamilyDisabled,
    LengthMismatch,
    Ipv4InvalidHeaderLength,
    Ipv4TotalLengthTooSmall,
    Ipv4BadHeaderChecksum,
    Ipv6PayloadLengthZero,
    NonUnicastSource,
    NonUnicastDestination,
    SourceMismatch,
    DestinationMismatch,
}

/// <summary>
/// Minimal IP boundary validation for QUIC-L3/1. It deliberately does not parse or reset TCP/UDP,
/// ICMP, IPv4 fragments, or IPv6 extension headers: those are forwarded unchanged to the kernel.
/// </summary>
public static class L3IpPacket
{
    public static bool TryValidate(
        ReadOnlySpan<byte> packet,
        in L3IpValidationContext context,
        out L3IpPacketInfo info,
        out L3IpPacketError error)
    {
        info = default;
        error = L3IpPacketError.None;

        if (context.Mtu < L3Protocol.MinMtu || context.Mtu > L3Protocol.MaxMtu
            || !L3AddressFamilies.IsValidMask(context.EnabledFamilies))
        {
            error = L3IpPacketError.InvalidContext;
            return false;
        }

        if (packet.IsEmpty)
        {
            error = L3IpPacketError.TooShort;
            return false;
        }

        byte version = (byte)(packet[0] >> 4);
        if (version is not 4 and not 6)
        {
            error = L3IpPacketError.UnsupportedVersion;
            return false;
        }

        byte familyBit = version == 4 ? L3AddressFamilies.IPv4 : L3AddressFamilies.IPv6;
        if (!L3AddressFamilies.Contains(context.EnabledFamilies, familyBit))
        {
            error = L3IpPacketError.FamilyDisabled;
            return false;
        }

        if (packet.Length > context.Mtu)
        {
            error = L3IpPacketError.TooLarge;
            return false;
        }

        L3IpPacketInfo parsed;
        if (version == 4)
        {
            if (packet.Length < 20)
            {
                error = L3IpPacketError.TooShort;
                return false;
            }

            int ihl = (packet[0] & 0x0F) * 4;
            if (ihl < 20 || ihl > packet.Length)
            {
                error = L3IpPacketError.Ipv4InvalidHeaderLength;
                return false;
            }

            int totalLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
            if (totalLength < ihl)
            {
                error = L3IpPacketError.Ipv4TotalLengthTooSmall;
                return false;
            }

            if (totalLength != packet.Length)
            {
                error = L3IpPacketError.LengthMismatch;
                return false;
            }

            if (ComputeIpv4HeaderChecksum(packet.Slice(0, ihl)) != 0)
            {
                error = L3IpPacketError.Ipv4BadHeaderChecksum;
                return false;
            }

            IPAddress source = new(packet.Slice(12, 4));
            IPAddress destination = new(packet.Slice(16, 4));
            ushort flagsAndOffset = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(6, 2));
            bool moreFragments = (flagsAndOffset & 0x2000) != 0;
            int fragmentOffset = (flagsAndOffset & 0x1FFF) * 8;
            parsed = new L3IpPacketInfo(
                Version: 4,
                Source: source,
                Destination: destination,
                HeaderLength: ihl,
                TotalLength: totalLength,
                NextHeader: packet[9],
                HopLimit: packet[8],
                IsFragment: moreFragments || fragmentOffset != 0,
                FragmentOffset: fragmentOffset,
                MoreFragments: moreFragments);
        }
        else
        {
            if (packet.Length < 40)
            {
                error = L3IpPacketError.TooShort;
                return false;
            }

            int payloadLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2));
            if (payloadLength == 0)
            {
                error = L3IpPacketError.Ipv6PayloadLengthZero;
                return false;
            }

            if (payloadLength != packet.Length - 40)
            {
                error = L3IpPacketError.LengthMismatch;
                return false;
            }

            parsed = new L3IpPacketInfo(
                Version: 6,
                Source: new IPAddress(packet.Slice(8, 16)),
                Destination: new IPAddress(packet.Slice(24, 16)),
                HeaderLength: 40,
                TotalLength: packet.Length,
                NextHeader: packet[6],
                HopLimit: packet[7],
                IsFragment: false,
                FragmentOffset: 0,
                MoreFragments: false);
        }

        if (context.RequireUnicast)
        {
            if (!IsUnicast(parsed.Source))
            {
                error = L3IpPacketError.NonUnicastSource;
                return false;
            }

            if (!IsUnicast(parsed.Destination))
            {
                error = L3IpPacketError.NonUnicastDestination;
                return false;
            }
        }

        if (context.RequiredSource is not null
            && (context.RequiredSource.AddressFamily != parsed.Source.AddressFamily || !context.RequiredSource.Equals(parsed.Source)))
        {
            error = L3IpPacketError.SourceMismatch;
            return false;
        }

        if (context.RequiredDestination is not null
            && (context.RequiredDestination.AddressFamily != parsed.Destination.AddressFamily || !context.RequiredDestination.Equals(parsed.Destination)))
        {
            error = L3IpPacketError.DestinationMismatch;
            return false;
        }

        info = parsed;
        return true;
    }

    /// <summary>
    /// Returns the IPv4 header checksum. A header whose checksum field is zero yields the value to store;
    /// a complete valid header including its checksum yields zero.
    /// </summary>
    public static ushort ComputeIpv4HeaderChecksum(ReadOnlySpan<byte> header)
    {
        if (header.Length < 20 || (header.Length & 1) != 0)
        {
            throw new ArgumentException("An IPv4 header must contain at least 20 bytes and have an even length.", nameof(header));
        }

        uint sum = 0;
        for (int i = 0; i < header.Length; i += 2)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(header.Slice(i, 2));
        }

        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)~sum;
    }

    /// <summary>
    /// Unicast check only: rejects unspecified, multicast, broadcast/reserved IPv4 class E,
    /// IPv4 0/8, IPv6 multicast, and IPv4-mapped IPv6. Private/link-local/loopback are handled by destination policy.
    /// </summary>
    public static bool IsUnicast(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> bytes = stackalloc byte[4];
            if (!address.TryWriteBytes(bytes, out int written) || written != 4)
            {
                return false;
            }

            return bytes[0] != 0 && bytes[0] < 224;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return !address.Equals(IPAddress.IPv6Any)
                && !address.IsIPv6Multicast
                && !address.IsIPv4MappedToIPv6;
        }

        return false;
    }
}
