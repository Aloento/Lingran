using System.Buffers.Binary;

namespace TsubasaSharp.L3;

/// <summary>Fixed 16-byte QUIC-L3/1 DATA header, network byte order.</summary>
public readonly record struct L3DatagramHeader(
    byte Version,
    byte Type,
    byte Flags,
    byte Reserved,
    ulong PacketId,
    ushort FragmentOffset,
    ushort TotalLength)
{
    public bool MoreFragments => (Flags & L3Protocol.MoreFragmentsFlag) != 0;

    public static L3DatagramHeader Create(ulong packetId, ushort fragmentOffset, ushort totalLength, bool moreFragments)
    {
        return new L3DatagramHeader(
            L3Protocol.Version,
            L3Protocol.DataType,
            moreFragments ? L3Protocol.MoreFragmentsFlag : (byte)0,
            0,
            packetId,
            fragmentOffset,
            totalLength);
    }
}

public static class L3DatagramCodec
{
    public const int HeaderLength = L3Protocol.DatagramHeaderLength;
    public const int MaxFragmentLength = L3Protocol.MaxChunkLength;

    /// <summary>Encodes one validated DATA datagram. Invalid outbound input throws ArgumentException.</summary>
    public static byte[] Encode(L3DatagramHeader header, ReadOnlySpan<byte> fragment)
    {
        if (!Validate(header, fragment.Length, out L3ProtocolError error))
        {
            throw new ArgumentException("Invalid DATA datagram: " + error.ToString());
        }

        byte[] datagram = new byte[HeaderLength + fragment.Length];
        WriteHeader(header, datagram.AsSpan(0, HeaderLength));
        fragment.CopyTo(datagram.AsSpan(HeaderLength));
        return datagram;
    }

    public static bool TryEncode(
        L3DatagramHeader header,
        ReadOnlySpan<byte> fragment,
        Span<byte> destination,
        out int bytesWritten,
        out L3ProtocolError error)
    {
        bytesWritten = 0;
        if (!Validate(header, fragment.Length, out error))
        {
            return false;
        }

        if (destination.Length < HeaderLength + fragment.Length)
        {
            throw new ArgumentException("Destination buffer is too small for the DATA datagram.", nameof(destination));
        }

        WriteHeader(header, destination.Slice(0, HeaderLength));
        fragment.CopyTo(destination.Slice(HeaderLength));
        bytesWritten = HeaderLength + fragment.Length;
        return true;
    }

    /// <summary>
    /// Parses and validates one DATA datagram. On failure with at least 16 bytes available, header holds the
    /// decoded fixed fields so a receiver can associate a malformed fragment with an existing reassembly slot.
    /// </summary>
    public static bool TryParse(
        ReadOnlySpan<byte> datagram,
        out L3DatagramHeader header,
        out ReadOnlySpan<byte> fragment,
        out L3ProtocolError error)
    {
        header = default;
        fragment = default;
        if (datagram.Length < HeaderLength)
        {
            error = L3ProtocolError.Truncated;
            return false;
        }

        header = new L3DatagramHeader(
            datagram[0],
            datagram[1],
            datagram[2],
            datagram[3],
            BinaryPrimitives.ReadUInt64BigEndian(datagram.Slice(4, 8)),
            BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(12, 2)),
            BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(14, 2)));
        fragment = datagram.Slice(HeaderLength);
        return Validate(header, fragment.Length, out error);
    }

    internal static bool Validate(L3DatagramHeader header, int fragmentLength, out L3ProtocolError error)
    {
        error = L3ProtocolError.None;
        if (header.Version != L3Protocol.Version)
        {
            error = L3ProtocolError.UnsupportedVersion;
            return false;
        }

        if (header.Type != L3Protocol.DataType)
        {
            error = L3ProtocolError.UnknownFrameType;
            return false;
        }

        if ((header.Flags & ~L3Protocol.MoreFragmentsFlag) != 0)
        {
            error = L3ProtocolError.UnknownFlags;
            return false;
        }

        if (header.Reserved != 0)
        {
            error = L3ProtocolError.ReservedNonZero;
            return false;
        }

        if (header.PacketId == 0)
        {
            error = L3ProtocolError.InvalidPacketId;
            return false;
        }

        if (header.TotalLength == 0)
        {
            error = L3ProtocolError.InvalidTotalLength;
            return false;
        }

        if (header.TotalLength > L3Protocol.MaxPacketLength)
        {
            error = L3ProtocolError.PacketTooLarge;
            return false;
        }

        if (fragmentLength <= 0)
        {
            error = L3ProtocolError.FragmentEmpty;
            return false;
        }

        if (fragmentLength > MaxFragmentLength)
        {
            error = L3ProtocolError.FragmentTooLarge;
            return false;
        }

        int end = header.FragmentOffset + fragmentLength;
        if (end > header.TotalLength)
        {
            error = L3ProtocolError.FragmentExceedsTotal;
            return false;
        }

        if (header.MoreFragments)
        {
            if (fragmentLength < L3Protocol.MinChunkLength)
            {
                error = L3ProtocolError.FragmentTooSmall;
                return false;
            }

            if (end >= header.TotalLength)
            {
                error = L3ProtocolError.InconsistentMoreFlag;
                return false;
            }
        }
        else if (end != header.TotalLength)
        {
            error = L3ProtocolError.InconsistentMoreFlag;
            return false;
        }

        return true;
    }

    private static void WriteHeader(L3DatagramHeader header, Span<byte> destination)
    {
        destination[0] = header.Version;
        destination[1] = header.Type;
        destination[2] = header.Flags;
        destination[3] = header.Reserved;
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(4, 8), header.PacketId);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(12, 2), header.FragmentOffset);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(14, 2), header.TotalLength);
    }
}

public sealed class L3FragmentPlan
{
    internal L3FragmentPlan(int chunkLength, L3DatagramHeader[] headers, byte[][] datagrams)
    {
        ChunkLength = chunkLength;
        Headers = headers;
        Datagrams = datagrams;
    }

    public int ChunkLength { get; }

    public IReadOnlyList<L3DatagramHeader> Headers { get; }

    /// <summary>Fully encoded DATA datagrams (16-byte header plus fragment payload).</summary>
    public IReadOnlyList<byte[]> Datagrams { get; }
}

public static class L3PacketFragmenter
{
    /// <summary>
    /// Plans tunnel-layer fragmentation for one IP packet. maxDatagramSendSize is the current QUIC
    /// MaxDatagramSendSize (the DATA datagram payload, including the 16-byte header). A cap below 512 closes
    /// the session with 0x1102 (TunnelUnavailable). The caller re-reads the cap for every new IP packet.
    /// </summary>
    public static bool TryFragment(
        ReadOnlySpan<byte> ipPacket,
        ulong packetId,
        int maxDatagramSendSize,
        int mtu,
        out L3FragmentPlan? plan,
        out L3ProtocolError error)
    {
        plan = null;
        error = L3ProtocolError.None;
        if (mtu < L3Protocol.MinMtu || mtu > L3Protocol.MaxMtu)
        {
            error = L3ProtocolError.InvalidMtu;
            return false;
        }

        if (packetId == 0)
        {
            error = L3ProtocolError.InvalidPacketId;
            return false;
        }

        if (ipPacket.IsEmpty)
        {
            error = L3ProtocolError.InvalidTotalLength;
            return false;
        }

        if (ipPacket.Length > mtu)
        {
            error = L3ProtocolError.PacketTooLarge;
            return false;
        }

        if (maxDatagramSendSize < L3Protocol.MinMaxDatagramSendSize)
        {
            error = L3ProtocolError.TunnelUnavailable;
            return false;
        }

        int chunkLength = Math.Min(L3Protocol.MaxChunkLength, maxDatagramSendSize - L3DatagramCodec.HeaderLength);
        if (chunkLength < L3Protocol.MinChunkLength)
        {
            error = L3ProtocolError.TunnelUnavailable;
            return false;
        }

        int fragmentCount = (ipPacket.Length + chunkLength - 1) / chunkLength;
        if (fragmentCount > L3Protocol.MaxFragments)
        {
            error = L3ProtocolError.PacketTooLarge;
            return false;
        }

        L3DatagramHeader[] headers = new L3DatagramHeader[fragmentCount];
        byte[][] datagrams = new byte[fragmentCount][];
        for (int i = 0; i < fragmentCount; i++)
        {
            int offset = i * chunkLength;
            int length = Math.Min(chunkLength, ipPacket.Length - offset);
            L3DatagramHeader header = L3DatagramHeader.Create(
                packetId,
                (ushort)offset,
                (ushort)ipPacket.Length,
                offset + length < ipPacket.Length);
            headers[i] = header;
            datagrams[i] = L3DatagramCodec.Encode(header, ipPacket.Slice(offset, length));
        }

        plan = new L3FragmentPlan(chunkLength, headers, datagrams);
        return true;
    }
}
