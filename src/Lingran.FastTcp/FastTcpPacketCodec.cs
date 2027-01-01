using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Lingran.FastTcp;

/// <summary>TCP control flags used by the FastTCP packet codec.</summary>
[Flags]
public enum FastTcpFlags : byte
{
    Fin = 0x01,
    Syn = 0x02,
    Rst = 0x04,
    Psh = 0x08,
    Ack = 0x10,
    Urg = 0x20,
}

public enum FastTcpParseError
{
    None,
    TooShort,
    UnsupportedIpVersion,
    NotTcp,
    BadLength,
    BadIpChecksum,
    BadTcpChecksum,
    BadHeader,
}

/// <summary>One SACK block (left and right edges inclusive-left, exclusive-right).</summary>
public readonly record struct FastTcpSackBlock(uint Left, uint Right);

/// <summary>Parsed IPv4/IPv6 TCP segment. Payload and Options are slices of the input memory.</summary>
public sealed class FastTcpPacket
{
    internal FastTcpPacket(
        bool isIpv6,
        IPAddress sourceAddress,
        IPAddress destinationAddress,
        ushort sourcePort,
        ushort destinationPort,
        uint sequenceNumber,
        uint acknowledgmentNumber,
        FastTcpFlags flags,
        ushort window,
        ReadOnlyMemory<byte> options,
        ReadOnlyMemory<byte> payload,
        int mss,
        int windowScale,
        bool sackPermitted,
        FastTcpSackBlock[] sackBlocks,
        uint? timestampValue,
        uint? timestampEcho)
    {
        IsIpv6 = isIpv6;
        SourceAddress = sourceAddress;
        DestinationAddress = destinationAddress;
        SourcePort = sourcePort;
        DestinationPort = destinationPort;
        SequenceNumber = sequenceNumber;
        AcknowledgmentNumber = acknowledgmentNumber;
        Flags = flags;
        Window = window;
        Options = options;
        Payload = payload;
        Mss = mss;
        WindowScale = windowScale;
        SackPermitted = sackPermitted;
        SackBlocks = sackBlocks;
        TimestampValue = timestampValue;
        TimestampEcho = timestampEcho;
    }

    public bool IsIpv6 { get; }
    public IPAddress SourceAddress { get; }
    public IPAddress DestinationAddress { get; }
    public ushort SourcePort { get; }
    public ushort DestinationPort { get; }
    public uint SequenceNumber { get; }
    public uint AcknowledgmentNumber { get; }
    public FastTcpFlags Flags { get; }
    public ushort Window { get; }
    public ReadOnlyMemory<byte> Options { get; }
    public ReadOnlyMemory<byte> Payload { get; }
    public int Mss { get; }
    public int WindowScale { get; }
    public bool SackPermitted { get; }
    public FastTcpSackBlock[] SackBlocks { get; }
    /// <summary>TCP timestamp value (TSval) from option kind 8 when present.</summary>
    public uint? TimestampValue { get; }
    /// <summary>TCP timestamp echo reply (TSecr) from option kind 8 when present.</summary>
    public uint? TimestampEcho { get; }
    public bool HasTimestampOption => TimestampValue.HasValue;

    public bool HasFlag(FastTcpFlags flag) => (Flags & flag) == flag;
}

/// <summary>Minimal IPv4/IPv6 + TCP codec with MSS, window-scale and SACK option support.</summary>
public static class FastTcpPacketCodec
{
    public static bool TryParse(ReadOnlyMemory<byte> raw, out FastTcpPacket packet, out FastTcpParseError error)
    {
        packet = null!;
        ReadOnlySpan<byte> data = raw.Span;
        if (data.Length < 20)
        {
            error = FastTcpParseError.TooShort;
            return false;
        }

        int version = data[0] >> 4;
        bool isIpv6;
        int ipHeaderLength;
        int ipTotalLength;
        IPAddress source;
        IPAddress destination;
        if (version == 4)
        {
            isIpv6 = false;
            ipHeaderLength = (data[0] & 0x0F) * 4;
            if (ipHeaderLength < 20 || data.Length < ipHeaderLength)
            {
                error = FastTcpParseError.BadHeader;
                return false;
            }

            ipTotalLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(2, 2));
            if (ipTotalLength < ipHeaderLength || ipTotalLength > data.Length)
            {
                error = FastTcpParseError.BadLength;
                return false;
            }

            if (data[9] != 6)
            {
                error = FastTcpParseError.NotTcp;
                return false;
            }

            // Fragmented IPv4 datagrams are not reassembled by this prototype.
            if ((BinaryPrimitives.ReadUInt16BigEndian(data.Slice(6, 2)) & 0x3FFF) != 0)
            {
                error = FastTcpParseError.BadHeader;
                return false;
            }

            if (ComputeOnesComplementChecksum(data.Slice(0, ipHeaderLength)) != 0)
            {
                error = FastTcpParseError.BadIpChecksum;
                return false;
            }

            source = new IPAddress(data.Slice(12, 4));
            destination = new IPAddress(data.Slice(16, 4));
        }
        else if (version == 6)
        {
            isIpv6 = true;
            if (data.Length < 40)
            {
                error = FastTcpParseError.TooShort;
                return false;
            }

            ipHeaderLength = 40;
            int payloadLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(4, 2));
            ipTotalLength = 40 + payloadLength;
            if (ipTotalLength > data.Length)
            {
                error = FastTcpParseError.BadLength;
                return false;
            }

            if (data[6] != 6)
            {
                error = FastTcpParseError.NotTcp;
                return false;
            }

            source = new IPAddress(data.Slice(8, 16));
            destination = new IPAddress(data.Slice(24, 16));
        }
        else
        {
            error = FastTcpParseError.UnsupportedIpVersion;
            return false;
        }

        ReadOnlySpan<byte> segment = data.Slice(ipHeaderLength, ipTotalLength - ipHeaderLength);
        if (segment.Length < 20)
        {
            error = FastTcpParseError.BadLength;
            return false;
        }

        int tcpHeaderLength = (segment[12] >> 4) * 4;
        if (tcpHeaderLength < 20 || tcpHeaderLength > segment.Length)
        {
            error = FastTcpParseError.BadHeader;
            return false;
        }

        if (!VerifyTcpChecksum(source, destination, isIpv6, segment))
        {
            error = FastTcpParseError.BadTcpChecksum;
            return false;
        }

        ushort sourcePort = BinaryPrimitives.ReadUInt16BigEndian(segment.Slice(0, 2));
        ushort destinationPort = BinaryPrimitives.ReadUInt16BigEndian(segment.Slice(2, 2));
        uint sequence = BinaryPrimitives.ReadUInt32BigEndian(segment.Slice(4, 4));
        uint acknowledgment = BinaryPrimitives.ReadUInt32BigEndian(segment.Slice(8, 4));
        FastTcpFlags flags = (FastTcpFlags)segment[13];
        ushort window = BinaryPrimitives.ReadUInt16BigEndian(segment.Slice(14, 2));
        ReadOnlyMemory<byte> options = raw.Slice(ipHeaderLength + 20, tcpHeaderLength - 20);
        ReadOnlyMemory<byte> payload = raw.Slice(ipHeaderLength + tcpHeaderLength, segment.Length - tcpHeaderLength);

        int mss = 0;
        int windowScale = -1;
        bool sackPermitted = false;
        FastTcpSackBlock[] sackBlocks = [];
        uint? timestampValue = null;
        uint? timestampEcho = null;
        ParseOptions(options.Span, out mss, out windowScale, out sackPermitted, out sackBlocks, out timestampValue, out timestampEcho);

        packet = new FastTcpPacket(
            isIpv6,
            source,
            destination,
            sourcePort,
            destinationPort,
            sequence,
            acknowledgment,
            flags,
            window,
            options,
            payload,
            mss,
            windowScale,
            sackPermitted,
            sackBlocks,
            timestampValue,
            timestampEcho);
        error = FastTcpParseError.None;
        return true;
    }

    private static void ParseOptions(
        ReadOnlySpan<byte> options,
        out int mss,
        out int windowScale,
        out bool sackPermitted,
        out FastTcpSackBlock[] sackBlocks,
        out uint? timestampValue,
        out uint? timestampEcho)
    {
        mss = 0;
        windowScale = -1;
        sackPermitted = false;
        timestampValue = null;
        timestampEcho = null;
        List<FastTcpSackBlock>? blocks = null;
        int index = 0;
        while (index < options.Length)
        {
            byte kind = options[index];
            if (kind == 0)
            {
                break;
            }

            if (kind == 1)
            {
                index++;
                continue;
            }

            if (index + 1 >= options.Length)
            {
                break;
            }

            int length = options[index + 1];
            if (length < 2 || index + length > options.Length)
            {
                break;
            }

            ReadOnlySpan<byte> body = options.Slice(index + 2, length - 2);
            switch (kind)
            {
                case 2 when length == 4:
                    mss = BinaryPrimitives.ReadUInt16BigEndian(body);
                    break;
                case 3 when length == 3:
                    windowScale = body[0] > 14 ? 14 : body[0];
                    break;
                case 4 when length == 2:
                    sackPermitted = true;
                    break;
                case 8 when length == 10:
                    timestampValue = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(0, 4));
                    timestampEcho = BinaryPrimitives.ReadUInt32BigEndian(body.Slice(4, 4));
                    break;
                case 5 when length >= 10 && (length - 2) % 8 == 0:
                    blocks ??= [];
                    for (int offset = 0; offset + 8 <= body.Length && blocks.Count < 4; offset += 8)
                    {
                        blocks.Add(new FastTcpSackBlock(
                            BinaryPrimitives.ReadUInt32BigEndian(body.Slice(offset, 4)),
                            BinaryPrimitives.ReadUInt32BigEndian(body.Slice(offset + 4, 4))));
                    }

                    break;
            }

            index += length;
        }

        sackBlocks = blocks is null ? [] : [.. blocks];
    }

    public static ushort ComputeOnesComplementChecksum(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        int index = 0;
        while (index + 1 < data.Length)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(index, 2));
            index += 2;
        }

        if (index < data.Length)
        {
            sum += (uint)(data[index] << 8);
        }

        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)~sum;
    }

    private static uint SumWords(ReadOnlySpan<byte> data, uint sum = 0)
    {
        int index = 0;
        while (index + 1 < data.Length)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(index, 2));
            index += 2;
        }

        if (index < data.Length)
        {
            sum += (uint)(data[index] << 8);
        }

        return sum;
    }

    private static uint Fold(uint sum)
    {
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return sum;
    }

    private static bool VerifyTcpChecksum(IPAddress source, IPAddress destination, bool isIpv6, ReadOnlySpan<byte> segment)
    {
        uint sum = PseudoHeaderSum(source, destination, isIpv6, segment.Length);
        sum = SumWords(segment, sum);
        return Fold(sum) == 0xFFFF;
    }

    private static uint PseudoHeaderSum(IPAddress source, IPAddress destination, bool isIpv6, int tcpLength)
    {
        Span<byte> addresses = stackalloc byte[32];
        if (!source.TryWriteBytes(addresses, out int sourceLength) || !destination.TryWriteBytes(addresses.Slice(sourceLength), out int destinationLength))
        {
            throw new ArgumentException("Address family is not supported.");
        }

        ReadOnlySpan<byte> src = addresses.Slice(0, sourceLength);
        ReadOnlySpan<byte> dst = addresses.Slice(sourceLength, destinationLength);
        uint sum = SumWords(src);
        sum = SumWords(dst, sum);
        if (isIpv6)
        {
            sum += (uint)(tcpLength >> 16);
            sum += (uint)(tcpLength & 0xFFFF);
            sum += 6;
        }
        else
        {
            sum += 6;
            sum += (uint)tcpLength;
        }

        return sum;
    }

    private static ushort ComputeTcpChecksum(IPAddress source, IPAddress destination, bool isIpv6, ReadOnlySpan<byte> segment)
    {
        uint sum = PseudoHeaderSum(source, destination, isIpv6, segment.Length);
        sum = SumWords(segment, sum);
        return (ushort)~Fold(sum);
    }
}

/// <summary>Builds IPv4/IPv6 TCP packets with checksums and optional TCP options.</summary>
public static class FastTcpPacketWriter
{
    public static byte[] Build(
        IPAddress source,
        int sourcePort,
        IPAddress destination,
        int destinationPort,
        uint sequenceNumber,
        uint acknowledgmentNumber,
        FastTcpFlags flags,
        ushort window,
        ReadOnlySpan<byte> payload = default,
        ReadOnlySpan<byte> options = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(destination);
        if ((uint)sourcePort > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(sourcePort));
        }

        if ((uint)destinationPort > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(destinationPort));
        }

        bool isIpv6 = source.AddressFamily == AddressFamily.InterNetworkV6;
        if (isIpv6 != (destination.AddressFamily == AddressFamily.InterNetworkV6))
        {
            throw new ArgumentException("Source and destination address families must match.");
        }

        if ((uint)sourcePort == 0 || (uint)destinationPort == 0 || sourcePort > 65535 || destinationPort > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(sourcePort), "TCP ports must be between 1 and 65535.");
        }

        int paddedOptionsLength = (options.Length + 3) & ~3;
        if (20 + paddedOptionsLength + payload.Length > 65515)
        {
            throw new ArgumentOutOfRangeException(nameof(payload), "The TCP segment exceeds the 16-bit IP length limit.");
        }

        int ipHeaderLength = isIpv6 ? 40 : 20;
        int tcpLength = 20 + paddedOptionsLength + payload.Length;
        byte[] packet = new byte[ipHeaderLength + tcpLength];
        Span<byte> bytes = packet;
        if (isIpv6)
        {
            bytes[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(bytes.Slice(4, 2), (ushort)tcpLength);
            bytes[6] = 6;
            bytes[7] = 64;
            if (!source.TryWriteBytes(bytes.Slice(8, 16), out _) || !destination.TryWriteBytes(bytes.Slice(24, 16), out _))
            {
                throw new ArgumentException("IPv6 address conversion failed.");
            }
        }
        else
        {
            bytes[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(bytes.Slice(2, 2), (ushort)(ipHeaderLength + tcpLength));
            BinaryPrimitives.WriteUInt16BigEndian(bytes.Slice(6, 2), 0x4000);
            bytes[8] = 64;
            bytes[9] = 6;
            if (!source.TryWriteBytes(bytes.Slice(12, 4), out _) || !destination.TryWriteBytes(bytes.Slice(16, 4), out _))
            {
                throw new ArgumentException("IPv4 address conversion failed.");
            }

            BinaryPrimitives.WriteUInt16BigEndian(bytes.Slice(10, 2), FastTcpPacketCodec.ComputeOnesComplementChecksum(bytes.Slice(0, 20)));
        }

        Span<byte> tcp = bytes.Slice(ipHeaderLength, tcpLength);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.Slice(0, 2), (ushort)sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.Slice(2, 2), (ushort)destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.Slice(4, 4), sequenceNumber);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.Slice(8, 4), acknowledgmentNumber);
        tcp[12] = (byte)(((20 + paddedOptionsLength) / 4) << 4);
        tcp[13] = (byte)flags;
        BinaryPrimitives.WriteUInt16BigEndian(tcp.Slice(14, 2), window);
        options.CopyTo(tcp.Slice(20));
        for (int index = 20 + options.Length; index < 20 + paddedOptionsLength; index++)
        {
            tcp[index] = 1; // NOP padding to a 4-byte boundary
        }

        payload.CopyTo(tcp.Slice(20 + paddedOptionsLength));
        ushort tcpChecksum = ComputeTcpChecksumPublic(source, destination, isIpv6, tcp);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.Slice(16, 2), tcpChecksum);
        return packet;
    }

    private static ushort ComputeTcpChecksumPublic(IPAddress source, IPAddress destination, bool isIpv6, ReadOnlySpan<byte> segment)
    {
        uint sum = 0;
        Span<byte> addresses = stackalloc byte[32];
        source.TryWriteBytes(addresses, out int sourceLength);
        destination.TryWriteBytes(addresses.Slice(sourceLength), out int destinationLength);
        sum = SumWords(addresses.Slice(0, sourceLength), sum);
        sum = SumWords(addresses.Slice(sourceLength, destinationLength), sum);
        if (isIpv6)
        {
            sum += (uint)(segment.Length >> 16);
            sum += (uint)(segment.Length & 0xFFFF);
            sum += 6;
        }
        else
        {
            sum += 6;
            sum += (uint)segment.Length;
        }

        sum = SumWords(segment, sum);
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)~sum;
    }

    private static uint SumWords(ReadOnlySpan<byte> data, uint sum)
    {
        int index = 0;
        while (index + 1 < data.Length)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(index, 2));
            index += 2;
        }

        if (index < data.Length)
        {
            sum += (uint)(data[index] << 8);
        }

        return sum;
    }

    /// <summary>Builds MSS, SACK-permitted, optional TCP timestamp and window-scale options for a SYN or SYN-ACK.</summary>
    /// <remarks>The option order follows a common Linux SYN layout: MSS, SACK permitted, timestamp (with a NOP when
    /// window scale follows), NOP padding, window scale. Existing callers that omit timestamps keep the earlier
    /// 12-byte MSS/window-scale/SACK shape.</remarks>
    public static byte[] BuildSynOptions(int mss, int windowScale, bool sackPermitted, uint? timestampValue = null, uint? timestampEcho = null)
    {
        List<byte> options = [];
        if (mss > 0)
        {
            options.Add(2);
            options.Add(4);
            options.Add((byte)(mss >> 8));
            options.Add((byte)mss);
        }

        if (sackPermitted)
        {
            options.Add(4);
            options.Add(2);
        }

        if (timestampValue.HasValue || timestampEcho.HasValue)
        {
            options.Add(8);
            options.Add(10);
            Span<byte> timestamp = stackalloc byte[8];
            BinaryPrimitives.WriteUInt32BigEndian(timestamp.Slice(0, 4), timestampValue ?? 0);
            BinaryPrimitives.WriteUInt32BigEndian(timestamp.Slice(4, 4), timestampEcho ?? 0);
            options.AddRange(timestamp.ToArray());
            if (windowScale >= 0)
            {
                options.Add(1);
            }
        }

        if (windowScale >= 0)
        {
            options.Add(3);
            options.Add(3);
            options.Add((byte)Math.Min(windowScale, 14));
        }

        while (options.Count % 4 != 0)
        {
            options.Add(1);
        }

        return [.. options];
    }

    /// <summary>Builds the 12-byte NOP,NOP,TCP-timestamp option used on data segments and pure ACKs when timestamps are negotiated.</summary>
    public static byte[] BuildTimestampOptions(uint timestampValue, uint timestampEcho)
    {
        byte[] options = new byte[12];
        options[0] = 1;
        options[1] = 1;
        options[2] = 8;
        options[3] = 10;
        BinaryPrimitives.WriteUInt32BigEndian(options.AsSpan(4, 4), timestampValue);
        BinaryPrimitives.WriteUInt32BigEndian(options.AsSpan(8, 4), timestampEcho);
        return options;
    }

    /// <summary>Builds a SACK option carrying up to four blocks; returns empty when there are none.</summary>
    public static byte[] BuildSackOptions(IReadOnlyList<FastTcpSackBlock> blocks)
    {
        int count = Math.Min(blocks.Count, 4);
        if (count == 0)
        {
            return [];
        }

        int rawLength = 2 + (count * 8);
        int paddedLength = (rawLength + 3) & ~3;
        byte[] options = new byte[paddedLength];
        options[0] = 5;
        options[1] = (byte)rawLength;
        for (int index = 0; index < count; index++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(options.AsSpan(2 + (index * 8), 4), blocks[index].Left);
            BinaryPrimitives.WriteUInt32BigEndian(options.AsSpan(6 + (index * 8), 4), blocks[index].Right);
        }

        for (int index = rawLength; index < paddedLength; index++)
        {
            options[index] = 1;
        }

        return options;
    }
}
