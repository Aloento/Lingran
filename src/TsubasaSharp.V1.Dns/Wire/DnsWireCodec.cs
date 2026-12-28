using System.Buffers.Binary;

namespace TsubasaSharp.V1.Dns;

/// <summary>
/// DNS wire-format encoder/decoder (RFC 1035 / RFC 6891).
/// Encoding never compresses names. Decoding accepts standard compression pointers and
/// expands embedded names in well-known RDATA so cached/forwarded records are self-contained.
/// </summary>
public static class DnsWireCodec
{
    public const int HeaderLength = 12;
    public const int MaxMessageLength = 65535;
    private const int MaxRecordsPerMessage = 8192;
    private const int MaxNameJumps = 128;

    public static byte[] Encode(DnsMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (message.Opcode > 15)
        {
            throw new ArgumentOutOfRangeException(nameof(message), "OPCODE must fit in 4 bits.");
        }

        int rcode = (int)message.Rcode;
        if (rcode < 0 || rcode > 4095)
        {
            throw new ArgumentOutOfRangeException(nameof(message), "RCODE must fit in 12 bits.");
        }

        int extendedRcode = rcode >> 4;
        if (extendedRcode != 0 && message.Edns is null)
        {
            throw new InvalidOperationException("An RCODE above 15 requires an EDNS record.");
        }

        ValidateList(message.Questions, "questions");
        ValidateList(message.Answers, "answers");
        ValidateList(message.Authority, "authority");
        ValidateList(message.Additional, "additional");
        if ((long)message.Questions.Count + message.Answers.Count + message.Authority.Count
            + message.Additional.Count + (message.Edns is null ? 0 : 1) > MaxRecordsPerMessage)
        {
            throw new ArgumentException("The message contains too many entries.", nameof(message));
        }

        using var stream = new MemoryStream(512);
        for (int i = 0; i < HeaderLength; i++)
        {
            stream.WriteByte(0);
        }

        foreach (DnsQuestion question in message.Questions)
        {
            WriteName(stream, question.Name);
            WriteU16(stream, (ushort)question.Type);
            WriteU16(stream, (ushort)question.Class);
        }

        foreach (DnsRecord record in message.Answers)
        {
            WriteRecord(stream, record, "answers");
        }

        foreach (DnsRecord record in message.Authority)
        {
            WriteRecord(stream, record, "authority");
        }

        foreach (DnsRecord record in message.Additional)
        {
            if (record.Type == DnsRecordType.OPT)
            {
                throw new ArgumentException("OPT records must be carried in DnsMessage.Edns, not Additional.", nameof(message));
            }

            WriteRecord(stream, record, "additional");
        }

        if (message.Edns is not null)
        {
            WriteEdns(stream, message.Edns, extendedRcode);
        }

        if (stream.Length > MaxMessageLength)
        {
            throw new ArgumentException("Encoded DNS message exceeds 65535 bytes.", nameof(message));
        }

        byte[] wire = stream.ToArray();
        ushort flags = 0;
        if (message.IsResponse)
        {
            flags |= 0x8000;
        }

        flags |= (ushort)((message.Opcode & 0x0F) << 11);
        if (message.AuthoritativeAnswer)
        {
            flags |= 0x0400;
        }

        if (message.Truncated)
        {
            flags |= 0x0200;
        }

        if (message.RecursionDesired)
        {
            flags |= 0x0100;
        }

        if (message.RecursionAvailable)
        {
            flags |= 0x0080;
        }

        if (message.ZeroFlag)
        {
            flags |= 0x0040;
        }

        if (message.AuthenticData)
        {
            flags |= 0x0020;
        }

        if (message.CheckingDisabled)
        {
            flags |= 0x0010;
        }

        flags |= (ushort)(rcode & 0x000F);

        BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(0), message.Id);
        BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(2), flags);
        BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(4), checked((ushort)message.Questions.Count));
        BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(6), checked((ushort)message.Answers.Count));
        BinaryPrimitives.WriteUInt16BigEndian(wire.AsSpan(8), checked((ushort)message.Authority.Count));
        BinaryPrimitives.WriteUInt16BigEndian(
            wire.AsSpan(10),
            checked((ushort)(message.Additional.Count + (message.Edns is null ? 0 : 1))));
        return wire;
    }

    public static DnsMessage Decode(ReadOnlySpan<byte> wire)
    {
        if (wire.Length < HeaderLength)
        {
            throw new DnsFormatException("DNS message is shorter than the 12-byte header.");
        }

        if (wire.Length > MaxMessageLength)
        {
            throw new DnsFormatException("DNS message exceeds 65535 bytes.");
        }

        ushort id = BinaryPrimitives.ReadUInt16BigEndian(wire);
        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(wire[2..]);
        int questionCount = BinaryPrimitives.ReadUInt16BigEndian(wire[4..]);
        int answerCount = BinaryPrimitives.ReadUInt16BigEndian(wire[6..]);
        int authorityCount = BinaryPrimitives.ReadUInt16BigEndian(wire[8..]);
        int additionalCount = BinaryPrimitives.ReadUInt16BigEndian(wire[10..]);
        if ((long)questionCount + answerCount + authorityCount + additionalCount > MaxRecordsPerMessage)
        {
            throw new DnsFormatException("DNS message declares too many entries.");
        }

        var message = new DnsMessage
        {
            Id = id,
            IsResponse = (flags & 0x8000) != 0,
            Opcode = (byte)((flags >> 11) & 0x0F),
            AuthoritativeAnswer = (flags & 0x0400) != 0,
            Truncated = (flags & 0x0200) != 0,
            RecursionDesired = (flags & 0x0100) != 0,
            RecursionAvailable = (flags & 0x0080) != 0,
            ZeroFlag = (flags & 0x0040) != 0,
            AuthenticData = (flags & 0x0020) != 0,
            CheckingDisabled = (flags & 0x0010) != 0,
            Rcode = (DnsRcode)(flags & 0x000F),
        };

        int offset = HeaderLength;
        for (int i = 0; i < questionCount; i++)
        {
            message.Questions.Add(ReadQuestion(wire, ref offset));
        }

        for (int i = 0; i < answerCount; i++)
        {
            RawRecord raw = ReadRawRecord(wire, ref offset);
            message.Answers.Add(ToRecord(wire, in raw));
        }

        for (int i = 0; i < authorityCount; i++)
        {
            RawRecord raw = ReadRawRecord(wire, ref offset);
            message.Authority.Add(ToRecord(wire, in raw));
        }

        DnsEdns? edns = null;
        for (int i = 0; i < additionalCount; i++)
        {
            RawRecord raw = ReadRawRecord(wire, ref offset);
            if (raw.Type == DnsRecordType.OPT)
            {
                if (edns is not null)
                {
                    throw new DnsFormatException("DNS message contains more than one OPT record.");
                }

                edns = ReadEdns(wire, in raw);
            }
            else
            {
                message.Additional.Add(ToRecord(wire, in raw));
            }
        }

        if (offset != wire.Length)
        {
            throw new DnsFormatException("Unexpected trailing bytes after the last DNS record.");
        }

        message.Edns = edns;
        int fullRcode = ((int)message.Rcode & 0x0F) | (edns is null ? 0 : (edns.ExtendedRcode << 4));
        message.Rcode = (DnsRcode)fullRcode;
        return message;
    }

    internal static byte[] EncodeName(DnsName name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return name.EncodeWire();
    }

    /// <summary>Reads a single uncompressed name from a standalone RDATA buffer.</summary>
    internal static bool TryReadUncompressedName(ReadOnlySpan<byte> data, out DnsName? name, out int bytesConsumed)
    {
        name = null;
        bytesConsumed = 0;
        var labels = new List<byte[]>(4);
        int pos = 0;
        int wireLength = 1;
        while (true)
        {
            if (pos >= data.Length)
            {
                return false;
            }

            byte length = data[pos];
            if (length == 0)
            {
                pos++;
                name = DnsName.FromLabels(labels);
                bytesConsumed = pos;
                return true;
            }

            if ((length & 0xC0) != 0 || pos + 1 + length > data.Length)
            {
                return false;
            }

            wireLength += 1 + length;
            if (wireLength > DnsName.MaxWireLength)
            {
                return false;
            }

            labels.Add(data.Slice(pos + 1, length).ToArray());
            pos += 1 + length;
        }
    }

    private static void WriteName(Stream stream, DnsName name)
    {
        stream.Write(name.EncodeWire());
    }

    private static void WriteRecord(Stream stream, DnsRecord record, string section)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (record.Type == DnsRecordType.OPT)
        {
            throw new ArgumentException($"OPT is not allowed in {section}.", nameof(record));
        }

        WriteName(stream, record.Name);
        WriteU16(stream, (ushort)record.Type);
        WriteU16(stream, (ushort)record.Class);
        WriteU32(stream, record.Ttl);
        ReadOnlySpan<byte> rdata = record.RData.Span;
        if (rdata.Length > ushort.MaxValue)
        {
            throw new ArgumentException("RDATA cannot exceed 65535 bytes.", nameof(record));
        }

        WriteU16(stream, (ushort)rdata.Length);
        stream.Write(rdata);
    }

    private static void WriteEdns(Stream stream, DnsEdns edns, int extendedRcode)
    {
        int optionsLength = 0;
        foreach (DnsEdnsOption option in edns.Options)
        {
            int optionLength = 4 + option.Data.Length;
            optionsLength = checked(optionsLength + optionLength);
            if (optionsLength > ushort.MaxValue)
            {
                throw new ArgumentException("EDNS option data cannot exceed 65535 bytes in total.");
            }
        }

        stream.WriteByte(0);
        WriteU16(stream, (ushort)DnsRecordType.OPT);
        WriteU16(stream, edns.UdpPayloadSize);
        ushort flags = (ushort)((edns.Flags & 0x7FFF) | (edns.DnssecOk ? DnsEdns.DnssecOkFlag : 0));
        uint ttl = ((uint)(extendedRcode & 0xFF) << 24) | ((uint)edns.Version << 16) | flags;
        WriteU32(stream, ttl);
        WriteU16(stream, (ushort)optionsLength);
        foreach (DnsEdnsOption option in edns.Options)
        {
            WriteU16(stream, option.Code);
            WriteU16(stream, (ushort)option.Data.Length);
            stream.Write(option.Data.Span);
        }
    }

    private static DnsQuestion ReadQuestion(ReadOnlySpan<byte> wire, ref int offset)
    {
        DnsName name = ReadName(wire, ref offset);
        if (offset + 4 > wire.Length)
        {
            throw new DnsFormatException("Truncated DNS question.");
        }

        var type = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(wire[offset..]);
        var @class = (DnsClass)BinaryPrimitives.ReadUInt16BigEndian(wire[(offset + 2)..]);
        offset += 4;
        return new DnsQuestion(name, type, @class);
    }

    private readonly struct RawRecord
    {
        public DnsName Name { get; init; }

        public DnsRecordType Type { get; init; }

        public DnsClass Class { get; init; }

        public uint Ttl { get; init; }

        public int RDataOffset { get; init; }

        public int RDataLength { get; init; }
    }

    private static RawRecord ReadRawRecord(ReadOnlySpan<byte> wire, ref int offset)
    {
        DnsName name = ReadName(wire, ref offset);
        if (offset + 10 > wire.Length)
        {
            throw new DnsFormatException("Truncated resource record header.");
        }

        var type = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(wire[offset..]);
        var @class = (DnsClass)BinaryPrimitives.ReadUInt16BigEndian(wire[(offset + 2)..]);
        uint ttl = BinaryPrimitives.ReadUInt32BigEndian(wire[(offset + 4)..]);
        int rdLength = BinaryPrimitives.ReadUInt16BigEndian(wire[(offset + 8)..]);
        offset += 10;
        if (offset + rdLength > wire.Length)
        {
            throw new DnsFormatException("Truncated resource record data.");
        }

        var raw = new RawRecord
        {
            Name = name,
            Type = type,
            Class = @class,
            Ttl = ttl,
            RDataOffset = offset,
            RDataLength = rdLength,
        };
        offset += rdLength;
        return raw;
    }

    private static DnsRecord ToRecord(ReadOnlySpan<byte> wire, in RawRecord raw)
    {
        if (raw.Type == DnsRecordType.OPT)
        {
            throw new DnsFormatException("OPT record is only valid in the additional section.");
        }

        byte[] rdata = NormalizeRData(wire, in raw);
        try
        {
            return new DnsRecord(raw.Name, raw.Type, raw.Class, raw.Ttl, rdata);
        }
        catch (ArgumentException ex)
        {
            throw new DnsFormatException($"Invalid resource record: {ex.Message}", ex);
        }
    }

    private static DnsEdns ReadEdns(ReadOnlySpan<byte> wire, in RawRecord raw)
    {
        if (!raw.Name.IsRoot)
        {
            throw new DnsFormatException("The OPT owner name must be the root.");
        }

        int extendedRcode = (int)((raw.Ttl >> 24) & 0xFF);
        var version = (byte)((raw.Ttl >> 16) & 0xFF);
        ushort flags = (ushort)(raw.Ttl & 0xFFFF);
        bool dnssecOk = (flags & 0x8000) != 0;
        ushort upperFlags = (ushort)(flags & 0x7FFF);
        var options = new List<DnsEdnsOption>();
        int end = raw.RDataOffset + raw.RDataLength;
        int p = raw.RDataOffset;
        while (p < end)
        {
            if (p + 4 > end)
            {
                throw new DnsFormatException("Truncated EDNS option header.");
            }

            ushort code = BinaryPrimitives.ReadUInt16BigEndian(wire[p..]);
            int length = BinaryPrimitives.ReadUInt16BigEndian(wire[(p + 2)..]);
            p += 4;
            if (p + length > end)
            {
                throw new DnsFormatException("Truncated EDNS option data.");
            }

            options.Add(new DnsEdnsOption(code, wire.Slice(p, length)));
            p += length;
        }

        return new DnsEdns((ushort)raw.Class, dnssecOk, upperFlags, version, options)
        {
            ExtendedRcode = (byte)extendedRcode,
        };
    }

    private static byte[] NormalizeRData(ReadOnlySpan<byte> wire, in RawRecord raw)
    {
        int end = raw.RDataOffset + raw.RDataLength;
        switch (raw.Type)
        {
            case DnsRecordType.NS:
            case DnsRecordType.CNAME:
            case DnsRecordType.PTR:
            case DnsRecordType.DNAME:
            {
                int p = raw.RDataOffset;
                DnsName name = ReadName(wire, ref p);
                if (p != end)
                {
                    throw new DnsFormatException("Unexpected trailing bytes after a name in RDATA.");
                }

                return name.EncodeWire();
            }

            case DnsRecordType.MX:
            {
                if (raw.RDataLength < 3)
                {
                    throw new DnsFormatException("MX RDATA is too short.");
                }

                int p = raw.RDataOffset;
                ReadOnlySpan<byte> prefix = wire.Slice(p, 2);
                p += 2;
                DnsName name = ReadName(wire, ref p);
                if (p != end)
                {
                    throw new DnsFormatException("Unexpected trailing bytes after the MX exchange name.");
                }

                byte[] nameWire = name.EncodeWire();
                var rdata = new byte[2 + nameWire.Length];
                prefix.CopyTo(rdata);
                nameWire.CopyTo(rdata.AsSpan(2));
                return rdata;
            }

            case DnsRecordType.SOA:
            {
                int p = raw.RDataOffset;
                byte[] mname = ReadName(wire, ref p).EncodeWire();
                byte[] rname = ReadName(wire, ref p).EncodeWire();
                if (p + 20 != end)
                {
                    throw new DnsFormatException("SOA RDATA must contain two names and 20 bytes of timers.");
                }

                var rdata = new byte[mname.Length + rname.Length + 20];
                mname.CopyTo(rdata, 0);
                rname.CopyTo(rdata, mname.Length);
                wire.Slice(p, 20).CopyTo(rdata.AsSpan(mname.Length + rname.Length));
                return rdata;
            }

            case DnsRecordType.SRV:
            {
                if (raw.RDataLength < 7)
                {
                    throw new DnsFormatException("SRV RDATA is too short.");
                }

                int p = raw.RDataOffset;
                ReadOnlySpan<byte> prefix = wire.Slice(p, 6);
                p += 6;
                byte[] target = ReadName(wire, ref p).EncodeWire();
                if (p != end)
                {
                    throw new DnsFormatException("Unexpected trailing bytes after the SRV target name.");
                }

                var rdata = new byte[6 + target.Length];
                prefix.CopyTo(rdata);
                target.CopyTo(rdata.AsSpan(6));
                return rdata;
            }

            default:
                return wire.Slice(raw.RDataOffset, raw.RDataLength).ToArray();
        }
    }

    private static DnsName ReadName(ReadOnlySpan<byte> wire, ref int offset)
    {
        int pos = offset;
        if (pos < 0 || pos >= wire.Length)
        {
            throw new DnsFormatException("Truncated domain name.");
        }

        int? endOffset = null;
        var labels = new List<byte[]>(4);
        int wireLength = 1;
        int jumps = 0;
        while (true)
        {
            if (pos >= wire.Length)
            {
                throw new DnsFormatException("Truncated domain name.");
            }

            byte length = wire[pos];
            if (length == 0)
            {
                endOffset ??= pos + 1;
                break;
            }

            int kind = length & 0xC0;
            if (kind == 0xC0)
            {
                if (pos + 1 >= wire.Length)
                {
                    throw new DnsFormatException("Truncated compression pointer.");
                }

                int pointer = ((length & 0x3F) << 8) | wire[pos + 1];
                if (pointer < HeaderLength || pointer >= pos)
                {
                    throw new DnsFormatException("Invalid DNS compression pointer.");
                }

                endOffset ??= pos + 2;
                if (++jumps > MaxNameJumps)
                {
                    throw new DnsFormatException("DNS compression pointer chain is too deep.");
                }

                pos = pointer;
                continue;
            }

            if (kind != 0)
            {
                throw new DnsFormatException("Unsupported DNS label type.");
            }

            if (pos + 1 + length > wire.Length)
            {
                throw new DnsFormatException("Truncated domain name label.");
            }

            wireLength += 1 + length;
            if (wireLength > DnsName.MaxWireLength)
            {
                throw new DnsFormatException("A DNS name cannot exceed 255 wire bytes.");
            }

            labels.Add(wire.Slice(pos + 1, length).ToArray());
            pos += 1 + length;
        }

        offset = endOffset!.Value;
        return DnsName.FromLabels(labels);
    }

    private static void ValidateList<T>(List<T> items, string section)
    {
        for (int i = 0; i < items.Count; i++)
        {
            if (items[i] is null)
            {
                throw new ArgumentException($"The {section} list cannot contain null entries.", nameof(items));
            }
        }
    }

    private static void WriteU16(Stream stream, ushort value)
    {
        stream.WriteByte((byte)(value >> 8));
        stream.WriteByte((byte)value);
    }

    private static void WriteU32(Stream stream, uint value)
    {
        stream.WriteByte((byte)(value >> 24));
        stream.WriteByte((byte)(value >> 16));
        stream.WriteByte((byte)(value >> 8));
        stream.WriteByte((byte)value);
    }
}
