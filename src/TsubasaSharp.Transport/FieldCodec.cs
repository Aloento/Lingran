using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Transport;

internal static class FieldTags
{
    public const byte Report = 0x01;
    public const byte Seen = 0x02;
    public const byte WantHops = 0x03;
    public const byte Hops = 0x04;
    public const byte Fec = 0x10;
    public const byte Carry = 0x12;
    public const byte Addrs4 = 0x14;
    public const byte Addrs6 = 0x15;
    public const byte Every = 0x17;
}

internal readonly record struct FieldItem(byte Tag, byte[] Value);
internal readonly record struct FieldReport(byte Path, ulong Counter, ulong Packets, ulong Bytes, ulong ReceivedAtMicros, uint HoldMicros,
    bool HasCame = false, ulong Came = 0, ulong CameOlder = 0);

/// <summary>
/// Session fields of generation 310: type, one-byte length, value, appended behind
/// a frame with the fields flag and a trailing u16 length. Versioned declarations
/// (tags 0x10 and above) carry a leading big-endian u16 version; a receiver names
/// every accepted (tag, version) in FieldSeen so the sender knows it arrived.
/// </summary>
internal static class FieldCodec
{
    public const ushort DeclarationVersion = 1;
    public const byte FecFlagHarq = 0x01;
    public const byte FecFlagRest = 0x02;
    public const byte FecFlagKeep = 0x04;
    public const byte FecFlagWide = 0x08;
    public const int ReportLength = 37;
    /// <summary>Report with the two big-endian came bitmaps appended (128 packets), for CapAlong (bit 17) or CapProbed (bit 21).</summary>
    public const int ReportCameLength = 53;

    public static void Append(List<byte> buffer, byte tag, ReadOnlySpan<byte> value)
    {
        if (value.Length > 255) throw new ArgumentException("field value too long", nameof(value));
        buffer.Add(tag);
        buffer.Add((byte)value.Length);
        for (int i = 0; i < value.Length; i++) buffer.Add(value[i]);
    }

    public static bool TryReadAll(ReadOnlySpan<byte> data, List<FieldItem> target)
    {
        while (data.Length > 0)
        {
            if (data.Length < 2) return false;
            int length = data[1];
            if (2 + length > data.Length) return false;
            target.Add(new FieldItem(data[0], data.Slice(2, length).ToArray()));
            data = data[(2 + length)..];
        }
        return true;
    }

    public static bool TryGetVersioned(ReadOnlySpan<byte> value, out ushort version, out ReadOnlySpan<byte> payload)
    {
        if (value.Length < 2)
        {
            version = 0;
            payload = default;
            return false;
        }
        version = BinaryPrimitives.ReadUInt16BigEndian(value);
        payload = value[2..];
        return true;
    }

    public static byte[] BuildSeen(IReadOnlyCollection<(byte Tag, ushort Version)> seen)
    {
        var value = new byte[seen.Count * 3];
        int p = 0;
        foreach (var (tag, version) in seen)
        {
            value[p] = tag;
            BinaryPrimitives.WriteUInt16BigEndian(value.AsSpan(p + 1), version);
            p += 3;
        }
        return value;
    }

    public static bool TryParseSeen(ReadOnlySpan<byte> value, List<(byte Tag, ushort Version)> target)
    {
        if (value.Length % 3 != 0) return false;
        for (int p = 0; p < value.Length; p += 3)
            target.Add((value[p], BinaryPrimitives.ReadUInt16BigEndian(value[(p + 1)..])));
        return true;
    }

    /// <summary>Address declaration payload after the version: repeated address bytes followed by the prefix length byte.</summary>
    public static byte[] BuildAddressPayload(IEnumerable<InnerPrefix> prefixes, AddressFamily family)
    {
        int size = family == AddressFamily.InterNetwork ? 4 : 16;
        var body = new List<byte>();
        Span<byte> addr = stackalloc byte[16];
        foreach (InnerPrefix prefix in prefixes)
        {
            addr.Clear();
            if (prefix.Address.AddressFamily != family || prefix.Bits != size * 8) continue;
            if (!prefix.Address.TryWriteBytes(addr, out int written) || written != size) continue;
            for (int i = 0; i < size; i++) body.Add(addr[i]);
            body.Add((byte)prefix.Bits);
        }
        return body.ToArray();
    }

    /// <summary>Parses a versioned address field. Host routes only: any other prefix length is ignored.</summary>
    public static bool TryParseAddresses(ReadOnlySpan<byte> value, AddressFamily family, List<InnerPrefix> target)
    {
        if (!TryGetVersioned(value, out ushort version, out ReadOnlySpan<byte> body) || version != DeclarationVersion) return false;
        int size = family == AddressFamily.InterNetwork ? 4 : 16;
        int stride = size + 1;
        if (body.Length % stride != 0) return false;
        for (int p = 0; p < body.Length; p += stride)
        {
            int bits = body[p + size];
            if (bits != size * 8) continue;
            try
            {
                target.Add(new InnerPrefix(new IPAddress(body.Slice(p, size)), bits));
            }
            catch (ArgumentException)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>FEC declaration: version 1, redundancy, no loss yet, HARQ flag.</summary>
    public static byte[] BuildFecValue(int redundancy, bool harq)
    {
        return BuildFecValue(redundancy, 0, (byte)(harq ? FecFlagHarq : 0), DeclarationVersion);
    }

    /// <summary>Versioned FEC declaration: redundancy, observed loss in ppm (stored as Q16) and FEC config flags.</summary>
    public static byte[] BuildFecValue(int redundancy, int lossPpm, byte flags, ushort version = DeclarationVersion)
    {
        var value = new byte[7];
        BinaryPrimitives.WriteUInt16BigEndian(value, version);
        BinaryPrimitives.WriteUInt16BigEndian(value.AsSpan(2), (ushort)Math.Clamp(redundancy, 0, ushort.MaxValue));
        BinaryPrimitives.WriteUInt16BigEndian(value.AsSpan(4), LossPpmToQ16(lossPpm));
        value[6] = flags;
        return value;
    }

    public static ushort LossPpmToQ16(int ppm)
    {
        if (ppm <= 0) return 0;
        if (ppm >= 1_000_000) return 0xFFFF;
        return (ushort)(((long)ppm * 0xFFFF + 500_000) / 1_000_000);
    }

    public static int Q16ToLossPpm(ushort value) => (int)(((long)value * 1_000_000 + 0x7FFF) / 0xFFFF);

    public static bool TryParseFec(ReadOnlySpan<byte> value, out int redundancy, out int lossPpm, out byte flags)
    {
        redundancy = 0;
        lossPpm = 0;
        flags = 0;
        if (!TryGetVersioned(value, out ushort version, out ReadOnlySpan<byte> body) || version == 0) return false;
        if (body.Length < 5) return false;
        redundancy = BinaryPrimitives.ReadUInt16BigEndian(body);
        lossPpm = Q16ToLossPpm(BinaryPrimitives.ReadUInt16BigEndian(body[2..]));
        flags = body[4];
        return true;
    }

    /// <summary>Latest FieldReport value: path, highest received counter, packet and byte counts, receive clock (us), hold (us).</summary>
    public static byte[] BuildReport(byte path, ulong counter, ulong packets, ulong bytes, ulong receivedAtMicroseconds, uint holdMicroseconds)
    {
        var value = new byte[ReportLength];
        value[0] = path;
        BinaryPrimitives.WriteUInt64BigEndian(value.AsSpan(1), counter);
        BinaryPrimitives.WriteUInt64BigEndian(value.AsSpan(9), packets);
        BinaryPrimitives.WriteUInt64BigEndian(value.AsSpan(17), bytes);
        BinaryPrimitives.WriteUInt64BigEndian(value.AsSpan(25), receivedAtMicroseconds);
        BinaryPrimitives.WriteUInt32BigEndian(value.AsSpan(33), holdMicroseconds);
        return value;
    }

    /// <summary>CapAlong report with the latest 128 received packet counters, newest in the low bit of <paramref name="came"/>.</summary>
    public static byte[] BuildReportWithCame(byte path, ulong counter, ulong packets, ulong bytes, ulong receivedAtMicroseconds, uint holdMicroseconds,
        ulong came, ulong cameOlder)
    {
        var value = new byte[ReportCameLength];
        BuildReport(path, counter, packets, bytes, receivedAtMicroseconds, holdMicroseconds).CopyTo(value, 0);
        BinaryPrimitives.WriteUInt64BigEndian(value.AsSpan(ReportLength), came);
        BinaryPrimitives.WriteUInt64BigEndian(value.AsSpan(ReportLength + 8), cameOlder);
        return value;
    }

    public static bool TryParseReport(ReadOnlySpan<byte> value, out FieldReport report, bool cameAllowed = true)
    {
        report = default;
        if ((value.Length != ReportLength && value.Length != ReportCameLength) || value[0] >= PacketLayer.MaxPaths) return false;
        if (value.Length == ReportCameLength && !cameAllowed) return false;
        report = new FieldReport(value[0], BinaryPrimitives.ReadUInt64BigEndian(value[1..]),
            BinaryPrimitives.ReadUInt64BigEndian(value[9..]), BinaryPrimitives.ReadUInt64BigEndian(value[17..]),
            BinaryPrimitives.ReadUInt64BigEndian(value[25..]), BinaryPrimitives.ReadUInt32BigEndian(value[33..]),
            value.Length == ReportCameLength,
            value.Length == ReportCameLength ? BinaryPrimitives.ReadUInt64BigEndian(value[37..]) : 0,
            value.Length == ReportCameLength ? BinaryPrimitives.ReadUInt64BigEndian(value[45..]) : 0);
        return true;
    }

    /// <summary>Latest FieldEvery declaration: version 1 followed by the wanted report interval in microseconds.</summary>
    public static byte[] BuildEvery(uint microseconds)
    {
        var value = new byte[6];
        BinaryPrimitives.WriteUInt16BigEndian(value, DeclarationVersion);
        BinaryPrimitives.WriteUInt32BigEndian(value.AsSpan(2), microseconds);
        return value;
    }

    public static bool TryParseEvery(ReadOnlySpan<byte> value, out uint microseconds)
    {
        microseconds = 0;
        if (value.Length != 6 || !TryGetVersioned(value, out ushort version, out ReadOnlySpan<byte> payload) || version != DeclarationVersion) return false;
        microseconds = BinaryPrimitives.ReadUInt32BigEndian(payload);
        return true;
    }
}
