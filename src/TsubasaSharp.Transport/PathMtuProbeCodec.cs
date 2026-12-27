using System.Buffers.Binary;

namespace TsubasaSharp.Transport;

/// <summary>One PROBEREQ entry: asks for Count probes sent with a total wire size of Size.</summary>
internal readonly record struct PathMtuProbeSpec(ushort Size, byte Count);

/// <summary>A decoded PROBEREQ inner frame body (without the field trailer).</summary>
internal sealed record PathMtuProbeRequest(uint Generation, PathMtuProbeSpec[] Specs);

/// <summary>A decoded PROBE inner frame: the generation it answers and the wire size it was sent at.</summary>
internal readonly record struct PathMtuProbeFrame(uint Generation, ushort Size);

/// <summary>
/// Builds and parses the inner plaintext bodies of PROBEREQ (0x04) and PROBE (0x05)
/// frames. Callers seal the returned bytes inside the session AEAD and prepend no
/// other framing; the optional field trailer is handled by the session field codec.
/// Generation 0 is reserved for Look notices.
/// </summary>
internal static class PathMtuProbeCodec
{
    public const byte RequestType = 0x04;
    public const byte ProbeType = 0x05;
    public const int RequestHeaderSize = 6;  // type + generation u32 + spec count u8
    public const int ProbeHeaderSize = 7;    // type + generation u32 + wire size u16
    public const int SpecSize = 3;           // wire size u16 + count u8
    public const int MaxSpecs = byte.MaxValue;

    /// <summary>Builds PROBEREQ: type 0x04 | generation u32 | n u8 | n*(size u16, count u8) | zero pad.</summary>
    public static byte[] BuildRequest(uint generation, ReadOnlySpan<PathMtuProbeSpec> specs, int padTo = 0)
    {
        if (specs.Length > MaxSpecs)
            throw new ArgumentException("PROBEREQ carries at most 255 specs", nameof(specs));
        int need = checked(RequestHeaderSize + SpecSize * specs.Length);
        int length = Math.Max(need, padTo);
        var bytes = new byte[length];
        bytes[0] = RequestType;
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(1), generation);
        bytes[5] = (byte)specs.Length;
        int off = RequestHeaderSize;
        foreach (PathMtuProbeSpec spec in specs)
        {
            BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(off), spec.Size);
            bytes[off + 2] = spec.Count;
            off += SpecSize;
        }
        return bytes;
    }

    /// <summary>Builds PROBE: type 0x05 | generation u32 | wire size u16 | zero pad to padTo bytes.</summary>
    public static byte[] BuildProbe(uint generation, ushort size, int padTo = 0)
    {
        int length = Math.Max(ProbeHeaderSize, padTo);
        var bytes = new byte[length];
        bytes[0] = ProbeType;
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(1), generation);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(5), size);
        return bytes;
    }

    /// <summary>
    /// Builds a PROBE whose plaintext is <paramref name="targetWire"/> minus
    /// <paramref name="overhead"/> bytes. Returns false when the target cannot hold
    /// the PROBE header or is outside the u16 wire-size range.
    /// </summary>
    public static bool TryBuildProbeForWire(uint generation, int targetWire, int overhead, out byte[] frame)
    {
        frame = Array.Empty<byte>();
        if (overhead < 0 || targetWire < 1 || targetWire > ushort.MaxValue) return false;
        int plain = targetWire - overhead;
        if (plain < ProbeHeaderSize) return false;
        frame = BuildProbe(generation, (ushort)targetWire, plain);
        return true;
    }

    /// <summary>Parses an unsealed PROBEREQ body; trailing padding is accepted.</summary>
    public static bool TryParseRequest(ReadOnlySpan<byte> plaintext, out PathMtuProbeRequest? request)
    {
        request = null;
        if (plaintext.Length < RequestHeaderSize) return false;
        if ((plaintext[0] & FrameTypes.TypeBits) != RequestType) return false;
        int count = plaintext[5];
        int need = RequestHeaderSize + SpecSize * count;
        if (plaintext.Length < need) return false;
        var specs = new PathMtuProbeSpec[count];
        int off = RequestHeaderSize;
        for (int i = 0; i < count; i++, off += SpecSize)
        {
            specs[i] = new PathMtuProbeSpec(
                BinaryPrimitives.ReadUInt16BigEndian(plaintext[off..]),
                plaintext[off + 2]);
        }
        request = new PathMtuProbeRequest(BinaryPrimitives.ReadUInt32BigEndian(plaintext[1..]), specs);
        return true;
    }

    /// <summary>Parses an unsealed PROBE body; trailing padding is accepted.</summary>
    public static bool TryParseProbe(ReadOnlySpan<byte> plaintext, out PathMtuProbeFrame? probe)
    {
        probe = null;
        if (plaintext.Length < ProbeHeaderSize) return false;
        if ((plaintext[0] & FrameTypes.TypeBits) != ProbeType) return false;
        probe = new PathMtuProbeFrame(
            BinaryPrimitives.ReadUInt32BigEndian(plaintext[1..]),
            BinaryPrimitives.ReadUInt16BigEndian(plaintext[5..]));
        return true;
    }
}

/// <summary>
/// SIZES link declaration (tag 0x11): the inclusive wire-size drop window the peer
/// should avoid sending to this end and the largest wire size it should send. The
/// value is a big-endian u16 change version followed by winLo u16, winHi u16 and
/// maxWire u16. A maxWire of zero keeps the previously declared maximum. The version
/// counts declaration changes, starting at one; it is not part of the shape itself.
/// </summary>
internal static class PathMtuFields
{
    public const byte ShapeTag = 0x11;
    public const int ShapePayloadSize = 6;   // winLo u16 + winHi u16 + maxWire u16
    public const int ShapeValueSize = 8;     // version u16 + six-byte payload
    public const int ShapeFieldSize = 10;    // tag + len + value

    /// <summary>Encodes the SIZES value: version u16 | winLo u16 | winHi u16 | maxWire u16, big-endian.</summary>
    public static byte[] BuildShapeValue(PathMtuWindow window, int maxWire, ushort version)
    {
        if (version == 0) throw new ArgumentOutOfRangeException(nameof(version), version, "shape declarations use a nonzero change version");
        var value = new byte[ShapeValueSize];
        BinaryPrimitives.WriteUInt16BigEndian(value, version);
        WriteShapePayload(window, maxWire, value.AsSpan(2));
        return value;
    }

    /// <summary>Appends the complete SIZES TLV (tag 0x11, length 8, value) to a field buffer.</summary>
    public static void AppendShapeField(List<byte> fields, PathMtuWindow window, int maxWire, ushort version)
    {
        ArgumentNullException.ThrowIfNull(fields);
        FieldCodec.Append(fields, ShapeTag, BuildShapeValue(window, maxWire, version));
    }

    /// <summary>
    /// Parses a SIZES field value. The version must be nonzero and at least the six
    /// payload bytes must be present; extra trailing payload bytes are ignored.
    /// </summary>
    public static bool TryParseShapeValue(ReadOnlySpan<byte> value, out PathMtuWindow window, out int maxWire, out ushort version)
    {
        window = default;
        maxWire = 0;
        version = 0;
        if (value.Length < ShapeValueSize) return false;
        ushort parsedVersion = BinaryPrimitives.ReadUInt16BigEndian(value);
        if (parsedVersion == 0) return false;
        ReadOnlySpan<byte> payload = value.Slice(2, ShapePayloadSize);
        window = new PathMtuWindow(
            BinaryPrimitives.ReadUInt16BigEndian(payload),
            BinaryPrimitives.ReadUInt16BigEndian(payload[2..]));
        maxWire = BinaryPrimitives.ReadUInt16BigEndian(payload[4..]);
        version = parsedVersion;
        return true;
    }

    /// <summary>Parses a SIZES field value when the change version is not needed.</summary>
    public static bool TryParseShapeValue(ReadOnlySpan<byte> value, out PathMtuWindow window, out int maxWire) =>
        TryParseShapeValue(value, out window, out maxWire, out _);

    /// <summary>Decodes one SIZES field item; other tags are rejected.</summary>
    public static bool TryParseShapeField(FieldItem item, out PathMtuWindow window, out int maxWire, out ushort version)
    {
        if (item.Tag != ShapeTag || item.Value is null)
        {
            window = default;
            maxWire = 0;
            version = 0;
            return false;
        }
        return TryParseShapeValue(item.Value, out window, out maxWire, out version);
    }

    /// <summary>Clamps a window bound or maximum wire size to the u16 range used on the wire.</summary>
    public static ushort ClampU16(int value) => value <= 0 ? (ushort)0 : value >= ushort.MaxValue ? ushort.MaxValue : (ushort)value;

    /// <summary>
    /// True when <paramref name="candidate"/> is newer than <paramref name="previous"/> in
    /// serial u16 order: version zero is never accepted and a change counter that wrapped
    /// past 65535 still wins over the old value.
    /// </summary>
    public static bool IsNewerVersion(ushort candidate, ushort previous) =>
        candidate != 0 && unchecked((short)(candidate - previous)) > 0;

    private static void WriteShapePayload(PathMtuWindow window, int maxWire, Span<byte> payload)
    {
        BinaryPrimitives.WriteUInt16BigEndian(payload, ClampU16(window.Lo));
        BinaryPrimitives.WriteUInt16BigEndian(payload[2..], ClampU16(window.Hi));
        BinaryPrimitives.WriteUInt16BigEndian(payload[4..], ClampU16(maxWire));
    }
}
