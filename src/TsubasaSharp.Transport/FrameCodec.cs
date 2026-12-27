using System.Buffers.Binary;

namespace TsubasaSharp.Transport;

internal static class FrameTypes
{
    public const byte None = 0x00;
    public const byte Data = 0x01;
    public const byte Frag = 0x02;
    public const byte Keepalive = 0x03;
    public const byte FecData = 0x07;
    public const byte FecRepair = 0x08;
    public const byte Nack = 0x0D;
    public const byte Kem = 0x0E;
    /// <summary>Latest upstream outer STREAM frame: type | length u16 | token u32 | stream-layer packet.</summary>
    public const byte Stream = 0x0F;
    /// <summary>Section 10 MAP frame: the mesh exchange messages; ignored unless CapMesh was negotiated.</summary>
    public const byte Map = 0x11;
    /// <summary>Section 10 VIA frame: an opaque datagram for another node, ignored unless CapMesh was negotiated.</summary>
    public const byte Via = 0x12;
    /// <summary>Cap312 short STREAM frame: type | token low byte | stream-layer packet.</summary>
    public const byte ShortStream = 0x13;
    public const byte ShortData = 0x14;
    public const byte ShortFecData = 0x15;
    public const byte ShortFecRepair = 0x16;
    /// <summary>CapAlong source: a numbered DATA or FRAG frame, with symbols shared across packets.</summary>
    public const byte Source = 0x17;
    /// <summary>CapAlong repair: a combination of the symbols of a window ending at last.</summary>
    public const byte Repair = 0x18;

    public const byte FlagFields = 0x80;
    public const byte FlagWant = 0x40;
    public const byte TypeBits = 0x3F;

    public const int DataHeaderSize = 7;
    public const int ShortDataHeaderSize = 4;
    public const int FragHeaderSize = 13;
    public const int FecDataHeaderSize = 7;
    public const int ShortFecDataHeaderSize = 4;
    public const int FecRepairHeaderSize = 13;
    public const int ShortFecRepairHeaderSize = 5;
    public const int SourceHeaderSize = 4;
    public const int RepairHeaderSize = 5;
    public const int KemHeaderSize = 9;
    public const int NackHeaderSize = 2;
    public const int NackEntrySize = 7;
    public const int StreamHeaderSize = 7;
    public const int ShortStreamHeaderSize = 2;
}

internal enum FrameKind
{
    Unknown,
    None,
    Data,
    Frag,
    Keepalive,
    FecData,
    FecRepair,
    Source,
    Repair,
    Nack,
    Kem,
    Stream,
}

internal readonly record struct NackEntry(uint Generation, ushort Have, byte Try);

/// <summary>CapAlong NACK: request id, last SOURCE number's low 16 bits, span back and missing count.</summary>
internal readonly record struct AlongNackEntry(ushort Generation, ushort End, ushort Have, byte Try);

internal sealed class ParsedFrame
{
    public FrameKind Kind;
    public byte RawType;
    public bool IsShort;
    public bool WantsReport;
    public uint Seq;
    public ushort MessageId;
    public uint Offset;
    public uint Total;
    public byte[] Data = [];
    public uint StreamToken;
    public uint FecGeneration;
    public int FecIndex;
    public ushort FecK;
    public ushort FecE;
    public uint FecSeed;
    public byte[] Coded = [];
    public uint SourceNumber;
    public ushort RepairLast;
    public ushort RepairHow;
    public byte KemKind;
    public byte KemN;
    public byte KemIdx;
    public uint KemSeed;
    public byte[] KemData = [];
    public NackEntry[] Nacks = [];
    /// <summary>KEEPALIVE body 2|anew: this peer is letting the session go (PROTOCOL.md 5.6).</summary>
    public bool SessionOver;
    /// <summary>With SessionOver, true when the server begins anew and the client should ask the same server again.</summary>
    public bool PeerBeginsAnew;
    public AlongNackEntry[] AlongNacks = [];
}

/// <summary>
/// Latest frame codec: long frames, the Cap312 short DATA/FECDATA/FECREPAIR forms, the shared
/// fields trailer and short-frame number reconstruction. Short numbers for DATA use the local
/// next send sequence as anchor; FEC numbers use the newest known generation.
/// </summary>
internal static class FrameCodec
{
    public static bool TrySplitPlaintext(ReadOnlySpan<byte> plaintext, out ReadOnlySpan<byte> body, out ReadOnlySpan<byte> fields)
    {
        body = default;
        fields = default;
        if (plaintext.Length == 0) return false;
        byte first = plaintext[0];
        if ((first & FrameTypes.FlagFields) != 0)
        {
            if (plaintext.Length < 3) return false;
            int fieldLength = BinaryPrimitives.ReadUInt16BigEndian(plaintext[^2..]);
            if (fieldLength > plaintext.Length - 3) return false;
            int bodyLength = plaintext.Length - 2 - fieldLength;
            if (bodyLength == 0) return false;
            body = plaintext[..bodyLength];
            fields = plaintext.Slice(bodyLength, fieldLength);
            return true;
        }
        body = plaintext;
        fields = default;
        return true;
    }

    public static byte[] JoinFields(byte[] frame, ReadOnlySpan<byte> fields, bool wantsReport = false)
    {
        if (frame.Length == 0) throw new ArgumentException("a frame needs its type byte", nameof(frame));
        byte flags = (byte)(wantsReport ? FrameTypes.FlagWant : 0);
        if (fields.Length == 0)
        {
            frame[0] = (byte)((frame[0] & FrameTypes.TypeBits) | flags);
            return frame;
        }
        if (fields.Length > ushort.MaxValue) throw new ArgumentException("fields trailer too long", nameof(fields));
        var result = new byte[frame.Length + fields.Length + 2];
        frame.CopyTo(result, 0);
        fields.CopyTo(result.AsSpan(frame.Length));
        BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(frame.Length + fields.Length), (ushort)fields.Length);
        result[0] = (byte)((result[0] & FrameTypes.TypeBits) | flags | FrameTypes.FlagFields);
        return result;
    }

    public static byte[] BuildData(uint seq, ReadOnlySpan<byte> data, bool shortForm, int padTo = 0)
    {
        if (data.Length > ushort.MaxValue) throw new ArgumentException("DATA payload too large", nameof(data));
        if (padTo < 0 || padTo > PathMtuWire.MaxUdpPayload) throw new ArgumentOutOfRangeException(nameof(padTo));
        int length = shortForm ? FrameTypes.ShortDataHeaderSize + data.Length : Math.Max(FrameTypes.DataHeaderSize + data.Length, padTo);
        byte[] frame = new byte[length];
        WriteData(frame, seq, data, shortForm, padTo);
        return frame;
    }

    /// <summary>Writes a DATA frame into a caller-provided buffer and returns its length.</summary>
    public static int WriteData(Span<byte> destination, uint seq, ReadOnlySpan<byte> data, bool shortForm, int padTo = 0)
    {
        if (data.Length > ushort.MaxValue) throw new ArgumentException("DATA payload too large", nameof(data));
        if (padTo < 0 || padTo > PathMtuWire.MaxUdpPayload) throw new ArgumentOutOfRangeException(nameof(padTo));
        if (shortForm)
        {
            int length = FrameTypes.ShortDataHeaderSize + data.Length;
            if (destination.Length < length) throw new ArgumentException("destination is too small for a DATA frame", nameof(destination));
            destination[0] = FrameTypes.ShortData;
            destination[1] = (byte)(seq >> 16);
            destination[2] = (byte)(seq >> 8);
            destination[3] = (byte)seq;
            data.CopyTo(destination.Slice(FrameTypes.ShortDataHeaderSize, data.Length));
            return length;
        }
        {
            int length = Math.Max(FrameTypes.DataHeaderSize + data.Length, padTo);
            if (destination.Length < length) throw new ArgumentException("destination is too small for a DATA frame", nameof(destination));
            destination[0] = FrameTypes.Data;
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(1), (ushort)data.Length);
            BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(3), seq);
            data.CopyTo(destination.Slice(FrameTypes.DataHeaderSize, data.Length));
            int written = FrameTypes.DataHeaderSize + data.Length;
            if (length > written) destination.Slice(written, length - written).Clear();
            return length;
        }
    }

    public static byte[] BuildFrag(ushort messageId, uint seq, int offset, int total, ReadOnlySpan<byte> data, int padTo = 0)
    {
        if (total < 0 || total > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(total));
        if ((long)offset + data.Length > total) throw new ArgumentException("fragment exceeds its message total", nameof(data));
        if (data.Length > ushort.MaxValue) throw new ArgumentException("fragment payload too large", nameof(data));
        if (padTo < 0 || padTo > PathMtuWire.MaxUdpPayload) throw new ArgumentOutOfRangeException(nameof(padTo));
        int length = Math.Max(FrameTypes.FragHeaderSize + data.Length, padTo);
        var frame = new byte[length];
        frame[0] = FrameTypes.Frag;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(1), messageId);
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(3), seq);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(7), (ushort)offset);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(9), (ushort)total);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(11), (ushort)data.Length);
        data.CopyTo(frame.AsSpan(FrameTypes.FragHeaderSize));
        return frame;
    }

    public static byte[] BuildFecData(uint generation, int index, ReadOnlySpan<byte> inner, bool shortForm)
    {
        if (shortForm && (index < 0 || index > 255)) throw new ArgumentOutOfRangeException(nameof(index));
        byte[] frame = new byte[(shortForm ? FrameTypes.ShortFecDataHeaderSize : FrameTypes.FecDataHeaderSize) + inner.Length];
        WriteFecData(frame, generation, index, inner, shortForm);
        return frame;
    }

    /// <summary>Writes a FEC data frame into a caller-provided buffer and returns its length.</summary>
    public static int WriteFecData(Span<byte> destination, uint generation, int index, ReadOnlySpan<byte> inner, bool shortForm)
    {
        if (shortForm)
        {
            if (index < 0 || index > 255) throw new ArgumentOutOfRangeException(nameof(index));
            int length = FrameTypes.ShortFecDataHeaderSize + inner.Length;
            if (destination.Length < length) throw new ArgumentException("destination is too small for a FEC data frame", nameof(destination));
            destination[0] = FrameTypes.ShortFecData;
            destination[1] = (byte)(generation >> 8);
            destination[2] = (byte)generation;
            destination[3] = (byte)index;
            inner.CopyTo(destination.Slice(FrameTypes.ShortFecDataHeaderSize, inner.Length));
            return length;
        }
        {
            int length = FrameTypes.FecDataHeaderSize + inner.Length;
            if (destination.Length < length) throw new ArgumentException("destination is too small for a FEC data frame", nameof(destination));
            destination[0] = FrameTypes.FecData;
            BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(1), generation);
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(5), (ushort)index);
            inner.CopyTo(destination.Slice(FrameTypes.FecDataHeaderSize, inner.Length));
            return length;
        }
    }

    public static byte[] BuildFecRepair(uint generation, ushort k, int repairIndex, uint seed, ReadOnlySpan<byte> coded, bool shortForm, int padTo = 0)
    {
        if (padTo < 0 || padTo > PathMtuWire.MaxUdpPayload) throw new ArgumentOutOfRangeException(nameof(padTo));
        if (shortForm && (repairIndex < 0 || repairIndex > 255)) throw new ArgumentOutOfRangeException(nameof(repairIndex));
        int length = shortForm ? FrameTypes.ShortFecRepairHeaderSize + coded.Length : Math.Max(FrameTypes.FecRepairHeaderSize + coded.Length, padTo);
        byte[] frame = new byte[length];
        WriteFecRepair(frame, generation, k, repairIndex, seed, coded, shortForm, padTo);
        return frame;
    }

    /// <summary>Writes a FEC repair frame into a caller-provided buffer and returns its length.</summary>
    public static int WriteFecRepair(Span<byte> destination, uint generation, ushort k, int repairIndex, uint seed, ReadOnlySpan<byte> coded, bool shortForm, int padTo = 0)
    {
        if (padTo < 0 || padTo > PathMtuWire.MaxUdpPayload) throw new ArgumentOutOfRangeException(nameof(padTo));
        if (shortForm)
        {
            if (repairIndex < 0 || repairIndex > 255) throw new ArgumentOutOfRangeException(nameof(repairIndex));
            int length = FrameTypes.ShortFecRepairHeaderSize + coded.Length;
            if (destination.Length < length) throw new ArgumentException("destination is too small for a FEC repair frame", nameof(destination));
            destination[0] = FrameTypes.ShortFecRepair;
            destination[1] = (byte)(generation >> 8);
            destination[2] = (byte)generation;
            destination[3] = (byte)(k - 1);
            destination[4] = (byte)repairIndex;
            coded.CopyTo(destination.Slice(FrameTypes.ShortFecRepairHeaderSize, coded.Length));
            return length;
        }
        {
            int length = Math.Max(FrameTypes.FecRepairHeaderSize + coded.Length, padTo);
            if (destination.Length < length) throw new ArgumentException("destination is too small for a FEC repair frame", nameof(destination));
            destination[0] = FrameTypes.FecRepair;
            BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(1), generation);
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(5), k);
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(7), (ushort)coded.Length);
            BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(9), seed);
            coded.CopyTo(destination.Slice(FrameTypes.FecRepairHeaderSize, coded.Length));
            int written = FrameTypes.FecRepairHeaderSize + coded.Length;
            if (length > written) destination.Slice(written, length - written).Clear();
            return length;
        }
    }

    public static byte[] BuildNack(ReadOnlySpan<NackEntry> entries)
    {
        if (entries.Length > 255) throw new ArgumentException("at most 255 NACK entries per frame", nameof(entries));
        var frame = new byte[FrameTypes.NackHeaderSize + FrameTypes.NackEntrySize * entries.Length];
        frame[0] = FrameTypes.Nack;
        frame[1] = (byte)entries.Length;
        int p = FrameTypes.NackHeaderSize;
        foreach (NackEntry e in entries)
        {
            BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(p), e.Generation);
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(p + 4), e.Have);
            frame[p + 6] = e.Try;
            p += FrameTypes.NackEntrySize;
        }
        return frame;
    }

    public static byte[] BuildAlongNack(ReadOnlySpan<AlongNackEntry> entries)
    {
        if (entries.Length > 255) throw new ArgumentException("at most 255 NACK entries per frame", nameof(entries));
        var frame = new byte[FrameTypes.NackHeaderSize + FrameTypes.NackEntrySize * entries.Length];
        frame[0] = FrameTypes.Nack;
        frame[1] = (byte)entries.Length;
        int p = FrameTypes.NackHeaderSize;
        foreach (AlongNackEntry e in entries)
        {
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(p), e.Generation);
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(p + 2), e.End);
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(p + 4), e.Have);
            frame[p + 6] = e.Try;
            p += FrameTypes.NackEntrySize;
        }
        return frame;
    }

    public static byte[] BuildSource(uint number, ReadOnlySpan<byte> inner)
    {
        if (number > 0xFFFFFFu) throw new ArgumentOutOfRangeException(nameof(number));
        var frame = new byte[FrameTypes.SourceHeaderSize + inner.Length];
        frame[0] = FrameTypes.Source;
        frame[1] = (byte)(number >> 16);
        frame[2] = (byte)(number >> 8);
        frame[3] = (byte)number;
        inner.CopyTo(frame.AsSpan(FrameTypes.SourceHeaderSize));
        return frame;
    }

    public static byte[] BuildRepair(ushort last, ushort how, ReadOnlySpan<byte> coded, int padTo = 0)
    {
        if (padTo < 0 || padTo > PathMtuWire.MaxUdpPayload) throw new ArgumentOutOfRangeException(nameof(padTo));
        int length = Math.Max(FrameTypes.RepairHeaderSize + coded.Length, padTo);
        var frame = new byte[length];
        frame[0] = FrameTypes.Repair;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(1), last);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(3), how);
        coded.CopyTo(frame.AsSpan(FrameTypes.RepairHeaderSize));
        return frame;
    }

    public static byte[] BuildKeepalive() => new[] { FrameTypes.Keepalive };

    /// <summary>KEEPALIVE body 2|anew, saying the session is over; anew=1 asks the client for the same server again (5.6).</summary>
    public static byte[] BuildKeepaliveSessionOver(bool anew = false) => new[]
    {
        FrameTypes.Keepalive, (byte)2, (byte)(anew ? 1 : 0),
    };

    public static byte[] BuildNone() => new[] { FrameTypes.None };

    /// <summary>Builds an outer latest STREAM frame carrying one opaque upstream stream-layer packet.</summary>
    public static byte[] BuildStream(uint token, ReadOnlySpan<byte> packet, bool shortForm)
    {
        if (token == 0) throw new ArgumentOutOfRangeException(nameof(token), "STREAM tokens are non-zero");
        if (shortForm)
        {
            var frame = new byte[FrameTypes.ShortStreamHeaderSize + packet.Length];
            frame[0] = FrameTypes.ShortStream;
            frame[1] = (byte)token;
            packet.CopyTo(frame.AsSpan(FrameTypes.ShortStreamHeaderSize));
            return frame;
        }
        if (packet.Length > ushort.MaxValue) throw new ArgumentException("STREAM packet is too large for a long frame", nameof(packet));
        var longFrame = new byte[FrameTypes.StreamHeaderSize + packet.Length];
        longFrame[0] = FrameTypes.Stream;
        BinaryPrimitives.WriteUInt16BigEndian(longFrame.AsSpan(1), (ushort)packet.Length);
        BinaryPrimitives.WriteUInt32BigEndian(longFrame.AsSpan(3), token);
        packet.CopyTo(longFrame.AsSpan(FrameTypes.StreamHeaderSize));
        return longFrame;
    }

    public static byte[] BuildPaddedKem(byte kind, byte n, byte idx, uint seed, ReadOnlySpan<byte> data, int padTo)
    {
        if (data.Length > 255) throw new ArgumentException("KEM data too long");
        int length = Math.Max(padTo, FrameTypes.KemHeaderSize + data.Length);
        var frame = new byte[length];
        frame[0] = FrameTypes.Kem;
        frame[1] = kind;
        frame[2] = n;
        frame[3] = idx;
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(4), seed);
        frame[8] = (byte)data.Length;
        data.CopyTo(frame.AsSpan(FrameTypes.KemHeaderSize));
        return frame;
    }

    /// <summary>Parses one frame body (fields already removed). Unknown types become FrameKind.Unknown.</summary>
    public static bool TryParse(ReadOnlySpan<byte> body, bool wantsReport, bool shortAllowed, uint dataAnchor, uint fecAnchor, out ParsedFrame? frame, bool alongAllowed = false)
    {
        frame = null;
        if (body.Length == 0) return false;
        byte type = (byte)(body[0] & FrameTypes.TypeBits);
        var result = new ParsedFrame { RawType = type, WantsReport = wantsReport };
        switch (type)
        {
            case FrameTypes.None:
                result.Kind = FrameKind.None;
                break;
            case FrameTypes.Keepalive:
                result.Kind = FrameKind.Keepalive;
                // 5.6: empty, zeros, or 2 u8|anew u8 are the only forms outside the 5.8 proof.
                // An end that does not know the new body treats the frame as an ordinary keepalive;
                // callers gate SessionOver on CapWaits having been negotiated.
                if (body.Length >= 2 && body[1] == 2)
                {
                    if (body.Length < 3) return false;
                    result.SessionOver = true;
                    result.PeerBeginsAnew = body[2] != 0;
                }
                break;
            case FrameTypes.Data:
            {
                if (body.Length < FrameTypes.DataHeaderSize) return false;
                int length = BinaryPrimitives.ReadUInt16BigEndian(body[1..]);
                if (FrameTypes.DataHeaderSize + length > body.Length) return false;
                result.Kind = FrameKind.Data;
                result.Seq = BinaryPrimitives.ReadUInt32BigEndian(body[3..]);
                result.Data = body.Slice(FrameTypes.DataHeaderSize, length).ToArray();
                break;
            }
            case FrameTypes.Frag:
            {
                if (body.Length < FrameTypes.FragHeaderSize) return false;
                int length = BinaryPrimitives.ReadUInt16BigEndian(body[11..]);
                int total = BinaryPrimitives.ReadUInt16BigEndian(body[9..]);
                int offset = BinaryPrimitives.ReadUInt16BigEndian(body[7..]);
                if (FrameTypes.FragHeaderSize + length > body.Length || offset + length > total) return false;
                result.Kind = FrameKind.Frag;
                result.MessageId = BinaryPrimitives.ReadUInt16BigEndian(body[1..]);
                result.Seq = BinaryPrimitives.ReadUInt32BigEndian(body[3..]);
                result.Offset = (uint)offset;
                result.Total = (uint)total;
                result.Data = body.Slice(FrameTypes.FragHeaderSize, length).ToArray();
                break;
            }
            case FrameTypes.FecData:
            {
                if (body.Length < FrameTypes.FecDataHeaderSize) return false;
                result.Kind = FrameKind.FecData;
                result.FecGeneration = BinaryPrimitives.ReadUInt32BigEndian(body[1..]);
                result.FecIndex = BinaryPrimitives.ReadUInt16BigEndian(body[5..]);
                result.Data = body[FrameTypes.FecDataHeaderSize..].ToArray();
                break;
            }
            case FrameTypes.FecRepair:
            {
                if (body.Length < FrameTypes.FecRepairHeaderSize) return false;
                int e = BinaryPrimitives.ReadUInt16BigEndian(body[7..]);
                if (e == 0 || FrameTypes.FecRepairHeaderSize + e > body.Length) return false;
                result.Kind = FrameKind.FecRepair;
                result.FecGeneration = BinaryPrimitives.ReadUInt32BigEndian(body[1..]);
                result.FecK = BinaryPrimitives.ReadUInt16BigEndian(body[5..]);
                result.FecE = (ushort)e;
                result.FecSeed = BinaryPrimitives.ReadUInt32BigEndian(body[9..]);
                result.Coded = body.Slice(FrameTypes.FecRepairHeaderSize, e).ToArray();
                break;
            }
            case FrameTypes.Source:
            {
                if (!alongAllowed) { result.Kind = FrameKind.Unknown; break; }
                if (body.Length < FrameTypes.SourceHeaderSize) return false;
                result.Kind = FrameKind.Source;
                result.SourceNumber = ((uint)body[1] << 16) | ((uint)body[2] << 8) | body[3];
                result.Data = body[FrameTypes.SourceHeaderSize..].ToArray();
                break;
            }
            case FrameTypes.Repair:
            {
                if (!alongAllowed) { result.Kind = FrameKind.Unknown; break; }
                if (body.Length < FrameTypes.RepairHeaderSize) return false;
                result.Kind = FrameKind.Repair;
                result.RepairLast = BinaryPrimitives.ReadUInt16BigEndian(body[1..]);
                result.RepairHow = BinaryPrimitives.ReadUInt16BigEndian(body[3..]);
                result.Coded = body[FrameTypes.RepairHeaderSize..].ToArray();
                break;
            }
            case FrameTypes.Kem:
            {
                if (body.Length < FrameTypes.KemHeaderSize) return false;
                int length = body[8];
                if (FrameTypes.KemHeaderSize + length > body.Length) return false;
                result.Kind = FrameKind.Kem;
                result.KemKind = body[1];
                result.KemN = body[2];
                result.KemIdx = body[3];
                result.KemSeed = BinaryPrimitives.ReadUInt32BigEndian(body[4..]);
                result.KemData = body.Slice(FrameTypes.KemHeaderSize, length).ToArray();
                break;
            }
            case FrameTypes.Nack:
            {
                if (body.Length < FrameTypes.NackHeaderSize) return false;
                int count = body[1];
                if (FrameTypes.NackHeaderSize + count * FrameTypes.NackEntrySize > body.Length) return false;
                if (alongAllowed)
                {
                    result.Kind = FrameKind.Nack;
                    var along = new AlongNackEntry[count];
                    int at = FrameTypes.NackHeaderSize;
                    for (int i = 0; i < count; i++)
                    {
                        along[i] = new AlongNackEntry(BinaryPrimitives.ReadUInt16BigEndian(body[at..]),
                            BinaryPrimitives.ReadUInt16BigEndian(body[(at + 2)..]),
                            BinaryPrimitives.ReadUInt16BigEndian(body[(at + 4)..]), body[at + 6]);
                        at += FrameTypes.NackEntrySize;
                    }
                    result.AlongNacks = along;
                    break;
                }
                var entries = new NackEntry[count];
                int p = FrameTypes.NackHeaderSize;
                for (int i = 0; i < count; i++)
                {
                    entries[i] = new NackEntry(BinaryPrimitives.ReadUInt32BigEndian(body[p..]), BinaryPrimitives.ReadUInt16BigEndian(body[(p + 4)..]), body[p + 6]);
                    p += FrameTypes.NackEntrySize;
                }
                result.Kind = FrameKind.Nack;
                result.Nacks = entries;
                break;
            }
            case FrameTypes.Stream:
            {
                // Upstream frame.Parse accepts trailing padding after the declared STREAM body.
                if (body.Length < FrameTypes.StreamHeaderSize) return false;
                int length = BinaryPrimitives.ReadUInt16BigEndian(body[1..]);
                if (FrameTypes.StreamHeaderSize + length > body.Length) return false;
                result.Kind = FrameKind.Stream;
                result.StreamToken = BinaryPrimitives.ReadUInt32BigEndian(body[3..]);
                result.Data = body.Slice(FrameTypes.StreamHeaderSize, length).ToArray();
                break;
            }
            case FrameTypes.ShortStream:
            {
                // Token low byte is resolved against the last eight tokens this end said.
                if (!shortAllowed) { result.Kind = FrameKind.Unknown; break; }
                if (body.Length < FrameTypes.ShortStreamHeaderSize) return false;
                result.Kind = FrameKind.Stream;
                result.IsShort = true;
                result.StreamToken = body[1];
                result.Data = body[FrameTypes.ShortStreamHeaderSize..].ToArray();
                break;
            }
            case FrameTypes.ShortData:
            {
                if (!shortAllowed) { result.Kind = FrameKind.Unknown; break; }
                if (body.Length < FrameTypes.ShortDataHeaderSize) return false;
                uint low24 = ((uint)body[1] << 16) | ((uint)body[2] << 8) | body[3];
                result.Kind = FrameKind.Data;
                result.IsShort = true;
                result.Seq = PacketLayer.ReconstructLowBits(dataAnchor, low24, 24);
                result.Data = body[FrameTypes.ShortDataHeaderSize..].ToArray();
                break;
            }
            case FrameTypes.ShortFecData:
            {
                if (!shortAllowed) { result.Kind = FrameKind.Unknown; break; }
                if (body.Length < FrameTypes.ShortFecDataHeaderSize) return false;
                uint low16 = ((uint)body[1] << 8) | body[2];
                result.Kind = FrameKind.FecData;
                result.IsShort = true;
                result.FecGeneration = PacketLayer.ReconstructLowBits(fecAnchor, low16, 16);
                result.FecIndex = body[3];
                result.Data = body[FrameTypes.ShortFecDataHeaderSize..].ToArray();
                break;
            }
            case FrameTypes.ShortFecRepair:
            {
                if (!shortAllowed) { result.Kind = FrameKind.Unknown; break; }
                if (body.Length < FrameTypes.ShortFecRepairHeaderSize) return false;
                uint low16 = ((uint)body[1] << 8) | body[2];
                uint generation = PacketLayer.ReconstructLowBits(fecAnchor, low16, 16);
                int k = body[3] + 1;
                int which = body[4];
                if (body.Length - FrameTypes.ShortFecRepairHeaderSize <= 0) return false;
                result.Kind = FrameKind.FecRepair;
                result.IsShort = true;
                result.FecGeneration = generation;
                result.FecK = (ushort)k;
                result.FecIndex = which;
                result.FecSeed = Gf256.RepairSeed(generation, which);
                result.Coded = body[FrameTypes.ShortFecRepairHeaderSize..].ToArray();
                result.FecE = (ushort)result.Coded.Length;
                break;
            }
            default:
                result.Kind = FrameKind.Unknown;
                break;
        }
        frame = result;
        return true;
    }
}
