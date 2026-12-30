using System.Buffers.Binary;

namespace TsubasaSharp.QuicFec;

/// <summary>Type byte of a QUIC-FEC/1 DATAGRAM payload.</summary>
public enum FecDatagramType : byte
{
    /// <summary>One systematic data symbol.</summary>
    Data = 1,
    /// <summary>One Cauchy repair symbol.</summary>
    Repair = 2,
}

/// <summary>Mode byte of a QUIC-FEC/1 DATAGRAM payload.</summary>
public enum FecDatagramMode : byte
{
    /// <summary>TCP CDRL reliable-ordered flow.</summary>
    Tcp = 1,
    /// <summary>UDP CDF best-effort association.</summary>
    Udp = 2,
}

/// <summary>The fixed 20-byte QUIC-FEC/1 DATAGRAM header (all integers big-endian).</summary>
public readonly record struct FecDatagramHeader(
    byte Version,
    FecDatagramType Type,
    FecDatagramMode Mode,
    byte BlockK,
    uint FlowId,
    uint BlockId,
    ushort SymbolIndex,
    ushort SymbolBytes,
    ushort DataLen,
    ushort Reserved)
{
    /// <summary>Fixed header length in bytes.</summary>
    public const int Length = 20;

    /// <summary>Number of payload bytes implied by the header (W for REPAIR, dataLen for DATA).</summary>
    public int PayloadLength => Type == FecDatagramType.Repair ? SymbolBytes : DataLen;

    /// <summary>Total datagram length (header plus payload).</summary>
    public int TotalLength => Length + PayloadLength;

    /// <summary>Repair row number for REPAIR headers (symbolIndex - blockK).</summary>
    public int ParitySeq => Type == FecDatagramType.Repair ? SymbolIndex - BlockK : throw new InvalidOperationException("ParitySeq is defined only for REPAIR.");

    /// <summary>Validates all header fields and type/mode cross-field invariants.</summary>
    public bool TryValidate(out FecProtocolError error)
    {
        if (Version != QuicFecProtocol.Version) { error = FecProtocolError.InvalidVersion; return false; }
        if (Type is not (FecDatagramType.Data or FecDatagramType.Repair)) { error = FecProtocolError.InvalidType; return false; }
        if (Mode is not (FecDatagramMode.Tcp or FecDatagramMode.Udp)) { error = FecProtocolError.InvalidMode; return false; }
        if (Reserved != 0) { error = FecProtocolError.ReservedNonZero; return false; }
        if (SymbolBytes is < 1 or > CauchyReedSolomon.MaxSymbolBytes) { error = FecProtocolError.InvalidSymbolSize; return false; }
        if (BlockK > CauchyReedSolomon.MaxBlockK) { error = FecProtocolError.InvalidBlockSize; return false; }
        if (Type == FecDatagramType.Data)
        {
            if (DataLen < 1 || DataLen > SymbolBytes) { error = FecProtocolError.InvalidDataLength; return false; }
            if (Mode == FecDatagramMode.Udp && DataLen < 2) { error = FecProtocolError.InvalidDataLength; return false; }
            int symbolLimit = BlockK == 0 ? CauchyReedSolomon.MaxBlockK : BlockK;
            if (SymbolIndex >= symbolLimit) { error = FecProtocolError.InvalidSymbolIndex; return false; }
            error = FecProtocolError.None;
            return true;
        }
        if (BlockK is < 1 or > CauchyReedSolomon.MaxBlockK) { error = FecProtocolError.InvalidBlockSize; return false; }
        if (DataLen != 0) { error = FecProtocolError.InvalidDataLength; return false; }
        if (SymbolIndex < BlockK) { error = FecProtocolError.InvalidSymbolIndex; return false; }
        int paritySeq = SymbolIndex - BlockK;
        if (paritySeq >= CauchyReedSolomon.MaxParityR || paritySeq >= 255 - BlockK) { error = FecProtocolError.InvalidSymbolIndex; return false; }
        error = FecProtocolError.None;
        return true;
    }

    /// <summary>Writes the 20-byte header into destination after validating it.</summary>
    public void Write(Span<byte> destination)
    {
        if (!TryValidate(out FecProtocolError error))
            throw new ArgumentException("Invalid QUIC-FEC/1 DATAGRAM header: " + error + ".");
        if (destination.Length < Length)
            throw new ArgumentException("The destination is shorter than 20 bytes.", nameof(destination));
        destination[0] = Version;
        destination[1] = (byte)Type;
        destination[2] = (byte)Mode;
        destination[3] = BlockK;
        BinaryPrimitives.WriteUInt32BigEndian(destination[4..8], FlowId);
        BinaryPrimitives.WriteUInt32BigEndian(destination[8..12], BlockId);
        BinaryPrimitives.WriteUInt16BigEndian(destination[12..14], SymbolIndex);
        BinaryPrimitives.WriteUInt16BigEndian(destination[14..16], SymbolBytes);
        BinaryPrimitives.WriteUInt16BigEndian(destination[16..18], DataLen);
        BinaryPrimitives.WriteUInt16BigEndian(destination[18..20], Reserved);
    }
}

/// <summary>Strict codec for one QUIC-FEC/1 DATAGRAM payload (one symbol per datagram).</summary>
public static class FecDatagramCodec
{
    /// <summary>Encodes header and exact payload into destination, validating every invariant.</summary>
    public static void Encode(in FecDatagramHeader header, ReadOnlySpan<byte> payload, Span<byte> destination)
    {
        header.Write(destination);
        if (payload.Length != header.PayloadLength)
            throw new ArgumentException("Payload length does not match the QUIC-FEC/1 DATAGRAM header.", nameof(payload));
        if (header.Mode == FecDatagramMode.Udp && header.Type == FecDatagramType.Data)
        {
            ushort innerLength = BinaryPrimitives.ReadUInt16BigEndian(payload[..2]);
            if (innerLength != payload.Length - 2)
                throw new ArgumentException("UDP DATA payload must start with u16 innerLen equal to payload length minus 2.", nameof(payload));
        }
        if (destination.Length < header.TotalLength)
            throw new ArgumentException("The destination is shorter than the total datagram length.", nameof(destination));
        payload.CopyTo(destination.Slice(FecDatagramHeader.Length, payload.Length));
    }

    /// <summary>Strictly decodes one complete DATAGRAM payload; unknown flow/active-flow checks remain the owner's job.</summary>
    public static bool TryDecode(ReadOnlySpan<byte> datagram, out FecDatagramHeader header, out FecProtocolError error)
    {
        header = default;
        if (datagram.Length < FecDatagramHeader.Length) { error = FecProtocolError.Truncated; return false; }
        var decoded = new FecDatagramHeader(
            datagram[0],
            (FecDatagramType)datagram[1],
            (FecDatagramMode)datagram[2],
            datagram[3],
            BinaryPrimitives.ReadUInt32BigEndian(datagram[4..8]),
            BinaryPrimitives.ReadUInt32BigEndian(datagram[8..12]),
            BinaryPrimitives.ReadUInt16BigEndian(datagram[12..14]),
            BinaryPrimitives.ReadUInt16BigEndian(datagram[14..16]),
            BinaryPrimitives.ReadUInt16BigEndian(datagram[16..18]),
            BinaryPrimitives.ReadUInt16BigEndian(datagram[18..20]));
        if (!decoded.TryValidate(out error)) return false;
        if (datagram.Length != decoded.TotalLength) { error = FecProtocolError.InvalidLength; return false; }
        if (decoded.Mode == FecDatagramMode.Udp && decoded.Type == FecDatagramType.Data)
        {
            ushort innerLength = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(FecDatagramHeader.Length, 2));
            if (innerLength != decoded.DataLen - 2) { error = FecProtocolError.InvalidDataLength; return false; }
        }
        header = decoded;
        error = FecProtocolError.None;
        return true;
    }
}
