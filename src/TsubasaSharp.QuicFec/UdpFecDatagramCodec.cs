using System.Buffers.Binary;

namespace TsubasaSharp.QuicFec;

/// <summary>Decoded QUIC-UDP-FEC/1 datagram header.</summary>
/// <param name="Kind">0 PLAIN, 1 DATA, 2 REPAIR.</param>
/// <param name="FlowTag">24-bit flow tag.</param>
/// <param name="BlockId">Per-flow per-direction block identifier; zero for PLAIN.</param>
/// <param name="SymbolIndex">DATA symbol index or REPAIR parity row; zero for PLAIN.</param>
/// <param name="BlockK">Final or unknown (0) data symbol count; 0 for PLAIN.</param>
/// <param name="BlockW">Final or unknown (0) symbol width; 0 for PLAIN.</param>
/// <param name="InnerLength">UDP payload length embedded in the DATA header; 0 for PLAIN/REPAIR.</param>
public readonly record struct UdpFecDatagramHeader(
    byte Kind, uint FlowTag, uint BlockId, byte SymbolIndex, byte BlockK, ushort BlockW, ushort InnerLength);

/// <summary>Result categories of strict UDP-FEC datagram decoding.</summary>
public enum UdpFecProtocolError
{
    /// <summary>Datagram is valid.</summary>
    None = 0,
    /// <summary>Datagram is shorter than the mandatory header.</summary>
    Truncated,
    /// <summary>The kind byte is not PLAIN/DATA/REPAIR.</summary>
    UnknownKind,
    /// <summary>A field is outside protocol limits or an unknown k/W pair is inconsistent.</summary>
    InvalidHeader,
    /// <summary>A symbol index or parity row is invalid for the announced k.</summary>
    InvalidField,
    /// <summary>The datagram length does not match the header's mandatory length.</summary>
    InvalidLength
}

/// <summary>Strict encoder/decoder of the compact QUIC-UDP-FEC/1 DATAGRAM frame formats.</summary>
public static class UdpFecDatagramCodec
{
    /// <summary>Write the four-byte PLAIN header (<c>kind=0 | flowTag24</c>).</summary>
    public static void WritePlainHeader(Span<byte> destination, uint flowTag)
    {
        if (flowTag > UdpFecProtocol.MaxFlowTag) throw new ArgumentOutOfRangeException(nameof(flowTag));
        if (destination.Length < UdpFecProtocol.PlainHeaderLength) throw new ArgumentException("Destination is shorter than four bytes.", nameof(destination));
        destination[0] = 0;
        WriteU24(destination.Slice(1, 3), flowTag);
    }

    /// <summary>Write a twelve-byte DATA header including the two-byte inner length.</summary>
    public static void WriteDataHeader(Span<byte> destination, uint flowTag, uint blockId, byte symbolIndex, byte blockK, ushort blockW, ushort innerLength)
    {
        if (flowTag > UdpFecProtocol.MaxFlowTag) throw new ArgumentOutOfRangeException(nameof(flowTag));
        if (destination.Length < UdpFecProtocol.DataHeaderLength) throw new ArgumentException("Destination is shorter than fourteen bytes.", nameof(destination));
        if ((blockK == 0) != (blockW == 0))
            throw new ArgumentException("DATA blockK and blockW must both be zero or both be known.", nameof(blockW));
        if (blockK > QuicFecProtocol.DefaultMaxBlockK) throw new ArgumentOutOfRangeException(nameof(blockK));
        if (blockW > QuicFecProtocol.DefaultMaxSymbolBytes) throw new ArgumentOutOfRangeException(nameof(blockW));
        if (blockW is > 0 and < 2) throw new ArgumentOutOfRangeException(nameof(blockW));
        if (symbolIndex >= QuicFecProtocol.DefaultMaxBlockK || (blockK > 0 && symbolIndex >= blockK))
            throw new ArgumentOutOfRangeException(nameof(symbolIndex));
        if (blockW > 0 && innerLength > blockW - 2) throw new ArgumentOutOfRangeException(nameof(innerLength));
        destination[0] = 1;
        WriteU24(destination.Slice(1, 3), flowTag);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(4, 4), blockId);
        destination[8] = symbolIndex;
        destination[9] = blockK;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(10, 2), blockW);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(12, 2), innerLength);
    }

    /// <summary>Write a twelve-byte REPAIR header.</summary>
    public static void WriteRepairHeader(Span<byte> destination, uint flowTag, uint blockId, byte parityRow, byte blockK, ushort blockW)
    {
        if (flowTag > UdpFecProtocol.MaxFlowTag) throw new ArgumentOutOfRangeException(nameof(flowTag));
        if (destination.Length < UdpFecProtocol.CodedHeaderLength) throw new ArgumentException("Destination is shorter than twelve bytes.", nameof(destination));
        if (blockK is < 1 or > QuicFecProtocol.DefaultMaxBlockK) throw new ArgumentOutOfRangeException(nameof(blockK));
        if (blockW is < 2 or > QuicFecProtocol.DefaultMaxSymbolBytes) throw new ArgumentOutOfRangeException(nameof(blockW));
        if (parityRow >= QuicFecProtocol.DefaultMaxParityR || parityRow >= 255 - blockK) throw new ArgumentOutOfRangeException(nameof(parityRow));
        destination[0] = 2;
        WriteU24(destination.Slice(1, 3), flowTag);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(4, 4), blockId);
        destination[8] = parityRow;
        destination[9] = blockK;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(10, 2), blockW);
    }

    /// <summary>Encode a PLAIN datagram into <paramref name="destination"/> and return its total length.</summary>
    public static int EncodePlain(uint flowTag, ReadOnlySpan<byte> payload, Span<byte> destination)
    {
        if (payload.Length > UdpFecProtocol.MaxPlainPayloadBytes) throw new ArgumentOutOfRangeException(nameof(payload));
        int total = UdpFecProtocol.PlainHeaderLength + payload.Length;
        if (destination.Length < total) throw new ArgumentException("Destination is too short.", nameof(destination));
        WritePlainHeader(destination, flowTag);
        payload.CopyTo(destination.Slice(UdpFecProtocol.PlainHeaderLength));
        return total;
    }

    /// <summary>Encode a DATA datagram (header plus unpadded payload) and return its total length.</summary>
    public static int EncodeData(uint flowTag, uint blockId, byte symbolIndex, byte blockK, ushort blockW, ReadOnlySpan<byte> payload, Span<byte> destination)
    {
        if (payload.Length > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(payload));
        int total = UdpFecProtocol.DataHeaderLength + payload.Length;
        if (destination.Length < total) throw new ArgumentException("Destination is too short.", nameof(destination));
        WriteDataHeader(destination, flowTag, blockId, symbolIndex, blockK, blockW, (ushort)payload.Length);
        payload.CopyTo(destination.Slice(UdpFecProtocol.DataHeaderLength));
        return total;
    }

    /// <summary>Encode a REPAIR datagram whose payload is exactly <paramref name="blockW"/> bytes and return its total length.</summary>
    public static int EncodeRepair(uint flowTag, uint blockId, byte parityRow, byte blockK, ushort blockW, ReadOnlySpan<byte> paritySymbol, Span<byte> destination)
    {
        if (paritySymbol.Length != blockW) throw new ArgumentException("REPAIR payload must equal blockW.", nameof(paritySymbol));
        int total = UdpFecProtocol.CodedHeaderLength + blockW;
        if (destination.Length < total) throw new ArgumentException("Destination is too short.", nameof(destination));
        WriteRepairHeader(destination, flowTag, blockId, parityRow, blockK, blockW);
        paritySymbol.CopyTo(destination.Slice(UdpFecProtocol.CodedHeaderLength));
        return total;
    }

    /// <summary>Strictly decodes one UDP-FEC datagram; never throws for malformed input.</summary>
    public static bool TryDecode(ReadOnlySpan<byte> datagram, out UdpFecDatagramHeader header, out int payloadOffset, out UdpFecProtocolError error)
    {
        header = default;
        payloadOffset = 0;
        error = UdpFecProtocolError.None;
        if (datagram.Length < 1) { error = UdpFecProtocolError.Truncated; return false; }
        byte kind = datagram[0];
        if (kind == 0)
        {
            if (datagram.Length < UdpFecProtocol.PlainHeaderLength) { error = UdpFecProtocolError.Truncated; return false; }
            header = new UdpFecDatagramHeader(0, ReadU24(datagram.Slice(1, 3)), 0, 0, 0, 0, 0);
            payloadOffset = UdpFecProtocol.PlainHeaderLength;
            return true;
        }
        if (kind == 1)
        {
            if (datagram.Length < UdpFecProtocol.DataHeaderLength) { error = UdpFecProtocolError.Truncated; return false; }
            uint flowTag = ReadU24(datagram.Slice(1, 3));
            uint blockId = BinaryPrimitives.ReadUInt32BigEndian(datagram.Slice(4, 4));
            byte symbol = datagram[8];
            byte blockK = datagram[9];
            ushort blockW = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(10, 2));
            ushort innerLength = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(12, 2));
            if ((blockK == 0) != (blockW == 0) || blockK > QuicFecProtocol.DefaultMaxBlockK
                || blockW > QuicFecProtocol.DefaultMaxSymbolBytes || blockW is > 0 and < 2)
            { error = UdpFecProtocolError.InvalidHeader; return false; }
            if (symbol >= QuicFecProtocol.DefaultMaxBlockK || (blockK > 0 && symbol >= blockK))
            { error = UdpFecProtocolError.InvalidField; return false; }
            if (blockW > 0 && innerLength > blockW - 2)
            { error = UdpFecProtocolError.InvalidHeader; return false; }
            if (datagram.Length != UdpFecProtocol.DataHeaderLength + innerLength)
            { error = UdpFecProtocolError.InvalidLength; return false; }
            header = new UdpFecDatagramHeader(1, flowTag, blockId, symbol, blockK, blockW, innerLength);
            payloadOffset = UdpFecProtocol.DataHeaderLength;
            return true;
        }
        if (kind == 2)
        {
            if (datagram.Length < UdpFecProtocol.CodedHeaderLength) { error = UdpFecProtocolError.Truncated; return false; }
            uint flowTag = ReadU24(datagram.Slice(1, 3));
            uint blockId = BinaryPrimitives.ReadUInt32BigEndian(datagram.Slice(4, 4));
            byte row = datagram[8];
            byte blockK = datagram[9];
            ushort blockW = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(10, 2));
            if (blockK is < 1 or > QuicFecProtocol.DefaultMaxBlockK || blockW is < 2 or > QuicFecProtocol.DefaultMaxSymbolBytes)
            { error = UdpFecProtocolError.InvalidHeader; return false; }
            if (row >= QuicFecProtocol.DefaultMaxParityR || row >= 255 - blockK)
            { error = UdpFecProtocolError.InvalidField; return false; }
            if (datagram.Length != UdpFecProtocol.CodedHeaderLength + blockW)
            { error = UdpFecProtocolError.InvalidLength; return false; }
            header = new UdpFecDatagramHeader(2, flowTag, blockId, row, blockK, blockW, 0);
            payloadOffset = UdpFecProtocol.CodedHeaderLength;
            return true;
        }
        error = UdpFecProtocolError.UnknownKind;
        return false;
    }

    private static void WriteU24(Span<byte> destination, uint value)
    {
        destination[0] = (byte)(value >> 16);
        destination[1] = (byte)(value >> 8);
        destination[2] = (byte)value;
    }

    private static uint ReadU24(ReadOnlySpan<byte> source) =>
        ((uint)source[0] << 16) | ((uint)source[1] << 8) | source[2];
}