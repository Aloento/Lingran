namespace TsubasaSharp.QuicFec;

/// <summary>Strict wire-validation failures shared by the QUIC-FEC/1 codecs.</summary>
public enum FecProtocolError
{
    /// <summary>No error.</summary>
    None = 0,
    /// <summary>The source ends before a complete record is available.</summary>
    NeedMoreData,
    /// <summary>The source is shorter than the fixed record length.</summary>
    Truncated,
    /// <summary>The input length is not the exact length required by the record.</summary>
    InvalidLength,
    /// <summary>The QUIC-FEC/1 version byte is not 1.</summary>
    InvalidVersion,
    /// <summary>The DATAGRAM type is not DATA (1) or REPAIR (2).</summary>
    InvalidType,
    /// <summary>The DATAGRAM mode is not TCP (1) or UDP (2).</summary>
    InvalidMode,
    /// <summary>Unknown capability or control flags were set.</summary>
    InvalidFlags,
    /// <summary>A reserved field is non-zero.</summary>
    ReservedNonZero,
    /// <summary>blockK is outside 0..64 or 1..64 where required.</summary>
    InvalidBlockSize,
    /// <summary>symbolBytes is outside 1..1400.</summary>
    InvalidSymbolSize,
    /// <summary>dataLen is zero, exceeds symbolBytes, or does not match the DATAGRAM payload.</summary>
    InvalidDataLength,
    /// <summary>symbolIndex is outside the block or repair-row range.</summary>
    InvalidSymbolIndex,
    /// <summary>The control-frame length prefix is below 2 or above 2048.</summary>
    InvalidFrameLength,
    /// <summary>The control-frame body length does not match its type.</summary>
    InvalidBodyLength,
    /// <summary>The control-frame type is not defined by QUIC-FEC/1.</summary>
    UnknownFrameType,
    /// <summary>A field value is outside its permitted range.</summary>
    InvalidField,
    /// <summary>The peers do not share the required FEC capability flags.</summary>
    NoCommonCapability,
    /// <summary>Both peers must negotiate the SYNC/REPORT_V2 feedback capability.</summary>
    MissingFeedbackV2,
}
