namespace Lingran.L3;

/// <summary>Constants from the QUIC-L3/1 baseline (tmp/v1.0.0-run/decisions/l3-full-design.zh-CN.md).</summary>
public static class L3Protocol
{
    /// <summary>Standard HTTP/3 ALPN token used on the wire; the L3 tunnel itself is not HTTP/3.</summary>
    public const string Alpn = "h3";
    public const byte Version = 1;
    public const byte DataType = 1;
    public const int DatagramHeaderLength = 16;
    public const byte MoreFragmentsFlag = 0x01;
    public const int MinMtu = 1280;
    public const int MaxMtu = 1500;
    public const int DefaultMtu = 1500;
    public const int MinChunkLength = 496;
    public const int MaxChunkLength = 1400;
    public const int MinMaxDatagramSendSize = MinChunkLength + DatagramHeaderLength;
    public const int MaxFragments = 4;
    public const int MaxPacketLength = MaxMtu;
    public const int ControlHeaderLength = 4;
    public const int MaxControlPayloadLength = 64;
    public const int AdmissionStreamId = 0;
    public const int ControlStreamId = 4;
    public const int DefaultTtlSeconds = 60;
    public const int MaxTtlSeconds = 300;
    public const int DefaultMaxSessions = 8;
    public const int MaxSessionsLimit = 32;
    public const int MaxPolicyRules = 256;
    public static TimeSpan DefaultReservationTimeout => TimeSpan.FromSeconds(10);
    public static TimeSpan DefaultReassemblyTimeout => TimeSpan.FromSeconds(1);
}

public static class L3CloseCodes
{
    public const ushort AuthenticationRejected = 0x1001;
    public const ushort CapacityExceeded = 0x1002;
    public const ushort ProtocolViolation = 0x1003;
    public const ushort ServerShutdown = 0x1004;
    public const ushort HandlerFailure = 0x1005;
    public const ushort LeaseExpired = 0x1101;
    public const ushort TunnelUnavailable = 0x1102;
    public const ushort ClientShutdown = 0x1103;
}

/// <summary>Stable numeric values carried in control ERROR frames. Close codes are also valid ERROR values.</summary>
public static class L3ErrorCodes
{
    public const ushort LeaseNotFound = 0x1201;
    public const ushort LeaseStateInvalid = 0x1202;
    public const ushort AddressPoolExhausted = 0x1203;
    public const ushort MtuRejected = 0x1204;
    public const ushort FamilyUnavailable = 0x1205;
    public const ushort GatewayUnavailable = 0x1206;
    public const ushort PolicyDenied = 0x1207;
    // 0x1203 is reserved for diagnostics only: pool exhaustion is reported as 0x1002 CapacityExceeded.

    public static bool IsKnown(ushort code)
    {
        return code is
            L3CloseCodes.AuthenticationRejected or L3CloseCodes.CapacityExceeded or L3CloseCodes.ProtocolViolation or
            L3CloseCodes.ServerShutdown or L3CloseCodes.HandlerFailure or L3CloseCodes.LeaseExpired or
            L3CloseCodes.TunnelUnavailable or L3CloseCodes.ClientShutdown or
            LeaseNotFound or LeaseStateInvalid or AddressPoolExhausted or MtuRejected or
            FamilyUnavailable or GatewayUnavailable or PolicyDenied;
    }
}

public static class L3AddressFamilies
{
    public const byte IPv4 = 0x01;
    public const byte IPv6 = 0x02;
    public const byte All = IPv4 | IPv6;

    public static bool IsValidMask(byte mask) => mask != 0 && (mask & ~All) == 0;

    public static bool Contains(byte mask, byte familyBit) => (mask & familyBit) != 0;
}

public static class L3ControlFrameTypes
{
    public const byte Hello = 0x01;
    public const byte Offer = 0x02;
    public const byte Confirm = 0x03;
    public const byte Confirmed = 0x04;
    public const byte Renew = 0x05;
    public const byte Renewed = 0x06;
    public const byte Bye = 0x07;
    public const byte Error = 0x08;
}

public enum L3ProtocolError
{
    None,
    NeedMoreData,
    Truncated,
    TrailingBytes,
    UnsupportedVersion,
    UnknownFrameType,
    LengthMismatch,
    ReservedNonZero,
    UnknownFlags,
    InvalidField,
    InvalidPacketId,
    InvalidTotalLength,
    PacketTooLarge,
    FragmentEmpty,
    FragmentTooSmall,
    FragmentTooLarge,
    FragmentExceedsTotal,
    InconsistentMoreFlag,
    InvalidFamilyMask,
    InvalidMtu,
    InvalidTtl,
    InvalidLeaseId,
    InvalidAddress,
    InvalidErrorCode,
    TunnelUnavailable,
    UnsupportedFrame,
}

public static class L3ProtocolErrorExtensions
{
    /// <summary>Maps a protocol/transport validation failure to the QUIC application close code.</summary>
    public static ushort ToCloseCode(this L3ProtocolError error)
    {
        return error switch
        {
            L3ProtocolError.None => 0,
            L3ProtocolError.TunnelUnavailable => L3CloseCodes.TunnelUnavailable,
            _ => L3CloseCodes.ProtocolViolation,
        };
    }
}
