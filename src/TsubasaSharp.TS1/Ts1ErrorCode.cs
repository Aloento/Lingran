namespace TsubasaSharp.TS1;

/// <summary>TS1 v1 16-bit wire error codes (spec §5.14).</summary>
public enum Ts1ErrorCode : ushort
{
    NoError = 0x0000,
    Cancelled = 0x0001,
    Timeout = 0x0002,
    Refused = 0x0003,
    Limit = 0x0004,
    NotSupported = 0x0005,
    Policy = 0x0006,
    Busy = 0x0007,
    FlowClosed = 0x0008,
    FlowControlError = 0x0010,
    StreamStateError = 0x0011,
    FrameError = 0x0012,
    PacketEntryError = 0x0013,
    FinalSizeError = 0x0014,
    MessageTooLarge = 0x0015,
    DataConflict = 0x0016,
    ParameterError = 0x0017,
    ReportError = 0x0018,
    SessionClosed = 0x0020,
    CarrierLost = 0x0021,
    SessionTimeout = 0x0022,
    UnsupportedVersion = 0x0030,
    ProtocolError = 0x0031,
    TooManyRecords = 0x0032,
}

/// <summary>Helpers for TS1 error code values.</summary>
public static class Ts1ErrorCodes
{
    private static readonly Ts1ErrorCode[] KnownCodes =
    [
        Ts1ErrorCode.NoError, Ts1ErrorCode.Cancelled, Ts1ErrorCode.Timeout, Ts1ErrorCode.Refused,
        Ts1ErrorCode.Limit, Ts1ErrorCode.NotSupported, Ts1ErrorCode.Policy, Ts1ErrorCode.Busy,
        Ts1ErrorCode.FlowClosed, Ts1ErrorCode.FlowControlError, Ts1ErrorCode.StreamStateError,
        Ts1ErrorCode.FrameError, Ts1ErrorCode.PacketEntryError, Ts1ErrorCode.FinalSizeError,
        Ts1ErrorCode.MessageTooLarge, Ts1ErrorCode.DataConflict, Ts1ErrorCode.ParameterError,
        Ts1ErrorCode.ReportError, Ts1ErrorCode.SessionClosed, Ts1ErrorCode.CarrierLost,
        Ts1ErrorCode.SessionTimeout, Ts1ErrorCode.UnsupportedVersion, Ts1ErrorCode.ProtocolError,
        Ts1ErrorCode.TooManyRecords,
    ];

    /// <summary>True when <paramref name="code"/> is one of the v1 codes listed in spec §5.14.</summary>
    public static bool IsDefined(ushort code)
    {
        foreach (Ts1ErrorCode known in KnownCodes)
        {
            if ((ushort)known == code)
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsDefined(Ts1ErrorCode code) => IsDefined((ushort)code);

    /// <summary>Session-level codes occupy 0x0030..0x003F (spec §5.9/§5.14).</summary>
    public static bool IsSessionLevel(Ts1ErrorCode code) => (ushort)code is >= 0x0030 and <= 0x003F;

    /// <summary>The low byte carried by FLOW_REFUSE.reason.</summary>
    public static byte ToRefuseReason(Ts1ErrorCode code) => (byte)((ushort)code & 0xFF);

    /// <summary>
    /// Decodes the one-byte FLOW_REFUSE reason as the low byte of a defined §5.14 code.
    /// Undefined low bytes mean REFUSED and must not fail the packet (spec §5.3, §5.14).
    /// </summary>
    public static Ts1ErrorCode FromRefuseReason(byte reason)
    {
        foreach (Ts1ErrorCode known in KnownCodes)
        {
            if (((byte)((ushort)known & 0xFF)) == reason)
            {
                return known;
            }
        }

        return Ts1ErrorCode.Refused;
    }
}

/// <summary>Whether a protocol error applies to one Flow or to the whole Fabric Session.</summary>
public enum Ts1ErrorScope
{
    Session = 0,
    Flow = 1,
}

/// <summary>Protocol-level failure with its wire error classification.</summary>
public sealed class Ts1ProtocolException : Exception
{
    public Ts1ProtocolException(Ts1ErrorScope scope, Ts1ErrorCode code, uint? flowId = null, string? message = null)
        : base(message ?? FormatMessage(scope, code, flowId))
    {
        Scope = scope;
        Code = code;
        FlowId = flowId;
    }

    public Ts1ErrorScope Scope { get; }

    public Ts1ErrorCode Code { get; }

    public uint? FlowId { get; }

    private static string FormatMessage(Ts1ErrorScope scope, Ts1ErrorCode code, uint? flowId)
    {
        string suffix = flowId is { } id ? $" for flow {id}" : string.Empty;
        return $"TS1 {scope} error {code} (0x{(ushort)code:X4}){suffix}.";
    }
}

/// <summary>A record whose body failed validation after its flow_id was readable.</summary>
public sealed record Ts1RecordError(int RecordIndex, Wire.RecordType RecordType, uint FlowId, Ts1ErrorCode Code);
