using TsubasaSharp.TS1;

namespace TsubasaSharp.V1.Session;

/// <summary>A transport-independent classification of TS1 session and flow failures.</summary>
public enum Ts1SessionErrorKind
{
    GeneralError = 0,
    Closed = 1,
    FlowClosed = 2,
    FlowRefused = 3,
    InvalidState = 4,
    InvalidArgument = 5,
    Limit = 6,
    Timeout = 7,
    ProtocolError = 8,
    CarrierLost = 9,
    SecurityPolicy = 10,
}

/// <summary>An exception surfaced by the session wrapper. The raw TS1 code and flow id are preserved.</summary>
public sealed class Ts1SessionException : Exception
{
    public Ts1SessionException(
        Ts1SessionErrorKind kind,
        string message,
        ushort? ts1Code = null,
        uint? flowId = null,
        Exception? innerException = null)
        : base(message, innerException)
    {
        Kind = kind;
        Ts1Code = ts1Code;
        FlowId = flowId;
    }

    public Ts1SessionErrorKind Kind { get; }
    public ushort? Ts1Code { get; }
    public uint? FlowId { get; }

    /// <summary>Maps a wire error code to a stable application-facing classification.</summary>
    public static Ts1SessionErrorKind ClassifyCode(ushort code) => (Ts1ErrorCode)code switch
    {
        Ts1ErrorCode.NoError => Ts1SessionErrorKind.Closed,
        Ts1ErrorCode.Timeout or Ts1ErrorCode.SessionTimeout => Ts1SessionErrorKind.Timeout,
        Ts1ErrorCode.Refused => Ts1SessionErrorKind.FlowRefused,
        Ts1ErrorCode.Limit => Ts1SessionErrorKind.Limit,
        Ts1ErrorCode.Policy => Ts1SessionErrorKind.SecurityPolicy,
        Ts1ErrorCode.FlowClosed => Ts1SessionErrorKind.FlowClosed,
        Ts1ErrorCode.SessionClosed => Ts1SessionErrorKind.Closed,
        Ts1ErrorCode.CarrierLost => Ts1SessionErrorKind.CarrierLost,
        Ts1ErrorCode.NotSupported or Ts1ErrorCode.FlowControlError or Ts1ErrorCode.StreamStateError
            or Ts1ErrorCode.FrameError or Ts1ErrorCode.PacketEntryError or Ts1ErrorCode.FinalSizeError
            or Ts1ErrorCode.MessageTooLarge or Ts1ErrorCode.DataConflict or Ts1ErrorCode.ParameterError
            or Ts1ErrorCode.ReportError or Ts1ErrorCode.UnsupportedVersion or Ts1ErrorCode.ProtocolError
            or Ts1ErrorCode.TooManyRecords => Ts1SessionErrorKind.ProtocolError,
        _ => Ts1SessionErrorKind.GeneralError,
    };

    internal static Ts1SessionException ForFlowClose(uint flowId, ushort code, bool byPeer)
    {
        Ts1SessionErrorKind kind = code == (ushort)Ts1ErrorCode.NoError
            ? Ts1SessionErrorKind.FlowClosed
            : ClassifyCode(code);
        string direction = byPeer ? " by peer" : string.Empty;
        return new(kind, $"TS1 flow {flowId} closed{direction} with code 0x{code:X4}.", code, flowId);
    }

    internal static Ts1SessionException ForSessionClose(ushort code, bool byPeer)
    {
        string direction = byPeer ? " by peer" : string.Empty;
        return new(ClassifyCode(code), $"TS1 session closed{direction} with code 0x{code:X4}.", code);
    }
}