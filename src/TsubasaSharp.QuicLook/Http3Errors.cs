namespace TsubasaSharp.QuicLook;

/// <summary>HTTP/3 application error codes registered by RFC 9114.</summary>
public static class Http3ErrorCode
{
    public const ulong NoError = 0x0100;
    public const ulong GeneralProtocolError = 0x0101;
    public const ulong InternalError = 0x0102;
    public const ulong StreamCreationError = 0x0103;
    public const ulong ClosedCriticalStream = 0x0104;
    public const ulong FrameUnexpected = 0x0105;
    public const ulong FrameError = 0x0106;
    public const ulong ExcessiveLoad = 0x0107;
    public const ulong IdError = 0x0108;
    public const ulong SettingsError = 0x0109;
    public const ulong MissingSettings = 0x010a;
    public const ulong RequestRejected = 0x010b;
    public const ulong RequestCancelled = 0x010c;
    public const ulong RequestIncomplete = 0x010d;
    public const ulong MessageError = 0x010e;
    public const ulong ConnectError = 0x010f;
    public const ulong VersionFallback = 0x0110;
}

/// <summary>A fatal HTTP/3 protocol error carrying the RFC 9114 application error code.</summary>
public sealed class Http3Exception : IOException
{
    public Http3Exception(ulong errorCode, string message, Exception? innerException = null) : base(message, innerException)
    {
        ErrorCode = errorCode;
    }

    public ulong ErrorCode { get; }
}
