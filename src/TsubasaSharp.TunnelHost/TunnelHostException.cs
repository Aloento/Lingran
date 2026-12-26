namespace TsubasaSharp.TunnelHost;

/// <summary>Stable categories for failures reported by the desktop TUN host.</summary>
public enum TunnelHostErrorCode
{
    InvalidOptions = 0,
    InvalidRules,
    UnsupportedPlatform,
    JournalLocked,
    JournalCorrupt,
    JournalUnavailable,
    DeviceOpenFailed,
    PlatformCaptureFailed,
    JournalWriteFailed,
    PlatformApplyFailed,
    DataPlaneStartFailed,
    RollbackFailed,
    RestoreFailed,
    RecoveryFailed,
    DataPlaneExited,
    SocketProtectionUnavailable,
    DnsTransportInitFailed,
    L3VpnNegotiationFailed,
    Ipv6Unavailable,
}

/// <summary>A TUN host lifecycle or configuration failure with a stable error code.</summary>
public sealed class TunnelHostException : Exception
{
    public TunnelHostException(TunnelHostErrorCode code, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Code = code;
    }

    public TunnelHostErrorCode Code { get; }

    internal static string FailureMessage(TunnelHostErrorCode code) => code switch
    {
        TunnelHostErrorCode.InvalidOptions => "Tunnel host options are invalid.",
        TunnelHostErrorCode.InvalidRules => "The routing rules are invalid.",
        TunnelHostErrorCode.UnsupportedPlatform => "This operating system has no supported desktop TUN ownership backend.",
        TunnelHostErrorCode.JournalLocked => "Another live tunnel host owns the recovery journal.",
        TunnelHostErrorCode.JournalCorrupt => "The tunnel recovery journal is corrupt and requires inspection.",
        TunnelHostErrorCode.JournalUnavailable => "The tunnel recovery journal is unavailable.",
        TunnelHostErrorCode.DeviceOpenFailed => "The TUN device could not be opened.",
        TunnelHostErrorCode.PlatformCaptureFailed => "The prior OS interface, route and DNS state could not be captured.",
        TunnelHostErrorCode.JournalWriteFailed => "The recovery journal could not be written before making OS changes.",
        TunnelHostErrorCode.PlatformApplyFailed => "The OS interface, route and DNS changes could not be applied.",
        TunnelHostErrorCode.DataPlaneStartFailed => "The TUN data plane could not be started.",
        TunnelHostErrorCode.RollbackFailed => "Startup failed and OS state rollback did not complete; the recovery journal was retained.",
        TunnelHostErrorCode.RestoreFailed => "OS state restoration did not complete; the recovery journal was retained for retry or RecoverAsync.",
        TunnelHostErrorCode.RecoveryFailed => "OS state could not be restored from the recovery journal.",
        TunnelHostErrorCode.DataPlaneExited => "The TUN data plane exited unexpectedly.",
        TunnelHostErrorCode.SocketProtectionUnavailable => "DIRECT traffic needs an active socket protector, but the platform could not construct one from the captured upstream state.",
        TunnelHostErrorCode.DnsTransportInitFailed => "The host-owned DNS transport stack or resolver could not be initialized.",
        TunnelHostErrorCode.L3VpnNegotiationFailed => "The Layer 3 VPN session could not be negotiated before OS tunnel state was applied.",
        TunnelHostErrorCode.Ipv6Unavailable => "IPv6 is required but the gateway did not answer the ICMPv6 reachability probe.",
        _ => "The tunnel host operation failed.",
    };
}
