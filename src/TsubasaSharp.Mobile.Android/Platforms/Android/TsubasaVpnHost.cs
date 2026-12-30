using TsubasaSharp.Mobile.Core.L3;

namespace TsubasaSharp.Mobile.Android.Platforms.Android;

/// <summary>Lifecycle phase of the Android VPN service.</summary>
public enum VpnPhase
{
    Stopped,
    Starting,
    Running,
    Error,
}

/// <summary>Non-secret Android VPN status shown in the shell.</summary>
public sealed record VpnServiceStatus(VpnPhase Phase, string Message)
{
    public static VpnServiceStatus Stopped { get; } = new(VpnPhase.Stopped, "VPN is not running.");
}

/// <summary>
/// Process-local Android VPN control point. It holds the shared IL3TunClient the VpnService
/// hands the established TUN descriptor to. Until the ts1-quic-l3/1 QUIC session client is
/// wired by App startup, the explicit UnavailableL3TunClient is installed and the service
/// refuses to establish a TUN device instead of blackholing device traffic.
/// </summary>
public static class TsubasaVpnHost
{
    private static IL3TunClient _client = UnavailableL3TunClient.Instance;
    private static VpnServiceStatus _status = VpnServiceStatus.Stopped;

    /// <summary>The installed shared L3 tunnel client.</summary>
    public static IL3TunClient Client => Volatile.Read(ref _client);

    /// <summary>The latest Android VPN service status.</summary>
    public static VpnServiceStatus Status => Volatile.Read(ref _status);

    /// <summary>Replaces the L3 tunnel client; the future ts1-quic-l3/1 client registers here.</summary>
    public static void SetClient(IL3TunClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        Volatile.Write(ref _client, client);
    }

    internal static void SetStatus(VpnServiceStatus status) => Volatile.Write(ref _status, status);
}
