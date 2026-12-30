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
/// Process-local Android VPN control point. It holds the real <see cref="L3QuicTunClient"/>
/// registered by the app startup/configuration path, or null while no shared L3 server
/// connection settings are available. A null client is an explicit fail-closed/unconfigured
/// state: MainActivity refuses to request consent or start the service, and the service never
/// establishes a TUN device without a configured client.
/// </summary>
public static class TsubasaVpnHost
{
    /// <summary>Non-secret message shown when no L3 client configuration has been installed.</summary>
    public const string NotConfiguredMessage = "No shared L3 server connection settings are configured; the Android VPN is fail-closed.";

    private static IL3TunClient? _client;
    private static VpnServiceStatus _status = VpnServiceStatus.Stopped;

    /// <summary>The installed shared L3 tunnel client, or null when unconfigured.</summary>
    public static IL3TunClient? Client => Volatile.Read(ref _client);

    /// <summary>The latest Android VPN service status.</summary>
    public static VpnServiceStatus Status => Volatile.Read(ref _status);

    /// <summary>Registers the configured L3 tunnel client; the future shared config path calls this with an <see cref="L3QuicTunClient"/>.</summary>
    public static void SetClient(IL3TunClient? client) => Volatile.Write(ref _client, client);

    internal static void SetStatus(VpnServiceStatus status) => Volatile.Write(ref _status, status);
}
