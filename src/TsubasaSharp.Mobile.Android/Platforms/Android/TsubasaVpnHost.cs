using TsubasaSharp.Mobile.Core.L3;
using TsubasaSharp.Mobile.Core.Tun;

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
/// Process-local Android VPN control point. Holds the real <see cref="L3QuicTunClient"/>
/// loaded by <c>AndroidL3ClientRuntime</c> from the shared client v1 document under the app's
/// private files directory, together with its capture plan and owned certificate configuration.
/// Null is the explicit fail-closed/unconfigured state: MainActivity never requests consent or
/// starts the service for a null client, and the service never establishes a TUN without one.
/// </summary>
public static class TsubasaVpnHost
{
    /// <summary>Non-secret message shown when no L3 client configuration has been installed.</summary>
    public const string NotConfiguredMessage = VpnServiceController.NotConfiguredMessage;

    private static readonly object Gate = new();
    private static IL3TunClient? _client;
    private static VpnCapturePlan? _capturePlan;
    private static IDisposable? _ownedConfiguration;
    private static VpnServiceStatus _status = VpnServiceStatus.Stopped;

    /// <summary>The installed shared L3 tunnel client, or null when unconfigured.</summary>
    public static IL3TunClient? Client => Volatile.Read(ref _client);

    /// <summary>Capture profile installed with the client; defaults to full capture while unconfigured.</summary>
    public static VpnCapturePlan CapturePlan => Volatile.Read(ref _capturePlan) ?? VpnCapturePlan.Full;

    /// <summary>The latest Android VPN service status.</summary>
    public static VpnServiceStatus Status => Volatile.Read(ref _status);

    /// <summary>Registers a client without configuration ownership; used by tests and simple hosts (full capture).</summary>
    public static void SetClient(IL3TunClient? client)
    {
        IDisposable? oldOwned;
        lock (Gate)
        {
            oldOwned = _ownedConfiguration;
            _ownedConfiguration = null;
            Volatile.Write(ref _client, client);
            Volatile.Write(ref _capturePlan, client is null ? null : VpnCapturePlan.Full);
        }
        oldOwned?.Dispose();
    }

    /// <summary>
    /// Atomically installs the configured client, its capture plan and the configuration it owns
    /// (trust anchors). The previous owned configuration is disposed outside the lock. Passing a
    /// null client clears the installation (fail-closed) and releases any owned configuration.
    /// </summary>
    public static void Install(IL3TunClient? client, VpnCapturePlan capturePlan, IDisposable? ownedConfiguration = null)
    {
        ArgumentNullException.ThrowIfNull(capturePlan);
        capturePlan.Validate();
        IDisposable? oldOwned;
        lock (Gate)
        {
            oldOwned = _ownedConfiguration;
            _ownedConfiguration = client is null ? null : ownedConfiguration;
            Volatile.Write(ref _client, client);
            Volatile.Write(ref _capturePlan, client is null ? null : capturePlan);
        }
        if (oldOwned is not null && !ReferenceEquals(oldOwned, ownedConfiguration)) oldOwned.Dispose();
    }

    internal static void SetStatus(VpnServiceStatus status) => Volatile.Write(ref _status, status);
}
