using TsubasaSharp.Mobile.iOS.Core;

namespace TsubasaSharp.Mobile.iOS.Platforms.Ios;

/// <summary>App-side control seam for the packet tunnel. The production implementation uses NETunnelProviderManager; tests may inject a fake.</summary>
public interface IIosVpnController
{
    /// <summary>Starts the configured packet tunnel and returns when NetworkExtension accepted the request.</summary>
    Task StartAsync(CancellationToken cancellationToken = default);

    /// <summary>Requests that the packet tunnel stop.</summary>
    Task StopAsync(CancellationToken cancellationToken = default);

    /// <summary>Latest non-secret controller status.</summary>
    IosTunnelStatus Status { get; }
}

/// <summary>
/// Process-local app-side VPN control point, the iOS counterpart of the Android TsubasaVpnHost.
/// The production path is <see cref="IosVpnProviderController"/>: it validates the shared App Group
/// L3 configuration and starts/stops the packet-tunnel extension through NETunnelProviderManager.
/// Configure(null) restores that real production controller; it does not enable a fake success path.
/// Missing or invalid configuration fails closed with a sanitized error status before NetworkExtension
/// is asked to start anything.
/// </summary>
public static class TsubasaVpnHost
{
    private static readonly Lazy<IIosVpnController> DefaultController = new(static () => new IosVpnProviderController());
    private static IIosVpnController? _controller;
    private static IosTunnelStatus _status = new(IosTunnelPhase.Stopped, IosTunnelSession.StoppedMessage);

    /// <summary>The latest non-secret app-side VPN status.</summary>
    public static IosTunnelStatus Status => Volatile.Read(ref _status);

    /// <summary>Installs a test controller, or restores the default NETunnelProviderManager controller when null.</summary>
    public static void Configure(IIosVpnController? controller)
    {
        Volatile.Write(ref _controller, controller);
        Volatile.Write(ref _status, new IosTunnelStatus(IosTunnelPhase.Stopped, IosTunnelSession.StoppedMessage));
    }

    /// <summary>Starts the configured tunnel through the production controller, or records a sanitized failure status.</summary>
    public static async Task RequestStartAsync()
    {
        IIosVpnController controller = Volatile.Read(ref _controller) ?? DefaultController.Value;
        Volatile.Write(ref _status, new IosTunnelStatus(IosTunnelPhase.Starting, "Requesting the iOS packet tunnel from NetworkExtension."));
        try
        {
            await controller.StartAsync().ConfigureAwait(false);
            Volatile.Write(ref _status, controller.Status);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            Volatile.Write(ref _status, new IosTunnelStatus(IosTunnelPhase.Faulted, "iOS VPN start failed: " + exception.Message));
        }
    }

    /// <summary>Stops the configured tunnel through the production controller, or records a sanitized failure status.</summary>
    public static async Task RequestStopAsync()
    {
        IIosVpnController controller = Volatile.Read(ref _controller) ?? DefaultController.Value;
        Volatile.Write(ref _status, new IosTunnelStatus(IosTunnelPhase.Stopping, "Stopping the iOS packet tunnel."));
        try
        {
            await controller.StopAsync().ConfigureAwait(false);
            Volatile.Write(ref _status, controller.Status);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            Volatile.Write(ref _status, new IosTunnelStatus(IosTunnelPhase.Faulted, "iOS VPN stop failed: " + exception.Message));
        }
    }
}
