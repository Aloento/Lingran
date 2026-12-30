using TsubasaSharp.Mobile.iOS.Core;

namespace TsubasaSharp.Mobile.iOS.Platforms.Ios;

/// <summary>
/// App-side control seam for the packet tunnel. A future shared-config path installs a real
/// NETunnelProviderManager implementation; with no controller the app refuses to start and shows a
/// fail-closed status instead of pretending a tunnel exists. The tunnel itself runs in the separate
/// NetworkExtension process, not in this Avalonia app process.
/// </summary>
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
/// Process-local app-side VPN control point, the iOS counterpart of the Android TsubasaVpnHost. The
/// controller is null until shared L3 server/provider configuration exists. A null controller keeps
/// start fail-closed: no NetworkExtension request is sent, no tunnel is reported as running, and the
/// shell shows the explicit NotConfiguredMessage. This project never fabricates server settings or
/// signing credentials.
/// </summary>
public static class TsubasaVpnHost
{
    private static IIosVpnController? _controller;
    private static IosTunnelStatus _status = new(IosTunnelPhase.Stopped, IosTunnelSession.StoppedMessage);

    /// <summary>The latest non-secret app-side VPN status.</summary>
    public static IosTunnelStatus Status => Volatile.Read(ref _status);

    /// <summary>Installs a real provider-manager controller from the future shared configuration path.</summary>
    public static void Configure(IIosVpnController? controller)
    {
        Volatile.Write(ref _controller, controller);
        Volatile.Write(ref _status, new IosTunnelStatus(IosTunnelPhase.Stopped, IosTunnelSession.StoppedMessage));
    }

    /// <summary>Starts the configured tunnel, or records the explicit fail-closed status when unconfigured.</summary>
    public static async Task RequestStartAsync()
    {
        IIosVpnController? controller = Volatile.Read(ref _controller);
        if (controller is null)
        {
            Volatile.Write(ref _status, new IosTunnelStatus(IosTunnelPhase.Faulted, IosTunnelSession.NotConfiguredMessage));
            return;
        }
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

    /// <summary>Stops the configured tunnel, or records the stopped fail-closed status when unconfigured.</summary>
    public static async Task RequestStopAsync()
    {
        IIosVpnController? controller = Volatile.Read(ref _controller);
        if (controller is null)
        {
            Volatile.Write(ref _status, new IosTunnelStatus(IosTunnelPhase.Stopped, IosTunnelSession.StoppedMessage));
            return;
        }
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