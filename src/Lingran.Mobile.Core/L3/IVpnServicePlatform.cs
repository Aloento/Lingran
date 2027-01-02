using Lingran.L3;

namespace Lingran.Mobile.Core.L3;

/// <summary>Platform-neutral lifecycle phase published by <see cref="VpnServiceController"/>.</summary>
public enum VpnControllerPhase
{
    Stopped,
    Starting,
    Running,
    Error,
}

/// <summary>
/// Platform boundary implemented by the Android foreground service: notification/foreground operations,
/// VpnService.Builder TUN establishment and status publication. All members are invoked under the
/// controller's short lifecycle lock and must not call back into the controller synchronously.
/// </summary>
public interface IVpnServicePlatform
{
    /// <summary>The shared L3 tunnel client or ClientHost TUN client registered by the composition root, or null when unconfigured.</summary>
    IL3TunClient? Client { get; }

    /// <summary>
    /// Optional non-secret data-plane or fallback notice shown with Starting/Running statuses. Null for
    /// the unchanged legacy path. Implementations must be non-blocking and must not call back into the controller.
    /// </summary>
    string? StartupNotice => null;

    /// <summary>Establishes the OS TUN from the lease offered during beforeConfirm.</summary>
    ValueTask<IL3TunDevice> EstablishTunAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken);

    /// <summary>Enters/stays in the foreground with a notification carrying <paramref name="text"/>.</summary>
    void StartForeground(string text);

    /// <summary>Leaves the foreground and removes the notification.</summary>
    void StopForeground();

    /// <summary>Updates the foreground notification text.</summary>
    void Notify(string text);

    /// <summary>
    /// Stops the service: with <paramref name="startId"/> calls StopSelf(startId) (Android accepts it
    /// only when it is the latest start id delivered to OnStartCommand); with null calls StopSelf()
    /// for lifecycle callbacks that did not deliver a new start id.
    /// </summary>
    void StopService(int? startId);

    /// <summary>Publishes the service phase for the UI.</summary>
    void PublishStatus(VpnControllerPhase phase, string message);
}