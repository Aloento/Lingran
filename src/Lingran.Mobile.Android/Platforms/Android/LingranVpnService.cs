using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Net;
using Android.OS;
using Lingran.L3;
using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Tun;

namespace Lingran.Mobile.Android.Platforms.Android;

/// <summary>
/// Android VpnService foreground host. Lifecycle state, duplicate-start coalescing, latest start-id
/// bookkeeping and cancellation of pending starts live in <see cref="VpnServiceController"/>;
/// this class supplies the Android platform operations (foreground notification, StopSelf, status
/// publication and VpnService.Builder TUN establishment) and delegates every callback to it.
/// Inside the real session's beforeConfirm hook (after OFFER validation, before CONFIRM)
/// AndroidTunBinder builds the OS tunnel from the L3LeaseSnapshot via VpnService.Builder.establish()
/// and wraps the fd in PosixTunDevice (the shared L3 IL3TunDevice). Starting is fail-closed: while
/// LingranVpnHost has no configured client the controller stops before establishing a TUN device,
/// and a failed start or unexpected session termination releases the session/fd, shows Error and
/// stops capturing. Capture is driven by the installed capture plan: full capture installs
/// IPv4+IPv6 default routes plus an in-tunnel fail-closed DNS placeholder (192.0.2.53); split
/// capture installs only configured non-default routes, captures only route families (which may
/// omit IPv6), and configures no VPN DNS server. The lease family mask must equal the plan's
/// required families before CONFIRM. The app's own relay sockets are excluded from the VPN.
/// </summary>
[Service(
    Name = "to.aloen.lingran.LingranVpnService",
    Exported = false,
    Permission = "android.permission.BIND_VPN_SERVICE",
    ForegroundServiceType = ForegroundService.TypeSpecialUse)]
[IntentFilter(new[] { "android.net.VpnService" })]
public sealed class LingranVpnService : VpnService
{
    public const string ActionStart = "to.aloen.lingran.action.START_VPN";
    public const string ActionStop = "to.aloen.lingran.action.STOP_VPN";
    private const string NotificationChannelId = "lingran.vpn";
    private const int NotificationId = 0x7A51;

    private VpnServiceController? _controller;

    /// <summary>Asks a running service to stop; safe to call from the UI thread.</summary>
    public static void RequestStop(Context context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var intent = new Intent(context, typeof(LingranVpnService));
        intent.SetAction(ActionStop);
        context.StartService(intent);
    }

    /// <inheritdoc />
    public override void OnCreate()
    {
        base.OnCreate();
        CreateNotificationChannel();
        _controller = new VpnServiceController(new AndroidVpnServicePlatform(this), VpnReconnectPolicy.AndroidDefault);
    }

    /// <inheritdoc />
    public override StartCommandResult OnStartCommand(Intent? intent, StartCommandFlags flags, int startId)
    {
        VpnServiceController? controller = _controller;
        if (controller is null) return StartCommandResult.NotSticky;
        if (string.Equals(intent?.Action, ActionStop, StringComparison.Ordinal))
        {
            // ActionStop is a real startService()/PendingIntent delivery with its own latest start id;
            // record it before cleanup so StopSelf(startId) is accepted by Android.
            _ = controller.StopAsync(startId, "Stopped by user.", stopService: true);
            return StartCommandResult.NotSticky;
        }

        // StartAsync calls StartForeground synchronously for every Start command (including
        // coalesced duplicates), satisfying the startForegroundService() five-second contract.
        _ = controller.StartAsync(startId);
        return StartCommandResult.NotSticky;
    }

    /// <summary>The system revoked VPN consent (another VPN started or the user removed it).</summary>
    public override void OnRevoke()
    {
        _ = _controller?.StopAsync("VPN permission was revoked.", stopService: true);
        base.OnRevoke();
    }

    /// <inheritdoc />
    public override void OnDestroy()
    {
        _ = _controller?.StopAsync("Service destroyed.", stopService: false);
        base.OnDestroy();
    }

    private void StartForegroundCompat(Notification notification)
    {
        if (OperatingSystem.IsAndroidVersionAtLeast(34)) StartForeground(NotificationId, notification, ForegroundService.TypeSpecialUse);
        else StartForeground(NotificationId, notification);
    }

    private void StopForegroundCompat() => StopForeground(StopForegroundFlags.Remove);

    private void CreateNotificationChannel()
    {
        if (!OperatingSystem.IsAndroidVersionAtLeast(26)) return;
        var manager = (NotificationManager?)GetSystemService(NotificationService);
        if (manager is null) return;
        var channel = new NotificationChannel(NotificationChannelId, "Lingran VPN", NotificationImportance.Low)
        {
            Description = "Lingran VPN foreground service",
        };
        manager.CreateNotificationChannel(channel);
    }

    private Notification BuildNotification(string text)
    {
        var stopIntent = new Intent(this, typeof(LingranVpnService));
        stopIntent.SetAction(ActionStop);
        PendingIntent stopPending = PendingIntent.GetService(this, 1, stopIntent, PendingIntentFlags.UpdateCurrent | PendingIntentFlags.Immutable)!;
        int iconId = global::Android.Resource.Drawable.StatSysDownload;
        var stopAction = new Notification.Action.Builder(
            global::Android.Graphics.Drawables.Icon.CreateWithResource(this, iconId), new Java.Lang.String("Stop"), stopPending).Build();
        var builder = new Notification.Builder(this, NotificationChannelId)
            .SetContentTitle("Lingran")
            .SetContentText(text)
            .SetSmallIcon(iconId)
            .SetOngoing(true)
            .AddAction(stopAction!);
        return builder.Build()!;
    }

    private void NotifyCompat(string text)
    {
        try
        {
            var manager = (NotificationManager?)GetSystemService(NotificationService);
            manager?.Notify(NotificationId, BuildNotification(text));
        }
        catch (Exception) { /* A suppressed notification must not tear down the service. */ }
    }

    private sealed class AndroidVpnServicePlatform : IVpnServicePlatform, IClientHostTunPlatform
    {
        private readonly LingranVpnService _service;

        public AndroidVpnServicePlatform(LingranVpnService service) => _service = service;

        public IL3TunClient? Client => LingranVpnHost.Client;

        public string? StartupNotice => LingranVpnHost.DataPlaneNotice;

        public ValueTask<IL3TunDevice> EstablishTunAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            PosixTunDevice device = AndroidTunBinder.Establish(_service, lease, LingranVpnHost.CapturePlan, "Lingran");
            return ValueTask.FromResult<IL3TunDevice>(device);
        }

        public ValueTask<IL3TunDevice> EstablishGlobalTunAsync(MobileGlobalTunPlan plan, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            PosixTunDevice device = AndroidTunBinder.EstablishGlobal(_service, plan);
            return ValueTask.FromResult<IL3TunDevice>(device);
        }

        public void StartForeground(string text) => _service.StartForegroundCompat(_service.BuildNotification(text));

        public void StopForeground() => _service.StopForegroundCompat();

        public void Notify(string text) => _service.NotifyCompat(text);

        public void StopService(int? startId)
        {
            if (startId is int id) _service.StopSelf(id);
            else _service.StopSelf();
        }

        public void PublishStatus(VpnControllerPhase phase, string message)
        {
            VpnPhase mapped = phase switch
            {
                VpnControllerPhase.Starting => VpnPhase.Starting,
                VpnControllerPhase.Running => VpnPhase.Running,
                VpnControllerPhase.Error => VpnPhase.Error,
                _ => VpnPhase.Stopped,
            };
            LingranVpnHost.SetStatus(new VpnServiceStatus(mapped, message));
        }
    }
}
