using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Net;
using Android.OS;
using TsubasaSharp.L3;
using TsubasaSharp.Mobile.Core.L3;
using TsubasaSharp.Mobile.Core.Tun;

namespace TsubasaSharp.Mobile.Android.Platforms.Android;

/// <summary>
/// Android VpnService scaffold. A foreground service starts the shared IL3TunClient; inside the
/// client's beforeConfirm hook (after OFFER validation, before CONFIRM) AndroidTunBinder builds
/// the OS tunnel with VpnService.Builder.establish() and wraps the fd in PosixTunDevice, the
/// local build-compatible IL3TunDevice seam. The service never fabricates tunnel state: when the
/// installed client is unavailable it stops before establishing a TUN device. DNS and IPv6 are
/// fail-closed: DNS points inside the tunnel and IPv6 is always captured (offered lease or a
/// blackhole ULA) so IPv6 cannot leak; the app's own relay sockets are excluded from the VPN.
/// </summary>
[Service(
    Name = "to.aloen.tsubasasharp.TsubasaVpnService",
    Exported = false,
    Permission = "android.permission.BIND_VPN_SERVICE",
    ForegroundServiceType = ForegroundService.TypeSpecialUse)]
[IntentFilter(new[] { "android.net.VpnService" })]
[MetaData("android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE", Value = "Tsubasa Sharp captures device traffic into its user-space ts1-quic-l3/1 tunnel client.")]
public sealed class TsubasaVpnService : VpnService
{
    public const string ActionStart = "to.aloen.tsubasasharp.action.START_VPN";
    public const string ActionStop = "to.aloen.tsubasasharp.action.STOP_VPN";
    private const string NotificationChannelId = "tsubasasharp.vpn";
    private const int NotificationId = 0x7A51;

    private readonly SemaphoreSlim _gate = new(1, 1);
    private PosixTunDevice? _device;
    private CancellationTokenSource? _runCts;
    private bool _tunnelStarted;

    /// <summary>Asks a running service to stop; safe to call from the UI thread.</summary>
    public static void RequestStop(Context context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var intent = new Intent(context, typeof(TsubasaVpnService));
        intent.SetAction(ActionStop);
        context.StartService(intent);
    }

    /// <inheritdoc />
    public override void OnCreate()
    {
        base.OnCreate();
        CreateNotificationChannel();
    }

    /// <inheritdoc />
    public override StartCommandResult OnStartCommand(Intent? intent, StartCommandFlags flags, int startId)
    {
        if (string.Equals(intent?.Action, ActionStop, StringComparison.Ordinal))
        {
            _ = Task.Run(() => StopTunnelAsync("Stopped by user.", stopService: true));
            return StartCommandResult.NotSticky;
        }

        // startForegroundService() requires a foreground notification within five seconds.
        StartForegroundCompat(BuildNotification("Starting Tsubasa VPN\u2026"));
        TsubasaVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Starting, "Negotiating the L3 lease; TUN is established only before CONFIRM."));
        _ = Task.Run(() => StartTunnelAsync(startId));
        return StartCommandResult.NotSticky;
    }

    /// <summary>The system revoked VPN consent (another VPN started or the user removed it).</summary>
    public override void OnRevoke()
    {
        _ = Task.Run(() => StopTunnelAsync("VPN permission was revoked.", stopService: true));
        base.OnRevoke();
    }

    /// <inheritdoc />
    public override void OnDestroy()
    {
        _ = Task.Run(() => StopTunnelAsync("Service destroyed.", stopService: false));
        base.OnDestroy();
    }

    private async Task StartTunnelAsync(int startId)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_tunnelStarted) return;
            IL3TunClient client = TsubasaVpnHost.Client;
            if (client.Status.State == L3TunClientState.Unavailable)
            {
                await FailAsync(startId, client.Status.Message).ConfigureAwait(false);
                return;
            }

            _runCts = new CancellationTokenSource();
            ValueTask<IL3TunDevice> EstablishTun(VpnTunnelOffer offer, CancellationToken cancellationToken)
            {
                cancellationToken.ThrowIfCancellationRequested();
                IL3TunDevice device = AndroidTunBinder.Establish(this, offer, "Tsubasa Sharp");
                _device = (PosixTunDevice)device;
                return ValueTask.FromResult(device);
            }

            try
            {
                await client.StartAsync(EstablishTun, _runCts.Token).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                await FailAsync(startId, "L3 client failed to start: " + exception.Message).ConfigureAwait(false);
                return;
            }

            _tunnelStarted = true;
            TsubasaVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Running, "L3 lease confirmed; the TUN fd is owned by the shared L3 client."));
            Notify("Tsubasa VPN is running.");
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task FailAsync(int startId, string message)
    {
        await CleanupAsync().ConfigureAwait(false);
        TsubasaVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Error, message));
        Notify("Tsubasa VPN could not start: " + message);
        StopForegroundCompat();
        StopSelf(startId);
    }

    private async Task StopTunnelAsync(string reason, bool stopService)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            bool wasActive = _tunnelStarted || _device is not null;
            await CleanupAsync().ConfigureAwait(false);
            if (wasActive) TsubasaVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Stopped, reason));
            StopForegroundCompat();
            if (stopService) StopSelf();
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task CleanupAsync()
    {
        CancellationTokenSource? cts = _runCts;
        _runCts = null;
        if (cts is not null)
        {
            try { cts.Cancel(); } catch (ObjectDisposedException) { }
        }
        if (_tunnelStarted)
        {
            _tunnelStarted = false;
            try { await TsubasaVpnHost.Client.StopAsync().ConfigureAwait(false); }
            catch (Exception) { /* Status is reported by the caller; never mask the cleanup result. */ }
        }
        if (cts is not null) cts.Dispose();
        PosixTunDevice? device = _device;
        _device = null;
        if (device is not null) await device.DisposeAsync().ConfigureAwait(false);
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
        var channel = new NotificationChannel(NotificationChannelId, "Tsubasa VPN", NotificationImportance.Low)
        {
            Description = "Tsubasa Sharp VPN foreground service",
        };
        manager.CreateNotificationChannel(channel);
    }

    private Notification BuildNotification(string text)
    {
        var stopIntent = new Intent(this, typeof(TsubasaVpnService));
        stopIntent.SetAction(ActionStop);
        PendingIntent stopPending = PendingIntent.GetService(this, 1, stopIntent, PendingIntentFlags.UpdateCurrent | PendingIntentFlags.Immutable)!;
        int iconId = global::Android.Resource.Drawable.StatSysDownload;
        var stopAction = new Notification.Action.Builder(
            global::Android.Graphics.Drawables.Icon.CreateWithResource(this, iconId), new Java.Lang.String("Stop"), stopPending).Build();
        var builder = new Notification.Builder(this, NotificationChannelId)
            .SetContentTitle("Tsubasa Sharp")
            .SetContentText(text)
            .SetSmallIcon(iconId)
            .SetOngoing(true)
            .AddAction(stopAction!);
        return builder.Build()!;
    }

    private void Notify(string text)
    {
        try
        {
            var manager = (NotificationManager?)GetSystemService(NotificationService);
            manager?.Notify(NotificationId, BuildNotification(text));
        }
        catch (Exception) { /* A suppressed notification must not tear down the service. */ }
    }
}
