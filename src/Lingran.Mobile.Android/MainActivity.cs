using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Net;
using Android.OS;
using Avalonia.Android;
using Lingran.Mobile.Android.Platforms.Android;

namespace Lingran.Mobile.Android;

[Activity(
    Label = "Lingran",
    Theme = "@style/MyTheme.NoActionBar",
    MainLauncher = true,
    ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.ScreenSize | ConfigChanges.UiMode | ConfigChanges.SmallestScreenSize | ConfigChanges.KeyboardHidden)]
public sealed class MainActivity : AvaloniaMainActivity
{
    internal const int VpnConsentRequestCode = 0x7A51;

    internal static MainActivity? Current { get; private set; }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
        Current = this;
        base.OnCreate(savedInstanceState);
        // Load shared client v1 configuration + trust roots from the app-private files/l3 directory.
        AndroidL3ClientRuntime.BeginReload();
    }

    protected override void OnDestroy()
    {
        if (ReferenceEquals(Current, this)) Current = null;
        base.OnDestroy();
    }

    /// <summary>
    /// Starts the VPN flow from the UI: reloads the app-private L3 configuration when no client is
    /// installed (so a newly provisioned client.json is picked up without restarting), then requests
    /// system VPN consent and starts the foreground service. A missing/invalid configuration or
    /// unavailable native runtime remains fail-closed with a safe status and never requests consent.
    /// </summary>
    internal static void RequestVpnStart()
    {
        MainActivity? activity = Current;
        if (activity is null) return;
        if (LingranVpnHost.Client is null)
        {
            LingranVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Starting, "Loading L3 configuration…"));
            _ = ReloadAndThenStartAsync(activity);
            return;
        }

        RequestVpnStartCore(activity);
    }

    private static async Task ReloadAndThenStartAsync(MainActivity activity)
    {
        try { await AndroidL3ClientRuntime.ReloadAsync().ConfigureAwait(false); }
        catch (Exception) { /* ReloadAsync publishes safe diagnostics; re-check status below. */ }
        activity.RunOnUiThread(() =>
        {
            if (!ReferenceEquals(Current, activity)) return;
            if (LingranVpnHost.Client is null)
            {
                VpnServiceStatus status = LingranVpnHost.Status;
                if (status.Phase != VpnPhase.Error)
                    LingranVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Error, LingranVpnHost.NotConfiguredMessage));
                return;
            }
            RequestVpnStartCore(activity);
        });
    }

    private static void RequestVpnStartCore(MainActivity activity)
    {
        if (LingranVpnHost.Client is null)
        {
            LingranVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Error, LingranVpnHost.NotConfiguredMessage));
            return;
        }

        Intent? consent = VpnService.Prepare(activity);
        if (consent is not null)
        {
            activity.StartActivityForResult(consent, VpnConsentRequestCode);
            return;
        }

        StartVpnService(activity);
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
        base.OnActivityResult(requestCode, resultCode, data);
        if (requestCode != VpnConsentRequestCode) return;
        if (resultCode == Result.Ok)
        {
            if (Current is { } activity) StartVpnService(activity);
        }
        else
        {
            LingranVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Error, "VPN consent was not granted."));
        }
    }

    private static void StartVpnService(Context context)
    {
        var intent = new Intent(context, typeof(LingranVpnService));
        intent.SetAction(LingranVpnService.ActionStart);
        context.StartForegroundService(intent);
    }
}
