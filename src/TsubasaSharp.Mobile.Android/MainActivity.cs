using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Net;
using Android.OS;
using Avalonia.Android;
using TsubasaSharp.Mobile.Android.Platforms.Android;
using TsubasaSharp.Mobile.Core.L3;

namespace TsubasaSharp.Mobile.Android;

[Activity(
    Label = "Tsubasa Sharp",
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
    }

    protected override void OnDestroy()
    {
        if (ReferenceEquals(Current, this)) Current = null;
        base.OnDestroy();
    }

    /// <summary>Starts the VPN flow from the UI: fail closed if no L3 client, else request system consent.</summary>
    internal static void RequestVpnStart()
    {
        MainActivity? activity = Current;
        if (activity is null) return;
        if (TsubasaVpnHost.Client.Status.State == L3TunClientState.Unavailable)
        {
            TsubasaVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Error, TsubasaVpnHost.Client.Status.Message));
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
            TsubasaVpnHost.SetStatus(new VpnServiceStatus(VpnPhase.Error, "VPN consent was not granted."));
        }
    }

    private static void StartVpnService(Context context)
    {
        var intent = new Intent(context, typeof(TsubasaVpnService));
        intent.SetAction(TsubasaVpnService.ActionStart);
        context.StartForegroundService(intent);
    }
}
