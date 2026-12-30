using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Threading;
using TsubasaSharp.Desktop.Core.State;
using TsubasaSharp.Mobile.Android.Platforms.Android;

namespace TsubasaSharp.Mobile.Android.Views;

public partial class MobileShellView : UserControl
{
    private readonly DispatcherTimer _vpnStatusTimer = new() { Interval = TimeSpan.FromMilliseconds(500) };

    public MobileShellView()
    {
        InitializeComponent();
        _vpnStatusTimer.Tick += (_, _) => RefreshVpnStatus();
        AttachedToVisualTree += (_, _) => { _vpnStatusTimer.Start(); RefreshVpnStatus(); };
        DetachedFromVisualTree += (_, _) => _vpnStatusTimer.Stop();
    }

    private void RefreshVpnStatus()
    {
        if (DataContext is not AndroidShellViewModel root) return;
        VpnServiceStatus status = TsubasaVpnHost.Status;
        string phase = root.Text["android.vpn.phase." + status.Phase.ToString().ToLowerInvariant()];
        VpnStatusText.Text = phase + " — " + status.Message;
        VpnDot.Fill = status.Phase switch
        {
            VpnPhase.Running => new SolidColorBrush(Color.Parse("#2E9B57")),
            VpnPhase.Error => new SolidColorBrush(Color.Parse("#C4314B")),
            VpnPhase.Starting => new SolidColorBrush(Color.Parse("#C98A00")),
            _ => new SolidColorBrush(Color.Parse("#8A8A8A")),
        };
    }

    private void OnCycleThemeClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not AndroidShellViewModel root) return;
        AppThemePreference next = root.Shell.Appearance.Preference switch
        {
            AppThemePreference.System => AppThemePreference.Light,
            AppThemePreference.Light => AppThemePreference.Dark,
            _ => AppThemePreference.System,
        };
        root.Shell.Appearance.SetPreference(next);
        App.ApplyAppearance(next);
    }

    private void OnStartVpnClick(object? sender, RoutedEventArgs e) => MainActivity.RequestVpnStart();

    private void OnStopVpnClick(object? sender, RoutedEventArgs e)
    {
        if (global::Android.App.Application.Context is { } context) TsubasaVpnService.RequestStop(context);
    }
}
