using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Threading;
using TsubasaSharp.Desktop.Core.State;
using TsubasaSharp.Mobile.iOS.Core;
using TsubasaSharp.Mobile.iOS.Platforms.Ios;

namespace TsubasaSharp.Mobile.iOS.Views;

public partial class IosShellView : UserControl
{
    private readonly DispatcherTimer _vpnStatusTimer = new() { Interval = TimeSpan.FromMilliseconds(500) };

    public IosShellView()
    {
        InitializeComponent();
        _vpnStatusTimer.Tick += (_, _) => RefreshVpnStatus();
        AttachedToVisualTree += (_, _) => { _vpnStatusTimer.Start(); RefreshVpnStatus(); };
        DetachedFromVisualTree += (_, _) => _vpnStatusTimer.Stop();
    }

    private void RefreshVpnStatus()
    {
        if (DataContext is not IosShellViewModel root) return;
        IosTunnelStatus status = TsubasaVpnHost.Status;
        string phase = root.Text["ios.vpn.phase." + status.Phase.ToString().ToLowerInvariant()];
        VpnStatusText.Text = phase + " — " + status.Message;
        VpnDot.Fill = status.Phase switch
        {
            IosTunnelPhase.Running => new SolidColorBrush(Color.Parse("#2E9B57")),
            IosTunnelPhase.Faulted => new SolidColorBrush(Color.Parse("#C4314B")),
            IosTunnelPhase.Starting or IosTunnelPhase.Reasserting or IosTunnelPhase.Stopping => new SolidColorBrush(Color.Parse("#C98A00")),
            _ => new SolidColorBrush(Color.Parse("#8A8A8A")),
        };
    }

    private void OnCycleThemeClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not IosShellViewModel root) return;
        AppThemePreference next = root.Shell.Appearance.Preference switch
        {
            AppThemePreference.System => AppThemePreference.Light,
            AppThemePreference.Light => AppThemePreference.Dark,
            _ => AppThemePreference.System,
        };
        root.Shell.Appearance.SetPreference(next);
        App.ApplyAppearance(next);
    }

    private void OnStartVpnClick(object? sender, RoutedEventArgs e) => _ = TsubasaVpnHost.RequestStartAsync();

    private void OnStopVpnClick(object? sender, RoutedEventArgs e) => _ = TsubasaVpnHost.RequestStopAsync();
}