using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Lingran.Config;
using Lingran.Desktop.Core.State;
using Lingran.Mobile.iOS.Core;
using Lingran.Mobile.iOS.Platforms.Ios;
using Lingran.Mobile.Core.Configuration;
using Lingran.Mobile.Core.Import;
using Lingran.Mobile.Core.L3;

namespace Lingran.Mobile.iOS.Views;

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
        IosTunnelStatus status = LingranVpnHost.Status;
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

    private void OnStartVpnClick(object? sender, RoutedEventArgs e) => _ = LingranVpnHost.RequestStartAsync();

    private void OnStopVpnClick(object? sender, RoutedEventArgs e) => _ = LingranVpnHost.RequestStopAsync();

    private async void OnPickConfigFileClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not IosShellViewModel root) return;
        TopLevel? topLevel = TopLevel.GetTopLevel(this);
        if (topLevel is null)
        {
            root.Import.ReportUnavailable();
            return;
        }

        try
        {
            var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = root.Import.PickFileText,
                AllowMultiple = false,
                FileTypeFilter = new[]
                {
                    new FilePickerFileType(root.Text["settings.file.filterName"])
                    {
                        Patterns = new[] { "*.json" },
                        MimeTypes = new[] { "application/json" },
                    },
                },
            });
            if (files.Count == 0) return;
            Stream? stream = await files[0].OpenReadAsync();
            if (stream is null)
            {
                root.Import.ReportReadError("mobile.import.error.read");
                return;
            }

            await using (stream)
            {
                MobileImportFileRead read = await MobileImportFile.ReadBoundedAsync(stream, ConfigLimits.MaxDocumentBytes);
                if (!read.IsSuccess || read.Bytes is null)
                {
                    root.Import.ReportReadError(read.ErrorCode);
                    return;
                }

                root.Import.LoadConfigFromBytes(read.Bytes);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            root.Import.ReportUnavailable();
        }
    }

    private async void OnPasteConfigClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not IosShellViewModel root) return;
        TopLevel? topLevel = TopLevel.GetTopLevel(this);
        IClipboard? clipboard = topLevel?.Clipboard;
        if (clipboard is null)
        {
            root.Import.ReportUnavailable();
            return;
        }

        try
        {
            string? text = await clipboard.TryGetTextAsync();
            root.Import.ApplyClipboardText(text);
        }
        catch (Exception)
        {
            root.Import.ReportUnavailable();
        }
    }

    private async void OnConfirmImportClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not IosShellViewModel root) return;
        await root.Import.ConfirmConfigAsync();
    }

    private async void OnPickTrustRootsClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not IosShellViewModel root) return;
        TopLevel? topLevel = TopLevel.GetTopLevel(this);
        if (topLevel is null)
        {
            root.Import.ReportUnavailable();
            return;
        }

        try
        {
            var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = root.Import.TrustPickText,
                AllowMultiple = false,
                FileTypeFilter = new[]
                {
                    new FilePickerFileType(root.Text["mobile.import.trust.filterName"])
                    {
                        Patterns = new[] { "*.pem" },
                        MimeTypes = new[] { "application/x-pem-file", "application/x-x509-ca-cert", "text/plain" },
                    },
                },
            });
            if (files.Count == 0) return;
            Stream? stream = await files[0].OpenReadAsync();
            if (stream is null)
            {
                root.Import.ReportReadError("mobile.import.error.read");
                return;
            }

            await using (stream)
            {
                MobileImportFileRead read = await MobileImportFile.ReadBoundedAsync(stream, MobileClientFiles.MaxTrustRootBytes);
                if (!read.IsSuccess || read.Bytes is null)
                {
                    root.Import.ReportReadError(read.ErrorCode);
                    return;
                }

                root.Import.PreviewTrustRoots(read.Bytes);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            root.Import.ReportUnavailable();
        }
    }

    private async void OnConfirmTrustRootsClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not IosShellViewModel root) return;
        await root.Import.ConfirmTrustRootsAsync();
    }
}
