using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Styling;
using Foundation;
using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Mobile.Core.Import;
using Lingran.Mobile.iOS.Core;
using Lingran.Mobile.iOS.Platforms.Ios;
using Lingran.Mobile.iOS.Views;

namespace Lingran.Mobile.iOS;

public partial class App : Avalonia.Application
{
    private IosShellViewModel? _shell;

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is ISingleViewApplicationLifetime singleView)
        {
            AppLocalizer localizer = AppLocalizer.CreateForCurrentCulture();
            string snapshotDirectory = Path.Combine(SnapshotRoot(), "snapshots");
            DesktopShellServices services = DesktopShellServices.CreateLocal(
                localizer, snapshotDirectory, dispatcher: new IosUiDispatcher());
            var shell = new MainWindowViewModel(services);
            _shell = new IosShellViewModel(shell, localizer, CreateImportStore());
            singleView.MainView = new IosShellView { DataContext = _shell };
            ApplyAppearance(shell.Appearance.Preference);
            shell.Appearance.PreferenceChanged += (_, _) => ApplyAppearance(shell.Appearance.Preference);
        }

        base.OnFrameworkInitializationCompleted();
    }

    /// <summary>Applies the shared appearance preference to the Avalonia application.</summary>
    public static void ApplyAppearance(AppThemePreference preference)
    {
        if (Current is null) return;
        Current.RequestedThemeVariant = preference switch
        {
            AppThemePreference.Light => ThemeVariant.Light,
            AppThemePreference.Dark => ThemeVariant.Dark,
            _ => ThemeVariant.Default,
        };
    }

    private static string SnapshotRoot()
    {
        string root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return string.IsNullOrWhiteSpace(root) ? Path.GetTempPath() : root;
    }

    private static MobileConfigImportStore? CreateImportStore()
    {
        try
        {
            NSUrl? container = NSFileManager.DefaultManager.GetContainerUrl(IosL3AppGroup.Identifier);
            string? root = container?.Path;
            if (string.IsNullOrWhiteSpace(root))
            {
                return null;
            }

            IosL3ConfigPaths paths = IosL3AppGroup.CreatePaths(root);
            return new MobileConfigImportStore(paths.ConfigPath, paths.TrustRootPemPath);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException
            or PathTooLongException or System.Security.SecurityException)
        {
            return null;
        }
    }
}
