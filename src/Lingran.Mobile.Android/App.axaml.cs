using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Styling;
using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Mobile.Android.Platforms.Android;
using Lingran.Mobile.Android.Views;
using Lingran.Mobile.Core.Import;
using Lingran.Mobile.Core.L3;

namespace Lingran.Mobile.Android;

public partial class App : Avalonia.Application
{
    private AndroidShellViewModel? _shell;

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is ISingleViewApplicationLifetime singleView)
        {
            AppLocalizer localizer = AppLocalizer.CreateForCurrentCulture();
            string snapshotDirectory = Path.Combine(SnapshotRoot(), "snapshots");
            DesktopShellServices services = DesktopShellServices.CreateLocal(
                localizer, snapshotDirectory, dispatcher: new AndroidUiDispatcher());
            var shell = new MainWindowViewModel(services);
            _shell = new AndroidShellViewModel(shell, localizer, CreateImportStore());
            singleView.MainView = new MobileShellView { DataContext = _shell };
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
        string? files = global::Android.App.Application.Context?.FilesDir?.AbsolutePath;
        return string.IsNullOrWhiteSpace(files)
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : files;
    }

    private static MobileConfigImportStore? CreateImportStore()
    {
        try
        {
            string directory = AndroidL3ClientRuntime.ConfigurationDirectory;
            return new MobileConfigImportStore(
                Path.Combine(directory, MobileL3ConfigurationLoader.ConfigurationFileName),
                Path.Combine(directory, MobileL3ConfigurationLoader.TrustRootFileName));
        }
        catch (Exception exception) when (exception is InvalidOperationException or ArgumentException or NotSupportedException
            or PathTooLongException or System.Security.SecurityException)
        {
            return null;
        }
    }
}
