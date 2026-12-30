using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Styling;
using TsubasaSharp.Desktop.Core.Composition;
using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.State;
using TsubasaSharp.Desktop.Core.ViewModels;
using TsubasaSharp.Mobile.iOS.Platforms.Ios;
using TsubasaSharp.Mobile.iOS.Views;

namespace TsubasaSharp.Mobile.iOS;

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
            _shell = new IosShellViewModel(shell, localizer);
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
}