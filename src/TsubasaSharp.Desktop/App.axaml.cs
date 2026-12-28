using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Styling;
using TsubasaSharp.Desktop.Core.Composition;
using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.State;
using TsubasaSharp.Desktop.Core.ViewModels;

namespace TsubasaSharp.Desktop;

public partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            AppLocalizer localizer = AppLocalizer.CreateForCurrentCulture();
            string snapshotDirectory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "TsubasaSharp",
                "snapshots");
            DesktopShellServices services = DesktopShellServices.CreateLocal(
                localizer, snapshotDirectory, dispatcher: new AvaloniaUiDispatcher());
            MainWindowViewModel viewModel = new(services);

            ApplyAppearance(viewModel.Appearance.Preference);
            viewModel.Appearance.PreferenceChanged += (_, _) => ApplyAppearance(viewModel.Appearance.Preference);

            desktop.MainWindow = new MainWindow
            {
                DataContext = viewModel
            };
            desktop.Exit += (_, _) => viewModel.Runtime.DisposeAsync();
        }

        base.OnFrameworkInitializationCompleted();
    }

    /// <summary>Applies a stored appearance preference to the shared theme variant.</summary>
    public static void ApplyAppearance(AppThemePreference preference)
    {
        if (Current is null)
        {
            return;
        }

        Current.RequestedThemeVariant = preference switch
        {
            AppThemePreference.Light => ThemeVariant.Light,
            AppThemePreference.Dark => ThemeVariant.Dark,
            _ => ThemeVariant.Default,
        };
    }
}
