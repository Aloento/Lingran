using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Styling;
using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Desktop.Services;

namespace Lingran.Desktop;

public partial class App : Application
{
    /// <summary>
    /// Explicit high-contrast variant. Avalonia 12 ships only Default/Light/Dark predefined variants;
    /// this key selects the HighContrast dictionary while framework controls inherit the dark fallback.
    /// </summary>
    public static ThemeVariant HighContrastVariant { get; } = new("HighContrast", ThemeVariant.Dark);

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            DesktopElevationHandoff? handoff = DesktopElevationHandoff.Take(desktop.Args ?? []);
            AppLocalizer localizer = AppLocalizer.CreateForCurrentCulture();
            string snapshotDirectory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Lingran",
                "snapshots");
            MainWindow? window = null;
            var importPlatform = new AvaloniaConfigImportPlatform(() => window);
            DesktopShellServices services = DesktopShellServices.CreateLocal(
                localizer, snapshotDirectory, dispatcher: new AvaloniaUiDispatcher(), importPlatform: importPlatform,
                privilege: new DesktopPrivilegeService());
            MainWindowViewModel viewModel = new(services);

            ApplyAppearance(viewModel.Appearance.Preference);
            viewModel.Appearance.PreferenceChanged += (_, _) => ApplyAppearance(viewModel.Appearance.Preference);

            window = new MainWindow
            {
                DataContext = viewModel
            };
            desktop.MainWindow = window;
            viewModel.Runtime.ElevationStarted += (_, _) => desktop.Shutdown();
            if (handoff is not null)
            {
                window.Opened += (_, _) => _ = RestoreElevatedSessionAsync(viewModel.Runtime, handoff);
            }
            desktop.Exit += (_, _) => viewModel.Runtime.DisposeAsync();
        }

        base.OnFrameworkInitializationCompleted();
    }

    private static async Task RestoreElevatedSessionAsync(RuntimeSessionViewModel runtime, DesktopElevationHandoff handoff)
    {
        try
        {
            await runtime.RestoreElevatedSessionAsync(handoff.ConfigurationJson, handoff.Options);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            // The runtime view model reports its own load/connect failures; never let an async void window
            // event handler surface an unobserved exception.
        }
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
            AppThemePreference.HighContrast => HighContrastVariant,
            _ => ThemeVariant.Default,
        };
    }
}
