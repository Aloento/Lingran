using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using TsubasaSharp.Desktop.Core.Composition;
using TsubasaSharp.Desktop.Core.Localization;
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
            DesktopShellServices services = DesktopShellServices.CreateLocal(localizer, snapshotDirectory);
            desktop.MainWindow = new MainWindow
            {
                DataContext = new MainWindowViewModel(services)
            };
        }

        base.OnFrameworkInitializationCompleted();
    }
}
