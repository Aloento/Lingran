using TsubasaSharp.Desktop.Core.Infrastructure;
using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.ViewModels;

namespace TsubasaSharp.Mobile.Android;

/// <summary>Android-only shell chrome over the shared desktop view models: localized VPN labels and section note.</summary>
public sealed class AndroidShellViewModel : ObservableObject
{
    private readonly AppLocalizer _text;

    public AndroidShellViewModel(MainWindowViewModel shell, AppLocalizer text)
    {
        Shell = shell ?? throw new ArgumentNullException(nameof(shell));
        _text = text ?? throw new ArgumentNullException(nameof(text));
        _text.LanguageChanged += (_, _) => OnAllPropertiesChanged();
    }

    /// <summary>The shared seven-module shell view model.</summary>
    public MainWindowViewModel Shell { get; }

    /// <summary>The active localizer (used by the view to localize service status labels).</summary>
    public AppLocalizer Text => _text;

    public string VpnTitle => _text["android.vpn.title"];

    public string VpnStartText => _text["android.vpn.start"];

    public string VpnStopText => _text["android.vpn.stop"];

    public string VpnNote => _text["android.vpn.note"];

    public string ModuleNote => _text["android.module.note"];
}
