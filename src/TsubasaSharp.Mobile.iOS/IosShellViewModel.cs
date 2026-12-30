using TsubasaSharp.Desktop.Core.Infrastructure;
using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.ViewModels;

namespace TsubasaSharp.Mobile.iOS;

/// <summary>iOS-only shell chrome over the shared desktop view models: localized VPN labels and section note.</summary>
public sealed class IosShellViewModel : ObservableObject
{
    private readonly AppLocalizer _text;

    public IosShellViewModel(MainWindowViewModel shell, AppLocalizer text)
    {
        Shell = shell ?? throw new ArgumentNullException(nameof(shell));
        _text = text ?? throw new ArgumentNullException(nameof(text));
        _text.LanguageChanged += (_, _) => OnAllPropertiesChanged();
    }

    /// <summary>The shared seven-module shell view model.</summary>
    public MainWindowViewModel Shell { get; }

    /// <summary>The active localizer (used by the view to localize VPN phase labels).</summary>
    public AppLocalizer Text => _text;

    public string VpnTitle => _text["ios.vpn.title"];

    public string VpnStartText => _text["ios.vpn.start"];

    public string VpnStopText => _text["ios.vpn.stop"];

    public string VpnNote => _text["ios.vpn.note"];

    public string ModuleNote => _text["ios.module.note"];
}