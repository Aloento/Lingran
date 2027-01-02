using Lingran.Desktop.Core.Infrastructure;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Mobile.Android.Platforms.Android;
using Lingran.Mobile.Core.Import;

namespace Lingran.Mobile.Android;

/// <summary>Android-only shell chrome over the shared desktop view models: localized VPN labels and configuration import.</summary>
public sealed class AndroidShellViewModel : ObservableObject
{
    private readonly AppLocalizer _text;

    public AndroidShellViewModel(MainWindowViewModel shell, AppLocalizer text, MobileConfigImportStore? importStore = null)
    {
        Shell = shell ?? throw new ArgumentNullException(nameof(shell));
        _text = text ?? throw new ArgumentNullException(nameof(text));
        Import = new MobileImportViewModel(importStore, key => _text[key], (key, args) => _text.Format(key, args), AndroidL3ClientRuntime.BeginReload);
        _text.LanguageChanged += (_, _) =>
        {
            Import.RefreshText();
            OnAllPropertiesChanged();
        };
    }

    /// <summary>The shared seven-module shell view model.</summary>
    public MainWindowViewModel Shell { get; }

    /// <summary>The active localizer (used by the view to localize service status labels).</summary>
    public AppLocalizer Text => _text;

    /// <summary>Shared mobile configuration import state bound by the shell import card.</summary>
    public MobileImportViewModel Import { get; }

    public string VpnTitle => _text["android.vpn.title"];

    public string VpnStartText => _text["android.vpn.start"];

    public string VpnStopText => _text["android.vpn.stop"];

    public string VpnNote => _text["android.vpn.note"];

    public string ModuleNote => _text["android.module.note"];
}
