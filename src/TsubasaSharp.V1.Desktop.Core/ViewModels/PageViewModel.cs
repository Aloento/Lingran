using TsubasaSharp.V1.Desktop.Core.Infrastructure;
using TsubasaSharp.V1.Desktop.Core.Localization;

namespace TsubasaSharp.V1.Desktop.Core.ViewModels;

/// <summary>Base class for pages: localizes reactive getters and forwards language changes.</summary>
public abstract class PageViewModel : ObservableObject
{
    /// <summary>Creates a page and subscribes it to the shared localizer.</summary>
    protected PageViewModel(AppLocalizer text)
    {
        Text = text ?? throw new ArgumentNullException(nameof(text));
        Text.LanguageChanged += OnLanguageChanged;
    }

    /// <summary>The shared localizer used by derived pages.</summary>
    protected AppLocalizer Text { get; }

    private void OnLanguageChanged(object? sender, EventArgs e)
    {
        OnLanguageChangedCore();
        OnAllPropertiesChanged();
    }

    /// <summary>Lets pages notify child view models that also keep localized text.</summary>
    protected virtual void OnLanguageChangedCore()
    {
    }
}
