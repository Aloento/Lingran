using TsubasaSharp.Desktop.Core.Infrastructure;
using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.State;

namespace TsubasaSharp.Desktop.Core.ViewModels;

/// <summary>One top-level navigation entry, backed by the matching page view model.</summary>
public sealed class NavigationItemViewModel : ObservableObject
{
    private readonly AppLocalizer _text;

    /// <summary>Creates a navigation entry for a section and its page.</summary>
    public NavigationItemViewModel(AppSection section, string index, object page, AppLocalizer text)
    {
        _text = text ?? throw new ArgumentNullException(nameof(text));
        Section = section;
        Index = index ?? throw new ArgumentNullException(nameof(index));
        Page = page ?? throw new ArgumentNullException(nameof(page));
    }

    /// <summary>The target section.</summary>
    public AppSection Section { get; }

    /// <summary>A stable two-digit ordering label.</summary>
    public string Index { get; }

    /// <summary>The page view model shown when this entry is selected.</summary>
    public object Page { get; }

    /// <summary>The localized section title.</summary>
    public string Title => _text[AppSectionText.KeyPrefix(Section) + ".title"];

    /// <summary>The localized one-line section description.</summary>
    public string Description => _text[AppSectionText.KeyPrefix(Section) + ".description"];

    /// <summary>The localized page-header description shown below the title.</summary>
    public string PageDescription => _text[AppSectionText.PageKeyPrefix(Section) + ".description"];

    /// <summary>Refreshes both localized properties after a language switch.</summary>
    public void NotifyLanguageChanged() => OnAllPropertiesChanged();
}

internal static class AppSectionText
{
    public static string KeyPrefix(AppSection section) => section switch
    {
        AppSection.Dashboard => "nav.dashboard",
        AppSection.Network => "nav.network",
        AppSection.Nodes => "nav.nodes",
        AppSection.Policy => "nav.policy",
        AppSection.Insights => "nav.insights",
        AppSection.Tools => "nav.tools",
        AppSection.Settings => "nav.settings",
        _ => throw new ArgumentOutOfRangeException(nameof(section)),
    };

    public static string PageKeyPrefix(AppSection section) => section switch
    {
        AppSection.Dashboard => "page.dashboard",
        AppSection.Network => "page.network",
        AppSection.Nodes => "page.nodes",
        AppSection.Policy => "page.policy",
        AppSection.Insights => "page.insights",
        AppSection.Tools => "page.tools",
        AppSection.Settings => "page.settings",
        _ => throw new ArgumentOutOfRangeException(nameof(section)),
    };
}
