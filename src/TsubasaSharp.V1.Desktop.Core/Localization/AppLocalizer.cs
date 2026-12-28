using System.Globalization;

namespace TsubasaSharp.V1.Desktop.Core.Localization;

/// <summary>Owns the current interface language and the keyed text catalog.</summary>
public sealed class AppLocalizer
{
    private readonly IReadOnlyDictionary<string, LocalizedText> _texts;

    /// <summary>Creates a localizer for a language and a text catalog.</summary>
    public AppLocalizer(AppLanguage language, IReadOnlyDictionary<string, LocalizedText>? texts = null)
    {
        _texts = texts ?? AppLocalizerCatalog.Texts;
        Language = language;
    }

    /// <summary>The current interface language.</summary>
    public AppLanguage Language { get; private set; }

    /// <summary>Raised after the language changed.</summary>
    public event EventHandler? LanguageChanged;

    /// <summary>Returns the text for a key, or the key itself when it is unknown.</summary>
    public string this[string key] => Get(key);

    /// <summary>Returns the text for a key, or the key itself when it is unknown.</summary>
    public string Get(string key) =>
        _texts.TryGetValue(key, out LocalizedText? text) ? text.For(Language) : key;

    /// <summary>Formats a localized template with invariant culture arguments.</summary>
    public string Format(string key, params object?[] args) =>
        string.Format(CultureInfo.InvariantCulture, Get(key), args);

    /// <summary>Changes the language and notifies subscribed view models.</summary>
    public void SetLanguage(AppLanguage language)
    {
        if (Language == language)
        {
            return;
        }

        Language = language;
        LanguageChanged?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Switches between English and Simplified Chinese.</summary>
    public void ToggleLanguage() => SetLanguage(Language == AppLanguage.English ? AppLanguage.Chinese : AppLanguage.English);

    /// <summary>Maps a UI culture to a supported language; non-Chinese cultures fall back to English.</summary>
    public static AppLanguage DetectLanguage(CultureInfo culture) =>
        culture.TwoLetterISOLanguageName.Equals("zh", StringComparison.OrdinalIgnoreCase)
            ? AppLanguage.Chinese
            : AppLanguage.English;

    /// <summary>Creates a localizer using the current UI culture.</summary>
    public static AppLocalizer CreateForCurrentCulture() =>
        new(DetectLanguage(CultureInfo.CurrentUICulture), AppLocalizerCatalog.Texts);
}
