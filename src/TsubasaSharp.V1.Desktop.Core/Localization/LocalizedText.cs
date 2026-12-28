namespace TsubasaSharp.V1.Desktop.Core.Localization;

/// <summary>One catalog entry with an English and a Simplified Chinese form.</summary>
public sealed record LocalizedText(string English, string Chinese)
{
    /// <summary>Returns the text for the requested language.</summary>
    public string For(AppLanguage language) => language == AppLanguage.Chinese ? Chinese : English;
}
