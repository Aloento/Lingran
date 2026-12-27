using System.Text.RegularExpressions;

namespace TsubasaSharp.V1.Cover;

/// <summary>
/// Branding and copy for the built-in welcome site. The defaults describe a clearly
/// fictional template brand (Example Studio on the reserved example.com domain) and never
/// claim to be a real organization or a separate commercial service.
/// </summary>
public sealed class WelcomeSiteOptions
{
    private static readonly string[] DefaultAboutParagraphs =
    [
        "Example Studio is a fictional template brand used to demonstrate the cover site. It is not a real organization and has no relationship with any external service.",
        "Brand name, headline, body copy, and the contact address are all configurable. The template is served entirely from this site: no external fonts, scripts, or trackers are loaded.",
        "Use it as a welcoming front page, replace it with your own static site, or mirror an existing public website instead.",
    ];

    private static readonly Regex LanguagePattern = new(@"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, TimeSpan.FromMilliseconds(100));

    public string BrandName { get; init; } = "Example Studio";

    /// <summary>Large headline on the home page (at most 160 characters).</summary>
    public string Tagline { get; init; } = "Thoughtful notes for clearer everyday work.";

    /// <summary>Introductory paragraph on the home page (at most 400 characters).</summary>
    public string Description { get; init; } = "Example Studio is a fictional template brand. This small site shows how a calm, readable cover page can feel at home on any HTTPS address.";

    public string AboutTitle { get; init; } = "A small studio with a simple brief.";

    /// <summary>Between 1 and 8 paragraphs for the About page.</summary>
    public IReadOnlyList<string> AboutParagraphs { get; init; } = DefaultAboutParagraphs;

    public string ContactEmail { get; init; } = "hello@example.com";

    public string FooterText { get; init; } = "A configurable cover site template. Example Studio is a placeholder brand.";

    /// <summary>BCP 47-style language tag used for the html lang attribute.</summary>
    public string HtmlLanguage { get; init; } = "en";

    internal WelcomeSiteOptions Normalize()
    {
        ArgumentNullException.ThrowIfNull(AboutParagraphs);
        var paragraphs = new string[AboutParagraphs.Count];
        if (paragraphs.Length is < 1 or > 8) throw new ArgumentException("AboutParagraphs must contain between 1 and 8 paragraphs.", nameof(AboutParagraphs));
        for (var index = 0; index < paragraphs.Length; index++)
        {
            paragraphs[index] = RequireText(AboutParagraphs[index], 1200, nameof(AboutParagraphs));
        }
        var language = RequireText(HtmlLanguage, 35, nameof(HtmlLanguage));
        if (!LanguagePattern.IsMatch(language)) throw new ArgumentException("HtmlLanguage must be a simple BCP 47-style language tag such as en or en-GB.", nameof(HtmlLanguage));
        var email = RequireText(ContactEmail, 254, nameof(ContactEmail));
        if (email.Any(char.IsWhiteSpace) || !System.Net.Mail.MailAddress.TryCreate(email, out var parsed) || !string.Equals(parsed.Address, email, StringComparison.Ordinal))
            throw new ArgumentException("ContactEmail must be a plain email address.", nameof(ContactEmail));
        return new WelcomeSiteOptions
        {
            BrandName = RequireText(BrandName, 80, nameof(BrandName)),
            Tagline = RequireText(Tagline, 160, nameof(Tagline)),
            Description = RequireText(Description, 400, nameof(Description)),
            AboutTitle = RequireText(AboutTitle, 120, nameof(AboutTitle)),
            AboutParagraphs = paragraphs,
            ContactEmail = email,
            FooterText = RequireText(FooterText, 240, nameof(FooterText)),
            HtmlLanguage = language,
        };
    }

    private static string RequireText(string? value, int maxLength, string name)
    {
        if (string.IsNullOrWhiteSpace(value)) throw new ArgumentException(name + " must not be empty.", name);
        var trimmed = value.Trim();
        if (trimmed.Length > maxLength) throw new ArgumentException(name + " must be at most " + maxLength.ToString(System.Globalization.CultureInfo.InvariantCulture) + " characters.", name);
        foreach (var character in trimmed)
        {
            if (char.IsControl(character)) throw new ArgumentException(name + " must not contain control characters or line breaks.", name);
        }
        return trimmed;
    }
}
