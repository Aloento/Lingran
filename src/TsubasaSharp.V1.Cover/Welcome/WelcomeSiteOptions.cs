using System.Text.RegularExpressions;

namespace TsubasaSharp.V1.Cover;

/// <summary>
/// Branding and copy for the built-in public welcome site. The defaults are an ordinary
/// small-studio site using the reserved example.com domain; all text is operator-configurable.
/// </summary>
public sealed class WelcomeSiteOptions
{
    private static readonly string[] DefaultAboutParagraphs =
    [
        "Example Studio is an independent studio focused on research, writing, and thoughtful digital products. We help people turn complicated ideas into work that is clear and useful.",
        "Our projects are small enough to stay close to the details and open enough to invite a good conversation. Every engagement starts with listening and ends with something people can actually use.",
        "This site is where we share what we are working on, how we think about our craft, and how to get in touch.",
    ];

    private static readonly Regex LanguagePattern = new(@"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, TimeSpan.FromMilliseconds(100));

    public string BrandName { get; init; } = "Example Studio";

    /// <summary>Large headline on the home page (at most 160 characters).</summary>
    public string Tagline { get; init; } = "Thoughtful notes for clearer everyday work.";

    /// <summary>Introductory paragraph on the home page (at most 400 characters).</summary>
    public string Description { get; init; } = "Example Studio is a small independent practice working on research, writing, and digital products. We believe good work begins with a clear question and a careful answer.";

    public string AboutTitle { get; init; } = "A small studio with a simple brief.";

    /// <summary>Between 1 and 8 paragraphs for the About page.</summary>
    public IReadOnlyList<string> AboutParagraphs { get; init; } = DefaultAboutParagraphs;

    public string ContactEmail { get; init; } = "hello@example.com";

    public string FooterText { get; init; } = "Independent notes and work from Example Studio.";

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
