using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Unicode;

namespace TsubasaSharp.V1.Cover;

/// <summary>
/// Built-in, self-contained welcome site for public HTTPS cover pages. It renders a small
/// multi-page template (home, about, contact), its own CSS and SVG icon, and a styled 404
/// response. All branding and copy are validated, HTML-encoded configuration values; there
/// are no third-party resources, forms, scripts, cookies, or external links.
/// </summary>
public sealed class WelcomeSiteHandler
{
    private const string ContentSecurityPolicy = "default-src 'none'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly HtmlEncoder Encoder = HtmlEncoder.Create(UnicodeRanges.All);
    private static readonly byte[] CssBytes = Utf8NoBom.GetBytes(WelcomeSiteAssets.SiteCss);
    private static readonly byte[] FaviconBytes = Utf8NoBom.GetBytes(WelcomeSiteAssets.FaviconSvg);
    private static readonly string CssEtag = ComputeEtag(CssBytes);
    private static readonly string FaviconEtag = ComputeEtag(FaviconBytes);

    private readonly WelcomeSiteOptions _options;

    public WelcomeSiteHandler(WelcomeSiteOptions? options = null)
    {
        _options = (options ?? new WelcomeSiteOptions()).Normalize();
    }

    /// <summary>The validated, normalized copy of the supplied options.</summary>
    public WelcomeSiteOptions Options => _options;

    public async Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.Request;
        if (!HttpMethods.IsGet(request.Method) && !HttpMethods.IsHead(request.Method))
        {
            context.Response.Headers.Allow = "GET, HEAD";
            await WriteTextAsync(context, StatusCodes.Status405MethodNotAllowed, "Method not allowed.", "text/plain; charset=utf-8", "no-store").ConfigureAwait(false);
            return;
        }

        var path = NormalizePath(request.Path.Value);
        switch (path)
        {
            case "/":
            case "/index.html":
                await WriteHtmlAsync(context, StatusCodes.Status200OK, Layout("Home", _options.Description, "home", BuildHomeBody()), "no-cache", true).ConfigureAwait(false);
                return;
            case "/about":
                await WriteHtmlAsync(context, StatusCodes.Status200OK, Layout("About", "About " + _options.BrandName + " and this cover site template.", "about", BuildAboutBody()), "no-cache", true).ConfigureAwait(false);
                return;
            case "/contact":
                await WriteHtmlAsync(context, StatusCodes.Status200OK, Layout("Contact", "Contact details for " + _options.BrandName + ".", "contact", BuildContactBody()), "no-cache", true).ConfigureAwait(false);
                return;
            case "/assets/site.css":
                await WriteBytesAsync(context, StatusCodes.Status200OK, "text/css; charset=utf-8", CssBytes, "public, max-age=3600", CssEtag, true).ConfigureAwait(false);
                return;
            case "/assets/favicon.svg":
                await WriteBytesAsync(context, StatusCodes.Status200OK, "image/svg+xml; charset=utf-8", FaviconBytes, "public, max-age=86400", FaviconEtag, true).ConfigureAwait(false);
                return;
            default:
                await WriteHtmlAsync(context, StatusCodes.Status404NotFound, Layout("Page not found", "The requested page could not be found.", string.Empty, BuildNotFoundBody()), "no-store", false).ConfigureAwait(false);
                return;
        }
    }

    private static string NormalizePath(string? rawPath)
    {
        var path = string.IsNullOrEmpty(rawPath) ? "/" : rawPath;
        if (path.Length > 1) path = path.TrimEnd('/');
        return path.Length == 0 ? "/" : path;
    }

    private static async Task WriteHtmlAsync(HttpContext context, int statusCode, string html, string cacheControl, bool allowConditional)
    {
        var bytes = Utf8NoBom.GetBytes(html);
        await WriteBytesAsync(context, statusCode, "text/html; charset=utf-8", bytes, cacheControl, allowConditional ? ComputeEtag(bytes) : null, allowConditional).ConfigureAwait(false);
    }

    private static async Task WriteTextAsync(HttpContext context, int statusCode, string text, string contentType, string cacheControl)
    {
        await WriteBytesAsync(context, statusCode, contentType, Utf8NoBom.GetBytes(text), cacheControl, null, false).ConfigureAwait(false);
    }

    private static async Task WriteBytesAsync(HttpContext context, int statusCode, string contentType, byte[] bytes, string cacheControl, string? etag, bool allowConditional)
    {
        var request = context.Request;
        var response = context.Response;
        response.StatusCode = statusCode;
        response.ContentType = contentType;
        response.Headers["X-Content-Type-Options"] = "nosniff";
        response.Headers["Referrer-Policy"] = "no-referrer";
        response.Headers["Content-Security-Policy"] = ContentSecurityPolicy;
        response.Headers["X-Frame-Options"] = "DENY";
        response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
        response.Headers["Cross-Origin-Opener-Policy"] = "same-origin";
        response.Headers.CacheControl = cacheControl;
        if (etag is not null)
        {
            response.Headers.ETag = etag;
            if (allowConditional && statusCode == StatusCodes.Status200OK && IfNoneMatchMatches(request.Headers.IfNoneMatch.ToString(), etag))
            {
                response.StatusCode = StatusCodes.Status304NotModified;
                return;
            }
        }
        response.ContentLength = bytes.Length;
        if (HttpMethods.IsHead(request.Method)) return;
        try
        {
            await response.Body.WriteAsync(bytes, context.RequestAborted).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
        }
        catch (IOException)
        {
            context.Abort();
        }
    }

    private string Layout(string pageTitle, string description, string activePage, string bodyHtml)
    {
        var options = _options;
        var title = pageTitle.Length == 0 ? options.BrandName : pageTitle + " — " + options.BrandName;
        var sb = new StringBuilder(4096);
        sb.Append("<!DOCTYPE html>\n<html lang=\"").Append(E(options.HtmlLanguage)).Append("\">\n<head>\n");
        sb.Append("<meta charset=\"utf-8\">\n");
        sb.Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
        sb.Append("<meta name=\"color-scheme\" content=\"light dark\">\n");
        sb.Append("<title>").Append(E(title)).Append("</title>\n");
        sb.Append("<meta name=\"description\" content=\"").Append(E(description)).Append("\">\n");
        sb.Append("<link rel=\"icon\" href=\"/assets/favicon.svg\" type=\"image/svg+xml\">\n");
        sb.Append("<link rel=\"stylesheet\" href=\"/assets/site.css\">\n");
        sb.Append("</head>\n<body>\n");
        sb.Append("<a class=\"skip-link\" href=\"#main\">Skip to content</a>\n");
        sb.Append("<header class=\"site-header\"><div class=\"wrap\">");
        sb.Append("<a class=\"brand\" href=\"/\" aria-label=\"").Append(E(options.BrandName + " home")).Append("\">");
        sb.Append(WelcomeSiteAssets.BrandMarkSvg);
        sb.Append("<span>").Append(E(options.BrandName)).Append("</span></a>");
        sb.Append("<nav class=\"nav\" aria-label=\"Primary\">");
        AppendNavLink(sb, "/", "Home", activePage == "home");
        AppendNavLink(sb, "/about", "About", activePage == "about");
        AppendNavLink(sb, "/contact", "Contact", activePage == "contact");
        sb.Append("</nav></div></header>\n");
        sb.Append("<main id=\"main\" class=\"wrap\">\n").Append(bodyHtml).Append("\n</main>\n");
        sb.Append("<footer class=\"site-footer\"><div class=\"wrap footer-inner\"><p class=\"footer-brand\">").Append(E(options.BrandName)).Append("</p><p class=\"footer-text\">").Append(E(options.FooterText)).Append("</p></div></footer>\n");
        sb.Append("</body>\n</html>\n");
        return sb.ToString();
    }

    private string BuildHomeBody()
    {
        var sb = new StringBuilder(3072);
        sb.Append("<section class=\"hero\">\n<div class=\"hero-copy\">\n<p class=\"eyebrow\">Welcome</p>\n<h1>").Append(E(_options.Tagline)).Append("</h1>\n<p class=\"lead\">").Append(E(_options.Description)).Append("</p>\n");
        sb.Append("<div class=\"actions\"><a class=\"button button-primary\" href=\"/about\">See what guides us</a><a class=\"button button-secondary\" href=\"/contact\">Get in touch</a></div>\n</div>\n");
        sb.Append(WelcomeSiteAssets.HeroArtSvg).Append("\n</section>\n");
        sb.Append("<section class=\"principles\" aria-labelledby=\"principles-title\">\n<div class=\"section-head\"><p class=\"eyebrow\">Our approach</p><h2 id=\"principles-title\">Small things, considered.</h2></div>\n<div class=\"card-grid\">\n");
        AppendCard(sb, WelcomeSiteAssets.CompassIconSvg, "Clarity first", "Plain language and a calm layout help every visitor find what they need without hunting for it.");
        AppendCard(sb, WelcomeSiteAssets.FeatherIconSvg, "Light by default", "No external fonts, scripts, or trackers. Every page is served from this site alone and loads quickly.");
        AppendCard(sb, WelcomeSiteAssets.PencilIconSvg, "Yours to shape", "Brand name, headline, body copy, and contact address are settings, not hard-coded facts.");
        sb.Append("</div>\n</section>\n");
        sb.Append("<section class=\"cta\" aria-labelledby=\"cta-title\">\n<div><p class=\"eyebrow\">Keep reading</p><h2 id=\"cta-title\">The story behind the page.</h2><p class=\"cta-text\">Learn what this template is, how it is meant to be used, and how to make it your own.</p></div>\n<a class=\"button button-primary\" href=\"/about\">About this site</a>\n</section>");
        return sb.ToString();
    }

    private string BuildAboutBody()
    {
        var options = _options;
        var sb = new StringBuilder(3072);
        sb.Append("<section class=\"page-head\"><p class=\"eyebrow\">About</p><h1>").Append(E(options.AboutTitle)).Append("</h1></section>\n");
        sb.Append("<section class=\"prose-layout\" aria-label=\"About this site\">\n<div class=\"prose\">");
        foreach (var paragraph in options.AboutParagraphs) sb.Append("<p>").Append(E(paragraph)).Append("</p>");
        sb.Append("</div>\n<aside class=\"fact-card\" aria-labelledby=\"facts-title\"><h2 id=\"facts-title\">At a glance</h2><dl class=\"facts\">");
        AppendFact(sb, "Brand", options.BrandName);
        AppendFact(sb, "Pages", "Home, About, Contact");
        AppendFact(sb, "External requests", "None");
        AppendFact(sb, "Template", "Cover site");
        sb.Append("</dl></aside>\n</section>\n");
        sb.Append("<section class=\"values\" aria-labelledby=\"values-title\"><div class=\"section-head\"><p class=\"eyebrow\">Principles</p><h2 id=\"values-title\">How this page is put together.</h2></div>\n<div class=\"value-list\">");
        AppendValue(sb, "01", "Readable anywhere", "Fluid type, a comfortable measure, and high-contrast colors keep the text legible on small and large screens, in light and dark color schemes.");
        AppendValue(sb, "02", "Nothing hidden", "No analytics, no third-party embeds, and no external fonts. What you see is all that this template loads.");
        AppendValue(sb, "03", "Meant to be replaced", "Every line of copy is a sensible default. Change it to fit the site you want this address to present.");
        sb.Append("</div></section>");
        return sb.ToString();
    }

    private string BuildContactBody()
    {
        var options = _options;
        var sb = new StringBuilder(1024);
        sb.Append("<section class=\"page-head\"><p class=\"eyebrow\">Contact</p><h1>Say hello.</h1><p class=\"lead narrow\">Questions, corrections, or a note about the template are welcome.</p></section>\n");
        var mailto = Uri.EscapeDataString(options.ContactEmail).Replace("%40", "@", StringComparison.Ordinal);
        sb.Append("<section class=\"contact-card\" aria-labelledby=\"contact-title\"><div><h2 id=\"contact-title\">Email</h2><p class=\"contact-email\"><a href=\"mailto:").Append(E(mailto)).Append("\">").Append(E(options.ContactEmail)).Append("</a></p><p class=\"contact-note\">This address comes from the site configuration. The default template uses the reserved example.com domain, so replace it before publishing your own copy.</p></div></section>");
        return sb.ToString();
    }

    private static string BuildNotFoundBody()
        => "<section class=\"page-head error-page\"><p class=\"eyebrow\">404</p><h1>This page could not be found.</h1><p class=\"lead narrow\">The address may have changed, or it may never have existed. Try one of the links below.</p><div class=\"actions\"><a class=\"button button-primary\" href=\"/\">Back to home</a><a class=\"button button-secondary\" href=\"/contact\">Contact</a></div></section>";

    private static void AppendNavLink(StringBuilder sb, string href, string label, bool current)
    {
        sb.Append("<a href=\"").Append(href).Append('\"');
        if (current) sb.Append(" aria-current=\"page\"");
        sb.Append('>').Append(label).Append("</a>");
    }

    private static void AppendCard(StringBuilder sb, string iconSvg, string title, string copy)
    {
        sb.Append("<article class=\"card\"><span class=\"card-icon\">").Append(iconSvg).Append("</span><h3>").Append(E(title)).Append("</h3><p>").Append(E(copy)).Append("</p></article>\n");
    }

    private static void AppendFact(StringBuilder sb, string term, string value)
    {
        sb.Append("<div><dt>").Append(E(term)).Append("</dt><dd>").Append(E(value)).Append("</dd></div>");
    }

    private static void AppendValue(StringBuilder sb, string number, string title, string copy)
    {
        sb.Append("<div class=\"value-item\"><span class=\"value-number\" aria-hidden=\"true\">").Append(number).Append("</span><div><h3>").Append(E(title)).Append("</h3><p>").Append(E(copy)).Append("</p></div></div>");
    }

    private static string E(string value) => Encoder.Encode(value);

    private static string ComputeEtag(byte[] bytes)
        => "\"" + Convert.ToHexString(SHA256.HashData(bytes).AsSpan(0, 8)).ToLowerInvariant() + "\"";

    private static bool IfNoneMatchMatches(string header, string etag)
    {
        if (header.Trim() == "*") return true;
        foreach (var raw in header.Split(','))
        {
            var candidate = raw.Trim();
            if (candidate.StartsWith("W/", StringComparison.Ordinal)) candidate = candidate[2..];
            if (string.Equals(candidate, etag, StringComparison.Ordinal)) return true;
        }
        return false;
    }
}
