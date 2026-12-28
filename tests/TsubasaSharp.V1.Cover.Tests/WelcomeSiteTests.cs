using System.Text;
using Microsoft.AspNetCore.Http;
using TsubasaSharp.V1.Cover;

namespace TsubasaSharp.V1.Cover.Tests;

public sealed class WelcomeSiteTests
{
    private static async Task<DefaultHttpContext> SendAsync(WelcomeSiteHandler handler, string method, string target, Action<HttpRequest>? configure = null)
    {
        var context = HttpContextFactory.Create(method, target, configure: configure);
        await handler.HandleAsync(context);
        return context;
    }

    [Fact]
    public async Task HomePage_IsBrowsableWelcomeSiteWithSelfHostedAssets()
    {
        var handler = new WelcomeSiteHandler();
        var context = await SendAsync(handler, "GET", "/");
        var body = HttpContextFactory.ReadBody(context);

        Assert.Equal(200, context.Response.StatusCode);
        Assert.Equal("text/html; charset=utf-8", context.Response.ContentType);
        Assert.Contains("<!DOCTYPE html>", body, StringComparison.Ordinal);
        Assert.Contains("<html lang=\"en\">", body, StringComparison.Ordinal);
        Assert.Contains("<meta name=\"color-scheme\" content=\"light dark\">", body, StringComparison.Ordinal);
        Assert.Contains("Example Studio", body, StringComparison.Ordinal);
        Assert.Contains("Thoughtful notes for clearer everyday work.", body, StringComparison.Ordinal);
        Assert.Contains("href=\"/about\"", body, StringComparison.Ordinal);
        Assert.Contains("href=\"/contact\"", body, StringComparison.Ordinal);
        Assert.Contains("href=\"/assets/site.css\"", body, StringComparison.Ordinal);
        Assert.Contains("href=\"/assets/favicon.svg\"", body, StringComparison.Ordinal);
        Assert.Contains("<main id=\"main\"", body, StringComparison.Ordinal);
        Assert.Contains("aria-current=\"page\"", body, StringComparison.Ordinal);
        Assert.Contains("class=\"site-footer\"", body, StringComparison.Ordinal);
        Assert.DoesNotContain("http://", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("https://", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("vpn", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("template", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("placeholder", body, StringComparison.OrdinalIgnoreCase);

        var headers = context.Response.Headers;
        Assert.Equal("nosniff", headers["X-Content-Type-Options"].ToString());
        Assert.Equal("no-referrer", headers["Referrer-Policy"].ToString());
        Assert.Equal("DENY", headers["X-Frame-Options"].ToString());
        Assert.Contains("default-src 'none'", headers["Content-Security-Policy"].ToString(), StringComparison.Ordinal);
        Assert.Contains("frame-ancestors 'none'", headers["Content-Security-Policy"].ToString(), StringComparison.Ordinal);
        Assert.Equal("no-cache", headers.CacheControl.ToString());
        Assert.False(string.IsNullOrEmpty(headers.ETag.ToString()));
        Assert.Equal(Encoding.UTF8.GetByteCount(body), context.Response.ContentLength);
    }

    [Fact]
    public async Task AdditionalPages_AboutContactAndNotFound_AreBrowsableAndConsistent()
    {
        var handler = new WelcomeSiteHandler();

        var about = await SendAsync(handler, "GET", "/about");
        var aboutBody = HttpContextFactory.ReadBody(about);
        Assert.Equal(200, about.Response.StatusCode);
        Assert.Equal("text/html; charset=utf-8", about.Response.ContentType);
        Assert.Contains("A small studio with a simple brief.", aboutBody, StringComparison.Ordinal);
        Assert.Contains("independent studio", aboutBody, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("template", aboutBody, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("placeholder", aboutBody, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("href=\"/about\" aria-current=\"page\"", aboutBody, StringComparison.Ordinal);
        Assert.DoesNotContain("vpn", aboutBody, StringComparison.OrdinalIgnoreCase);

        var aboutSlash = await SendAsync(handler, "GET", "/about/");
        Assert.Equal(200, aboutSlash.Response.StatusCode);
        Assert.Equal(aboutBody, HttpContextFactory.ReadBody(aboutSlash));

        var contact = await SendAsync(handler, "GET", "/contact");
        var contactBody = HttpContextFactory.ReadBody(contact);
        Assert.Equal(200, contact.Response.StatusCode);
        Assert.Contains("mailto:hello@example.com", contactBody, StringComparison.Ordinal);
        Assert.Contains("We usually reply within two working days.", contactBody, StringComparison.Ordinal);
        Assert.DoesNotContain("template", contactBody, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("placeholder", contactBody, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("href=\"/contact\" aria-current=\"page\"", contactBody, StringComparison.Ordinal);
        Assert.DoesNotContain("vpn", contactBody, StringComparison.OrdinalIgnoreCase);

        var missing = await SendAsync(handler, "GET", "/this-page-does-not-exist");
        var missingBody = HttpContextFactory.ReadBody(missing);
        Assert.Equal(404, missing.Response.StatusCode);
        Assert.Equal("text/html; charset=utf-8", missing.Response.ContentType);
        Assert.Contains("This page could not be found.", missingBody, StringComparison.Ordinal);
        Assert.Contains("href=\"/\"", missingBody, StringComparison.Ordinal);
        Assert.Equal("no-store", missing.Response.Headers.CacheControl.ToString());
        Assert.True(string.IsNullOrEmpty(missing.Response.Headers.ETag.ToString()));

        var assetMissing = await SendAsync(handler, "GET", "/assets/unknown.css");
        Assert.Equal(404, assetMissing.Response.StatusCode);
        Assert.Equal("text/html; charset=utf-8", assetMissing.Response.ContentType);
    }

    [Fact]
    public async Task Assets_ServeCssAndFaviconWithMimeTypesAndConditionalRevalidation()
    {
        var handler = new WelcomeSiteHandler();
        var css = await SendAsync(handler, "GET", "/assets/site.css");
        var cssBody = HttpContextFactory.ReadBody(css);
        Assert.Equal(200, css.Response.StatusCode);
        Assert.Equal("text/css; charset=utf-8", css.Response.ContentType);
        Assert.Contains(":root", cssBody, StringComparison.Ordinal);
        Assert.Contains("color-scheme: light dark;", cssBody, StringComparison.Ordinal);
        Assert.Contains("light-dark(", cssBody, StringComparison.Ordinal);
        Assert.Contains("@media (prefers-color-scheme: dark)", cssBody, StringComparison.Ordinal);
        Assert.Contains("@media (forced-colors: active)", cssBody, StringComparison.Ordinal);
        Assert.Equal("public, max-age=3600", css.Response.Headers.CacheControl.ToString());
        var cssEtag = css.Response.Headers.ETag.ToString();
        Assert.False(string.IsNullOrEmpty(cssEtag));

        var cachedCss = await SendAsync(handler, "GET", "/assets/site.css", request => request.Headers.IfNoneMatch = cssEtag);
        Assert.Equal(304, cachedCss.Response.StatusCode);
        Assert.Equal(string.Empty, HttpContextFactory.ReadBody(cachedCss));

        var favicon = await SendAsync(handler, "GET", "/assets/favicon.svg");
        var faviconBody = HttpContextFactory.ReadBody(favicon);
        Assert.Equal(200, favicon.Response.StatusCode);
        Assert.Equal("image/svg+xml; charset=utf-8", favicon.Response.ContentType);
        Assert.Contains("<svg", faviconBody, StringComparison.Ordinal);
        Assert.Equal("public, max-age=86400", favicon.Response.Headers.CacheControl.ToString());
        var faviconEtag = favicon.Response.Headers.ETag.ToString();

        var cachedFavicon = await SendAsync(handler, "GET", "/assets/favicon.svg", request => request.Headers.IfNoneMatch = "W/" + faviconEtag);
        Assert.Equal(304, cachedFavicon.Response.StatusCode);

        var page = await SendAsync(handler, "GET", "/");
        var pageEtag = page.Response.Headers.ETag.ToString();
        var cachedPage = await SendAsync(handler, "GET", "/", request => request.Headers.IfNoneMatch = pageEtag);
        Assert.Equal(304, cachedPage.Response.StatusCode);
        Assert.Equal(string.Empty, HttpContextFactory.ReadBody(cachedPage));

        var stale = await SendAsync(handler, "GET", "/assets/site.css", request => request.Headers.IfNoneMatch = "\"stale\"");
        Assert.Equal(200, stale.Response.StatusCode);
    }

    [Fact]
    public async Task HeadRequests_ReturnHeadersWithoutBody()
    {
        var handler = new WelcomeSiteHandler();
        var get = await SendAsync(handler, "GET", "/assets/site.css");
        var head = await SendAsync(handler, "HEAD", "/assets/site.css");
        Assert.Equal(200, head.Response.StatusCode);
        Assert.Equal(get.Response.ContentLength, head.Response.ContentLength);
        Assert.Equal(get.Response.ContentType, head.Response.ContentType);
        Assert.Equal(string.Empty, HttpContextFactory.ReadBody(head));

        var headPage = await SendAsync(handler, "HEAD", "/about");
        Assert.Equal(200, headPage.Response.StatusCode);
        Assert.True(headPage.Response.ContentLength > 0);
        Assert.Equal(string.Empty, HttpContextFactory.ReadBody(headPage));
    }

    [Fact]
    public async Task CustomBranding_ReplacesCopyEverywhereAndEscapesMarkup()
    {
        var handler = new WelcomeSiteHandler(new WelcomeSiteOptions
        {
            BrandName = "  <b>Acme & Co</b>  ",
            Tagline = "Hello <script>alert(1)</script>",
            Description = "Description with <em>markup</em> & ampersand",
            AboutTitle = "About <Acme>",
            AboutParagraphs = ["First custom paragraph.", "Second <paragraph>."],
            ContactEmail = "desk@example.org",
            FooterText = "Footer <custom>",
            HtmlLanguage = "en-GB",
        });
        Assert.Equal("<b>Acme & Co</b>", handler.Options.BrandName);

        var home = await SendAsync(handler, "GET", "/");
        var homeBody = HttpContextFactory.ReadBody(home);
        Assert.Contains("<html lang=\"en-GB\">", homeBody, StringComparison.Ordinal);
        Assert.Contains("&lt;b&gt;Acme &amp; Co&lt;/b&gt;", homeBody, StringComparison.Ordinal);
        Assert.Contains("Hello &lt;script&gt;alert(1)&lt;/script&gt;", homeBody, StringComparison.Ordinal);
        Assert.Contains("Description with &lt;em&gt;markup&lt;/em&gt; &amp; ampersand", homeBody, StringComparison.Ordinal);
        Assert.Contains("Footer &lt;custom&gt;", homeBody, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>", homeBody, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<b>Acme", homeBody, StringComparison.Ordinal);
        Assert.DoesNotContain("Example Studio", homeBody, StringComparison.Ordinal);

        var about = await SendAsync(handler, "GET", "/about");
        var aboutBody = HttpContextFactory.ReadBody(about);
        Assert.Contains("About &lt;Acme&gt;", aboutBody, StringComparison.Ordinal);
        Assert.Contains("First custom paragraph.", aboutBody, StringComparison.Ordinal);
        Assert.Contains("Second &lt;paragraph&gt;.", aboutBody, StringComparison.Ordinal);
        Assert.DoesNotContain("Example Studio", aboutBody, StringComparison.Ordinal);

        var contact = await SendAsync(handler, "GET", "/contact");
        var contactBody = HttpContextFactory.ReadBody(contact);
        Assert.Contains("mailto:desk@example.org", contactBody, StringComparison.Ordinal);
        Assert.Contains("desk@example.org", contactBody, StringComparison.Ordinal);
        Assert.DoesNotContain("hello@example.com", contactBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NonGetMethods_Return405WithAllowHeader()
    {
        var handler = new WelcomeSiteHandler();
        var context = await SendAsync(handler, "POST", "/");
        Assert.Equal(405, context.Response.StatusCode);
        Assert.Equal("GET, HEAD", context.Response.Headers.Allow.ToString());
        Assert.Equal("text/plain; charset=utf-8", context.Response.ContentType);
        Assert.Equal("Method not allowed.", HttpContextFactory.ReadBody(context));
        Assert.Equal("no-store", context.Response.Headers.CacheControl.ToString());
    }

    public static TheoryData<WelcomeSiteOptions> InvalidOptions => new()
    {
        new WelcomeSiteOptions { BrandName = "   " },
        new WelcomeSiteOptions { BrandName = new string('a', 81) },
        new WelcomeSiteOptions { Tagline = "line1\nline2" },
        new WelcomeSiteOptions { Description = new string('a', 401) },
        new WelcomeSiteOptions { AboutTitle = "" },
        new WelcomeSiteOptions { AboutParagraphs = [] },
        new WelcomeSiteOptions { AboutParagraphs = ["ok", " "] },
        new WelcomeSiteOptions { ContactEmail = "not-an-email" },
        new WelcomeSiteOptions { ContactEmail = "a@example.com\r\nBcc: b@example.com" },
        new WelcomeSiteOptions { HtmlLanguage = "en bad" },
        new WelcomeSiteOptions { FooterText = new string('x', 241) },
    };

    [Theory]
    [MemberData(nameof(InvalidOptions))]
    public void InvalidOptions_AreRejected(WelcomeSiteOptions options)
    {
        Assert.ThrowsAny<ArgumentException>(() => new WelcomeSiteHandler(options));
    }
}
