using System.IO.Compression;
using System.Text;
using Microsoft.AspNetCore.Http;
using TsubasaSharp.V1.Cover;

namespace TsubasaSharp.V1.Cover.Tests;

public sealed class StaticSiteTests
{
    private static async Task<DefaultHttpContext> SendAsync(StaticSiteHandler handler, string method, string rawTarget, Action<HttpRequest>? configure = null, string? decodedPath = null)
    {
        var context = HttpContextFactory.Create(method, rawTarget, decodedPath, configure);
        await handler.HandleAsync(context);
        return context;
    }

    private static TestDirectory CreateBasicSite(out string siteRoot)
    {
        var temp = new TestDirectory();
        temp.WriteText("site/index.html", "<!DOCTYPE html><h1>Static home</h1>");
        temp.WriteText("site/docs/index.html", "<h1>Docs index</h1>");
        temp.WriteText("site/docs/readme.txt", "plain text");
        temp.WriteText("site/assets/app.js", "console.log('v1');");
        temp.WriteText("site/data.json", "{\"ok\":true}");
        temp.WriteBytes("site/image.png", [0x89, 0x50, 0x4E, 0x47]);
        temp.WriteBytes("site/blob.unknown", [0, 1, 2]);
        siteRoot = temp.PathOf("site");
        return temp;
    }

    private static byte[] Decode(string encoding, byte[] data)
    {
        using var input = new MemoryStream(data);
        using Stream decoder = encoding == "br" ? new BrotliStream(input, CompressionMode.Decompress) : new GZipStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream();
        decoder.CopyTo(output);
        return output.ToArray();
    }

    [Fact]
    public async Task IndexAndFiles_AreServedWithMimeTypesAndCacheHeaders()
    {
        using var temp = CreateBasicSite(out var siteRoot);
        var handler = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = siteRoot });

        var home = await SendAsync(handler, "GET", "/");
        Assert.Equal(200, home.Response.StatusCode);
        Assert.Equal("text/html; charset=utf-8", home.Response.ContentType);
        Assert.Equal("<!DOCTYPE html><h1>Static home</h1>", HttpContextFactory.ReadBody(home));
        Assert.Equal("nosniff", home.Response.Headers["X-Content-Type-Options"].ToString());
        Assert.Equal("no-referrer", home.Response.Headers["Referrer-Policy"].ToString());
        Assert.Equal("public, max-age=300", home.Response.Headers.CacheControl.ToString());
        Assert.Equal("bytes", home.Response.Headers.AcceptRanges.ToString());
        Assert.Equal("Accept-Encoding", home.Response.Headers.Vary.ToString());
        Assert.False(string.IsNullOrEmpty(home.Response.Headers.ETag.ToString()));
        Assert.True(DateTimeOffset.TryParse(home.Response.Headers.LastModified.ToString(), out _));
        Assert.Equal(Encoding.UTF8.GetByteCount("<!DOCTYPE html><h1>Static home</h1>"), home.Response.ContentLength);

        var docsSlash = await SendAsync(handler, "GET", "/docs/");
        Assert.Equal(200, docsSlash.Response.StatusCode);
        Assert.Equal("<h1>Docs index</h1>", HttpContextFactory.ReadBody(docsSlash));
        var docsNoSlash = await SendAsync(handler, "GET", "/docs");
        Assert.Equal(200, docsNoSlash.Response.StatusCode);
        Assert.Equal("<h1>Docs index</h1>", HttpContextFactory.ReadBody(docsNoSlash));

        var readme = await SendAsync(handler, "GET", "/docs/readme.txt");
        Assert.Equal(200, readme.Response.StatusCode);
        Assert.Equal("text/plain; charset=utf-8", readme.Response.ContentType);
        Assert.Equal("plain text", HttpContextFactory.ReadBody(readme));
        Assert.Equal("Accept-Encoding", readme.Response.Headers.Vary.ToString());
        Assert.Equal("bytes", readme.Response.Headers.AcceptRanges.ToString());

        var script = await SendAsync(handler, "GET", "/assets/app.js?cache=1");
        Assert.Equal(200, script.Response.StatusCode);
        Assert.Equal("text/javascript; charset=utf-8", script.Response.ContentType);
        Assert.Equal("console.log('v1');", HttpContextFactory.ReadBody(script));

        var json = await SendAsync(handler, "GET", "/data.json");
        Assert.Equal("application/json; charset=utf-8", json.Response.ContentType);
        Assert.Equal("{\"ok\":true}", HttpContextFactory.ReadBody(json));

        var image = await SendAsync(handler, "GET", "/image.png");
        Assert.Equal(200, image.Response.StatusCode);
        Assert.Equal("image/png", image.Response.ContentType);
        Assert.Equal(new byte[] { 0x89, 0x50, 0x4E, 0x47 }, HttpContextFactory.ReadBodyBytes(image));
        Assert.Equal("bytes", image.Response.Headers.AcceptRanges.ToString());
        Assert.True(string.IsNullOrEmpty(image.Response.Headers.Vary.ToString()));

        var blob = await SendAsync(handler, "GET", "/blob.unknown");
        Assert.Equal("application/octet-stream", blob.Response.ContentType);
        Assert.Equal(new byte[] { 0, 1, 2 }, HttpContextFactory.ReadBodyBytes(blob));

        var head = await SendAsync(handler, "HEAD", "/docs/readme.txt");
        Assert.Equal(200, head.Response.StatusCode);
        Assert.Equal(10, head.Response.ContentLength);
        Assert.Equal("text/plain; charset=utf-8", head.Response.ContentType);
        Assert.Empty(HttpContextFactory.ReadBodyBytes(head));

        temp.DirectoryOf("site/empty");
        var emptyDir = await SendAsync(handler, "GET", "/empty/");
        Assert.Equal(404, emptyDir.Response.StatusCode);
        Assert.Equal("Not found.", HttpContextFactory.ReadBody(emptyDir));
        Assert.Equal("text/plain; charset=utf-8", emptyDir.Response.ContentType);
        Assert.Equal("no-store", emptyDir.Response.Headers.CacheControl.ToString());
        Assert.Equal(404, (await SendAsync(handler, "GET", "/empty")).Response.StatusCode);

        var missing = await SendAsync(handler, "GET", "/does-not-exist.html");
        Assert.Equal(404, missing.Response.StatusCode);
        Assert.Equal("Not found.", HttpContextFactory.ReadBody(missing));
        Assert.DoesNotContain("Static home", HttpContextFactory.ReadBody(missing), StringComparison.Ordinal);
        var headMissing = await SendAsync(handler, "HEAD", "/missing.txt");
        Assert.Equal(404, headMissing.Response.StatusCode);
        Assert.Empty(HttpContextFactory.ReadBodyBytes(headMissing));
    }

    [Fact]
    public async Task PathPrefixAndFeatureToggles_AreHonored()
    {
        using var temp = new TestDirectory();
        temp.WriteText("site/index.html", "root index");
        temp.WriteText("site/hello.txt", "hello-prefix");
        temp.WriteText("site/docs/index.html", "docs index");
        var siteRoot = temp.PathOf("site");

        var prefixed = new StaticSiteHandler(new StaticSiteOptions
        {
            RootDirectory = siteRoot,
            PathPrefix = "/files",
            CacheControl = "private, max-age=60",
        });
        var prefixedHome = await SendAsync(prefixed, "GET", "/files/");
        Assert.Equal(200, prefixedHome.Response.StatusCode);
        Assert.Equal("root index", HttpContextFactory.ReadBody(prefixedHome));
        Assert.Equal("private, max-age=60", prefixedHome.Response.Headers.CacheControl.ToString());
        Assert.Equal("root index", HttpContextFactory.ReadBody(await SendAsync(prefixed, "GET", "/files")));
        Assert.Equal(200, (await SendAsync(prefixed, "GET", "/files/docs/")).Response.StatusCode);
        var helloTxt = await SendAsync(prefixed, "GET", "/files/hello.txt");
        Assert.Equal(200, helloTxt.Response.StatusCode);
        Assert.Equal("hello-prefix", HttpContextFactory.ReadBody(helloTxt));
        Assert.Equal("private, max-age=60", helloTxt.Response.Headers.CacheControl.ToString());
        Assert.Equal(404, (await SendAsync(prefixed, "GET", "/hello.txt")).Response.StatusCode);
        Assert.Equal(404, (await SendAsync(prefixed, "GET", "/files2/hello.txt")).Response.StatusCode);
        Assert.Equal(404, (await SendAsync(prefixed, "GET", "/filesX")).Response.StatusCode);
        Assert.Equal(404, (await SendAsync(prefixed, "GET", "/files-private/hello.txt")).Response.StatusCode);

        var noIndex = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = siteRoot, PathPrefix = "/files", EnableDirectoryIndex = false });
        Assert.Equal(404, (await SendAsync(noIndex, "GET", "/files/")).Response.StatusCode);
        Assert.Equal(404, (await SendAsync(noIndex, "GET", "/files")).Response.StatusCode);
        Assert.Equal(404, (await SendAsync(noIndex, "GET", "/files/docs/")).Response.StatusCode);
        Assert.Equal(200, (await SendAsync(noIndex, "GET", "/files/hello.txt")).Response.StatusCode);

        var plain = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = siteRoot, PathPrefix = "/files", EnableRangeRequests = false, EnableCompression = false });
        var plainHello = await SendAsync(plain, "GET", "/files/hello.txt", request =>
        {
            request.Headers.Range = "bytes=0-2";
            request.Headers.AcceptEncoding = "gzip, br";
        });
        Assert.Equal(200, plainHello.Response.StatusCode);
        Assert.Equal("hello-prefix", HttpContextFactory.ReadBody(plainHello));
        Assert.True(string.IsNullOrEmpty(plainHello.Response.Headers.ContentEncoding.ToString()));
        Assert.True(string.IsNullOrEmpty(plainHello.Response.Headers.AcceptRanges.ToString()));
    }

    [Theory]
    [InlineData("/../outside-secret.txt")]
    [InlineData("/%2e%2e/outside-secret.txt")]
    [InlineData("/docs/../../outside-secret.txt")]
    [InlineData("/..%2Foutside-secret.txt")]
    [InlineData("/%2e%2e%2foutside-secret.txt")]
    [InlineData("/..\\outside-secret.txt")]
    [InlineData("/..%5Coutside-secret.txt")]
    [InlineData("/%2e%2e%5Coutside-secret.txt")]
    [InlineData("/docs/..%5C..%5Coutside-secret.txt")]
    [InlineData("/docs/..")]
    [InlineData("/docs/./readme.txt")]
    [InlineData("/./index.html")]
    [InlineData("/docs//readme.txt")]
    [InlineData("/docs/readme.txt/")]
    [InlineData("/docs/readme.txt.")]
    [InlineData("/docs/readme.txt%20")]
    [InlineData("/docs/readme.txt::$DATA")]
    [InlineData("/docs/secret.txt%00.png")]
    [InlineData("/docs/%2e%2e/readme.txt")]
    [InlineData("/C:/Windows/win.ini")]
    [InlineData("/docs/readme.txt%2F..%2Freadme.txt")]
    public async Task TraversalAndUnsafePaths_AreRejectedWithoutLeakingOutsideFiles(string target)
    {
        using var temp = CreateBasicSite(out var siteRoot);
        temp.WriteText("outside-secret.txt", "TOP-SECRET-OUTSIDE");
        var handler = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = siteRoot });

        var response = await SendAsync(handler, "GET", target);
        var body = HttpContextFactory.ReadBody(response);
        Assert.Equal(404, response.Response.StatusCode);
        Assert.Equal("Not found.", body);
        Assert.DoesNotContain("TOP-SECRET-OUTSIDE", body, StringComparison.Ordinal);
        Assert.Equal("no-store", response.Response.Headers.CacheControl.ToString());
        Assert.Equal("nosniff", response.Response.Headers["X-Content-Type-Options"].ToString());

        var sanity = await SendAsync(handler, "GET", "/docs/readme.txt");
        Assert.Equal(200, sanity.Response.StatusCode);
        Assert.Equal("plain text", HttpContextFactory.ReadBody(sanity));
    }

    [Fact]
    public async Task BlockedFileTypesDotfilesAndHiddenEntries_AreNeverServed()
    {
        using var temp = CreateBasicSite(out var siteRoot);
        temp.WriteText("site/.env", "SECRET_ENV_VALUE");
        temp.WriteText("site/.git/config", "SECRET_GIT_VALUE");
        temp.WriteText("site/web.config", "SECRET_CONFIG_VALUE");
        temp.WriteText("site/WEB.CONFIG", "SECRET_UPPER_CONFIG_VALUE");
        temp.WriteText("site/tls.pem", "SECRET_PEM_VALUE");
        temp.WriteText("site/CERT.PEM", "SECRET_UPPER_PEM_VALUE");
        temp.WriteText("site/site.key", "SECRET_KEY_VALUE");
        temp.WriteBytes("site/cert.pfx", [1, 2, 3, 4]);
        temp.WriteText("site/app.yaml", "SECRET_YAML_VALUE");
        temp.WriteText("site/app.csproj", "SECRET_CSPROJ_VALUE");
        temp.WriteText("site/deploy.ps1", "SECRET_PS1_VALUE");
        temp.WriteText("site/notes.cs", "SECRET_CS_VALUE");
        temp.WriteText("site/secrets.env", "SECRET_DOTENV_VALUE");
        temp.WriteText("site/db.sqlite", "SECRET_SQLITE_VALUE");
        temp.WriteText("site/backup.txt~", "SECRET_BACKUP_VALUE");
        temp.WriteText("site/docs/.hidden.txt", "SECRET_DOTFILE_VALUE");
        temp.WriteText("site/docs/.hidden-dir/secret.txt", "SECRET_DOTDIR_VALUE");
        temp.WriteText("site/docs/visible.txt", "visible text");
        var handler = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = siteRoot });

        string[] blockedTargets =
        [
            "/.env", "/.git/config", "/web.config", "/WEB.CONFIG", "/tls.pem", "/CERT.PEM", "/site.key",
            "/cert.pfx", "/app.yaml", "/app.csproj", "/deploy.ps1", "/notes.cs", "/secrets.env", "/db.sqlite",
            "/backup.txt~", "/docs/.hidden.txt", "/docs/.hidden", "/docs/visible.txt~",
            "/docs/.hidden-dir/", "/docs/.hidden-dir/secret.txt",
        ];
        foreach (var target in blockedTargets)
        {
            var response = await SendAsync(handler, "GET", target);
            var body = HttpContextFactory.ReadBody(response);
            Assert.Equal(404, response.Response.StatusCode);
            Assert.Equal("Not found.", body);
            Assert.DoesNotContain("SECRET", body, StringComparison.Ordinal);
        }

        Assert.Equal("visible text", HttpContextFactory.ReadBody(await SendAsync(handler, "GET", "/docs/visible.txt")));
        Assert.Equal(200, (await SendAsync(handler, "GET", "/docs/index.html")).Response.StatusCode);

        // Windows Hidden attributes are a separate hiding mechanism from Unix dot-prefixed names.
        // Linux does not support FileAttributes.Hidden, so those assertions run only where the
        // attribute exists; the dotfile and dot-directory checks above run on every platform.
        if (!OperatingSystem.IsWindows()) return;

        var hiddenFile = temp.PathOf("site/docs/visible.txt");
        File.SetAttributes(hiddenFile, File.GetAttributes(hiddenFile) | FileAttributes.Hidden);
        try
        {
            Assert.Equal(404, (await SendAsync(handler, "GET", "/docs/visible.txt")).Response.StatusCode);
        }
        finally
        {
            File.SetAttributes(hiddenFile, FileAttributes.Normal);
        }
        Assert.Equal(200, (await SendAsync(handler, "GET", "/docs/visible.txt")).Response.StatusCode);

        var hiddenDir = temp.PathOf("site/docs/hidden-dir");
        Directory.CreateDirectory(hiddenDir);
        File.WriteAllText(Path.Combine(hiddenDir, "secret.txt"), "SECRET_IN_HIDDEN_DIR");
        File.SetAttributes(hiddenDir, File.GetAttributes(hiddenDir) | FileAttributes.Hidden);
        try
        {
            var response = await SendAsync(handler, "GET", "/docs/hidden-dir/secret.txt");
            Assert.Equal(404, response.Response.StatusCode);
            Assert.DoesNotContain("SECRET_IN_HIDDEN_DIR", HttpContextFactory.ReadBody(response), StringComparison.Ordinal);
            Assert.Equal(404, (await SendAsync(handler, "GET", "/docs/hidden-dir/")).Response.StatusCode);
        }
        finally
        {
            File.SetAttributes(hiddenDir, FileAttributes.Directory);
        }

        var hiddenIndexDir = temp.PathOf("site/hidden-index");
        Directory.CreateDirectory(hiddenIndexDir);
        var hiddenIndex = Path.Combine(hiddenIndexDir, "index.html");
        File.WriteAllText(hiddenIndex, "SECRET_HIDDEN_INDEX");
        File.SetAttributes(hiddenIndex, FileAttributes.Hidden);
        try
        {
            var response = await SendAsync(handler, "GET", "/hidden-index/");
            Assert.Equal(404, response.Response.StatusCode);
            Assert.DoesNotContain("SECRET_HIDDEN_INDEX", HttpContextFactory.ReadBody(response), StringComparison.Ordinal);
        }
        finally
        {
            File.SetAttributes(hiddenIndex, FileAttributes.Normal);
        }
    }

    [Fact]
    public async Task ConditionalRequests_UseETagAndLastModifiedWithCorrectPrecedence()
    {
        using var temp = new TestDirectory();
        var page = temp.WriteText("site/page.txt", "conditional-body");
        var fixedTime = new DateTime(2025, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(page, fixedTime);
        var handler = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = temp.PathOf("site") });

        var first = await SendAsync(handler, "GET", "/page.txt");
        var etag = first.Response.Headers.ETag.ToString();
        var lastModified = first.Response.Headers.LastModified.ToString();
        Assert.Equal(200, first.Response.StatusCode);
        Assert.Equal(fixedTime.ToString("R"), lastModified);
        Assert.StartsWith("\"", etag, StringComparison.Ordinal);
        Assert.EndsWith("\"", etag, StringComparison.Ordinal);

        foreach (var candidate in new[] { etag, "\"other\", " + etag, "W/" + etag, "*" })
        {
            var notModified = await SendAsync(handler, "GET", "/page.txt", request => request.Headers.IfNoneMatch = candidate);
            Assert.Equal(304, notModified.Response.StatusCode);
            Assert.Empty(HttpContextFactory.ReadBodyBytes(notModified));
            Assert.Equal(etag, notModified.Response.Headers.ETag.ToString());
        }

        var stale = await SendAsync(handler, "GET", "/page.txt", request => request.Headers.IfNoneMatch = "\"stale\"");
        Assert.Equal(200, stale.Response.StatusCode);
        Assert.Equal("conditional-body", HttpContextFactory.ReadBody(stale));

        var sameDate = await SendAsync(handler, "GET", "/page.txt", request => request.Headers.IfModifiedSince = lastModified);
        Assert.Equal(304, sameDate.Response.StatusCode);
        Assert.Empty(HttpContextFactory.ReadBodyBytes(sameDate));

        var futureDate = await SendAsync(handler, "GET", "/page.txt", request => request.Headers.IfModifiedSince = fixedTime.AddDays(3).ToString("R"));
        Assert.Equal(304, futureDate.Response.StatusCode);

        var olderDate = await SendAsync(handler, "GET", "/page.txt", request => request.Headers.IfModifiedSince = fixedTime.AddDays(-3).ToString("R"));
        Assert.Equal(200, olderDate.Response.StatusCode);
        Assert.Equal("conditional-body", HttpContextFactory.ReadBody(olderDate));

        var precedence = await SendAsync(handler, "GET", "/page.txt", request =>
        {
            request.Headers.IfNoneMatch = "\"stale\"";
            request.Headers.IfModifiedSince = fixedTime.AddDays(10).ToString("R");
        });
        Assert.Equal(200, precedence.Response.StatusCode);
        Assert.Equal("conditional-body", HttpContextFactory.ReadBody(precedence));

        var headNotModified = await SendAsync(handler, "HEAD", "/page.txt", request => request.Headers.IfNoneMatch = etag);
        Assert.Equal(304, headNotModified.Response.StatusCode);
        Assert.Empty(HttpContextFactory.ReadBodyBytes(headNotModified));
    }

    [Fact]
    public async Task RangeRequests_ReturnPartialContentAnd416AndRespectIfRange()
    {
        using var temp = new TestDirectory();
        temp.WriteText("site/range.txt", "0123456789abcdef");
        var handler = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = temp.PathOf("site") });
        var full = await SendAsync(handler, "GET", "/range.txt");
        var etag = full.Response.Headers.ETag.ToString();
        var lastModified = full.Response.Headers.LastModified.ToString();
        Assert.Equal("0123456789abcdef", HttpContextFactory.ReadBody(full));
        Assert.Equal("bytes", full.Response.Headers.AcceptRanges.ToString());

        async Task<DefaultHttpContext> RangeAsync(string range)
            => await SendAsync(handler, "GET", "/range.txt", request => request.Headers.Range = range);

        var middle = await RangeAsync("bytes=2-5");
        Assert.Equal(206, middle.Response.StatusCode);
        Assert.Equal("2345", HttpContextFactory.ReadBody(middle));
        Assert.Equal("bytes 2-5/16", middle.Response.Headers.ContentRange.ToString());
        Assert.Equal(4, middle.Response.ContentLength);
        Assert.Equal(etag, middle.Response.Headers.ETag.ToString());
        Assert.Equal("bytes", middle.Response.Headers.AcceptRanges.ToString());

        var openEnded = await RangeAsync("bytes=10-");
        Assert.Equal(206, openEnded.Response.StatusCode);
        Assert.Equal("abcdef", HttpContextFactory.ReadBody(openEnded));
        Assert.Equal("bytes 10-15/16", openEnded.Response.Headers.ContentRange.ToString());

        var suffix = await RangeAsync("bytes=-4");
        Assert.Equal(206, suffix.Response.StatusCode);
        Assert.Equal("cdef", HttpContextFactory.ReadBody(suffix));
        Assert.Equal("bytes 12-15/16", suffix.Response.Headers.ContentRange.ToString());

        var clamped = await RangeAsync("bytes=0-999");
        Assert.Equal(206, clamped.Response.StatusCode);
        Assert.Equal("0123456789abcdef", HttpContextFactory.ReadBody(clamped));
        Assert.Equal("bytes 0-15/16", clamped.Response.Headers.ContentRange.ToString());

        var single = await RangeAsync("bytes=0-0");
        Assert.Equal(206, single.Response.StatusCode);
        Assert.Equal("0", HttpContextFactory.ReadBody(single));
        Assert.Equal("bytes 0-0/16", single.Response.Headers.ContentRange.ToString());

        var unsatisfiable = await RangeAsync("bytes=16-");
        Assert.Equal(416, unsatisfiable.Response.StatusCode);
        Assert.Equal("bytes */16", unsatisfiable.Response.Headers.ContentRange.ToString());
        Assert.Equal(0, unsatisfiable.Response.ContentLength);
        Assert.Empty(HttpContextFactory.ReadBodyBytes(unsatisfiable));
        Assert.Equal("bytes", unsatisfiable.Response.Headers.AcceptRanges.ToString());
        Assert.Equal(etag, unsatisfiable.Response.Headers.ETag.ToString());

        var zeroSuffix = await RangeAsync("bytes=-0");
        Assert.Equal(416, zeroSuffix.Response.StatusCode);

        foreach (var ignored in new[] { "bytes=5-2", "bytes=0-1,4-5", "items=0-3", "bytes=abc-def", "bytes=" })
        {
            var response = await RangeAsync(ignored);
            Assert.Equal(200, response.Response.StatusCode);
            Assert.Equal("0123456789abcdef", HttpContextFactory.ReadBody(response));
            Assert.Equal(16, response.Response.ContentLength);
        }

        var matchingIfRange = await SendAsync(handler, "GET", "/range.txt", request =>
        {
            request.Headers.Range = "bytes=0-3";
            request.Headers.IfRange = etag;
        });
        Assert.Equal(206, matchingIfRange.Response.StatusCode);
        Assert.Equal("0123", HttpContextFactory.ReadBody(matchingIfRange));

        var staleIfRange = await SendAsync(handler, "GET", "/range.txt", request =>
        {
            request.Headers.Range = "bytes=0-3";
            request.Headers.IfRange = "\"stale\"";
        });
        Assert.Equal(200, staleIfRange.Response.StatusCode);
        Assert.Equal("0123456789abcdef", HttpContextFactory.ReadBody(staleIfRange));

        var weakIfRange = await SendAsync(handler, "GET", "/range.txt", request =>
        {
            request.Headers.Range = "bytes=0-3";
            request.Headers.IfRange = "W/" + etag;
        });
        Assert.Equal(200, weakIfRange.Response.StatusCode);

        var dateIfRange = await SendAsync(handler, "GET", "/range.txt", request =>
        {
            request.Headers.Range = "bytes=0-3";
            request.Headers.IfRange = lastModified;
        });
        Assert.Equal(206, dateIfRange.Response.StatusCode);
        Assert.Equal("0123", HttpContextFactory.ReadBody(dateIfRange));

        var headRange = await SendAsync(handler, "HEAD", "/range.txt", request => request.Headers.Range = "bytes=0-3");
        Assert.Equal(206, headRange.Response.StatusCode);
        Assert.Equal(4, headRange.Response.ContentLength);
        Assert.Empty(HttpContextFactory.ReadBodyBytes(headRange));

        var compressedRange = await SendAsync(handler, "GET", "/range.txt", request =>
        {
            request.Headers.Range = "bytes=0-3";
            request.Headers.AcceptEncoding = "gzip";
        });
        Assert.Equal(206, compressedRange.Response.StatusCode);
        Assert.Equal("0123", HttpContextFactory.ReadBody(compressedRange));
        Assert.True(string.IsNullOrEmpty(compressedRange.Response.Headers.ContentEncoding.ToString()));

        var disabled = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = temp.PathOf("site"), EnableRangeRequests = false });
        var disabledResponse = await SendAsync(disabled, "GET", "/range.txt", request => request.Headers.Range = "bytes=0-3");
        Assert.Equal(200, disabledResponse.Response.StatusCode);
        Assert.Equal("0123456789abcdef", HttpContextFactory.ReadBody(disabledResponse));
        Assert.True(string.IsNullOrEmpty(disabledResponse.Response.Headers.AcceptRanges.ToString()));

        temp.WriteText("site/empty.txt", "");
        var emptyRange = await SendAsync(handler, "GET", "/empty.txt", request => request.Headers.Range = "bytes=0-0");
        Assert.Equal(416, emptyRange.Response.StatusCode);
        Assert.Equal("bytes */0", emptyRange.Response.Headers.ContentRange.ToString());
        var emptyFull = await SendAsync(handler, "GET", "/empty.txt");
        Assert.Equal(200, emptyFull.Response.StatusCode);
        Assert.Equal(0, emptyFull.Response.ContentLength);
        Assert.Empty(HttpContextFactory.ReadBodyBytes(emptyFull));
    }

    [Fact]
    public async Task Compression_NegotiatesBrotliGzipAndPreservesRepresentation()
    {
        using var temp = new TestDirectory();
        var text = string.Concat(Enumerable.Repeat("Tsubasa cover compression sample 0123456789\n", 200));
        var textBytes = Encoding.UTF8.GetBytes(text);
        temp.WriteText("site/big.txt", text);
        temp.WriteText("site/small.txt", new string('s', 600));
        temp.WriteBytes("site/image.png", new byte[4000]);
        temp.WriteBytes("site/payload.bin", new byte[4000]);
        var siteRoot = temp.PathOf("site");
        var handler = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = siteRoot });

        var identity = await SendAsync(handler, "GET", "/big.txt");
        var baseEtag = identity.Response.Headers.ETag.ToString();
        Assert.Equal(200, identity.Response.StatusCode);
        Assert.Equal(text, HttpContextFactory.ReadBody(identity));
        Assert.True(string.IsNullOrEmpty(identity.Response.Headers.ContentEncoding.ToString()));
        Assert.Equal("Accept-Encoding", identity.Response.Headers.Vary.ToString());

        var gzip = await SendAsync(handler, "GET", "/big.txt", request => request.Headers.AcceptEncoding = "gzip");
        Assert.Equal(200, gzip.Response.StatusCode);
        Assert.Equal("gzip", gzip.Response.Headers.ContentEncoding.ToString());
        Assert.Equal(baseEtag[..^1] + "-gzip\"", gzip.Response.Headers.ETag.ToString());
        Assert.True(gzip.Response.ContentLength < textBytes.Length);
        Assert.Equal("Accept-Encoding", gzip.Response.Headers.Vary.ToString());
        Assert.True(string.IsNullOrEmpty(gzip.Response.Headers.AcceptRanges.ToString()));
        Assert.Equal("text/plain; charset=utf-8", gzip.Response.ContentType);
        Assert.Equal(textBytes, Decode("gzip", HttpContextFactory.ReadBodyBytes(gzip)));

        var brotli = await SendAsync(handler, "GET", "/big.txt", request => request.Headers.AcceptEncoding = "br");
        Assert.Equal(200, brotli.Response.StatusCode);
        Assert.Equal("br", brotli.Response.Headers.ContentEncoding.ToString());
        Assert.Equal(baseEtag[..^1] + "-br\"", brotli.Response.Headers.ETag.ToString());
        Assert.True(string.IsNullOrEmpty(brotli.Response.Headers.AcceptRanges.ToString()));
        Assert.Equal(textBytes, Decode("br", HttpContextFactory.ReadBodyBytes(brotli)));

        var both = await SendAsync(handler, "GET", "/big.txt", request => request.Headers.AcceptEncoding = "gzip, br");
        Assert.Equal("br", both.Response.Headers.ContentEncoding.ToString());
        var weighted = await SendAsync(handler, "GET", "/big.txt", request => request.Headers.AcceptEncoding = "gzip;q=0.9, br;q=0.5");
        Assert.Equal("gzip", weighted.Response.Headers.ContentEncoding.ToString());
        Assert.Equal(textBytes, Decode("gzip", HttpContextFactory.ReadBodyBytes(weighted)));

        var rejected = await SendAsync(handler, "GET", "/big.txt", request => request.Headers.AcceptEncoding = "br;q=0, gzip;q=0");
        Assert.Equal(200, rejected.Response.StatusCode);
        Assert.True(string.IsNullOrEmpty(rejected.Response.Headers.ContentEncoding.ToString()));
        Assert.Equal(text, HttpContextFactory.ReadBody(rejected));
        Assert.Equal(baseEtag, rejected.Response.Headers.ETag.ToString());
        Assert.Equal("bytes", rejected.Response.Headers.AcceptRanges.ToString());

        var deflate = await SendAsync(handler, "GET", "/big.txt", request => request.Headers.AcceptEncoding = "deflate");
        Assert.True(string.IsNullOrEmpty(deflate.Response.Headers.ContentEncoding.ToString()));
        Assert.Equal(text, HttpContextFactory.ReadBody(deflate));

        var wildcard = await SendAsync(handler, "GET", "/big.txt", request => request.Headers.AcceptEncoding = "gzip;q=0, *");
        Assert.Equal("br", wildcard.Response.Headers.ContentEncoding.ToString());
        var wildcardGzip = await SendAsync(handler, "GET", "/big.txt", request => request.Headers.AcceptEncoding = "br;q=0, *");
        Assert.Equal("gzip", wildcardGzip.Response.Headers.ContentEncoding.ToString());
        var badQuality = await SendAsync(handler, "GET", "/big.txt", request => request.Headers.AcceptEncoding = "gzip;q=abc, br;q=2");
        Assert.True(string.IsNullOrEmpty(badQuality.Response.Headers.ContentEncoding.ToString()));

        var image = await SendAsync(handler, "GET", "/image.png", request => request.Headers.AcceptEncoding = "gzip, br");
        Assert.True(string.IsNullOrEmpty(image.Response.Headers.ContentEncoding.ToString()));
        Assert.Equal(4000, image.Response.ContentLength);
        Assert.Equal(baseEtag.Length, identity.Response.Headers.ETag.ToString().Length);
        var bin = await SendAsync(handler, "GET", "/payload.bin", request => request.Headers.AcceptEncoding = "gzip");
        Assert.True(string.IsNullOrEmpty(bin.Response.Headers.ContentEncoding.ToString()));
        Assert.Equal(4000, bin.Response.ContentLength);

        var gzipEtag = gzip.Response.Headers.ETag.ToString();
        var notModified = await SendAsync(handler, "GET", "/big.txt", request =>
        {
            request.Headers.AcceptEncoding = "gzip";
            request.Headers.IfNoneMatch = gzipEtag;
        });
        Assert.Equal(304, notModified.Response.StatusCode);
        Assert.Empty(HttpContextFactory.ReadBodyBytes(notModified));

        var wrongVariant = await SendAsync(handler, "GET", "/big.txt", request =>
        {
            request.Headers.AcceptEncoding = "gzip";
            request.Headers.IfNoneMatch = baseEtag;
        });
        Assert.Equal(200, wrongVariant.Response.StatusCode);
        Assert.Equal("gzip", wrongVariant.Response.Headers.ContentEncoding.ToString());

        var head = await SendAsync(handler, "HEAD", "/big.txt");
        Assert.Equal(200, head.Response.StatusCode);
        Assert.Equal(textBytes.Length, head.Response.ContentLength);
        Assert.Empty(HttpContextFactory.ReadBodyBytes(head));

        var disabled = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = siteRoot, EnableCompression = false });
        var disabledResponse = await SendAsync(disabled, "GET", "/big.txt", request => request.Headers.AcceptEncoding = "gzip");
        Assert.True(string.IsNullOrEmpty(disabledResponse.Response.Headers.ContentEncoding.ToString()));
        Assert.Equal(text, HttpContextFactory.ReadBody(disabledResponse));

        var capped = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = siteRoot, MaxCompressionBytes = 1024 });
        var tooBig = await SendAsync(capped, "GET", "/big.txt", request => request.Headers.AcceptEncoding = "gzip");
        Assert.True(string.IsNullOrEmpty(tooBig.Response.Headers.ContentEncoding.ToString()));
        Assert.Equal(text, HttpContextFactory.ReadBody(tooBig));
        var smallEnough = await SendAsync(capped, "GET", "/small.txt", request => request.Headers.AcceptEncoding = "gzip");
        Assert.Equal("gzip", smallEnough.Response.Headers.ContentEncoding.ToString());
    }

    [Fact]
    public async Task UnsupportedMethods_Return405AndHeadErrorsHaveNoBody()
    {
        using var temp = CreateBasicSite(out var siteRoot);
        var handler = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = siteRoot });

        var post = await SendAsync(handler, "POST", "/docs/readme.txt");
        Assert.Equal(405, post.Response.StatusCode);
        Assert.Equal("GET, HEAD", post.Response.Headers.Allow.ToString());
        Assert.Equal("text/plain; charset=utf-8", post.Response.ContentType);
        Assert.Equal("Method not allowed. This site serves GET and HEAD only.", HttpContextFactory.ReadBody(post));
        Assert.Equal("no-store", post.Response.Headers.CacheControl.ToString());
        Assert.Equal("nosniff", post.Response.Headers["X-Content-Type-Options"].ToString());

        var delete = await SendAsync(handler, "DELETE", "/");
        Assert.Equal(405, delete.Response.StatusCode);
        Assert.Equal("GET, HEAD", delete.Response.Headers.Allow.ToString());

        var head = await SendAsync(handler, "HEAD", "/docs/readme.txt");
        Assert.Equal(200, head.Response.StatusCode);
        Assert.Empty(HttpContextFactory.ReadBodyBytes(head));
    }

    [Fact]
    public async Task SymlinksInsideRootAreAllowedAndEscapingLinksAreRejected()
    {
        using var temp = CreateBasicSite(out var siteRoot);
        temp.WriteText("outside-dir/secret.txt", "TOP-SECRET-OUTSIDE");
        var outsideDir = temp.PathOf("outside-dir");

        var escapeLink = temp.PathOf("site/escape");
        Assert.True(TestLinks.TryCreateDirectoryLink(escapeLink, outsideDir), "The test host could not create a directory junction/symlink.");
        var aliasLink = temp.PathOf("site/alias");
        Assert.True(TestLinks.TryCreateDirectoryLink(aliasLink, Path.Combine(siteRoot, "assets")), "The test host could not create an in-root directory junction/symlink.");
        var handler = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = siteRoot });

        var escaped = await SendAsync(handler, "GET", "/escape/secret.txt");
        Assert.Equal(404, escaped.Response.StatusCode);
        Assert.DoesNotContain("TOP-SECRET-OUTSIDE", HttpContextFactory.ReadBody(escaped), StringComparison.Ordinal);
        Assert.Equal(404, (await SendAsync(handler, "GET", "/escape/")).Response.StatusCode);

        var alias = await SendAsync(handler, "GET", "/alias/app.js");
        Assert.Equal(200, alias.Response.StatusCode);
        Assert.Equal("console.log('v1');", HttpContextFactory.ReadBody(alias));

        if (TestLinks.TryCreateFileLink(temp.PathOf("site/leak.txt"), temp.PathOf("outside-dir/secret.txt")))
        {
            var leak = await SendAsync(handler, "GET", "/leak.txt");
            Assert.Equal(404, leak.Response.StatusCode);
            Assert.DoesNotContain("TOP-SECRET-OUTSIDE", HttpContextFactory.ReadBody(leak), StringComparison.Ordinal);
        }

        var linkedRoot = temp.PathOf("linked-root");
        Assert.True(TestLinks.TryCreateDirectoryLink(linkedRoot, siteRoot), "The test host could not create a link to the site root.");
        var viaLinkedRoot = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = linkedRoot });
        var rootHome = await SendAsync(viaLinkedRoot, "GET", "/");
        Assert.Equal(200, rootHome.Response.StatusCode);
        Assert.Equal("<!DOCTYPE html><h1>Static home</h1>", HttpContextFactory.ReadBody(rootHome));
        Assert.Equal(200, (await SendAsync(viaLinkedRoot, "GET", "/docs/readme.txt")).Response.StatusCode);
    }

    [Fact]
    public async Task InvalidOptions_AreRejectedAtConstruction()
    {
        using var temp = new TestDirectory();
        temp.WriteText("site/index.html", "ok");
        var file = temp.WriteText("file.txt", "not a directory");
        var root = temp.PathOf("site");

        Assert.ThrowsAny<ArgumentException>(() => new StaticSiteHandler(new StaticSiteOptions()));
        Assert.ThrowsAny<ArgumentException>(() => new StaticSiteHandler(new StaticSiteOptions { RootDirectory = "   " }));
        Assert.ThrowsAny<ArgumentException>(() => new StaticSiteHandler(new StaticSiteOptions { RootDirectory = temp.PathOf("missing") }));
        Assert.ThrowsAny<ArgumentException>(() => new StaticSiteHandler(new StaticSiteOptions { RootDirectory = file }));
        Assert.ThrowsAny<ArgumentException>(() => new StaticSiteHandler(new StaticSiteOptions { RootDirectory = root, CacheControl = "" }));
        Assert.ThrowsAny<ArgumentException>(() => new StaticSiteHandler(new StaticSiteOptions { RootDirectory = root, CacheControl = "public\r\nX-Injected: 1" }));
        Assert.ThrowsAny<ArgumentException>(() => new StaticSiteHandler(new StaticSiteOptions { RootDirectory = root, CacheControl = new string('a', 201) }));
        Assert.ThrowsAny<ArgumentException>(() => new StaticSiteHandler(new StaticSiteOptions { RootDirectory = root, MaxCompressionBytes = 100 }));
        Assert.ThrowsAny<ArgumentException>(() => new StaticSiteHandler(new StaticSiteOptions { RootDirectory = root, MaxCompressionBytes = 65L * 1024 * 1024 }));
        foreach (var prefix in new[] { "", "files", "/files/", "/a//b", "/a/../b", "/a b", "/a?b", "/a#b" })
        {
            Assert.ThrowsAny<ArgumentException>(() => new StaticSiteHandler(new StaticSiteOptions { RootDirectory = root, PathPrefix = prefix }));
        }
        _ = new StaticSiteHandler(new StaticSiteOptions { RootDirectory = root, PathPrefix = "/files" });
    }
}
