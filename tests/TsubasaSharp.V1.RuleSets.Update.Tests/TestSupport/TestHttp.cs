using Microsoft.AspNetCore.Http;

namespace TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

internal static class TestHttp
{
    public static async Task WriteBytesAsync(HttpContext context, byte[] body, int status = 200, string? etag = null, string? contentType = "application/json")
    {
        context.Response.StatusCode = status;
        context.Response.ContentLength = body.Length;
        if (contentType is not null) context.Response.ContentType = contentType;
        if (etag is not null) context.Response.Headers.ETag = etag;
        await context.Response.Body.WriteAsync(body).ConfigureAwait(false);
    }

    /// <summary>Plain feed: GET /manifest.json and GET /{id}.srs, optionally honoring If-None-Match.</summary>
    public static Func<HttpContext, Task> StaticFeed(SyntheticBundle bundle, string? etag = null, bool honorConditional = false)
    {
        return async context =>
        {
            string path = context.Request.Path.Value ?? "";
            if (path == "/manifest.json")
            {
                if (honorConditional && etag is not null
                    && string.Equals(context.Request.Headers.IfNoneMatch.ToString(), etag, StringComparison.Ordinal))
                {
                    context.Response.StatusCode = 304;
                    context.Response.Headers.ETag = etag;
                    return;
                }
                await WriteBytesAsync(context, bundle.ManifestJson, etag: etag).ConfigureAwait(false);
                return;
            }
            if (path.EndsWith(".srs", StringComparison.Ordinal))
            {
                string id = path[1..^4];
                if (bundle.Sets.TryGetValue(id, out byte[]? body))
                {
                    await WriteBytesAsync(context, body, contentType: "application/octet-stream").ConfigureAwait(false);
                    return;
                }
            }
            context.Response.StatusCode = 404;
        };
    }

    /// <summary>Serves one signed envelope at /manifest.json and the unchanged bundle sets elsewhere.</summary>
    public static Func<HttpContext, Task> EnvelopeFeed(byte[] envelope, SyntheticBundle bundle, string? etag = null)
    {
        Func<HttpContext, Task> rawFeed = StaticFeed(bundle, etag);
        return async context =>
        {
            if (context.Request.Path.Value == "/manifest.json")
            {
                await WriteBytesAsync(context, envelope, etag: etag).ConfigureAwait(false);
                return;
            }
            await rawFeed(context).ConfigureAwait(false);
        };
    }

    public static int CountManifest(IEnumerable<RecordedRequest> requests) =>
        requests.Count(r => r.PathAndQuery == "/manifest.json");
}
