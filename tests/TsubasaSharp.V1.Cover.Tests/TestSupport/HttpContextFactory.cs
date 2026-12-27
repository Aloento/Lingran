using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace TsubasaSharp.V1.Cover.Tests;

internal static class HttpContextFactory
{
    /// <summary>Creates an in-memory HTTPS request. <paramref name="rawTarget"/> is what the server received; <paramref name="decodedPath"/> simulates Kestrel path decoding.</summary>
    public static DefaultHttpContext Create(string method, string rawTarget, string? decodedPath = null, Action<HttpRequest>? configure = null)
    {
        var questionMark = rawTarget.IndexOf('?', StringComparison.Ordinal);
        var rawPath = questionMark >= 0 ? rawTarget[..questionMark] : rawTarget;
        var query = questionMark >= 0 ? rawTarget[questionMark..] : string.Empty;
        var path = decodedPath ?? Uri.UnescapeDataString(rawPath);
        var feature = new HttpRequestFeature
        {
            Protocol = "HTTP/1.1",
            Scheme = "https",
            Method = method,
            Path = path,
            PathBase = string.Empty,
            QueryString = query,
            RawTarget = rawTarget,
        };
        var context = new DefaultHttpContext();
        context.Features.Set<IHttpRequestFeature>(feature);
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("public.example");
        context.Response.Body = new MemoryStream();
        configure?.Invoke(context.Request);
        return context;
    }

    public static string ReadBody(HttpContext context)
        => Encoding.UTF8.GetString(ReadBodyBytes(context));

    public static byte[] ReadBodyBytes(HttpContext context)
    {
        var stream = context.Response.Body;
        if (stream is MemoryStream memory) return memory.ToArray();
        using var copy = new MemoryStream();
        stream.Position = 0;
        stream.CopyTo(copy);
        return copy.ToArray();
    }

}
