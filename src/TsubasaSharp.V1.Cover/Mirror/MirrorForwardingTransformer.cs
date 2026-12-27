using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http;
using Yarp.ReverseProxy.Forwarder;

namespace TsubasaSharp.V1.Cover;

/// <summary>Builds outbound requests from an allowlist and cleans upstream response headers before YARP relays them.</summary>
internal sealed class MirrorForwardingTransformer : HttpTransformer
{
    private static readonly string[] RelayedResponseHeaders =
    [
        "Accept-Ranges", "Cache-Control", "Content-Disposition", "Content-Encoding", "Content-Language",
        "Content-Length", "Content-Range", "Content-Type", "ETag", "Expires", "Last-Modified", "Vary",
    ];

    private static readonly string[] UpgradeResponseHeaders =
    [
        "Sec-WebSocket-Accept", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions",
    ];

    private readonly MirrorSiteOptions _options;

    public MirrorForwardingTransformer(MirrorSiteOptions options)
    {
        _options = options;
    }

    public override ValueTask TransformRequestAsync(HttpContext httpContext, HttpRequestMessage proxyRequest, string destinationPrefix, CancellationToken cancellationToken)
    {
        var state = MirrorProxyHandler.GetState(httpContext);
        state.EnsureActivityRegistration(cancellationToken);
        proxyRequest.RequestUri = state.InitialUri;
        proxyRequest.Headers.Host = state.InitialUri.Authority;
        proxyRequest.Headers.TryAddWithoutValidation("User-Agent", _options.UserAgent);
        foreach (var (name, value) in state.ForwardedHeaders)
        {
            proxyRequest.Headers.TryAddWithoutValidation(name, value);
        }
        if (state.IsWebSocket)
        {
            foreach (var (name, value) in state.WebSocketHeaders)
            {
                proxyRequest.Headers.TryAddWithoutValidation(name, value);
            }
        }
        proxyRequest.Options.Set(MirrorRequestState.RequestOption, state);
        return ValueTask.CompletedTask;
    }

    public override async ValueTask<bool> TransformResponseAsync(HttpContext httpContext, HttpResponseMessage? proxyResponse, CancellationToken cancellationToken)
    {
        if (proxyResponse is null) return false;
        if (!await base.TransformResponseAsync(httpContext, proxyResponse, cancellationToken).ConfigureAwait(false)) return false;
        var state = MirrorProxyHandler.GetState(httpContext);
        var headers = httpContext.Response.Headers;
        var allowed = state.Upgraded ? UpgradeResponseHeaders : RelayedResponseHeaders;
        foreach (var name in headers.Keys.ToArray())
        {
            if (!allowed.Contains(name, StringComparer.OrdinalIgnoreCase)) headers.Remove(name);
        }
        headers["X-Content-Type-Options"] = "nosniff";
        headers["Referrer-Policy"] = "no-referrer";
        if (state.Upgraded) headers["Cache-Control"] = "no-store";
        return true;
    }

    public override ValueTask TransformResponseTrailersAsync(HttpContext httpContext, HttpResponseMessage proxyResponse, CancellationToken cancellationToken)
        => ValueTask.CompletedTask;
}
