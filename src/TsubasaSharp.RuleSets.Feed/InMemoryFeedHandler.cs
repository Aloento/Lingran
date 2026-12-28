using System.Net;
using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.RuleSets.Feed;

/// <summary>Serves only the already-verified in-memory candidate bundle to the Update state machine.</summary>
internal sealed class InMemoryFeedHandler : HttpMessageHandler
{
    private readonly Dictionary<string, byte[]> _bodies = new(StringComparer.Ordinal);

    public InMemoryFeedHandler(byte[] manifest, IReadOnlyDictionary<string, byte[]> sets)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(sets);
        _bodies.Add("/manifest.json", manifest);
        foreach ((string id, byte[] bytes) in sets) _bodies.Add("/" + RuleSetCatalog.FileNameFor(id), bytes);
    }

    public int RequestCount { get; private set; }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        RequestCount++;
        if (request.Method != HttpMethod.Get || request.RequestUri is null)
            return Task.FromResult(Response(request, HttpStatusCode.MethodNotAllowed, null));
        return Task.FromResult(_bodies.TryGetValue(request.RequestUri.AbsolutePath, out byte[]? body)
            ? Response(request, HttpStatusCode.OK, body)
            : Response(request, HttpStatusCode.NotFound, null));
    }

    private static HttpResponseMessage Response(HttpRequestMessage request, HttpStatusCode status, byte[]? body)
    {
        var response = new HttpResponseMessage(status) { RequestMessage = request };
        if (body is not null)
        {
            response.Content = new ByteArrayContent(body);
            response.Content.Headers.ContentLength = body.LongLength;
        }
        return response;
    }
}
