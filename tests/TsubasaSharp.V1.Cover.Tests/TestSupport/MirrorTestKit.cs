using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using Microsoft.AspNetCore.Http;

namespace TsubasaSharp.V1.Cover.Tests;

/// <summary>Synthetic public answers, a loopback transport seam and option builders for mirror tests.</summary>
// privacy-scan: allow-file ip.public reason="Synthetic documentation address constants used only as fake public DNS answers in mirror tests"
internal static class MirrorTestKit
{
    public static readonly IPAddress PublicAddress = IPAddress.Parse("93.184.216.34");
    public static readonly IPAddress PublicAddressV6 = IPAddress.Parse("2606:2800:220:1:248:1893:25c8:1946");

    public static MirrorDnsResolver DnsMap(IReadOnlyDictionary<string, IPAddress[]> map, ConcurrentQueue<string>? seen = null)
        => (host, _) =>
        {
            seen?.Enqueue(host);
            return ValueTask.FromResult(map.TryGetValue(host, out var addresses) ? addresses : []);
        };

    public static MirrorDnsResolver SingleAnswer(IPAddress address, ConcurrentQueue<string>? seen = null)
        => (host, _) =>
        {
            seen?.Enqueue(host);
            return ValueTask.FromResult<IPAddress[]>([address]);
        };

    public static MirrorStreamConnector Loopback(TestUpstreamServer server, ConcurrentQueue<(IPAddress Address, int Port)>? seen = null)
        => async (address, port, cancellationToken) =>
        {
            seen?.Enqueue((address, port));
            var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, server.Port, cancellationToken).ConfigureAwait(false);
            return client.GetStream();
        };

    public static MirrorSiteOptions Options(
        string upstream,
        MirrorDnsResolver? resolver = null,
        MirrorStreamConnector? connector = null,
        string prefix = "/",
        bool followRedirects = true,
        int maxRedirects = 3,
        long maxBody = 1024 * 1024,
        TimeSpan? requestTimeout = null,
        TimeSpan? idleReadTimeout = null,
        TimeSpan? connectTimeout = null,
        TimeSpan? totalRequestTimeout = null,
        int maxConcurrent = 64,
        string userAgent = "TsubasaCover/1.0",
        RemoteCertificateValidationCallback? certificateValidation = null)
        => new()
        {
            Upstream = new Uri(upstream),
            PathPrefix = prefix,
            FollowRedirects = followRedirects,
            MaxRedirects = maxRedirects,
            MaxResponseBodyBytes = maxBody,
            RequestTimeout = requestTimeout ?? TimeSpan.FromSeconds(10),
            IdleReadTimeout = idleReadTimeout ?? TimeSpan.FromSeconds(10),
            ConnectTimeout = connectTimeout ?? TimeSpan.FromSeconds(10),
            TotalRequestTimeout = totalRequestTimeout ?? TimeSpan.FromMinutes(5),
            MaxConcurrentRequests = maxConcurrent,
            UserAgent = userAgent,
            TestDnsResolver = resolver,
            TestStreamConnector = connector,
            TestServerCertificateValidationCallback = certificateValidation,
        };

    public static async Task<DefaultHttpContext> HandleAsync(MirrorProxyHandler handler, string method, string rawTarget, Action<HttpRequest>? configure = null, string? decodedPath = null)
    {
        var context = HttpContextFactory.Create(method, rawTarget, decodedPath, configure);
        await handler.HandleAsync(context);
        return context;
    }
}
