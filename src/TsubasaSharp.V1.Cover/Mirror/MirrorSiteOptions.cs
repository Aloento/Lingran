using System.Net;
using System.Net.Security;

namespace TsubasaSharp.V1.Cover;

internal delegate ValueTask<IPAddress[]> MirrorDnsResolver(string host, CancellationToken cancellationToken);

internal delegate ValueTask<Stream> MirrorStreamConnector(IPAddress address, int port, CancellationToken cancellationToken);

/// <summary>
/// Settings for mirroring a configured, unrelated third-party public website. No affiliation,
/// sponsorship or authorization is implied by the deployment; the operator is responsible for
/// the upstream's terms and for the content that is mirrored.
/// </summary>
public sealed class MirrorSiteOptions
{
    /// <summary>Absolute public HTTP or HTTPS origin on any port from 1 to 65535 (no userinfo, no query or fragment).</summary>
    public Uri? Upstream { get; init; }

    /// <summary>Local URL path prefix. Defaults to "/", which mirrors the whole site.</summary>
    public string PathPrefix { get; init; } = "/";

    /// <summary>Maximum number of upstream redirects to follow. Redirect targets must stay on the configured scheme, host and port and are revalidated as public targets.</summary>
    public int MaxRedirects { get; init; } = 3;

    /// <summary>When true (default), same-origin redirects from the upstream are followed after revalidating each target. When false, any redirect is rejected with 502.</summary>
    public bool FollowRedirects { get; init; } = true;

    /// <summary>Upper bound for a relayed response body. Responses declaring a larger Content-Length are rejected before streaming.</summary>
    public long MaxResponseBodyBytes { get; init; } = 16L * 1024 * 1024;

    /// <summary>Maximum time to receive upstream response headers for one hop.</summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Maximum gap between two reads while relaying a response body.</summary>
    public TimeSpan IdleReadTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Maximum time to resolve and connect to an upstream address.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Upper bound for the complete mirrored request, including all redirects and a streamed response. Defaults to five minutes.</summary>
    public TimeSpan TotalRequestTimeout { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Maximum number of concurrent mirrored requests served by one handler instance.</summary>
    public int MaxConcurrentRequests { get; init; } = 64;

    /// <summary>User-Agent sent to the upstream. Client-supplied User-Agent, cookies and credentials are never forwarded.</summary>
    public string UserAgent { get; init; } = "TsubasaCover/1.0";

    /// <summary>Test-only DNS seam. Production callers cannot set this property.</summary>
    internal MirrorDnsResolver? TestDnsResolver { get; init; }

    /// <summary>Test-only transport seam. Production callers cannot set this property; target validation still runs.</summary>
    internal MirrorStreamConnector? TestStreamConnector { get; init; }

    /// <summary>Test-only upstream TLS validation callback. Production callers cannot set this property.</summary>
    internal RemoteCertificateValidationCallback? TestServerCertificateValidationCallback { get; init; }
}
