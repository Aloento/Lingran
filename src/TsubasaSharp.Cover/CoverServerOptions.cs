using System.Net;
using System.Security.Authentication;
using Microsoft.Extensions.DependencyInjection;
using TsubasaSharp.Cover.Certificates;

namespace TsubasaSharp.Cover;

/// <summary>Content mode served to unauthenticated visitors on the public HTTPS listener.</summary>
public enum CoverSiteMode
{
    /// <summary>Built-in multi-page welcome site (default).</summary>
    Welcome,
    /// <summary>Operator-supplied public static directory, served through <see cref="StaticSiteHandler"/>.</summary>
    Static,
    /// <summary>Reverse proxy to one configured public third-party HTTP or HTTPS upstream.</summary>
    Mirror,
}

/// <summary>
/// Optional integration seam for additional public-port routes (for example authentication or control
/// endpoints built by another component). Invoked on the public HTTPS listener before the cover
/// site handler; return true when the response has been fully handled. It is never reachable
/// through a mirror upstream or from the loopback status listener.
/// </summary>
public delegate ValueTask<bool> CoverRequestPreprocessor(HttpContext context, CancellationToken cancellationToken);

/// <summary>Configuration for <see cref="CoverServer"/>.</summary>
public sealed class CoverServerOptions
{
    public CoverSiteMode Mode { get; init; } = CoverSiteMode.Welcome;

    /// <summary>Copy and branding for <see cref="CoverSiteMode.Welcome"/>; null uses the validated defaults.</summary>
    public WelcomeSiteOptions? Welcome { get; init; }

    /// <summary>Static directory settings; required in <see cref="CoverSiteMode.Static"/>.</summary>
    public StaticSiteOptions? Static { get; init; }

    /// <summary>Mirror settings; required in <see cref="CoverSiteMode.Mirror"/>.</summary>
    public MirrorSiteOptions? Mirror { get; init; }

    /// <summary>
    /// Certificate source and validation policy. <see cref="CoverCertificateOptions.Source"/> is mandatory:
    /// startup fails rather than generating or falling back to a self-signed certificate.
    /// </summary>
    public CoverCertificateOptions Certificates { get; init; } = new();

    /// <summary>
    /// Explicit public HTTPS listener array. When this array is non-null it supersedes
    /// <see cref="ListenAddress"/>, <see cref="ListenPort"/>, <see cref="EnableHttp1"/> and
    /// <see cref="EnableHttp2"/> for public listeners; an empty array is invalid and at least one listener must be enabled. Each
    /// listener has its own address, port, HTTP protocol set and public host-name declaration.
    /// </summary>
    public IReadOnlyList<CoverListenerOptions>? Listeners { get; init; }

    /// <summary>Local address to bind the single public HTTPS listener when <see cref="Listeners"/> is unused. Any local IPv4 or IPv6 address is allowed.</summary>
    public IPAddress ListenAddress { get; init; } = IPAddress.Any;

    /// <summary>TCP port for the single public HTTPS listener when <see cref="Listeners"/> is unused. 0 asks the OS for an ephemeral port; 443 is only the default.</summary>
    public int ListenPort { get; init; } = 443;

    public bool EnableHttp1 { get; init; } = true;

    public bool EnableHttp2 { get; init; } = true;

    /// <summary>
    /// Enabled TLS versions. TLS 1.3 is the default and the only protocol eligible for a public
    /// deployment. TLS 1.2 can be enabled explicitly for legacy or test interoperability, but it
    /// emits a persistent warning and makes <see cref="CoverServerStatus.AntiDetectionEligible"/> false.
    /// Older SSL/TLS versions are rejected.
    /// </summary>
    public SslProtocols TlsProtocols { get; init; } = SslProtocols.Tls13;

    /// <summary>
    /// When set, enables a separate plain-HTTP status-only listener on 127.0.0.1 at this port (0 picks an
    /// ephemeral port). It is never bound to a non-loopback address, never shares the public port, and
    /// exposes only GET/HEAD <c>/health</c> and <c>/status</c>. Null disables it.
    /// </summary>
    public int? ManagementPort { get; init; }

    /// <summary>Optional route hook invoked before the configured cover site on public requests.</summary>
    public CoverRequestPreprocessor? Preprocessor { get; init; }

    /// <summary>
    /// Opts this listener into larger HTTP/2 flow-control credit for authenticated HttpLane streams
    /// (32 MiB per stream and 64 MiB per connection, so one slow lane can retain up to about 32 MiB of
    /// receive credit). Defaults to false so an unauthenticated cover-only
    /// deployment retains Kestrel's normal anti-abuse flow-control limits. Enable only when HttpLane is
    /// actually wired through <see cref="Preprocessor"/>; an enabled listener's cover visitors share the
    /// enlarged HTTP/2 credit budget.
    /// </summary>
    public bool EnableHttpLaneHttp2Tuning { get; init; }

    /// <summary>
    /// Optional callback that adds services to the cover host's private dependency-injection container before it
    /// is built, for example <c>services.AddOpaqueBearerToken()</c> for an authenticated preprocessor endpoint.
    /// This hook adds no routes and Cover installs no endpoint routing or authorization middleware. The
    /// <see cref="Preprocessor"/> must authenticate explicitly. Register only what that handler needs; in particular,
    /// do not call <c>AddAuthorization()</c> on this minimal host (it has no routing services). The hook runs once
    /// during <see cref="CoverServer.StartAsync"/> and never for management requests.
    /// </summary>
    public Action<IServiceCollection>? ConfigureServices { get; init; }
}
