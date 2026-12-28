
# TsubasaSharp.Cover

Cover-site library for the independent Tsubasa-Sharp line. It runs three public HTTPS site
modes on Kestrel (welcome, static directory, or a constrained reverse proxy) and supplies
certificate loading, validation, hot-reload and persistent risk reporting. It is a library:
host composition, configuration parsing, authentication and ACME issuance are integration
responsibilities rather than part of this project. The separate TsubasaSharp.ServerHost project is a bounded
development host slice that consumes this library for Kestrel HTTPS Cover; it does not add TS1,
Auth or ACME to the server.

## Modes

- **Welcome** (`CoverSiteMode.Welcome`): a self-contained, configurable multi-page site with
  local CSS/SVG assets, no external scripts or fonts, and a Content Security Policy. The default
  copy presents an ordinary small studio; its `Example Studio` name and `example.com` contact
  address are reserved placeholders and should be replaced with the operator's own identity.
- **Static** (`CoverSiteMode.Static`, `StaticSiteOptions.RootDirectory`): serves only files under
  an existing operator-supplied directory. Directory traversal, dot files, escaping symlinks and
  non-web file extensions are rejected; directory listings are not generated. Byte ranges,
  conditional requests and Brotli/gzip compression are supported.
- **Mirror** (`CoverSiteMode.Mirror`, `MirrorSiteOptions.Upstream`): a read-only reverse proxy
  for one configured, unrelated public HTTP or HTTPS origin on any port. No affiliation or
  authorization is assumed; the operator remains responsible for the upstream's terms and content.

The default public transport is configured for TLS 1.3 only with HTTP/1.1 and HTTP/2. It
requires an operating system TLS stack with TLS 1.3 support; older stacks refuse the handshake
instead of falling back to TLS 1.2. HTTP/3 is not enabled. Public listeners are configured as
an explicit array; every enabled entry can use its own address, port (0 requests an ephemeral
port), HTTP protocol selection and metadata hostnames:

```csharp
Listeners = new[]
{
    new CoverListenerOptions { Id = "public", ListenAddress = IPAddress.Any, ListenPort = 443 },
};
```

The legacy single-listener properties (`ListenAddress`, `ListenPort`, `EnableHttp1`,
`EnableHttp2`) remain supported when `Listeners` is null. Setting `Listeners` to an empty array
or an array with no enabled entry is rejected. Startup is rolled back as a whole if any
listener fails to bind.

TLS 1.2 can be enabled only by explicitly setting `TlsProtocols` to include it for legacy
interoperability or local tests. Such a configuration repeatedly reports a warning through
status and logs and sets `AntiDetectionEligible` to false. TLS 1.2 is not a conforming public
transport for the anti-detection target.

## Minimal usage

```csharp
using System.Net;
using TsubasaSharp.Cover;
using TsubasaSharp.Cover.Certificates;

await using var server = new CoverServer(new CoverServerOptions
{
    Mode = CoverSiteMode.Static,
    Static = new StaticSiteOptions { RootDirectory = "/srv/public-site" },
    Listeners = [new CoverListenerOptions { Id = "public", ListenAddress = IPAddress.Any, ListenPort = 443 }],
    Certificates = new CoverCertificateOptions
    {
        Source = ManualCertificateSource.Create(new ManualCertificateOptions
        {
            PemPath = "/etc/cover/fullchain.pem",
            PemKeyPath = "/etc/cover/private-key.pem",
        }),
        Domains = ["www.example.com"],
    },
    ManagementPort = 0, // optional loopback-only health/status listener
});

await server.StartAsync();
// server.BoundPort, server.BoundManagementPort, server.GetStatus()
```

`StartAsync` fails with `CoverServerStartupException` when no valid certificate is available;
it never generates a self-signed certificate implicitly. `GetStatus()` returns the same snapshot
as the local status endpoint. Call `ReloadCertificateAsync()` to retry a failed reload manually.

### Mirror configuration

```csharp
Mirror = new MirrorSiteOptions
{
    Upstream = new Uri("https://www.example.com"),
    PathPrefix = "/",
    MaxResponseBodyBytes = 16L * 1024 * 1024,
    MaxRedirects = 3,
    TotalRequestTimeout = TimeSpan.FromMinutes(5),
}
```

The mirror uses the YARP 2.3.0 direct HTTP forwarder with a custom security boundary around
every hop and stream. It accepts only GET and HEAD, rejects requests that carry a body,
and does not forward
`Authorization`, `Cookie`, `Proxy-Authorization` or other client credentials to the upstream.
Only an allowlist of presentation/conditional headers is forwarded. Upstream `Set-Cookie`,
`WWW-Authenticate`, `Location` and other sensitive or hop-by-hop response headers are not
returned, cookies are not stored by the proxy and there is no shared cookie jar. Range,
conditional request headers and their response headers are forwarded, and response bodies are
streamed without buffering (including Server-Sent Events). A WebSocket upgrade on GET is
forwarded end to end with credential isolation and a validated upstream accept; non-WebSocket
Upgrades are rejected before contact.

Before every upstream connection, initial target or redirect hop, the target is checked as a
public internet destination and its DNS answers are revalidated; the actual socket connects to
the checked address, which closes the validation-to-connect DNS-rebinding gap. Loopback,
private, link-local, CGNAT, multicast and other non-public or reserved ranges, including cloud
metadata addresses, are rejected. Explicit http/https upstream ports from 1 to 65535 are
accepted; system proxies and automatic redirects are disabled. Redirects are followed only to
the same scheme, host and port (cross-origin and HTTPS-to-HTTP redirects are refused), never
for an upgraded request, and are bounded by `MaxRedirects` with loop detection. HTTPS upstream
certificates use normal platform validation. Response size, header/connect/read/idle and total
request timeouts, and concurrency are bounded; excess concurrent requests receive 503 with
`Retry-After: 1`. A declared `Content-Length` over the limit is refused before the body is read;
a streamed response is aborted if it exceeds the limit rather than being completed or replaced
with a misleading error body. Browser-facing failures are plain 502/504 responses that reveal
no upstream address, resolver output or stack trace.

### Certificates

`ManualCertificateSource` loads PEM (combined or separate encrypted/unencrypted private key) or
PFX bundles with a password callback. Parsing, private-key matching, validity, SAN coverage,
chain order and private-file permissions are validated on every load. With change watching
enabled, a successful reload swaps the active certificate; a failed reload records the error and
keeps the previous certificate serving. Existing TLS connections are not forcibly interrupted.

Self-signed service exists only for local development and requires both
`Source = SelfSignedCertificateSource.Create(["localhost"])` and explicit
`ExplicitlyAllowSelfSigned = true`. Its high-risk warning and `AntiDetectionEligible = false`
remain in status/logging while the certificate is active; it is never counted as an
anti-detection capability and is not a substitute for a publicly trusted certificate.

When no logger factory is supplied, warnings (including a high-risk self-signed certificate and
TLS 1.2 compatibility mode) are written to standard error at startup; otherwise they go through
the supplied logger. `CoverServerStatus.Warnings` and `HighRiskSelfSignedInUse` remain available
at runtime and through the status listener.

`ICertificateSource` is the integration point for ACME or another renewal mechanism. No ACME
client, account handling, HTTP-01/TLS-ALPN challenge serving or embedded credentials are included
in this library. `CertificateStatus.Warnings` and `LastReloadError` must be surfaced by the host.

### Local status listener

Setting `ManagementPort` starts a separate plain-HTTP listener bound only to `127.0.0.1`.
`GET`/`HEAD` `/health` and `/status` report health, mode, bound ports, transport settings,
certificate warnings and `AntiDetectionEligible`. Other paths return 404 and non-GET/HEAD
methods return 405. The public listener never exposes this status surface; a mirror upstream
cannot address it, and the public `/status` and `/health` paths are served by the configured
cover mode instead.

After the loopback peer check, every management request is checked against the loopback authority
boundary before routing. `Host` must be `127.0.0.1:<bound-port>`, `localhost:<bound-port>`
(case-insensitive), or an IPv6 loopback literal in brackets with the bound port, such as
`[::1]:<bound-port>`. Omitting the port is accepted only when the bound management port is 80.
A non-matching `Host` returns 400 `{"error":"invalid_host"}` without reflecting the supplied value;
a missing `Host` is also rejected with 400 (by Kestrel before routing for HTTP/1.1, and by this
policy for HTTP/1.0). When `Origin` is present it must be exactly the same-origin `http://`
authority (same canonical host spelling and port); cross-origin, malformed, multiple or non-HTTP
origins return 403 `{"error":"invalid_origin"}`. Requests without `Origin`, such as local health
probes, remain accepted. These checks apply to every management path and method before routing and
responses carry no CORS headers. The listener is plain HTTP with no TLS handshake or SNI and is
still an anonymous loopback control surface, not an authenticated remote API.

## Known boundaries

- This library includes no standalone executable, CLI, configuration-file schema or TCP/UDP tunnel integration. The separate TsubasaSharp.ServerHost project is a bounded Kestrel HTTPS Cover host slice. By default it runs Cover only; through library-only options it can add an authenticated TS1 HTTP/2 lane on the same HTTPS listener, with a caller-supplied handler and bearer-token store. Cover itself still implements no tunnel or certificate issuance; TsubasaSharp.ServerHost supplies ACME-issued certificates through the certificate-source seam.
- Mirror upstream requests use HTTP/1.1. WebSocket proxying is verified for HTTP/1.1 on both sides;
  HTTP/2 extended-CONNECT WebSocket, HTTP/3 and forward proxy mode are not implemented. Public
  clients still negotiate HTTP/2 with the cover listener.
- `Preprocessor` is the public-route hook for host-owned authentication or control endpoints; it
  runs before the cover handler and must finish its own response. It is not reachable via the
  mirror or loopback management listener. No authentication implementation is bundled here.
- Static and mirror modes are public-content features. Do not configure them with private or
  authentication-only content.
- The in-memory proxy does not cache public responses. Upstream cache headers are relayed, while
  `Cache-Control: no-store` is sent on error responses and WebSocket handshakes.

## Verify

```bash
dotnet test tests/TsubasaSharp.Cover.Tests/TsubasaSharp.Cover.Tests.csproj
```

Tests use only synthetic certificates, loopback sockets, RFC 5737/3849 documentation addresses
and temporary directories. No external service is contacted.
