# TsubasaSharp.V1.Cover

Prototype cover-site library for the independent Tsubasa-Sharp v1.0.0 line. It runs three
public HTTPS site modes on Kestrel (welcome, static directory, or a constrained reverse proxy)
and supplies certificate loading, validation, hot-reload and persistent risk reporting.
It is a library: host composition, configuration parsing, authentication and ACME issuance are
integration responsibilities rather than part of this project.

## Modes

- **Welcome** (`CoverSiteMode.Welcome`): a self-contained, configurable multi-page site with
  local CSS/SVG assets, no external scripts or fonts, and a Content Security Policy. The default
  brand and contact address (`example.com`) are fictional placeholders.
- **Static** (`CoverSiteMode.Static`, `StaticSiteOptions.RootDirectory`): serves only files under
  an existing operator-supplied directory. Directory traversal, dot files, escaping symlinks and
  non-web file extensions are rejected; directory listings are not generated. Byte ranges,
  conditional requests and Brotli/gzip compression are supported.
- **Mirror** (`CoverSiteMode.Mirror`, `MirrorSiteOptions.Upstream`): a read-only reverse proxy
  for one configured, unrelated public HTTP or HTTPS origin. No affiliation or authorization is
  assumed; the operator remains responsible for the upstream's terms and content.

The public listener supports HTTP/1.1 and HTTP/2 over HTTPS, TLS 1.2 and TLS 1.3 (TLS 1.3 is
negotiated when the operating system's TLS stack provides it), an arbitrary local bind address
and any port (0 requests an ephemeral port). HTTP/3 is not enabled.

## Minimal usage

```csharp
using System.Net;
using TsubasaSharp.V1.Cover;
using TsubasaSharp.V1.Cover.Certificates;

await using var server = new CoverServer(new CoverServerOptions
{
    Mode = CoverSiteMode.Static,
    Static = new StaticSiteOptions { RootDirectory = "/srv/public-site" },
    ListenAddress = IPAddress.Any,
    ListenPort = 443,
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
}
```

The mirror accepts only GET and HEAD, never forwards request bodies, and does not forward
`Authorization`, `Cookie`, `Proxy-Authorization` or other client credentials to the upstream.
Only an allowlist of presentation/conditional headers is forwarded. Upstream `Set-Cookie`,
`WWW-Authenticate`, `Location` and other sensitive or hop-by-hop response headers are not
returned, cookies are not stored, and there is no shared cookie jar.

Before every upstream connection, initial target or redirect hop, the target is checked as a
public internet destination and its DNS answers are revalidated; the actual socket connects to
the checked address, which closes the validation-to-connect DNS-rebinding gap. Loopback,
private, link-local, CGNAT, multicast and other non-public or reserved ranges, including cloud
metadata addresses, are rejected. Only default HTTP/HTTPS ports (80/443) are accepted, system
proxies and automatic redirects are disabled, redirect chains are bounded and loop-checked, and
HTTPS upstream certificates use normal platform validation. Response size, header/connect/read
timeouts and concurrency are bounded. A response already in progress is aborted if it exceeds a
limit rather than being completed or replaced with a misleading error body.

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

`ICertificateSource` is the integration point for ACME or another renewal mechanism. No ACME
client, account handling, HTTP-01/TLS-ALPN challenge serve and no embedded token are included in
this prototype. `CertificateStatus.Warnings` and `LastReloadError` must be surfaced by the host.

### Local status listener

Setting `ManagementPort` starts a separate plain-HTTP listener bound only to `127.0.0.1`.
`GET`/`HEAD` `/health` and `/status` report health, mode, bound ports, transport settings,
certificate warnings and `AntiDetectionEligible`. Other paths return 404 and non-GET/HEAD
methods return 405. The public listener never exposes this status surface; a mirror upstream
cannot address it, and the public `/status` and `/health` paths are served by the configured
cover mode instead.

## Known boundaries

- No standalone executable, CLI, configuration-file schema or TCP/UDP tunnel integration is included.
- Mirror upstream requests use HTTP/1.1; WebSocket/HTTP Upgrade proxying is not implemented.
- `Preprocessor` is the public-route hook for host-owned authentication or control endpoints; it
  runs before the cover handler and must finish its own response. It is not reachable via the
  mirror or loopback listener.
- Static and mirror modes are public-content features. Do not configure them with private or
  authentication-only content.

## Verify

```bash
dotnet test tests/TsubasaSharp.V1.Cover.Tests/TsubasaSharp.V1.Cover.Tests.csproj
```

Tests use only synthetic certificates, loopback sockets, RFC 5737/3849 documentation addresses
and temporary directories. No external service is contacted.