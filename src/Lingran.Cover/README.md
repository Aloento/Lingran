# Lingran.Cover

**A small, security-conscious HTTPS cover site library for Kestrel: welcome site, static files or a constrained mirror.**

`Lingran.Cover` runs three public HTTPS site modes on Kestrel — a welcome site, a static directory or a tightly constrained read-only reverse proxy — and supplies certificate loading, validation, hot reload and local status reporting. It is a library: host composition, configuration parsing, authentication, ACME issuance and tunnel integration belong to the surrounding application.

> [!IMPORTANT]
> **Current status — a bounded library, not a deployable server.** There is no standalone executable, CLI, configuration schema or default certificate. HTTPS must be configured with an operator-supplied certificate source; the library never generates a self-signed certificate implicitly. A separate development host, `Lingran.ServerHost`, composes Cover for a bounded Kestrel HTTPS host but adds no full tunnel, authentication or issuance by itself.

## At a glance

| | |
| --- | --- |
| Modes | Welcome, Static, Mirror |
| Public transport | HTTPS with TLS 1.3 only by default; HTTP/1.1 and HTTP/2 over TCP; opt-in HTTP/3 over UDP on the same listener/port |
| HTTP/3 | Disabled by default; opt-in via `EnableHttp3` |
| Certificate input | Operator-supplied PEM/PFX via `ICertificateSource`; explicit development-only self-signed mode |
| Management surface | Optional plain-HTTP loopback listener on `127.0.0.1` |
| Request hook | `Preprocessor` for host-owned routes; not reachable through the mirror or management listener |

## Site modes

| Mode | Purpose | Key properties |
| --- | --- | --- |
| `CoverSiteMode.Welcome` | Self-contained small site | Configurable multi-page copy, local CSS/SVG only, no external scripts or fonts, Content Security Policy |
| `CoverSiteMode.Static` | Serve a directory | Existing operator-supplied root only; no listings; rejects traversal, dot files, escaping symlinks and non-web extensions; range, conditional requests and Brotli/gzip |
| `CoverSiteMode.Mirror` | Read-only reverse proxy | One configured unrelated public HTTP/HTTPS origin on any port; strict per-hop network, redirect and credential policy |

The default Welcome copy uses reserved placeholder names such as `Example Studio` and `example.com`. Replace them with the operator's own identity before publishing. Mirror assumes no affiliation with or authorization from the upstream; the operator remains responsible for the upstream's terms and content.

## Transport and listeners

Public transport defaults to **TLS 1.3 only** with HTTP/1.1 and HTTP/2. It requires an operating-system TLS stack with TLS 1.3 support; older stacks refuse the handshake rather than falling back. HTTP/3 is disabled by default and explicit opt-in via `CoverServerOptions.EnableHttp3` or a listener's `CoverListenerOptions.EnableHttp3`; it binds UDP on the same address/port as the TCP HTTPS listener, requires TLS 1.3 and the app-local approved MsQuic 2.6.5 OpenSSL runtime, uses the current certificate snapshot for new TCP and UDP handshakes (live reload rotates both; existing connections survive), and sends `Alt-Svc: h3=":<port>"; ma=86400` on HTTP/1.1, HTTP/2 and HTTP/3 responses for H3-enabled ports (identical in cover-only and H3-exit configurations). H3 listener options disable 0-RTT and do not enable WebTransport or HTTP/3 datagrams. `CoverServerStatus` reports `HTTP/3` alongside HTTP/1.1 and HTTP/2.

TLS 1.2 is available only by explicitly setting `CoverServerOptions.TlsProtocols` to include it, for legacy interoperability or local tests. Such a configuration repeatedly reports a warning through status and logs, and sets `AntiDetectionEligible` to `false`. It is not a conforming public transport.

Public listeners are an explicit array; each enabled entry has its own address, port (0 requests an ephemeral port), HTTP protocol selection and descriptive public host names:

```csharp
Listeners = new[]
{
    new CoverListenerOptions { Id = "public", ListenAddress = IPAddress.Any, ListenPort = 443 },
};
```

All enabled listeners serve the same cover mode. The legacy single-listener properties (`ListenAddress`, `ListenPort`, `EnableHttp1`, `EnableHttp2`) remain when `Listeners` is `null`. An empty `Listeners` array or one with no enabled entry is rejected. Startup is rolled back as a whole if any listener fails to bind. `PublicHostNames` is descriptive metadata only; requests are never routed or authorized by the `Host` header.

## Usage

```csharp
using System.Net;
using Lingran.Cover;
using Lingran.Cover.Certificates;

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

`StartAsync` fails with `CoverServerStartupException` when no valid certificate is available. `GetStatus()` returns the same snapshot as the local status endpoint. `ReloadCertificateAsync()` retries a failed reload on demand.

`CoverServerOptions.Preprocessor` is a request hook for host-owned routes. It runs before the cover handler and must finish its own response. `ConfigureServices` adds services to Cover's private container. The preprocessor is not reachable through the mirror or the management listener; Cover bundles no authentication implementation.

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

Mirror accepts only `GET` and `HEAD`, rejects requests that carry a body and forwards to HTTP/1.1 upstreams through YARP with its own security boundary. Client credentials (`Authorization`, `Cookie`, `Proxy-Authorization` and similar headers) are not forwarded; only a small allowlist of presentation and conditional headers crosses the boundary. Upstream `Set-Cookie`, `WWW-Authenticate`, `Location` and other sensitive or hop-by-hop response headers are not returned. No cookies are stored and there is no shared cookie jar. Range and conditional headers and their responses are forwarded; bodies stream without buffering, including Server-Sent Events. A WebSocket upgrade on `GET` is forwarded end to end with credential isolation and a validated upstream accept; other upgrades are rejected before contact.

Before every initial connection, redirect hop and actual socket connect, the target is checked as a public internet destination and its DNS answers are revalidated. The socket connects to the checked address, closing the validation-to-connect DNS-rebinding gap. Loopback, private, link-local, CGNAT, multicast and other reserved or non-public ranges, including cloud metadata addresses, are rejected. Explicit HTTP or HTTPS ports 1–65535 are accepted; system proxies and automatic redirects are disabled. Redirects are followed only to the same scheme, host and port, never for an upgraded request, and are bounded by `MaxRedirects` with loop detection. HTTPS upstream certificates use normal platform validation. Response size, header, connect, read, idle and total timeouts and concurrency are bounded; excess concurrent requests receive `503` with `Retry-After: 1`. A declared `Content-Length` over the limit is refused before the body is read; a streamed response over the limit is aborted rather than replaced with a misleading error body. Browser-facing failures are plain `502`/`504` responses.

### Certificates

`ManualCertificateSource` loads PEM (combined, separate, encrypted or unencrypted private key) or PFX bundles with a password callback. Parsing, key match, validity, SAN coverage, chain order and private-file permissions are validated on every load. With change watching enabled, a successful reload swaps the active certificate; a failed reload records the error and keeps the previous certificate serving. Existing TLS connections are not forcibly interrupted.

Self-signed service exists only for local development and requires both `Source = SelfSignedCertificateSource.Create(["localhost"])` and explicit `ExplicitlyAllowSelfSigned = true`. Its high-risk warning and `AntiDetectionEligible = false` remain in status and logs while the certificate is active. It is not a substitute for a publicly trusted certificate.

When no logger factory is supplied, warnings — including self-signed use and TLS 1.2 compatibility mode — are written to standard error at startup; otherwise they go through the supplied logger. `CoverServerStatus.Warnings` and `HighRiskSelfSignedInUse` are available at runtime and through the status listener. `ICertificateSource` is the integration seam for ACME or another renewal mechanism; `CertificateStatus.Warnings` and `LastReloadError` must be surfaced by the host. Cover does not include an ACME client, account handling, challenge responders or embedded credentials.

### Local management listener

Setting `ManagementPort` starts a separate plain-HTTP listener bound only to `127.0.0.1`. `GET`/`HEAD` `/health` and `/status` report health, mode, bound ports, transport settings, certificate warnings and `AntiDetectionEligible`. Other paths return `404`; other methods return `405`. The public listener never exposes this surface, and a mirror upstream cannot address it; public `/status` and `/health` paths are served by the configured cover mode.

After the loopback peer check, every management request is checked against the loopback authority boundary before routing:

- `Host` must be `127.0.0.1:<port>`, `localhost:<port>` (case-insensitive) or an IPv6 loopback literal in brackets with the bound port. Omitting the port is accepted only when the bound port is 80. A missing or non-matching `Host` returns `400` `{"error":"invalid_host"}` without reflecting the supplied value.
- When `Origin` is present it must be exactly the same-origin `http://` authority, with the same canonical host spelling and port. Cross-origin, malformed, multiple or non-HTTP origins return `403` `{"error":"invalid_origin"}`. Requests without `Origin`, such as local health probes, remain accepted.
- These checks apply to every management path and method before routing. Responses carry no CORS headers.

The listener is plain HTTP with no TLS handshake or SNI, and is an anonymous loopback control surface — not an authenticated remote API. Keep it local.

## Security and boundaries

- Mirror egress is constrained per hop: public destination classification, DNS revalidation and a socket pinned to the checked address. No system proxy, automatic redirect or cross-origin redirect is used.
- Client credentials are stripped and upstream sensitive response headers are not returned. Static and mirror modes are public-content features; do not serve private or authentication-only content from them.
- The in-memory proxy does not cache public responses. Upstream cache headers are relayed, while `Cache-Control: no-store` is sent on error responses and WebSocket handshakes.
- TLS 1.2 compatibility and self-signed certificates are explicit, loud downgrades that keep `AntiDetectionEligible` false; neither is a conforming public configuration.

## Current limits

- No standalone executable, CLI, configuration-file schema, TCP/UDP tunnel integration or certificate issuance. `Lingran.ServerHost` is the separate bounded host slice.
- Mirror upstream requests use HTTP/1.1. WebSocket proxying is verified for HTTP/1.1 on both sides. HTTP/2 extended-CONNECT WebSockets, HTTP/3 WebSockets/upstream HTTP/3 and forward-proxy mode are not implemented. Public cover clients negotiate HTTP/1.1, HTTP/2, or opt-in HTTP/3 when the listener enables it.
- No authentication is bundled. `Preprocessor` is a hook for host-owned auth or control routes and is not part of mirror or management access.
- HTTP/3 is opt-in and disabled by default. When enabled, the listener disables 0-RTT, does not enable WebTransport or HTTP/3 datagrams, and requires TLS 1.3; cover-only mode remains HTTP/1.1 and HTTP/2. A host-owned `Http3TunnelHandler` hook is invoked only for HTTP/3 requests on an enabled listener port before the cover pipeline.

## Verification

```sh
dotnet test tests/Lingran.Cover.Tests/Lingran.Cover.Tests.csproj
```

Tests use only synthetic certificates, loopback sockets, RFC 5737/3849 documentation addresses and temporary directories. No external service is contacted.

## Related documentation

- [Lingran.Acme](../Lingran.Acme/README.md) — certificate issuance and the `ICertificateSource` consumers.
- [Lingran.ServerHost](../Lingran.ServerHost/README.md) — bounded host composition.
- [Security model](../../docs/en/security.md) — repository-wide trust boundaries.
- [Module reference](../../docs/en/modules.md) — all modules at a glance.
