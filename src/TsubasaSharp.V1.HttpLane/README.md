# TsubasaSharp.V1.HttpLane

Authenticated HTTP/2 full-duplex lane for the shared v1 `TS1_PACKET` frame envelope. This library owns the
wire framing and one HTTP/2 request stream. Session binding, carrier-independent routing, replacement policy,
and any multi-lane pool belong to `V1.Session`, not here.

## Wire contract

Each lane direction is a sequence of frames:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `frame_len`, unsigned big-endian; number of bytes after this field |
| 4 | 1 | `frame_kind`; `0x01` is `TS1_PACKET` |
| 5 | `frame_len - 1` | opaque TS1 packet payload |

`MaxPacketSize` (`Mps`) is fixed per session and must match at both ends. The codec accepts 64..65535,
defaults to 16384, accepts payloads of 0..Mps bytes in the decoder, and emits only TS1 packets of 8..Mps
bytes. A zero or over-limit length, unknown kind, or a body ending inside a header or payload is a
`Ts1ProtocolException` / protocol error. `frame_kind=0x11` (`CODED_BLOCK`) is explicitly
`UnsupportedFrameKind`; this lane carries only `TS1_PACKET`. The decoder never delivers a malformed frame.

`Ts1FrameDecoder.Feed` consumes arbitrary byte chunks incrementally; the sender may split a header or
payload at any boundary. Length is validated as soon as four bytes are available, before any payload
allocation. The decoder keeps at most one reusable Mps-sized fragment buffer, retains no stream of prior
frames, and passes complete unfragmented payloads without copying. The lane copies a payload before
publishing it to its callback, so callback memory is independent of the receive buffer.

## Server

`HttpLaneServer.TryHandleAsync(HttpContext, CancellationToken)` returns `false` only for a different
request path. For the configured path it handles the request itself: wrong method is a standard empty
405 (`Allow: POST`), non-HTTP/2 is 505, a failed transport guard is 400, a missing/invalid/revoked bearer
is the Auth library's empty 401 challenge, and a server at `MaxConcurrentLanes` is 429 with `Retry-After: 1`.
None of those outcomes creates a lane or invokes `OnLaneStartedAsync` / `Closed`.

After bearer authentication and admission, the handler disables response buffering and flushes an empty
`200`, `application/octet-stream`, `Cache-Control: no-store` response before the lane callback reads or
writes packets. The bounded outbound queue applies backpressure through `HttpLaneServerLane.SendPacketAsync`.
Request and response body loops run independently. A clean half-close lets the other direction finish; a
protocol error, callback failure, abort, or transport cancellation closes both directions and reports the
classified `HttpLaneClosure` exactly once.

### Active bearer revalidation

Each lane holds a credential lease for the `TokenId` authenticated at admission. The bundled
`InMemoryBearerTokenStore` and `JsonFileBearerTokenStore` implement `IBearerTokenInvalidationSource`: after a
local revoke, device revoke or rotation commits, they publish a notification outside the store lock or file lease.
`HttpLaneServer` watches only its lease's token and invalidates the lane when a matching notification arrives.
Independently, every admitted lane calls `BearerTokenService.GetActiveAsync(tokenId)` immediately, then rechecks
at `TokenRevalidationInterval` (default one second; allowed 50 milliseconds through five minutes). A check is
shortened to run no later than the token's expiry. Polling covers custom stores without notifications, record
deletion and changes committed by another process; detection of those changes is bounded by the interval.
Duplicate notifications and checks are idempotent. A missing record or a store read failure fails closed.

Invalidation is a hard close, not a half-close or drain: the lane stops accepting outbound work and publishing
inbound packets, cancels request processing, and resets the HTTP/2 stream. The server's `Closed` callback observes
`TokenInvalidated`; subsequent sends throw `HttpLaneClosedException` with that reason. Cover and other connections
on the same listener remain available, and the invalid token is refused on new connections. No host lane registry
or manual `Abort()` is required for revocation, rotation, device revocation or expiry. A handler that ignores
cancellation can delay its session's cleanup after the lane closes, so handlers must return promptly.

`HttpLaneServerOptions.RequireHttps` defaults to `true` and requires both an HTTPS request and a negotiated
TLS 1.3 handshake (`ITlsHandshakeFeature.Protocol == SslProtocols.Tls13`). The test hosts set it to `false`
only for synthetic loopback h2c and the Windows 10 TLS 1.2 composition case. The library cannot detect
TLS/QUIC 0-RTT: the host must disable or reject early data before exposing this listener.

After authentication, the handler removes Kestrel's request-body cap for that lane when the host exposes
`IHttpMaxRequestBodySizeFeature` (Cover sets 64 KiB for ordinary requests). A read-only non-null cap is not
silently bypassed; lane setup fails instead. Ordinary Cover requests retain the host's normal limits.

### Cover public-port composition

Use the existing Cover preprocessor and service-registration hooks. Cover owns no lane routing or
middleware change:

```csharp
using System.Net;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Cover;
using TsubasaSharp.V1.Cover.Certificates;
using TsubasaSharp.V1.HttpLane;

var lane = new HttpLaneServer(new HttpLaneServerOptions
{
    Path = "/api/stream",
    OnLaneStartedAsync = async (connection, cancellationToken) =>
    {
        // Register handlers before returning, then hand `connection` to the session runtime.
        // The server hard-closes this lane automatically when its bearer credential becomes invalid.
    },
});
var store = new InMemoryBearerTokenStore(); // replace with a durable IBearerTokenStore in production
await using var cover = new CoverServer(new CoverServerOptions
{
    ListenAddress = IPAddress.Loopback, // synthetic local example; production binds its chosen address
    ListenPort = 4433,
    Certificates = new CoverCertificateOptions
    {
        Source = ManualCertificateSource.Create(new ManualCertificateOptions
        {
            PemPath = "/etc/cover/fullchain.pem",
            PemKeyPath = "/etc/cover/private-key.pem",
        }),
        Domains = ["example.com"],
    },
    Preprocessor = lane.TryHandleAsync,
    ConfigureServices = services =>
    {
        services.AddSingleton<IBearerTokenStore>(store);
        services.AddOpaqueBearerToken();
        // Do not call AddAuthorization() here: Cover is a minimal host without endpoint routing services.
    },
});
```

`CoverServerOptions.ConfigureServices` adds services to Cover's private container. Cover still calls the
preprocessor before its site handler, so non-lane paths and the cover site are unchanged. The preprocessor
authenticates explicitly; it does not depend on endpoint authorization middleware. Register only the
authentication services the preprocessor needs: Cover has no routing services, and adding authorization
middleware to this minimal host fails at startup. Nothing in this hook makes management listeners reachable.

## Client

```csharp
var received = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
await using var client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
{
    Endpoint = new Uri("https://example.com/api/stream"),
    BearerToken = "<issued opaque bearer value, never logged>",
    OnPacketReceived = (_, payload) => received.Writer.TryWrite(payload.ToArray()),
    OnClosed = (_, closure) => { /* classify Completed / ProtocolError / ... */ },
});
await client.SendPacketAsync(packet, cancellationToken);
client.CompleteSending();              // graceful request half-close only
await client.WaitForClosedAsync(cancellationToken);
```

`ConnectAsync` sends an HTTP/2 `POST` with the configured bearer Authorization header, `Accept` and
`Content-Type: application/octet-stream`, and no `Content-Length`. The custom `HttpContent` flushes only
request headers, then waits on a bounded channel. `ConnectAsync` returns only after an HTTP/2 2xx
`application/octet-stream` response is validated; only then can application code reach `SendPacketAsync`
and the first `TS1_PACKET` frame. A non-2xx response, wrong version, or wrong media type throws
`HttpLaneRejectedException` and never creates lane callbacks or sends a frame. Register early-packet and
close callbacks in `HttpLaneClientOptions`, before connecting, to avoid missing an immediate server packet.

### Clean completion and early response EOF

`HttpLaneClient` reports `Completed` only when the response reaches a clean end and the local request body has also completed its frame sequence: the outbound channel was drained and every frame was written and flushed successfully. A response EOF after valid response frames while the local request body is still unfinished is classified as `TransportError` with an `IOException`, not `Completed`; the lane is closed and later sends throw `HttpLaneClosedException`. This prevents an early response EOF that some HTTP/2 stacks use to surface a server-side stream reset or hard invalidation from being mistaken for graceful duplex completion. It does not make the layer able to detect every hard close: after both directions have genuinely finished cleanly, a later zero-byte EOF from a malicious or abortive remote close is indistinguishable here, and detection depends on the HTTP stack reporting a reset.

A deterministic synthetic regression feeds one valid response frame followed by response EOF while the local request-body channel is still open and observes `TransportError` with an `IOException`, not `Completed`; the previous client observed `Completed` for the same sequence.

### Explicit trust roots for the owned transport

`HttpLaneClientOptions.TrustRoots` lets an owned HTTPS lane use a specific private trust store instead of the platform
root store. Leave it `null` (the default) for platform certificate validation. A configured list must contain between
1 and `HttpLaneClientOptions.MaxTrustRoots` (64) non-null `X509Certificate2` trust anchors. The client still requires
HTTPS, HTTP/2 and TLS 1.3, still validates the endpoint hostname, and still checks certificate signatures and validity;
it sets `X509ChainPolicy.TrustMode = CustomRootTrust` with `RevocationMode.NoCheck`. It does not install a permissive
certificate-validation callback. `TrustRoots` is rejected for plaintext endpoints and when the caller supplies an
`HttpClient` (that caller retains full ownership of its own validation settings). The owned lane clones each
certificate for its connection, uses the clones for that connection, and disposes the clones with the lane; the
caller keeps ownership of the original certificate objects. This option selects trust anchors only; it is not a
general TLS or hostname-validation bypass.

`SendPacketAsync` waits for bounded queue room (it does not wait for the HTTP transport to transmit the
frame). Canceling the token cancels that enqueue attempt without closing the lane. Once the request body
is half-closed or the lane closes, further sends throw `HttpLaneClosedException`. An invalid caller packet
fails before it is enqueued. `CompleteSending`/`CloseAsync` are graceful half-close operations;
`Abort()`/`DisposeAsync()` are prompt local teardown that resets the HTTP stream, and `Closed` is delivered
once after cleanup. There is no automatic reconnect in the lane.

### Transport security evidence

`HttpLaneClient.TransportSecurity` describes construction, not a runtime protocol observation:

| Value | Meaning |
|---|---|
| `OwnedTls13Enforced` | The lane created its own `SocketsHttpHandler`: HTTPS, HTTP/2 exactly, TLS 1.3 only, platform certificate validation or the explicit `TrustRoots` trust anchors described below, no redirects/cookies/decompression, no overall timeout. SocketsHttpHandler does not use TLS 0-RTT. |
| `CallerSuppliedUnknown` | The caller supplied the `HttpClient`. The lane cannot attest its TLS version, certificate validation, HTTP/2 policy, redirects, or early data. Never qualify this as verified TLS 1.3. |
| `PlaintextLoopbackTest` | Explicit `AllowInsecureLoopback` h2c on loopback. Functional testing only; never production-qualified. |

Production routing should accept only `OwnedTls13Enforced` (and still require the server's TLS 1.3 and
bearer guards). The built-in client disables multiple HTTP/2 connections and never falls back to HTTP/1.1.
A supplied `HttpClient` may multiplex requests; the v0 server allows only one lane on each HTTP/2
connection and rejects another with 429, including after the first lane has finished. The server retains
the connection identifier until the connection closes.

## Session runtime handoff and known gaps

`V1.Session` owns the carrier-independent connection abstraction, reconnects, and the no-single-loss-expansion
policy. This library deliberately does not implement a pool, replacement decisions, packet retransmission,
an independent congestion window, or fairness scheduling. The client/server pair is a single reliable
ordered HTTP/2 lane; packet loss is handled by HTTP/2 and produces no lane-level replacement or loss test
evidence here.

The `TsubasaSharp.V1.HttpLane.Hosting` project now implements the adapter and session hosting described in its
README: `HttpLaneCarrierFactory` for the client runtime and `HttpLaneSessionServer` for the Kestrel server.
It maps `TransportSecurity` to carrier evidence conservatively, tracks one reserved-outbound-slot allowance with
a real asynchronous wait, buffers bounded inbound packets until the single observer attaches, and maps all close
outcomes. The lane never reconnects on its own. `CloseAsync` remains a graceful half-close; the adapter's hard
teardown uses `Abort()`/`DisposeAsync()` and observes `Closed`.

Server-side bearer revalidation is automatic in `HttpLaneServer`, as described above. The built-in stores publish
post-commit invalidation notifications and every lane also polls `GetActiveAsync` on a bounded interval. Hosts
do not need a lane registry or a manual `Abort()` for revocation, rotation, device revocation or expiry.
`HttpLaneServerLane.Abort()` remains available for host-owned authorization or shutdown decisions.

## Verification status and limits

Implemented and locally executed on Windows 10 with .NET SDK 11.0.101 (net11.0, LangVersion 15):

- Real loopback Kestrel h2c: authenticated duplex packets, delayed headers, malformed input, callback failures,
  half-close, abort/dispose, one lane per reused connection, and a disconnected lane replaced by a new one.
- Real transport backpressure: a small HTTP/2 flow-control window blocks the body writer, fills the bounded
  send queue, blocks further sends; after the peer reads, frames drain in order and a canceled enqueue does
  not poison the lane.
- Real Cover public HTTPS port (TLS 1.2 on this host): service injection and preprocessor composition,
  bearer success and rejection (missing, invalid, wrong scheme, revoked), five maximum-size frames beyond
  Cover's ordinary 64 KiB request cap, duplex echo, Cover site fallback, and standard platform certificate
  validation rejecting Cover's untrusted self-signed leaf without lane state.
- Active credential ending on a real lane: immediate post-commit revocation and rotation hard-close an established
  lane (with revalidation polling set to one minute to isolate the notification path); expiry is detected after
  the injected clock crosses the boundary; a store without invalidation events is closed by 50 ms polling.
  Revocation on the real Cover HTTPS port leaves the Cover site serving and refuses the old token on a fresh
  connection. A real Kestrel + HttpClient + Session runtime h2c test confirms that revocation faults the
  established session and its flows without creating a second server lane.

- Deterministic early-EOF completion: a valid response frame followed by response EOF while the local request-body channel remains open is classified `TransportError` with an `IOException`; the lane closes, later sends throw `HttpLaneClosedException`, and the closure is not `Completed`. The check uses an injected synthetic HTTP response, not a live server failure.

**No successful TLS 1.3 handshake was executed on the recorded local Windows 10 host.** Its Schannel lacks TLS 1.3.
The HTTPS Cover composition tests there explicitly negotiate TLS 1.2 and disable only the test-only guard; they are
functional composition evidence and do not verify the TLS 1.3 path. CI at a133838 passed all five jobs in both push and pull-request workflows, including the Ubuntu `HTTP/3 client integration checks` job and a bounded Ubuntu
real-host TLS 1.3 HTTP/2 test for the opt-in ServerHost lane, five loopback numeric TCP exit end-to-end tests and compiled CLI HTTP/2 child-process end-to-end tests; the Ubuntu HTTP/3 client integration job also ran the compiled CLI HTTP/3 loopback end-to-end test and all 30 H3Client tests passed with none skipped. That
limited evidence does not qualify this adapter or a production carrier. Production defaults enforce TLS 1.3 on both
ends, but a trusted chain and hostname, an explicit 0-RTT rejection check, and real session/loss scenarios remain
unverified and are still required before TLS 1.3 can be treated as validated.

No real public IPs, production domains, or credentials are used by code or tests; only `example.com`,
loopback, and synthetic test tokens. No new NuGet packages were introduced.
