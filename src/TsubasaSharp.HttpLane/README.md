# TsubasaSharp.HttpLane

**An authenticated, full-duplex HTTP/2 lane for the shared `TS1_PACKET` frame envelope.**

`TsubasaSharp.HttpLane` owns the framed TS1 byte stream and the mechanics of one HTTP/2 request and response. It does not own session lifecycle, carrier selection, reconnection, flow routing or a connection pool — those stay in `TsubasaSharp.Session`. It is a transport building block, not a complete client or production qualification.

> [!IMPORTANT]
> **TLS 1.3 over HTTP/2 is the only wired TS1 carrier lane.** HTTP/3 is not implemented. The experimental native MsQuic TS1 carrier is a standalone library that does not use HttpLane and is not composed into it. Do not expect an H3 adapter, fallback or compatibility path. See [Project status](../../docs/en/status.md) for the wider scope.

## At a glance

| | |
| --- | --- |
| Wire unit | One HTTP/2 request stream carrying length-prefixed `TS1_PACKET` frames |
| Server | ASP.NET Core/Kestrel handler with bearer authentication and an active-lane revocation check |
| Client | Dedicated HTTP/2 connection, optional private trust roots, explicit closure reporting |
| Default packet size | `16384` bytes; configurable from `64` to `65535` |
| Reconnects or pools | None — owned by the session runtime |
| Unsupported frame kind | `0x11` (`CODED_BLOCK`), rejected as `UnsupportedFrameKind` |

## Capabilities

- **Strict framing.** Incremental decoding accepts arbitrary HTTP body chunk boundaries without delivering a malformed or incomplete frame.
- **Admission before lane state.** Path, method, HTTP version, TLS, bearer token, connection reuse and concurrency are checked before any lane callback runs.
- **Genuine duplex backpressure.** A bounded outbound queue waits for queue capacity; slow readers slow the sender through HTTP/2 flow control.
- **Credential-aware lifetime.** An established lane ends when its token is revoked, rotated, device-revoked or expired, and callbacks receive a precise close reason.
- **Conservative transport evidence.** A lane reports whether it owns a TLS 1.3 enforcing stack, relies on a caller-supplied client, or is a plaintext loopback test.

## How it works

### Wire contract

Each lane direction is a sequence of frames:

| Offset | Size | Field |
| --- | ---: | --- |
| 0 | 4 | `frame_len`, unsigned big-endian: number of bytes after this field |
| 4 | 1 | `frame_kind`; `0x01` is `TS1_PACKET` |
| 5 | `frame_len - 1` | Opaque TS1 packet payload |

`MaxPacketSize` is fixed per session and must match at both ends. It must be in `64..65535` and defaults to `16384`. The decoder accepts payloads of `0..MaxPacketSize` bytes; the sender emits only TS1 packets of `8..MaxPacketSize` bytes. A zero or over-limit length, unknown kind, or a body ending inside a header or payload is a `Ts1ProtocolException` / protocol error. `frame_kind=0x11` (`CODED_BLOCK`) is explicitly `UnsupportedFrameKind`; this lane carries only `TS1_PACKET`.

`Ts1FrameDecoder.Feed` consumes arbitrary byte chunks incrementally, so a header or payload may be split at any boundary. Length is validated as soon as four bytes are available and before payload allocation. The decoder holds at most one reusable `MaxPacketSize`-sized fragment buffer. The public span callback form synchronously exposes a contiguous payload view; the lanes use an internal pooled-buffer form, so `HttpLaneClient.PacketReceived` and `HttpLaneServerLane.PacketReceived` receive a **borrowed view valid only during the callback**. Copy it (for example with `ToArray()`) to retain it. A callback exception closes the lane before its read buffer is reused. Both lane roles normally read into a bounded 64 KiB pooled scratch buffer, allowing several complete frames to be validated from one body read without changing the per-frame limit. For an Mps above 65,531 the scratch grows just enough to hold one full header-plus-frame (at most Mps + 5 bytes), so the largest legal frame can still be processed.

#### Windows, queue depth and write batching

The owned client's `SocketsHttpHandler` sets `InitialHttp2StreamWindowSize` to 16 MiB by default (instead of the 65,535-byte transport default); .NET's HTTP/2 connection window is 64 MiB. A caller-supplied `HttpClient` keeps its own receive-window configuration. **.NET 11 caps the `SocketsHttpHandler.InitialHttp2StreamWindowSize` setter at 16 MiB by default**: explicitly requesting 32 MiB without the process opt-in below throws `ArgumentOutOfRangeException` from the handler setter. An operator experiment can set `DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_FLOWCONTROL_MAXSTREAMWINDOWSIZE=33554432` before runtime initialization and explicitly pass `InitialHttp2StreamWindowSize = 32 * 1024 * 1024` in `HttpLaneClientOptions` (or the client-host option copied into it). The runtime reads that variable once for the whole process. It raises the allowed ceiling and dynamic-scaling ceiling for **all** `SocketsHttpHandler` HTTP/2 streams, including unrelated HTTP clients, not just this lane. Lanes and hosts never mutate the environment or process-wide setting. Without the variable the default remains 16 MiB and the client-side 32 MiB experiment is unavailable.

Kestrel window sizes belong to the host, not to `HttpLaneServer`: call `kestrelOptions.UseHttpLaneHttp2Windows()` from `ConfigureKestrel` (also in the `HttpLane` namespace), or set `Limits.Http2.InitialStreamWindowSize = 32 MiB` and `InitialConnectionWindowSize = 64 MiB`. Kestrel's accepted setter range is 65,535 through 2,147,483,647 bytes; the helper also requires the connection window to be at least the stream window and enforces 65,535 as the minimum for both. Configuration must happen before the server starts. This changes the server's receive credit for client-to-server data; it cannot raise the client's receive window for server-to-client data. Cover only applies the lane preset when `CoverServerOptions.EnableHttpLaneHttp2Tuning` is explicitly enabled; `ServerHost` sets that opt-in only when an authenticated HTTP lane is actually wired. A cover-only listener keeps Kestrel's normal windows because unauthenticated visitors share the same HTTP/2 credit budget. These window sizes are flow-control credit, not an up-front buffer allocation. A slow reader can buffer up to the advertised stream window, so the 32 MiB preset has a worst-case per-lane receive-memory budget of roughly 32 MiB (plus bounded queues and runtime overhead), versus 16 MiB previously. The connection window remains 64 MiB and no queue becomes unbounded; a deployment can choose smaller values.

Both lane directions default to `OutboundQueueCapacity = 256` encoded frames and `MaxWriteBatchBytes = 256 KiB`. The body writer waits for the first queued frame, copies it and any frames already readable into a pooled batch, and performs one body write and flush per batch. It never delays the first frame for a timer. The queue and H2 flow-control window still bound outstanding data, cancellation still releases a waiting send, and every rented frame is returned on success, cancellation, invalidation or transport failure. Batch limits must hold at least one complete encoded frame (`frame_len + 4 = Mps + 1`, plus the five-byte length-and-kind header, i.e. `Mps + 5` bytes; 16,389 at the default MPS) and be at most 16 MiB.

### Server

`HttpLaneServer.TryHandleAsync(HttpContext, CancellationToken)` returns `false` only for a different request path. For its configured path it handles the request itself. Rejections are standard, empty responses:

| Condition | Response |
| --- | --- |
| Wrong method | `405`, `Allow: POST` |
| Not HTTP/2 | `505` |
| Failed transport guard | `400` |
| Missing, invalid, expired or revoked bearer | Empty `401` challenge from TsubasaSharp.Auth |
| `MaxConcurrentLanes` already reached | `429`, `Retry-After: 1` |

None of those outcomes creates a lane or invokes `OnLaneStartedAsync` / `Closed`. After bearer authentication and admission, the handler disables response buffering and flushes an empty `200` with `application/octet-stream` and `Cache-Control: no-store` before the lane callback reads or writes packets. Request and response body loops run independently. A clean half-close lets the other direction finish; a protocol error, callback failure, abort or transport cancellation closes both directions and reports the classified `HttpLaneClosure` exactly once.

`HttpLaneServerOptions.RequireHttps` defaults to `true` and requires both an HTTPS request and a negotiated TLS 1.3 handshake (`ITlsHandshakeFeature.Protocol == SslProtocols.Tls13`). Setting it to `false` is only for synthetic loopback h2c tests and is never production-qualified. The library cannot detect TLS or QUIC 0-RTT: the host must disable or reject early data before exposing the listener. After authentication, the handler removes Kestrel's request-body cap for that lane when `IHttpMaxRequestBodySizeFeature` is available (Cover sets 64 KiB for ordinary requests). A read-only non-null cap fails lane setup instead of being bypassed; ordinary Cover requests keep the host's normal limits.

#### Composition with Cover

Use Cover's existing preprocessor and service-registration hooks. Cover needs no lane routing or middleware change:

```csharp
using System.Net;
using TsubasaSharp.Auth;
using TsubasaSharp.Cover;
using TsubasaSharp.HttpLane;

var lane = new HttpLaneServer(new HttpLaneServerOptions
{
    Path = "/api/stream",
    OnLaneStartedAsync = async (connection, cancellationToken) =>
    {
        // Register handlers first, then hand `connection` to the session runtime.
        // Token invalidation hard-closes this lane automatically.
    },
});
var store = new InMemoryBearerTokenStore(); // choose a durable IBearerTokenStore for deployment
await using var cover = new CoverServer(new CoverServerOptions
{
    ListenAddress = IPAddress.Loopback, // example only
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
    EnableHttpLaneHttp2Tuning = true, // opt in only on a listener that actually serves HttpLane
    ConfigureServices = services =>
    {
        services.AddSingleton<IBearerTokenStore>(store);
        services.AddOpaqueBearerToken();
        // Cover is a minimal host without endpoint routing; do not add AddAuthorization().
    },
});
```

The preprocessor authenticates explicitly and does not rely on endpoint authorization middleware. Cover calls it before its site handler, so other paths and the cover site are unchanged. Register only the authentication services this preprocessor needs: Cover has no routing services and adding authorization middleware to this minimal host fails at startup. Nothing in this hook makes management listeners reachable.

### Active bearer revalidation

Each admitted lane holds a credential lease for the `TokenId` authenticated at admission. The built-in `InMemoryBearerTokenStore` and `JsonFileBearerTokenStore` implement `IBearerTokenInvalidationSource`: after a local revoke, device revoke or rotation commits, they publish a notification outside the store lock or file lease. `HttpLaneServer` watches only its lease's token and invalidates on a matching notification.

Independently, every admitted lane calls `BearerTokenService.GetActiveAsync(tokenId)` immediately and then at `TokenRevalidationInterval` (default one second; allowed from 50 ms to five minutes), with a check scheduled no later than the token's expiry. Polling covers custom stores without notifications, record deletion and changes committed by another process; detection is bounded by the interval. Duplicate notifications and checks are idempotent. A missing record or a failed store read fails closed.

Invalidation is a hard close, not a half-close or drain: the lane stops accepting outbound work and publishing inbound packets, cancels request processing and resets the HTTP/2 stream. The `Closed` callback observes `TokenInvalidated`; later sends throw `HttpLaneClosedException` with that reason. Other connections on the same listener remain available, and the invalid token is refused on new connections. No host lane registry or manual abort is needed for revocation, rotation, device revocation or expiry. A handler that ignores cancellation can delay cleanup, so handlers must return promptly.

### Client

```csharp
using System.Threading.Channels;
using TsubasaSharp.HttpLane;

var received = Channel.CreateUnbounded<byte[]>();
await using var client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
{
    Endpoint = new Uri("https://example.com/api/stream"),
    BearerToken = "<issued opaque bearer value; never log it>",
    OnPacketReceived = (_, payload) => received.Writer.TryWrite(payload.ToArray()),
    OnClosed = (_, closure) => { /* inspect closure.Reason */ },
});
await client.SendPacketAsync(packet, cancellationToken);
client.CompleteSending(); // graceful request half-close only
HttpLaneClosure closure = await client.WaitForClosedAsync(cancellationToken);
```

`ConnectAsync` sends an HTTP/2 `POST` with the configured bearer `Authorization` header, `Accept` and `Content-Type: application/octet-stream`, and no `Content-Length`. Its custom content flushes request headers only, then waits on a bounded frame channel and writes pooled, immediately available frames in batches. `ConnectAsync` returns only after an HTTP/2 2xx `application/octet-stream` response is validated; only then can application code reach `SendPacketAsync` and the first `TS1_PACKET` frame. Non-2xx, wrong version or wrong media type throws `HttpLaneRejectedException` without creating lane callbacks or sending a frame. Register `OnPacketReceived` and `OnClosed` in the options before connecting so an immediate server packet is not missed. `OnPacketReceived` payloads are borrowed for that callback only; copy them before handing them to another task. `ConnectAsync(options, httpClient, cancellationToken)` accepts a caller-owned client and reports `CallerSuppliedUnknown` transport evidence.

#### Clean completion and early response EOF

`Completed` requires **both** directions to finish cleanly: the response reaches a clean end, and the local request body has drained its frame sequence and written and flushed every frame. If response EOF arrives after valid response frames while the request body is still unfinished, the lane reports `TransportError` with an `IOException`, closes, and later sends throw `HttpLaneClosedException`. This prevents a server-side stream reset or hard invalidation from being mistaken for graceful duplex completion.

After both directions have genuinely finished cleanly, a later zero-byte EOF from a malicious or abortive remote close is indistinguishable at this layer; detection then depends on the HTTP stack reporting a reset.

#### Sending, closing and trust roots

`SendPacketAsync` waits for bounded queue room, not for HTTP transmission. Cancelling its token cancels that enqueue attempt without closing the lane. Once the request body is half-closed or the lane closes, further sends throw `HttpLaneClosedException`; an invalid packet fails before enqueue. `CompleteSending` / `CloseAsync` are graceful half-close operations. `Abort()` / `DisposeAsync()` prompt local teardown, reset the HTTP stream and deliver `Closed` once after cleanup. There is no automatic reconnect.

`HttpLaneClientOptions.TrustRoots` selects a private trust store for an owned HTTPS lane instead of the platform roots. Leave it `null` for platform certificate validation. A configured list must contain 1 to `MaxTrustRoots` (64) non-null `X509Certificate2` anchors. The client still requires HTTPS, HTTP/2 and TLS 1.3, validates the endpoint host name, and checks signatures and validity using `X509ChainPolicy.TrustMode = CustomRootTrust` with `RevocationMode.NoCheck`. It never installs a permissive callback. The list is rejected for plaintext endpoints and with a caller-supplied `HttpClient` (that caller owns validation). Each copy is cloned for the connection and disposed with the lane; the caller keeps ownership of the originals. Trust roots select anchors; they do not bypass hostname validation.

### Transport security evidence

`HttpLaneClient.TransportSecurity` reports **how the lane was constructed**, not a runtime observation of the negotiated protocol.

| Value | Meaning |
| --- | --- |
| `OwnedTls13Enforced` | The lane created its own `SocketsHttpHandler`: HTTPS, HTTP/2 exactly, TLS 1.3 only, platform or explicit trust anchors, no redirects, cookies or decompression, no overall timeout. This handler does not use TLS 0-RTT. |
| `CallerSuppliedUnknown` | A caller-supplied `HttpClient`; its TLS version, certificate validation, HTTP/2 policy, redirects and early-data settings are unknown. Never qualify it as verified TLS 1.3. |
| `PlaintextLoopbackTest` | Explicit `AllowInsecureLoopback` h2c on loopback; functional testing only. |

Production routing should accept only `OwnedTls13Enforced`, and the server still requires its own TLS 1.3 and bearer guards. The built-in client disables multiple HTTP/2 connections and never falls back to HTTP/1.1. A supplied client may multiplex requests; the server permits only one lane per HTTP/2 connection and rejects another with `429`, including after the first lane finishes, until that connection closes.

### Session runtime handoff

`TsubasaSharp.Session` owns the carrier-independent connection abstraction, reconnects and the no-single-loss-expansion policy. This library deliberately provides no pool, replacement decision, retransmission, independent congestion window, fairness scheduler or loss test. Its client/server pair is one reliable, ordered HTTP/2 lane: packet loss is handled by HTTP/2, with no lane-level recovery.

The [`TsubasaSharp.HttpLane.Hosting`](../TsubasaSharp.HttpLane.Hosting/README.md) adapter maps this lane to the session runtime. `HttpLaneCarrierFactory` handles client sessions; `HttpLaneSessionServer` handles server sessions. It maps transport evidence conservatively, tracks one reserved outbound slot with a real asynchronous wait, buffers a bounded number of inbound packets until the single observer attaches, and maps every closure reason. The lane never reconnects on its own; graceful `CloseAsync` remains a half-close while hard teardown uses `Abort()`/`DisposeAsync()` and observes `Closed`.

## Security and boundaries

- Bearer values are never included in error text or closure exceptions. Authentication is opaque-token only; see [TsubasaSharp.Auth](../TsubasaSharp.Auth/README.md).
- A lane is admitted only after the configured TLS 1.3 guard and active bearer check pass. The server rechecks credentials after admission; invalidation is bounded by `TokenRevalidationInterval` for stores without notification support.
- The server cannot detect 0-RTT. The host must disable or reject early data; an owned client handler does not request TLS 0-RTT. No h2c fallback exists in production configuration.
- `CallerSuppliedUnknown` and `PlaintextLoopbackTest` evidence cannot satisfy the session runtime's verified TLS 1.3 requirement. No public option or test flag turns `Unknown` into `OwnedTls13Enforced`.
- No automatic retry, stream reattachment, packet-level retransmission, fairness scheduling, flow-level multiplexing across reconnects, or cross-vendor interoperability claim is made here.

## Verification and current status

```sh
dotnet test tests/TsubasaSharp.HttpLane.Tests/TsubasaSharp.HttpLane.Tests.csproj -c Release
```

Tests cover real loopback Kestrel h2c duplex packets, delayed headers, malformed input, callback failures, half-close, abort/dispose, one lane per reused connection, and replacement by a new lane after disconnection. Deterministic tuning tests check the owned handler's stream window and TLS-only guards, the Kestrel window helper, first-frame write latency, batch limits and byte-exact wire ordering. They exercise real HTTP/2 flow-control backpressure: a small window fills the send queue, blocks further sends, then drains in order after the peer reads, and cancelling an enqueue leaves the lane healthy.

Cover composition tests cover bearer success and rejection, five maximum-size frames beyond Cover's ordinary 64 KiB request cap, duplex echo, site fallback and platform validation rejecting an untrusted self-signed leaf. Active credential tests cover revocation and rotation via notification, expiry via an injected clock and a store without notifications via 50 ms polling. A deterministic regression asserts that a valid response frame followed by response EOF while the local request body is still open yields `TransportError` with an `IOException`, not `Completed`.

> [!NOTE]
> The recorded test host is Windows 10, whose Schannel lacks TLS 1.3. Its Cover HTTPS composition tests therefore negotiate TLS 1.2 with the test guard disabled; they are composition evidence only. **No successful TLS 1.3 handshake was executed on that host.** Production defaults enforce TLS 1.3 at both ends, but an end-to-end TLS 1.3 run with a trusted chain and host name, a real 0-RTT rejection check and session-level loss scenarios remain unverified before treating the lane as production-qualified.

No real public IP addresses, production domains or credentials are used; examples use `example.com`, loopback and synthetic tokens. Adding tests for a capable TLS 1.3 host does not change the library's partial, opt-in status. HTTP/3 is not implemented here and receives no compatibility alias; the standalone experimental native MsQuic library is not composed into this lane.

## Related documentation

- [TsubasaSharp.HttpLane.Hosting](../TsubasaSharp.HttpLane.Hosting/README.md) — TS1 session adapter, allowance and closure mapping.
- [TsubasaSharp.Auth](../TsubasaSharp.Auth/README.md) — bearer issuance, storage and revalidation.
- [TsubasaSharp.Cover](../TsubasaSharp.Cover/README.md) — public HTTPS listener composition.
- [Modules overview](../../docs/en/modules.md) — module responsibilities, including the session runtime and carrier policy.
- [Architecture](../../docs/en/architecture.md) and [status](../../docs/en/status.md).
