# TsubasaSharp.V1.HttpLane.Hosting

Carrier adapter and session hosting for one authenticated HTTP/2 full-duplex lane. This project joins the wire
safety of `TsubasaSharp.V1.HttpLane` to the carrier abstraction and sessions in `TsubasaSharp.V1.Session`.
It is not a connection pool, a reconnect policy, or an authentication store.

## Host boundary

### Server: Kestrel lane to TS1 session

`HttpLaneSessionServer` owns an `HttpLaneServer` and invokes one `HttpLaneSessionHandler(session, lane, cancellationToken)`
for each admitted lane. The host supplies its `Lane` property as the Cover preprocessor (or handles it in an
equivalent Kestrel pipeline), and registers the existing bearer services through Cover's `ConfigureServices` hook:

```csharp
using Microsoft.Extensions.DependencyInjection;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Cover;
using TsubasaSharp.V1.HttpLane;
using TsubasaSharp.V1.HttpLane.Hosting;
using TsubasaSharp.V1.Session;

var store = new InMemoryBearerTokenStore(); // replace with the application's durable store
await using var sessions = new HttpLaneSessionServer(
    new HttpLaneServerOptions { Path = "/api/stream" },
    async (session, lane, cancellationToken) =>
    {
        // Register flow handlers, then accept or open the flows required by this server application.
        // The handler is lifetime-bound to this lane; it must return promptly when cancellation fires.
    });

await using var cover = new CoverServer(new CoverServerOptions
{
    // Supply the real certificate source, listener address/port and host names here.
    Preprocessor = sessions.Lane.TryHandleAsync,
    ConfigureServices = services =>
    {
        services.AddSingleton<IBearerTokenStore>(store);
        services.AddOpaqueBearerToken();
        // Do not call AddAuthorization(): Cover is a minimal host without endpoint routing services.
    },
});
```

The existing lane admission rules still apply before a session exists: exact configured path and POST only,
HTTP/2, the configured HTTPS/TLS 1.3 handshake guard, opaque bearer authentication, one lane per H2 connection,
and the concurrent-lane bound. Rejected methods, paths, schemes, tokens, and excess lanes do not reach the
handler and create no server adapter or TS1 session. Cover's ordinary site handling remains on the same listener.
No token value is logged by this project's exceptions or callbacks.

With the default `RequireHttps=true`, `HttpLaneSessionServer` constructs the server adapter with
`Ts1CarrierSecurityEvidence.Tls13Authenticated` only after the lane handler's real handshake guard has admitted
the request. It uses `Ts1ServerSession.Create` (the production gate). With `RequireHttps=false` the same server
constructs `Unknown` evidence (`Authenticated=true`, `UsedZeroRtt=false`); the public session factory rejects it
and the request is closed without running the handler. The test assembly alone can opt in to that h2c path
through the internal functional seam described below.

`HttpLaneSessionServer` takes ownership of `OnLaneStartedAsync`; passing options that already set it is rejected.
The handler runs once, after the lane callback returns to let request reads begin. Normal return, handler exception,
request cancellation, or lane closure disposes the TS1 session and adapter. An exception out of the handler aborts
the lane; `Closed`/cancellation observers still see teardown. To stop all hosted sessions, call
`HttpLaneSessionServer.DisposeAsync()` before stopping Kestrel; it aborts carriers and waits for handler cleanup
for at most five seconds. `ActiveSessions` is an operational count, not a capacity API.

`HttpLaneServerCarrierConnection.FromAuthenticatedLane(lane)` is a public conservative constructor for a host
that has already authenticated a lane. It always exposes `Unknown` evidence, so the production `Ts1ServerSession`
still refuses it. It exists for consumers with a separate carrier-admission policy and for the internal test
composition; it is not a way to make plaintext acceptable to a production TS1 session. The built-in server uses
its internal admitted-TLS 1.3 constructor only behind the lane guard.

### Client: session runtime to HttpClient HTTP/2 lane

`HttpLaneCarrierFactory` implements `ITs1CarrierFactory` for `Ts1CarrierKind.T1TlsHttp2` and creates one new
`ITs1CarrierConnection` per `ConnectAsync` attempt. It never retries by itself, never shares a lane between
sessions, and does not change the runtime's carrier preference or retry/switch policy.

```csharp
using TsubasaSharp.V1.HttpLane;
using TsubasaSharp.V1.HttpLane.Hosting;
using TsubasaSharp.V1.Session;

var factory = new HttpLaneCarrierFactory(new HttpLaneClientOptions
{
    Endpoint = new Uri("https://example.com/api/stream"),
    BearerToken = issuedTokenValue,
    MaxPacketSize = 16384,
    OutboundQueueCapacity = 32,
});
ITs1CarrierFactory[] factories = [factory];
// Supply the runtime's authentication gate and use Ts1SessionRuntime's normal StartAsync/policy.
```

Omit the optional `HttpClient` argument to use the lane's owned `SocketsHttpHandler` (HTTPS, HTTP/2 exactly,
TLS 1.3 only, platform certificate validation). That dedicated connection is required by the one-lane-per-H2-
connection server rule. A caller-supplied standard `HttpClient` is caller-owned; the adapter never disposes it.
Such a client is reported as unverified, even if it happens to use TLS 1.3.

`ConnectAsync` uses the lane's pre-2xx handshake rule and returns only after an HTTP/2 2xx
`application/octet-stream` response. Rejections with 401/403 become
`Ts1CarrierConnectException(Ts1CarrierConnectFailure.AuthenticationFailed)`; 400/426 become `SecurityPolicy`; other
HTTP rejections, network failures, and transport errors become `Unavailable`. A certificate validation
`AuthenticationException` observed through an `HttpRequestException` is `SecurityPolicy`. Caller cancellation
propagates `OperationCanceledException`. Any unexpected connect failure disposes the pending adapter before
rethrowing. The factory contains no bearer value in its exception messages.

## Allowance, buffering and closure semantics

Both adapters use one bounded handoff slot and a relay pump. This makes allowance truthful without relying on
access to the lane's internal send queue:

- `Kind` is `T1TlsHttp2`; `Mps` is the lane's configured maximum TS1 payload (same value used by its codec).
- `GetTxAllowanceBytes()` returns that `Mps` only when the connection is bound (or constructed), not terminal, and
  no packet reservation is outstanding; otherwise it returns zero.
- `SendPacketAsync` checks cancellation and packet size (8..`Mps`), reserves the slot, copies the packet, hands it
  to the single relay, and returns `Accepted` synchronously. It throws `InvalidOperationException` if called without
  the advertised allowance, and returns `Closed` after teardown. `Accepted` means accepted into this bounded relay,
  not delivered on the wire. The relay awaits the underlying lane send, which acknowledges acceptance into the
  lane's bounded outbound queue; only then is the slot released and `WaitForTxAllowanceAsync` woken. The total
  outstanding frames are therefore bounded by this relay's one slot plus the lane's configured queue capacity.
- `WaitForTxAllowanceAsync` completes only when the slot is released or the connection becomes terminal. It honors
  cancellation while waiting; cancelling a wait does not itself close a healthy lane. Cancelling a send before it
  reserves throws and leaves the connection usable. This is the wait the runtime's actor arms between packets.
- Teardown clears reservation/waiters, completes the handoff, cancels the relay, and aborts only when required
  (local abort, pump failure, or adapter fault). `Abort()` is prompt and non-blocking; `DisposeAsync()` is idempotent
  and also tears down the underlying lane.

Inbound lane payloads are copied out of lane buffers into a bounded pre-attach dispatcher (64 packets). They are
delivered to the single observer in arrival order, and `OnClosed` is delivered once after previously accepted packets.
Attaching a second observer throws. Overflowing the pre-attach bound, a throwing `OnPacket` observer, or an
outbound pump error fails the carrier closed: queued packets are dropped, the lane is aborted, and the observer
gets a terminal closure through the runtime's normal path. A throwing `OnClosed` cannot change the final closure.
Local abort/overflow drops pending inbound packets; a normal carrier closure preserves accepted pending packets.

Lane closure reasons map as follows:

| Lane reason | TS1 carrier reason |
| --- | --- |
| `Completed` | `PeerClose` |
| `LocalAbort`, `Disposed` | `LocalClose` |
| `ProtocolError`, `CallbackError` | `ProtocolError` |
| `Canceled`, `TransportError` | `TransportFailure` |
| `TokenInvalidated` | `AuthenticationFailed` |
| unknown | `Unknown` |

`Completed` therefore requires a clean duplex completion: a response EOF after valid frames with the local request body still unfinished is classified as `TransportError` and reaches the runtime as `TransportFailure`, not `PeerClose`. After both directions have genuinely finished cleanly, a later zero-byte EOF from a malicious or abortive remote close is indistinguishable at the lane layer; detecting that case depends on the HTTP stack reporting a reset. Not every hard close is detectable.

On `TokenInvalidated`, queued inbound packets are dropped and the adapter reports `AuthenticationFailed` with a
fixed detail (never the token). The runtime treats that carrier failure as fatal and does not switch to another
carrier. The raw client sees the server reset its HTTP/2 stream, which can look like a transport loss and cause
one reconnect attempt with the same token. The server refuses that token with 401; the factory maps it to a fatal
`AuthenticationFailed` result, no second lane or handler is created, and the runtime becomes `Faulted`. This is
the observed bounded h2c behavior, not an automatic retry loop.

Only the envelope's `TS1_PACKET` kind is carried. A malformed envelope closes with `ProtocolError` before the
adapter receives a payload, so it cannot become an observer packet. `CODED_BLOCK` remains unsupported. Transport
backpressure is real HTTP/2 flow control underneath the bounded lane queue and the adapter's single reservation.

## Security evidence and what it does not prove

| Actual lane construction | Adapter evidence | Public production session |
| --- | --- | --- |
| Client: owned HTTPS handler, 2xx authenticated lane | `VerifiedTls13`, authenticated, no 0-RTT | admitted by gate |
| Client: caller-supplied HTTPS `HttpClient` | `Unknown`, not attributable, no 0-RTT | refused |
| Client: explicit loopback h2c test | `Unknown`, authenticated, no 0-RTT | refused |
| Server: default TLS 1.3 handshake guard admitted lane | `VerifiedTls13`, authenticated, no 0-RTT | admitted by gate |
| Server: `RequireHttps=false` h2c test lane | `Unknown`, authenticated, no 0-RTT | refused |

The evidence is derived from configuration and successful admission, not from a transcript of negotiated
protocols. In particular `VerifiedTls13` from an owned client means its handler requires HTTP/2 and TLS 1.3 with
normal certificate validation; it does not replace a real TLS 1.3 integration run. `UsedZeroRtt=false` is also
configuration-based here (the owned handler does not request early data). The server cannot detect TLS/QUIC 0-RTT;
the deployment must reject/disable early data before this endpoint. No test-only flag or public enum value can
turn `Unknown` into `VerifiedTls13`.

The shared Session production gate still requires `IsProductionReady` (verified TLS 1.3, authenticated, no 0-RTT).
The h2c tests that exercise the complete adapter/runtime path use the internal functional seam in
`TsubasaSharp.V1.Session`: an internal constructor/factory accepts only `Unknown + Authenticated + !UsedZeroRtt`
when the test assembly explicitly opts in. It is compiled into the product assembly but is not public, not in
options/configuration, and unavailable to this Hosting production assembly or through reflection-free product use.
The test assembly `TsubasaSharp.V1.HttpLane.Hosting.Tests` is the only added `InternalsVisibleTo` recipient.

## Verification

After building the solution with the pinned .NET SDK, run:

```text
dotnet test tests/TsubasaSharp.V1.HttpLane.Hosting.Tests/TsubasaSharp.V1.HttpLane.Hosting.Tests.csproj \
  --blame-hang-timeout 60s --nologo -v:minimal
```

The eleven tests use a real loopback Kestrel HTTP/2 host with opaque bearer issuance/verification, the real
`HttpLaneClient`/`HttpLaneServer`, the public adapter classes, and `Ts1SessionRuntime` (the h2c sessions only through
the internal functional seam):

- `RealKestrel_BearerHttp2_HttpClient_AndRuntime_ExchangeReliableFlowsEndToEnd`: runtime connects through the
  factory, two flows run concurrently in both directions (small and multi-packet payloads), one flow is finished
  while another continues, and closing the runtime returns server active sessions/lanes to zero.
- `Runtime_ReconnectsThroughANewRealLaneAfterCarrierLoss_AndOpensUsableFlowsAgain`: after the first real server lane
  is aborted, runtime generation 2 connects through a new lane/session/connection with the same token identity and
  exchanges a usable flow. This is a new-lane reconnect path, not a test of packet-loss expansion or pooling.
- `Runtime_RevokedBearer_HardClosesEstablishedLaneAndFlows_FaultsSession_AndRejectsOldToken`: after an established
  flow exchanges data both ways, a local token revoke hard-closes the real lane and flow (not a normal half-close),
  the runtime becomes `Faulted` with no current session/carrier, server active lane/session counts return to zero,
  and the single transport-triggered reconnect attempt with the revoked token is refused fatally without invoking
  the handler a second time.
- `RawLaneClient_ConsumesTerminalTs1ErrorBeforeRevocation_ThenReceivesNoFurtherFrames`: a raw lane client
  sends non-TS1 bytes through the hosted real TS1 session. It first consumes that responder's single legitimate
  terminal ERROR(UNSUPPORTED_VERSION), then a raw reply, and only then revokes the bearer. The hard closure
  follows and neither side has another frame or accepted send. This is an h2c regression for the ordering race
  that made the credentialed ServerHost TLS 1.3 tests see the protocol-error frame after their previous read.
- `FactoryOverRealH2c...`: with Kestrel's HTTP/2 stream/connection windows reduced to 64 KiB and server reads
  gated, `GetTxAllowanceBytes` reaches zero and sends wait until the peer drains; accepted data arrives in order,
  allowance returns, a canceled wait leaves the lane healthy, and abort/dispose releases the real lane and
  delivers one closure. The evidence is `Unknown`, authenticated, no 0-RTT, not production-ready.
- `Runtime_WaitsForRealLaneFlowControl_ThenDrainsAnEstablishedFlowAfterPeerReads`: an established runtime flow
  writes 1.5 MB while the real Kestrel request-body reader is paused at the application callback. With a 64 KiB
  HTTP/2 window and 32-frame lane queue, the adapter allowance and published runtime allowance stay at zero, the
  runtime remains connected, and the flow still has pending data. Releasing the reader drains the same lane and
  session; the receiver gets all 1.5 MB unchanged, the reverse reply arrives, and generation remains one.
- `EvidenceFor` cases: owned HTTPS maps to production evidence; supplied and plaintext clients do not.
- Invalid bearer: the factory reports `AuthenticationFailed`, the public runtime becomes `Faulted` with no session,
  the server handler is never called, and the bearer value is not included in error text.
- Public server over loopback h2c with default `RequireHttps=true` is not reachable through the guard; with the h2c
  settings used by the functional host its conservative evidence is rejected by the public session factory before
  the application handler runs (the lane closes; no active session remains).
- Public runtime with the default gate refuses a test-seam h2c connection as lacking proven authenticated TLS 1.3
  without 0-RTT, and releases the session/lane.
- `HttpLaneSessionServer` rejects caller-supplied `OnLaneStartedAsync` and leaves the lane options under its control.

### Not verified here and remaining limits

- **No successful TLS 1.3 handshake was run locally.** This Windows 10 19045 Schannel host lacks TLS 1.3
  (`0x80090331`). Loopback h2c tests are functional protocol/adapter evidence only; they are not production TLS
  1.3, authentication-product, performance, or anti-detection evidence. CI at 3c6db3d passed all five jobs in both push and pull-request workflows, including the Ubuntu `HTTP/3 client integration checks` job and bounded Ubuntu
  real-host TLS 1.3 HTTP/2 tests for the opt-in ServerHost lane, five loopback numeric TCP exit end-to-end tests and compiled CLI HTTP/2 child-process end-to-end tests; the Ubuntu HTTP/3 client integration job also ran the compiled CLI HTTP/3 loopback end-to-end test and all 30 H3Client tests passed with none skipped. That limited result does not qualify this adapter or a production carrier. Real TLS 1.3 with a trusted
  controlled CA, hostname and expiry validation, the server handshake guard, and no-0-RTT must still be validated on
  a capable Linux/Windows 11 runner; the existing Cover public-port TLS 1.2 tests are not a substitute.
- **Active-lane credential invalidation is bounded by revalidation.** Built-in Auth stores publish a post-commit
  notification for local revoke, device revoke and rotation, and `HttpLaneServer` subscribes for the bound token.
  Every lane also polls `BearerTokenService.GetActiveAsync` at `TokenRevalidationInterval` (default one second) and
  no later than the token's expiry. Custom stores without `IBearerTokenInvalidationSource` and changes committed
  in other processes are detected by polling, not instantly. Store failures and missing records fail closed.
  The lane resets its HTTP/2 stream; a handler or callback that ignores cancellation can delay session cleanup.
  The Go HTTP/3 edge remains outside this guarantee.
- **Pool policy is outside this project.** The runtime owns carrier selection, backoff, stable-connection and
  switch policy and the no-single-loss-expansion requirement. This adapter only reports slot/queue/closure facts.
  There is no independent cwnd, retransmission, fairness, loss-shaping, or connection-count-under-loss proof here.
- **Pathological timing and scale are not stress-tested.** The tests use bounded waits and a real small HTTP/2
  window; they are not a long soak or fuzz campaign. CODED_BLOCK/reassembly remains intentionally unsupported.
- No new NuGet packages were added; the project uses the shared framework and existing BCL/project references.
