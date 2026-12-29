# TsubasaSharp.HttpLane.Hosting

**Carrier adapter and session hosting for one authenticated HTTP/2 lane.**

This project connects the wire and authentication rules of [`TsubasaSharp.HttpLane`](../TsubasaSharp.HttpLane/README.md) to the carrier abstraction and session runtime in `TsubasaSharp.Session`. It turns a lane into a TS1 carrier connection and turns the runtime's packet allowance into real backpressure. It is not a connection pool, a reconnect policy or an authentication store.

> [!IMPORTANT]
> The hosted carrier is HTTP/2 over TLS 1.3. HTTP/3 is not implemented. The standalone experimental native MsQuic TS1 carrier is not composed into this adapter, and there is no H3 adapter, fallback or helper path.

An experimental opt-in grouped path is also available: `HttpLaneBondSessionServer` aggregates two, four or eight independently authenticated HTTP/2 member lanes into one TS1 session. Members must share the same bearer principal, group id/capability and lane count with distinct indexes; it is library-only, not exposed by the CLI or configuration, and does not change the ordinary single-lane adapter. Hosting accepts a validated `BondCarrierOptions` policy (defaults: 8192 packets / 16 MiB inbound window, up to 65536 packets / 64 MiB). With `GapExpiryMs == 0` (default), any child failure or closure closes the whole group. Opt-in `GapExpiryMs > 0` skips only absent packet sequence numbers after bounded expiry and delivers buffered real packets in order; `RetireFailedLanes` (requires a positive gap expiry and is off by default) retires only a transport-failed or timed-out child while another healthy lane remains. Auth, protocol and caller-cancellation faults stay terminal; the last lane failure or disposal still closes the bond, and there is no reconnection, per-block replacement, or resend of an encoded packet. `BondOptions` and `ActiveBondStatuses` expose the effective policy and redacted counter snapshots.

## At a glance

| | |
| --- | --- |
| Client entry point | `HttpLaneCarrierFactory : ITs1CarrierFactory` |
| Server entry point | `HttpLaneSessionServer` |
| Carrier kind | `Ts1CarrierKind.T1TlsHttp2` |
| Allowance | One reserved outbound slot per connection |
| Inbound buffering | 64 packets before an observer attaches |
| Retry, pooling, reconnect policy | None in this project — owned by the session runtime |

## Capabilities

- **One adapter per attempt.** Every `ConnectAsync` creates a fresh lane connection; no lane or session is shared or silently retried.
- **Truthful send allowance.** `WaitForTxAllowanceAsync` completes only after the previous handed-off send has entered the lane's bounded outbound queue.
- **Bounded direct handoff.** One reserved packet slot bounds outstanding adapter work. The lane encoder owns each frame before awaiting queue space, so the adapter adds no packet copy or relay channel. An attached idle observer consumes borrowed inbound memory directly; only pre-attach or concurrent arrivals rent a bounded pooled entry.
- **Complete closure mapping.** Protocol, transport, callback, local and authentication closures reach the runtime with distinct carrier reasons.
- **Conservative security evidence.** Only a lane admitted behind the real TLS 1.3 guard or built by the owned TLS 1.3 client handler is reported as verified.

## Server: Kestrel lane to TS1 session

`HttpLaneSessionServer` owns an `HttpLaneServer`. For each admitted lane it invokes one `HttpLaneSessionHandler(session, lane, cancellationToken)`. The host supplies the server's `Lane` property as the Cover preprocessor, or handles it in an equivalent Kestrel pipeline, and registers bearer services through Cover's `ConfigureServices` hook:

```csharp
using Microsoft.Extensions.DependencyInjection;
using TsubasaSharp.Auth;
using TsubasaSharp.Cover;
using TsubasaSharp.HttpLane;
using TsubasaSharp.HttpLane.Hosting;
using TsubasaSharp.Session;

var store = new InMemoryBearerTokenStore(); // replace with a durable store
await using var sessions = new HttpLaneSessionServer(
    new HttpLaneServerOptions { Path = "/api/stream" },
    async (session, lane, cancellationToken) =>
    {
        // Register flow handlers, then accept or open the flows this server needs.
        // The handler is lifetime-bound to the lane and must return promptly on cancellation.
    });

await using var cover = new CoverServer(new CoverServerOptions
{
    Preprocessor = sessions.Lane.TryHandleAsync,
    EnableHttpLaneHttp2Tuning = true,
    ConfigureServices = services =>
    {
        services.AddSingleton<IBearerTokenStore>(store);
        services.AddOpaqueBearerToken();
        // Do not call AddAuthorization(): Cover is a minimal host without endpoint routing services.
    },
});
```

The lane's admission rules apply before a session exists: exact configured path and `POST` only, HTTP/2, the configured HTTPS and TLS 1.3 guard, opaque bearer authentication, one lane per HTTP/2 connection, and the concurrent-lane bound. Rejected paths, methods, schemes, tokens and excess lanes never reach the handler and create no adapter or TS1 session. Cover's ordinary site handling remains on the same listener. No token value is logged by this project's exceptions or callbacks.

With the default `RequireHttps = true`, `HttpLaneSessionServer` constructs the server adapter with verified TLS 1.3 evidence only after the lane handler's real handshake guard has admitted the request. It uses `Ts1ServerSession.Create`, the public production factory. With `RequireHttps = false` the same server constructs conservative `Unknown` evidence (`Authenticated=true`, `UsedZeroRtt=false`); the public factory refuses it and the request closes without running the handler. Only the internal test assembly can opt into that h2c path through an explicitly named functional seam; no public option exposes it.

`HttpLaneSessionServer` takes ownership of `OnLaneStartedAsync`; options that already set it are rejected. The handler runs once, after the lane callback returns so request reads can begin. A normal return, handler exception, request cancellation or lane closure disposes the TS1 session and adapter. An exception from the handler aborts the lane; `Closed` and cancellation observers still see teardown. To stop hosted sessions, call `HttpLaneSessionServer.DisposeAsync()` before stopping Kestrel; it aborts carriers and waits for handler cleanup for at most five seconds. `ActiveSessions` is an operational count, not a capacity API.

`HttpLaneServerCarrierConnection.FromAuthenticatedLane(lane)` is a public conservative constructor for a host that has already authenticated a lane by another admission policy. It always exposes `Unknown` evidence, so a production TS1 session still refuses it. It is not a way to make plaintext acceptable to a production session.

## Client: session runtime to HTTP/2 lane

`HttpLaneCarrierFactory` implements `ITs1CarrierFactory` for `Ts1CarrierKind.T1TlsHttp2`. Each `ConnectAsync` attempt creates one new connection; the factory never retries by itself, shares lanes between sessions, or changes the runtime's carrier preference and retry/switch policy.

```csharp
using TsubasaSharp.HttpLane;
using TsubasaSharp.HttpLane.Hosting;
using TsubasaSharp.Session;

var factory = new HttpLaneCarrierFactory(new HttpLaneClientOptions
{
    Endpoint = new Uri("https://example.com/api/stream"),
    BearerToken = issuedTokenValue,
    MaxPacketSize = 16384,
    OutboundQueueCapacity = 256,
});
ITs1CarrierFactory[] factories = [factory];
// Use Ts1SessionRuntime's normal StartAsync and carrier policy with this factory.
```

Omit the optional `HttpClient` constructor argument to let the lane create its owned `SocketsHttpHandler` (HTTPS, HTTP/2 exactly, TLS 1.3 only, normal certificate validation). That dedicated connection is required by the one-lane-per-HTTP/2-connection server rule. The factory copies all lane options, including the client's 16 MiB default per-stream receive window, 256-frame outbound queue and 256 KiB write-batch target. .NET 11 rejects an owned client value above 16 MiB unless the operator sets `DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_FLOWCONTROL_MAXSTREAMWINDOWSIZE=33554432` before runtime initialization; an explicit 32 MiB client value then enables the experiment, with that process-wide ceiling affecting other SocketsHttpHandler HTTP/2 streams too. The factory neither changes environment variables nor claims the option is available without that opt-in. Its server-side carrier forwards the supplied `HttpLaneServerOptions`, whose queue and write-batch defaults are also 256 frames and 256 KiB. A caller-supplied standard `HttpClient` retains its own receive window and is caller-owned and never disposed by the adapter. Its evidence is reported as unverified even if it happens to use TLS 1.3. A cover host gets the recommended Kestrel HTTP/2 lane windows (32 MiB stream, 64 MiB connection; up to about 32 MiB of flow-control receive buffer per lane) only when `CoverServerOptions.EnableHttpLaneHttp2Tuning` is explicitly enabled; `ServerHost` does so only when HttpLane is wired, while a cover-only listener keeps Kestrel's normal windows. A host embedding `HttpLaneSessionServer` directly must call `UseHttpLaneHttp2Windows()` in its `ConfigureKestrel`. Low-window values are test overrides and do not change the defaults; Kestrel accepts 65,535..2,147,483,647 bytes with connection at least stream.

`ConnectAsync` uses the lane's pre-2xx handshake rule and returns only after an HTTP/2 2xx `application/octet-stream` response. Failure mapping:

| Observed failure | `Ts1CarrierConnectFailure` |
| --- | --- |
| HTTP 401 or 403, including an invalid bearer | `AuthenticationFailed` |
| HTTP 400 or 426 | `SecurityPolicy` |
| Certificate validation `AuthenticationException` seen through `HttpRequestException` | `SecurityPolicy` |
| Other HTTP rejection, network failure or transport error | `Unavailable` |
| Caller cancellation | `OperationCanceledException` propagates |

Any unexpected connect failure disposes the pending adapter before rethrowing. Factory exception messages never contain the bearer value.

## Allowance, buffering and closure semantics

Both adapters reserve one advertised packet slot until the lane's bounded send queue accepts the frame. The lane's encoder copies the complete packet into its own pooled frame synchronously before awaiting queue space, so the adapter does not copy the payload into a handoff queue or run a relay pump:

- `Kind` is `T1TlsHttp2`; `Mps` is the lane's configured maximum TS1 payload, the same value its codec uses.
- `GetTxAllowanceBytes()` returns that `Mps` only when the connection is bound (or constructed) and not terminal, with no packet reservation outstanding. Otherwise it returns zero.
- `SendPacketAsync` checks cancellation and packet size (`8..Mps`), reserves the slot and invokes the lane encoder immediately. The encoded pooled frame is owned by the lane before the adapter returns; the caller's memory is no longer needed. If the lane queue has room the slot is released before `Accepted` returns. If the lane must wait for room, one completion observer tracks that pending handoff while `Accepted` still returns promptly; only when the lane accepts the whole frame is the slot released and `WaitForTxAllowanceAsync` woken. It throws `InvalidOperationException` if called without the advertised allowance and returns `Closed` after teardown or synchronous lane failure. `Accepted` means the lane owns the encoded frame, not delivered on the wire. Outstanding frames are bounded by this one slot plus the lane's configured queue capacity.
- `WaitForTxAllowanceAsync` completes only when the slot is released or the connection becomes terminal. It honors cancellation while waiting; cancelling a wait does not close a healthy lane. Cancelling a send before it reserves throws and leaves the connection usable. The runtime's actor awaits this signal between packets.
- Teardown clears the reservation and waiters, cancels the pending-handoff cancellation source and aborts only when required: local abort, handoff failure or adapter fault. Disposal best-effort awaits the latest tracked handoff; the token source itself is left for GC because a send that passed the terminal check just before teardown can still be completing its cancellation registration. `Abort()` is prompt and non-blocking; `DisposeAsync()` is idempotent and also tears down the lane.

Inbound lane payloads take a zero-copy fast path when one observer is attached, no callback is active and nothing is queued: the single observer receives the lane's borrowed memory directly. Pre-attach offers and offers concurrent with or reentrant into a callback are copied into pooled entries in a bounded dispatcher of 64 packets, then drained in arrival order. In both cases the observer must copy a packet before returning, as required by `ITs1CarrierObserver`; only queued copies are returned to the pool. `OnClosed` is delivered once after previously accepted packets. Attaching a second observer throws. Overflowing the bound, a throwing `OnPacket` observer or a pending outbound handoff error fails the carrier closed: queued packets are dropped, the lane is aborted and the observer receives the terminal closure through the runtime's normal path. A throwing `OnClosed` cannot change the final closure. Local abort or overflow drops pending inbound packets; a normal carrier closure preserves accepted pending packets.

| Lane closure reason | TS1 carrier reason |
| --- | --- |
| `Completed` | `PeerClose` |
| `LocalAbort`, `Disposed` | `LocalClose` |
| `ProtocolError`, `CallbackError` | `ProtocolError` |
| `Canceled`, `TransportError` | `TransportFailure` |
| `TokenInvalidated` | `AuthenticationFailed` |
| Unknown | `Unknown` |

`Completed` therefore requires clean duplex completion. A response EOF after valid frames while the local request body is still unfinished is classified by the lane as `TransportError` and reaches the runtime as `TransportFailure`, not `PeerClose`. After both directions have genuinely finished cleanly, a later zero-byte EOF from an abortive remote close is indistinguishable at the lane layer; detection then depends on the HTTP stack reporting a reset.

On `TokenInvalidated`, queued inbound packets are dropped and the adapter reports `AuthenticationFailed` with a fixed detail that never contains the token. The runtime treats that carrier failure as fatal and does not switch carriers. The raw client normally sees the server reset its HTTP/2 stream, which can look like a transport loss and lead to one reconnect attempt with the same token. The server refuses that token with 401; the factory maps it to a fatal `AuthenticationFailed` result, creates no second lane or handler, and the runtime becomes `Faulted`. This is a bounded attempt, not an automatic retry loop.

Only the `TS1_PACKET` envelope kind is carried. A malformed envelope closes with `ProtocolError` before the adapter receives a payload, so it never becomes an observer packet. `CODED_BLOCK` remains unsupported. Backpressure is real HTTP/2 flow control beneath the bounded lane queue and this adapter's single reservation.

## Security evidence and what it does not prove

| Actual lane construction | Adapter evidence | Public production session |
| --- | --- | --- |
| Client: owned HTTPS handler, authenticated 2xx lane | `VerifiedTls13`, authenticated, no 0-RTT | Admitted |
| Client: caller-supplied HTTPS `HttpClient` | `Unknown`, not attributable, no 0-RTT | Refused |
| Client: explicit loopback h2c test | `Unknown`, authenticated, no 0-RTT | Refused |
| Server: default TLS 1.3 handshake guard admitted lane | `VerifiedTls13`, authenticated, no 0-RTT | Admitted |
| Server: `RequireHttps=false` h2c test lane | `Unknown`, authenticated, no 0-RTT | Refused |

The evidence is derived from construction and successful admission, not from a transcript of negotiated protocols. `VerifiedTls13` from an owned client means its handler requires HTTP/2 and TLS 1.3 with normal certificate validation; it does not replace a real TLS 1.3 integration run. `UsedZeroRtt=false` is also configuration-based there because the owned handler does not request early data. The server cannot detect TLS or QUIC 0-RTT, so the deployment must disable or reject early data before exposing the endpoint. No public test flag or enum value can turn `Unknown` into `VerifiedTls13`.

The session runtime's production policy requires verified TLS 1.3, an authenticated carrier and no 0-RTT. The h2c tests that exercise the whole adapter/runtime path use an internal functional seam in `TsubasaSharp.Session`: an internal constructor or factory accepts `Unknown + Authenticated + !UsedZeroRtt` only when the test assembly explicitly opts in. That code is compiled into the product assembly but is not public, not an option or configuration, and unavailable to this Hosting assembly's public API. `TsubasaSharp.HttpLane.Hosting.Tests` is the only added `InternalsVisibleTo` recipient.

## Verification and current status

```sh
dotnet test tests/TsubasaSharp.HttpLane.Hosting.Tests/TsubasaSharp.HttpLane.Hosting.Tests.csproj --blame-hang-timeout 60s --nologo -v:minimal
```

The tests use a real loopback Kestrel HTTP/2 host, opaque bearer issuance and verification, the real `HttpLaneClient` and `HttpLaneServer`, the public adapter classes and `Ts1SessionRuntime`. They cover:

- End-to-end runtime exchange with two concurrent bidirectional flows, mixed small and multi-packet payloads, orderly flow finish and zero remaining active lanes/sessions on closure.
- A runtime reconnect through a new lane, session and connection after a server lane abort, with a usable flow afterwards. This is new-lane reconnection, not a loss-expansion or pooling test.
- Revocation of an established flow: the lane and flow hard-close, the runtime becomes `Faulted`, active counts return to zero, and a single transport-triggered reconnect attempt with the revoked token is refused fatally without invoking the handler again.
- A raw client that first consumes a legitimate terminal TS1 error, then a raw reply, before revocation observes the hard closure and no further accepted frames.
- The lane tuning tests check pooled and coalesced writes without reordering, immediate first-frame flush, copied factory options and validation of batch and window limits; low-window tests explicitly override Kestrel and the client connection to exercise backpressure.
- Real HTTP/2 flow-control backpressure: with reduced stream/connection windows, allowance reaches zero and sends wait; data arrives in order after the peer reads, allowance returns, and a cancelled wait leaves the lane healthy.
- A 1.5 MB established flow held behind a paused Kestrel reader; allowance stays at zero without disconnecting, then the same lane and session drain it unchanged when reads resume.
- Evidence mapping for owned HTTPS, supplied `HttpClient` and plaintext loopback, invalid-bearer handling, default TLS 1.3 guard behavior, refusal of h2c evidence by the public runtime, and rejection of caller-supplied `OnLaneStartedAsync`.
- Dispatcher fast-path tests assert that an attached idle observer receives the original borrowed buffer, reentrant offers stay serialized through the bounded queue, a throwing observer faults/closes once, and pre-attach offers are copied before ingress buffers are reused.

> [!NOTE]
> **No successful TLS 1.3 handshake was run on the recorded Windows 10 host**, whose Schannel lacks TLS 1.3. The loopback h2c tests are functional protocol and adapter evidence only; they do not constitute TLS 1.3, production TLS, performance or anti-detection evidence. A real TLS 1.3 run with a trusted controlled CA, hostname and expiry validation, the server handshake guard and 0-RTT rejection must still be validated on a capable host. The existing Cover public-port TLS 1.2 tests are not a substitute.

### Limits

- **Credential invalidation is bounded by revalidation.** Built-in Auth stores notify local revoke, device revoke and rotation; every lane also polls `GetActiveAsync` at `TokenRevalidationInterval` (default one second) and no later than expiry. Custom stores without `IBearerTokenInvalidationSource` and changes by another process are detected by polling. Store failures and missing records fail closed. A handler or callback that ignores cancellation can delay cleanup.
- **Pool policy is outside this project.** The runtime owns carrier selection, backoff, stable-connection and switch policy. This adapter reports slot, queue and closure facts; there is no independent congestion window, retransmission, fairness, loss shaping or connection-count-under-loss proof.
- **Pathological timing and scale are not stress-tested.** Backpressure tests deliberately use bounded waits and a small real HTTP/2 window (overriding the production defaults for that test); they are not a long soak or fuzz campaign. `CODED_BLOCK` and reassembly remain unsupported.
- No standalone host, CLI, deployment recipe or production configuration is provided.

## Related documentation

- [TsubasaSharp.HttpLane](../TsubasaSharp.HttpLane/README.md) — frame codec, admission and credential revalidation.
- [TsubasaSharp.Auth](../TsubasaSharp.Auth/README.md) — bearer storage and invalidation notifications.
- [TsubasaSharp.Cover](../TsubasaSharp.Cover/README.md) — HTTPS listener and preprocessor composition.
- [Modules overview](../../docs/en/modules.md) — module responsibilities, including the session runtime and carrier contracts.
- [Project status](../../docs/en/status.md) — verified scope and open work.
