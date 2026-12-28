# TsubasaSharp.V1.H3Bridge

Loopback-only .NET bridge for the Go v1 h3-edge. It has two independent parts: an HTTP/2
cleartext (h2c) Bearer introspection endpoint for the edge to call, and a loopback TCP listener
for authenticated fabric lanes that a TS1 session runtime will consume. It implements no TLS
termination, authentication policy, handshake, or cryptography of its own.

## Loopback Bearer introspection

`BearerIntrospectionServer` hosts `POST` on one exact path (default `/introspect`) at an IPv4
loopback port. Supply the existing `TsubasaSharp.V1.Auth` token service; the server calls its
normal authentication path, so expiry, revocation, rotation and store failures keep the Auth
library semantics. It exposes the authenticated device id as `sub` and the token record id as
`jti`:

```json
{"active":true,"sub":"<authenticated subject>","jti":"<token record id>"}
```

The `200` response is JSON with `Cache-Control: no-store`. Missing, duplicate, malformed,
unknown, expired or revoked credentials all receive the same empty `401`; no failure reason,
credential, challenge body, or server banner is returned. A token-store or authentication
failure is fail-closed with an empty `503`. Wrong path or non-`POST` requests receive empty
`404`/`405` responses. Requests must arrive over HTTP/2 on loopback; there is no proxy or
public binding.

```csharp
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.H3Bridge;

var tokens = new BearerTokenService(store, timeProvider, options);
await using var introspection = new BearerIntrospectionServer(tokens, new BearerIntrospectionServerOptions
{
    Port = 0,
    Path = "/introspect",
});
await introspection.StartAsync();
Uri endpoint = introspection.Endpoint!;
```

Defaults: port 0 (ephemeral), `/introspect`, 32 concurrent HTTP/2 connections, 64 streams per
connection, 5 second request-header timeout, 30 second idle keep-alive timeout. Kestrel request
bodies are not accepted. The server is intended only for a same-host edge process; loopback
alone is not an authorization boundary against other local processes, so the host must control
which local principals can connect.

## Loopback fabric listener

`FabricListener` binds IPv4 `127.0.0.1` only and hands strictly validated lanes to an
`IFabricLaneHandler`. The listener does not authenticate. The edge must authenticate and authorize
the lane before sending OPEN; OPEN carries only `version`, `laneId`, `subject`, `tokenId` and
`maxDatagramPayload`, never a Bearer value.

Every frame has an 8-byte big-endian header: version `1`, type (`1` OPEN, `2` DATA, `3` CLOSE),
two zero reserved bytes and a 32-bit payload length. The first frame must be the complete v1 OPEN
JSON document (at most 1024 bytes) with exactly those five fields: `laneId` is 32 lowercase hex
characters; `subject` and `tokenId` are 1-128 printable ASCII characters; `maxDatagramPayload`
is 1-2048. Unknown fields, wrong versions/types/lengths, malformed identities or trailing JSON
close the connection before any handler is invoked. After OPEN, DATA frames carry 1 to that lane
maximum bytes and CLOSE is empty. A second OPEN, reserved bits, wrong versions or oversized
frames fault the lane and close its connection. No request payload or identity is logged.

```csharp
var listener = new FabricListener(new MyLaneHandler(), new FabricListenerOptions
{
    Port = 0,
    MaxConcurrentLanes = 64,
    OpenTimeout = TimeSpan.FromSeconds(3),
});
await listener.StartAsync();

sealed class MyLaneHandler : IFabricLaneHandler
{
    public async ValueTask HandleLaneAsync(OpenedLane lane, CancellationToken cancellationToken)
    {
        while (await lane.ReceiveAsync(cancellationToken) is { } payload)
        {
            await lane.SendAsync(payload, cancellationToken);
        }
    }
}
```

`OpenedLane` exposes `LaneId`, `Subject`, `TokenId`, `MaxDatagramPayload` and a
never-faulting `Completion` task. `ReceiveAsync` returns ordered payloads and `null` after a
peer/local close, and throws `FabricProtocolException` or `FabricLaneClosedException` on a
terminal fault. Caller cancellation only cancels that wait. `SendAsync` validates a non-empty
payload no larger than the lane maximum, serializes senders, and rejects queued sends once a
peer CLOSE is processed; cancellation after a write starts aborts the lane. `CloseAsync` is terminal and
idempotent. The handler must not retain a lane after it returns: the listener closes and disposes
it. Handler exceptions close only that lane and are not reported to the remote peer.

Defaults: port 0, 64 concurrent accepted connections (including incomplete OPENs), 3 second OPEN
timeout, backlog 128. Connections above the limit are closed immediately. `StopAsync` stops
accepting, cancels handler tokens, closes lanes and waits for the accept loop and every accepted
connection to finish; `DisposeAsync` is final. Stop releases the listening port.

### TS1 session-runtime seam

An integration adapter outside this assembly should register an `IFabricLaneHandler` and pump
each `OpenedLane.ReceiveAsync` result into the session-runtime observer/connection contract
(for example, the separately developed `ITs1CarrierConnection` / `ITs1CarrierObserver`).
`OpenedLane.SendAsync` maps to the adapter send operation and `Completion`/exception state maps
to one terminal closure. This project does not reference `TsubasaSharp.V1.Session` and contains
no TS1 handshake, session or datagram security logic.

This is intentionally only the transport seam. No TS1 Flow is wired here. The session-runtime
carrier contract at the time of writing accepts only TLS 1.3 verified evidence for production
and has no fabric carrier kind. A fabric lane is an edge-authenticated loopback hop without TLS,
so an adapter must not claim `VerifiedTls13` evidence. Adding an honest fabric evidence/kind (or
an explicit local-trust gate) is required in session-runtime integration work before this lane
can be treated as production TS1 transport. This bridge also supplies no client-side connection
factory, authentication gate, or TS1 runtime.

## Tests

From the repository root:

```text
dotnet test tests/TsubasaSharp.V1.H3Bridge.Tests/TsubasaSharp.V1.H3Bridge.Tests.csproj
```

Tests use synthetic token records and synthetic fabric frames only. The introspection suite uses
a real Kestrel h2c server and HttpClient over IPv4 loopback; the fabric suite uses a real
FabricListener and loopback TcpClient peers. No external network or real credentials are used.

## Known gaps

- No production host composition, authentication gate, rate limiting, or metrics are included.
- Loopback TCP does not authenticate the local peer; same-host process isolation is a deployment
  responsibility.
- No TLS or public listener is implemented; the HTTP introspection listener is h2c on loopback.
- TS1 session/runtime integration and security-evidence policy remain open as described above.
