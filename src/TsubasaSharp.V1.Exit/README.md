# TsubasaSharp.V1.Exit

`TsubasaSharp.V1.Exit` is the numeric TCP and UDP exit side of the v1 TS1 proxy path. The TCP exit serves
reliable-bytes flows on one already admitted `Ts1Session`: it reads a small application request header,
asks an injected authorizer for permission, connects through an injected connector, and only then relays
bytes in both directions. `TsubasaSharp.V1.ClientHost` uses the same header before it returns a TCP flow
to the local entry server. The separate UDP exit serves `UnreliableMessages` flows on an admitted
session with the datagram protocol described below. ClientHost wires SOCKS5 UDP ASSOCIATE datagrams to
those flows through the same policy gate used for TCP; this is a numeric UDP exit, not a TUN or raw-IP path.

These are application-level protocols inside TS1 flows. They are not TS1 handshakes, replacements for TS1
carrier security, or new cryptographic protocols. The TS1 session's existing admission and authenticated
carrier remain the trust boundary.

## Wire header

All multi-byte integers are big-endian. A client opens a TS1 reliable-bytes flow and writes exactly one
connect request before any application payload:

```text
byte 0      version = 1
byte 1      kind = 1 (TCP connect)
byte 2      address family: 4 or 6
byte 3..4   TCP port, 1..65535
byte 5..    IPv4: 4 address bytes (total request 9 bytes)
            IPv6: 16 address bytes (total request 21 bytes)
```

Requests must be exactly one of those two lengths. The codec rejects truncation, extra bytes,
unsupported versions or kinds, unknown families, port zero, and invalid destination values. Allowed
destinations are exact unicast IPv4 or IPv6 literals; wildcard/unspecified (0.0.0.0/8, ::), multicast,
IPv4 reserved/broadcast (240.0.0.0/4), IPv4-mapped IPv6 and IPv6 addresses with a nonzero scope are
rejected. No domain name or DNS resolution is part of this protocol.

The server replies with exactly two bytes before any payload:

```text
byte 0      version = 1
byte 1      TcpExitStatus: 0 Success, 1 Denied, 2 ConnectionRefused, 3 Timeout,
                            4 ConnectFailed, 5 LimitExceeded, 6 InvalidRequest, 7 Unavailable
```

`Success` is written only after the connector has connected. The client returns the flow to its caller
only after reading `Success`; on every other status it resets the TS1 flow. The client never sends
payload before `Success`, and the server never reads or forwards bytes past the request header until
it has written `Success`.

## Server

`TcpExitService` takes a `Ts1Session`, an `ITcpExitAuthorizer`, an `ITcpExitConnector` and optional
`TcpExitServiceOptions`. Both hooks are mandatory: there is no open-relay fallback. An authorizer
returns true only for destinations it explicitly allows; a false result or exception is `Denied`.
`DenyAllTcpExitAuthorizer.Instance` is a ready-made fail-closed authorizer. `TcpExitAuthorizationContext`
exposes the TS1 flow ID, decoded destination and session to the policy hook.

`SocketTcpExitConnector` is the BCL `Socket`-based production connector. It opens a plain TCP
connection to the authorized numeric endpoint; choosing it is an explicit decision and does not
replace authorization. Socket `ConnectionRefused` maps to `ConnectionRefused`, a connect timeout or
`SocketError.TimedOut` maps to `Timeout`, and other connector failures map to `ConnectFailed`.

```csharp
using TsubasaSharp.V1.Exit;

var service = new TcpExitService(
    admittedSession,
    new MyDestinationAuthorizer(),
    new SocketTcpExitConnector(),
    new TcpExitServiceOptions
    {
        MaxConcurrentFlows = 64,
        HeaderReadTimeout = TimeSpan.FromSeconds(5),
        ConnectTimeout = TimeSpan.FromSeconds(10),
        StreamBufferSize = 16 * 1024,
    });

await service.RunAsync(shutdownToken);
```

`RunAsync` is single-use and observes `PendingAcceptFlows`, accepting only its service's `FlowKind`.
Flows of another kind remain for the constructed owner of that kind, or are refused as `NotSupported`
when no such owner exists (see Shared TCP and UDP sessions). Once `MaxConcurrentFlows` is reached,
further pending flows are refused with TS1 `Busy`; active flows, header reads and connect attempts are bounded.
Each relay uses two rented buffers of `StreamBufferSize` and awaits the flow/connection operations, so
backpressure propagates to both peers. A clean FIN is forwarded as a half-close (`CompleteWritesAsync`
or `flow.FinishAsync`); the other direction can continue until its own EOF. Resets, protocol errors,
failed connects and cancel/timeout paths dispose the connection and reset the flow. Service or session
cancellation and `DisposeAsync` cancel all active handlers and wait a bounded cleanup period.

Pooling, routing policy, NAT, firewalls, per-user quotas and multi-tenant attribution are not supplied
here; deployers must decide which admitted sessions and destinations their authorizer permits.

## UDP exit

The UDP exit serves `FlowKind.UnreliableMessages` flows only. It is a separate service and codec from TCP:
it never reads the TCP request header and never falls back to ReliableBytes. One TS1 unreliable message
contains exactly one UdpExit message, and its DATA payload is one whole UDP datagram. Messages are never
concatenated or split. TS1 supplies session authentication and unreliable delivery; UdpExit adds no
handshake, cryptography, acknowledgement or retransmission. A lost DATA or STATUS message is not retried.

### UDP wire

All multi-byte integers are big-endian. The version is 1 and the kind selects the complete message shape:

```text
client -> server
OPEN    [1][1][family 4|6][port_hi][port_lo][address 4|16]   9 (IPv4) or 21 (IPv6) bytes
DATA    [1][2][payload]                                     payload length 0..payload bound
CLOSE   [1][3]                                               exactly 2 bytes

server -> client
DATA    [1][2][payload]                                     payload length 0..payload bound
STATUS  [1][0x81][UdpExitStatus]                            exactly 3 bytes
```

`UdpExitStatus` is one byte: 0 `Success`, 1 `Denied`, 2 `ConnectFailed`, 3 `Timeout`, 4
`LimitExceeded`, 5 `InvalidRequest`, 6 `Unreachable` or 7 `SocketFailed`. `Success` is the opening
acknowledgement and is sent only after the connector succeeds. Every other status is terminal: `Denied`
means the authorizer returned false, failed or exceeded its deadline; `ConnectFailed` means the connector
failed for another reason; `Timeout` covers the open, connect, idle or lifetime deadline and socket
timeouts; `LimitExceeded` covers a DATA or destination datagram over its payload bound; `InvalidRequest`
covers malformed or out-of-phase messages; `Unreachable` covers a reset/refused socket (for example, ICMP
port unreachable); and `SocketFailed` covers another fatal upstream socket or I/O error.

Messages must be exactly one of those shapes. The codec rejects empty, truncated, oversized and
trailing-byte messages, unsupported versions, kinds or families, unknown statuses, port zero and invalid
destinations. The only destination syntax is an exact numeric IPv4 or IPv6 literal and a port in
1..65535: IPv4 wildcard/unspecified (0.0.0.0/8), IPv4 multicast and reserved/broadcast (224.0.0.0/3),
IPv6 unspecified, multicast and link-local, IPv4-mapped IPv6 and IPv6 addresses with a nonzero scope ID
are rejected. Loopback literals and IPv4 link-local literals are valid numeric destinations; domain names
and DNS lookup are not involved. Address validation is only a syntax check: the mandatory authorizer makes
the access decision for every destination. DATA payloads are at most 65507 bytes on the wire (65509
including the prefix); larger messages are rejected. Service
limits and TS1 receive parameters may impose a lower payload bound.

The first client message must be OPEN. The server does not accept DATA or CLOSE before a successful OPEN,
and a second OPEN is `InvalidRequest`. After `Success`, client DATA and CLOSE are valid; DATA keeps its
boundary through the TS1 message and the upstream UDP datagram. CLOSE is an orderly client end and gets
no terminal STATUS.

### UDP server

`UdpExitService` takes a `Ts1Session`, a mandatory `IUdpExitAuthorizer`, a mandatory `IUdpExitConnector`
and optional `UdpExitServiceOptions`. There is no open-relay fallback: only an explicit true decision from
the authorizer permits a connector call. `DenyAllUdpExitAuthorizer.Instance` is the built-in fail-closed
authorizer. `UdpExitAuthorizationContext` supplies the TS1 flow ID, decoded destination and session. A
false result, exception or authorization deadline expiry returns `Denied`.

`SocketUdpExitConnector` creates a fresh UDP socket per flow in exactly the requested address family
(IPv6 dual mode is disabled), binds wildcard:0 so the OS chooses an ephemeral source port, then connects
the socket to the authorized destination. `IUdpExitConnection.LocalEndPoint` exposes that server-side
socket endpoint to the service; it is not included in client status messages. A connector socket failure
becomes `ConnectFailed` (a timeout becomes `Timeout`). The service sends and receives through the
connector without splitting, concatenating or retrying datagrams.

Only `FlowKind.UnreliableMessages` flows are admitted by this service. When no exit service has claimed
another kind on the session, another TS1 flow kind is reset with `NotSupported` and counted as rejected.
A flow whose declared TS1 receive limits are too small for the wire or status is reset with
`ParameterError`. When both services are constructed for the same session, each kind is left to its owner.

### Shared TCP and UDP sessions

`TcpExitService` and `UdpExitService` may serve the same `Ts1Session`. Each service claims its
`FlowKind` on construction. A poll skips pending flows whose kind is claimed by a different service and
never accepts or resets another owner's flows. The session's `TryAcceptFlowAsync` atomically checks the
pending state and kind, so two services of the same kind cannot both accept one flow. Construct all
services that will share a session before starting them; the claim exists even before a service's
`RunAsync` loop starts. Claims are process-local and keyed by the `Ts1Session` instance.

With both services constructed, reliable-byte flows are left to `TcpExitService` and unreliable-message
flows are left to `UdpExitService`; neither needs to accept and reject a foreign kind. When a service
runs alone, an unclaimed foreign kind is still refused as `NotSupported` (the UDP service counts it as
rejected). `PendingAcceptFlowIds` remains as the legacy ids-only view; `PendingAcceptFlows` exposes the
kind alongside each id.

`UdpExitServiceOptions` defaults and valid ranges:

- `MaxConcurrentFlows` is 64 (1..4096). At the cap, pending flows are refused with TS1 `Busy`.
- `MaxDatagramPayloadBytes` is 65507 (1..65507).
- `MaxPendingDatagramsPerFlow` is 16 (1..1024).
- `OpenTimeout` is 5 s, `AuthorizationTimeout` is 5 s and `ConnectTimeout` is 10 s.
- `IdleTimeout` is 1 minute, `MaxFlowLifetime` is 5 minutes and `CleanupTimeout` is 5 s.
- `PollInterval` is 5 ms (at most 1 s).

After connector success, the server queues exactly one `Success` STATUS. If `TrySendMessageAsync` returns
false, the association is disposed and closed without entering the relay; a queued message is not claimed
as delivered. During the relay, each valid client DATA message becomes one `SendAsync` call, and each
received destination datagram becomes one DATA message through `TrySendMessageAsync`. The inbound payload
bound is the smaller of `MaxDatagramPayloadBytes` and the local TS1 maximum message size minus the
two-byte prefix; the outbound bound is the smaller of the option and the peer's advertised TS1 maximum
minus the prefix. A DATA over its bound, or an oversized destination datagram, ends the flow with
`LimitExceeded`.

Destination-to-client DATA passes through one bounded queue per flow. When it is full, the newly received
datagram is dropped and counted; this does not wait and does not block client-to-destination DATA or the
session. A false result from `TrySendMessageAsync` also drops that datagram and counts it, with no retry
or blocking wait. `UdpExitService.Statistics` exposes snapshots of accepted, refused, rejected, completed
and active flows and of dropped datagrams. `DatagramsToDestination` counts completed upstream `SendAsync`
calls, `DatagramsFromDestination` counts messages accepted by `TrySendMessageAsync`, and `DroppedDatagrams`
counts queue drops and rejected sends. These counters are observability, not delivery guarantees.
`LastError` records the most recent unexpected handler exception; expected denials and remote failures are
typed terminal statuses.

The first valid OPEN must arrive within `OpenTimeout`; relay timeouts are `IdleTimeout` (no valid DATA in
final receive check before choosing `Timeout`: if that check finds a queued client message (for
example, because a busy session actor was starved while it waited), the message is processed instead.
That check calls the queued `Ts1Session.ReceiveMessageAsync` operation rather than reading a queue
immediately; it can wait behind the actor for at most `CleanupTimeout`. Its own deadline cancels the
queued receive if the actor has not started it, so cancellation does not leave a later operation that
can consume a message. If that deadline cancels the check while it is still queued, or the check
returns no message, the outcome is `Timeout`. If the actor started the check before the deadline, its
committed result is awaited and processed like any other accepted flow. When the actor is available,
a first message sent only after the deadline receives `Timeout`. Timeouts, size violations, protocol errors and socket
failures produce a terminal STATUS. A connected flow socket reporting `SocketError.ConnectionReset` or
`ConnectionRefused` (for example, an ICMP port-unreachable notification) maps to `Unreachable`;
`SocketError.TimedOut` maps to `Timeout`; other `SocketException` or `IOException` failures map to
`SocketFailed`. Expected socket errors end only that flow and do not escape `RunAsync` as a crash.

For a non-orderly terminal outcome, the server makes one best-effort terminal STATUS send through
`TrySendMessageAsync`, without retransmission. It then gives the client at most `CleanupTimeout` to send
its TS1 FIN and resets the flow with `Cancelled` if it remains open. A client should finish its TS1 flow
after reading a terminal STATUS or after sending CLOSE. The UDP service does not send a TS1 FIN itself;
it resets TS1 state that remains open. `RunAsync` is single-use and ends on cancellation, session close or
`DisposeAsync`; active relays are cancelled, connections disposed, flow state reset and pump tasks awaited
boundedly and observed. Connector and authorizer hooks must honor their cancellation tokens for prompt
cleanup; a connector that ignores cancellation can be abandoned but its late connection is disposed when
it arrives.

## ClientHost integration

`ClientHost.DispatchTcpAsync` keeps its existing policy evaluation and numeric-only check. After it
opens and establishes a ReliableBytes flow, it now writes `TcpExitProtocol.EncodeRequest(...)`, waits
for the two-byte response within `ClientHostOptions.FlowEstablishTimeout`, and returns the flow to
`EntryServer` only for `Success`. The response bytes are counted when detecting later upstream EOF. The response-byte accounting fix and its deterministic peer-FIN ordering regression are described in the [V1.ClientHost README](../TsubasaSharp.V1.ClientHost/README.md).

Exit statuses are mapped to `EntryFlowDispatchException`: `Denied` becomes `EntryFlowFailure.Denied`,
`Timeout` becomes `Timeout`, `InvalidRequest` becomes `InvalidTarget`, and the remaining connection or
availability failures become `Unavailable`. Status-protocol failures and cancellation reset the TS1
flow before throwing. `EntryServer` keeps its existing SOCKS5 and HTTP CONNECT error mapping.

A peer implementation must speak this header protocol. A legacy exit that accepts the flow but never
replies will fail after the configured flow-establish timeout, not fall back to an unnegotiated relay.

`ClientHost.DispatchUdpAsync` applies the same policy and admission ordering for SOCKS5 UDP ASSOCIATE:
the destination must be numeric and the policy decision must explicitly use an exit. It opens an
`UnreliableMessages` flow, sends OPEN, waits within `FlowEstablishTimeout` for a `Success` STATUS, and
returns the `IEntryUdpFlow` only on success. Non-success statuses map to the same
`EntryFlowDispatchException` categories as above; protocol errors, timeout, cancellation, close and
failed sends reset the flow. It never falls back to ReliableBytes, retries, resolves DNS or sends directly.

After establishment, each datagram is one UdpExit DATA message and each server DATA reply is one
datagram. A rejected TS1 send resets and fails the flow instead of reporting success. A terminal
STATUS ends the flow gracefully; a malformed response resets it. Disposing a client flow sends CLOSE
best-effort and completes cleanup with bounded waits. `EntryServer` keeps its existing per-destination
flow dispatch, including not retrying a destination whose OPEN failed.

The end-to-end tests use a test-only in-process TS1 carrier seam. It is not a production TLS or
HTTP/3 transport, and it does not complete a production carrier gate.

## Limits

- Numeric destinations only. No domain targets, DNS or FakeIP.
- TCP exit stays ReliableBytes only. ClientHost and the entry server wire SOCKS5 UDP ASSOCIATE to
  UdpExitService over TS1 UnreliableMessages flows. This is not UDP to TUN/TAP, raw IP/ICMP forwarding,
  a generic packet relay, or a production HTTP/3 carrier claim.
- `TcpExitService` and `UdpExitService` may share a `Ts1Session` when both are constructed before use:
  flow-kind claims and atomic kind/state acceptance keep each service from taking another service's flows.
- Version 1 only and no negotiation/downgrade. Unknown versions, kinds, families and statuses fail closed.
- `SocketTcpExitConnector` and `SocketUdpExitConnector` use the ambient OS routing/interface selection.
  Each UDP flow gets a fresh OS-chosen source port. No happy-eyeballs, proxy chaining, explicit
  source-address selection, reconnect, DNS fallback or retransmission layer is implemented.
- The service uses cancellation/polling rather than a zero-copy pipeline; no final performance or
  carrier claim is made by this slice. TCP deadlines bound the header read and connect, not an idle relay;
  UDP also has the idle and total-lifetime bounds above.
- No user authentication, ACL syntax, NAT/firewall control, traffic accounting or multi-tenant quota
  enforcement is included. Those remain explicit caller responsibilities.

## Tests

```sh
dotnet test tests/TsubasaSharp.V1.Exit.Tests/TsubasaSharp.V1.Exit.Tests.csproj -c Release
dotnet test tests/TsubasaSharp.V1.ClientHost.Tests/TsubasaSharp.V1.ClientHost.Tests.csproj -c Release
```

The tests cover exact wire bytes, malformed/truncated/oversized codec inputs, default-deny and failing
authorizers, connector error/timeout mapping, a flow limit with TS1 refusal, cancellation teardown,
pipelined payload ordering, and a real loopback `Socket` echo with a clean half-close. All test
destinations use loopback or documentation addresses; no external network is contacted.

The UDP tests cover the exact datagram wire and every negative codec category, destination restrictions,
denial/failure/authorization timeout without a connector call, connector error/timeout mapping, flow
limits, payload bounds, full-queue drops without blocking client data, idle/lifetime timeout, bounded
cleanup without a peer FIN, socket error mapping, reset/session-close/dispose teardown, datagram
boundaries and cross-flow isolation, address-family/source-port selection, and real loopback UDP echo
round trips for IPv4 and IPv6 when the host supports them.

`ClientHostUdpExitTests` drives SOCKS5 UDP ASSOCIATE through `ClientHost`, a real TS1 session and flow,
`UdpExitService`, and loopback UDP echo sockets for IPv4 and IPv6 (where supported), over a test-only
in-process TS1 carrier seam with no TLS or HTTP/3. It covers shared-session TCP and UDP traffic,
policy gates that fail closed before authorization or socket creation, default-deny authorization,
connector refusal, send-backpressure exhaustion, and carrier abort plus idle cleanup. `ExitSharedSessionTests`
covers kind-routed pending TCP and UDP flows without stealing or refusal. All test destinations are
loopback or documentation literals; no external network is contacted.
