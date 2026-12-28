# TsubasaSharp.Exit

**Numeric TCP and UDP exit services for admitted TS1 flows.**

TsubasaSharp.Exit implements the server-side exit for two TS1 flow kinds. A TCP exit accepts a reliable-bytes flow, reads one small request header, asks an injected authorizer for permission, connects through an injected connector, and only then relays bytes. A separate UDP exit accepts unreliable-message flows and carries whole datagrams through a numeric-destination protocol. Both hooks are mandatory and default-deny.

These are application-level protocols inside TS1 flows, not TS1 handshakes, replacements for carrier security, or new cryptographic protocols. The TS1 session's admission and authenticated carrier remain the trust boundary.

## Overview

| Service | TS1 flow kind | Unit of exchange | Destination syntax |
| --- | --- | --- | --- |
| `TcpExitService` | `ReliableBytes` | Ordered byte stream | Exact unicast IPv4/IPv6 literal and port |
| `UdpExitService` | `UnreliableMessages` | One complete UDP datagram per message | Exact numeric IPv4/IPv6 literal and port |

Neither service resolves DNS, accepts domain targets, falls back to the other flow kind, or supplies an open-relay path.

## Capabilities

- **Explicit authorization before dialing.** `ITcpExitAuthorizer` and `IUdpExitAuthorizer` decide every destination; `DenyAllTcpExitAuthorizer.Instance` and `DenyAllUdpExitAuthorizer.Instance` provide the fail-closed defaults.
- **Injectable connectors.** The default `SocketTcpExitConnector` and `SocketUdpExitConnector` are explicit choices, not replacements for authorization.
- **Strict, bounded wire codecs.** Version 1 messages reject truncated, oversized, trailing-byte, malformed, or out-of-phase input.
- **Bounded concurrency and cleanup.** Flow limits, timeouts, payload limits, and queue-drop counters keep one session from consuming unbounded resources.
- **Shared TCP and UDP session support.** Both services can serve one `Ts1Session`; each claims its flow kind so neither steals the other's flows.

## TCP exit

### Wire header

All multi-byte integers are big-endian. A client opens a TS1 reliable-bytes flow and writes exactly one request before any application payload:

```text
byte 0      version = 1
byte 1      kind = 1 (TCP connect)
byte 2      address family: 4 or 6
byte 3..4   TCP port, 1..65535
byte 5..    IPv4: 4 address bytes (total request 9 bytes)
            IPv6: 16 address bytes (total request 21 bytes)
```

Requests must be exactly one of those two lengths. The codec rejects truncation, extra bytes, unsupported versions or kinds, unknown families, port zero, and invalid destinations. Allowed destinations are exact unicast IPv4 or IPv6 literals; wildcard/unspecified, multicast, IPv4 reserved/broadcast, IPv4-mapped IPv6, and IPv6 addresses with a nonzero scope are rejected. There is no domain name or DNS resolution in this protocol.

The server replies with exactly two bytes before payload:

```text
byte 0      version = 1
byte 1      TcpExitStatus: 0 Success, 1 Denied, 2 ConnectionRefused, 3 Timeout,
                            4 ConnectFailed, 5 LimitExceeded, 6 InvalidRequest, 7 Unavailable
```

`Success` is written only after the connector has connected. The client returns the flow to its caller only after reading `Success`; on any other status it resets the TS1 flow. The client never sends payload before `Success`, and the server never reads or forwards bytes past the request header until it has written `Success`.

### TCP server

`TcpExitService` takes a `Ts1Session`, an `ITcpExitAuthorizer`, an `ITcpExitConnector`, and optional `TcpExitServiceOptions`. An authorizer returns true only for destinations it explicitly allows; a false result or exception becomes `Denied`. `TcpExitAuthorizationContext` exposes the TS1 flow id, decoded destination, and session. `SocketTcpExitConnector` opens a plain TCP connection to the authorized numeric endpoint: `ConnectionRefused` maps to `ConnectionRefused`, a connect timeout or `SocketError.TimedOut` to `Timeout`, and other connector failures to `ConnectFailed`.

```csharp
using TsubasaSharp.Exit;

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

`RunAsync` is single-use and accepts only `PendingAcceptFlows` of its service's `FlowKind`. Other kinds remain for their owner, or are refused as `NotSupported` when no owner exists. At `MaxConcurrentFlows`, further pending flows are refused with TS1 `Busy`. Active flows, header reads, and connect attempts are bounded. Each relay uses two rented buffers of `StreamBufferSize` and awaits flow/connection operations, so backpressure propagates to both peers. A clean FIN is forwarded as a half-close (`CompleteWritesAsync` or `flow.FinishAsync`); the other direction can continue to its own EOF. Resets, protocol errors, failed connects, and cancellation/timeout paths dispose the connection and reset the flow. Service or session cancellation and `DisposeAsync` cancel active handlers and wait a bounded cleanup period.

Pooling, routing policy, NAT, firewalls, per-user quotas, and multi-tenant attribution are not supplied here. Deployers decide which admitted sessions and destinations each authorizer permits.

## UDP exit

### UDP wire

The UDP exit serves `FlowKind.UnreliableMessages` only and never reads the TCP header or falls back to `ReliableBytes`. One TS1 unreliable message contains exactly one UdpExit message, and its DATA payload is one whole UDP datagram. Messages are never concatenated or split. TS1 supplies session authentication and unreliable delivery; UdpExit adds no handshake, cryptography, acknowledgement, or retransmission. A lost DATA or STATUS is not retried.

All multi-byte integers are big-endian; version is 1, and the kind selects the complete shape:

```text
client -> server
OPEN    [1][1][family 4|6][port_hi][port_lo][address 4|16]   9 (IPv4) or 21 (IPv6) bytes
DATA    [1][2][payload]                                     payload length 0..payload bound
CLOSE   [1][3]                                               exactly 2 bytes

server -> client
DATA    [1][2][payload]                                     payload length 0..payload bound
STATUS  [1][0x81][UdpExitStatus]                            exactly 3 bytes
```

| `UdpExitStatus` | Meaning |
| --- | --- |
| `0 Success` | Opening acknowledgement; sent only after the connector succeeds |
| `1 Denied` | Authorizer returned false, failed, or exceeded its deadline |
| `2 ConnectFailed` | Connector failed for another reason |
| `3 Timeout` | Open, connect, idle, lifetime, or socket timeout |
| `4 LimitExceeded` | DATA or destination datagram exceeds its payload bound |
| `5 InvalidRequest` | Malformed or out-of-phase message |
| `6 Unreachable` | Reset/refused socket, such as ICMP port unreachable |
| `7 SocketFailed` | Other fatal upstream socket or I/O error |

Every non-success status is terminal. Messages must be exactly one of the shapes above; the codec rejects empty, truncated, oversized, or trailing-byte messages, unsupported versions/kinds/families, unknown statuses, port zero, and invalid destinations. Destinations are exact numeric IPv4 or IPv6 literals and a port in 1–65535. IPv4 wildcard/unspecified, IPv4 multicast/reserved/broadcast, IPv6 unspecified/multicast/link-local, IPv4-mapped IPv6, and nonzero IPv6 scope IDs are rejected. Loopback and IPv4 link-local literals are valid numeric destinations. Address validation is syntax only; the mandatory authorizer makes every access decision.

DATA payloads are at most 65,507 bytes on the wire (65,509 including the prefix); larger messages are rejected. Service limits and TS1 receive parameters may impose a lower bound. The first client message must be `OPEN`; DATA or CLOSE before success, and a second OPEN, are `InvalidRequest`. After `Success`, client DATA and CLOSE are valid. DATA keeps its boundary through TS1 and the upstream UDP datagram. CLOSE is orderly and gets no terminal STATUS.

### UDP server

`UdpExitService` takes a `Ts1Session`, mandatory `IUdpExitAuthorizer` and `IUdpExitConnector`, and optional `UdpExitServiceOptions`. There is no open-relay fallback: only an explicit true authorizer decision permits a connector call. `UdpExitAuthorizationContext` supplies the TS1 flow id, decoded destination, and session. A false result, exception, or authorization deadline expiry becomes `Denied`.

`SocketUdpExitConnector` creates a fresh UDP socket per flow in exactly the requested address family (IPv6 dual mode disabled), binds wildcard:0 for an OS-chosen ephemeral source port, then connects to the authorized destination. `IUdpExitConnection.LocalEndPoint` exposes that server-side socket endpoint; it is not included in client status messages. Connector socket failure becomes `ConnectFailed` (a timeout becomes `Timeout`). The service sends and receives through the connector without splitting, concatenating, or retrying datagrams.

Only `UnreliableMessages` flows are admitted. When no exit service has claimed another kind on the session, that other kind is reset with `NotSupported` and counted as rejected. A flow whose declared TS1 receive limits are too small for the wire or status is reset with `ParameterError`. With both services constructed for the same session, each kind is left to its owner.

| `UdpExitServiceOptions` | Default | Valid range |
| --- | --- | --- |
| `MaxConcurrentFlows` | 64 | 1–4096; at the cap, flows are refused with TS1 `Busy` |
| `MaxDatagramPayloadBytes` | 65,507 | 1–65,507 |
| `MaxPendingDatagramsPerFlow` | 16 | 1–1024 |
| `OpenTimeout` / `AuthorizationTimeout` / `ConnectTimeout` | 5 s / 5 s / 10 s | — |
| `IdleTimeout` / `MaxFlowLifetime` / `CleanupTimeout` | 1 min / 5 min / 5 s | — |
| `PollInterval` | 5 ms | at most 1 s |

After connector success, the server queues exactly one `Success` STATUS. If `TrySendMessageAsync` returns false, the association is disposed and closed without entering the relay; a queued message is not claimed as delivered. Each valid client DATA becomes one `SendAsync` call, and each received datagram becomes one DATA message through `TrySendMessageAsync`. The inbound payload bound is the smaller of `MaxDatagramPayloadBytes` and the local TS1 maximum message size minus the two-byte prefix; the outbound bound is likewise limited by the peer's advertised TS1 maximum. An oversized DATA or destination datagram ends the flow with `LimitExceeded`.

Destination-to-client DATA passes through one bounded queue per flow. When it is full, the newly received datagram is dropped and counted without waiting or blocking client-to-destination DATA or the session. A false `TrySendMessageAsync` result also drops and counts that datagram, with no retry or blocking wait. `UdpExitService.Statistics` exposes snapshots of accepted, refused, rejected, completed, and active flows, and datagram counts: `DatagramsToDestination` counts completed upstream `SendAsync` calls, `DatagramsFromDestination` counts messages accepted by `TrySendMessageAsync`, and `DroppedDatagrams` counts queue drops and rejected sends. They are observability, not delivery guarantees. `LastError` records the most recent unexpected handler exception; expected denials and remote failures are typed terminal statuses.

The first valid OPEN must arrive within `OpenTimeout`. Relay timeouts use `IdleTimeout`. Before choosing `Timeout`, the service performs a final check that calls queued `Ts1Session.ReceiveMessageAsync` and can wait behind the session actor for at most `CleanupTimeout`. The check's deadline cancels a queued receive if it has not started, so it cannot leave a later operation able to consume a message. If the deadline cancels the check while queued, or it returns no message, the outcome is `Timeout`. If the actor started the check before the deadline, its committed result is awaited and processed like any other accepted flow. When the actor is available, a first message sent only after the deadline gets `Timeout`.

Timeouts, size violations, protocol errors, and socket failures produce a terminal STATUS. A connected flow socket reporting `SocketError.ConnectionReset` or `ConnectionRefused` (for example, ICMP port unreachable) maps to `Unreachable`; `SocketError.TimedOut` maps to `Timeout`; other `SocketException` or `IOException` failures map to `SocketFailed`. Expected socket errors end only that flow and do not escape `RunAsync` as a crash.

For a non-orderly terminal outcome, the server makes one best-effort terminal STATUS send through `TrySendMessageAsync` without retransmission. It then gives the client at most `CleanupTimeout` to send its TS1 FIN and resets the flow with `Cancelled` if it remains open. A client should finish its TS1 flow after reading a terminal STATUS or after sending CLOSE. The UDP service does not send a TS1 FIN; it resets TS1 state that remains open. `RunAsync` is single-use and ends on cancellation, session close, or `DisposeAsync`; active relays are cancelled, connections disposed, flow state reset, and pump tasks awaited boundedly and observed. Connector and authorizer hooks must honor their cancellation tokens for prompt cleanup. A connector that ignores cancellation can be abandoned, but its late connection is disposed when it arrives.

## Sharing one TS1 session

`TcpExitService` and `UdpExitService` may serve the same `Ts1Session`. Each claims its `FlowKind` on construction. A poll skips pending flows claimed by a different service and never accepts or resets another owner's flows. `Ts1Session.TryAcceptFlowAsync` atomically checks pending state and kind, so two services of the same kind cannot both accept one flow. Construct all services that will share a session before starting them; the claim exists even before a service's `RunAsync` loop starts. Claims are process-local and keyed by the `Ts1Session` instance.

With both services constructed, reliable-bytes flows are left to `TcpExitService` and unreliable-message flows to `UdpExitService`; neither needs to accept and reject a foreign kind. When a service runs alone, an unclaimed foreign kind is still refused as `NotSupported` (the UDP service counts it as rejected). `PendingAcceptFlowIds` remains as the legacy ids-only view; `PendingAcceptFlows` exposes the kind alongside each id.

## ClientHost integration

`ClientHost.DispatchTcpAsync` performs its policy evaluation and numeric-only check, opens a `ReliableBytes` flow, writes `TcpExitProtocol.EncodeRequest(...)`, waits for the two-byte response within `ClientHostOptions.FlowEstablishTimeout`, and returns the flow to `EntryServer` only for `Success`. Response bytes count when detecting later upstream EOF. Exit statuses map to `EntryFlowDispatchException`: `Denied` becomes `EntryFlowFailure.Denied`, `Timeout` becomes `Timeout`, `InvalidRequest` becomes `InvalidTarget`, and other connection or availability failures become `Unavailable`. Status-protocol failures and cancellation reset the TS1 flow before throwing. `EntryServer` keeps its SOCKS5 and HTTP CONNECT error mapping.

A peer implementation must speak this header protocol. A legacy exit that accepts the flow but never replies fails after the configured flow-establish timeout; there is no fallback to an unnegotiated relay.

`ClientHost.DispatchUdpAsync` applies the same policy and admission ordering for SOCKS5 UDP ASSOCIATE: the destination must be numeric and the policy decision must explicitly use an exit. It opens an `UnreliableMessages` flow, sends `OPEN`, waits within `FlowEstablishTimeout` for `Success` STATUS, and returns the `IEntryUdpFlow` only on success. Non-success statuses map to the same `EntryFlowDispatchException` categories; protocol errors, timeout, cancellation, close, and failed sends reset the flow. It never falls back to `ReliableBytes`, retries, resolves DNS, or sends directly.

After establishment, each datagram is one UdpExit DATA message and each server DATA reply is one datagram. A rejected TS1 send resets and fails the flow rather than reporting success. A terminal STATUS ends the flow gracefully; a malformed response resets it. Disposing a client flow sends CLOSE best-effort and completes cleanup with bounded waits. `EntryServer` keeps its existing per-destination dispatch, including not retrying a destination whose OPEN failed.

The end-to-end tests use a test-only in-process TS1 carrier seam. It is not a production transport and does not satisfy production carrier requirements.

## Limits and boundaries

- Numeric destinations only; no domain targets, DNS, or Fake-IP.
- TCP exit is `ReliableBytes` only, UDP exit is `UnreliableMessages` only. No UDP to TUN/TAP, raw IP/ICMP forwarding, or generic packet relay is included.
- Version 1 only, with no negotiation or downgrade. Unknown versions, kinds, families, and statuses fail closed.
- `SocketTcpExitConnector` and `SocketUdpExitConnector` use ambient OS routing/interface selection. Each UDP flow gets a fresh OS-chosen source port. There is no happy-eyeballs, proxy chaining, explicit source-address selection, reconnect, DNS fallback, or retransmission layer.
- The services use cancellation and polling rather than a zero-copy pipeline; performance and production carrier qualification are outside this library. TCP deadlines bound header read and connect, not an idle relay; UDP also has idle and lifetime bounds.
- No user authentication, ACL syntax, NAT/firewall control, traffic accounting, or multi-tenant quota enforcement is included. Those remain caller responsibilities.

## Verification and current status

```bash
dotnet test tests/TsubasaSharp.Exit.Tests/TsubasaSharp.Exit.Tests.csproj -c Release --nologo
dotnet test tests/TsubasaSharp.ClientHost.Tests/TsubasaSharp.ClientHost.Tests.csproj -c Release --nologo
```

Tests cover exact wire bytes; malformed, truncated, and oversized codec input; default-deny and failing authorizers; connector error and timeout mapping; flow limits; cancellation teardown; pipelined ordering; real loopback TCP echo with a clean half-close; and UDP codec, limits, drops, boundaries, address-family/source-port selection, loopback IPv4/IPv6 echo where supported, shared-session routing, and failure cleanup. All test destinations are loopback or documentation literals; no external network is contacted. These tests establish library behavior, not a production TLS boundary.

## Related documentation

- [TsubasaSharp.ClientHost](../TsubasaSharp.ClientHost/README.md) — client-side request headers and status mapping.
- [TsubasaSharp.Entry](../TsubasaSharp.Entry/README.md) — SOCKS5 and HTTP CONNECT request front end.
- [TsubasaSharp.Exit.Hosting](../TsubasaSharp.Exit.Hosting/README.md) — HTTP lane and UDP exit hosting composition.
- [Security model](../../docs/en/security.md) and [development guide](../../docs/en/development.md).
