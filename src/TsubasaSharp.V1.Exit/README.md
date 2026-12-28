# TsubasaSharp.V1.Exit

`TsubasaSharp.V1.Exit` is the numeric TCP exit side of the v1 TS1 proxy path. It serves reliable-bytes
flows on one already admitted `Ts1Session`, reads a small application request header, asks an injected
authorizer for permission, connects through an injected connector, and only then relays bytes in both
directions. `TsubasaSharp.V1.ClientHost` uses the same header before it returns a TCP flow to the local
entry server.

This is an application-level request/response protocol inside TS1 ReliableBytes. It is not a TS1
handshake, a replacement for TS1 carrier security, or a new cryptographic protocol. The TS1 session's
existing admission and authenticated carrier remain the trust boundary.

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

`RunAsync` is single-use and polls `PendingAcceptFlowIds`. Once `MaxConcurrentFlows` is reached, further
pending flows are refused with TS1 `Busy`; active flows, header reads and connect attempts are bounded.
Each relay uses two rented buffers of `StreamBufferSize` and awaits the flow/connection operations, so
backpressure propagates to both peers. A clean FIN is forwarded as a half-close (`CompleteWritesAsync`
or `flow.FinishAsync`); the other direction can continue until its own EOF. Resets, protocol errors,
failed connects and cancel/timeout paths dispose the connection and reset the flow. Service or session
cancellation and `DisposeAsync` cancel all active handlers and wait a bounded cleanup period.

Pooling, routing policy, NAT, firewalls, per-user quotas and multi-tenant attribution are not supplied
here; deployers must decide which admitted sessions and destinations their authorizer permits.

## ClientHost integration

`ClientHost.DispatchTcpAsync` keeps its existing policy evaluation and numeric-only check. After it
opens and establishes a ReliableBytes flow, it now writes `TcpExitProtocol.EncodeRequest(...)`, waits
for the two-byte response within `ClientHostOptions.FlowEstablishTimeout`, and returns the flow to
`EntryServer` only for `Success`. The response bytes are counted when detecting later upstream EOF.

Exit statuses are mapped to `EntryFlowDispatchException`: `Denied` becomes `EntryFlowFailure.Denied`,
`Timeout` becomes `Timeout`, `InvalidRequest` becomes `InvalidTarget`, and the remaining connection or
availability failures become `Unavailable`. Status-protocol failures and cancellation reset the TS1
flow before throwing. `EntryServer` keeps its existing SOCKS5 and HTTP CONNECT error mapping.

A peer implementation must speak this header protocol. A legacy exit that accepts the flow but never
replies will fail after the configured flow-establish timeout, not fall back to an unnegotiated relay.

## Limits

- Numeric TCP only. No domain targets or DNS, UDP, UDP ASSOCIATE relay, TUN/TAP, ICMP or generic
  bidirectional byte streams without this header.
- Version 1 only and no negotiation/downgrade. Unknown versions, kinds, families and statuses fail closed.
- `SocketTcpExitConnector` uses the ambient OS routing/interface selection. No happy-eyeballs,
  proxy chaining, source binding, reconnect or DNS fallback is implemented.
- The service uses cancellation/polling rather than a zero-copy pipeline; no final performance or
  carrier claim is made by this slice. Deadlines bound header read and connect, not an idle relay.
- No user authentication, ACL syntax, NAT/firewall control, traffic accounting or multi-tenant quota
  enforcement is included. Those remain explicit caller responsibilities.

## Tests

```sh
dotnet test tests/TsubasaSharp.V1.Exit.Tests/TsubasaSharp.V1.Exit.Tests.csproj -c Release
```

The tests cover exact wire bytes, malformed/truncated/oversized codec inputs, default-deny and failing
authorizers, connector error/timeout mapping, a flow limit with TS1 refusal, cancellation teardown,
pipelined payload ordering, and a real loopback `Socket` echo with a clean half-close. All test
destinations use loopback or documentation addresses; no external network is contacted.
