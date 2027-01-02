# Lingran.Exit

**Numeric TCP and UDP exit wire protocols, contracts, connectors, and authorizers.**

`Lingran.Exit` owns the version 1 numeric exit wire formats and the mandatory
authorization/connector seams. It does not own a carrier or a hosted exit service: current
TCP-exit carriers (StreamCoreV1, direct T1/TLS-TCP and the explicit HTTP/3 cover profile) drive
TCP exit flows through `TcpExitProtocol`, `ITcpExitAuthorizer`, and `ITcpExitConnector`. No current
product profile carries UDP exit associations, so UDP dispatch fails closed; the UDP wire codec
types and contracts remain for tests and optional future carriers. The TS1-bound `TcpExitService`
and `UdpExitService` were removed with the legacy carriers. Nothing here resolves DNS or implements
an open relay.

## TCP exit wire protocol

All multi-byte integers are big-endian. A client opens one reliable byte stream and writes exactly
one request before any application payload:

```text
byte 0      version = 1
byte 1      kind = 1 (TCP connect)
byte 2      address family: 4 or 6
byte 3..4   TCP port, 1..65535
byte 5..    IPv4: 4 address bytes (total request 9 bytes)
            IPv6: 16 address bytes (total request 21 bytes)
```

`TcpExitProtocol.EncodeRequest`, `DecodeRequest`, `EncodeResponse`, and `TryDecodeResponse`
implement the bounded codec. Requests must be exactly one of those two lengths. Destinations are
exact unicast IPv4 or IPv6 literals; wildcard/unspecified, multicast, reserved/broadcast,
IPv4-mapped IPv6, and scoped IPv6 addresses are rejected. Ports are 1..65535.

The server replies with exactly two bytes before payload:

```text
byte 0      version = 1
byte 1      TcpExitStatus: 0 Success, 1 Denied, 2 ConnectionRefused, 3 Timeout,
                            4 ConnectFailed, 5 LimitExceeded, 6 InvalidRequest, 7 Unavailable
```

`Success` is written only after the connector has connected. A client accepts the flow only after
reading `Success`; any other status fails the flow closed. `QuicStreamExitSession` implements this
sequence for the explicit HTTP/3 cover exit path and maps non-success statuses to
`EntryFlowDispatchException`. The former thin-QUIC/`QUIC-STREAM/1` transport is removed.

## TCP contracts and usage

| Type | Role |
| --- | --- |
| `TcpExitRequest` | Decoded numeric IPv4/IPv6 destination and port |
| `TcpExitAuthorizationContext(uint FlowId, TcpExitRequest Request)` | Carrier-neutral fact passed to the authorizer; `FlowId` is the transport's flow id |
| `ITcpExitAuthorizer`, `DenyAllTcpExitAuthorizer` | Mandatory per-flow policy hook; default-deny instance supplied |
| `ITcpExitConnector`, `ITcpExitConnection` | Upstream connect seam; `SocketTcpExitConnector` is the concrete numeric TCP connector |
| `TcpExitServiceOptions`, `TcpExitServiceStatistics` | Reserved carrier-neutral service bounds and counters; no service consumes them in v1 |

`SocketTcpExitConnector` opens a plain TCP connection to the authorized numeric endpoint:
`ConnectionRefused` maps to `TcpExitStatus.ConnectionRefused`, a connect timeout or
`SocketError.TimedOut` to `Timeout`, and other failures to `ConnectFailed`. Pooling, routing
policy, NAT, firewalls, quotas, and multi-tenant attribution remain caller responsibilities.

## UDP exit

`UdpExitProtocol`, `UdpExitRequest`, `UdpExitStatus`, `UdpExitAuthorizationContext(uint FlowId,
UdpExitRequest Request)`, `IUdpExitAuthorizer`, `DenyAllUdpExitAuthorizer`, `IUdpExitConnector`,
`IUdpExitConnection`, `UdpExitReceiveResult`, and `SocketUdpExitConnector` remain. The wire is
version 1: `OPEN [1][1][family 4|6][port_hi][port_lo][address 4|16]`, `DATA [1][2][payload]`,
`CLOSE [1][3]`, server `DATA [1][2][payload]`, and `STATUS [1][0x81][UdpExitStatus]`. Message
boundaries are preserved; there is no retransmission or fragmentation layer.

**Removed thin-QUIC integration:** both old TS1 exit services and the optional thin-QUIC
UDP DATAGRAM association were removed with the legacy carriers. No current product profile
carries UDP exit associations. The UDP wire types remain for tests and optional future carriers;
authorization and dialing use the caller-supplied `IUdpExitAuthorizer` (default deny) and
`IUdpExitConnector` (`SocketUdpExitConnector` by default). `ClientHost` offers SOCKS5 UDP
ASSOCIATE only for a test/fake direct exit that advertises UDP capability; otherwise UDP remains
fail closed as `Unavailable`, with no legacy or reliable-stream fallback.

## Limits and verification

- Numeric destinations only; no domain names, DNS, or Fake-IP.
- TCP is reliable-bytes only; UDP is one complete datagram per message over the optional thin
  DATAGRAM transport (best effort, no fragmentation).
- Version 1 only, with no negotiation, downgrade, or fallback.
- `SocketTcpExitConnector` and `SocketUdpExitConnector` use ambient OS routing; no happy-eyeballs,
  proxy chaining, explicit source selection, reconnect, or OS-resolver fallback.
- No authentication, ACL syntax, NAT/firewall control, traffic accounting, or quota enforcement is
  implemented here.

```bash
dotnet test tests/Lingran.Exit.Tests/Lingran.Exit.Tests.csproj -c Release
```

The unit tests cover the TCP and UDP codecs and connectors. Former TS1-only service tests were
removed with the legacy services. HTTP/3 cover exit coverage lives in
[Lingran.QuicStreams](../Lingran.QuicStreams/README.md); current default carrier tests live with
their host projects. See the
[security model](../../docs/en/security.md) and [current status](../../docs/en/status.md).
