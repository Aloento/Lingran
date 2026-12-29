# TsubasaSharp.Exit.Hosting

**Server-side composition for serving numeric TCP and UDP exits over TS1 HTTP lane sessions.**

`TsubasaSharp.Exit.Hosting` connects the exit protocols to an admitted TS1 session. It contains no networking policy of its own: authorization, connector selection, and tenant binding are supplied by the composing host.

## Overview

The adapters are thin and explicit. `TcpExitHttpLaneSessionHandler` takes a mandatory `ITcpExitAuthorizer` and `ITcpExitConnector`. A deployment typically composes its destination policy with `SocketTcpExitConnector`; `DenyAllTcpExitAuthorizer.Instance` is available as an explicit deny-all default. `TcpUdpExitHttpLaneSessionHandler` adds an independent, mandatory `IUdpExitAuthorizer` and `IUdpExitConnector` (for example, `SocketUdpExitConnector`) and never derives UDP permission from the TCP policy.

The exit endpoint is not an open relay unless injected policies allow it.

## Capabilities

- Reuses the `HttpLaneSessionHandler` signature used by `ServerHostHttpLaneOptions.Handler`.
- Builds one single-use `TcpExitService` per admitted session and disposes it after `RunAsync` completes.
- Serves TCP reliable-bytes flows and UDP unreliable-message flows with independent explicit authorization and connectors.
- Stops both flow kinds when the session closes, cancellation occurs, or either service exits or faults.

## Usage

### Wire a TCP exit to an HTTP lane

```csharp
using TsubasaSharp.Exit;
using TsubasaSharp.Exit.Hosting;
using TsubasaSharp.HttpLane.Hosting;

ITcpExitAuthorizer authorizer = DenyAllTcpExitAuthorizer.Instance; // replace with explicit policy
ITcpExitConnector connector = new SocketTcpExitConnector();
var exitHandler = new TcpExitHttpLaneSessionHandler(authorizer, connector);

HttpLaneSessionHandler laneHandler = exitHandler.HandleAsync;
// Pass laneHandler as ServerHostHttpLaneOptions.Handler to ServerHost.CreateAsync.
```

The HTTP lane hosting stack authenticates the bearer token and admits the lane before invoking this handler. Each invocation constructs one single-use `TcpExitService` for that session and disposes it after `RunAsync` completes. Session closure or lane cancellation stops the accept loop and cancels active relay handlers through the service lifetime. `RunAsync(Ts1Session, CancellationToken)` is available for a host that already has an admitted session; the caller remains responsible for that session and its lifetime.

The handler reuses the supplied authorizer and connector for every session it serves. Service bounds come from `TcpExitServiceOptions` (concurrent flows, header, connect and cleanup deadlines, stream buffer size, and poll interval); construct one handler-wide options instance when limits should be shared. The handler adds no NAT, firewall, DNS, UDP, or multi-tenant isolation. The remote address of a flow is whatever the admitted session was bound to; binding the authorizer to a tenant remains the composition owner's duty.

### Serve TCP and UDP exit together

`TcpUdpExitHttpLaneSessionHandler` serves both exit protocols on one already-admitted `Ts1Session`. Its `HandleAsync` has the same `HttpLaneSessionHandler` signature as the TCP-only handler, and its `RunAsync` can be called by a host that already holds an admitted session.

```csharp
ITcpExitAuthorizer tcpPolicy = /* explicit numeric TCP policy */;
ITcpExitConnector tcpConnector = new SocketTcpExitConnector();
IUdpExitAuthorizer udpPolicy = /* independent explicit numeric UDP policy */;
IUdpExitConnector udpConnector = new SocketUdpExitConnector();
var exitHandler = new TcpUdpExitHttpLaneSessionHandler(
    tcpPolicy, tcpConnector, udpPolicy, udpConnector);

HttpLaneSessionHandler laneHandler = exitHandler.HandleAsync;
```

Both per-session services are constructed before either begins accepting, so both flow kinds are claimed on the session first. TCP uses TS1 reliable-bytes flows with the TCP exit protocol; UDP uses TS1 unreliable messages with the UDP exit protocol. Cancellation, session closure, disposal, or either service exiting or faulting cancels and awaits the other service. The composite opens no socket itself and infers no policy: supply both policies explicitly, or use the TCP-only handler. Neither handler creates a TUN device, firewall rule, NAT, DNS resolver, or VPN data plane.

## Security and boundaries

Production TLS 1.3 admission, bearer-token storage, certificate validation, and destination policies must be supplied by the host. The host's `httpLane` configuration has an explicit `udpExit.allow` opt-in for the built-in wiring; callers composing their own handler must supply the independent UDP policy themselves.

These adapters only compose existing components. They do not authenticate a lane themselves, grant destination access, or choose a tenant identity. See [TsubasaSharp.Exit](../TsubasaSharp.Exit/README.md) for the application wire format and [TsubasaSharp.HttpLane.Hosting](../TsubasaSharp.HttpLane.Hosting/README.md) for lane admission and teardown.

## Verification and current status

Build the library and run its dependent exit and lane tests. Coverage is provided through the exit, server-lane, and end-to-end test projects; there is no standalone Exit.Hosting test project. Integration tests exercise both TCP exit handling and the shared TCP/UDP session fixture. HTTP/2 over TLS 1.3 is the only wired carrier; HTTP/3 is not implemented and the experimental native MsQuic library is not composed into this adapter.

## Related documentation

- [TsubasaSharp.Exit](../TsubasaSharp.Exit/README.md) — TCP and UDP exit protocol and services.
- [TsubasaSharp.Policy](../TsubasaSharp.Policy/README.md) — policy decisions that can feed an authorizer.
- [TsubasaSharp.SystemProxy.Host](../TsubasaSharp.SystemProxy.Host/README.md) — a different, client-side platform component.
- [Security model](../../docs/en/security.md) and [current status](../../docs/en/status.md).
