# TsubasaSharp.V1.Exit.Hosting

Server-side composition adapter that serves the numeric TCP exit protocol on an HTTP lane TS1 session.
It contains no networking policy of its own. The caller supplies an `ITcpExitAuthorizer` and an
`ITcpExitConnector`; a real deployment typically composes its own destination policy with
`SocketTcpExitConnector`. The authorizer is mandatory and `DenyAllTcpExitAuthorizer.Instance` is available
as an explicit deny-all default. The exit endpoint is not an open relay unless the injected policy allows it.

## Wiring an HTTP lane session

`TcpExitHttpLaneSessionHandler.HandleAsync` has exactly the `HttpLaneSessionHandler` signature used by
`ServerHostHttpLaneOptions.Handler`, so a method group wires the service to each admitted lane:

```csharp
using TsubasaSharp.V1.Exit;
using TsubasaSharp.V1.Exit.Hosting;
using TsubasaSharp.V1.HttpLane.Hosting;

ITcpExitAuthorizer authorizer = DenyAllTcpExitAuthorizer.Instance; // replace with explicit policy
ITcpExitConnector connector = new SocketTcpExitConnector();
var exitHandler = new TcpExitHttpLaneSessionHandler(authorizer, connector);

HttpLaneSessionHandler laneHandler = exitHandler.HandleAsync;
// Pass laneHandler as ServerHostHttpLaneOptions.Handler to ServerHost.CreateAsync.
```

The HTTP lane hosting stack authenticates the bearer token and admits the lane before invoking this
handler. Each invocation constructs one single-use `TcpExitService` for that session and disposes it after
`RunAsync` completes. Session closure or lane cancellation stops the accept loop and cancels active relay
handlers through the service lifetime. `RunAsync(Ts1Session, CancellationToken)` is available for a host
that already has an admitted session; the caller remains responsible for that session and its lifetime.

The handler reuses the supplied authorizer and connector for every session it serves. The service bounds are
`TcpExitServiceOptions` (concurrent flows, header/connect/cleanup deadlines, stream buffer size and poll
interval); construct one handler-wide options instance when those limits should be shared. The handler does
not add NAT, firewall, DNS, UDP or multi-tenant isolation. The remote address of a flow is whatever the
admitted session was bound to; binding the authorizer to a tenant remains the composition owner's duty.

## Scope

This adapter only composes existing v1 components. Production TLS 1.3 admission, bearer-token storage,
certificate validation, and the destination policy must be supplied by the host. See the `V1.Exit` README
for the application wire format and the `V1.HttpLane.Hosting` README for lane admission and teardown.
