# TsubasaSharp.Exit.Hosting

Server-side composition adapters that serve the numeric TCP exit protocol (and optional UDP exit
protocol) on an HTTP lane or HTTP/3 TS1 session. They contain no networking policy of their own.
`TcpExitHttpLaneSessionHandler` takes a mandatory `ITcpExitAuthorizer` and `ITcpExitConnector`; a
deployment typically composes its own destination policy with `SocketTcpExitConnector`, and
`DenyAllTcpExitAuthorizer.Instance` is available as an explicit deny-all default.
`TcpUdpExitHttpLaneSessionHandler` adds an independent mandatory `IUdpExitAuthorizer` and
`IUdpExitConnector` (for example `SocketUdpExitConnector`) and never derives UDP permission from the
TCP policy. The exit endpoint is not an open relay unless the injected policies allow it.

## Wiring an HTTP lane session

`TcpExitHttpLaneSessionHandler.HandleAsync` has exactly the `HttpLaneSessionHandler` signature used by
`ServerHostHttpLaneOptions.Handler`, so a method group wires the service to each admitted lane:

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

## Wiring TCP and UDP exit together

`TcpUdpExitHttpLaneSessionHandler` serves both exit protocols on one already admitted `Ts1Session`.
Its `HandleAsync` has the same `HttpLaneSessionHandler` signature as the TCP-only handler; `RunAsync`
can be called from a library HTTP/3 handler.

```csharp
ITcpExitAuthorizer tcpPolicy = /* explicit numeric TCP policy */;
ITcpExitConnector tcpConnector = new SocketTcpExitConnector();
IUdpExitAuthorizer udpPolicy = /* independent explicit numeric UDP policy */;
IUdpExitConnector udpConnector = new SocketUdpExitConnector();
var exitHandler = new TcpUdpExitHttpLaneSessionHandler(
    tcpPolicy, tcpConnector, udpPolicy, udpConnector);

HttpLaneSessionHandler laneHandler = exitHandler.HandleAsync;
```

Both per-session services are constructed before either begins accepting, so both flow kinds are
claimed on the session first. TCP uses TS1 reliable-bytes flows with the existing TCP exit protocol;
UDP uses TS1 unreliable messages with the existing UDP exit protocol. Cancellation, session closure,
disposal, or either service exiting or faulting cancels and awaits the other service. The composite
opens no socket itself and infers no policy: supply both policies explicitly, or use the TCP-only
handler. Neither handler creates a TUN device, firewall rule, NAT, DNS resolver or VPN data plane.

## Scope

These adapters only compose existing components. Production TLS 1.3 admission, bearer-token storage,
certificate validation, and the destination policies must be supplied by the host. The host's
`httpLane` / `h3` configuration has explicit `udpExit.allow` opt-ins for the built-in wiring; callers
composing their own handler must supply the independent UDP policy themselves. See the `TsubasaSharp.Exit`
README for the application wire format and the `TsubasaSharp.HttpLane.Hosting` README for lane admission and teardown.
