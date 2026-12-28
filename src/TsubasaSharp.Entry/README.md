# TsubasaSharp.Entry

**A local SOCKS5 and HTTP CONNECT front end that hands typed flows to a host-owned dispatcher.**

TsubasaSharp.Entry accepts client requests on one loopback listener and turns them into one typed request/data contract. It is a library, not an executable. The host injects the only egress seam and owns every decision about whether a destination may be reached.

## Overview

| | |
| --- | --- |
| **Listener** | One endpoint for SOCKS5 and HTTP; default `127.0.0.1:7890` |
| **Inbound protocols** | SOCKS5 `CONNECT` and `UDP ASSOCIATE`; HTTP/1.1 `CONNECT` |
| **Outbound path** | Only the injected `IEntryFlowDispatcher` — no DNS lookup, socket dial, policy, or fallback |
| **Security default** | Loopback only; LAN requires an explicit ACL and credential verifier |
| **Also included** | Pure system-proxy plan builders for Windows, GNOME, macOS, and Linux child environments |

## Capabilities

- **One front end, two protocols.** The first byte selects SOCKS5 (`0x05`) or the strict HTTP/1.1 parser. Ordinary HTTP forward-proxy requests are rejected.
- **Typed target facts.** The request preserves protocol, transport, target kind, original host text, numeric address when supplied, port, source endpoint, and local listener endpoint.
- **Bounded resource use.** Connection, header, datagram, UDP-flow, and optional rate limits are checked before work proceeds.
- **Explicit authentication seam.** An injected verifier enables SOCKS5 RFC 1929 username/password or HTTP Basic proof checking. There is no local account store.
- **Pure proxy planning.** Build platform proxy plan data without touching the registry, environment, processes, or network interfaces.

## Request boundary

`EntryServer` takes an explicit `IEntryFlowDispatcher` in its constructor. For each accepted request it calls `DispatchTcpAsync` or `DispatchUdpAsync` with an `EntryFlowRequest` that keeps the target as the client supplied it: protocol (`Socks5Connect`, `Socks5UdpAssociate`, or `HttpConnect`), transport (`Tcp` or `Udp`), target kind (`Domain`, `IPv4`, or `IPv6`), the original host text including case and a trailing dot, the numeric address when the target was a literal, target port, source endpoint, and local listener endpoint.

The entry layer performs **no DNS lookup**, opens no outbound TCP or UDP socket, applies no target policy, and has no direct fallback. For TCP requests, a dispatcher failure, exception, or `null` result maps to a fixed protocol error and the connection is closed. A failed UDP destination flow stays failed without a reply and consumes its slot. Destinations must be reached only through the injected Flow implementation — for example, the [TsubasaSharp.ClientHost](../TsubasaSharp.ClientHost/README.md) dispatcher.

TCP dispatches return an `IEntryTcpFlow` (`ReadAsync`, `WriteAsync`, `CompleteWritesAsync`, `IAsyncDisposable`). UDP dispatches return an `IEntryUdpFlow` (`SendAsync`, `ReceiveAsync`, `IAsyncDisposable`); `ReceiveAsync` returns `null` for graceful EOF. `EntryDatagram.Payload` contains only application payload, without a SOCKS5 UDP header.

## Protocol behaviour

### SOCKS5

The RFC 1928 request format is supported for `CONNECT` and `UDP ASSOCIATE`. No-authentication mode is offered only when no verifier is configured. With a verifier, username/password authentication (RFC 1929, method `0x02`) is required and no-auth-only offers are refused. `BIND`, unknown commands, and invalid addresses are rejected. Replies are fixed-size protocol replies with no upstream detail.

### HTTP CONNECT

The parser accepts exactly `HTTP/1.1`, exactly one `Host` header matching the authority (case-insensitively), and no `Content-Length`, `Transfer-Encoding`, or `Expect` header. Requests with `Origin`, `Sec-Fetch-*`, or `Access-Control-Request-*` headers are rejected with `403` before authentication. Header size is bounded. Errors are fixed status/body pairs with `Connection: close`; upstream exception text is never reflected and no CORS header is added.

### UDP ASSOCIATE

The request target is a client address hint, not a destination. Domain hints and foreign IP hints are rejected; a nonzero hint port restricts the client UDP source. Destinations come only from validated SOCKS5 UDP request headers. The first valid datagram pins the client UDP endpoint; traffic from any other endpoint is ignored, and responses go only to the pinned endpoint. The TCP control connection owns the association: closing it cancels the UDP socket and disposes all flows. A bounded cache maps each exact `EntryDestination` to one UDP flow. Datagrams with fragment offset `FRAG != 0` are dropped rather than reassembled, and response headers repeat the request's original destination. Failed dispatches stay failed in the cache and consume their slot.

## Authentication, exposure, and limits

Non-loopback listeners are refused unless `AllowLan = true`; enabling `AllowLan` also requires both an explicit `AllowedSources` ACL and a `CredentialVerifier`. Source addresses are checked against the ACL before admission. Without an explicit ACL, only loopback sources are allowed, so LAN exposure cannot happen accidentally or without authentication and source filtering. There is no implicit public or wildcard listener mode.

Authentication is an injected `IEntryCredentialVerifier` seam, never a local account store. For SOCKS5 it receives the offered username and proof bytes; for HTTP it receives the decoded Basic user and proof bytes. The entry layer holds those bytes only for the call, clears temporary buffers in `finally`, and treats verifier exceptions as rejection. The verifier must compare proof material in constant time and must not log or retain offered values. A configured verifier never falls back to no authentication; no verifier means only no-authentication mode.

Defaults are intentionally bounded:

- 512 connections total and 64 per source IP;
- a 30 second handshake timeout covering negotiation, authentication, and dispatch;
- a 16 KiB HTTP header limit and 16 KiB relay buffer;
- 32 UDP flows per association and a 65,507-byte maximum SOCKS5 UDP datagram including its UDP header, in both directions;
- optional upload/download token buckets in bytes per second; zero means unlimited.

Oversized, malformed, or unauthenticated traffic is rejected or dropped fail-closed. Disposal of a connection or flow is always attempted. Protocol relays propagate EOF and errors in both directions; clean client TCP half-close is forwarded as `CompleteWritesAsync` while the return path stays open.

## Usage

```csharp
using System.Net;
using TsubasaSharp.Entry;

EntryServerOptions options = new()
{
    ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0), // ephemeral for a host-selected port
};

await using EntryServer server = new(options, dispatcher);
await server.StartAsync();
Console.WriteLine(server.BoundEndPoint);
// ... until shutdown
await server.StopAsync();
```

`dispatcher` is the host's `IEntryFlowDispatcher`. `StopAsync` is idempotent and stops accepting, cancels active connections, and disposes their flows. `EntryServer` exposes only `BoundEndPoint`, `ActiveConnections`, and `IsRunning` for observation; it does not emit logs or embed tokens.

### System-proxy plans

The `TsubasaSharp.Entry.SystemProxy` namespace only **computes plans**. Planning never reads or writes the registry, changes environment variables, launches processes, or touches interfaces. `SystemProxyEndpoint.Default` is `127.0.0.1:7890`; only loopback endpoints are accepted.

| Planner | Produces |
| --- | --- |
| `SystemProxyPlanner.Windows(endpoint)` | Per-user Internet Settings registry values for HTTP, HTTPS, and SOCKS, including `ProxyOverride` and `ProxyEnable` |
| `SystemProxyPlanner.LinuxEnvironment(endpoint)` | Child-process assignments for HTTP, HTTPS, SOCKS (via `socks5h`), and loopback `no_proxy` bypass |
| `SystemProxyPlanner.LinuxGnome(endpoint)` | Ordered `gsettings` argument vectors |
| `SystemProxyPlanner.MacOs(endpoint, networkService)` | Ordered `networksetup` argument vectors, keeping the service name as one argument |

`SystemProxyPlan.Steps` is the complete ordered data plan. `SystemProxyCommandRunner.ExecuteAsync` runs only command steps through an explicitly injected `ISystemProxyCommandExecutor`, in order, stopping at the first nonzero exit code and returning `SystemProxyCommandRunResult`. It reports registry and environment steps as `NonCommandSteps` but cannot apply them; the host must do that itself. macOS network settings require privileges. These plans affect clients that honor platform proxy settings and only provide HTTP `CONNECT` proxying for TCP; they do not capture other traffic or UDP and include no rollback or restore. Windows plans are per-user WinINet settings, may be overridden by policy, and may be ignored by some applications.

> [!WARNING]
> A plan is not an applied setting. Applying or restoring system proxy state needs an explicit, consented host transaction; use [TsubasaSharp.SystemProxy.Host](../TsubasaSharp.SystemProxy.Host/README.md) for the journaled apply/restore path.

## Security and boundaries

- **No egress authority.** This module does not resolve DNS, choose routes, dial targets, terminate TLS, host a cover site, expose a public listener, or provide a CLI. Target policy belongs to the dispatcher/host; this library preserves request facts and fails closed on error.
- **No authentication backend.** Token/account storage, login UI, and access-control policy languages are not included. A verifier is an injected callback with strict constant-time and privacy obligations.
- **Protocol coverage is intentional.** No SOCKS5 fragmentation, `BIND`, plain HTTP forward proxying, or general HTTP parsing. Only the listed SOCKS5 commands and `HTTP/1.1 CONNECT` are accepted.
- **No automatic system-proxy application.** Callers supply an executor for command steps and apply registry/environment plans themselves. Plans do not capture traffic and do not provide UDP or general OS DNS interception.

## Verification and current status

```bash
dotnet test tests/TsubasaSharp.Entry.Tests/TsubasaSharp.Entry.Tests.csproj -c Release --nologo
```

Tests use only loopback sockets, in-memory dispatcher doubles, and synthetic example credentials and addresses; no external service is contacted. Coverage includes protocol parsing and error paths, authentication and LAN gating, framing, UDP association ownership and limits, half-close propagation, and pure proxy-plan shapes. These tests establish the library boundary; host and CLI wiring are separate.

## Related documentation

- [TsubasaSharp.ClientHost](../TsubasaSharp.ClientHost/README.md) — the dispatcher and policy gate used by the current client host.
- [TsubasaSharp.Policy.Entry](../TsubasaSharp.Policy.Entry/README.md) — route decisions over these request types.
- [TsubasaSharp.Exit](../TsubasaSharp.Exit/README.md) — numeric exit services for the flows a dispatcher establishes.
- [TsubasaSharp.SystemProxy.Host](../TsubasaSharp.SystemProxy.Host/README.md) — explicit, journaled application and restoration of plans.
- [TsubasaSharp.Cli](../TsubasaSharp.Cli/README.md) — the bounded foreground host.
