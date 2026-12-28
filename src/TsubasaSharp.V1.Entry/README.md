# TsubasaSharp.V1.Entry

Local entry front-end for the independent Tsubasa-Sharp v1 rewrite (in development). It accepts SOCKS5
(`CONNECT` and `UDP ASSOCIATE`) and HTTP `CONNECT` on one listener and turns them into a
single, typed Flow request/data contract. It is a library, not an executable: the host injects
the only egress seam and owns every decision about whether a target may be reached.

## Trust boundary

`EntryServer` takes an explicit `IEntryFlowDispatcher` in its constructor. For every accepted
request it calls `DispatchTcpAsync` or `DispatchUdpAsync` with an `EntryFlowRequest` that
keeps the target as the client supplied it: protocol (`Socks5Connect`, `Socks5UdpAssociate` or
`HttpConnect`), transport (`Tcp` or `Udp`), target kind (`Domain`, `IPv4` or `IPv6`), the
original host text including case and a trailing dot, the numeric address when the target was a
numeric literal, target port, source endpoint and local listener endpoint.

The entry layer performs no DNS lookup, opens no outbound TCP or UDP socket, applies no target
policy and has no direct fallback. For TCP requests, a dispatcher failure, exception or `null`
result is mapped to a fixed protocol error and the connection is closed. A failed UDP
destination flow is retained as failed without a reply and consumes its slot. Target
destinations must only be reached through the injected Flow implementation (for example a
future TS1 Flow adapter).

TCP dispatches return an `IEntryTcpFlow` (`ReadAsync`, `WriteAsync`, `CompleteWritesAsync`,
`IAsyncDisposable`). UDP dispatches return an `IEntryUdpFlow` (`SendAsync`, `ReceiveAsync`,
`IAsyncDisposable`); `ReceiveAsync` returns `null` for graceful EOF. `EntryDatagram.Payload`
contains only application payload, without a SOCKS5 UDP header. Details are in `EntryFlows.cs`.

## Listeners and protocols

The first byte on a connection selects the protocol: `0x05` starts SOCKS5, anything else starts
a strict HTTP/1.1 parser that accepts only `CONNECT`. Ordinary HTTP forward-proxy requests are
rejected. The listener is one address for both protocols; the default is `127.0.0.1:7890`.
`EntryServerOptions.DefaultLanSharePort` (7891) is only a naming constant for a host that
chooses to offer a separate LAN listener.

- **SOCKS5** (RFC 1928 request format): no-authentication mode is offered when no verifier is
  configured. When a verifier is configured, username/password authentication (RFC 1929)
  method `0x02` is required and no-auth-only offers are refused. `CONNECT` and `UDP ASSOCIATE`
  are supported; `BIND`, unknown commands and invalid addresses are rejected. Replies are
  fixed-size protocol replies with no upstream detail.
- **HTTP CONNECT**: exactly `HTTP/1.1`, exactly one `Host` header matching the authority
  (case-insensitively), and no `Content-Length`, `Transfer-Encoding` or `Expect` header.
  Requests carrying `Origin`, `Sec-Fetch-*` or `Access-Control-Request-*` headers are rejected
  with 403 before authentication. Header size is bounded. Errors are fixed status/body pairs
  with `Connection: close`; upstream exception text is never reflected and no CORS header is
  added.
- **UDP ASSOCIATE**: the request target is a client address hint, not a destination. Domain
  hints and foreign IP hints are rejected; a nonzero hint port restricts the client UDP source.
  Destinations come only from validated SOCKS5 UDP request headers. The first valid datagram
  pins the client UDP endpoint; later traffic from another endpoint is ignored, and responses
  are sent only to that pinned endpoint. The TCP control connection owns the association:
  closing it cancels the UDP socket and disposes all flows. A bounded cache maps each exact
  `EntryDestination` to one UDP flow. Valid datagrams with fragment offset `FRAG != 0` are
  dropped rather than reassembled, and response headers repeat the request's original
  destination. Failed dispatches stay failed in the cache and consume their slot.

## Authentication, exposure and limits

Non-loopback listeners are refused unless `AllowLan = true`; enabling `AllowLan` also requires
both an explicit `AllowedSources` ACL and a `CredentialVerifier`. Source addresses are checked
against the ACL before admission. Without an explicit ACL, only loopback sources are allowed.
Thus LAN exposure cannot be turned on accidentally or without authentication and source
filtering. There is no implicit public or wildcard listener mode.

Authentication is an injected `IEntryCredentialVerifier` seam, never a local account store.
For SOCKS5 it receives the offered username and proof bytes; for HTTP it receives the decoded
Basic user and proof bytes. The entry layer holds those bytes only for the call, clears its
temporary buffers in `finally`, and treats verifier exceptions as rejection. The verifier must
compare proof material in constant time and must not log or retain offered values. A configured
verifier never falls back to no-authentication. No verifier means only no-authentication mode.

Defaults are intentionally bounded: 512 connections total and 64 per source IP, a 30 second
handshake timeout (covering negotiation, authentication and dispatch), a 16 KiB HTTP header
limit, 32 UDP flows per association, a 65507-byte maximum SOCKS5 UDP datagram including its
UDP header (in both directions), and a 16 KiB relay buffer. Optional upload/download token
buckets cap relay throughput in bytes per second; zero means unlimited. Oversized, malformed
or unauthenticated traffic is rejected or dropped fail-closed. Disposal of a connection or flow
is always attempted; protocol relays propagate EOF and errors in both directions. Clean client
TCP half-close is forwarded as `CompleteWritesAsync`, while the return path remains open.

## System proxy plans

The `TsubasaSharp.V1.Entry.SystemProxy` namespace only computes plans. Planning never reads or
writes the registry, changes environment variables, launches processes, or touches network
interfaces. `SystemProxyEndpoint.Default` is `127.0.0.1:7890`; only loopback endpoints are
accepted.

- `SystemProxyPlanner.Windows(endpoint)` returns per-user Internet Settings registry values
  for HTTP, HTTPS and SOCKS (including `ProxyOverride` and `ProxyEnable`).
- `SystemProxyPlanner.LinuxEnvironment(endpoint)` returns child-process environment assignments
  for HTTP, HTTPS, SOCKS (via `socks5h`) and loopback `no_proxy` bypass.
- `SystemProxyPlanner.LinuxGnome(endpoint)` returns ordered `gsettings` argument vectors.
- `SystemProxyPlanner.MacOs(endpoint, networkService)` returns ordered `networksetup` argument
  vectors, keeping the network service name as one argument.

`SystemProxyPlan.Steps` is the complete ordered data plan. `SystemProxyCommandRunner.ExecuteAsync`
runs only command steps through an explicitly injected `ISystemProxyCommandExecutor`, in order,
stopping at the first nonzero exit code with `SystemProxyCommandRunResult`. It reports registry
and environment steps as `NonCommandSteps` but cannot apply them; the host must do so itself.
The MacOs plan requires privileges to change network settings. These plans affect clients that
honor the platform proxy settings and only provide HTTP `CONNECT` proxying for TCP; they do not
capture other traffic or UDP, and no rollback or restore is included. Windows plans are
per-user WinINet settings and may be overridden by policy or ignored by some applications.

## Minimal host usage

```csharp
using System.Net;
using TsubasaSharp.V1.Entry;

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

`dispatcher` is the host's `IEntryFlowDispatcher`; `StopAsync` is idempotent and stops accepting,
cancels active connections and disposes their flows. The server exposes only `BoundEndPoint`,
`ActiveConnections` and `IsRunning` for observation; it does not emit logs or embedded tokens.

## Boundaries

- No DNS, routing policy, egress dialing, TLS endpoint, cover site, public listener or CLI.
- No token/account storage, login UI or access-control policy language. Routable-target policy
  belongs to the Flow dispatcher/host; this library preserves facts and fails closed on error.
- No SOCKS5 fragmentation, `BIND`, plain HTTP forward proxy or general HTTP parsing.
- No automatic system-proxy application; callers supply an executor for command steps and apply
  registry/environment plans themselves.

## Verify

```bash
dotnet test tests/TsubasaSharp.V1.Entry.Tests/TsubasaSharp.V1.Entry.Tests.csproj
```

Tests use only loopback sockets, in-memory dispatcher doubles and synthetic example
credentials/addresses. No external service is contacted.
