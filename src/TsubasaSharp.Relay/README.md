# TsubasaSharp.Relay

**A host-neutral TS1 relay core for explicitly routed, already-authenticated `ReliableBytes` flows.**

`TsubasaSharp.Relay` lets a TS1 flow cross a configured next-hop session without opening arbitrary destinations, reusing an old relay wire format, or placing authentication or cryptography inside payload data. It is a standalone library — no host, CLI, deployment or solution registration is included.

> [!IMPORTANT]
> **Provisional, operator-configured scope.** The application envelope is a fixed provisional v1 wire format. It is not TS1 protocol framing, not a public API stability promise and not an interoperability target. All identifiers and payloads in tests are synthetic. Relay is not a VPN, anonymity network or general-purpose proxy.

## At a glance

| | |
| --- | --- |
| Supported TS1 flow kind | `ReliableBytes` only |
| Route model | Explicit operator topology; at most 6 hops, no wildcard or fallback |
| Envelope | Fixed 176-byte provisional application header, then opaque payload |
| Peer identity | Injected authenticator; never read from the payload |
| Next-hop selection | Injected connector, asked only for the compiled next-hop node id |
| Dependencies | BCL, `TsubasaSharp.Identity`, `TsubasaSharp.Session`; no third-party packages |
| Host wiring, CLI, deployment | None in this project |

## Capabilities

- **Flow-kind fidelity.** Only `ReliableBytes` is accepted. `ReliableIpPackets` and `UnreliableMessages` are reset with `Ts1ErrorCode.NotSupported` before any authenticator seam is invoked — never emulated.
- **Forward and terminal hops.** A forward hop opens one fresh `ReliableBytes` flow to an injected next-hop session, sends a shortened route envelope, then relays payload bytes unchanged. A terminal hop hands the original flow to an injected terminal handler after consuming the header.
- **Strict routing.** Routing plans come only from a compiled local whitelist. There is no wildcard route, catch-all peer, implicit fallback or direct-delivery path; payload values cannot select an address or session.
- **Injected policy.** Peer authentication, per-hop authorization and next-hop selection are explicit seams. Missing, denied, malformed or failed inputs close only the current flow and return a typed outcome.
- **Bounded data movement.** Two directional pumps use one fixed buffer each, with validated concurrency, timeout, polling and cleanup limits.

## How a flow is handled

For a route `[a, b]` compiled at both nodes:

1. A client opens a TS1 `ReliableBytes` flow to node `a`, writes one envelope whose route is `[a, b]`, then writes opaque payload bytes.
2. Node `a` asks its injected `IRelayPeerAuthenticator` for the principal of the inbound session and flow. It never reads a subject, role, address or route from the payload as authentication.
3. The node decodes the strict 176-byte envelope, resolves `(routeId, hop, remaining suffix)` against its compiled local whitelist, and asks its injected `IRelayHopAuthorizer` for a decision.
4. For a non-terminal plan, the node asks `IRelayNextHopConnector` for a session for exactly `plan.NextHopId`. It opens a new `ReliableBytes` flow, writes the shortened envelope for `[b]`, then pumps payload in both directions using bounded buffers.
5. Node `b` repeats authentication, routing and authorization. Its plan is terminal, so the flow is handed to `IRelayTerminalHandler` with the envelope already consumed.

At every hop, a missing authenticator result, unknown route, malformed envelope, denied authorization, missing next-hop session or failed next hop closes the current flow and returns a typed `RelayFlowOutcome`.

## API and usage

`RelayHopNode` is constructed with:

- a non-empty `RelayNodeId` matching the compiled topology's `LocalNodeId`;
- a `RelayTopology` compiled by `RelayTopology.Compile` from explicit `RelayRouteDefinition` entries;
- `IRelayPeerAuthenticator`, `IRelayHopAuthorizer`, `IRelayNextHopConnector` and `IRelayTerminalHandler`;
- optional `RelayHopNodeOptions` bounds.

`RelayHopNodeOptions` is validated on construction:

```csharp
var bounds = new RelayHopNodeOptions
{
    MaxConcurrentFlows = 64,        // 1..4096
    BufferSize = 16 * 1024,         // 512..65536 bytes, one buffer per direction
    PollInterval = TimeSpan.FromMilliseconds(5), // (0, 1s]
    HeaderTimeout = TimeSpan.FromSeconds(10),    // (0, 5min]
    CleanupTimeout = TimeSpan.FromSeconds(5),    // (0, 1min]
};
```

`ServeAsync(Ts1Session session, CancellationToken)` owns acceptance for one inbound TS1 session. It reads `PendingAcceptFlowIds`, admits up to `MaxConcurrentFlows`, accepts those flows and refuses excess pending flows with `Ts1ErrorCode.Busy`. It does not own the session's carrier pump. `HandleFlowAsync(Ts1Session inboundSession, Ts1Flow flow, CancellationToken)` is the lower-level accepted-flow seam: it performs the same validation and forwarding but does not change `ServeAsync` statistics.

`RelayNodeStatistics` exposes `AcceptedFlows`, `CompletedFlows`, `RejectedFlows`, `FailedFlows` and `ActiveFlows`. A completed outcome requires both directions to drain and FIN to propagate, or a terminal handler to complete gracefully. Any other path resets unfinished legs quietly using the flow's TS1 reset code and records a failed outcome when served through `ServeAsync`.

### Authentication and authorization

`IRelayPeerAuthenticator.AuthenticateAsync(RelayAuthenticationContext)` receives the local node id, inbound `Ts1Session` and `Ts1Flow`. It must return a positive `RelayPeerAuthenticationResult.Authenticated(RelayAuthenticatedPrincipal)` only when the transport or host has already authenticated the peer and reduced it to an `IdentityId` and `MembershipId`. A null, rejected, empty or thrown result fails closed with a `Policy` reset.

`IRelayHopAuthorizer.AuthorizeAsync(RelayAuthorizationContext)` sees the local node id, resolved route plan, decoded envelope and injected principal. `RelayShareGrantAuthorizer` adapts `ShareGrantLedger`: each `RelayShareGrantBinding` names a `RelayRouteId`, grant `RecordId`, requested Share permissions and a `RequestedBytes` reservation. On every flow it asks the supplied membership-state callback for freshly reduced trusted state, checks the membership and principal match, and submits `ShareAccessRequest` to the ledger. Only `Allowed` permits. Expiry, revocation, replay, membership mismatch, wrong permissions, missing bindings or state, and quota exhaustion deny; no other authorization path is attempted.

`RequestedBytes` is a per-flow control-layer reservation against `ShareQuota`, not data-plane byte metering. `ShareGrantLedger` is in-memory; its replay and quota state belongs to one host or node. Use a separate ledger per local relay node and wire membership-state refresh and persistence policy at the host. The same `RequestId` is carried through all hops, so independent nodes must not share one ledger instance for the same grant.

`IRelayNextHopConnector.GetSessionAsync(RelayNextHopRequest)` is the only way a session is chosen for forwarding. The request is built from the local plan, never from a hostname or address in the payload. It must return a session belonging to the configured next hop, or null. Null or an exception yields `NextHopUnavailable` and a `Refused` reset. The node then opens a fresh `ReliableBytes` flow on that session and accepts only its own next-hop framing: the trimmed envelope plus payload.

`IRelayTerminalHandler.HandleAsync(RelayTerminalContext)` receives the local node id, envelope, plan, principal and inbound flow. `RelayTerminalContext.HeaderBytesConsumed` is 176. The handler owns payload reading and writing at the final hop, must treat payload as opaque, and should drain and finish the flow. If it returns with an open flow and no local FIN, the node calls `FinishAsync`; the outcome succeeds only if the flow was not closed abnormally.

### Topology

A `RelayRouteDefinition` contains a non-empty `RelayRouteId` and a non-empty ordered list of non-empty `RelayNodeId` hops, at most 6, with no repeated hop. `RelayTopology.Compile` validates every definition (including duplicates among non-local definitions, empty values, self-loops, repeated hops or cycles, oversized lists and infinite enumerables) under `RelayTopologyOptions.MaxRoutes` (1..65536, default 1024) and `MaxHopsPerRoute` (1..6, default 6).

Only definitions containing the local node become local plans: a suffix beginning at that node. A suffix of length one is terminal; otherwise its `NextHopId` is the next hop. A definition that does not contain the local node is validated but yields no local plan. No default route exists. `Resolve` requires the route id and exact remaining suffix — including the current hop — to match the compiled plan. A malformed or mismatched request cannot change the plan or its next hop.

## Provisional v1 application envelope

The envelope is written once at the start of every relayed TS1 `ReliableBytes` flow. It is a fixed 176-byte structure with big-endian identifiers and little-endian lengths. Bytes after it are opaque payload and are forwarded unchanged. This is not a change to TS1 and is not a cryptographic envelope.

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | ASCII magic `TSRL` |
| 4 | 1 | Version, exactly `1` |
| 5 | 1 | Type, exactly `1` (`ReliableBytes`) |
| 6 | 1 | Flags, exactly `0` |
| 7 | 1 | Reserved byte, exactly `0` |
| 8 | 2 | Header length, little-endian, exactly 176 |
| 10 | 2 | Remaining route length, little-endian, 16..96 in steps of 16 |
| 12 | 16 | Route id, non-zero big-endian identifier bytes |
| 28 | 16 | Current hop id, non-zero; must equal `route[0]` |
| 44 | 4 | Reserved `u32`, exactly 0 |
| 48 | 32 | `ShareRequestId` bytes, non-zero; carried through every hop |
| 80 | route length | Ordered remaining hop ids, 16 bytes each, non-zero, no duplicates |
| after route | rest | Zero padding through the fixed 176-byte header |

`RelayEnvelope.TryDecode` requires the exact length, validates magic, version, type, flags, reserved bytes, header length, route length, identifiers, duplicate hops, `HopId == Route[0]` and all padding bytes. `RelayEnvelope.Create` rejects empty ids, empty or over-6-hop routes, duplicate hops and zero request ids. `TryReadHeaderLength` lets a streaming host frame the prefix strictly before reading the rest. Each forward hop removes the current hop from the route and re-encodes the envelope, so the next hop sees only the remaining suffix; payload is not rewritten. Unknown or unsupported version, type or flags are errors, not compatibility fallbacks.

## Outcomes, bounds and cleanup

`RelayFlowOutcomeKind` distinguishes `Completed`, `UnsupportedFlowKind`, `Unauthenticated`, `AuthenticationError`, `InvalidEnvelope`, `UnknownRoute`, `RouteMismatch`, `AuthorizationDenied`, `AuthorizationError`, `NextHopUnavailable`, `NextHopOpenFailed`, `NextHopWriteFailed`, `DownstreamFailed`, `UpstreamFailed`, `TerminalFailed`, `TimedOut`, `Cancelled` and `InternalError`. Outcomes are returned to the handler caller or counted by `ServeAsync`; raw exceptions do not cross the normal seam.

Reset codes are typed where TS1 has a matching code: `NotSupported` for unsupported flow kinds, `ProtocolError` for malformed or truncated envelopes, `Policy` for authentication, route or authorization denials, `Refused` for unavailable next hops, `Timeout` for header timeout, `Busy` for over-admission, and `Cancelled` for resets after flow failure or cancellation. `RelayFlowOutcome.Detail` is diagnostic text and must not be treated as trusted.

Each active forwarded flow has exactly two directional pumps and one fixed `BufferSize` array per pump. There are no per-byte queues, unbounded task fan-out or background retry loops. A partial TS1 read or write advances by its returned count; a zero or unavailable write is retried after `PollInterval` and never counted as success. Backpressure is inherited from awaiting the underlying TS1 flow. FIN from one side is forwarded as `FinishAsync` on the peer leg while the opposite direction continues to drain. A normal completion requires both pumps to finish; local or peer reset, cancellation, header timeout, malformed input and I/O failure cancel the linked pumps and reset both legs. Cleanup waiting is bounded by `CleanupTimeout` per reset. Throwing seams fail closed as an appropriate error outcome; callers get a typed result rather than a leaked task.

`HeaderTimeout` covers flow establishment and receipt of the complete 176-byte envelope. The declared header length is validated from its first 16 bytes; v1 requires the fixed 176-byte header and rejects every other length. A slow or partial header consumes the timeout and ends the flow without delivering it to a handler.

## Security and boundaries

**Every hop that handles an authenticated flow can see the route id, request id, remaining hop list (including itself and downstream hops), authenticated `IdentityId`/`MembershipId`, inbound TS1 flow id and metadata, and the plaintext payload.** The first hop sees the full original route; later hops see only the remaining suffix because earlier hops are stripped. The request id correlates the flow across hops. The envelope is not signed or encrypted by this library and has no subject or role fields.

Protection is therefore hop-by-hop transport and authentication, as supplied by TS1 and the injected authenticator only. There is no end-to-end encryption, anonymity, hidden route metadata, traffic-analysis protection or confidentiality from relay hops. Host logs and diagnostics outside this library (transport addresses, timings and counters) remain host-visible. Do not describe this module as a VPN or privacy network.

Other boundaries: the library does not implement a transport, session setup, TLS, identity-signature creation, host or CLI wiring, discovery, DNS, NAT traversal, metrics export, UI or deployment. It does not resolve names or accept an IP address from a request payload. `ReliableIpPackets` and `UnreliableMessages` are unsupported, not emulated.

## Verification and current status

```sh
dotnet test tests/TsubasaSharp.Relay.Tests/TsubasaSharp.Relay.Tests.csproj -c Release
```

The tests use real in-process TS1 sessions over a test-only carrier seam that claims `Tls13Authenticated`; that seam is not a production TLS implementation. Coverage includes a two-hop loopback with exact bidirectional bytes, partial and backpressured writes, half-close propagation, FIFO order, admission limits and `Busy`, real `ShareGrantLedger` quota authorization and denial, upstream and downstream resets, server cancellation, header timeout and cancellation, malformed or truncated envelopes, auth and authorizer denials, unknown or mismatched routes, missing next hops, unsupported flow kinds and revocation. Unit tests cover strict envelope negative cases and topology validation.

Not included in this project: host or CLI wiring, production authenticator, connector or terminal implementations, root solution registration (the owning root must add the projects), real-network performance or capacity measurements, deployment hardening, and any interoperability or release claim. This is an explicitly configured operator component with provisional application framing, not a general relay service.

## Related documentation

- [Modules overview](../../docs/en/modules.md) — module responsibilities, including TS1 flows and the session runtime.
- [TsubasaSharp.HttpLane](../TsubasaSharp.HttpLane/README.md) — the authenticated HTTP/2 carrier for TS1 flows.
- [Modules overview](../../docs/en/modules.md) — where Relay fits among the repository modules.
- [Security model](../../docs/en/security.md) — trust boundaries and metadata exposure.
- [Project status](../../docs/en/status.md) — remaining implementation scope.
