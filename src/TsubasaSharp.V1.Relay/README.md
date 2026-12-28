# TsubasaSharp.V1.Relay

An independent, host-neutral TS1 relay core. It lets an already-authenticated TS1
`ReliableBytes` flow cross a configured next-hop TS1 session, without using any old relay wire,
without opening arbitrary destinations, and without embedding authentication or cryptography in
the payload.

**Status.** The project is a standalone library: no host, CLI, deployment, or solution
registration is included. The application envelope in this project is an internal **v1
provisional** wire format. It is not TS1 protocol framing, not a public API stability promise,
and not an interoperability target. All identifiers and payload bytes in tests are synthetic.

## Scope

- Accepts only TS1 `ReliableBytes` flows. `ReliableIpPackets` and `UnreliableMessages` flows are
  reset with `Ts1ErrorCode.NotSupported` before any authentication seam is invoked.
- At a forward hop, opens one fresh `ReliableBytes` flow on a session supplied by the injected
  next-hop connector, forwards the remaining application envelope followed by the payload
  byte-for-byte, and propagates FIN in both directions after each side has drained.
- At a terminal hop, hands the flow to an injected terminal handler after consuming the envelope.
- Uses only BCL plus `TsubasaSharp.V1.Identity` and `TsubasaSharp.V1.Session`; there are no
  third-party packages and no new cryptography or key exchange.

Non-goals: transport implementation, session setup, TLS, identity-signature creation, host/CLI
wiring, discovery, DNS, NAT traversal, metrics export, UI, and production deployment. This library
does not implement a network proxy, does not resolve names, and does not accept an IP address from
a request payload.

## How a flow is handled

For a route `[a, b]` compiled at both nodes:

1. The client opens a TS1 `ReliableBytes` flow to `a`, writes one envelope whose route is `[a, b]`,
   then writes opaque payload bytes.
2. Node `a` asks its injected `IRelayPeerAuthenticator` for the principal of this inbound session
   and flow. It never reads a subject, role, address, or route from the payload as authentication.
3. The node decodes the strict 176-byte envelope, resolves `(routeId, hop, remaining suffix)`
   against its compiled local whitelist, and asks its injected `IRelayHopAuthorizer` for a decision.
4. For a non-terminal plan, the node asks `IRelayNextHopConnector` for a session for exactly
   `plan.NextHopId`. It opens and establishes a new `ReliableBytes` flow, writes a shortened
   envelope (`[b]`), then pumps payload both ways with bounded buffers.
5. Node `b` repeats authentication, routing, and authorization. Its plan is terminal, so the
   original flow is given to `IRelayTerminalHandler` with the envelope bytes already consumed.

There is no wildcard route, catch-all peer, implicit fallback, or direct-delivery path. A missing
authenticator result, unknown route, malformed envelope, denied authorization, missing next-hop
session, or failed next hop closes only the current flow and returns a typed `RelayFlowOutcome`.

## API surface

`RelayHopNode` is constructed with:

- a non-empty `RelayNodeId` matching the compiled topology's `LocalNodeId`;
- a `RelayTopology` (compiled by `RelayTopology.Compile` from explicit route definitions);
- `IRelayPeerAuthenticator`, `IRelayHopAuthorizer`, `IRelayNextHopConnector`, and
  `IRelayTerminalHandler`;
- optional `RelayHopNodeOptions` bounds.

`ServeAsync(Ts1Session session, CancellationToken)` owns acceptance for one inbound TS1 session:
it reads `PendingAcceptFlowIds`, admits up to `MaxConcurrentFlows`, accepts those flows, and
refuses excess pending flows with `Ts1ErrorCode.Busy`. It does not own the session's
carrier pump. `HandleFlowAsync(Ts1Session inboundSession, Ts1Flow flow, CancellationToken)` is the
lower-level accepted-flow seam; it does the same validation/forwarding but does not change the
`ServeAsync` statistics.

`RelayNodeStatistics` exposes `AcceptedFlows`, `CompletedFlows`, `RejectedFlows`, `FailedFlows`,
and `ActiveFlows` counters. A completed outcome requires both directions to drain and FIN to be
propagated (or a terminal handler to complete gracefully). Any other path resets unfinished legs
quietly using the flow's TS1 reset code and records a failed outcome when served via `ServeAsync`.

### Authentication and authorization seams

`IRelayPeerAuthenticator.AuthenticateAsync(RelayAuthenticationContext)` receives the local node id,
the inbound `Ts1Session`, and the `Ts1Flow`. It must return a positive
`RelayPeerAuthenticationResult.Authenticated(RelayAuthenticatedPrincipal)` only when the transport
or host has already authenticated this peer and reduced it to an `IdentityId` plus `MembershipId`.
Null, rejected, empty, or thrown results fail closed with a `Policy` reset.

`IRelayHopAuthorizer.AuthorizeAsync(RelayAuthorizationContext)` sees the local node id, resolved
route plan, decoded envelope, and injected principal. `RelayShareGrantAuthorizer` adapts
`ShareGrantLedger`: each `RelayShareGrantBinding` names a `RelayRouteId`, the grant `RecordId`,
requested Share permissions, and a `RequestedBytes` reservation. On every flow it asks the supplied
membership-state callback for freshly reduced trusted state, checks the membership/principal match,
and submits `ShareAccessRequest` to the ledger. Only `Allowed` permits; expiry, revocation, replay,
membership mismatch, wrong permissions, missing bindings/state, and quota exhaustion deny. No
other authorization path is attempted.

`RequestedBytes` is a per-flow control-layer reservation against `ShareQuota` (it is not data-plane
byte metering). A `ShareGrantLedger` is in-memory and its replay/quota state belongs to one host or
node; use a separate ledger per local relay node and wire membership-state refresh and persistence
policy at the host. The same `RequestId` is carried through all hops, so independent nodes must not
share one ledger instance for the same grant.

`IRelayNextHopConnector.GetSessionAsync(RelayNextHopRequest)` is the only way a session is chosen
for forwarding. The request is built from the local plan, never from a hostname or address in the
payload. The connector must return a session belonging to the configured next hop or null; null or
an exception gives `NextHopUnavailable` and a `Refused` reset. The node then opens a fresh
`ReliableBytes` flow on that session and only accepts its own next-hop packet framing (the trimmed
envelope plus payload).

`IRelayTerminalHandler.HandleAsync(RelayTerminalContext)` gets the local node id, envelope, plan,
principal, and the inbound flow. `RelayTerminalContext.HeaderBytesConsumed` is 176. The handler
owns payload reading/writing at the final hop, must treat payload as opaque data, and should
drain then finish the flow. If it returns with an open flow and no local FIN, the node calls
`FinishAsync`; it then treats the outcome as successful only if the flow was not closed abnormally.

### Bounds and cleanup

`RelayHopNodeOptions` validates: `MaxConcurrentFlows` 1..4096 (default 64), `BufferSize`
512..65536 bytes (default 16384), `PollInterval` in (0, 1s] (default 5ms), `HeaderTimeout` in
(0, 5min] (default 10s), and `CleanupTimeout` in (0, 1min] (default 5s).

Each active forwarded flow has exactly two directional pumps and one fixed `BufferSize` array per
pump. There are no per-byte queues, unbounded task fan-out, or background retry loops. A partial
TS1 read/write is advanced by its returned count; a zero or unavailable write is retried after
`PollInterval`, never counted as success. Backpressure is inherited from awaiting the underlying
TS1 flow. FIN from one side is forwarded as `FinishAsync` on the peer leg while the opposite
direction continues to drain. A normal completion requires both pumps to finish; local/peer
reset, cancellation, header timeout, malformed input, and I/O failure cancel the linked pumps and
reset both legs. Cleanup waiting is bounded by `CleanupTimeout` per reset. Throwing seams fail
closed as an appropriate error outcome; callers get a typed result instead of a leaked task.

`HeaderTimeout` covers flow establishment and receipt of the complete 176-byte envelope. The
envelope's declared header length is validated from its first 16 bytes (`TryReadHeaderLength`);
v1 requires the fixed 176-byte header and rejects every other length.

## Provisional internal application envelope (v1)

The envelope is written once at the start of every relayed TS1 `ReliableBytes` flow. It is a fixed
176-byte big-endian-identifier, little-endian-length structure in project-internal provisional v1.
Bytes after it in the flow are opaque payload and are forwarded unchanged. This is not a change
to TS1 and is not a cryptographic envelope.

| Offset | Size | Field |
|---|---:|---|
| 0 | 4 | ASCII magic `TSRL` |
| 4 | 1 | Version, exactly 1 |
| 5 | 1 | Type, exactly 1 (`ReliableBytes`) |
| 6 | 1 | Flags, exactly 0 |
| 7 | 1 | Reserved byte, exactly 0 |
| 8 | 2 | Header length, little-endian, exactly 176 |
| 10 | 2 | Remaining route length, little-endian, 16..96 in steps of 16 |
| 12 | 16 | Route id, non-zero, big-endian identifier bytes |
| 28 | 16 | Current hop id, non-zero; must equal route[0] |
| 44 | 4 | Reserved u32, exactly 0 |
| 48 | 32 | `ShareRequestId` bytes, non-zero; carried through every hop |
| 80 | route length | Ordered remaining hop ids, 16 bytes each, non-zero, no duplicates |
| 96..175 | rest | Zero padding through the fixed 176-byte header |

The decoder (`RelayEnvelope.TryDecode`) requires exact length, checks magic/version/type/flags/
reserved/header-length/route-length, identifiers, duplicate hops, `HopId == Route[0]`, and all
padding bytes zero. `RelayEnvelope.Create` rejects empty ids, empty or over-6-hop routes,
duplicate hops, and zero request ids. `TryReadHeaderLength` lets a streaming host frame the
prefix strictly before reading the rest. At each forward hop the current hop is removed from the
route and the envelope is re-encoded, so the next hop sees only the remaining suffix; payload is
not rewritten. Unknown or unsupported version/type/flags are errors, not compatibility fallbacks.

### Topology

`RelayRouteDefinition` contains a non-empty `RelayRouteId` and a non-empty ordered list of
non-empty `RelayNodeId` hops, at most 6, with no repeated hop. `RelayTopology.Compile` validates
every definition (duplicates including non-local ones, empty values, self-loop/repeat/cycle,
oversized lists, infinite enumerables) under
`RelayTopologyOptions.MaxRoutes` 1..65536 (default 1024) and `MaxHopsPerRoute` 1..6 (default 6).
Only definitions containing the local node become local plans: a suffix beginning at that node.
A plan is terminal when its suffix length is one; otherwise its `NextHopId` is the next hop. A
definition not containing the local node is validated but yields no local plan. No default route
exists. `Resolve` requires the route id and exact remaining suffix including the current hop to
match the compiled plan. A malformed/mismatched request cannot change the plan or its next hop.

## Error mapping and metadata visibility

`RelayFlowOutcomeKind` distinguishes `Completed`, `UnsupportedFlowKind`, `Unauthenticated`,
`AuthenticationError`, `InvalidEnvelope`, `UnknownRoute`, `RouteMismatch`, `AuthorizationDenied`,
`AuthorizationError`, `NextHopUnavailable`, `NextHopOpenFailed`, `NextHopWriteFailed`,
`DownstreamFailed`, `UpstreamFailed`, `TerminalFailed`, `TimedOut`, `Cancelled`, and
`InternalError`. Outcomes are returned to the handler caller or counted by `ServeAsync`; raw
exceptions do not cross the normal seam. Reset codes are typed where TS1 has a matching code:
`NotSupported` for unsupported flow kinds, `ProtocolError` for malformed/truncated envelopes,
`Policy` for authentication/route/authorization denials, `Refused` for unavailable next hops,
`Timeout` for header timeout, `Busy` for over-admission, and `Cancelled` for resets after flow
failure/cancellation. `RelayFlowOutcome.Detail` is diagnostic text and must not be treated as
trusted.

**Every hop that handles an authenticated flow can see the `RouteId`, `RequestId`, the remaining
hop list (including itself and downstream hops), the authenticated `IdentityId`/`MembershipId`,
the inbound TS1 flow id and flow metadata, and the plaintext payload. The first hop sees the full
original route; later hops see only the remaining suffix because earlier hops are stripped.
The request id correlates the flow across hops.** The envelope is not signed or encrypted by this
library and has no subject/role fields. There is hop-by-hop transport/authentication as supplied
by TS1 and the injected authenticator only: no end-to-end encryption, no anonymity, no hidden
route metadata, no traffic-analysis protection, and no confidentiality from relay hops. Host logs
and diagnostics outside this library (transport addresses, timings, counters) remain host-visible.

## Tests and current limits

The test project uses real in-process TS1 sessions over a test-only carrier seam that claims
`Tls13Authenticated` (it is not a production TLS implementation). It exercises a two-hop loopback
with bidirectional exact bytes, partial/backpressured writes, half-close propagation, FIFO order,
admission limits and `Busy`, real `ShareGrantLedger` quota authorization and denial, upstream and
downstream resets, server cancellation, header timeout/cancellation, malformed/truncated
envelopes, auth/authorizer denials, unknown/mismatched routes, missing next hops, unsupported flow
kinds, and revocation. Unit tests cover strict envelope negative cases and topology validation.

**Not done here:** host/CLI wiring, production transport/authenticator/connector/terminal
implementations, root solution registration (the owning root must add the two new projects), real
network performance or capacity measurements, deployment hardening, and acceptance/AD gate
evidence. `ReliableIpPackets` and `UnreliableMessages` are unsupported rather than emulated.
