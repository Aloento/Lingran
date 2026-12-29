# TsubasaSharp.Relay

**TS1-neutral relay envelope, topology, identifiers, and authorization models.**

`TsubasaSharp.Relay` retains the provisional v1 relay application envelope, compiled route
topology, identifier types, and share-grant authorization policy. In v1 the TS1-bound in-process
forwarding runtime was removed: `RelayHopNode`, `RelayEndpoints`, the peer-authenticator seam, and
the loopback/TS1 test harness no longer exist. No carrier, host, CLI, or deployment wiring is
provided by this project; there is currently no runnable relay hop in the product.

> [!IMPORTANT]
> **Provisional scope.** The envelope is a fixed provisional v1 application format, not TS1
> protocol framing and not a public API stability promise or interoperability target. Relay is
> not a VPN, anonymity network, or general-purpose proxy.

## Retained components

| Area | Types |
| --- | --- |
| Identifiers | `RelayRouteId`, `RelayNodeId` |
| Envelope | `RelayEnvelope` (176-byte fixed header, version 1, `ReliableBytesType = 1`, max 6 hops) |
| Topology | `RelayTopology`, `RelayTopologyOptions`, `RelayRouteDefinition`, `RelayRoutePlan`, `RelayTopologyResolution` |
| Authorization | `RelayAuthenticatedPrincipal`, `RelayAuthorizationContext`, `RelayAuthorizationDecision`, `IRelayHopAuthorizer` |
| Share grants | `RelayShareGrantAuthorizer`, `RelayShareGrantBinding` |

## Envelope and topology

`RelayEnvelope.Create(routeId, requestId, route)` validates a non-empty route of at most six
unique non-empty node ids. `Encode` writes the strict 176-byte header; `TryDecode`/`Decode` reject
malformed versions, types, lengths, trailing or truncated input, and unusable routes. The envelope
identifies only the route, request, and ordered hops; payload bytes follow it unchanged.

`RelayTopology.Compile(localNodeId, definitions, options)` validates explicit `RelayRouteDefinition`
entries under `MaxRoutes` (1..65536, default 1024) and `MaxHopsPerRoute` (1..6, default 6). Only
definitions containing the local node yield local suffix plans; a one-hop suffix is terminal,
otherwise `NextHopId` is the following hop. `Resolve(routeId, suffix)` requires an exact compiled
match. No wildcard, default, or fallback route exists.

## Authorization

`IRelayHopAuthorizer.AuthorizeAsync(RelayAuthorizationContext)` sees the local node id, resolved
route plan, optional decoded envelope, and injected `RelayAuthenticatedPrincipal`. Callers build
the context from their own authenticated transport facts; this project no longer provides an
inbound TS1 peer-authenticator adapter.

`RelayShareGrantAuthorizer` adapts `ShareGrantLedger`: each `RelayShareGrantBinding` names a route,
grant, requested Share permissions, and a per-flow `RequestedBytes` reservation. On every call it
asks the supplied membership-state callback for freshly reduced state, checks the membership and
principal match, and submits a `ShareAccessRequest` to the ledger. Only `Allowed` permits; expiry,
revocation, replay, membership mismatch, wrong permissions, missing bindings/state, and quota
exhaustion deny. `ShareGrantLedger` is in-memory; use one per node and carry the same `RequestId`
through all hops without sharing a ledger across nodes.

## Current gaps

- No hop runtime forwards `ReliableBytes` flows or consumes `RelayEnvelope` headers end to end.
- No carrier, endpoint, peer-authentication adapter, or terminal handler is shipped here.
- `RelayEnvelope` has no carrier wiring after removal of TS1; it is retained schema/topology code.

## Verification

```bash
dotnet test tests/TsubasaSharp.Relay.Tests/TsubasaSharp.Relay.Tests.csproj -c Release
```

Tests cover topology compilation/resolution, envelope codecs, authorization models, and share-grant
decisions. Former hop-node, endpoint, and loopback transport tests were removed with that runtime.