# TsubasaSharp.ClientHost

**Composes a policy snapshot, injected direct TCP exits, and loopback entry listeners for the TsubasaSharp client data path.**

`TsubasaSharp.ClientHost` is the shared client library. It binds a compiled policy, one caller-supplied
`IClientHostDirectTcpExit` per configured node, loaded credentials, and a loopback SOCKS5 / HTTP
CONNECT entry into one foreground host. It never creates a carrier, discovers endpoints, resolves
names by itself, changes OS settings, or opens a direct egress path. The legacy TS1/HTTP-lane
runtime has been removed; the only carrier seam is the direct TCP exit used by QUIC-STREAM/1.

## Overview

A caller supplies the validated plan, policy snapshot, exit bindings, resolved `ClientHostSecrets`,
and options. `ClientHost.Create` validates every node has exactly one binding and creates no socket.
`StartAsync` starts every injected direct exit, requires at least one to report `Connected`, then
binds the loopback entry; otherwise it faults closed without binding. Only a policy `Route` decision
to an eligible, connected exit is dispatched.

| Concern | Ownership |
| --- | --- |
| Policy | Caller-supplied `CompiledPolicySnapshot`; fresh runtime health is injected per decision |
| Carrier | Caller-supplied `IClientHostDirectTcpExit`, e.g. `QuicStreamExitSession` via `QuicStreamClientHostComposer` |
| Name resolution | Optional caller-supplied `IClientHostDomainResolver`; null denies all domain targets |
| Entry | Loopback SOCKS5 TCP CONNECT and HTTP CONNECT only; SOCKS5 UDP ASSOCIATE is refused |
| Health | Read from each direct exit's live `State` at decision time; no network probes |

> [!NOTE]
> The thin QUIC-STREAM/1 profile is TCP-only and disables datagrams. SOCKS5 UDP ASSOCIATE and
> `DispatchUdpAsync` fail closed as `Unavailable`; there is no legacy UDP fallback. The old
> HTTP-lane and TS1 client runtimes no longer exist. Desktop and the CLI both compose this host
> through `QuicStreamClientHostComposer`.

## Capabilities

- **Explicit composition.** `ClientHost.Create(plan, policySnapshot, exits, secrets, options)`
  requires `ClientHostExit(nodeId, directTcpExit)` for every plan node and credentials covering
  every node. It adds no hidden egress or carrier discovery.
- **Loopback TCP entry.** SOCKS5 CONNECT and HTTP CONNECT relay bytes through the selected direct
  exit flow. Values and limits come from `ClientHostOptions` and `Entry`.
- **Fail-closed UDP.** UDP ASSOCIATE is disabled on the entry; direct `DispatchUdpAsync` calls
  return `EntryFlowFailure.Unavailable`.
- **Explicit domain resolution.** Domain-name TCP targets work only with a caller-supplied
  `IClientHostDomainResolver`. Pre-resolution policy gates the resolver; each resolved address is
  re-evaluated before any exit flow with `FlowEstablishTimeout` covering resolution and connect.
- **Runtime-derived health.** `Status.Exits` and `CaptureExitHealth()` derive health and bounded
  observations from each direct exit `State`, without probes and without exposing credentials.
- **Fail-closed policy evaluation.** A selected exit that is not `Connected` fails that flow; it
  never reroutes after selection or falls back to direct.

## Explicit domain targets

```csharp
using TsubasaSharp.ClientHost;
using TsubasaSharp.Dns.Host;

// The caller creates, owns and disposes the DnsHost (Fake-IP must be disabled).
var options = new ClientHostOptions
{
    DomainResolver = new DnsHostDomainResolver(dnsHost),
};

ClientHost clientHost = ClientHost.Create(plan, policySnapshot, exits, secrets, options);
```

Evaluation order for TCP CONNECT by domain:

1. **Name policy first.** Policy sees only the explicit domain; `Block`, `Reject`, `Direct`, `DNS`,
   fail-closed decisions, missing resolvers, and malformed names never reach the resolver or exit.
2. **Resolve through the supplied resolver.** Only `Resolved` with at least one address is usable.
   Failures, timeouts, exceptions, null, empty answers, and DNS error responses fail closed. No
   OS-resolver or other-pool fallback exists.
3. **Re-evaluate every address.** Each address is evaluated again with the domain and numeric facts.
   Loopback/private protections and IP rules apply to the real address. A failed eligible candidate
   may advance to the next within the same deadline; timeout or caller cancellation stops.
4. **Numeric exit request.** The chosen exit receives only `TcpExitRequest(address, port)`.

Failure categories: `Denied` (no resolver, policy denied, empty/blocked answers), `InvalidTarget`
(malformed domain/endpoint or exit `InvalidRequest`), `Unavailable` (resolver failure, DNS error,
flow setup failure), `Timeout` (resolver timeout, shared deadline, exit `Timeout`).

DNS adapter limits: `DnsHostDomainResolver` queries A then AAAA through the caller's in-process
`DnsHost`; Fake-IP, implicit DNS, and OS fallback are rejected. The adapter does not own a DNS
codec, cache, or policy engine of its own.

## Runtime-derived exit health

`ClientHostStatus.Exits` reports each node's `ClientRuntimeState`, carrier kind, and health;
`CaptureExitHealth()` produces fresh `ExitObservation` values with no fabricated latency.

| Direct exit `State` | Health |
| --- | --- |
| `Connected` | `Healthy` |
| `Unavailable`, `Faulted`, `Closed` | `Unhealthy` |
| `Idle`, `Connecting`, `Reconnecting`, unknown | `Unknown` |

Health is never `Degraded`. Dispatch still requires the selected direct exit to be `Connected`; a
later loss fails that flow closed without rerouting. Selection repeats only for a later flow or
resolved-address decision, preserving Manual confirmation and LoadBalance sticky state.

## Verification and current status

```bash
dotnet build src/TsubasaSharp.ClientHost/TsubasaSharp.ClientHost.csproj -c Release
dotnet test tests/TsubasaSharp.ClientHost.Tests/TsubasaSharp.ClientHost.Tests.csproj -c Release
```

Tests cover direct-exit lifecycle and startup refusal, SOCKS5/HTTP relay and half-close, IPv6 exit
requests, status mapping, health/selection policy, domain resolution gates and failure categories,
and fail-closed UDP. They use a test-only in-process direct exit and do not establish production
or remote-node qualification. See [TsubasaSharp.QuicStreams](../TsubasaSharp.QuicStreams/README.md)
for the QUIC-STREAM/1 composer and native loopback tests.

## Related documentation

- [TsubasaSharp.QuicStreams](../TsubasaSharp.QuicStreams/README.md) — thin QUIC-STREAM/1 composer and direct TCP exits.
- [TsubasaSharp.Entry](../TsubasaSharp.Entry/README.md) — loopback SOCKS5 and HTTP CONNECT server.
- [TsubasaSharp.Policy](../TsubasaSharp.Policy/README.md) — policy evaluation and selectors.
- [TsubasaSharp.Exit](../TsubasaSharp.Exit/README.md) — numeric exit protocols and connectors.
- [TsubasaSharp.Config](../TsubasaSharp.Config/README.md) — configuration contract.
- [Security model](../../docs/en/security.md) and [current status](../../docs/en/status.md).