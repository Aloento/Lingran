# Lingran.ClientHost

**Composes a policy snapshot, injected direct TCP exits (and optional UDP-capable test seams), and loopback entry listeners for the Lingran client data path.**

`Lingran.ClientHost` is the shared client library. It binds a compiled policy, one caller-supplied
`IClientHostDirectTcpExit` per configured node, loaded credentials, and a loopback SOCKS5 / HTTP
CONNECT entry into one foreground host. It never creates a carrier, discovers endpoints, resolves
names by itself, changes OS settings, or opens a direct egress path. The legacy TS1/HTTP-lane
runtime has been removed; the carrier seam is the direct TCP exit used by the current
StreamCoreV1/T1 and explicit HTTP/3 cover hosts. No current product carrier carries UDP exits.

## Overview

A caller supplies the validated plan, policy snapshot, exit bindings, resolved `ClientHostSecrets`,
and options. `ClientHost.Create` validates every node has exactly one binding and creates no socket.
`StartAsync` starts every injected direct exit, requires at least one to report `Connected`, then
binds the loopback entry; otherwise it faults closed without binding. Only a policy `Route` decision
to an eligible, connected exit is dispatched.

| Concern | Ownership |
| --- | --- |
| Policy | Caller-supplied `CompiledPolicySnapshot`; fresh runtime health is injected per decision |
| Carrier | Caller-supplied `IClientHostDirectTcpExit`, e.g. `QuicStreamExitSession` via `QuicStreamClientHostComposer`; a direct exit that also implements `IClientHostDirectUdpExit` and reports `IsUdpEnabled=true` carries UDP flows |
| Name resolution | Optional caller-supplied `IClientHostDomainResolver`; null denies all domain targets |
| Entry | Loopback SOCKS5 TCP CONNECT and HTTP CONNECT; SOCKS5 UDP ASSOCIATE is advertised only when at least one direct exit has `IsUdpEnabled=true` |
| Health | Read from each direct exit's live `State` at decision time; no network probes |

> [!NOTE]
> UDP is an opt-in capability of the selected direct exit, not a separate carrier. When the direct
> exit does not implement `IClientHostDirectUdpExit`, reports `IsUdpEnabled=false`, or did not
> negotiate RFC 9221 DATAGRAM, SOCKS5 UDP ASSOCIATE is refused or `DispatchUdpAsync` fails closed
> as `Unavailable`; there is no legacy UDP fallback. The old HTTP-lane and TS1 client runtimes no
> longer exist. Desktop and the CLI both compose this host through `QuicStreamClientHostComposer`.


## FastTCP bootstrap seam

`ClientHostOptions.FastTcpBootstrap` makes `StartAsync` fetch a short-lived token over the HTTPS cover front door
using `FakeTcpBootstrapHttpClient` (Bearer + TLS 1.3 by default), then call `ConfigureFastTcpAsync` on every direct
exit. Every exit must implement `IClientHostFastTcpCarrier`; otherwise startup fails closed with
`client_host.fasttcp_carrier_unsupported` before any token request or carrier start. The supplied
`ClientHostFastTcpBootstrapContext` carries the lease and public-profile `FakeTcpAppearanceClientOptions` with
`BootstrapToken` populated. This branch provides the API seam only: no product raw-packet FastTCP carrier or CLI
flag exists yet. See [FastTCP bootstrap wiring](../../docs/zh-CN/fasttcp-bootstrap-wiring.md).

## Capabilities

- **Explicit composition.** `ClientHost.Create(plan, policySnapshot, exits, secrets, options)`
  requires `ClientHostExit(nodeId, directTcpExit)` for every plan node and credentials covering
  every node. It adds no hidden egress or carrier discovery.
- **Loopback TCP entry.** SOCKS5 CONNECT and HTTP CONNECT relay bytes through the selected direct
  exit flow. Values and limits come from `ClientHostOptions` and `Entry`.
- **Optional UDP relay with fail-closed default.** `IClientHostDirectUdpExit` exposes
  `IsUdpEnabled` and `OpenUdpExitAsync(UdpExitRequest, CancellationToken)`. The entry enables
  SOCKS5 UDP ASSOCIATE only when a direct exit advertises UDP capability. `DispatchUdpAsync`
  validates the request, evaluates policy with `TransportProtocol.Udp` (never TCP facts), applies
  the same deny/direct/timeout/domain rules, and returns the selected direct exit's flow. Without a
  UDP-capable connected exit it fails closed as `EntryFlowFailure.Unavailable`; there is no
  reliable-stream or legacy fallback.
- **Explicit domain resolution.** Domain-name TCP and UDP targets work only with a caller-supplied
  `IClientHostDomainResolver`. Pre-resolution policy gates the resolver; each resolved address is
  re-evaluated before any exit flow with `FlowEstablishTimeout` covering resolution and connect.
- **Runtime-derived health.** `Status.Exits` and `CaptureExitHealth()` derive health and bounded
  observations from each direct exit `State`, without probes and without exposing credentials.
- **Fail-closed policy evaluation.** A selected exit that is not `Connected` fails that flow; it
  never reroutes after selection or falls back to direct.

## Explicit domain targets

```csharp
using Lingran.ClientHost;
using Lingran.Dns.Host;

// The caller creates, owns and disposes the DnsHost (Fake-IP must be disabled).
var options = new ClientHostOptions
{
    DomainResolver = new DnsHostDomainResolver(dnsHost),
};

ClientHost clientHost = ClientHost.Create(plan, policySnapshot, exits, secrets, options);
```

Evaluation order for domain targets (TCP CONNECT and SOCKS5 UDP ASSOCIATE):

1. **Name policy first.** Policy sees only the explicit domain; `Block`, `Reject`, `Direct`, `DNS`,
   fail-closed decisions, missing resolvers, and malformed names never reach the resolver or exit.
2. **Resolve through the supplied resolver.** Only `Resolved` with at least one address is usable.
   Failures, timeouts, exceptions, null, empty answers, and DNS error responses fail closed. No
   OS-resolver or other-pool fallback exists.
3. **Re-evaluate every address.** Each address is evaluated again with the domain and numeric facts.
   Loopback/private protections and IP rules apply to the real address. A failed eligible candidate
   may advance to the next within the same deadline; timeout or caller cancellation stops.
4. **Numeric exit request.** The chosen exit receives only `TcpExitRequest(address, port)` for TCP
   or `UdpExitRequest(address, port)` for UDP.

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
dotnet build src/Lingran.ClientHost/Lingran.ClientHost.csproj -c Release
dotnet test tests/Lingran.ClientHost.Tests/Lingran.ClientHost.Tests.csproj -c Release
```

Tests cover direct-exit lifecycle and startup refusal, SOCKS5/HTTP relay and half-close, IPv6 exit
requests, status mapping, health/selection policy, domain resolution gates and failure categories,
fail-closed UDP without capability, and UDP dispatch through a UDP-capable fake direct exit
(SOCKS5 UDP ASSOCIATE roundtrip, domain resolution, blocked policy, timeout/error mapping). They use
test-only in-process direct exits and do not establish production or remote-node qualification;
UDP relay coverage here does not mean a current product profile supports UDP exits. See
[Lingran.QuicStreams](../Lingran.QuicStreams/README.md) for the explicit HTTP/3 cover exit and
remaining composition helpers; current defaults and evidence are in the docs.

## Related documentation

- [Lingran.QuicStreams](../Lingran.QuicStreams/README.md) — explicit HTTP/3 cover exit, session helpers and composition seams.
- [Lingran.Entry](../Lingran.Entry/README.md) — loopback SOCKS5 and HTTP CONNECT server.
- [Lingran.Policy](../Lingran.Policy/README.md) — policy evaluation and selectors.
- [Lingran.Exit](../Lingran.Exit/README.md) — numeric exit protocols and connectors.
- [Lingran.Config](../Lingran.Config/README.md) — configuration contract.
- [Security model](../../docs/en/security.md) and [current status](../../docs/en/status.md).
