# TsubasaSharp.ClientHost

**Composes a policy snapshot, explicit exits, and loopback entry listeners for the TsubasaSharp client data path.**

`TsubasaSharp.ClientHost` is the shared client library. It binds a compiled policy, caller-supplied exit bindings, TS1 session runtimes or direct thin exits, and a loopback SOCKS5 / HTTP CONNECT entry into one foreground host. It never discovers carriers, resolves names by itself, changes OS settings, or opens a direct path.

## Overview

The host is deliberately explicit. A caller supplies the validated plan, policy snapshot, exit bindings, credentials, and optional runtime options. The library does not infer availability or fall back to another route. Exits may be legacy TS1 session runtimes or injected direct TCP exits such as the thin QUIC-STREAM/1 `QuicStreamExitSession`. Only a policy `Route` decision to an eligible, connected exit is dispatched.

| Concern | Ownership |
| --- | --- |
| Policy | A compiled `CompiledPolicySnapshot` supplied by the caller |
| Carriers | Explicit exits supplied by a composer such as `QuicStreamClientHostComposer` (thin QUIC-STREAM/1 direct TCP exits; the CLI's only path) or `HttpLaneClientHostComposer` (legacy HTTP/2 TS1 exits) |
| Name resolution | Optional caller-supplied `IClientHostDomainResolver` |
| Entry | Loopback SOCKS5 and HTTP CONNECT, including SOCKS5 UDP ASSOCIATE when the selected exit supports UDP (legacy TS1 exits, not thin direct exits) |
| Health | Read from live exit runtimes (TS1 session runtimes or direct exit `State`) at decision time |

> [!NOTE]
> This library composes either legacy TS1 exits (HTTP/2 via `HttpLaneClientHostComposer` or direct MsQuic carriers) or thin QUIC-STREAM/1 direct TCP exits via `QuicStreamClientHostComposer`. The CLI always uses the thin composer; Desktop remains on HTTP/2. HTTP/3 is not implemented. The thin profile carries TCP only and v0 disables DATAGRAM, so its direct exits reject UDP exit requests as `Unavailable`; UDP entry and domain-UDP details below apply only to exits that support UDP, such as legacy TS1 exits. No substitute transport is offered.

## Capabilities

- **Explicit composition.** `ClientHost.Create` accepts a validated plan, a policy snapshot, exits, secrets, and options; it adds no hidden egress or carrier discovery.
- **Loopback entry.** The host exposes the shared entry server for SOCKS5 TCP CONNECT, HTTP CONNECT, and SOCKS5 UDP ASSOCIATE. UDP ASSOCIATE requires an exit that supports UDP: thin QUIC-STREAM/1 direct exits do not carry UDP flows, so UDP requests on that path fail closed as `Unavailable`. Values and limits come from the supplied options and `Entry`.
- **Explicit domain resolution.** Domain-name TCP targets are supported only when a resolver is supplied through `ClientHostOptions.DomainResolver`. Domain-name UDP targets require both a resolver and an exit that carries UDP; thin direct exits report UDP as unavailable.
- **Runtime-derived health.** `Status.Exits` and `CaptureExitHealth()` derive health and bounded observations from live exit state (TS1 session runtimes or direct thin exit `State`) without network probing.
- **Fail-closed policy evaluation.** At each flow and resolved-address decision, fresh runtime health overrides caller-supplied health snapshots. A selected exit that is unavailable later fails that flow; it does not reroute in secret.

## Explicit domain targets

Domain targets on TCP CONNECT and, when the selected exit carries UDP, SOCKS5 UDP ASSOCIATE are accepted only when the caller supplies a resolver. With the default `null` resolver, domain targets are denied. Supply a caller-owned `DnsHost` and opt in explicitly:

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

`DnsHostDomainResolver` does not create, start, or dispose the DNS host. `ClientHost` does not create, discover, or dispose any resolver. The DNS host must remain alive and in `Created` or `Running` state while flows use it; a `Created` host is sufficient because `ResolveInProcessAsync` does not bind a listener.

### Evaluation order

1. **Name policy first.** The entry records the requested domain as an explicit fact. Policy is evaluated before DNS I/O, without a destination-address fact. Only a `Route` decision that selects a usable exit permits resolution. `Block`, `Reject`, `Direct`, `DNS`, fail-closed decisions, and missing or invalid targets never call the resolver or open an exit flow.
2. **Resolve through the supplied resolver.** The resolver receives only the domain and a cancellation token bounded by `FlowEstablishTimeout`. `DnsHostDomainResolver` queries A and then AAAA through the supplied host's in-process resolver path. That path uses the host's configured router, pools, caches, block rules, IPv6 policy, and per-pool isolation without listener sockets. The same deadline covers resolution and every subsequent candidate setup.
3. **Accept usable answers only.** A result is usable only with `Resolved` status and at least one address. `Failed`, `TimedOut`, exceptions, null results, and empty answers deny the flow. A DNS error response such as `NXDOMAIN` or `SERVFAIL`, an invalid, truncated, or mismatched response, or an error from either address-family query fails the lookup. The client host does not retry another pool, transport, or resolver and never falls back to the OS resolver or a direct connection.
4. **Re-evaluate every address.** Each returned address, in resolver order, is evaluated again by policy with both the explicit domain fact and the real numeric destination-address fact. Only a `Route` decision for that address and its selected exit is attempted, using the existing numeric TCP exit request for TCP CONNECT, or the numeric UDP exit request for SOCKS5 UDP ASSOCIATE on exits that support UDP. A thin QUIC-STREAM/1 direct exit carries TCP only: TCP CONNECT works over its TCP exit, while an approved domain UDP request fails as `Unavailable` because the direct exit does not carry UDP flows. Rules for loopback and private ranges apply to the real address; a domain fact cannot bypass address rules. If an eligible address cannot establish its exit flow, the next eligible address from the same result may be tried within the bounded total timeout. Timeout or caller cancellation ends the loop immediately. The exit receives only the numeric address, never the domain name.

For legacy TS1 exits that support UDP, UDP domain targets use the same pre-resolution gate, single configured resolution, shared `FlowEstablishTimeout`, and per-address re-evaluation. Once an address is approved, the host sends the existing numeric `UdpExitRequest` through `OpenUnreliableMessagesAsync`, the `UdpExitProtocol` OPEN/STATUS exchange, and `ClientHostUdpFlow`. Datagram boundaries and unreliable delivery are preserved; no retransmission, fragmentation, or other reliability layer is added. If no address is approved or all candidates fail, no flow remains and no success reply is produced. Thin direct exits do not implement this UDP path and fail closed as `Unavailable`.

UDP domain support is limited to SOCKS5 UDP ASSOCIATE with transport UDP on exits that support UDP (legacy TS1 exits; not thin direct exits). Entry keeps one flow per original association destination and preserves the original domain in the SOCKS5 UDP reply header. There is no TTL cache expiry, re-resolution on later datagrams, or connection migration. A terminal failure emits no success reply for that datagram, and the host does not guarantee an application retry.

IPv6 answers use the same numeric path as literal IPv6 targets when the DNS host policy and the configured exit permit them. `DnsHostDomainResolver` queries A first and AAAA after a usable A result; the DNS host's IPv6 policy decides whether the AAAA query returns records or `NODATA`. A failed A result ends the lookup, so an IPv6-only name needs a usable `NODATA` A response before its AAAA answer can be used. There is no separate IPv4-only fallback.

### Failure classification

- `Denied` — no injected resolver; the initial policy does not select a permitted exit; the policy exit does not map to the selected node; the answer set is empty; no answer passes final policy; or the selected exit reports `Denied` through its UDP STATUS.
- `InvalidTarget` — the explicit domain is not a valid non-root DNS name; a destination port or numeric endpoint is rejected; or the exit rejects the numeric UDP request as invalid (`InvalidRequest` STATUS).
- `Unavailable` — the resolver reports `Failed`, returns null, or throws; a DNS response is negative or invalid; or a permitted candidate's TS1 flow cannot be established or its exit reports another non-timeout failure.
- `Timeout` — the resolver reports `TimedOut`, the shared `FlowEstablishTimeout` expires during resolution or candidate setup, or an exit STATUS reports `Timeout`.

Thin QUIC-STREAM/1 direct exits carry TCP only: their UDP request fails as `Unavailable` before any UDP flow can run. The UDP STATUS classifications above apply to exits that implement UDP, such as legacy TS1 exits.

After resolution, a non-timeout candidate failure may advance to the next policy-approved address within the same deadline; if all candidates fail, the last candidate's typed failure is reported. Caller cancellation is rethrown as `OperationCanceledException`. The Entry SOCKS5 UDP path records a failed destination for the association without per-datagram SOCKS error replies; these categories describe the library dispatch result, not a new wire reply mapping.

### Scope and limits

- Domain resolution is a library contract. The CLI configures this resolver only for explicit custom DNS with pools and a default pool, using its restricted in-process `DnsHost`. Configuration does not enable implicit DNS or OS-resolver fallback. On the CLI the thin carrier is TCP-only, so resolved domain UDP is not available there even with custom DNS.
- Fake-IP is out of scope: the DNS host rejects in-process resolution when Fake-IP is enabled, and the adapter returns a failed lookup instead of using a virtual lease as a real destination.
- The adapter uses the validated `DnsConfig` and `DnsHostOptions` supplied by the caller. Encrypted and plaintext upstream types follow the existing DNS-host configuration; the adapter adds no plaintext fallback, trust-root bypass, or implicit upstream selection.
- Custom `IClientHostDomainResolver` implementations must resolve only from caller-supplied configuration, return every address for policy evaluation, and never use the OS resolver or dial the destination. The host treats failures, cancellations, and malformed results as denials.
- This module does not implement a DNS codec, cache, circuit breaker, DoH/DoT transport, or policy engine of its own; it reuses the DNS, Policy, and Session modules.

## Runtime-derived exit health

`ClientHostStatus.Exits` and `ClientHost.CaptureExitHealth()` expose `ClientHostExitStatus` and bounded `ExitObservation` values derived at read time from each TS1 session runtime's status and current session, or from a direct thin exit's `State`. `ClientHostExitStatus.State` reports the runtime or direct-exit state. No network probe is performed, and no credentials, endpoints, or transport secrets are included.

| Runtime state | Health |
| --- | --- |
| Direct exit `State` = `Connected` | `Healthy` |
| TS1 `Connected` with a non-null, open session | `Healthy` |
| Either kind in `Unavailable`, `Faulted`, `Closed` | `Unhealthy` |
| Either kind in `Idle`, `Connecting`, `Reconnecting` | `Unknown` |
| TS1 `Connected` with a missing or closed session | `Unknown` |

Health is never `Degraded` and does not probe destination, latency, or exit acceptance. Policy evaluation receives a fresh snapshot at each flow or resolved-address decision and overrides caller-supplied health, observation time, or maximum age with runtime-derived health and no fabricated latency. After selection, dispatch still requires the selected TS1 runtime to be `Connected` with an open session, or the selected direct exit to be `Connected`; a later loss fails that flow closed and never reroutes it or falls back to direct. Selection is repeated only for a later flow or resolved-address decision, preserving Manual confirmation and LoadBalance sticky state. A narrow pre-dispatch race fails cleanly without rerouting or retry. A selected-flow retry before payload or exit acceptance is not implemented.

## TCP exit status and relay accounting

`ClientHost` counts only response bytes actually read from the exit when detecting upstream EOF in the TCP exit status-header path and relay. A valid status delivered after the peer FIN is therefore not treated as a truncated status, and relay EOF accounting excludes encoded request bytes. A deterministic regression uses the test-only carrier delivery seam to deliver `FLOW_FINISH` before status `DATA`; it exercises the ordering rather than reproducing an intermittent failure naturally. See the [TsubasaSharp.Exit README](../TsubasaSharp.Exit/README.md).

## Verification and current status

Build and test:

```bash
dotnet build src/TsubasaSharp.ClientHost/TsubasaSharp.ClientHost.csproj -c Release
dotnet test tests/TsubasaSharp.ClientHost.Tests/TsubasaSharp.ClientHost.Tests.csproj -c Release
```

Tests cover the host lifecycle, entry and exit wiring, domain resolution gates and failure categories, per-address policy re-evaluation, runtime-derived health, and the status-header accounting regression. Legacy HTTP/2 carrier composition tests live in [TsubasaSharp.ClientHost.Http2](../TsubasaSharp.ClientHost.Http2/README.md); thin QUIC-STREAM/1 client composition and direct-exit tests live in [TsubasaSharp.QuicStreams](../TsubasaSharp.QuicStreams/README.md). Lower-layer tests still exercise UDP for legacy TS1 exits; CLI thin-path tests cover TCP-only behavior. These tests do not establish a production deployment or a real remote-node run.

## Related documentation

- [TsubasaSharp.QuicStreams](../TsubasaSharp.QuicStreams/README.md) — the thin QUIC-STREAM/1 client composer and direct TCP exits, the CLI's only carrier.
- [TsubasaSharp.ClientHost.Http2](../TsubasaSharp.ClientHost.Http2/README.md) — the legacy TLS 1.3 HTTP/2 carrier composer still used by Desktop.
- [TsubasaSharp.Entry](../TsubasaSharp.Entry/README.md) — loopback SOCKS5 and HTTP CONNECT server.
- [TsubasaSharp.Policy](../TsubasaSharp.Policy/README.md) — policy evaluation and selectors.
- [TsubasaSharp.Exit](../TsubasaSharp.Exit/README.md) — numeric TCP and UDP exit protocols.
- [TsubasaSharp.Config](../TsubasaSharp.Config/README.md) — configuration contract.
- [Security model](../../docs/en/security.md) and [current status](../../docs/en/status.md).
