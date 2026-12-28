# TsubasaSharp.ClientHost

`TsubasaSharp.ClientHost` is a library slice that combines a policy snapshot, explicit exits and TS1 sessions behind loopback SOCKS5 and HTTP CONNECT listeners. It never discovers carriers, resolves names, changes OS settings or opens a direct path on its own.

## Explicit domain targets on TCP CONNECT and SOCKS5 UDP ASSOCIATE

TCP CONNECT and SOCKS5 UDP ASSOCIATE domain targets are accepted only when the caller supplies a resolver in `ClientHostOptions.DomainResolver`. With the default `null` resolver, domain targets are denied exactly as before.

Supply a caller-owned `DnsHost` and opt in explicitly:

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

`DnsHostDomainResolver` does not create, start or dispose the DNS host. `ClientHost` does not create, discover or dispose any resolver. The DNS host must remain alive and in `Created` or `Running` state while flows use it. A `Created` host is sufficient: `ResolveInProcessAsync` does not bind a listener.

### Evaluation order

1. The entry records the requested domain as an explicit fact. Policy is evaluated before any DNS I/O, without a destination-address fact. Only a `Route` decision that selects a usable TS1 exit permits resolution to proceed. `Block`, `Reject`, `Direct`, `DNS`, fail-closed decisions and missing or invalid targets never call the resolver or open a TS1 flow.
2. The resolver receives only the domain and a cancellation token bounded by `FlowEstablishTimeout`. `DnsHostDomainResolver` queries A and then AAAA through the supplied host's in-process resolver path. That path uses the host's configured router, pools, caches, block rules, IPv6 policy and per-pool isolation without listener sockets. The same deadline covers resolution and every subsequent candidate flow setup.
3. A resolver result is usable only when it has the `Resolved` status and at least one address. `Failed`, `TimedOut`, exceptions, null results and empty answers deny the flow. A DNS error response such as `NXDOMAIN` or `SERVFAIL`, an invalid, truncated or mismatched response, or an error from either address-family query fails the lookup. The client host does not retry another pool, transport or resolver, and never falls back to the operating-system resolver or a direct connection.
4. Each returned address in resolver order is evaluated again by policy with both the explicit domain fact and the real numeric destination-address fact. Only a `Route` decision for that address and its selected exit is attempted, using the existing numeric TS1 TCP exit request for TCP CONNECT or the numeric UDP exit request for SOCKS5 UDP ASSOCIATE. Policy rules for loopback and private ranges apply to the real address; domain facts cannot bypass address rules. If an eligible address cannot establish its TS1 flow, the next eligible address from the same result may be tried within the bounded total timeout. A timeout or caller cancellation ends the loop immediately. The TS1 exit receives only the numeric address, never the domain name.

UDP domain targets use the same pre-resolution policy gate, single explicitly configured resolution, shared `FlowEstablishTimeout`, and per-address re-evaluation described above. Once an address is approved, the host sends the existing numeric `UdpExitRequest` through `OpenUnreliableMessagesAsync`, the `UdpExitProtocol` OPEN/STATUS exchange and `ClientHostUdpFlow`. Datagram boundaries and unreliable delivery are preserved: this slice adds no retransmission, fragmentation or other reliability layer. If no address is approved or all attempted candidates fail, no live flow remains and no success reply is produced.

UDP domain support is limited to SOCKS5 UDP ASSOCIATE with transport UDP. Entry keeps one flow per original association destination and preserves the original domain in the SOCKS5 UDP reply header. This slice does not add TTL-based cache expiry, re-resolution on later datagrams, or connection migration. A terminal failure emits no success reply for that datagram, and the client host does not guarantee that an application retries.

IPv6 answers use the same numeric address path as literal IPv6 targets when the DNS host policy and the configured exit permit them. `DnsHostDomainResolver` queries A first and AAAA after a usable A result; the DNS host's configured IPv6 policy decides whether the AAAA query returns records or NODATA. A failed A result ends the lookup, so an IPv6-only name needs a usable NODATA A response before its AAAA answer can be used. There is no separate IPv4-only fallback.

### Failure classification

Domain UDP dispatch preserves the Entry failure categories:

- `Denied` - no injected resolver; the initial policy does not select a permitted exit; the policy exit does not map to the selected node; the resolved answer set is empty; no answer passes final policy; or the selected exit reports `Denied` through its UDP STATUS.
- `InvalidTarget` - the explicit domain is not a valid non-root DNS name; a destination port or numeric endpoint is rejected; or the exit rejects the numeric UDP request as invalid (`InvalidRequest` STATUS).
- `Unavailable` - the resolver reports `Failed`, returns null or throws; a DNS response is negative or invalid; or a permitted candidate's TS1 flow cannot be established or its exit reports another non-timeout failure.
- `Timeout` - the resolver reports `TimedOut`, the shared `FlowEstablishTimeout` expires during resolution or candidate setup, or an exit STATUS reports `Timeout`.

After resolution, a non-timeout candidate failure may advance to the next policy-approved address within the same deadline; if all candidates fail, the last candidate's typed failure is reported. Caller cancellation is rethrown as `OperationCanceledException`. The Entry SOCKS5 UDP path records a failed destination for the association without per-datagram SOCKS error replies; these categories describe the library dispatch result, not a new wire reply mapping.

### Scope and limits

- This is a library-level contract. The CLI configures this resolver only for explicit custom DNS with pools and a default pool, using its restricted in-process DnsHost; configuration does not enable implicit DNS or OS-resolver fallback. The CLI composes the same resolver path for both TCP CONNECT and SOCKS5 UDP ASSOCIATE only for explicit custom DNS.
- Fake-IP is out of scope: the DNS host rejects in-process resolution when Fake-IP is enabled, and the adapter returns a failed lookup instead of using a virtual lease as a real destination.
- The adapter uses the validated `DnsConfig` and `DnsHostOptions` supplied by the caller. Encrypted and plaintext upstream types remain governed by their existing DNS-host configuration; this slice adds no plaintext fallback, trust-root bypass or implicit upstream selection.
- Custom `IClientHostDomainResolver` implementations must resolve only from their caller-supplied configuration, return every address they obtained for policy evaluation, and must not use the operating-system resolver or dial the destination. The host treats failures, cancellations and malformed results as denials.
- This module does not implement a DNS codec, cache, circuit breaker, DoH/DoT transport or policy engine of its own; it reuses the existing DNS, Policy and Session modules.

## Runtime-derived exit health

`ClientHostStatus.Exits` and `ClientHost.CaptureExitHealth()` expose `ClientHostExitStatus` and
bounded `ExitObservation` values derived at read time from each TS1 session runtime's status and
its current session. This performs no network probe and includes no credentials, endpoints or
transport secrets. Only Connected with a non-null, open session is Healthy; Unavailable, Faulted
and Closed are Unhealthy; Idle, Connecting and Reconnecting are Unknown; a Connected runtime with a missing or closed session is also Unknown. Health is never Degraded and does not probe the destination, latency or exit acceptance. Policy evaluation receives
a fresh snapshot at each flow or resolved-address decision and overrides any caller-supplied
health snapshot, observation time or max age with runtime-derived health and no fabricated
latency. After selection, dispatch still requires the selected runtime to be Connected with an
open session; a later loss fails that flow closed and never silently reroutes it or falls back to
direct. Selection is repeated only for a later flow or resolved-address decision, preserving
Manual confirmation and LoadBalance sticky state. A narrow pre-dispatch race fails cleanly, without rerouting or retry. A selected-flow retry before payload/exit
acceptance is not implemented.

## TCP exit status-header and relay accounting

`ClientHost` counts only response bytes actually read from the exit when detecting upstream EOF in the TCP exit status-header path and relay. A valid status delivered after the peer FIN is therefore not treated as a truncated status, and relay EOF accounting excludes the encoded request bytes. A deterministic regression uses the test-only carrier delivery seam to deliver FLOW_FINISH before the status DATA packet; it exercises the ordering rather than reproducing an earlier intermittent failure naturally. See the [TsubasaSharp.Exit README](../TsubasaSharp.Exit/README.md).
