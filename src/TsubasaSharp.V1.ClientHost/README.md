# TsubasaSharp.V1.ClientHost

`TsubasaSharp.V1.ClientHost` is a library slice that combines a policy snapshot, explicit exits and TS1 sessions behind loopback SOCKS5 and HTTP CONNECT listeners. It never discovers carriers, resolves names, changes OS settings or opens a direct path on its own.

## Explicit domain targets on TCP CONNECT

TCP CONNECT domain targets are accepted only when the caller supplies a resolver in `ClientHostOptions.DomainResolver`. With the default `null` resolver, domain targets are denied exactly as before. UDP domain targets remain denied.

Supply a caller-owned `DnsHost` and opt in explicitly:

```csharp
using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.Dns.Host;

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
2. The resolver receives only the domain and a cancellation token bounded by `FlowEstablishTimeout`. `DnsHostDomainResolver` queries A and then AAAA through the supplied host's in-process resolver path. That path uses the host's configured router, pools, caches, block rules, IPv6 policy and per-pool isolation without listener sockets.
3. A resolver result is usable only when it has the `Resolved` status and at least one address. `Failed`, `TimedOut`, exceptions, null results and empty answers deny the flow. A DNS error response such as `NXDOMAIN` or `SERVFAIL`, an invalid, truncated or mismatched response, or an error from either address-family query fails the lookup. The client host does not retry another pool, transport or resolver, and never falls back to the operating-system resolver or a direct connection.
4. Each returned address in resolver order is evaluated again by policy with both the explicit domain fact and the real numeric destination-address fact. Only a `Route` decision for that address and its selected exit is attempted, using the existing numeric TS1 TCP exit request. Policy rules for loopback and private ranges apply to the real address; domain facts cannot bypass address rules. If an eligible address cannot establish its TS1 flow, the next eligible address from the same result may be tried within the bounded total timeout. The TS1 exit receives only the numeric address, never the domain name.

IPv6 answers use the same numeric address path as literal IPv6 targets when the DNS host policy and the configured exit permit them. `DnsHostDomainResolver` queries A first and AAAA after a usable A result; the DNS host's configured IPv6 policy decides whether the AAAA query returns records or NODATA. A failed A result ends the lookup, so an IPv6-only name needs a usable NODATA A response before its AAAA answer can be used. There is no separate IPv4-only fallback.

### Scope and limits

- This is a library-level contract. The CLI configures this resolver only for explicit custom DNS with pools and a default pool, using its restricted in-process DnsHost; configuration does not enable implicit DNS or OS-resolver fallback.
- Fake-IP is out of scope: the DNS host rejects in-process resolution when Fake-IP is enabled, and the adapter returns a failed lookup instead of using a virtual lease as a real destination.
- The adapter uses the validated `DnsConfig` and `DnsHostOptions` supplied by the caller. Encrypted and plaintext upstream types remain governed by their existing DNS-host configuration; this slice adds no plaintext fallback, trust-root bypass or implicit upstream selection.
- Custom `IClientHostDomainResolver` implementations must resolve only from their caller-supplied configuration, return every address they obtained for policy evaluation, and must not use the operating-system resolver or dial the destination. The host treats failures, cancellations and malformed results as denials.
- This module does not implement a DNS codec, cache, circuit breaker, DoH/DoT transport or policy engine of its own; it reuses the existing DNS, Policy and Session modules.

## TCP exit status-header and relay accounting

`ClientHost` counts only response bytes actually read from the exit when detecting upstream EOF in the TCP exit status-header path and relay. A valid status delivered after the peer FIN is therefore not treated as a truncated status, and relay EOF accounting excludes the encoded request bytes. A deterministic regression uses the test-only carrier delivery seam to deliver FLOW_FINISH before the status DATA packet; it exercises the ordering rather than reproducing an earlier intermittent failure naturally. See the [V1.Exit README](../TsubasaSharp.V1.Exit/README.md).
