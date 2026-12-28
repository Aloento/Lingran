# TsubasaSharp.Dns.Host

`TsubasaSharp.Dns.Host` composes the DNS engine behind a small, explicit lifecycle: validated client configuration, per-pool caches and circuit breakers, split-DNS routing, loopback UDP/TCP stub listeners, and optional session-bound Fake-IP.

It is a library slice, not an operating-system integration. Creating or starting a host never changes the OS resolver, routes, firewall rules, or TUN adapters. The only sockets a host opens on its own behalf are its configured stub listener and the upstream connections selected by an incoming query.

## Quick start

Parse the client document with `ConfigCodec.ParseClient`, then pass its validated `DnsConfig` to `DnsHost.Create` with explicit host options. `Create` performs no binding and opens no sockets. `StartAsync` binds the listeners and returns the actual endpoints, including the ephemeral port selected when `Port = 0`.

```csharp
using System.Net;
using TsubasaSharp.Config;
using TsubasaSharp.Dns;
using TsubasaSharp.Dns.Host;

string json = """
{
  "version": 1,
  "nodes": [{ "id": "node-a", "endpoint": "https://node.test.invalid:443/ts1" }],
  "pools": [{ "id": "client-pool", "members": ["node-a"] }],
  "policy": { "defaultPool": "client-pool" },
  "dns": {
    "mode": "custom",
    "defaultPool": "default",
    "pools": [
      { "id": "default", "upstreams": [
        { "type": "udp", "address": "192.0.2.53", "port": 53 }
      ] },
      { "id": "local", "upstreams": [
        { "type": "tcp", "address": "192.0.2.54", "port": 53 }
      ] }
    ],
    "fakeIp": { "enabled": false, "prefixes": [] }
  }
}
""";

ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(json);
if (!parsed.IsValid)
    throw new FormatException(string.Join("; ", parsed.Diagnostics));

DnsHostCreateResult created = DnsHost.Create(parsed.GetDocumentOrThrow().Dns, new DnsHostOptions
{
    Port = 0,
    EnableUdp = true,
    EnableTcp = true,
    AllowedClients = [IpPrefix.Parse("127.0.0.0/8")],
    Routing = new DnsHostRoutingOptions
    {
        Routes = [new DnsPoolRouteRule(DnsDomainMatchKind.DomainSuffix, "corp.test.invalid", "local")],
    },
    PoolOptions = new Dictionary<string, DnsHostPoolOptions>
    {
        ["local"] = new() { IsLocal = true, Timeout = TimeSpan.FromSeconds(2) },
    },
});
if (!created.Succeeded)
    throw new InvalidOperationException($"{created.Error!.Code}: {created.Error.Message}");

await using DnsHost host = created.Host!;
DnsHostStartResult started = await host.StartAsync();
if (!started.Succeeded)
    throw new InvalidOperationException(started.Error!.Code);

Console.WriteLine($"UDP {started.UdpEndPoint}; TCP {started.TcpEndPoint}");
// Send ordinary DNS queries to the returned endpoints. They are loopback by default.
// DisposeAsync stops the listeners, cancels in-flight work, drains, and clears state.
```

The addresses and names in the example are documentation-only values. It composes and binds locally as written, but its queries return `SERVFAIL` until the upstreams are replaced with endpoints the caller is authorized to use. `DnsHostCreateResult` and `DnsHostStartResult` carry stable error codes rather than exceptions for validation and bind failures.

## Public surface

| Member | Purpose |
| --- | --- |
| `DnsHost.Create(DnsConfig, DnsHostOptions?)` | Validates its inputs and builds the real `DnsRouter`, `DnsPool`s, optional `FakeIpManager`/`FakeIpDnsResolver`, and `DnsServer`. Routing rules, pool settings, and trust roots are copied at creation. Never binds. |
| `StartAsync(CancellationToken)` | Binds UDP and/or TCP once and returns actual endpoints or `DnsHostError`. A pre-start cancellation throws `OperationCanceledException` and leaves the host faulted and disposable. |
| `UdpEndPoint`, `TcpEndPoint` | The bound endpoints only while `Running`; `null` otherwise. |
| `GetStatus()` | A fresh snapshot with state, pool counters/cache counts, routing counts, Fake-IP counts, and a typed `LastError`. |
| `FakeIpManager` | The host's live manager when Fake-IP is enabled, for lease inspection/administration. `null` otherwise. The host clears all leases on disposal. |
| `ResolveInProcessAsync(DnsMessage, CancellationToken)` | Runs one caller-supplied query through the same router, pools, caches and isolation boundaries without binding a listener. Requires `Created` or `Running` state and is rejected while Fake-IP is enabled. DNS-level failures are returned as response RCODEs. |
| `DisposeAsync()` | Idempotent shutdown: stop listeners, cancel/await in-flight resolution, clear pool caches and Fake-IP leases, and dispose trust-anchor snapshots. |

`DnsHostOptions` controls the stub bind address/port (`ListenAddress`, `Port`), `EnableUdp`/`EnableTcp`, client admission (`AllowedClients`), listener and upstream size limits, deadlines, trust anchors, bootstrap maps, pool tuning, router policy and Fake-IP policy. `TimeProvider` drives cache TTLs, circuit deadlines, bootstrap-cache expiry and Fake-IP lease expiry; tests inject a manual clock.

### Listener and lifecycle rules

- The bind address defaults to loopback, UDP is on by default, TCP is opt-in, and port 0 requests an ephemeral port. A non-loopback `ListenAddress` is rejected unless `AllowedClients` is explicitly supplied. `AllowedClients = null` admits loopback only; an empty list admits nobody.
- All input validation finishes before a socket is bound. Invalid options, routing references, bootstrap entries and unsupported configs return a typed `DnsHostError` with `Host == null`. Startup bind failures leave the host `Faulted`; it cannot be started again and should be disposed.
- `StartAsync` succeeds once. A second call while running returns `already_started` with the existing endpoints; any later start attempt returns `not_startable`. After disposal, `StartAsync` throws `ObjectDisposedException`.
- `DisposeAsync` can be called repeatedly and on a never-started host. It closes listeners, cancels and drains tracked queries before clearing caches/leases. Disposing does not revert anything outside the host, because the host never changed external state.
- `GetStatus()` is safe to serialize with `System.Text.Json`: `DnsHostStatus` and the start result annotate their endpoints with `DnsHostEndPointJsonConverter`. The snapshot never contains the session id, upstream addresses/host names/URLs, bootstrap addresses, TLS trust details or upstream failure messages.

### In-process resolution

`ResolveInProcessAsync` is for an in-process consumer that already has a domain and needs its addresses. It requires no listener, socket or call to `StartAsync`: a `Created` host can resolve directly, and a `Running` host uses the same pools and caches for both listener queries and in-process queries. The host applies its configured routing, block rules and IPv6 policy, keeps pool caches, circuits and concurrency budgets isolated, and never reroutes a failed query to another pool.

Pass a complete `DnsMessage` query and bound the wait with your cancellation token. The returned response can carry a DNS error such as `NXDOMAIN` or `SERVFAIL`, or be `null` when no response was produced; those are not exceptions and are not a successful lookup. The caller still owns response validation and address selection. The API is not a system resolver: there is no OS lookup, plaintext fallback or implicit pool choice. A host with Fake-IP enabled rejects in-process resolution, a disposed host throws `ObjectDisposedException`, and states other than `Created` or `Running` throw `InvalidOperationException`.

## Upstreams and explicit bootstrap

Validated `dns.mode = custom` pools may contain `doh`, `dot`, `udp` and `tcp` upstreams. Plain UDP/TCP upstreams send one query to a literal unicast address and never upgrade to TLS or retry through another transport. DoH uses its absolute HTTPS URL; DoT uses the configured hostname, and both validate the certificate against that hostname. Both fail closed rather than falling back to plaintext DNS.

- An encrypted upstream whose host is a name requires an explicit bootstrap address: `DnsHostOptions.BootstrapAddresses` supplies host-level defaults and `DnsHostPoolOptions.BootstrapAddresses` replaces them for that pool. A missing entry fails `Create` with `bootstrap_required`; a literal IP host needs no map entry. No system resolver delegate is configured by this host, so there is no implicit OS lookup path.
- `TrustRoots = null` uses the platform trust store. Supplying a non-empty collection replaces trust anchors for this host (the collection is cloned at `Create`); an empty collection is `invalid_options`. TLS verification and hostname/SNI checks are never disabled.
- Per-pool bootstrap caches are independent and report their successful encrypted addresses as `BootstrapCacheEntries`.
- `UpstreamStrategy.PrimaryOnly` (the default) uses only the first upstream in a pool. `RoundRobin` picks exactly one upstream per query by a deterministic rotation. A failed query returns `SERVFAIL` and is never retried against another upstream; other configured entries remain unused on that query. `ActiveUpstreamCount` reports how many entries can be selected by the strategy.

The system DNS mode is deliberately unsupported: `Create` returns `system_mode_unsupported`. There is no hidden OS lookup and no public system-resolver injection option in this slice.

## Routing, cache and failure boundaries

Every `DnsPool` owns its upstream selection, response cache, circuit breaker, concurrency budget, timeout and counters. A cache entry, circuit open, timeout or failed upstream affects only that pool. The router selects a pool before any upstream I/O; block rules run first, then the router applies IPv6 policy, split-DNS routing or the config's default pool, and Fake-IP handling where enabled.

- `DnsHostRoutingOptions.Routes` is ordered; the first matching rule selects the pool. No route match uses `DnsConfig.DefaultPool`. `Blocks` precede routes and IPv6/Fake-IP handling, with the configured block RCODE. A regular-expression match timeout is fail-closed: the query returns `SERVFAIL` before upstream I/O or Fake-IP allocation, and the timeout is never treated as a non-match or used to fall back to another rule or pool.
- `Ipv6Enabled = false` makes AAAA return `NOERROR` with an empty answer (NODATA) and `ANY` return `REFUSED` without contacting a pool. A blocked AAAA name still returns its block RCODE, because blocks run first. This is DNS policy only, not an interface change.
- Positive and SOA-backed negative cache entries age and expire against `TimeProvider`; a cache hit returns an aged TTL and does not extend it. Per-query upstream deadlines come from `DnsHostPoolOptions.Timeout`; listener query deadlines come from `DnsHostOptions.QueryTimeout`.
- `RequireRecursionDesired = true` is the default and refuses RD=0. Private-looking names are not sent to non-local pools unless `AllowPrivateDomainsThroughRemotePools` is explicitly enabled; the default refusal RCODE is `REFUSED`.
- Upstream TLS, protocol, HTTP-status, timeout and transport failures become a typed pool failure and a DNS `SERVFAIL` response. Health counters distinguish `LastFailureKind` and timeouts; `CircuitOpenUntil` and `RejectedCircuitOpen` make an open pool breaker explicit. The host never re-routes a failed query to another pool.

## Fake-IP scope

Fake-IP is enabled only when the validated config has `dns.fakeIp.enabled = true`, and then requires an explicit `DnsHostOptions.FakeIp` policy. The host does not infer domains, sessions or prefixes.

- Prefixes come from the validated config: exactly one IPv4 prefix and at most one IPv6 prefix; protected or overlapping ranges and unsupported prefix combinations produce typed validation errors before bind. A missing IPv6 prefix means AAAA for a Fake-IP domain is NODATA.
- `SessionId` is supplied explicitly by the host caller (non-blank, at most 256 characters) and binds all leases allocated by this host. It is never exposed by status. Reverse queries for virtual addresses of another session, expired leases or unmapped addresses return `NXDOMAIN` locally, never an upstream lookup.
- `Rules` are explicit `FakeIpDomainRule` entries and are required when Fake-IP is enabled. Matching rules synthesize A/AAAA or NODATA; non-matching domains continue through normal routing. There is no guessing, no wildcard fallback and no answering from real upstream data.
- `LeaseTtl`, `MaxLeases`, `MaxLeasesPerSession` and the allocation lookups are enforced by the existing `FakeIpManager`. Expired leases disappear from forward and reverse mapping. Repeating a live lookup returns the same leased address with the remaining TTL; allocation failure or exhaustion returns `SERVFAIL` and never asks an upstream pool.
- Blocks run before Fake-IP allocation. With `Ipv6Enabled = false` or no IPv6 prefix, AAAA for a Fake-IP name is NODATA after blocks, and no IPv6 lease is created. `ANY` for a Fake-IP rule is refused.
- `FakeIpManager.IsVirtualAddress`, `Lookup` and `TryGetForward` expose the explicit virtual-address classification and session-bound lookup API for callers. `DisposeAsync` clears every lease; after disposal old addresses classify as unmapped, so a consumer must fail closed.

Fake-IP leases are in-memory only. This host does not create a TUN device, route virtual addresses, intercept sockets or rewrite application traffic. A consumer of `FakeIpManager` must use its classification/lookup result and must not pass unknown virtual addresses to a physical network.

## Error codes

`DnsHostErrorCodes` defines `invalid_options`, `invalid_dns_config`, `system_mode_unsupported`, `bootstrap_required`, `invalid_routing`, `fakeip_options_required`, `fakeip_options_not_allowed`, `invalid_fakeip_options`, `fakeip_rules_required`, `invalid_fakeip_rules`, `unsupported_fakeip_prefixes`, `bind_failed`, `already_started`, `not_startable`, `listener_faulted`, and `start_cancelled`. Error records carry a stable `Code` and a non-empty message; status does not mirror upstream exception text.

## Deliberate limits of this slice

- No OS resolver, hosts-file, firewall, route, TUN, service-installation or system-proxy integration. This is only a loopback-first explicit DNS host.
- No inbound DoH/DoT or DNS-over-QUIC listener, dynamic reload, persisted cache/leases, daemon packaging, metrics exporter or standalone CLI. The stub listeners are ordinary UDP/TCP DNS. The CLI composes this host in-process only for explicit custom DNS, without a DNS listener.
- No system DNS mode and no implicit OS lookup for bootstrap or upstreams. DoH/DoT hostnames need an explicit address map and certificate validation remains enabled.
- No upstream retry, automatic protocol upgrade, plaintext fallback, cross-pool fallback or failover load balancing. `RoundRobin` is per-query rotation without retries.
- In-process resolution is not available on a Fake-IP host: a virtual lease is never a real destination address. This module returns raw DNS messages; it does not apply policy to an address or open a transport.
- No DNSSEC validation, recursive resolution service, DNS zone hosting or authoritative data. See the core DNS module README for codec/cache limits.
- The tests use only loopback sockets, synthetic names and generated certificates. No real public DNS, node, network or production configuration is contacted. Passing this module's tests does not prove OS wiring or overall v1.0.0 acceptance.

## Build and test

```sh
dotnet build src/TsubasaSharp.Dns.Host/TsubasaSharp.Dns.Host.csproj -c Release
dotnet test tests/TsubasaSharp.Dns.Host.Tests/TsubasaSharp.Dns.Host.Tests.csproj -c Release
```

Projects target `net11.0`, C# 15, nullable analysis and warnings-as-errors. The library has no package dependencies; the test project uses xUnit and the .NET test SDK. Tests build `dns` sections as JSON, run them through the real `ConfigCodec.ParseClient`, start only loopback mock upstreams and stubs, and inject a manual `TimeProvider` for TTL, circuit and lease expiry.
