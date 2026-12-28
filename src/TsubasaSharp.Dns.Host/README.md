# TsubasaSharp.Dns.Host

**An explicit, loopback-first DNS host: validated configuration, split routing, per-pool state and optional session-bound Fake-IP behind one small lifecycle.**

`TsubasaSharp.Dns.Host` composes the [`TsubasaSharp.Dns`](../TsubasaSharp.Dns/README.md) engine into a host object that validates configuration, creates pools and routing, binds optional UDP/TCP stub listeners and shuts them down. It is a library slice, not an operating-system integration.

> [!IMPORTANT]
> Creating or starting a host never changes the OS resolver, hosts file, routes, firewall rules, TUN adapters or system proxy. The only sockets a host opens on its own behalf are its configured stub listener and the upstream connections selected by an incoming query. There is no system DNS mode and no implicit OS lookup.

## At a glance

| | |
| --- | --- |
| Creation | `DnsHost.Create(DnsConfig, DnsHostOptions?)` validates and builds; never binds |
| Listeners | Loopback `UDP` (default) and opt-in `TCP`; a port of `0` picks ephemeral ports |
| Client admission | Loopback only unless `AllowedClients` is explicitly supplied |
| Upstreams | Validated custom pools with `doh`, `dot`, `udp` or `tcp` entries |
| Routing | Ordered split-DNS routes, block rules, IPv6 policy and a configured default pool |
| In-process use | `ResolveInProcessAsync` without a listener; rejected on a Fake-IP host |
| Fake-IP | Explicit opt-in with session-bound in-memory leases; no TUN or interception |
| Shutdown | `DisposeAsync`: stop listeners, cancel and drain in-flight work, clear state |

## Capabilities

- **Validated lifecycle.** Configuration, routing references, bootstrap entries and Fake-IP settings are checked before any socket is bound; failures become typed error codes.
- **Strict boundaries by default.** Loopback listen and client admission, explicit bootstrap maps for encrypted upstream host names, and no plaintext fallback or cross-pool retry.
- **Isolated pool state.** Each pool owns its upstream selection, response cache, circuit breaker, concurrency budget, timeout and counters.
- **Policy before I/O.** Block rules, IPv6 policy, split-DNS routing and Fake-IP handling are evaluated before any upstream query leaves the host.
- **Explicit in-process API.** Callers that already have a DNS message can use the same routing, caches and pools without starting a listener.
- **Typed status.** Status snapshots serialize with `System.Text.Json` and omit session ids, upstream URLs/hosts, bootstrap addresses and failure text.

## Usage

Parse the client document with `ConfigCodec.ParseClient`, then pass its validated `DnsConfig` to `DnsHost.Create` with explicit options. `Create` performs no binding and opens no sockets. `StartAsync` binds listeners and returns the actual endpoints, including ephemeral ports.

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
// Send ordinary DNS queries to the returned endpoints (loopback by default).
// DisposeAsync stops the listeners, cancels in-flight work, drains and clears state.
```

Addresses and names in the example are documentation-only values (`192.0.2.0/24`, `*.invalid`). The example composes and binds locally, but its queries return `SERVFAIL` until the upstreams point at endpoints the caller is authorized to use. `DnsHostCreateResult` and `DnsHostStartResult` carry stable error codes instead of throwing for validation and bind failures.

## Public surface

| Member | Purpose |
| --- | --- |
| `DnsHost.Create(DnsConfig, DnsHostOptions?)` | Validates inputs and builds the router, pools, optional Fake-IP manager/resolver and server. Routing rules, pool settings and trust roots are copied at creation. Never binds. |
| `StartAsync(CancellationToken)` | Binds UDP and/or TCP once and returns actual endpoints or `DnsHostError`. A pre-start cancellation throws `OperationCanceledException` and leaves the host faulted and disposable. |
| `UdpEndPoint`, `TcpEndPoint` | The bound endpoints only while `Running`; otherwise `null`. |
| `GetStatus()` | A fresh snapshot with state, pool counters and cache counts, routing counts, Fake-IP counts and a typed `LastError`. |
| `FakeIpManager` | The live manager when Fake-IP is enabled, for lease inspection and administration; otherwise `null`. The host clears all leases on disposal. |
| `ResolveInProcessAsync(DnsMessage, CancellationToken)` | Runs one query through the same router, pools, caches and isolation boundaries without a listener. Requires `Created` or `Running`; rejected while Fake-IP is enabled. DNS failures are returned as response RCODEs. |
| `DisposeAsync()` | Idempotent shutdown: stop listeners, cancel and await in-flight resolution, clear caches and leases, dispose trust-anchor snapshots. |

`DnsHostOptions` controls the stub bind address and port (`ListenAddress`, `Port`), `EnableUdp`/`EnableTcp`, client admission (`AllowedClients`), listener and upstream size limits, deadlines, trust anchors, bootstrap maps, pool tuning, router policy and Fake-IP policy. `TimeProvider` drives TTLs, circuit deadlines, bootstrap-cache expiry and Fake-IP lease expiry; tests inject a manual clock.

### Listener and lifecycle rules

- `ListenAddress` defaults to loopback. UDP is on by default; TCP is opt-in; `Port = 0` requests an ephemeral port. A non-loopback listen address is rejected unless `AllowedClients` is explicitly supplied. `AllowedClients = null` admits loopback only; an empty list admits nobody.
- All validation finishes before a socket is bound. Invalid options, routing references, bootstrap entries or unsupported configs return a typed `DnsHostError` with `Host == null`. Startup bind failure leaves the host `Faulted`; it cannot start again and should be disposed.
- `StartAsync` succeeds once. A second call while running returns `already_started` with the existing endpoints; any later start attempt returns `not_startable`. After disposal, `StartAsync` throws `ObjectDisposedException`.
- `DisposeAsync` can be called repeatedly and on a never-started host. It closes listeners, cancels and drains tracked queries, then clears caches and leases. Disposing does not revert anything outside the host because the host never changed external state.
- `GetStatus()` snapshots are safe to serialize with `System.Text.Json`: `DnsHostStatus` and start results annotate endpoints with `DnsHostEndPointJsonConverter`. Snapshots never include session ids, upstream addresses or host names, upstream URLs, bootstrap addresses, TLS trust details or upstream failure messages.

### In-process resolution

`ResolveInProcessAsync` serves an in-process consumer that already has a DNS message and needs a response. A `Created` host can resolve without a listener, socket or `StartAsync`; a `Running` host uses the same pools and caches for listener queries and in-process queries. The host applies its routing, block rules and IPv6 policy, isolates pool caches, circuits and concurrency budgets, and never reroutes a failed query to another pool.

A returned response may carry an error such as `NXDOMAIN` or `SERVFAIL`, or be `null` when no response was produced; those are not exceptions and not a successful lookup. The caller still owns response validation and address selection. This API is not a system resolver: there is no OS lookup, plaintext fallback or implicit pool choice. A Fake-IP-enabled host rejects in-process resolution; a disposed host throws `ObjectDisposedException`; states other than `Created` or `Running` throw `InvalidOperationException`.

## Upstreams and explicit bootstrap

Validated `dns.mode = custom` pools may contain `doh`, `dot`, `udp` and `tcp` entries. Plain UDP/TCP sends one query to a literal unicast address and never upgrades or retries through another transport. DoH uses its absolute HTTPS URL; DoT uses the configured host name, and both validate the certificate against that name. Both fail closed instead of falling back to plaintext DNS.

- An encrypted upstream whose host is a name needs an explicit bootstrap address. `DnsHostOptions.BootstrapAddresses` supplies host-level defaults and `DnsHostPoolOptions.BootstrapAddresses` replaces them for that pool. A missing entry fails `Create` with `bootstrap_required`; a literal IP host needs no entry. No system-resolver delegate is configured, so there is no implicit OS lookup path.
- `TrustRoots = null` uses the platform trust store. A non-empty collection replaces trust anchors for this host (cloned at `Create`); an empty collection is `invalid_options`. TLS verification, host name and SNI checks are never disabled.
- Per-pool bootstrap caches are independent and report successful encrypted addresses as `BootstrapCacheEntries`.
- `UpstreamStrategy.PrimaryOnly` (default) uses only the first upstream in a pool. `RoundRobin` selects exactly one upstream per query by deterministic rotation. A failed query returns `SERVFAIL` and is never retried against another upstream; other entries are unused for that query. `ActiveUpstreamCount` reports how many entries the strategy can select.
- The system DNS mode is deliberately unsupported: `Create` returns `system_mode_unsupported`. This slice has no hidden OS lookup or public system-resolver injection option.

## Routing, cache and failure boundaries

Every `DnsPool` owns its upstream selection, response cache, circuit breaker, concurrency budget, timeout and counters. A cache entry, open circuit, timeout or failed upstream affects only that pool. The router selects a pool before any upstream I/O; block rules first, then IPv6 policy, split-DNS routing or the config's default pool, then Fake-IP handling where enabled.

- `DnsHostRoutingOptions.Routes` is ordered; the first matching rule selects the pool. No match uses `DnsConfig.DefaultPool`. `Blocks` precede routes and IPv6/Fake-IP handling and return the configured block RCODE. A regular-expression match timeout is fail-closed: `SERVFAIL` before upstream I/O or Fake-IP allocation, never a non-match and never fallback to another rule or pool.
- `Ipv6Enabled = false` makes AAAA return `NOERROR` with an empty answer (NODATA) and `ANY` return `REFUSED` without contacting a pool. A blocked AAAA name still returns its block RCODE because blocks run first. This is DNS policy only, not an interface change.
- Positive and SOA-backed negative cache entries age and expire against `TimeProvider`; a hit returns an aged TTL and never extends it. Per-query upstream deadlines come from `DnsHostPoolOptions.Timeout`; listener query deadlines come from `DnsHostOptions.QueryTimeout`.
- `RequireRecursionDesired = true` is the default and refuses RD=0. Private-looking names are not sent to non-local pools unless `AllowPrivateDomainsThroughRemotePools` is explicitly enabled; the default refusal RCODE is `REFUSED`.
- Upstream TLS, protocol, HTTP-status, timeout and transport failures become a typed pool failure and a DNS `SERVFAIL` response. Health counters distinguish `LastFailureKind` and timeouts; `CircuitOpenUntil` and `RejectedCircuitOpen` expose an open pool breaker. A failed query is never re-routed to another pool.

## Fake-IP scope

Fake-IP is enabled only when the validated config has `dns.fakeIp.enabled = true`, and then requires an explicit `DnsHostOptions.FakeIp` policy. The host does not infer domains, sessions or prefixes.

- Prefixes come from validated config: exactly one IPv4 prefix and at most one IPv6 prefix. Protected or overlapping ranges and unsupported prefix combinations produce typed validation errors before bind. A missing IPv6 prefix means AAAA for a Fake-IP domain is NODATA.
- `SessionId` is supplied explicitly by the caller (non-blank, at most 256 characters) and binds every lease allocated by this host. It never appears in status. Reverse queries for another session's virtual address, expired leases or unmapped addresses return `NXDOMAIN` locally and never reach an upstream.
- `Rules` are explicit `FakeIpDomainRule` entries and are required when Fake-IP is enabled. Matching rules synthesize A/AAAA or NODATA; non-matching domains continue through normal routing. There is no guessing, wildcard fallback or answering from real upstream data.
- `LeaseTtl`, `MaxLeases`, `MaxLeasesPerSession` and allocation lookups are enforced by `FakeIpManager`. Expired leases disappear from forward and reverse mapping. A repeated live lookup returns the same leased address with the remaining TTL; allocation failure or exhaustion returns `SERVFAIL` and never asks an upstream pool.
- Blocks run before Fake-IP allocation. With `Ipv6Enabled = false` or no IPv6 prefix, AAAA for a Fake-IP name is NODATA after blocks and no IPv6 lease is created. `ANY` for a Fake-IP rule is refused.
- `FakeIpManager.IsVirtualAddress`, `Lookup` and `TryGetForward` expose virtual-address classification and session-bound lookup for callers. `DisposeAsync` clears every lease; afterwards old addresses classify as unmapped, so consumers must fail closed.

Fake-IP leases are in memory only. The host does not create a TUN device, route virtual addresses, intercept sockets or rewrite application traffic. Consumers must use `FakeIpManager` classification and lookup results and must never pass unknown virtual addresses to a physical network.

## Error codes

`DnsHostErrorCodes` defines stable codes and every error record carries a non-empty message. Status does not mirror upstream exception text.

| Area | Codes |
| --- | --- |
| Input and configuration | `invalid_options`, `invalid_dns_config`, `system_mode_unsupported`, `bootstrap_required`, `invalid_routing` |
| Fake-IP | `fakeip_options_required`, `fakeip_options_not_allowed`, `invalid_fakeip_options`, `fakeip_rules_required`, `invalid_fakeip_rules`, `unsupported_fakeip_prefixes` |
| Listener lifecycle | `bind_failed`, `already_started`, `not_startable`, `listener_faulted`, `start_cancelled` |

## Security and boundaries

- No OS resolver, hosts-file, firewall, route, TUN, service-installation or system-proxy integration. This is an explicit, loopback-first DNS host.
- No inbound DoH/DoT or DNS-over-QUIC listener, dynamic reload, persisted cache or leases, daemon packaging, metrics exporter or standalone CLI. The stub listeners are ordinary UDP/TCP DNS. The CLI uses this host in-process only for explicit custom DNS and starts no DNS listener.
- No system DNS mode and no implicit OS lookup for bootstrap or upstreams. Encrypted host names need an explicit address map and certificate validation remains enabled.
- No upstream retry, automatic protocol upgrade, plaintext fallback, cross-pool fallback or failover load balancing. `RoundRobin` is per-query rotation without retries.
- In-process resolution is unavailable on a Fake-IP host because a virtual lease is never a real destination address. This module returns raw DNS messages; it does not apply policy to an address or open a transport.
- No DNSSEC validation, recursive resolution service, DNS zone hosting or authoritative data. See the [core DNS limits](../TsubasaSharp.Dns/README.md#deliberate-limits).

## Verification and current status

```sh
dotnet build src/TsubasaSharp.Dns.Host/TsubasaSharp.Dns.Host.csproj -c Release
dotnet test tests/TsubasaSharp.Dns.Host.Tests/TsubasaSharp.Dns.Host.Tests.csproj -c Release
```

Projects target `net11.0`, C# 15, nullable analysis and warnings-as-errors. The library has no package dependencies; the test project uses xUnit and the .NET test SDK. Tests build `dns` sections as JSON, run them through the real `ConfigCodec.ParseClient`, start only loopback mock upstreams and stubs, and inject a manual `TimeProvider` for TTL, circuit and lease expiry. No real public DNS, node, network or production configuration is contacted.

These tests establish library composition and lifecycle behaviour. They do not prove OS wiring, system resolver integration or production readiness. The DNS host remains part of the pre-release v1.0.0 implementation effort, not a released product.

## Related documentation

- [TsubasaSharp.Dns](../TsubasaSharp.Dns/README.md) — codec, upstreams, routing, cache and Fake-IP core.
- [TsubasaSharp.Config](../TsubasaSharp.Config/README.md) — client configuration and validation.
- [TsubasaSharp.Diagnostics.Host](../TsubasaSharp.Diagnostics.Host/README.md) — config-derived encrypted-DNS and Fake-IP checks.
- [Architecture](../../docs/en/architecture.md), [security model](../../docs/en/security.md) and [status](../../docs/en/status.md).
