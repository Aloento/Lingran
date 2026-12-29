# TsubasaSharp.Dns

**A standalone, BCL-only DNS toolkit: wire codec, encrypted upstreams, split-DNS routing, caching, Fake-IP mapping and loopback DNS servers.**

`TsubasaSharp.Dns` is the reusable DNS engine beneath the explicit DNS host. It has no runtime package dependencies and is not tied to a desktop framework or operating-system resolver. Tests use loopback sockets, in-memory servers and generated certificates only.

> [!NOTE]
> This is a DNS library, not a system resolver. It does not change OS DNS settings, hosts files, routes, firewalls or TUN adapters, and it does not validate DNSSEC. Every upstream, bootstrap source, listen address and Fake-IP rule is explicit caller input.

## At a glance

| | |
| --- | --- |
| Wire format | DNS message encode/decode; A, AAAA and CNAME typed helpers; other records kept as wire payload |
| Upstreams | DoH (`POST`, HTTP/1.1), DoT (RFC 7858), plain UDP and TCP to configured unicast addresses |
| Routing | Immutable per-pool split-DNS rules with blocks, exact/suffix/keyword/regex matching |
| Caching | Per-pool positive and SOA-negative TTL aging, bounded capacity, conservative filtering |
| Fake-IP | Session-bound in-memory A/AAAA and PTR synthesis on a `198.18.0.0/15` default prefix |
| Listeners | Loopback UDP by default; opt-in TCP length framing; no DoH or DoT server |
| Platform | `net11.0`, C# 15, nullable analysis and warnings as errors |

## Capabilities

- **Strict wire handling.** `DnsWireCodec`, `DnsMessage`, `DnsName`, `DnsRecord` and `DnsQueryFactory` encode and decode transaction IDs, flags, EDNS, multiple questions and generic record payloads. Truncated packets and malformed compression pointers are rejected.
- **Explicit bootstrap and upstream choice.** `DnsBootstrapResolver` accepts a literal IP, trusted configured addresses, a previously successful encrypted connection, or a caller-supplied authenticated system resolver — never an implicit OS lookup. The first available source is authoritative; a failed configured source or cache does not fall through to another source.
- **No silent downgrade.** Encrypted transports do not fall back to plaintext DNS, another bootstrap source, another pool or a system proxy on failure.
- **Isolated pools.** Each pool owns its upstream, cache, timeout, concurrency budget, circuit breaker and health counters. A router selects exactly one pool before any I/O; a failed query returns `SERVFAIL` and never tries another pool.
- **Policy-driven answers.** Exact names, suffix rules, keyword rules, anchored non-backtracking regular expressions and block rules run before upstream I/O; local and private names require an explicitly selected local pool.
- **Bounded state.** Caches and Fake-IP leases have limits and explicit expiry. Fake-IP leases are in-memory, session-bound and never persisted.
- **Evidence, not assertions.** The diagnostic interfaces aggregate observations supplied by the caller and never invent network outcomes or change policy.

## Module map

| Area | Main types | Responsibility |
| --- | --- | --- |
| Wire | `DnsWireCodec`, `DnsMessage`, `DnsName`, `DnsRecord`, `DnsQueryFactory` | Message codec and typed/opaque record payloads |
| Bootstrap | `DnsBootstrapResolver` | Explicit host bootstrap from configured sources |
| Upstreams | `DohDnsUpstream`, `DotDnsUpstream`, `UdpDnsUpstream`, `TcpDnsUpstream`, `DnsUpstreamOptions` | One query to one configured upstream |
| Pools and routing | `DnsPool`, `DnsRouter`, `DnsPoolOptions`, `DnsRouterOptions`, `DnsRoutingConfiguration` | Per-pool state and single-pool route selection |
| Cache | `DnsResponseCache`, `DnsResponseFilter`, `DnsResponseCacheOptions` | TTL-aware positive and negative response caching |
| Fake-IP | `FakeIpManager`, `IpPrefix`, `FakeIpDnsResolver` | Virtual address allocation, lookup, reverse mapping and synthesis |
| Servers | `DnsServer` | Loopback-first UDP/TCP query listener |
| Diagnostics | `DnsDiagnosticService`, `IDiagnosticProbe`, `DiagnosticObservation` | Aggregation of caller evidence into `Supported`, `NotSupported` or `Inconclusive` findings |

### Upstream behavior

- **DoH** uses HTTPS over HTTP/1.1 `POST` with `application/dns-message`. It requires an absolute HTTPS URI, accepts only HTTP status 200 and exactly one `application/dns-message` content type, rejects redirects and content or transfer codings other than identity/chunked, bounds headers, bodies and time, and follows no redirect.
- **DoT** uses RFC 7858 length framing. TLS uses the endpoint host name for SNI and certificate host name validation. By default the platform trust store decides trust; `TrustRoots` replaces it with explicit anchors.
- **UDP and TCP** upstreams send one query to an explicitly configured literal unicast address. They never retry or act as an automatic fallback for an encrypted transport.
- Responses are checked for transaction ID, opcode, question, type/class and `TC` mismatch.

### Routing, blocks and cache

- A router selects exactly one pool from the current immutable routing configuration before I/O. A failed query returns `SERVFAIL` and never selects another pool.
- Block rules take precedence and return the configured RCODE. A regular-expression match timeout (one second) is fail-closed: the query returns `SERVFAIL` before upstream I/O or Fake-IP allocation, and is never treated as a non-match or used to try another rule or pool. `DnsDomainPattern.Matches` and `DnsRouter.TryGetBlockRcode` propagate `RegexMatchTimeoutException`; callers of those lower-level APIs must treat it as denial.
- With `DnsRouterOptions.Ipv6Enabled = false`, AAAA queries return `NOERROR` with no answers after block rules have run, while A queries continue. A null Fake-IP IPv6 prefix also refuses AAAA allocation and synthesis. This is DNS policy only — it does not disable IPv6 on an interface.
- Per-pool cache entries are keyed by normalized name, type, class, EDNS shape and CD; EDNS options and unfinished EDNS versions bypass the cache. Transaction IDs are never keys. Entries age from the original TTL and a hit never extends it; capacity and byte limits use LRU eviction.
- Stored answers keep only the in-chain CNAME path, the requested record type/class and enclosing SOA authority data; unexpected answers and the additional section are removed. Positive and negative TTLs age and expire. There is no stale serving.

### Fake-IP

`FakeIpManager` provides thread-safe, session-bound virtual address allocation with fixed TTLs, expiry, reverse lookup, collision probing, and per-session and global caps. The default IPv4 prefix is `198.18.0.0/15`; IPv6 is disabled (`null` prefix) unless configured. A lease belongs to one session and lives in memory only.

`FakeIpDnsResolver` synthesizes A/AAAA and PTR only for explicitly configured fake-domain rules. Forward rules answer only their supported record types (other types get NODATA) and never pass a fake-domain query to an upstream. Block rules run before allocation. Reverse queries are answered only for the owning session with a live lease; otherwise the answer is `NXDOMAIN`.

Prefix validation rejects loopback, RFC 1918, CGNAT, link-local, multicast, IPv4-mapped/NAT64 and IPv6 ULA/link-local/multicast ranges, and prefixes outside supported widths. Validation is static: the library does not inspect OS routes or TUN adapters.

### Loopback server

`DnsServer` enables UDP by default on loopback; TCP is opt-in and uses two-byte length framing. UDP replies honour the client's EDNS size with a 512-byte floor and the configured ceiling, and fall back to an empty `TC=1` response when needed. TCP replies are not truncated. Client admission defaults to loopback; wider binding is an explicit caller action and is not prevented. Concurrency and request timeouts are bounded. Recursion must be requested; `ANY` and unsupported opcodes are refused or not implemented, and unanswered questions fail safely.

When both UDP and TCP listeners are configured with port 0, `DnsServer.StartAsync` lets TCP choose the ephemeral port first and then binds UDP to it. If the UDP bind reports `AddressAlreadyInUse` or `AccessDenied`, it retries a fresh pair up to 256 attempts. Choosing TCP first avoids the common Windows case where UDP's independently chosen port is already owned by a TCP listener or sits in an excluded TCP range; the UDP check still rejects a port already in use for datagrams. Other bind failures are not retried, and a stopped server instance cannot be restarted.

## Usage

```csharp
using System.Net;
using TsubasaSharp.Dns;

var bootstrap = new DnsBootstrapResolver();
bootstrap.AddConfiguredAddress("doh.example", IPAddress.Parse("192.0.2.53"));
var upstream = new DohDnsUpstream(new Uri("https://doh.example/dns-query"), bootstrap);
var pool = new DnsPool("default", upstream, options: new DnsPoolOptions
{
    Timeout = TimeSpan.FromSeconds(5),
    CacheOptions = new DnsResponseCacheOptions(),
});
var router = new DnsRouter([pool], new DnsRouterOptions("default"));

DnsMessage query = DnsQueryFactory.CreateQuery(DnsName.Parse("www.example"), DnsRecordType.A);
DnsMessage? reply = await router.ResolveAsync(query);
```

Addresses and names in examples are illustrative documentation values. Leave `DnsUpstreamOptions.TrustRoots` unset for the operating-system trust store; setting it opts into a private trust set, for example for a self-signed test endpoint.

### Fake-IP example

```csharp
var manager = new FakeIpManager(new FakeIpOptions
{
    IPv4Prefix = IpPrefix.Parse("198.18.0.0/15"),
    IPv6Prefix = null, // explicitly disabled; configure a prefix to enable AAAA allocation
});
var resolver = new FakeIpDnsResolver(
    router, manager, sessionId: "session-1",
    rules: [new FakeIpDomainRule(DnsDomainMatchKind.DomainSuffix, "fake.example")]);

IPAddress address = manager.GetOrCreate("session-1", DnsName.Parse("api.fake.example"), DnsRecordType.A).Address;
```

## Security and boundaries

- **No implicit discovery.** Bootstrap never discovers a system resolver implicitly. Passing the optional authenticated system-resolver delegate is an explicit caller decision; the library cannot prove that a delegate is authenticated.
- **No fallback.** A failed encrypted query returns `SERVFAIL` from the router (or raises a protocol/bootstrap/TLS exception from direct upstream use). It never retries through plaintext DNS, another pool, another bootstrap source or a system proxy.
- **TLS validation.** Host name validation remains enabled. Revocation checking is disabled (`NoCheck`); there is no SPKI pin option. TLS uses platform defaults (`SslProtocols.None`).
- **Fake-IP is not interception.** It maps addresses and synthesizes DNS answers. It does not create TUN devices, intercept sockets, classify inbound addresses in an application, or enforce blocks in the OS/UI. Consumers must use `FakeIpManager` lookup/classification APIs and fail closed for unknown virtual addresses. Conflict detection is limited to reserved prefix validation; there is no inspection of host routing.
- **Diagnostics are caller evidence.** There are no built-in network probes. Callers collect real observations from their own controlled environment and mark trusted controls honestly. Missing checks, insufficient samples and conflicting evidence yield `Inconclusive`; a report never changes policy.

### Deliberate limits

- The wire layer is a transport codec, not a full resolver: no DNSSEC validation, recursive resolution, DNAME synthesis, DNSSEC side records in cache filtering, or normalization of every unknown EDNS option. HTTPS/SVCB records remain opaque wire payloads, not address hints.
- DoH is RFC 8484 POST over HTTP/1.1 only: no GET, HTTP/2, compression, redirect support or DoH server. DoT opens one TLS connection per query.
- The cache is per pool and in memory. It is conservative, not DNSSEC-validating, and does not serve stale entries.
- The UDP/TCP server does not provide DoT/DoH listeners, metrics export, dynamic reload, DNS-over-QUIC, zone transfer or authoritative zones. `StopAsync` closes listeners and cancels in-flight processing; it does not wait for already accepted TCP sessions that ignore cancellation. A stopped server cannot be restarted.
- There is no OS resolver integration, hosts-file management, traffic proxy, TUN stack or policy engine here. Leak and pollution types are evidence-aggregation interfaces; they do not test a real network.

## Verification and current status

```sh
dotnet test tests/TsubasaSharp.Dns.Tests/TsubasaSharp.Dns.Tests.csproj -c Release
```

Tests generate certificate authorities and leaf certificates in memory and start only loopback TLS and DNS servers. No private keys or certificates are checked in, and no public DNS service or external network is used. Coverage includes strict wire handling, upstream protocol behaviour, bootstrap and no-fallback rules, bounded pools and routing, cache TTL and filtering, Fake-IP allocation and conflicts, server admission/truncation and Windows ephemeral-port retry. These tests establish library behaviour only, not OS resolver integration.

## Related documentation

- [TsubasaSharp.Dns.Host](../TsubasaSharp.Dns.Host/README.md) — validated configuration, lifecycle and stub listeners built on this engine.
- [TsubasaSharp.Diagnostics](../TsubasaSharp.Diagnostics/README.md) — diagnostic definitions, evidence normalization and policy.
- [TsubasaSharp.Config](../TsubasaSharp.Config/README.md) — client configuration schema.
- [Architecture](../../docs/en/architecture.md) and [security model](../../docs/en/security.md).
