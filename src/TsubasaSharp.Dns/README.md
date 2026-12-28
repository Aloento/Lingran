# TsubasaSharp.Dns

A standalone, BCL-only DNS toolkit for the DNS vertical slice: DNS wire codec, encrypted upstream clients, per-pool split-DNS routing with caching, Fake-IP mapping, loopback DNS servers and evidence-based diagnostic interfaces.

The library is part of the repository solution and the core solution filter. It has no runtime package dependencies. Tests use only loopback sockets, in-memory test servers and generated test certificates.

## Layout

| Area | Main types | What is implemented |
| --- | --- | --- |
| Wire | `DnsWireCodec`, `DnsMessage`, `DnsName`, `DnsRecord`, `DnsQueryFactory` | DNS message encode/decode with transaction ID, flags, EDNS, multiple questions and generic record payloads. A, AAAA and CNAME get typed helpers; HTTPS, SVCB and other known types keep their wire payload transparently. Truncated packets and malformed compression pointers are rejected. |
| Bootstrap | `DnsBootstrapResolver` | Host bootstrap from a literal IP, user-configured trusted addresses, a previously successful encrypted connection, or a caller-supplied authenticated system resolver. There is no implicit OS lookup. The first available source is authoritative; a failure in a configured source or cache does not fall through to another source. |
| Upstreams | `DohDnsUpstream`, `DotDnsUpstream`, `UdpDnsUpstream`, `TcpDnsUpstream`, `DnsUpstreamOptions` | DoH over HTTPS/HTTP 1.1 with POST (`application/dns-message`) and DoT over TLS with RFC 7858 length framing. `UdpDnsUpstream` and `TcpDnsUpstream` send one query to an explicitly configured literal unicast address; they never retry or act as an automatic fallback for an encrypted transport. TLS uses the endpoint hostname for both SNI and certificate hostname validation. By default the operating system trust store decides trust; `TrustRoots` replaces it with explicit trust anchors. Responses are checked for ID, opcode, question, type/class and TC mismatch. |
| Pools and routing | `DnsPool`, `DnsRouter`, `DnsPoolOptions`, `DnsRouterOptions`, `DnsRoutingConfiguration` | Each pool owns its upstream, cache, timeout, concurrency budget, circuit breaker and health counters. A router chooses exactly one pool from the current immutable routing configuration before I/O; a failed query returns `SERVFAIL` and never tries another pool. Rules support exact names, suffixes, keywords and fully anchored non-backtracking regular expressions. Block rules take precedence and return a configured RCODE. A regular-expression match timeout is fail-closed: policy resolution returns `SERVFAIL` without treating the timeout as a non-match or trying another rule or pool. Local/private names require an explicitly selected local pool. |
| Cache | `DnsResponseCache`, `DnsResponseFilter`, `DnsResponseCacheOptions` | Per-pool positive and SOA-backed negative caching with TTL aging, capacity/byte limits and LRU eviction. Entries are keyed by normalized name, type, class, EDNS shape and CD; EDNS options and unfinished EDNS versions bypass the cache. Transaction IDs are never cache keys. Stored answers keep only an in-chain CNAME path, the requested record type/class and enclosing SOA authority data; unexpected answers and the additional section are removed. |
| Fake-IP | `FakeIpManager`, `IpPrefix`, `FakeIpDnsResolver` | Thread-safe, session-bound virtual address allocation with fixed TTLs, expiry, reverse lookup, collision probing, per-session and global caps. Defaults to `198.18.0.0/15`; IPv6 is disabled (`null` prefix) unless the caller configures a prefix. Leases live in memory only. The DNS resolver synthesizes A/AAAA and PTR only for explicitly configured fake-domain rules. |
| Servers | `DnsServer` | UDP is enabled by default on loopback; TCP is opt-in and uses two-byte length framing. UDP replies honour the client EDNS size with a 512-byte floor and the configured ceiling, and fall back to an empty `TC=1` response when needed. TCP requests are not truncated. Client admission defaults to loopback and request concurrency/timeouts are bounded. |
| Diagnostics | `DnsDiagnosticService`, `IDiagnosticProbe`, `DiagnosticObservation` | Aggregates caller-supplied observations into `Supported`, `NotSupported` or `Inconclusive` findings with sample counts, trusted-control requirements for DNS checks and conflict detection. It never changes policy and never invents a probe result. |

## Minimal example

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

The addresses and domain above are illustrative. In production, leave `DnsUpstreamOptions.TrustRoots` unset to use the operating system trust store. Setting it opts into a private trust set, for example for a self-signed test endpoint.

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

- When both UDP and TCP listeners are configured with port 0, an `AddressAlreadyInUse` or `AccessDenied` TCP bind failure makes `DnsServer.StartAsync` retry a fresh ephemeral UDP/TCP pair, up to 64 attempts. Windows can report `AccessDenied` for a port reserved in an excluded range; other bind failures are not retried.

## Security and correctness properties

- Encrypted transports do not fall back to plaintext DNS, another bootstrap source, another pool or a system proxy on failure. A failed query returns `SERVFAIL` (or surfaces a protocol/bootstrap/TLS exception from direct upstream use).
- Regular-expression matching has a bounded one-second timeout. `DnsDomainPattern.Matches` and `DnsRouter.TryGetBlockRcode` propagate `RegexMatchTimeoutException` instead of reporting a non-match. `DnsRouter.ResolveAsync` and `FakeIpDnsResolver.ResolveAsync` catch that timeout and return `SERVFAIL` before upstream I/O, packet allocation or Fake-IP lease allocation. Callers using the lower-level matcher APIs directly must treat the exception as denial.
- DoH requires an absolute HTTPS URI, accepts only HTTP status 200 and exactly one `application/dns-message` content type, rejects redirects, content/transfer codings other than identity/chunked, oversized headers or bodies, and enforces the configured timeout. DoT uses RFC 7858 framing and credentials checked against the configured hostname.
- The server is not an open resolver by configuration: recursion must be requested, `ANY` and unsupported opcodes are refused/not implemented, unanswered questions fail safely, and client admission is loopback-only unless `AllowedClients` is supplied. Binding to a wider listen address is an explicit caller action and is not blocked by the library.
- IPv6 policy is explicit. With `DnsRouterOptions.Ipv6Enabled = false`, AAAA queries return `NOERROR` with no answers after block rules have been evaluated, and A queries continue to work. A Fake-IP manager with a null IPv6 prefix refuses AAAA allocation and DNS synthesis. This is DNS policy only; it does not claim to disable IPv6 on an interface.
- Fake-IP forward rules only answer A/AAAA (or return NODATA for other record types) and never pass a fake-domain query to a real upstream. Block rules run before allocation. Reverse queries for virtual addresses are answered only for the owning session and a live lease; otherwise they return `NXDOMAIN`. An unmapped, expired, released or other-session address is reported as such by the mapping API and never treated as a real private address.
- Fake-IP prefix validation rejects loopback, RFC 1918, CGNAT, link-local, multicast, IPv4-mapped/NAT64 and IPv6 ULA/link-local/multicast ranges, as well as prefixes outside the supported widths. Validation is static: the library does not inspect OS routes or TUN adapters.
- TTLs are capped by options and never extended by cache hits. Expired leases and cache entries are removed lazily. Fake-IP leases are not persisted and a new manager starts empty, so leases from a previous process are not assumed to be valid.

## Deliberate limits of this slice

- DNS wire support is a transport codec, not a full resolver: it does not validate DNSSEC signatures, perform recursive resolution, handle DNAME synthesis, preserve DNSSEC side records during cache filtering, or normalize all unknown EDNS options. HTTPS/SVCB records are preserved transparently rather than interpreted as address hints.
- DoH implements RFC 8484 POST over HTTP/1.1 only. There is no GET, HTTP/2, compression, redirect support or DoH server. DoT opens one TLS connection per query. Revocation checking is disabled (`NoCheck`); there is no SPKI pin option. TLS version policy uses the platform defaults (`SslProtocols.None`).
- Bootstrap never discovers a system resolver implicitly. Passing the optional authenticated system-resolver delegate is an explicit caller decision; the library cannot prove that a delegate is authenticated.
- The cache is per pool and in-memory. It drops additional-section records and non-chain answers, so it is intentionally conservative and not a DNSSEC-validating cache. Stale serving is not implemented.
- Fake-IP is an address-mapping and DNS-answer facility. It does not create TUN devices, intercept sockets, classify inbound virtual addresses in an application, or enforce blocks in the OS/UI. Those consumers must use `FakeIpManager` lookup/classification APIs and fail closed for unknown virtual addresses. There is no built-in detection of conflicts with the host's routing table beyond the reserved ranges above.
- The diagnostics service has no built-in network probes. Callers must collect real observations (DNS queries, egress checks, route/TUN data, STUN/WebRTC checks) from their own controlled environment and mark trusted controls honestly. Missing required checks, insufficient samples and conflicting evidence yield `Inconclusive`; a report never changes policy.
- The UDP/TCP server does not implement DoT/DoH listeners, metrics export, dynamic reload, DNS-over-QUIC, zone transfer or authoritative zones. `StopAsync` closes listeners and cancels in-flight processing; it does not wait for already accepted TCP sessions that ignore cancellation. A stopped server instance cannot be restarted.
- There is no OS resolver integration, hosts file management, traffic proxy, TUN stack or policy engine in this project. The leak/pollution types are aggregation interfaces and do not claim that a real network was tested.

## Testing

```sh
dotnet test tests/TsubasaSharp.Dns.Tests/TsubasaSharp.Dns.Tests.csproj
```

The repository build settings target `net11.0`, C# 15, nullable analysis and warnings-as-errors. The test project references xUnit and the .NET test SDK from central package management; the library has no package references. Tests generate certificate authorities and leaf certificates in memory at runtime and start only loopback TLS/DNS servers. No private keys or certificates are checked in, and no public DNS service or external network is used.
