using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.Dns.Host;

/// <summary>How a host selects one upstream when a pool lists more than one.</summary>
public enum DnsHostUpstreamStrategy
{
    /// <summary>Use only the first configured upstream. Other configured upstreams are validated but never contacted.</summary>
    PrimaryOnly = 0,

    /// <summary>Select one upstream per query by rotating through the configured list. A failed query is never retried elsewhere.</summary>
    RoundRobin = 1,
}

/// <summary>Router, split-DNS, IPv6, and blocking options for an explicitly built DNS host.</summary>
public sealed class DnsHostRoutingOptions
{
    /// <summary>When false, AAAA answers NODATA and ANY is refused without contacting a pool. Blocks still run first.</summary>
    public bool Ipv6Enabled { get; init; } = true;

    /// <summary>Explicit opt-in for sending private-looking names to a non-local pool.</summary>
    public bool AllowPrivateDomainsThroughRemotePools { get; init; }

    /// <summary>RCODE used when a private-looking name is excluded from a non-local pool.</summary>
    public DnsRcode PrivateDomainRcode { get; init; } = DnsRcode.Refused;

    /// <summary>Additional private suffixes. Null keeps the router's default private-domain suffixes.</summary>
    public IReadOnlyList<string>? PrivateDomainSuffixes { get; init; }

    /// <summary>Require RD=1. With the default, RD=0 is refused instead of turning the host into an open resolver.</summary>
    public bool RequireRecursionDesired { get; init; } = true;

    /// <summary>Ordered split-DNS routes. First matching rule wins; no match uses the config default pool.</summary>
    public IReadOnlyList<DnsPoolRouteRule> Routes { get; init; } = [];

    /// <summary>Block rules. Blocks are evaluated before routes, IPv6 handling, and Fake-IP rules.</summary>
    public IReadOnlyList<DnsBlockRule> Blocks { get; init; } = [];
}

/// <summary>Per-pool engine tuning. The upstream list and protocol still come only from the validated config.</summary>
public sealed class DnsHostPoolOptions
{
    /// <summary>Deadline for one upstream attempt and the pool's per-query timeout.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Maximum in-flight requests admitted to this pool.</summary>
    public int MaxConcurrentQueries { get; init; } = 256;

    /// <summary>Consecutive upstream failures that open this pool's own circuit.</summary>
    public int FailureThreshold { get; init; } = 5;

    /// <summary>How long this pool's circuit stays open after reaching the threshold.</summary>
    public TimeSpan CircuitBreakDuration { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Cache settings for this pool's own cache.</summary>
    public DnsResponseCacheOptions CacheOptions { get; init; } = new();

    /// <summary>Marks the pool as local for router private-namespace rules.</summary>
    public bool IsLocal { get; init; }

    /// <summary>
    /// Optional per-pool bootstrap address overrides. Keys are DNS hostnames; matching keys replace the
    /// host-level bootstrap entry for this pool only. Address lists must be non-empty and contain unicast addresses.
    /// </summary>
    public IReadOnlyDictionary<string, IReadOnlyList<IPAddress>>? BootstrapAddresses { get; init; }
}

/// <summary>A session-bound Fake-IP policy for a host built from a config that enables Fake-IP.</summary>
public sealed class DnsHostFakeIpOptions
{
    /// <summary>Marks leases and PTR lookups as belonging to one caller session. Never included in host status.</summary>
    public string SessionId { get; init; } = "";

    /// <summary>Explicit forward mapping rules. At least one rule is required when Fake-IP is enabled.</summary>
    public IReadOnlyList<FakeIpDomainRule> Rules { get; init; } = [];

    /// <summary>Lease lifetime. Expiry is evaluated against the host's TimeProvider.</summary>
    public TimeSpan LeaseTtl { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Maximum leases this host's manager may hold.</summary>
    public int MaxLeases { get; init; } = 4096;

    /// <summary>Maximum leases for the bound session.</summary>
    public int MaxLeasesPerSession { get; init; } = 512;

    /// <summary>Maximum allocation attempts for one lookup.</summary>
    public int MaxAllocationAttempts { get; init; } = 4096;
}

/// <summary>
/// Explicit construction inputs for a DNS host. No value in this object causes an operating-system
/// DNS lookup, a system resolver change, route changes, TUN attachment, or listener binding before StartAsync.
/// </summary>
public sealed class DnsHostOptions
{
    /// <summary>Listener address. Loopback by default; a non-loopback address requires explicit AllowedClients.</summary>
    public IPAddress ListenAddress { get; init; } = IPAddress.Loopback;

    /// <summary>Listener port. Zero asks the OS for an ephemeral port.</summary>
    public int Port { get; init; }

    /// <summary>Enables the UDP DNS listener. UDP is enabled by default.</summary>
    public bool EnableUdp { get; init; } = true;

    /// <summary>Enables the TCP DNS listener (two-byte length framing). Off by default.</summary>
    public bool EnableTcp { get; init; }

    /// <summary>
    /// Explicit client admission prefixes. Null admits loopback clients only; an empty list admits nobody.
    /// A non-loopback listen address is rejected when this is null.
    /// </summary>
    public IReadOnlyList<IpPrefix>? AllowedClients { get; init; }

    /// <summary>Upper bound for UDP responses.</summary>
    public int MaxUdpResponseBytes { get; init; } = 4096;

    /// <summary>Maximum accepted TCP DNS request frame.</summary>
    public int MaxTcpRequestBytes { get; init; } = 65535;

    /// <summary>Maximum concurrent UDP queries admitted by the listener.</summary>
    public int MaxConcurrentUdpQueries { get; init; } = 256;

    /// <summary>Maximum concurrent TCP connections admitted by the listener.</summary>
    public int MaxConcurrentTcpConnections { get; init; } = 64;

    /// <summary>Deadline for one TCP request on the listener.</summary>
    public TimeSpan QueryTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Per-query upstream selection for pools with multiple configured upstreams.</summary>
    public DnsHostUpstreamStrategy UpstreamStrategy { get; init; } = DnsHostUpstreamStrategy.PrimaryOnly;

    /// <summary>Maximum DNS response size accepted from any upstream.</summary>
    public int MaxUpstreamResponseBytes { get; init; } = 65535;

    /// <summary>Maximum HTTP response header size accepted from a DoH upstream.</summary>
    public int MaxUpstreamHttpHeaderBytes { get; init; } = 16384;

    /// <summary>
    /// Explicit TLS trust anchors for DoH and DoT. Null uses the platform trust store. The collection is
    /// snapshotted by Create; an empty collection is invalid. The host never disables certificate validation.
    /// </summary>
    public X509Certificate2Collection? TrustRoots { get; init; }

    /// <summary>
    /// Explicit bootstrap addresses for encrypted upstream hostnames. These are host-level defaults; a
    /// pool option can override them. Literal IP hosts need no entry. Missing entries fail Create; there
    /// is no implicit OS resolver fallback.
    /// </summary>
    public IReadOnlyDictionary<string, IReadOnlyList<IPAddress>> BootstrapAddresses { get; init; } =
        new Dictionary<string, IReadOnlyList<IPAddress>>(StringComparer.Ordinal);

    /// <summary>Per-pool tuning keyed by exact config pool ID. Unknown IDs fail Create.</summary>
    public IReadOnlyDictionary<string, DnsHostPoolOptions> PoolOptions { get; init; } =
        new Dictionary<string, DnsHostPoolOptions>(StringComparer.Ordinal);

    /// <summary>Router and rule options.</summary>
    public DnsHostRoutingOptions Routing { get; init; } = new();

    /// <summary>Required when the config enables Fake-IP; must be null when Fake-IP is disabled.</summary>
    public DnsHostFakeIpOptions? FakeIp { get; init; }

    /// <summary>Time source for cache TTLs, circuit breakers, bootstrap cache, and Fake-IP leases.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
