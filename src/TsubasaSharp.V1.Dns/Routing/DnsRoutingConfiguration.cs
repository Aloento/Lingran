namespace TsubasaSharp.V1.Dns;

/// <summary>Routes a matching canonical name to one named pool. Rules are evaluated in order; first match wins.</summary>
public sealed record DnsPoolRouteRule(DnsDomainMatchKind Kind, string Pattern, string PoolId);

/// <summary>Blocks a matching canonical name with an explicit response code. Blocks are evaluated before routes.</summary>
public sealed record DnsBlockRule(DnsDomainMatchKind Kind, string Pattern, DnsRcode Rcode = DnsRcode.Refused);

/// <summary>An immutable copy of the DNS policy inputs. Build a candidate, validate it with the router, then swap atomically.</summary>
public sealed class DnsRoutingConfiguration
{
    public DnsRoutingConfiguration(IEnumerable<DnsPoolRouteRule>? routes = null, IEnumerable<DnsBlockRule>? blocks = null)
    {
        Routes = routes?.ToArray() ?? [];
        Blocks = blocks?.ToArray() ?? [];
        if (Routes.Any(static r => r is null) || Blocks.Any(static b => b is null))
        {
            throw new ArgumentException("Routing rules cannot contain null entries.");
        }
    }

    public IReadOnlyList<DnsPoolRouteRule> Routes { get; }

    public IReadOnlyList<DnsBlockRule> Blocks { get; }

    public static DnsRoutingConfiguration Empty { get; } = new();
}

/// <summary>Options for split-DNS pool selection and local namespace isolation.</summary>
public sealed class DnsRouterOptions
{
    public DnsRouterOptions(string defaultPoolId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(defaultPoolId);
        DefaultPoolId = defaultPoolId;
    }

    public string DefaultPoolId { get; }

    /// <summary>When false, AAAA is answered NODATA and ANY is refused without contacting any pool.</summary>
    public bool Ipv6Enabled { get; init; } = true;

    /// <summary>Private-looking names may use remote pools only when the caller explicitly opts in.</summary>
    public bool AllowPrivateDomainsThroughRemotePools { get; init; }

    /// <summary>RCODE returned when a private namespace name would otherwise be sent to a non-local pool.</summary>
    public DnsRcode PrivateDomainRcode { get; init; } = DnsRcode.Refused;

    /// <summary>Suffixes treated as local namespaces in addition to any single-label name.</summary>
    public IReadOnlyList<string> PrivateDomainSuffixes { get; init; } = ["localhost", "local", "localdomain", "internal", "lan", "home.arpa", "home"];

    /// <summary>Refuse RD=0 requests instead of acting as an authoritative or open resolver.</summary>
    public bool RequireRecursionDesired { get; init; } = true;
}
