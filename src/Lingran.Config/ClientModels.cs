using System.Collections.Immutable;

namespace Lingran.Config;

/// <summary>The high-level exit selector stored for a pool.</summary>
public enum ExitSelectorKind
{
    Auto,
    Smart,
    Manual,
    Failover,
    LoadBalance,
}

/// <summary>How client DNS is chosen.</summary>
public enum DnsMode
{
    System,
    Custom,
}

/// <summary>The transport of one explicit DNS upstream.</summary>
public enum DnsUpstreamKind
{
    Doh,
    Dot,
    Udp,
    Tcp,
}

/// <summary>Capture mode of the optional TUN adapter.</summary>
public enum TunMode
{
    Disabled,
    Split,
    Full,
}

/// <summary>Whether LAN sharing requires client authentication.</summary>
public enum LanShareAuthentication
{
    Required,
    None,
}

/// <summary>Loopback-only local proxy entry point.</summary>
public sealed record LocalProxyConfig
{
    public string Bind { get; init; } = ConfigDefaults.LocalProxyBind;

    public int Port { get; init; } = ConfigDefaults.LocalProxyPort;
}

/// <summary>
/// One candidate node. Only an HTTPS endpoint and optional credential handle
/// are stored; carrier, congestion-control and framing internals stay out of
/// this document. <see cref="Credential"/> is a reference, never a token.
/// </summary>
public sealed record NodeConfig
{
    public required string Id { get; init; }

    public string? Name { get; init; }

    public required string Endpoint { get; init; }

    public string? ServerName { get; init; }

    public SecretReference? Credential { get; init; }
}

/// <summary>An ordered list of node IDs plus a high-level selector.</summary>
public sealed record ExitPoolConfig
{
    public required string Id { get; init; }

    public ImmutableArray<string> Members { get; init; } = [];

    public ExitSelectorKind Selector { get; init; } = ExitSelectorKind.Auto;

    public string? ManualNodeId { get; init; }

    public bool Equals(ExitPoolConfig? other) =>
        other is not null
        && Id == other.Id
        && ConfigModelEquality.SequenceEqual(Members, other.Members)
        && Selector == other.Selector
        && ManualNodeId == other.ManualNodeId;

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Id);
        hash.Add(ConfigModelEquality.SequenceHash(Members));
        hash.Add(Selector);
        hash.Add(ManualNodeId);
        return hash.ToHashCode();
    }
}

/// <summary>
/// The default exit pool, declared rule-set IDs, and optional ordered client rules.
/// Rule-set data is owned by the rules module; this document only names IDs.
/// </summary>
public sealed record ClientPolicyConfig
{
    public required string DefaultPool { get; init; }

    public ImmutableArray<string> RuleSetIds { get; init; } = [];

    /// <summary>Schema version of <see cref="Rules"/>; required to be 1 when rules are present.</summary>
    public int? RulesVersion { get; init; }

    /// <summary>Rules evaluated in order before the terminal route to <see cref="DefaultPool"/>.</summary>
    public ImmutableArray<ClientPolicyRuleConfig> Rules { get; init; } = [];

    public bool Equals(ClientPolicyConfig? other) =>
        other is not null
        && DefaultPool == other.DefaultPool
        && ConfigModelEquality.SequenceEqual(RuleSetIds, other.RuleSetIds)
        && RulesVersion == other.RulesVersion
        && ConfigModelEquality.SequenceEqual(Rules, other.Rules);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(DefaultPool);
        hash.Add(ConfigModelEquality.SequenceHash(RuleSetIds));
        hash.Add(RulesVersion);
        hash.Add(ConfigModelEquality.SequenceHash(Rules));
        return hash.ToHashCode();
    }
}

/// <summary>The only actions a client policy rule can take.</summary>
public enum ClientPolicyRuleAction
{
    Block,
    Reject,
    Route,
}

/// <summary>Transport facts a client policy rule can match.</summary>
public enum ClientPolicyRuleTransport
{
    Tcp,
    Udp,
}

/// <summary>
/// Conditions of one client policy rule. Values inside a list are OR-ed; different
/// condition fields are AND-ed. At least one condition is required. A missing or
/// unknown fact never satisfies a condition; it makes that condition unknown and
/// the rule is skipped.
/// </summary>
public sealed record ClientPolicyRuleMatchConfig
{
    public ImmutableArray<string> DomainExact { get; init; }
    public ImmutableArray<string> DomainSuffix { get; init; }
    public ImmutableArray<string> DestinationCidr { get; init; }
    public ImmutableArray<int> DestinationPorts { get; init; }
    public ClientPolicyRuleTransport? Transport { get; init; }
    public string? RuleSet { get; init; }
    public string? RuleSetVersion { get; init; }

    public bool Equals(ClientPolicyRuleMatchConfig? other) =>
        other is not null
        && ConfigModelEquality.SequenceEqual(DomainExact, other.DomainExact)
        && ConfigModelEquality.SequenceEqual(DomainSuffix, other.DomainSuffix)
        && ConfigModelEquality.SequenceEqual(DestinationCidr, other.DestinationCidr)
        && ConfigModelEquality.SequenceEqual(DestinationPorts, other.DestinationPorts)
        && Transport == other.Transport
        && RuleSet == other.RuleSet
        && RuleSetVersion == other.RuleSetVersion;

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(ConfigModelEquality.SequenceHash(DomainExact));
        hash.Add(ConfigModelEquality.SequenceHash(DomainSuffix));
        hash.Add(ConfigModelEquality.SequenceHash(DestinationCidr));
        hash.Add(ConfigModelEquality.SequenceHash(DestinationPorts));
        hash.Add(Transport);
        hash.Add(RuleSet);
        hash.Add(RuleSetVersion);
        return hash.ToHashCode();
    }
}

/// <summary>One ordered client policy rule. A route rule must name an existing pool; block/reject must not.</summary>
public sealed record ClientPolicyRuleConfig
{
    public string Id { get; init; } = string.Empty;
    public ClientPolicyRuleMatchConfig Match { get; init; } = new();
    public ClientPolicyRuleAction Action { get; init; }
    public string? Pool { get; init; }
}

/// <summary>
/// Optional Fake-IP mode. When enabled at least one CIDR prefix must be given;
/// no prefix is a hard-coded default. Range conflict checking with interfaces
/// and physical routes belongs to the capturing runtime, not this parser.
/// </summary>
public sealed record FakeIpConfig
{
    public bool Enabled { get; init; }

    public ImmutableArray<string> Prefixes { get; init; } = [];

    public bool Equals(FakeIpConfig? other) =>
        other is not null
        && Enabled == other.Enabled
        && ConfigModelEquality.SequenceEqual(Prefixes, other.Prefixes);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Enabled);
        hash.Add(ConfigModelEquality.SequenceHash(Prefixes));
        return hash.ToHashCode();
    }
}

/// <summary>
/// One explicitly configured DNS upstream. Exactly the fields for its
/// <see cref="Type"/> are allowed: DoH uses <see cref="Url"/>; DoT uses
/// <see cref="Host"/> and an optional <see cref="Port"/> (default 853); UDP and
/// TCP use an IP literal <see cref="Address"/> and an optional port (default 53).
/// A missing port means the protocol default.
/// </summary>
public sealed record DnsUpstreamConfig
{
    public DnsUpstreamKind Type { get; init; }

    public string? Url { get; init; }

    public string? Host { get; init; }

    public string? Address { get; init; }

    public int? Port { get; init; }
}

/// <summary>A named list of DNS upstreams; the host keeps their isolation policy.</summary>
public sealed record DnsPoolConfig
{
    public required string Id { get; init; }

    public ImmutableArray<DnsUpstreamConfig> Upstreams { get; init; } = [];

    public bool Equals(DnsPoolConfig? other) =>
        other is not null
        && Id == other.Id
        && ConfigModelEquality.SequenceEqual(Upstreams, other.Upstreams);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Id);
        hash.Add(ConfigModelEquality.SequenceHash(Upstreams));
        return hash.ToHashCode();
    }
}

/// <summary>
/// DNS choice. System mode must not carry custom DNS settings. Custom mode needs
/// at least one pool and a default pool reference. No silent plaintext fallback
/// is represented by this schema; the host's DNS engine must fail closed.
/// </summary>
public sealed record DnsConfig
{
    public DnsMode Mode { get; init; } = DnsMode.System;

    public ImmutableArray<DnsPoolConfig> Pools { get; init; } = [];

    public string? DefaultPool { get; init; }

    public FakeIpConfig FakeIp { get; init; } = new();

    public bool Equals(DnsConfig? other) =>
        other is not null
        && Mode == other.Mode
        && ConfigModelEquality.SequenceEqual(Pools, other.Pools)
        && DefaultPool == other.DefaultPool
        && Equals(FakeIp, other.FakeIp);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Mode);
        hash.Add(ConfigModelEquality.SequenceHash(Pools));
        hash.Add(DefaultPool);
        hash.Add(FakeIp);
        return hash.ToHashCode();
    }
}

/// <summary>
/// Optional TUN capture. Disabled accepts no routes or IPv6 setting; split
/// requires at least one CIDR route; full accepts no custom routes. IPv6 routes
/// require <see cref="IncludeIpv6"/>, so IPv6 cannot be half-configured.
/// BypassLan (default true) keeps private LAN ranges (RFC1918, CGNAT and IPv6 ULA)
/// out of the capture even in full mode; setting it false is the explicit opt-in
/// for the previous remote-private capture behaviour. Never-proxy ranges
/// (loopback, link-local, multicast, broadcast, relay endpoints, local hosts)
/// remain excluded in either case. Mtu is 1280..1500 and defaults to 1400.
/// </summary>
public sealed record TunConfig
{
    public TunMode Mode { get; init; } = TunMode.Disabled;

    public bool IncludeIpv6 { get; init; }

    public ImmutableArray<string> Routes { get; init; } = [];

    public bool BypassLan { get; init; } = true;

    public int Mtu { get; init; } = ConfigDefaults.TunMtu;

    public bool Equals(TunConfig? other) =>
        other is not null
        && Mode == other.Mode
        && IncludeIpv6 == other.IncludeIpv6
        && BypassLan == other.BypassLan
        && Mtu == other.Mtu
        && ConfigModelEquality.SequenceEqual(Routes, other.Routes);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Mode);
        hash.Add(IncludeIpv6);
        hash.Add(BypassLan);
        hash.Add(Mtu);
        hash.Add(ConfigModelEquality.SequenceHash(Routes));
        return hash.ToHashCode();
    }
}

/// <summary>Whether the host should enable the operating system's proxy settings.</summary>
public sealed record SystemProxyConfig
{
    public bool Enabled { get; init; }
}

/// <summary>
/// Opt-in LAN sharing. Disabled by default and bound to loopback. Enabling a
/// non-loopback bind requires an explicit source allow-list; disabling
/// authentication for an enabled share requires an explicit risk acknowledgement.
/// The host must enforce these settings and must not route LAN stub traffic to Lingran.
/// </summary>
public sealed record LanShareConfig
{
    public bool Enabled { get; init; }

    public string Bind { get; init; } = ConfigDefaults.LanShareBind;

    public int Port { get; init; } = ConfigDefaults.LanSharePort;

    public LanShareAuthentication Authentication { get; init; } = LanShareAuthentication.Required;

    public bool AcknowledgeUnauthenticatedRisk { get; init; }

    public ImmutableArray<string> AllowedSources { get; init; } = [];

    public int MaxConnections { get; init; } = ConfigDefaults.LanShareMaxConnections;

    public long? MaxBytesPerSecond { get; init; }

    public bool Equals(LanShareConfig? other) =>
        other is not null
        && Enabled == other.Enabled
        && Bind == other.Bind
        && Port == other.Port
        && Authentication == other.Authentication
        && AcknowledgeUnauthenticatedRisk == other.AcknowledgeUnauthenticatedRisk
        && ConfigModelEquality.SequenceEqual(AllowedSources, other.AllowedSources)
        && MaxConnections == other.MaxConnections
        && MaxBytesPerSecond == other.MaxBytesPerSecond;

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Enabled);
        hash.Add(Bind);
        hash.Add(Port);
        hash.Add(Authentication);
        hash.Add(AcknowledgeUnauthenticatedRisk);
        hash.Add(ConfigModelEquality.SequenceHash(AllowedSources));
        hash.Add(MaxConnections);
        hash.Add(MaxBytesPerSecond);
        return hash.ToHashCode();
    }
}

/// <summary>
/// The client document (schema version 1). It contains no account, cloud sync,
/// telemetry, rule data, third-party protocol or raw engine tuning fields.
/// </summary>
public sealed record ClientConfig
{
    public int Version { get; init; } = ConfigDefaults.SchemaVersion;

    public LocalProxyConfig LocalProxy { get; init; } = new();

    public ImmutableArray<NodeConfig> Nodes { get; init; } = [];

    public ImmutableArray<ExitPoolConfig> Pools { get; init; } = [];

    public required ClientPolicyConfig Policy { get; init; }

    public DnsConfig Dns { get; init; } = new();

    public TunConfig Tun { get; init; } = new();

    public SystemProxyConfig SystemProxy { get; init; } = new();

    public LanShareConfig LanShare { get; init; } = new();

    /// <summary>Optional carrier selection and tuning. Omitted selects StreamCore with TLS-TCP fallback.</summary>
    public ClientQuicStreamConfig? QuicStream { get; init; }

    /// <summary>Log-safe representation; secret-bearing fields are masked.</summary>
    public override string ToString() => ConfigRedactedText.ForClient(this);

    public bool Equals(ClientConfig? other) =>
        other is not null
        && Version == other.Version
        && Equals(LocalProxy, other.LocalProxy)
        && ConfigModelEquality.SequenceEqual(Nodes, other.Nodes)
        && ConfigModelEquality.SequenceEqual(Pools, other.Pools)
        && Equals(Policy, other.Policy)
        && Equals(Dns, other.Dns)
        && Equals(Tun, other.Tun)
        && Equals(SystemProxy, other.SystemProxy)
        && Equals(LanShare, other.LanShare)
        && Equals(QuicStream, other.QuicStream);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Version);
        hash.Add(LocalProxy);
        hash.Add(ConfigModelEquality.SequenceHash(Nodes));
        hash.Add(ConfigModelEquality.SequenceHash(Pools));
        hash.Add(Policy);
        hash.Add(Dns);
        hash.Add(Tun);
        hash.Add(SystemProxy);
        hash.Add(LanShare);
        hash.Add(QuicStream);
        return hash.ToHashCode();
    }
}
