using System.Collections.Immutable;
using System.Net;
using TsubasaSharp.V1.SplitTun.Addressing;
using TsubasaSharp.V1.SplitTun.Protection;

namespace TsubasaSharp.V1.SplitTun.Routing;

/// <summary>The user's capture intent before protections are applied.</summary>
public enum CaptureMode
{
    /// <summary>No mode or route list was supplied; the default is a dual-stack full tunnel.</summary>
    Default,
    /// <summary>An explicit dual-stack full tunnel (IPv4 and IPv6 default routes).</summary>
    FullTunnel,
    /// <summary>An explicit include list. An empty explicit list captures nothing.</summary>
    SplitTunnel,
}

public enum CaptureRouteSource
{
    FullTunnelDefault,
    ExplicitInclude,
    RemotePrivateOptIn,
}

/// <summary>
/// Capture-layer configuration. IncludedRoutes is null when omitted and an empty list when explicitly empty;
/// those two states are not interchangeable in SplitTunnel mode.
/// </summary>
public sealed record CaptureConfiguration
{
    public CaptureMode Mode { get; init; } = CaptureMode.Default;

    /// <summary>Null means omitted. Any non-null value, including an empty list, is present configuration.</summary>
    public IReadOnlyList<IpPrefix>? IncludedRoutes { get; init; }

    /// <summary>No mode and no route list: the default full tunnel for both address families.</summary>
    public static CaptureConfiguration Default => new();

    /// <summary>An explicit full tunnel for both IPv4 and IPv6.</summary>
    public static CaptureConfiguration FullTunnel => new() { Mode = CaptureMode.FullTunnel };

    /// <summary>An explicit include list. An empty list captures nothing; null means the list was omitted.</summary>
    public static CaptureConfiguration Split(params IpPrefix[] includedRoutes)
    {
        return new CaptureConfiguration { Mode = CaptureMode.SplitTunnel, IncludedRoutes = includedRoutes };
    }

    /// <summary>An explicit split tunnel with an empty include list: captures nothing.</summary>
    public static CaptureConfiguration SplitEmpty => new() { Mode = CaptureMode.SplitTunnel, IncludedRoutes = [] };
}

/// <summary>A routing question. Domain is an optional explicit fact and never drives capture or protection.</summary>
public sealed record FlowQuery
{
    public required IPAddress Destination { get; init; }
    public IPAddress? Source { get; init; }
    public int? DestinationPort { get; init; }
    public TransportProtocol Protocol { get; init; } = TransportProtocol.Unknown;
    public string? Domain { get; init; }
}

/// <summary>A capture route with provenance. RouteRules retain their configured order for deterministic explanations.</summary>
public sealed record CaptureRouteRule
{
    public required string Id { get; init; }
    public required IpPrefix Prefix { get; init; }
    public required CaptureRouteSource Source { get; init; }
    public int Order { get; init; }
}

/// <summary>The top-level classification of a routing assessment.</summary>
public enum RouteDisposition
{
    /// <summary>The destination enters TUN. Only in this case may policy rules be evaluated.</summary>
    Captured,

    /// <summary>A protection rule (never-proxy or non-opted-in private default) keeps the destination out of TUN.</summary>
    ProtectionBypass,

    /// <summary>The destination is not included in the effective TUN capture routes.</summary>
    NotCapturedByScope,

    /// <summary>The destination is in a configured Fake-IP prefix but has no live mapping. This is an error.</summary>
    FakeIpMappingMissing,
}

public enum DomainOrigin
{
    None,
    ExplicitFact,
    FakeIpMapping,
}

/// <summary>Policy-layer actions. This project only carries the contract; it does not implement rule matching.</summary>
public enum PolicyAction
{
    Route,
    Direct,
    Block,
    Reject,
    Dns,
}

/// <summary>The policy engine's attribution for a captured flow. Returned only by IFlowPolicyMatcher.</summary>
public sealed record PolicyAttribution
{
    public required PolicyAction Action { get; init; }
    public string? RuleId { get; init; }
    public string? Policy { get; init; }
    public string? Reason { get; init; }
}

/// <summary>
/// The boundary to a policy engine. CapturePlan invokes this only after a flow is proven captured.
/// Domain and IP facts are supplied together; no DNS or network I/O occurs inside this planning core.
/// </summary>
public interface IFlowPolicyMatcher
{
    PolicyAttribution Match(CapturedFlowFacts flow);
}

/// <summary>Facts about a flow that is proven to be captured by TUN. This is the only policy input.</summary>
public sealed record CapturedFlowFacts
{
    /// <summary>Normalized packet destination. For Fake-IP this retains the virtual IPv4 address for IP facts.</summary>
    public required IPAddress Destination { get; init; }

    public IPAddress? Source { get; init; }
    public int? DestinationPort { get; init; }
    public TransportProtocol Protocol { get; init; }

    /// <summary>Restored Fake-IP domain, or an explicitly supplied fact. Never inferred from network I/O here.</summary>
    public string? Domain { get; init; }

    public DomainOrigin DomainOrigin { get; init; }
    public bool IsFakeIp { get; init; }

    /// <summary>The virtual address when IsFakeIp is true; null otherwise. It is not a real network destination.</summary>
    public IPAddress? FakeIpVirtualAddress { get; init; }

    public required CaptureRouteRule MatchedCaptureRule { get; init; }
    public IpPrefix? AppliedPrivateOptIn { get; init; }
}

public enum TraceStage
{
    Ingress,
    FakeIp,
    Protection,
    Capture,
    Policy,
}

/// <summary>A deterministic explanation step. Reference is a protection or capture rule id when relevant.</summary>
public sealed record TraceStep
{
    public required TraceStage Stage { get; init; }
    public required string Code { get; init; }
    public required string Message { get; init; }
    public string? Reference { get; init; }
    public bool? Matched { get; init; }
}

/// <summary>
/// Immutable explanation of one routing assessment. It never contains a synthetic Direct policy verdict for flows that
/// were outside TUN capture: those have Policy == null and a Disposition other than Captured.
/// </summary>
public sealed record RouteAssessment
{
    public required RouteDisposition Disposition { get; init; }
    public required IPAddress Destination { get; init; }
    public string? Domain { get; init; }
    public DomainOrigin DomainOrigin { get; init; }
    public bool IsFakeIp { get; init; }
    public IPAddress? FakeIpVirtualAddress { get; init; }

    /// <summary>The winning protection rule when Disposition is ProtectionBypass; otherwise null.</summary>
    public ProtectionRule? MatchedProtection { get; init; }

    /// <summary>The capture rule that includes a captured destination; otherwise null.</summary>
    public CaptureRouteRule? MatchedCaptureRule { get; init; }

    /// <summary>The most specific effective private opt-in prefix that allowed the capture, when relevant.</summary>
    public IpPrefix? AppliedPrivateOptIn { get; init; }

    /// <summary>Policy attribution for a captured flow when a matcher was supplied; null otherwise.</summary>
    public PolicyAttribution? Policy { get; init; }

    public required string Reason { get; init; }
    public required ImmutableArray<TraceStep> Trace { get; init; }

    public bool IsCaptured => Disposition == RouteDisposition.Captured;
    public bool IsError => Disposition == RouteDisposition.FakeIpMappingMissing;
    public bool IsPolicyEligible => IsCaptured;
}
