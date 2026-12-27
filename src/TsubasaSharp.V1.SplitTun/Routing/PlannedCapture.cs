using System.Collections.Immutable;
using System.Net;
using TsubasaSharp.V1.SplitTun.Addressing;
using TsubasaSharp.V1.SplitTun.Protection;

namespace TsubasaSharp.V1.SplitTun.Routing;

/// <summary>
/// Immutable effective TUN capture routes after default expansion, private opt-ins and mandatory protection removals.
/// The capture layer only answers whether a packet is included and which route includes it. Domain policy is never
/// consulted here, and "not in TUN" is never reported as a policy direct verdict.
/// </summary>
public sealed class PlannedCapture
{
    private PlannedCapture(
        CaptureMode mode,
        ProtectionPolicy protections,
        ImmutableArray<CaptureRouteRule> routeRules,
        ImmutableArray<IpPrefix> configuredRoutes,
        ImmutableArray<IpPrefix> effectivePrivateOptInRoutes,
        ImmutableArray<IpPrefix> effectiveRoutes)
    {
        Mode = mode;
        Protections = protections;
        RouteRules = routeRules;
        ConfiguredRoutes = configuredRoutes;
        EffectivePrivateOptInRoutes = effectivePrivateOptInRoutes;
        EffectiveRoutes = effectiveRoutes;
    }

    public CaptureMode Mode { get; }
    public ProtectionPolicy Protections { get; }

    /// <summary>All capture rules with provenance: configured routes first, then explicit remote-private opt-ins.</summary>
    public ImmutableArray<CaptureRouteRule> RouteRules { get; }

    /// <summary>Coalesced canonical prefixes configured by the mode or include list, before opt-ins or protections.</summary>
    public ImmutableArray<IpPrefix> ConfiguredRoutes { get; }

    /// <summary>Effective remote-private opt-in prefixes that are actually captured (protected exclusions already removed).</summary>
    public ImmutableArray<IpPrefix> EffectivePrivateOptInRoutes { get; }

    /// <summary>Canonical effective capture prefixes. No protected prefix and no non-opted-in private prefix appears here.</summary>
    public ImmutableArray<IpPrefix> EffectiveRoutes { get; }

    public ImmutableArray<IpPrefix> NeverProxyPrefixes => Protections.NeverProxyPrefixes;

    /// <summary>True when the configured routes (ignoring opt-ins) include IPv4 default 0.0.0.0/0.</summary>
    public bool HasFullIpv4Route => ConfiguredRoutes.Any(prefix => prefix.IsIPv4 && prefix.PrefixLength == 0);

    /// <summary>True when the configured routes (ignoring opt-ins) include IPv6 default ::/0.</summary>
    public bool HasFullIpv6Route => ConfiguredRoutes.Any(prefix => prefix.IsIPv6 && prefix.PrefixLength == 0);

    /// <summary>
    /// True for IPv4 default without IPv6 default. This plans capture only; it does not enable IPv6 on any host.
    /// </summary>
    public bool IsHalfDefault => HasFullIpv4Route && !HasFullIpv6Route;

    /// <summary>True when both address-family default routes are present in the configured routes.</summary>
    public bool IsDualStackDefault => HasFullIpv4Route && HasFullIpv6Route;

    /// <summary>Builds the immutable capture plan without involving Fake-IP or an OS adapter.</summary>
    public static PlannedCapture Create(CaptureConfiguration configuration, ProtectionPolicy? protections = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        protections ??= ProtectionPolicy.Default;

        ImmutableArray<CaptureRouteRule>.Builder rules = ImmutableArray.CreateBuilder<CaptureRouteRule>();
        List<IpPrefix> rawConfigured = [];

        switch (configuration.Mode)
        {
            case CaptureMode.Default:
                if (configuration.IncludedRoutes is not null)
                {
                    throw new SplitTunConfigurationException(
                        "Default capture mode does not accept an include list. Use FullTunnel for an explicit full tunnel, " +
                        "SplitEmpty for an explicit empty split list, or Split for an explicit list.");
                }
                AddFullDefaultRules(rules, rawConfigured, "capture.default");
                break;

            case CaptureMode.FullTunnel:
                if (configuration.IncludedRoutes is { Count: > 0 })
                {
                    throw new SplitTunConfigurationException(
                        "Full-tunnel capture mode does not accept include routes. Use Split mode for an explicit include list.");
                }
                AddFullDefaultRules(rules, rawConfigured, "capture.full");
                break;

            case CaptureMode.SplitTunnel:
                if (configuration.IncludedRoutes is null)
                {
                    throw new SplitTunConfigurationException(
                        "Split-tunnel capture mode requires an explicit include list. Omitted routes are not an empty list; " +
                        "use CaptureConfiguration.SplitEmpty for an explicit empty split tunnel.");
                }
                for (int index = 0; index < configuration.IncludedRoutes.Count; index++)
                {
                    IpPrefix prefix = configuration.IncludedRoutes[index];
                    if (prefix.Network is null)
                    {
                        throw new SplitTunConfigurationException("A split-tunnel include route is not initialized.");
                    }
                    rawConfigured.Add(prefix);
                    rules.Add(new CaptureRouteRule
                    {
                        Id = $"capture.include.{index}",
                        Prefix = prefix,
                        Source = CaptureRouteSource.ExplicitInclude,
                        Order = index,
                    });
                }
                break;

            default:
                throw new SplitTunConfigurationException($"Unknown capture mode '{configuration.Mode}'.");
        }

        int order = rules.Count;
        foreach (IpPrefix optIn in protections.EffectivePrivateOptIns)
        {
            rules.Add(new CaptureRouteRule
            {
                Id = $"capture.private-opt-in.{order}",
                Prefix = optIn,
                Source = CaptureRouteSource.RemotePrivateOptIn,
                Order = order,
            });
            order++;
        }

        ImmutableArray<IpPrefix> configured = IpPrefixMath.Coalesce(rawConfigured);
        ImmutableArray<IpPrefix> effectiveOptIns = IpPrefixMath.Subtract(
            protections.EffectivePrivateOptIns,
            protections.NeverProxyPrefixes);

        // Effective = (configured routes ∪ effective opt-ins) − never-proxy − private defaults not opted in.
        ImmutableArray<IpPrefix> requestedCapture = IpPrefixMath.Coalesce(
            configured.Concat(protections.EffectivePrivateOptIns));
        ImmutableArray<IpPrefix> nonProtected = IpPrefixMath.Subtract(requestedCapture, protections.NeverProxyPrefixes);
        ImmutableArray<IpPrefix> stillBypassedPrivate = IpPrefixMath.Subtract(
            protections.PrivateDefaultPrefixes,
            protections.EffectivePrivateOptIns);
        ImmutableArray<IpPrefix> effective = IpPrefixMath.Subtract(nonProtected, stillBypassedPrivate);

        return new PlannedCapture(
            configuration.Mode,
            protections,
            rules.ToImmutable(),
            configured,
            effectiveOptIns,
            effective);
    }

    /// <summary>True when the normalized destination is covered by at least one effective capture prefix.</summary>
    public bool CapturesDestination(IPAddress destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        IPAddress normalized = IpAddressNormalizer.Normalize(destination);
        foreach (IpPrefix prefix in EffectiveRoutes)
        {
            if (prefix.Contains(normalized))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Returns the raw capture rule that includes the destination, or null when it is not captured. The most specific
    /// prefix wins; equal prefixes keep the earliest configured route order. Protection and opt-in exclusions are
    /// reflected in the effective route test before this rule is returned.
    /// </summary>
    public CaptureRouteRule? MatchCapturedRule(IPAddress destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        IPAddress normalized = IpAddressNormalizer.Normalize(destination);
        if (!CapturesDestination(normalized))
        {
            return null;
        }

        CaptureRouteRule? best = null;
        foreach (CaptureRouteRule rule in RouteRules)
        {
            if (!rule.Prefix.Contains(normalized))
            {
                continue;
            }
            if (best is null
                || rule.Prefix.PrefixLength > best.Prefix.PrefixLength
                || (rule.Prefix.PrefixLength == best.Prefix.PrefixLength && rule.Order < best.Order))
            {
                best = rule;
            }
        }
        if (best is null)
        {
            throw new InvalidOperationException(
                $"Destination {normalized} is covered by effective capture routes but no capture route rule covers it.");
        }
        return best;
    }

    private static void AddFullDefaultRules(
        ImmutableArray<CaptureRouteRule>.Builder rules,
        List<IpPrefix> rawConfigured,
        string idPrefix)
    {
        IpPrefix ipv4 = IpPrefix.IPv4All;
        IpPrefix ipv6 = IpPrefix.IPv6All;
        rawConfigured.Add(ipv4);
        rawConfigured.Add(ipv6);
        rules.Add(new CaptureRouteRule
        {
            Id = $"{idPrefix}.ipv4",
            Prefix = ipv4,
            Source = CaptureRouteSource.FullTunnelDefault,
            Order = rules.Count,
        });
        rules.Add(new CaptureRouteRule
        {
            Id = $"{idPrefix}.ipv6",
            Prefix = ipv6,
            Source = CaptureRouteSource.FullTunnelDefault,
            Order = rules.Count,
        });
    }
}
