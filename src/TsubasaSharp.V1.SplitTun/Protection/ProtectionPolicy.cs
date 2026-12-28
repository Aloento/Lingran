using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using TsubasaSharp.V1.SplitTun.Addressing;

namespace TsubasaSharp.V1.SplitTun.Protection;

/// <summary>The reason a destination is outside the tunnel capture scope.</summary>
public enum ProtectionKind
{
    Loopback,
    Unspecified,
    LocalHost,
    LinkLocal,
    SubnetBroadcast,
    Broadcast,
    Multicast,
    LocalService,
    PrivateNetwork,
    RelayEndpoint,
    PlatformReserved,
}

/// <summary>A single non-editable protection rule. All kinds except PrivateNetwork are never-proxy.</summary>
public sealed record ProtectionRule
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required ProtectionKind Kind { get; init; }
    public required IpPrefix Prefix { get; init; }
    public required int Priority { get; init; }
    public required string Explanation { get; init; }

    /// <summary>Private destinations bypass by default but can be opted in explicitly.</summary>
    public bool IsPrivateOptInCandidate => Kind == ProtectionKind.PrivateNetwork;

    /// <summary>Protected destinations never enter TUN and cannot be opted in to proxy handling.</summary>
    public bool IsNeverProxy => !IsPrivateOptInCandidate;
}

/// <summary>An address assigned to a local interface. The address and, for IPv4 subnets, its broadcast are protected.</summary>
public sealed record LocalInterface
{
    public IPAddress Address { get; }
    public int PrefixLength { get; }

    public LocalInterface(IPAddress address, int prefixLength)
    {
        ArgumentNullException.ThrowIfNull(address);
        IPAddress normalized = IpAddressNormalizer.Normalize(address);
        if (normalized.AddressFamily != AddressFamily.InterNetwork && normalized.AddressFamily != AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException("Only IPv4 and IPv6 interface addresses are supported.", nameof(address));
        }
        if (IpAddressNormalizer.IsIPv4Mapped(address) && prefixLength >= 96)
        {
            prefixLength -= 96;
        }
        int max = normalized.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefixLength < 0 || prefixLength > max)
        {
            throw new ArgumentOutOfRangeException(nameof(prefixLength), prefixLength, "Interface prefix length is outside the address family range.");
        }
        Address = normalized;
        PrefixLength = prefixLength;
    }

    /// <summary>Returns the subnet broadcast for an IPv4 interface with at least two host bits, or null otherwise.</summary>
    public IPAddress? GetSubnetBroadcast()
    {
        if (Address.AddressFamily != AddressFamily.InterNetwork || PrefixLength > 30)
        {
            return null;
        }
        byte[] address = Address.GetAddressBytes();
        uint value = ((uint)address[0] << 24) | ((uint)address[1] << 16) | ((uint)address[2] << 8) | address[3];
        uint mask = PrefixLength == 0 ? 0u : 0xFFFFFFFFu << (32 - PrefixLength);
        uint broadcast = (value & mask) | ~mask;
        return new IPAddress([(byte)(broadcast >> 24), (byte)(broadcast >> 16), (byte)(broadcast >> 8), (byte)broadcast]);
    }
}

/// <summary>A piece of an explicit private opt-in that is still excluded because a never-proxy protection rule matches.</summary>
public sealed record PrivateOptInExclusion
{
    public required IpPrefix Requested { get; init; }
    public required IpPrefix Excluded { get; init; }
    public required string ProtectionRuleId { get; init; }
    public required string ProtectionRuleName { get; init; }
    public required ProtectionKind ProtectionKind { get; init; }
}

/// <summary>A side-effect-free preview of what explicit private opt-ins would change and what protections still exclude.</summary>
public sealed record PrivateOptInPreview
{
    public required ImmutableArray<IpPrefix> Requested { get; init; }
    public required ImmutableArray<IpPrefix> Effective { get; init; }
    public required ImmutableArray<IpPrefix> StillBypassed { get; init; }
    public required ImmutableArray<PrivateOptInExclusion> Exclusions { get; init; }
    public required BigInteger RequestedAddressCount { get; init; }
    public required BigInteger EffectiveAddressCount { get; init; }
    public required BigInteger StillBypassedAddressCount { get; init; }
}

/// <summary>
/// Immutable LAN and local protection base. It is independent of any user-editable rule set.
/// Matching order is longest prefix first, then higher Priority, then ordinal rule Id.
/// </summary>
public sealed class ProtectionPolicy
{
    private static readonly IpPrefix[] PrivateDefaults =
    [
        IpPrefix.Parse("10.0.0.0/8"),
        IpPrefix.Parse("172.16.0.0/12"),
        IpPrefix.Parse("192.168.0.0/16"),
        IpPrefix.Parse("100.64.0.0/10"),
        IpPrefix.Parse("fc00::/7"),
    ];

    private readonly ProtectionRule[] _rules;

    public ImmutableArray<ProtectionRule> Rules { get; }
    public ImmutableArray<IpPrefix> NeverProxyPrefixes { get; }
    public ImmutableArray<IpPrefix> PrivateDefaultPrefixes { get; }
    public ImmutableArray<IpPrefix> EffectivePrivateOptIns => PrivateOptInPreview.Effective;
    public PrivateOptInPreview PrivateOptInPreview { get; }
    public ImmutableArray<IPAddress> RelayEndpoints { get; }

    public static ProtectionPolicy Default { get; } = Create();

    private ProtectionPolicy(
        ImmutableArray<ProtectionRule> rules,
        ImmutableArray<IPAddress> relayEndpoints,
        PrivateOptInPreview preview)
    {
        _rules = [.. rules];
        Rules = rules;
        RelayEndpoints = relayEndpoints;
        PrivateOptInPreview = preview;
        PrivateDefaultPrefixes = [.. PrivateDefaults];
        NeverProxyPrefixes = [.. rules.Where(rule => rule.IsNeverProxy).Select(rule => rule.Prefix)];
        NeverProxyPrefixes = IpPrefixMath.Coalesce(NeverProxyPrefixes);
    }

    /// <summary>
    /// Builds a protection policy. Opt-ins accept only CIDR prefixes wholly inside RFC1918, CGNAT or IPv6 ULA space.
    /// Relay endpoints are always bypassed. Local interfaces protect the interface address and IPv4 subnet broadcast.
    /// Platform-reserved prefixes let an adapter add OS-reserved, self-management or other non-proxy ranges to the union of
    /// never-proxy protections; they are never opt-in candidates.
    /// </summary>
    public static ProtectionPolicy Create(
        IEnumerable<IpPrefix>? remotePrivateOptIns = null,
        IEnumerable<IPAddress>? relayEndpoints = null,
        IEnumerable<LocalInterface>? localInterfaces = null,
        IEnumerable<IpPrefix>? platformReservedPrefixes = null)
    {
        List<ProtectionRule> rules = [.. BaseRules()];
        HashSet<string> knownIds = new(rules.Select(rule => rule.Id), StringComparer.Ordinal);

        if (localInterfaces is not null)
        {
            foreach (LocalInterface localInterface in localInterfaces)
            {
                ArgumentNullException.ThrowIfNull(localInterface);
                if (localInterface.Address is null)
                {
                    throw new ArgumentException("A local interface address is null.", nameof(localInterfaces));
                }
                IPAddress address = localInterface.Address;
                int hostLength = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
                ProtectionRule hostRule = new()
                {
                    Id = "local.host." + IpAddressNormalizer.Key(address),
                    Name = "Local host " + FormatAddress(address),
                    Kind = ProtectionKind.LocalHost,
                    Prefix = IpPrefix.Create(address, hostLength),
                    Priority = 900,
                    Explanation = "The destination is an address assigned to this machine; local proxy and DNS loopback traffic must not be routed into TUN.",
                };
                if (knownIds.Add(hostRule.Id))
                {
                    rules.Add(hostRule);
                }

                IPAddress? broadcast = localInterface.GetSubnetBroadcast();
                if (broadcast is not null)
                {
                    string subnet = localInterface.GetNetworkPrefix().ToString();
                    ProtectionRule broadcastRule = new()
                    {
                        Id = "local.broadcast." + subnet,
                        Name = "Subnet broadcast " + broadcast,
                        Kind = ProtectionKind.SubnetBroadcast,
                        Prefix = IpPrefix.Create(broadcast, 32),
                        Priority = 700,
                        Explanation = "Subnet-directed broadcast stays on the local link and never enters TUN.",
                    };
                    if (knownIds.Add(broadcastRule.Id))
                    {
                        rules.Add(broadcastRule);
                    }
                }
            }
        }

        if (platformReservedPrefixes is not null)
        {
            List<IpPrefix> reserved = [];
            foreach (IpPrefix prefix in platformReservedPrefixes)
            {
                if (prefix.Network is null)
                {
                    throw new ArgumentException("A platform-reserved prefix is not initialized.", nameof(platformReservedPrefixes));
                }
                reserved.Add(prefix);
            }
            int reservedIndex = 0;
            foreach (IpPrefix prefix in IpPrefixMath.Coalesce(reserved))
            {
                rules.Add(new ProtectionRule
                {
                    Id = $"reserved.{reservedIndex++}",
                    Name = "Platform-reserved " + prefix,
                    Kind = ProtectionKind.PlatformReserved,
                    Prefix = prefix,
                    Priority = 1800,
                    Explanation = "This prefix is reserved by the current platform or an explicit local-management input. " +
                                  "It stays outside TUN and can never be opted in to proxy handling.",
                });
            }
        }

        List<IPAddress> relays = [];
        HashSet<string> relayKeys = new(StringComparer.Ordinal);
        if (relayEndpoints is not null)
        {
            foreach (IPAddress endpoint in relayEndpoints)
            {
                ArgumentNullException.ThrowIfNull(endpoint);
                IPAddress normalized = IpAddressNormalizer.Normalize(endpoint);
                if (normalized.AddressFamily != AddressFamily.InterNetwork && normalized.AddressFamily != AddressFamily.InterNetworkV6)
                {
                    throw new ArgumentException("Relay endpoints must be IPv4 or IPv6 addresses.", nameof(relayEndpoints));
                }
                if (!relayKeys.Add(IpAddressNormalizer.Key(normalized)))
                {
                    continue;
                }
                relays.Add(normalized);
                int hostLength = normalized.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
                rules.Add(new ProtectionRule
                {
                    Id = "relay.endpoint." + IpAddressNormalizer.Key(normalized),
                    Name = "Relay endpoint " + FormatAddress(normalized),
                    Kind = ProtectionKind.RelayEndpoint,
                    Prefix = IpPrefix.Create(normalized, hostLength),
                    Priority = 2000,
                    Explanation = "Packets to the tunnel relay endpoint must not be recaptured by TUN or matched by domain policy, otherwise the tunnel loops into itself.",
                });
            }
        }

        ImmutableArray<ProtectionRule> immutableRules = [.. rules];
        ImmutableArray<IpPrefix> neverProxy = IpPrefixMath.Coalesce(immutableRules.Where(rule => rule.IsNeverProxy).Select(rule => rule.Prefix));
        ImmutableArray<IpPrefix> requestedOptIns = NormalizeOptIns(remotePrivateOptIns);
        PrivateOptInPreview preview = BuildPreview(requestedOptIns, immutableRules, neverProxy);
        return new ProtectionPolicy(immutableRules, [.. relays], preview);
    }

    /// <summary>Returns the highest-precedence matching protection, or null when no protection matches.</summary>
    public ProtectionRule? Match(IPAddress destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        IPAddress normalized = IpAddressNormalizer.Normalize(destination);
        ProtectionRule? best = null;
        foreach (ProtectionRule rule in _rules)
        {
            if (!rule.Prefix.Contains(normalized))
            {
                continue;
            }
            if (best is null || IsBetter(rule, best))
            {
                best = rule;
            }
        }
        return best;
    }

    /// <summary>Returns the most specific effective private opt-in prefix for the destination, if any.</summary>
    public IpPrefix? FindEffectiveOptIn(IPAddress destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        IPAddress normalized = IpAddressNormalizer.Normalize(destination);
        IpPrefix? best = null;
        foreach (IpPrefix prefix in PrivateOptInPreview.Effective)
        {
            if (prefix.Contains(normalized) && (best is null || prefix.PrefixLength > best.Value.PrefixLength))
            {
                best = prefix;
            }
        }
        return best;
    }

    private static bool IsBetter(ProtectionRule candidate, ProtectionRule current)
    {
        if (candidate.Prefix.PrefixLength != current.Prefix.PrefixLength)
        {
            return candidate.Prefix.PrefixLength > current.Prefix.PrefixLength;
        }
        if (candidate.Priority != current.Priority)
        {
            return candidate.Priority > current.Priority;
        }
        return string.CompareOrdinal(candidate.Id, current.Id) < 0;
    }

    private static ImmutableArray<IpPrefix> NormalizeOptIns(IEnumerable<IpPrefix>? optIns)
    {
        if (optIns is null)
        {
            return [];
        }
        List<IpPrefix> requested = [];
        foreach (IpPrefix prefix in optIns)
        {
            if (prefix.Network is null)
            {
                throw new ArgumentException("A remote private opt-in prefix is not initialized.", nameof(optIns));
            }
            requested.Add(prefix);
        }
        ImmutableArray<IpPrefix> canonical = IpPrefixMath.Coalesce(requested);
        IpPrefix[] privateDefaults = PrivateDefaults;
        foreach (IpPrefix prefix in canonical)
        {
            if (IpPrefixMath.Subtract([prefix], privateDefaults).Length != 0)
            {
                throw new SplitTunConfigurationException(
                    $"Remote private opt-in {prefix} is outside the supported private ranges (RFC1918, CGNAT, IPv6 ULA). " +
                    "Public destinations are controlled only by the explicit TUN capture routes; protected prefixes can never be opted in.");
            }
        }
        return canonical;
    }

    private static PrivateOptInPreview BuildPreview(
        ImmutableArray<IpPrefix> requested,
        ImmutableArray<ProtectionRule> rules,
        ImmutableArray<IpPrefix> neverProxy)
    {
        IpPrefix[] privateDefaults = PrivateDefaults;
        ImmutableArray<IpPrefix> effective = requested.IsEmpty ? [] : IpPrefixMath.Subtract(requested, neverProxy);
        ImmutableArray<IpPrefix> stillBypassed = IpPrefixMath.Subtract(privateDefaults, effective);
        ImmutableArray<PrivateOptInExclusion>.Builder exclusions = ImmutableArray.CreateBuilder<PrivateOptInExclusion>();
        foreach (IpPrefix request in requested)
        {
            foreach (ProtectionRule rule in rules)
            {
                if (!rule.IsNeverProxy || !rule.Prefix.Overlaps(request))
                {
                    continue;
                }
                ImmutableArray<IpPrefix> overlap = IpPrefixMath.Intersect([request], [rule.Prefix]);
                foreach (IpPrefix piece in overlap)
                {
                    exclusions.Add(new PrivateOptInExclusion
                    {
                        Requested = request,
                        Excluded = piece,
                        ProtectionRuleId = rule.Id,
                        ProtectionRuleName = rule.Name,
                        ProtectionKind = rule.Kind,
                    });
                }
            }
        }
        return new PrivateOptInPreview
        {
            Requested = requested,
            Effective = effective,
            StillBypassed = stillBypassed,
            Exclusions = exclusions.ToImmutable(),
            RequestedAddressCount = IpPrefixMath.CountUnion(requested),
            EffectiveAddressCount = IpPrefixMath.CountUnion(effective),
            StillBypassedAddressCount = IpPrefixMath.CountUnion(stillBypassed),
        };
    }

    private static IEnumerable<ProtectionRule> BaseRules()
    {
        yield return Rule("ipv4.loopback", "IPv4 loopback", ProtectionKind.Loopback, "127.0.0.0/8", 950, "Loopback never leaves the host and must never enter TUN.");
        yield return Rule("ipv6.loopback", "IPv6 loopback", ProtectionKind.Loopback, "::1/128", 950, "Loopback never leaves the host and must never enter TUN.");
        yield return Rule("ipv4.unspecified", "IPv4 unspecified network", ProtectionKind.Unspecified, "0.0.0.0/8", 950, "The IPv4 unspecified and this-network range is not a remote destination.");
        yield return Rule("ipv6.unspecified", "IPv6 unspecified address", ProtectionKind.Unspecified, "::/128", 950, "The IPv6 unspecified address is not a remote destination.");
        yield return Rule("ipv4.link-local", "IPv4 link-local", ProtectionKind.LinkLocal, "169.254.0.0/16", 700, "Link-local traffic stays on the local link and must never enter TUN.");
        yield return Rule("ipv6.link-local", "IPv6 link-local", ProtectionKind.LinkLocal, "fe80::/10", 700, "Link-local traffic stays on the local link and must never enter TUN.");
        yield return Rule("ipv4.limited-broadcast", "IPv4 limited broadcast", ProtectionKind.Broadcast, "255.255.255.255/32", 600, "Limited broadcast stays on the local link and must never enter TUN.");
        yield return Rule("ipv4.multicast", "IPv4 multicast", ProtectionKind.Multicast, "224.0.0.0/4", 500, "IPv4 multicast is local network traffic and is never routed into TUN.");
        yield return Rule("ipv6.multicast", "IPv6 multicast", ProtectionKind.Multicast, "ff00::/8", 500, "IPv6 multicast is local network traffic and is never routed into TUN.");
        yield return Rule("service.dhcpv4", "DHCPv4 limited broadcast", ProtectionKind.LocalService, "255.255.255.255/32", 800, "DHCPv4 client discovery is a local protocol and must not be captured by TUN.");
        yield return Rule("service.mdns.ipv4", "mDNS IPv4", ProtectionKind.LocalService, "224.0.0.251/32", 800, "mDNS stays on the local network and must not be captured by TUN.");
        yield return Rule("service.mdns.ipv6", "mDNS IPv6", ProtectionKind.LocalService, "ff02::fb/128", 800, "mDNS stays on the local network and must not be captured by TUN.");
        yield return Rule("service.ssdp.ipv4", "SSDP IPv4", ProtectionKind.LocalService, "239.255.255.250/32", 800, "SSDP discovery stays on the local network and must not be captured by TUN.");
        yield return Rule("service.ssdp.ipv6", "SSDP IPv6", ProtectionKind.LocalService, "ff02::c/128", 800, "SSDP discovery stays on the local network and must not be captured by TUN.");
        yield return Rule("service.llmnr.ipv4", "LLMNR IPv4", ProtectionKind.LocalService, "224.0.0.252/32", 800, "LLMNR stays on the local network and must not be captured by TUN.");
        yield return Rule("service.llmnr.ipv6", "LLMNR IPv6", ProtectionKind.LocalService, "ff02::1:3/128", 800, "LLMNR stays on the local network and must not be captured by TUN.");
        yield return Rule("service.dhcpv6.relay-agents", "DHCPv6 relay agents and servers", ProtectionKind.LocalService, "ff02::1:2/128", 800, "DHCPv6 client messages are local protocol traffic and must not be captured by TUN.");
        yield return Rule("service.dhcpv6.servers", "DHCPv6 servers (site scope)", ProtectionKind.LocalService, "ff05::1:3/128", 800, "DHCPv6 server discovery is local protocol traffic and must not be captured by TUN.");
        yield return Rule("service.ndp.all-nodes", "NDP all-nodes IPv6 multicast", ProtectionKind.LocalService, "ff02::1/128", 810, "Neighbor Discovery and router advertisement traffic must not be captured by TUN.");
        yield return Rule("service.ndp.all-routers", "NDP all-routers IPv6 multicast", ProtectionKind.LocalService, "ff02::2/128", 810, "Neighbor Discovery and router solicitation traffic must not be captured by TUN.");
        yield return Rule("service.ndp.solicited-node", "NDP solicited-node IPv6 multicast", ProtectionKind.LocalService, "ff02::1:ff00:0/104", 800, "Neighbor solicitation and advertisement traffic must not be captured by TUN.");
        yield return Rule("private.ipv4.10", "RFC1918 10.0.0.0/8", ProtectionKind.PrivateNetwork, "10.0.0.0/8", 100, "RFC1918 private destinations bypass TUN by default; only an explicit remote private opt-in may capture them.");
        yield return Rule("private.ipv4.172", "RFC1918 172.16.0.0/12", ProtectionKind.PrivateNetwork, "172.16.0.0/12", 100, "RFC1918 private destinations bypass TUN by default; only an explicit remote private opt-in may capture them.");
        yield return Rule("private.ipv4.192", "RFC1918 192.168.0.0/16", ProtectionKind.PrivateNetwork, "192.168.0.0/16", 100, "RFC1918 private destinations bypass TUN by default; only an explicit remote private opt-in may capture them.");
        yield return Rule("private.ipv4.cgnat", "CGNAT 100.64.0.0/10", ProtectionKind.PrivateNetwork, "100.64.0.0/10", 100, "Carrier-grade NAT destinations bypass TUN by default; only an explicit remote private opt-in may capture them.");
        yield return Rule("private.ipv6.ula", "IPv6 unique local fc00::/7", ProtectionKind.PrivateNetwork, "fc00::/7", 100, "IPv6 ULA destinations bypass TUN by default; only an explicit remote private opt-in may capture them.");
    }

    private static ProtectionRule Rule(string id, string name, ProtectionKind kind, string prefix, int priority, string explanation)
    {
        return new ProtectionRule
        {
            Id = id,
            Name = name,
            Kind = kind,
            Prefix = IpPrefix.Parse(prefix),
            Priority = priority,
            Explanation = explanation,
        };
    }

    private static string FormatAddress(IPAddress address)
    {
        return address.AddressFamily == AddressFamily.InterNetworkV6 ? "[" + address + "]" : address.ToString();
    }
}

internal static class LocalInterfaceExtensions
{
    public static IpPrefix GetNetworkPrefix(this LocalInterface localInterface)
    {
        return IpPrefix.Create(localInterface.Address, localInterface.PrefixLength);
    }
}
