using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Platform;
using Lingran.Tun.Windows;

namespace Lingran.Tun.Host.Platforms.Windows;

internal sealed record WindowsL3Decision(
    WindowsL3Baseline Baseline,
    WindowsL3Desired Desired,
    string BaselineHash,
    string DesiredHash,
    string Description);

/// <summary>
/// Pure planning and verification logic for the Windows L3 client TUN backend. All decisions are derived from an
/// ActiveStore snapshot plus the accepted lease/plan. The same planner is re-run before a journaled write and the
/// resulting desired state hash is compared, so a concurrent route, address, metric or adapter change fails closed.
/// </summary>
internal static class WindowsL3ClientTunPlanner
{
    private const int MinimumMtu = 1280;
    private const int MaximumMtu = 1500;
    internal const string PhaseApply = "apply";
    internal const string PhaseRestore = "restore";
    internal const string ApplyKind = "apply";
    internal const string NetMgmtProtocol = "NetMgmt";
    internal const string FirewallRulePrefix = "Lingran-L3-";

    private static readonly JsonSerializerOptions CodecOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };

    private static readonly IpPrefix[] SpecialBypassPrefixes =
    [
        IpPrefix.Parse("0.0.0.0/8"),
        IpPrefix.Parse("127.0.0.0/8"),
        IpPrefix.Parse("169.254.0.0/16"),
        IpPrefix.Parse("224.0.0.0/4"),
        IpPrefix.Parse("255.255.255.255/32"),
        IpPrefix.Parse("::/128"),
        IpPrefix.Parse("::1/128"),
        IpPrefix.Parse("fe80::/10"),
        IpPrefix.Parse("ff00::/8"),
    ];

    internal static string Serialize<T>(T value) => JsonSerializer.Serialize(value, CodecOptions);

    internal static T Deserialize<T>(string json)
        => JsonSerializer.Deserialize<T>(json, CodecOptions) ?? throw new JsonException("JSON payload was null.");

    internal static string Hash<T>(T value)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value, CodecOptions);
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    internal static void ValidateOptions(WindowsPlatformOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.TunInterfaceMetric is < 1 or > 9999)
        {
            throw new ArgumentOutOfRangeException(nameof(options), options.TunInterfaceMetric, "TunInterfaceMetric must be between 1 and 9999.");
        }
        if (options.CaptureRouteMetric is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(options), options.CaptureRouteMetric, "CaptureRouteMetric must be between 1 and 65535.");
        }
        if (options.BypassRouteMetric is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(options), options.BypassRouteMetric, "BypassRouteMetric must be between 1 and 65535.");
        }
    }

    internal static WindowsL3Requirements RequirementsFromPlan(PlatformTunPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        TunInterfaceRequest iface = plan.Interface;
        List<WindowsL3AddressRequest> addresses = new();
        if (iface.IPv4Address is not null)
        {
            addresses.Add(new WindowsL3AddressRequest { AddressFamily = "IPv4", IpAddress = CanonicalAddress(iface.IPv4Address), PrefixLength = 32 });
        }
        if (iface.IPv6Address is not null)
        {
            addresses.Add(new WindowsL3AddressRequest { AddressFamily = "IPv6", IpAddress = CanonicalAddress(iface.IPv6Address), PrefixLength = 128 });
        }
        List<WindowsL3PrefixRequirement> captures = new();
        foreach (PlatformRouteRequirement route in plan.CaptureRoutes)
        {
            if (route is null) throw new ArgumentException("CaptureRoutes contains a null requirement.", nameof(plan));
            if (route.Purpose != PlatformRoutePurpose.Capture) throw new ArgumentException("CaptureRoutes contains a requirement whose purpose is not Capture.", nameof(plan));
            captures.Add(new WindowsL3PrefixRequirement { Id = route.Id, Prefix = route.Prefix.ToString(), Reason = route.Reason });
        }
        List<WindowsL3PrefixRequirement> bypasses = new();
        foreach (PlatformRouteRequirement route in plan.BypassRoutes)
        {
            if (route is null) throw new ArgumentException("BypassRoutes contains a null requirement.", nameof(plan));
            if (route.Purpose != PlatformRoutePurpose.Bypass) throw new ArgumentException("BypassRoutes contains a requirement whose purpose is not Bypass.", nameof(plan));
            bypasses.Add(new WindowsL3PrefixRequirement { Id = route.Id, Prefix = route.Prefix.ToString(), Reason = route.Reason });
        }
        captures.Sort(ComparePrefixRequirements);
        bypasses.Sort(ComparePrefixRequirements);
        List<string> relayEndpoints = plan.CapturePlan.Protections.RelayEndpoints
            .Select(CanonicalAddress)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        relayEndpoints.Sort(StringComparer.Ordinal);
        return new WindowsL3Requirements { Alias = iface.Name, Mtu = iface.Mtu, Addresses = addresses, Captures = captures, Bypasses = bypasses, RelayEndpoints = relayEndpoints };
    }

    private static int ComparePrefixRequirements(WindowsL3PrefixRequirement left, WindowsL3PrefixRequirement right)
    {
        int familyCompare = FamilyCode(ParseRequiredPrefix(left.Prefix, "route")).CompareTo(FamilyCode(ParseRequiredPrefix(right.Prefix, "route")));
        return familyCompare != 0 ? familyCompare : string.CompareOrdinal(left.Prefix, right.Prefix);
    }

    private sealed record ParsedRequirements(
        string Alias,
        int Mtu,
        ImmutableArray<WindowsL3AddressRequest> Addresses,
        ImmutableArray<(WindowsL3PrefixRequirement Requirement, IpPrefix Prefix)> Captures,
        ImmutableArray<(WindowsL3PrefixRequirement Requirement, IpPrefix Prefix)> Bypasses,
        ImmutableArray<IPAddress> RelayEndpoints);

    private static ParsedRequirements ValidateRequirements(WindowsL3Requirements requirements)
    {
        ArgumentNullException.ThrowIfNull(requirements);
        ValidateAlias(requirements.Alias, nameof(requirements));
        if (requirements.Mtu is < MinimumMtu or > MaximumMtu)
        {
            throw new WindowsPlatformBackendException("interface.mtu-range", $"The accepted lease MTU must be between {MinimumMtu} and {MaximumMtu}; got {requirements.Mtu}.");
        }
        if (requirements.Addresses is null || requirements.Captures is null || requirements.Bypasses is null)
        {
            throw new ArgumentException("The Windows L3 requirements payload is missing a required list.", nameof(requirements));
        }
        HashSet<int> addressFamilies = new();
        List<WindowsL3AddressRequest> addresses = new();
        foreach (WindowsL3AddressRequest? address in requirements.Addresses)
        {
            if (address is null) throw new ArgumentException("The Windows L3 requirements payload contains a null address.", nameof(requirements));
            int family = ParseFamilyName(address.AddressFamily);
            if (!IPAddress.TryParse(address.IpAddress, out IPAddress? parsed) || parsed.AddressFamily != ExpectedFamily(family))
            {
                throw new WindowsPlatformBackendException("plan.address", $"The lease IPv{family} address '{address.IpAddress}' is not a valid IPv{family} address.");
            }
            IPAddress canonical = StripScope(parsed);
            if (!IsUnicast(canonical))
            {
                throw new WindowsPlatformBackendException("plan.address", $"The lease IPv{family} address '{address.IpAddress}' is not unicast.");
            }
            int expectedPrefix = family == 4 ? 32 : 128;
            if (address.PrefixLength != expectedPrefix)
            {
                throw new WindowsPlatformBackendException("plan.address", $"The lease IPv{family} address must use a host prefix of {expectedPrefix}; got {address.PrefixLength}.");
            }
            if (!addressFamilies.Add(family)) throw new ArgumentException("The Windows L3 requirements payload contains duplicate lease addresses for one family.", nameof(requirements));
            addresses.Add(new WindowsL3AddressRequest { AddressFamily = FamilyName(family), IpAddress = canonical.ToString(), PrefixLength = expectedPrefix });
        }
        HashSet<string> capturePrefixes = new(StringComparer.Ordinal);
        List<(WindowsL3PrefixRequirement, IpPrefix)> captures = new();
        foreach (WindowsL3PrefixRequirement? capture in requirements.Captures)
        {
            if (capture is null) throw new ArgumentException("CaptureRoutes contains a null requirement.", nameof(requirements));
            IpPrefix prefix = ParseRequiredPrefix(capture.Prefix, "capture");
            if (!capturePrefixes.Add(prefix.ToString())) throw new ArgumentException("CaptureRoutes contains duplicate prefixes.", nameof(requirements));
            int family = FamilyCode(prefix);
            if (!addressFamilies.Contains(family))
            {
                throw new WindowsPlatformBackendException("plan.address-missing", $"Capture prefix {prefix} requires an accepted lease IPv{family} interface address; refusing an unaddressed capture family.");
            }
            captures.Add((capture, prefix));
        }
        HashSet<string> bypassPrefixes = new(StringComparer.Ordinal);
        List<(WindowsL3PrefixRequirement, IpPrefix)> bypasses = new();
        foreach (WindowsL3PrefixRequirement? bypass in requirements.Bypasses)
        {
            if (bypass is null) throw new ArgumentException("BypassRoutes contains a null requirement.", nameof(requirements));
            IpPrefix prefix = ParseRequiredPrefix(bypass.Prefix, "bypass");
            if (!bypassPrefixes.Add(prefix.ToString())) throw new ArgumentException("BypassRoutes contains duplicate prefixes.", nameof(requirements));
            bypasses.Add((bypass, prefix));
        }
        foreach ((_, IpPrefix capture) in captures)
        {
            foreach ((_, IpPrefix bypass) in bypasses)
            {
                if (capture.IsIPv4 == bypass.IsIPv4 && IpPrefixMath.Intersect([capture], [bypass]).Length != 0)
                {
                    throw new WindowsPlatformBackendException("plan.overlap", $"Capture prefix {capture} overlaps bypass prefix {bypass}. The Windows adapter cannot express contradictory capture and bypass prefixes in the single main route table and refuses the plan.");
                }
            }
        }
        if (requirements.RelayEndpoints is null)
        {
            throw new ArgumentException("The Windows L3 requirements payload is missing its relay endpoint list.", nameof(requirements));
        }
        HashSet<string> relayKeys = new(StringComparer.Ordinal);
        List<IPAddress> relayEndpoints = new();
        foreach (string? relayText in requirements.RelayEndpoints)
        {
            if (string.IsNullOrWhiteSpace(relayText) || !IPAddress.TryParse(relayText, out IPAddress? relay)
                || relay.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                || relay.Equals(IPAddress.Any) || relay.Equals(IPAddress.IPv6Any) || relay.IsIPv6Multicast)
            {
                throw new WindowsPlatformBackendException("plan.relay", $"The Windows L3 requirements relay endpoint '{relayText ?? "<null>"}' is not a unicast IPv4 or IPv6 address.");
            }
            IPAddress canonical = StripScope(relay);
            if (!relayKeys.Add(canonical.ToString()))
            {
                throw new ArgumentException("The Windows L3 requirements payload contains duplicate relay endpoints.", nameof(requirements));
            }
            relayEndpoints.Add(canonical);
        }
        return new ParsedRequirements(requirements.Alias, requirements.Mtu, addresses.ToImmutableArray(), captures.ToImmutableArray(), bypasses.ToImmutableArray(), relayEndpoints.ToImmutableArray());
    }

    internal static WindowsL3Decision BuildDecision(WindowsL3Snapshot snapshot, WindowsL3Requirements requirements, WindowsPlatformOptions options)
    {
        ValidateOptions(options);
        ParsedRequirements parsed = ValidateRequirements(requirements);
        if (!snapshot.FirewallAccessible)
        {
            string detail = string.IsNullOrWhiteSpace(snapshot.FirewallError) ? "unknown error" : snapshot.FirewallError;
            throw new WindowsPlatformBackendException("firewall.unavailable", $"The Windows firewall state could not be read ({detail}); refusing to prepare an L3 client TUN transaction without verifying the scoped translated-ICMP allowance rules.");
        }
        int family4AddressCount = parsed.Addresses.Count(a => a.AddressFamily == "IPv4");
        int family6AddressCount = parsed.Addresses.Count(a => a.AddressFamily == "IPv6");
        _ = family4AddressCount + family6AddressCount;
        WindowsL3Adapter adapter = snapshot.Adapters.FirstOrDefault(candidate => string.Equals(candidate.Name, parsed.Alias, StringComparison.OrdinalIgnoreCase))
            ?? throw new WindowsPlatformBackendException("interface.missing", $"The requested Wintun adapter '{parsed.Alias}' does not exist. The TUN host must open/create the Wintun device before applying routes.");
        if (!IsWintun(adapter))
        {
            throw new WindowsPlatformBackendException("interface.kind", $"The adapter '{adapter.Name}' is not a Wintun Userspace Tunnel adapter (interface description '{adapter.InterfaceDescription}', driver description '{adapter.DriverDescription}', component '{adapter.ComponentId}'). Refusing to configure a foreign adapter.");
        }
        if (string.IsNullOrWhiteSpace(adapter.Guid))
        {
            throw new WindowsPlatformBackendException("interface.guid-missing", $"The Wintun adapter '{adapter.Name}' at interface index {adapter.InterfaceIndex} has no InterfaceGuid. Refusing to journal routes/addresses without a stable adapter identity.");
        }
        if (!IsUp(adapter))
        {
            throw new WindowsPlatformBackendException("interface.not-up", $"The Wintun adapter '{adapter.Name}' is in status '{adapter.Status}', not Up. The Wintun session must be open before preparing a transaction.");
        }
        WindowsL3IpInterface ip4 = FindIpInterface(snapshot, adapter.InterfaceIndex, "IPv4")
            ?? throw new WindowsPlatformBackendException("interface.ipv4-missing", $"The Wintun adapter '{adapter.Name}' has no ActiveStore IPv4 NetIPInterface record.");
        WindowsL3IpInterface ip6 = FindIpInterface(snapshot, adapter.InterfaceIndex, "IPv6")
            ?? throw new WindowsPlatformBackendException("interface.ipv6-missing", $"The Wintun adapter '{adapter.Name}' has no ActiveStore IPv6 NetIPInterface record.");
        ValidateInterfaceAlias(adapter, ip4);
        ValidateInterfaceAlias(adapter, ip6);
        if (!IsConnected(ip4) || !IsConnected(ip6))
        {
            throw new WindowsPlatformBackendException("interface.not-connected", $"The Wintun adapter '{adapter.Name}' reports connection states IPv4='{ip4.ConnectionState}' and IPv6='{ip6.ConnectionState}', not Connected for both families. Refusing to configure an inactive path.");
        }
        ValidateInterfaceScalars(adapter, ip4);
        ValidateInterfaceScalars(adapter, ip6);

        List<WindowsL3AddressBaseline> baselineAddresses = new();
        foreach (WindowsL3Address address in snapshot.Addresses.Where(candidate => candidate.InterfaceIndex == adapter.InterfaceIndex))
        {
            if (!IsAllowedAutoBaselineAddress(address))
            {
                throw new WindowsPlatformBackendException("address.collision", $"The Wintun interface '{adapter.Name}' already has IPv{FamilyCode(address.AddressFamily)} address {CanonicalAddress(address.Address)}/{address.PrefixLength} (prefix origin '{address.PrefixOrigin}', suffix origin '{address.SuffixOrigin}'). Refusing to adopt, overwrite, or delete an existing interface address; only OS-generated link-local/APIPA auto configuration is tolerated as an untouched baseline.");
            }
            baselineAddresses.Add(ToAddressBaseline(address));
        }
        SortAddresses(baselineAddresses);

        List<WindowsL3Route> tunRoutes = snapshot.Routes.Where(route => route.InterfaceIndex == adapter.InterfaceIndex).ToList();
        HashSet<int> captureFamilies = parsed.Captures.Select(capture => FamilyCode(capture.Prefix)).ToHashSet();
        List<(WindowsL3PrefixRequirement Requirement, IpPrefix Prefix)> bypassesForCaptureFamilies = parsed.Bypasses.Where(bypass => captureFamilies.Contains(FamilyCode(bypass.Prefix))).ToList();
        HashSet<int> compactFamilies = ComputeCompactCaptureFamilies(parsed);
        List<IpPrefix> plannedCaptures = new();
        foreach (int family in new[] { 4, 6 })
        {
            if (compactFamilies.Contains(family))
            {
                // Full tunnel: captures and explicit bypasses already partition the complete family address space.
                // One default route replaces the carved capture table; every bypass is realized by a more-specific
                // non-Wintun route (existing or owned) so protected destinations stay outside the tunnel.
                plannedCaptures.Add(family == 4 ? IpPrefix.IPv4All : IpPrefix.IPv6All);
            }
            else
            {
                plannedCaptures.AddRange(parsed.Captures.Where(capture => FamilyCode(capture.Prefix) == family).Select(capture => capture.Prefix));
            }
        }

        foreach (WindowsL3Route route in tunRoutes)
        {
            if (compactFamilies.Contains(FamilyCode(route.Prefix)))
            {
                // A compact default capture intersects every destination in its family. Only the OS-created Local
                // routes for destinations that are themselves protected bypasses (multicast, broadcast, link-local)
                // may remain on Wintun as untouched baseline; any other existing route would shadow the default and
                // is refused as foreign TUN state.
                if (string.Equals(route.Protocol, "Local", StringComparison.OrdinalIgnoreCase)
                    && IsWhollyInsideAnyBypass(route.Prefix, parsed.Bypasses))
                {
                    continue;
                }
                throw new WindowsPlatformBackendException("route.collision", $"The owned Wintun interface '{adapter.Name}' already has route {route.Prefix} (next hop {CanonicalAddress(route.NextHop)}, metric {route.RouteMetric}, protocol {route.Protocol}), which overlaps the planned compact default capture for IPv{FamilyCode(route.Prefix)}. Refusing to share or replace foreign TUN routing state.");
            }
            foreach ((_, IpPrefix capture) in parsed.Captures)
            {
                if (route.Prefix.IsIPv4 == capture.IsIPv4 && IpPrefixMath.Intersect([route.Prefix], [capture]).Length != 0)
                {
                    throw new WindowsPlatformBackendException("route.collision", $"The owned Wintun interface '{adapter.Name}' already has route {route.Prefix} (next hop {CanonicalAddress(route.NextHop)}, metric {route.RouteMetric}, protocol {route.Protocol}), which overlaps capture prefix {capture}. Refusing to share or replace foreign TUN routing state.");
                }
            }
            foreach ((_, IpPrefix bypass) in bypassesForCaptureFamilies)
            {
                if (route.Prefix == bypass)
                {
                    // Windows automatically creates Protocol Local routes for multicast, broadcast and link-local
                    // destinations on every active adapter. For local-special bypass prefixes those OS routes are the
                    // intended non-tunnel handling and were tolerated as baseline above; never reject or delete them.
                    if (IsLocalSpecial(bypass) && string.Equals(route.Protocol, "Local", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    throw new WindowsPlatformBackendException("route.collision", $"The owned Wintun interface '{adapter.Name}' already has route {route.Prefix} (next hop {CanonicalAddress(route.NextHop)}, metric {route.RouteMetric}, protocol {route.Protocol}), which occupies bypass prefix {bypass}. Refusing to share or replace foreign TUN routing state.");
                }
                if (route.Prefix.IsIPv4 == bypass.IsIPv4
                    && !string.Equals(route.Protocol, "Local", StringComparison.OrdinalIgnoreCase)
                    && IpPrefixMath.Intersect([route.Prefix], [bypass]).Length != 0)
                {
                    throw new WindowsPlatformBackendException("route.collision", $"The owned Wintun interface '{adapter.Name}' already has non-local route {route.Prefix} (protocol {route.Protocol}), which overlaps bypass prefix {bypass}. Refusing to capture a protected destination through a pre-existing TUN route.");
                }
            }
        }

        int plannedMetric4 = PlanTunInterfaceMetric(snapshot, adapter.InterfaceIndex, ip4, 4, captureFamilies.Contains(4), compactFamilies.Contains(4), options);
        int plannedMetric6 = PlanTunInterfaceMetric(snapshot, adapter.InterfaceIndex, ip6, 6, captureFamilies.Contains(6), compactFamilies.Contains(6), options);
        WindowsL3Desired desired = new()
        {
            Ipv4 = new WindowsL3InterfaceDesired
            {
                Mtu = parsed.Mtu,
                Metric = plannedMetric4,
                Dhcp = "Disabled",
                RouterDiscovery = ip4.RouterDiscovery,
                ManagedAddressConfiguration = ip4.ManagedAddressConfiguration,
                AutomaticMetric = plannedMetric4 != ip4.Metric ? "Disabled" : ip4.AutomaticMetric,
                DadTransmits = ip4.DadTransmits,
            },
            Ipv6 = new WindowsL3InterfaceDesired
            {
                Mtu = parsed.Mtu,
                Metric = plannedMetric6,
                Dhcp = "Disabled",
                RouterDiscovery = "Disabled",
                ManagedAddressConfiguration = "Disabled",
                AutomaticMetric = plannedMetric6 != ip6.Metric ? "Disabled" : ip6.AutomaticMetric,
                DadTransmits = ip6.DadTransmits,
            },
        };

        foreach (WindowsL3AddressRequest address in parsed.Addresses)
        {
            desired.Addresses.Add(new WindowsL3OwnedAddress
            {
                AddressFamily = address.AddressFamily,
                IpAddress = address.IpAddress,
                PrefixLength = address.PrefixLength,
                TargetAlias = adapter.Name,
                TargetInterfaceIndex = adapter.InterfaceIndex,
                TargetInterfaceGuid = adapter.Guid,
            });
        }

        string firewallOwnerToken = FirewallGuidToken(adapter.Guid);
        string firewallOwnerPrefix = FirewallRulePrefix + firewallOwnerToken + "-";
        WindowsL3FirewallRule? staleFirewallRule = snapshot.FirewallRules.FirstOrDefault(rule => rule.Name.StartsWith(firewallOwnerPrefix, StringComparison.Ordinal));
        if (staleFirewallRule is not null)
        {
            throw new WindowsPlatformBackendException("firewall.collision", $"Firewall rule '{staleFirewallRule.Name}' for Wintun adapter '{adapter.Name}' (GUID token {firewallOwnerToken}) already exists before apply (display name '{staleFirewallRule.DisplayName}', protocol {staleFirewallRule.Protocol}, type {staleFirewallRule.IcmpType}, address {staleFirewallRule.LocalAddress}, enabled {staleFirewallRule.Enabled}). Refusing to adopt, overwrite, or duplicate stale owned firewall state; recover or roll back the prior transaction first.");
        }
        foreach (WindowsL3AddressRequest address in parsed.Addresses)
        {
            desired.FirewallRules.Add(BuildOwnedFirewallRule(adapter, address));
        }

        foreach (IpPrefix capture in plannedCaptures)
        {
            int family = FamilyCode(capture);
            bool compact = compactFamilies.Contains(family);
            int targetMetric = family == 4 ? plannedMetric4 : plannedMetric6;
            int captureEffective = checked(targetMetric + options.CaptureRouteMetric);
            foreach (WindowsL3Route existing in snapshot.Routes.Where(route => route.InterfaceIndex != adapter.InterfaceIndex))
            {
                if (existing.Prefix.IsIPv4 != capture.IsIPv4) continue;
                if (existing.Prefix == capture)
                {
                    int existingEffective = checked(GetInterfaceMetric(snapshot, existing.InterfaceIndex, family) + existing.RouteMetric);
                    if (existingEffective <= captureEffective)
                    {
                        throw new WindowsPlatformBackendException("route.metric-conflict", $"Capture prefix {capture} on '{adapter.Name}' would have effective metric {captureEffective}, but existing route {existing.Prefix} on interface index {existing.InterfaceIndex} ({existing.Protocol}) has effective metric {existingEffective}. Refusing a capture route that cannot win route selection.");
                    }
                }
                else if (IsMoreSpecificThan(existing.Prefix, capture))
                {
                    // Under a compact full-tunnel default route, an existing more-specific non-Wintun route is only
                    // harmless when it lies wholly inside an explicit bypass prefix. Anything else shadows the default
                    // capture and would let those destinations escape the tunnel.
                    if (compact && IsWhollyInsideAnyBypass(existing.Prefix, parsed.Bypasses)) continue;
                    throw new WindowsPlatformBackendException("route.specificity-conflict", compact
                        ? $"Existing route {existing.Prefix} on interface index {existing.InterfaceIndex} ({existing.Protocol}) is inside the compact default capture {capture} but outside every protected bypass prefix and would leak those destinations past the tunnel. Refusing an incomplete capture scope."
                        : $"Existing route {existing.Prefix} on interface index {existing.InterfaceIndex} ({existing.Protocol}) is more specific than planned capture prefix {capture} and would leak those destinations past the tunnel. Refusing an incomplete capture scope.");
                }
            }
            desired.CaptureRoutes.Add(new WindowsL3OwnedRoute
            {
                AddressFamily = FamilyName(family),
                DestinationPrefix = capture.ToString(),
                TargetAlias = adapter.Name,
                TargetInterfaceIndex = adapter.InterfaceIndex,
                TargetInterfaceGuid = adapter.Guid,
                NextHop = family == 4 ? "0.0.0.0" : "::",
                RouteMetric = options.CaptureRouteMetric,
            });
        }

        foreach ((_, IpPrefix bypass) in bypassesForCaptureFamilies)
        {
            string prefixText = bypass.ToString();
            int family = FamilyCode(bypass);
            bool compact = compactFamilies.Contains(family);
            bool localSpecial = IsLocalSpecial(bypass);
            bool existingExact = snapshot.Routes.Any(route => route.InterfaceIndex != adapter.InterfaceIndex && route.Prefix == bypass);
            IpPrefix[] coveringRoutes = snapshot.Routes
                .Where(route => route.InterfaceIndex != adapter.InterfaceIndex && route.Prefix.IsIPv4 == bypass.IsIPv4 && route.Prefix.PrefixLength > 0)
                .Select(route => route.Prefix)
                .ToArray();
            bool existingCoverage = IsCoveredByRoutes(bypass, coveringRoutes);
            if (!compact)
            {
                if (localSpecial)
                {
                    desired.BypassDecisions.Add(new WindowsL3BypassDecision { Prefix = prefixText, Mode = "local-special" });
                    continue;
                }
                if (existingExact)
                {
                    desired.BypassDecisions.Add(new WindowsL3BypassDecision { Prefix = prefixText, Mode = "existing-exact" });
                    continue;
                }
                if (existingCoverage)
                {
                    desired.BypassDecisions.Add(new WindowsL3BypassDecision { Prefix = prefixText, Mode = "existing-coverage" });
                    continue;
                }
            }
            else
            {
                // A compact default capture on Wintun would otherwise absorb every bypass destination. Only real
                // non-Wintun routes more specific than the default keep those destinations outside the tunnel, so
                // verify existing coverage first and otherwise install an explicit bypass route before the default.
                if (existingExact)
                {
                    desired.BypassDecisions.Add(new WindowsL3BypassDecision { Prefix = prefixText, Mode = "existing-exact" });
                    continue;
                }
                if (existingCoverage)
                {
                    desired.BypassDecisions.Add(new WindowsL3BypassDecision { Prefix = prefixText, Mode = "existing-coverage" });
                    continue;
                }
            }
            IpPrefix familyDefault = bypass.IsIPv4 ? IpPrefix.IPv4All : IpPrefix.IPv6All;
            bool hasNonTargetDefault = snapshot.Routes.Any(route => route.Prefix == familyDefault && route.InterfaceIndex != adapter.InterfaceIndex);
            bool relayPrefix = parsed.RelayEndpoints.Any(relay => IsRelayEndpointBypassPrefix(bypass, relay));
            if (!compact && !hasNonTargetDefault && !relayPrefix)
            {
                // No non-Wintun default path exists for this family. Carved capture routes were already validated
                // disjoint from every bypass prefix, so omitting an explicit bypass route leaves this protected range
                // outside TUN without leaking it. Relay endpoints still require a verified physical default path.
                desired.BypassDecisions.Add(new WindowsL3BypassDecision { Prefix = prefixText, Mode = "unrouted-no-physical-default" });
                continue;
            }
            if (compact && !localSpecial && hasNonTargetDefault)
            {
                PhysicalPath physical = SelectPhysicalPath(snapshot, adapter.InterfaceIndex, family);
                AddBypassRoute(desired, bypass, physical.Adapter, physical.Route.InterfaceIndex, CanonicalAddress(physical.Route.NextHop), options.BypassRouteMetric);
                desired.BypassDecisions.Add(new WindowsL3BypassDecision { Prefix = prefixText, Mode = "add" });
                continue;
            }
            if (relayPrefix && !hasNonTargetDefault)
            {
                // A relay endpoint needs a verified non-Wintun default path; an on-link bypass route without a
                // gateway cannot carry underlay traffic, so fail closed before any mutation.
                throw new WindowsPlatformBackendException("route.no-physical-default", $"No non-target IPv{family} default route exists to preserve the bypass path for relay endpoint prefix {bypass}. Refusing to install a compact default capture whose underlay path is unusable.");
            }
            if (!compact)
            {
                PhysicalPath physical = SelectPhysicalPath(snapshot, adapter.InterfaceIndex, family);
                AddBypassRoute(desired, bypass, physical.Adapter, physical.Route.InterfaceIndex, CanonicalAddress(physical.Route.NextHop), options.BypassRouteMetric);
                desired.BypassDecisions.Add(new WindowsL3BypassDecision { Prefix = prefixText, Mode = "add" });
                continue;
            }
            // Local-special destinations stay on-link and must never be sent to a gateway, even when a physical
            // default exists. Other protected prefixes reach this branch only when this family has no non-Wintun
            // default; an on-link route on an active adapter keeps them outside the compact Wintun default capture.
            OnLinkBypassPath onLink = SelectOnLinkBypassPath(snapshot, adapter.InterfaceIndex, family);
            AddBypassRoute(desired, bypass, onLink.Adapter, onLink.Adapter.InterfaceIndex, family == 4 ? "0.0.0.0" : "::", options.BypassRouteMetric);
            string mode = localSpecial ? "add-on-link-local-special" : "add-on-link-no-physical-default";
            desired.BypassDecisions.Add(new WindowsL3BypassDecision { Prefix = prefixText, Mode = mode });
        }

        List<WindowsL3RouteModel> allRouteModels = snapshot.Routes.Select(ToRouteModel).ToList();
        List<WindowsL3RouteModel> relevantRanges = snapshot.Routes
            .Where(route => route.Prefix.PrefixLength == 0
                || route.InterfaceIndex == adapter.InterfaceIndex
                || parsed.Captures.Any(capture => capture.Prefix.IsIPv4 == route.Prefix.IsIPv4 && IpPrefixMath.Intersect([route.Prefix], [capture.Prefix]).Length != 0)
                || bypassesForCaptureFamilies.Any(bypass => bypass.Prefix.IsIPv4 == route.Prefix.IsIPv4 && IpPrefixMath.Intersect([route.Prefix], [bypass.Prefix]).Length != 0))
            .Select(ToRouteModel)
            .ToList();
        SortRoutes(relevantRanges);
        List<WindowsL3RouteModel> defaultRoutes = allRouteModels.Where(route => route.DestinationPrefix.EndsWith("/0", StringComparison.Ordinal)).ToList();
        SortRoutes(defaultRoutes);
        List<WindowsL3RouteModel> tunRouteModels = tunRoutes.Select(ToRouteModel).ToList();
        SortRoutes(tunRouteModels);

        WindowsL3Baseline baseline = new()
        {
            Adapter = new WindowsL3AdapterModel
            {
                Name = adapter.Name,
                InterfaceIndex = adapter.InterfaceIndex,
                InterfaceDescription = adapter.InterfaceDescription,
                DriverDescription = adapter.DriverDescription,
                ComponentId = adapter.ComponentId,
                Status = adapter.Status,
                Guid = adapter.Guid,
            },
            Ipv4 = ToInterfaceBaseline(ip4),
            Ipv6 = ToInterfaceBaseline(ip6),
            Addresses = baselineAddresses,
            TunRoutes = tunRouteModels,
            DefaultRoutes = defaultRoutes,
            RelevantRoutes = relevantRanges,
        };

        string baselineHash = Hash(baseline);
        string desiredHash = Hash(desired);
        int v4Captures = desired.CaptureRoutes.Count(route => route.AddressFamily == "IPv4");
        int v6Captures = desired.CaptureRoutes.Count(route => route.AddressFamily == "IPv6");
        int bypassAdded = desired.BypassRoutes.Count;
        int bypassSkipped = desired.BypassDecisions.Count - bypassAdded;
        int bypassUnrouted = desired.BypassDecisions.Count(decision => string.Equals(decision.Mode, "unrouted-no-physical-default", StringComparison.Ordinal));
        int bypassOnLink = desired.BypassDecisions.Count(decision => decision.Mode.StartsWith("add-on-link-", StringComparison.Ordinal));
        int compactV4 = compactFamilies.Contains(4) ? 1 : 0;
        int compactV6 = compactFamilies.Contains(6) ? 1 : 0;
        string description = $"Windows L3 client TUN plan for '{adapter.Name}' (lease addresses: {desired.Addresses.Count}; IPv4 captures: {v4Captures}; IPv6 captures: {v6Captures}; compact full-tunnel defaults: IPv4={compactV4}, IPv6={compactV6}; bypass routes added: {bypassAdded} (on-link: {bypassOnLink}), skipped as already satisfied/local-special: {bypassSkipped - bypassUnrouted}, left unrouted without a physical default: {bypassUnrouted}; owned inbound ICMP allowance rules: {desired.FirewallRules.Count}); DNS and proxy are not changed.";
        return new WindowsL3Decision(baseline, desired, baselineHash, desiredHash, description);
    }

    private static int PlanTunInterfaceMetric(WindowsL3Snapshot snapshot, int adapterInterfaceIndex, WindowsL3IpInterface current,
        int family, bool captureFamily, bool compactFamily, WindowsPlatformOptions options)
    {
        int planned = captureFamily ? Math.Min(current.Metric, options.TunInterfaceMetric) : current.Metric;
        if (!compactFamily) return planned;
        // Compact full-tunnel defaults use interface metric at most 4 (effective capture metric at most 5 with the
        // default CaptureRouteMetric 1), so they beat the common Windows physical default effective metric 6 even
        // before inspecting the current table. The observed-default calculation below still lowers it further when
        // the host's competing default route has an even lower effective metric.
        planned = Math.Min(planned, 4);
        IpPrefix familyDefault = family == 4 ? IpPrefix.IPv4All : IpPrefix.IPv6All;
        int? lowestExistingEffective = null;
        foreach (WindowsL3Route existing in snapshot.Routes.Where(route => route.InterfaceIndex != adapterInterfaceIndex && route.Prefix == familyDefault))
        {
            int effective = checked(GetInterfaceMetric(snapshot, existing.InterfaceIndex, family) + existing.RouteMetric);
            lowestExistingEffective = lowestExistingEffective is null ? effective : Math.Min(lowestExistingEffective.Value, effective);
        }
        if (lowestExistingEffective is null) return planned;
        // A compact default capture shares the default prefix with the physical default route, so Windows selects it only
        // when its effective metric (interface metric + capture route metric) is strictly lower. Lower the owned TUN
        // interface metric down to the documented minimum of 1 when the host's physical interface metric is low (for
        // example Windows Server 2025 reports a 10 Gbps adapter with interface metric 5 and effective default metric 6).
        // If even metric 1 + CaptureRouteMetric cannot win, keep the minimum and let the capture loop fail closed with
        // route.metric-conflict instead of installing a default that would lose route selection.
        int maxWinningInterfaceMetric = checked(lowestExistingEffective.Value - options.CaptureRouteMetric - 1);
        int adjustmentCeiling = maxWinningInterfaceMetric >= 1 ? maxWinningInterfaceMetric : 1;
        return Math.Min(planned, adjustmentCeiling);
    }

    private static HashSet<int> ComputeCompactCaptureFamilies(ParsedRequirements parsed)
    {
        HashSet<int> compact = new();
        foreach (int family in new[] { 4, 6 })
        {
            IpPrefix[] captures = parsed.Captures.Where(capture => FamilyCode(capture.Prefix) == family).Select(capture => capture.Prefix).ToArray();
            if (captures.Length == 0) continue;
            IpPrefix[] bypasses = parsed.Bypasses.Where(bypass => FamilyCode(bypass.Prefix) == family).Select(bypass => bypass.Prefix).ToArray();
            IpPrefix familyDefault = family == 4 ? IpPrefix.IPv4All : IpPrefix.IPv6All;
            if (IpPrefixMath.Subtract([familyDefault], captures.Concat(bypasses)).Length == 0)
            {
                compact.Add(family);
            }
        }
        return compact;
    }

    private static bool IsWhollyInsideAnyBypass(IpPrefix prefix, IEnumerable<(WindowsL3PrefixRequirement Requirement, IpPrefix Prefix)> bypasses)
    {
        foreach ((_, IpPrefix bypass) in bypasses)
        {
            if (bypass.IsIPv4 == prefix.IsIPv4 && bypass.PrefixLength <= prefix.PrefixLength
                && IpPrefixMath.Intersect([prefix], [bypass]).Length != 0)
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsCoveredByRoutes(IpPrefix prefix, IEnumerable<IpPrefix> coveringRoutes)
    {
        IpPrefix[] candidates = coveringRoutes
            .Where(route => route.IsIPv4 == prefix.IsIPv4 && route.PrefixLength > 0)
            .Distinct()
            .ToArray();
        return candidates.Length != 0 && IpPrefixMath.Subtract([prefix], candidates).Length == 0;
    }

    private static void AddBypassRoute(WindowsL3Desired desired, IpPrefix bypass, WindowsL3Adapter target, int targetIndex, string nextHop, int routeMetric)
    {
        desired.BypassRoutes.Add(new WindowsL3OwnedRoute
        {
            AddressFamily = FamilyName(FamilyCode(bypass)),
            DestinationPrefix = bypass.ToString(),
            TargetAlias = target.Name,
            TargetInterfaceIndex = targetIndex,
            TargetInterfaceGuid = target.Guid,
            NextHop = nextHop,
            RouteMetric = routeMetric,
        });
    }

    private static bool IsRelayEndpointBypassPrefix(IpPrefix bypass, IPAddress relay)
    {
        bool relayIpv4 = relay.AddressFamily == AddressFamily.InterNetwork;
        if (bypass.IsIPv4 != relayIpv4) return false;
        int hostLength = relayIpv4 ? 32 : 128;
        return bypass.PrefixLength == hostLength && bypass == IpPrefix.Create(relay, hostLength);
    }

    private static WindowsL3OwnedFirewallRule BuildOwnedFirewallRule(WindowsL3Adapter adapter, WindowsL3AddressRequest address)
    {
        bool ipv4 = address.AddressFamily == "IPv4";
        string protocol = ipv4 ? "ICMPv4" : "ICMPv6";
        int icmpType = ipv4 ? 3 : 1;
        string name = FirewallRulePrefix + FirewallGuidToken(adapter.Guid) + "-" + protocol;
        return new WindowsL3OwnedFirewallRule
        {
            Name = name,
            DisplayName = name,
            Description = FirewallRuleDescription(ipv4),
            Direction = "Inbound",
            Action = "Allow",
            Protocol = protocol,
            IcmpType = icmpType,
            InterfaceAlias = adapter.Name,
            LocalAddress = address.IpAddress,
            Profile = "Any",
            Enabled = true,
        };
    }

    private static string FirewallRuleDescription(bool ipv4)
        => ipv4
            ? "Lingran L3 client inbound ICMPv4 type 3 (Destination Unreachable) allowance scoped to the accepted Wintun lease address."
            : "Lingran L3 client inbound ICMPv6 type 1 (Destination Unreachable) allowance scoped to the accepted Wintun lease address.";

    internal static bool IsExactOwnedFirewallRule(WindowsL3OwnedFirewallRule owned, string ownerPrefix)
    {
        if (owned is null || string.IsNullOrEmpty(ownerPrefix) || string.IsNullOrEmpty(owned.Name)
            || !owned.Name.StartsWith(ownerPrefix, StringComparison.Ordinal))
        {
            return false;
        }
        string suffix = owned.Name[ownerPrefix.Length..];
        bool ipv4;
        string protocol;
        int icmpType;
        if (string.Equals(suffix, "ICMPv4", StringComparison.Ordinal))
        {
            ipv4 = true;
            protocol = "ICMPv4";
            icmpType = 3;
        }
        else if (string.Equals(suffix, "ICMPv6", StringComparison.Ordinal))
        {
            ipv4 = false;
            protocol = "ICMPv6";
            icmpType = 1;
        }
        else
        {
            return false;
        }
        if (!string.Equals(owned.DisplayName, owned.Name, StringComparison.Ordinal)
            || !string.Equals(owned.Description, FirewallRuleDescription(ipv4), StringComparison.Ordinal)
            || !string.Equals(owned.Direction, "Inbound", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(owned.Action, "Allow", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(owned.Protocol, protocol, StringComparison.OrdinalIgnoreCase)
            || owned.IcmpType != icmpType
            || !string.Equals(owned.Profile, "Any", StringComparison.OrdinalIgnoreCase)
            || !owned.Enabled)
        {
            return false;
        }
        if (string.IsNullOrWhiteSpace(owned.InterfaceAlias) || owned.InterfaceAlias.Contains(',')
            || owned.InterfaceAlias.Contains('|') || owned.InterfaceAlias.Any(char.IsControl))
        {
            return false;
        }
        if (!IPAddress.TryParse(owned.LocalAddress, out IPAddress? localAddress)
            || !string.Equals(CanonicalAddress(localAddress), owned.LocalAddress, StringComparison.Ordinal))
        {
            return false;
        }
        return (localAddress.AddressFamily == AddressFamily.InterNetwork) == ipv4;
    }

    internal static string FirewallGuidToken(string guid)
    {
        string normalized = (guid ?? "").Trim().Trim('{', '}').ToUpperInvariant();
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return Convert.ToHexString(hash)[..16].ToLowerInvariant();
    }

    internal static bool FirewallRuleMatches(WindowsL3FirewallRule actual, WindowsL3OwnedFirewallRule owned, string? alternateInterfaceAlias = null)
        => string.Equals(actual.Name, owned.Name, StringComparison.Ordinal)
            && string.Equals(actual.DisplayName, owned.DisplayName, StringComparison.Ordinal)
            && string.Equals(actual.Description, owned.Description, StringComparison.Ordinal)
            && string.Equals(actual.Direction, owned.Direction, StringComparison.OrdinalIgnoreCase)
            && string.Equals(actual.Action, owned.Action, StringComparison.OrdinalIgnoreCase)
            && string.Equals(actual.Protocol, owned.Protocol, StringComparison.OrdinalIgnoreCase)
            && actual.IcmpType == owned.IcmpType
            && (string.Equals(actual.InterfaceAlias, owned.InterfaceAlias, StringComparison.OrdinalIgnoreCase)
                || (alternateInterfaceAlias is not null && string.Equals(actual.InterfaceAlias, alternateInterfaceAlias, StringComparison.OrdinalIgnoreCase)))
            && string.Equals(actual.LocalAddress, owned.LocalAddress, StringComparison.Ordinal)
            && string.Equals(actual.Profile, owned.Profile, StringComparison.OrdinalIgnoreCase)
            && actual.Enabled == owned.Enabled;

    internal static IReadOnlyList<WindowsL3MutationOperation> BuildApplyOperations(WindowsL3Baseline baseline, WindowsL3Desired desired)
    {
        List<WindowsL3MutationOperation> operations = new();
        WindowsL3MutationOperation? op4 = BuildInterfaceApplyOperation(baseline.Ipv4, desired.Ipv4, baseline.Adapter.InterfaceIndex, 4);
        if (op4 is not null) operations.Add(op4);
        WindowsL3MutationOperation? op6 = BuildInterfaceApplyOperation(baseline.Ipv6, desired.Ipv6, baseline.Adapter.InterfaceIndex, 6);
        if (op6 is not null) operations.Add(op6);
        foreach (WindowsL3OwnedAddress address in desired.Addresses)
        {
            operations.Add(new WindowsL3MutationOperation
            {
                Kind = "addAddress",
                AddressFamily = address.AddressFamily,
                IfIndex = address.TargetInterfaceIndex,
                IpAddress = address.IpAddress,
                PrefixLength = address.PrefixLength,
            });
        }
        foreach (WindowsL3OwnedRoute route in desired.BypassRoutes)
        {
            operations.Add(BuildAddRouteOperation(route));
        }
        foreach (WindowsL3OwnedRoute route in desired.CaptureRoutes)
        {
            operations.Add(BuildAddRouteOperation(route));
        }
        foreach (WindowsL3OwnedFirewallRule rule in desired.FirewallRules)
        {
            operations.Add(BuildAddFirewallRuleOperation(rule));
        }
        return operations;
    }

    private static WindowsL3MutationOperation BuildAddFirewallRuleOperation(WindowsL3OwnedFirewallRule rule) => new()
    {
        Kind = "addFirewallRule",
        Name = rule.Name,
        DisplayName = rule.DisplayName,
        Description = rule.Description,
        Direction = rule.Direction,
        Action = rule.Action,
        Protocol = rule.Protocol,
        IcmpType = rule.IcmpType,
        InterfaceAlias = rule.InterfaceAlias,
        LocalAddress = rule.LocalAddress,
        Profile = rule.Profile,
        Enabled = rule.Enabled,
    };

    private static WindowsL3MutationOperation BuildRemoveFirewallRuleOperation(WindowsL3OwnedFirewallRule rule) => new()
    {
        Kind = "removeFirewallRule",
        Name = rule.Name,
        DisplayName = rule.DisplayName,
        Protocol = rule.Protocol,
        IcmpType = rule.IcmpType,
        InterfaceAlias = rule.InterfaceAlias,
        LocalAddress = rule.LocalAddress,
    };

    private static WindowsL3MutationOperation? BuildInterfaceApplyOperation(WindowsL3InterfaceBaseline baseline, WindowsL3InterfaceDesired desired, int interfaceIndex, int family)
    {
        bool changeMtu = baseline.Mtu != desired.Mtu;
        bool changeMetric = baseline.Metric != desired.Metric;
        bool changeDhcp = !string.Equals(baseline.Dhcp, desired.Dhcp, StringComparison.OrdinalIgnoreCase);
        bool changeRouterDiscovery = family == 6 && !string.Equals(baseline.RouterDiscovery, desired.RouterDiscovery, StringComparison.OrdinalIgnoreCase);
        bool changeManaged = family == 6 && !string.Equals(baseline.ManagedAddressConfiguration, desired.ManagedAddressConfiguration, StringComparison.OrdinalIgnoreCase);
        bool changeAutomaticMetric = !string.Equals(baseline.AutomaticMetric, desired.AutomaticMetric, StringComparison.OrdinalIgnoreCase);
        bool changeDad = baseline.DadTransmits != desired.DadTransmits;
        if (!(changeMtu || changeMetric || changeDhcp || changeRouterDiscovery || changeManaged || changeAutomaticMetric || changeDad)) return null;
        return new WindowsL3MutationOperation
        {
            Kind = "setInterface",
            AddressFamily = FamilyName(family),
            IfIndex = interfaceIndex,
            Mtu = changeMtu ? desired.Mtu : null,
            Metric = changeMetric ? desired.Metric : null,
            Dhcp = changeDhcp ? desired.Dhcp : null,
            RouterDiscovery = changeRouterDiscovery ? desired.RouterDiscovery : null,
            ManagedAddressConfiguration = changeManaged ? desired.ManagedAddressConfiguration : null,
            AutomaticMetric = changeAutomaticMetric ? desired.AutomaticMetric : null,
            DadTransmits = changeDad ? desired.DadTransmits : null,
        };
    }

    private static WindowsL3MutationOperation BuildAddRouteOperation(WindowsL3OwnedRoute route) => new()
    {
        Kind = "addRoute",
        AddressFamily = route.AddressFamily,
        DestinationPrefix = route.DestinationPrefix,
        IfIndex = route.TargetInterfaceIndex,
        NextHop = route.NextHop,
        RouteMetric = route.RouteMetric,
    };

    private static WindowsL3MutationOperation BuildRemoveRouteOperation(WindowsL3OwnedRoute route) => new()
    {
        Kind = "removeRoute",
        AddressFamily = route.AddressFamily,
        DestinationPrefix = route.DestinationPrefix,
        IfIndex = route.TargetInterfaceIndex,
        NextHop = route.NextHop,
        RouteMetric = route.RouteMetric,
    };

    internal static IReadOnlyList<WindowsL3MutationOperation> BuildRestoreOperations(WindowsL3Snapshot snapshot, WindowsL3Baseline baseline, WindowsL3Desired desired, WindowsL3Requirements requirements)
    {
        _ = ValidateRequirements(requirements);
        if (!snapshot.FirewallAccessible)
        {
            string detail = string.IsNullOrWhiteSpace(snapshot.FirewallError) ? "unknown error" : snapshot.FirewallError;
            throw new WindowsPlatformBackendException("restore.firewall-unavailable", $"Windows firewall state could not be read before restoring the L3 client TUN transaction ({detail}); refusing to remove routes or addresses while owned firewall allowances cannot be verified.");
        }
        List<WindowsL3MutationOperation> operations = new();
        int tunIndex = baseline.Adapter.InterfaceIndex;
        WindowsL3Adapter? adapter = ResolveOwnedAdapter(snapshot, "restore", baseline.Adapter.Name, tunIndex, baseline.Adapter.Guid);
        if (adapter is not null)
        {
            if (!IsWintun(adapter))
            {
                throw new WindowsPlatformBackendException("restore.interface-kind", $"Cannot restore Windows L3 TUN state: adapter '{adapter.Name}' (interface index {adapter.InterfaceIndex}, GUID {adapter.Guid}) with the journaled identity is no longer a Wintun Userspace Tunnel adapter (description '{adapter.InterfaceDescription}'). Refusing to touch a foreign adapter; the journal is retained.");
            }
        }
        else if (HasAnyStateAtInterface(snapshot, tunIndex))
        {
            throw new WindowsPlatformBackendException("restore.interface-missing", $"Cannot restore Windows L3 TUN state: the journaled Wintun adapter '{baseline.Adapter.Name}' (index {tunIndex}, GUID {baseline.Adapter.Guid}) is missing, but interface state still remains at index {tunIndex}. Refusing to touch state without the recorded adapter identity; the journal is retained.");
        }
        bool tunOwned = adapter is not null;

        string firewallOwnerPrefix = FirewallRulePrefix + FirewallGuidToken(baseline.Adapter.Guid) + "-";
        HashSet<string> desiredFirewallNames = new(StringComparer.Ordinal);
        foreach (WindowsL3OwnedFirewallRule owned in desired.FirewallRules)
        {
            if (!IsExactOwnedFirewallRule(owned, firewallOwnerPrefix) || !desiredFirewallNames.Add(owned.Name))
            {
                throw new WindowsPlatformBackendException("restore.firewall-collision", $"Cannot restore firewall state: the journaled rule '{owned.Name}' (display name '{owned.DisplayName}', description '{owned.Description}', protocol {owned.Protocol}, type {owned.IcmpType}, interface '{owned.InterfaceAlias}', address {owned.LocalAddress}) is not an exact unique owned rule for adapter GUID token '{FirewallGuidToken(baseline.Adapter.Guid)}'. Refusing to remove foreign, malformed, or duplicated firewall state; the journal is retained.");
            }
            WindowsL3FirewallRule? actual = snapshot.FirewallRules.FirstOrDefault(rule => string.Equals(rule.Name, owned.Name, StringComparison.Ordinal));
            if (actual is null) continue;
            if (!FirewallRuleMatches(actual, owned, adapter?.Name))
            {
                throw new WindowsPlatformBackendException("restore.firewall-collision", $"Cannot restore firewall rule '{owned.Name}': the rule is present with a changed identity (display name '{actual.DisplayName}', description '{actual.Description}', protocol {actual.Protocol}, type {actual.IcmpType}, direction {actual.Direction}, action {actual.Action}, interface '{actual.InterfaceAlias}', address {actual.LocalAddress}, profile {actual.Profile}, enabled {actual.Enabled}). Refusing to delete changed or foreign firewall state; the journal is retained.");
            }
            operations.Add(BuildRemoveFirewallRuleOperation(owned));
        }
        WindowsL3FirewallRule? unexpectedFirewallRule = snapshot.FirewallRules.FirstOrDefault(rule => rule.Name.StartsWith(firewallOwnerPrefix, StringComparison.Ordinal) && !desiredFirewallNames.Contains(rule.Name));
        if (unexpectedFirewallRule is not null)
        {
            throw new WindowsPlatformBackendException("restore.firewall-collision", $"Cannot restore firewall state: an unexpected owned-prefix rule '{unexpectedFirewallRule.Name}' is present that is not recorded in this journal. Refusing to delete unrecorded state; the journal is retained.");
        }

        if (tunOwned)
        {
            for (int index = desired.CaptureRoutes.Count - 1; index >= 0; index--)
            {
                WindowsL3OwnedRoute capture = desired.CaptureRoutes[index];
                IpPrefix prefix = IpPrefix.Parse(capture.DestinationPrefix);
                List<WindowsL3Route> candidates = snapshot.Routes.Where(route => route.InterfaceIndex == adapter!.InterfaceIndex && route.Prefix == prefix).ToList();
                List<WindowsL3Route> exact = candidates.Where(route => RouteMatches(route, capture)).ToList();
                if (exact.Count != 0)
                {
                    operations.Add(BuildRemoveRouteOperation(capture));
                }
                else if (candidates.Count != 0)
                {
                    throw new WindowsPlatformBackendException("restore.route-collision", $"Cannot restore capture route {capture.DestinationPrefix} on '{adapter!.Name}': the prefix is present with a changed or foreign identity. Refusing to delete changed or foreign routing state; the journal is retained.");
                }
            }
        }

        for (int index = desired.BypassRoutes.Count - 1; index >= 0; index--)
        {
            WindowsL3OwnedRoute bypass = desired.BypassRoutes[index];
            IpPrefix prefix = IpPrefix.Parse(bypass.DestinationPrefix);
            WindowsL3Adapter? target = ResolveOwnedAdapter(snapshot, "restore.route-target", bypass.TargetAlias, bypass.TargetInterfaceIndex, bypass.TargetInterfaceGuid);
            if (target is null)
            {
                if (snapshot.Routes.Any(route => route.InterfaceIndex == bypass.TargetInterfaceIndex && route.Prefix == prefix))
                {
                    throw new WindowsPlatformBackendException("restore.route-target-missing", $"Cannot restore bypass route {bypass.DestinationPrefix}: its journaled adapter '{bypass.TargetAlias}' (index {bypass.TargetInterfaceIndex}, GUID {bypass.TargetInterfaceGuid}) is missing, but routing state for that prefix remains at the index. Refusing to remove a route without the recorded target identity; the journal is retained.");
                }
                continue;
            }
            if (IsWintun(target))
            {
                throw new WindowsPlatformBackendException("restore.route-target", $"Cannot restore bypass route {bypass.DestinationPrefix}: target '{target.Name}' at interface index {target.InterfaceIndex} (journaled as '{bypass.TargetAlias}') is now a Wintun adapter. Refusing to remove a route from a TUN; the journal is retained.");
            }
            List<WindowsL3Route> candidates = snapshot.Routes.Where(route => route.InterfaceIndex == target.InterfaceIndex && route.Prefix == prefix).ToList();
            List<WindowsL3Route> exact = candidates.Where(route => RouteMatches(route, bypass)).ToList();
            if (exact.Count != 0)
            {
                operations.Add(BuildRemoveRouteOperation(bypass));
            }
            else if (candidates.Count != 0)
            {
                throw new WindowsPlatformBackendException("restore.route-collision", $"Cannot restore bypass route {bypass.DestinationPrefix} on '{target.Name}' (journaled as '{bypass.TargetAlias}'): the prefix is present with a changed or foreign identity. Refusing to delete changed or foreign routing state; the journal is retained.");
            }
        }

        if (tunOwned)
        {
            for (int index = desired.Addresses.Count - 1; index >= 0; index--)
            {
                WindowsL3OwnedAddress owned = desired.Addresses[index];
                IPAddress address = IPAddress.Parse(owned.IpAddress);
                List<WindowsL3Address> candidates = snapshot.Addresses
                    .Where(candidate => candidate.InterfaceIndex == adapter!.InterfaceIndex
                        && candidate.AddressFamily == owned.AddressFamily
                        && candidate.Address.Equals(address))
                    .ToList();
                bool exact = candidates.Any(candidate => candidate.PrefixLength == owned.PrefixLength);
                if (exact)
                {
                    operations.Add(new WindowsL3MutationOperation
                    {
                        Kind = "removeAddress",
                        AddressFamily = owned.AddressFamily,
                        IfIndex = owned.TargetInterfaceIndex,
                        IpAddress = owned.IpAddress,
                        PrefixLength = owned.PrefixLength,
                    });
                }
                else if (candidates.Count != 0)
                {
                    throw new WindowsPlatformBackendException("restore.address-collision", $"Cannot restore lease IPv{FamilyCode(owned.AddressFamily)} address {owned.IpAddress}/{owned.PrefixLength} on '{owned.TargetAlias}': the address exists with a different prefix length. Refusing to delete foreign or changed address state; the journal is retained.");
                }
            }

            foreach (int family in new[] { 4, 6 })
            {
                WindowsL3IpInterface? current = FindIpInterface(snapshot, adapter!.InterfaceIndex, FamilyName(family));
                if (current is null) throw new WindowsPlatformBackendException("restore.interface-missing", $"Cannot restore interface settings: IPv{family} NetIPInterface record for '{adapter!.Name}' is missing.");
                WindowsL3InterfaceBaseline baseRow = family == 4 ? baseline.Ipv4 : baseline.Ipv6;
                WindowsL3InterfaceDesired desiredRow = family == 4 ? desired.Ipv4 : desired.Ipv6;
                WindowsL3MutationOperation? restoreOp = BuildInterfaceRestoreOperation(current, baseRow, desiredRow, adapter!.InterfaceIndex, family);
                if (restoreOp is not null) operations.Add(restoreOp);
            }
        }
        return operations;
    }

    private static WindowsL3MutationOperation? BuildInterfaceRestoreOperation(WindowsL3IpInterface current, WindowsL3InterfaceBaseline baseline, WindowsL3InterfaceDesired desired, int interfaceIndex, int family)
    {
        ValidateAllowedInt(current.Mtu, baseline.Mtu, desired.Mtu, "MTU", family);
        ValidateAllowedInt(current.Metric, baseline.Metric, desired.Metric, "interface metric", family);
        ValidateAllowedString(current.Dhcp, baseline.Dhcp, desired.Dhcp, "DHCP setting", family);
        ValidateAllowedString(current.AutomaticMetric, baseline.AutomaticMetric, desired.AutomaticMetric, "automatic metric setting", family);
        if (family == 6)
        {
            ValidateAllowedString(current.RouterDiscovery, baseline.RouterDiscovery, desired.RouterDiscovery, "router discovery setting", family);
            ValidateAllowedString(current.ManagedAddressConfiguration, baseline.ManagedAddressConfiguration, desired.ManagedAddressConfiguration, "managed address configuration setting", family);
        }
        bool restoreMtu = current.Mtu != baseline.Mtu;
        bool restoreMetric = current.Metric != baseline.Metric;
        bool restoreDhcp = !string.Equals(current.Dhcp, baseline.Dhcp, StringComparison.OrdinalIgnoreCase);
        bool restoreAutomatic = !string.Equals(current.AutomaticMetric, baseline.AutomaticMetric, StringComparison.OrdinalIgnoreCase);
        bool restoreRouterDiscovery = family == 6 && !string.Equals(current.RouterDiscovery, baseline.RouterDiscovery, StringComparison.OrdinalIgnoreCase);
        bool restoreManaged = family == 6 && !string.Equals(current.ManagedAddressConfiguration, baseline.ManagedAddressConfiguration, StringComparison.OrdinalIgnoreCase);
        if (!(restoreMtu || restoreMetric || restoreDhcp || restoreAutomatic || restoreRouterDiscovery || restoreManaged)) return null;
        return new WindowsL3MutationOperation
        {
            Kind = "setInterface",
            AddressFamily = FamilyName(family),
            IfIndex = interfaceIndex,
            Mtu = restoreMtu ? checked((int)baseline.Mtu) : null,
            Metric = restoreMetric ? baseline.Metric : null,
            Dhcp = restoreDhcp ? baseline.Dhcp : null,
            RouterDiscovery = restoreRouterDiscovery ? baseline.RouterDiscovery : null,
            ManagedAddressConfiguration = restoreManaged ? baseline.ManagedAddressConfiguration : null,
            AutomaticMetric = restoreAutomatic ? baseline.AutomaticMetric : null,
        };
    }

    private static void ValidateAllowedInt(long current, long baseline, int desired, string field, int family)
    {
        if (current != baseline && current != desired)
        {
            throw new WindowsPlatformBackendException("restore.interface-collision", $"Cannot restore IPv{family} {field}: current value {current} is neither the journaled baseline {baseline} nor the applied value {desired}. Refusing to overwrite a concurrent change; the journal is retained.");
        }
    }

    private static void ValidateAllowedString(string current, string baseline, string desired, string field, int family)
    {
        if (!string.Equals(current, baseline, StringComparison.OrdinalIgnoreCase) && !string.Equals(current, desired, StringComparison.OrdinalIgnoreCase))
        {
            throw new WindowsPlatformBackendException("restore.interface-collision", $"Cannot restore IPv{family} {field}: current value '{current}' is neither the journaled baseline '{baseline}' nor the applied value '{desired}'. Refusing to overwrite a concurrent change; the journal is retained.");
        }
    }

    internal static void PostVerifyApply(WindowsL3Snapshot snapshot, WindowsL3Baseline baseline, WindowsL3Desired desired, WindowsL3Requirements requirements)
    {
        ParsedRequirements parsed = ValidateRequirements(requirements);
        HashSet<int> compactFamilies = ComputeCompactCaptureFamilies(parsed);
        if (!snapshot.FirewallAccessible)
        {
            string detail = string.IsNullOrWhiteSpace(snapshot.FirewallError) ? "unknown error" : snapshot.FirewallError;
            throw Verify("write.apply-verify", $"Windows firewall state could not be read after applying the transaction ({detail}); refusing to accept an unverified firewall allowance.");
        }
        WindowsL3Adapter adapter = ResolveOwnedAdapter(snapshot, "write.apply-verify", baseline.Adapter.Name, baseline.Adapter.InterfaceIndex, baseline.Adapter.Guid)
            ?? throw Verify("write.apply-verify", $"The Wintun adapter '{baseline.Adapter.Name}' (index {baseline.Adapter.InterfaceIndex}, GUID {baseline.Adapter.Guid}) disappeared while applying the transaction.");
        if (!IsWintun(adapter))
        {
            throw Verify("write.apply-verify", $"The adapter '{adapter.Name}' with journaled identity (index {adapter.InterfaceIndex}, GUID {adapter.Guid}) is no longer a Wintun Userspace Tunnel adapter after applying the transaction.");
        }
        if (!IsUp(adapter)) throw Verify("write.apply-verify", $"The Wintun adapter '{adapter.Name}' is no longer Up after applying the transaction (status '{adapter.Status}').");
        VerifyInterfaceAfterApply(snapshot, adapter, desired.Ipv4, 4);
        VerifyInterfaceAfterApply(snapshot, adapter, desired.Ipv6, 6);

        List<WindowsL3Address> tunAddresses = snapshot.Addresses.Where(address => address.InterfaceIndex == adapter.InterfaceIndex).ToList();
        foreach (WindowsL3OwnedAddress owned in desired.Addresses)
        {
            IPAddress expected = IPAddress.Parse(owned.IpAddress);
            bool found = tunAddresses.Any(address => address.AddressFamily == owned.AddressFamily && address.Address.Equals(expected) && address.PrefixLength == owned.PrefixLength);
            if (!found) throw Verify("write.apply-verify", $"Lease IPv{FamilyCode(owned.AddressFamily)} address {owned.IpAddress}/{owned.PrefixLength} is missing from Wintun adapter '{adapter.Name}' after applying the transaction.");
        }
        foreach (WindowsL3Address actual in tunAddresses)
        {
            bool owned = desired.Addresses.Any(owned => owned.AddressFamily == actual.AddressFamily && owned.IpAddress == CanonicalAddress(actual.Address) && owned.PrefixLength == actual.PrefixLength);
            bool baselineAuto = baseline.Addresses.Any(auto => auto.AddressFamily == actual.AddressFamily && auto.IpAddress == CanonicalAddress(actual.Address) && auto.PrefixLength == actual.PrefixLength);
            if (!owned && !baselineAuto && !IsAllowedAutoBaselineAddress(actual))
            {
                throw Verify("write.apply-verify", $"Wintun adapter '{adapter.Name}' has an unexpected IPv{FamilyCode(actual.AddressFamily)} address {CanonicalAddress(actual.Address)}/{actual.PrefixLength} after applying the transaction (prefix origin '{actual.PrefixOrigin}', suffix origin '{actual.SuffixOrigin}'). Refusing to accept an address outside the accepted lease and OS auto baseline.");
            }
        }

        List<WindowsL3Route> tunRoutes = snapshot.Routes.Where(route => route.InterfaceIndex == adapter.InterfaceIndex).ToList();
        foreach (WindowsL3OwnedRoute capture in desired.CaptureRoutes)
        {
            if (!tunRoutes.Any(route => RouteMatches(route, capture)))
            {
                throw Verify("write.apply-verify", $"Capture route {capture.DestinationPrefix} via '{capture.TargetAlias}' (next hop {capture.NextHop}, metric {capture.RouteMetric}) is missing from the Wintun adapter after applying the transaction.");
            }
        }
        foreach (WindowsL3Route route in tunRoutes)
        {
            if (desired.CaptureRoutes.Any(capture => RouteMatches(route, capture))) continue;
            if (baseline.TunRoutes.Any(existing => RouteModelMatches(route, existing))) continue;
            if (string.Equals(route.Protocol, "Local", StringComparison.OrdinalIgnoreCase)) continue;
            throw Verify("write.apply-verify", $"Wintun adapter '{adapter.Name}' has unexpected route {route.Prefix} (next hop {CanonicalAddress(route.NextHop)}, metric {route.RouteMetric}, protocol {route.Protocol}) after applying the transaction.");
        }
        foreach ((_, IpPrefix bypass) in parsed.Bypasses.Where(bypass => desired.BypassDecisions.Any(decision => decision.Prefix == bypass.ToString())))
        {
            foreach (WindowsL3Route route in tunRoutes)
            {
                if (route.Prefix.IsIPv4 != bypass.IsIPv4) continue;
                if (desired.CaptureRoutes.Any(capture => RouteMatches(route, capture))) continue;
                if (string.Equals(route.Protocol, "Local", StringComparison.OrdinalIgnoreCase)) continue;
                if (IpPrefixMath.Intersect([route.Prefix], [bypass]).Length != 0)
                {
                    throw Verify("write.apply-verify", $"Non-local Wintun route {route.Prefix} overlaps protected bypass prefix {bypass} after applying the transaction. Refusing to leave a capture loop.");
                }
            }
        }
        foreach (WindowsL3OwnedRoute bypass in desired.BypassRoutes)
        {
            WindowsL3Adapter target = ResolveOwnedAdapter(snapshot, "write.apply-verify.route-target", bypass.TargetAlias, bypass.TargetInterfaceIndex, bypass.TargetInterfaceGuid)
                ?? throw Verify("write.apply-verify", $"Bypass route {bypass.DestinationPrefix} targets '{bypass.TargetAlias}' (index {bypass.TargetInterfaceIndex}, GUID {bypass.TargetInterfaceGuid}), which disappeared while applying the transaction.");
            if (IsWintun(target))
            {
                throw Verify("write.apply-verify", $"Bypass route {bypass.DestinationPrefix} target '{target.Name}' (journaled as '{bypass.TargetAlias}', index {target.InterfaceIndex}) changed kind to a Wintun adapter while applying the transaction.");
            }
            if (!snapshot.Routes.Any(route => RouteMatches(route, bypass)))
            {
                throw Verify("write.apply-verify", $"Bypass route {bypass.DestinationPrefix} via '{target.Name}' (next hop {bypass.NextHop}, metric {bypass.RouteMetric}) is missing after applying the transaction.");
            }
        }
        foreach (int family in compactFamilies)
        {
            IpPrefix familyDefault = family == 4 ? IpPrefix.IPv4All : IpPrefix.IPv6All;
            WindowsL3OwnedRoute captureDefault = desired.CaptureRoutes.SingleOrDefault(capture => FamilyCode(capture.AddressFamily) == family && capture.DestinationPrefix == familyDefault.ToString())
                ?? throw Verify("write.apply-verify", $"The compact IPv{family} default capture route {familyDefault} is missing from the desired state after applying the transaction.");
            WindowsL3Route tunDefault = tunRoutes.FirstOrDefault(route => RouteMatches(route, captureDefault))
                ?? throw Verify("write.apply-verify", $"The compact IPv{family} default capture route {familyDefault} on '{adapter.Name}' is missing after applying the transaction.");
            int tunEffective = checked(GetInterfaceMetric(snapshot, adapter.InterfaceIndex, family) + tunDefault.RouteMetric);
            foreach (WindowsL3Route existing in snapshot.Routes.Where(route => route.InterfaceIndex != adapter.InterfaceIndex && route.Prefix == familyDefault))
            {
                int existingEffective = checked(GetInterfaceMetric(snapshot, existing.InterfaceIndex, family) + existing.RouteMetric);
                if (existingEffective <= tunEffective)
                {
                    throw Verify("write.apply-verify", $"Existing non-target IPv{family} default route on interface index {existing.InterfaceIndex} has effective metric {existingEffective}, which is not worse than compact capture default effective metric {tunEffective}. Refusing a capture route that cannot win route selection.");
                }
            }
            foreach (WindowsL3Route existing in snapshot.Routes.Where(route => route.InterfaceIndex != adapter.InterfaceIndex && route.Prefix.IsIPv4 == familyDefault.IsIPv4 && route.Prefix.PrefixLength > 0))
            {
                if (!IsWhollyInsideAnyBypass(existing.Prefix, parsed.Bypasses))
                {
                    throw Verify("write.apply-verify", $"Existing non-target route {existing.Prefix} on interface index {existing.InterfaceIndex} is more specific than the compact IPv{family} default capture {familyDefault} but outside every protected bypass prefix, so it would leak those destinations past the tunnel after applying the transaction.");
                }
            }
            foreach ((_, IpPrefix bypass) in parsed.Bypasses.Where(bypass => FamilyCode(bypass.Prefix) == family))
            {
                IpPrefix[] covering = snapshot.Routes
                    .Where(route => route.InterfaceIndex != adapter.InterfaceIndex && route.Prefix.IsIPv4 == bypass.IsIPv4 && route.Prefix.PrefixLength > 0)
                    .Select(route => route.Prefix)
                    .ToArray();
                if (!IsCoveredByRoutes(bypass, covering))
                {
                    throw Verify("write.apply-verify", $"Protected bypass prefix {bypass} is not fully covered by non-Wintun routes more specific than the compact IPv{family} default capture after applying the transaction. Refusing a configuration that would route bypass traffic through the tunnel.");
                }
            }
        }
        foreach (WindowsL3OwnedFirewallRule owned in desired.FirewallRules)
        {
            WindowsL3FirewallRule? actual = snapshot.FirewallRules.FirstOrDefault(rule => string.Equals(rule.Name, owned.Name, StringComparison.Ordinal));
            if (actual is null)
            {
                throw Verify("write.apply-verify", $"Owned firewall allowance '{owned.Name}' ({owned.Protocol} type {owned.IcmpType} on '{owned.InterfaceAlias}' for lease address {owned.LocalAddress}) is missing after applying the transaction.");
            }
            if (!FirewallRuleMatches(actual, owned))
            {
                throw Verify("write.apply-verify", $"Owned firewall allowance '{owned.Name}' does not match the journaled identity after applying the transaction (display name '{actual.DisplayName}', description '{actual.Description}', protocol {actual.Protocol}, type {actual.IcmpType}, direction {actual.Direction}, action {actual.Action}, interface '{actual.InterfaceAlias}', address {actual.LocalAddress}, profile {actual.Profile}, enabled {actual.Enabled}).");
            }
        }
    }

    private static void VerifyInterfaceAfterApply(WindowsL3Snapshot snapshot, WindowsL3Adapter adapter, WindowsL3InterfaceDesired desired, int family)
    {
        WindowsL3IpInterface row = FindIpInterface(snapshot, adapter.InterfaceIndex, FamilyName(family))
            ?? throw Verify("write.apply-verify", $"IPv{family} NetIPInterface record for '{adapter.Name}' is missing after applying the transaction.");
        if (!IsConnected(row)) throw Verify("write.apply-verify", $"IPv{family} interface '{adapter.Name}' is not Connected after applying the transaction (state '{row.ConnectionState}').");
        if (row.Mtu != desired.Mtu) throw Verify("write.apply-verify", $"IPv{family} MTU for '{adapter.Name}' is {row.Mtu}, expected accepted lease MTU {desired.Mtu}.");
        if (row.Metric != desired.Metric) throw Verify("write.apply-verify", $"IPv{family} interface metric for '{adapter.Name}' is {row.Metric}, expected {desired.Metric}.");
        if (!string.Equals(row.Dhcp, desired.Dhcp, StringComparison.OrdinalIgnoreCase)) throw Verify("write.apply-verify", $"IPv{family} DHCP setting for '{adapter.Name}' is '{row.Dhcp}', expected '{desired.Dhcp}'.");
        if (!string.Equals(row.AutomaticMetric, desired.AutomaticMetric, StringComparison.OrdinalIgnoreCase)) throw Verify("write.apply-verify", $"IPv{family} automatic metric setting for '{adapter.Name}' is '{row.AutomaticMetric}', expected '{desired.AutomaticMetric}'.");
        if (family == 6)
        {
            if (!string.Equals(row.RouterDiscovery, desired.RouterDiscovery, StringComparison.OrdinalIgnoreCase)) throw Verify("write.apply-verify", $"IPv6 router discovery for '{adapter.Name}' is '{row.RouterDiscovery}', expected '{desired.RouterDiscovery}'.");
            if (!string.Equals(row.ManagedAddressConfiguration, desired.ManagedAddressConfiguration, StringComparison.OrdinalIgnoreCase)) throw Verify("write.apply-verify", $"IPv6 managed address configuration for '{adapter.Name}' is '{row.ManagedAddressConfiguration}', expected '{desired.ManagedAddressConfiguration}'.");
        }
    }

    internal static void PostVerifyRestore(WindowsL3Snapshot snapshot, WindowsL3Baseline baseline, WindowsL3Desired desired)
    {
        if (!snapshot.FirewallAccessible)
        {
            string detail = string.IsNullOrWhiteSpace(snapshot.FirewallError) ? "unknown error" : snapshot.FirewallError;
            throw Verify("write.restore-verify", $"Windows firewall state could not be read after rollback ({detail}); refusing to claim rollback with unverified owned firewall allowances.");
        }
        int tunIndex = baseline.Adapter.InterfaceIndex;
        WindowsL3Adapter? adapter = ResolveOwnedAdapter(snapshot, "write.restore-verify", baseline.Adapter.Name, tunIndex, baseline.Adapter.Guid);
        if (adapter is not null)
        {
            if (!IsWintun(adapter))
            {
                throw Verify("write.restore-verify", $"The adapter '{adapter.Name}' with journaled identity (index {adapter.InterfaceIndex}, GUID {adapter.Guid}) is no longer a Wintun Userspace Tunnel adapter after rollback.");
            }
            WindowsL3Adapter owner = adapter;
            List<WindowsL3Route> tunRoutes = snapshot.Routes.Where(route => route.InterfaceIndex == owner.InterfaceIndex).ToList();
            foreach (WindowsL3OwnedRoute capture in desired.CaptureRoutes)
            {
                if (tunRoutes.Any(route => RouteMatches(route, capture)))
                {
                    throw Verify("write.restore-verify", $"Owned capture route {capture.DestinationPrefix} on '{owner.Name}' is still present after rollback.");
                }
            }
            List<WindowsL3Address> tunAddresses = snapshot.Addresses.Where(address => address.InterfaceIndex == owner.InterfaceIndex).ToList();
            foreach (WindowsL3OwnedAddress owned in desired.Addresses)
            {
                IPAddress expected = IPAddress.Parse(owned.IpAddress);
                if (tunAddresses.Any(address => address.AddressFamily == owned.AddressFamily && address.Address.Equals(expected) && address.PrefixLength == owned.PrefixLength))
                {
                    throw Verify("write.restore-verify", $"Owned lease IPv{FamilyCode(owned.AddressFamily)} address {owned.IpAddress}/{owned.PrefixLength} on '{owner.Name}' is still present after rollback.");
                }
            }
            VerifyInterfaceAfterRestore(snapshot, owner, baseline.Ipv4, 4);
            VerifyInterfaceAfterRestore(snapshot, owner, baseline.Ipv6, 6);
        }
        else if (HasAnyStateAtInterface(snapshot, tunIndex))
        {
            throw Verify("write.restore-verify", $"The journaled Wintun adapter '{baseline.Adapter.Name}' (index {tunIndex}, GUID {baseline.Adapter.Guid}) is missing, but interface routes/addresses/rows still remain at index {tunIndex} after rollback.");
        }
        foreach (WindowsL3OwnedRoute bypass in desired.BypassRoutes)
        {
            WindowsL3Adapter? target = ResolveOwnedAdapter(snapshot, "write.restore-verify.route-target", bypass.TargetAlias, bypass.TargetInterfaceIndex, bypass.TargetInterfaceGuid);
            if (target is not null && IsWintun(target))
            {
                throw Verify("write.restore-verify", $"Bypass route {bypass.DestinationPrefix} target '{target.Name}' (journaled as '{bypass.TargetAlias}', index {target.InterfaceIndex}) is a Wintun adapter after rollback.");
            }
            if (snapshot.Routes.Any(route => RouteMatches(route, bypass)))
            {
                throw Verify("write.restore-verify", $"Owned bypass route {bypass.DestinationPrefix} on '{bypass.TargetAlias}' is still present after rollback.");
            }
        }
        string firewallOwnerPrefix = FirewallRulePrefix + FirewallGuidToken(baseline.Adapter.Guid) + "-";
        foreach (WindowsL3OwnedFirewallRule owned in desired.FirewallRules)
        {
            if (snapshot.FirewallRules.Any(rule => string.Equals(rule.Name, owned.Name, StringComparison.Ordinal)))
            {
                throw Verify("write.restore-verify", $"Owned firewall allowance '{owned.Name}' is still present after rollback.");
            }
        }
        WindowsL3FirewallRule? remainingFirewallRule = snapshot.FirewallRules.FirstOrDefault(rule => rule.Name.StartsWith(firewallOwnerPrefix, StringComparison.Ordinal));
        if (remainingFirewallRule is not null)
        {
            throw Verify("write.restore-verify", $"An owned-prefix firewall rule '{remainingFirewallRule.Name}' is still present after rollback.");
        }
    }

    private static void VerifyInterfaceAfterRestore(WindowsL3Snapshot snapshot, WindowsL3Adapter adapter, WindowsL3InterfaceBaseline baseline, int family)
    {
        WindowsL3IpInterface row = FindIpInterface(snapshot, adapter.InterfaceIndex, FamilyName(family))
            ?? throw Verify("write.restore-verify", $"IPv{family} NetIPInterface record for '{adapter.Name}' is missing after rollback.");
        if (row.Mtu != baseline.Mtu) throw Verify("write.restore-verify", $"IPv{family} MTU for '{adapter.Name}' is {row.Mtu}, expected restored baseline {baseline.Mtu}.");
        if (row.Metric != baseline.Metric) throw Verify("write.restore-verify", $"IPv{family} interface metric for '{adapter.Name}' is {row.Metric}, expected restored baseline {baseline.Metric}.");
        if (!string.Equals(row.Dhcp, baseline.Dhcp, StringComparison.OrdinalIgnoreCase)) throw Verify("write.restore-verify", $"IPv{family} DHCP setting for '{adapter.Name}' is '{row.Dhcp}', expected restored baseline '{baseline.Dhcp}'.");
        if (!string.Equals(row.AutomaticMetric, baseline.AutomaticMetric, StringComparison.OrdinalIgnoreCase)) throw Verify("write.restore-verify", $"IPv{family} automatic metric setting for '{adapter.Name}' is '{row.AutomaticMetric}', expected restored baseline '{baseline.AutomaticMetric}'.");
        if (family == 6)
        {
            if (!string.Equals(row.RouterDiscovery, baseline.RouterDiscovery, StringComparison.OrdinalIgnoreCase)) throw Verify("write.restore-verify", $"IPv6 router discovery for '{adapter.Name}' is '{row.RouterDiscovery}', expected restored baseline '{baseline.RouterDiscovery}'.");
            if (!string.Equals(row.ManagedAddressConfiguration, baseline.ManagedAddressConfiguration, StringComparison.OrdinalIgnoreCase)) throw Verify("write.restore-verify", $"IPv6 managed address configuration for '{adapter.Name}' is '{row.ManagedAddressConfiguration}', expected restored baseline '{baseline.ManagedAddressConfiguration}'.");
        }
    }

    internal static bool RouteMatches(WindowsL3Route route, WindowsL3OwnedRoute owned)
    {
        return route.AddressFamily == owned.AddressFamily
            && route.Prefix.ToString() == owned.DestinationPrefix
            && route.InterfaceIndex == owned.TargetInterfaceIndex
            && string.Equals(CanonicalAddress(route.NextHop), owned.NextHop, StringComparison.Ordinal)
            && route.RouteMetric == owned.RouteMetric
            && string.Equals(route.Protocol, NetMgmtProtocol, StringComparison.Ordinal);
    }

    internal static bool RouteModelMatches(WindowsL3Route route, WindowsL3RouteModel model)
    {
        return route.AddressFamily == model.AddressFamily
            && route.Prefix.ToString() == model.DestinationPrefix
            && route.InterfaceIndex == model.InterfaceIndex
            && CanonicalAddress(route.NextHop) == model.NextHop
            && route.RouteMetric == model.RouteMetric
            && string.Equals(route.Protocol, model.Protocol, StringComparison.Ordinal);
    }

    internal static WindowsL3RouteModel ToRouteModel(WindowsL3Route route) => new()
    {
        AddressFamily = route.AddressFamily,
        DestinationPrefix = route.Prefix.ToString(),
        InterfaceIndex = route.InterfaceIndex,
        NextHop = CanonicalAddress(route.NextHop),
        RouteMetric = route.RouteMetric,
        Protocol = route.Protocol,
    };

    private static WindowsL3InterfaceBaseline ToInterfaceBaseline(WindowsL3IpInterface row) => new()
    {
        AddressFamily = row.AddressFamily,
        InterfaceIndex = row.InterfaceIndex,
        Mtu = row.Mtu,
        Metric = row.Metric,
        ConnectionState = row.ConnectionState,
        Dhcp = row.Dhcp,
        RouterDiscovery = row.RouterDiscovery,
        AutomaticMetric = row.AutomaticMetric,
        ManagedAddressConfiguration = row.ManagedAddressConfiguration,
        OtherStatefulConfiguration = row.OtherStatefulConfiguration,
        DadTransmits = row.DadTransmits,
    };

    private static WindowsL3AddressBaseline ToAddressBaseline(WindowsL3Address address) => new()
    {
        AddressFamily = address.AddressFamily,
        IpAddress = CanonicalAddress(address.Address),
        PrefixLength = address.PrefixLength,
        PrefixOrigin = address.PrefixOrigin,
        SuffixOrigin = address.SuffixOrigin,
        AddressState = address.AddressState,
        SkipAsSource = address.SkipAsSource,
    };

    private static void SortAddresses(List<WindowsL3AddressBaseline> addresses)
    {
        addresses.Sort((left, right) =>
        {
            int cmp = FamilyCode(left.AddressFamily).CompareTo(FamilyCode(right.AddressFamily));
            if (cmp != 0) return cmp;
            cmp = string.CompareOrdinal(left.IpAddress, right.IpAddress);
            if (cmp != 0) return cmp;
            return left.PrefixLength.CompareTo(right.PrefixLength);
        });
    }

    private static void SortRoutes(List<WindowsL3RouteModel> routes)
    {
        routes.Sort((left, right) =>
        {
            int cmp = FamilyCode(left.AddressFamily).CompareTo(FamilyCode(right.AddressFamily));
            if (cmp != 0) return cmp;
            cmp = left.InterfaceIndex.CompareTo(right.InterfaceIndex);
            if (cmp != 0) return cmp;
            cmp = string.CompareOrdinal(left.DestinationPrefix, right.DestinationPrefix);
            if (cmp != 0) return cmp;
            cmp = string.CompareOrdinal(left.NextHop, right.NextHop);
            if (cmp != 0) return cmp;
            cmp = left.RouteMetric.CompareTo(right.RouteMetric);
            if (cmp != 0) return cmp;
            return string.CompareOrdinal(left.Protocol, right.Protocol);
        });
    }

    internal static bool IsWintun(WindowsL3Adapter adapter)
    {
        return adapter.DriverDescription.StartsWith("Wintun Userspace Tunnel", StringComparison.OrdinalIgnoreCase)
            || string.Equals(adapter.ComponentId, "Wintun", StringComparison.OrdinalIgnoreCase)
            || adapter.InterfaceDescription.StartsWith("Wintun Userspace Tunnel", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsWintun(WindowsL3AdapterModel adapter)
    {
        return adapter.DriverDescription.StartsWith("Wintun Userspace Tunnel", StringComparison.OrdinalIgnoreCase)
            || string.Equals(adapter.ComponentId, "Wintun", StringComparison.OrdinalIgnoreCase)
            || adapter.InterfaceDescription.StartsWith("Wintun Userspace Tunnel", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsLocalSpecial(IpPrefix prefix)
    {
        foreach (IpPrefix special in SpecialBypassPrefixes)
        {
            if (special.IsIPv4 == prefix.IsIPv4 && IpPrefixMath.Intersect([prefix], [special]).Length != 0) return true;
        }
        return false;
    }

    private static bool IsAllowedAutoBaselineAddress(WindowsL3Address address)
    {
        if (address.AddressFamily == "IPv6" && address.PrefixLength == 64 && IsInside(address.Address, "fe80::/10")
            && (string.Equals(address.PrefixOrigin, "WellKnown", StringComparison.OrdinalIgnoreCase) || string.Equals(address.SuffixOrigin, "Link", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }
        if (address.AddressFamily == "IPv4" && address.PrefixLength == 16 && IsInside(address.Address, "169.254.0.0/16")
            && (string.Equals(address.PrefixOrigin, "WellKnown", StringComparison.OrdinalIgnoreCase) || string.Equals(address.SuffixOrigin, "Link", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }
        return false;
    }

    private static bool IsInside(IPAddress address, string prefixText)
    {
        IpPrefix prefix = IpPrefix.Parse(prefixText);
        if (prefix.IsIPv4 != (address.AddressFamily == AddressFamily.InterNetwork)) return false;
        IpPrefix host = IpPrefix.Create(address, prefix.AddressBitLength);
        return IpPrefixMath.Intersect([host], [prefix]).Length != 0;
    }

    private static bool IsMoreSpecificThan(IpPrefix candidate, IpPrefix parent)
    {
        return candidate.PrefixLength > parent.PrefixLength
            && candidate.IsIPv4 == parent.IsIPv4
            && IpPrefixMath.Intersect([candidate], [parent]).Length != 0;
    }

    private sealed record PhysicalPath(WindowsL3Adapter Adapter, WindowsL3IpInterface Interface, WindowsL3Route Route);

    private sealed record OnLinkBypassPath(WindowsL3Adapter Adapter, WindowsL3IpInterface Interface);

    private static bool IsLoopbackAdapter(WindowsL3Adapter adapter)
        => adapter.Name.Contains("Loopback", StringComparison.OrdinalIgnoreCase)
            || adapter.InterfaceDescription.Contains("Loopback", StringComparison.OrdinalIgnoreCase)
            || adapter.DriverDescription.Contains("Loopback", StringComparison.OrdinalIgnoreCase);

    private static OnLinkBypassPath SelectOnLinkBypassPath(WindowsL3Snapshot snapshot, int tunInterfaceIndex, int family)
    {
        List<OnLinkBypassPath> candidates = new();
        foreach (WindowsL3Adapter candidate in snapshot.Adapters)
        {
            if (candidate.InterfaceIndex == tunInterfaceIndex || candidate.InterfaceIndex <= 0) continue;
            if (IsWintun(candidate) || IsLoopbackAdapter(candidate)) continue;
            if (string.IsNullOrWhiteSpace(candidate.Guid) || !IsUp(candidate)) continue;
            WindowsL3IpInterface? row = FindIpInterface(snapshot, candidate.InterfaceIndex, FamilyName(family));
            if (row is null || !IsActive(candidate, row)) continue;
            if (!string.Equals(candidate.Name, row.InterfaceAlias, StringComparison.OrdinalIgnoreCase))
            {
                throw new WindowsPlatformBackendException("snapshot.incomplete", $"Adapter alias '{candidate.Name}' and IP interface alias '{row.InterfaceAlias}' disagree for interface index {candidate.InterfaceIndex}.");
            }
            candidates.Add(new OnLinkBypassPath(candidate, row));
        }
        if (candidates.Count == 0)
        {
            throw new WindowsPlatformBackendException("route.no-bypass-path", $"No active non-Wintun IPv{family} adapter exists to carry an on-link bypass route. Refusing to install a compact default capture route that would absorb protected bypass destinations.");
        }
        return candidates
            .OrderBy(candidate => candidate.Interface.Metric)
            .ThenBy(candidate => candidate.Adapter.InterfaceIndex)
            .ThenBy(candidate => candidate.Adapter.Name, StringComparer.OrdinalIgnoreCase)
            .First();
    }

    private static PhysicalPath SelectPhysicalPath(WindowsL3Snapshot snapshot, int tunInterfaceIndex, int family)
    {
        IpPrefix all = family == 4 ? IpPrefix.IPv4All : IpPrefix.IPv6All;
        List<WindowsL3Route> candidates = snapshot.Routes.Where(route => route.Prefix == all && route.InterfaceIndex != tunInterfaceIndex).ToList();
        if (candidates.Count == 0)
        {
            throw new WindowsPlatformBackendException("route.no-physical-default", $"No non-target IPv{family} default route exists to preserve the bypass path. Refusing to install bypass routes without a verified original default path.");
        }
        List<(WindowsL3Route Route, int EffectiveMetric)> measured = candidates
            .Select(route => (Route: route, EffectiveMetric: checked(GetInterfaceMetric(snapshot, route.InterfaceIndex, family) + route.RouteMetric)))
            .ToList();
        int best = measured.Min(item => item.EffectiveMetric);
        List<(WindowsL3Route Route, int EffectiveMetric)> winners = measured.Where(item => item.EffectiveMetric == best).ToList();
        if (winners.Count != 1)
        {
            throw new WindowsPlatformBackendException("route.ambiguous-default", $"Found {winners.Count} non-target IPv{family} default routes tied at effective metric {best}. Refusing to choose a bypass path without a unique original default.");
        }
        WindowsL3Route chosen = winners[0].Route;
        WindowsL3Adapter adapter = snapshot.Adapters.FirstOrDefault(candidate => candidate.InterfaceIndex == chosen.InterfaceIndex)
            ?? throw new WindowsPlatformBackendException("snapshot.incomplete", $"The original IPv{family} default route references interface index {chosen.InterfaceIndex}, which has no adapter record.");
        if (IsWintun(adapter))
        {
            throw new WindowsPlatformBackendException("route.physical-is-wintun", $"The best non-target IPv{family} default route is on Wintun interface '{adapter.Name}'. Refusing to install bypass routes on another Wintun interface.");
        }
        if (string.IsNullOrWhiteSpace(adapter.Guid))
        {
            throw new WindowsPlatformBackendException("route.physical-identity-missing", $"The original IPv{family} default path '{adapter.Name}' at interface index {adapter.InterfaceIndex} has no InterfaceGuid. Refusing to install bypass routes without a stable target identity.");
        }
        WindowsL3IpInterface row = FindIpInterface(snapshot, chosen.InterfaceIndex, FamilyName(family))
            ?? throw new WindowsPlatformBackendException("snapshot.incomplete", $"The original IPv{family} default route references interface index {chosen.InterfaceIndex}, which has no IPv{family} NetIPInterface record.");
        if (!IsActive(adapter, row))
        {
            throw new WindowsPlatformBackendException("route.physical-not-active", $"The lowest-effective-metric non-Wintun IPv{family} default path '{adapter.Name}' is not active (adapter status '{adapter.Status}', connection state '{row.ConnectionState}'). Refusing to prepare bypass routes through an inactive original path.");
        }
        if (!string.Equals(adapter.Name, row.InterfaceAlias, StringComparison.OrdinalIgnoreCase))
        {
            throw new WindowsPlatformBackendException("snapshot.incomplete", $"Adapter alias '{adapter.Name}' and IP interface alias '{row.InterfaceAlias}' disagree for interface index {chosen.InterfaceIndex}.");
        }
        IPAddress noGateway = family == 4 ? IPAddress.Any : IPAddress.IPv6Any;
        if (chosen.NextHop.Equals(noGateway))
        {
            throw new WindowsPlatformBackendException("route.no-physical-gateway", $"The original IPv{family} default route on '{adapter.Name}' has no gateway next hop ({CanonicalAddress(chosen.NextHop)}). Refusing to install bypass routes through an on-link/no-gateway path.");
        }
        return new PhysicalPath(adapter, row, chosen);
    }

    private static int GetInterfaceMetric(WindowsL3Snapshot snapshot, int interfaceIndex, int family)
    {
        WindowsL3IpInterface row = FindIpInterface(snapshot, interfaceIndex, FamilyName(family))
            ?? throw new WindowsPlatformBackendException("snapshot.incomplete", $"Route references interface index {interfaceIndex}, which has no IPv{family} NetIPInterface record.");
        return row.Metric;
    }

    private static WindowsL3Adapter? FindAdapter(WindowsL3Snapshot snapshot, string alias)
        => snapshot.Adapters.FirstOrDefault(adapter => string.Equals(adapter.Name, alias, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Resolves a journaled adapter target by recorded interface GUID and interface index. The alias is display metadata
    /// only and may change. Returns null only when the recorded target is provably absent from this snapshot (no GUID
    /// match and no adapter at the recorded index); callers must then prove no owned state remains before skipping it.
    /// Reused indexes, reindexed GUIDs, duplicate GUIDs, and missing recorded GUIDs fail closed.
    /// </summary>
    private static WindowsL3Adapter? ResolveOwnedAdapter(WindowsL3Snapshot snapshot, string operation, string expectedAlias, int expectedIndex, string expectedGuid)
    {
        if (expectedIndex <= 0 || string.IsNullOrWhiteSpace(expectedGuid))
        {
            throw new WindowsPlatformBackendException(operation + ".adapter-identity", $"The journaled target '{expectedAlias}' at interface index {expectedIndex} has no valid recorded interface GUID. Refusing to resolve owned state by alias or by a possibly reused index; the journal is retained.");
        }
        List<WindowsL3Adapter> byGuid = snapshot.Adapters.Where(adapter => GuidEquals(adapter.Guid, expectedGuid)).ToList();
        if (byGuid.Count > 1)
        {
            throw new WindowsPlatformBackendException(operation + ".adapter-ambiguous", $"More than one adapter reports the journaled interface GUID {expectedGuid} for '{expectedAlias}' (index {expectedIndex}). Refusing to choose an ownership target; the journal is retained.");
        }
        if (byGuid.Count == 1)
        {
            WindowsL3Adapter match = byGuid[0];
            if (match.InterfaceIndex != expectedIndex)
            {
                throw new WindowsPlatformBackendException(operation + ".adapter-reindexed", $"The adapter with journaled GUID {expectedGuid} for '{expectedAlias}' moved from interface index {expectedIndex} to {match.InterfaceIndex} (current alias '{match.Name}'). Refusing to retarget owned state across a reindex; the journal is retained.");
            }
            return match;
        }
        WindowsL3Adapter? occupant = snapshot.Adapters.FirstOrDefault(adapter => adapter.InterfaceIndex == expectedIndex);
        if (occupant is not null)
        {
            throw new WindowsPlatformBackendException(operation + ".adapter-replaced", $"The journaled target '{expectedAlias}' (interface index {expectedIndex}, GUID {expectedGuid}) is missing, and interface index {expectedIndex} is now occupied by '{occupant.Name}' (GUID '{occupant.Guid}'). Refusing to touch a replacement adapter that reused the index; the journal is retained.");
        }
        return null;
    }

    private static bool HasAnyStateAtInterface(WindowsL3Snapshot snapshot, int interfaceIndex)
        => snapshot.IpInterfaces.Any(row => row.InterfaceIndex == interfaceIndex)
            || snapshot.Addresses.Any(address => address.InterfaceIndex == interfaceIndex)
            || snapshot.Routes.Any(route => route.InterfaceIndex == interfaceIndex);


    private static WindowsL3IpInterface? FindIpInterface(WindowsL3Snapshot snapshot, int interfaceIndex, string familyName)
        => snapshot.IpInterfaces.FirstOrDefault(row => row.InterfaceIndex == interfaceIndex && row.AddressFamily == familyName);

    private static void ValidateInterfaceAlias(WindowsL3Adapter adapter, WindowsL3IpInterface row)
    {
        if (!string.Equals(adapter.Name, row.InterfaceAlias, StringComparison.OrdinalIgnoreCase))
        {
            throw new WindowsPlatformBackendException("snapshot.incomplete", $"Adapter alias '{adapter.Name}' and IPv{FamilyCode(row.AddressFamily)} interface alias '{row.InterfaceAlias}' disagree for interface index {adapter.InterfaceIndex}.");
        }
    }

    private static void ValidateInterfaceScalars(WindowsL3Adapter adapter, WindowsL3IpInterface row)
    {
        if (row.Mtu is < 1 or > 65535)
        {
            throw new WindowsPlatformBackendException("interface.mtu-invalid", $"The Wintun adapter '{adapter.Name}' reports an invalid IPv{FamilyCode(row.AddressFamily)} MTU {row.Mtu.ToString(CultureInfo.InvariantCulture)}.");
        }
        if (row.Metric is < 1 or > 65535)
        {
            throw new WindowsPlatformBackendException("interface.metric-invalid", $"The Wintun adapter '{adapter.Name}' reports an invalid IPv{FamilyCode(row.AddressFamily)} interface metric {row.Metric.ToString(CultureInfo.InvariantCulture)}.");
        }
    }

    private static bool IsUp(WindowsL3Adapter adapter) => string.Equals(adapter.Status, "Up", StringComparison.OrdinalIgnoreCase);
    private static bool IsConnected(WindowsL3IpInterface row) => string.Equals(row.ConnectionState, "Connected", StringComparison.OrdinalIgnoreCase);
    private static bool IsActive(WindowsL3Adapter adapter, WindowsL3IpInterface row) => IsUp(adapter) && IsConnected(row);

    private static bool IsUnicast(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> bytes = stackalloc byte[4];
            return address.TryWriteBytes(bytes, out int written) && written == 4 && bytes[0] != 0 && bytes[0] < 224;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return !address.Equals(IPAddress.IPv6Any) && !address.IsIPv6Multicast && !address.IsIPv4MappedToIPv6;
        }
        return false;
    }

    private static bool GuidEquals(string actual, string expected)
    {
        if (string.IsNullOrWhiteSpace(actual) || string.IsNullOrWhiteSpace(expected)) return false;
        string normalizedActual = actual.Trim().Trim('{', '}');
        string normalizedExpected = expected.Trim().Trim('{', '}');
        return string.Equals(normalizedActual, normalizedExpected, StringComparison.OrdinalIgnoreCase);
    }

    internal static void ValidateAlias(string? alias, string parameterName)
    {
        if (string.IsNullOrWhiteSpace(alias) || alias.Length > 127 || alias != alias.Trim() || alias.Contains('|') || alias.Any(char.IsControl))
        {
            throw new ArgumentException("A Windows Wintun adapter alias must be non-empty, at most 127 characters, trimmed, and must not contain control characters or '|'.", parameterName);
        }
    }

    internal static string CanonicalAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return new IPAddress(address.GetAddressBytes()).ToString();
        }
        return address.ToString();
    }

    internal static IPAddress StripScope(IPAddress address)
        => address.AddressFamily == AddressFamily.InterNetworkV6 ? new IPAddress(address.GetAddressBytes()) : address;

    internal static int FamilyCode(string? family) => family switch
    {
        "IPv4" => 4,
        "IPv6" => 6,
        _ => throw new WindowsPlatformBackendException("plan.family", $"Unsupported address family '{family}'; only IPv4 and IPv6 are accepted."),
    };

    internal static int FamilyCode(IpPrefix prefix) => prefix.IsIPv4 ? 4 : prefix.IsIPv6 ? 6 : throw new WindowsPlatformBackendException("plan.family", "Unsupported IP prefix family; only IPv4 and IPv6 are accepted.");

    internal static int ParseFamilyName(string? family) => FamilyCode(family);
    internal static string FamilyName(int family) => family == 4 ? "IPv4" : family == 6 ? "IPv6" : throw new WindowsPlatformBackendException("plan.family", $"Unsupported address family code {family}.");

    private static AddressFamily ExpectedFamily(int family) => family == 4 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;

    private static IpPrefix ParseRequiredPrefix(string text, string kind)
    {
        if (!IpPrefix.TryParse(text, out IpPrefix prefix) || prefix.ToString() != text)
        {
            throw new WindowsPlatformBackendException("plan.prefix", $"The Windows L3 {kind} prefix '{text}' is not a canonical IPv4/IPv6 CIDR prefix.");
        }
        return prefix;
    }

    private static WindowsPlatformBackendException Verify(string operation, string message) => new(operation, message);
}
