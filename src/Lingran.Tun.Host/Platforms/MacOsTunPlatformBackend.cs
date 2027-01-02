using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text.RegularExpressions;
using Lingran.SplitTun.Addressing;
using Lingran.Tun.Platform;
using Lingran.SplitTun.Platform;

namespace Lingran.Tun.Host.Platforms;

/// <summary>Failure of a macOS client TUN plan, readback, write or collision check.</summary>
public sealed class MacOsTunPlatformBackendException : Exception
{
    public string Operation { get; }

    public MacOsTunPlatformBackendException(string operation, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Operation = operation;
    }
}

/// <summary>
/// macOS utun route/address adapter for the platform-neutral SplitTun plan. Prepare is read-only and rejects foreign
/// interface kinds, existing addresses, exact route collisions, overlapping routes on the owned utun and unsafe
/// bypass paths before any mutation. It applies the lease MTU (1280..1500), explicit /32 IPv4 and /128 IPv6 addresses,
/// protection/relay bypass routes through the pre-existing non-TUN path, and the plan's capture routes.
/// Default routes are never replaced: even a defensive 0/0 capture requirement is expressed as two /1 routes.
/// When the semantic captures and bypasses partition a complete address family, the adapter compacts the hundreds of
/// host-carved capture prefixes into the two local /1 half-default routes for that family and realizes every bypass as
/// a more-specific non-TUN route installed first. That compact form is selected only when the route table shows it is
/// safe to do so; otherwise the adapter falls back to the carved effective capture routes. Existing exact bypass routes
/// are left untouched and unowned. All commands use absolute tool paths and an argument vector without a shell; DNS and
/// system proxy settings are never touched. The adapter requires a canonical kernel-assigned utunN name, which the
/// caller obtains from MacOsUtunDevice rather than assuming utun0.
/// </summary>
public sealed class MacOsTunPlatformBackend : ITunPlatformBackend
{
    public const string DefaultRoutePath = "/sbin/route";
    public const string DefaultIfconfigPath = "/sbin/ifconfig";
    public const string DefaultNetstatPath = "/usr/sbin/netstat";
    public const string PlatformIdentifier = "macos-tun";

    internal const string LinkMtuArea = "macos.link.mtu";
    internal const string AddressV4Area = "macos.address.v4";
    internal const string AddressV6Area = "macos.address.v6";
    internal const string RouteV4Area = "macos.route.v4";
    internal const string RouteV6Area = "macos.route.v6";

    private const int MinL3Mtu = 1280;
    private const int MaxL3Mtu = 1500;
    private const string CaptureRole = "capture";
    private const string CompactCaptureRole = "compact";
    private const string BypassRole = "bypass";

    private static readonly Regex InterfaceHeaderPattern = new(
        @"^(?<name>[^\s:]+):\s+flags=(?<flags>[0-9A-Fa-fx]+)<(?<names>[^>]*)>\s+mtu\s+(?<mtu>\d+)(?:\s|$)",
        RegexOptions.CultureInvariant);
    private static readonly Regex Ipv4LinePattern = new(
        @"^\s*inet\s+(?<address>\d{1,3}(?:\.\d{1,3}){3})(?:/(?<cidr>\d+))?(?:\s+-->\s+\S+)?\s+netmask\s+(?<mask>0x[0-9A-Fa-f]+|\d{1,3}(?:\.\d{1,3}){3})(?:\s|$)",
        RegexOptions.CultureInvariant);
    private static readonly Regex Ipv6LinePattern = new(
        @"^\s*inet6\s+(?<address>[0-9A-Fa-f:]+)(?:%[^\s]+)?(?:/(?<cidr>\d+))?(?:\s+prefixlen\s+(?<length>\d+))?(?:\s|$)",
        RegexOptions.CultureInvariant);
    private static readonly Regex FlagsPattern = new(@"^[A-Za-z]+$", RegexOptions.CultureInvariant);

    private readonly ICommandRunner _runner;
    private readonly string _routePath;
    private readonly string _ifconfigPath;
    private readonly string _netstatPath;

    public MacOsTunPlatformBackend(
        string routePath = DefaultRoutePath,
        string ifconfigPath = DefaultIfconfigPath,
        string netstatPath = DefaultNetstatPath)
        : this(new SystemCommandRunner(), routePath, ifconfigPath, netstatPath, requireMacOS: true)
    {
    }

    private MacOsTunPlatformBackend(
        ICommandRunner runner,
        string routePath,
        string ifconfigPath,
        string netstatPath,
        bool requireMacOS)
    {
        ArgumentNullException.ThrowIfNull(runner);
        if (requireMacOS && !OperatingSystem.IsMacOS())
            throw new PlatformNotSupportedException("The macOS utun route/address TUN platform backend can only be used on macOS.");
        ValidateToolPath(routePath, nameof(routePath));
        ValidateToolPath(ifconfigPath, nameof(ifconfigPath));
        ValidateToolPath(netstatPath, nameof(netstatPath));
        _runner = runner;
        _routePath = routePath;
        _ifconfigPath = ifconfigPath;
        _netstatPath = netstatPath;
    }

    /// <summary>Creates a backend over an injected command runner for deterministic tests on any host OS.</summary>
    public static MacOsTunPlatformBackend CreateForTesting(
        ICommandRunner runner,
        string routePath = DefaultRoutePath,
        string ifconfigPath = DefaultIfconfigPath,
        string netstatPath = DefaultNetstatPath)
        => new(runner, routePath, ifconfigPath, netstatPath, requireMacOS: false);

    public string PlatformId => PlatformIdentifier;


    private ValueTask<CommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
        => _runner.RunAsync(new CommandRequest(executable, ImmutableArray.CreateRange(arguments)), cancellationToken);

    private static void ValidateToolPath(string path, string parameterName)
    {
        if (string.IsNullOrWhiteSpace(path) || path[0] != '/' || path.Length < 2 || path[1] == '/'
            || path.Any(static c => char.IsControl(c) || char.IsWhiteSpace(c)))
            throw new ArgumentException("A macOS tool path must be an absolute POSIX path without whitespace or control characters.", parameterName);
    }

    public async ValueTask<PlatformChangeSet> PrepareAsync(PlatformTunPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        cancellationToken.ThrowIfCancellationRequested();
        TunInterfaceRequest requested = plan.Interface
            ?? throw BackendFailure("plan.invalid", "The platform plan has no TUN interface request.");
        ValidateInterfaceName(requested.Name);
        if (requested.Mtu is < MinL3Mtu or > MaxL3Mtu)
            throw BackendFailure("plan.mtu", $"The macOS L3 TUN MTU must be between {MinL3Mtu} and {MaxL3Mtu}; observed {requested.Mtu}.");
        ValidateAddress(requested.IPv4Address, AddressFamily.InterNetwork, nameof(TunInterfaceRequest.IPv4Address));
        ValidateAddress(requested.IPv6Address, AddressFamily.InterNetworkV6, nameof(TunInterfaceRequest.IPv6Address));

        List<ConcreteRequirement> carvedCaptures = BuildConcreteCaptureRequirements(plan);
        List<PlatformRouteRequirement> bypasses = ValidateBypassRequirements(plan);
        HashSet<AddressFamily> activeFamilies = carvedCaptures.Select(static item => item.Prefix.Family).ToHashSet();
        foreach (AddressFamily family in activeFamilies)
        {
            if (family == AddressFamily.InterNetwork && requested.IPv4Address is null)
                throw BackendFailure("plan.address", "The plan captures IPv4 but does not request an IPv4 TUN address.");
            if (family == AddressFamily.InterNetworkV6 && requested.IPv6Address is null)
                throw BackendFailure("plan.address", "The plan captures IPv6 but does not request an IPv6 TUN address.");
        }

        IfaceSnapshot iface = await ReadInterfaceAsync(requested.Name, cancellationToken).ConfigureAwait(false);
        if (!iface.IsPointToPoint)
            throw BackendFailure("interface.kind", $"The interface '{requested.Name}' is not a macOS utun point-to-point interface. Refusing to configure a foreign link.");

        if (requested.IPv4Address is not null && iface.Addresses.Any(static address => address.Family == AddressFamily.InterNetwork))
            throw BackendFailure("address.collision", $"The utun interface '{requested.Name}' already has IPv4 address state '{FormatAddresses(iface, AddressFamily.InterNetwork)}'. Refusing to adopt or replace an existing address.");
        if (requested.IPv6Address is not null && iface.Addresses.Any(static address => address.Family == AddressFamily.InterNetworkV6))
            throw BackendFailure("address.collision", $"The utun interface '{requested.Name}' already has IPv6 address state '{FormatAddresses(iface, AddressFamily.InterNetworkV6)}'. Refusing to adopt or replace an existing address.");

        Dictionary<AddressFamily, IReadOnlyList<RouteEntry>> routes = new();
        foreach (AddressFamily family in activeFamilies)
            routes[family] = await ReadRoutesAsync(family, cancellationToken).ConfigureAwait(false);

        // A full-family partition (effective captures plus protected bypasses cover the whole family) can be realized
        // as two local /1 capture halves instead of the host-route-carved effective capture prefixes. The compact form is
        // chosen only when the observed route table proves every bypass can stay outside those /1 routes and no
        // pre-existing route outside a bypass would be swallowed; otherwise the carved realization below is used.
        HashSet<AddressFamily> compactFamilies = ComputeCompactFullTunnelFamilies(plan, routes, requested.Name, bypasses);

        // Capture preflight: never replace an exact foreign route and never accept an existing route on the owned
        // utun or a more-specific foreign subnet inside the intended capture prefix (which would silently punch a hole).
        // Compact families already applied these rules while selecting compact; the /1 checks below re-assert them.
        foreach (ConcreteRequirement capture in carvedCaptures)
        {
            if (compactFamilies.Contains(capture.Prefix.Family))
                continue;
            IReadOnlyList<RouteEntry> familyRoutes = routes[capture.Prefix.Family];
            foreach (RouteEntry route in familyRoutes)
            {
                if (route.Prefix == capture.Prefix)
                    throw BackendFailure("route.collision", $"An existing route for capture prefix {capture.Prefix} is already present via '{route.Interface}' (gateway {route.Gateway}). Refusing to replace or share ownership of an existing route.");
                if (string.Equals(route.Interface, requested.Name, StringComparison.Ordinal) && route.Prefix.Overlaps(capture.Prefix))
                    throw BackendFailure("route.collision", $"The utun interface '{requested.Name}' already owns route {route.Prefix}, which overlaps capture prefix {capture.Prefix}.");
                if (capture.Prefix.IsSupersetOf(route.Prefix) && route.Prefix.PrefixLength > capture.Prefix.PrefixLength)
                    throw BackendFailure("route.collision", $"Existing route {route.Prefix} via '{route.Interface}' is more specific than capture prefix {capture.Prefix} and would create an uncaptured hole. Refusing to prepare an ambiguous capture.");
            }
        }
        foreach (AddressFamily compactFamily in compactFamilies)
        {
            foreach (IpPrefix half in CompactHalves(compactFamily))
            {
                foreach (RouteEntry route in routes[compactFamily])
                {
                    if (route.Prefix == half)
                        throw BackendFailure("route.collision", $"An existing route for compact half-default capture {half} is already present via '{route.Interface}' (gateway {route.Gateway}). Refusing to replace or share ownership of an existing route.");
                    if (string.Equals(route.Interface, requested.Name, StringComparison.Ordinal))
                        throw BackendFailure("route.collision", $"The utun interface '{requested.Name}' already owns route {route.Prefix}, which overlaps compact half-default capture {half}.");
                    if (half.IsSupersetOf(route.Prefix) && route.Prefix.PrefixLength > half.PrefixLength && !IsWhollyInsideAnyBypass(route.Prefix, bypasses))
                        throw BackendFailure("route.collision", $"Existing route {route.Prefix} via '{route.Interface}' is more specific than compact capture {half} and outside every protected bypass prefix. Refusing to prepare a leaking capture.");
                }
            }
        }

        ImmutableArray<PlatformResourceChange>.Builder changes = ImmutableArray.CreateBuilder<PlatformResourceChange>();
        string observedMtu = iface.Mtu.ToString(CultureInfo.InvariantCulture);
        string desiredMtu = requested.Mtu.ToString(CultureInfo.InvariantCulture);
        changes.Add(Change(new PlatformResourceKey(LinkMtuArea, requested.Name + "|" + observedMtu + "|" + desiredMtu), desiredMtu));

        if (requested.IPv4Address is not null)
        {
            string prefix = HostPrefix(requested.IPv4Address).ToString();
            string resource = requested.Name + "|" + prefix;
            changes.Add(Change(new PlatformResourceKey(AddressV4Area, resource), prefix));
        }
        if (requested.IPv6Address is not null)
        {
            string prefix = HostPrefix(requested.IPv6Address).ToString();
            string resource = requested.Name + "|" + prefix;
            changes.Add(Change(new PlatformResourceKey(AddressV6Area, resource), prefix));
        }

        // Bypass routes are installed before capture routes. Existing exact bypass routes are already safe and are
        // deliberately left foreign/unowned. A missing bypass route is realized through the most-specific pre-existing
        // covering non-TUN path so it cannot alter the default route or any other foreign route. In compact mode every
        // bypass is covered by a more-specific non-TUN route before the /1 capture halves are installed.
        foreach (PlatformRouteRequirement bypass in bypasses)
        {
            AddressFamily family = bypass.Prefix.Family;
            if (!activeFamilies.Contains(family))
                continue;
            IReadOnlyList<RouteEntry> familyRoutes = routes[family];
            foreach (RouteEntry route in familyRoutes)
            {
                if (string.Equals(route.Interface, requested.Name, StringComparison.Ordinal) && route.Prefix.Overlaps(bypass.Prefix))
                    throw BackendFailure("route.collision", $"The utun interface '{requested.Name}' already has route {route.Prefix}, which overlaps protected bypass prefix {bypass.Prefix}. Refusing to prepare an unsafe bypass path.");
            }
            if (familyRoutes.Any(route => route.Prefix == bypass.Prefix))
                continue;
            bool compact = compactFamilies.Contains(family);
            RouteModel? model;
            try
            {
                model = SelectBypassModel(familyRoutes, bypass.Prefix, requested.Name);
            }
            catch (MacOsTunPlatformBackendException exception) when (
                !compact
                && (exception.Operation is "route.ambiguous-original" or "route.unsupported-original")
                && !carvedCaptures.Any(capture => capture.Prefix.Overlaps(bypass.Prefix)))
            {
                // A machine can legitimately have several pre-existing default/original paths (for example multiple
                // runner or VPN utun interfaces). When the effective capture prefixes do not cover this bypass at all,
                // the original routing table already keeps it outside our TUN, so leave every original path untouched.
                // If a capture prefix does overlap the bypass, the exception above propagates: we refuse to guess an
                // original path rather than capture protected traffic. Compact families never take this branch: their
                // candidate /1 captures cover every bypass, so an ambiguous original path falls back to carved planning.
                continue;
            }
            if (model is null)
            {
                // Omitting a bypass route is safe only when no effective capture route can send the prefix to
                // utun. If a defensive default-capture expansion overlaps this bypass requirement and there is
                // no pre-existing non-TUN path to mirror, fail closed instead of silently capturing protected traffic.
                if (compact || carvedCaptures.Any(capture => capture.Prefix.Overlaps(bypass.Prefix)))
                {
                    throw BackendFailure("route.bypass-unrealizable",
                        $"Bypass prefix {bypass.Prefix} is covered by a capture route but has no pre-existing non-TUN route to mirror; refusing to install an unsafe capture.");
                }
                continue;
            }
            string resource = RouteResourceName(model);
            changes.Add(Change(new PlatformResourceKey(RouteArea(model.Family), resource), resource));
        }

        foreach (AddressFamily family in activeFamilies)
        {
            if (!compactFamilies.Contains(family))
                continue;
            foreach (IpPrefix half in CompactHalves(family))
            {
                var model = new RouteModel(CompactCaptureRole, half, requested.Name, true, null, null);
                string resource = RouteResourceName(model);
                changes.Add(Change(new PlatformResourceKey(RouteArea(family), resource), resource));
            }
        }
        foreach (ConcreteRequirement capture in carvedCaptures)
        {
            if (compactFamilies.Contains(capture.Prefix.Family))
                continue;
            var model = new RouteModel(CaptureRole, capture.Prefix, requested.Name, true, null, null);
            string resource = RouteResourceName(model);
            changes.Add(Change(new PlatformResourceKey(RouteArea(model.Family), resource), resource));
        }

        int v4Captures = compactFamilies.Contains(AddressFamily.InterNetwork) ? 2 : carvedCaptures.Count(static item => item.Prefix.IsIPv4);
        int v6Captures = compactFamilies.Contains(AddressFamily.InterNetworkV6) ? 2 : carvedCaptures.Count(static item => item.Prefix.IsIPv6);
        return new PlatformChangeSet
        {
            Description = $"macOS utun plan for '{requested.Name}' (MTU {desiredMtu}; IPv4 capture routes: {v4Captures}; IPv6 capture routes: {v6Captures}; compact full-tunnel half-defaults: IPv4={compactFamilies.Contains(AddressFamily.InterNetwork)}, IPv6={compactFamilies.Contains(AddressFamily.InterNetworkV6)}; bypass requirements: {bypasses.Count}; existing routes/defaults and DNS/proxy settings are not replaced).",
            Changes = changes.ToImmutable(),
        };
    }

    private static List<ConcreteRequirement> BuildConcreteCaptureRequirements(PlatformTunPlan plan)
    {
        var result = new List<ConcreteRequirement>();
        var seen = new HashSet<IpPrefix>();
        foreach (PlatformRouteRequirement requirement in plan.CaptureRoutes)
        {
            if (requirement is null || requirement.Purpose != PlatformRoutePurpose.Capture)
                throw BackendFailure("plan.capture", "CaptureRoutes contains a null entry or an entry whose purpose is not Capture.");
            IpPrefix prefix = requirement.Prefix;
            if (prefix.Network is null || (prefix.Family != AddressFamily.InterNetwork && prefix.Family != AddressFamily.InterNetworkV6))
                throw BackendFailure("plan.capture", "CaptureRoutes contains an uninitialized or unsupported prefix.");
            if (prefix.PrefixLength == 0)
            {
                // Never install or replace a default route on macOS. Two /1 routes cover the same address family
                // while leaving both existing default route entries (and every more-specific route) untouched.
                int halfLength = 1;
                IpPrefix lower = IpPrefix.Create(prefix.Network, halfLength);
                byte[] lowerBytes = lower.Network.GetAddressBytes();
                byte[] upperBytes = (byte[])lowerBytes.Clone();
                upperBytes[0] |= 0x80;
                IpPrefix upper = IpPrefix.Create(new IPAddress(upperBytes), halfLength);
                AddConcrete(result, seen, lower, requirement);
                AddConcrete(result, seen, upper, requirement);
            }
            else
            {
                AddConcrete(result, seen, prefix, requirement);
            }
        }
        return result;
    }

    private static void AddConcrete(List<ConcreteRequirement> result, HashSet<IpPrefix> seen, IpPrefix prefix, PlatformRouteRequirement source)
    {
        if (!seen.Add(prefix))
            throw BackendFailure("plan.capture", $"CaptureRoutes contains duplicate concrete capture prefix {prefix}.");
        result.Add(new ConcreteRequirement(prefix, source));
    }

    private static List<PlatformRouteRequirement> ValidateBypassRequirements(PlatformTunPlan plan)
    {
        var result = new List<PlatformRouteRequirement>();
        var seen = new HashSet<IpPrefix>();
        foreach (PlatformRouteRequirement requirement in plan.BypassRoutes)
        {
            if (requirement is null || requirement.Purpose != PlatformRoutePurpose.Bypass)
                throw BackendFailure("plan.bypass", "BypassRoutes contains a null entry or an entry whose purpose is not Bypass.");
            IpPrefix prefix = requirement.Prefix;
            if (prefix.Network is null || (prefix.Family != AddressFamily.InterNetwork && prefix.Family != AddressFamily.InterNetworkV6))
                throw BackendFailure("plan.bypass", "BypassRoutes contains an uninitialized or unsupported prefix.");
            if (!seen.Add(prefix))
                throw BackendFailure("plan.bypass", $"BypassRoutes contains duplicate prefix {prefix}.");
            foreach (PlatformRouteRequirement capture in plan.CaptureRoutes)
            {
                if (capture.Prefix.Overlaps(prefix))
                    throw BackendFailure("plan.bypass", $"Capture requirement {capture.Prefix} overlaps protected bypass prefix {prefix}; refusing to prepare an unsafe plan.");
            }
            result.Add(requirement);
        }
        return result;
    }

    private static IpPrefix[] CompactHalves(AddressFamily family)
        => family == AddressFamily.InterNetwork
            ? [IpPrefix.Parse("0.0.0.0/1"), IpPrefix.Parse("128.0.0.0/1")]
            : [IpPrefix.Parse("::/1"), IpPrefix.Parse("8000::/1")];

    private static bool IsWhollyInsideAnyBypass(IpPrefix prefix, IEnumerable<PlatformRouteRequirement> bypasses)
    {
        foreach (PlatformRouteRequirement bypass in bypasses)
        {
            if (bypass.Prefix.IsIPv4 == prefix.IsIPv4
                && bypass.Prefix.PrefixLength <= prefix.PrefixLength
                && bypass.Prefix.IsSupersetOf(prefix))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Selects complete address families whose captures and bypasses partition the family and whose observed route
    /// table makes the two /1 half-defaults safe: the target utun is clean, every pre-existing non-default route lies
    /// inside a protected bypass, and every bypass is either an existing exact route or has one unique non-TUN original
    /// path. Anything else keeps the carved effective capture routes, which already exclude every bypass prefix.
    /// </summary>
    private static HashSet<AddressFamily> ComputeCompactFullTunnelFamilies(
        PlatformTunPlan plan,
        IReadOnlyDictionary<AddressFamily, IReadOnlyList<RouteEntry>> routes,
        string targetInterface,
        IReadOnlyList<PlatformRouteRequirement> bypasses)
    {
        HashSet<AddressFamily> compact = [];
        foreach (AddressFamily family in new[] { AddressFamily.InterNetwork, AddressFamily.InterNetworkV6 })
        {
            IpPrefix familyAll = family == AddressFamily.InterNetwork ? IpPrefix.IPv4All : IpPrefix.IPv6All;
            IpPrefix[] captures = plan.CaptureRoutes
                .Where(requirement => requirement.Prefix.Family == family)
                .Select(static requirement => requirement.Prefix)
                .ToArray();
            if (captures.Length == 0)
                continue;
            PlatformRouteRequirement[] familyBypasses = bypasses
                .Where(requirement => requirement.Prefix.Family == family)
                .ToArray();
            if (IpPrefixMath.Subtract([familyAll], captures.Concat(familyBypasses.Select(static requirement => requirement.Prefix))).Length != 0)
                continue;
            IReadOnlyList<RouteEntry> familyRoutes = routes[family];
            if (familyRoutes.Any(route => string.Equals(route.Interface, targetInterface, StringComparison.Ordinal)))
                continue;
            bool eligible = true;
            foreach (RouteEntry route in familyRoutes)
            {
                if (route.Prefix.PrefixLength == 0)
                    continue;
                if (IsWhollyInsideAnyBypass(route.Prefix, familyBypasses))
                    continue;
                eligible = false;
                break;
            }
            if (!eligible)
                continue;
            foreach (PlatformRouteRequirement bypass in familyBypasses)
            {
                RouteEntry[] exact = familyRoutes.Where(route => route.Prefix == bypass.Prefix).ToArray();
                if (exact.Length > 0)
                {
                    if (exact.Length != 1 || IsUnusableRoute(exact[0]))
                    {
                        eligible = false;
                        break;
                    }
                    try
                    {
                        _ = DescribeBypassModel(exact[0], bypass.Prefix, targetInterface);
                    }
                    catch (MacOsTunPlatformBackendException exception) when (exception.Operation is "route.unsupported-original" or "route.collision")
                    {
                        eligible = false;
                        break;
                    }
                    continue;
                }
                RouteModel? model;
                try
                {
                    model = SelectBypassModel(familyRoutes, bypass.Prefix, targetInterface);
                }
                catch (MacOsTunPlatformBackendException exception) when (exception.Operation is "route.ambiguous-original" or "route.unsupported-original")
                {
                    model = null;
                }
                if (model is null)
                {
                    eligible = false;
                    break;
                }
            }
            if (eligible)
                compact.Add(family);
        }
        return compact;
    }

    private static RouteModel? SelectBypassModel(IReadOnlyList<RouteEntry> routes, IpPrefix bypass, string targetInterface)
    {
        RouteEntry[] covering = routes
            .Where(route => route.Prefix.IsSupersetOf(bypass)
                && route.Prefix.PrefixLength < bypass.PrefixLength
                && !string.Equals(route.Interface, targetInterface, StringComparison.Ordinal)
                && !IsUnusableRoute(route))
            .ToArray();
        if (covering.Length == 0)
            return null;
        int bestLength = covering.Max(static route => route.Prefix.PrefixLength);
        RouteEntry[] best = covering.Where(route => route.Prefix.PrefixLength == bestLength).ToArray();
        RouteModel[] models = best.Select(route => DescribeBypassModel(route, bypass, targetInterface))
            .GroupBy(static model => model.Descriptor, StringComparer.Ordinal)
            .Select(static group => group.First())
            .ToArray();
        if (models.Length != 1)
            throw BackendFailure("route.ambiguous-original", $"Found {models.Length} distinct non-TUN original paths covering bypass prefix {bypass}; refusing to guess a bypass route.");
        return models[0];
    }

    private static bool IsUnusableRoute(RouteEntry route)
    {
        // Reject/blackhole routes are not an original forwarding path. They remain untouched, and the effective
        // capture routes are disjoint from bypass prefixes, so no bypass route needs to be invented for them.
        return route.Flags.IndexOf('R') >= 0 || route.Flags.IndexOf('b') >= 0 || route.Flags.IndexOf('B') >= 0;
    }

    private static RouteModel DescribeBypassModel(RouteEntry route, IpPrefix bypass, string targetInterface)
    {
        if (string.Equals(route.Interface, targetInterface, StringComparison.Ordinal))
            throw BackendFailure("route.collision", $"The original path for bypass prefix {bypass} resolves to the target utun '{targetInterface}'.");
        if (route.IsDirectGateway)
            return new RouteModel(BypassRole, bypass, route.Interface, true, null, null);
        if (route.GatewayAddress is null || route.GatewayAddress.AddressFamily != bypass.Family)
            throw BackendFailure("route.unsupported-original", $"The non-TUN route for bypass prefix {bypass} has unsupported gateway '{route.Gateway}' via '{route.Interface}'.");
        string token;
        if (bypass.IsIPv6 && route.GatewayAddress.IsIPv6LinkLocal)
        {
            token = route.Gateway.Contains('%', StringComparison.Ordinal)
                ? route.Gateway
                : route.GatewayAddress.ToString() + "%" + route.Interface;
        }
        else
        {
            token = route.GatewayAddress.ToString();
        }
        return new RouteModel(BypassRole, bypass, route.Interface, false, token, route.GatewayAddress);
    }

    public async ValueTask<string?> ReadAsync(PlatformResourceKey key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (key.Area == LinkMtuArea)
        {
            MtuResource resource = ParseMtuKey(key);
            IfaceSnapshot iface = await ReadInterfaceAsync(resource.InterfaceName, cancellationToken).ConfigureAwait(false);
            if (!iface.IsPointToPoint)
                throw BackendFailure("read.mtu.interface-kind", $"The interface '{resource.InterfaceName}' is not a macOS utun point-to-point interface.");
            if (iface.Mtu != resource.OriginalMtu)
                throw BackendFailure("read.mtu-collision", $"Cannot capture the MTU baseline for '{resource.InterfaceName}': prepared MTU {resource.OriginalMtu} is no longer current (observed {iface.Mtu}). Prepare a fresh transaction.");
            return resource.OriginalMtu.ToString(CultureInfo.InvariantCulture);
        }
        if (key.Area is AddressV4Area or AddressV6Area)
        {
            AddressResource resource = ParseAddressKey(key);
            IfaceSnapshot iface = await ReadInterfaceAsync(resource.InterfaceName, cancellationToken).ConfigureAwait(false);
            if (!iface.IsPointToPoint)
                throw BackendFailure("read.address.interface-kind", $"The interface '{resource.InterfaceName}' is not a macOS utun point-to-point interface.");
            if (iface.Addresses.Any(address => address.Family == resource.Prefix.Family))
                throw BackendFailure("read.address-collision", $"Cannot capture the address baseline for '{resource.InterfaceName}': IPv{FamilyNumber(resource.Prefix.Family)} address state '{FormatAddresses(iface, resource.Prefix.Family)}' appeared after prepare.");
            return null;
        }
        if (key.Area is RouteV4Area or RouteV6Area)
        {
            RouteModel model = ParseRouteKey(key);
            IReadOnlyList<RouteEntry> routes = await ReadRoutesAsync(model.Family, cancellationToken).ConfigureAwait(false);
            EnsureRouteBaselineAbsent(routes, model, "read.route-collision");
            return null;
        }
        throw new ArgumentException($"Unknown macOS TUN platform resource key '{key}'.", nameof(key));
    }

    /// <summary>
    /// Route identities observed immediately before a transaction is applied: defaults for every configured family,
    /// any pre-existing routes on the target utun, and the concrete non-TUN bypass model expected for every bypass in
    /// each compact-eligible family. Flags are part of default and target baseline identities so a blackhole/reject
    /// flag change is drift, not an unchanged route.
    /// </summary>
    internal sealed record MacOsRouteBaseline(
        string[] DefaultV4,
        string[] DefaultV6,
        string[] TargetV4,
        string[] TargetV6,
        IReadOnlyList<RouteModel> ExpectedBypasses);

    /// <summary>Reads pre-apply identities only for the address families the plan actually configures.</summary>
    internal async ValueTask<MacOsRouteBaseline> CaptureRouteBaselineAsync(PlatformTunPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        TunInterfaceRequest target = plan.Interface
            ?? throw BackendFailure("plan.invalid", "The platform plan has no TUN interface request.");
        AddressFamily[] families = ConfiguredFamilies(plan);
        Dictionary<AddressFamily, IReadOnlyList<RouteEntry>> routes = new();
        foreach (AddressFamily family in families)
            routes[family] = await ReadRoutesAsync(family, cancellationToken).ConfigureAwait(false);
        List<PlatformRouteRequirement> bypasses = ValidateBypassRequirements(plan);
        HashSet<AddressFamily> compactFamilies = ComputeCompactFullTunnelFamilies(plan, routes, target.Name, bypasses);
        ImmutableArray<RouteModel>.Builder expectedBypasses = ImmutableArray.CreateBuilder<RouteModel>();
        foreach (AddressFamily family in families)
        {
            if (!compactFamilies.Contains(family))
                continue;
            IReadOnlyList<RouteEntry> familyRoutes = routes[family];
            foreach (PlatformRouteRequirement bypass in bypasses.Where(requirement => requirement.Prefix.Family == family))
            {
                RouteEntry[] exact = familyRoutes.Where(route => route.Prefix == bypass.Prefix).ToArray();
                if (exact.Length == 1 && !IsUnusableRoute(exact[0]))
                {
                    expectedBypasses.Add(DescribeBypassModel(exact[0], bypass.Prefix, target.Name));
                    continue;
                }
                RouteModel? model = SelectBypassModel(familyRoutes, bypass.Prefix, target.Name);
                if (model is null)
                {
                    throw BackendFailure("route.bypass-unrealizable",
                        $"Bypass prefix {bypass.Prefix} has no usable non-TUN original path to preserve outside the compact capture.");
                }
                expectedBypasses.Add(model);
            }
        }
        return new MacOsRouteBaseline(
            families.Contains(AddressFamily.InterNetwork) ? DefaultRouteKeys(routes[AddressFamily.InterNetwork]) : [],
            families.Contains(AddressFamily.InterNetworkV6) ? DefaultRouteKeys(routes[AddressFamily.InterNetworkV6]) : [],
            families.Contains(AddressFamily.InterNetwork) ? TargetRouteKeys(routes[AddressFamily.InterNetwork], target.Name) : [],
            families.Contains(AddressFamily.InterNetworkV6) ? TargetRouteKeys(routes[AddressFamily.InterNetworkV6], target.Name) : [],
            expectedBypasses.ToImmutable());
    }

    /// <summary>
    /// Post-apply readback for the configured families. Default identities (including flags) must be identical to
    /// the pre-apply baseline and usable. For each compact family, both local /1 capture halves must be present and
    /// usable; the pre-existing target-utun baseline must be unchanged and no other route may appear on the target utun
    /// except the owned /1 halves and the exact planned interface-address host route; no non-TUN route more specific
    /// than /1 may exist outside a protected bypass; and every bypass must still have its expected single usable
    /// direct-or-gateway non-TUN route with the expected interface and gateway.
    /// </summary>
    internal async ValueTask VerifyAppliedAsync(MacOsRouteBaseline baseline, PlatformTunPlan plan, IReadOnlyList<PlatformResourceKey> appliedKeys, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(appliedKeys);
        TunInterfaceRequest target = plan.Interface
            ?? throw BackendFailure("plan.invalid", "The platform plan has no TUN interface request.");
        AddressFamily[] families = ConfiguredFamilies(plan);
        Dictionary<AddressFamily, IReadOnlyList<RouteEntry>> postRoutes = new();
        foreach (AddressFamily family in families)
            postRoutes[family] = await ReadRoutesAsync(family, cancellationToken).ConfigureAwait(false);
        foreach (AddressFamily family in families)
        {
            IReadOnlyList<RouteEntry> current = postRoutes[family];
            string[] baselineDefaults = family == AddressFamily.InterNetwork ? baseline.DefaultV4 : baseline.DefaultV6;
            if (!baselineDefaults.SequenceEqual(DefaultRouteKeys(current)))
                throw BackendFailure("route.apply-verify", "The IPv4/IPv6 default route set changed while the macOS client TUN transaction was applied; refusing to keep capture routes that no longer preserve the original default paths.");
            if (current.Any(static route => route.Prefix.PrefixLength == 0 && IsUnusableRoute(route)))
                throw BackendFailure("route.apply-verify", $"An IPv{(family == AddressFamily.InterNetwork ? 4 : 6)} default route has reject/blackhole or otherwise unusable flags after apply; refusing to keep capture routes with a non-forwarding default path.");
        }
        foreach (AddressFamily family in families)
        {
            string area = RouteArea(family);
            if (!appliedKeys.Any(key => key.Area == area && key.Name.StartsWith(CompactCaptureRole + "|", StringComparison.Ordinal)))
                continue;
            IReadOnlyList<RouteEntry> post = postRoutes[family];
            PlatformRouteRequirement[] familyBypasses = plan.BypassRoutes.Where(requirement => requirement.Prefix.Family == family).ToArray();
            IpPrefix[] halves = CompactHalves(family);
            foreach (IpPrefix half in halves)
            {
                var expected = new RouteModel(CompactCaptureRole, half, target.Name, true, null, null);
                RouteEntry[] exact = post.Where(route => route.Prefix == half).ToArray();
                if (exact.Length != 1 || !RouteMatchesModel(exact[0], expected))
                    throw BackendFailure("route.apply-verify", $"The compact half-default capture route {half} on '{target.Name}' is missing or changed after apply: '{DescribeExact(exact)}'.");
            }
            string[] baselineTarget = family == AddressFamily.InterNetwork ? baseline.TargetV4 : baseline.TargetV6;
            RouteEntry[] postTarget = post.Where(route => string.Equals(route.Interface, target.Name, StringComparison.Ordinal)).ToArray();
            if (postTarget.Count(route => baselineTarget.Contains(TargetRouteKey(route))) != baselineTarget.Length)
                throw BackendFailure("route.apply-verify", $"The pre-existing routes on TUN interface '{target.Name}' changed while compact capture routes were applied; refusing an unverified compact full-tunnel state.");
            foreach (RouteEntry route in postTarget)
            {
                if (baselineTarget.Contains(TargetRouteKey(route)))
                    continue;
                if (Array.Exists(halves, half => half == route.Prefix)
                    && RouteMatchesModel(route, new RouteModel(CompactCaptureRole, route.Prefix, target.Name, true, null, null)))
                    continue;
                if (IsTunnelAddressHostRoute(route.Prefix, target) && route.IsDirectGateway && !IsUnusableRoute(route))
                    continue;
                throw BackendFailure("route.apply-verify", $"The TUN interface '{target.Name}' has unexpected route {route.Prefix} via '{route.Gateway}' (flags {route.Flags}) after apply; refusing an unverified compact full-tunnel state.");
            }
            foreach (RouteEntry route in post)
            {
                if (string.Equals(route.Interface, target.Name, StringComparison.Ordinal))
                    continue;
                if (route.Prefix.PrefixLength == 0)
                    continue;
                if (IsWhollyInsideAnyBypass(route.Prefix, familyBypasses))
                    continue;
                throw BackendFailure("route.apply-verify", $"Non-TUN route {route.Prefix} via '{route.Interface}' is more specific than the compact half-default capture and outside every protected bypass prefix; refusing a leaking capture configuration.");
            }
            foreach (PlatformRouteRequirement bypass in familyBypasses)
            {
                RouteModel? expected = baseline.ExpectedBypasses.FirstOrDefault(model => model.Family == family && model.Prefix == bypass.Prefix);
                RouteEntry[] exact = post.Where(route => route.Prefix == bypass.Prefix).ToArray();
                if (expected is null || exact.Length != 1 || !RouteMatchesModel(exact[0], expected) || IsUnusableRoute(exact[0]))
                    throw BackendFailure("route.apply-verify", $"Protected bypass prefix {bypass.Prefix} is not fully covered by the expected usable non-TUN route after apply: expected '{expected?.Descriptor ?? "<missing>"}', observed '{DescribeExact(exact)}'; refusing an unsafe compact capture configuration.");
            }
        }
    }

    private static AddressFamily[] ConfiguredFamilies(PlatformTunPlan plan)
    {
        HashSet<AddressFamily> families = [];
        foreach (PlatformRouteRequirement capture in plan.CaptureRoutes)
            families.Add(capture.Prefix.Family);
        if (plan.Interface.IPv4Address is not null)
            families.Add(AddressFamily.InterNetwork);
        if (plan.Interface.IPv6Address is not null)
            families.Add(AddressFamily.InterNetworkV6);
        return [.. new[] { AddressFamily.InterNetwork, AddressFamily.InterNetworkV6 }.Where(families.Contains)];
    }

    private static string[] DefaultRouteKeys(IReadOnlyList<RouteEntry> routes)
        => routes
            .Where(static route => route.Prefix.PrefixLength == 0)
            .Select(static route => route.Prefix + "|" + route.Gateway + "|" + route.Interface + "|" + route.Flags)
            .OrderBy(static key => key, StringComparer.Ordinal)
            .ToArray();

    private static string[] TargetRouteKeys(IReadOnlyList<RouteEntry> routes, string targetInterface)
        => routes
            .Where(route => string.Equals(route.Interface, targetInterface, StringComparison.Ordinal))
            .Select(static route => TargetRouteKey(route))
            .OrderBy(static key => key, StringComparer.Ordinal)
            .ToArray();

    private static string TargetRouteKey(RouteEntry route)
        => route.Prefix + "|" + route.Gateway + "|" + route.Interface + "|" + route.Flags;

    private static bool IsTunnelAddressHostRoute(IpPrefix prefix, TunInterfaceRequest target)
    {
        int hostLength = prefix.IsIPv4 ? 32 : 128;
        if (prefix.PrefixLength != hostLength)
            return false;
        if (prefix.IsIPv4)
            return target.IPv4Address is not null && prefix == IpPrefix.Create(target.IPv4Address, 32);
        return target.IPv6Address is not null && prefix == IpPrefix.Create(target.IPv6Address, 128);
    }

    public async ValueTask WriteAsync(PlatformResourceKey key, string? value, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (key.Area == LinkMtuArea)
        {
            await WriteMtuAsync(ParseMtuKey(key), value, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (key.Area is AddressV4Area or AddressV6Area)
        {
            await WriteAddressAsync(ParseAddressKey(key), value, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (key.Area is RouteV4Area or RouteV6Area)
        {
            await WriteRouteAsync(ParseRouteKey(key), value, cancellationToken).ConfigureAwait(false);
            return;
        }
        throw new ArgumentException($"Unknown macOS TUN platform resource key '{key}'.", nameof(key));
    }

    private async ValueTask WriteMtuAsync(MtuResource resource, string? value, CancellationToken cancellationToken)
    {
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int target)
            || target is < MinL3Mtu or > MaxL3Mtu)
            throw BackendFailure("write.mtu", $"MTU resource '{resource.InterfaceName}' requires a decimal MTU between {MinL3Mtu} and {MaxL3Mtu}; observed '{value ?? "<null>"}'.");
        if (target != resource.OriginalMtu && target != resource.DesiredMtu)
            throw BackendFailure("write.mtu", $"MTU resource '{resource.InterfaceName}' permits only the prepared baseline {resource.OriginalMtu} or desired value {resource.DesiredMtu}; observed '{target}'.");
        IfaceSnapshot iface = await ReadInterfaceAsync(resource.InterfaceName, cancellationToken).ConfigureAwait(false);
        if (!iface.IsPointToPoint)
            throw BackendFailure("write.mtu.interface-kind", $"The interface '{resource.InterfaceName}' is not a macOS utun point-to-point interface.");
        if (iface.Mtu == target)
            return;
        bool allowed = (iface.Mtu == resource.OriginalMtu && target == resource.DesiredMtu)
            || (iface.Mtu == resource.DesiredMtu && target == resource.OriginalMtu);
        if (!allowed)
            throw BackendFailure("write.mtu-collision", $"Cannot write MTU {target} for '{resource.InterfaceName}': current MTU {iface.Mtu} is neither the expected side of the prepared baseline {resource.OriginalMtu} -> {resource.DesiredMtu} nor the target. Refusing to overwrite a concurrent change.");
        List<string> arguments = [resource.InterfaceName, "mtu", target.ToString(CultureInfo.InvariantCulture)];
        if (target == resource.DesiredMtu)
            arguments.Add("up");
        await RunCheckedAsync(_ifconfigPath, arguments, "mtu.set", cancellationToken).ConfigureAwait(false);
        IfaceSnapshot readback = await ReadInterfaceAsync(resource.InterfaceName, cancellationToken).ConfigureAwait(false);
        if (readback.Mtu != target)
            throw BackendFailure("write.mtu-verify", $"MTU readback for '{resource.InterfaceName}' reported {readback.Mtu}, expected {target}.");
    }

    private async ValueTask WriteAddressAsync(AddressResource resource, string? value, CancellationToken cancellationToken)
    {
        string expected = resource.Prefix.ToString();
        if (value is not null && !string.Equals(value, expected, StringComparison.Ordinal))
            throw BackendFailure("write.address", $"Address resource '{resource.InterfaceName}' requires value '{expected}'; observed '{value}'.");
        IfaceSnapshot iface = await ReadInterfaceAsync(resource.InterfaceName, cancellationToken).ConfigureAwait(false);
        if (!iface.IsPointToPoint)
            throw BackendFailure("write.address.interface-kind", $"The interface '{resource.InterfaceName}' is not a macOS utun point-to-point interface.");
        IfaceAddress[] current = iface.Addresses.Where(address => address.Family == resource.Prefix.Family).ToArray();
        if (value is null)
        {
            if (current.Length == 0)
                return;
            if (current.Length != 1 || current[0].ToPrefix() != resource.Prefix)
                throw BackendFailure("write.address-collision", $"Cannot remove IPv{FamilyNumber(resource.Prefix.Family)} address '{expected}' from '{resource.InterfaceName}': current interface address state '{FormatAddresses(iface, resource.Prefix.Family)}' does not match the journaled resource. Refusing to delete a foreign address.");
            await RunCheckedAsync(_ifconfigPath, BuildAddressCommand(resource, delete: true), "address.delete", cancellationToken).ConfigureAwait(false);
            IfaceSnapshot after = await ReadInterfaceAsync(resource.InterfaceName, cancellationToken).ConfigureAwait(false);
            if (after.Addresses.Any(address => address.Family == resource.Prefix.Family))
                throw BackendFailure("write.address-verify", $"Address readback for '{resource.InterfaceName}' still contains IPv{FamilyNumber(resource.Prefix.Family)} state '{FormatAddresses(after, resource.Prefix.Family)}' after delete.");
            return;
        }
        if (current.Length == 1 && current[0].ToPrefix() == resource.Prefix)
            return;
        if (current.Length != 0)
            throw BackendFailure("write.address-collision", $"Cannot add IPv{FamilyNumber(resource.Prefix.Family)} address '{expected}' to '{resource.InterfaceName}': current interface address state '{FormatAddresses(iface, resource.Prefix.Family)}' requires manual reconciliation. Refusing to overwrite or share ownership.");
        await RunCheckedAsync(_ifconfigPath, BuildAddressCommand(resource, delete: false), "address.set", cancellationToken).ConfigureAwait(false);
        IfaceSnapshot readback = await ReadInterfaceAsync(resource.InterfaceName, cancellationToken).ConfigureAwait(false);
        IfaceAddress[] afterAdd = readback.Addresses.Where(address => address.Family == resource.Prefix.Family).ToArray();
        if (afterAdd.Length != 1 || afterAdd[0].ToPrefix() != resource.Prefix)
            throw BackendFailure("write.address-verify", $"Address readback for '{resource.InterfaceName}' reported IPv{FamilyNumber(resource.Prefix.Family)} state '{FormatAddresses(readback, resource.Prefix.Family)}', expected '{expected}'.");
    }

    private static List<string> BuildAddressCommand(AddressResource resource, bool delete)
    {
        string address = resource.Prefix.Network.ToString();
        string family = resource.Prefix.IsIPv4 ? "inet" : "inet6";
        if (delete)
            return [resource.InterfaceName, family, address, "delete"];
        if (resource.Prefix.IsIPv4)
            return [resource.InterfaceName, "inet", address, address, "netmask", "255.255.255.255", "up"];
        return [resource.InterfaceName, "inet6", address, "prefixlen", "128", "up"];
    }

    private async ValueTask WriteRouteAsync(RouteModel model, string? value, CancellationToken cancellationToken)
    {
        if (value is not null && !string.Equals(value, RouteResourceName(model), StringComparison.Ordinal))
            throw BackendFailure("write.route", $"Route resource '{RouteResourceName(model)}' received unexpected value '{value}'.");
        IReadOnlyList<RouteEntry> routes = await ReadRoutesAsync(model.Family, cancellationToken).ConfigureAwait(false);
        RouteEntry[] exact = routes.Where(route => route.Prefix == model.Prefix).ToArray();
        if (value is null)
        {
            if (exact.Length == 0)
                return;
            if (exact.Length != 1 || !RouteMatchesModel(exact[0], model))
                throw BackendFailure("write.route-collision", $"Cannot remove {RoleText(model.Role)} route '{model.Prefix}': observed exact route state '{DescribeExact(exact)}' does not match the journaled owned route. Refusing to delete a changed or foreign route.");
            await RunCheckedAsync(_routePath, BuildRouteCommand(model, delete: true), "route.delete", cancellationToken).ConfigureAwait(false);
            IReadOnlyList<RouteEntry> after = await ReadRoutesAsync(model.Family, cancellationToken).ConfigureAwait(false);
            RouteEntry[] remaining = after.Where(route => route.Prefix == model.Prefix).ToArray();
            if (remaining.Length != 0)
                throw BackendFailure("write.route-verify", $"Route readback still contains {model.Prefix} after delete: '{DescribeExact(remaining)}'.");
            return;
        }
        if (exact.Length == 1 && RouteMatchesModel(exact[0], model))
            return;
        if (exact.Length != 0)
            throw BackendFailure("write.route-collision", $"Cannot install {RoleText(model.Role)} route '{model.Prefix}': observed exact route state '{DescribeExact(exact)}' does not match the expected owned route '{RouteResourceName(model)}'. Refusing to replace or share ownership.");
        await RunCheckedAsync(_routePath, BuildRouteCommand(model, delete: false), "route.add", cancellationToken).ConfigureAwait(false);
        IReadOnlyList<RouteEntry> readback = await ReadRoutesAsync(model.Family, cancellationToken).ConfigureAwait(false);
        RouteEntry[] afterAdd = readback.Where(route => route.Prefix == model.Prefix).ToArray();
        if (afterAdd.Length != 1 || !RouteMatchesModel(afterAdd[0], model))
            throw BackendFailure("write.route-verify", $"Route readback after adding {model.Prefix} did not match the owned {RoleText(model.Role)} route: '{DescribeExact(afterAdd)}'.");
    }

    private static List<string> BuildRouteCommand(RouteModel model, bool delete)
    {
        List<string> arguments = ["-n", delete ? "delete" : "add"];
        if (model.Family == AddressFamily.InterNetworkV6)
            arguments.Add("-inet6");
        if (model.Family == AddressFamily.InterNetwork || model.IsDirect)
            arguments.Add("-net");
        arguments.Add(model.Prefix.ToString());
        if (model.IsDirect)
        {
            arguments.Add("-interface");
            arguments.Add(model.Interface);
        }
        else
        {
            arguments.Add(model.GatewayToken!);
        }
        return arguments;
    }

    private async ValueTask<IReadOnlyList<RouteEntry>> ReadRoutesAsync(AddressFamily family, CancellationToken cancellationToken)
    {
        string familyName = family == AddressFamily.InterNetwork ? "inet" : "inet6";
        string output = await RunCheckedAsync(_netstatPath, ["-rn", "-f", familyName], "route.snapshot", cancellationToken).ConfigureAwait(false);
        return ParseNetstat(output, family);
    }

    internal static IReadOnlyList<RouteEntry> ParseNetstat(string output, AddressFamily family)
    {
        ArgumentNullException.ThrowIfNull(output);
        var result = new List<RouteEntry>();
        bool sawTableHeader = false;
        foreach (string rawLine in output.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
                continue;
            if (line is "Routing tables" or "Internet:" or "Internet6:")
                continue;
            string[] tokens = Regex.Split(line, @"\s+");
            if (tokens[0] == "Destination")
            {
                if (tokens.Length < 4 || tokens[1] != "Gateway" || tokens[2] != "Flags" || tokens[3] != "Netif")
                    throw BackendFailure("route.snapshot-parse", $"Malformed macOS netstat table header '{line}'.");
                sawTableHeader = true;
                continue;
            }
            if (tokens.Length < 4)
                throw BackendFailure("route.snapshot-parse", $"Malformed macOS netstat line '{line}': destination, gateway, flags and interface are required.");
            if (!FlagsPattern.IsMatch(tokens[2]))
                throw BackendFailure("route.snapshot-parse", $"Malformed macOS netstat flags '{tokens[2]}' in line '{line}'.");
            if (!TryParseNetstatDestination(tokens[0], family, out IpPrefix prefix))
                throw BackendFailure("route.snapshot-parse", $"Could not parse macOS netstat destination '{tokens[0]}' in line '{line}'.");
            string gatewayToken = tokens[1];
            string iface = tokens[3];
            if (string.IsNullOrWhiteSpace(iface) || iface == "Expire" || iface.Any(static c => char.IsControl(c)))
                throw BackendFailure("route.snapshot-parse", $"Malformed macOS netstat interface '{iface}' in line '{line}'.");
            // macOS netstat prints link-layer gateways such as "link#7" for Ethernet direct routes, but prints the
            // interface's own name (for example "utun4") as the gateway of a direct utun route. Both forms are direct.
            bool isDirect = gatewayToken.StartsWith("link#", StringComparison.Ordinal)
                || string.Equals(gatewayToken, iface, StringComparison.Ordinal);
            IPAddress? gatewayAddress = null;
            string gatewayAddressText = gatewayToken;
            if (!isDirect)
            {
                gatewayAddressText = StripScope(gatewayToken);
                if (IPAddress.TryParse(gatewayAddressText, out IPAddress? parsed)
                    && parsed.AddressFamily == family)
                {
                    gatewayAddress = parsed;
                }
            }
            result.Add(new RouteEntry(prefix, gatewayToken, iface, tokens[2], isDirect, gatewayAddress));
        }
        if (!sawTableHeader || result.Count == 0)
        {
            throw BackendFailure("route.snapshot-parse",
                $"macOS netstat returned no usable routing table for {family} (tableHeader={sawTableHeader}, routes={result.Count}).");
        }
        return result;
    }

    private static bool TryParseNetstatDestination(string token, AddressFamily family, out IpPrefix prefix)
    {
        prefix = default;
        if (string.Equals(token, "default", StringComparison.Ordinal))
        {
            prefix = family == AddressFamily.InterNetwork ? IpPrefix.IPv4All : IpPrefix.IPv6All;
            return true;
        }
        string cleaned = StripPrefixScope(token);
        int slash = cleaned.LastIndexOf('/');
        string addressPart = slash > 0 ? cleaned[..slash] : cleaned;
        int? length = null;
        if (slash > 0)
        {
            if (!int.TryParse(cleaned[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int parsedLength))
                return false;
            length = parsedLength;
        }
        if (family == AddressFamily.InterNetwork)
        {
            string[] octets = addressPart.Split('.');
            if (octets.Length is < 1 or > 4)
                return false;
            foreach (string octet in octets)
            {
                if (octet.Length is < 1 or > 3 || !int.TryParse(octet, NumberStyles.None, CultureInfo.InvariantCulture, out int value) || value is < 0 or > 255)
                    return false;
            }
            // macOS netstat prints classful/octet-aligned networks such as '127' for 127.0.0.0/8 and
            // '169.254' for 169.254.0.0/16; a full four-octet token without a suffix is a host route.
            length ??= octets.Length == 4 ? 32 : octets.Length * 8;
            if (length < 0 || length > 32)
                return false;
            string fullAddress = addressPart + string.Concat(Enumerable.Repeat(".0", 4 - octets.Length));
            if (!IPAddress.TryParse(fullAddress, out IPAddress? address) || address.AddressFamily != AddressFamily.InterNetwork)
                return false;
            prefix = IpPrefix.Create(address, length.Value);
            return true;
        }
        length ??= 128;
        if (length < 0 || length > 128)
            return false;
        if (!IPAddress.TryParse(addressPart, out IPAddress? address6) || address6.AddressFamily != AddressFamily.InterNetworkV6)
            return false;
        prefix = IpPrefix.Create(address6, length.Value);
        return true;
    }

    private static string StripPrefixScope(string token)
    {
        int percent = token.IndexOf('%');
        if (percent < 0)
            return token;
        int slash = token.LastIndexOf('/');
        if (slash > percent)
            return token[..percent] + token[slash..];
        return token[..percent];
    }

    private static string StripScope(string token)
    {
        int percent = token.IndexOf('%');
        return percent < 0 ? token : token[..percent];
    }

    private static void EnsureRouteBaselineAbsent(IReadOnlyList<RouteEntry> routes, RouteModel model, string operation)
    {
        RouteEntry[] exact = routes.Where(route => route.Prefix == model.Prefix).ToArray();
        if (exact.Length != 0)
            throw BackendFailure(operation, $"Cannot capture the route baseline for {RoleText(model.Role)} prefix '{model.Prefix}': exact route state '{DescribeExact(exact)}' appeared after prepare.");
        if (model.Role is CaptureRole or CompactCaptureRole)
        {
            foreach (RouteEntry route in routes)
            {
                if (string.Equals(route.Interface, model.Interface, StringComparison.Ordinal) && route.Prefix.Overlaps(model.Prefix))
                    throw BackendFailure(operation, $"The utun interface '{model.Interface}' gained overlapping route {route.Prefix} after prepare.");
                if (model.Role == CaptureRole && model.Prefix.IsSupersetOf(route.Prefix) && route.Prefix.PrefixLength > model.Prefix.PrefixLength)
                    throw BackendFailure(operation, $"A more-specific route {route.Prefix} inside capture prefix {model.Prefix} appeared after prepare.");
            }
        }
    }

    private async ValueTask<IfaceSnapshot> ReadInterfaceAsync(string interfaceName, CancellationToken cancellationToken)
    {
        ValidateInterfaceName(interfaceName);
        CommandResult result;
        try
        {
            result = await RunAsync(_ifconfigPath, new[] { interfaceName }, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception)
        {
            throw BackendFailure("interface.inspect", $"Could not run '{_ifconfigPath}' for interface inspection: {exception.Message}", exception);
        }
        if (!(result.ExitCode == 0))
        {
            string detail = CommandDetail(result);
            if (result.StandardError.Contains("does not exist", StringComparison.OrdinalIgnoreCase)
                || result.StandardError.Contains("No such", StringComparison.OrdinalIgnoreCase))
                throw BackendFailure("interface.missing", $"The requested utun interface '{interfaceName}' does not exist: {detail}");
            throw BackendFailure("interface.inspect", $"macOS ifconfig inspection for '{interfaceName}' exited with code {result.ExitCode}: {detail}");
        }
        return ParseIfconfig(interfaceName, result.StandardOutput);
    }

    private static IfaceSnapshot ParseIfconfig(string interfaceName, string output)
    {
        string[] lines = output.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length == 0)
            throw BackendFailure("interface.parse", $"macOS ifconfig returned no data for '{interfaceName}'.");
        Match header = InterfaceHeaderPattern.Match(lines[0].Trim());
        if (!header.Success || !string.Equals(header.Groups["name"].Value, interfaceName, StringComparison.Ordinal))
            throw BackendFailure("interface.parse", $"Could not parse the macOS ifconfig header for '{interfaceName}'.");
        if (!int.TryParse(header.Groups["mtu"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int mtu) || mtu is < 1 or > 65535)
            throw BackendFailure("interface.parse", $"macOS ifconfig reported an invalid MTU for '{interfaceName}'.");
        string[] flagNames = header.Groups["names"].Value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        bool pointToPoint = flagNames.Contains("POINTOPOINT", StringComparer.Ordinal);
        var addresses = new List<IfaceAddress>();
        for (int index = 1; index < lines.Length; index++)
        {
            string line = lines[index];
            Match v4 = Ipv4LinePattern.Match(line);
            if (v4.Success)
            {
                if (!IPAddress.TryParse(v4.Groups["address"].Value, out IPAddress? address) || address.AddressFamily != AddressFamily.InterNetwork)
                    throw BackendFailure("interface.parse", $"Could not parse IPv4 address line '{line.Trim()}'.");
                int length = v4.Groups["cidr"].Success
                    ? int.Parse(v4.Groups["cidr"].Value, NumberStyles.None, CultureInfo.InvariantCulture)
                    : MaskToPrefixLength(v4.Groups["mask"].Value);
                if (length is < 0 or > 32)
                    throw BackendFailure("interface.parse", $"Invalid IPv4 prefix length in line '{line.Trim()}'.");
                addresses.Add(new IfaceAddress(address, length));
                continue;
            }
            Match v6 = Ipv6LinePattern.Match(line);
            if (v6.Success)
            {
                if (!IPAddress.TryParse(v6.Groups["address"].Value, out IPAddress? address) || address.AddressFamily != AddressFamily.InterNetworkV6)
                    throw BackendFailure("interface.parse", $"Could not parse IPv6 address line '{line.Trim()}'.");
                int length;
                if (v6.Groups["length"].Success)
                    length = int.Parse(v6.Groups["length"].Value, NumberStyles.None, CultureInfo.InvariantCulture);
                else if (v6.Groups["cidr"].Success)
                    length = int.Parse(v6.Groups["cidr"].Value, NumberStyles.None, CultureInfo.InvariantCulture);
                else
                    length = 128;
                if (length is < 0 or > 128)
                    throw BackendFailure("interface.parse", $"Invalid IPv6 prefix length in line '{line.Trim()}'.");
                // macOS automatically assigns a link-local IPv6 address to utun when IPv6 is enabled. It is not
                // lease-owned, so it is excluded from collision checks and readback ownership.
                if (!address.IsIPv6LinkLocal)
                    addresses.Add(new IfaceAddress(address, length));
            }
        }
        return new IfaceSnapshot(interfaceName, mtu, pointToPoint, addresses);
    }

    private static int MaskToPrefixLength(string mask)
    {
        uint value;
        if (mask.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            if (!uint.TryParse(mask.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value))
                throw BackendFailure("interface.parse", $"Invalid IPv4 netmask '{mask}'.");
        }
        else
        {
            if (!IPAddress.TryParse(mask, out IPAddress? parsedMask) || parsedMask.AddressFamily != AddressFamily.InterNetwork)
                throw BackendFailure("interface.parse", $"Invalid IPv4 netmask '{mask}'.");
            byte[] bytes = parsedMask.GetAddressBytes();
            value = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        }
        uint inverted = ~value;
        if ((inverted & (inverted + 1)) != 0)
            throw BackendFailure("interface.parse", $"Non-contiguous IPv4 netmask '{mask}'.");
        return BitOperations.PopCount(value);
    }

    private async ValueTask<string> RunCheckedAsync(string executable, IReadOnlyList<string> arguments, string operation, CancellationToken cancellationToken)
    {
        CommandResult result;
        try
        {
            result = await RunAsync(executable, arguments, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception)
        {
            throw BackendFailure(operation, $"Could not start '{executable}' for macOS TUN operation '{operation}': {exception.Message}", exception);
        }
        if (!(result.ExitCode == 0))
        {
            throw BackendFailure(operation, $"macOS command '{executable}' for '{operation}' exited with code {result.ExitCode}: {CommandDetail(result)}");
        }
        return result.StandardOutput;
    }

    private static string CommandDetail(CommandResult result)
    {
        string error = result.StandardError.Trim();
        string output = result.StandardOutput.Trim();
        string detail = string.IsNullOrEmpty(error) ? output : error;
        return detail.Length > 600 ? detail[..600] + "..." : detail;
    }

    private static MacOsTunPlatformBackendException BackendFailure(string operation, string message, Exception? innerException = null)
        => new(operation, message, innerException);

    private static PlatformResourceChange Change(PlatformResourceKey key, string value)
        => new() { Key = key, Value = value };

    private static string RouteArea(AddressFamily family)
        => family == AddressFamily.InterNetwork ? RouteV4Area : RouteV6Area;

    private static string RouteResourceName(RouteModel model)
    {
        string prefix = model.Prefix.ToString();
        if (model.Role is CaptureRole or CompactCaptureRole)
            return model.Role + "|" + prefix + "|" + model.Interface;
        if (model.IsDirect)
            return BypassRole + "|" + prefix + "|" + model.Interface + "|direct";
        return BypassRole + "|" + prefix + "|" + model.Interface + "|gw=" + model.GatewayToken;
    }

    private static string RoleText(string role) => role switch { CaptureRole => "capture", CompactCaptureRole => "compact capture", _ => "bypass" };

    private static string DescribeExact(IEnumerable<RouteEntry> routes)
    {
        RouteEntry[] array = routes.ToArray();
        return array.Length == 0
            ? "<absent>"
            : string.Join(" || ", array.Select(static route => $"{route.Prefix} gateway={route.Gateway} iface={route.Interface} flags={route.Flags}"));
    }

    private static bool RouteMatchesModel(RouteEntry route, RouteModel model)
    {
        if (route.Prefix != model.Prefix || !string.Equals(route.Interface, model.Interface, StringComparison.Ordinal))
            return false;
        if (IsUnusableRoute(route))
            return false;
        if (model.Role is CaptureRole or CompactCaptureRole || model.IsDirect)
            return route.IsDirectGateway;
        if (route.GatewayAddress is null || model.GatewayAddress is null)
            return false;
        return route.GatewayAddress.Equals(model.GatewayAddress);
    }

    private static bool TryParseUtunName(string name)
    {
        if (!name.StartsWith("utun", StringComparison.Ordinal) || name.Length == 4 || name.Length > 14)
            return false;
        ReadOnlySpan<char> digits = name.AsSpan(4);
        foreach (char c in digits)
        {
            if (c is < '0' or > '9')
                return false;
        }
        return int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out int unit)
            && unit is >= 0 and <= 65534
            && string.Equals(name, "utun" + unit.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal);
    }

    private static void ValidateInterfaceName(string name)
    {
        if (!TryParseUtunName(name))
            throw BackendFailure("interface.name", $"The macOS L3 TUN interface must be a canonical kernel-assigned utunN name (for example utun4); observed '{name}'.");
    }

    private static void ValidateAddress(IPAddress? address, AddressFamily family, string parameterName)
    {
        if (address is null)
            return;
        if (address.AddressFamily != family)
            throw BackendFailure("plan.address", $"The requested {parameterName} does not match address family {family}.");
        if (family == AddressFamily.InterNetwork)
        {
            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.Broadcast) || IsIPv4Multicast(address))
                throw BackendFailure("plan.address", $"The requested IPv4 TUN address '{address}' is not a unicast interface address.");
        }
        else if (address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.IPv6Loopback) || address.IsIPv6Multicast || address.IsIPv6LinkLocal)
        {
            throw BackendFailure("plan.address", $"The requested IPv6 TUN address '{address}' is not a usable native unicast interface address.");
        }
    }

    private static IpPrefix HostPrefix(IPAddress address) => IpPrefix.Create(address, address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);

    private static bool IsIPv4Multicast(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        return bytes.Length == 4 && bytes[0] is >= 224 and <= 239;
    }

    private static int FamilyNumber(AddressFamily family) => family == AddressFamily.InterNetwork ? 4 : 6;

    private static string FormatAddresses(IfaceSnapshot iface, AddressFamily family)
        => string.Join(",", iface.Addresses.Where(address => address.Family == family).Select(static address => address.ToPrefix().ToString()).ToArray());

    private static (int FamilyCode, IpPrefix Prefix, string InterfaceName) ParseAddressKeyCore(PlatformResourceKey key)
    {
        string[] parts = key.Name.Split('|');
        if (parts.Length != 2)
            throw new ArgumentException($"Malformed macOS address resource key '{key}'.", nameof(key));
        ValidateInterfaceName(parts[0]);
        if (!IpPrefix.TryParse(parts[1], out IpPrefix prefix) || prefix.ToString() != parts[1]
            || prefix.HostBitLength != 0)
            throw new ArgumentException($"Malformed macOS address resource key '{key}': a canonical host prefix is required.", nameof(key));
        int familyCode = key.Area == AddressV4Area ? 4 : 6;
        if ((familyCode == 4) != prefix.IsIPv4)
            throw new ArgumentException($"Malformed macOS address resource key '{key}': area and prefix family differ.", nameof(key));
        return (familyCode, prefix, parts[0]);
    }

    private static MtuResource ParseMtuKey(PlatformResourceKey key)
    {
        string[] parts = key.Name.Split('|');
        if (parts.Length != 3)
            throw new ArgumentException($"Malformed macOS MTU resource key '{key}'.", nameof(key));
        ValidateInterfaceName(parts[0]);
        if (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int original) || original is < 1 or > 65535
            || !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out int desired) || desired is < MinL3Mtu or > MaxL3Mtu)
            throw new ArgumentException($"Malformed macOS MTU resource key '{key}'.", nameof(key));
        return new MtuResource(parts[0], original, desired);
    }

    private static AddressResource ParseAddressKey(PlatformResourceKey key)
    {
        (_, IpPrefix prefix, string interfaceName) = ParseAddressKeyCore(key);
        return new AddressResource(interfaceName, prefix);
    }

    private static RouteModel ParseRouteKey(PlatformResourceKey key)
    {
        string[] parts = key.Name.Split('|');
        if (parts.Length is < 3 or > 4)
            throw new ArgumentException($"Malformed macOS route resource key '{key}'.", nameof(key));
        string role = parts[0];
        if (!IpPrefix.TryParse(parts[1], out IpPrefix prefix) || prefix.ToString() != parts[1])
            throw new ArgumentException($"Malformed macOS route resource key '{key}': a canonical prefix is required.", nameof(key));
        string interfaceName = parts[2];
        if (string.IsNullOrWhiteSpace(interfaceName) || interfaceName.Any(static c => char.IsControl(c) || char.IsWhiteSpace(c)))
            throw new ArgumentException($"Malformed macOS route resource key '{key}': invalid interface.", nameof(key));
        if ((key.Area == RouteV4Area) != prefix.IsIPv4)
            throw new ArgumentException($"Malformed macOS route resource key '{key}': area and prefix family differ.", nameof(key));
        if (role == CaptureRole)
        {
            if (parts.Length != 3 || !TryParseUtunName(interfaceName))
                throw new ArgumentException($"Malformed macOS capture route resource key '{key}'.", nameof(key));
            return new RouteModel(role, prefix, interfaceName, true, null, null);
        }
        if (role == CompactCaptureRole)
        {
            if (parts.Length != 3 || !TryParseUtunName(interfaceName) || prefix.PrefixLength != 1)
                throw new ArgumentException($"Malformed macOS compact capture route resource key '{key}'.", nameof(key));
            return new RouteModel(role, prefix, interfaceName, true, null, null);
        }
        if (role != BypassRole || parts.Length != 4)
            throw new ArgumentException($"Malformed macOS route resource key '{key}'.", nameof(key));
        if (parts[3] == "direct")
        {
            if (TryParseUtunName(interfaceName))
                throw new ArgumentException($"Malformed macOS bypass route resource key '{key}': bypass cannot target utun.", nameof(key));
            return new RouteModel(role, prefix, interfaceName, true, null, null);
        }
        if (!parts[3].StartsWith("gw=", StringComparison.Ordinal))
            throw new ArgumentException($"Malformed macOS bypass route resource key '{key}'.", nameof(key));
        string token = parts[3][3..];
        string addressText = StripScope(token);
        if (!IPAddress.TryParse(addressText, out IPAddress? gateway) || gateway.AddressFamily != prefix.Family)
            throw new ArgumentException($"Malformed macOS bypass route gateway in key '{key}'.", nameof(key));
        if (gateway.IsIPv6LinkLocal)
        {
            if (!token.EndsWith("%" + interfaceName, StringComparison.Ordinal))
                throw new ArgumentException($"Malformed macOS link-local bypass gateway scope in key '{key}'.", nameof(key));
        }
        else if (token.Contains('%', StringComparison.Ordinal))
        {
            throw new ArgumentException($"Malformed macOS bypass gateway scope in key '{key}'.", nameof(key));
        }
        return new RouteModel(role, prefix, interfaceName, false, token, gateway);
    }

    private sealed record ConcreteRequirement(IpPrefix Prefix, PlatformRouteRequirement Source);

    private sealed record IfaceAddress(IPAddress Address, int PrefixLength)
    {
        public AddressFamily Family => Address.AddressFamily;
        public IpPrefix ToPrefix() => IpPrefix.Create(Address, PrefixLength);
    }

    private sealed record IfaceSnapshot(string Name, int Mtu, bool IsPointToPoint, IReadOnlyList<IfaceAddress> Addresses);

    internal sealed record RouteEntry(
        IpPrefix Prefix,
        string Gateway,
        string Interface,
        string Flags,
        bool IsDirectGateway,
        IPAddress? GatewayAddress);

    internal sealed record RouteModel(
        string Role,
        IpPrefix Prefix,
        string Interface,
        bool IsDirect,
        string? GatewayToken,
        IPAddress? GatewayAddress)
    {
        public AddressFamily Family => Prefix.Family;
        public string Descriptor => IsDirect ? "direct|" + Interface : "gw|" + GatewayAddress + "|" + Interface;
    }

    private sealed record MtuResource(string InterfaceName, int OriginalMtu, int DesiredMtu);
    private sealed record AddressResource(string InterfaceName, IpPrefix Prefix);
}
