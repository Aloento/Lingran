using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Client.Core.Tunneling;

namespace TsubasaSharp.TunnelHost;

/// <summary>Concrete prefixes one platform request installs toward the TUN interface and upstream bypass path.</summary>
public sealed record TunnelPlatformRoutePlan
{
    /// <summary>Prefixes that must point at the TUN interface, with default routes split into /1 pairs.</summary>
    public required IReadOnlyList<TunnelCidr> TunnelRoutes { get; init; }

    /// <summary>Host prefixes for <see cref="TunnelPlatformRequest.BypassAddresses"/> pinned to the captured upstream path.</summary>
    public required IReadOnlyList<TunnelCidr> BypassRoutes { get; init; }

    /// <summary>True when the request selected no explicit routes and keeps the historical full-tunnel defaults.</summary>
    public bool IsFullTunnel { get; init; }
}

/// <summary>
/// Expands user-selected prefixes into the routes a desktop platform installs. This reuses the planner's
/// prefix normalization and host-exclusion rules: an empty route list keeps the full-tunnel half-default
/// routes; a non-empty list routes only its IPv4/IPv6 CIDRs. A default route is split into two /1 routes so
/// the existing host default is left untouched. Relay bypass addresses become more-specific host routes and
/// any requested host route equal to a bypass address is ignored so the wire path cannot loop into the TUN.
/// </summary>
public static class TunnelPlatformRoutePlanner
{
    private static readonly TunnelCidr Ipv4Lower = TunnelCidr.Parse("0.0.0.0/1");
    private static readonly TunnelCidr Ipv4Upper = TunnelCidr.Parse("128.0.0.0/1");
    private static readonly TunnelCidr Ipv6Lower = TunnelCidr.Parse("::/1");
    private static readonly TunnelCidr Ipv6Upper = TunnelCidr.Parse("8000::/1");

    /// <summary>Builds the concrete tunnel and bypass prefixes for a validated platform request.</summary>
    public static TunnelPlatformRoutePlan Create(TunnelPlatformRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        TunnelCidr[] configuredRoutes = TunnelInterfacePlanner.NormalizeRoutePrefixes(request.Routes);

        var bypassRoutes = new List<TunnelCidr>();
        var bypassSet = new HashSet<TunnelCidr>();
        foreach (IPAddress address in request.BypassAddresses)
        {
            if (address is null || address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                throw new ArgumentException("BypassAddresses must contain IPv4 or IPv6 addresses.", nameof(request));
            int bits = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            TunnelCidr host = TunnelCidr.Create(address, bits);
            if (bypassSet.Add(host))
                bypassRoutes.Add(host);
        }

        var routes = new List<TunnelCidr>();
        var seen = new HashSet<TunnelCidr>();
        void Add(TunnelCidr route)
        {
            if (seen.Add(route))
                routes.Add(route);
        }
        void AddDefault(AddressFamily family)
        {
            Add(family == AddressFamily.InterNetwork ? Ipv4Lower : Ipv6Lower);
            Add(family == AddressFamily.InterNetwork ? Ipv4Upper : Ipv6Upper);
        }

        bool isFullTunnel = configuredRoutes.Length == 0;
        if (isFullTunnel)
        {
            AddDefault(AddressFamily.InterNetwork);
            if (request.EnableIpv6)
                AddDefault(AddressFamily.InterNetworkV6);
        }
        else
        {
            foreach (TunnelCidr route in configuredRoutes)
            {
                // A blocked IPv6 request replaces all requested IPv6 routes with the two drop halves below.
                if (route.AddressFamily == AddressFamily.InterNetworkV6 && (!request.EnableIpv6 || request.BlockIpv6))
                    continue;
                if (bypassSet.Contains(route))
                    continue;
                if (route.PrefixLength == 0)
                    AddDefault(route.AddressFamily);
                else
                    Add(route);
            }
            if (request.BlockIpv6)
                AddDefault(AddressFamily.InterNetworkV6);
        }

        // Assigning the TUN addresses creates these connected routes in the OS. Do not add a
        // duplicate route for them (Linux rejects it and Windows would create a second entry).
        var connected = new HashSet<TunnelCidr>();
        if (request.PrefixLength < 32)
            connected.Add(TunnelCidr.Create(request.TunnelAddress, request.PrefixLength));
        if (request.EnableIpv6 && !request.BlockIpv6 && request.Ipv6TunnelAddress is not null && request.Ipv6PrefixLength < 128)
            connected.Add(TunnelCidr.Create(request.Ipv6TunnelAddress, request.Ipv6PrefixLength));

        return new TunnelPlatformRoutePlan
        {
            TunnelRoutes = routes.Where(route => !connected.Contains(route)).ToArray(),
            BypassRoutes = bypassRoutes.ToArray(),
            IsFullTunnel = isFullTunnel,
        };
    }
}
