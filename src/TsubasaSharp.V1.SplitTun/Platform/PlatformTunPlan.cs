using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.SplitTun.Addressing;
using TsubasaSharp.V1.SplitTun.Routing;

namespace TsubasaSharp.V1.SplitTun.Platform;

/// <summary>The routing semantics a platform route requirement can have.</summary>
public enum PlatformRoutePurpose
{
    /// <summary>The destination must be delivered to the TUN interface.</summary>
    Capture,

    /// <summary>The destination must stay on its original, non-TUN path. The adapter chooses how to realize it.</summary>
    Bypass,
}

/// <summary>An immutable semantic route requirement. It is not an operating-system route entry or command.</summary>
public sealed record PlatformRouteRequirement
{
    public required string Id { get; init; }
    public required IpPrefix Prefix { get; init; }
    public required PlatformRoutePurpose Purpose { get; init; }
    public required string Reason { get; init; }
}

/// <summary>Caller-selected TUN interface parameters. This type performs no OS lookup or configuration.</summary>
public sealed record TunInterfaceRequest
{
    public string Name { get; }
    public IPAddress? IPv4Address { get; }
    public IPAddress? IPv6Address { get; }
    public int Mtu { get; }

    public TunInterfaceRequest(string name, IPAddress? ipv4Address = null, IPAddress? ipv6Address = null, int mtu = 1500)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("A TUN interface name is required.", nameof(name));
        }
        foreach (char character in name)
        {
            if (char.IsControl(character))
            {
                throw new ArgumentException("A TUN interface name must not contain control characters.", nameof(name));
            }
        }
        if (mtu < 576 || mtu > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(mtu), mtu, "MTU must be between 576 and 65535.");
        }
        if (ipv4Address is not null)
        {
            IPAddress normalized = IpAddressNormalizer.Normalize(ipv4Address);
            if (normalized.AddressFamily != AddressFamily.InterNetwork)
            {
                throw new ArgumentException("IPv4Address must be an IPv4 or IPv4-mapped address.", nameof(ipv4Address));
            }
            IPv4Address = normalized;
        }
        if (ipv6Address is not null)
        {
            IPAddress normalized = IpAddressNormalizer.Normalize(ipv6Address);
            if (normalized.AddressFamily != AddressFamily.InterNetworkV6)
            {
                throw new ArgumentException("IPv6Address must be a native IPv6 address; an IPv4-mapped IPv6 address is not an IPv6 interface address.", nameof(ipv6Address));
            }
            IPv6Address = normalized;
        }
        Name = name;
        Mtu = mtu;
    }
}

/// <summary>
/// A side-effect-free bridge between the capture decision core and a platform adapter. CaptureRoutes are the
/// canonical effective capture prefixes after protection and private-default carving. BypassRoutes are the coalesced
/// destinations that must never enter TUN: every never-proxy protection plus private defaults that were not explicitly
/// opted in. These are requirements, not a claim that an OS route table has been inspected or changed.
/// An adapter must ensure the bypass requirements even when capture uses default routes; omitting a TUN route is not
/// by itself proof of safe bypass. The adapter may choose native exclusion mechanisms or explicit bypass routes.
/// </summary>
public sealed class PlatformTunPlan
{
    private PlatformTunPlan(
        CapturePlan capturePlan,
        TunInterfaceRequest networkInterface,
        ImmutableArray<PlatformRouteRequirement> captureRoutes,
        ImmutableArray<PlatformRouteRequirement> bypassRoutes)
    {
        CapturePlan = capturePlan;
        Interface = networkInterface;
        CaptureRoutes = captureRoutes;
        BypassRoutes = bypassRoutes;
    }

    public CapturePlan CapturePlan { get; }
    public TunInterfaceRequest Interface { get; }

    /// <summary>Semantic prefixes that must reach the TUN interface, in canonical effective-route order.</summary>
    public ImmutableArray<PlatformRouteRequirement> CaptureRoutes { get; }

    /// <summary>Semantic prefixes that must remain outside TUN, in canonical order.</summary>
    public ImmutableArray<PlatformRouteRequirement> BypassRoutes { get; }

    public static PlatformTunPlan Create(CapturePlan capturePlan, TunInterfaceRequest networkInterface)
    {
        ArgumentNullException.ThrowIfNull(capturePlan);
        ArgumentNullException.ThrowIfNull(networkInterface);

        ImmutableArray<PlatformRouteRequirement>.Builder capture = ImmutableArray.CreateBuilder<PlatformRouteRequirement>();
        for (int index = 0; index < capturePlan.EffectiveRoutes.Length; index++)
        {
            IpPrefix prefix = capturePlan.EffectiveRoutes[index];
            capture.Add(new PlatformRouteRequirement
            {
                Id = $"tun.capture.{index}",
                Prefix = prefix,
                Purpose = PlatformRoutePurpose.Capture,
                Reason = $"Effective TUN capture requirement {prefix} for interface '{networkInterface.Name}'.",
            });
        }

        ImmutableArray<IpPrefix> privateDefaultsNotOptedIn = IpPrefixMath.Subtract(
            capturePlan.Protections.PrivateDefaultPrefixes,
            capturePlan.Protections.EffectivePrivateOptIns);
        ImmutableArray<IpPrefix> bypassPrefixes = IpPrefixMath.Coalesce(
            capturePlan.Protections.NeverProxyPrefixes.Concat(privateDefaultsNotOptedIn));
        ImmutableArray<PlatformRouteRequirement>.Builder bypass = ImmutableArray.CreateBuilder<PlatformRouteRequirement>();
        for (int index = 0; index < bypassPrefixes.Length; index++)
        {
            IpPrefix prefix = bypassPrefixes[index];
            bypass.Add(new PlatformRouteRequirement
            {
                Id = $"tun.bypass.{index}",
                Prefix = prefix,
                Purpose = PlatformRoutePurpose.Bypass,
                Reason = $"Destination {prefix} must never be forwarded into interface '{networkInterface.Name}'; realize it on the original non-TUN path.",
            });
        }

        return new PlatformTunPlan(capturePlan, networkInterface, capture.ToImmutable(), bypass.ToImmutable());
    }
}
