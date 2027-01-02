using System.Net;
using System.Net.Sockets;
using Lingran.L3;

namespace Lingran.Mobile.Core.Tun;

/// <summary>
/// Platform-neutral description of the v1 full-capture mobile TUN: both IPv4 and IPv6 default
/// routes, the dual-stack capture intent and the fail-closed documentation DNS placeholder. It is
/// deliberately independent of any L3 lease so the three-carrier ClientHost data path can describe a
/// complete global TUN without inventing addresses or DNS behavior. L3 has no DNS proxy in v1.0.0;
/// DNS packets captured by the default routes are sent to the placeholder and must fail closed in
/// policy, never fall back to an underlying resolver. The per-platform plans still own their leased
/// interface addresses and their platform-specific settings; consistency is guarded by tests.
/// </summary>
public sealed record MobileGlobalTunPlan
{
    // privacy-scan: allow-next-line ip.public reason="RFC 5737 TEST-NET-1 documentation address used only as an in-tunnel fail-closed DNS placeholder; not a real public resolver"
    public static readonly IPAddress FailClosedDnsPlaceholder = IPAddress.Parse("192.0.2.53");

    private static readonly VpnRoute[] FullRoutes = [VpnRoute.IPv4Default, VpnRoute.IPv6Default];

    /// <summary>TUN MTU shared by the OS capture plan and the packet engine (1280..1500).</summary>
    public int Mtu { get; init; } = L3Protocol.DefaultMtu;

    /// <summary>Global capture always includes IPv4.</summary>
    public bool CaptureIpv4 { get; init; } = true;

    /// <summary>Global capture always includes IPv6; disabling it would leak IPv6 outside the VPN.</summary>
    public bool CaptureIpv6 { get; init; } = true;

    /// <summary>Global default routes, in the same canonical form as the platform plans.</summary>
    public IReadOnlyList<VpnRoute> Routes { get; init; } = Array.AsReadOnly(FullRoutes);

    /// <summary>Fail-closed in-tunnel DNS placeholder; never a real resolver.</summary>
    public IPAddress DnsServer { get; init; } = FailClosedDnsPlaceholder;

    /// <summary>Always false in v1.0.0: mobile has no DNS proxy or DNS interception engine.</summary>
    public bool DnsProxyImplemented => false;

    /// <summary>Creates a validated global full-capture plan at the given MTU.</summary>
    public static MobileGlobalTunPlan Create(int mtu = L3Protocol.DefaultMtu)
    {
        if (mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
            throw new ArgumentException("The global TUN MTU must be between 1280 and 1500.", nameof(mtu));
        return new MobileGlobalTunPlan { Mtu = mtu }.Validate();
    }

    /// <summary>Validates the global capture invariants and returns this plan, or throws <see cref="ArgumentException"/>.</summary>
    public MobileGlobalTunPlan Validate()
    {
        if (Mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
            throw new ArgumentException("The global TUN MTU must be between 1280 and 1500.", nameof(Mtu));
        if (!CaptureIpv4 || !CaptureIpv6)
            throw new ArgumentException("Global full capture requires both IPv4 and IPv6.", nameof(CaptureIpv6));
        if (Routes is null || Routes.Count != 2)
            throw new ArgumentException("Global full capture requires exactly the IPv4 and IPv6 default routes.", nameof(Routes));
        bool hasIpv4 = false, hasIpv6 = false;
        foreach (VpnRoute route in Routes)
        {
            if (route is null)
                throw new ArgumentException("Global TUN routes must not contain null entries.", nameof(Routes));
            route.Validate();
            if (route.Cidr == VpnRoute.IPv4Default.Cidr) hasIpv4 = true;
            else if (route.Cidr == VpnRoute.IPv6Default.Cidr) hasIpv6 = true;
            else throw new ArgumentException("Global full capture routes must be exactly 0.0.0.0/0 and ::/0.", nameof(Routes));
        }
        if (!hasIpv4 || !hasIpv6)
            throw new ArgumentException("Global full capture requires both the IPv4 and IPv6 default routes.", nameof(Routes));
        if (DnsServer is null || !DnsServer.Equals(FailClosedDnsPlaceholder))
            throw new ArgumentException("Global full capture uses only the fail-closed documentation DNS placeholder.", nameof(DnsServer));
        return this;
    }

    /// <summary>The shared full-capture intent used by the platform plan builders.</summary>
    public VpnCapturePlan ToCapturePlan() => VpnCapturePlan.Full;

    /// <summary>Engine options matching this global plan; packet handling still fails closed for TCP and DNS.</summary>
    public ClientHostTunEngineOptions ToEngineOptions() => new()
    {
        Mtu = Mtu,
        CaptureIpv4 = true,
        CaptureIpv6 = true,
    };
}
