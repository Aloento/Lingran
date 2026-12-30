using TsubasaSharp.L3;

namespace TsubasaSharp.Mobile.Core.Tun;

/// <summary>Android L3 capture mode: explicit dual-stack full tunnel or explicit split routes.</summary>
public enum VpnCaptureMode
{
    Full,
    Split,
}

/// <summary>
/// Android capture constraints derived from the shared client l3.capture configuration. Full capture
/// requires both IPv4 and IPv6 leases and installs both default routes. Split capture installs only
/// the listed routes, leaves system DNS untouched (no DNS server is configured on the VPN), requires
/// at least one IPv4 route, and rejects /0 routes so default-route and DNS ownership stay unambiguous.
/// </summary>
public sealed record VpnCapturePlan
{
    public const int MaxSplitRoutes = 128;
    public VpnCaptureMode Mode { get; init; } = VpnCaptureMode.Full;
    public IReadOnlyList<VpnRoute> Routes { get; init; } = [];

    public static VpnCapturePlan Full { get; } = new() { Mode = VpnCaptureMode.Full };

    public byte RequiredFamilies
    {
        get
        {
            if (Mode == VpnCaptureMode.Full) return L3AddressFamilies.All;
            byte families = 0;
            foreach (VpnRoute route in Routes)
            {
                if (route is null) continue;
                if (route.Family == System.Net.Sockets.AddressFamily.InterNetwork)
                    families |= L3AddressFamilies.IPv4;
                else if (route.Family == System.Net.Sockets.AddressFamily.InterNetworkV6)
                    families |= L3AddressFamilies.IPv6;
            }
            return families;
        }
    }

    public static VpnCapturePlan Split(IEnumerable<VpnRoute> routes)
    {
        ArgumentNullException.ThrowIfNull(routes);
        return new VpnCapturePlan { Mode = VpnCaptureMode.Split, Routes = routes.ToArray() }.Validate();
    }

    public VpnCapturePlan Validate()
    {
        if (Mode == VpnCaptureMode.Full)
        {
            if (Routes.Count != 0)
                throw new ArgumentException("Full capture cannot carry explicit split routes.", nameof(Routes));
            return this;
        }
        if (Mode != VpnCaptureMode.Split)
            throw new ArgumentException("The Android L3 capture mode is invalid.", nameof(Mode));
        if (Routes.Count == 0 || Routes.Count > MaxSplitRoutes)
            throw new ArgumentException("Split capture requires 1..128 explicit routes.", nameof(Routes));
        var seen = new HashSet<string>(StringComparer.Ordinal);
        bool hasIpv4 = false;
        foreach (VpnRoute route in Routes)
        {
            if (route is null) throw new ArgumentException("Split capture routes must not be null.", nameof(Routes));
            route.Validate();
            if (!seen.Add(route.Cidr))
                throw new ArgumentException("Split capture routes must be unique.", nameof(Routes));
            if (route.PrefixLength == 0)
                throw new ArgumentException("Android L3 VPN requires capture.mode=full for default routes.", nameof(Routes));
            if (route.Family == System.Net.Sockets.AddressFamily.InterNetwork) hasIpv4 = true;
        }
        if (!hasIpv4)
            throw new ArgumentException("Android L3 VPN requires at least one IPv4 capture route.", nameof(Routes));
        return this;
    }
}
