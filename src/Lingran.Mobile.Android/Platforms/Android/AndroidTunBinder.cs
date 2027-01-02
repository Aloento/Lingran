using Android.Net;
using Android.OS;
using Lingran.L3;
using Lingran.Mobile.Core.Tun;

namespace Lingran.Mobile.Android.Platforms.Android;

/// <summary>
/// Isolated VpnService.Builder integration. Builds and establishes the Android TUN either from the
/// real L3 lease snapshot inside the shared session's beforeConfirm hook (legacy path) or from the
/// validated global dual-stack plan (explicit ClientHost TUN path, without an L3 lease). L3 plans use
/// /32 IPv4 and /128 IPv6 interface prefixes because L3 pools are arbitrary and the lease carries no
/// prefix or gateway. Capture is driven by the selected plan: full capture installs default routes
/// and fails-closed in-tunnel DNS (RFC 5737 placeholder); split capture installs only the configured
/// non-default prefixes and never configures VPN DNS. The global plan always installs both default
/// routes, both documentation/ULA local interface addresses and the fail-closed DNS placeholder.
/// The app's own package is excluded from the VPN (AddDisallowedApplication) so in-process relay /
/// ClientHost transport UDP sockets bypass the TUN and cannot loop into a default route. This also
/// means the app's own traffic bypasses the VPN; that existing limitation must be verified and
/// redesigned before shipping on a real device/emulator. ClientHost data-plane TCP and DNS remain
/// fail-closed in the packet engine and this binder never creates a direct or slow bypass.
/// </summary>
internal static class AndroidTunBinder
{
    public static PosixTunDevice Establish(VpnService service, L3LeaseSnapshot lease, VpnCapturePlan capturePlan, string sessionName)
    {
        ArgumentNullException.ThrowIfNull(service);
        ArgumentNullException.ThrowIfNull(capturePlan);
        VpnTunnelPlan plan = VpnTunnelPlan.Create(lease, capturePlan, sessionName);
        var builder = new VpnService.Builder(service);
        builder.SetSession(plan.SessionName);
        builder.SetMtu(plan.Mtu);
        if (plan.CaptureIpv4) builder.AddAddress(plan.TunnelIPv4Address.ToString(), plan.IPv4PrefixLength);
        if (plan.CaptureIpv6) builder.AddAddress(plan.TunnelIPv6Address.ToString(), plan.IPv6PrefixLength);
        foreach (VpnRoute route in plan.Routes) builder.AddRoute(route.Network.ToString(), route.PrefixLength);
        if (plan.ConfigureDnsServer) builder.AddDnsServer(plan.DnsServer.ToString());
        return Finish(service, builder, plan.Mtu);
    }

    /// <summary>Builds the global IPv4+IPv6 TUN from a validated <see cref="MobileGlobalTunPlan"/> without an L3 lease.</summary>
    public static PosixTunDevice EstablishGlobal(VpnService service, MobileGlobalTunPlan plan)
    {
        ArgumentNullException.ThrowIfNull(service);
        ArgumentNullException.ThrowIfNull(plan);
        plan.Validate();
        var builder = new VpnService.Builder(service);
        builder.SetSession(plan.SessionName);
        builder.SetMtu(plan.Mtu);
        builder.AddAddress(plan.TunnelIPv4Address.ToString(), plan.IPv4PrefixLength);
        builder.AddAddress(plan.TunnelIPv6Address.ToString(), plan.IPv6PrefixLength);
        foreach (VpnRoute route in plan.Routes) builder.AddRoute(route.Network.ToString(), route.PrefixLength);
        builder.AddDnsServer(plan.DnsServer.ToString());
        return Finish(service, builder, plan.Mtu);
    }

    private static PosixTunDevice Finish(VpnService service, VpnService.Builder builder, int mtu)
    {
        builder.SetBlocking(true);
        // Relay and ClientHost transport sockets live in this app process: exclude the app so they
        // never loop into the default route. This is a pre-existing limitation for app-originated traffic.
        builder.AddDisallowedApplication(service.PackageName!);
        ParcelFileDescriptor? descriptor = builder.Establish();
        if (descriptor is null)
            throw new InvalidOperationException("VpnService.Builder.establish() returned null (VPN consent missing or revoked).");
        int fd = descriptor.DetachFd();
        descriptor.Dispose();
        try
        {
            return new PosixTunDevice(fd, "tun0", mtu);
        }
        catch
        {
            // The descriptor was detached before the device could take ownership; close it via a throwaway POSIX handle.
            try { using var stream = new System.IO.FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle((IntPtr)fd, ownsHandle: true), System.IO.FileAccess.ReadWrite, 1); }
            catch (Exception) { }
            throw;
        }
    }
}
