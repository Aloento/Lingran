using Android.Net;
using Android.OS;
using Lingran.L3;
using Lingran.Mobile.Core.Tun;

namespace Lingran.Mobile.Android.Platforms.Android;

/// <summary>
/// Isolated VpnService.Builder integration. Builds and establishes the Android TUN from the
/// full-tunnel interface description supplied by the mobile VPN client. The plan uses /32 IPv4
/// and /128 IPv6 interface prefixes because the tunnel carries arbitrary remote networks. Capture
/// is driven by the installed capture plan: full capture installs default routes and a fail-closed
/// in-tunnel DNS placeholder; split capture installs only the configured non-default prefixes and
/// never configures VPN DNS. VpnTunnelPlan.Create rejects an interface whose family mask does not
/// match the capture plan's required families before any Builder is constructed, so routes are
/// never silently ignored. The app's own package is excluded from the VPN
/// (AddDisallowedApplication) so its transport sockets bypass the TUN and cannot loop into a
/// default route; self-exclusion must be verified on a real device or emulator before shipping.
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
        builder.SetBlocking(true);
        // Transport sockets live in this app process: exclude the app so they never loop into the TUN.
        builder.AddDisallowedApplication(service.PackageName!);

        ParcelFileDescriptor? descriptor = builder.Establish();
        if (descriptor is null)
            throw new InvalidOperationException("VpnService.Builder.establish() returned null (VPN consent missing or revoked).");
        int fd = descriptor.DetachFd();
        descriptor.Dispose();
        try
        {
            return new PosixTunDevice(fd, "tun0", plan.Mtu);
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
