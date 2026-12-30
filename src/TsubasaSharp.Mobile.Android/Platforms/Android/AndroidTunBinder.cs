using Android.Net;
using Android.OS;
using TsubasaSharp.L3;
using TsubasaSharp.Mobile.Core.Tun;

namespace TsubasaSharp.Mobile.Android.Platforms.Android;

/// <summary>
/// Isolated VpnService.Builder integration. Builds and establishes the Android TUN from an
/// L3 OFFER inside the shared client's beforeConfirm hook. The app's own package is excluded
/// from the VPN (AddDisallowedApplication) so the QUIC relay UDP socket owned by this process
/// bypasses the TUN and cannot loop into the default route; the MsQuic socket fd is not exposed
/// for VpnService.protect(), so self-exclusion is the chosen mechanism and must be verified on
/// a real device/emulator before shipping.
/// </summary>
internal static class AndroidTunBinder
{
    public static IL3TunDevice Establish(VpnService service, VpnTunnelOffer offer, string sessionName)
    {
        ArgumentNullException.ThrowIfNull(service);
        VpnTunnelPlan plan = VpnTunnelPlan.Create(offer, sessionName);
        var builder = new VpnService.Builder(service);
        builder.SetSession(plan.SessionName);
        builder.SetMtu(plan.Mtu);
        builder.AddAddress(plan.TunnelIPv4Address.ToString(), plan.IPv4PrefixLength);
        builder.AddRoute("0.0.0.0", 0);
        // Always capture IPv6: the offered address when present, otherwise the plan's ULA blackhole.
        builder.AddAddress(plan.TunnelIPv6Address.ToString(), plan.IPv6PrefixLength);
        builder.AddRoute("::", 0);
        builder.AddDnsServer(plan.DnsServer.ToString());
        builder.SetBlocking(true);
        // Relay sockets live in this app process: exclude the app so QUIC never loops into TUN.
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
