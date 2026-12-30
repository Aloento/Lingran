using Android.Net;
using Android.OS;
using TsubasaSharp.L3;
using TsubasaSharp.Mobile.Core.Tun;

namespace TsubasaSharp.Mobile.Android.Platforms.Android;

/// <summary>
/// Isolated VpnService.Builder integration. Builds and establishes the Android TUN from the real
/// L3 lease snapshot inside the shared session's beforeConfirm hook (while the lease is Reserved
/// and before CONFIRM). The plan uses /32 IPv4 and /128 IPv6 interface prefixes plus default
/// routes because L3 pools are arbitrary and the lease carries no prefix or gateway; IPv6 is
/// always captured (offered address or local fail-closed ULA blackhole). DNS is a reserved
/// in-tunnel fail-closed placeholder captured by the default route, never an underlying-network
/// resolver. The app's own package is excluded from the VPN (AddDisallowedApplication) so the
/// in-process MsQuic relay UDP socket bypasses the TUN and cannot loop into the default route;
/// MsQuic does not expose its socket fd for VpnService.protect(), so self-exclusion is the chosen
/// mechanism and must be verified on a real device/emulator before shipping.
/// </summary>
internal static class AndroidTunBinder
{
    public static PosixTunDevice Establish(VpnService service, L3LeaseSnapshot lease, string sessionName)
    {
        ArgumentNullException.ThrowIfNull(service);
        VpnTunnelPlan plan = VpnTunnelPlan.Create(lease, sessionName);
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
