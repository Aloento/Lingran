using Foundation;
using NetworkExtension;
using Lingran.L3;
using Lingran.Mobile.Core.Tun;
using Lingran.Mobile.iOS.Core;

namespace Lingran.Mobile.iOS.Tunnel;

/// <summary>
/// NetworkExtension implementation of <see cref="IIosTunnelPlatform"/>. It translates an
/// <see cref="IosTunnelPlan"/> derived from the negotiated L3 lease into NEPacketTunnelNetworkSettings
/// (IPv4 + IPv6 interface addresses, included default routes, MTU and fail-closed DNS), calls
/// setTunnelNetworkSettings before CONFIRM is sent, clears settings with nil on teardown, and returns
/// a PacketTunnelFlowDevice over the provider's NEPacketTunnelFlow. It never opens a raw TUN fd.
/// </summary>
public sealed class NetworkExtensionTunnelPlatform : IIosTunnelPlatform, IClientHostTunPlatform
{
    private readonly NEPacketTunnelProvider _provider;
    private readonly Action<IosTunnelStatus> _publish;

    public NetworkExtensionTunnelPlatform(NEPacketTunnelProvider provider, Action<IosTunnelStatus> publish)
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(publish);
        _provider = provider;
        _publish = publish;
    }

    /// <summary>Builds the complete NetworkExtension settings object for a validated plan.</summary>
    public static NEPacketTunnelNetworkSettings CreateSettings(IosTunnelPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        plan.Validate();
        var settings = new NEPacketTunnelNetworkSettings(plan.TunnelRemoteAddress)
        {
            Mtu = plan.Mtu,
        };
        // Split capture can intentionally install no route for one family (and no DNS override).
        // Full capture always has both default routes and a fail-closed DNS placeholder.
        if (plan.IPv4IncludedRoutes.Count > 0)
        {
            settings.IPv4Settings = new NEIPv4Settings(
                [plan.TunnelIPv4Address.ToString()],
                [IosIpv4Mask.Format(plan.IPv4PrefixLength)])
            {
                IncludedRoutes = plan.IPv4IncludedRoutes
                    .Select(route => new NEIPv4Route(route.DestinationAddress, IosIpv4Mask.Format(route.PrefixLength)))
                    .ToArray(),
            };
        }
        if (plan.IPv6IncludedRoutes.Count > 0)
        {
            settings.IPv6Settings = new NEIPv6Settings(
                [plan.TunnelIPv6Address.ToString()],
                [(NSNumber)plan.IPv6PrefixLength])
            {
                IncludedRoutes = plan.IPv6IncludedRoutes
                    .Select(route => new NEIPv6Route(route.DestinationAddress, (NSNumber)route.PrefixLength))
                    .ToArray(),
            };
        }
        if (plan.DnsServer is not null)
            settings.DnsSettings = new NEDnsSettings([plan.DnsServer.ToString()]);
        return settings;
    }

    /// <summary>
    /// Builds NetworkExtension settings from the validated global dual-stack plan: both interface
    /// addresses, both default routes, MTU and the fail-closed DNS placeholder. TCP and DNS still fail
    /// closed in the ClientHost packet engine; this method never adds a DNS proxy or direct route.
    /// </summary>
    public static NEPacketTunnelNetworkSettings CreateGlobalSettings(MobileGlobalTunPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        plan.Validate();
        var settings = new NEPacketTunnelNetworkSettings(plan.TunnelRemoteAddress) { Mtu = plan.Mtu };
        var v4Routes = new List<NEIPv4Route>();
        var v6Routes = new List<NEIPv6Route>();
        foreach (VpnRoute route in plan.Routes)
        {
            if (route.Family == System.Net.Sockets.AddressFamily.InterNetwork)
                v4Routes.Add(new NEIPv4Route(route.Network.ToString(), IosIpv4Mask.Format(route.PrefixLength)));
            else
                v6Routes.Add(new NEIPv6Route(route.Network.ToString(), (NSNumber)route.PrefixLength));
        }
        settings.IPv4Settings = new NEIPv4Settings(
            [plan.TunnelIPv4Address.ToString()],
            [IosIpv4Mask.Format(plan.IPv4PrefixLength)])
        {
            IncludedRoutes = v4Routes.ToArray(),
        };
        settings.IPv6Settings = new NEIPv6Settings(
            [plan.TunnelIPv6Address.ToString()],
            [(NSNumber)plan.IPv6PrefixLength])
        {
            IncludedRoutes = v6Routes.ToArray(),
        };
        settings.DnsSettings = new NEDnsSettings([plan.DnsServer.ToString()]);
        return settings;
    }

    /// <summary>Applies the global plan settings and wraps NEPacketTunnelFlow for the ClientHost TUN data path.</summary>
    public async ValueTask<IL3TunDevice> EstablishGlobalTunAsync(MobileGlobalTunPlan plan, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(plan);
        cancellationToken.ThrowIfCancellationRequested();
        NEPacketTunnelNetworkSettings settings = CreateGlobalSettings(plan);
        await SetNetworkSettingsAsync(settings, cancellationToken).ConfigureAwait(false);
        NEPacketTunnelFlow? flow = _provider.PacketFlow;
        if (flow is null)
            throw new InvalidOperationException("NEPacketTunnelFlow is unavailable; the packet tunnel cannot be established.");
        return new PacketTunnelFlowDevice(flow, plan.Mtu);
    }

    /// <summary>Re-applies the global plan settings without replacing the active packet-flow device.</summary>
    public async ValueTask ReassertGlobalTunAsync(MobileGlobalTunPlan plan, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(plan);
        cancellationToken.ThrowIfCancellationRequested();
        NEPacketTunnelNetworkSettings settings = CreateGlobalSettings(plan);
        await SetNetworkSettingsAsync(settings, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask ApplySettingsAsync(IosTunnelPlan plan, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        NEPacketTunnelNetworkSettings settings = CreateSettings(plan);
        await SetNetworkSettingsAsync(settings, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public ValueTask ClearSettingsAsync(CancellationToken cancellationToken)
        // Passing nil to setTunnelNetworkSettings removes the tunnel interface, routes and DNS.
        => SetNetworkSettingsAsync(null, cancellationToken);

    /// <inheritdoc />
    public IL3TunDevice CreateTunnelDevice(IosTunnelPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        plan.Validate();
        NEPacketTunnelFlow? flow = _provider.PacketFlow;
        if (flow is null)
            throw new InvalidOperationException("NEPacketTunnelFlow is unavailable; the packet tunnel cannot be established.");
        return new PacketTunnelFlowDevice(flow, plan.Mtu);
    }

    /// <inheritdoc />
    public void SetReasserting(bool reasserting) => _provider.Reasserting = reasserting;

    /// <inheritdoc />
    public void Publish(IosTunnelStatus status) => _publish(status);

    private async ValueTask SetNetworkSettingsAsync(NETunnelNetworkSettings? settings, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            _provider.SetTunnelNetworkSettings(settings!, error =>
            {
                if (error is not null)
                {
                    completion.TrySetException(new IOException(
                        "setTunnelNetworkSettings failed: " + (error.LocalizedDescription ?? "unknown NetworkExtension error")));
                    return;
                }
                completion.TrySetResult();
            });
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            completion.TrySetException(exception);
        }
        // The native call cannot be cancelled. If the caller cancels, the session tears down and
        // calls ClearSettingsAsync; a completion arriving late only completes this abandoned TCS.
        await completion.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
    }
}