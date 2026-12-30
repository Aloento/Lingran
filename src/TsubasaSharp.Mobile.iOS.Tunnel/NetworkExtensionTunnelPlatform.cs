using Foundation;
using NetworkExtension;
using TsubasaSharp.L3;
using TsubasaSharp.Mobile.iOS.Core;

namespace TsubasaSharp.Mobile.iOS.Tunnel;

/// <summary>
/// NetworkExtension implementation of <see cref="IIosTunnelPlatform"/>. It translates an
/// <see cref="IosTunnelPlan"/> derived from the negotiated L3 lease into NEPacketTunnelNetworkSettings
/// (IPv4 + IPv6 interface addresses, included default routes, MTU and fail-closed DNS), calls
/// setTunnelNetworkSettings before CONFIRM is sent, clears settings with nil on teardown, and returns
/// a PacketTunnelFlowDevice over the provider's NEPacketTunnelFlow. It never opens a raw TUN fd.
/// </summary>
public sealed class NetworkExtensionTunnelPlatform : IIosTunnelPlatform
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