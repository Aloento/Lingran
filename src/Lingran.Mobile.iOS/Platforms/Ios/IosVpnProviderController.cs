using Foundation;
using NetworkExtension;
using Lingran.Mobile.iOS.Core;

namespace Lingran.Mobile.iOS.Platforms.Ios;

/// <summary>
/// Production app-side controller: validates the shared App Group L3 configuration, installs a
/// NETunnelProviderManager pointing at the packet-tunnel extension, and starts/stops its session.
/// The extension process independently loads the same config, trust roots and secret files from the
/// App Group container. No server address, trust root or credential is fabricated in code.
/// </summary>
public sealed class IosVpnProviderController : IIosVpnController
{
    public const string ProviderBundleIdentifier = "to.aloen.lingran.tunnel";
    // App-side state comes from NetworkExtension, which does not reveal which in-provider data plane
    // (QUIC-L3 or ClientHost TUN) is active; keep the message neutral instead of claiming an L3 lease.
    public const string ConnectedMessage = "NetworkExtension reported the packet tunnel as connected.";
    private readonly object _gate = new();
    private NETunnelProviderManager? _manager;
    private IosTunnelStatus _status = new(IosTunnelPhase.Stopped, IosTunnelSession.StoppedMessage);

    /// <inheritdoc />
    public IosTunnelStatus Status
    {
        get
        {
            NETunnelProviderManager? manager;
            lock (_gate) manager = _manager;
            NEVpnStatus? native = manager?.Connection?.Status;
            if (native is null)
            {
                lock (_gate) return _status;
            }
            return native.Value switch
            {
                NEVpnStatus.Connected => new IosTunnelStatus(IosTunnelPhase.Running, ConnectedMessage),
                NEVpnStatus.Connecting => new IosTunnelStatus(IosTunnelPhase.Starting, "NetworkExtension is starting the packet tunnel."),
                NEVpnStatus.Reasserting => new IosTunnelStatus(IosTunnelPhase.Reasserting, IosTunnelSession.ReassertingMessage),
                NEVpnStatus.Disconnecting => new IosTunnelStatus(IosTunnelPhase.Stopping, "NetworkExtension is stopping the packet tunnel."),
                NEVpnStatus.Disconnected => new IosTunnelStatus(IosTunnelPhase.Stopped, IosTunnelSession.StoppedMessage),
                _ => new IosTunnelStatus(IosTunnelPhase.Faulted, "NetworkExtension reported an invalid tunnel connection state."),
            };
        }
    }

    /// <inheritdoc />
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string containerRoot = GetContainerRoot();
        // Fail closed in the app before touching NetworkExtension: the same strict loader the
        // extension uses validates config, trust roots and credentials here. Disposed after use;
        // the extension reads the shared files again in its own process.
        IosTunnelCapture capture;
        using (IosL3Configuration configuration = await IosL3ConfigStore.LoadAsync(
            IosL3AppGroup.CreatePaths(containerRoot), cancellationToken: cancellationToken).ConfigureAwait(false))
        {
            capture = configuration.Profile.Capture;
        }
        IosTunnelBypassGuard bypassGuard = IosTunnelBypassGuard.ForCapture(capture);

        NETunnelProviderManager manager = await FindManagerAsync(cancellationToken).ConfigureAwait(false);
        await manager.LoadFromPreferencesAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
        var protocol = new NETunnelProviderProtocol
        {
            ProviderBundleIdentifier = ProviderBundleIdentifier,
            ServerAddress = "lingran-l3",
        };
        // Full capture opts into include-all-networks + enforced routes (no fallback outside the
        // tunnel); split capture keeps NetworkExtension's split-routing behavior.
        protocol.IncludeAllNetworks = bypassGuard.IncludeAllNetworks;
        if (bypassGuard.ExcludeLocalNetworks is bool excludeLocalNetworks)
            protocol.ExcludeLocalNetworks = excludeLocalNetworks;
        if (bypassGuard.EnforceRoutes is bool enforceRoutes && OperatingSystem.IsIOSVersionAtLeast(16, 4))
            protocol.EnforceRoutes = enforceRoutes;
        protocol.ProviderConfiguration = new NSDictionary<NSString, NSObject>(new NSString("l3"), new NSString("v1"));
        manager.ProtocolConfiguration = protocol;
        manager.LocalizedDescription = "Lingran L3";
        manager.Enabled = true;
        manager.OnDemandEnabled = false;
        await manager.SaveToPreferencesAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
        await manager.LoadFromPreferencesAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
        if (manager.Connection is not NETunnelProviderSession session)
            throw new InvalidOperationException("NetworkExtension did not create a NETunnelProviderSession for the packet-tunnel provider.");
        bool accepted = session.StartTunnel(new NSDictionary<NSString, NSObject>(), out NSError? error);
        if (!accepted)
            throw new InvalidOperationException("NetworkExtension refused to start the packet tunnel: " + (error?.LocalizedDescription ?? "unknown error"));
        lock (_gate)
        {
            _manager = manager;
            _status = new IosTunnelStatus(IosTunnelPhase.Starting, "NetworkExtension accepted the start request; waiting for the provider.");
        }
    }

    /// <inheritdoc />
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        NETunnelProviderManager manager = await FindManagerAsync(cancellationToken).ConfigureAwait(false);
        if (manager.Connection is NETunnelProviderSession session) session.StopTunnel();
        lock (_gate)
        {
            _manager = manager;
            _status = new IosTunnelStatus(IosTunnelPhase.Stopping, "Requested that NetworkExtension stop the packet tunnel.");
        }
    }

    private static string GetContainerRoot()
    {
        NSUrl? container = NSFileManager.DefaultManager.GetContainerUrl(IosL3AppGroup.Identifier);
        string? root = container?.Path;
        if (string.IsNullOrWhiteSpace(root))
            throw new IosL3ConfigurationException(["App Group container " + IosL3AppGroup.Identifier + " is unavailable; the app must be signed with the application-groups entitlement and installed with a matching provisioning profile."]);
        return root;
    }

    private static async Task<NETunnelProviderManager> FindManagerAsync(CancellationToken cancellationToken)
    {
        var completion = new TaskCompletionSource<NSArray>(TaskCreationOptions.RunContinuationsAsynchronously);
        NETunnelProviderManager.LoadAllFromPreferences((managers, error) =>
        {
            if (error is not null) completion.TrySetException(new InvalidOperationException("Could not load NetworkExtension VPN preferences: " + (error.LocalizedDescription ?? "unknown error")));
            else completion.TrySetResult(managers);
        });
        NSArray existing = await completion.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        foreach (NSObject item in existing)
        {
            if (item is NETunnelProviderManager manager && manager.ProtocolConfiguration is NETunnelProviderProtocol protocol
                && string.Equals(protocol.ProviderBundleIdentifier, ProviderBundleIdentifier, StringComparison.Ordinal))
                return manager;
        }
        return new NETunnelProviderManager();
    }
}
