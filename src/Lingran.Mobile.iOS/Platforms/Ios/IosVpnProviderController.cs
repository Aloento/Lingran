using Foundation;
using NetworkExtension;
using Lingran.Mobile.iOS.Core;

namespace Lingran.Mobile.iOS.Platforms.Ios;

/// <summary>
/// App-side controller for the packet-tunnel extension. This build has no iOS VPN client, so
/// StartAsync fails closed before touching NetworkExtension; StopAsync still requests that an
/// existing NetworkExtension tunnel stop.
/// </summary>
public sealed class IosVpnProviderController : IIosVpnController
{
    public const string ProviderBundleIdentifier = "to.aloen.lingran.tunnel";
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
                NEVpnStatus.Connected => new IosTunnelStatus(IosTunnelPhase.Running, IosTunnelSession.RunningMessage),
                NEVpnStatus.Connecting => new IosTunnelStatus(IosTunnelPhase.Starting, "NetworkExtension is starting the packet tunnel."),
                NEVpnStatus.Reasserting => new IosTunnelStatus(IosTunnelPhase.Reasserting, IosTunnelSession.ReassertingMessage),
                NEVpnStatus.Disconnecting => new IosTunnelStatus(IosTunnelPhase.Stopping, "NetworkExtension is stopping the packet tunnel."),
                NEVpnStatus.Disconnected => new IosTunnelStatus(IosTunnelPhase.Stopped, IosTunnelSession.StoppedMessage),
                _ => new IosTunnelStatus(IosTunnelPhase.Faulted, "NetworkExtension reported an invalid tunnel connection state."),
            };
        }
    }

    /// <inheritdoc />
    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        throw new InvalidOperationException("No iOS VPN client is available in this build.");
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
