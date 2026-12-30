namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Platform-owned L3 server gateway lifecycle. A backend prepares the native TUN/routing/firewall/NAT state,
/// exposes the non-owning TUN adapter used by <see cref="TsubasaSharp.L3.Quic.L3QuicServer"/>, clears per-lease
/// kernel state through <see cref="LeaseCleaner"/>, and rolls back only resources it owns. Startup failures must
/// leave the backend rolled back or faulted closed; host wiring treats any rollback failure as fatal and retained.
/// Backends expose the exact lease/policy instances they were configured with so <see cref="L3GatewayHost"/> can
/// reject a composition whose kernel rules/leases would drift from the QUIC server before any platform state starts.
/// </summary>
public interface IL3GatewayBackend : IL3LeaseCleaner, IAsyncDisposable
{
    L3GatewayBackendState State { get; }
    string? LastError { get; }
    IL3TunDevice TunDevice { get; }
    IL3LeaseCleaner LeaseCleaner { get; }
    L3LeaseOptions LeaseOptions { get; }
    L3PolicyTable Policy { get; }

    /// <summary>
    /// Raised after a running backend fails closed (for example a WinDivert engine reader fault). The owner must stop
    /// exposing the tunnel/server; the backend schedules its own rollback. Implementations without a post-start fault
    /// source may leave the default no-op implementation.
    /// </summary>
    event Action<string>? Faulted { add { } remove { } }
    ValueTask StartAsync(CancellationToken cancellationToken = default);
    ValueTask<bool> RollbackAsync(CancellationToken cancellationToken = default);
    // ClearLeaseAsync is inherited from IL3LeaseCleaner.
}
