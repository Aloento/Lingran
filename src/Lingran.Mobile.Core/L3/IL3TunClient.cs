using Lingran.L3;

namespace Lingran.Mobile.Core.L3;

/// <summary>Lifecycle state reported by an <see cref="IL3TunClient"/>.</summary>
public enum L3TunClientState
{
    /// <summary>The client is configured and ready to accept a tunnel request.</summary>
    Ready,
    /// <summary>The client is starting the VPN and creating the platform TUN device.</summary>
    Connecting,
    /// <summary>The tunnel is running and the client owns the bound TUN device.</summary>
    Running,
    /// <summary>The tunnel stopped; the TUN device and session resources have been released.</summary>
    Stopped,
    /// <summary>The last start or run failed; session and TUN resources have been released.</summary>
    Faulted,
}

/// <summary>Non-secret status of a mobile VPN tunnel client.</summary>
/// <param name="State">Lifecycle state.</param>
/// <param name="Message">Human-readable detail; never contains credentials or packet payloads.</param>
public sealed record L3TunClientStatus(L3TunClientState State, string Message);

/// <summary>
/// Shared seam between platform VPN services and the mobile full-tunnel client. The client calls
/// <c>establishTun</c> with the fixed full-tunnel interface description (dual-stack addresses and
/// MTU); the platform callback builds its OS tunnel (Android VpnService.Builder.establish()), wraps
/// the device in an <see cref="IL3TunDevice"/> and returns it. Returning normally lets the client
/// start packet forwarding; throwing aborts the start.
/// Ownership contract: if <c>establishTun</c> throws, the platform owns anything it created and
/// must release it before throwing; if it returns a device and the start later fails, the client
/// disposes that device before <see cref="StartAsync"/> throws. After a successful StartAsync the
/// client owns the device and <see cref="StopAsync"/> releases it (including the underlying fd).
/// Platform devices must make <see cref="IAsyncDisposable.DisposeAsync"/> idempotent because the
/// service may defensively dispose the same fd after client cleanup.
/// </summary>
public interface IL3TunClient : IAsyncDisposable
{
    /// <summary>Current non-secret status; safe to read from any thread.</summary>
    L3TunClientStatus Status { get; }

    /// <summary>Raised after <see cref="Status"/> changes. May fire on a worker thread.</summary>
    event Action<L3TunClientStatus>? StatusChanged;

    /// <summary>Starts the VPN and packet forwarding; see the ownership contract on the type.</summary>
    ValueTask StartAsync(
        Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>> establishTun,
        CancellationToken cancellationToken = default);

    /// <summary>Stops the running tunnel and releases the device. Idempotent.</summary>
    ValueTask StopAsync(CancellationToken cancellationToken = default);
}
