using Lingran.L3;

namespace Lingran.Mobile.Core.L3;

/// <summary>Lifecycle state reported by an <see cref="IL3TunClient"/>.</summary>
public enum L3TunClientState
{
    /// <summary>The client is configured and ready to accept a tunnel request.</summary>
    Ready,
    /// <summary>The client is negotiating a lease; the TUN is created in beforeConfirm before CONFIRM.</summary>
    Connecting,
    /// <summary>The L3 lease is confirmed and the client owns the bound TUN device.</summary>
    Running,
    /// <summary>The tunnel stopped; the TUN device and session resources have been released.</summary>
    Stopped,
    /// <summary>The last start or run failed; session and TUN resources have been released.</summary>
    Faulted,
}

/// <summary>Non-secret status of the shared L3 tunnel client.</summary>
/// <param name="State">Lifecycle state.</param>
/// <param name="Message">Human-readable detail; never contains credentials or packet payloads.</param>
public sealed record L3TunClientStatus(L3TunClientState State, string Message);

/// <summary>
/// Shared seam between platform VPN services and the QUIC-L3 (standard ALPN h3) QUIC client. The
/// <see cref="L3QuicTunClient"/> adapter owns the real <c>L3QuicClientSession</c> and calls
/// <c>establishTun</c> from the session's <c>beforeConfirm</c> hook: after OFFER validation while
/// the lease is still Reserved and before CONFIRM/ACTIVE. The platform callback builds its OS
/// tunnel from the real <see cref="L3LeaseSnapshot"/> families/MTU/addresses (Android
/// VpnService.Builder.establish()), wraps the fd in an <see cref="IL3TunDevice"/> and returns it.
/// Returning normally lets the session confirm; throwing aborts the handshake without CONFIRM.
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

    /// <summary>Runs the connection handshake and starts moving packets; see the ownership contract on the type.</summary>
    ValueTask StartAsync(
        Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>> establishTun,
        CancellationToken cancellationToken = default);

    /// <summary>Stops the running tunnel and releases the device. Idempotent.</summary>
    ValueTask StopAsync(CancellationToken cancellationToken = default);
}
