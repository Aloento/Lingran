using TsubasaSharp.Mobile.Core.Tun;

namespace TsubasaSharp.Mobile.Core.L3;

/// <summary>Lifecycle state reported by an <see cref="IL3TunClient"/>.</summary>
public enum L3TunClientState
{
    /// <summary>No tunnel client implementation is present in this build.</summary>
    Unavailable,
    /// <summary>A client implementation exists and is ready to accept a tunnel request.</summary>
    Ready,
    /// <summary>The client owns a TUN device and is moving packets.</summary>
    Running,
    /// <summary>The client stopped or failed; a new request may be made after recovery.</summary>
    Stopped,
    /// <summary>The last start or run failed; the reason is in the status message.</summary>
    Faulted,
}

/// <summary>Non-secret status of the shared L3 tunnel client.</summary>
/// <param name="State">Lifecycle state.</param>
/// <param name="Message">Human-readable detail; never contains credentials or packet payloads.</param>
public sealed record L3TunClientStatus(L3TunClientState State, string Message);

/// <summary>
/// Shared seam between platform VPN services and the ts1-quic-l3/1 QUIC client. The future
/// L3QuicClientSession adapter owns the QUIC relay and calls <c>establishTun</c> from its
/// <c>beforeConfirm</c> hook: after OFFER validation while the lease is still Reserved and
/// before CONFIRM/ACTIVE. The platform callback builds its OS tunnel from the offered
/// families/MTU/addresses (Android VpnService.Builder.establish()), wraps the fd in an
/// IL3TunDevice and returns it. Returning normally lets the session confirm; throwing aborts
/// the handshake without CONFIRM, so a rejected offer never installs OS routes.
/// Ownership contract: if <c>establishTun</c> throws, the platform owns nothing it did not
/// already release; if it returns a device and StartAsync later fails, ownership returns to the
/// caller, which must dispose it. After a successful StartAsync the client owns the device and
/// StopAsync must release it (including the underlying fd) before completing.
/// </summary>
public interface IL3TunClient : IAsyncDisposable
{
    /// <summary>Current non-secret status; safe to read from any thread.</summary>
    L3TunClientStatus Status { get; }

    /// <summary>Raised after <see cref="Status"/> changes. May fire on a worker thread.</summary>
    event Action<L3TunClientStatus>? StatusChanged;

    /// <summary>Runs the connection handshake and starts moving packets; see the ownership contract on the type.</summary>
    ValueTask StartAsync(
        Func<VpnTunnelOffer, CancellationToken, ValueTask<TsubasaSharp.L3.IL3TunDevice>> establishTun,
        CancellationToken cancellationToken = default);

    /// <summary>Stops the running tunnel and releases the device. Idempotent.</summary>
    ValueTask StopAsync(CancellationToken cancellationToken = default);
}
