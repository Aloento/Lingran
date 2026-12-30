using TsubasaSharp.Mobile.Core.Tun;

namespace TsubasaSharp.Mobile.Core.L3;

/// <summary>Raised when no ts1-quic-l3/1 tunnel client is available in the build.</summary>
public sealed class L3TunClientUnavailableException : InvalidOperationException
{
    internal L3TunClientUnavailableException(string message) : base(message)
    {
    }
}

/// <summary>
/// Explicit fail-closed client used until the ts1-quic-l3/1 QUIC session client is present.
/// It never opens a tunnel and never moves packets; StartAsync rejects before invoking the
/// establishTun callback, so the VPN service never creates an OS TUN device it cannot carry.
/// </summary>
public sealed class UnavailableL3TunClient : IL3TunClient
{
    private const string Reason = "The ts1-quic-l3/1 QUIC session client is not present in this build.";

    /// <summary>The shared unavailable instance.</summary>
    public static UnavailableL3TunClient Instance { get; } = new();

    private UnavailableL3TunClient()
    {
        Status = new L3TunClientStatus(L3TunClientState.Unavailable, Reason);
    }

    /// <inheritdoc />
    public L3TunClientStatus Status { get; }

    /// <inheritdoc />
    public event Action<L3TunClientStatus>? StatusChanged { add { } remove { } }

    /// <inheritdoc />
    public ValueTask StartAsync(
        Func<VpnTunnelOffer, CancellationToken, ValueTask<TsubasaSharp.L3.IL3TunDevice>> establishTun,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(establishTun);
        return ValueTask.FromException(new L3TunClientUnavailableException(Reason));
    }

    /// <inheritdoc />
    public ValueTask StopAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;

    /// <inheritdoc />
    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
