using System.Net;

namespace TsubasaSharp.TunnelHost;

/// <summary>
/// Bounded reconnect/roam policy for a running TUN host. When enabled and the transport implements
/// <see cref="IRawIpTransportRecovery"/>, a dead data plane is rebuilt without closing the TUN device.
/// </summary>
public sealed record TunnelReconnectOptions
{
    /// <summary>Opt in to automatic recovery. Disabled by default for embedders.</summary>
    public bool Enabled { get; init; }
    /// <summary>Delay before the first recovery attempt.</summary>
    public TimeSpan InitialDelay { get; init; } = TimeSpan.FromSeconds(1);
    /// <summary>Upper bound for the exponential backoff delay.</summary>
    public TimeSpan MaxDelay { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>Maximum number of attempts; zero retries until stopped or recovered.</summary>
    public int MaxAttempts { get; init; }
    /// <summary>Timeout for one reconnect attempt (DNS resolution plus transport handshake).</summary>
    public TimeSpan AttemptTimeout { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>How often the host checks that the transport session is still established.</summary>
    public TimeSpan HealthCheckInterval { get; init; } = TimeSpan.FromSeconds(2);

    public void Validate()
    {
        if (InitialDelay <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(InitialDelay), "InitialDelay must be positive.");
        if (MaxDelay < InitialDelay) throw new ArgumentOutOfRangeException(nameof(MaxDelay), "MaxDelay must be at least InitialDelay.");
        if (MaxAttempts < 0) throw new ArgumentOutOfRangeException(nameof(MaxAttempts), "MaxAttempts must be zero (unlimited) or positive.");
        if (AttemptTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(AttemptTimeout), "AttemptTimeout must be positive.");
        if (HealthCheckInterval <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(HealthCheckInterval), "HealthCheckInterval must be positive.");
    }
}

/// <summary>
/// Optional transport capability polled by the host health monitor. Returning a non-empty list means the
/// relay endpoint moved (for example DNS now resolves to a new address); the host then runs a recovery.
/// </summary>
public interface IRawIpTransportRelayMonitor
{
    /// <summary>Returns the newly resolved relay addresses when they differ from the pinned endpoint, or null when unchanged.</summary>
    Task<IReadOnlyList<IPAddress>?> GetChangedRelayAddressesAsync(CancellationToken cancellationToken);
}

/// <summary>Outcome of one recovery attempt. A null <see cref="Transport"/> keeps the current transport object.</summary>
public sealed record RawIpTransportReconnectResult
{
    /// <summary>Optional replacement transport; it must be established when returned.</summary>
    public IRawIpTransport? Transport { get; init; }
    /// <summary>
    /// Relay endpoint addresses that must keep their bypass route after roaming. Null keeps the previous
    /// list; a non-empty list replaces it. The host re-captures OS state and re-pins these addresses.
    /// </summary>
    public IReadOnlyList<IPAddress>? RelayAddresses { get; init; }
}

/// <summary>
/// Optional transport capability used by <see cref="RawIpTunnelHost"/> on data-plane failure or transport
/// loss. The implementation owns endpoint re-resolution, closing the old session and establishing a new one.
/// </summary>
public interface IRawIpTransportRecovery
{
    /// <summary>Attempts to establish a fresh transport session. Must honor cancellation promptly.</summary>
    Task<RawIpTransportReconnectResult> ReconnectAsync(CancellationToken cancellationToken);
}
