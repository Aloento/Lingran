namespace TsubasaSharp.Transport;

/// <summary>
/// Lifecycle of a latest session that may rest and come back under a fresh authenticated look flow.
/// Resting retains the existing session id, phase-one keys, packet sequence space, replay windows and
/// measured path state; it creates no new LatestSession and never changes the negotiated capabilities.
/// </summary>
public enum TransportRestState
{
    Active,
    Resting,
    Resumed,
    Expired,
}

/// <summary>Client view of rest state and the bounded retention deadline.</summary>
public sealed record TransportRestStatus(uint SessionId, TransportRestState State, DateTime? SinceUtc, DateTime? UntilUtc);

/// <summary>Server view of one session's rest state, raised on transitions and available by query.</summary>
public sealed record ServerRestStatus(uint SessionId, string PeerName, TransportRestState State, DateTime? SinceUtc, DateTime? UntilUtc);

internal static class TransportRestPolicy
{
    internal static TimeSpan ValidateRetention(TimeSpan retention)
    {
        if (retention <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(retention), "rest retention must be positive");
        if (retention > TimeSpan.FromDays(7))
            throw new ArgumentOutOfRangeException(nameof(retention), "rest retention must not exceed seven days");
        return retention;
    }
}
