using TsubasaSharp.TS1;

namespace TsubasaSharp.V1.Session;

/// <summary>Lifecycle state of a client session runtime.</summary>
public enum Ts1RuntimeState
{
    Idle = 0,
    Connecting = 1,
    Connected = 2,
    Reconnecting = 3,
    Unavailable = 4,
    Faulted = 5,
    Closed = 6,
}

/// <summary>Why the runtime replaced a lost session or abandoned a no-progress session.</summary>
public enum Ts1SwitchReason
{
    CarrierClosed = 0,
    CarrierTimedOut = 1,
    NoProgress = 2,
    SessionClosed = 3,
}

/// <summary>Immutable view of connection state, carrier selection and the last real switch.</summary>
public sealed record Ts1RuntimeStatus
{
    public required Ts1RuntimeState State { get; init; }
    public Ts1CarrierKind? CurrentCarrier { get; init; }
    public Ts1CarrierKind? PreviousCarrier { get; init; }
    public long Generation { get; init; }
    public long? ActiveSessionId { get; init; }
    public Ts1SwitchReason? LastSwitchReason { get; init; }
    public long? LastSwitchAtMs { get; init; }
    public Ts1SwitchReason? LastReconnectReason { get; init; }
    public long? LastReconnectAtMs { get; init; }
    public Ts1CarrierKind? LastFailedCarrier { get; init; }
    public string? LastError { get; init; }
    public long? NextRetryAtMs { get; init; }
    public int SwitchesInWindow { get; init; }
    public int FailedConnectRounds { get; init; }
    public long? ConnectedSinceMs { get; init; }
    public Ts1CarrierCloseReason? LastCarrierCloseReason { get; init; }
}

/// <summary>Explicit, conservative policy for carrier choice and replacement.</summary>
public sealed record Ts1SessionRuntimeOptions
{
    /// <summary>Null selects Auto: QUIC first, then T1, using only registered and healthy candidates.</summary>
    public Ts1CarrierKind? PreferredCarrier { get; init; }

    public Ts1SessionOptions SessionOptions { get; init; } = new();

    /// <summary>Background actor tick interval; 0 disables the timer (callers must call PulseAsync).</summary>
    public int TickIntervalMs { get; init; } = 25;

    /// <summary>An eligible backlogged session with sufficient allowance must progress within this window.</summary>
    public long NoProgressTimeoutMs { get; init; } = 30_000;

    public long SwitchWindowMs { get; init; } = 300_000;
    public int MaxSwitchesPerWindow { get; init; } = 3;
    public int MaxConnectRounds { get; init; } = 3;
    public long InitialBackoffMs { get; init; } = 1_000;
    public long MaxBackoffMs { get; init; } = 30_000;
    public long StableConnectionMs { get; init; } = 30_000;
    public int ConnectTimeoutMs { get; init; } = 10_000;
}
