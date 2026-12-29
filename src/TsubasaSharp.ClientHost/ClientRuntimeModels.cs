namespace TsubasaSharp.ClientHost;

/// <summary>Lifecycle state of an injected client exit transport.</summary>
public enum ClientRuntimeState
{
    Idle = 0,
    Connecting = 1,
    Connected = 2,
    Reconnecting = 3,
    Unavailable = 4,
    Faulted = 5,
    Closed = 6,
}

/// <summary>Transport family bound to a configured client exit. Values are stable identifiers, not wire codes.</summary>
public enum ClientCarrierKind
{
    Http3 = 0,
    TlsHttp2 = 1,
    NativeQuic = 2,
    QuicStream = 3,
}

/// <summary>Carrier-neutral, conservative tuning for a client exit runtime.</summary>
public sealed record ClientRuntimeOptions
{
    /// <summary>Null selects the runtime default; a direct transport ignores this hint.</summary>
    public ClientCarrierKind? PreferredCarrier { get; init; }

    /// <summary>Background actor tick interval; 0 disables the timer (callers must pulse explicitly).</summary>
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
