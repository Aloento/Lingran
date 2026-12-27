namespace TsubasaSharp.Telemetry;

/// <summary>A wire payload window; a window is active when <c>Hi &gt;= Lo</c> and <c>Hi &gt; 0</c>.</summary>
public readonly record struct WindowRange(int Lo, int Hi)
{
    /// <summary>Whether the window excludes some wire payload sizes.</summary>
    public bool IsActive => Hi >= Lo && Hi > 0;
}

/// <summary>One chain segment's measured quality, as carried by the link-aware metric series.</summary>
public sealed record HopStatus
{
    /// <summary>Zero-based chain position; hop 0 is the client's own segment.</summary>
    public int Hop { get; init; }

    /// <summary>Minimum round trip on the segment.</summary>
    public TimeSpan MinRtt { get; init; }

    /// <summary>Loss ratio in 0..1, the segment's return-path loss toward the client.</summary>
    public double Loss { get; init; }

    /// <summary>Estimated bottleneck bandwidth in bytes per second.</summary>
    public double BottleneckBytesPerSecond { get; init; }

    /// <summary>The wire window this segment shapes to.</summary>
    public WindowRange Window { get; init; }
}

/// <summary>
/// Immutable measured path quality of one session, describing the measured values reported by the
/// <c>relay.Stats</c> snapshot. Counters are monotonic for the lifetime of the session.
/// </summary>
public sealed record TelemetrySnapshot
{
    /// <summary>An all-zero snapshot, used while no measurement has been taken yet.</summary>
    public static TelemetrySnapshot Empty { get; } = new();

    /// <summary>Minimum observed round trip.</summary>
    public TimeSpan MinRtt { get; init; }

    /// <summary>Last measured round trip.</summary>
    public TimeSpan LastRtt { get; init; }

    /// <summary>Estimated bottleneck bandwidth in bytes per second.</summary>
    public double BottleneckBytesPerSecond { get; init; }

    /// <summary>Residual loss ratio in 0..1 (measured after repair); zero while repair is off.</summary>
    public double Loss { get; init; }

    /// <summary>Drop window bounds in wire bytes.</summary>
    public WindowRange Window { get; init; }

    /// <summary>Current maximum wire payload in bytes.</summary>
    public int MaxWire { get; init; }

    /// <summary>Application datagrams handed up.</summary>
    public ulong Delivered { get; init; }

    /// <summary>Of those, datagrams reconstructed by repair.</summary>
    public ulong Recovered { get; init; }

    /// <summary>Application bytes sent into the tunnel.</summary>
    public ulong BytesUp { get; init; }

    /// <summary>Application bytes received out of the tunnel.</summary>
    public ulong BytesDown { get; init; }

    /// <summary>Whether the session is protected by its post-quantum keys.</summary>
    public bool Secured { get; init; }
}
