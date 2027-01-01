namespace Lingran.TlsTcp;

/// <summary>Bounded flow-multiplexing settings shared by both ends of one T1 TLS session.</summary>
public sealed class TlsTcpMuxOptions
{
    /// <summary>Per-flow receive window advertised to the peer (also the maximum queued bytes for that flow).</summary>
    public int FlowReceiveWindowBytes { get; init; } = 4 * 1024 * 1024;
    /// <summary>Maximum simultaneously open flows on one TLS session.</summary>
    public int MaxConcurrentFlows { get; init; } = 64;
    /// <summary>Session read inactivity timeout; zero disables it (not recommended).</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    /// <summary>Client-side timeout waiting for an OpenResult.</summary>
    public TimeSpan FlowOpenTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Validates all bounds and throws <see cref="ArgumentException"/> on an invalid setting.</summary>
    public void Validate()
    {
        if (FlowReceiveWindowBytes is < 4096 or > TlsTcpProtocol.MaxFlowWindowBytes)
            throw new ArgumentOutOfRangeException(nameof(FlowReceiveWindowBytes), "The T1 flow receive window must be in 4096..16777216 bytes.");
        if (MaxConcurrentFlows is < 1 or > 1024)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows), "The T1 per-session flow limit must be in 1..1024.");
        if (IdleTimeout < TimeSpan.Zero || IdleTimeout > TimeSpan.FromDays(1))
            throw new ArgumentOutOfRangeException(nameof(IdleTimeout), "The T1 idle timeout must be between zero and one day.");
        if (FlowOpenTimeout <= TimeSpan.Zero || FlowOpenTimeout > TimeSpan.FromMinutes(10))
            throw new ArgumentOutOfRangeException(nameof(FlowOpenTimeout), "The T1 flow-open timeout must be positive and at most ten minutes.");
    }
}
