namespace Lingran.TunnelCore;

/// <summary>Bounded flow-multiplexing settings shared by both ends of one authenticated tunnel session.</summary>
public sealed class TunnelFlowMuxOptions
{
    /// <summary>Per-flow receive window advertised to the peer (also the maximum queued bytes for that flow).</summary>
    public int FlowReceiveWindowBytes { get; init; } = 4 * 1024 * 1024;
    /// <summary>
    /// Bytes this side must consume from one flow before returning a WindowUpdate credit. Zero selects the
    /// protocol default of one quarter of <see cref="FlowReceiveWindowBytes"/>; smaller values return credit
    /// sooner (more control frames), larger values batch credit more aggressively. Never exceeds the receive window.
    /// </summary>
    public int WindowUpdateThresholdBytes { get; init; }
    /// <summary>Maximum simultaneously open flows on one tunnel session.</summary>
    public int MaxConcurrentFlows { get; init; } = 64;
    /// <summary>Session read inactivity timeout; zero disables it (not recommended).</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    /// <summary>Client-side timeout waiting for an OpenResult.</summary>
    public TimeSpan FlowOpenTimeout { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>Internal/experimental sender-side effective window override; null selects opt-in environment tuning (off by default).</summary>
    internal TunnelEffectiveWindowSettings? EffectiveSendWindow { get; init; }

    /// <summary>Validates all bounds and throws <see cref="ArgumentException"/> on an invalid setting.</summary>
    public void Validate()
    {
        if (FlowReceiveWindowBytes is < 4096 or > TunnelProtocol.MaxFlowWindowBytes)
            throw new ArgumentOutOfRangeException(nameof(FlowReceiveWindowBytes), "The tunnel flow receive window must be in 4096..16777216 bytes.");
        if (WindowUpdateThresholdBytes < 0 || WindowUpdateThresholdBytes > FlowReceiveWindowBytes)
            throw new ArgumentOutOfRangeException(nameof(WindowUpdateThresholdBytes), "The tunnel window-update threshold must be zero (auto) or between 1 and the flow receive window.");
        if (MaxConcurrentFlows is < 1 or > 1024)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows), "The tunnel per-session flow limit must be in 1..1024.");
        if (IdleTimeout < TimeSpan.Zero || IdleTimeout > TimeSpan.FromDays(1))
            throw new ArgumentOutOfRangeException(nameof(IdleTimeout), "The tunnel idle timeout must be between zero and one day.");
        if (FlowOpenTimeout <= TimeSpan.Zero || FlowOpenTimeout > TimeSpan.FromMinutes(10))
            throw new ArgumentOutOfRangeException(nameof(FlowOpenTimeout), "The tunnel flow-open timeout must be positive and at most ten minutes.");
    }
}
