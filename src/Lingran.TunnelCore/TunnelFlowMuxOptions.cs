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
    /// <summary>Opt-in sender-side adaptive outstanding cap: use the shared StreamCore session's delivered-rate/RTT
    /// estimate to bound in-flight tunnel bytes instead of the full peer-advertised credit window. Prevents startup
    /// overshoot and bufferbloat on low-capacity paths while retaining the full window on high-BDP paths.</summary>
    public bool AdaptiveFlowWindow { get; init; }
    /// <summary>Minimum local outstanding bytes when <see cref="AdaptiveFlowWindow"/> is enabled.</summary>
    public int AdaptiveFlowWindowMinBytes { get; init; } = 1024 * 1024;
    /// <summary>BDP multiplier for the adaptive local outstanding cap (clamped to the advertised receive window).</summary>
    public double AdaptiveFlowWindowBdpFactor { get; init; } = 2.0;
    /// <summary>Sustained returned-credit rate above which the adaptive local cap opens to the full advertised window
    /// (distinguishes high-capacity paths from a low-capacity path without relying on a delivered-rate sample that
    /// application-limited startup withholding may suppress).</summary>
    public double AdaptiveFlowWindowUpgradeMbps { get; init; } = 35.0;
    public int MaxConcurrentFlows { get; init; } = 64;
    /// <summary>Session read inactivity timeout; zero disables it (not recommended).</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    /// <summary>Client-side timeout waiting for an OpenResult.</summary>
    public TimeSpan FlowOpenTimeout { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>Internal/experimental sender-side effective window override; null selects opt-in environment tuning (off by default).</summary>
    internal TunnelEffectiveWindowSettings? EffectiveSendWindow { get; init; }

    /// <summary>
    /// Adaptive flow-window defaults validated for the raw lossyWAN profile: one 4 MiB receive window with a
    /// 1 MiB minimum local outstanding cap, 2x BDP multiplier, and a 35 Mbps upgrade threshold. Both tunnel
    /// peers must use the same profile options so their credit and framing stay compatible.
    /// </summary>
    public static TunnelFlowMuxOptions CreateAdaptiveFlowWindowProfile(int maxConcurrentFlows = 64)
    {
        var options = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 4 * 1024 * 1024,
            AdaptiveFlowWindow = true,
            AdaptiveFlowWindowMinBytes = 1024 * 1024,
            AdaptiveFlowWindowBdpFactor = 2.0,
            AdaptiveFlowWindowUpgradeMbps = 35.0,
            MaxConcurrentFlows = maxConcurrentFlows,
        };
        options.Validate();
        return options;
    }

    /// <summary>Validates all bounds and throws <see cref="ArgumentException"/> on an invalid setting.</summary>
    public void Validate()
    {
        if (FlowReceiveWindowBytes is < 4096 or > TunnelProtocol.MaxFlowWindowBytes)
            throw new ArgumentOutOfRangeException(nameof(FlowReceiveWindowBytes), "The tunnel flow receive window must be in 4096..16777216 bytes.");
        if (WindowUpdateThresholdBytes < 0 || WindowUpdateThresholdBytes > FlowReceiveWindowBytes)
            throw new ArgumentOutOfRangeException(nameof(WindowUpdateThresholdBytes), "The tunnel window-update threshold must be zero (auto) or between 1 and the flow receive window.");
        if (AdaptiveFlowWindow)
        {
            if (AdaptiveFlowWindowMinBytes < 4096 || AdaptiveFlowWindowMinBytes > FlowReceiveWindowBytes)
                throw new ArgumentOutOfRangeException(nameof(AdaptiveFlowWindowMinBytes), "The adaptive flow-window minimum must be in 4096..FlowReceiveWindowBytes.");
            if (!double.IsFinite(AdaptiveFlowWindowBdpFactor) || AdaptiveFlowWindowBdpFactor < 1.0 || AdaptiveFlowWindowBdpFactor > 8.0)
                throw new ArgumentOutOfRangeException(nameof(AdaptiveFlowWindowBdpFactor), "The adaptive flow-window BDP factor must be in [1,8].");
            if (!double.IsFinite(AdaptiveFlowWindowUpgradeMbps) || AdaptiveFlowWindowUpgradeMbps < 1.0 || AdaptiveFlowWindowUpgradeMbps > 1000.0)
                throw new ArgumentOutOfRangeException(nameof(AdaptiveFlowWindowUpgradeMbps), "The adaptive flow-window upgrade rate must be in [1,1000] Mbps.");
        }
        if (MaxConcurrentFlows is < 1 or > 1024)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows), "The tunnel per-session flow limit must be in 1..1024.");
        if (IdleTimeout < TimeSpan.Zero || IdleTimeout > TimeSpan.FromDays(1))
            throw new ArgumentOutOfRangeException(nameof(IdleTimeout), "The tunnel idle timeout must be between zero and one day.");
        if (FlowOpenTimeout <= TimeSpan.Zero || FlowOpenTimeout > TimeSpan.FromMinutes(10))
            throw new ArgumentOutOfRangeException(nameof(FlowOpenTimeout), "The tunnel flow-open timeout must be positive and at most ten minutes.");
    }
}
