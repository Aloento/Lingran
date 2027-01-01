namespace Lingran.StreamCore;

/// <summary>Sender pacing / congestion-control strategy. Fate remains the default for configuration compatibility;
/// Brutal and Bbr are explicit opt-ins selected per session/host.</summary>
public enum RateControlMode
{
    /// <summary>Default delivered-rate + send-time-regime loss attribution controller.</summary>
    Fate = 0,
    /// <summary>Fixed configured rate that tolerates loss (Hysteria2 Brutal-style clean-room pacing); feedback never lowers or raises the pacing rate.</summary>
    Brutal = 1,
    /// <summary>Delay-aware, max-delivery-rate probing controller inspired by BBR: RTT inflation drives drain, random loss is compensated with a bounded headroom, and a long bandwidth max-filter avoids loss collapse.</summary>
    Bbr = 2,
}
