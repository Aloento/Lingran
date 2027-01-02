using System.Globalization;

namespace Lingran.TunnelCore;

/// <summary>Result of the TLS-TCP auto link-class decision made once at session setup.</summary>
internal sealed record TunnelLinkTuningDecision(
    bool HighBandwidth,
    int Carriers,
    TunnelEffectiveWindowMode WindowMode,
    int FixedWindowBytes,
    double ProbeMbps,
    int ThresholdMbps,
    int ReceiveWindowBytes,
    int MaxConcurrentFlows);

/// <summary>
/// TLS-TCP initial link probe policy. Auto mode is enabled by default; LINGRAN_TLS_TCP_AUTO_HB=0 disables it.
/// When a positive LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS value is supplied, the session is classified once from that initial probe:
/// high bandwidth (&gt;= LINGRAN_TLS_TCP_HB_THRESHOLD_MBPS, default 300 Mbps) uses LINGRAN_TLS_TCP_HB_CARRIERS (2..6, default 4)
/// carriers with a fixed 24 MiB effective send window, a 24 MiB flow receive window and at most 8 concurrent flows per
/// endpoint (8 x 24 MiB = 192 MiB, within the 256 MiB receive-window budget). LINGRAN_TLS_TCP_HB_WINDOW_BYTES (4 KiB..32 MiB)
/// optionally overrides both high-bandwidth windows; 8 x 32 MiB = 256 MiB still fits the budget. Low bandwidth uses one
/// carrier with the adaptive window and leaves configured windows/flow limits unchanged. The decision uses only the initial
/// probe, so transient rate changes cannot flap carriers or window mode. Missing/invalid probe or auto disabled falls back
/// to the manual env/default tuning. Explicit LINGRAN_TLS_TCP_CARRIERS, EFFECTIVE_WINDOW_BYTES, ADAPTIVE_WINDOW=1 (or explicit
/// ADAPTIVE_WINDOW=0 opt-out) take precedence over this policy.
/// </summary>
internal static class TunnelLinkTuningPolicy
{
    internal const string AutoVariable = "LINGRAN_TLS_TCP_AUTO_HB";
    internal const string ProbeVariable = "LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS";
    internal const string ThresholdVariable = "LINGRAN_TLS_TCP_HB_THRESHOLD_MBPS";
    internal const string HbCarriersVariable = "LINGRAN_TLS_TCP_HB_CARRIERS";
    internal const string HbWindowVariable = "LINGRAN_TLS_TCP_HB_WINDOW_BYTES";
    internal const int DefaultThresholdMbps = 300;
    internal const int DefaultHbCarriers = 4;
    internal const int MinThresholdMbps = 50;
    internal const int MaxThresholdMbps = 100000;
    internal const int MinHbCarriers = 2;
    internal const int MaxHbCarriers = 6;
    internal const int HbFixedWindowBytes = 24 * 1024 * 1024;
    internal const int MinHbWindowBytes = 4096;
    internal const int MaxHbWindowBytes = TunnelProtocol.MaxFlowWindowBytes;
    internal const int HbMaxConcurrentFlows = 8;

    /// <summary>Returns null when auto mode is off or the probe is missing/invalid; callers must then use existing tuning/defaults.</summary>
    internal static TunnelLinkTuningDecision? Decide(Func<string, string?> environment, bool log = false)
    {
        ArgumentNullException.ThrowIfNull(environment);
        if (!IsEnabled(environment(AutoVariable))) return null;
        string? probeText = environment(ProbeVariable)?.Trim();
        if (string.IsNullOrEmpty(probeText)
            || !double.TryParse(probeText, NumberStyles.Float, CultureInfo.InvariantCulture, out double probe)
            || double.IsNaN(probe) || double.IsInfinity(probe) || probe <= 0 || probe > 1_000_000)
        {
            if (log) Console.Error.WriteLine("tls-tcp-auto-tuning: no valid " + ProbeVariable + "; using single-carrier manual/default tuning.");
            return null;
        }
        int threshold = ParseRange(environment(ThresholdVariable), MinThresholdMbps, MaxThresholdMbps, DefaultThresholdMbps);
        int hbCarriers = ParseRange(environment(HbCarriersVariable), MinHbCarriers, MaxHbCarriers, DefaultHbCarriers);
        int hbWindow = ParseRange(environment(HbWindowVariable), MinHbWindowBytes, MaxHbWindowBytes, HbFixedWindowBytes);
        bool high = probe >= threshold;
        TunnelLinkTuningDecision decision = high
            ? new TunnelLinkTuningDecision(true, hbCarriers, TunnelEffectiveWindowMode.Fixed, hbWindow, probe, threshold, hbWindow, HbMaxConcurrentFlows)
            : new TunnelLinkTuningDecision(false, 1, TunnelEffectiveWindowMode.Adaptive, 0, probe, threshold, 0, 0);
        if (log)
        {
            Console.Error.WriteLine("tls-tcp-auto-tuning: probeMbps=" + probe.ToString("0.###", CultureInfo.InvariantCulture)
                + " thresholdMbps=" + threshold.ToString(CultureInfo.InvariantCulture)
                + " class=" + (high ? "high" : "low")
                + " carriers=" + decision.Carriers.ToString(CultureInfo.InvariantCulture)
                + " window=" + (high ? "fixed:" + decision.FixedWindowBytes.ToString(CultureInfo.InvariantCulture) : "adaptive")
                + (high ? " receiveWindow=" + decision.ReceiveWindowBytes.ToString(CultureInfo.InvariantCulture)
                    + " maxFlows=" + decision.MaxConcurrentFlows.ToString(CultureInfo.InvariantCulture) : string.Empty)
                + " (initial-probe decision only; sticky for the session)");
        }
        return decision;
    }

    private static bool IsEnabled(string? value)
    {
        string? text = value?.Trim();
        if (string.IsNullOrEmpty(text)) return true;
        if (string.Equals(text, "0", StringComparison.OrdinalIgnoreCase)
            || string.Equals(text, "false", StringComparison.OrdinalIgnoreCase)
            || string.Equals(text, "off", StringComparison.OrdinalIgnoreCase)
            || string.Equals(text, "no", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        return string.Equals(text, "1", StringComparison.OrdinalIgnoreCase)
            || string.Equals(text, "true", StringComparison.OrdinalIgnoreCase)
            || string.Equals(text, "on", StringComparison.OrdinalIgnoreCase)
            || string.Equals(text, "yes", StringComparison.OrdinalIgnoreCase);
    }

    private static int ParseRange(string? text, int minimum, int maximum, int fallback)
    {
        if (string.IsNullOrWhiteSpace(text)) return fallback;
        if (int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int value)
            && value >= minimum && value <= maximum)
        {
            return value;
        }
        Console.Error.WriteLine("tls-tcp-auto-tuning: invalid value '" + text + "'; using " + fallback.ToString(CultureInfo.InvariantCulture) + ".");
        return fallback;
    }
}