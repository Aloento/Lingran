using System.Globalization;

namespace Lingran.TunnelCore;

/// <summary>Result of the opt-in T1 auto link-class decision made once at session setup.</summary>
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
/// Opt-in T1 initial link probe policy. Default off. When LINGRAN_T1_AUTO_HB=1 and a positive
/// LINGRAN_T1_INITIAL_PROBE_MBPS value is supplied, the session is classified once from that initial probe:
/// high bandwidth (&gt;= LINGRAN_T1_HB_THRESHOLD_MBPS, default 300 Mbps) uses LINGRAN_T1_HB_CARRIERS (2..6, default 4)
/// carriers with a fixed 24 MiB effective send window, a 24 MiB flow receive window and at most 8 concurrent flows per
/// endpoint (8 x 24 MiB = 192 MiB, within the 256 MiB receive-window budget). LINGRAN_T1_HB_WINDOW_BYTES (4 KiB..32 MiB)
/// optionally overrides both high-bandwidth windows for the C6 32 MiB experiment; 8 x 32 MiB = 256 MiB still fits the
/// budget. Low bandwidth uses one carrier with the adaptive window and leaves configured windows/flow limits unchanged.
/// The decision intentionally uses only the initial
/// probe, never per-credit or reorder-time rate estimates, so a transient rate dip cannot flap carriers or window mode.
/// A1 I closure evidence: N=4 + fixed 24 MiB + kTLS beat Xray on every seed at 1 Gbps/5% (median 2.19x), 500 Mbps/5%
/// (1.71x) and 1 Gbps/1% (1.66x); low-bandwidth adaptive N=1 remains a known regression (100 Mbps/120 ms), so auto is
/// opt-in and default off. Missing/invalid probe or auto disabled falls back to the existing manual env/default tuning.
/// Explicit LINGRAN_T1_CARRIERS, EFFECTIVE_WINDOW_BYTES, ADAPTIVE_WINDOW=1 (or explicit ADAPTIVE_WINDOW=0 opt-out)
/// always take precedence over this policy.
/// </summary>
internal static class TunnelLinkTuningPolicy
{
    internal const string AutoVariable = "LINGRAN_T1_AUTO_HB";
    internal const string ProbeVariable = "LINGRAN_T1_INITIAL_PROBE_MBPS";
    internal const string ThresholdVariable = "LINGRAN_T1_HB_THRESHOLD_MBPS";
    internal const string HbCarriersVariable = "LINGRAN_T1_HB_CARRIERS";
    internal const string HbWindowVariable = "LINGRAN_T1_HB_WINDOW_BYTES";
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
            if (log) Console.Error.WriteLine("t1-auto-tuning: disabled (missing or invalid " + ProbeVariable + "); falling back to manual/default tuning.");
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
            Console.Error.WriteLine("t1-auto-tuning: probeMbps=" + probe.ToString("0.###", CultureInfo.InvariantCulture)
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
        return string.Equals(text, "1", StringComparison.OrdinalIgnoreCase)
            || string.Equals(text, "true", StringComparison.OrdinalIgnoreCase);
    }

    private static int ParseRange(string? text, int minimum, int maximum, int fallback)
    {
        if (string.IsNullOrWhiteSpace(text)) return fallback;
        if (int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int value)
            && value >= minimum && value <= maximum)
        {
            return value;
        }
        Console.Error.WriteLine("t1-auto-tuning: invalid value '" + text + "'; using " + fallback.ToString(CultureInfo.InvariantCulture) + ".");
        return fallback;
    }
}
