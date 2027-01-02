using System.Globalization;

namespace Lingran.TunnelCore;

/// <summary>Result of the opt-in T1 auto link-class decision made once at session setup.</summary>
internal sealed record TunnelLinkTuningDecision(
    bool HighBandwidth,
    int Carriers,
    TunnelEffectiveWindowMode WindowMode,
    int FixedWindowBytes,
    double ProbeMbps,
    int ThresholdMbps);

/// <summary>
/// Opt-in T1 initial link probe policy. Default off. When LINGRAN_T1_AUTO_HB=1 and a positive
/// LINGRAN_T1_INITIAL_PROBE_MBPS value is supplied, the session is classified once from that initial probe:
/// high bandwidth (&gt;= LINGRAN_T1_HB_THRESHOLD_MBPS, default 300 Mbps) uses LINGRAN_T1_HB_CARRIERS (2..4, default 4)
/// carriers with a fixed 16 MiB effective send window; low bandwidth uses one carrier with the adaptive window.
/// The decision intentionally uses only the initial probe, never per-credit or reorder-time rate estimates, so a
/// transient rate dip cannot flap carriers or window mode during a session. A1 C3/C4 evidence: at 100 Mbps adaptive
/// N=1 won all five cells, while at 500 Mbps/120 ms/1% fixed-16MiB N=4 was stable (1.70x Xray) and adaptive N=4 had a
/// slow-seed window shrink. Missing/invalid probe or auto disabled falls back to the existing manual env/default tuning.
/// Explicit LINGRAN_T1_CARRIERS, EFFECTIVE_WINDOW_BYTES, ADAPTIVE_WINDOW=1 (or explicit ADAPTIVE_WINDOW=0 opt-out)
/// always take precedence over this policy.
/// </summary>
internal static class TunnelLinkTuningPolicy
{
    internal const string AutoVariable = "LINGRAN_T1_AUTO_HB";
    internal const string ProbeVariable = "LINGRAN_T1_INITIAL_PROBE_MBPS";
    internal const string ThresholdVariable = "LINGRAN_T1_HB_THRESHOLD_MBPS";
    internal const string HbCarriersVariable = "LINGRAN_T1_HB_CARRIERS";
    internal const int DefaultThresholdMbps = 300;
    internal const int DefaultHbCarriers = 4;
    internal const int MinThresholdMbps = 50;
    internal const int MaxThresholdMbps = 100000;
    internal const int MinHbCarriers = 2;
    internal const int MaxHbCarriers = 4;
    internal const int HbFixedWindowBytes = 16 * 1024 * 1024;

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
        bool high = probe >= threshold;
        TunnelLinkTuningDecision decision = high
            ? new TunnelLinkTuningDecision(true, hbCarriers, TunnelEffectiveWindowMode.Fixed, HbFixedWindowBytes, probe, threshold)
            : new TunnelLinkTuningDecision(false, 1, TunnelEffectiveWindowMode.Adaptive, 0, probe, threshold);
        if (log)
        {
            Console.Error.WriteLine("t1-auto-tuning: probeMbps=" + probe.ToString("0.###", CultureInfo.InvariantCulture)
                + " thresholdMbps=" + threshold.ToString(CultureInfo.InvariantCulture)
                + " class=" + (high ? "high" : "low")
                + " carriers=" + decision.Carriers.ToString(CultureInfo.InvariantCulture)
                + " window=" + (high ? "fixed:" + HbFixedWindowBytes.ToString(CultureInfo.InvariantCulture) : "adaptive")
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
