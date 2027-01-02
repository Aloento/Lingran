using System.Globalization;
using Lingran.TunnelCore;

namespace Lingran.TlsTcp;

/// <summary>
/// Opt-in A/B experiment hook for the T1 flow-mux credit-return batch. Default behavior is unchanged unless
/// the process environment sets LINGRAN_T1_FLOW_UPDATE_THRESHOLD_BYTES (bytes consumed before a WindowUpdate
/// is sent, clamped to the configured flow receive window). This only changes when bounded flow credit is
/// returned; it never adds pacing, retransmission or any second reliability domain.
/// </summary>
internal static class TlsTcpFlowTuning
{
    internal const string WindowUpdateThresholdVariable = "LINGRAN_T1_FLOW_UPDATE_THRESHOLD_BYTES";
    internal const int DefaultThresholdBytes = 256 * 1024;
    private const int MinThresholdBytes = 1024;
    private const int MaxThresholdBytes = 16 * 1024 * 1024;

    internal static int WindowUpdateThresholdBytes(int flowWindowBytes)
        => WindowUpdateThresholdBytes(flowWindowBytes, Environment.GetEnvironmentVariable);

    internal static int WindowUpdateThresholdBytes(int flowWindowBytes, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        string? configured = environment(WindowUpdateThresholdVariable)?.Trim();
        // Default-best calibration (A1 ce34a3a1): return flow credit every 256 KiB instead of window/4.
        int fallback = flowWindowBytes > 0 ? Math.Min(DefaultThresholdBytes, flowWindowBytes) : DefaultThresholdBytes;
        if (string.IsNullOrEmpty(configured)) return fallback;
        if (!int.TryParse(configured, NumberStyles.None, CultureInfo.InvariantCulture, out int bytes)
            || bytes < MinThresholdBytes || bytes > MaxThresholdBytes)
        {
            Console.Error.WriteLine("t1-flow-tuning: invalid " + WindowUpdateThresholdVariable + " value; ignored.");
            return fallback;
        }
        int threshold = flowWindowBytes > 0 ? Math.Min(bytes, flowWindowBytes) : bytes;
        Console.Error.WriteLine("t1-flow-tuning: window_update_threshold=" + threshold.ToString(CultureInfo.InvariantCulture));
        return threshold;
    }

    internal const string FlowWindowVariable = "LINGRAN_T1_FLOW_WINDOW_BYTES";
    internal const string MaxConcurrentFlowsVariable = "LINGRAN_T1_MAX_CONCURRENT_FLOWS";
    private const long ReceiveWindowBudgetBytes = 256L * 1024 * 1024;

    /// <summary>
    /// Opt-in flow receive-window selection. Explicit LINGRAN_T1_FLOW_WINDOW_BYTES (4 KiB..32 MiB) wins; otherwise an
    /// enabled auto-high decision selects the 24 MiB HB receive window. Auto-low, auto-off and invalid probes leave the
    /// configured window unchanged. Any override must still fit the 256 MiB receive-window budget (server always;
    /// client when an override is selected).
    /// </summary>
    internal static int FlowReceiveWindowBytes(int configured, Func<string, string?> environment, bool log, out bool overridden)
    {
        ArgumentNullException.ThrowIfNull(environment);
        overridden = false;
        string? text = environment(FlowWindowVariable)?.Trim();
        if (!string.IsNullOrEmpty(text))
        {
            if (int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int bytes)
                && bytes >= 4096 && bytes <= TlsTcpProtocol.MaxFlowWindowBytes)
            {
                overridden = true;
                if (log) Console.Error.WriteLine("t1-flow-tuning: flow_window_override bytes=" + bytes.ToString(CultureInfo.InvariantCulture) + " configured=" + configured.ToString(CultureInfo.InvariantCulture));
                return bytes;
            }
            if (log) Console.Error.WriteLine("t1-flow-tuning: invalid " + FlowWindowVariable + " value; ignoring manual override.");
        }
        TunnelLinkTuningDecision? auto = TunnelLinkTuningPolicy.Decide(environment, log: false);
        if (auto is { HighBandwidth: true })
        {
            overridden = true;
            if (log)
                Console.Error.WriteLine("t1-flow-tuning: auto=high flow_window=" + auto.ReceiveWindowBytes.ToString(CultureInfo.InvariantCulture)
                    + " configured=" + configured.ToString(CultureInfo.InvariantCulture));
            return auto.ReceiveWindowBytes;
        }
        return configured;
    }

    /// <summary>
    /// Client flow-limit selection. Explicit LINGRAN_T1_MAX_CONCURRENT_FLOWS wins (and must then fit the budget with
    /// the selected window); otherwise auto-high caps the configured limit at 8 flows, while auto-low/off is unchanged.
    /// The cap is min(configured, 8) so a lower configured limit is never raised.
    /// </summary>
    internal static int MaxConcurrentFlows(int configured, Func<string, string?> environment, bool log, out bool overridden)
    {
        ArgumentNullException.ThrowIfNull(environment);
        overridden = false;
        string? text = environment(MaxConcurrentFlowsVariable)?.Trim();
        if (!string.IsNullOrEmpty(text))
        {
            if (int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int count) && count >= 1 && count <= 1024)
            {
                overridden = true;
                if (log) Console.Error.WriteLine("t1-flow-tuning: max_concurrent_flows_override value=" + count.ToString(CultureInfo.InvariantCulture) + " configured=" + configured.ToString(CultureInfo.InvariantCulture));
                return count;
            }
            if (log) Console.Error.WriteLine("t1-flow-tuning: invalid " + MaxConcurrentFlowsVariable + " value; ignoring manual override.");
        }
        TunnelLinkTuningDecision? auto = TunnelLinkTuningPolicy.Decide(environment, log: false);
        if (auto is { HighBandwidth: true } && configured > auto.MaxConcurrentFlows)
        {
            overridden = true;
            if (log)
                Console.Error.WriteLine("t1-flow-tuning: auto=high max_concurrent_flows=" + auto.MaxConcurrentFlows.ToString(CultureInfo.InvariantCulture)
                    + " configured=" + configured.ToString(CultureInfo.InvariantCulture));
            return auto.MaxConcurrentFlows;
        }
        return configured;
    }

    /// <summary>
    /// Server-side flow cap for the opt-in auto-high HB tier. The server has no client-style flow-limit environment
    /// override; auto-high caps both the global and per-connection configured limits at 8 so that 8 x 24 MiB = 192 MiB
    /// fits the 256 MiB receive-window budget. Auto-low/off leaves server flow limits untouched.
    /// </summary>
    internal static int ServerMaxConcurrentFlows(int configured, Func<string, string?> environment, bool log, out bool capped)
    {
        ArgumentNullException.ThrowIfNull(environment);
        capped = false;
        TunnelLinkTuningDecision? auto = TunnelLinkTuningPolicy.Decide(environment, log: false);
        if (auto is { HighBandwidth: true } && configured > auto.MaxConcurrentFlows)
        {
            capped = true;
            if (log)
                Console.Error.WriteLine("t1-flow-tuning: auto=high server_max_concurrent_flows=" + auto.MaxConcurrentFlows.ToString(CultureInfo.InvariantCulture)
                    + " configured=" + configured.ToString(CultureInfo.InvariantCulture));
            return auto.MaxConcurrentFlows;
        }
        return configured;
    }

    internal static void ValidateReceiveWindowBudget(int windowBytes, int maxConcurrentFlows)
    {
        if (windowBytes < 4096 || windowBytes > TlsTcpProtocol.MaxFlowWindowBytes) throw new ArgumentOutOfRangeException(nameof(windowBytes));
        if (maxConcurrentFlows < 1 || maxConcurrentFlows > 1024) throw new ArgumentOutOfRangeException(nameof(maxConcurrentFlows));
        if ((long)windowBytes * maxConcurrentFlows > ReceiveWindowBudgetBytes)
            throw new ArgumentOutOfRangeException(nameof(windowBytes), "The T1 receive-window budget exceeds 256 MiB.");
    }

    internal static void ValidateServerReceiveWindowBudget(int windowBytes, int maxConcurrentFlows, int maxConcurrentSessions, int maxConcurrentFlowsPerConnection)
    {
        if (windowBytes < 4096 || windowBytes > TlsTcpProtocol.MaxFlowWindowBytes) throw new ArgumentOutOfRangeException(nameof(windowBytes));
        if (maxConcurrentFlows < 1 || maxConcurrentSessions < 1 || maxConcurrentFlowsPerConnection < 1) throw new ArgumentOutOfRangeException(nameof(maxConcurrentFlows));
        long effectiveFlows = Math.Min(maxConcurrentFlows, (long)maxConcurrentSessions * maxConcurrentFlowsPerConnection);
        if (effectiveFlows * windowBytes > ReceiveWindowBudgetBytes)
            throw new ArgumentOutOfRangeException(nameof(windowBytes), "The T1 server receive-window budget exceeds 256 MiB.");
    }
}
