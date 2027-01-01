using System.Globalization;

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
    private const int MinThresholdBytes = 1024;
    private const int MaxThresholdBytes = 16 * 1024 * 1024;

    internal static int WindowUpdateThresholdBytes(int flowWindowBytes)
        => WindowUpdateThresholdBytes(flowWindowBytes, Environment.GetEnvironmentVariable);

    internal static int WindowUpdateThresholdBytes(int flowWindowBytes, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        string? configured = environment(WindowUpdateThresholdVariable)?.Trim();
        if (string.IsNullOrEmpty(configured)) return 0;
        if (!int.TryParse(configured, NumberStyles.None, CultureInfo.InvariantCulture, out int bytes)
            || bytes < MinThresholdBytes || bytes > MaxThresholdBytes)
        {
            Console.Error.WriteLine("t1-flow-tuning: invalid " + WindowUpdateThresholdVariable + " value; ignored.");
            return 0;
        }
        int threshold = flowWindowBytes > 0 ? Math.Min(bytes, flowWindowBytes) : bytes;
        Console.Error.WriteLine("t1-flow-tuning: window_update_threshold=" + threshold.ToString(CultureInfo.InvariantCulture));
        return threshold;
    }
}
