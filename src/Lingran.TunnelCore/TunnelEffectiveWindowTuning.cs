using System.Globalization;

namespace Lingran.TunnelCore;

/// <summary>Optional transport-health signal exposed by a carrier stream (for example the striped T1 stream).</summary>
public interface ITunnelCarrierHealth
{
    /// <summary>Cumulative number of receiver-side ordered-delivery reorder stall episodes.</summary>
    long ReorderStallCount { get; }
}

internal enum TunnelEffectiveWindowMode { Off, Fixed, Adaptive }

internal sealed record TunnelEffectiveWindowSettings(TunnelEffectiveWindowMode Mode, int FixedBytes, int FloorBytes, int StartBytes)
{
    internal static readonly TunnelEffectiveWindowSettings Off = new(TunnelEffectiveWindowMode.Off, 0, 0, 0);

    internal static TunnelEffectiveWindowSettings Fixed(int bytes) => new(TunnelEffectiveWindowMode.Fixed, bytes, 0, 0);

    internal static TunnelEffectiveWindowSettings Adaptive(int floorBytes, int startBytes) => new(TunnelEffectiveWindowMode.Adaptive, 0, floorBytes, startBytes);
}

/// <summary>
/// Opt-in sender-side effective flow-window tuning. Defaults are unchanged (Off). Environment variables:
/// LINGRAN_T1_EFFECTIVE_WINDOW_BYTES forces a fixed effective send window (1/2/4/8/16 MiB are the intended ablation values);
/// LINGRAN_T1_ADAPTIVE_WINDOW=1 enables BDP-based adaptive effective window (Fixed takes precedence);
/// LINGRAN_T1_ADAPTIVE_WINDOW_FLOOR_BYTES and LINGRAN_T1_ADAPTIVE_WINDOW_START_BYTES tune adaptive bounds (default 512 KiB).
/// </summary>
internal static class TunnelEffectiveWindowTuning
{
    internal const string FixedVariable = "LINGRAN_T1_EFFECTIVE_WINDOW_BYTES";
    internal const string AdaptiveVariable = "LINGRAN_T1_ADAPTIVE_WINDOW";
    internal const string FloorVariable = "LINGRAN_T1_ADAPTIVE_WINDOW_FLOOR_BYTES";
    internal const string StartVariable = "LINGRAN_T1_ADAPTIVE_WINDOW_START_BYTES";
    internal const int DefaultFloorBytes = 512 * 1024;
    internal const int DefaultStartBytes = 512 * 1024;

    private static readonly Lazy<TunnelEffectiveWindowSettings> LazyCurrent = new(
        static () => FromEnvironment(Environment.GetEnvironmentVariable, log: true),
        LazyThreadSafetyMode.ExecutionAndPublication);

    internal static TunnelEffectiveWindowSettings Current => LazyCurrent.Value;

    internal static TunnelEffectiveWindowSettings FromEnvironment(Func<string, string?> environment, bool log = false)
    {
        ArgumentNullException.ThrowIfNull(environment);
        int forced = ParseBytes(environment(FixedVariable));
        if (forced > 0)
        {
            if (log) Console.Error.WriteLine("t1-effective-window: mode=fixed bytes=" + forced.ToString(CultureInfo.InvariantCulture));
            return TunnelEffectiveWindowSettings.Fixed(forced);
        }
        string? adaptiveValue = environment(AdaptiveVariable)?.Trim();
        bool adaptive = string.Equals(adaptiveValue, "1", StringComparison.OrdinalIgnoreCase)
            || string.Equals(adaptiveValue, "true", StringComparison.OrdinalIgnoreCase);
        int floor = ParseBytes(environment(FloorVariable));
        int start = ParseBytes(environment(StartVariable));
        if (adaptive)
        {
            if (floor <= 0) floor = DefaultFloorBytes;
            if (start <= 0) start = DefaultStartBytes;
            if (log)
                Console.Error.WriteLine("t1-effective-window: mode=adaptive floor=" + floor.ToString(CultureInfo.InvariantCulture)
                    + " start=" + start.ToString(CultureInfo.InvariantCulture) + " bdpMultiplier=2");
            return TunnelEffectiveWindowSettings.Adaptive(floor, start);
        }
        return TunnelEffectiveWindowSettings.Off;
    }

    private static int ParseBytes(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return 0;
        if (!int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int value)) return 0;
        if (value < 4096 || value > TunnelProtocol.MaxFlowWindowBytes) return 0;
        return value;
    }
}
