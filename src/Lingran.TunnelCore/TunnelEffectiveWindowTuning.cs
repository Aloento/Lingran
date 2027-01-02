using System.Globalization;

namespace Lingran.TunnelCore;

/// <summary>Optional transport-health signal exposed by a carrier stream (for example the striped TLS-TCP stream).</summary>
public interface ITunnelCarrierHealth
{
    /// <summary>Cumulative number of receiver-side ordered-delivery reorder stall episodes.</summary>
    long ReorderStallCount { get; }
}

internal enum TunnelEffectiveWindowMode { Off, Fixed, Adaptive }

internal sealed record TunnelEffectiveWindowSettings(
    TunnelEffectiveWindowMode Mode,
    int FixedBytes,
    int FloorBytes,
    int StartBytes,
    int HeadroomPercent,
    int MinHeadroomBytes,
    int DeadbandPercent)
{
    internal static readonly TunnelEffectiveWindowSettings Off = new(TunnelEffectiveWindowMode.Off, 0, 0, 0, 100, 1048576, 15);

    internal static TunnelEffectiveWindowSettings Fixed(int bytes) => new(TunnelEffectiveWindowMode.Fixed, bytes, 0, 0, 100, 1048576, 15);

    internal static TunnelEffectiveWindowSettings Adaptive(
        int floorBytes,
        int startBytes,
        int headroomPercent = TunnelEffectiveWindowTuning.DefaultHeadroomPercent,
        int minHeadroomBytes = TunnelEffectiveWindowTuning.DefaultMinHeadroomBytes,
        int deadbandPercent = TunnelEffectiveWindowTuning.DefaultDeadbandPercent)
        => new(TunnelEffectiveWindowMode.Adaptive, 0, floorBytes, startBytes, headroomPercent, minHeadroomBytes, deadbandPercent);
}

/// <summary>
/// Optional sender-side effective flow-window tuning; defaults are unchanged (Off).
/// LINGRAN_TLS_TCP_EFFECTIVE_WINDOW_BYTES forces a fixed send window; LINGRAN_TLS_TCP_ADAPTIVE_WINDOW=1 enables a BDP-based
/// adaptive window (Fixed takes precedence). LINGRAN_TLS_TCP_ADAPTIVE_WINDOW_FLOOR_BYTES and
/// LINGRAN_TLS_TCP_ADAPTIVE_WINDOW_START_BYTES set adaptive bounds (default 512 KiB).
/// LINGRAN_TLS_TCP_ADAPTIVE_WINDOW_HEADROOM_PERCENT (default 100, 0..1600) and
/// LINGRAN_TLS_TCP_ADAPTIVE_WINDOW_MIN_HEADROOM_BYTES (default 1 MiB, 0 disables the floor) bound temporary recovery headroom;
/// LINGRAN_TLS_TCP_ADAPTIVE_WINDOW_DEADBAND_PERCENT (default 15, 0..50) suppresses grow/shrink churn.
/// Auto link tuning is enabled by default when a valid LINGRAN_TLS_TCP_INITIAL_PROBE_MBPS is present: a high-bandwidth
/// probe selects a fixed 24 MiB window (or LINGRAN_TLS_TCP_HB_WINDOW_BYTES), a low-bandwidth probe selects the adaptive
/// window, and a missing probe leaves the window off. LINGRAN_TLS_TCP_AUTO_HB=0 disables auto tuning; a manual
/// fixed/adaptive window setting takes precedence.
/// </summary>
internal static class TunnelEffectiveWindowTuning
{
    internal const string FixedVariable = "LINGRAN_TLS_TCP_EFFECTIVE_WINDOW_BYTES";
    internal const string AdaptiveVariable = "LINGRAN_TLS_TCP_ADAPTIVE_WINDOW";
    internal const string FloorVariable = "LINGRAN_TLS_TCP_ADAPTIVE_WINDOW_FLOOR_BYTES";
    internal const string StartVariable = "LINGRAN_TLS_TCP_ADAPTIVE_WINDOW_START_BYTES";
    internal const string HeadroomPercentVariable = "LINGRAN_TLS_TCP_ADAPTIVE_WINDOW_HEADROOM_PERCENT";
    internal const string MinHeadroomVariable = "LINGRAN_TLS_TCP_ADAPTIVE_WINDOW_MIN_HEADROOM_BYTES";
    internal const string DeadbandVariable = "LINGRAN_TLS_TCP_ADAPTIVE_WINDOW_DEADBAND_PERCENT";
    internal const int DefaultFloorBytes = 512 * 1024;
    internal const int DefaultStartBytes = 512 * 1024;
    internal const int DefaultHeadroomPercent = 100;
    internal const int DefaultMinHeadroomBytes = 1024 * 1024;
    internal const int DefaultDeadbandPercent = 15;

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
            if (log) Console.Error.WriteLine("tls-tcp-effective-window: mode=fixed bytes=" + forced.ToString(CultureInfo.InvariantCulture));
            return TunnelEffectiveWindowSettings.Fixed(forced);
        }
        string? adaptiveValue = environment(AdaptiveVariable)?.Trim();
        bool adaptive = string.Equals(adaptiveValue, "1", StringComparison.OrdinalIgnoreCase)
            || string.Equals(adaptiveValue, "true", StringComparison.OrdinalIgnoreCase);
        bool adaptiveExplicit = !string.IsNullOrEmpty(adaptiveValue);
        int floor = ParseBytes(environment(FloorVariable));
        int start = ParseBytes(environment(StartVariable));
        if (adaptive)
        {
            if (floor <= 0) floor = DefaultFloorBytes;
            if (start <= 0) start = DefaultStartBytes;
            int headroomPercent = ParseRange(environment(HeadroomPercentVariable), 0, 1600, DefaultHeadroomPercent);
            int minHeadroom = ParseBytesAllowZero(environment(MinHeadroomVariable), DefaultMinHeadroomBytes);
            int deadband = ParseRange(environment(DeadbandVariable), 0, 50, DefaultDeadbandPercent);
            if (log)
                Console.Error.WriteLine("tls-tcp-effective-window: mode=adaptive floor=" + floor.ToString(CultureInfo.InvariantCulture)
                    + " start=" + start.ToString(CultureInfo.InvariantCulture) + " bdpMultiplier=2"
                    + " headroomPercent=" + headroomPercent.ToString(CultureInfo.InvariantCulture)
                    + " minHeadroom=" + minHeadroom.ToString(CultureInfo.InvariantCulture)
                    + " deadbandPercent=" + deadband.ToString(CultureInfo.InvariantCulture));
            return TunnelEffectiveWindowSettings.Adaptive(floor, start, headroomPercent, minHeadroom, deadband);
        }
        // An explicit ADAPTIVE_WINDOW=0 is a manual opt-out; do not let auto mode override it.
        if (adaptiveExplicit) return TunnelEffectiveWindowSettings.Off;
        TunnelLinkTuningDecision? auto = TunnelLinkTuningPolicy.Decide(environment, log);
        if (auto is not null)
        {
            if (auto.WindowMode == TunnelEffectiveWindowMode.Fixed)
            {
                if (log)
                    Console.Error.WriteLine("tls-tcp-effective-window: mode=fixed bytes=" + auto.FixedWindowBytes.ToString(CultureInfo.InvariantCulture) + " auto=high");
                return TunnelEffectiveWindowSettings.Fixed(auto.FixedWindowBytes);
            }
            if (floor <= 0) floor = DefaultFloorBytes;
            if (start <= 0) start = DefaultStartBytes;
            int headroomPercent = ParseRange(environment(HeadroomPercentVariable), 0, 1600, DefaultHeadroomPercent);
            int minHeadroom = ParseBytesAllowZero(environment(MinHeadroomVariable), DefaultMinHeadroomBytes);
            int deadband = ParseRange(environment(DeadbandVariable), 0, 50, DefaultDeadbandPercent);
            if (log)
                Console.Error.WriteLine("tls-tcp-effective-window: mode=adaptive floor=" + floor.ToString(CultureInfo.InvariantCulture)
                    + " start=" + start.ToString(CultureInfo.InvariantCulture) + " bdpMultiplier=2"
                    + " headroomPercent=" + headroomPercent.ToString(CultureInfo.InvariantCulture)
                    + " minHeadroom=" + minHeadroom.ToString(CultureInfo.InvariantCulture)
                    + " deadbandPercent=" + deadband.ToString(CultureInfo.InvariantCulture) + " auto=low");
            return TunnelEffectiveWindowSettings.Adaptive(floor, start, headroomPercent, minHeadroom, deadband);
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

    private static int ParseBytesAllowZero(string? text, int fallback)
    {
        if (string.IsNullOrWhiteSpace(text)) return fallback;
        if (!int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int value)) return fallback;
        if (value < 0 || value > TunnelProtocol.MaxFlowWindowBytes) return fallback;
        return value;
    }

    private static int ParseRange(string? text, int minimum, int maximum, int fallback)
    {
        if (string.IsNullOrWhiteSpace(text)) return fallback;
        if (!int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int value)) return fallback;
        return value < minimum || value > maximum ? fallback : value;
    }
}