using System.Diagnostics;
using System.Text.Json;

namespace Lingran.StreamCore;

/// <summary>
/// Opt-in timing probe for local startup/weak-network diagnosis (LINGRAN_STREAMCORE_DIAG_TIMELINE=1).
/// Probe lines are buffered in memory and flushed to stderr with a STREAMCORE_TIMELINE prefix at process exit, so the
/// diagnostic does not perform per-event console I/O on the send/receive hot path. Lines contain monotonic QPC plus
/// wall time so they can be aligned with FairBench state.bin timestamps. Default off: no calls allocate or write when disabled.
/// </summary>
internal static class StreamCoreDiagnostics
{
    internal static readonly bool TimelineEnabled = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_TIMELINE") == "1";
    internal static readonly bool VerboseEnabled = TimelineEnabled && Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_TIMELINE_VERBOSE") == "1";
    private static readonly long QpcFrequency = Stopwatch.Frequency;
    private static readonly object Gate = new();
    private static readonly List<string> BufferedLines = new();

    static StreamCoreDiagnostics()
    {
        if (TimelineEnabled) AppDomain.CurrentDomain.ProcessExit += static (_, _) => Flush();
    }

    internal static void Emit(string ev, string role, long sessionTUs, params (string Key, object? Value)[] fields)
    {
        if (!TimelineEnabled) return;
        var payload = new Dictionary<string, object?>
        {
            ["ev"] = ev,
            ["role"] = role,
            ["pid"] = Environment.ProcessId,
            ["qpc"] = Stopwatch.GetTimestamp(),
            ["freq"] = QpcFrequency,
            ["wallMs"] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            ["tMs"] = Math.Round(sessionTUs / 1000.0, 3),
        };
        foreach ((string key, object? value) in fields) payload[key] = value;
        string line = JsonSerializer.Serialize(payload);
        lock (Gate) BufferedLines.Add("STREAMCORE_TIMELINE " + line);
    }

    internal static void Flush()
    {
        if (!TimelineEnabled) return;
        string[] lines;
        lock (Gate)
        {
            if (BufferedLines.Count == 0) return;
            lines = BufferedLines.ToArray();
            BufferedLines.Clear();
        }
        foreach (string line in lines) Console.Error.WriteLine(line);
    }
}
