using System.Diagnostics;
using System.Text.Json;

namespace Lingran.Entry;

/// <summary>
/// Opt-in local SOCKS/HTTP ingress timing probe (LINGRAN_STREAMCORE_DIAG_INGRESS=1). It records how many bytes the
/// relay has read from the accepted loopback socket and how many it has handed to the exit flow. Lines are buffered
/// and emitted when the relay connection ends, so the probe never writes to stderr on the relay hot path.
/// </summary>
internal static class EntryIngressDiagnostics
{
    internal static readonly bool Enabled = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_INGRESS") == "1";
    private static readonly object Gate = new();
    private static readonly List<string> BufferedLines = new();

    internal static void Emit(string ev, long totalRead, long totalForwarded, int lastBytes)
    {
        if (!Enabled) return;
        var payload = new Dictionary<string, object?>
        {
            ["ev"] = ev,
            ["role"] = "client",
            ["pid"] = Environment.ProcessId,
            ["qpc"] = Stopwatch.GetTimestamp(),
            ["freq"] = Stopwatch.Frequency,
            ["wallMs"] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            ["totalRead"] = totalRead,
            ["totalForwarded"] = totalForwarded,
            ["lastBytes"] = lastBytes,
        };
        string line = "LINGRAN_INGRESS_TIMELINE " + JsonSerializer.Serialize(payload);
        lock (Gate) BufferedLines.Add(line);
    }

    internal static void EmitBuffer(string ev, int requestedReceiveBytes, int actualReceiveBytes, int sendBufferBytes)
    {
        if (!Enabled) return;
        var payload = new Dictionary<string, object?>
        {
            ["ev"] = ev,
            ["role"] = "client",
            ["pid"] = Environment.ProcessId,
            ["qpc"] = Stopwatch.GetTimestamp(),
            ["freq"] = Stopwatch.Frequency,
            ["wallMs"] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            ["requestedReceiveBytes"] = requestedReceiveBytes,
            ["actualReceiveBytes"] = actualReceiveBytes,
            ["sendBufferBytes"] = sendBufferBytes,
        };
        string line = "LINGRAN_INGRESS_TIMELINE " + JsonSerializer.Serialize(payload);
        lock (Gate) BufferedLines.Add(line);
    }

    internal static void Flush()
    {
        if (!Enabled) return;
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
