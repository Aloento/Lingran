using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Telemetry.Internal;

namespace TsubasaSharp.Telemetry;

/// <summary>
/// Renders a <see cref="TelemetrySnapshot"/> in standard observability formats: Prometheus
/// text exposition (<c>tsubasa_*</c> series) and the JSON snapshot served at the metrics root.
/// Only fixed series names and numeric hop identifiers are emitted; no user-supplied string
/// ever becomes a label.
/// </summary>
public static class TelemetryExposition
{
    /// <summary>Content type of the Prometheus text exposition.</summary>
    public const string PrometheusContentType = "text/plain; version=0.0.4";

    /// <summary>Content type of the JSON snapshot.</summary>
    public const string SnapshotContentType = "application/json";

    /// <summary>Renders the Prometheus text exposition for one snapshot and optional hops.</summary>
    public static string Prometheus(TelemetrySnapshot snapshot, IReadOnlyList<HopStatus>? hops = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var text = new StringBuilder();
        WriteGauge(text, "rtt_ms", "last measured RTT in milliseconds", Milliseconds(snapshot.LastRtt));
        WriteGauge(text, "min_rtt_ms", "minimum observed RTT in milliseconds", Milliseconds(snapshot.MinRtt));
        WriteGauge(text, "btlbw_mbps", "estimated bottleneck bandwidth in Mbit/s", MegabitsPerSecond(snapshot.BottleneckBytesPerSecond));
        WriteGauge(text, "loss_ratio", "channel loss ratio 0..1 (after FEC: residual)", snapshot.Loss);
        WriteGauge(text, "max_wire", "current max wire payload bytes", snapshot.MaxWire);
        WriteGauge(text, "window_lo", "drop window low edge (wire bytes)", snapshot.Window.Lo);
        WriteGauge(text, "window_hi", "drop window high edge (wire bytes)", snapshot.Window.Hi);
        text.Append("# TYPE tsubasa_delivered_total counter\ntsubasa_delivered_total ")
            .Append(snapshot.Delivered.ToString(CultureInfo.InvariantCulture)).Append('\n');
        text.Append("# TYPE tsubasa_recovered_total counter\ntsubasa_recovered_total ")
            .Append(snapshot.Recovered.ToString(CultureInfo.InvariantCulture)).Append('\n');
        text.Append("# HELP tsubasa_app_bytes_total the application's bytes through the tunnel\n# TYPE tsubasa_app_bytes_total counter\n");
        text.Append("tsubasa_app_bytes_total{direction=\"up\"} ")
            .Append(snapshot.BytesUp.ToString(CultureInfo.InvariantCulture)).Append('\n');
        text.Append("tsubasa_app_bytes_total{direction=\"down\"} ")
            .Append(snapshot.BytesDown.ToString(CultureInfo.InvariantCulture)).Append('\n');
        if (hops is not null)
        {
            foreach (HopStatus hop in hops)
            {
                string label = "{hop=\"" + hop.Hop.ToString(CultureInfo.InvariantCulture) + "\"}";
                text.Append("tsubasa_hop_min_rtt_ms").Append(label).Append(' ').Append(GoFormat.Float(Milliseconds(hop.MinRtt))).Append('\n');
                text.Append("tsubasa_hop_loss_ratio").Append(label).Append(' ').Append(GoFormat.Float(hop.Loss)).Append('\n');
                text.Append("tsubasa_hop_btlbw_mbps").Append(label).Append(' ').Append(GoFormat.Float(MegabitsPerSecond(hop.BottleneckBytesPerSecond))).Append('\n');
            }
        }
        return text.ToString();
    }

    /// <summary>Returns the indented JSON snapshot with stable field order as the metrics endpoint encodes it, ending in a newline.</summary>
    public static string SnapshotJson(TelemetrySnapshot snapshot, IReadOnlyList<HopStatus>? hops = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true, IndentCharacter = ' ', IndentSize = 2, NewLine = "\n" }))
        {
            WriteSnapshot(writer, snapshot, hops);
            writer.Flush();
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan) + "\n";
    }

    /// <summary>Writes the JSON snapshot object at the writer's current position.</summary>
    public static void WriteSnapshot(Utf8JsonWriter writer, TelemetrySnapshot snapshot, IReadOnlyList<HopStatus>? hops = null)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(snapshot);
        writer.WriteStartObject();
        writer.WriteNumber("rtt_ms", Milliseconds(snapshot.LastRtt));
        writer.WriteNumber("min_rtt_ms", Milliseconds(snapshot.MinRtt));
        writer.WriteNumber("btlbw_mbps", MegabitsPerSecond(snapshot.BottleneckBytesPerSecond));
        writer.WriteNumber("loss_pct", snapshot.Loss * 100);
        writer.WriteNumber("window_lo", snapshot.Window.Lo);
        writer.WriteNumber("window_hi", snapshot.Window.Hi);
        writer.WriteNumber("max_wire", snapshot.MaxWire);
        writer.WriteNumber("delivered", snapshot.Delivered);
        writer.WriteNumber("recovered", snapshot.Recovered);
        writer.WriteNumber("bytes_up", snapshot.BytesUp);
        writer.WriteNumber("bytes_down", snapshot.BytesDown);
        writer.WriteBoolean("secured", snapshot.Secured);
        if (hops is { Count: > 0 })
        {
            writer.WriteStartArray("hops");
            foreach (HopStatus hop in hops)
            {
                writer.WriteStartObject();
                writer.WriteNumber("hop", hop.Hop);
                writer.WriteNumber("min_rtt_ms", Milliseconds(hop.MinRtt));
                writer.WriteNumber("loss_pct", hop.Loss * 100);
                writer.WriteNumber("btlbw_mbps", MegabitsPerSecond(hop.BottleneckBytesPerSecond));
                writer.WriteNumber("window_lo", hop.Window.Lo);
                writer.WriteNumber("window_hi", hop.Window.Hi);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
        }
        writer.WriteEndObject();
    }

    private static void WriteGauge(StringBuilder text, string name, string help, double value)
    {
        text.Append("# HELP tsubasa_").Append(name).Append(' ').Append(help).Append('\n');
        text.Append("# TYPE tsubasa_").Append(name).Append(" gauge\n");
        text.Append("tsubasa_").Append(name).Append(' ').Append(GoFormat.Float(value)).Append('\n');
    }

    private static double Milliseconds(TimeSpan value) => value.TotalMilliseconds;

    private static double MegabitsPerSecond(double bytesPerSecond) => bytesPerSecond * 8 / 1e6;
}
