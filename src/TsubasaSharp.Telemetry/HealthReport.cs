using System.Buffers;
using System.Text;
using System.Text.Json;

namespace TsubasaSharp.Telemetry;

/// <summary>Overall health classification derived from liveness and readiness.</summary>
public enum HealthStatus
{
    /// <summary>Live and ready to serve.</summary>
    Healthy,

    /// <summary>Live but not ready to serve; readiness probe should fail.</summary>
    Degraded,

    /// <summary>Not live; liveness and readiness probes should fail.</summary>
    Unhealthy,
}

/// <summary>
/// Immutable health and readiness view used by the management plane. The management <c>/healthz</c> endpoint
/// answers <c>ok</c> while the process serves; the separate readiness state is an additive
/// probe that products drive from their session state. Reasons are bounded and stripped of
/// control characters so a display-safe summary never grows without limit.
/// </summary>
public sealed class HealthReport
{
    /// <summary>Maximum number of reasons kept.</summary>
    public const int MaxReasons = 8;

    /// <summary>Maximum length of one reason in characters.</summary>
    public const int MaxReasonLength = 200;

    /// <summary>The default report: live and ready, no reasons.</summary>
    public static HealthReport Healthy { get; } = new(true, true, []);

    /// <summary>Creates a report with explicit liveness, readiness and optional reasons.</summary>
    public HealthReport(bool live, bool ready, params string[] reasons)
    {
        Live = live;
        Ready = live && ready;
        Reasons = Normalize(reasons);
    }

    /// <summary>Live but not ready, with the reasons the product gives.</summary>
    public static HealthReport NotReady(params string[] reasons) => new(true, false, reasons);

    /// <summary>Not live; readiness is always false when not live.</summary>
    public static HealthReport Down(params string[] reasons) => new(false, false, reasons);

    /// <summary>Whether the process can still answer requests.</summary>
    public bool Live { get; }

    /// <summary>Whether the process is ready to take work.</summary>
    public bool Ready { get; }

    /// <summary>Classification derived from <see cref="Live"/> and <see cref="Ready"/>.</summary>
    public HealthStatus Status => !Live ? HealthStatus.Unhealthy : Ready ? HealthStatus.Healthy : HealthStatus.Degraded;

    /// <summary>Bounded, display-safe reasons (at most <see cref="MaxReasons"/> of at most 200 characters).</summary>
    public IReadOnlyList<string> Reasons { get; }

    /// <summary>Serializes the report as a compact JSON object.</summary>
    public string ToJson()
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteBoolean("live", Live);
            writer.WriteBoolean("ready", Ready);
            writer.WriteString("status", Status switch
            {
                HealthStatus.Healthy => "healthy",
                HealthStatus.Degraded => "degraded",
                _ => "unhealthy",
            });
            writer.WriteStartArray("reasons");
            foreach (string reason in Reasons) writer.WriteStringValue(reason);
            writer.WriteEndArray();
            writer.WriteEndObject();
            writer.Flush();
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    private static string[] Normalize(string[]? reasons)
    {
        if (reasons is null || reasons.Length == 0) return [];
        var cleaned = new List<string>(Math.Min(reasons.Length, MaxReasons));
        foreach (string? raw in reasons)
        {
            if (cleaned.Count == MaxReasons) break;
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var characters = new char[MaxReasonLength];
            int length = 0;
            foreach (char c in raw)
            {
                if (length == MaxReasonLength) break;
                char next = char.IsControl(c) ? ' ' : c;
                if (next == ' ' && (length == 0 || characters[length - 1] == ' ')) continue;
                characters[length++] = next;
            }
            string reason = new string(characters, 0, length).Trim();
            if (reason.Length > 0) cleaned.Add(reason);
        }
        return cleaned.ToArray();
    }
}
