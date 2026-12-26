using System.Globalization;
using System.Text.Json;
using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

public sealed class TelemetryExpositionTests
{
    private static TelemetrySnapshot SampleSnapshot() => new()
    {
        MinRtt = TimeSpan.FromMilliseconds(8),
        LastRtt = TimeSpan.FromMilliseconds(12.5),
        BottleneckBytesPerSecond = 1_500_000,
        Loss = 0.0125,
        Window = new WindowRange(100, 1200),
        MaxWire = 1200,
        Delivered = 1000,
        Recovered = 25,
        BytesUp = 1_000_000,
        BytesDown = 2_500_000,
        Secured = true,
    };

    private static HopStatus[] SampleHops() =>
    [
        new HopStatus { Hop = 0, MinRtt = TimeSpan.FromMilliseconds(5), Loss = 0.001, BottleneckBytesPerSecond = 250_000 },
        new HopStatus { Hop = 2, MinRtt = TimeSpan.FromSeconds(1), Loss = 0, BottleneckBytesPerSecond = 1_000_000, Window = new WindowRange(500, 1500) },
    ];

    [Fact]
    public void PrometheusMatchesUpstreamSeriesHelpTypesAndOrder()
    {
        string actual = TelemetryExposition.Prometheus(SampleSnapshot(), SampleHops());
        string expected = string.Join('\n',
        [
            "# HELP tsubasa_rtt_ms last measured RTT in milliseconds",
            "# TYPE tsubasa_rtt_ms gauge",
            "tsubasa_rtt_ms 12.5",
            "# HELP tsubasa_min_rtt_ms minimum observed RTT in milliseconds",
            "# TYPE tsubasa_min_rtt_ms gauge",
            "tsubasa_min_rtt_ms 8",
            "# HELP tsubasa_btlbw_mbps estimated bottleneck bandwidth in Mbit/s",
            "# TYPE tsubasa_btlbw_mbps gauge",
            "tsubasa_btlbw_mbps 12",
            "# HELP tsubasa_loss_ratio channel loss ratio 0..1 (after FEC: residual)",
            "# TYPE tsubasa_loss_ratio gauge",
            "tsubasa_loss_ratio 0.0125",
            "# HELP tsubasa_max_wire current max wire payload bytes",
            "# TYPE tsubasa_max_wire gauge",
            "tsubasa_max_wire 1200",
            "# HELP tsubasa_window_lo drop window low edge (wire bytes)",
            "# TYPE tsubasa_window_lo gauge",
            "tsubasa_window_lo 100",
            "# HELP tsubasa_window_hi drop window high edge (wire bytes)",
            "# TYPE tsubasa_window_hi gauge",
            "tsubasa_window_hi 1200",
            "# TYPE tsubasa_delivered_total counter",
            "tsubasa_delivered_total 1000",
            "# TYPE tsubasa_recovered_total counter",
            "tsubasa_recovered_total 25",
            "# HELP tsubasa_app_bytes_total the application's bytes through the tunnel",
            "# TYPE tsubasa_app_bytes_total counter",
            "tsubasa_app_bytes_total{direction=\"up\"} 1000000",
            "tsubasa_app_bytes_total{direction=\"down\"} 2500000",
            "tsubasa_hop_min_rtt_ms{hop=\"0\"} 5",
            "tsubasa_hop_loss_ratio{hop=\"0\"} 0.001",
            "tsubasa_hop_btlbw_mbps{hop=\"0\"} 2",
            "tsubasa_hop_min_rtt_ms{hop=\"2\"} 1000",
            "tsubasa_hop_loss_ratio{hop=\"2\"} 0",
            "tsubasa_hop_btlbw_mbps{hop=\"2\"} 8",
            "",
        ]);
        Assert.Equal(expected, actual);
        Assert.Equal("text/plain; version=0.0.4", TelemetryExposition.PrometheusContentType);
    }

    [Fact]
    public void PrometheusWithoutHopsEndsAfterApplicationBytes()
    {
        string text = TelemetryExposition.Prometheus(TelemetrySnapshot.Empty);
        Assert.DoesNotContain("tsubasa_hop_", text);
        Assert.EndsWith("tsubasa_app_bytes_total{direction=\"down\"} 0\n", text);
        Assert.Contains("# HELP tsubasa_rtt_ms last measured RTT in milliseconds\n# TYPE tsubasa_rtt_ms gauge\ntsubasa_rtt_ms 0\n", text);
        Assert.Contains("# TYPE tsubasa_delivered_total counter\ntsubasa_delivered_total 0\n", text);
        Assert.Equal(10, text.Split("# TYPE ").Length - 1);
    }

    [Theory]
    [InlineData(0.1, "0.1")]
    [InlineData(1e-5, "0.00001")]
    [InlineData(1e-7, "0.0000001")]
    [InlineData(1e-10, "0.0000000001")]
    [InlineData(123456.789, "123456.789")]
    [InlineData(1e15, "1000000000000000")]
    [InlineData(1e16, "10000000000000000")]
    [InlineData(1234567890123456d, "1234567890123456")]
    [InlineData(double.NaN, "NaN")]
    [InlineData(double.PositiveInfinity, "+Inf")]
    [InlineData(double.NegativeInfinity, "-Inf")]
    public void PrometheusFormatsNumbersLikeGoFixedNotation(double loss, string expected)
    {
        TelemetrySnapshot snapshot = TelemetrySnapshot.Empty with { Loss = loss };
        string text = TelemetryExposition.Prometheus(snapshot);
        Assert.Contains("tsubasa_loss_ratio " + expected + "\n", text);
    }

    [Fact]
    public void SnapshotJsonIsIndentedWithUpstreamFieldOrderAndTrailingNewline()
    {
        string actual = TelemetryExposition.SnapshotJson(SampleSnapshot(), SampleHops());
        string expected = string.Join('\n',
        [
            "{",
            "  \"rtt_ms\": 12.5,",
            "  \"min_rtt_ms\": 8,",
            "  \"btlbw_mbps\": 12,",
            "  \"loss_pct\": 1.25,",
            "  \"window_lo\": 100,",
            "  \"window_hi\": 1200,",
            "  \"max_wire\": 1200,",
            "  \"delivered\": 1000,",
            "  \"recovered\": 25,",
            "  \"bytes_up\": 1000000,",
            "  \"bytes_down\": 2500000,",
            "  \"secured\": true,",
            "  \"hops\": [",
            "    {",
            "      \"hop\": 0,",
            "      \"min_rtt_ms\": 5,",
            "      \"loss_pct\": 0.1,",
            "      \"btlbw_mbps\": 2,",
            "      \"window_lo\": 0,",
            "      \"window_hi\": 0",
            "    },",
            "    {",
            "      \"hop\": 2,",
            "      \"min_rtt_ms\": 1000,",
            "      \"loss_pct\": 0,",
            "      \"btlbw_mbps\": 8,",
            "      \"window_lo\": 500,",
            "      \"window_hi\": 1500",
            "    }",
            "  ]",
            "}",
            "",
        ]);
        Assert.Equal(expected, actual);
        using JsonDocument parsed = JsonDocument.Parse(actual);
        Assert.True(parsed.RootElement.GetProperty("secured").GetBoolean());
        Assert.Equal(2, parsed.RootElement.GetProperty("hops").GetArrayLength());
        Assert.Equal("application/json", TelemetryExposition.SnapshotContentType);
    }

    [Fact]
    public void SnapshotJsonOmitsEmptyHopsAndKeepsZeroValues()
    {
        string expected = string.Join('\n',
        [
            "{",
            "  \"rtt_ms\": 0,",
            "  \"min_rtt_ms\": 0,",
            "  \"btlbw_mbps\": 0,",
            "  \"loss_pct\": 0,",
            "  \"window_lo\": 0,",
            "  \"window_hi\": 0,",
            "  \"max_wire\": 0,",
            "  \"delivered\": 0,",
            "  \"recovered\": 0,",
            "  \"bytes_up\": 0,",
            "  \"bytes_down\": 0,",
            "  \"secured\": false",
            "}",
            "",
        ]);
        Assert.Equal(expected, TelemetryExposition.SnapshotJson(TelemetrySnapshot.Empty));
        Assert.Equal(expected, TelemetryExposition.SnapshotJson(TelemetrySnapshot.Empty, []));
    }

    [Fact]
    public void WriteSnapshotEmbedsAsJsonObjectValue()
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WritePropertyName("stats");
            TelemetryExposition.WriteSnapshot(writer, SampleSnapshot(), SampleHops());
            writer.WriteEndObject();
        }

        using JsonDocument parsed = JsonDocument.Parse(stream.ToArray());
        JsonElement stats = parsed.RootElement.GetProperty("stats");
        Assert.Equal(12.5, stats.GetProperty("rtt_ms").GetDouble());
        Assert.Equal(1000UL, stats.GetProperty("delivered").GetUInt64());
        Assert.Equal(2, stats.GetProperty("hops").GetArrayLength());
        Assert.Equal(1500, stats.GetProperty("hops")[1].GetProperty("window_hi").GetInt32());
    }

    [Fact]
    public void WindowActivityMatchesUpstreamCondition()
    {
        Assert.True(new WindowRange(0, 1).IsActive);
        Assert.True(new WindowRange(100, 100).IsActive);
        Assert.False(new WindowRange(0, 0).IsActive);
        Assert.False(new WindowRange(200, 100).IsActive);
        Assert.False(new WindowRange(-10, 0).IsActive);
        Assert.False(new WindowRange(int.MinValue, -1).IsActive);
    }
}
