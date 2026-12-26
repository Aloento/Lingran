using System.Text.Json;
using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

public sealed class HealthReportTests
{
    [Fact]
    public void HealthyReportIsLiveReadyAndSerializesCompactly()
    {
        HealthReport report = HealthReport.Healthy;
        Assert.True(report.Live);
        Assert.True(report.Ready);
        Assert.Equal(HealthStatus.Healthy, report.Status);
        Assert.Empty(report.Reasons);
        Assert.Equal("{\"live\":true,\"ready\":true,\"status\":\"healthy\",\"reasons\":[]}", report.ToJson());
    }

    [Fact]
    public void NotReadyIsDegradedAndDownIsUnhealthy()
    {
        HealthReport notReady = HealthReport.NotReady("waiting for a session");
        Assert.True(notReady.Live);
        Assert.False(notReady.Ready);
        Assert.Equal(HealthStatus.Degraded, notReady.Status);
        Assert.Equal(["waiting for a session"], notReady.Reasons);
        Assert.Equal("{\"live\":true,\"ready\":false,\"status\":\"degraded\",\"reasons\":[\"waiting for a session\"]}", notReady.ToJson());

        HealthReport down = HealthReport.Down("socket closed");
        Assert.False(down.Live);
        Assert.False(down.Ready);
        Assert.Equal(HealthStatus.Unhealthy, down.Status);
        Assert.Equal("{\"live\":false,\"ready\":false,\"status\":\"unhealthy\",\"reasons\":[\"socket closed\"]}", down.ToJson());
    }

    [Fact]
    public void NotLiveForcesReadinessFalse()
    {
        var report = new HealthReport(false, true);
        Assert.False(report.Live);
        Assert.False(report.Ready);
        Assert.Equal(HealthStatus.Unhealthy, report.Status);
        Assert.Empty(report.Reasons);
    }

    [Fact]
    public void ReasonsAreSingleLineTrimmedCollapsedAndDroppedWhenBlank()
    {
        var report = new HealthReport(true, false, "  first\tline  ", "", "   ", "second\r\nline", "tab\t\tinside");
        Assert.Equal(["first line", "second line", "tab inside"], report.Reasons);
        Assert.All(report.Reasons, reason => Assert.DoesNotContain(report.Reasons, other => other.Contains('\n') || other.Contains('\r') || other.Contains('\t')));
        Assert.Equal("{\"live\":true,\"ready\":false,\"status\":\"degraded\",\"reasons\":[\"first line\",\"second line\",\"tab inside\"]}", report.ToJson());
    }

    [Fact]
    public void ReasonsAreCappedInCountAndLength()
    {
        string[] raw = Enumerable.Range(0, 20).Select(i => "reason " + i).ToArray();
        HealthReport counted = HealthReport.NotReady(raw);
        Assert.Equal(HealthReport.MaxReasons, counted.Reasons.Count);
        Assert.Equal("reason 0", counted.Reasons[0]);
        Assert.Equal("reason 7", counted.Reasons[7]);

        HealthReport longReason = HealthReport.NotReady(new string('x', 500));
        Assert.Single(longReason.Reasons);
        Assert.Equal(HealthReport.MaxReasonLength, longReason.Reasons[0].Length);
        Assert.Equal(new string('x', 200), longReason.Reasons[0]);

        HealthReport trailing = HealthReport.NotReady("  " + new string('y', 198) + "trimmed");
        Assert.Equal(new string('y', 198) + "tr", trailing.Reasons[0]);
        Assert.Equal(HealthReport.MaxReasonLength, trailing.Reasons[0].Length);
    }

    [Fact]
    public void BlankReasonsDoNotConsumeTheCap()
    {
        var raw = new List<string> { "" };
        for (int i = 0; i < 10; i++) raw.Add("r" + i);
        HealthReport report = HealthReport.Down(raw.ToArray());
        Assert.Equal(HealthReport.MaxReasons, report.Reasons.Count);
        Assert.Equal("r0", report.Reasons[0]);
        Assert.Equal("r7", report.Reasons[7]);
    }

    [Fact]
    public void JsonEscapesQuotesAndBackslashesInReasons()
    {
        HealthReport report = HealthReport.NotReady("say \"hi\" \\ path");
        using JsonDocument parsed = JsonDocument.Parse(report.ToJson());
        Assert.Equal("say \"hi\" \\ path", parsed.RootElement.GetProperty("reasons")[0].GetString());
        Assert.Equal("degraded", parsed.RootElement.GetProperty("status").GetString());
    }
}
