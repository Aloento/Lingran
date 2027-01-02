using System.Reflection;
using Lingran.ClientHost;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Runtime.Tests;

public sealed class RuntimeTrafficMetricsTests
{
    [Fact]
    public void Sampler_StartsEmpty_AndResetDiscardsSamples()
    {
        var time = new ManualTrafficTimeProvider(new DateTimeOffset(2026, 1, 2, 0, 0, 0, TimeSpan.Zero));
        var sampler = new DesktopRuntimeTrafficSampler(time);

        Assert.Equal(TimeSpan.FromSeconds(3), sampler.Window);
        Assert.Equal(TimeSpan.FromSeconds(3), DesktopRuntimeTrafficSampler.DefaultWindow);
        Assert.Null(sampler.Current);

        DesktopRuntimeTrafficSnapshot first = sampler.Observe(Counters(100, 200, 1, 1, ("edge-a", 100, 200, 1, 1)));
        Assert.Equal(100, first.UploadedBytes);
        Assert.Equal(200, first.DownloadedBytes);
        Assert.Equal(0, first.UploadBytesPerSecond);
        Assert.Equal(0, first.DownloadBytesPerSecond);
        Assert.Equal(1, first.ActiveFlows);
        Assert.Equal(1, first.TotalConnections);
        Assert.Equal(TimeSpan.FromSeconds(3), first.Window);
        DesktopRuntimeNodeTrafficSnapshot node = Assert.Single(first.Nodes);
        Assert.Equal("edge-a", node.NodeId);
        Assert.Equal(0, node.UploadBytesPerSecond);

        time.Advance(TimeSpan.FromSeconds(1));
        DesktopRuntimeTrafficSnapshot second = sampler.Observe(Counters(300, 200, 1, 1, ("edge-a", 300, 200, 1, 1)));
        Assert.Equal(200, second.UploadBytesPerSecond);

        sampler.Reset();
        Assert.Null(sampler.Current);
        DesktopRuntimeTrafficSnapshot restarted = sampler.Observe(Counters(1000, 1000, 0, 0, ("edge-a", 1000, 1000, 0, 0)));
        Assert.Equal(0, restarted.UploadBytesPerSecond);
        Assert.Equal(0, restarted.DownloadBytesPerSecond);
        Assert.Equal(0, restarted.ActiveFlows);
        Assert.Equal(0, restarted.TotalConnections);
    }

    [Fact]
    public void Sampler_AveragesOverSlidingWindow_AndDecaysIdleSpeedToZero()
    {
        var time = new ManualTrafficTimeProvider(new DateTimeOffset(2026, 1, 2, 0, 0, 0, TimeSpan.Zero));
        var sampler = new DesktopRuntimeTrafficSampler(time, TimeSpan.FromSeconds(3));

        sampler.Observe(Counters(1000, 2000, 1, 1, ("edge-a", 1000, 2000, 1, 1)));
        time.Advance(TimeSpan.FromSeconds(1));
        DesktopRuntimeTrafficSnapshot oneSecond = sampler.Observe(Counters(1500, 2400, 1, 1, ("edge-a", 1500, 2400, 1, 1)));
        Assert.Equal(500, oneSecond.UploadBytesPerSecond, 6);
        Assert.Equal(400, oneSecond.DownloadBytesPerSecond, 6);

        time.Advance(TimeSpan.FromSeconds(1));
        DesktopRuntimeTrafficSnapshot twoSeconds = sampler.Observe(Counters(1700, 2800, 2, 2, ("edge-a", 1700, 2800, 2, 2)));
        Assert.Equal(350, twoSeconds.UploadBytesPerSecond, 6);
        Assert.Equal(400, twoSeconds.DownloadBytesPerSecond, 6);
        Assert.Equal(2, twoSeconds.ActiveFlows);
        Assert.Equal(2, twoSeconds.TotalConnections);

        time.Advance(TimeSpan.FromSeconds(1));
        DesktopRuntimeTrafficSnapshot threeSeconds = sampler.Observe(Counters(1700, 2800, 2, 2, ("edge-a", 1700, 2800, 2, 2)));
        Assert.Equal(700.0 / 3.0, threeSeconds.UploadBytesPerSecond, 6);
        Assert.Equal(800.0 / 3.0, threeSeconds.DownloadBytesPerSecond, 6);

        time.Advance(TimeSpan.FromSeconds(1));
        DesktopRuntimeTrafficSnapshot fourSeconds = sampler.Observe(Counters(1700, 2800, 2, 2, ("edge-a", 1700, 2800, 2, 2)));
        Assert.Equal(200.0 / 3.0, fourSeconds.UploadBytesPerSecond, 6);
        Assert.Equal(400.0 / 3.0, fourSeconds.DownloadBytesPerSecond, 6);

        time.Advance(TimeSpan.FromSeconds(1));
        DesktopRuntimeTrafficSnapshot idle = sampler.Observe(Counters(1700, 2800, 0, 2, ("edge-a", 1700, 2800, 0, 2)));
        Assert.Equal(0, idle.UploadBytesPerSecond);
        Assert.Equal(0, idle.DownloadBytesPerSecond);
        Assert.Equal(0, idle.ActiveFlows);
        Assert.Equal(2, idle.TotalConnections);
        Assert.Equal(1700, idle.UploadedBytes);
        Assert.Equal(2800, idle.DownloadedBytes);
    }

    [Fact]
    public void Sampler_UsesLatestCountersWithinTheWindow_AndDiscardsSamplesAfterAGap()
    {
        var time = new ManualTrafficTimeProvider(new DateTimeOffset(2026, 1, 2, 0, 0, 0, TimeSpan.Zero));
        var sampler = new DesktopRuntimeTrafficSampler(time, TimeSpan.FromSeconds(3));

        sampler.Observe(Counters(0, 0, 0, 0, ("edge-a", 0, 0, 0, 0)));
        time.Advance(TimeSpan.FromSeconds(10));
        DesktopRuntimeTrafficSnapshot afterGap = sampler.Observe(Counters(10_000, 20_000, 1, 1, ("edge-a", 10_000, 20_000, 1, 1)));

        Assert.Equal(0, afterGap.UploadBytesPerSecond);
        Assert.Equal(0, afterGap.DownloadBytesPerSecond);
        Assert.Equal(10_000, afterGap.UploadedBytes);
        Assert.Equal(20_000, afterGap.DownloadedBytes);
        DesktopRuntimeNodeTrafficSnapshot node = Assert.Single(afterGap.Nodes);
        Assert.Equal(0, node.UploadBytesPerSecond);
        Assert.Equal(0, node.DownloadBytesPerSecond);
    }

    [Fact]
    public void Sampler_ComputesIndependentPerNodeSpeedsAndCounts()
    {
        var time = new ManualTrafficTimeProvider(new DateTimeOffset(2026, 1, 2, 0, 0, 0, TimeSpan.Zero));
        var sampler = new DesktopRuntimeTrafficSampler(time, TimeSpan.FromSeconds(3));

        sampler.Observe(Counters(1000, 2000, 1, 1, ("edge-a", 1000, 2000, 1, 1), ("edge-b", 0, 0, 0, 0)));
        time.Advance(TimeSpan.FromSeconds(2));
        DesktopRuntimeTrafficSnapshot snapshot = sampler.Observe(Counters(
            2500, 2000, 2, 3, ("edge-a", 1500, 2000, 1, 2), ("edge-b", 1000, 0, 1, 1)));

        Assert.Equal(750, snapshot.UploadBytesPerSecond, 6);
        Assert.Equal(0, snapshot.DownloadBytesPerSecond, 6);
        Assert.Equal(2500, snapshot.UploadedBytes);
        Assert.Equal(2000, snapshot.DownloadedBytes);
        Assert.Equal(2, snapshot.ActiveFlows);
        Assert.Equal(3, snapshot.TotalConnections);
        Assert.Equal(2, snapshot.Nodes.Count);
        DesktopRuntimeNodeTrafficSnapshot nodeA = snapshot.Nodes.Single(node => node.NodeId == "edge-a");
        DesktopRuntimeNodeTrafficSnapshot nodeB = snapshot.Nodes.Single(node => node.NodeId == "edge-b");
        Assert.Equal(250, nodeA.UploadBytesPerSecond, 6);
        Assert.Equal(0, nodeA.DownloadBytesPerSecond, 6);
        Assert.Equal(1, nodeA.ActiveFlows);
        Assert.Equal(2, nodeA.TotalConnections);
        Assert.Equal(500, nodeB.UploadBytesPerSecond, 6);
        Assert.Equal(0, nodeB.DownloadBytesPerSecond, 6);
        Assert.Equal(1, nodeB.ActiveFlows);
        Assert.Equal(1, nodeB.TotalConnections);
    }

    [Fact]
    public void Sampler_RejectsNonPositiveWindows()
    {
        var time = new ManualTrafficTimeProvider(DateTimeOffset.UnixEpoch);

        Assert.Throws<ArgumentNullException>(() => new DesktopRuntimeTrafficSampler(null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DesktopRuntimeTrafficSampler(time, TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DesktopRuntimeTrafficSampler(time, TimeSpan.FromSeconds(-1)));
    }

    [Fact]
    public void TrafficSnapshot_ExposesOnlyMeasuredCountersAndNoLatency()
    {
        string[] forbiddenNames = ["Latency", "LatencyMs", "Rtt", "SuccessRate", "FabricatedHealth"];
        PropertyInfo[] properties = typeof(DesktopRuntimeTrafficSnapshot).GetProperties(BindingFlags.Public | BindingFlags.Instance);
        foreach (string forbidden in forbiddenNames)
            Assert.DoesNotContain(properties, property => property.Name.Contains(forbidden, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(properties, property => property.Name == nameof(DesktopRuntimeTrafficSnapshot.UploadedBytes));
        Assert.Contains(properties, property => property.Name == nameof(DesktopRuntimeTrafficSnapshot.DownloadedBytes));
        Assert.Contains(properties, property => property.Name == nameof(DesktopRuntimeTrafficSnapshot.UploadBytesPerSecond));
        Assert.Contains(properties, property => property.Name == nameof(DesktopRuntimeTrafficSnapshot.DownloadBytesPerSecond));
        Assert.Contains(properties, property => property.Name == nameof(DesktopRuntimeTrafficSnapshot.ActiveFlows));
        var empty = new DesktopRuntimeTrafficSnapshot();
        Assert.Empty(empty.Nodes);
        Assert.Equal(0, empty.UploadedBytes);
        Assert.Equal(0, empty.DownloadedBytes);
        Assert.Equal(0, empty.ActiveFlows);
        Assert.Equal(0, empty.TotalConnections);
    }

    [Fact]
    public async Task Runtime_BeforeConnect_NeverReportsTrafficAndRefreshDoesNotPublish()
    {
        var time = new ManualTrafficTimeProvider(new DateTimeOffset(2026, 1, 2, 0, 0, 0, TimeSpan.Zero));
        await using var runtime = new DesktopClientRuntime(time);
        Assert.Null(runtime.Snapshot.Traffic);
        Assert.True((await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString(), RuntimeTestData.ExplicitSecrets())).Succeeded);
        Assert.Null(runtime.Snapshot.Traffic);
        int changes = 0;
        runtime.Changed += _ => changes++;
        long revision = runtime.Snapshot.Revision;
        time.Advance(TimeSpan.FromSeconds(1));
        runtime.Refresh();
        Assert.Equal(0, changes);
        Assert.Equal(revision, runtime.Snapshot.Revision);
        Assert.Null(runtime.Snapshot.Traffic);
    }

    [Fact]
    public void Capability_AdvertisesMeasuredTcpTrafficAndNoLatency()
    {
        DesktopRuntimeFeature feature = Assert.Single(DesktopRuntimeCapabilities.All, candidate => candidate.Id == "traffic-metrics");
        Assert.True(feature.Available);
        Assert.Contains("TCP", feature.Detail);
        Assert.Contains("3-second", feature.Detail);
        Assert.Contains("latency", feature.Detail);
        Assert.DoesNotContain("CarrierConnections", feature.Name, StringComparison.OrdinalIgnoreCase);
    }

    private static ClientHostTrafficSnapshot Counters(
        long uploadedBytes,
        long downloadedBytes,
        int activeFlows,
        long totalConnections,
        params (string NodeId, long Uploaded, long Downloaded, int Active, long Total)[] nodes)
    {
        var nodeSnapshots = new ClientHostNodeTraffic[nodes.Length];
        for (int index = 0; index < nodes.Length; index++)
        {
            var node = nodes[index];
            nodeSnapshots[index] = new ClientHostNodeTraffic(node.NodeId, node.Uploaded, node.Downloaded, node.Active, node.Total);
        }
        return new ClientHostTrafficSnapshot(uploadedBytes, downloadedBytes, activeFlows, totalConnections, nodeSnapshots);
    }
}

/// <summary>Deterministic monotonic clock for sampler tests.</summary>
internal sealed class ManualTrafficTimeProvider : TimeProvider
{
    private DateTimeOffset _utcNow;
    private long _timestamp;

    internal ManualTrafficTimeProvider(DateTimeOffset start) => _utcNow = start;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override DateTimeOffset GetUtcNow() => _utcNow;

    public override long GetTimestamp() => _timestamp;

    internal void Advance(TimeSpan delta)
    {
        if (delta < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(delta));
        _utcNow += delta;
        _timestamp += delta.Ticks;
    }
}
