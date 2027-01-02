using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.StreamCore;
using Lingran.StreamCore.Client;

namespace Lingran.ClientHost.Tests;

public sealed class ClientHostQualityMonitorTests
{
    private static readonly DateTimeOffset T0 = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static ClientHostQualityPolicy Policy(
        int degradedWindows = 3, int healthyWindows = 3, double alpha = 1.0,
        double lossThreshold = 0.10, double minGoodput = 2.0, double minDelivery = 1.0, int windowMs = 1000)
        => new()
        {
            Window = TimeSpan.FromMilliseconds(windowMs),
            LossThreshold = lossThreshold,
            MinGoodputMbps = minGoodput,
            MinDeliveryMbps = minDelivery,
            EwmaAlpha = alpha,
            DegradedWindowsToFailover = degradedWindows,
            HealthyWindowsToRecover = healthyWindows,
            InitialCooldown = TimeSpan.FromSeconds(10),
            CooldownBackoffMultiplier = 2.0,
            MaxCooldown = TimeSpan.FromMinutes(1),
        };

    private static ClientHostCarrierQualitySample Sample(
        double loss = 0.05, double delivery = 10, long delivered = 0, long sent = 0,
        long datagramsSent = 0, long datagramsReceived = 0, bool available = true)
        => new()
        {
            Available = available,
            LossEwma = loss,
            DeliveryRateMbps = delivery,
            DeliveredApplicationBytes = delivered,
            SentApplicationBytes = sent,
            DatagramsSent = datagramsSent,
            DatagramsReceived = datagramsReceived,
        };

    [Fact]
    public void Degrades_only_after_consecutive_degraded_active_windows_and_thresholds_are_inclusive()
    {
        var monitor = new ClientHostQualityMonitor(Policy(degradedWindows: 3, alpha: 1.0));
        DateTimeOffset now = T0;
        long delivered = 0, sent = 0;
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(loss: 0.10, delivery: 1.0, delivered: 0, sent: 0)));
        Assert.True(monitor.HasFreshTelemetry);
        Assert.False(monitor.HasMetrics);
        // loss == threshold and delivery == floor with healthy goodput (8 Mbps) is degraded: both comparisons are inclusive.
        for (int window = 1; window <= 2; window++)
        {
            now += TimeSpan.FromSeconds(1);
            delivered += 1_000_000;
            Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.10, 1.0, delivered, sent)));
            Assert.Equal(window, monitor.ConsecutiveDegradedWindows);
        }
        now += TimeSpan.FromSeconds(1);
        delivered += 1_000_000;
        Assert.Equal(ClientHostQualityVerdict.Degrade, monitor.OnSample(now, Sample(0.10, 1.0, delivered, sent)));
        Assert.Equal(3, monitor.ConsecutiveDegradedWindows);

        // A single healthy window resets the degraded streak.
        var streak = new ClientHostQualityMonitor(Policy(degradedWindows: 2, alpha: 1.0));
        now = T0; delivered = 0; sent = 0;
        Assert.Equal(ClientHostQualityVerdict.None, streak.OnSample(now, Sample(0.2, 0.5, 0, 0)));
        now += TimeSpan.FromSeconds(1); delivered += 10; sent += 10;
        Assert.Equal(ClientHostQualityVerdict.None, streak.OnSample(now, Sample(0.2, 0.5, delivered, sent)));
        Assert.Equal(1, streak.ConsecutiveDegradedWindows);
        now += TimeSpan.FromSeconds(1); delivered += 1_000_000;
        Assert.Equal(ClientHostQualityVerdict.None, streak.OnSample(now, Sample(0.05, 10, delivered, sent)));
        Assert.Equal(0, streak.ConsecutiveDegradedWindows);
        now += TimeSpan.FromSeconds(1); delivered += 10;
        Assert.Equal(ClientHostQualityVerdict.None, streak.OnSample(now, Sample(0.2, 0.5, delivered, sent)));
        now += TimeSpan.FromSeconds(1); delivered += 10;
        Assert.Equal(ClientHostQualityVerdict.Degrade, streak.OnSample(now, Sample(0.2, 0.5, delivered, sent)));
    }

    [Fact]
    public void Loss_alone_or_unreported_delivery_does_not_degrade_a_healthy_goodput_link()
    {
        var monitor = new ClientHostQualityMonitor(Policy(degradedWindows: 1, alpha: 1.0));
        DateTimeOffset now = T0;
        long delivered = 0, sent = 0;
        monitor.OnSample(now, Sample(0.5, 10, 0, 0));
        // High loss with healthy delivery and goodput is not degraded.
        now += TimeSpan.FromSeconds(1); delivered += 1_000_000; sent += 1000;
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.5, 10, delivered, sent)));
        Assert.True(monitor.HasMetrics);
        Assert.Equal(0.5, monitor.Metrics!.Value.LossEwma, 12);
        // No reported delivery rate (0) with healthy goodput is still not degraded; the last smoothed delivery
        // value is held instead of decaying toward zero on a missing report.
        now += TimeSpan.FromSeconds(1); delivered += 1_000_000;
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.5, 0, delivered, sent)));
        Assert.Equal(10, monitor.Metrics!.Value.DeliveryMbps, 12);
        // High loss with healthy reported delivery but low goodput IS degraded (goodput corroborates).
        now += TimeSpan.FromSeconds(1); delivered += 1000; sent += 1000;
        Assert.Equal(ClientHostQualityVerdict.Degrade, monitor.OnSample(now, Sample(0.5, 50, delivered, sent)));
    }

    [Fact]
    public void Reported_delivery_shortfall_corroborates_loss_even_when_goodput_is_healthy()
    {
        var monitor = new ClientHostQualityMonitor(Policy(degradedWindows: 1, alpha: 1.0));
        monitor.OnSample(T0, Sample(0.2, 0.5, 0, 0));
        Assert.Equal(ClientHostQualityVerdict.Degrade, monitor.OnSample(T0.AddSeconds(1), Sample(0.2, 0.5, 1_000_000, 1000)));
    }

    [Fact]
    public void Loss_below_threshold_never_degrades_even_with_low_delivery_and_goodput()
    {
        var monitor = new ClientHostQualityMonitor(Policy(degradedWindows: 1, alpha: 1.0));
        monitor.OnSample(T0, Sample(0.099, 0.5, 0, 0));
        for (int second = 1; second <= 5; second++)
        {
            long delivered = second * 10L;
            Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(T0.AddSeconds(second), Sample(0.099, 0.5, delivered, delivered)));
        }
        Assert.Equal(0, monitor.ConsecutiveDegradedWindows);
    }

    [Fact]
    public void Goodput_floor_is_inclusive_and_ewma_smoothing_is_exact()
    {
        var floor = new ClientHostQualityMonitor(Policy(degradedWindows: 1, alpha: 1.0));
        floor.OnSample(T0, Sample(0.5, 10, 0, 0));
        // 250000 bytes over one second == 2.0 Mbps, exactly the floor.
        Assert.Equal(ClientHostQualityVerdict.Degrade, floor.OnSample(T0.AddSeconds(1), Sample(0.5, 10, 250_000, 1000)));

        var smooth = new ClientHostQualityMonitor(Policy(degradedWindows: 5, alpha: 0.5, lossThreshold: 0.9));
        smooth.OnSample(T0, Sample(0.2, 4, 0, 0));
        DateTimeOffset t = T0.AddSeconds(1);
        Assert.Equal(ClientHostQualityVerdict.None, smooth.OnSample(t, Sample(0.2, 4, 1_000_000, 1000)));
        ClientHostQualityMetrics first = smooth.Metrics!.Value;
        Assert.Equal(0.2, first.LossEwma, 12);
        Assert.Equal(4, first.DeliveryMbps, 12);
        Assert.Equal(8, first.GoodputMbps, 12);
        t = t.AddSeconds(1);
        Assert.Equal(ClientHostQualityVerdict.None, smooth.OnSample(t, Sample(0.0, 2, 1_250_000, 2000)));
        ClientHostQualityMetrics second = smooth.Metrics!.Value;
        Assert.Equal(0.1, second.LossEwma, 12);
        Assert.Equal(3, second.DeliveryMbps, 12);
        Assert.Equal(5, second.GoodputMbps, 12);
    }

    [Fact]
    public void Idle_windows_and_unavailable_or_invalid_telemetry_never_trigger_failover_and_reset_streaks()
    {
        var monitor = new ClientHostQualityMonitor(Policy(degradedWindows: 2, alpha: 1.0));
        DateTimeOffset now = T0;
        long delivered = 0, sent = 0;
        monitor.OnSample(now, Sample(0.2, 0.5, delivered, sent));
        now += TimeSpan.FromSeconds(1); delivered += 10; sent += 10;
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.2, 0.5, delivered, sent)));
        Assert.Equal(1, monitor.ConsecutiveDegradedWindows);
        // Idle: every activity counter is unchanged, so the window is not evidence and resets the degraded streak.
        now += TimeSpan.FromSeconds(1);
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.2, 0.5, delivered, sent)));
        Assert.Equal(0, monitor.ConsecutiveDegradedWindows);
        Assert.True(monitor.HasMetrics);
        now += TimeSpan.FromSeconds(1); delivered += 10;
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.2, 0.5, delivered, sent)));
        Assert.Equal(1, monitor.ConsecutiveDegradedWindows);
        // Missing telemetry drops freshness and counters but keeps the last smoothed metrics.
        monitor.OnTelemetryUnavailable();
        Assert.False(monitor.HasFreshTelemetry);
        Assert.Equal(0, monitor.ConsecutiveDegradedWindows);
        Assert.NotNull(monitor.Metrics);
        now += TimeSpan.FromSeconds(1);
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.2, 0.5, delivered, sent)));
        now += TimeSpan.FromSeconds(1); delivered += 10;
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.2, 0.5, delivered, sent)));
        Assert.Equal(1, monitor.ConsecutiveDegradedWindows);
        // Invalid samples are treated like missing telemetry.
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.2, 0.5, delivered, sent, available: false)));
        Assert.False(monitor.HasFreshTelemetry);
        Assert.Equal(0, monitor.ConsecutiveDegradedWindows);
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(double.NaN, 0.5, delivered, sent, available: true)));
        Assert.False(monitor.HasFreshTelemetry);
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.2, -1, delivered, sent, available: true)));
        Assert.False(monitor.HasFreshTelemetry);
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.2, 0.5, -1, sent, available: true)));
        Assert.False(monitor.HasFreshTelemetry);
    }

    [Fact]
    public void Datagram_only_activity_is_judged_but_stalled_bytes_alone_are_idle()
    {
        var monitor = new ClientHostQualityMonitor(Policy(degradedWindows: 1, alpha: 1.0));
        monitor.OnSample(T0, Sample(0.3, 0.5, 0, 0, datagramsSent: 10, datagramsReceived: 10));
        Assert.Equal(ClientHostQualityVerdict.Degrade, monitor.OnSample(T0.AddSeconds(1), Sample(0.3, 0.5, 0, 0, datagramsSent: 20, datagramsReceived: 30)));
        var idle = new ClientHostQualityMonitor(Policy(degradedWindows: 1, alpha: 1.0));
        idle.OnSample(T0, Sample(0.3, 0.5, 0, 0, datagramsSent: 10, datagramsReceived: 10));
        Assert.Equal(ClientHostQualityVerdict.None, idle.OnSample(T0.AddSeconds(1), Sample(0.3, 0.5, 0, 0, datagramsSent: 10, datagramsReceived: 10)));
        Assert.Equal(0, idle.ConsecutiveDegradedWindows);
    }

    [Fact]
    public void Counter_reset_or_backward_clock_restarts_window_without_judgement()
    {
        var monitor = new ClientHostQualityMonitor(Policy(degradedWindows: 1, alpha: 1.0));
        monitor.OnSample(T0, Sample(0.2, 0.5, delivered: 10_000_000, sent: 10_000_000));
        // The cumulative counters went backwards (for example the active flow set changed): restart, no verdict.
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(T0.AddSeconds(1), Sample(0.2, 0.5, 5_000, 5_000)));
        Assert.Equal(0, monitor.ConsecutiveDegradedWindows);
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(T0.AddSeconds(1.5), Sample(0.2, 0.5, 6_000, 6_000)));
        Assert.Equal(0, monitor.ConsecutiveDegradedWindows);
        Assert.Equal(ClientHostQualityVerdict.Degrade, monitor.OnSample(T0.AddSeconds(2), Sample(0.2, 0.5, 7_000, 7_000)));
        var backward = new ClientHostQualityMonitor(Policy(degradedWindows: 1, alpha: 1.0));
        backward.OnSample(T0.AddSeconds(5), Sample(0.2, 0.5, 100, 100));
        Assert.Equal(ClientHostQualityVerdict.None, backward.OnSample(T0.AddSeconds(1), Sample(0.2, 0.5, 200, 200)));
        Assert.Equal(0, backward.ConsecutiveDegradedWindows);
        Assert.Equal(ClientHostQualityVerdict.Degrade, backward.OnSample(T0.AddSeconds(2), Sample(0.2, 0.5, 300, 300)));
    }

    [Fact]
    public void Recovery_requires_a_trial_and_consecutive_healthy_active_windows()
    {
        var monitor = new ClientHostQualityMonitor(Policy(degradedWindows: 3, healthyWindows: 2, alpha: 1.0));
        DateTimeOffset now = T0;
        long delivered = 0, sent = 0;
        monitor.OnSample(now, Sample(0.01, 20, delivered, sent));
        now += TimeSpan.FromSeconds(1); delivered += 1_000_000; sent += 1000;
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.01, 20, delivered, sent), trial: false));
        Assert.Equal(1, monitor.ConsecutiveHealthyWindows);
        now += TimeSpan.FromSeconds(1); delivered += 1_000_000;
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.01, 20, delivered, sent), trial: false));
        Assert.Equal(2, monitor.ConsecutiveHealthyWindows);
        // Only a recovery trial can complete recovery; the two healthy steady windows above never emitted Recover.
        // A recovery trial starts from a fresh measurement state (the composite resets the monitor on activation).
        monitor.Reset();
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.01, 20, delivered, sent), trial: true));
        Assert.False(monitor.HasMetrics);
        now += TimeSpan.FromSeconds(1); delivered += 1_000_000;
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.01, 20, delivered, sent), trial: true));
        Assert.Equal(0, monitor.ConsecutiveDegradedWindows);
        Assert.Equal(1, monitor.ConsecutiveHealthyWindows);
        // A degraded window inside the trial resets the healthy streak.
        now += TimeSpan.FromSeconds(1); delivered += 10; sent += 10;
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.2, 0.5, delivered, sent), trial: true));
        Assert.Equal(0, monitor.ConsecutiveHealthyWindows);
        Assert.Equal(1, monitor.ConsecutiveDegradedWindows);
        now += TimeSpan.FromSeconds(1); delivered += 1_000_000;
        Assert.Equal(ClientHostQualityVerdict.None, monitor.OnSample(now, Sample(0.01, 20, delivered, sent), trial: true));
        Assert.Equal(1, monitor.ConsecutiveHealthyWindows);
        now += TimeSpan.FromSeconds(1); delivered += 1_000_000;
        Assert.Equal(ClientHostQualityVerdict.Recover, monitor.OnSample(now, Sample(0.01, 20, delivered, sent), trial: true));
    }

    [Fact]
    public void FromConfig_maps_an_explicit_block_and_validates_bounds()
    {
        Assert.Null(ClientHostQualityPolicy.FromConfig(null));
        ClientHostQualityPolicy policy = ClientHostQualityPolicy.FromConfig(new ClientQualityFallbackConfig
        {
            WindowMs = 500, LossThreshold = 0.2, MinGoodputMbps = 3, MinDeliveryMbps = 0.5, EwmaAlpha = 0.4,
            DegradedWindows = 4, HealthyWindows = 5, InitialCooldownSeconds = 10, CooldownBackoffMultiplier = 1.5, MaxCooldownSeconds = 100,
        })!;
        Assert.Equal(TimeSpan.FromMilliseconds(500), policy.Window);
        Assert.Equal(0.2, policy.LossThreshold);
        Assert.Equal(3, policy.MinGoodputMbps);
        Assert.Equal(0.5, policy.MinDeliveryMbps);
        Assert.Equal(0.4, policy.EwmaAlpha);
        Assert.Equal(4, policy.DegradedWindowsToFailover);
        Assert.Equal(5, policy.HealthyWindowsToRecover);
        Assert.Equal(TimeSpan.FromSeconds(10), policy.InitialCooldown);
        Assert.Equal(1.5, policy.CooldownBackoffMultiplier);
        Assert.Equal(TimeSpan.FromSeconds(100), policy.MaxCooldown);
        Assert.Throws<ArgumentOutOfRangeException>(() => ClientHostQualityPolicy.FromConfig(new ClientQualityFallbackConfig { WindowMs = 10 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => ClientHostQualityPolicy.FromConfig(new ClientQualityFallbackConfig { InitialCooldownSeconds = 10, MaxCooldownSeconds = 5 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostCompositeExitOptions { Quality = new ClientHostQualityPolicy { LossThreshold = double.NaN } }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostQualityPolicy { EwmaAlpha = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostQualityPolicy { CooldownBackoffMultiplier = 0.5 }.Validate());
    }

    [Fact]
    public void StreamCore_telemetry_aggregation_uses_real_flow_counters_and_reports_no_sample_without_flows()
    {
        Assert.False(StreamCoreQualityTelemetry.TryAggregate([], out ClientHostCarrierQualitySample none));
        Assert.False(none.Available);
        Assert.False(StreamCoreQualityTelemetry.TryAggregate([null!], out _));
        var flows = new List<StreamCoreSessionStats>
        {
            new()
            {
                AppBytesReceived = 1000, AppBytesSent = 2000, DatagramsSent = 10, DatagramsReceived = 20,
                AdaptiveLossEwma = 0.04, ControlLossEwma = 0, ControlDeliveredMaxMbps = 5.5,
            },
            new()
            {
                AppBytesReceived = 3000, AppBytesSent = 4000, DatagramsSent = 30, DatagramsReceived = 40,
                AdaptiveLossEwma = 0.2, ControlLossEwma = 0.35, ControlDeliveredMaxMbps = 4.5,
            },
            new()
            {
                AppBytesReceived = -5, AppBytesSent = 0, DatagramsSent = 0, DatagramsReceived = 0,
                AdaptiveLossEwma = double.NaN, ControlLossEwma = 2.5, ControlDeliveredMaxMbps = double.PositiveInfinity,
            },
        };
        Assert.True(StreamCoreQualityTelemetry.TryAggregate(flows, out ClientHostCarrierQualitySample sample));
        Assert.True(sample.Available);
        Assert.Equal(4000, sample.DeliveredApplicationBytes);
        Assert.Equal(6000, sample.SentApplicationBytes);
        Assert.Equal(40, sample.DatagramsSent);
        Assert.Equal(60, sample.DatagramsReceived);
        Assert.Equal(10.0, sample.DeliveryRateMbps);
        // Loss is the worst measured flow EWMA, clamped into [0, 1].
        Assert.Equal(1.0, sample.LossEwma);
        Assert.True(typeof(IClientHostQualityTelemetry).IsAssignableFrom(typeof(StreamCoreExitSession)));
    }
}

public sealed class ClientHostQualityFallbackCompositeTests
{
    private static ClientHostQualityPolicy Quality(
        int degraded = 2, int healthy = 2, int windowMs = 80, int initialCooldownMs = 400,
        int maxCooldownMs = 2000, double backoff = 2.0)
        => new()
        {
            Window = TimeSpan.FromMilliseconds(windowMs),
            LossThreshold = 0.10,
            MinGoodputMbps = 2.0,
            MinDeliveryMbps = 1.0,
            EwmaAlpha = 0.5,
            DegradedWindowsToFailover = degraded,
            HealthyWindowsToRecover = healthy,
            InitialCooldown = TimeSpan.FromMilliseconds(initialCooldownMs),
            CooldownBackoffMultiplier = backoff,
            MaxCooldown = TimeSpan.FromMilliseconds(maxCooldownMs),
        };

    private static ClientHostCompositeExitOptions Options(
        ClientHostQualityPolicy? quality = null, Action<ClientHostCompositeEvent>? observer = null, int initialProbeDelayMs = 80)
        => new()
        {
            MaintenanceInterval = TimeSpan.FromMilliseconds(10),
            InitialProbeDelay = TimeSpan.FromMilliseconds(initialProbeDelayMs),
            ProbeBackoffMultiplier = 1.0,
            MaxProbeDelay = TimeSpan.FromMilliseconds(Math.Max(120, initialProbeDelayMs)),
            AttemptTimeout = TimeSpan.FromSeconds(2),
            InitialCarrierKindHint = ClientCarrierKind.StreamCore,
            Quality = quality,
            Observer = observer,
        };

    private static TcpExitRequest EntryRequest() => new(IPAddress.Loopback, 8080);
    private static UdpExitRequest UdpRequest() => new(IPAddress.Loopback, 5353);

    private static async Task WaitUntilAsync(Func<bool> condition, string what)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(10);
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline) Assert.Fail("Timed out waiting for " + what);
            await Task.Delay(10);
        }
    }

    [Fact]
    public async Task Opt_in_quality_fallback_moves_only_new_flows_raw_then_t1_and_never_migrates_or_disposes_old_flows()
    {
        var events = new ConcurrentQueue<ClientHostCompositeEvent>();
        var primary = new QualityTelemetryExit(ClientHostTestData.NodeId, ClientCarrierKind.StreamCore);
        var raw = new QualityTelemetryExit(ClientHostTestData.NodeId, ClientCarrierKind.FastTcpRaw);
        var tlsTcpTier = new QualityTelemetryExit(ClientHostTestData.NodeId, ClientCarrierKind.TlsTcp);
        // A long cooldown keeps the demoted primary out of the picture for the duration of this test.
        ClientHostQualityPolicy quality = Quality(degraded: 2, healthy: 3, windowMs: 80, initialCooldownMs: 3000, maxCooldownMs: 10000);
        await using var composite = new ClientHostCompositeExit(ClientHostTestData.NodeId, [() => primary, () => raw, () => tlsTcpTier],
            Options(quality, events.Enqueue));
        await composite.StartAsync();
        Assert.Equal(ClientRuntimeState.Connected, composite.State);
        Assert.Equal(ClientCarrierKind.StreamCore, composite.CarrierKind);
        Assert.Equal(0, raw.StartCount); Assert.Equal(0, tlsTcpTier.StartCount);
        Assert.True(composite.GetSnapshot().QualityMonitoringEnabled);

        // No telemetry: the primary stays active forever, no matter how long it runs.
        primary.TelemetryAvailable = false;
        IEntryTcpFlow oldFlow = await composite.OpenTcpExitAsync(EntryRequest());
        await Task.Delay(250);
        ClientHostCompositeSnapshot waiting = composite.GetSnapshot();
        Assert.Equal(0, waiting.ActiveTier);
        Assert.Equal("waiting_for_telemetry", waiting.QualityState);
        Assert.Equal(0, waiting.QualityFailoverCount);
        Assert.Null(waiting.QualityLossEwma);
        Assert.Equal(0, raw.StartCount);

        // Real telemetry arrives and sustains degradation: new flows move to raw FastTCP, not TLS-TCP.
        primary.TelemetryAvailable = true;
        await WaitUntilAsync(() => composite.GetSnapshot().QualityState == "steady", "steady telemetry state on primary");
        primary.Degraded = true;
        await WaitUntilAsync(() => composite.GetSnapshot().ActiveTier == 1, "quality failover to FastTCP raw");
        ClientHostCompositeSnapshot afterPrimary = composite.GetSnapshot();
        Assert.Equal(ClientCarrierKind.FastTcpRaw, composite.CarrierKind);
        Assert.Equal(1, afterPrimary.QualityFailoverCount);
        Assert.Equal("primary_quality_degraded", afterPrimary.QualityLastReason);
        // The monitor resets on tier activation, so current-tier metrics are absent until the new tier is measured.
        Assert.Null(afterPrimary.QualityLossEwma);
        Assert.Equal(1, primary.StartCount); Assert.Equal(1, raw.StartCount); Assert.Equal(0, tlsTcpTier.StartCount);
        Assert.False(primary.Flows[0].IsDisposed);
        Assert.Equal(0, primary.DisposeCount);
        Assert.Contains(events, e => e.Kind == "quality_failover" && e.ReasonCode == "primary_quality_degraded" && e.CarrierKind == ClientCarrierKind.StreamCore);
        Assert.Contains(events, e => e.Kind == "switch_to_secondary" && e.ReasonCode == "secondary_recovered" && e.CarrierKind == ClientCarrierKind.FastTcpRaw);
        IEntryTcpFlow rawFlow = await composite.OpenTcpExitAsync(EntryRequest());
        Assert.Equal(1, primary.OpenCount); Assert.Equal(1, raw.OpenCount); Assert.Equal(0, tlsTcpTier.OpenCount);

        // Raw FastTCP becomes unhealthy: new flows move to TLS-TCP, and all earlier flows stay with their carriers.
        raw.Degraded = true;
        await WaitUntilAsync(() => composite.GetSnapshot().ActiveTier == 2, "quality failover to TLS-TCP");
        ClientHostCompositeSnapshot afterRaw = composite.GetSnapshot();
        Assert.Equal(ClientCarrierKind.TlsTcp, composite.CarrierKind);
        Assert.Equal(2, afterRaw.QualityFailoverCount);
        Assert.Equal("secondary_quality_degraded", afterRaw.QualityLastReason);
        Assert.Equal(1, primary.StartCount); Assert.Equal(1, raw.StartCount); Assert.Equal(1, tlsTcpTier.StartCount);
        Assert.False(primary.Flows[0].IsDisposed);
        Assert.False(raw.Flows[0].IsDisposed);
        Assert.Equal(0, primary.DisposeCount); Assert.Equal(0, raw.DisposeCount);
        Assert.Contains(events, e => e.Kind == "quality_failover" && e.ReasonCode == "secondary_quality_degraded" && e.CarrierKind == ClientCarrierKind.FastTcpRaw);
        IEntryTcpFlow tlsTcpFlow = await composite.OpenTcpExitAsync(EntryRequest());
        Assert.Equal(1, tlsTcpTier.OpenCount);
        Assert.False(tlsTcpTier.Flows[0].IsDisposed);
        // Existing flows were not migrated or replayed: they still belong to their original carriers.
        await oldFlow.WriteAsync(new byte[] { 1, 2, 3 });
        await rawFlow.WriteAsync(new byte[] { 4 });
        Assert.Equal(1, primary.OpenCount); Assert.Equal(1, raw.OpenCount); Assert.Equal(1, tlsTcpTier.OpenCount);
        await tlsTcpFlow.DisposeAsync(); await rawFlow.DisposeAsync(); await oldFlow.DisposeAsync();
    }

    [Fact]
    public async Task Opt_in_quality_degradation_with_all_lower_tiers_unhealthy_fails_closed_without_direct_path()
    {
        var events = new ConcurrentQueue<ClientHostCompositeEvent>();
        var primary = new QualityTelemetryExit(ClientHostTestData.NodeId, ClientCarrierKind.StreamCore);
        var raw = new QualityTelemetryExit(ClientHostTestData.NodeId, ClientCarrierKind.FastTcpRaw, startConnected: false);
        var tlsTcpTier = new QualityTelemetryExit(ClientHostTestData.NodeId, ClientCarrierKind.TlsTcp, startConnected: false);
        ClientHostQualityPolicy quality = Quality(degraded: 2, windowMs: 80, initialCooldownMs: 5000, maxCooldownMs: 10000);
        await using var composite = new ClientHostCompositeExit(ClientHostTestData.NodeId, [() => primary, () => raw, () => tlsTcpTier],
            Options(quality, events.Enqueue, initialProbeDelayMs: 5000));
        await composite.StartAsync();
        Assert.Equal(0, composite.GetSnapshot().ActiveTier);
        IEntryTcpFlow oldFlow = await composite.OpenTcpExitAsync(EntryRequest());
        primary.Degraded = true;
        // The snapshot flips to Unavailable as soon as the active tier is dropped, before the lower tiers are
        // attempted; wait until the final lower-tier probe has also failed so every assertion below is settled.
        await WaitUntilAsync(() => composite.State == ClientRuntimeState.Unavailable
            && events.Any(e => e.Kind == "probe_failed" && e.CarrierKind == ClientCarrierKind.TlsTcp), "fail closed after both lower tiers failed");
        ClientHostCompositeSnapshot snapshot = composite.GetSnapshot();
        Assert.Equal(-1, snapshot.ActiveTier);
        Assert.Null(snapshot.ActiveCarrier);
        Assert.Equal("fail_closed", snapshot.QualityState);
        Assert.Equal(1, snapshot.QualityFailoverCount);
        Assert.Equal("primary_quality_degraded", snapshot.QualityLastReason);
        Assert.Equal(1, raw.StartCount); Assert.Equal(1, tlsTcpTier.StartCount);
        Assert.Empty(raw.Flows); Assert.Empty(tlsTcpTier.Flows);
        // The degraded primary is retired, not disposed: its established flow is left untouched.
        Assert.False(primary.Flows[0].IsDisposed);
        Assert.Equal(0, primary.DisposeCount);
        await Assert.ThrowsAsync<EntryFlowDispatchException>(async () => await composite.OpenTcpExitAsync(EntryRequest()));
        await Assert.ThrowsAsync<EntryFlowDispatchException>(async () => await composite.OpenUdpExitAsync(UdpRequest()));
        Assert.False(primary.Flows[0].IsDisposed);
        Assert.Contains(events, e => e.Kind == "quality_failover" && e.ReasonCode == "primary_quality_degraded");
        Assert.Contains(events, e => e.Kind == "probe_failed" && e.CarrierKind == ClientCarrierKind.FastTcpRaw);
        Assert.Contains(events, e => e.Kind == "probe_failed" && e.CarrierKind == ClientCarrierKind.TlsTcp);
        await oldFlow.DisposeAsync();
    }

    [Fact]
    public async Task Default_composite_without_an_explicit_quality_policy_never_switches_on_measured_loss()
    {
        var primary = new QualityTelemetryExit(ClientHostTestData.NodeId, ClientCarrierKind.StreamCore);
        var raw = new QualityTelemetryExit(ClientHostTestData.NodeId, ClientCarrierKind.FastTcpRaw);
        var options = new ClientHostCompositeExitOptions
        {
            MaintenanceInterval = TimeSpan.FromMilliseconds(10),
            InitialProbeDelay = TimeSpan.FromMilliseconds(80),
            ProbeBackoffMultiplier = 1.0,
            MaxProbeDelay = TimeSpan.FromMilliseconds(120),
            InitialCarrierKindHint = ClientCarrierKind.StreamCore,
        };
        Assert.Null(options.Quality);
        await using var composite = new ClientHostCompositeExit(ClientHostTestData.NodeId, [() => primary, () => raw], options);
        await composite.StartAsync();
        primary.Degraded = true;
        IEntryTcpFlow flow = await composite.OpenTcpExitAsync(EntryRequest());
        await Task.Delay(400);
        ClientHostCompositeSnapshot snapshot = composite.GetSnapshot();
        Assert.Equal(0, snapshot.ActiveTier);
        Assert.Equal(ClientCarrierKind.StreamCore, composite.CarrierKind);
        Assert.Equal(0, raw.StartCount);
        Assert.False(snapshot.QualityMonitoringEnabled);
        Assert.Equal("disabled", snapshot.QualityState);
        Assert.Equal(0, snapshot.QualityFailoverCount);
        Assert.Equal(0, snapshot.QualityDegradedWindows);
        Assert.Null(snapshot.QualityLossEwma);
        Assert.Null(snapshot.QualityLastReason);
        IEntryTcpFlow second = await composite.OpenTcpExitAsync(EntryRequest());
        Assert.Equal(2, primary.OpenCount); Assert.Equal(0, raw.OpenCount);
        await flow.DisposeAsync(); await second.DisposeAsync();
    }

    [Fact]
    public async Task Quality_monitor_tolerates_throwing_or_missing_telemetry_and_switches_once_real_samples_arrive()
    {
        var primary = new QualityTelemetryExit(ClientHostTestData.NodeId, ClientCarrierKind.StreamCore);
        var raw = new QualityTelemetryExit(ClientHostTestData.NodeId, ClientCarrierKind.FastTcpRaw);
        primary.ThrowOnSample = true;
        await using var composite = new ClientHostCompositeExit(ClientHostTestData.NodeId, [() => primary, () => raw],
            Options(Quality(degraded: 2, healthy: 2, windowMs: 80, initialCooldownMs: 5000, maxCooldownMs: 10000)));
        await composite.StartAsync();
        await Task.Delay(250);
        ClientHostCompositeSnapshot throwing = composite.GetSnapshot();
        Assert.Equal(0, throwing.ActiveTier);
        Assert.Equal("waiting_for_telemetry", throwing.QualityState);
        Assert.Equal(0, throwing.QualityFailoverCount);
        Assert.Equal(0, throwing.QualityDegradedWindows);
        Assert.Null(throwing.QualityLossEwma);
        primary.ThrowOnSample = false;
        primary.TelemetryAvailable = false;
        await Task.Delay(200);
        Assert.Equal(0, composite.GetSnapshot().ActiveTier);
        Assert.Equal("waiting_for_telemetry", composite.GetSnapshot().QualityState);
        Assert.Equal(0, raw.StartCount);
        primary.TelemetryAvailable = true;
        primary.Degraded = true;
        await WaitUntilAsync(() => composite.GetSnapshot().ActiveTier == 1, "failover after real degraded samples arrive");
        Assert.Equal(ClientCarrierKind.FastTcpRaw, composite.CarrierKind);
        Assert.Equal(1, composite.GetSnapshot().QualityFailoverCount);
    }

    [Fact]
    public async Task Quality_demoted_primary_recovers_only_after_cooldown_backoff_and_a_sustained_healthy_trial()
    {
        var events = new ConcurrentQueue<ClientHostCompositeEvent>();
        var primary = new QualityTelemetryExit(ClientHostTestData.NodeId, ClientCarrierKind.StreamCore);
        var raw = new QualityTelemetryExit(ClientHostTestData.NodeId, ClientCarrierKind.FastTcpRaw);
        ClientHostQualityPolicy quality = Quality(degraded: 2, healthy: 2, windowMs: 80, initialCooldownMs: 300, maxCooldownMs: 1200, backoff: 2.0);
        await using var composite = new ClientHostCompositeExit(ClientHostTestData.NodeId, [() => primary, () => raw],
            Options(quality, events.Enqueue));
        await composite.StartAsync();
        IEntryTcpFlow primaryFlow = await composite.OpenTcpExitAsync(EntryRequest());
        primary.Degraded = true;
        await WaitUntilAsync(() => composite.GetSnapshot().ActiveTier == 1, "first quality demotion to raw");
        IEntryTcpFlow rawFlow = await composite.OpenTcpExitAsync(EntryRequest());
        ClientHostCompositeSnapshot first = composite.GetSnapshot();
        Assert.Equal(1, first.QualityFailoverCount);
        Assert.NotNull(first.NextPrimaryProbeAt);
        double firstRemainingMs = (first.NextPrimaryProbeAt!.Value - DateTimeOffset.UtcNow).TotalMilliseconds;
        Assert.InRange(firstRemainingMs, 120, 400); // initial 300 ms cooldown, not the 80 ms probe delay

        // The primary is still degraded when the cooldown expires: it becomes a trial, then degrades again,
        // doubling the cooldown to 600 ms.
        await WaitUntilAsync(() => events.Any(e => e.Kind == "switch_to_primary" && e.ReasonCode == "primary_quality_trial"), "primary recovery trial after initial cooldown");
        Assert.Equal(2, primary.StartCount);
        await WaitUntilAsync(() => composite.GetSnapshot().QualityFailoverCount >= 2, "second quality demotion after failed trial");
        DateTimeOffset secondDemotionAt = DateTimeOffset.UtcNow;
        ClientHostCompositeSnapshot second = composite.GetSnapshot();
        Assert.Equal("primary_quality_degraded", second.QualityLastReason);
        Assert.NotNull(second.NextPrimaryProbeAt);
        double secondRemainingMs = (second.NextPrimaryProbeAt!.Value - secondDemotionAt).TotalMilliseconds;
        Assert.InRange(secondRemainingMs, 350, 750); // doubled 600 ms cooldown
        Assert.Equal(1, composite.GetSnapshot().ActiveTier);

        // Telemetry turns healthy while primary is in cooldown: recovery must still wait for the cooldown.
        primary.Degraded = false;
        await Task.Delay(300);
        Assert.Equal(1, composite.GetSnapshot().ActiveTier);
        Assert.Equal(2, primary.StartCount);
        Assert.DoesNotContain(events, e => e.Kind == "quality_recovered");

        // After the cooldown the primary gets a trial and only two consecutive healthy windows finish recovery.
        await WaitUntilAsync(() => events.Any(e => e.Kind == "quality_recovered" && e.ReasonCode == "primary_quality_recovered"), "healthy recovery after trial");
        ClientHostCompositeSnapshot recovered = composite.GetSnapshot();
        Assert.Equal(0, recovered.ActiveTier);
        Assert.Equal(ClientCarrierKind.StreamCore, composite.CarrierKind);
        Assert.Equal("steady", recovered.QualityState);
        Assert.Equal("primary_quality_recovered", recovered.QualityLastReason);
        Assert.Equal(3, primary.StartCount);
        double sinceSecondDemotionMs = (DateTimeOffset.UtcNow - secondDemotionAt).TotalMilliseconds;
        Assert.True(sinceSecondDemotionMs >= 600, $"recovery happened before the doubled cooldown elapsed ({sinceSecondDemotionMs:F1} ms)");

        // Recovery only routes new flows to the primary; older flows stay on their original carriers.
        Assert.False(primary.Flows[0].IsDisposed);
        Assert.False(raw.Flows[0].IsDisposed);
        Assert.Equal(0, primary.DisposeCount);
        IEntryTcpFlow recoveredFlow = await composite.OpenTcpExitAsync(EntryRequest());
        Assert.Equal(2, primary.OpenCount);
        Assert.Equal(1, raw.OpenCount);
        Assert.Contains(events, e => e.Kind == "quality_failover" && e.CarrierKind == ClientCarrierKind.StreamCore && e.ReasonCode == "primary_quality_degraded");
        Assert.Contains(events, e => e.Kind == "switch_to_primary" && e.CarrierKind == ClientCarrierKind.StreamCore && e.ReasonCode == "primary_quality_trial");
        Assert.Contains(events, e => e.Kind == "quality_recovered" && e.CarrierKind == ClientCarrierKind.StreamCore && e.ReasonCode == "primary_quality_recovered");
        await recoveredFlow.DisposeAsync(); await rawFlow.DisposeAsync(); await primaryFlow.DisposeAsync();
    }
}

/// <summary>
/// Synthetic carrier with a real, self-advancing cumulative telemetry source. In healthy mode it reports
/// ~400 Mbps of delivered application traffic and 0.5% loss; in degraded mode ~8 kbps and 20% loss with
/// a reported wire delivery of 0.2 Mbps. Only tests use this; it never touches the network.
/// </summary>
internal sealed class QualityTelemetryExit : IClientHostDirectTcpExit, IClientHostDirectExitEndpoint, IClientHostQualityTelemetry
{
    private readonly object _sync = new();
    private readonly List<QualityTelemetryFlow> _flows = [];
    private long _startCalls;
    private long _openCalls;
    private long _disposeCalls;
    private long _telemetryStartedTicks = Stopwatch.GetTimestamp();
    private int _state = (int)ClientRuntimeState.Idle;

    public QualityTelemetryExit(string nodeId, ClientCarrierKind kind, bool startConnected = true)
    {
        NodeId = nodeId;
        CarrierKind = kind;
        StartConnected = startConnected;
    }

    public string NodeId { get; }
    public ClientCarrierKind CarrierKind { get; }
    public bool StartConnected { get; set; }
    public volatile bool Degraded;
    public volatile bool TelemetryAvailable = true;
    public volatile bool ThrowOnSample;
    public ClientRuntimeState State
    {
        get => (ClientRuntimeState)Volatile.Read(ref _state);
        set => Volatile.Write(ref _state, (int)value);
    }
    public IPEndPoint? ConnectedRemoteEndPoint { get; set; } = new(IPAddress.Parse("198.51.100.10"), 4433);
    public int StartCount => (int)Interlocked.Read(ref _startCalls);
    public int OpenCount => (int)Interlocked.Read(ref _openCalls);
    public int DisposeCount => (int)Interlocked.Read(ref _disposeCalls);
    public IReadOnlyList<QualityTelemetryFlow> Flows { get { lock (_sync) return _flows.ToArray(); } }

    public ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _startCalls);
        if (StartConnected)
        {
            Volatile.Write(ref _telemetryStartedTicks, Stopwatch.GetTimestamp());
            State = ClientRuntimeState.Connected;
        }
        else
        {
            State = ClientRuntimeState.Unavailable;
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _openCalls);
        if (State != ClientRuntimeState.Connected)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The synthetic quality carrier is not connected.");
        var flow = new QualityTelemetryFlow();
        lock (_sync) _flows.Add(flow);
        return ValueTask.FromResult<IEntryTcpFlow>(flow);
    }

    public bool TryGetQualitySample(out ClientHostCarrierQualitySample sample)
    {
        if (ThrowOnSample) throw new InvalidOperationException("synthetic telemetry failure");
        if (!TelemetryAvailable)
        {
            sample = default;
            return false;
        }
        double seconds = Math.Max(0, Stopwatch.GetElapsedTime(Volatile.Read(ref _telemetryStartedTicks)).TotalSeconds);
        long bytes = (long)((Degraded ? 1_000.0 : 50_000_000.0) * seconds);
        sample = new ClientHostCarrierQualitySample
        {
            Available = true,
            LossEwma = Degraded ? 0.20 : 0.005,
            DeliveryRateMbps = Degraded ? 0.2 : 25.0,
            DeliveredApplicationBytes = bytes,
            SentApplicationBytes = bytes,
            DatagramsSent = bytes / 1000,
            DatagramsReceived = bytes / 1000,
        };
        return true;
    }

    public ValueTask CloseAsync()
    {
        State = ClientRuntimeState.Closed;
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Increment(ref _disposeCalls);
        State = ClientRuntimeState.Closed;
        return ValueTask.CompletedTask;
    }
}

internal sealed class QualityTelemetryFlow : IEntryTcpFlow
{
    private int _disposed;
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;
    public ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (IsDisposed) throw new ObjectDisposedException(nameof(QualityTelemetryFlow));
        return ValueTask.CompletedTask;
    }
    public ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default) => ValueTask.FromResult(0);
    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
    public ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _disposed, 1);
        return ValueTask.CompletedTask;
    }
}
