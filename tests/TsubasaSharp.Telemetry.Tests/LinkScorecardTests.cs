using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

using TsubasaSharp.Telemetry.Report;

public sealed class LinkScorecardTests
{
    private static readonly DateTimeOffset T0 = new(2026, 2, 3, 4, 5, 6, TimeSpan.Zero);

    private static ScorecardPathSample Path(byte id = 0, bool active = true, double? rttMs = 100, double? varMs = 5, double? queueMs = 40, double? capacity = null, bool full = false, double? lossOut = null, double? lossIn = null, ulong came = 0, ulong went = 0) => new()
    {
        Id = id, Active = active, CarriesIn = true,
        Srtt = rttMs is double r ? TimeSpan.FromMilliseconds(r) : null,
        RttVariation = varMs is double v ? TimeSpan.FromMilliseconds(v) : null,
        Queue = queueMs is double q ? TimeSpan.FromMilliseconds(q) : null,
        CapacityBytesPerSecond = capacity, CapacityIsFull = full,
        LossOut = lossOut, LossIn = lossIn, Came = came, Went = went,
    };

    [Fact]
    public void ScoreUsesDocumentedDelayLossFormula_AndRendersMeasuredFields()
    {
        var card = new ScorecardAggregator(T0);
        card.Observe(new ScorecardSample { At = T0, Paths = [Path(lossOut: 0.02, capacity: 125_000, full: false)] });
        card.Observe(new ScorecardSample { At = T0.AddSeconds(10), Paths = [Path(lossOut: 0.02, capacity: 125_000, full: false)] });
        DateTimeOffset now = T0.AddSeconds(10);
        Assert.True(card.TryGetScore(now, out int score));
        Assert.Equal(90, score);
        string text = card.Render(now);
        Assert.Contains("═══ tsubasa scorecard · ran 10s ═══", text);
        Assert.Contains("path 0* · own 100ms · this end's queue 40ms · varies ±5ms", text);
        Assert.Contains("way out at least 1.0 Mbit/s (never full)", text);
        Assert.Contains("wire loss before repair: 2.00% of what was sent", text);
        Assert.Contains("SCORE 90/100", text);
        Assert.Contains("window none detected", text);
    }

    [Fact]
    public void MissingMeasurementsAreReportedAsGaps_NeverZeros()
    {
        var card = new ScorecardAggregator(T0);
        card.Observe(new ScorecardSample { At = T0, Paths = [Path(rttMs: null, varMs: null, queueMs: null)] });
        DateTimeOffset now = T0.AddSeconds(1);
        string text = card.Render(now);
        Assert.Contains("own RTT not measured", text);
        Assert.Contains("queue not measured", text);
        Assert.Contains("variation not measured", text);
        Assert.Contains("way out capacity not measured", text);
        Assert.Contains("came rate not measured", text);
        Assert.Contains("wire loss before repair not measured", text);
        Assert.Contains("available time not measured", text);
        Assert.Contains("SCORE unavailable", text);
        Assert.False(card.TryGetScore(now, out _));
        Assert.Contains("no numbered application traffic measured", text);
    }

    [Fact]
    public void RatesUseCumulativeDeltas_AndDatagramLossIncludesRebuiltBeforeRepair()
    {
        var card = new ScorecardAggregator(T0);
        card.Observe(new ScorecardSample
        {
            At = T0,
            Paths = [Path(came: 0, went: 0)],
            Datagrams = new ScorecardDatagramSample { PeerSent = 0, Delivered = 0, Rebuilt = 0 },
        });
        card.Observe(new ScorecardSample
        {
            At = T0.AddSeconds(1),
            Paths = [Path(came: 2_000_000, went: 1_000_000)],
            Datagrams = new ScorecardDatagramSample { PeerSent = 100, Delivered = 90, Rebuilt = 5 },
        });
        card.Observe(new ScorecardSample
        {
            At = T0.AddSeconds(2),
            Paths = [Path(came: 3_000_000, went: 2_000_000)],
            Datagrams = new ScorecardDatagramSample { PeerSent = 200, Delivered = 170, Rebuilt = 10 },
        });
        string text = card.Render(T0.AddSeconds(2));
        Assert.Contains("came 16.0 Mbit/s at most in a second (12.0 on average)", text);
        Assert.Contains("went 8.0 Mbit/s at most (8.0 on average)", text);
        Assert.Contains("datagrams 170 received · 10 rebuilt by repair · 15.00% lost after it (20.00% before)", text);
    }

    [Fact]
    public void SilentTimeCostsTheWholeScore_AndAvailabilityKeepsMeasuredAndDownTime()
    {
        var card = new ScorecardAggregator(T0);
        card.Observe(new ScorecardSample { At = T0, Paths = [Path(rttMs: 15, varMs: 0, queueMs: 0, lossOut: 0)] });
        card.Observe(new ScorecardSample { At = T0.AddSeconds(1), Paths = [Path(rttMs: 15, varMs: 0, queueMs: 0, lossOut: 0)], Silent = true });
        card.Observe(new ScorecardSample { At = T0.AddSeconds(2), Paths = [Path(rttMs: 15, varMs: 0, queueMs: 0, lossOut: 0)] });
        DateTimeOffset now = T0.AddSeconds(3);
        Assert.True(card.TryGetScore(now, out int score));
        Assert.Equal(66, score);
        string text = card.Render(now);
        Assert.Contains("available 2s of 3s measured (1s unavailable)", text);
        Assert.Contains("SCORE 66/100", text);
        Assert.Equal(1, card.Outages);
    }

    [Fact]
    public void WindowAndNonMonotonicObservationsAreHandledHonestly()
    {
        var card = new ScorecardAggregator(T0);
        card.Observe(new ScorecardSample { At = T0.AddSeconds(1), Window = new WindowRange(100, 300), Paths = [Path()] });
        Assert.Contains("window detected: payload [100,300] bytes", card.Render(T0.AddSeconds(1)));
        Assert.Throws<ArgumentException>(() => card.Observe(new ScorecardSample { At = T0 }));
    }

    [Fact]
    public void ScorecardRunnerCadenceIsOneSecondOrHalfIntervalFloor25ms()
    {
        Assert.Equal(TimeSpan.FromSeconds(1), ScorecardRunner.Cadence(TimeSpan.FromSeconds(1)));
        Assert.Equal(TimeSpan.FromSeconds(1), ScorecardRunner.Cadence(TimeSpan.FromSeconds(10)));
        Assert.Equal(TimeSpan.FromMilliseconds(25), ScorecardRunner.Cadence(TimeSpan.FromMilliseconds(20)));
        Assert.Equal(TimeSpan.FromMilliseconds(250), ScorecardRunner.Cadence(TimeSpan.FromMilliseconds(500)));
    }

    [Fact]
    public async Task RunnerStartsAFreshCardWhenTheSessionGenerationChanges()
    {
        long calls = 0;
        var changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var output = new StringWriter();
        using var stop = new CancellationTokenSource();
        Task run = ScorecardRunner.RunAsync(at =>
        {
            long call = Interlocked.Increment(ref calls);
            if (call == 3) changed.TrySetResult();
            return new ScorecardSample
            {
                At = at,
                SessionGeneration = call < 3 ? 1 : 2,
                Paths = [Path(rttMs: call < 3 ? 200 : 20, varMs: 5, queueMs: 0, lossOut: 0)],
            };
        }, TimeSpan.FromMilliseconds(100), output, stop.Token);
        await changed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Task.Delay(250);
        stop.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
        string[] cards = output.ToString().Split("═══ tsubasa scorecard · ran ", StringSplitOptions.RemoveEmptyEntries);
        Assert.True(cards.Length >= 2, output.ToString());
        Assert.Contains(cards, card => card.Contains("own 200ms", StringComparison.Ordinal));
        Assert.Contains(cards, card => card.Contains("own 20ms", StringComparison.Ordinal));
        Assert.All(cards, card => Assert.False(card.Contains("own 200ms", StringComparison.Ordinal) && card.Contains("own 20ms", StringComparison.Ordinal)));
    }
}
