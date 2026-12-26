using System.Text.Json;
using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

using TsubasaSharp.Telemetry.Report;

public sealed class ScoreCardTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    private static string Lines(params string[] lines) => string.Join('\n', lines) + "\n";

    private static PathSample Path(byte id, bool active = true, double srttMs = 20, double rttVarMs = 0, double queueMs = 0, double minRttMs = 0, double rate = 0, bool pressed = false, bool outKnown = false, double lossOut = 0, bool inKnown = false, double lossIn = 0, ulong came = 0, ulong went = 0, bool carriesIn = true) => new()
    {
        Id = id,
        Active = active,
        CarriesIn = carriesIn,
        Srtt = TimeSpan.FromMilliseconds(srttMs),
        RttVar = TimeSpan.FromMilliseconds(rttVarMs),
        Queue = TimeSpan.FromMilliseconds(queueMs),
        MinRtt = TimeSpan.FromMilliseconds(minRttMs),
        Rate = rate,
        Pressed = pressed,
        OutKnown = outKnown,
        LossOut = lossOut,
        InKnown = inKnown,
        LossIn = lossIn,
        Came = came,
        Went = went,
    };

    [Fact]
    public void EmptyCardRendersNothingSampledAndRoundsRanToSeconds()
    {
        var card = new ScoreCard(T0);
        Assert.False(card.TryGetScore(T0 + TimeSpan.FromSeconds(1.5), out int score));
        Assert.Equal(0, score);
        Assert.Equal(
            "\n═══ tsubasa scorecard · ran 2s ═══\n" +
            "  (nothing sampled in this window)\n",
            card.Render(T0 + TimeSpan.FromSeconds(1.5)));
    }

    [Fact]
    public void SingleSampleBaselinesCountersAndRendersEverySection()
    {
        var card = new ScoreCard(T0);
        card.Observe(new ReportSample
        {
            At = T0 + TimeSpan.FromSeconds(1),
            Paths = [Path(0, srttMs: 24, rttVarMs: 2, queueMs: 5, minRttMs: 20, rate: 1_250_000, pressed: true, outKnown: true, lossOut: 0.01, inKnown: true, lossIn: 0.02, came: 3000, went: 6000)],
            Sent = 100,
            Delivered = 90,
            Recovered = 2,
            Window = new WindowRange(100, 300),
        });

        DateTimeOffset now = T0 + TimeSpan.FromSeconds(2);
        Assert.Equal(
            Lines(
                "",
                "═══ tsubasa scorecard · ran 2s ═══",
                "  path 0*    own 20ms · this end's queue 5ms · varies ±2ms · way out 10.0 Mbit/s with the path full",
                "             came 0.0 Mbit/s at most in a second (0.0 on average) · went 0.0 (0.0)",
                "             lost before repair: 1.00% of what was sent, 2.00% of what came",
                "  datagrams  none received: streams resend what they lose",
                "  available  all of 2s",
                "  window     IP-total [128,328] (dodged)",
                "  SCORE      95 / 100"),
            card.Render(now));
        Assert.True(card.TryGetScore(now, out int score));
        Assert.Equal(95, score);
    }

    [Fact]
    public void TwoSamplesComputeRatesLossAndScore()
    {
        var card = new ScoreCard(T0);
        DateTimeOffset a = T0 + TimeSpan.FromSeconds(1);
        DateTimeOffset b = T0 + TimeSpan.FromSeconds(3);
        card.Observe(new ReportSample { At = a, Paths = [Path(0, srttMs: 20, rttVarMs: 5, minRttMs: 10, queueMs: 4, came: 1_000_000, went: 2_000_000)], Sent = 100, Delivered = 100 });
        card.Observe(new ReportSample { At = b, Paths = [Path(0, srttMs: 20, rttVarMs: 5, minRttMs: 10, queueMs: 4, came: 5_000_000, went: 8_000_000)], Sent = 200, Delivered = 200 });

        DateTimeOffset now = T0 + TimeSpan.FromSeconds(4);
        Assert.Equal(
            Lines(
                "",
                "═══ tsubasa scorecard · ran 4s ═══",
                "  path 0*    own 10ms · this end's queue 4ms · varies ±5ms · way out rate not yet measured",
                "             came 16.0 Mbit/s at most in a second (10.7 on average) · went 24.0 (16.0)",
                "             lost before repair: not yet known of what was sent, not yet known of what came",
                "  datagrams  100 received · 0 rebuilt by repair · 0.00% lost after it (0.00% before)",
                "  available  all of 4s",
                "  window     none detected",
                "  SCORE      97 / 100"),
            card.Render(now));
        Assert.True(card.TryGetScore(now, out int score));
        Assert.Equal(97, score);
    }

    [Fact]
    public void SilenceIsCountedAsDownTimeAndLossEntersTheScore()
    {
        var card = new ScoreCard(T0);
        card.Observe(new ReportSample
        {
            At = T0 + TimeSpan.FromSeconds(1),
            Paths = [Path(0, srttMs: 15, outKnown: true, lossOut: 0)],
        });
        card.Observe(new ReportSample
        {
            At = T0 + TimeSpan.FromSeconds(11),
            Silent = true,
        });
        card.Observe(new ReportSample
        {
            At = T0 + TimeSpan.FromSeconds(21),
            Paths = [Path(0, srttMs: 15, outKnown: true, lossOut: 0.02)],
        });

        DateTimeOffset now = T0 + TimeSpan.FromSeconds(31);
        Assert.Equal(
            Lines(
                "",
                "═══ tsubasa scorecard · ran 31s ═══",
                "  path 0*    own 0s · this end's queue 0s · varies ±0s · way out rate not yet measured",
                "             came 0.0 Mbit/s at most in a second (0.0 on average) · went 0.0 (0.0)",
                "             lost before repair: 1.00% of what was sent, not yet known of what came",
                "  datagrams  none received: streams resend what they lose",
                "  available  66.7% of 31s (nothing got through 1 time(s), 10s in all)",
                "  window     none detected",
                "  SCORE      65 / 100"),
            card.Render(now));
        Assert.True(card.TryGetScore(now, out int score));
        Assert.Equal(65, score);
    }

    [Fact]
    public void DatagramCountersResetBaselineWhenTheyGoBackwardsAndShowBeforeAfterLoss()
    {
        var card = new ScoreCard(T0);
        card.Observe(new ReportSample { At = T0 + TimeSpan.FromSeconds(1), Silent = true, Sent = 1000, Delivered = 900, Recovered = 0 });
        card.Observe(new ReportSample { At = T0 + TimeSpan.FromSeconds(2), Sent = 2000, Delivered = 1700, Recovered = 50 });

        Assert.Equal(
            Lines(
                "",
                "═══ tsubasa scorecard · ran 2s ═══",
                "  datagrams  800 received · 50 rebuilt by repair · 20.00% lost after it (25.00% before)",
                "  available  0.0% of 2s (nothing got through 1 time(s), 1s in all)",
                "  window     none detected",
                "  SCORE      0 / 100"),
            card.Render(T0 + TimeSpan.FromSeconds(2)));

        card.Observe(new ReportSample { At = T0 + TimeSpan.FromSeconds(3), Sent = 100, Delivered = 95, Recovered = 5 });
        string text = card.Render(T0 + TimeSpan.FromSeconds(3));
        Assert.Contains("  datagrams  895 received · 55 rebuilt by repair · 18.64% lost after it (23.64% before)\n", text);
        Assert.Contains("  available  0.0% of 3s (nothing got through 1 time(s), 1s in all)\n", text);
        Assert.Contains("  SCORE      0 / 100\n", text);
    }

    [Fact]
    public void HopsKeepMinimumRttPeakBandwidthLatestLossAndWindow()
    {
        var card = new ScoreCard(T0);
        card.Observe(new ReportSample { At = T0 + TimeSpan.FromSeconds(1), Window = new WindowRange(100, 300) });
        card.ObserveHops(
        [
            new HopSample { Hop = 0, MinRtt = TimeSpan.FromMilliseconds(12.5), Loss = 0.01, BottleneckBytesPerSecond = 2_500_000, Window = new WindowRange(200, 500) },
            new HopSample { Hop = 2, MinRtt = TimeSpan.FromMilliseconds(30), Loss = 0.025, BottleneckBytesPerSecond = 1_000_000 },
        ]);
        card.ObserveHops(
        [
            new HopSample { Hop = 0, MinRtt = TimeSpan.FromMilliseconds(9), Loss = 0.02, BottleneckBytesPerSecond = 3_000_000 },
            new HopSample { Hop = 1, MinRtt = TimeSpan.FromMilliseconds(25), Loss = 0.005, BottleneckBytesPerSecond = 500_000, Window = new WindowRange(1000, 1040) },
        ]);

        Assert.Equal(
            Lines(
                "",
                "═══ tsubasa scorecard · ran 1s ═══",
                "  datagrams  none received: streams resend what they lose",
                "  available  all of 1s",
                "  window     IP-total [128,328] (dodged)",
                "  chain      3 hops (client outward)",
                "    hop1       minRTT 9ms · loss 2.00% · bw 24.0 Mbit/s · no window",
                "    hop2       minRTT 25ms · loss 0.50% · bw 4.0 Mbit/s · IP-total [1028,1068]",
                "    hop3       minRTT 30ms · loss 2.50% · bw 8.0 Mbit/s · no window",
                "  SCORE      none: no round trip was measured"),
            card.Render(T0 + TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public void EmptyHopSnapshotLeavesTheChainAbsent()
    {
        var card = new ScoreCard(T0);
        card.Observe(new ReportSample { At = T0 + TimeSpan.FromSeconds(1) });
        card.ObserveHops([]);
        string text = card.Render(T0 + TimeSpan.FromSeconds(1));
        Assert.DoesNotContain("chain", text);
        Assert.DoesNotContain("hop", text);
    }

    [Fact]
    public void ScoreIsUnavailableUntilTimeHasBeenMeasured()
    {
        var card = new ScoreCard(T0);
        card.Observe(new ReportSample { At = T0 + TimeSpan.FromSeconds(1), Paths = [Path(0, srttMs: 30)] });
        Assert.False(card.TryGetScore(T0 + TimeSpan.FromSeconds(1), out _));
        Assert.False(card.TryGetScore(T0, out _));
        Assert.True(card.TryGetScore(T0 + TimeSpan.FromSeconds(2), out int score));
        Assert.Equal(98, score);
    }

    [Fact]
    public void ScoreRoundsHalfAwayFromZero()
    {
        var card = new ScoreCard(T0);
        card.Observe(new ReportSample { At = T0 + TimeSpan.FromSeconds(1), Paths = [Path(0, srttMs: 22.5)] });
        Assert.True(card.TryGetScore(T0 + TimeSpan.FromSeconds(2), out int score));
        Assert.Equal(99, score);
    }

    [Fact]
    public void LossFromBothDirectionsCombinesAndDelayRulersAreFifteenMilliseconds()
    {
        var card = new ScoreCard(T0);
        card.Observe(new ReportSample
        {
            At = T0 + TimeSpan.FromSeconds(1),
            Paths = [Path(0, srttMs: 15, outKnown: true, lossOut: 0.01, inKnown: true, lossIn: 0.01)],
        });
        Assert.True(card.TryGetScore(T0 + TimeSpan.FromSeconds(2), out int score));
        Assert.Equal(97, score);
    }

    [Fact]
    public void InactivePathsDoNotContributeDelayOrLossToTheScore()
    {
        var card = new ScoreCard(T0);
        card.Observe(new ReportSample
        {
            At = T0 + TimeSpan.FromSeconds(1),
            Paths = [Path(0, active: false, srttMs: 300, outKnown: true, lossOut: 0.5, inKnown: true, lossIn: 0.5, carriesIn: false), Path(1, active: true, srttMs: 15)],
        });
        Assert.True(card.TryGetScore(T0 + TimeSpan.FromSeconds(2), out int score));
        Assert.Equal(99, score);
    }

    [Fact]
    public void PathMarksDistinguishActiveAndIdlePathsAndPressedRatesWin()
    {
        var card = new ScoreCard(T0);
        card.Observe(new ReportSample
        {
            At = T0 + TimeSpan.FromSeconds(1),
            Paths =
            [
                Path(9, active: false, rate: 2_000_000, pressed: true),
                Path(2, active: true, rate: 1_000_000, pressed: false),
            ],
        });
        string text = card.Render(T0 + TimeSpan.FromSeconds(1));
        Assert.Contains("  path 2*    own 0s · this end's queue 0s · varies ±0s · way out at least 8.0 Mbit/s (never full)\n", text);
        Assert.Contains("  path 9     own 0s · this end's queue 0s · varies ±0s · way out 16.0 Mbit/s with the path full\n", text);
        Assert.True(text.IndexOf("  path 2*", StringComparison.Ordinal) < text.IndexOf("  path 9 ", StringComparison.Ordinal));
    }

    [Fact]
    public void MissingPathMinimumRttRendersZeroAndQueuesAverageOverSamples()
    {
        var card = new ScoreCard(T0);
        card.Observe(new ReportSample { At = T0, Paths = [Path(0, srttMs: 15, queueMs: 3, rttVarMs: 1)] });
        card.Observe(new ReportSample { At = T0 + TimeSpan.FromSeconds(1), Paths = [Path(0, srttMs: 15, queueMs: 4, rttVarMs: 2)] });
        string text = card.Render(T0 + TimeSpan.FromSeconds(1));
        Assert.Contains("  path 0*    own 0s · this end's queue 4ms · varies ±2ms · way out rate not yet measured\n", text);
        Assert.Contains("  available  all of 1s\n", text);
    }
}
