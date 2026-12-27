using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

public sealed class StreamTailLossWindowTests
{
    [Fact]
    public void KeepsUpTo512OutcomesAndFallsBackToFullHistoryForSteadyLoss()
    {
        StreamTailLossWindow window = new();
        Assert.Equal(0, window.SampleCount);
        Assert.Equal(0.0, window.LossFraction);
        for (int i = 0; i < 512; i++) window.Record(i % 10 != 0);
        // 52 losses out of 512; steady periodic loss has no reason to prefer the recent 64.
        Assert.Equal(512, window.SampleCount);
        Assert.Equal(512, window.EffectiveSampleCount);
        Assert.Equal(52 / 512.0, window.LossFraction, 10);
        for (int i = 0; i < 100; i++) window.Record(true);
        Assert.Equal(512, window.SampleCount);
    }

    [Fact]
    public void RecentLossEpisodeUsesTheLast64WhenItDeviatesFromOlderDelivery()
    {
        StreamTailLossWindow window = new();
        for (int i = 0; i < 448; i++) window.Record(true);
        for (int i = 0; i < 64; i++) window.Record(i >= 10); // 10 lost in the recent 64
        Assert.Equal(512, window.SampleCount);
        Assert.Equal(64, window.EffectiveSampleCount);
        Assert.Equal(10 / 64.0, window.LossFraction, 10);
    }

    [Fact]
    public void EndOfLossEpisodeUsesTheLast64CleanOutcomes()
    {
        StreamTailLossWindow window = new();
        for (int i = 0; i < 448; i++) window.Record(i % 4 != 0); // 112 lost older outcomes
        for (int i = 0; i < 64; i++) window.Record(true);
        Assert.Equal(512, window.SampleCount);
        Assert.Equal(64, window.EffectiveSampleCount);
        Assert.Equal(0.0, window.LossFraction);
    }

    [Fact]
    public void RecentShareFallsBackToFullHistoryOnceTheShiftIsNoLongerAnomalous()
    {
        StreamTailLossWindow window = new();
        for (int i = 0; i < 448; i++) window.Record(true);
        for (int i = 0; i < 64; i++) window.Record(i >= 10);
        for (int i = 0; i < 64; i++) window.Record(true);
        Assert.Equal(512, window.SampleCount);
        Assert.Equal(512, window.EffectiveSampleCount);
        Assert.Equal(10 / 512.0, window.LossFraction, 10);
        for (int i = 0; i < 448; i++) window.Record(true);
        Assert.Equal(0.0, window.LossFraction);
        Assert.Equal(512, window.EffectiveSampleCount);
    }

    [Fact]
    public void ShortHistoryUsesAllSamplesUntilItCanCompareBlocks()
    {
        StreamTailLossWindow window = new();
        for (int i = 0; i < 20; i++) window.Record(i < 5);
        Assert.Equal(20, window.SampleCount);
        Assert.Equal(20, window.EffectiveSampleCount);
        Assert.Equal(15 / 20.0, window.LossFraction, 10);
    }
}
