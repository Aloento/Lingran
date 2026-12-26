using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

using TsubasaSharp.Telemetry.Report;

public sealed class RecentScoreTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    private static ReportSample Good(DateTimeOffset at) => new()
    {
        At = at,
        Paths = [new PathSample { Id = 0, Active = true, Srtt = TimeSpan.FromMilliseconds(15) }],
    };

    private static ReportSample Silent(DateTimeOffset at) => new() { At = at, Silent = true };

    [Fact]
    public void NoObservationMeansNoScore()
    {
        var recent = new RecentScore();
        Assert.False(recent.TryScore(T0, out int score));
        Assert.Equal(0, score);
        Assert.Equal(TimeSpan.FromMinutes(2), RecentScore.Window);
    }

    [Fact]
    public void FifteenMillisecondRoundTripCostsOnePointPerSecond()
    {
        var recent = new RecentScore();
        recent.Observe(Good(T0));
        Assert.False(recent.TryScore(T0, out _));
        Assert.True(recent.TryScore(T0 + TimeSpan.FromSeconds(10), out int score));
        Assert.Equal(99, score);
    }

    [Fact]
    public void ScoreCoversOnlyTheLastTwoMinutesAndDropsOlderLooks()
    {
        var recent = new RecentScore();
        recent.Observe(Good(T0));
        recent.Observe(Silent(T0 + TimeSpan.FromSeconds(10)));

        Assert.True(recent.TryScore(T0 + TimeSpan.FromSeconds(10), out int atSwitch));
        Assert.Equal(99, atSwitch);

        Assert.True(recent.TryScore(T0 + TimeSpan.FromSeconds(70), out int mixed));
        Assert.Equal(14, mixed);

        recent.Observe(Good(T0 + TimeSpan.FromSeconds(200)));
        Assert.True(recent.TryScore(T0 + TimeSpan.FromSeconds(200), out int allSilent));
        Assert.Equal(0, allSilent);

        recent.Observe(Good(T0 + TimeSpan.FromSeconds(250)));
        Assert.True(recent.TryScore(T0 + TimeSpan.FromSeconds(250), out int partial));
        Assert.Equal(41, partial);
    }

    [Fact]
    public void OldLooksAreClampedToTheWindowAndRoundedHalfAwayFromZero()
    {
        var recent = new RecentScore();
        recent.Observe(Silent(T0));
        recent.Observe(Good(T0 + TimeSpan.FromSeconds(120)));
        recent.Observe(Good(T0 + TimeSpan.FromSeconds(130)));

        Assert.True(recent.TryScore(T0 + TimeSpan.FromSeconds(140), out int score));
        Assert.Equal(17, score);
    }
}
