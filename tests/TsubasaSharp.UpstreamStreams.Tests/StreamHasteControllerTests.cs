using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

public sealed class StreamHasteControllerTests
{
    private static StreamHasteView View(double queueDelay = 0, double srtt = 100) =>
        new(1200, srtt, 100_000, queueDelay);

    private static void SendData(StreamHasteController haste, int count, long now = 0)
    {
        for (int i = 0; i < count; i++) haste.OnSent(1200, true, now);
    }

    [Fact]
    public void FirstBurstUsesStartGainAndLearnsItsDeliveredPace()
    {
        StreamHasteController haste = new();
        Assert.Equal(256 * 1024, StreamHasteController.FirstBurstBytes);
        haste.Begin(100_000, 800_000, 10);
        Assert.True(haste.BurstActive);
        Assert.Equal(800_000, haste.CurrentPaceBytesPerSecond);
        SendData(haste, 10);
        haste.End(View(), 10);
        haste.OnFates(10, 0, View(), 10);
        Assert.False(haste.BurstActive);
        Assert.Equal(800_000, haste.LearnedRateBytesPerSecond, 6);
        Assert.False(haste.Held);
        Assert.Equal(0, haste.WorstLossFraction());
    }

    [Fact]
    public void RepeatedLossAtExploratoryPaceHoldsAndReducesTheLearnedRate()
    {
        StreamHasteController haste = new();
        haste.Begin(100_000, 800_000, 0);
        SendData(haste, 10);
        haste.End(View(), 0);
        haste.OnFates(10, 0, View(), 0);
        Assert.Equal(800_000, haste.LearnedRateBytesPerSecond, 6);

        haste.Begin(100_000, 1_000_000, 1000);
        Assert.Equal(1_600_000, haste.CurrentPaceBytesPerSecond, 6);
        SendData(haste, 20);
        haste.End(View(), 1000);
        haste.OnFates(20, 5, View(), 1000);
        Assert.False(haste.Held);
        Assert.Equal(1_600_000, haste.RetryPaceBytesPerSecond, 6);
        Assert.Equal(800_000, haste.LearnedRateBytesPerSecond, 6);

        haste.Begin(100_000, 1_000_000, 2000);
        Assert.Equal(1_600_000, haste.CurrentPaceBytesPerSecond, 6);
        SendData(haste, 20);
        haste.End(View(), 2000);
        haste.OnFates(20, 5, View(), 2000);
        Assert.True(haste.Held);
        Assert.Equal(1, haste.SuccessesBeforeRetry);
        Assert.Equal(1_200_000, haste.LearnedRateBytesPerSecond, 6);
        Assert.Equal(0.25, haste.WorstLossFraction(), 6);
    }

    [Fact]
    public void HeldLaneNeedsAWholeSuccessThenTriesFiveQuarterPace()
    {
        StreamHasteController haste = new();
        haste.Begin(100_000, 800_000, 0);
        SendData(haste, 10);
        haste.End(View(), 0);
        haste.OnFates(10, 0, View(), 0);
        for (int attempt = 0; attempt < 2; attempt++)
        {
            haste.Begin(100_000, 1_000_000, 1000 + attempt * 1000);
            SendData(haste, 20);
            haste.End(View(), 1000 + attempt * 1000);
            haste.OnFates(20, 5, View(), 1000 + attempt * 1000);
        }
        Assert.True(haste.Held);
        Assert.Equal(1_200_000, haste.LearnedRateBytesPerSecond, 6);

        haste.Begin(100_000, 1_000_000, 3000);
        Assert.Equal(1_200_000, haste.CurrentPaceBytesPerSecond, 6);
        SendData(haste, 20);
        haste.End(View(), 3000);
        haste.OnFates(20, 0, View(), 3000);
        Assert.True(haste.Held);
        Assert.Equal(1, haste.SuccessfulBursts);

        haste.Begin(100_000, 1_000_000, 4000);
        Assert.Equal(1_500_000, haste.CurrentPaceBytesPerSecond, 6);
    }

    [Fact]
    public void BriefNoHistorySuccessRemembersOnlyHalfOfItsPace()
    {
        StreamHasteController haste = new();
        haste.Begin(100_000, 400_000, 0);
        Assert.Equal(400_000, haste.CurrentPaceBytesPerSecond, 6);
        SendData(haste, 10);
        haste.End(View(srtt: 2000), 0);
        haste.OnFates(10, 0, View(srtt: 2000), 0);
        Assert.Equal(200_000, haste.LearnedRateBytesPerSecond, 6);
        Assert.Equal(200_000, haste.CurrentPaceBytesPerSecond, 6);
        Assert.False(haste.Held);
    }

    [Fact]
    public void RisingQueueMakesAWholeBurstUncertainAndRetriesThePace()
    {
        StreamHasteController haste = new();
        haste.Begin(100_000, 800_000, 0);
        SendData(haste, 10);
        haste.OnFates(1, 0, View(queueDelay: 0), 0);
        haste.End(View(queueDelay: 10), 0);
        haste.OnFates(9, 0, View(queueDelay: 10), 0);
        Assert.False(haste.BurstActive);
        Assert.Equal(0, haste.LearnedRateBytesPerSecond);
        Assert.Equal(800_000, haste.RetryPaceBytesPerSecond);
        Assert.Equal(0, haste.SuccessfulBursts);
        Assert.False(haste.Held);
    }

    [Fact]
    public void VeryShortBurstIsNotUsedToLearnAPathRate()
    {
        StreamHasteController haste = new();
        haste.Begin(100_000, 800_000, 0);
        SendData(haste, 9);
        haste.End(View(), 0);
        haste.OnFates(9, 0, View(), 0);
        Assert.False(haste.BurstActive);
        Assert.Equal(0, haste.LearnedRateBytesPerSecond);
        Assert.Equal(0, haste.WorstLossFraction());
    }
}
