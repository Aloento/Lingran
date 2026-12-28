using System.Collections.Concurrent;
using TsubasaSharp.RuleSets.Feed.Tests.TestSupport;
using TsubasaSharp.RuleSets.Update;

namespace TsubasaSharp.RuleSets.Feed.Tests;

public sealed class RuleSetFeedSchedulerTests
{
    private static async Task WaitUntilAsync(Func<bool> condition, string what)
    {
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline) throw new TimeoutException("Timed out waiting for " + what + ".");
            await Task.Delay(10);
        }
    }

    [Fact]
    public async Task Scheduler_honours_daily_gate_rejects_concurrent_loop_and_cancels_cleanly()
    {
        using var temp = new TempDirectory();
        using var clock = new ManualTimeProvider(FeedTest.Now);
        RuleSetFeedOptions options = FeedTest.Options();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);
        using var handler = new FakeGitHubHandler();
        handler.AddFeedRelease(FeedRelease.Create("v20261228", "candidate"), metadataEtag: "feed-scheduler-1");
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));
        var results = new ConcurrentQueue<RuleSetFeedResult>();
        var scheduler = new RuleSetFeedScheduler(service, results.Enqueue);
        using var cancellation = new CancellationTokenSource();

        Task loop = scheduler.RunAsync(cancellation.Token);
        try
        {
            await WaitUntilAsync(() => results.Count == 1, "the initial due check");
            await WaitUntilAsync(() => clock.ActiveDueTimes.Count == 1, "the daily timer");
            Assert.True(scheduler.IsRunning);
            Assert.True(results.TryDequeue(out RuleSetFeedResult? first));
            Assert.Equal(RuleSetFeedStatus.Updated, first!.Status);
            Assert.Equal(18, handler.Count);
            Assert.Equal(20261228, store.State.Current!.BundleVersion);
            Assert.Equal(FeedTest.Now.AddHours(24), clock.ActiveDueTimes[0]);

            await Assert.ThrowsAsync<InvalidOperationException>(() => scheduler.RunAsync(cancellation.Token));

            clock.Advance(TimeSpan.FromHours(23));
            await Task.Delay(50);
            Assert.Empty(results);
            Assert.Equal(18, handler.Count);

            clock.Advance(TimeSpan.FromHours(1));
            await WaitUntilAsync(() => results.Count == 1, "the next due check");
            Assert.True(results.TryDequeue(out RuleSetFeedResult? second));
            Assert.Equal(RuleSetFeedStatus.NoUpdate, second!.Status);
            Assert.Equal(RuleSetFeedReason.NotModified304, second.Reason);
            Assert.Equal(19, handler.Count);
            Assert.Equal(20261228, store.State.Current.BundleVersion);
        }
        finally
        {
            cancellation.Cancel();
        }

        await loop.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(scheduler.IsRunning);
        Assert.Equal(0, clock.ActiveTimerCount);
    }

    [Fact]
    public async Task Cancellation_during_check_aborts_request_and_stops_scheduler_without_callback()
    {
        using var temp = new TempDirectory();
        using var clock = new ManualTimeProvider(FeedTest.Now);
        RuleSetFeedOptions options = FeedTest.Options();
        RuleSetBundleStore store = await FeedTest.CreateStoreAsync(temp.RootPath, options);
        using var handler = new BlockingHandler();
        using var service = new RuleSetFeedService(store, options, clock, handler, new Random(1));
        var results = new ConcurrentQueue<RuleSetFeedResult>();
        var scheduler = new RuleSetFeedScheduler(service, results.Enqueue);
        using var cancellation = new CancellationTokenSource();

        Task loop = scheduler.RunAsync(cancellation.Token);
        await handler.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cancellation.Cancel();
        await loop.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Empty(results);
        Assert.False(scheduler.IsRunning);
        Assert.Equal(0, clock.ActiveTimerCount);
        RuleSetFeedAttempt? attempt = service.State.LastAttempt;
        Assert.NotNull(attempt);
        Assert.Equal(RuleSetFeedStatus.Cancelled, attempt!.Status);
        Assert.Equal(RuleSetFeedReason.Cancelled, attempt.Reason);
        Assert.Equal(20261227, store.State.Current!.BundleVersion);
    }

    private sealed class BlockingHandler : HttpMessageHandler
    {
        public TaskCompletionSource<bool> Entered { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Entered.TrySetResult(true);
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("The blocked request must only end by cancellation.");
        }
    }
}
