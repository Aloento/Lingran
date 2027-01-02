using System.Diagnostics;

namespace Lingran.StreamCore.Tests;

public sealed class SendWaiterTests
{
    [Fact]
    public async Task WaitHonorsShortTimeoutAndWakesOnSignal()
    {
        using var waiter = new SendWaiter();
        var sw = Stopwatch.StartNew();
        Assert.False(waiter.Wait(8));
        sw.Stop();
        Assert.True(sw.ElapsedMilliseconds >= 4, $"timeout fired too early: {sw.ElapsedMilliseconds} ms");
        Assert.True(sw.ElapsedMilliseconds < 250, $"timeout stalled: {sw.ElapsedMilliseconds} ms");
        Task wake = Task.Run(() => { Thread.Sleep(15); waiter.Set(); });
        sw.Restart();
        Assert.True(waiter.Wait(2000));
        sw.Stop();
        Assert.True(sw.ElapsedMilliseconds < 1000, $"signal wake stalled: {sw.ElapsedMilliseconds} ms");
        await wake;
    }

    [Fact]
    public void RepeatedShortWaitsDoNotAccumulateSignalState()
    {
        using var waiter = new SendWaiter();
        waiter.Set();
        Assert.True(waiter.Wait(200));
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 10; i++) Assert.False(waiter.Wait(2));
        sw.Stop();
        Assert.True(sw.ElapsedMilliseconds < 500, $"repeated waits stalled: {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void SubMillisecondWaitsAreNotRoundedUpToWholeMilliseconds()
    {
        using var waiter = new SendWaiter();
        const int waits = 100;
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < waits; i++) Assert.False(waiter.WaitMicroseconds(300));
        sw.Stop();
        double averageMs = sw.Elapsed.TotalMilliseconds / waits;
        // A 0.3 ms due time must not degrade to the ~15.6 ms default OS timer granularity. On Windows the
        // waitable timer still adds about 1 ms of scheduling latency on some hosts, so allow a generous cap.
        Assert.True(averageMs < 2.5, $"sub-millisecond waits averaged {averageMs:F3} ms");
    }

    [Fact]
    public void LinuxSubMillisecondWaitsDoNotRoundUpToWholeMillisecondSleeps()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var waiter = new SendWaiter();
        const int waits = 100;
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < waits; i++) Assert.False(waiter.WaitMicroseconds(200));
        sw.Stop();
        double averageMs = sw.Elapsed.TotalMilliseconds / waits;
        // AutoResetEvent.WaitOne(1) slept >= 1 ms for every 0.2 ms request and capped sub-millisecond pacing.
        Assert.True(averageMs < 0.85, $"Linux sub-millisecond waits averaged {averageMs:F3} ms");
    }

    [Fact]
    public async Task Sleeping_waiter_wakes_under_repeated_signals_without_deadlock()
    {
        using var waiter = new SendWaiter();
        for (int i = 0; i < 50; i++)
        {
            Task<bool> waiting = Task.Run(() => waiter.Wait(2000));
            await Task.Delay(1);
            waiter.Set();
            Assert.True(await waiting.WaitAsync(TimeSpan.FromSeconds(2)), $"signal {i} was lost");
        }
    }

    [Fact]
    public async Task Idle_signals_coalesce_and_do_not_wake_subsequent_repeated_waits()
    {
        using var waiter = new SendWaiter();
        waiter.Set();
        waiter.Set();
        Assert.True(waiter.WaitMicroseconds(10));
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 50; i++)
        {
            Assert.False(waiter.WaitMicroseconds(300));
            waiter.Set();
            Assert.True(waiter.WaitMicroseconds(2000));
        }
        sw.Stop();
        Assert.True(sw.ElapsedMilliseconds < 2000, $"coalesced waits stalled: {sw.ElapsedMilliseconds} ms");
        await Task.CompletedTask;
    }
}
