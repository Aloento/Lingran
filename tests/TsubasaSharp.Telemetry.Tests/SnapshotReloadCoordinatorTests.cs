using TsubasaSharp.Telemetry.Management;
using TsubasaSharp.Telemetry.Reload;
using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

public sealed class SnapshotReloadCoordinatorTests
{
    private sealed class ScriptedSource : ISnapshotReloadSource<string>
    {
        public Func<CancellationToken, Task<string>> Load { get; set; } = _ => Task.FromResult("next");

        public Func<string, CancellationToken, Task> Apply { get; set; } = (_, _) => Task.CompletedTask;

        public int Loads { get; private set; }

        public int Applies { get; private set; }

        public Task<string> LoadAsync(CancellationToken cancellationToken)
        {
            Loads++;
            return Load(cancellationToken);
        }

        public Task ApplyAsync(string snapshot, CancellationToken cancellationToken)
        {
            Applies++;
            return Apply(snapshot, cancellationToken);
        }
    }

    [Fact]
    public void ConstructorValidatesArgumentsAndStartsAtGenerationZero()
    {
        var source = new ScriptedSource();
        var coordinator = new SnapshotReloadCoordinator<string>(source, "initial");
        Assert.Equal("initial", coordinator.Current);
        Assert.Equal(0, coordinator.Generation);
        Assert.Null(coordinator.LastOutcome);
        Assert.Throws<ArgumentNullException>(() => new SnapshotReloadCoordinator<string>(null!, "initial"));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SnapshotReloadCoordinator<string>(source, "initial", TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SnapshotReloadCoordinator<string>(source, "initial", TimeSpan.FromSeconds(-1)));
    }

    [Fact]
    public async Task SuccessfulReloadLoadsAppliesAndAdvancesOnlyAfterBothSucceed()
    {
        var source = new ScriptedSource();
        var seen = new List<string>();
        source.Apply = (snapshot, cancellationToken) =>
        {
            seen.Add(snapshot);
            return Task.CompletedTask;
        };
        source.Load = _ => Task.FromResult("one");
        var coordinator = new SnapshotReloadCoordinator<string>(source, "initial");

        ReloadOutcome first = await coordinator.ReloadAsync();
        Assert.True(first.Succeeded);
        Assert.Equal(1, first.Generation);
        Assert.Null(first.Error);
        Assert.True(first.Elapsed >= TimeSpan.Zero);
        Assert.Equal("one", coordinator.Current);
        Assert.Equal(1, coordinator.Generation);
        Assert.Same(first, coordinator.LastOutcome);
        Assert.Equal(1, source.Loads);
        Assert.Equal(1, source.Applies);
        Assert.Equal(new[] { "one" }, seen);

        source.Load = _ => Task.FromResult("two");
        ReloadOutcome second = await coordinator.ReloadAsync();
        Assert.True(second.Succeeded);
        Assert.Equal(2, second.Generation);
        Assert.Equal("two", coordinator.Current);
        Assert.Equal(2, coordinator.Generation);
        Assert.Equal(new[] { "one", "two" }, seen);
    }

    [Fact]
    public async Task LoadFailureLeavesSnapshotAndGenerationInPlaceAndRecordsTheOutcome()
    {
        var source = new ScriptedSource { Load = _ => throw new InvalidOperationException("secret token hunter2") };
        var coordinator = new SnapshotReloadCoordinator<string>(source, "initial");
        ReloadOutcome outcome = await coordinator.ReloadAsync();
        Assert.False(outcome.Succeeded);
        Assert.Equal(0, outcome.Generation);
        Assert.Equal("reload failed", outcome.Error);
        Assert.DoesNotContain("hunter2", outcome.Error);
        Assert.Equal("initial", coordinator.Current);
        Assert.Equal(0, coordinator.Generation);
        Assert.Same(outcome, coordinator.LastOutcome);
        Assert.Equal(0, source.Applies);
    }

    [Fact]
    public async Task ApplyFailureLeavesSnapshotAndGenerationInPlace()
    {
        var source = new ScriptedSource();
        source.Load = _ => Task.FromResult("next");
        source.Apply = (_, _) => Task.FromException(new InvalidOperationException("cannot install"));
        var coordinator = new SnapshotReloadCoordinator<string>(source, "initial");
        ReloadOutcome outcome = await coordinator.ReloadAsync();
        Assert.False(outcome.Succeeded);
        Assert.Equal("reload failed", outcome.Error);
        Assert.Equal("initial", coordinator.Current);
        Assert.Equal(0, coordinator.Generation);
        Assert.Equal(1, source.Applies);

        source.Apply = (_, _) => Task.CompletedTask;
        ReloadOutcome retry = await coordinator.ReloadAsync();
        Assert.True(retry.Succeeded);
        Assert.Equal(1, retry.Generation);
        Assert.Equal("next", coordinator.Current);
    }

    [Fact]
    public async Task HookExceptionsSurfaceAsASanitizedBoundedMessage()
    {
        string message = "invalid peers: line 4\r\n  bad key " + new string('x', 600);
        var source = new ScriptedSource { Load = _ => throw new ManagementHookException(400, message) };
        var coordinator = new SnapshotReloadCoordinator<string>(source, "initial");
        ReloadOutcome outcome = await coordinator.ReloadAsync();
        Assert.False(outcome.Succeeded);
        Assert.NotNull(outcome.Error);
        Assert.Equal(512, outcome.Error!.Length);
        Assert.StartsWith("invalid peers: line 4 bad key ", outcome.Error);
        Assert.DoesNotContain("\n", outcome.Error);
        Assert.DoesNotContain("\r", outcome.Error);
    }

    [Fact]
    public async Task ASourceThatHangsTimesOutWithTheTimedOutMessage()
    {
        var source = new ScriptedSource();
        source.Load = async cancellationToken =>
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return "never";
        };
        var coordinator = new SnapshotReloadCoordinator<string>(source, "initial", TimeSpan.FromMilliseconds(100));
        ReloadOutcome outcome = await coordinator.ReloadAsync();
        Assert.False(outcome.Succeeded);
        Assert.Equal("reload timed out", outcome.Error);
        Assert.Equal("initial", coordinator.Current);
        Assert.Equal(0, coordinator.Generation);
        Assert.True(outcome.Elapsed >= TimeSpan.FromMilliseconds(50));
        Assert.Equal(0, source.Applies);
    }

    [Fact]
    public async Task ACancelledCallerGetsTheCancelledMessageAndLeavesStateInPlace()
    {
        var source = new ScriptedSource();
        var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        source.Load = async cancellationToken =>
        {
            entered.TrySetResult(true);
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return "never";
        };
        var coordinator = new SnapshotReloadCoordinator<string>(source, "initial", TimeSpan.FromSeconds(30));
        using var cts = new CancellationTokenSource();
        Task<ReloadOutcome> pending = coordinator.ReloadAsync(cts.Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cts.Cancel();
        ReloadOutcome outcome = await pending.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(outcome.Succeeded);
        Assert.Equal("reload cancelled", outcome.Error);
        Assert.Equal("initial", coordinator.Current);
        Assert.Equal(0, coordinator.Generation);

        using var already = new CancellationTokenSource();
        already.Cancel();
        ReloadOutcome immediate = await coordinator.ReloadAsync(already.Token);
        Assert.False(immediate.Succeeded);
        Assert.Equal("reload cancelled", immediate.Error);
        Assert.Equal("initial", coordinator.Current);
    }

    [Fact]
    public async Task ConcurrentReloadsAreSerializedInArrivalOrder()
    {
        var releaseFirst = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstEntered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int loads = 0;
        int active = 0;
        int maxActive = 0;
        var source = new ScriptedSource();
        source.Load = async cancellationToken =>
        {
            int call = Interlocked.Increment(ref loads);
            int now = Interlocked.Increment(ref active);
            if (now > maxActive) maxActive = now;
            if (call == 1)
            {
                firstEntered.TrySetResult(true);
                await releaseFirst.Task.WaitAsync(cancellationToken);
            }
            Interlocked.Decrement(ref active);
            return "snapshot" + call;
        };
        var coordinator = new SnapshotReloadCoordinator<string>(source, "initial");
        Task<ReloadOutcome> first = coordinator.ReloadAsync();
        await firstEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task<ReloadOutcome> second = coordinator.ReloadAsync();
        await Task.Delay(100);
        Assert.False(second.IsCompleted);
        releaseFirst.SetResult(true);
        ReloadOutcome[] outcomes = await Task.WhenAll(first, second).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, maxActive);
        Assert.Equal(1, outcomes[0].Generation);
        Assert.Equal(2, outcomes[1].Generation);
        Assert.Equal("snapshot2", coordinator.Current);
        Assert.Equal(2, coordinator.Generation);
        Assert.Equal(2, loads);
    }
}
