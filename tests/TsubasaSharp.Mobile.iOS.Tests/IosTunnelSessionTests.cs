using System.Net;
using TsubasaSharp.L3;
using TsubasaSharp.Mobile.Core.L3;
using TsubasaSharp.Mobile.iOS.Core;
using Xunit;

namespace TsubasaSharp.Mobile.iOS.Tests;

public sealed class IosTunnelSessionTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    private static L3LeaseSnapshot Lease(ushort mtu = 1400) =>
        new(1, L3LeaseState.Reserved, L3AddressFamilies.All, mtu, 60,
            IPAddress.Parse("192.0.2.10"), IPAddress.Parse("2001:db8::10"), TimeSpan.Zero, TimeSpan.FromSeconds(10));

    [Fact]
    public async Task StartAsync_Unconfigured_FailsClosedWithoutSettingsOrFakeSuccess()
    {
        var platform = new FakePlatform();
        var session = new IosTunnelSession(platform);

        InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(() => session.StartAsync(() => null).AsTask());

        Assert.Equal(IosTunnelSession.NotConfiguredMessage, error.Message);
        Assert.Equal(0, platform.ApplyCalls);
        Assert.Equal(0, platform.CreateCalls);
        Assert.DoesNotContain(platform.Published, status => status.Phase == IosTunnelPhase.Running);
        Assert.Equal(IosTunnelPhase.Faulted, session.Status.Phase);
        Assert.Contains("fail-closed", session.Status.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task StartAsync_Success_AppliesPlanBeforeConfirmAndReturnsPacketFlowDevice()
    {
        var platform = new FakePlatform();
        var client = new FakeClient { Lease = Lease(mtu: 1360) };
        var session = new IosTunnelSession(platform);

        await session.StartAsync(() => client).AsTask().WaitAsync(Timeout);

        Assert.Equal(IosTunnelPhase.Running, session.Status.Phase);
        Assert.True(client.ConfirmReached);
        Assert.Equal(1, platform.ApplyCalls);
        Assert.Equal(1, platform.CreateCalls);
        IosTunnelPlan applied = Assert.Single(platform.AppliedPlans);
        Assert.Equal(1360, applied.Mtu);
        Assert.Equal(IPAddress.Parse("192.0.2.10"), applied.TunnelIPv4Address);
        Assert.Equal(IPAddress.Parse("2001:db8::10"), applied.TunnelIPv6Address);
        Assert.Equal(["0.0.0.0/0"], applied.IPv4IncludedRoutes.Select(r => $"{r.DestinationAddress}/{r.PrefixLength}"));
        Assert.Equal(["::/0"], applied.IPv6IncludedRoutes.Select(r => $"{r.DestinationAddress}/{r.PrefixLength}"));
        Assert.Same(platform.LastDevice, client.Device);
        Assert.Same(applied, platform.AppliedPlans[0]);
    }

    [Fact]
    public async Task StartAsync_SettingsFailure_AbortsBeforeConfirmClearsSettingsAndFaults()
    {
        var platform = new FakePlatform
        {
            ApplyHandler = (_, _) => ValueTask.FromException(new InvalidOperationException("setTunnelNetworkSettings rejected")),
        };
        var client = new FakeClient { Lease = Lease() };
        var session = new IosTunnelSession(platform);

        InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(() => session.StartAsync(() => client).AsTask().WaitAsync(Timeout));

        Assert.Contains("setTunnelNetworkSettings rejected", error.Message, StringComparison.Ordinal);
        Assert.False(client.ConfirmReached);
        Assert.Equal(0, platform.CreateCalls);
        Assert.True(platform.ClearCalls >= 1);
        Assert.True(client.StopCalls >= 1);
        Assert.Equal(IosTunnelPhase.Faulted, session.Status.Phase);
        Assert.Contains("setTunnelNetworkSettings rejected", session.Status.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(platform.Published, status => status.Phase == IosTunnelPhase.Running);
    }

    [Fact]
    public async Task StartAsync_DeviceCreationFailure_AbortsBeforeConfirmAndFaults()
    {
        var platform = new FakePlatform { CreateThrows = true };
        var client = new FakeClient { Lease = Lease() };
        var session = new IosTunnelSession(platform);

        InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(() => session.StartAsync(() => client).AsTask().WaitAsync(Timeout));

        Assert.Contains("packet flow unavailable", error.Message, StringComparison.Ordinal);
        Assert.False(client.ConfirmReached);
        Assert.True(platform.ClearCalls >= 1);
        Assert.True(client.StopCalls >= 1);
        Assert.Equal(IosTunnelPhase.Faulted, session.Status.Phase);
    }

    [Fact]
    public async Task StartAsync_ClientFailureAfterSettings_DisposesDeviceClearsSettingsAndFaults()
    {
        var platform = new FakePlatform();
        var client = new FakeClient { Lease = Lease(), ThrowAfterEstablish = true };
        var session = new IosTunnelSession(platform);

        InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(() => session.StartAsync(() => client).AsTask().WaitAsync(Timeout));

        Assert.Equal("CONFIRM failed.", error.Message);
        Assert.False(client.ConfirmReached);
        Assert.NotNull(platform.LastDevice);
        Assert.Equal(1, platform.LastDevice!.DisposeCalls);
        Assert.True(platform.ClearCalls >= 1);
        Assert.Equal(IosTunnelPhase.Faulted, session.Status.Phase);
        Assert.Contains("CONFIRM failed.", session.Status.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task StartAsync_RejectsSecondStartWhileHandshakeIsPending()
    {
        var platform = new FakePlatform();
        var pause = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var client = new FakeClient { Lease = Lease(), PauseBeforeConfirm = pause };
        var session = new IosTunnelSession(platform);
        Task first = session.StartAsync(() => client).AsTask();
        await client.StartEntered.Task.WaitAsync(Timeout);

        await Assert.ThrowsAsync<InvalidOperationException>(() => session.StartAsync(() => new FakeClient()).AsTask());

        await session.StopAsync("Stopped by user.").AsTask().WaitAsync(Timeout);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(Timeout));
        Assert.Equal(IosTunnelPhase.Stopped, session.Status.Phase);
        Assert.Equal(1, client.StartCalls);
        Assert.False(client.ConfirmReached);
    }

    [Fact]
    public async Task StopAsync_DuringHandshake_CancelsSynchronouslyAndNeverPublishesRunning()
    {
        var platform = new FakePlatform();
        var pause = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var client = new FakeClient { Lease = Lease(), PauseBeforeConfirm = pause };
        var session = new IosTunnelSession(platform);
        Task start = session.StartAsync(() => client).AsTask();
        await client.StartEntered.Task.WaitAsync(Timeout);
        Assert.Equal(IosTunnelPhase.Starting, session.Status.Phase);
        int publishCountBeforeStop = platform.Published.Count;

        await session.StopAsync("Stopped by user.").AsTask().WaitAsync(Timeout);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => start.WaitAsync(Timeout));

        Assert.Equal(IosTunnelPhase.Stopped, session.Status.Phase);
        Assert.False(client.ConfirmReached);
        Assert.True(platform.ClearCalls >= 1);
        Assert.NotNull(platform.LastDevice);
        Assert.True(platform.LastDevice!.DisposeCalls >= 1);
        Assert.True(client.StopCalls >= 1);
        Assert.DoesNotContain(platform.Published.Skip(publishCountBeforeStop), status => status.Phase == IosTunnelPhase.Running);
    }

    [Fact]
    public async Task AbandonedStart_CompletingAfterAStopAndNewStart_DoesNotClearNewTunnelSettings()
    {
        var platform = new FakePlatform();
        var releaseFirstApply = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        platform.ApplyHandler = async (_, _) =>
        {
            // The first start is stuck in setTunnelNetworkSettings while a stop and a second start complete.
            if (platform.ApplyCalls == 1) await releaseFirstApply.Task.ConfigureAwait(false);
        };
        var firstClient = new FakeClient { Lease = Lease() };
        var secondClient = new FakeClient { Lease = Lease() };
        var session = new IosTunnelSession(platform);
        Task firstStart = session.StartAsync(() => firstClient).AsTask();
        await WaitUntilAsync(() => platform.ApplyCalls == 1, "the first start to enter settings");

        await session.StopAsync("Stopped by user.").AsTask().WaitAsync(Timeout);
        await session.StartAsync(() => secondClient).AsTask().WaitAsync(Timeout);
        Assert.Equal(IosTunnelPhase.Running, session.Status.Phase);
        int clearsAfterSecondStart = platform.ClearCalls;

        releaseFirstApply.TrySetResult();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => firstStart.WaitAsync(Timeout));

        Assert.Equal(IosTunnelPhase.Running, session.Status.Phase);
        Assert.Equal(clearsAfterSecondStart, platform.ClearCalls);
        Assert.Equal(2, platform.ApplyCalls); // first start plus the successful second start
        Assert.True(firstClient.StopCalls >= 1);
    }

    [Fact]
    public async Task StopAsync_Running_StopsClientClearsSettingsResetsReassertingAndPublishesStopped()
    {
        var platform = new FakePlatform();
        var client = new FakeClient { Lease = Lease() };
        var session = new IosTunnelSession(platform);
        await session.StartAsync(() => client).AsTask().WaitAsync(Timeout);
        int clearBeforeStop = platform.ClearCalls;

        await session.StopAsync("Stopped by user.").AsTask().WaitAsync(Timeout);

        Assert.Equal(IosTunnelPhase.Stopped, session.Status.Phase);
        Assert.Equal("Stopped by user.", session.Status.Message);
        Assert.True(client.StopCalls >= 1); // session cleanup plus defensive client cleanup are idempotent
        Assert.True(platform.ClearCalls > clearBeforeStop);
        Assert.False(platform.ReassertingValues[^1]);
        Assert.Equal(1, platform.LastDevice!.DisposeCalls);
        Assert.Equal(IosTunnelPhase.Stopped, platform.Published[^1].Phase);
        await session.StopAsync("Stopped again.").AsTask().WaitAsync(Timeout);
        Assert.Equal(IosTunnelPhase.Stopped, session.Status.Phase);
    }

    [Fact]
    public async Task ReassertAsync_Running_ReappliesSettingsAndTogglesProviderFlag()
    {
        var platform = new FakePlatform();
        var client = new FakeClient { Lease = Lease() };
        var session = new IosTunnelSession(platform);
        await session.StartAsync(() => client).AsTask().WaitAsync(Timeout);

        await session.ReassertAsync("Network path changed.").AsTask().WaitAsync(Timeout);

        Assert.Equal(IosTunnelPhase.Running, session.Status.Phase);
        Assert.Equal(2, platform.ApplyCalls);
        Assert.Same(platform.AppliedPlans[0], platform.AppliedPlans[1]);
        Assert.Contains(platform.Published, status => status.Phase == IosTunnelPhase.Reasserting);
        Assert.Contains(true, platform.ReassertingValues);
        Assert.False(platform.ReassertingValues[^1]);
        Assert.Equal(IosTunnelPhase.Running, session.Status.Phase);
        Assert.NotNull(platform.LastDevice);
        Assert.Equal(0, platform.LastDevice!.DisposeCalls);
    }

    [Fact]
    public async Task ReassertAsync_NotRunning_IsRejectedWithoutTouchingSettings()
    {
        var platform = new FakePlatform();
        var session = new IosTunnelSession(platform);

        await Assert.ThrowsAsync<InvalidOperationException>(() => session.ReassertAsync().AsTask());

        Assert.Equal(0, platform.ApplyCalls);
        Assert.Empty(platform.ReassertingValues);
        Assert.Equal(IosTunnelPhase.Stopped, session.Status.Phase);
    }

    [Fact]
    public async Task ReassertAsync_SettingsFailure_CleansUpClientSettingsAndPublishesFaulted()
    {
        var platform = new FakePlatform();
        var client = new FakeClient { Lease = Lease() };
        var session = new IosTunnelSession(platform);
        await session.StartAsync(() => client).AsTask().WaitAsync(Timeout);
        platform.ApplyHandler = (_, _) => ValueTask.FromException(new InvalidOperationException("reassert settings rejected"));
        int clearBefore = platform.ClearCalls;

        InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(() => session.ReassertAsync().AsTask().WaitAsync(Timeout));

        Assert.Contains("reassert settings rejected", error.Message, StringComparison.Ordinal);
        Assert.Equal(IosTunnelPhase.Faulted, session.Status.Phase);
        Assert.Contains("reassert settings rejected", session.Status.Message, StringComparison.Ordinal);
        Assert.True(client.StopCalls >= 1);
        Assert.True(platform.ClearCalls > clearBefore);
        Assert.False(platform.ReassertingValues[^1]);
        Assert.NotNull(platform.LastDevice);
        Assert.Equal(1, platform.LastDevice!.DisposeCalls);
    }

    [Fact]
    public async Task ReassertAsync_SupersededByStop_DoesNotOverwriteStoppedOrLeaveRunning()
    {
        var platform = new FakePlatform();
        var applyEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseApply = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var client = new FakeClient { Lease = Lease() };
        var session = new IosTunnelSession(platform);
        await session.StartAsync(() => client).AsTask().WaitAsync(Timeout);
        platform.ApplyHandler = async (_, _) =>
        {
            applyEntered.TrySetResult();
            await releaseApply.Task.ConfigureAwait(false);
        };
        Task reassert = session.ReassertAsync("Network path changed.").AsTask();
        await applyEntered.Task.WaitAsync(Timeout);

        Task stop = session.StopAsync("Stopped while reasserting.").AsTask();
        // Reassert owns the stop gate while ApplySettingsAsync is in flight, so Stop must wait
        // for that native apply and then clear the settings before reporting Stopped.
        Assert.False(stop.IsCompleted);
        releaseApply.TrySetResult();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reassert.WaitAsync(Timeout));
        await stop.WaitAsync(Timeout);
        Assert.Equal(IosTunnelPhase.Stopped, session.Status.Phase);
        Assert.False(platform.SettingsInstalled);
        Assert.False(platform.ReassertingValues[^1]);
        Assert.DoesNotContain(platform.Published, status => status.Phase == IosTunnelPhase.Running && status.Message.Contains("reasserted", StringComparison.Ordinal));
    }

    [Fact]
    public async Task StopAsync_DuringReassertBeforeApply_PreventsLateApplyAndLeavesNoSettingsInstalled()
    {
        var platform = new FakePlatform();
        var client = new FakeClient { Lease = Lease() };
        var session = new IosTunnelSession(platform);
        await session.StartAsync(() => client).AsTask().WaitAsync(Timeout);
        Assert.Equal(1, platform.ApplyCalls);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        platform.ReassertingHandler = reasserting =>
        {
            if (reasserting)
            {
                entered.TrySetResult();
                release.Task.GetAwaiter().GetResult();
            }
            return Task.CompletedTask;
        };
        Task reassert = Task.Run(() => session.ReassertAsync("Network path changed.").AsTask());
        await entered.Task.WaitAsync(Timeout);
        Assert.Equal(IosTunnelPhase.Reasserting, session.Status.Phase);

        Task stop = session.StopAsync("Stopped during reassert.").AsTask();
        release.TrySetResult();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reassert.WaitAsync(Timeout));
        await stop.WaitAsync(Timeout);

        Assert.Equal(IosTunnelPhase.Stopped, session.Status.Phase);
        Assert.False(platform.SettingsInstalled);
        Assert.Equal(1, platform.ApplyCalls); // reassert re-checked ownership and issued no late apply
        Assert.False(platform.ReassertingValues[^1]);
    }

    [Fact]
    public async Task RuntimeFault_StopsClientClearsSettingsAndPublishesFaulted()
    {
        var platform = new FakePlatform();
        var client = new FakeClient { Lease = Lease() };
        var session = new IosTunnelSession(platform);
        await session.StartAsync(() => client).AsTask().WaitAsync(Timeout);
        int clearBefore = platform.ClearCalls;

        client.PublishFault("transport closed");
        await WaitUntilAsync(() => session.Status.Phase == IosTunnelPhase.Faulted, "runtime fault cleanup");

        Assert.Contains("transport closed", session.Status.Message, StringComparison.Ordinal);
        Assert.True(platform.ClearCalls > clearBefore);
        Assert.True(client.StopCalls >= 1);
        Assert.False(platform.ReassertingValues[^1]);
        Assert.NotNull(platform.LastDevice);
        Assert.Equal(1, platform.LastDevice!.DisposeCalls);
    }

    [Fact]
    public async Task StaleRuntimeFaultCleanup_AfterStopAndNewStart_DoesNotClearNewTunnelSettings()
    {
        var platform = new FakePlatform();
        var scheduler = new ManualCleanupScheduler();
        var oldClient = new FakeClient { Lease = Lease() };
        var newClient = new FakeClient { Lease = Lease() };
        var session = new IosTunnelSession(platform, scheduler.Schedule);
        await session.StartAsync(() => oldClient).AsTask().WaitAsync(Timeout);

        oldClient.PublishFault("old tunnel fault");
        Assert.Equal(IosTunnelPhase.Stopping, session.Status.Phase);
        Assert.True(scheduler.HasPending);

        Task stop = session.StopAsync("Stopped before stale cleanup runs.").AsTask();
        await WaitUntilAsync(() => session.Status.Phase == IosTunnelPhase.Stopped, "stop to publish Stopped");
        // Stop awaits the tracked fault-cleanup task before reporting completion; it is held here.
        Assert.False(stop.IsCompleted);

        await session.StartAsync(() => newClient).AsTask().WaitAsync(Timeout);
        Assert.Equal(IosTunnelPhase.Running, session.Status.Phase);
        Assert.True(platform.SettingsInstalled);
        int clearsAfterNewStart = platform.ClearCalls;
        int appliesAfterNewStart = platform.ApplyCalls;

        await scheduler.RunNextAsync().WaitAsync(Timeout);
        await stop.WaitAsync(Timeout);

        Assert.Equal(IosTunnelPhase.Running, session.Status.Phase);
        Assert.True(platform.SettingsInstalled);
        Assert.Equal(clearsAfterNewStart, platform.ClearCalls);
        Assert.Equal(appliesAfterNewStart, platform.ApplyCalls);
        Assert.Equal(0, newClient.StopCalls);
    }

    [Fact]
    public async Task StartAsync_ClientFaultedBeforeStartReturn_IsNeverPublishedRunningAndCleansUp()
    {
        var platform = new FakePlatform();
        var client = new FakeClient { Lease = Lease(), FaultBeforeReturn = true };
        var session = new IosTunnelSession(platform);

        InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(() => session.StartAsync(() => client).AsTask().WaitAsync(Timeout));

        Assert.Contains("faulted during start", error.Message, StringComparison.Ordinal);
        Assert.Equal(IosTunnelPhase.Faulted, session.Status.Phase);
        Assert.Contains("fault before start returned", session.Status.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(platform.Published, status => status.Phase == IosTunnelPhase.Running);
        Assert.True(client.StopCalls >= 1);
        Assert.True(platform.ClearCalls >= 1);
        Assert.False(platform.SettingsInstalled);
    }

    [Fact]
    public async Task StartAsync_StoppedWhileClientFactoryIsPending_DisposesOrphanedClientWithoutTouchingSettings()
    {
        var platform = new FakePlatform();
        var session = new IosTunnelSession(platform);
        using var factoryEntered = new ManualResetEventSlim();
        using var releaseFactory = new ManualResetEventSlim();
        var client = new FakeClient { Lease = Lease() };
        Task start = Task.Run(() => session.StartAsync(() =>
        {
            factoryEntered.Set();
            Assert.True(releaseFactory.Wait(Timeout));
            return client;
        }).AsTask());

        Assert.True(factoryEntered.Wait(Timeout));
        await session.StopAsync("Stopped while the client factory is still running.").AsTask().WaitAsync(Timeout);
        releaseFactory.Set();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => start.WaitAsync(Timeout));

        Assert.True(client.StopCalls >= 1);
        Assert.Equal(0, platform.ApplyCalls);
        // Only the explicit Stop clears settings; the abandoned start never applies or clears again.
        Assert.Equal(1, platform.ClearCalls);
        Assert.Equal(IosTunnelPhase.Stopped, session.Status.Phase);
    }

    [Fact]
    public async Task DisposeAsync_StopsRunningSessionAndRejectsLaterStarts()
    {
        var platform = new FakePlatform();
        var client = new FakeClient { Lease = Lease() };
        var session = new IosTunnelSession(platform);
        await session.StartAsync(() => client).AsTask().WaitAsync(Timeout);

        await session.DisposeAsync().AsTask().WaitAsync(Timeout);

        Assert.Equal(IosTunnelPhase.Stopped, session.Status.Phase);
        Assert.True(platform.ClearCalls >= 1);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => session.StartAsync(() => new FakeClient()).AsTask());
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string because)
    {
        DateTime deadline = DateTime.UtcNow + Timeout;
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for " + because + ".");
            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    private sealed class ManualCleanupScheduler
    {
        private readonly Queue<(Func<Task> Work, TaskCompletionSource Completion)> _pending = new();

        public bool HasPending
        {
            get
            {
                lock (_pending) return _pending.Count != 0;
            }
        }

        public Task Schedule(Func<Task> work)
        {
            var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_pending) _pending.Enqueue((work, completion));
            return completion.Task;
        }

        public async Task RunNextAsync()
        {
            Func<Task> work;
            TaskCompletionSource completion;
            lock (_pending)
            {
                if (!_pending.TryDequeue(out var item)) throw new InvalidOperationException("No cleanup work is pending.");
                work = item.Work;
                completion = item.Completion;
            }
            try
            {
                await work().ConfigureAwait(false);
                completion.TrySetResult();
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                completion.TrySetException(exception);
                throw;
            }
        }
    }

    private sealed class FakePlatform : IIosTunnelPlatform
    {
        public Func<IosTunnelPlan, CancellationToken, ValueTask>? ApplyHandler { get; set; }
        public Func<bool, Task>? ReassertingHandler { get; set; }
        public bool CreateThrows { get; set; }
        public bool SettingsInstalled { get; private set; }
        public int ApplyCalls { get; private set; }
        public int ClearCalls { get; private set; }
        public int CreateCalls { get; private set; }
        public List<IosTunnelPlan> AppliedPlans { get; } = [];
        public List<IosTunnelStatus> Published { get; } = [];
        public List<bool> ReassertingValues { get; } = [];
        public FakeDevice? LastDevice { get; private set; }

        public async ValueTask ApplySettingsAsync(IosTunnelPlan plan, CancellationToken cancellationToken)
        {
            ApplyCalls++;
            AppliedPlans.Add(plan);
            if (ApplyHandler is not null) await ApplyHandler(plan, cancellationToken).ConfigureAwait(false);
            SettingsInstalled = true;
        }

        public ValueTask ClearSettingsAsync(CancellationToken cancellationToken)
        {
            ClearCalls++;
            SettingsInstalled = false;
            return ValueTask.CompletedTask;
        }

        public IL3TunDevice CreateTunnelDevice(IosTunnelPlan plan)
        {
            CreateCalls++;
            if (CreateThrows) throw new InvalidOperationException("packet flow unavailable");
            LastDevice = new FakeDevice(plan.Mtu);
            return LastDevice;
        }

        public void SetReasserting(bool reasserting)
        {
            lock (ReassertingValues) ReassertingValues.Add(reasserting);
            ReassertingHandler?.Invoke(reasserting).GetAwaiter().GetResult();
        }

        public void Publish(IosTunnelStatus status)
        {
            lock (Published) Published.Add(status);
        }
    }

    private sealed class FakeDevice : IL3TunDevice
    {
        public FakeDevice(int mtu) => Mtu = mtu;
        public string Name => "ne-packet-tunnel";
        public int Mtu { get; }
        public int DisposeCalls { get; private set; }
        public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.FromResult(0);
        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public ValueTask DisposeAsync()
        {
            if (DisposeCalls != 0) return ValueTask.CompletedTask;
            DisposeCalls++;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeClient : IL3TunClient
    {
        private L3TunClientStatus _status = new(L3TunClientState.Ready, "ready");
        private int _startCalls;
        private int _stopCalls;
        public L3LeaseSnapshot Lease { get; init; }
        public bool ThrowAfterEstablish { get; init; }
        public bool FaultBeforeReturn { get; init; }
        public TaskCompletionSource? PauseBeforeConfirm { get; init; }
        public TaskCompletionSource StartEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool ConfirmReached { get; private set; }
        public IL3TunDevice? Device { get; private set; }
        public int StartCalls => Volatile.Read(ref _startCalls);
        public int StopCalls => Volatile.Read(ref _stopCalls);
        public L3TunClientStatus Status => _status;
        public event Action<L3TunClientStatus>? StatusChanged;

        public async ValueTask StartAsync(Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>> establishTun, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _startCalls);
            Publish(new L3TunClientStatus(L3TunClientState.Connecting, "connecting"));
            IL3TunDevice device = await establishTun(Lease, cancellationToken).ConfigureAwait(false);
            Device = device;
            StartEntered.TrySetResult();
            if (ThrowAfterEstablish)
            {
                await device.DisposeAsync().ConfigureAwait(false);
                Device = null;
                throw new InvalidOperationException("CONFIRM failed.");
            }
            if (PauseBeforeConfirm is not null) await PauseBeforeConfirm.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            ConfirmReached = true;
            Publish(new L3TunClientStatus(L3TunClientState.Running, "running"));
            if (FaultBeforeReturn)
            {
                // Faulted arrives while the session is still Starting and before StartAsync returns.
                Publish(new L3TunClientStatus(L3TunClientState.Faulted, "fault before start returned"));
            }
        }

        public async ValueTask StopAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _stopCalls);
            IL3TunDevice? device = Device;
            Device = null;
            if (device is not null) await device.DisposeAsync().ConfigureAwait(false);
            Publish(new L3TunClientStatus(L3TunClientState.Stopped, "stopped"));
        }

        public ValueTask DisposeAsync() => StopAsync();

        public void PublishFault(string message) => Publish(new L3TunClientStatus(L3TunClientState.Faulted, message));

        private void Publish(L3TunClientStatus status)
        {
            _status = status;
            StatusChanged?.Invoke(status);
        }
    }
}
