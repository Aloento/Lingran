using TsubasaSharp.L3;
using TsubasaSharp.Mobile.Core.L3;
using Xunit;

namespace TsubasaSharp.Mobile.Core.Tests;

public sealed class VpnReconnectControllerTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    private sealed class ReconnectPlatform : IVpnServicePlatform
    {
        private readonly object _sync = new();
        private readonly List<string> _foreground = [];
        private readonly List<string> _notifications = [];
        private readonly List<(VpnControllerPhase Phase, string Message)> _statuses = [];
        private readonly List<int> _stopServiceIds = [];
        private readonly List<int> _rejectedStopServiceIds = [];
        private int _stopForeground;
        private int _stopCalls;
        private int _noIdStopCalls;

        public IL3TunClient? Client { get; set; }
        public int? LatestDeliveredStartId { get; set; }
        public TaskCompletionSource<int> StopServiceCalled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ValueTask<IL3TunDevice> EstablishTunAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<IL3TunDevice>(new FakeTunDevice { Name = "tun0", Mtu = lease.Mtu });
        }

        public void StartForeground(string text) { lock (_sync) _foreground.Add(text); }
        public void StopForeground() { lock (_sync) _stopForeground++; }
        public void Notify(string text) { lock (_sync) _notifications.Add(text); }
        public void PublishStatus(VpnControllerPhase phase, string message) { lock (_sync) _statuses.Add((phase, message)); }

        public void StopService(int? startId)
        {
            lock (_sync)
            {
                _stopCalls++;
                if (startId is not int id) { _noIdStopCalls++; return; }
                if (LatestDeliveredStartId == id)
                {
                    _stopServiceIds.Add(id);
                    StopServiceCalled.TrySetResult(id);
                }
                else
                {
                    _rejectedStopServiceIds.Add(id);
                }
            }
        }

        public string[] ForegroundCalls() { lock (_sync) return [.. _foreground]; }
        public bool ForegroundContains(string text) { lock (_sync) return _foreground.Contains(text); }
        public string LastForeground() { lock (_sync) return _foreground.Count == 0 ? string.Empty : _foreground[^1]; }
        public int ForegroundCount() { lock (_sync) return _foreground.Count; }
        public int StopForegroundCount() { lock (_sync) return _stopForeground; }
        public int StopServiceCallCount() { lock (_sync) return _stopCalls; }
        public int NoIdStopServiceCalls() { lock (_sync) return _noIdStopCalls; }
        public int[] StopServiceStartIds() { lock (_sync) return [.. _stopServiceIds]; }
        public int[] RejectedStopServiceStartIds() { lock (_sync) return [.. _rejectedStopServiceIds]; }
        public string[] Notifications() { lock (_sync) return [.. _notifications]; }
        public (VpnControllerPhase Phase, string Message)[] Statuses() { lock (_sync) return [.. _statuses]; }
        public (VpnControllerPhase Phase, string Message) LastStatus() { lock (_sync) return _statuses[^1]; }
    }

    private sealed class ReconnectClient : IL3TunClient
    {
        private L3TunClientStatus _status = new(L3TunClientState.Ready, "ready");
        private IL3TunDevice? _device;
        private int _startCalls;
        private int _stopCalls;

        public bool FailStart { get; set; }
        public string FailStartMessage { get; set; } = "retry start failed";
        public TaskCompletionSource? StartGate { get; set; }
        public TaskCompletionSource StartEntered { get; private set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int StartCalls => Volatile.Read(ref _startCalls);
        public int StopCalls => Volatile.Read(ref _stopCalls);
        public L3TunClientStatus Status => Volatile.Read(ref _status);
        public event Action<L3TunClientStatus>? StatusChanged;

        public ValueTask StartAsync(
            Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>> establishTun,
            CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _startCalls);
            StartEntered.TrySetResult();
            return RunStartAsync(establishTun, cancellationToken);
        }

        private async ValueTask RunStartAsync(
            Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>> establishTun,
            CancellationToken cancellationToken)
        {
            if (StartGate is { } gate) await gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            if (FailStart)
            {
                SetStatus(L3TunClientState.Faulted, FailStartMessage);
                throw new InvalidOperationException(FailStartMessage);
            }
            cancellationToken.ThrowIfCancellationRequested();
            IL3TunDevice device = await establishTun(
                MobileTestData.Lease(L3AddressFamilies.All, 1400, "192.0.2.37", "2001:db8::5"), cancellationToken).ConfigureAwait(false);
            _device = device;
            SetStatus(L3TunClientState.Running, "running");
        }

        public async ValueTask StopAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _stopCalls);
            IL3TunDevice? device = Interlocked.Exchange(ref _device, null);
            if (device is not null) await device.DisposeAsync().ConfigureAwait(false);
            if (_status.State == L3TunClientState.Running) SetStatus(L3TunClientState.Stopped, "stopped");
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;

        public void RaiseFault(string message) => SetStatus(L3TunClientState.Faulted, message);

        public void ResetStartEntered() => StartEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);

        private void SetStatus(L3TunClientState state, string message)
        {
            var next = new L3TunClientStatus(state, message);
            Volatile.Write(ref _status, next);
            StatusChanged?.Invoke(next);
        }
    }

    private static Task<bool> DeliverStart(ReconnectPlatform platform, VpnServiceController controller, int startId)
    {
        platform.LatestDeliveredStartId = startId;
        return controller.StartAsync(startId);
    }

    private static Task DeliverStop(ReconnectPlatform platform, VpnServiceController controller, int startId, string reason = "Stopped by user.")
    {
        platform.LatestDeliveredStartId = startId;
        return controller.StopAsync(startId, reason, stopService: true);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (Environment.TickCount64 < deadline)
        {
            if (condition()) return;
            await Task.Delay(10).ConfigureAwait(false);
        }
        Assert.True(condition());
    }

    [Fact]
    public void Reconnect_policy_defaults_backoff_and_validation_contract()
    {
        Assert.Equal(0, VpnReconnectPolicy.Disabled.MaxAttempts);
        Assert.Equal(3, VpnReconnectPolicy.AndroidDefault.MaxAttempts);
        Assert.Equal(TimeSpan.FromSeconds(1), VpnReconnectPolicy.AndroidDefault.InitialDelay);
        Assert.Equal(TimeSpan.FromSeconds(15), VpnReconnectPolicy.AndroidDefault.MaxDelay);
        Assert.Equal(
            [TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(4)],
            Enumerable.Range(1, 3).Select(VpnReconnectPolicy.AndroidDefault.DelayForAttempt).ToArray());

        var capped = new VpnReconnectPolicy { MaxAttempts = 10, InitialDelay = TimeSpan.FromSeconds(2), MaxDelay = TimeSpan.FromSeconds(5) };
        Assert.Equal(TimeSpan.FromSeconds(2), capped.DelayForAttempt(1));
        Assert.Equal(TimeSpan.FromSeconds(4), capped.DelayForAttempt(2));
        Assert.Equal(TimeSpan.FromSeconds(5), capped.DelayForAttempt(3));
        Assert.Equal(TimeSpan.FromSeconds(5), capped.DelayForAttempt(10));
        Assert.Throws<ArgumentOutOfRangeException>(() => capped.DelayForAttempt(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => capped.DelayForAttempt(11));

        Assert.Throws<ArgumentOutOfRangeException>(() => new VpnReconnectPolicy { MaxAttempts = -1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new VpnReconnectPolicy { MaxAttempts = 11 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new VpnReconnectPolicy { InitialDelay = TimeSpan.Zero }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new VpnReconnectPolicy { InitialDelay = TimeSpan.FromSeconds(10), MaxDelay = TimeSpan.FromSeconds(5) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new VpnReconnectPolicy { MaxDelay = TimeSpan.FromMinutes(11) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new VpnServiceController(new ReconnectPlatform(), new VpnReconnectPolicy { MaxAttempts = 11 }));
    }

    [Fact]
    public async Task Runtime_fault_reconnects_after_backoff_and_returns_to_running()
    {
        var client = new ReconnectClient();
        var platform = new ReconnectPlatform { Client = client };
        var delayEntered = new TaskCompletionSource<TimeSpan>(TaskCreationOptions.RunContinuationsAsynchronously);
        var delayGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var controller = new VpnServiceController(platform, new VpnReconnectPolicy { MaxAttempts = 3 },
            async (delay, cancellationToken) =>
            {
                delayEntered.TrySetResult(delay);
                await delayGate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            });

        Assert.True(await DeliverStart(platform, controller, 1).WaitAsync(Timeout));
        Assert.Equal(L3TunClientState.Running, client.Status.State);
        Assert.Equal(VpnControllerPhase.Running, platform.LastStatus().Phase);

        client.RaiseFault("transient path failure");
        TimeSpan delay = await delayEntered.Task.WaitAsync(Timeout);

        Assert.Equal(TimeSpan.FromSeconds(1), delay);
        Assert.Equal(VpnControllerPhase.Starting, platform.LastStatus().Phase);
        Assert.Contains("attempt 1/3", platform.LastStatus().Message, StringComparison.Ordinal);
        Assert.Contains("transient path failure", platform.LastStatus().Message, StringComparison.Ordinal);
        Assert.Equal([VpnServiceController.StartingNotification], platform.ForegroundCalls());
        Assert.Contains(platform.Notifications(), n => n.Contains("reconnecting (attempt 1/3)", StringComparison.Ordinal));
        Assert.Equal(0, platform.StopServiceCallCount());
        Assert.Equal(0, platform.StopForegroundCount());
        Assert.Equal(1, client.StartCalls);

        delayGate.TrySetResult();
        await WaitUntilAsync(() => platform.LastStatus().Phase == VpnControllerPhase.Running && client.StartCalls == 2, Timeout);

        Assert.Equal([
            VpnControllerPhase.Starting, VpnControllerPhase.Running, VpnControllerPhase.Starting, VpnControllerPhase.Running,
        ], platform.Statuses().Select(s => s.Phase).ToArray());
        Assert.Equal(VpnServiceController.RunningStatusMessage, platform.LastStatus().Message);
        Assert.Equal(2, platform.Notifications().Count(n => n == VpnServiceController.RunningNotification));
        Assert.Equal(0, platform.StopServiceCallCount());
        Assert.Equal(0, platform.StopForegroundCount());
        Assert.Equal(1, platform.ForegroundCount());
    }

    [Fact]
    public async Task Retry_exhaustion_stops_closed_with_error_and_latest_start_id()
    {
        var client = new ReconnectClient();
        var platform = new ReconnectPlatform { Client = client };
        var controller = new VpnServiceController(platform, new VpnReconnectPolicy { MaxAttempts = 2 },
            (_, _) => Task.CompletedTask);

        Assert.True(await DeliverStart(platform, controller, 10).WaitAsync(Timeout));
        client.FailStart = true;
        client.RaiseFault("initial fault");

        Assert.Equal(10, await platform.StopServiceCalled.Task.WaitAsync(Timeout));

        (VpnControllerPhase Phase, string Message)[] statuses = platform.Statuses();
        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Running, VpnControllerPhase.Starting, VpnControllerPhase.Starting, VpnControllerPhase.Error],
            statuses.Select(s => s.Phase).ToArray());
        Assert.Contains("attempt 1/2", statuses[2].Message, StringComparison.Ordinal);
        Assert.Contains("attempt 2/2", statuses[3].Message, StringComparison.Ordinal);
        Assert.Contains("after 2 reconnect attempt(s)", statuses[4].Message, StringComparison.Ordinal);
        Assert.Contains("retry start failed", statuses[4].Message, StringComparison.Ordinal);
        Assert.Equal(3, client.StartCalls);
        Assert.Equal([10], platform.StopServiceStartIds());
        Assert.Empty(platform.RejectedStopServiceStartIds());
        Assert.Equal(0, platform.NoIdStopServiceCalls());
        Assert.True(platform.StopForegroundCount() >= 1);
        Assert.Equal(2, platform.Notifications().Count(n => n.Contains("reconnecting (attempt", StringComparison.Ordinal)));
        Assert.Contains(platform.Notifications(), n => n.Contains("after 2 reconnect attempt(s)", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Action_stop_during_backoff_cancels_retry_and_stops_with_latest_delivered_id()
    {
        var client = new ReconnectClient();
        var platform = new ReconnectPlatform { Client = client };
        var delayEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var controller = new VpnServiceController(platform, new VpnReconnectPolicy { MaxAttempts = 3 },
            async (_, cancellationToken) =>
            {
                delayEntered.TrySetResult();
                await Task.Delay(System.Threading.Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            });

        Assert.True(await DeliverStart(platform, controller, 20).WaitAsync(Timeout));
        client.RaiseFault("transient fault");
        await delayEntered.Task.WaitAsync(Timeout);

        await DeliverStop(platform, controller, 21).WaitAsync(Timeout);

        Assert.Equal(1, client.StartCalls);
        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Running, VpnControllerPhase.Starting, VpnControllerPhase.Stopped],
            platform.Statuses().Select(s => s.Phase).ToArray());
        Assert.Equal("Stopped by user.", platform.LastStatus().Message);
        Assert.Equal([21], platform.StopServiceStartIds());
        Assert.Empty(platform.RejectedStopServiceStartIds());
        Assert.True(platform.StopForegroundCount() >= 1);
    }

    [Fact]
    public async Task Action_stop_during_retry_handshake_cancels_inflight_start_and_stops_with_latest_id()
    {
        var client = new ReconnectClient();
        var platform = new ReconnectPlatform { Client = client };
        var controller = new VpnServiceController(platform, new VpnReconnectPolicy { MaxAttempts = 3 },
            (_, _) => Task.CompletedTask);

        Assert.True(await DeliverStart(platform, controller, 30).WaitAsync(Timeout));
        client.StartGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client.ResetStartEntered();
        client.RaiseFault("transient fault");
        await client.StartEntered.Task.WaitAsync(Timeout);
        Assert.Equal(2, client.StartCalls);

        await DeliverStop(platform, controller, 31).WaitAsync(Timeout);

        Assert.Equal(2, client.StartCalls);
        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Running, VpnControllerPhase.Starting, VpnControllerPhase.Stopped],
            platform.Statuses().Select(s => s.Phase).ToArray());
        Assert.Equal("Stopped by user.", platform.LastStatus().Message);
        Assert.Equal([31], platform.StopServiceStartIds());
        Assert.Empty(platform.RejectedStopServiceStartIds());
        Assert.True(platform.StopForegroundCount() >= 1);
    }

    [Fact]
    public async Task Duplicate_start_during_reconnect_coalesces_without_starting_a_second_session()
    {
        var client = new ReconnectClient();
        var platform = new ReconnectPlatform { Client = client };
        var delayEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var delayGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var controller = new VpnServiceController(platform, new VpnReconnectPolicy { MaxAttempts = 2 },
            async (_, cancellationToken) =>
            {
                delayEntered.TrySetResult();
                await delayGate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            });

        Assert.True(await DeliverStart(platform, controller, 40).WaitAsync(Timeout));
        client.RaiseFault("transient fault");
        await delayEntered.Task.WaitAsync(Timeout);

        Task<bool> duplicate = DeliverStart(platform, controller, 41);
        Assert.True(duplicate.IsCompletedSuccessfully);
        Assert.False(await duplicate);
        Assert.Equal(41, platform.LatestDeliveredStartId);
        Assert.Equal(1, client.StartCalls);
        Assert.Equal(VpnServiceController.ReconnectingNotification, platform.LastForeground());
        Assert.Equal(2, platform.ForegroundCount()); // initial start + coalesced Start command

        delayGate.TrySetResult();
        await WaitUntilAsync(() => platform.LastStatus().Phase == VpnControllerPhase.Running && client.StartCalls == 2, Timeout);

        Assert.Equal(0, platform.StopServiceCallCount());
        Assert.Empty(platform.StopServiceStartIds());
        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Running, VpnControllerPhase.Starting, VpnControllerPhase.Running],
            platform.Statuses().Select(s => s.Phase).ToArray());
    }

    [Fact]
    public async Task Initial_start_failure_remains_fail_closed_and_does_not_reconnect()
    {
        var client = new ReconnectClient { FailStart = true };
        var platform = new ReconnectPlatform { Client = client };
        var controller = new VpnServiceController(platform, VpnReconnectPolicy.AndroidDefault,
            (_, _) => Task.CompletedTask);

        Assert.True(await DeliverStart(platform, controller, 5).WaitAsync(Timeout));

        Assert.Equal(1, client.StartCalls);
        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Error],
            platform.Statuses().Select(s => s.Phase).ToArray());
        Assert.Contains("L3 client failed to start: retry start failed", platform.LastStatus().Message, StringComparison.Ordinal);
        Assert.Equal([5], platform.StopServiceStartIds());
        Assert.True(platform.StopForegroundCount() >= 1);
        Assert.DoesNotContain(platform.Notifications(), n => n.Contains("reconnecting", StringComparison.Ordinal));
    }
}
