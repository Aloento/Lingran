using System.Net;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.Mobile.Core.L3;
using Xunit;

namespace TsubasaSharp.Mobile.Core.Tests;

public sealed class VpnServiceControllerTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    private static TaskCompletionSource NewGate() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    // Models Android delivering an ActionStart intent to OnStartCommand(startId). Android records the
    // latest delivered id before the callback runs; the controller must record it too.
    private static Task<bool> DeliverStart(FakeVpnPlatform platform, VpnServiceController controller, int startId)
    {
        platform.LatestDeliveredStartId = startId;
        return controller.StartAsync(startId);
    }

    // Models RequestStop/notification Stop delivering an ActionStop intent via StartService/PendingIntent:
    // Android assigns a new latest start id, and OnStartCommand must pass it to StopAsync.
    private static Task DeliverActionStop(
        FakeVpnPlatform platform,
        VpnServiceController controller,
        int startId,
        string reason = "Stopped by user.")
    {
        platform.LatestDeliveredStartId = startId;
        return controller.StopAsync(startId, reason, stopService: true);
    }

    private sealed class FakeVpnPlatform : IVpnServicePlatform
    {
        private readonly TaskCompletionSource<int> _stopServiceCalled = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public IL3TunClient? Client { get; set; }
        public List<string> ForegroundCalls { get; } = [];
        public int StopForegroundCalls { get; private set; }
        public List<string> Notifications { get; } = [];
        public List<int> StopServiceStartIds { get; } = [];
        public List<int> RejectedStopServiceStartIds { get; } = [];
        public int NoIdStopServiceCalls { get; private set; }
        public int? LatestDeliveredStartId { get; set; }
        public List<(VpnControllerPhase Phase, string Message)> Statuses { get; } = [];
        public List<FakeTunDevice> Devices { get; } = [];
        public Task<int> StopServiceCalled => _stopServiceCalled.Task;

        public ValueTask<IL3TunDevice> EstablishTunAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var device = new FakeTunDevice { Name = "tun0", Mtu = lease.Mtu };
            Devices.Add(device);
            return ValueTask.FromResult<IL3TunDevice>(device);
        }

        public void StartForeground(string text) => ForegroundCalls.Add(text);
        public void StopForeground() => StopForegroundCalls++;
        public void Notify(string text) => Notifications.Add(text);

        public void StopService(int? startId)
        {
            if (startId is not int id)
            {
                NoIdStopServiceCalls++;
                return;
            }
            // Android Service.stopSelf(startId) stops only if startId equals the latest delivered id;
            // otherwise the call is silently ignored (AOSP ActiveServices). Model that rejection.
            if (LatestDeliveredStartId == id)
            {
                StopServiceStartIds.Add(id);
                _stopServiceCalled.TrySetResult(id);
            }
            else
            {
                RejectedStopServiceStartIds.Add(id);
            }
        }

        public void PublishStatus(VpnControllerPhase phase, string message) => Statuses.Add((phase, message));
    }

    private sealed class ControlledTunClient : IL3TunClient
    {
        private readonly TaskCompletionSource _startEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _cancelObserved = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _stopEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private L3TunClientStatus _status = new(L3TunClientState.Ready, "The L3 QUIC tunnel client is ready.");
        private IL3TunDevice? _device;
        private int _startCalls;
        private int _stopCalls;

        public TaskCompletionSource? StartGate { get; set; }
        public TaskCompletionSource? StopGate { get; set; }
        public bool IgnoreCancellation { get; set; }
        public int StartCalls => Volatile.Read(ref _startCalls);
        public int StopCalls => Volatile.Read(ref _stopCalls);
        public CancellationToken LastStartToken { get; private set; }
        public Task StartEntered => _startEntered.Task;
        public Task StopEntered => _stopEntered.Task;
        public L3TunClientStatus Status => _status;
        public event Action<L3TunClientStatus>? StatusChanged;

        public ValueTask StartAsync(
            Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>> establishTun,
            CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _startCalls);
            LastStartToken = cancellationToken;
            _startEntered.TrySetResult();
            return RunStartAsync(establishTun, cancellationToken);
        }

        private async ValueTask RunStartAsync(
            Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>> establishTun,
            CancellationToken cancellationToken)
        {
            using CancellationTokenRegistration registration = cancellationToken.Register(() => _cancelObserved.TrySetResult());
            if (StartGate is { } gate)
            {
                if (IgnoreCancellation)
                {
                    await gate.Task.ConfigureAwait(false);
                }
                else
                {
                    Task completed = await Task.WhenAny(gate.Task, _cancelObserved.Task).ConfigureAwait(false);
                    if (completed == _cancelObserved.Task) cancellationToken.ThrowIfCancellationRequested();
                    await gate.Task.ConfigureAwait(false);
                }
            }
            if (!IgnoreCancellation) cancellationToken.ThrowIfCancellationRequested();
            IL3TunDevice device = await establishTun(MobileTestData.Lease(), IgnoreCancellation ? CancellationToken.None : cancellationToken).ConfigureAwait(false);
            _device = device;
            SetStatus(L3TunClientState.Running, "L3 lease confirmed; the tunnel is active.");
        }

        public async ValueTask StopAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _stopCalls);
            _stopEntered.TrySetResult();
            if (StopGate is { } gate) await gate.Task.ConfigureAwait(false);
            IL3TunDevice? device = Interlocked.Exchange(ref _device, null);
            if (device is not null) await device.DisposeAsync().ConfigureAwait(false);
            if (_status.State == L3TunClientState.Running) SetStatus(L3TunClientState.Stopped, "Tunnel stopped.");
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;

        public void ReleaseStart() => StartGate?.TrySetResult();
        public void ReleaseStop() => StopGate?.TrySetResult();
        public void RaiseFault(string message) => SetStatus(L3TunClientState.Faulted, message);

        private void SetStatus(L3TunClientState state, string message)
        {
            _status = new L3TunClientStatus(state, message);
            StatusChanged?.Invoke(_status);
        }
    }

    [Fact]
    public async Task Start_commands_coalesce_and_runtime_fault_stops_with_latest_delivered_start_id()
    {
        var client = new ControlledTunClient { StartGate = NewGate() };
        var platform = new FakeVpnPlatform { Client = client };
        var controller = new VpnServiceController(platform);

        Task<bool> first = DeliverStart(platform, controller, 1);
        await client.StartEntered.WaitAsync(Timeout);
        Assert.False(first.IsCompleted);
        Assert.Equal(1, client.StartCalls);
        Assert.Equal([VpnServiceController.StartingNotification], platform.ForegroundCalls);

        Task<bool> second = DeliverStart(platform, controller, 2);
        Assert.True(second.IsCompletedSuccessfully);
        Assert.False(await second);
        Assert.Equal(1, client.StartCalls);
        Assert.Equal([VpnServiceController.StartingNotification, VpnServiceController.StartingNotification], platform.ForegroundCalls);
        Assert.Equal([VpnControllerPhase.Starting], platform.Statuses.Select(s => s.Phase));

        client.ReleaseStart();
        Assert.True(await first.WaitAsync(Timeout));
        Assert.Equal(L3TunClientState.Running, client.Status.State);
        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Running], platform.Statuses.Select(s => s.Phase));
        Assert.Equal([VpnServiceController.StartingNotification, VpnServiceController.StartingNotification], platform.ForegroundCalls);
        Assert.Contains(VpnServiceController.RunningNotification, platform.Notifications);

        Assert.False(await DeliverStart(platform, controller, 3));
        Assert.Equal(1, client.StartCalls);
        Assert.Equal(3, platform.LatestDeliveredStartId);
        Assert.Equal(VpnServiceController.RunningNotification, platform.ForegroundCalls[^1]);
        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Running], platform.Statuses.Select(s => s.Phase));

        client.RaiseFault("server closed the tunnel");
        Assert.Equal(3, await platform.StopServiceCalled.WaitAsync(Timeout));

        Assert.Equal(VpnControllerPhase.Error, platform.Statuses[^1].Phase);
        Assert.Contains("server closed the tunnel", platform.Statuses[^1].Message);
        Assert.Equal([3], platform.StopServiceStartIds);
        Assert.Empty(platform.RejectedStopServiceStartIds);
        Assert.True(platform.StopForegroundCalls >= 1);
        FakeTunDevice device = Assert.Single(platform.Devices);
        Assert.Equal(1, device.DisposeCount);
        Assert.Contains(platform.Notifications, n => n.Contains("server closed the tunnel", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ActionStop_during_pending_handshake_cancels_token_before_waiting_and_stops_with_action_stop_id()
    {
        var client = new ControlledTunClient { StartGate = NewGate() };
        var platform = new FakeVpnPlatform { Client = client };
        var controller = new VpnServiceController(platform);

        Task<bool> start = DeliverStart(platform, controller, 1);
        await client.StartEntered.WaitAsync(Timeout);
        Assert.False(await DeliverStart(platform, controller, 2));
        Assert.False(client.LastStartToken.IsCancellationRequested);

        Task stop = DeliverActionStop(platform, controller, 3);
        Assert.True(client.LastStartToken.IsCancellationRequested);
        Assert.Equal(1, client.StartCalls);

        await stop.WaitAsync(Timeout);
        Assert.True(await start.WaitAsync(Timeout));
        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Stopped], platform.Statuses.Select(s => s.Phase));
        Assert.Equal("Stopped by user.", platform.Statuses[^1].Message);
        Assert.Equal([3], platform.StopServiceStartIds);
        Assert.Empty(platform.RejectedStopServiceStartIds);
        Assert.Equal(0, platform.NoIdStopServiceCalls);
        Assert.Equal(1, client.StartCalls);
        Assert.Empty(platform.Devices);
        Assert.DoesNotContain(platform.Statuses, s => s.Phase is VpnControllerPhase.Running or VpnControllerPhase.Error);
        Assert.True(platform.StopForegroundCalls >= 1);
    }

    [Fact]
    public async Task ActionStop_during_pending_handshake_wins_over_late_success_without_running_or_error()
    {
        var client = new ControlledTunClient { StartGate = NewGate(), IgnoreCancellation = true };
        var platform = new FakeVpnPlatform { Client = client };
        var controller = new VpnServiceController(platform);

        Task<bool> start = DeliverStart(platform, controller, 1);
        await client.StartEntered.WaitAsync(Timeout);
        Task stop = DeliverActionStop(platform, controller, 2);
        Assert.True(client.LastStartToken.IsCancellationRequested);
        Assert.False(start.IsCompleted);

        client.ReleaseStart();
        await stop.WaitAsync(Timeout);
        Assert.True(await start.WaitAsync(Timeout));

        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Stopped], platform.Statuses.Select(s => s.Phase));
        Assert.Equal([2], platform.StopServiceStartIds);
        Assert.Empty(platform.RejectedStopServiceStartIds);
        FakeTunDevice device = Assert.Single(platform.Devices);
        Assert.Equal(1, device.DisposeCount);
        Assert.True(client.StopCalls >= 1);
        Assert.True(platform.StopForegroundCalls >= 1);
    }

    [Fact]
    public async Task Duplicate_start_while_action_stop_is_stopping_uses_latest_delivered_start_id()
    {
        var client = new ControlledTunClient();
        var platform = new FakeVpnPlatform { Client = client };
        var controller = new VpnServiceController(platform);
        Assert.True(await DeliverStart(platform, controller, 1).WaitAsync(Timeout));
        Assert.Equal(L3TunClientState.Running, client.Status.State);

        client.StopGate = NewGate();
        Task stop = DeliverActionStop(platform, controller, 2);
        await client.StopEntered.WaitAsync(Timeout);

        Assert.False(await DeliverStart(platform, controller, 9));
        Assert.Equal(9, platform.LatestDeliveredStartId);
        Assert.Equal(1, client.StartCalls);
        Assert.Equal(VpnServiceController.RunningNotification, platform.ForegroundCalls[^1]);
        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Running], platform.Statuses.Select(s => s.Phase));
        Assert.Equal(0, platform.StopForegroundCalls);

        client.ReleaseStop();
        await stop.WaitAsync(Timeout);
        Assert.Equal([9], platform.StopServiceStartIds);
        Assert.Empty(platform.RejectedStopServiceStartIds);
        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Running, VpnControllerPhase.Stopped], platform.Statuses.Select(s => s.Phase));
        Assert.True(platform.StopForegroundCalls >= 1);
        Assert.Equal(1, Assert.Single(platform.Devices).DisposeCount);
    }

    [Fact]
    public async Task Fresh_action_stop_without_prior_start_records_delivered_id_and_stops_service()
    {
        var platform = new FakeVpnPlatform { Client = null };
        var controller = new VpnServiceController(platform);

        await DeliverActionStop(platform, controller, 42).WaitAsync(Timeout);

        Assert.Equal([42], platform.StopServiceStartIds);
        Assert.Empty(platform.RejectedStopServiceStartIds);
        Assert.Equal(0, platform.NoIdStopServiceCalls);
        Assert.True(platform.StopForegroundCalls >= 1);
        Assert.Empty(platform.Statuses);
        Assert.Empty(platform.Devices);
    }

    [Fact]
    public async Task Lifecycle_callbacks_without_delivered_start_id_fallback_to_no_id_stop_self()
    {
        var platform = new FakeVpnPlatform { Client = null };
        var controller = new VpnServiceController(platform);

        await controller.StopAsync("VPN permission was revoked.", stopService: true).WaitAsync(Timeout);

        Assert.Equal(1, platform.NoIdStopServiceCalls);
        Assert.Empty(platform.StopServiceStartIds);
        Assert.Empty(platform.RejectedStopServiceStartIds);
        Assert.True(platform.StopForegroundCalls >= 1);

        var platform2 = new FakeVpnPlatform { Client = null };
        var controller2 = new VpnServiceController(platform2);
        await controller2.StopAsync("Service destroyed.", stopService: false).WaitAsync(Timeout);
        Assert.Equal(0, platform2.NoIdStopServiceCalls);
        Assert.Empty(platform2.StopServiceStartIds);
        Assert.Empty(platform2.RejectedStopServiceStartIds);
        Assert.True(platform2.StopForegroundCalls >= 1);
    }

    [Fact]
    public async Task Unconfigured_client_fails_closed_and_stops_with_delivered_start_id()
    {
        var platform = new FakeVpnPlatform { Client = null };
        var controller = new VpnServiceController(platform);

        Assert.True(await DeliverStart(platform, controller, 4).WaitAsync(Timeout));

        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Error], platform.Statuses.Select(s => s.Phase));
        Assert.Equal(VpnServiceController.NotConfiguredMessage, platform.Statuses[^1].Message);
        Assert.Equal([4], platform.StopServiceStartIds);
        Assert.Empty(platform.RejectedStopServiceStartIds);
        Assert.True(platform.StopForegroundCalls >= 1);
        Assert.Empty(platform.Devices);
        Assert.Equal([VpnServiceController.StartingNotification], platform.ForegroundCalls);
    }

    [Fact]
    public async Task Revoke_and_destroy_cancel_pending_starts_and_honor_stop_service_flag()
    {
        var client = new ControlledTunClient { StartGate = NewGate() };
        var platform = new FakeVpnPlatform { Client = client };
        var controller = new VpnServiceController(platform);
        Task<bool> start = DeliverStart(platform, controller, 7);
        await client.StartEntered.WaitAsync(Timeout);
        Task revoke = controller.StopAsync("VPN permission was revoked.", stopService: true);
        Assert.True(client.LastStartToken.IsCancellationRequested);
        await revoke.WaitAsync(Timeout);
        Assert.True(await start.WaitAsync(Timeout));
        Assert.Equal([7], platform.StopServiceStartIds);
        Assert.Empty(platform.RejectedStopServiceStartIds);
        Assert.Equal(0, platform.NoIdStopServiceCalls);
        Assert.Equal(VpnControllerPhase.Stopped, platform.Statuses[^1].Phase);
        Assert.Equal("VPN permission was revoked.", platform.Statuses[^1].Message);

        var client2 = new ControlledTunClient { StartGate = NewGate() };
        var platform2 = new FakeVpnPlatform { Client = client2 };
        var controller2 = new VpnServiceController(platform2);
        Task<bool> start2 = DeliverStart(platform2, controller2, 8);
        await client2.StartEntered.WaitAsync(Timeout);
        Task destroy = controller2.StopAsync("Service destroyed.", stopService: false);
        Assert.True(client2.LastStartToken.IsCancellationRequested);
        await destroy.WaitAsync(Timeout);
        Assert.True(await start2.WaitAsync(Timeout));
        Assert.Empty(platform2.StopServiceStartIds);
        Assert.Empty(platform2.RejectedStopServiceStartIds);
        Assert.Equal(0, platform2.NoIdStopServiceCalls);
        Assert.Equal(VpnControllerPhase.Stopped, platform2.Statuses[^1].Phase);
        Assert.Equal("Service destroyed.", platform2.Statuses[^1].Message);
        Assert.True(platform2.StopForegroundCalls >= 1);
    }

    [Fact]
    public async Task Action_stop_while_running_closes_client_and_stops_with_action_stop_id()
    {
        var client = new ControlledTunClient();
        var platform = new FakeVpnPlatform { Client = client };
        var controller = new VpnServiceController(platform);
        Assert.True(await DeliverStart(platform, controller, 5).WaitAsync(Timeout));
        Assert.False(await DeliverStart(platform, controller, 6));

        await DeliverActionStop(platform, controller, 7).WaitAsync(Timeout);

        Assert.Equal([7], platform.StopServiceStartIds);
        Assert.Empty(platform.RejectedStopServiceStartIds);
        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Running, VpnControllerPhase.Stopped], platform.Statuses.Select(s => s.Phase));
        Assert.Equal("Stopped by user.", platform.Statuses[^1].Message);
        Assert.Equal(1, client.StopCalls);
        Assert.Equal(1, Assert.Single(platform.Devices).DisposeCount);
        Assert.Equal(1, platform.StopForegroundCalls);
    }

    [Fact]
    public async Task Start_after_action_stop_creates_a_new_session_with_new_start_id()
    {
        var client = new ControlledTunClient { StartGate = NewGate() };
        var platform = new FakeVpnPlatform { Client = client };
        var controller = new VpnServiceController(platform);
        Task<bool> first = DeliverStart(platform, controller, 1);
        await client.StartEntered.WaitAsync(Timeout);
        client.ReleaseStart();
        Assert.True(await first.WaitAsync(Timeout));
        await DeliverActionStop(platform, controller, 2).WaitAsync(Timeout);
        Assert.Equal([2], platform.StopServiceStartIds);
        Assert.Empty(platform.RejectedStopServiceStartIds);

        Assert.True(await DeliverStart(platform, controller, 3).WaitAsync(Timeout));

        Assert.Equal(3, platform.LatestDeliveredStartId);
        Assert.Equal(2, client.StartCalls);
        Assert.Equal(L3TunClientState.Running, client.Status.State);
        Assert.Equal(VpnControllerPhase.Running, platform.Statuses[^1].Phase);
        Assert.Equal(2, platform.Devices.Count);
        Assert.Equal(1, platform.Devices[0].DisposeCount);
        Assert.Equal(0, platform.Devices[1].DisposeCount);
        Assert.Equal([2], platform.StopServiceStartIds);
    }

    [Fact]
    public async Task Runtime_fault_from_real_adapter_cleans_up_without_gate_deadlock_and_stops_latest_id()
    {
        FakeSession? session = null;
        var options = new L3QuicClientOptions
        {
            RemoteEndPoint = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 4433),
            ServerName = "l3.test",
            BearerToken = new string('A', 43),
            OfferedFamilies = L3AddressFamilies.IPv4,
            TrustRoots = [],
        };
        var client = new L3QuicTunClient(() => options, (resolved, tun, beforeConfirm) =>
        {
            session = new FakeSession(resolved, tun, beforeConfirm);
            return session;
        });
        var platform = new FakeVpnPlatform { Client = client };
        var controller = new VpnServiceController(platform);
        Assert.True(await DeliverStart(platform, controller, 11).WaitAsync(Timeout));
        Assert.False(await DeliverStart(platform, controller, 12));
        Assert.Equal(L3TunClientState.Running, client.Status.State);
        FakeTunDevice device = Assert.Single(platform.Devices);

        session!.Terminate(new L3QuicTermination(L3CloseCodes.ClientShutdown, L3QuicFailureKind.ConnectionClosed, null, "fake tunnel closed"));

        Assert.Equal(12, await platform.StopServiceCalled.WaitAsync(Timeout));
        Assert.Equal(VpnControllerPhase.Error, platform.Statuses[^1].Phase);
        Assert.Contains("fake tunnel closed", platform.Statuses[^1].Message);
        Assert.Equal([12], platform.StopServiceStartIds);
        Assert.Empty(platform.RejectedStopServiceStartIds);
        Assert.Equal(1, device.DisposeCount);
        Assert.True(platform.StopForegroundCalls >= 1);
    }

    [Fact]
    public async Task Action_stop_cancels_pending_handshake_through_real_adapter_and_cleans_up_with_delivered_id()
    {
        FakeSession? session = null;
        var options = new L3QuicClientOptions
        {
            RemoteEndPoint = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 4433),
            ServerName = "l3.test",
            BearerToken = new string('A', 43),
            OfferedFamilies = L3AddressFamilies.IPv4,
            TrustRoots = [],
        };
        var client = new L3QuicTunClient(() => options, (resolved, tun, beforeConfirm) =>
        {
            session = new FakeSession(resolved, tun, beforeConfirm) { BlockStart = true };
            return session;
        });
        var platform = new FakeVpnPlatform { Client = client };
        var controller = new VpnServiceController(platform);
        Task<bool> start = DeliverStart(platform, controller, 21);
        Assert.NotNull(session);

        Task stop = DeliverActionStop(platform, controller, 22);
        await stop.WaitAsync(Timeout);
        Assert.True(await start.WaitAsync(Timeout));

        Assert.Equal([VpnControllerPhase.Starting, VpnControllerPhase.Stopped], platform.Statuses.Select(s => s.Phase));
        Assert.Equal("Stopped by user.", platform.Statuses[^1].Message);
        Assert.Equal([22], platform.StopServiceStartIds);
        Assert.Empty(platform.RejectedStopServiceStartIds);
        Assert.Equal(1, session.DisposeCalls);
        Assert.Equal(L3TunClientState.Stopped, client.Status.State);
        Assert.Empty(platform.Devices);
        Assert.True(platform.StopForegroundCalls >= 1);
    }
}