using System.Net;
using System.Net.Sockets;
using Lingran.Entry;
using Lingran.L3;
using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Tun;
using Xunit;
using Xunit.Sdk;

namespace Lingran.Mobile.Core.Tests;

public sealed class ClientHostTunClientTests
{
    private static readonly IPAddress ClientV4 = IPAddress.Parse("192.0.2.10");
    private static readonly IPAddress RemoteV4 = IPAddress.Parse("203.0.113.10");
    private static readonly IPAddress ClientV6 = IPAddress.Parse("2001:db8::10");
    private static readonly IPAddress RemoteV6 = IPAddress.Parse("2001:db8:1::10");

    private static async Task WaitUntilAsync(Func<bool> predicate, string because, int timeoutMs = 5000)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!predicate())
        {
            if (DateTime.UtcNow > deadline) throw new XunitException("Timed out waiting for " + because + ".");
            await Task.Delay(10);
        }
    }

    [Fact]
    public async Task Running_client_roundtrips_ipv4_and_ipv6_udp_and_stop_releases_flow_and_device()
    {
        var device = new TestTunDevice(1400);
        var flows = new List<TestUdpFlow>();
        var dispatcher = new TestDispatcher
        {
            UdpFactory = (source, _, _) =>
            {
                var flow = new TestUdpFlow
                {
                    ReplyOnSend = source.AddressFamily == AddressFamily.InterNetwork ? [9, 8] : [6, 7],
                };
                lock (flows) flows.Add(flow);
                return ValueTask.FromResult<IEntryUdpFlow>(flow);
            },
        };
        var platform = new TestGlobalPlatform
        {
            EstablishHandler = (_, _) => ValueTask.FromResult<IL3TunDevice>(device),
        };
        await using var client = new ClientHostTunClient(dispatcher, MobileGlobalTunPlan.Create(1400));
        var statuses = new List<L3TunClientStatus>();
        client.StatusChanged += status => { lock (statuses) statuses.Add(status); };

        await client.StartAsync(platform);
        await WaitUntilAsync(() => client.Status.State == L3TunClientState.Running, "client Running");
        Assert.Equal(1, platform.EstablishCalls);
        Assert.Equal(1400, platform.LastPlan!.Mtu);
        Assert.Equal(32, platform.LastPlan.IPv4PrefixLength);
        Assert.Equal(128, platform.LastPlan.IPv6PrefixLength);
        Assert.Equal(2, platform.LastPlan.Routes.Count);
        lock (statuses) Assert.Contains(statuses, status => status.State == L3TunClientState.Connecting);

        await device.EnqueueAsync(TunTestPackets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1, 2, 3, 4]));
        byte[] reply4 = await device.ReadWrittenAsync();
        TunTestPackets.AssertUdpReply(reply4, ipv6: false, RemoteV4, 5353, ClientV4, 53000, [9, 8]);

        await device.EnqueueAsync(TunTestPackets.BuildIpv6Udp(ClientV6, 40000, RemoteV6, 53, [5, 6, 7]));
        byte[] reply6 = await device.ReadWrittenAsync();
        TunTestPackets.AssertUdpReply(reply6, ipv6: true, RemoteV6, 53, ClientV6, 40000, [6, 7]);

        Assert.Equal(2, dispatcher.UdpCalls.Count);
        Assert.Equal(new IPEndPoint(ClientV4, 53000), dispatcher.UdpCalls[0].Source);
        Assert.Equal(new IPEndPoint(RemoteV4, 5353), dispatcher.UdpCalls[0].Destination);
        Assert.Equal(new IPEndPoint(ClientV6, 40000), dispatcher.UdpCalls[1].Source);
        Assert.Equal(new IPEndPoint(RemoteV6, 53), dispatcher.UdpCalls[1].Destination);
        Assert.Empty(dispatcher.TcpCalls);
        Assert.Empty(dispatcher.IcmpCalls);
        await WaitUntilAsync(() => client.EngineStatus?.ActiveUdpFlows == 2, "two active UDP flows");

        await client.StopAsync();
        Assert.Equal(L3TunClientState.Stopped, client.Status.State);
        Assert.Equal(1, device.DisposeCalls);
        lock (flows) Assert.All(flows, flow => Assert.Equal(1, flow.DisposeCalls));
        Assert.Equal(0, client.EngineStatus!.ActiveUdpFlows);
        Assert.Equal(2, client.EngineStatus.PacketsWritten);
    }

    [Fact]
    public async Task Tcp_and_unavailable_udp_dispatch_fail_closed_without_direct_or_legacy_fallback()
    {
        var device = new TestTunDevice();
        var dispatcher = new TestDispatcher
        {
            UdpFactory = (_, _, _) => ValueTask.FromException<IEntryUdpFlow>(
                new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "no UDP exit is enabled")),
        };
        var platform = new TestGlobalPlatform
        {
            EstablishHandler = (_, _) => ValueTask.FromResult<IL3TunDevice>(device),
        };
        await using var client = new ClientHostTunClient(dispatcher, MobileGlobalTunPlan.Create());
        await client.StartAsync(platform);
        await WaitUntilAsync(() => client.Status.State == L3TunClientState.Running, "client Running");

        await device.EnqueueAsync(TunTestPackets.BuildIpv4Tcp(ClientV4, 53000, RemoteV4, 443));
        await WaitUntilAsync(() => client.EngineStatus?.PacketsDropped >= 1, "TCP packet dropped");
        await device.EnqueueAsync(TunTestPackets.BuildIpv4Udp(ClientV4, 53001, RemoteV4, 5353, [1]));
        await WaitUntilAsync(() => client.EngineStatus?.PacketsDropped >= 2, "unavailable UDP flow dropped");

        ClientHostTunEngineStatus status = client.EngineStatus!;
        Assert.Empty(dispatcher.TcpCalls);
        Assert.Single(dispatcher.UdpCalls);
        Assert.Equal(0, device.WriteCalls);
        Assert.True(status.DroppedByReason[ClientHostTunDropReason.TcpUnsupported] >= 1);
        Assert.True(status.DroppedByReason[ClientHostTunDropReason.Unavailable] >= 1);
        await client.StopAsync();
        Assert.Equal(1, device.DisposeCalls);
    }

    [Fact]
    public async Task Read_fault_publishes_faulted_disposes_device_and_allows_reconnect_restart()
    {
        var first = new TestTunDevice { ReadFault = new IOException("simulated tun read failure") };
        var second = new TestTunDevice();
        int establishCalls = 0;
        var platform = new TestGlobalPlatform
        {
            EstablishHandler = (_, _) => ValueTask.FromResult<IL3TunDevice>(Interlocked.Increment(ref establishCalls) == 1 ? first : second),
        };
        var dispatcher = new TestDispatcher();
        await using var client = new ClientHostTunClient(dispatcher, MobileGlobalTunPlan.Create());
        var faulted = new TaskCompletionSource<L3TunClientStatus>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.StatusChanged += status => { if (status.State == L3TunClientState.Faulted) faulted.TrySetResult(status); };

        await client.StartAsync(platform);
        L3TunClientStatus fault = await faulted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Contains("simulated tun read failure", fault.Message);
        await WaitUntilAsync(() => first.DisposeCalls == 1, "first device disposed after fault");
        Assert.Equal(ClientHostTunEngineState.Faulted, client.EngineStatus!.State);
        await client.StopAsync();

        var flow = new TestUdpFlow { ReplyOnSend = [42] };
        dispatcher.UdpFactory = (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flow);
        await client.StartAsync(platform);
        await WaitUntilAsync(() => client.Status.State == L3TunClientState.Running, "reconnected client Running");
        Assert.Equal(2, platform.EstablishCalls);
        await second.EnqueueAsync(TunTestPackets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [3]));
        byte[] reply = await second.ReadWrittenAsync();
        TunTestPackets.AssertUdpReply(reply, ipv6: false, RemoteV4, 5353, ClientV4, 53000, [42]);
        await client.StopAsync();
        Assert.Equal(1, second.DisposeCalls);
    }

    [Fact]
    public async Task Stop_cancels_an_in_flight_establish_without_running_then_allows_restart()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var platform = new TestGlobalPlatform
        {
            EstablishHandler = async (_, cancellationToken) =>
            {
                entered.TrySetResult();
                await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
                throw new InvalidOperationException("unreachable");
            },
        };
        var dispatcher = new TestDispatcher();
        await using var client = new ClientHostTunClient(dispatcher, MobileGlobalTunPlan.Create());
        var statuses = new List<L3TunClientStatus>();
        client.StatusChanged += status => { lock (statuses) statuses.Add(status); };

        Task start = client.StartAsync(platform).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task stop = client.StopAsync().AsTask();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => start);
        await stop.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(L3TunClientState.Stopped, client.Status.State);
        lock (statuses)
        {
            Assert.DoesNotContain(statuses, status => status.State == L3TunClientState.Running);
        }

        var device = new TestTunDevice();
        platform.EstablishHandler = (_, _) => ValueTask.FromResult<IL3TunDevice>(device);
        await client.StartAsync(platform);
        await WaitUntilAsync(() => client.Status.State == L3TunClientState.Running, "restarted client Running");
        await client.StopAsync();
        Assert.Equal(1, device.DisposeCalls);
    }

    [Fact]
    public async Task Establish_failure_is_faulted_and_cleans_up_for_a_later_start()
    {
        var platform = new TestGlobalPlatform
        {
            EstablishHandler = (_, _) => ValueTask.FromException<IL3TunDevice>(new InvalidOperationException("consent missing")),
        };
        await using var client = new ClientHostTunClient(new TestDispatcher(), MobileGlobalTunPlan.Create());
        InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(() => client.StartAsync(platform).AsTask());
        Assert.Contains("consent missing", error.Message);
        Assert.Equal(L3TunClientState.Faulted, client.Status.State);
        Assert.Contains("start failed", client.Status.Message);

        var device = new TestTunDevice();
        platform.EstablishHandler = (_, _) => ValueTask.FromResult<IL3TunDevice>(device);
        await client.StartAsync(platform);
        await WaitUntilAsync(() => client.Status.State == L3TunClientState.Running, "start after failed establish");
        await client.StopAsync();
        Assert.Equal(1, device.DisposeCalls);
    }

    [Fact]
    public async Task Dispose_releases_resources_and_rejects_later_starts_and_legacy_lease_start_is_rejected()
    {
        var device = new TestTunDevice();
        var platform = new TestGlobalPlatform
        {
            EstablishHandler = (_, _) => ValueTask.FromResult<IL3TunDevice>(device),
        };
        var client = new ClientHostTunClient(new TestDispatcher(), MobileGlobalTunPlan.Create());
        await client.StartAsync(platform);
        await WaitUntilAsync(() => client.Status.State == L3TunClientState.Running, "client Running");
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.StartAsync(platform).AsTask());
        await Assert.ThrowsAsync<NotSupportedException>(() => client.StartAsync((_, _) => ValueTask.FromException<IL3TunDevice>(new InvalidOperationException("unused"))).AsTask());

        await client.DisposeAsync();
        Assert.Equal(L3TunClientState.Stopped, client.Status.State);
        Assert.Contains("disposed", client.Status.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, device.DisposeCalls);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.StartAsync(platform).AsTask());
        Assert.Equal(1, platform.EstablishCalls);
    }

    [Fact]
    public async Task Controller_uses_global_platform_with_clienthost_status_and_notice()
    {
        var device = new TestTunDevice();
        var platform = new TestGlobalVpnPlatform
        {
            StartupNotice = "Test data-plane notice.",
            GlobalHandler = (_, _) => ValueTask.FromResult<IL3TunDevice>(device),
        };
        await using var client = new ClientHostTunClient(new TestDispatcher(), MobileGlobalTunPlan.Create());
        platform.Client = client;
        var controller = new VpnServiceController(platform);

        Assert.True(await controller.StartAsync(1));
        await WaitUntilAsync(() => platform.LastPhase == VpnControllerPhase.Running, "controller Running");
        Assert.Equal(1, platform.GlobalEstablishCalls);
        Assert.Equal(0, platform.LegacyEstablishCalls);
        Assert.Contains(ClientHostTunClient.RunningMessage, platform.LastMessage);
        Assert.Contains("Test data-plane notice.", platform.LastMessage);
        await WaitUntilAsync(() => device.ReadCalls > 0, "engine reading global TUN");

        await controller.StopAsync("test stop", stopService: false);
        await WaitUntilAsync(() => platform.LastPhase == VpnControllerPhase.Stopped, "controller Stopped");
        Assert.Equal(1, device.DisposeCalls);
    }

    [Fact]
    public async Task Controller_reconnects_global_client_after_runtime_fault_with_bounded_policy()
    {
        var faultGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = new TestTunDevice { ReadFault = new IOException("simulated reconnect fault"), ReadFaultGate = faultGate.Task };
        var second = new TestTunDevice();
        int calls = 0;
        var platform = new TestGlobalVpnPlatform
        {
            GlobalHandler = (_, _) => ValueTask.FromResult<IL3TunDevice>(Interlocked.Increment(ref calls) == 1 ? first : second),
        };
        await using var client = new ClientHostTunClient(new TestDispatcher(), MobileGlobalTunPlan.Create());
        platform.Client = client;
        var policy = new VpnReconnectPolicy
        {
            MaxAttempts = 1,
            InitialDelay = TimeSpan.FromMilliseconds(1),
            MaxDelay = TimeSpan.FromMilliseconds(1),
        };
        var controller = new VpnServiceController(platform, policy, (_, _) => Task.CompletedTask);

        Assert.True(await controller.StartAsync(1));
        await WaitUntilAsync(() => platform.LastPhase == VpnControllerPhase.Running, "initial controller Running");
        faultGate.TrySetResult();
        await WaitUntilAsync(() => platform.GlobalEstablishCalls >= 2 && platform.LastPhase == VpnControllerPhase.Running, "bounded reconnect Running");
        Assert.Equal(2, platform.GlobalEstablishCalls);
        Assert.Equal(0, platform.LegacyEstablishCalls);
        Assert.Contains(platform.Messages, message => message.Contains("Reconnecting the ClientHost TUN", StringComparison.Ordinal));
        await WaitUntilAsync(() => first.DisposeCalls == 1, "faulted device disposed");

        await controller.StopAsync("test stop", stopService: false);
        await WaitUntilAsync(() => second.DisposeCalls == 1, "reconnected device disposed");
    }

    [Fact]
    public async Task Controller_global_client_without_global_platform_fails_closed_without_legacy_tun()
    {
        var platform = new TestLegacyVpnPlatform();
        await using var client = new ClientHostTunClient(new TestDispatcher(), MobileGlobalTunPlan.Create());
        platform.Client = client;
        var controller = new VpnServiceController(platform);

        Assert.True(await controller.StartAsync(1));
        await WaitUntilAsync(() => platform.LastPhase == VpnControllerPhase.Error, "fail-closed Error");
        Assert.Contains("global TUN", platform.LastMessage);
        Assert.Equal(0, platform.LegacyEstablishCalls);
        Assert.Equal(0, platform.Device.DisposeCalls);
        Assert.Equal(L3TunClientState.Ready, client.Status.State);
    }

    [Fact]
    public async Task Controller_surfaces_fallback_notice_for_legacy_client()
    {
        var platform = new TestLegacyVpnPlatform { StartupNotice = MobileDataPlaneResolver.ClientHostFallbackNotice };
        var client = new StubLegacyClient();
        platform.Client = client;
        var controller = new VpnServiceController(platform);

        Assert.True(await controller.StartAsync(1));
        await WaitUntilAsync(() => platform.LastPhase == VpnControllerPhase.Running, "legacy controller Running");
        Assert.Equal(1, platform.LegacyEstablishCalls);
        Assert.Equal(0, platform.GlobalEstablishCalls);
        Assert.Contains(VpnServiceController.RunningStatusMessage, platform.LastMessage);
        Assert.Contains("falling back to the configured L3 path", platform.LastMessage);
        await controller.StopAsync("test stop", stopService: false);
        await WaitUntilAsync(() => platform.LastPhase == VpnControllerPhase.Stopped, "legacy controller Stopped");
        Assert.Equal(1, platform.Device.DisposeCalls);
    }

    private sealed class TestGlobalVpnPlatform : IVpnServicePlatform, IClientHostTunPlatform
    {
        private readonly object _sync = new();
        private readonly List<VpnControllerPhase> _phases = [];
        private readonly List<string> _messages = [];
        private int _globalCalls, _legacyCalls;
        public IL3TunClient? Client { get; set; }
        public string? StartupNotice { get; set; }
        public Func<MobileGlobalTunPlan, CancellationToken, ValueTask<IL3TunDevice>>? GlobalHandler { get; set; }
        public int GlobalEstablishCalls => Volatile.Read(ref _globalCalls);
        public int LegacyEstablishCalls => Volatile.Read(ref _legacyCalls);
        public VpnControllerPhase? LastPhase { get { lock (_sync) return _phases.Count == 0 ? null : _phases[^1]; } }
        public string LastMessage { get { lock (_sync) return _messages.Count == 0 ? string.Empty : _messages[^1]; } }
        public IReadOnlyList<string> Messages { get { lock (_sync) return _messages.ToArray(); } }

        public ValueTask<IL3TunDevice> EstablishTunAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _legacyCalls);
            return ValueTask.FromException<IL3TunDevice>(new InvalidOperationException("legacy TUN establish must not be used."));
        }

        public ValueTask<IL3TunDevice> EstablishGlobalTunAsync(MobileGlobalTunPlan plan, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _globalCalls);
            return GlobalHandler is null
                ? ValueTask.FromException<IL3TunDevice>(new InvalidOperationException("No test global TUN handler is configured."))
                : GlobalHandler(plan, cancellationToken);
        }

        public void StartForeground(string text) { }
        public void StopForeground() { }
        public void Notify(string text) { }
        public void StopService(int? startId) { }

        public void PublishStatus(VpnControllerPhase phase, string message)
        {
            lock (_sync)
            {
                _phases.Add(phase);
                _messages.Add(message);
            }
        }
    }

    private sealed class TestLegacyVpnPlatform : IVpnServicePlatform
    {
        private readonly object _sync = new();
        private readonly List<VpnControllerPhase> _phases = [];
        private readonly List<string> _messages = [];
        private int _legacyCalls, _globalCalls;
        public IL3TunClient? Client { get; set; }
        public string? StartupNotice { get; set; }
        public TestTunDevice Device { get; } = new();
        public int LegacyEstablishCalls => Volatile.Read(ref _legacyCalls);
        public int GlobalEstablishCalls => Volatile.Read(ref _globalCalls);
        public VpnControllerPhase? LastPhase { get { lock (_sync) return _phases.Count == 0 ? null : _phases[^1]; } }
        public string LastMessage { get { lock (_sync) return _messages.Count == 0 ? string.Empty : _messages[^1]; } }

        public ValueTask<IL3TunDevice> EstablishTunAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _legacyCalls);
            return ValueTask.FromResult<IL3TunDevice>(Device);
        }

        public ValueTask<IL3TunDevice> EstablishGlobalTunAsync(MobileGlobalTunPlan plan, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _globalCalls);
            return ValueTask.FromException<IL3TunDevice>(new InvalidOperationException("global platform is intentionally not implemented."));
        }

        public void StartForeground(string text) { }
        public void StopForeground() { }
        public void Notify(string text) { }
        public void StopService(int? startId) { }

        public void PublishStatus(VpnControllerPhase phase, string message)
        {
            lock (_sync)
            {
                _phases.Add(phase);
                _messages.Add(message);
            }
        }
    }

    private sealed class StubLegacyClient : IL3TunClient
    {
        private L3TunClientStatus _status = new(L3TunClientState.Ready, "ready");
        private IL3TunDevice? _device;
        public L3TunClientStatus Status => _status;
        public event Action<L3TunClientStatus>? StatusChanged;

        public async ValueTask StartAsync(Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>> establishTun, CancellationToken cancellationToken = default)
        {
            _device = await establishTun(MobileTestData.Lease(), cancellationToken).ConfigureAwait(false);
            Publish(new L3TunClientStatus(L3TunClientState.Running, "running"));
        }

        public async ValueTask StopAsync(CancellationToken cancellationToken = default)
        {
            IL3TunDevice? device = _device;
            _device = null;
            if (device is not null) await device.DisposeAsync().ConfigureAwait(false);
            Publish(new L3TunClientStatus(L3TunClientState.Stopped, "stopped"));
        }

        public ValueTask DisposeAsync() => StopAsync();

        private void Publish(L3TunClientStatus status)
        {
            _status = status;
            StatusChanged?.Invoke(status);
        }
    }
}
