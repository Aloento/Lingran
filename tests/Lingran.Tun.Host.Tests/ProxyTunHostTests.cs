// privacy-scan: allow-file ip.cgnat reason="Documentation-range CGNAT fixture proving bypassLan excludes 100.64.0.0/10 from capture; no network probing or real hosts."
using System.Net;
using System.Text;
using System.Threading.Channels;
using Lingran.Client.Net;
using Lingran.Entry;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Platform;
using Lingran.SplitTun.Protection;
using Lingran.SplitTun.Routing;
using ClientIpAddress = Lingran.Client.Net.IpAddress;

namespace Lingran.Tun.Host.Tests;

/// <summary>
/// Exercises the generic proxy TUN host with injected platform backend, in-memory device and scripted flows.
/// The real TunPipeline, UDP NAT, VpnHoodTcpTerminator and proxy adapters run end to end; no OS TUN device or
/// real network is touched.
/// </summary>
public sealed class ProxyTunHostTests
{
    [Fact]
    public async Task Start_applies_dual_stack_plan_and_stop_rolls_back_while_device_is_open()
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var store = new InMemoryPlatformJournalStore();
        var harness = new ProxyFlowHarness();
        bool sawRollback = false;
        bool deviceDisposedDuringRollback = false;
        backend.BeforeWrite = (_, value) =>
        {
            if (value is not null) return;
            sawRollback = true;
            deviceDisposedDuringRollback = device.Disposed;
        };
        await using var host = new ProxyTunHost(Options(backend, device, harness, store));

        await host.StartAsync();

        Assert.Equal(ProxyTunHostState.Running, host.Status.State);
        Assert.Equal("ts-proxy-test", host.Status.InterfaceName);
        Assert.Equal(1400, host.Status.Mtu);
        string transactionId = Assert.IsType<string>(host.Status.TransactionId);
        Assert.NotNull(host.Status.Pipeline);
        Assert.NotNull(host.Status.Tcp);
        Assert.NotNull(host.Status.TcpAdapter);
        Assert.NotNull(host.Status.Udp);
        Assert.NotNull(host.Status.Icmp);
        Assert.NotNull(host.Status.Nat);
        Assert.Null(host.Status.LastErrorCode);
        Assert.False(device.Disposed);

        PlatformTunPlan plan = Assert.Single(backend.Plans);
        Assert.Equal("ts-proxy-test", plan.Interface.Name);
        Assert.Equal(IPAddress.Parse("10.77.0.1"), plan.Interface.IPv4Address);
        Assert.Equal(IPAddress.Parse("fd00::1"), plan.Interface.IPv6Address);
        Assert.Equal(1400, plan.Interface.Mtu);
        string[] capture = plan.CaptureRoutes.Select(static route => route.Prefix.ToString()).ToArray();
        string[] bypass = plan.BypassRoutes.Select(static route => route.Prefix.ToString()).ToArray();
        Assert.Contains("203.0.113.0/24", capture);
        Assert.Contains(capture, static prefix => prefix.StartsWith("2001:db8:", StringComparison.Ordinal));
        Assert.Contains("198.51.100.10/32", bypass);
        Assert.Contains("2001:db8:1::10/128", bypass);
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("2001:db8::2")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("2001:db8:1::10")));
        Assert.Equal(capture, host.Status.CaptureRoutes.Select(static route => route.ToString()).ToArray());
        Assert.Equal(bypass, host.Status.BypassRoutes.Select(static route => route.ToString()).ToArray());
        Assert.NotEmpty(backend.State);
        PlatformTransactionJournal applied = Assert.IsType<PlatformTransactionJournal>(store.TryGet(transactionId));
        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);
        Assert.Equal("windows-tun", applied.PlatformId);

        await host.StopAsync();

        Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
        Assert.Null(host.Status.LastErrorCode);
        Assert.Null(host.Status.Pipeline);
        Assert.Null(host.Status.Tcp);
        Assert.NotNull(host.Status.TcpAdapter);
        Assert.NotNull(host.Status.Udp);
        Assert.NotNull(host.Status.Icmp);
        Assert.True(device.Disposed);
        Assert.Equal(1, device.DisposeCount);
        Assert.True(sawRollback);
        Assert.False(deviceDisposedDuringRollback);
        Assert.Empty(backend.State);
        PlatformTransactionJournal rolledBack = Assert.IsType<PlatformTransactionJournal>(store.TryGet(transactionId));
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        Assert.NotEmpty(rolledBack.Entries);

        await host.StopAsync();
        await host.DisposeAsync();
        Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
    }

    [Fact]
    public async Task Kernel_assigned_interface_name_from_device_is_used_in_plan()
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("utun7");
        var harness = new ProxyFlowHarness();
        ProxyTunHostOptions options = Options(backend, device, harness) with { InterfaceName = "utun" };
        await using var host = new ProxyTunHost(options);

        await host.StartAsync();

        PlatformTunPlan plan = Assert.Single(backend.Plans);
        Assert.Equal("utun7", plan.Interface.Name);
        Assert.Equal("utun7", host.Status.InterfaceName);
        Assert.NotNull(host.Status.TransactionId);
        await host.StopAsync();
        Assert.Empty(backend.State);
    }

    [Fact]
    public async Task Full_tunnel_capture_plans_dual_stack_coverage_with_protections()
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var harness = new ProxyFlowHarness();
        ProxyTunHostOptions options = Options(backend, device, harness, capture: CaptureConfiguration.FullTunnel) with { BypassLan = false };
        await using var host = new ProxyTunHost(options);

        await host.StartAsync();

        PlatformTunPlan plan = Assert.Single(backend.Plans);
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("8.8.8.8")));
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("2001:4860:4860::8888")));
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("10.1.2.3")));
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("fd00::99")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("198.51.100.10")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("192.168.1.20")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("192.168.1.255")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("10.77.0.1")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("fd00::1")));
        Assert.Contains(plan.CaptureRoutes, static route => route.Prefix.IsIPv4);
        Assert.Contains(plan.CaptureRoutes, static route => route.Prefix.IsIPv6);
        string[] bypass = plan.BypassRoutes.Select(static route => route.Prefix.ToString()).ToArray();
        Assert.Contains("198.51.100.10/32", bypass);
        Assert.Contains("192.168.1.20/32", bypass);
        await host.StopAsync();
        Assert.Empty(backend.State);
    }

    [Fact]
    public async Task Ipv4_only_mode_plans_no_ipv6_and_drops_ipv6_packets()
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var harness = new ProxyFlowHarness();
        ProxyTunHostOptions options = Options(backend, device, harness) with
        {
            EnableIpv6 = false,
            Capture = CaptureConfiguration.Default,
        };
        await using var host = new ProxyTunHost(options);

        await host.StartAsync();

        PlatformTunPlan plan = Assert.Single(backend.Plans);
        Assert.Null(plan.Interface.IPv6Address);
        Assert.All(plan.CaptureRoutes, static route => Assert.True(route.Prefix.IsIPv4));
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("8.8.8.8")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("10.1.2.3")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("198.51.100.10")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("2001:4860:4860::8888")));

        device.Inject(IpPacketWriter.BuildUdp(
            IpVersion.IPv6, A("fd00::1"), 53000, A("2001:4860:4860::8888"), 53, Encoding.UTF8.GetBytes("v6")));
        await WaitUntilAsync(() => host.Status.Pipeline!.Value.Ipv6Disabled >= 1, TimeSpan.FromSeconds(5));
        Assert.Equal(0, harness.TotalOpenCalls);
        Assert.Equal(0, device.WrittenPackets);
        await host.StopAsync();
        Assert.Empty(backend.State);
    }

    [Fact]
    public void Defaults_enable_dual_stack_capture_on_the_current_platform()
    {
        var options = new ProxyTunHostOptions();

        Assert.True(options.EnableIpv6);
        Assert.Equal(1400, options.Mtu);
        Assert.Equal(IPAddress.Parse("10.77.0.1"), options.IPv4Address);
        Assert.True(options.BypassLan);
    }

    [Fact]
    public async Task Full_tunnel_bypasses_lan_by_default_and_relay_stays_protected()
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var harness = new ProxyFlowHarness();
        ProxyTunHostOptions options = Options(backend, device, harness, capture: CaptureConfiguration.FullTunnel);
        await using var host = new ProxyTunHost(options);

        await host.StartAsync();

        PlatformTunPlan plan = Assert.Single(backend.Plans);
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("8.8.8.8")));
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("2001:4860:4860::8888")));
        foreach (string privateAddress in new[] { "10.1.2.3", "172.16.4.5", "192.168.1.20", "100.64.1.1", "fd00::99", "169.254.1.1", "224.0.0.1", "fe80::1", "ff02::1" })
            Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse(privateAddress)), privateAddress);
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("198.51.100.10")));
        string[] bypass = plan.BypassRoutes.Select(static route => route.Prefix.ToString()).ToArray();
        Assert.Contains("198.51.100.10/32", bypass);
        Assert.Contains("169.254.0.0/16", bypass);
        Assert.Contains("224.0.0.0/4", bypass);
        Assert.Contains("fe80::/10", bypass);
        Assert.Contains("ff00::/8", bypass);
        Assert.Contains(plan.CaptureRoutes, static route => route.Prefix.IsIPv4);
        await host.StopAsync();
        Assert.Empty(backend.State);
    }

    [Fact]
    public async Task Split_tunnel_with_only_private_routes_fails_closed_when_lan_is_bypassed()
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var harness = new ProxyFlowHarness();
        ProxyTunHostOptions options = Options(backend, device, harness,
            capture: CaptureConfiguration.Split(IpPrefix.Parse("10.0.0.0/8"), IpPrefix.Parse("192.168.0.0/16")));
        await using var host = new ProxyTunHost(options);

        ProxyTunHostException error = await Assert.ThrowsAsync<ProxyTunHostException>(() => host.StartAsync());
        Assert.Equal("tun.no_effective_capture", error.Code);
        Assert.Empty(backend.Plans);
        Assert.Empty(backend.State);
    }

    [Fact]
    public async Task Split_tunnel_can_opt_private_routes_in_explicitly()
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var harness = new ProxyFlowHarness();
        ProxyTunHostOptions options = Options(backend, device, harness,
            capture: CaptureConfiguration.Split(IpPrefix.Parse("10.0.0.0/8"), IpPrefix.Parse("203.0.113.0/24"))) with { BypassLan = false };
        await using var host = new ProxyTunHost(options);

        await host.StartAsync();

        PlatformTunPlan plan = Assert.Single(backend.Plans);
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("10.1.2.3")));
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("203.0.113.9")));
        await host.StopAsync();
        Assert.Empty(backend.State);
    }

    [Fact]
    public async Task Invalid_options_are_rejected_before_opening_device_or_touching_routes()
    {
        var cases = new (string Code, Func<ProxyTunHostOptions, ProxyTunHostOptions> Mutate)[]
        {
            ("tun.invalid_options", options => options with { InterfaceName = "bad|name" }),
            ("tun.invalid_options", options => options with { Mtu = 1279 }),
            ("tun.invalid_options", options => options with { IPv6Address = IPAddress.IPv6Loopback }),
            ("tun.invalid_options", options => options with { OpenUdpFlow = null! }),
            ("tun.invalid_options", options => options with { TcpOptions = new Lingran.TcpStack.VpnHoodTcpTerminatorOptions { MaxConcurrentConnections = 0 } }),
            ("tun.invalid_options", options => options with { WindowsOptions = new Lingran.Tun.Windows.WindowsPlatformOptions { TunInterfaceMetric = 0 } }),
            ("tun.no_capture_routes", options => options with { Capture = CaptureConfiguration.SplitEmpty }),
            ("tun.relay_required", options => options with { RelayEndpoints = [] }),
            ("tun.invalid_options", options => options with { StateDirectory = "relative/state" }),
            ("tun.invalid_options", options => options with { JournalStore = new InMemoryPlatformJournalStore(), StateDirectory = Path.Combine(Path.GetTempPath(), "lingran-proxy-state") }),
        };
        foreach ((string code, Func<ProxyTunHostOptions, ProxyTunHostOptions> mutate) in cases)
        {
            var backend = new ProxyRecordingBackend();
            var device = new ProxyFakeDevice("ts-proxy-test");
            var harness = new ProxyFlowHarness();
            ProxyTunHostOptions options = mutate(Options(backend, device, harness));
            await using var host = new ProxyTunHost(options);

            ProxyTunHostException exception = await Assert.ThrowsAsync<ProxyTunHostException>(() => host.StartAsync());

            Assert.Equal(code, exception.Code);
            Assert.Equal(ProxyTunHostState.Created, host.Status.State);
            Assert.Empty(backend.Plans);
            Assert.Empty(backend.WriteLog);
            Assert.False(device.Disposed);
            Assert.Equal(0, harness.TotalOpenCalls);
        }
    }

    [Fact]
    public async Task Apply_failure_rolls_back_journal_and_disposes_device()
    {
        var backend = new ProxyRecordingBackend { FailApplyKeyContains = "test.route.capture" };
        var device = new ProxyFakeDevice("ts-proxy-test");
        var store = new InMemoryPlatformJournalStore();
        var harness = new ProxyFlowHarness();
        await using var host = new ProxyTunHost(Options(backend, device, harness, store));

        ProxyTunHostException exception = await Assert.ThrowsAsync<ProxyTunHostException>(() => host.StartAsync());

        Assert.Equal("tun.route_apply_failed", exception.Code);
        Assert.Equal(ProxyTunHostState.Faulted, host.Status.State);
        Assert.Equal("tun.route_apply_failed", host.Status.LastErrorCode);
        Assert.True(device.Disposed);
        Assert.Equal(1, device.DisposeCount);
        Assert.Empty(backend.State);
        Assert.Empty(await store.LoadIncompleteAsync());
        Assert.NotEmpty(backend.WriteLog);
        Assert.Contains(backend.WriteLog, static line => line.StartsWith("-test:test.route.capture|", StringComparison.Ordinal));
        Assert.Equal(0, harness.TotalOpenCalls);
        await Assert.ThrowsAsync<InvalidOperationException>(() => host.StartAsync());
    }

    [Fact]
    public async Task Rollback_failure_retains_journal_and_reports_faulted_state()
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var store = new InMemoryPlatformJournalStore();
        var harness = new ProxyFlowHarness();
        await using var host = new ProxyTunHost(Options(backend, device, harness, store));
        await host.StartAsync();
        string transactionId = host.Status.TransactionId!;
        backend.FailRollbackKeyContains = "test.route.capture";

        ProxyTunHostException exception = await Assert.ThrowsAsync<ProxyTunHostException>(() => host.StopAsync());

        Assert.Equal("tun.rollback_failed", exception.Code);
        Assert.Equal(ProxyTunHostState.Faulted, host.Status.State);
        Assert.Equal("tun.rollback_failed", host.Status.LastErrorCode);
        Assert.True(device.Disposed);
        Assert.Contains("test:test.route.capture|203.0.113.0/24", backend.State.Keys);
        PlatformTransactionJournal retained = Assert.IsType<PlatformTransactionJournal>(store.TryGet(transactionId));
        Assert.Equal(PlatformTransactionStatus.RollbackFailed, retained.Status);
        Assert.Contains(await store.LoadIncompleteAsync(), journal => journal.TransactionId == transactionId && journal.Status == PlatformTransactionStatus.RollbackFailed);

        await host.DisposeAsync();
        Assert.Equal(ProxyTunHostState.Faulted, host.Status.State);
    }

    [Fact]
    public async Task Startup_recovers_applied_journal_left_by_a_previous_host()
    {
        string directory = CreateStateDirectory();
        try
        {
            var backend = new ProxyRecordingBackend();
            using FilePlatformJournalStore store = FilePlatformJournalStore.Open(directory);
            PlatformTunPlan stalePlan = BuildStalePlan();
            var staleManager = new PlatformTunTransactionManager(backend, store);
            PlatformTunTransaction prepared = await staleManager.PrepareAsync(stalePlan);
            PlatformTransactionJournal stale = await staleManager.ApplyAsync(prepared);
            Assert.Equal(PlatformTransactionStatus.Applied, stale.Status);
            Assert.NotEmpty(backend.State);
            backend.WriteLog.Clear();
            var device = new ProxyFakeDevice("ts-proxy-test");
            var harness = new ProxyFlowHarness();
            await using var host = new ProxyTunHost(Options(backend, device, harness, store));

            await host.StartAsync();

            Assert.Equal(ProxyTunHostState.Running, host.Status.State);
            Assert.NotEqual(stale.TransactionId, host.Status.TransactionId);
            PlatformTransactionJournal recovered = Assert.IsType<PlatformTransactionJournal>(await store.LoadAsync(stale.TransactionId));
            Assert.Equal(PlatformTransactionStatus.RolledBack, recovered.Status);
            int firstNewWrite = backend.WriteLog.FindIndex(static line => line.StartsWith("+", StringComparison.Ordinal));
            int lastRollbackWrite = backend.WriteLog.FindLastIndex(static line => line.StartsWith("-", StringComparison.Ordinal));
            Assert.True(firstNewWrite > 0 && lastRollbackWrite >= 0 && lastRollbackWrite < firstNewWrite,
                "The stale applied transaction must be rolled back before the new plan writes: " + string.Join(" | ", backend.WriteLog));
            await host.StopAsync();
            Assert.Empty(backend.State);
            Assert.Equal(2, (await store.LoadAllAsync()).Count);
        }
        finally
        {
            DeleteStateDirectory(directory);
        }
    }

    [Fact]
    public async Task Startup_recovers_retained_rollback_failed_journal_before_applying()
    {
        string directory = CreateStateDirectory();
        try
        {
            var backend = new ProxyRecordingBackend();
            using FilePlatformJournalStore store = FilePlatformJournalStore.Open(directory);
            var firstHost = new ProxyTunHost(Options(backend, new ProxyFakeDevice("ts-proxy-test"), new ProxyFlowHarness(), store));
            await firstHost.StartAsync();
            string transactionId = firstHost.Status.TransactionId!;
            backend.FailRollbackKeyContains = "test.route.capture";
            await Assert.ThrowsAsync<ProxyTunHostException>(() => firstHost.StopAsync());
            await firstHost.DisposeAsync();
            Assert.NotEmpty(backend.State);

            backend.FailRollbackKeyContains = null;
            var secondDevice = new ProxyFakeDevice("ts-proxy-test");
            await using var secondHost = new ProxyTunHost(Options(backend, secondDevice, new ProxyFlowHarness(), store));
            await secondHost.StartAsync();

            Assert.Equal(ProxyTunHostState.Running, secondHost.Status.State);
            PlatformTransactionJournal recovered = Assert.IsType<PlatformTransactionJournal>(await store.LoadAsync(transactionId));
            Assert.Equal(PlatformTransactionStatus.RolledBack, recovered.Status);
            await secondHost.StopAsync();
            Assert.Empty(backend.State);
        }
        finally
        {
            DeleteStateDirectory(directory);
        }
    }

    [Fact]
    public async Task State_directory_is_owned_and_writes_a_durable_journal()
    {
        string directory = CreateStateDirectory();
        try
        {
            var backend = new ProxyRecordingBackend();
            var device = new ProxyFakeDevice("ts-proxy-test");
            var harness = new ProxyFlowHarness();
            ProxyTunHostOptions options = Options(backend, device, harness, store: null) with { StateDirectory = directory };
            await using (var host = new ProxyTunHost(options))
            {
                await host.StartAsync();
                string transactionId = host.Status.TransactionId!;
                await host.StopAsync();
                Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
                Assert.Equal(1, device.DisposeCount);
                using FilePlatformJournalStore verify = FilePlatformJournalStore.Open(directory);
                PlatformTransactionJournal journal = Assert.IsType<PlatformTransactionJournal>(await verify.LoadAsync(transactionId));
                Assert.Equal(PlatformTransactionStatus.RolledBack, journal.Status);
            }
            Assert.Empty(backend.State);
        }
        finally
        {
            DeleteStateDirectory(directory);
        }
    }

    [Fact]
    public async Task Run_cancellation_stops_and_rolls_back_routes()
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var harness = new ProxyFlowHarness();
        await using var host = new ProxyTunHost(Options(backend, device, harness));
        await host.StartAsync();
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        await host.RunAsync(cancellation.Token);

        Assert.True(cancellation.IsCancellationRequested);
        Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
        Assert.True(device.Disposed);
        Assert.Empty(backend.State);
        await Assert.ThrowsAsync<InvalidOperationException>(() => host.RunAsync());
    }

    [Fact]
    public Task Tcp_over_ipv4_relays_bytes_both_ways_and_disposes_flow() => RunTcpRoundTripAsync(IpVersion.IPv4);

    [Fact]
    public Task Tcp_over_ipv6_relays_bytes_both_ways_and_disposes_flow() => RunTcpRoundTripAsync(IpVersion.IPv6);

    [Theory]
    [InlineData(IpVersion.IPv4)]
    [InlineData(IpVersion.IPv6)]
    public Task Udp_proxy_roundtrips_both_families(IpVersion version) => RunUdpRoundTripAsync(version, zeroLength: false);

    [Theory]
    [InlineData(IpVersion.IPv4)]
    [InlineData(IpVersion.IPv6)]
    public Task Udp_proxy_preserves_zero_length_datagrams(IpVersion version) => RunUdpRoundTripAsync(version, zeroLength: true);

    [Theory]
    [InlineData(IpVersion.IPv4)]
    [InlineData(IpVersion.IPv6)]
    public Task Icmp_echo_roundtrips_for_both_families(IpVersion version) => RunIcmpRoundTripAsync(version);

    [Fact]
    public async Task Icmp_timeout_exception_and_null_flow_never_emit_packets()
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var harness = new ProxyFlowHarness();
        var disposedFlows = new System.Collections.Concurrent.ConcurrentBag<ProxyFakeIcmpFlow>();
        harness.OpenIcmpOverride = (_, destination, _) =>
        {
            switch (destination.ToString())
            {
                case "203.0.113.11":
                {
                    var flow = new ProxyFakeIcmpFlow(static async (_, token) =>
                    {
                        await Task.Delay(Timeout.InfiniteTimeSpan, token).ConfigureAwait(false);
                        return null;
                    });
                    disposedFlows.Add(flow);
                    return ValueTask.FromResult<IEntryIcmpFlow>(flow);
                }
                case "203.0.113.12":
                {
                    var flow = new ProxyFakeIcmpFlow(static (_, _) =>
                        ValueTask.FromException<ReadOnlyMemory<byte>?>(new IOException("scripted echo failure")));
                    disposedFlows.Add(flow);
                    return ValueTask.FromResult<IEntryIcmpFlow>(flow);
                }
                case "203.0.113.13":
                    return ValueTask.FromResult<IEntryIcmpFlow>(null!);
                default:
                    return harness.OpenIcmpDefaultAsync();
            }
        };
        ProxyTunHostOptions options = Options(backend, device, harness) with { IcmpTimeout = TimeSpan.FromMilliseconds(150) };
        await using var host = new ProxyTunHost(options);
        await host.StartAsync();

        byte[] okPayload = Encoding.UTF8.GetBytes("only-ok");
        device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv4, A("10.77.0.1"), A("203.0.113.11"), 1, 1, [1]));
        device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv4, A("10.77.0.1"), A("203.0.113.12"), 2, 1, [2]));
        device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv4, A("10.77.0.1"), A("203.0.113.13"), 3, 1, [3]));
        device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv4, A("10.77.0.1"), A("203.0.113.14"), 4, 9, okPayload));

        await WaitUntilAsync(() =>
        {
            PipelineSnapshot pipeline = host.Status.Pipeline!.Value;
            ProxyIcmpTransportSnapshot icmp = host.Status.Icmp!;
            return pipeline.IcmpEchoRequests == 4 && pipeline.IcmpEchoDropped == 3 && pipeline.IcmpReplied == 1
                && icmp.ActiveEchoes == 0 && icmp.FlowsDisposed == 3;
        }, TimeSpan.FromSeconds(5), () =>
        {
            PipelineSnapshot p = host.Status.Pipeline!.Value;
            ProxyIcmpTransportSnapshot i = host.Status.Icmp!;
            return $"in={p.PacketsIn} req={p.IcmpEchoRequests} drop={p.IcmpEchoDropped} to={p.IcmpEchoTimedOut} rep={p.IcmpReplied} active={i.ActiveEchoes} disposed={i.FlowsDisposed} cancels={i.Cancellations} openfail={i.OpenFailures} echofail={i.EchoFailures}";
        });

        PipelineSnapshot snapshot = host.Status.Pipeline!.Value;
        Assert.Equal(1, snapshot.IcmpEchoTimedOut);
        Assert.Equal(3, snapshot.IcmpEchoDropped);
        Assert.Equal(1, snapshot.IcmpReplied);
        ProxyIcmpTransportSnapshot adapter = host.Status.Icmp!;
        Assert.Equal(4, adapter.Requests);
        Assert.Equal(1, adapter.Replies);
        Assert.Equal(1, adapter.OpenFailures);
        Assert.Equal(1, adapter.EchoFailures);
        Assert.Equal(1, adapter.Cancellations);
        Assert.Equal(3, adapter.FlowsDisposed);
        Assert.Equal(0, adapter.DisposeFailures);
        Assert.Equal(1, device.WrittenPackets);
        byte[] reply = await device.ReadWrittenAsync();
        Assert.True(IpPacketCodec.TryParse(reply, out ParsedIpPacket ip, out PacketError ipError), "IP parse failed: " + ipError);
        Assert.True(IcmpCodec.TryParse(reply, ip, out ParsedIcmpMessage icmpMessage, out PacketError icmpError), "ICMP parse failed: " + icmpError);
        Assert.True(icmpMessage.IsEchoReply);
        Assert.Equal((ushort)4, icmpMessage.Identifier);
        Assert.Equal((ushort)9, icmpMessage.SequenceNumber);
        Assert.Equal(okPayload, icmpMessage.GetPayload(reply).ToArray());
        Assert.Equal(2, disposedFlows.Count);
        foreach (ProxyFakeIcmpFlow flow in disposedFlows)
        {
            await flow.Disposed.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(1, flow.DisposeCount);
        }
        Assert.False(device.TryReadWritten(out _));
        await host.StopAsync();
        Assert.Empty(backend.State);
    }

    [Fact]
    public async Task Bypassed_protected_and_out_of_capture_destinations_never_reach_proxy_adapters()
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var harness = new ProxyFlowHarness();
        await using var host = new ProxyTunHost(Options(backend, device, harness));
        await host.StartAsync();
        byte[] payload = [1, 2, 3, 4];
        ClientIpAddress v4Client = A("10.77.0.1"), v6Client = A("fd00::1");

        device.Inject(IpPacketWriter.BuildUdp(IpVersion.IPv4, v4Client, 50001, A("198.51.100.10"), 53, payload));
        device.Inject(IpPacketWriter.BuildUdp(IpVersion.IPv4, v4Client, 50002, A("192.168.1.20"), 53, payload));
        device.Inject(IpPacketWriter.BuildUdp(IpVersion.IPv4, v4Client, 50003, A("198.18.0.1"), 53, payload));
        device.Inject(IpPacketWriter.BuildUdp(IpVersion.IPv4, v4Client, 50004, A("127.0.0.1"), 53, payload));
        device.Inject(IpPacketWriter.BuildUdp(IpVersion.IPv6, v6Client, 50005, A("2001:db8:1::10"), 53, payload));
        device.Inject(IpPacketWriter.BuildUdp(IpVersion.IPv6, v6Client, 50006, A("2001:4860:4860::8888"), 53, payload));
        device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv4, v4Client, A("198.51.100.10"), 10, 1, payload));
        device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv4, v4Client, A("198.18.0.1"), 11, 1, payload));
        device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv6, v6Client, A("2001:db8:1::10"), 12, 1, payload));
        device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv6, v6Client, A("2001:4860:4860::8888"), 13, 1, payload));
        device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv4, v4Client, A("127.0.0.1"), 14, 1, payload));

        await WaitUntilAsync(() =>
        {
            PipelineSnapshot pipeline = host.Status.Pipeline!.Value;
            ProxyIcmpTransportSnapshot icmp = host.Status.Icmp!;
            return pipeline.PacketsIn >= 11 && pipeline.RouteRejected >= 5 && pipeline.Protected >= 2
                && pipeline.IcmpEchoDropped >= 4 && icmp.BlockedDestinations >= 4;
        }, TimeSpan.FromSeconds(5));
        Assert.Equal(0, harness.TotalOpenCalls);
        Assert.Equal(0, device.WrittenPackets);
        Assert.Equal(4, host.Status.Icmp!.BlockedDestinations);

        device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, v4Client, 40001, A("198.51.100.10"), 443, 1, 0, TcpFlags.Syn));
        device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, v4Client, 40002, A("198.18.0.1"), 443, 1, 0, TcpFlags.Syn));
        device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv6, v6Client, 40003, A("2001:db8:1::10"), 443, 1, 0, TcpFlags.Syn));
        device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv6, v6Client, 40004, A("2001:4860:4860::8888"), 443, 1, 0, TcpFlags.Syn));
        int completedHandshakes = 0;
        while (completedHandshakes < 4)
        {
            byte[] packet = await device.ReadWrittenAsync(5000);
            Assert.True(IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out PacketError ipError), "IP parse failed: " + ipError);
            if (ip.Protocol != IpProtocol.Tcp) continue;
            Assert.True(TcpCodec.TryParse(packet, ip, out ParsedTcpSegment tcp, out PacketError tcpError), "TCP parse failed: " + tcpError);
            if ((tcp.Flags & (TcpFlags.Syn | TcpFlags.Ack)) != (TcpFlags.Syn | TcpFlags.Ack)) continue;
            device.Inject(IpPacketWriter.BuildTcp(ip.Version, ip.Destination, tcp.DestinationPort, ip.Source, tcp.SourcePort,
                2, tcp.SequenceNumber + 1, TcpFlags.Ack));
            completedHandshakes++;
        }
        await WaitUntilAsync(() =>
        {
            ProxyTcpAdapterSnapshot adapter = host.Status.TcpAdapter!;
            Lingran.TcpStack.TcpTerminatorStatistics stats = host.Status.Tcp!.Value;
            return adapter.BlockedDestinations == 4 && adapter.FlowsOpened == 0
                && stats.HandlerExceptions >= 4 && host.Status.Pipeline!.Value.TcpDelegated >= 4;
        }, TimeSpan.FromSeconds(5));
        Assert.Equal(0, harness.TotalOpenCalls);
        Assert.Equal(0, host.Status.TcpAdapter!.FlowOpenFailures);
        await host.StopAsync();
        Assert.Empty(backend.State);
    }

    [Fact]
    public async Task Mixed_tcp_udp_and_icmp_flows_progress_without_starvation()
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var harness = new ProxyFlowHarness();
        await using var host = new ProxyTunHost(Options(backend, device, harness));
        await host.StartAsync();
        await using var pump = new WrittenPump(device);
        const uint tcpInitial = 5000;
        const int tcpClientPort = 40777, tcpServerPort = 443;
        const int udp4Port = 52001, udp6Port = 52002, udpServerPort = 5353;
        const ushort icmp4Id = 0x4104, icmp6Id = 0x4106;
        ClientIpAddress v4Client = A("10.77.0.1"), v6Client = A("fd00::1");
        ClientIpAddress v4Server = A("203.0.113.10"), v6Server = A("2001:db8::10");
        byte[] udp4Req = Encoding.UTF8.GetBytes("udp-four-request"), udp6Req = Encoding.UTF8.GetBytes("udp-six-request");
        byte[] udp4Reply = Encoding.UTF8.GetBytes("udp-four-reply"), udp6Reply = Encoding.UTF8.GetBytes("udp-six-reply");
        byte[] icmp4Payload = [1, 3, 3, 7], icmp6Payload = [6, 6, 6, 6];
        byte[] tcpRequest = Encoding.UTF8.GetBytes("mixed-tcp-request"), tcpResponse = Encoding.UTF8.GetBytes("mixed-tcp-response");

        device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, v4Client, tcpClientPort, v4Server, tcpServerPort, tcpInitial, 0, TcpFlags.Syn));
        device.Inject(IpPacketWriter.BuildUdp(IpVersion.IPv4, v4Client, udp4Port, v4Server, udpServerPort, udp4Req));
        device.Inject(IpPacketWriter.BuildUdp(IpVersion.IPv6, v6Client, udp6Port, v6Server, udpServerPort, udp6Req));
        device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv4, v4Client, v4Server, icmp4Id, 1, icmp4Payload));
        device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv6, v6Client, v6Server, icmp6Id, 1, icmp6Payload));

        ProxyFakeUdpFlow udp4Flow = await harness.NextUdpFlowAsync();
        ProxyFakeUdpFlow udp6Flow = await harness.NextUdpFlowAsync();
        ProxyFakeIcmpFlow icmp4Flow = await harness.NextIcmpFlowAsync();
        ProxyFakeIcmpFlow icmp6Flow = await harness.NextIcmpFlowAsync();
        Assert.Equal(udp4Req, await udp4Flow.ReadSentAsync());
        Assert.Equal(udp6Req, await udp6Flow.ReadSentAsync());
        await WaitUntilAsync(() =>
        {
            PipelineSnapshot p = host.Status.Pipeline!.Value;
            return p.UdpForwarded == 2 && p.TcpDelegated >= 1 && p.IcmpEchoRequests == 2;
        }, TimeSpan.FromSeconds(5));
        udp4Flow.PushReply(udp4Reply);
        udp6Flow.PushReply(udp6Reply);
        await WaitUntilAsync(() =>
        {
            byte[][] packets = pump.Snapshot();
            return packets.Any(packet => MatchesUdpReply(packet, IpVersion.IPv4, v4Server, v4Client, udpServerPort, udp4Port, udp4Reply))
                && packets.Any(packet => MatchesUdpReply(packet, IpVersion.IPv6, v6Server, v6Client, udpServerPort, udp6Port, udp6Reply))
                && packets.Any(packet => MatchesIcmpReply(packet, IpVersion.IPv4, icmp4Id, icmp4Payload))
                && packets.Any(packet => MatchesIcmpReply(packet, IpVersion.IPv6, icmp6Id, icmp6Payload))
                && packets.Any(IsTcpSynAck);
        }, TimeSpan.FromSeconds(5));

        ParsedTcpSegment synAck = default;
        foreach (byte[] packet in pump.Snapshot())
        {
            if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _) || ip.Protocol != IpProtocol.Tcp) continue;
            if (!TcpCodec.TryParse(packet, ip, out ParsedTcpSegment tcp, out _)) continue;
            if ((tcp.Flags & (TcpFlags.Syn | TcpFlags.Ack)) == (TcpFlags.Syn | TcpFlags.Ack) && tcp.DestinationPort == tcpClientPort)
            {
                synAck = tcp;
                break;
            }
        }
        Assert.NotEqual(default, synAck);
        uint clientNext = tcpInitial + 1, serverNext = synAck.SequenceNumber + 1;
        device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, v4Client, tcpClientPort, v4Server, tcpServerPort, clientNext, serverNext, TcpFlags.Ack));
        FakeEntryTcpFlow tcpFlow = await harness.NextTcpFlowAsync();
        device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, v4Client, tcpClientPort, v4Server, tcpServerPort, clientNext, serverNext, TcpFlags.Psh | TcpFlags.Ack, payload: tcpRequest));
        Assert.Equal(tcpRequest, await tcpFlow.ReadClientAsync(tcpRequest.Length));
        await tcpFlow.WriteUpstreamAsync(tcpResponse);
        await WaitUntilAsync(() => pump.Snapshot().Any(packet => TcpPayloadEquals(packet, v4Server, tcpClientPort, tcpResponse)), TimeSpan.FromSeconds(5));
        clientNext += (uint)tcpRequest.Length;
        device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, v4Client, tcpClientPort, v4Server, tcpServerPort, clientNext, serverNext + (uint)tcpResponse.Length, TcpFlags.Ack));

        await host.StopAsync();
        await udp4Flow.Disposed.WaitAsync(TimeSpan.FromSeconds(5));
        await udp6Flow.Disposed.WaitAsync(TimeSpan.FromSeconds(5));
        await icmp4Flow.Disposed.WaitAsync(TimeSpan.FromSeconds(5));
        await icmp6Flow.Disposed.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, udp4Flow.DisposeCount);
        Assert.Equal(1, udp6Flow.DisposeCount);
        Assert.Equal(1, icmp4Flow.DisposeCount);
        Assert.Equal(1, icmp6Flow.DisposeCount);
        Assert.True(tcpFlow.Disposed);
        Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
        Assert.True(device.Disposed);
        Assert.Empty(backend.State);
    }

    private static async Task RunTcpRoundTripAsync(IpVersion version)
    {
        bool v4 = version == IpVersion.IPv4;
        ClientIpAddress clientIp = v4 ? A("10.77.0.1") : A("fd00::1");
        ClientIpAddress serverIp = v4 ? A("203.0.113.10") : A("2001:db8::10");
        const int clientPort = 40123, serverPort = 443;
        const uint clientInitialSequence = 1000;
        byte[] request = Encoding.UTF8.GetBytes("GET /proxy-tun HTTP/1.0\r\n\r\n");
        byte[] response = Encoding.UTF8.GetBytes("payload-from-injected-flow");
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var harness = new ProxyFlowHarness();
        await using var host = new ProxyTunHost(Options(backend, device, harness));
        await host.StartAsync();

        device.Inject(IpPacketWriter.BuildTcp(version, clientIp, clientPort, serverIp, serverPort, clientInitialSequence, 0, TcpFlags.Syn));
        ParsedTcpSegment synAck = default;
        ParsedIpPacket synAckIp = default;
        bool gotSynAck = false;
        while (!gotSynAck)
        {
            byte[] packet = await device.ReadWrittenAsync(5000);
            Assert.True(IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out PacketError ipError), "IP parse failed: " + ipError);
            if (ip.Protocol != IpProtocol.Tcp) continue;
            Assert.True(TcpCodec.TryParse(packet, ip, out ParsedTcpSegment tcp, out PacketError tcpError), "TCP parse failed: " + tcpError);
            if ((tcp.Flags & (TcpFlags.Syn | TcpFlags.Ack)) == (TcpFlags.Syn | TcpFlags.Ack))
            {
                synAck = tcp;
                synAckIp = ip;
                gotSynAck = true;
            }
        }
        Assert.Equal(version, synAckIp.Version);
        Assert.Equal(serverIp, synAckIp.Source);
        Assert.Equal(clientIp, synAckIp.Destination);
        Assert.Equal(serverPort, synAck.SourcePort);
        Assert.Equal(clientPort, synAck.DestinationPort);
        Assert.Equal(clientInitialSequence + 1, synAck.AcknowledgmentNumber);
        uint clientNextSequence = clientInitialSequence + 1;
        uint serverNextSequence = synAck.SequenceNumber + 1;

        device.Inject(IpPacketWriter.BuildTcp(version, clientIp, clientPort, serverIp, serverPort, clientNextSequence, serverNextSequence, TcpFlags.Ack));
        FakeEntryTcpFlow flow = await harness.NextTcpFlowAsync();
        var open = Assert.Single(harness.TcpOpens);
        Assert.Equal(new IPEndPoint(new IPAddress(clientIp.GetAddressBytes()), clientPort), open.Source);
        Assert.Equal(new IPEndPoint(new IPAddress(serverIp.GetAddressBytes()), serverPort), open.Destination);

        device.Inject(IpPacketWriter.BuildTcp(version, clientIp, clientPort, serverIp, serverPort, clientNextSequence, serverNextSequence, TcpFlags.Psh | TcpFlags.Ack, payload: request));
        clientNextSequence += (uint)request.Length;
        byte[] requestAtFlow = await flow.ReadClientAsync(request.Length).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(request, requestAtFlow);
        await flow.WriteUpstreamAsync(response);
        using var received = new MemoryStream();
        while (received.Length < response.Length)
        {
            byte[] emitted = await device.ReadWrittenAsync(5000);
            Assert.True(IpPacketCodec.TryParse(emitted, out ParsedIpPacket ip, out PacketError ipError), "IP parse failed: " + ipError);
            if (ip.Protocol != IpProtocol.Tcp) continue;
            Assert.True(TcpCodec.TryParse(emitted, ip, out ParsedTcpSegment tcp, out PacketError tcpError), "TCP parse failed: " + tcpError);
            if (tcp.SourcePort != serverPort || tcp.DestinationPort != clientPort || tcp.PayloadLength == 0) continue;
            received.Write(tcp.GetPayload(emitted));
        }
        Assert.Equal(response, received.ToArray());
        serverNextSequence += (uint)response.Length;
        device.Inject(IpPacketWriter.BuildTcp(version, clientIp, clientPort, serverIp, serverPort, clientNextSequence, serverNextSequence, TcpFlags.Ack));
        await WaitUntilAsync(() =>
        {
            Lingran.TcpStack.TcpTerminatorStatistics stats = host.Status.Tcp!.Value;
            return stats.AcceptedConnections == 1
                && stats.BytesClientToUpstream == request.Length
                && stats.BytesUpstreamToClient == response.Length
                && stats.EmittedPacketsQueued == stats.EmittedPacketsWritten;
        }, TimeSpan.FromSeconds(5));

        await host.StopAsync();

        Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
        Assert.True(device.Disposed);
        Assert.True(flow.Disposed);
        Assert.Empty(backend.State);
    }

    private static async Task RunUdpRoundTripAsync(IpVersion version, bool zeroLength)
    {
        bool v4 = version == IpVersion.IPv4;
        ClientIpAddress clientIp = v4 ? A("10.77.0.1") : A("fd00::1");
        ClientIpAddress serverIp = v4 ? A("203.0.113.10") : A("2001:db8::10");
        const int clientPort = 51000, serverPort = 53;
        byte[] payload = zeroLength ? [] : Encoding.UTF8.GetBytes("udp-request-" + version);
        byte[] reply = zeroLength ? [] : Encoding.UTF8.GetBytes("udp-reply-" + version);
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var harness = new ProxyFlowHarness();
        await using var host = new ProxyTunHost(Options(backend, device, harness));
        await host.StartAsync();

        device.Inject(IpPacketWriter.BuildUdp(version, clientIp, clientPort, serverIp, serverPort, payload));
        ProxyFakeUdpFlow flow = await harness.NextUdpFlowAsync();
        var open = Assert.Single(harness.UdpOpens);
        Assert.Equal(new IPEndPoint(new IPAddress(clientIp.GetAddressBytes()), clientPort), open.Source);
        Assert.Equal(new IPEndPoint(new IPAddress(serverIp.GetAddressBytes()), serverPort), open.Destination);
        Assert.Equal(payload, await flow.ReadSentAsync());
        await WaitUntilAsync(() =>
        {
            ProxyUdpTransportSnapshot udp = host.Status.Udp!;
            return udp.ActiveFlows == 1 && udp.OutboundDatagrams == 1 && host.Status.Pipeline!.Value.UdpForwarded == 1;
        }, TimeSpan.FromSeconds(5));

        flow.PushReply(reply);
        byte[] emitted = await device.ReadWrittenAsync();
        Assert.True(IpPacketCodec.TryParse(emitted, out ParsedIpPacket ip, out PacketError ipError), "IP parse failed: " + ipError);
        Assert.Equal(version, ip.Version);
        Assert.Equal(serverIp, ip.Source);
        Assert.Equal(clientIp, ip.Destination);
        Assert.Equal(IpProtocol.Udp, ip.Protocol);
        Assert.Equal((byte)64, ip.HopLimit);
        Assert.True(UdpCodec.TryParse(emitted, ip, out ParsedUdpDatagram udpDatagram, out PacketError udpError), "UDP parse failed: " + udpError);
        Assert.Equal(serverPort, udpDatagram.SourcePort);
        Assert.Equal(clientPort, udpDatagram.DestinationPort);
        Assert.Equal(reply, udpDatagram.GetPayload(emitted).ToArray());
        await WaitUntilAsync(() =>
        {
            ProxyUdpTransportSnapshot udp = host.Status.Udp!;
            return udp.InboundDatagrams == 1 && udp.InboundBytes == reply.Length
                && host.Status.Pipeline!.Value.UdpForwarded == 1 && host.Status.Nat!.Value.InboundDatagrams == 1;
        }, TimeSpan.FromSeconds(5));

        await host.StopAsync();
        await flow.Disposed.WaitAsync(TimeSpan.FromSeconds(5));

        ProxyUdpTransportSnapshot final = host.Status.Udp!;
        Assert.Equal(1, final.FlowsOpened);
        Assert.Equal(1, final.FlowsClosed);
        Assert.Equal(0, final.ActiveFlows);
        Assert.Equal(0, final.FlowOpenFailures);
        Assert.Equal(0, final.SendFailures);
        Assert.Equal(0, final.ReceiveFailures);
        Assert.Equal(1, flow.DisposeCount);
        Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
        Assert.True(device.Disposed);
        Assert.Empty(backend.State);
    }

    private static async Task RunIcmpRoundTripAsync(IpVersion version)
    {
        bool v4 = version == IpVersion.IPv4;
        ClientIpAddress clientIp = v4 ? A("10.77.0.1") : A("fd00::1");
        ClientIpAddress serverIp = v4 ? A("203.0.113.10") : A("2001:db8::10");
        const ushort identifier = 0x1234, sequence = 7;
        byte[] payload = Encoding.UTF8.GetBytes("icmp-" + version + "-payload");
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-proxy-test");
        var harness = new ProxyFlowHarness();
        await using var host = new ProxyTunHost(Options(backend, device, harness));
        await host.StartAsync();

        device.Inject(IpPacketWriter.BuildIcmpEchoRequest(version, clientIp, serverIp, identifier, sequence, payload));
        ProxyFakeIcmpFlow flow = await harness.NextIcmpFlowAsync();
        byte[] emitted = await device.ReadWrittenAsync();
        Assert.True(IpPacketCodec.TryParse(emitted, out ParsedIpPacket ip, out PacketError ipError), "IP parse failed: " + ipError);
        Assert.Equal(version, ip.Version);
        Assert.Equal(serverIp, ip.Source);
        Assert.Equal(clientIp, ip.Destination);
        Assert.Equal((byte)64, ip.HopLimit);
        Assert.True(IcmpCodec.TryParse(emitted, ip, out ParsedIcmpMessage icmp, out PacketError icmpError), "ICMP parse failed: " + icmpError);
        Assert.True(icmp.IsEchoReply);
        Assert.Equal(identifier, icmp.Identifier);
        Assert.Equal(sequence, icmp.SequenceNumber);
        Assert.Equal(payload, icmp.GetPayload(emitted).ToArray());
        var open = Assert.Single(harness.IcmpOpens);
        Assert.Equal(new IPEndPoint(new IPAddress(clientIp.GetAddressBytes()), 0), open.Source);
        Assert.Equal(new IPAddress(serverIp.GetAddressBytes()), open.Destination);
        Assert.Equal(payload, Assert.Single(flow.EchoPayloads));
        await flow.Disposed.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, flow.DisposeCount);
        await WaitUntilAsync(() =>
        {
            ProxyIcmpTransportSnapshot icmpSnapshot = host.Status.Icmp!;
            return icmpSnapshot.Replies == 1 && icmpSnapshot.FlowsDisposed == 1 && icmpSnapshot.ActiveEchoes == 0
                && host.Status.Pipeline!.Value.IcmpReplied == 1;
        }, TimeSpan.FromSeconds(5));

        await host.StopAsync();
        Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
        Assert.True(device.Disposed);
        Assert.Empty(backend.State);
    }

    private static ProxyTunHostOptions Options(
        ProxyRecordingBackend backend,
        ProxyFakeDevice device,
        ProxyFlowHarness harness,
        IPlatformJournalStore? store = null,
        CaptureConfiguration? capture = null) =>
        new()
        {
            InterfaceName = null,
            Mtu = 1400,
            EnableIpv6 = true,
            Capture = capture ?? CaptureConfiguration.Split(IpPrefix.Parse("203.0.113.0/24"), IpPrefix.Parse("2001:db8::/32")),
            RelayEndpoints = [IPAddress.Parse("198.51.100.10"), IPAddress.Parse("2001:db8:1::10")],
            LocalInterfaces = [new LocalInterface(IPAddress.Parse("192.168.1.20"), 24)],
            Backend = backend,
            OpenDevice = _ => device,
            JournalStore = store,
            OpenTcpFlow = harness.OpenTcpAsync,
            OpenUdpFlow = harness.OpenUdpAsync,
            OpenIcmpFlow = harness.OpenIcmpAsync,
            TcpOptions = new Lingran.TcpStack.VpnHoodTcpTerminatorOptions { HandlerTimeout = TimeSpan.FromSeconds(5) },
            IcmpTimeout = TimeSpan.FromMilliseconds(300),
        };

    private static ClientIpAddress A(string text) => ClientIpAddress.Parse(text);

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, Func<string>? describe = null)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (!condition())
        {
            if (Environment.TickCount64 >= deadline)
                throw new TimeoutException("The expected condition was not reached in time." + (describe is null ? string.Empty : " " + describe()));
            await Task.Delay(10);
        }
    }

    private static string CreateStateDirectory()
    {
        string directory = Path.Combine(Path.GetTempPath(), "lingran-proxy-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        return directory;
    }

    private static void DeleteStateDirectory(string directory)
    {
        try
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static PlatformTunPlan BuildStalePlan()
    {
        IpPrefix prefix = IpPrefix.Parse("203.0.113.0/24");
        ProtectionPolicy protections = ProtectionPolicy.Create(
            relayEndpoints: [IPAddress.Parse("198.51.100.10")],
            localInterfaces: [new LocalInterface(IPAddress.Parse("192.168.1.20"), 24)]);
        CapturePlan capturePlan = CapturePlan.Create(CaptureConfiguration.Split(prefix), protections);
        return PlatformTunPlan.Create(capturePlan,
            new TunInterfaceRequest("ts-proxy-test", IPAddress.Parse("10.77.0.1"), ipv6Address: null, mtu: 1500));
    }

    private static bool IsTcpSynAck(byte[] packet)
    {
        if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _) || ip.Protocol != IpProtocol.Tcp) return false;
        return TcpCodec.TryParse(packet, ip, out ParsedTcpSegment tcp, out _)
            && (tcp.Flags & (TcpFlags.Syn | TcpFlags.Ack)) == (TcpFlags.Syn | TcpFlags.Ack);
    }

    private static bool TcpPayloadEquals(byte[] packet, ClientIpAddress source, int destinationPort, byte[] payload)
    {
        if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _) || ip.Protocol != IpProtocol.Tcp) return false;
        if (!TcpCodec.TryParse(packet, ip, out ParsedTcpSegment tcp, out _)) return false;
        return ip.Source == source && tcp.DestinationPort == destinationPort
            && tcp.GetPayload(packet).SequenceEqual(payload);
    }

    private static bool MatchesUdpReply(byte[] packet, IpVersion version, ClientIpAddress source, ClientIpAddress destination,
        int sourcePort, int destinationPort, byte[] payload)
    {
        if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _)) return false;
        if (ip.Version != version || ip.Source != source || ip.Destination != destination || ip.Protocol != IpProtocol.Udp) return false;
        return UdpCodec.TryParse(packet, ip, out ParsedUdpDatagram udp, out _)
            && udp.SourcePort == sourcePort && udp.DestinationPort == destinationPort
            && udp.GetPayload(packet).SequenceEqual(payload);
    }

    private static bool MatchesIcmpReply(byte[] packet, IpVersion version, ushort identifier, byte[] payload)
    {
        if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _) || ip.Version != version) return false;
        return IcmpCodec.TryParse(packet, ip, out ParsedIcmpMessage icmp, out _)
            && icmp.IsEchoReply && icmp.Identifier == identifier
            && icmp.GetPayload(packet).SequenceEqual(payload);
    }

    private sealed class WrittenPump : IAsyncDisposable
    {
        private readonly ProxyFakeDevice _device;
        private readonly CancellationTokenSource _cts = new();
        private readonly List<byte[]> _packets = [];
        private readonly Task _task;

        public WrittenPump(ProxyFakeDevice device)
        {
            _device = device;
            _task = Task.Run(PumpAsync);
        }

        private async Task PumpAsync()
        {
            try
            {
                while (true)
                {
                    byte[] packet = await _device.ReadWrittenAsync(_cts.Token).ConfigureAwait(false);
                    lock (_packets) _packets.Add(packet);
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (ChannelClosedException)
            {
            }
        }

        public byte[][] Snapshot()
        {
            lock (_packets) return _packets.ToArray();
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            try { await _task.ConfigureAwait(false); } catch (Exception) { }
            _cts.Dispose();
        }
    }
}
