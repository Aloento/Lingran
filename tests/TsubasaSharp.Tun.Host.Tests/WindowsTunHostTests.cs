using System.Collections.Immutable;
using System.Net;
using System.Text;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Entry;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Windows;
using HostTunDevice = TsubasaSharp.Tun.ITunDevice;

namespace TsubasaSharp.Tun.Host.Tests;

/// <summary>
/// Exercises the real WindowsTunHost orchestration, policy plan, journaling, route transaction and TCP
/// pipeline with injected platform/device/flow doubles. No real Wintun adapter, route table or network is
/// touched by these tests.
/// </summary>
public sealed class WindowsTunHostTests
{
    private static FakeWintunDevice NewDevice() => new(new WindowsTunOpenOptions
    {
        InterfaceName = "ts-tun-test",
        Mtu = 1500,
        Mode = WindowsTunAdapterMode.OpenExisting,
    });

    [Fact]
    public async Task Start_applies_protected_route_plan_and_stop_rolls_it_back()
    {
        var backend = new RecordingPlatformBackend();
        FakeWintunDevice device = NewDevice();
        var store = new InMemoryPlatformJournalStore();
        WindowsTunHostOptions options = HostTestPackets.Options(backend, device, store: store);
        await using var host = new WindowsTunHost(options);

        await host.StartAsync();

        Assert.Equal(WindowsTunHostState.Running, host.Status.State);
        Assert.Equal("ts-tun-test", host.Status.InterfaceName);
        Assert.Equal(1500, host.Status.Mtu ?? -1);
        Assert.NotNull(host.Status.TransactionId);
        Assert.NotNull(host.Status.Pipeline);
        Assert.NotNull(host.Status.Tcp);
        Assert.Null(host.Status.LastCleanupErrorCode);
        Assert.Equal(0, device.WrittenPackets);
        Assert.False(device.Disposed);
        Assert.Equal("ts-tun-test", device.Options.InterfaceName);
        Assert.Equal(WindowsTunAdapterMode.OpenExisting, device.Options.Mode);

        PlatformTunPlan plan = Assert.Single(backend.Plans);
        Assert.Equal("ts-tun-test", plan.Interface.Name);
        Assert.Equal(IPAddress.Parse("10.77.0.1"), plan.Interface.IPv4Address);
        Assert.Null(plan.Interface.IPv6Address);
        Assert.Equal(1500, plan.Interface.Mtu);
        string[] capture = plan.CaptureRoutes.Select(static route => route.Prefix.ToString()).ToArray();
        string[] bypass = plan.BypassRoutes.Select(static route => route.Prefix.ToString()).ToArray();
        Assert.Equal(["203.0.113.0/24"], capture);
        Assert.Equal(capture, host.Status.CaptureRoutes.Select(static route => route.ToString()).ToArray());
        Assert.Equal(bypass, host.Status.BypassRoutes.Select(static route => route.ToString()).ToArray());
        Assert.Contains("198.51.100.10/32", bypass);
        Assert.Contains("10.0.0.0/8", bypass);
        Assert.Contains("172.16.0.0/12", bypass);
        Assert.Contains("192.168.0.0/16", bypass);
        Assert.Contains("100.64.0.0/10", bypass);
        Assert.Empty(capture.Intersect(bypass, StringComparer.Ordinal));
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("203.0.113.10")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("192.168.1.20")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("192.168.1.255")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("198.51.100.10")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("10.77.0.1")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("10.0.0.1")));
        Assert.Equal(ProtectionKind.LocalHost, plan.CapturePlan.Protections.Match(IPAddress.Parse("192.168.1.20"))!.Kind);
        Assert.Equal(ProtectionKind.SubnetBroadcast, plan.CapturePlan.Protections.Match(IPAddress.Parse("192.168.1.255"))!.Kind);
        Assert.Equal(ProtectionKind.RelayEndpoint, plan.CapturePlan.Protections.Match(IPAddress.Parse("198.51.100.10"))!.Kind);
        Assert.Contains("test:test.route.capture|203.0.113.0/24", backend.State.Keys);
        Assert.Contains("test:test.route.bypass|198.51.100.10/32", backend.State.Keys);

        PlatformTransactionJournal applied = Assert.IsType<PlatformTransactionJournal>(store.TryGet(host.Status.TransactionId!));
        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);
        Assert.Equal("windows-tun", applied.PlatformId);

        await host.StopAsync();

        Assert.Equal(WindowsTunHostState.Stopped, host.Status.State);
        Assert.Null(host.Status.LastCleanupErrorCode);
        Assert.Null(host.Status.Pipeline);
        Assert.Null(host.Status.Tcp);
        Assert.True(device.Disposed);
        Assert.Empty(backend.State);
        PlatformTransactionJournal rolledBack = Assert.IsType<PlatformTransactionJournal>(store.TryGet(host.Status.TransactionId!));
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        Assert.NotEmpty(rolledBack.Entries);
    }

    [Fact]
    public async Task Explicit_private_opt_in_is_captured_while_local_protections_are_preserved()
    {
        var backend = new RecordingPlatformBackend();
        FakeWintunDevice device = NewDevice();
        WindowsTunHostOptions options = HostTestPackets.Options(backend, device, capture: "10.0.0.0/8");
        options = options with
        {
            Capture = CaptureConfiguration.Split(IpPrefix.Parse("10.0.0.0/8"), IpPrefix.Parse("192.168.1.0/24")),
            PlatformReservedPrefixes = [IpPrefix.Parse("203.0.113.128/25")],
        };
        await using var host = new WindowsTunHost(options);
        await host.StartAsync();

        PlatformTunPlan plan = Assert.Single(backend.Plans);
        string[] capture = plan.CaptureRoutes.Select(static route => route.Prefix.ToString()).ToArray();
        string[] bypass = plan.BypassRoutes.Select(static route => route.Prefix.ToString()).ToArray();
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("10.10.10.10")));
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("192.168.1.50")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("10.77.0.1")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("192.168.1.20")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("192.168.1.255")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("203.0.113.130")));
        Assert.DoesNotContain("10.0.0.0/8", bypass);
        Assert.Contains("10.77.0.1/32", bypass);
        Assert.Contains("192.168.1.20/32", bypass);
        Assert.Contains("192.168.1.255/32", bypass);
        Assert.Contains("203.0.113.128/25", bypass);
        Assert.Contains("172.16.0.0/12", bypass);
        Assert.Contains("100.64.0.0/10", bypass);
        Assert.DoesNotContain("172.16.0.0/12", capture);

        await host.StopAsync();
        Assert.Empty(backend.State);
    }

    [Fact]
    public async Task Apply_failure_rolls_back_journal_and_disposes_device()
    {
        var backend = new RecordingPlatformBackend { FailApplyKeyContains = "test.route.capture" };
        FakeWintunDevice device = NewDevice();
        var store = new InMemoryPlatformJournalStore();
        WindowsTunHostOptions options = HostTestPackets.Options(backend, device, store: store);
        await using var host = new WindowsTunHost(options);

        WindowsTunHostException exception = await Assert.ThrowsAsync<WindowsTunHostException>(() => host.StartAsync());

        Assert.Equal("tun.route_apply_failed", exception.Code);
        Assert.Equal(WindowsTunHostState.Faulted, host.Status.State);
        Assert.Null(host.Status.LastCleanupErrorCode);
        Assert.True(device.Disposed);
        Assert.Empty(backend.State);
        Assert.Empty(await store.LoadIncompleteAsync());
        Assert.NotEmpty(backend.WriteLog);
        Assert.Contains(backend.WriteLog, static line => line.StartsWith("-test:test.route.capture|", StringComparison.Ordinal));
        Assert.Throws<InvalidOperationException>(() => host.StartAsync().GetAwaiter().GetResult());
    }

    [Fact]
    public async Task Startup_apply_and_internal_rollback_failure_reports_rollback_failed_and_retains_journal()
    {
        string directory = CreateStateDirectory();
        try
        {
            var backend = new RecordingPlatformBackend
            {
                FailApplyKeyContains = "test.route.capture",
                FailRollbackKeyContains = "test.route.capture",
            };
            FakeWintunDevice device = NewDevice();
            using FilePlatformJournalStore store = FilePlatformJournalStore.Open(directory);
            await using var host = new WindowsTunHost(HostTestPackets.Options(backend, device, store: store));

            WindowsTunHostException exception = await Assert.ThrowsAsync<WindowsTunHostException>(() => host.StartAsync());

            Assert.Equal("tun.rollback_failed", exception.Code);
            Assert.Equal(WindowsTunHostState.Faulted, host.Status.State);
            Assert.Equal("tun.rollback_failed", host.Status.LastCleanupErrorCode);
            string transactionId = Assert.IsType<string>(host.Status.TransactionId);
            Assert.True(backend.State.Count > 0, "The failed compensation must leave the already-mutated backend state visible.");
            Assert.Equal(12, backend.State.Count);
            Assert.Contains("test:test.interface.mtu", backend.State.Keys);
            Assert.True(device.Disposed);
            AggregateException aggregate = Assert.IsType<AggregateException>(exception.InnerException);
            WindowsTunHostException applyFailure = Assert.Single(aggregate.InnerExceptions.OfType<WindowsTunHostException>(), error => error.Code == "tun.route_apply_failed");
            Assert.IsType<PlatformTransactionRollbackException>(applyFailure.InnerException);
            WindowsTunHostException cleanupFailure = Assert.Single(aggregate.InnerExceptions.OfType<WindowsTunHostException>(), error => error.Code == "tun.rollback_failed");
            Assert.IsType<PlatformTransactionRollbackException>(cleanupFailure.InnerException);
            PlatformTransactionJournal retained = Assert.IsType<PlatformTransactionJournal>(await store.LoadAsync(transactionId));
            Assert.Equal(PlatformTransactionStatus.RollbackFailed, retained.Status);
            Assert.Contains(await store.LoadIncompleteAsync(), journal => journal.TransactionId == transactionId && journal.Status == PlatformTransactionStatus.RollbackFailed);

            backend.FailApplyKeyContains = null;
            backend.FailRollbackKeyContains = null;
            FakeWintunDevice secondDevice = NewDevice();
            await using var secondHost = new WindowsTunHost(
                HostTestPackets.Options(backend, secondDevice, store: store, capture: "198.18.0.0/24"));
            await secondHost.StartAsync();

            Assert.Equal(WindowsTunHostState.Running, secondHost.Status.State);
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
    public async Task Rollback_failure_retains_durable_journal_and_reports_faulted_state()
    {
        string directory = CreateStateDirectory();
        try
        {
            var backend = new RecordingPlatformBackend();
            FakeWintunDevice device = NewDevice();
            using FilePlatformJournalStore store = FilePlatformJournalStore.Open(directory);
            await using var host = new WindowsTunHost(HostTestPackets.Options(backend, device, store: store));
            await host.StartAsync();
            string transactionId = host.Status.TransactionId!;
            backend.FailRollbackKeyContains = "test.route.capture";

            WindowsTunHostException exception = await Assert.ThrowsAsync<WindowsTunHostException>(() => host.StopAsync());

            Assert.Equal("tun.rollback_failed", exception.Code);
            Assert.Equal(WindowsTunHostState.Faulted, host.Status.State);
            Assert.Equal("tun.rollback_failed", host.Status.LastCleanupErrorCode);
            Assert.True(device.Disposed);
            Assert.Contains("test:test.route.capture|203.0.113.0/24", backend.State.Keys);
            PlatformTransactionJournal retained = Assert.IsType<PlatformTransactionJournal>(await store.LoadAsync(transactionId));
            Assert.Equal(PlatformTransactionStatus.RollbackFailed, retained.Status);
            Assert.Contains(await store.LoadIncompleteAsync(), journal => journal.TransactionId == transactionId && journal.Status == PlatformTransactionStatus.RollbackFailed);

            await host.DisposeAsync();
            Assert.Equal(WindowsTunHostState.Faulted, host.Status.State);
        }
        finally
        {
            DeleteStateDirectory(directory);
        }
    }

    [Fact]
    public async Task Startup_recovers_an_applied_journal_left_by_a_previous_host()
    {
        string directory = CreateStateDirectory();
        try
        {
            var backend = new RecordingPlatformBackend();
            using FilePlatformJournalStore store = FilePlatformJournalStore.Open(directory);
            PlatformTunPlan stalePlan = BuildPlan("203.0.113.0/24");
            var staleManager = new PlatformTunTransactionManager(backend, store);
            PlatformTunTransaction prepared = await staleManager.PrepareAsync(stalePlan);
            PlatformTransactionJournal stale = await staleManager.ApplyAsync(prepared);
            Assert.Equal(PlatformTransactionStatus.Applied, stale.Status);
            Assert.NotEmpty(backend.State);
            backend.WriteLog.Clear();
            FakeWintunDevice device = NewDevice();
            await using var host = new WindowsTunHost(HostTestPackets.Options(backend, device, store: store));

            await host.StartAsync();

            Assert.Equal(WindowsTunHostState.Running, host.Status.State);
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
    public async Task Startup_recovers_incomplete_journals_newest_first_for_the_current_adapter()
    {
        string directory = CreateStateDirectory();
        try
        {
            var backend = new RecordingPlatformBackend();
            using FilePlatformJournalStore store = FilePlatformJournalStore.Open(directory);
            PlatformTransactionJournal older = ManualJournal("windows-tun:recover-older", "scripted plan for ts-tun-test",
                "recover.older", "orig-older", "older-new", PlatformTransactionStatus.Applying);
            PlatformTransactionJournal newer = ManualJournal("windows-tun:recover-newer", "scripted plan for ts-tun-test",
                "recover.newer", "orig-newer", "newer-new", PlatformTransactionStatus.RollbackFailed);
            await store.SaveAsync(older);
            string journalsDirectory = Path.Combine(directory, "journals");
            string olderPath = Assert.Single(Directory.GetFiles(journalsDirectory, "*.json"));
            await store.SaveAsync(newer);
            string newerPath = Assert.Single(Directory.GetFiles(journalsDirectory, "*.json"), path => !string.Equals(path, olderPath, StringComparison.Ordinal));
            File.SetLastWriteTimeUtc(olderPath, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
            File.SetLastWriteTimeUtc(newerPath, new DateTime(2026, 1, 1, 0, 0, 1, DateTimeKind.Utc));
            backend.WriteLog.Clear();
            FakeWintunDevice device = NewDevice();
            await using var host = new WindowsTunHost(HostTestPackets.Options(backend, device, store: store));

            await host.StartAsync();

            int newerIndex = backend.WriteLog.FindIndex(static line => line.Contains("test:recover.newer=orig-newer", StringComparison.Ordinal));
            int olderIndex = backend.WriteLog.FindIndex(static line => line.Contains("test:recover.older=orig-older", StringComparison.Ordinal));
            Assert.True(newerIndex >= 0 && olderIndex > newerIndex,
                "Recovery must restore the newest incomplete journal first: " + string.Join(" | ", backend.WriteLog));
            Assert.Equal(PlatformTransactionStatus.RolledBack, Assert.IsType<PlatformTransactionJournal>(await store.LoadAsync(older.TransactionId)).Status);
            Assert.Equal(PlatformTransactionStatus.RolledBack, Assert.IsType<PlatformTransactionJournal>(await store.LoadAsync(newer.TransactionId)).Status);
            await host.StopAsync();
        }
        finally
        {
            DeleteStateDirectory(directory);
        }
    }

    [Fact]
    public async Task Startup_leaves_another_adapters_applied_journal_untouched()
    {
        string directory = CreateStateDirectory();
        try
        {
            var backend = new RecordingPlatformBackend();
            using FilePlatformJournalStore store = FilePlatformJournalStore.Open(directory);
            PlatformTransactionJournal foreign = ManualJournal("windows-tun:other-adapter", "scripted plan for other-tun",
                "foreign.route", null, "foreign-new", PlatformTransactionStatus.Applied);
            await store.SaveAsync(foreign);
            backend.State["test:foreign.route"] = "foreign-new";
            backend.WriteLog.Clear();
            FakeWintunDevice device = NewDevice();
            await using var host = new WindowsTunHost(HostTestPackets.Options(backend, device, store: store));

            await host.StartAsync();

            Assert.Equal("foreign-new", backend.State["test:foreign.route"]);
            Assert.Equal(PlatformTransactionStatus.Applied, Assert.IsType<PlatformTransactionJournal>(await store.LoadAsync(foreign.TransactionId)).Status);
            Assert.DoesNotContain(backend.WriteLog, static line => line.Contains("foreign.route", StringComparison.Ordinal));
            await host.StopAsync();
            Assert.Equal("foreign-new", backend.State["test:foreign.route"]);
            Assert.Equal(PlatformTransactionStatus.Applied, Assert.IsType<PlatformTransactionJournal>(await store.LoadAsync(foreign.TransactionId)).Status);
        }
        finally
        {
            DeleteStateDirectory(directory);
        }
    }

    [Fact]
    public async Task Full_ipv4_capture_opts_in_nonprotected_private_ranges_and_keeps_protections_bypassed()
    {
        var backend = new RecordingPlatformBackend();
        FakeWintunDevice device = NewDevice();
        WindowsTunHostOptions options = HostTestPackets.Options(backend, device) with
        {
            Capture = CaptureConfiguration.Split(IpPrefix.Parse("0.0.0.0/0")),
        };
        await using var host = new WindowsTunHost(options);

        await host.StartAsync();

        PlatformTunPlan plan = Assert.Single(backend.Plans);
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("8.8.8.8")));
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("10.1.2.3")));
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("172.16.5.5")));
        // privacy-scan: allow-next-line ip.private reason="Synthetic RFC 1918 fixture used only to verify full-capture planning"
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("192.168.50.50")));
        // privacy-scan: allow-next-line ip.cgnat reason="Synthetic shared-address fixture used only to verify full-capture planning"
        Assert.True(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("100.64.1.1")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("198.51.100.10")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("192.168.1.20")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("192.168.1.255")));
        Assert.False(plan.CapturePlan.Capture.CapturesDestination(IPAddress.Parse("10.77.0.1")));
        string[] bypass = plan.BypassRoutes.Select(static route => route.Prefix.ToString()).ToArray();
        Assert.Contains("198.51.100.10/32", bypass);
        Assert.Contains("192.168.1.20/32", bypass);
        Assert.Contains("192.168.1.255/32", bypass);
        Assert.Contains("10.77.0.1/32", bypass);
        Assert.Equal(ProtectionKind.RelayEndpoint, plan.CapturePlan.Protections.Match(IPAddress.Parse("198.51.100.10"))!.Kind);
        Assert.Equal(ProtectionKind.LocalHost, plan.CapturePlan.Protections.Match(IPAddress.Parse("192.168.1.20"))!.Kind);
        await host.StopAsync();
        Assert.Empty(backend.State);
    }

    [Fact]
    public async Task Invalid_options_are_rejected_before_opening_the_device_or_touching_routes()
    {
        var cases = new (string Code, Func<WindowsTunHostOptions, WindowsTunHostOptions> Mutate)[]
        {
            ("tun.invalid_options", options => options with { InterfaceName = "bad|name" }),
            ("tun.invalid_options", options => options with { Mtu = 575 }),
            ("tun.invalid_options", options => options with { TunnelIPv4Address = IPAddress.Loopback }),
            ("tun.invalid_options", options => options with { OpenTcpFlow = null! }),
            ("tun.invalid_options", options => options with { TcpOptions = new TcpStack.VpnHoodTcpTerminatorOptions { MaxConcurrentConnections = 0 } }),
            ("tun.ipv6_unsupported", options => options with { Capture = CaptureConfiguration.FullTunnel }),
            ("tun.ipv6_unsupported", options => options with { Capture = CaptureConfiguration.Split(IpPrefix.Parse("fd00::/8")) }),
            ("tun.no_capture_routes", options => options with { Capture = CaptureConfiguration.SplitEmpty }),
            ("tun.relay_required", options => options with { RelayEndpoints = [] }),
        };
        foreach ((string code, Func<WindowsTunHostOptions, WindowsTunHostOptions> mutate) in cases)
        {
            var backend = new RecordingPlatformBackend();
            FakeWintunDevice device = NewDevice();
            WindowsTunHostOptions options = mutate(HostTestPackets.Options(backend, device));
            await using var host = new WindowsTunHost(options);

            WindowsTunHostException exception = await Assert.ThrowsAsync<WindowsTunHostException>(() => host.StartAsync());

            Assert.Equal(code, exception.Code);
            Assert.Equal(WindowsTunHostState.Created, host.Status.State);
            Assert.Empty(backend.Plans);
            Assert.Empty(backend.WriteLog);
            Assert.False(device.Disposed);
        }
    }

    [Fact]
    public async Task Run_cancellation_stops_and_rolls_back_routes()
    {
        var backend = new RecordingPlatformBackend();
        FakeWintunDevice device = NewDevice();
        await using var host = new WindowsTunHost(HostTestPackets.Options(backend, device));
        await host.StartAsync();
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        await host.RunAsync(cancellation.Token);

        Assert.True(cancellation.IsCancellationRequested);
        Assert.Equal(WindowsTunHostState.Stopped, host.Status.State);
        Assert.True(device.Disposed);
        Assert.Empty(backend.State);
    }

    [Fact]
    public async Task Real_tcp_terminator_relays_client_bytes_to_injected_flow_and_back_through_device()
    {
        const uint clientInitialSequence = 1_000;
        byte[] request = Encoding.UTF8.GetBytes("GET /tun-slice HTTP/1.1\r\nHost: injected\r\n\r\n");
        byte[] response = Encoding.UTF8.GetBytes("hello-through-the-host-slice");
        var backend = new RecordingPlatformBackend();
        FakeWintunDevice device = NewDevice();
        var flow = new FakeEntryTcpFlow();
        var opened = new TaskCompletionSource<(IPEndPoint Source, IPEndPoint Destination, FakeEntryTcpFlow Flow)>(TaskCreationOptions.RunContinuationsAsynchronously);
        WindowsTunHostOptions options = HostTestPackets.Options(backend, device,
            openFlow: (source, destination, _) =>
            {
                opened.TrySetResult((source, destination, flow));
                return ValueTask.FromResult<IEntryTcpFlow>(flow);
            });
        await using var host = new WindowsTunHost(options);
        await host.StartAsync();

        device.Inject(HostTestPackets.BuildClientPacket(TcpFlags.Syn, clientInitialSequence, acknowledgment: 0));
        byte[] synAckPacket = await device.ReadWrittenAsync();
        HostTestPackets.ParseTcp(synAckPacket, out _, out ParsedTcpSegment synAck);
        Assert.Equal(TcpFlags.Syn | TcpFlags.Ack, synAck.Flags);
        Assert.Equal(HostTestPackets.ServerPort, synAck.SourcePort);
        Assert.Equal(HostTestPackets.ClientPort, synAck.DestinationPort);
        Assert.Equal(clientInitialSequence + 1, synAck.AcknowledgmentNumber);
        uint clientNextSequence = clientInitialSequence + 1;
        uint serverNextSequence = synAck.SequenceNumber + 1;

        device.Inject(HostTestPackets.BuildClientPacket(TcpFlags.Ack, clientNextSequence, serverNextSequence));
        (IPEndPoint source, IPEndPoint destination, FakeEntryTcpFlow acceptedFlow) = await opened.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(new IPEndPoint(HostTestPackets.ClientAddress, HostTestPackets.ClientPort), source);
        Assert.Equal(new IPEndPoint(HostTestPackets.ServerAddress, HostTestPackets.ServerPort), destination);
        Assert.Same(flow, acceptedFlow);

        device.Inject(HostTestPackets.BuildClientPacket(TcpFlags.Psh | TcpFlags.Ack, clientNextSequence, serverNextSequence, request));
        clientNextSequence += (uint)request.Length;
        byte[] requestAtFlow = await flow.ReadClientAsync(request.Length).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(request, requestAtFlow);

        await flow.WriteUpstreamAsync(response);
        using var responseReceived = new MemoryStream();
        while (responseReceived.Length < response.Length)
        {
            byte[] emitted = await device.ReadWrittenAsync();
            HostTestPackets.ParseTcp(emitted, out ParsedIpPacket ip, out ParsedTcpSegment tcp);
            Assert.Equal(IpProtocol.Tcp, ip.Protocol);
            if (tcp.SourcePort != HostTestPackets.ServerPort || tcp.DestinationPort != HostTestPackets.ClientPort || tcp.PayloadLength == 0)
                continue;
            responseReceived.Write(tcp.GetPayload(emitted));
        }
        Assert.Equal(response, responseReceived.ToArray());
        serverNextSequence += (uint)response.Length;

        device.Inject(HostTestPackets.BuildClientPacket(TcpFlags.Ack, clientNextSequence, serverNextSequence));
        await WaitUntilAsync(() =>
        {
            TsubasaSharp.TcpStack.TcpTerminatorStatistics stats = host.Status.Tcp!.Value;
            return stats.AcceptedConnections == 1
                && stats.BytesClientToUpstream == request.Length
                && stats.BytesUpstreamToClient == response.Length
                && stats.EmittedPacketsQueued == stats.EmittedPacketsWritten;
        }, TimeSpan.FromSeconds(5));
        TsubasaSharp.TcpStack.TcpTerminatorStatistics final = host.Status.Tcp!.Value;
        Assert.Equal(1, final.AcceptedConnections);
        Assert.Equal(0, final.FailedConnections);
        Assert.Equal(0, final.HandlerExceptions);
        Assert.Equal(0, final.HandlerTimeouts);
        Assert.Equal(0, final.EmittedPacketsDropped);
        Assert.Equal(0, final.EmittedOverflowDrops);
        Assert.Equal(0, final.EmittedWriteFailures);
        Assert.Equal(request.Length, final.BytesClientToUpstream);
        Assert.Equal(response.Length, final.BytesUpstreamToClient);
        Assert.True(final.EmittedPacketsWritten >= 2);

        await host.StopAsync();
        Assert.Equal(WindowsTunHostState.Stopped, host.Status.State);
        Assert.True(device.Disposed);
        Assert.True(flow.Disposed);
        Assert.Empty(backend.State);
    }

    [Fact]
    public async Task Udp_and_pipeline_protected_destination_tcp_are_dropped_without_emitting_packets()
    {
        var backend = new RecordingPlatformBackend();
        FakeWintunDevice device = NewDevice();
        int openerCalls = 0;
        WindowsTunHostOptions options = HostTestPackets.Options(backend, device,
            openFlow: (_, _, _) =>
            {
                Interlocked.Increment(ref openerCalls);
                return ValueTask.FromResult<IEntryTcpFlow>(new FakeEntryTcpFlow());
            });
        await using var host = new WindowsTunHost(options);
        await host.StartAsync();

        device.Inject(IpPacketWriter.BuildUdp(
            IpVersion.IPv4,
            TsubasaSharp.Client.Net.IpAddress.Parse("10.77.0.1"), 50000,
            TsubasaSharp.Client.Net.IpAddress.Parse("203.0.113.10"), 53,
            [1, 2, 3, 4]));
        device.Inject(IpPacketWriter.BuildTcp(
            IpVersion.IPv4,
            TsubasaSharp.Client.Net.IpAddress.Parse("10.77.0.1"), HostTestPackets.ClientPort,
            TsubasaSharp.Client.Net.IpAddress.Parse("127.0.0.1"), 443,
            sequenceNumber: 1, acknowledgmentNumber: 0, TcpFlags.Syn));
        await Task.Delay(200);

        Assert.Equal(0, device.WrittenPackets);
        Assert.Equal(0, Volatile.Read(ref openerCalls));
        Assert.Equal(0, host.Status.Tcp!.Value.AcceptedConnections);
        Assert.NotNull(host.Status.Pipeline);
        await host.StopAsync();
    }

    internal static PlatformTunPlan BuildPlan(string capture)
    {
        IpPrefix prefix = IpPrefix.Parse(capture);
        ProtectionPolicy protections = ProtectionPolicy.Create(
            relayEndpoints: [IPAddress.Parse("198.51.100.10")],
            localInterfaces: [new LocalInterface(IPAddress.Parse("192.168.1.20"), 24)]);
        CapturePlan capturePlan = CapturePlan.Create(CaptureConfiguration.Split(prefix), protections);
        return PlatformTunPlan.Create(capturePlan,
            new TunInterfaceRequest("ts-tun-test", IPAddress.Parse("10.77.0.1"), ipv6Address: null, mtu: 1500));
    }

    private static PlatformTransactionJournal ManualJournal(
        string transactionId, string description, string keyName, string? original, string applied, PlatformTransactionStatus status) =>
        new()
        {
            TransactionId = transactionId,
            PlatformId = "windows-tun",
            Description = description,
            Status = status,
            Entries = ImmutableArray.Create(new PlatformJournalEntry
            {
                Key = new PlatformResourceKey("test", keyName),
                OriginalValue = original,
                NewValue = applied,
            }),
        };

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
                throw new TimeoutException("The expected host state was not reached in time.");
            await Task.Delay(10);
        }
    }

    private static string CreateStateDirectory()
    {
        string directory = Path.Combine(Path.GetTempPath(), "ts-tun-host-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        return directory;
    }

    private static void DeleteStateDirectory(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
