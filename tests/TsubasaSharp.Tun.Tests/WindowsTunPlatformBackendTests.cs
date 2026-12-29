using System.Collections.Immutable;
using System.Net;
using System.Text;
using System.Text.Json;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Platform;
using TsubasaSharp.Tun.Windows;

namespace TsubasaSharp.Tun.Tests;

public sealed class WindowsTunPlatformBackendTests
{
    private const string PowerShellPath = FakeWindowsPowerShellRunner.PowerShellPath;
    private static readonly IPAddress TunnelAddress = IPAddress.Parse("10.77.0.1");
    private static readonly IpPrefix CapturePrefix = IpPrefix.Parse("203.0.113.0/24");

    private static WindowsTunPlatformBackend Backend(FakeWindowsPowerShellRunner runner, WindowsPlatformOptions? options = null)
        => WindowsTunPlatformBackend.CreateForTesting(runner, PowerShellPath, options);

    private static PlatformTunPlan Plan(CaptureConfiguration? capture = null, TunInterfaceRequest? iface = null)
    {
        CapturePlan capturePlan = CapturePlan.Create(capture ?? CaptureConfiguration.Split(CapturePrefix));
        return PlatformTunPlan.Create(capturePlan, iface ?? new TunInterfaceRequest("ts-tun0", TunnelAddress, null, 1380));
    }

    private static PlatformTunPlan SplitV4Plan() => Plan(CaptureConfiguration.Split(CapturePrefix));

    private static string[] RouteLines(FakeWindowsPowerShellRunner runner)
        => runner.Routes
            .OrderBy(route => route.InterfaceIndex).ThenBy(route => route.DestinationPrefix, StringComparer.Ordinal)
            .ThenBy(route => route.NextHop, StringComparer.Ordinal).ThenBy(route => route.RouteMetric)
            .Select(route => $"{route.DestinationPrefix}|{route.InterfaceIndex}|{route.NextHop}|{route.RouteMetric}|{route.Protocol}")
            .ToArray();

    private static void AssertBaseline(FakeWindowsPowerShellRunner runner, string[] baselineRoutes)
    {
        Assert.Equal(1400, runner.Mtu("ts-tun0"));
        Assert.Equal(75, runner.Metric("ts-tun0"));
        Assert.Empty(runner.AddressStrings(runner.TunIndex));
        Assert.Empty(runner.RoutesFor(runner.TunIndex));
        Assert.Equal(baselineRoutes, RouteLines(runner));
    }

    [Fact]
    public void Journal_ownership_is_scoped_to_the_current_wintun_adapter_alias()
    {
        WindowsTunPlatformBackend backend = Backend(new FakeWindowsPowerShellRunner());
        PlatformTransactionJournal journal = new()
        {
            TransactionId = "windows-tun:ownership",
            PlatformId = "windows-tun",
            Description = "Windows TUN plan for 'ts-tun0'",
            Status = PlatformTransactionStatus.Applied,
            Entries = ImmutableArray.Create(
                new PlatformJournalEntry { Key = new PlatformResourceKey("windows.interface.mtu", "ts-tun0|1400|1380"), OriginalValue = "1400", NewValue = "1380" },
                new PlatformJournalEntry { Key = new PlatformResourceKey("windows.address.v4", "ts-tun0|10.77.0.1/32"), NewValue = "10.77.0.1/32" },
                new PlatformJournalEntry { Key = new PlatformResourceKey("windows.route.v4", "bypass|10.0.0.0/8|Ethernet|192.168.1.1|20"), NewValue = "10.0.0.0/8|Ethernet|192.168.1.1|20|NetMgmt" },
                new PlatformJournalEntry { Key = new PlatformResourceKey("windows.route.v4", "capture|203.0.113.0/24|ts-tun0|0.0.0.0|5"), NewValue = "203.0.113.0/24|ts-tun0|0.0.0.0|5|NetMgmt" }),
        };
        PlatformTransactionJournal bypassOnly = journal with
        {
            Entries = ImmutableArray.Create(new PlatformJournalEntry
            {
                Key = new PlatformResourceKey("windows.route.v4", "bypass|10.0.0.0/8|Ethernet|192.168.1.1|20"),
                NewValue = "10.0.0.0/8|Ethernet|192.168.1.1|20|NetMgmt",
            }),
        };

        Assert.True(backend.OwnsJournal(journal, "ts-tun0"));
        Assert.True(backend.OwnsJournal(journal, "TS-TUN0"));
        Assert.False(backend.OwnsJournal(journal, "ts-tun1"));
        Assert.False(backend.OwnsJournal(journal with { PlatformId = "other" }, "ts-tun0"));
        Assert.False(backend.OwnsJournal(bypassOnly, "ts-tun0"));
    }

    [Fact]
    public async Task Prepare_Ipv4Plan_IsReadOnly_AndOrdersInterfaceThenBypassThenCapture()
    {
        FakeWindowsPowerShellRunner runner = new();
        PlatformTunPlan plan = SplitV4Plan();
        PlatformChangeSet set = await Backend(runner).PrepareAsync(plan);
        PlatformResourceChange[] changes = set.Changes.ToArray();

        Assert.Equal(["snapshot"], runner.Operations);
        Assert.Equal(changes.Length, changes.Select(change => change.Key).Distinct().Count());
        Assert.Equal("windows.interface.mtu", changes[0].Key.Area);
        Assert.Equal("ts-tun0|1400|1380", changes[0].Key.Name);
        Assert.Equal("1380", changes[0].Value);
        Assert.Equal("windows.address.v4", changes[1].Key.Area);
        Assert.Equal("ts-tun0|10.77.0.1/32", changes[1].Key.Name);
        Assert.Equal("10.77.0.1/32", changes[1].Value);
        Assert.Equal("windows.interface.metric", changes[2].Key.Area);
        Assert.Equal("ts-tun0|75|5", changes[2].Key.Name);
        Assert.Equal("5", changes[2].Value);

        PlatformRouteRequirement[] bypassRequirements = plan.BypassRoutes.Where(route => route.Prefix.IsIPv4).ToArray();
        PlatformResourceChange[] bypassChanges = changes.Where(change => change.Key.Area == "windows.route.v4" && change.Key.Name.StartsWith("bypass|", StringComparison.Ordinal)).ToArray();
        PlatformResourceChange[] captureChanges = changes.Where(change => change.Key.Area == "windows.route.v4" && change.Key.Name.StartsWith("capture|", StringComparison.Ordinal)).ToArray();
        Assert.Equal(bypassRequirements.Length, bypassChanges.Length);
        Assert.Equal(plan.CaptureRoutes.Length, captureChanges.Length);
        int lastBypassIndex = Array.FindLastIndex(changes, change => change.Key.Area == "windows.route.v4" && change.Key.Name.StartsWith("bypass|", StringComparison.Ordinal));
        int firstCaptureIndex = Array.FindIndex(changes, change => change.Key.Area == "windows.route.v4" && change.Key.Name.StartsWith("capture|", StringComparison.Ordinal));
        Assert.True(lastBypassIndex >= 0 && firstCaptureIndex > lastBypassIndex, "Every bypass route must precede every capture route.");

        foreach (PlatformRouteRequirement bypass in bypassRequirements)
        {
            string expectedKey = $"bypass|{bypass.Prefix}|Ethernet|192.0.2.1|1";
            PlatformResourceChange change = Assert.Single(bypassChanges, candidate => candidate.Key.Name == expectedKey);
            Assert.Equal($"{bypass.Prefix}|Ethernet|192.0.2.1|1|NetMgmt", change.Value);
        }
        foreach (PlatformRouteRequirement capture in plan.CaptureRoutes)
        {
            string expectedKey = $"capture|{capture.Prefix}|ts-tun0|0.0.0.0|1";
            PlatformResourceChange change = Assert.Single(captureChanges, candidate => candidate.Key.Name == expectedKey);
            Assert.Equal($"{capture.Prefix}|ts-tun0|0.0.0.0|1|NetMgmt", change.Value);
        }

        Assert.Contains("Windows TUN plan", set.Description, StringComparison.Ordinal);
        AssertBaseline(runner, RouteLines(new FakeWindowsPowerShellRunner()));
        Assert.Empty(runner.AddressStrings(runner.TunIndex));
        Assert.Empty(runner.RoutesFor(runner.TunIndex));
        Assert.Equal(1400, runner.Mtu("ts-tun0"));
        Assert.Equal(75, runner.Metric("ts-tun0"));
    }

    [Fact]
    public async Task Prepare_NoCaptureV4Plan_EmitsOnlyInterfaceResourcesAndNeverUsesBypassRoutes()
    {
        FakeWindowsPowerShellRunner runner = new();
        PlatformChangeSet set = await Backend(runner).PrepareAsync(Plan(CaptureConfiguration.SplitEmpty));
        Assert.Equal(["windows.interface.mtu", "windows.address.v4"], set.Changes.Select(change => change.Key.Area).ToArray());
        Assert.Equal(["snapshot"], runner.Operations);
    }

    [Fact]
    public async Task Transaction_ApplyRollbackAndRepeatedWrites_RestoreBaselineIdempotently()
    {
        FakeWindowsPowerShellRunner runner = new();
        string[] baselineRoutes = RouteLines(runner);
        PlatformTunPlan plan = SplitV4Plan();
        WindowsTunPlatformBackend backend = Backend(runner);
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(backend, store);

        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        Assert.All(runner.Operations, operation => Assert.Equal("snapshot", operation));
        Assert.Equal(PlatformTransactionStatus.Prepared, prepared.Journal.Status);

        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);
        Assert.Equal(1380, runner.Mtu("ts-tun0"));
        Assert.Equal(5, runner.Metric("ts-tun0"));
        Assert.Equal(["10.77.0.1/32"], runner.AddressStrings(runner.TunIndex));
        Assert.Equal(plan.CaptureRoutes.Length, runner.RoutesFor(runner.TunIndex).Length);
        FakeWindowsRoute capture = Assert.Single(runner.RoutesFor(runner.TunIndex));
        Assert.Equal("203.0.113.0/24", capture.DestinationPrefix);
        Assert.Equal("0.0.0.0", capture.NextHop);
        Assert.Equal(1, capture.RouteMetric);
        Assert.Equal("NetMgmt", capture.Protocol);
        PlatformRouteRequirement[] bypassRequirements = plan.BypassRoutes.Where(route => route.Prefix.IsIPv4).ToArray();
        Assert.Equal(2 + bypassRequirements.Length + plan.CaptureRoutes.Length, runner.Routes.Count);
        Assert.Contains(runner.Routes, route => route.DestinationPrefix == "0.0.0.0/0" && route.InterfaceIndex == 7 && route.NextHop == "192.0.2.1" && route.RouteMetric == 0 && route.Protocol == "Dhcp");
        foreach (PlatformRouteRequirement bypass in bypassRequirements)
        {
            Assert.Contains(runner.Routes, route => route.DestinationPrefix == bypass.Prefix.ToString() && route.InterfaceIndex == 7 && route.NextHop == "192.0.2.1" && route.RouteMetric == 1 && route.Protocol == "NetMgmt");
        }
        PlatformTransactionJournal persisted = (await store.LoadAsync(prepared.TransactionId))!;
        Assert.Equal(PlatformTransactionStatus.Applied, persisted.Status);

        int afterApply = runner.Operations.Count;
        foreach (PlatformJournalEntry entry in applied.Entries)
        {
            await backend.WriteAsync(entry.Key, entry.NewValue);
        }
        Assert.All(runner.Operations.Skip(afterApply), operation => Assert.Equal("snapshot", operation));

        PlatformTransactionJournal rolledBack = await manager.RollbackAsync(applied);
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        AssertBaseline(runner, baselineRoutes);
        Assert.Equal(PlatformTransactionStatus.RolledBack, (await store.LoadAsync(prepared.TransactionId))!.Status);

        int afterRollback = runner.Operations.Count;
        for (int index = applied.Entries.Length - 1; index >= 0; index--)
        {
            PlatformJournalEntry entry = applied.Entries[index];
            await backend.WriteAsync(entry.Key, entry.OriginalValue);
        }
        Assert.All(runner.Operations.Skip(afterRollback), operation => Assert.Equal("snapshot", operation));
        AssertBaseline(runner, baselineRoutes);

        PlatformTunTransaction next = await manager.PrepareAsync(plan);
        Assert.Equal(PlatformTransactionStatus.Prepared, next.Journal.Status);
        AssertBaseline(runner, baselineRoutes);
    }

    [Fact]
    public async Task Prepare_RefusesIpv6AndUnsupportedInterfacesBeforeAnyMutation()
    {
        FakeWindowsPowerShellRunner runner = new();
        WindowsTunPlatformBackend backend = Backend(runner);
        PlatformTunPlan ipv6AddressPlan = Plan(iface: new TunInterfaceRequest("ts-tun0", TunnelAddress, IPAddress.Parse("fd00:77::1"), 1380));
        WindowsPlatformBackendException addressException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await backend.PrepareAsync(ipv6AddressPlan));
        Assert.Equal("unsupported.ipv6", addressException.Operation);
        Assert.Empty(runner.Requests);

        PlatformTunPlan ipv6RoutePlan = Plan(CaptureConfiguration.Split(IpPrefix.Parse("2001:db8::/48")));
        WindowsPlatformBackendException routeException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await backend.PrepareAsync(ipv6RoutePlan));
        Assert.Equal("unsupported.ipv6", routeException.Operation);
        Assert.Empty(runner.Requests);

        Assert.Throws<ArgumentException>(() => WindowsTunPlatformBackend.CreateForTesting(runner, "powershell.exe"));
        Assert.Throws<ArgumentException>(() => WindowsTunPlatformBackend.CreateForTesting(runner, @"C:\bad" + "\n" + "path"));
        Assert.Throws<ArgumentOutOfRangeException>(() => Backend(runner, new WindowsPlatformOptions { TunInterfaceMetric = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => Backend(runner, new WindowsPlatformOptions { CaptureRouteMetric = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => Backend(runner, new WindowsPlatformOptions { BypassRouteMetric = 65536 }));

        runner.Adapters.Single(adapter => adapter.Name == "ts-tun0").Description = "Intel(R) Ethernet Test Adapter";
        WindowsPlatformBackendException kindException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await Backend(runner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("interface.kind", kindException.Operation);
        Assert.All(runner.Operations, operation => Assert.Equal("snapshot", operation));
    }

    [Fact]
    public async Task Prepare_RefusesAddressRouteAndBypassCollisionsAndMissingPhysicalPath()
    {
        FakeWindowsPowerShellRunner addressRunner = new();
        addressRunner.Addresses.Add(new FakeWindowsAddress { InterfaceIndex = addressRunner.TunIndex, Address = IPAddress.Parse("198.51.100.44"), PrefixLength = 24 });
        WindowsPlatformBackendException addressException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await Backend(addressRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("address.collision", addressException.Operation);
        Assert.All(addressRunner.Operations, operation => Assert.Equal("snapshot", operation));

        FakeWindowsPowerShellRunner captureRouteRunner = new();
        captureRouteRunner.Routes.Add(new FakeWindowsRoute { DestinationPrefix = CapturePrefix.ToString(), InterfaceIndex = captureRouteRunner.TunIndex, NextHop = "0.0.0.0", RouteMetric = 7, Protocol = "NetMgmt" });
        WindowsPlatformBackendException captureException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await Backend(captureRouteRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("route.collision", captureException.Operation);

        FakeWindowsPowerShellRunner overlappingBypassRunner = new();
        overlappingBypassRunner.Routes.Add(new FakeWindowsRoute { DestinationPrefix = SplitV4Plan().BypassRoutes.First(route => route.Prefix.IsIPv4).Prefix.ToString(), InterfaceIndex = overlappingBypassRunner.TunIndex, NextHop = "0.0.0.0", RouteMetric = 1, Protocol = "NetMgmt" });
        WindowsPlatformBackendException overlapException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await Backend(overlappingBypassRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("route.collision", overlapException.Operation);

        FakeWindowsPowerShellRunner existingBypassRunner = new();
        existingBypassRunner.Routes.Add(new FakeWindowsRoute { DestinationPrefix = SplitV4Plan().BypassRoutes.First(route => route.Prefix.IsIPv4).Prefix.ToString(), InterfaceIndex = 7, NextHop = "192.0.2.1", RouteMetric = 90, Protocol = "NetMgmt" });
        WindowsPlatformBackendException bypassException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await Backend(existingBypassRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("route.collision", bypassException.Operation);

        FakeWindowsPowerShellRunner noDefaultRunner = new();
        noDefaultRunner.Routes.RemoveAll(route => route.DestinationPrefix == "0.0.0.0/0");
        WindowsPlatformBackendException noDefault = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await Backend(noDefaultRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("route.no-physical-default", noDefault.Operation);

        FakeWindowsPowerShellRunner ambiguousRunner = new();
        ambiguousRunner.Routes.Add(new FakeWindowsRoute { DestinationPrefix = "0.0.0.0/0", InterfaceIndex = 7, NextHop = "198.51.100.1", RouteMetric = 0, Protocol = "NetMgmt" });
        WindowsPlatformBackendException ambiguous = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await Backend(ambiguousRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("route.ambiguous-default", ambiguous.Operation);

        FakeWindowsPowerShellRunner metricConflictRunner = new();
        metricConflictRunner.PhysicalInterface.InterfaceMetric = 1;
        metricConflictRunner.Routes.Add(new FakeWindowsRoute { DestinationPrefix = CapturePrefix.ToString(), InterfaceIndex = 7, NextHop = "192.0.2.1", RouteMetric = 0, Protocol = "NetMgmt" });
        WindowsPlatformBackendException metricConflict = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await Backend(metricConflictRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("route.metric-conflict", metricConflict.Operation);

        FakeWindowsPowerShellRunner otherWintunRunner = new();
        otherWintunRunner.Adapters.Add(new FakeWindowsAdapter { Name = "other-wintun", InterfaceIndex = 43, Description = "Wintun Userspace Tunnel", Status = "Up" });
        otherWintunRunner.IpInterfaces.Add(new FakeWindowsIpInterface { InterfaceIndex = 43, Alias = "other-wintun", NlMtuBytes = 1500, InterfaceMetric = 1 });
        otherWintunRunner.Routes.Add(new FakeWindowsRoute { DestinationPrefix = "0.0.0.0/0", InterfaceIndex = 43, NextHop = "0.0.0.0", RouteMetric = 0, Protocol = "NetMgmt" });
        WindowsPlatformBackendException wintunPath = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await Backend(otherWintunRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("route.physical-is-wintun", wintunPath.Operation);
    }

    [Fact]
    public async Task Write_RefusesForeignChangesToMtuMetricAddressAndRoutes()
    {
        FakeWindowsPowerShellRunner mtuRunner = new();
        WindowsTunPlatformBackend mtuBackend = Backend(mtuRunner);
        PlatformResourceChange mtu = (await mtuBackend.PrepareAsync(SplitV4Plan())).Changes.Single(change => change.Key.Area == "windows.interface.mtu");
        mtuRunner.TunInterface.NlMtuBytes = 1500;
        WindowsPlatformBackendException mtuException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await mtuBackend.WriteAsync(mtu.Key, mtu.Value));
        Assert.Equal("write.mtu-collision", mtuException.Operation);
        Assert.Equal(1500, mtuRunner.Mtu("ts-tun0"));

        FakeWindowsPowerShellRunner metricRunner = new();
        WindowsTunPlatformBackend metricBackend = Backend(metricRunner);
        PlatformResourceChange metric = (await metricBackend.PrepareAsync(SplitV4Plan())).Changes.Single(change => change.Key.Area == "windows.interface.metric");
        metricRunner.TunInterface.InterfaceMetric = 25;
        WindowsPlatformBackendException metricException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await metricBackend.WriteAsync(metric.Key, metric.Value));
        Assert.Equal("write.metric-collision", metricException.Operation);
        Assert.Equal(25, metricRunner.Metric("ts-tun0"));

        FakeWindowsPowerShellRunner addressRunner = new();
        WindowsTunPlatformBackend addressBackend = Backend(addressRunner);
        PlatformResourceChange address = (await addressBackend.PrepareAsync(SplitV4Plan())).Changes.Single(change => change.Key.Area == "windows.address.v4");
        addressRunner.Addresses.Add(new FakeWindowsAddress { InterfaceIndex = addressRunner.TunIndex, Address = IPAddress.Parse("198.51.100.44"), PrefixLength = 24 });
        WindowsPlatformBackendException addressException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await addressBackend.WriteAsync(address.Key, address.Value));
        Assert.Equal("write.address-collision", addressException.Operation);
        Assert.Equal(["198.51.100.44/24"], addressRunner.AddressStrings(addressRunner.TunIndex));

        FakeWindowsPowerShellRunner routeRunner = new();
        WindowsTunPlatformBackend routeBackend = Backend(routeRunner);
        PlatformResourceChange route = (await routeBackend.PrepareAsync(SplitV4Plan())).Changes.Single(change => change.Key.Area == "windows.route.v4" && change.Key.Name.StartsWith("capture|", StringComparison.Ordinal));
        routeRunner.Routes.Add(new FakeWindowsRoute { DestinationPrefix = CapturePrefix.ToString(), InterfaceIndex = routeRunner.TunIndex, NextHop = "203.0.113.1", RouteMetric = 20, Protocol = "NetMgmt" });
        WindowsPlatformBackendException routeException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await routeBackend.WriteAsync(route.Key, route.Value));
        Assert.Equal("write.route-collision", routeException.Operation);
        Assert.DoesNotContain(routeRunner.Routes, existing => existing.NextHop == "0.0.0.0" && existing.InterfaceIndex == routeRunner.TunIndex);

        FakeWindowsPowerShellRunner priorityRunner = new();
        WindowsTunPlatformBackend priorityBackend = Backend(priorityRunner);
        PlatformResourceChange priorityRoute = (await priorityBackend.PrepareAsync(SplitV4Plan())).Changes.Single(change => change.Key.Area == "windows.route.v4" && change.Key.Name.StartsWith("capture|", StringComparison.Ordinal));
        await priorityBackend.WriteAsync(priorityRoute.Key, priorityRoute.Value);
        priorityRunner.PhysicalInterface.InterfaceMetric = 1;
        priorityRunner.Routes.Add(new FakeWindowsRoute { DestinationPrefix = CapturePrefix.ToString(), InterfaceIndex = 7, NextHop = "192.0.2.1", RouteMetric = 0, Protocol = "NetMgmt" });
        WindowsPlatformBackendException priorityException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await priorityBackend.WriteAsync(priorityRoute.Key, priorityRoute.Value));
        Assert.Equal("route.metric-conflict", priorityException.Operation);
    }

    [Fact]
    public async Task Apply_PartialFailureAfterBypassRoutes_CompensatesAllOwnedWrites()
    {
        FakeWindowsPowerShellRunner runner = new();
        string[] baselineRoutes = RouteLines(runner);
        PlatformTunPlan plan = SplitV4Plan();
        WindowsTunPlatformBackend backend = Backend(runner);
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(backend, store);
        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        int remainingFailures = 1;
        runner.Interceptor = (_, request) =>
        {
            if (remainingFailures > 0 && request.Operation == "addRoute"
                && request.Payload.GetProperty("destinationPrefix").GetString() == CapturePrefix.ToString()
                && request.Payload.GetProperty("ifIndex").GetInt32() == runner.TunIndex)
            {
                remainingFailures--;
                return new CommandResult(2, "", "injected capture route add failure");
            }
            return null;
        };

        WindowsPlatformBackendException exception = await Assert.ThrowsAsync<WindowsPlatformBackendException>(async () => await manager.ApplyAsync(prepared));

        Assert.Equal("route.capture-add", exception.Operation);
        Assert.Equal(2, exception.ExitCode);
        Assert.Contains("injected capture route add failure", exception.Message, StringComparison.Ordinal);
        Assert.Equal(0, remainingFailures);
        Assert.Equal(PlatformTransactionStatus.RolledBack, (await store.LoadAsync(prepared.TransactionId))!.Status);
        AssertBaseline(runner, baselineRoutes);
        Assert.Contains("addRoute", runner.Operations);
        Assert.Contains("removeRoute", runner.Operations);
        Assert.DoesNotContain(runner.Routes, route => route.DestinationPrefix == CapturePrefix.ToString());
    }

    [Fact]
    public async Task Recovery_FromApplyingPartialWrites_RestoresBaselineAcrossNewCoordinator()
    {
        FakeWindowsPowerShellRunner runner = new();
        string[] baselineRoutes = RouteLines(runner);
        PlatformTunPlan plan = SplitV4Plan();
        WindowsTunPlatformBackend backend = Backend(runner);
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager first = new(backend, store);
        PlatformTunTransaction prepared = await first.PrepareAsync(plan);
        PlatformTransactionJournal interrupted = prepared.Journal with { Status = PlatformTransactionStatus.Applying };
        await store.SaveAsync(interrupted);
        for (int index = 0; index < 4; index++)
        {
            PlatformJournalEntry entry = interrupted.Entries[index];
            await backend.WriteAsync(entry.Key, entry.NewValue);
        }
        Assert.Equal(1380, runner.Mtu("ts-tun0"));
        Assert.Equal(5, runner.Metric("ts-tun0"));
        Assert.Equal(["10.77.0.1/32"], runner.AddressStrings(runner.TunIndex));
        Assert.Equal(3, runner.RoutesFor(7).Length);

        PlatformTunTransactionManager restarted = new(Backend(runner), store);
        PlatformRecoveryReport report = await restarted.RecoverAsync();

        Assert.True(report.IsComplete);
        Assert.Equal([prepared.TransactionId], report.RecoveredTransactionIds.ToArray());
        Assert.Empty(report.UnresolvedTransactionIds);
        AssertBaseline(runner, baselineRoutes);
        Assert.Equal(PlatformTransactionStatus.RolledBack, (await store.LoadAsync(prepared.TransactionId))!.Status);
        PlatformRecoveryReport second = await restarted.RecoverAsync();
        Assert.True(second.IsComplete);
        Assert.Empty(second.RecoveredTransactionIds);
        AssertBaseline(runner, baselineRoutes);
    }

    [Fact]
    public async Task RollbackFailure_LeavesJournalForRecovery_ThenRecoveryRestores_AndCommittedJournalStaysActive()
    {
        FakeWindowsPowerShellRunner runner = new();
        string[] baselineRoutes = RouteLines(runner);
        PlatformTunPlan plan = SplitV4Plan();
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(Backend(runner), store);
        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);

        PlatformTunTransactionManager restarted = new(Backend(runner), store);
        PlatformRecoveryReport committedReport = await restarted.RecoverAsync();
        Assert.True(committedReport.IsComplete);
        Assert.Empty(committedReport.RecoveredTransactionIds);
        Assert.Equal(PlatformTransactionStatus.Applied, (await store.LoadAsync(prepared.TransactionId))!.Status);
        Assert.Equal(1380, runner.Mtu("ts-tun0"));

        int remainingFailures = 1;
        runner.Interceptor = (_, request) =>
        {
            if (remainingFailures > 0 && request.Operation == "removeAddress")
            {
                remainingFailures--;
                return new CommandResult(2, "", "injected address cleanup failure");
            }
            return null;
        };

        PlatformTransactionRollbackException exception = await Assert.ThrowsAsync<PlatformTransactionRollbackException>(async () => await restarted.RollbackAsync(applied));

        Assert.Equal(applied.TransactionId, exception.TransactionId);
        Assert.Contains("Rollback could not restore", exception.Message, StringComparison.Ordinal);
        Assert.Equal(0, remainingFailures);
        PlatformTransactionJournal failed = (await store.LoadAsync(prepared.TransactionId))!;
        Assert.Equal(PlatformTransactionStatus.RollbackFailed, failed.Status);
        Assert.Equal(["10.77.0.1/32"], runner.AddressStrings(runner.TunIndex));
        Assert.Equal(1380, runner.Mtu("ts-tun0"));
        Assert.Equal(75, runner.Metric("ts-tun0"));
        Assert.Empty(runner.RoutesFor(runner.TunIndex));
        Assert.Equal(2, runner.RoutesFor(7).Length);

        PlatformRecoveryReport report = await restarted.RecoverAsync();

        Assert.True(report.IsComplete);
        Assert.Equal([prepared.TransactionId], report.RecoveredTransactionIds.ToArray());
        Assert.Empty(report.UnresolvedTransactionIds);
        Assert.Empty(report.Failures);
        AssertBaseline(runner, baselineRoutes);
        Assert.Equal(PlatformTransactionStatus.RolledBack, (await store.LoadAsync(prepared.TransactionId))!.Status);
        PlatformRecoveryReport second = await restarted.RecoverAsync();
        Assert.True(second.IsComplete);
        Assert.Empty(second.RecoveredTransactionIds);
        AssertBaseline(runner, baselineRoutes);
    }

    [Fact]
    public async Task Prepare_ManagerRefusesBaselineChangeBeforeJournaling()
    {
        foreach (int replacement in new[] { 1450, 1380 })
        {
            FakeWindowsPowerShellRunner runner = new();
            int snapshots = 0;
            runner.Interceptor = (_, request) =>
            {
                if (request.Operation == "snapshot" && ++snapshots == 2)
                {
                    runner.TunInterface.NlMtuBytes = replacement;
                }
                return null;
            };
            InMemoryPlatformJournalStore store = new();
            PlatformTunTransactionManager manager = new(Backend(runner), store);

            WindowsPlatformBackendException exception = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
                async () => await manager.PrepareAsync(SplitV4Plan()));

            Assert.Equal("read.mtu-collision", exception.Operation);
            Assert.Equal(replacement, runner.Mtu("ts-tun0"));
            Assert.Empty(await store.LoadIncompleteAsync());
            Assert.All(runner.Operations, operation => Assert.Equal("snapshot", operation));
        }
    }

    [Theory]
    [InlineData("Get-NetAdapter")]
    [InlineData("Get-NetIPInterface")]
    [InlineData("Get-NetIPAddress")]
    [InlineData("Get-NetRoute")]
    public async Task Prepare_SurfacesSnapshotQueryFailures(string cmdlet)
    {
        FakeWindowsPowerShellRunner runner = new();
        runner.Interceptor = (_, request) => request.Operation == "snapshot"
            ? new CommandResult(1, "", cmdlet + " failed")
            : null;

        WindowsPlatformBackendException exception = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await Backend(runner).PrepareAsync(SplitV4Plan()));

        Assert.Equal("snapshot.read", exception.Operation);
        Assert.Equal(1, exception.ExitCode);
        Assert.Contains(cmdlet + " failed", exception.Message, StringComparison.Ordinal);
        Assert.Equal(["snapshot"], runner.Operations);
    }

    [Fact]
    public async Task Read_DeserializesRealPowerShellShape_NumericProtocolsAndNlMtu()
    {
        FakeWindowsPowerShellRunner runner = new();
        const string snapshot = """
            {
              "adapters": [
                {"Name":"Ethernet","InterfaceIndex":7,"InterfaceDescription":"Intel(R) Ethernet Test Adapter","Status":"Up"},
                {"Name":"ts-tun0","InterfaceIndex":42,"InterfaceDescription":"Wintun Userspace Tunnel","Status":"Up"}
              ],
              "ipInterfaces": [
                {"InterfaceIndex":7,"InterfaceAlias":"Ethernet","NlMtu":4294967295,"InterfaceMetric":25,"ConnectionState":"Connected"},
                {"InterfaceIndex":42,"InterfaceAlias":"ts-tun0","NlMtu":1400,"InterfaceMetric":75,"ConnectionState":"Connected"}
              ],
              "addresses": [
                {"InterfaceIndex":7,"IPAddress":"192.0.2.2","PrefixLength":24}
              ],
              "routes": [
                {"DestinationPrefix":"0.0.0.0/0","InterfaceIndex":7,"NextHop":"192.0.2.1","RouteMetric":0,"Protocol":19},
                {"DestinationPrefix":"192.0.2.0/24","InterfaceIndex":7,"NextHop":"0.0.0.0","RouteMetric":256,"Protocol":2},
                {"DestinationPrefix":"198.51.100.0/24","InterfaceIndex":7,"NextHop":"192.0.2.1","RouteMetric":3,"Protocol":3}
              ]
            }
            """;
        runner.Interceptor = (_, request) => request.Operation == "snapshot" ? new CommandResult(0, snapshot, "") : null;

        string? value = await Backend(runner).ReadAsync(new PlatformResourceKey("windows.interface.mtu", "ts-tun0|1400|1380"));

        Assert.Equal("1400", value);
        Assert.Equal(["snapshot"], runner.Operations);

        FakeWindowsPowerShellRunner largeMtuRunner = new();
        largeMtuRunner.PhysicalInterface.NlMtuBytes = 65536;
        PlatformChangeSet set = await Backend(largeMtuRunner).PrepareAsync(SplitV4Plan());
        Assert.NotEmpty(set.Changes);

        FakeWindowsPowerShellRunner invalidTunMtuRunner = new();
        invalidTunMtuRunner.TunInterface.NlMtuBytes = 65536;
        WindowsPlatformBackendException invalidMtu = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await Backend(invalidTunMtuRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("interface.mtu-invalid", invalidMtu.Operation);
    }

    [Fact]
    public async Task PrepareAndWrite_RefuseMoreSpecificRoutesOnForeignInterfaces()
    {
        IpPrefix captureMoreSpecific = IpPrefix.Create(CapturePrefix.Network, CapturePrefix.PrefixLength + 1);
        FakeWindowsPowerShellRunner captureRunner = new();
        captureRunner.Routes.Add(new FakeWindowsRoute { DestinationPrefix = captureMoreSpecific.ToString(), InterfaceIndex = 7, NextHop = "192.0.2.1", RouteMetric = 0, Protocol = "NetMgmt" });
        WindowsPlatformBackendException captureException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await Backend(captureRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("route.specificity-conflict", captureException.Operation);
        Assert.All(captureRunner.Operations, operation => Assert.Equal("snapshot", operation));

        IpPrefix bypass = SplitV4Plan().BypassRoutes.First(route => route.Prefix.IsIPv4).Prefix;
        Assert.True(bypass.PrefixLength < 32);
        IpPrefix bypassMoreSpecific = IpPrefix.Create(bypass.Network, bypass.PrefixLength + 1);
        FakeWindowsPowerShellRunner bypassRunner = new();
        bypassRunner.Adapters.Add(new FakeWindowsAdapter { Name = "other-wintun", InterfaceIndex = 43, Description = "Wintun Userspace Tunnel", Status = "Up" });
        bypassRunner.IpInterfaces.Add(new FakeWindowsIpInterface { InterfaceIndex = 43, Alias = "other-wintun", NlMtuBytes = 1500, InterfaceMetric = 1 });
        bypassRunner.Routes.Add(new FakeWindowsRoute { DestinationPrefix = bypassMoreSpecific.ToString(), InterfaceIndex = 43, NextHop = "0.0.0.0", RouteMetric = 0, Protocol = "NetMgmt" });
        WindowsPlatformBackendException bypassException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await Backend(bypassRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("route.specificity-conflict", bypassException.Operation);

        FakeWindowsPowerShellRunner writeRunner = new();
        WindowsTunPlatformBackend writeBackend = Backend(writeRunner);
        PlatformResourceChange capture = (await writeBackend.PrepareAsync(SplitV4Plan()))
            .Changes.Single(change => change.Key.Area == "windows.route.v4" && change.Key.Name.StartsWith("capture|", StringComparison.Ordinal));
        writeRunner.Routes.Add(new FakeWindowsRoute { DestinationPrefix = captureMoreSpecific.ToString(), InterfaceIndex = 7, NextHop = "192.0.2.1", RouteMetric = 0, Protocol = "NetMgmt" });
        WindowsPlatformBackendException writeException = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await writeBackend.WriteAsync(capture.Key, capture.Value));
        Assert.Equal("route.specificity-conflict", writeException.Operation);
        Assert.DoesNotContain(writeRunner.Routes, route => route.InterfaceIndex == writeRunner.TunIndex && route.DestinationPrefix == CapturePrefix.ToString());
    }

    [Fact]
    public async Task PrepareAndWrite_RequireActiveTunAndPhysicalPath_ButAllowCleanup()
    {
        FakeWindowsPowerShellRunner disconnectedTunRunner = new();
        disconnectedTunRunner.TunInterface.ConnectionState = "Disconnected";
        WindowsPlatformBackendException tunState = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await Backend(disconnectedTunRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("interface.not-connected", tunState.Operation);
        Assert.All(disconnectedTunRunner.Operations, operation => Assert.Equal("snapshot", operation));

        FakeWindowsPowerShellRunner disconnectedPhysicalRunner = new();
        disconnectedPhysicalRunner.PhysicalInterface.ConnectionState = "Disconnected";
        WindowsPlatformBackendException physicalState = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await Backend(disconnectedPhysicalRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("route.physical-not-active", physicalState.Operation);

        FakeWindowsPowerShellRunner downPhysicalAdapterRunner = new();
        downPhysicalAdapterRunner.Adapters.Single(adapter => adapter.Name == "Ethernet").Status = "Disconnected";
        WindowsPlatformBackendException physicalStatus = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await Backend(downPhysicalAdapterRunner).PrepareAsync(SplitV4Plan()));
        Assert.Equal("route.physical-not-active", physicalStatus.Operation);

        FakeWindowsPowerShellRunner writeRunner = new();
        WindowsTunPlatformBackend writeBackend = Backend(writeRunner);
        PlatformChangeSet changes = await writeBackend.PrepareAsync(SplitV4Plan());
        PlatformResourceChange mtu = changes.Changes.Single(change => change.Key.Area == "windows.interface.mtu");
        PlatformResourceChange bypass = changes.Changes.First(change => change.Key.Area == "windows.route.v4" && change.Key.Name.StartsWith("bypass|", StringComparison.Ordinal));
        writeRunner.TunInterface.ConnectionState = "Disconnected";
        WindowsPlatformBackendException mtuInactive = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await writeBackend.WriteAsync(mtu.Key, mtu.Value));
        Assert.Equal("write.mtu.interface-not-active", mtuInactive.Operation);
        Assert.Equal(1400, writeRunner.Mtu("ts-tun0"));
        writeRunner.TunInterface.ConnectionState = "Connected";
        writeRunner.PhysicalInterface.ConnectionState = "Disconnected";
        WindowsPlatformBackendException bypassInactive = await Assert.ThrowsAsync<WindowsPlatformBackendException>(
            async () => await writeBackend.WriteAsync(bypass.Key, bypass.Value));
        Assert.Equal("write.route.interface-not-active", bypassInactive.Operation);
        Assert.Equal(2, writeRunner.Routes.Count);

        FakeWindowsPowerShellRunner rollbackRunner = new();
        string[] baselineRoutes = RouteLines(rollbackRunner);
        PlatformTunTransactionManager manager = new(Backend(rollbackRunner), new InMemoryPlatformJournalStore());
        PlatformTunTransaction prepared = await manager.PrepareAsync(SplitV4Plan());
        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        rollbackRunner.TunInterface.ConnectionState = "Disconnected";
        rollbackRunner.Adapters.Single(adapter => adapter.Name == "Ethernet").Status = "Disconnected";
        PlatformTransactionJournal rolledBack = await manager.RollbackAsync(applied);
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        AssertBaseline(rollbackRunner, baselineRoutes);
    }

    [Fact]
    public async Task Rollback_WithUnchangedMtuAndMetric_SucceedsAfterTheTunAndPhysicalPathBecomeInactive()
    {
        FakeWindowsPowerShellRunner runner = new();
        string[] baselineRoutes = RouteLines(runner);
        PlatformTunPlan plan = Plan(iface: new TunInterfaceRequest("ts-tun0", TunnelAddress, null, 1400));
        WindowsPlatformOptions options = new() { TunInterfaceMetric = 9999 };
        PlatformTunTransactionManager manager = new(Backend(runner, options), new InMemoryPlatformJournalStore());
        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        Assert.Equal(1400, runner.Mtu("ts-tun0"));
        Assert.Equal(75, runner.Metric("ts-tun0"));

        // Both scalar entries were no-ops, so rollback must not require the interface to be active.
        runner.TunInterface.ConnectionState = "Disconnected";
        runner.Adapters.Single(adapter => adapter.Name == "Ethernet").Status = "Disconnected";
        PlatformTransactionJournal rolledBack = await manager.RollbackAsync(applied);
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        AssertBaseline(runner, baselineRoutes);
    }

    [Fact]
    public async Task CommandSurface_UsesInjectedAbsolutePowerShellAndEncodedRequestsOnly()
    {
        FakeWindowsPowerShellRunner runner = new();
        await Backend(runner).PrepareAsync(SplitV4Plan());
        CommandRequest request = Assert.Single(runner.Requests);
        Assert.Equal(PowerShellPath, request.ExecutablePath);
        Assert.Equal(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"], request.Arguments.Take(6).ToArray());
        Assert.Equal(7, request.Arguments.Length);
        Assert.DoesNotContain("-Command", request.Arguments);
        Assert.DoesNotContain("-File", request.Arguments);
        string script = Encoding.Unicode.GetString(Convert.FromBase64String(request.Arguments[6]));
        Assert.DoesNotContain("-ErrorAction SilentlyContinue", script, StringComparison.Ordinal);
        Assert.Contains("Select-Object InterfaceIndex, InterfaceAlias, NlMtu, InterfaceMetric", script, StringComparison.Ordinal);
        Assert.Contains("Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop", script, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => new CommandRequest("powershell.exe", ["-NoLogo"]));
        CommandRequest windowsPath = new(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", ["-NoLogo"]);
        Assert.Equal(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", windowsPath.ExecutablePath);
        Assert.Equal(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo", windowsPath.Display);
    }
}
