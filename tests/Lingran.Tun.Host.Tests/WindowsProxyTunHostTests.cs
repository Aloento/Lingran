using System.Net;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Platform;
using Lingran.SplitTun.Protection;
using Lingran.SplitTun.Routing;
using Lingran.Tun.Host.Platforms.Windows;
using Lingran.Tun.Windows;

namespace Lingran.Tun.Host.Tests;

/// <summary>
/// Drives the moved Windows NetTCPIP backend through ProxyTunHost with a stateful fake PowerShell runner.
/// No PowerShell process, Wintun adapter, route table or firewall rule on the host is touched.
/// </summary>
public sealed class WindowsProxyTunHostTests
{
    [Fact]
    public async Task Windows_net_tcpip_backend_plans_dual_stack_split_and_stop_rolls_back()
    {
        var runner = new FakeWindowsL3PowerShellRunner();
        var baseline = CaptureBaseline(runner);
        var store = new InMemoryPlatformJournalStore();
        var device = new ProxyFakeDevice(FakeWindowsL3PowerShellRunner.TunAlias);
        var harness = new ProxyFlowHarness();
        await using var session = new FakeWindowsL3PowerShellSession(runner);
        await using var host = new ProxyTunHost(Options(session, device, harness, store: store));

        await host.StartAsync();

        Assert.Equal(ProxyTunHostState.Running, host.Status.State);
        Assert.Equal(FakeWindowsL3PowerShellRunner.TunAlias, host.Status.InterfaceName);
        Assert.Equal(1400, host.Status.Mtu);
        string transactionId = Assert.IsType<string>(host.Status.TransactionId);
        Assert.NotNull(host.Status.Udp);
        Assert.NotNull(host.Status.Icmp);
        Assert.NotNull(host.Status.Tcp);
        Assert.NotNull(host.Status.Nat);
        Assert.Null(host.Status.LastErrorCode);

        string[] addresses = runner.TunAddresses.Select(static address => address.IPAddress + "/" + address.PrefixLength).ToArray();
        Assert.Equal(2, addresses.Length);
        Assert.Contains("10.77.0.1/32", addresses);
        Assert.Contains("fd00::1/128", addresses);
        Assert.Contains(runner.TunRoutes, static route => route.AddressFamily == "IPv4" && route.DestinationPrefix == "203.0.113.0/24"
            && route.NextHop == "0.0.0.0" && route.RouteMetric == 1 && route.Protocol == "NetMgmt");
        Assert.Contains(runner.TunRoutes, static route => route.AddressFamily == "IPv6" && route.DestinationPrefix == "2001:db8:77::/48"
            && route.NextHop == "::" && route.RouteMetric == 1 && route.Protocol == "NetMgmt");
        Assert.Contains(runner.Routes, static route => route.AddressFamily == "IPv4" && route.DestinationPrefix == "198.51.100.10/32"
            && route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.NextHop == "192.0.2.1" && route.Protocol == "NetMgmt");
        Assert.Contains(runner.Routes, static route => route.AddressFamily == "IPv6" && route.DestinationPrefix == "2001:db8:1::10/128"
            && route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.NextHop == "fe80::1" && route.Protocol == "NetMgmt");
        foreach (string family in new[] { "IPv4", "IPv6" })
        {
            var row = runner.Interface(FakeWindowsL3PowerShellRunner.TunIndex, family);
            Assert.Equal(1400, row.NlMtu);
            Assert.Equal(5, row.InterfaceMetric);
            Assert.Equal("Disabled", row.Dhcp);
            Assert.Equal("Disabled", row.AutomaticMetric);
        }
        Assert.Equal("Disabled", runner.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv6").RouterDiscovery);
        Assert.Equal("Disabled", runner.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv6").ManagedAddressConfiguration);

        Assert.Equal(2, runner.FirewallRules.Count);
        var rule4 = Assert.Single(runner.FirewallRules, static rule => rule.Protocol == "ICMPv4");
        Assert.Equal(3, rule4.IcmpType);
        Assert.Equal("10.77.0.1", rule4.LocalAddress);
        Assert.Equal(FakeWindowsL3PowerShellRunner.TunAlias, rule4.InterfaceAlias);
        Assert.Equal("Inbound", rule4.Direction);
        Assert.Equal("Allow", rule4.Action);
        Assert.Equal("Any", rule4.Profile);
        Assert.True(rule4.Enabled);
        Assert.EndsWith("-ICMPv4", rule4.Name, StringComparison.Ordinal);
        var rule6 = Assert.Single(runner.FirewallRules, static rule => rule.Protocol == "ICMPv6");
        Assert.Equal(1, rule6.IcmpType);
        Assert.Equal("fd00::1", rule6.LocalAddress);
        Assert.Equal(FakeWindowsL3PowerShellRunner.TunAlias, rule6.InterfaceAlias);
        Assert.Equal("Inbound", rule6.Direction);
        Assert.Equal("Allow", rule6.Action);
        Assert.Equal("Any", rule6.Profile);
        Assert.True(rule6.Enabled);
        Assert.EndsWith("-ICMPv6", rule6.Name, StringComparison.Ordinal);

        PlatformTransactionJournal applied = Assert.IsType<PlatformTransactionJournal>(store.TryGet(transactionId));
        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);
        Assert.Equal(WindowsL3ClientTunBackend.PlatformIdValue, applied.PlatformId);
        Assert.Equal(WindowsL3ClientTunBackend.StateArea, Assert.Single(applied.Entries).Key.Area);
        Assert.False(device.Disposed);

        await host.StopAsync();

        Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
        Assert.Null(host.Status.LastErrorCode);
        Assert.Null(host.Status.Pipeline);
        Assert.Null(host.Status.Tcp);
        Assert.True(device.Disposed);
        Assert.Equal(1, device.DisposeCount);
        Assert.Empty(runner.FirewallRules);
        Assert.Empty(runner.TunAddresses);
        AssertBaseline(runner, baseline);
        PlatformTransactionJournal rolledBack = Assert.IsType<PlatformTransactionJournal>(store.TryGet(transactionId));
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
    }

    [Fact]
    public async Task Windows_net_tcpip_backend_plans_compact_dual_stack_full_tunnel_and_restores()
    {
        var runner = new FakeWindowsL3PowerShellRunner();
        runner.Routes.RemoveAll(static route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex
            && route.DestinationPrefix == "192.0.2.0/24");
        var baseline = CaptureBaseline(runner);
        var store = new InMemoryPlatformJournalStore();
        var device = new ProxyFakeDevice(FakeWindowsL3PowerShellRunner.TunAlias);
        var harness = new ProxyFlowHarness();
        await using var session = new FakeWindowsL3PowerShellSession(runner);
        await using var host = new ProxyTunHost(Options(session, device, harness, store: store, capture: CaptureConfiguration.FullTunnel));

        await host.StartAsync();

        Assert.Equal(ProxyTunHostState.Running, host.Status.State);
        Assert.Equal(2, runner.TunAddresses.Count());
        Assert.Contains(runner.TunRoutes, static route => route.AddressFamily == "IPv4" && route.DestinationPrefix == "0.0.0.0/0"
            && route.NextHop == "0.0.0.0" && route.RouteMetric == 1 && route.Protocol == "NetMgmt");
        Assert.Contains(runner.TunRoutes, static route => route.AddressFamily == "IPv6" && route.DestinationPrefix == "::/0"
            && route.NextHop == "::" && route.RouteMetric == 1 && route.Protocol == "NetMgmt");
        Assert.Contains(runner.Routes, static route => route.AddressFamily == "IPv4" && route.DestinationPrefix == "198.51.100.10/32"
            && route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.NextHop == "192.0.2.1" && route.Protocol == "NetMgmt");
        Assert.Contains(runner.Routes, static route => route.AddressFamily == "IPv6" && route.DestinationPrefix == "2001:db8:1::10/128"
            && route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.NextHop == "fe80::1" && route.Protocol == "NetMgmt");
        Assert.Contains(runner.Routes, static route => route.AddressFamily == "IPv4" && route.DestinationPrefix == "0.0.0.0/0"
            && route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.NextHop == "192.0.2.1" && route.Protocol == "NetMgmt");
        Assert.Contains(runner.FirewallRules, static rule => rule.Protocol == "ICMPv4" && rule.IcmpType == 3 && rule.LocalAddress == "10.77.0.1");
        Assert.Contains(runner.FirewallRules, static rule => rule.Protocol == "ICMPv6" && rule.IcmpType == 1 && rule.LocalAddress == "fd00::1");
        string transactionId = Assert.IsType<string>(host.Status.TransactionId);
        PlatformTransactionJournal applied = Assert.IsType<PlatformTransactionJournal>(store.TryGet(transactionId));
        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);

        await host.StopAsync();

        Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
        Assert.True(device.Disposed);
        Assert.Empty(runner.FirewallRules);
        Assert.Empty(runner.TunAddresses);
        AssertBaseline(runner, baseline);
        PlatformTransactionJournal rolledBack = Assert.IsType<PlatformTransactionJournal>(store.TryGet(transactionId));
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
    }

    [Fact]
    public async Task Windows_backend_apply_failure_compensates_owned_dual_stack_state()
    {
        var runner = new FakeWindowsL3PowerShellRunner();
        var baseline = CaptureBaseline(runner);
        runner.FailOnMutateKindOnce = "addFirewallRule";
        var store = new InMemoryPlatformJournalStore();
        var device = new ProxyFakeDevice(FakeWindowsL3PowerShellRunner.TunAlias);
        var harness = new ProxyFlowHarness();
        await using var session = new FakeWindowsL3PowerShellSession(runner);
        await using var host = new ProxyTunHost(Options(session, device, harness, store: store));

        ProxyTunHostException exception = await Assert.ThrowsAsync<ProxyTunHostException>(() => host.StartAsync());

        Assert.Equal("tun.route_apply_failed", exception.Code);
        Assert.Equal(ProxyTunHostState.Faulted, host.Status.State);
        Assert.Equal("tun.route_apply_failed", host.Status.LastErrorCode);
        Assert.True(device.Disposed);
        Assert.Equal(1, device.DisposeCount);
        Assert.Empty(runner.FirewallRules);
        Assert.Empty(runner.TunAddresses);
        AssertBaseline(runner, baseline);
        Assert.Contains(runner.MutationDetails, static detail => detail.StartsWith("addAddress:IPv6:", StringComparison.Ordinal));
        Assert.Contains(runner.MutationDetails, static detail => detail.StartsWith("removeRoute:IPv6:", StringComparison.Ordinal));
        Assert.Contains(runner.MutationDetails, static detail => detail.StartsWith("removeAddress:IPv6:", StringComparison.Ordinal));
        string transactionId = Assert.IsType<string>(host.Status.TransactionId);
        PlatformTransactionJournal journal = Assert.IsType<PlatformTransactionJournal>(store.TryGet(transactionId));
        Assert.Equal(PlatformTransactionStatus.RolledBack, journal.Status);
        await host.StopAsync();
        await host.DisposeAsync();
        Assert.Equal(ProxyTunHostState.Faulted, host.Status.State);
    }

    [Fact]
    public async Task Windows_backend_rollback_failure_retains_journal_and_next_start_recovers()
    {
        string directory = CreateStateDirectory();
        try
        {
            var runner = new FakeWindowsL3PowerShellRunner();
            var baseline = CaptureBaseline(runner);
            var device = new ProxyFakeDevice(FakeWindowsL3PowerShellRunner.TunAlias);
            var harness = new ProxyFlowHarness();
            string failedTransactionId;
            await using (var session = new FakeWindowsL3PowerShellSession(runner))
            {
                await using var host = new ProxyTunHost(Options(session, device, harness, stateDirectory: directory));
                await host.StartAsync();
                failedTransactionId = Assert.IsType<string>(host.Status.TransactionId);
                runner.FailOnMutateKindOnce = "removeRoute";
                ProxyTunHostException stopException = await Assert.ThrowsAsync<ProxyTunHostException>(() => host.StopAsync());
                Assert.Equal("tun.rollback_failed", stopException.Code);
                Assert.Equal(ProxyTunHostState.Faulted, host.Status.State);
                Assert.Equal("tun.rollback_failed", host.Status.LastErrorCode);
                Assert.True(device.Disposed);
                Assert.Equal(1, device.DisposeCount);
                await host.StopAsync();
            }
            var failedStore = FilePlatformJournalStore.Open(directory);
            PlatformTransactionJournal failed;
            try
            {
                failed = Assert.IsType<PlatformTransactionJournal>(await failedStore.LoadAsync(failedTransactionId));
            }
            finally
            {
                failedStore.Dispose();
            }
            Assert.Equal(PlatformTransactionStatus.RollbackFailed, failed.Status);
            Assert.Equal(WindowsL3ClientTunBackend.PlatformIdValue, failed.PlatformId);
            Assert.Single(failed.Entries);

            var recoveryDevice = new ProxyFakeDevice(FakeWindowsL3PowerShellRunner.TunAlias);
            var recoveryHarness = new ProxyFlowHarness();
            await using (var recoverySession = new FakeWindowsL3PowerShellSession(runner))
            {
                await using var recoveredHost = new ProxyTunHost(Options(recoverySession, recoveryDevice, recoveryHarness, stateDirectory: directory));
                await recoveredHost.StartAsync();
                Assert.Equal(ProxyTunHostState.Running, recoveredHost.Status.State);
                string recoveredTransactionId = Assert.IsType<string>(recoveredHost.Status.TransactionId);
                Assert.NotEqual(failedTransactionId, recoveredTransactionId);
                Assert.Equal(2, runner.TunAddresses.Count());
                Assert.Equal(2, runner.FirewallRules.Count);
                await recoveredHost.StopAsync();
                Assert.Equal(ProxyTunHostState.Stopped, recoveredHost.Status.State);
                Assert.True(recoveryDevice.Disposed);
            }
            AssertBaseline(runner, baseline);
            using (var finalStore = FilePlatformJournalStore.Open(directory))
            {
                IReadOnlyList<PlatformTransactionJournal> journals = await finalStore.LoadAllAsync();
                Assert.All(journals, static journal => Assert.Equal(PlatformTransactionStatus.RolledBack, journal.Status));
                Assert.Contains(journals, journal => journal.TransactionId == failedTransactionId);
            }
        }
        finally
        {
            DeleteStateDirectory(directory);
        }
    }

    private sealed record Baseline(string[] Routes, string[] Addresses, string TunV4, string TunV6);

    private static Baseline CaptureBaseline(FakeWindowsL3PowerShellRunner runner) => new(
        runner.RouteLines(),
        runner.AddressLines(),
        InterfaceLine(runner, "IPv4"),
        InterfaceLine(runner, "IPv6"));

    private static string InterfaceLine(FakeWindowsL3PowerShellRunner runner, string family)
    {
        var row = runner.Interface(FakeWindowsL3PowerShellRunner.TunIndex, family);
        return string.Join('|', row.NlMtu, row.InterfaceMetric, row.Dhcp, row.RouterDiscovery, row.ManagedAddressConfiguration,
            row.AutomaticMetric, row.DadTransmits);
    }

    private static void AssertBaseline(FakeWindowsL3PowerShellRunner runner, Baseline baseline)
    {
        Assert.Equal(baseline.Routes, runner.RouteLines());
        Assert.Equal(baseline.Addresses, runner.AddressLines());
        Assert.Equal(baseline.TunV4, InterfaceLine(runner, "IPv4"));
        Assert.Equal(baseline.TunV6, InterfaceLine(runner, "IPv6"));
    }

    private static ProxyTunHostOptions Options(
        FakeWindowsL3PowerShellSession session,
        ProxyFakeDevice device,
        ProxyFlowHarness harness,
        IPlatformJournalStore? store = null,
        string? stateDirectory = null,
        CaptureConfiguration? capture = null,
        IReadOnlyList<LocalInterface>? localInterfaces = null) =>
        new()
        {
            InterfaceName = null,
            Mtu = 1400,
            EnableIpv6 = true,
            Capture = capture ?? CaptureConfiguration.Split(IpPrefix.Parse("203.0.113.0/24"), IpPrefix.Parse("2001:db8:77::/48")),
            RelayEndpoints = [IPAddress.Parse("198.51.100.10"), IPAddress.Parse("2001:db8:1::10")],
            LocalInterfaces = localInterfaces ?? [],
            Backend = new WindowsL3ClientTunBackend(session, new WindowsPlatformOptions()),
            OpenDevice = _ => device,
            JournalStore = store,
            StateDirectory = stateDirectory,
            OpenTcpFlow = harness.OpenTcpAsync,
            OpenUdpFlow = harness.OpenUdpAsync,
            OpenIcmpFlow = harness.OpenIcmpAsync,
            TcpOptions = new Lingran.TcpStack.VpnHoodTcpTerminatorOptions { HandlerTimeout = TimeSpan.FromSeconds(5) },
            IcmpTimeout = TimeSpan.FromMilliseconds(300),
        };

    private static string CreateStateDirectory()
    {
        string directory = Path.Combine(Path.GetTempPath(), "lingran-windows-tun-tests-" + Guid.NewGuid().ToString("N"));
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
}