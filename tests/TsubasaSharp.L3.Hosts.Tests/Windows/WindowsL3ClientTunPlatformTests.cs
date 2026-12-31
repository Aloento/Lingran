using System.Net;
using System.Text.Json;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts.Windows;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Host;
using TsubasaSharp.Tun.Platform;
using TsubasaSharp.Tun.Windows;

namespace TsubasaSharp.L3.Hosts.Tests.Windows;

/// <summary>
/// Portable fake-system tests for the Windows L3 client platform. The fake applies the decoded PowerShell mutation
/// envelope to in-memory NetTCPIP state; these tests are not real Windows/Wintun proof (see the gated real test).
/// </summary>
public sealed class WindowsL3ClientTunPlatformTests
{
    private static readonly IPAddress LeaseV4 = IPAddress.Parse("203.0.113.2");
    private static readonly IPAddress LeaseV6 = IPAddress.Parse("fd00:10::2");
    private static readonly IPAddress RelayV4 = IPAddress.Parse("203.0.113.10");
    private static readonly IPAddress RelayV6 = IPAddress.Parse("2001:db8:ffff::10");
    private static readonly IpPrefix CaptureV4 = IpPrefix.Parse("198.51.100.0/24");
    private static readonly IpPrefix CaptureV6 = IpPrefix.Parse("2001:db8:1337::/64");
    private static readonly IpPrefix[] LocalSpecialPrefixes =
    {
        IpPrefix.Parse("0.0.0.0/8"), IpPrefix.Parse("127.0.0.0/8"), IpPrefix.Parse("169.254.0.0/16"),
        IpPrefix.Parse("224.0.0.0/4"), IpPrefix.Parse("255.255.255.255/32"),
        IpPrefix.Parse("::/128"), IpPrefix.Parse("::1/128"), IpPrefix.Parse("fe80::/10"), IpPrefix.Parse("ff00::/8"),
    };

    [Fact]
    public async Task DualStackApplyAndRollbackConfigureAndRestoreOnlyPlanState()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            PlatformTunPlan plan = Planned(3);
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);

            await platform.ApplyAsync(Lease(3), plan);

            AssertAppliedDualStack(fake);
            Assert.Equal(new[]
            {
                "IPv4|203.0.113.2/32|Manual|Manual",
                "IPv6|fd00:10::2/128|Manual|Manual",
            }, TunAddresses(fake));
            string[] applied = fake.RouteLines();
            foreach (PlatformRouteRequirement capture in plan.CaptureRoutes)
            {
                string prefix = capture.Prefix.ToString();
                string nextHop = capture.Prefix.IsIPv4 ? "0.0.0.0" : "::";
                Assert.Contains($"{prefix}|{FakeWindowsL3PowerShellRunner.TunIndex}|{nextHop}|1|NetMgmt", applied);
            }
            foreach (PlatformRouteRequirement bypass in plan.BypassRoutes)
            {
                string prefix = bypass.Prefix.ToString();
                if (IsLocalSpecialPrefix(bypass.Prefix)) continue;
                string nextHop = bypass.Prefix.IsIPv4 ? "192.0.2.1" : "fe80::1";
                Assert.Contains($"{prefix}|{FakeWindowsL3PowerShellRunner.PhysicalIndex}|{nextHop}|1|NetMgmt", applied);
            }
            Assert.Contains("203.0.113.10/32|7|192.0.2.1|1|NetMgmt", applied);
            Assert.Contains("2001:db8:ffff::10/128|7|fe80::1|1|NetMgmt", applied);

            string[][] addedRoutes = fake.MutationDetails
                .Where(detail => detail.StartsWith("addRoute:", StringComparison.Ordinal))
                .Select(detail => detail.Split(':', 3))
                .ToArray();
            Assert.NotEmpty(addedRoutes);
            HashSet<string> capturePrefixes = plan.CaptureRoutes.Select(route => route.Prefix.ToString()).ToHashSet(StringComparer.Ordinal);
            HashSet<string> bypassPrefixes = plan.BypassRoutes.Where(route => !IsLocalSpecialPrefix(route.Prefix)).Select(route => route.Prefix.ToString()).ToHashSet(StringComparer.Ordinal);
            foreach (string[] entry in addedRoutes)
            {
                Assert.True(entry.Length == 3, "Malformed fake mutation detail " + string.Join(':', entry));
                string prefix = entry[2];
                Assert.False(IsLocalSpecialPrefix(IpPrefix.Parse(prefix)), "Local-special bypass prefix must not be installed as a route: " + prefix);
                if (capturePrefixes.Contains(prefix))
                {
                    Assert.Contains($"{prefix}|42|{(entry[1] == "IPv4" ? "0.0.0.0" : "::")}|1|NetMgmt", applied);
                }
                else
                {
                    Assert.Contains(prefix, bypassPrefixes);
                    Assert.Contains($"{prefix}|7|{(entry[1] == "IPv4" ? "192.0.2.1" : "fe80::1")}|1|NetMgmt", applied);
                }
            }
            int lastBypass = Array.FindLastIndex(addedRoutes, entry => bypassPrefixes.Contains(entry[2]));
            int firstCapture = Array.FindIndex(addedRoutes, entry => capturePrefixes.Contains(entry[2]));
            Assert.True(lastBypass >= 0 && firstCapture > lastBypass, "All bypass routes must be installed before any capture route.");
            Assert.All(baselineRoutes, route => Assert.Contains(route, applied));
            Assert.Equal(new[] { "Applied" }, JournalStatuses(dir));

            await platform.RollbackAsync();

            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
            using FilePlatformJournalStore store = FilePlatformJournalStore.Open(dir);
            PlatformTransactionJournal journal = Assert.Single(await store.LoadAllAsync());
            Assert.Equal(PlatformTransactionStatus.RolledBack, journal.Status);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task SingleFamilyLeaseConfiguresOnlyEnabledFamily(int mask)
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(mask), Planned(mask));

            FakeWindowsL3PowerShellRunner.InterfaceState v4 = fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv4");
            FakeWindowsL3PowerShellRunner.InterfaceState v6 = fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv6");
            Assert.Equal(1400, v4.NlMtu);
            Assert.Equal((mask & 1) != 0 ? 5 : 75, v4.InterfaceMetric);
            Assert.Equal("Disabled", v4.Dhcp);
            Assert.Equal((mask & 1) != 0 ? "Disabled" : "Enabled", v4.AutomaticMetric);
            Assert.Equal(1400, v6.NlMtu);
            Assert.Equal((mask & 2) != 0 ? 5 : 75, v6.InterfaceMetric);
            Assert.Equal("Disabled", v6.Dhcp);
            Assert.Equal("Disabled", v6.RouterDiscovery);
            Assert.Equal("Disabled", v6.ManagedAddressConfiguration);
            Assert.Equal((mask & 2) != 0 ? "Disabled" : "Enabled", v6.AutomaticMetric);
            string expectedAddress = (mask & 1) != 0 ? "IPv4|203.0.113.2/32|Manual|Manual" : "IPv6|fd00:10::2/128|Manual|Manual";
            Assert.Equal(new[] { expectedAddress }, TunAddresses(fake));
            string[] lines = fake.RouteLines();
            string[] addedDestinations = fake.MutationDetails
                .Where(detail => detail.StartsWith("addRoute:", StringComparison.Ordinal))
                .Select(detail => detail.Split(':', 3)).ToArray()
                .Select(entry => entry[2]).ToArray();
            Assert.NotEmpty(addedDestinations);
            if ((mask & 1) != 0)
            {
                Assert.Contains("198.51.100.0/24|42|0.0.0.0|1|NetMgmt", lines);
                Assert.DoesNotContain(addedDestinations, destination => destination.Contains(':'));
            }
            else
            {
                Assert.Contains("2001:db8:1337::/64|42|::|1|NetMgmt", lines);
                Assert.DoesNotContain(addedDestinations, destination => destination.Contains('.'));
            }

            await platform.RollbackAsync();
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Theory]
    [InlineData(1280)]
    [InlineData(1300)]
    [InlineData(1500)]
    public async Task MtuBoundariesAreAppliedAndRestored(int mtu)
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3, (ushort)mtu), Planned(3, (ushort)mtu));
            Assert.Equal(mtu, fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv4").NlMtu);
            Assert.Equal(mtu, fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv6").NlMtu);
            await platform.RollbackAsync();
            AssertBaselineTun(fake);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task LeaseAndPlanValidationFailsBeforeAnyCommand()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await AssertApplyFailsAsync(platform, Lease(3, 1279), Planned(3, 1279), "lease.mtu");
            await AssertApplyFailsAsync(platform, Lease(3, 1501), Planned(3, 1501), "lease.mtu");
            await AssertApplyFailsAsync(platform, Lease(3, 1400), Planned(3, 1380), "plan.mtu-mismatch");
            await AssertApplyFailsAsync(platform, Lease(3), Planned(3, alias: "other-tun"), "plan.interface-mismatch");
            await AssertApplyFailsAsync(platform, Lease(3, state: L3LeaseState.Revoking), Planned(3), "lease.state");
            await AssertApplyFailsAsync(platform, Lease(3, leaseId: 0), Planned(3), "lease.identifier");
            await AssertApplyFailsAsync(platform, Lease(0xFF), Planned(3), "lease.family-mask");
            await AssertApplyFailsAsync(platform, Lease(3, v4: IPAddress.Any), Planned(3), "lease.address");
            await AssertApplyFailsAsync(platform, Lease(2, v4: LeaseV4), Planned(2), "lease.address");
            await AssertApplyFailsAsync(platform, Lease(2), PlanWithAddresses(LeaseV4, LeaseV6, 1400, captureMask: 2), "lease.family-mismatch");
            await AssertApplyFailsAsync(platform, Lease(2), Planned(3), "lease.family-mismatch");
            await AssertApplyFailsAsync(platform, Lease(3), PlanWithAddresses(IPAddress.Parse("203.0.113.99"), LeaseV6, 1400), "plan.address-mismatch");
            await AssertApplyFailsAsync(platform, Lease(3), PlanWithAddresses(IPAddress.Parse("224.0.0.1"), LeaseV6, 1400), "plan.address");

            Assert.Equal(0, fake.MutationCount);
            Assert.Empty(fake.RequestOps);
            Assert.Empty(fake.Operations);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task PreflightCollisionsAndPathProblemsFailClosedWithoutMutation()
    {
        var cases = new (string Name, string Operation, Action<FakeWindowsL3PowerShellRunner> Arrange)[]
        {
            ("missing-adapter", "interface.missing", fake => fake.Adapters.RemoveAll(adapter => adapter.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex)),
            ("not-wintun", "interface.kind", fake =>
            {
                FakeWindowsL3PowerShellRunner.AdapterState adapter = fake.Adapters.Single(candidate => candidate.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex);
                adapter.DriverDescription = "Intel(R) Ethernet Test Driver";
                adapter.InterfaceDescription = "Intel(R) Ethernet Test Adapter";
                adapter.ComponentID = "";
            }),
            ("adapter-not-up", "interface.not-up", fake => fake.Adapters.Single(adapter => adapter.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex).Status = "Down"),
            ("ipv4-row-missing", "interface.ipv4-missing", fake => fake.Interfaces.RemoveAll(row => row.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex && row.AddressFamily == "IPv4")),
            ("not-connected", "interface.not-connected", fake => fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv6").ConnectionState = "Disconnected"),
            ("foreign-address", "address.collision", fake => fake.AddAddress("IPv4", FakeWindowsL3PowerShellRunner.TunIndex, "203.0.113.50", 24)),
            ("foreign-capture-route", "route.collision", fake => fake.AddRoute("IPv4", "198.51.100.0/24", FakeWindowsL3PowerShellRunner.TunIndex, "0.0.0.0", 1, "NetMgmt")),
            ("foreign-bypass-route", "route.collision", fake => fake.AddRoute("IPv4", "10.0.0.0/8", FakeWindowsL3PowerShellRunner.TunIndex, "0.0.0.0", 1, "NetMgmt")),
            ("metric-conflict", "route.metric-conflict", fake =>
            {
                fake.Interface(FakeWindowsL3PowerShellRunner.PhysicalIndex, "IPv4").InterfaceMetric = 1;
                fake.AddRoute("IPv4", "198.51.100.0/24", FakeWindowsL3PowerShellRunner.PhysicalIndex, "192.0.2.1", 0, "NetMgmt");
            }),
            ("specificity-conflict", "route.specificity-conflict", fake => fake.AddRoute("IPv4", "198.51.100.128/25", FakeWindowsL3PowerShellRunner.PhysicalIndex, "192.0.2.1", 0, "NetMgmt")),
            ("ambiguous-default", "route.ambiguous-default", fake => fake.AddRoute("IPv4", "0.0.0.0/0", FakeWindowsL3PowerShellRunner.PhysicalIndex, "192.0.2.2", 0, "NetMgmt")),
            ("no-physical-default", "route.no-physical-default", fake => fake.Routes.RemoveAll(route => route.AddressFamily == "IPv4" && route.DestinationPrefix == "0.0.0.0/0")),
            ("no-physical-gateway", "route.no-physical-gateway", fake => fake.Routes.Single(route => route.AddressFamily == "IPv4" && route.DestinationPrefix == "0.0.0.0/0").NextHop = "0.0.0.0"),
            ("physical-path-disconnected", "route.physical-not-active", fake => fake.Interface(FakeWindowsL3PowerShellRunner.PhysicalIndex, "IPv4").ConnectionState = "Disconnected"),
            ("physical-adapter-down", "route.physical-not-active", fake => fake.Adapters.Single(adapter => adapter.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex).Status = "Down"),
        };

        foreach ((string name, string operation, Action<FakeWindowsL3PowerShellRunner> arrange) in cases)
        {
            var fake = new FakeWindowsL3PowerShellRunner();
            arrange(fake);
            string dir = NewStateDirectory();
            try
            {
                string[] routesBefore = fake.RouteLines();
                string[] addressesBefore = fake.AddressLines();
                await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
                WindowsPlatformBackendException failure = await AssertApplyFailsAsync(platform, Lease(3), Planned(3), operation);
                Assert.True(fake.MutationCount == 0, $"{name}: a preflight refusal must not mutate the OS (failure: {failure.Message})");
                Assert.DoesNotContain("mutate", fake.RequestOps);
                Assert.Equal(routesBefore, fake.RouteLines());
                Assert.Equal(addressesBefore, fake.AddressLines());
            }
            finally
            {
                TryDelete(dir);
            }
        }
    }

    [Fact]
    public async Task PartialApplyFailureRestoresInSameTransactionAndRetainsRolledBackJournal()
    {
        var fake = new FakeWindowsL3PowerShellRunner { FailOnMutateKindOnce = "addRoute" };
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using (WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir))
            {
                await AssertApplyFailsAsync(platform, Lease(3), Planned(3), "write.apply");
                AssertBaselineTun(fake);
                Assert.Equal(baselineRoutes, fake.RouteLines());
                Assert.Equal(baselineAddresses, fake.AddressLines());
                Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
                Assert.Contains(fake.MutationDetails, detail => detail.StartsWith("addAddress:", StringComparison.Ordinal));
                Assert.Contains(fake.MutationDetails, detail => detail.StartsWith("removeAddress:", StringComparison.Ordinal));
                Assert.Contains(fake.MutationDetails, detail => detail.StartsWith("setInterface:", StringComparison.Ordinal));

                // The failed Apply released its store lock and holds no applied journal, so the same instance can retry.
                await platform.ApplyAsync(Lease(3), Planned(3));
                AssertAppliedDualStack(fake);
                await platform.RollbackAsync();
                AssertBaselineTun(fake);
                Assert.Equal(baselineRoutes, fake.RouteLines());
                Assert.Equal(baselineAddresses, fake.AddressLines());
            }
            Assert.Equal(new[] { "RolledBack", "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task ApplyCompensationFailureRetainsJournalSoRollbackCanRetryToBaseline()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        fake.FailMutateKindsInOrder("addRoute", "removeAddress");
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using (WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir))
            {
                L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.ApplyAsync(Lease(3), Planned(3)));
                Assert.Equal("l3.rollback_failed", failure.Code);
                Assert.Contains("durable journal was retained", failure.Message);
                Assert.NotNull(FindException<PlatformTransactionRollbackException>(failure));
                Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));
                string[] partialRoutes = fake.RouteLines();
                Assert.NotEqual(baselineAddresses, fake.AddressLines());
                Assert.NotEqual(baselineRoutes, partialRoutes);

                // A second injected compensation failure must keep the journal handle retained, not turn rollback into a no-op.
                fake.FailOnMutateKindOnce = "removeAddress";
                L3TunHostException retryFailure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
                Assert.Equal("l3.rollback_failed", retryFailure.Code);
                Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));
                Assert.NotEqual(baselineAddresses, fake.AddressLines());
                Assert.Equal(partialRoutes, fake.RouteLines());

                await platform.RollbackAsync();
                AssertBaselineTun(fake);
                Assert.Equal(baselineRoutes, fake.RouteLines());
                Assert.Equal(baselineAddresses, fake.AddressLines());
                Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
                await platform.RollbackAsync();

                await platform.ApplyAsync(Lease(3), Planned(3));
                AssertAppliedDualStack(fake);
                await platform.RollbackAsync();
                AssertBaselineTun(fake);
                Assert.Equal(baselineRoutes, fake.RouteLines());
                Assert.Equal(baselineAddresses, fake.AddressLines());
                Assert.Equal(new[] { "RolledBack", "RolledBack" }, JournalStatuses(dir));
            }
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task ApplyCompensationFailureJournalIsRecoveredByFreshPlatformAfterDispose()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        fake.FailMutateKindsInOrder("addRoute", "removeAddress");
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using (WindowsL3ClientTunPlatform first = CreatePlatform(fake, dir))
            {
                L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await first.ApplyAsync(Lease(3), Planned(3)));
                Assert.Equal("l3.rollback_failed", failure.Code);
                Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));
            }
            Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));

            await using (WindowsL3ClientTunPlatform second = CreatePlatform(fake, dir))
            {
                await second.ApplyAsync(Lease(3), Planned(3));
                AssertAppliedDualStack(fake);
                Assert.Equal(new[] { "Applied", "RolledBack" }, JournalStatuses(dir));
                await second.RollbackAsync();
                AssertBaselineTun(fake);
                Assert.Equal(baselineRoutes, fake.RouteLines());
                Assert.Equal(baselineAddresses, fake.AddressLines());
                Assert.Equal(new[] { "RolledBack", "RolledBack" }, JournalStatuses(dir));
            }
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task RollbackFailureRetainsDurableJournalAndRetryRestoresBaseline()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            Assert.Equal(new[] { "Applied" }, JournalStatuses(dir));
            fake.FailOnMutateKindOnce = "removeRoute";
            int mutationsBefore = fake.MutationCount;

            L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
            Assert.Equal("l3.rollback_failed", failure.Code);
            Assert.Equal(mutationsBefore + 1, fake.MutationCount);
            Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));
            AssertAppliedDualStack(fake);
            Assert.NotEqual(baselineRoutes, fake.RouteLines());

            // The same platform still owns the retained journal and can complete explicit recovery when the fault clears.
            await platform.RollbackAsync();
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task StaleAppliedJournalFromPreviousOwnerIsRolledBackBeforeNewApply()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using (WindowsL3ClientTunPlatform first = CreatePlatform(fake, dir))
            {
                await first.ApplyAsync(Lease(3), Planned(3));
                await first.DisposeAsync();
            }
            Assert.Equal(new[] { "Applied" }, JournalStatuses(dir));
            AssertAppliedDualStack(fake); // Dispose must not silently roll back.
            fake.MutationDetails.Clear();
            fake.RequestOps.Clear();

            await using (WindowsL3ClientTunPlatform second = CreatePlatform(fake, dir))
            {
                await second.ApplyAsync(Lease(3), Planned(3));
                int remove = fake.MutationDetails.FindIndex(detail => detail.StartsWith("removeRoute:", StringComparison.Ordinal));
                int add = fake.MutationDetails.FindIndex(detail => detail.StartsWith("addRoute:", StringComparison.Ordinal));
                Assert.True(remove >= 0 && add > remove, "A stale Applied journal must be restored before a new apply sends mutations.");
                Assert.Contains("removeAddress", fake.Operations);
                AssertAppliedDualStack(fake);
                Assert.Equal(new[] { "Applied", "RolledBack" }, JournalStatuses(dir));
                await second.RollbackAsync();
                AssertBaselineTun(fake);
                Assert.Equal(baselineRoutes, fake.RouteLines());
                Assert.Equal(baselineAddresses, fake.AddressLines());
            }
            Assert.Equal(new[] { "RolledBack", "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task RollbackFollowsWintunAdapterIdentityAcrossAliasRename()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            fake.RenameAdapter(FakeWindowsL3PowerShellRunner.TunIndex, "ts-renamed-tun");

            await platform.RollbackAsync();
            AssertBaselineTun(fake);
            Assert.Empty(fake.TunAddresses);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task RollbackFollowsBypassAdapterIdentityAcrossAliasRename()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            fake.RenameAdapter(FakeWindowsL3PowerShellRunner.PhysicalIndex, "Ethernet-renamed");

            await platform.RollbackAsync();
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.DoesNotContain(fake.Routes, route => route.DestinationPrefix == "203.0.113.10/32");
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task RollbackFailsClosedWhenWintunAdapterIndexIsReused()
    {
        await AssertRollbackFailsClosedThenRetryAfterRevertAsync(fake =>
        {
            fake.ReplaceAdapterIdentity(FakeWindowsL3PowerShellRunner.TunIndex, "ts-reused-tun", "{33333333-3333-3333-3333-333333333333}");
            return () => fake.ReplaceAdapterIdentity(FakeWindowsL3PowerShellRunner.TunIndex, FakeWindowsL3PowerShellRunner.TunAlias, "{11111111-1111-1111-1111-111111111111}");
        }, "restore.adapter-replaced");
    }

    [Fact]
    public async Task RollbackFailsClosedWhenBypassAdapterIndexIsReused()
    {
        await AssertRollbackFailsClosedThenRetryAfterRevertAsync(fake =>
        {
            fake.ReplaceAdapterIdentity(FakeWindowsL3PowerShellRunner.PhysicalIndex, "Ethernet-reused", "{44444444-4444-4444-4444-444444444444}");
            return () => fake.ReplaceAdapterIdentity(FakeWindowsL3PowerShellRunner.PhysicalIndex, FakeWindowsL3PowerShellRunner.PhysicalAlias, "{22222222-2222-2222-2222-222222222222}");
        }, "restore.route-target.adapter-replaced");
    }

    [Fact]
    public async Task RollbackFailsClosedWhenWintunAdapterIsReindexed()
    {
        await AssertRollbackFailsClosedThenRetryAfterRevertAsync(fake =>
        {
            FakeWindowsL3PowerShellRunner.AdapterState adapter = fake.Adapters.Single(candidate => candidate.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex);
            adapter.InterfaceIndex += 100;
            return () => adapter.InterfaceIndex -= 100;
        }, "restore.adapter-reindexed");
    }

    [Fact]
    public async Task RollbackFailsClosedWhenWintunTargetIsMissing()
    {
        await AssertRollbackFailsClosedThenRetryAfterRevertAsync(fake =>
        {
            FakeWindowsL3PowerShellRunner.AdapterState removed = fake.Adapters.Single(adapter => adapter.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex);
            fake.Adapters.Remove(removed);
            return () => fake.Adapters.Add(removed);
        }, "restore.interface-missing");
    }

    [Fact]
    public async Task RollbackFailsClosedWhenBypassTargetIsMissing()
    {
        await AssertRollbackFailsClosedThenRetryAfterRevertAsync(fake =>
        {
            FakeWindowsL3PowerShellRunner.AdapterState removed = fake.Adapters.Single(adapter => adapter.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex);
            fake.Adapters.Remove(removed);
            return () => fake.Adapters.Add(removed);
        }, "restore.route-target-missing");
    }

    [Fact]
    public async Task RollbackCleansBypassRoutesWhenWintunAdapterProvablyDisappearedWithItsState()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] physicalBaselineRoutes = fake.RouteLines().Where(line => line.Split('|')[1] != "42").ToArray();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            fake.Adapters.RemoveAll(adapter => adapter.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex);
            fake.Interfaces.RemoveAll(row => row.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex);
            fake.Addresses.RemoveAll(address => address.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex);
            fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex);

            await platform.RollbackAsync();
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
            Assert.Equal(physicalBaselineRoutes, fake.RouteLines());
            Assert.DoesNotContain(fake.Routes, route => route.DestinationPrefix == "203.0.113.10/32" || route.DestinationPrefix == "2001:db8:ffff::10/128");
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task RestoreWithZeroMutationsStillRunsFreshPostVerifyAndRetainsJournalOnDrift()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            // Fail only the post-mutation snapshot of the first rollback: all restore mutations land, then the
            // verification read fails, leaving a RollbackFailed journal over already-restored OS state.
            fake.FailSnapshotAtCount = fake.SnapshotCount + 2;
            L3TunHostException firstFailure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
            Assert.Equal("l3.rollback_failed", firstFailure.Code);
            Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            fake.FailSnapshotAtCount = 0;

            // The next restore builds zero mutations. Inject an owned capture route before its second snapshot so
            // only unconditional PostVerifyRestore on a fresh snapshot can catch the drift and retain the journal.
            int snapshotsSeen = 0;
            fake.BeforeSnapshot = () =>
            {
                snapshotsSeen++;
                if (snapshotsSeen == 2)
                {
                    fake.AddRoute("IPv4", "198.51.100.0/24", FakeWindowsL3PowerShellRunner.TunIndex, "0.0.0.0", 1, "NetMgmt");
                    fake.BeforeSnapshot = null;
                }
            };
            int mutationsBefore = fake.MutationCount;
            L3TunHostException driftFailure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
            Assert.Equal("l3.rollback_failed", driftFailure.Code);
            WindowsPlatformBackendException? verifyFailure = FindBackendFailure(driftFailure);
            Assert.NotNull(verifyFailure);
            Assert.Equal("write.restore-verify", verifyFailure!.Operation);
            Assert.Equal(mutationsBefore, fake.MutationCount);
            Assert.Equal(2, snapshotsSeen);
            Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));
            Assert.Contains("198.51.100.0/24|42|0.0.0.0|1|NetMgmt", fake.RouteLines());

            fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex && route.DestinationPrefix == "198.51.100.0/24");
            await platform.RollbackAsync();
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task AutoLinkLocalAndApipaBaselineIsToleratedUntouched()
    {
        var fake = new FakeWindowsL3PowerShellRunner(withAutoLinkLocal: true);
        // privacy-scan: allow-next-line ip.linklocal reason="synthetic OS APIPA baseline address for the fake Windows NetTCPIP snapshot"
        fake.AddAddress("IPv4", FakeWindowsL3PowerShellRunner.TunIndex, "169.254.7.7", 16, "WellKnown", "Link");
        // privacy-scan: allow-next-line ip.linklocal reason="synthetic OS APIPA host route for the fake Windows NetTCPIP snapshot"
        fake.AddRoute("IPv4", "169.254.7.7/32", FakeWindowsL3PowerShellRunner.TunIndex, "0.0.0.0", 0, "Local");
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            AssertAppliedDualStack(fake);
            Assert.All(baselineRoutes, route => Assert.Contains(route, fake.RouteLines()));
            Assert.All(baselineAddresses, address => Assert.Contains(address, fake.AddressLines()));
            Assert.Contains("fe80::abcd%42/64", string.Join("|", fake.TunAddresses.Select(address => address.IPAddress + "/" + address.PrefixLength)));
            await platform.RollbackAsync();
            AssertBaseBaselineWithAuto(fake, baselineRoutes, baselineAddresses);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task RollbackRefusesToDeleteReplacedCaptureRouteAndRetainsJournal()
    {
        await AssertRestoreCollisionAsync(
            fake =>
            {
                FakeWindowsL3PowerShellRunner.RouteState route = fake.Routes.Single(candidate => candidate.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex
                    && candidate.DestinationPrefix == "198.51.100.0/24" && candidate.Protocol == "NetMgmt");
                route.RouteMetric = 9;
                return () => route.RouteMetric = 1;
            },
            "restore.route-collision",
            fake => Assert.Contains(fake.Routes, route => route.DestinationPrefix == "198.51.100.0/24" && route.RouteMetric == 9));
    }

    [Fact]
    public async Task RollbackRefusesToDeleteReplacedAddressAndRetainsJournal()
    {
        await AssertRestoreCollisionAsync(
            fake =>
            {
                FakeWindowsL3PowerShellRunner.AddressRecord address = fake.Addresses.Single(candidate => candidate.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex && candidate.AddressFamily == "IPv4");
                address.PrefixLength = 24;
                return () => address.PrefixLength = 32;
            },
            "restore.address-collision",
            fake => Assert.Contains(fake.Addresses, address => address.IPAddress == "203.0.113.2" && address.PrefixLength == 24));
    }

    [Fact]
    public async Task RollbackRefusesToOverwriteChangedInterfaceAndRetainsJournal()
    {
        await AssertRestoreCollisionAsync(
            fake =>
            {
                FakeWindowsL3PowerShellRunner.InterfaceState row = fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv4");
                row.NlMtu = 1300;
                return () => row.NlMtu = 1400;
            },
            "restore.interface-collision",
            fake => Assert.Equal(1300, fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv4").NlMtu));
    }

    [Fact]
    public async Task RollbackRefusesToDeleteReplacedBypassRouteAndRetainsJournal()
    {
        await AssertRestoreCollisionAsync(
            fake =>
            {
                FakeWindowsL3PowerShellRunner.RouteState route = fake.Routes.Single(candidate => candidate.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex
                    && candidate.DestinationPrefix == "203.0.113.10/32" && candidate.Protocol == "NetMgmt");
                route.RouteMetric = 9;
                return () => route.RouteMetric = 1;
            },
            "restore.route-collision",
            fake => Assert.Contains(fake.Routes, route => route.DestinationPrefix == "203.0.113.10/32" && route.RouteMetric == 9));
    }

    [Fact]
    public async Task ExistingExactAndCoveringBypassRoutesArePreservedInsteadOfDuplicated()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        fake.AddRoute("IPv4", "203.0.113.10/32", FakeWindowsL3PowerShellRunner.PhysicalIndex, "192.0.2.1", 0, "NetMgmt");
        fake.AddRoute("IPv4", "10.0.0.0/9", FakeWindowsL3PowerShellRunner.PhysicalIndex, "192.0.2.1", 0, "NetMgmt");
        // privacy-scan: allow-next-line ip.private reason="synthetic second half of RFC1918 10/8 used to exercise existing-coverage bypass detection"
        fake.AddRoute("IPv4", "10.128.0.0/9", FakeWindowsL3PowerShellRunner.PhysicalIndex, "192.0.2.1", 0, "NetMgmt");
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            string[] addedDestinations = fake.MutationDetails
                .Where(detail => detail.StartsWith("addRoute:", StringComparison.Ordinal))
                .Select(detail => detail.Split(':', 3)[2]).ToArray();
            Assert.DoesNotContain("203.0.113.10/32", addedDestinations);
            Assert.DoesNotContain("10.0.0.0/8", addedDestinations);
            Assert.Contains("2001:db8:ffff::10/128", addedDestinations);
            Assert.Contains("fc00::/7", addedDestinations);
            Assert.Equal(1, fake.Routes.Count(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.DestinationPrefix == "203.0.113.10/32"));
            Assert.DoesNotContain(fake.Routes, route => route.DestinationPrefix == "10.0.0.0/8");
            Assert.All(baselineRoutes, route => Assert.Contains(route, fake.RouteLines()));
            await platform.RollbackAsync();
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task FullTunnelPlanBuildsCompactDefaultCapturesWithBypassesBeforeDefaults()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        // The fake's unrelated public on-link LAN route lies outside every protection prefix and would legitimately
        // make a full-tunnel plan fail closed (it would shadow the default capture and leak); remove it for this check.
        fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.DestinationPrefix == "192.0.2.0/24");
        ProtectionPolicy protections = ProtectionPolicy.Create(relayEndpoints: new[] { RelayV4, RelayV6 });
        CapturePlan capturePlan = CapturePlan.Create(CaptureConfiguration.FullTunnel, protections);
        PlatformTunPlan plan = PlatformTunPlan.Create(capturePlan, new TunInterfaceRequest(FakeWindowsL3PowerShellRunner.TunAlias, LeaseV4, LeaseV6, 1400));
        var backend = new WindowsL3ClientTunBackend(fake, WindowsL3ClientTunBackend.DefaultPowerShellExecutable, null);

        WindowsL3Snapshot snapshot = await backend.ReadSnapshotForTestingAsync();
        WindowsL3Requirements requirements = WindowsL3ClientTunPlanner.RequirementsFromPlan(plan);
        WindowsL3Decision decision = WindowsL3ClientTunPlanner.BuildDecision(snapshot, requirements, new WindowsPlatformOptions());
        IReadOnlyList<WindowsL3MutationOperation> operations = WindowsL3ClientTunPlanner.BuildApplyOperations(decision.Baseline, decision.Desired);

        Assert.True(plan.CaptureRoutes.Length > 2, "The semantic plan still carries carved protected prefixes.");
        Assert.DoesNotContain(plan.CaptureRoutes, route => route.Prefix.ToString() is "0.0.0.0/0" or "::/0");
        Assert.Equal(new[] { "0.0.0.0/0", "::/0" }, decision.Desired.CaptureRoutes.Select(route => route.DestinationPrefix).OrderBy(text => text, StringComparer.Ordinal).ToArray());
        Assert.Equal(2, decision.Desired.CaptureRoutes.Count);
        Assert.Equal(4, decision.Desired.Ipv4.Metric);
        Assert.Equal(4, decision.Desired.Ipv6.Metric);
        foreach (WindowsL3OwnedRoute capture in decision.Desired.CaptureRoutes)
        {
            Assert.Equal(FakeWindowsL3PowerShellRunner.TunAlias, capture.TargetAlias);
            Assert.Equal(FakeWindowsL3PowerShellRunner.TunIndex, capture.TargetInterfaceIndex);
            Assert.Equal(capture.AddressFamily == "IPv4" ? "0.0.0.0" : "::", capture.NextHop);
            Assert.Equal(1, capture.RouteMetric);
            Assert.Contains($"compact full-tunnel defaults: IPv4=1, IPv6=1", decision.Description);
        }
        HashSet<string> planCapturePrefixes = plan.CaptureRoutes.Select(route => route.Prefix.ToString()).ToHashSet(StringComparer.Ordinal);
        HashSet<string> bypassPrefixes = plan.BypassRoutes.Select(route => route.Prefix.ToString()).ToHashSet(StringComparer.Ordinal);
        Assert.NotEmpty(decision.Desired.BypassRoutes);
        Assert.DoesNotContain(decision.Desired.CaptureRoutes, route => planCapturePrefixes.Contains(route.DestinationPrefix));
        foreach (PlatformRouteRequirement bypass in plan.BypassRoutes)
        {
            string prefix = bypass.Prefix.ToString();
            Assert.Contains(decision.Desired.BypassDecisions, item => item.Prefix == prefix);
        }
        foreach (WindowsL3OwnedRoute bypass in decision.Desired.BypassRoutes)
        {
            string prefix = bypass.DestinationPrefix;
            IpPrefix parsedPrefix = IpPrefix.Parse(prefix);
            Assert.Contains(prefix, bypassPrefixes);
            Assert.Equal(FakeWindowsL3PowerShellRunner.PhysicalIndex, bypass.TargetInterfaceIndex);
            Assert.Equal(FakeWindowsL3PowerShellRunner.PhysicalAlias, bypass.TargetAlias);
            Assert.Equal(1, bypass.RouteMetric);
            if (IsLocalSpecialPrefix(parsedPrefix))
            {
                Assert.Equal(parsedPrefix.IsIPv4 ? "0.0.0.0" : "::", bypass.NextHop);
                Assert.Contains(decision.Desired.BypassDecisions, item => item.Prefix == prefix && item.Mode == "add-on-link-local-special");
            }
            else
            {
                Assert.Equal(parsedPrefix.IsIPv4 ? "192.0.2.1" : "fe80::1", bypass.NextHop);
                Assert.Contains(decision.Desired.BypassDecisions, item => item.Prefix == prefix && item.Mode == "add");
            }
        }

        WindowsL3MutationOperation[] routeOperations = operations.Where(operation => operation.Kind == "addRoute").ToArray();
        WindowsL3MutationOperation[] captureOperations = routeOperations.Where(operation => operation.IfIndex == FakeWindowsL3PowerShellRunner.TunIndex).ToArray();
        Assert.Equal(new[] { "0.0.0.0/0", "::/0" }, captureOperations.Select(operation => operation.DestinationPrefix!).OrderBy(text => text, StringComparer.Ordinal).ToArray());
        Assert.All(captureOperations, operation => Assert.Equal(operation.AddressFamily == "IPv4" ? "0.0.0.0" : "::", operation.NextHop));
        Assert.Equal(decision.Desired.BypassRoutes.Count, routeOperations.Count(operation => operation.IfIndex != FakeWindowsL3PowerShellRunner.TunIndex));
        Assert.DoesNotContain(routeOperations, operation => operation.IfIndex == FakeWindowsL3PowerShellRunner.TunIndex && planCapturePrefixes.Contains(operation.DestinationPrefix!));
        int lastBypass = operations.ToList().FindLastIndex(operation => operation.Kind == "addRoute" && operation.IfIndex != FakeWindowsL3PowerShellRunner.TunIndex);
        int firstCapture = operations.ToList().FindIndex(operation => operation.Kind == "addRoute" && operation.IfIndex == FakeWindowsL3PowerShellRunner.TunIndex);
        Assert.True(lastBypass >= 0 && firstCapture > lastBypass, "All bypass routes must be installed before the compact default capture routes.");
        Assert.All(routeOperations, operation => Assert.Equal(1, operation.RouteMetric));
        Assert.Equal(new[] { "snapshot" }, fake.RequestOps);
        Assert.Equal(0, fake.MutationCount);
    }
    [Fact]
    public async Task FullTunnelPlanFailsClosedWhenMoreSpecificRouteWouldLeakCapture()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        ProtectionPolicy protections = ProtectionPolicy.Create(relayEndpoints: new[] { RelayV4, RelayV6 });
        CapturePlan capturePlan = CapturePlan.Create(CaptureConfiguration.FullTunnel, protections);
        PlatformTunPlan plan = PlatformTunPlan.Create(capturePlan, new TunInterfaceRequest(FakeWindowsL3PowerShellRunner.TunAlias, LeaseV4, LeaseV6, 1400));
        var backend = new WindowsL3ClientTunBackend(fake, WindowsL3ClientTunBackend.DefaultPowerShellExecutable, null);
        WindowsL3Snapshot snapshot = await backend.ReadSnapshotForTestingAsync();
        WindowsL3Requirements requirements = WindowsL3ClientTunPlanner.RequirementsFromPlan(plan);
        WindowsPlatformBackendException failure = Assert.Throws<WindowsPlatformBackendException>(() =>
            WindowsL3ClientTunPlanner.BuildDecision(snapshot, requirements, new WindowsPlatformOptions()));
        Assert.Equal("route.specificity-conflict", failure.Operation);
        Assert.Equal(0, fake.MutationCount);
    }

    [Fact]
    public async Task PlannerRejectsContradictoryCaptureAndBypassRequirements()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        var backend = new WindowsL3ClientTunBackend(fake, WindowsL3ClientTunBackend.DefaultPowerShellExecutable, null);
        WindowsL3Snapshot snapshot = await backend.ReadSnapshotForTestingAsync();
        WindowsL3Requirements requirements = WindowsL3ClientTunPlanner.RequirementsFromPlan(Planned(3));
        requirements.Bypasses.Add(new WindowsL3PrefixRequirement { Id = "test.overlap", Prefix = "198.51.100.0/25", Reason = "overlap test" });
        WindowsPlatformBackendException failure = Assert.Throws<WindowsPlatformBackendException>(() =>
            WindowsL3ClientTunPlanner.BuildDecision(snapshot, requirements, new WindowsPlatformOptions()));
        Assert.Equal("plan.overlap", failure.Operation);
        Assert.Equal(0, fake.MutationCount);
    }

    [Fact]
    public async Task CompactFullTunnelRejectsExistingPhysicalDefaultWithUnbeatableEffectiveMetric()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.DestinationPrefix == "192.0.2.0/24");
        // Interface metric 2 + route metric 0 equals the minimum possible Wintun capture effective metric
        // (interface metric 1 + capture route metric 1), so the compact default cannot win route selection.
        fake.Interface(FakeWindowsL3PowerShellRunner.PhysicalIndex, "IPv4").InterfaceMetric = 2;
        string dir = NewStateDirectory();
        try
        {
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            WindowsPlatformBackendException failure = await AssertApplyFailsAsync(platform, Lease(3), PlannedFullTunnel(), "route.metric-conflict");
            Assert.Contains("would have effective metric 2", failure.Message);
            Assert.Contains("has effective metric 2", failure.Message);
            Assert.Equal(0, fake.MutationCount);
            Assert.Empty(fake.TunAddresses);
            Assert.Empty(fake.FirewallRules);
            Assert.Empty(JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task CompactFullTunnelLowersTunInterfaceMetricToBeatLowMetricPhysicalDefault()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.DestinationPrefix == "192.0.2.0/24");
        // Mirrors windows-latest Windows Server 2025: the physical default route has effective metric 5; the default
        // WindowsPlatformOptions values (TUN interface metric 5 + capture route metric 1 = 6) would lose or tie. The
        // planner must lower the owned TUN interface metric to 3 so captured defaults have effective metric 4.
        fake.Interface(FakeWindowsL3PowerShellRunner.PhysicalIndex, "IPv4").InterfaceMetric = 5;
        fake.Interface(FakeWindowsL3PowerShellRunner.PhysicalIndex, "IPv6").InterfaceMetric = 5;
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), PlannedFullTunnel());
            Assert.Equal(3, fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv4").InterfaceMetric);
            Assert.Equal(3, fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv6").InterfaceMetric);
            Assert.Equal("Disabled", fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv4").AutomaticMetric);
            Assert.Equal("Disabled", fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv6").AutomaticMetric);
            Assert.Equal(5, fake.Interface(FakeWindowsL3PowerShellRunner.PhysicalIndex, "IPv4").InterfaceMetric);
            Assert.Equal(5, fake.Interface(FakeWindowsL3PowerShellRunner.PhysicalIndex, "IPv6").InterfaceMetric);
            Assert.Contains(fake.Routes, route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex
                && route.DestinationPrefix == "0.0.0.0/0" && route.RouteMetric == 1);
            Assert.Contains(fake.Routes, route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex
                && route.DestinationPrefix == "::/0" && route.RouteMetric == 1);
            await platform.RollbackAsync();
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task CompactFullTunnelPostApplyVerificationRejectsBypassCoverageDriftAndRestoresBaseline()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.DestinationPrefix == "192.0.2.0/24");
        // A pre-existing non-Wintun route already covers this bypass, so the plan does not own a duplicate route for it.
        fake.AddRoute("IPv6", "fc00::/7", FakeWindowsL3PowerShellRunner.PhysicalIndex, "::", 0, "NetMgmt");
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            bool injected = false;
            fake.BeforeSnapshot = () =>
            {
                if (!injected && fake.Routes.Any(route => route.DestinationPrefix == "::/0" && route.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex && route.Protocol == "NetMgmt"))
                {
                    fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.DestinationPrefix == "fc00::/7");
                    injected = true;
                    fake.BeforeSnapshot = null;
                }
            };
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            WindowsPlatformBackendException failure = await AssertApplyFailsAsync(platform, Lease(3), PlannedFullTunnel(), "write.apply-verify");
            Assert.True(injected);
            Assert.Contains("Protected bypass prefix fc00::/7 is not fully covered", failure.Message);
            // Compensation removes owned state but must not recreate a pre-existing (not owned) route that drifted away.
            fake.AddRoute("IPv6", "fc00::/7", FakeWindowsL3PowerShellRunner.PhysicalIndex, "::", 0, "NetMgmt");
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task CompactFullTunnelPostApplyVerificationRejectsInjectedNonTargetRouteOutsideBypass()
    {
        const string leakPrefix = "198.18.0.0/24";
        var fake = new FakeWindowsL3PowerShellRunner();
        fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.DestinationPrefix == "192.0.2.0/24");
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            bool injected = false;
            fake.BeforeSnapshot = () =>
            {
                if (!injected && fake.Routes.Any(route => route.DestinationPrefix == "0.0.0.0/0" && route.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex && route.Protocol == "NetMgmt"))
                {
                    fake.AddRoute("IPv4", leakPrefix, FakeWindowsL3PowerShellRunner.PhysicalIndex, "192.0.2.1", 0, "NetMgmt");
                    injected = true;
                    fake.BeforeSnapshot = null;
                }
            };
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            WindowsPlatformBackendException failure = await AssertApplyFailsAsync(platform, Lease(3), PlannedFullTunnel(), "write.apply-verify");
            Assert.True(injected);
            Assert.Contains("outside every protected bypass prefix", failure.Message);
            Assert.Contains(leakPrefix, fake.Routes.Where(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex).Select(route => route.DestinationPrefix));
            fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.DestinationPrefix == leakPrefix);
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task CompactFullTunnelPostApplyVerificationRejectsPhysicalDefaultMetricRegression()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.DestinationPrefix == "192.0.2.0/24");
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            bool injected = false;
            fake.BeforeSnapshot = () =>
            {
                if (!injected && fake.Routes.Any(route => route.DestinationPrefix == "0.0.0.0/0" && route.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex && route.Protocol == "NetMgmt"))
                {
                    fake.Interface(FakeWindowsL3PowerShellRunner.PhysicalIndex, "IPv4").InterfaceMetric = 3;
                    injected = true;
                    fake.BeforeSnapshot = null;
                }
            };
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            WindowsPlatformBackendException failure = await AssertApplyFailsAsync(platform, Lease(3), PlannedFullTunnel(), "write.apply-verify");
            Assert.True(injected);
            Assert.Contains("not worse than compact capture default effective metric", failure.Message);
            fake.Interface(FakeWindowsL3PowerShellRunner.PhysicalIndex, "IPv4").InterfaceMetric = 25;
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task SnapshotFailureFailsClosedBeforeMutationAndIsRetryable()
    {
        var fake = new FakeWindowsL3PowerShellRunner { FailSnapshots = true };
        string dir = NewStateDirectory();
        try
        {
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await AssertApplyFailsAsync(platform, Lease(3), Planned(3), "snapshot.read");
            Assert.Equal(0, fake.MutationCount);
            Assert.Empty(JournalStatuses(dir));
            fake.FailSnapshots = false;
            await platform.ApplyAsync(Lease(3), Planned(3));
            AssertAppliedDualStack(fake);
            await platform.RollbackAsync();
            AssertBaselineTun(fake);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task PlatformLifecycleRejectsDoubleApplyAndAllowsFreshApplyAfterRollback()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.RollbackAsync(); // no-op before apply
            await platform.ApplyAsync(Lease(3), Planned(3));
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await platform.ApplyAsync(Lease(3), Planned(3)));
            await platform.RollbackAsync();
            await platform.RollbackAsync(); // idempotent no-op
            AssertBaselineTun(fake);
            await platform.ApplyAsync(Lease(3, state: L3LeaseState.Active), Planned(3));
            AssertAppliedDualStack(fake);
            await platform.RollbackAsync();
            await platform.DisposeAsync();
            await Assert.ThrowsAsync<ObjectDisposedException>(async () => await platform.ApplyAsync(Lease(3), Planned(3)));
            AssertBaseBaseline(fake);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task FactorySelectsWindowsImplementationOnWindowsAndExposesSupportPredicate()
    {
        Assert.Equal(OperatingSystem.IsLinux() || OperatingSystem.IsWindows() || OperatingSystem.IsMacOS(), L3ClientTunPlatforms.IsSupported);
        if (!OperatingSystem.IsWindows()) return;
        string dir = NewStateDirectory();
        try
        {
            var platform = L3ClientTunPlatforms.Create(Request(dir));
            try
            {
                Assert.IsType<WindowsL3ClientTunPlatform>(platform);
            }
            finally
            {
                await platform.DisposeAsync();
            }
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task WindowsPowerShellSnapshotScriptIsReadableWhenWindowsHosted()
    {
        if (!OperatingSystem.IsWindows()) return;
        // Read-only smoke test of the actual script, cmdlet parameter names and JSON shape without requiring elevation.
        var backend = new WindowsL3ClientTunBackend(new SystemCommandRunner(), WindowsL3ClientTunBackend.DefaultPowerShellExecutable, null);
        WindowsL3Snapshot snapshot = await backend.ReadSnapshotForTestingAsync();
        Assert.NotEmpty(snapshot.Adapters);
        Assert.NotEmpty(snapshot.Routes);
        Assert.All(snapshot.IpInterfaces, row => Assert.Contains(row.AddressFamily, new[] { "IPv4", "IPv6" }));
        Assert.True(snapshot.FirewallAccessible || !string.IsNullOrWhiteSpace(snapshot.FirewallError), "A firewall readback failure must be reported as an unavailable firewall state with a diagnostic, never silently treated as an empty rule set.");
    }

    [Fact]
    public async Task DualStackApplyInstallsScopedTranslatedIcmpFirewallRulesAndRollbackRemovesThem()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);

            await platform.ApplyAsync(Lease(3), Planned(3));

            Assert.Equal(2, fake.FirewallRules.Count);
            FakeWindowsL3PowerShellRunner.FirewallRuleState v4 = Assert.Single(fake.FirewallRules, rule => rule.Protocol == "ICMPv4");
            Assert.Equal(OwnedFirewallRuleName("ICMPv4"), v4.Name);
            Assert.Equal(v4.Name, v4.DisplayName);
            Assert.False(string.IsNullOrWhiteSpace(v4.Description));
            Assert.Equal("Inbound", v4.Direction);
            Assert.Equal("Allow", v4.Action);
            Assert.Equal(3, v4.IcmpType);
            Assert.Equal(FakeWindowsL3PowerShellRunner.TunAlias, v4.InterfaceAlias);
            Assert.Equal("203.0.113.2", v4.LocalAddress);
            Assert.Equal("Any", v4.Profile);
            Assert.True(v4.Enabled);
            FakeWindowsL3PowerShellRunner.FirewallRuleState v6 = Assert.Single(fake.FirewallRules, rule => rule.Protocol == "ICMPv6");
            Assert.Equal(OwnedFirewallRuleName("ICMPv6"), v6.Name);
            Assert.Equal(v6.Name, v6.DisplayName);
            Assert.Equal("Inbound", v6.Direction);
            Assert.Equal("Allow", v6.Action);
            Assert.Equal(1, v6.IcmpType);
            Assert.Equal(FakeWindowsL3PowerShellRunner.TunAlias, v6.InterfaceAlias);
            Assert.Equal("fd00:10::2", v6.LocalAddress);
            Assert.Equal("Any", v6.Profile);
            Assert.True(v6.Enabled);

            int lastAddRoute = fake.MutationDetails.FindLastIndex(detail => detail.StartsWith("addRoute:", StringComparison.Ordinal));
            int firstAddFirewall = fake.MutationDetails.FindIndex(detail => detail.StartsWith("addFirewallRule:", StringComparison.Ordinal));
            Assert.True(lastAddRoute >= 0 && firstAddFirewall > lastAddRoute, "Owned translated-ICMP firewall rules must be installed after the lease addresses and routes.");
            Assert.Equal(new[] { "Applied" }, JournalStatuses(dir));

            fake.MutationDetails.Clear();
            await platform.RollbackAsync();

            Assert.Empty(fake.FirewallRules);
            int firstRemoveFirewall = fake.MutationDetails.FindIndex(detail => detail.StartsWith("removeFirewallRule:", StringComparison.Ordinal));
            int firstRemoveRoute = fake.MutationDetails.FindIndex(detail => detail.StartsWith("removeRoute:", StringComparison.Ordinal));
            Assert.True(firstRemoveFirewall >= 0, "Rollback must remove owned firewall rules.");
            Assert.True(firstRemoveRoute > firstRemoveFirewall, "Owned firewall rules must be removed before routes and lease addresses.");
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Theory]
    [InlineData(1, "ICMPv4", 3, "203.0.113.2")]
    [InlineData(2, "ICMPv6", 1, "fd00:10::2")]
    public async Task SingleFamilyLeaseInstallsOnlyMatchingTranslatedIcmpFirewallAllowance(int mask, string protocol, int icmpType, string localAddress)
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(mask), Planned(mask));
            FakeWindowsL3PowerShellRunner.FirewallRuleState rule = Assert.Single(fake.FirewallRules);
            Assert.Equal(OwnedFirewallRuleName(protocol), rule.Name);
            Assert.Equal(protocol, rule.Protocol);
            Assert.Equal(icmpType, rule.IcmpType);
            Assert.Equal(FakeWindowsL3PowerShellRunner.TunAlias, rule.InterfaceAlias);
            Assert.Equal(localAddress, rule.LocalAddress);
            Assert.Equal("Inbound", rule.Direction);
            Assert.Equal("Allow", rule.Action);
            Assert.Equal("Any", rule.Profile);
            Assert.True(rule.Enabled);
            await platform.RollbackAsync();
            Assert.Empty(fake.FirewallRules);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task ApplyFailsClosedWithoutMutationWhenStaleOwnedFirewallRuleExists()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            fake.FirewallRules.Add(new FakeWindowsL3PowerShellRunner.FirewallRuleState
            {
                Name = OwnedFirewallRuleName("ICMPv4"),
                DisplayName = OwnedFirewallRuleName("ICMPv4"),
                Direction = "Inbound",
                Action = "Allow",
                Protocol = "ICMPv4",
                IcmpType = 3,
                InterfaceAlias = FakeWindowsL3PowerShellRunner.TunAlias,
                LocalAddress = "203.0.113.99",
                Profile = "Any",
                Enabled = true,
            });
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await AssertApplyFailsAsync(platform, Lease(3), Planned(3), "firewall.collision");
            Assert.Equal(0, fake.MutationCount);
            Assert.Single(fake.FirewallRules);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task ApplyFailsClosedWithoutMutationWhenFirewallStateIsUnavailable()
    {
        var fake = new FakeWindowsL3PowerShellRunner { FirewallError = "simulated firewall readback access denied" };
        string dir = NewStateDirectory();
        try
        {
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await AssertApplyFailsAsync(platform, Lease(3), Planned(3), "firewall.unavailable");
            Assert.Equal(0, fake.MutationCount);
            Assert.Empty(fake.FirewallRules);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task RollbackFailsClosedWithoutMutationWhenFirewallStateBecomesUnavailable()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            fake.FirewallError = "simulated firewall readback access denied";
            int mutationsBefore = fake.MutationCount;

            L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
            Assert.Equal("l3.rollback_failed", failure.Code);
            Assert.Equal(mutationsBefore, fake.MutationCount);
            Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));
            Assert.Equal(2, fake.FirewallRules.Count);
            Assert.NotEmpty(fake.TunAddresses);

            fake.FirewallError = "";
            await platform.RollbackAsync();
            Assert.Empty(fake.FirewallRules);
            AssertBaselineTun(fake);
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task FirewallRuleApplyFailureCompensatesEarlierRuleAndRestoresBaseline()
    {
        var fake = new FakeWindowsL3PowerShellRunner { FailOnMutateKindOccurrenceOnce = ("addFirewallRule", 2) };
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await AssertApplyFailsAsync(platform, Lease(3), Planned(3), "write.apply");
            Assert.Empty(fake.FirewallRules);
            Assert.Contains(fake.MutationDetails, detail => detail.StartsWith("addFirewallRule:", StringComparison.Ordinal));
            Assert.Contains(fake.MutationDetails, detail => detail.StartsWith("removeFirewallRule:", StringComparison.Ordinal));
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task RollbackFirewallRemovalFailureRetainsJournalAndRetryRemovesRules()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            Assert.Equal(2, fake.FirewallRules.Count);
            fake.FailOnMutateKindOnce = "removeFirewallRule";
            int mutationsBefore = fake.MutationCount;
            L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
            Assert.Equal("l3.rollback_failed", failure.Code);
            Assert.Equal(mutationsBefore + 1, fake.MutationCount);
            Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));
            Assert.Equal(2, fake.FirewallRules.Count);
            Assert.NotEmpty(fake.TunAddresses);

            await platform.RollbackAsync();
            Assert.Empty(fake.FirewallRules);
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task FirewallCompensationFailureJournalIsRecoveredByFreshPlatformAfterDispose()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        fake.FailOnMutateKindOccurrenceOnce = ("addFirewallRule", 2);
        fake.FailMutateKindsInOrder("removeFirewallRule");
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using (WindowsL3ClientTunPlatform first = CreatePlatform(fake, dir))
            {
                L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await first.ApplyAsync(Lease(3), Planned(3)));
                Assert.Equal("l3.rollback_failed", failure.Code);
                Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));
                Assert.Single(fake.FirewallRules);
            }
            Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));

            await using (WindowsL3ClientTunPlatform second = CreatePlatform(fake, dir))
            {
                await second.ApplyAsync(Lease(3), Planned(3));
                Assert.Equal(2, fake.FirewallRules.Count);
                Assert.Equal(new[] { "Applied", "RolledBack" }, JournalStatuses(dir));
                await second.RollbackAsync();
                Assert.Empty(fake.FirewallRules);
                AssertBaselineTun(fake);
                Assert.Equal(baselineRoutes, fake.RouteLines());
                Assert.Equal(baselineAddresses, fake.AddressLines());
                Assert.Equal(new[] { "RolledBack", "RolledBack" }, JournalStatuses(dir));
            }
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task RollbackRefusesToDeleteReplacedFirewallRuleAndRetainsJournal()
    {
        await AssertRestoreCollisionAsync(
            fake =>
            {
                FakeWindowsL3PowerShellRunner.FirewallRuleState rule = fake.FirewallRules.Single(candidate => candidate.Protocol == "ICMPv4");
                rule.LocalAddress = "203.0.113.99";
                return () => rule.LocalAddress = "203.0.113.2";
            },
            "restore.firewall-collision",
            fake => Assert.Contains(fake.FirewallRules, rule => rule.Protocol == "ICMPv4" && rule.LocalAddress == "203.0.113.99"));
    }

    [Fact]
    public async Task RollbackCleansOwnedFirewallRulesWhenWintunAdapterProvablyDisappeared()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] physicalBaselineRoutes = fake.RouteLines().Where(line => line.Split('|')[1] != "42").ToArray();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            fake.Adapters.RemoveAll(adapter => adapter.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex);
            fake.Interfaces.RemoveAll(row => row.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex);
            fake.Addresses.RemoveAll(address => address.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex);
            fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex);

            await platform.RollbackAsync();
            Assert.Empty(fake.FirewallRules);
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
            Assert.Equal(physicalBaselineRoutes, fake.RouteLines());
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public void WorkerScriptScansOwnedRulesByNameAndReadsDescription()
    {
        string script = WindowsL3ClientTunBackend.PowerShellWorkerScript;
        Assert.Contains("-Filter \"ElementName LIKE 'TsubasaSharp-L3-%'\"", script, StringComparison.Ordinal);
        Assert.Contains("$ruleName = [string]$rule.ElementName", script, StringComparison.Ordinal);
        Assert.DoesNotContain("DisplayName LIKE 'TsubasaSharp-L3-%'", script, StringComparison.Ordinal);
        Assert.Contains("description = [string]$typedRule.Description", script, StringComparison.Ordinal);
    }

    [Fact]
    public void WorkerScriptSeparatesNonMetricInterfaceRestoreFromAutomaticMetricEnable()
    {
        string script = WindowsL3ClientTunBackend.PowerShellWorkerScript;
        Assert.Contains("if ($hasBaseChange) { Set-NetIPInterface @baseParameters | Out-Null }", script, StringComparison.Ordinal);
        Assert.Contains("if ($hasMetricChange) { Set-NetIPInterface @metricParameters | Out-Null }", script, StringComparison.Ordinal);
        Assert.Contains("if ($automaticMetric -ne 'Enabled') { $metricParameters['InterfaceMetric'] = [int]$operation.metric; $hasMetricChange = $true }", script, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ApplyFailsClosedWithoutMutationWhenOwnedRuleDisplayNameChangedExternally()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            fake.FirewallRules.Add(new FakeWindowsL3PowerShellRunner.FirewallRuleState
            {
                Name = OwnedFirewallRuleName("ICMPv4"),
                DisplayName = "renamed-by-external-operator",
                Description = "changed externally",
                Direction = "Inbound",
                Action = "Allow",
                Protocol = "ICMPv4",
                IcmpType = 3,
                InterfaceAlias = FakeWindowsL3PowerShellRunner.TunAlias,
                LocalAddress = "203.0.113.2",
                Profile = "Any",
                Enabled = true,
            });
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await AssertApplyFailsAsync(platform, Lease(3), Planned(3), "firewall.collision");
            Assert.Equal(0, fake.MutationCount);
            Assert.Single(fake.FirewallRules, rule => rule.DisplayName == "renamed-by-external-operator");
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task RollbackRefusesToDeleteFirewallRuleWithChangedDisplayNameAndRetainsJournal()
    {
        await AssertRestoreCollisionAsync(
            fake =>
            {
                FakeWindowsL3PowerShellRunner.FirewallRuleState rule = fake.FirewallRules.Single(candidate => candidate.Protocol == "ICMPv4");
                rule.DisplayName = "renamed-by-external-operator";
                return () => rule.DisplayName = OwnedFirewallRuleName("ICMPv4");
            },
            "restore.firewall-collision",
            fake => Assert.Contains(fake.FirewallRules, rule => rule.Protocol == "ICMPv4" && rule.DisplayName == "renamed-by-external-operator"));
    }

    [Fact]
    public async Task RollbackRefusesToDeleteFirewallRuleWithChangedDescriptionAndRetainsJournal()
    {
        string originalDescription = "";
        await AssertRestoreCollisionAsync(
            fake =>
            {
                FakeWindowsL3PowerShellRunner.FirewallRuleState rule = fake.FirewallRules.Single(candidate => candidate.Protocol == "ICMPv4");
                originalDescription = rule.Description;
                rule.Description = "changed externally";
                return () => rule.Description = originalDescription;
            },
            "restore.firewall-collision",
            fake => Assert.Contains(fake.FirewallRules, rule => rule.Protocol == "ICMPv4" && rule.Description == "changed externally"));
    }

    [Fact]
    public async Task RollbackRefusesUnexpectedOwnedPrefixFirewallRuleAndRetainsJournal()
    {
        await AssertRestoreCollisionAsync(
            fake =>
            {
                var extra = new FakeWindowsL3PowerShellRunner.FirewallRuleState
                {
                    Name = OwnedFirewallRuleName("ICMPv4") + "-EXTRA",
                    DisplayName = OwnedFirewallRuleName("ICMPv4"),
                    Description = "unexpected owned-prefix rule",
                    Direction = "Inbound",
                    Action = "Allow",
                    Protocol = "ICMPv4",
                    IcmpType = 3,
                    InterfaceAlias = FakeWindowsL3PowerShellRunner.TunAlias,
                    LocalAddress = "203.0.113.2",
                    Profile = "Any",
                    Enabled = true,
                };
                fake.FirewallRules.Add(extra);
                return () => fake.FirewallRules.Remove(extra);
            },
            "restore.firewall-collision",
            fake => Assert.Contains(fake.FirewallRules, rule => rule.Name == OwnedFirewallRuleName("ICMPv4") + "-EXTRA"));
    }

    [Fact]
    public async Task MalformedFirewallSnapshotDtoFailsClosedWithoutMutation()
    {
        string[] malformedSnapshots =
        [
            "{\"adapters\":[],\"ipInterfaces\":[],\"addresses\":[],\"routes\":[],\"firewallRules\":[{\"Name\":\"TsubasaSharp-L3-0123456789abcdef-ICMPv4\",\"DisplayName\":\"TsubasaSharp-L3-0123456789abcdef-ICMPv4\",\"Description\":\"x\",\"Direction\":\"Inbound\",\"Action\":\"Allow\",\"Protocol\":\"ICMPv4\",\"IcmpType\":\"bogus\",\"InterfaceAlias\":\"ts-tun0\",\"LocalAddress\":\"203.0.113.2\",\"Profile\":\"Any\",\"Enabled\":\"True\"}]}",
            "{\"adapters\":[],\"ipInterfaces\":[],\"addresses\":[],\"routes\":[]}",
            "{\"adapters\":[],\"ipInterfaces\":[],\"addresses\":[],\"routes\":[],\"firewallRules\":[null]}",
        ];
        foreach (string malformed in malformedSnapshots)
        {
            var fake = new FakeWindowsL3PowerShellRunner { SnapshotOutputOverride = malformed };
            string dir = NewStateDirectory();
            try
            {
                await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
                WindowsPlatformBackendException failure = await AssertApplyFailsAsync(platform, Lease(3), Planned(3), "snapshot.parse");
                Assert.Contains("malformed", failure.Message, StringComparison.OrdinalIgnoreCase);
                Assert.Equal(0, fake.MutationCount);
                Assert.Empty(fake.FirewallRules);
            }
            finally
            {
                TryDelete(dir);
            }
        }
    }

    [Fact]
    public async Task RestoreRejectsMalformedJournaledFirewallRuleIdentityBeforeBuildingMutations()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        var backend = new WindowsL3ClientTunBackend(fake, WindowsL3ClientTunBackend.DefaultPowerShellExecutable, null);
        PlatformTunPlan plan = Planned(3);
        WindowsL3Requirements requirements = WindowsL3ClientTunPlanner.RequirementsFromPlan(plan);
        WindowsL3Snapshot snapshot = await backend.ReadSnapshotForTestingAsync();
        WindowsL3Decision decision = WindowsL3ClientTunPlanner.BuildDecision(snapshot, requirements, new WindowsPlatformOptions());
        WindowsL3OwnedFirewallRule valid = Assert.Single(decision.Desired.FirewallRules, rule => rule.Protocol == "ICMPv4");
        WindowsL3OwnedFirewallRule[] malformed =
        [
            CloneOwnedFirewallRule(valid, name: valid.Name + "-EXTRA", displayName: valid.Name + "-EXTRA"),
            CloneOwnedFirewallRule(valid, name: valid.Name[..^"ICMPv4".Length] + "ICMPv6", displayName: valid.Name[..^"ICMPv4".Length] + "ICMPv6"),
            CloneOwnedFirewallRule(valid, description: "changed description"),
            CloneOwnedFirewallRule(valid, displayName: "changed display name"),
            CloneOwnedFirewallRule(valid, localAddress: "fd00:10::2"),
        ];
        foreach (WindowsL3OwnedFirewallRule bad in malformed)
        {
            WindowsL3Desired desired = new()
            {
                Ipv4 = decision.Desired.Ipv4,
                Ipv6 = decision.Desired.Ipv6,
                Addresses = decision.Desired.Addresses,
                BypassRoutes = decision.Desired.BypassRoutes,
                CaptureRoutes = decision.Desired.CaptureRoutes,
                BypassDecisions = decision.Desired.BypassDecisions,
                FirewallRules = [bad, decision.Desired.FirewallRules.Single(rule => rule.Protocol == "ICMPv6")],
            };
            WindowsPlatformBackendException failure = Assert.Throws<WindowsPlatformBackendException>(
                () => WindowsL3ClientTunPlanner.BuildRestoreOperations(snapshot, decision.Baseline, desired, requirements));
            Assert.Equal("restore.firewall-collision", failure.Operation);
        }
    }

    private static WindowsL3OwnedFirewallRule CloneOwnedFirewallRule(WindowsL3OwnedFirewallRule source, string? name = null,
        string? displayName = null, string? description = null, string? localAddress = null)
        => new()
        {
            Name = name ?? source.Name,
            DisplayName = displayName ?? source.DisplayName,
            Description = description ?? source.Description,
            Direction = source.Direction,
            Action = source.Action,
            Protocol = source.Protocol,
            IcmpType = source.IcmpType,
            InterfaceAlias = source.InterfaceAlias,
            LocalAddress = localAddress ?? source.LocalAddress,
            Profile = source.Profile,
            Enabled = source.Enabled,
        };

    [Fact]
    public async Task FullTunnelWithIPv4RelayAndNoIPv6DefaultAddsOnLinkIPv6BypassesAndRollsBack()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.DestinationPrefix == "192.0.2.0/24");
        fake.Routes.RemoveAll(route => route.AddressFamily == "IPv6" && route.DestinationPrefix == "::/0");
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            ProtectionPolicy protections = ProtectionPolicy.Create(relayEndpoints: [RelayV4]);
            CapturePlan capturePlan = CapturePlan.Create(CaptureConfiguration.FullTunnel, protections);
            PlatformTunPlan plan = PlatformTunPlan.Create(capturePlan, new TunInterfaceRequest(FakeWindowsL3PowerShellRunner.TunAlias, LeaseV4, LeaseV6, 1400));
            Assert.Contains(plan.BypassRoutes, route => route.Prefix.ToString() == "fc00::/7");
            Assert.Contains(plan.CaptureRoutes, route => route.Prefix.IsIPv6);
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);

            await platform.ApplyAsync(Lease(3), plan);

            AssertAppliedDualStack(fake, expectedTunMetric: 4);
            Assert.Contains(fake.Routes, route => route.DestinationPrefix == "fc00::/7" && route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.NextHop == "::" && route.RouteMetric == 1 && route.Protocol == "NetMgmt");
            Assert.Contains(fake.Routes, route => route.DestinationPrefix == "::/0" && route.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex && route.NextHop == "::" && route.RouteMetric == 1 && route.Protocol == "NetMgmt");
            List<FakeWindowsL3PowerShellRunner.RouteState> addedIpv6 = fake.Routes.Where(route => route.AddressFamily == "IPv6" && route.Protocol == "NetMgmt").ToList();
            Assert.NotEmpty(addedIpv6);
            Assert.Single(addedIpv6, route => route.DestinationPrefix == "::/0" && route.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex);
            Assert.All(addedIpv6.Where(route => route.DestinationPrefix != "::/0"), route =>
            {
                Assert.Equal(FakeWindowsL3PowerShellRunner.PhysicalIndex, route.InterfaceIndex);
                Assert.Equal("::", route.NextHop);
            });
            Assert.All(addedIpv6, route => Assert.Equal(1, route.RouteMetric));
            Assert.DoesNotContain(addedIpv6, route => route.DestinationPrefix == "fe80::/64");
            Assert.DoesNotContain(addedIpv6, route => plan.CaptureRoutes.Any(capture => capture.Prefix.IsIPv6 && capture.Prefix.ToString() == route.DestinationPrefix));
            Assert.Equal(new[] { "Applied" }, JournalStatuses(dir));

            await platform.RollbackAsync();
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task FullTunnelWithIPv6RelayAndNoIPv6DefaultFailsClosedWithoutMutation()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        fake.Routes.RemoveAll(route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.DestinationPrefix == "192.0.2.0/24");
        fake.Routes.RemoveAll(route => route.AddressFamily == "IPv6" && route.DestinationPrefix == "::/0");
        string dir = NewStateDirectory();
        try
        {
            ProtectionPolicy protections = ProtectionPolicy.Create(relayEndpoints: [RelayV6]);
            CapturePlan capturePlan = CapturePlan.Create(CaptureConfiguration.FullTunnel, protections);
            PlatformTunPlan plan = PlatformTunPlan.Create(capturePlan, new TunInterfaceRequest(FakeWindowsL3PowerShellRunner.TunAlias, LeaseV4, LeaseV6, 1400));
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);

            await AssertApplyFailsAsync(platform, Lease(3), plan, "route.no-physical-default");
            Assert.Equal(0, fake.MutationCount);
            Assert.Empty(fake.TunAddresses);
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task DualStackSplitCaptureWithIPv4RelayAndNoIPv6DefaultSkipsUnroutedIPv6Bypass()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        fake.Routes.RemoveAll(route => route.AddressFamily == "IPv6" && route.DestinationPrefix == "::/0");
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            PlatformTunPlan plan = Planned(3, relays: [RelayV4]);
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), plan);
            AssertAppliedDualStack(fake);
            Assert.DoesNotContain(fake.Routes, route => route.AddressFamily == "IPv6" && route.InterfaceIndex == FakeWindowsL3PowerShellRunner.PhysicalIndex && route.DestinationPrefix != "fe80::/64");
            await platform.RollbackAsync();
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
        }
        finally
        {
            TryDelete(dir);
        }
    }

    private static async Task AssertRestoreCollisionAsync(
        Func<FakeWindowsL3PowerShellRunner, Action> inject, string expectedOperation, Action<FakeWindowsL3PowerShellRunner> assertRetained)
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            Action revert = inject(fake);
            int mutationsBefore = fake.MutationCount;
            int snapshotsBefore = fake.SnapshotCount;

            L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
            Assert.Equal("l3.rollback_failed", failure.Code);
            Assert.Contains("durable journal was retained", failure.Message);
            WindowsPlatformBackendException? backendFailure = FindBackendFailure(failure);
            Assert.NotNull(backendFailure);
            Assert.True(backendFailure!.Operation == expectedOperation, $"Expected {expectedOperation}, got {backendFailure.Operation}: {backendFailure.Message}");
            Assert.Equal(mutationsBefore, fake.MutationCount);
            Assert.Equal(snapshotsBefore + 1, fake.SnapshotCount);
            assertRetained(fake);
            Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));

            revert();
            await platform.RollbackAsync();
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task OneShotMutationReturningPostSnapshotAppliesAndRollsBackWithoutExtraSnapshot()
    {
        var fake = new FakeWindowsL3PowerShellRunner { MutationReturnsSnapshot = true };
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);

            await platform.ApplyAsync(Lease(3), Planned(3));
            AssertAppliedDualStack(fake);
            Assert.Equal(3, fake.SnapshotCount);
            Assert.Equal(1, fake.MutationCount);

            await platform.RollbackAsync();
            AssertBaseBaseline(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(4, fake.SnapshotCount);
            Assert.Equal(2, fake.MutationCount);
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task OneShotMalformedMutationReturnFailsApplyClosedAndCompensates()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            fake.MutationOutputOverrides.Enqueue("not-json");
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);

            L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.ApplyAsync(Lease(3), Planned(3)));
            Assert.Equal("l3.platform_apply_failed", failure.Code);
            WindowsPlatformBackendException? backendFailure = FindBackendFailure(failure);
            Assert.NotNull(backendFailure);
            Assert.Equal("write.parse", backendFailure!.Operation);
            AssertBaseBaseline(fake);
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task OneShotMutationOkFalseLabelsRestoreAndRetainsJournalUntilRetry()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            fake.MutationOutputOverrides.Enqueue("{\"ok\":false}");

            L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
            Assert.Equal("l3.rollback_failed", failure.Code);
            WindowsPlatformBackendException? backendFailure = FindBackendFailure(failure);
            Assert.NotNull(backendFailure);
            Assert.Equal("write.restore", backendFailure!.Operation);
            Assert.Contains("did not report success", backendFailure.Message);
            Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));

            await platform.RollbackAsync();
            AssertBaseBaseline(fake);
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task SessionBackedPlatformApplyAndRollbackReuseOneWarmWorker()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        var session = new FakeWindowsL3PowerShellSession(fake);
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir, session);
            try
            {
                await platform.ApplyAsync(Lease(3), Planned(3));
                AssertAppliedDualStack(fake);
                Assert.Equal(4, session.SendCount);
                Assert.Equal(new[] { "snapshot", "snapshot", "snapshot", "mutate" }, session.Ops.ToArray());
                Assert.Equal(1, fake.MutationCount);

                await platform.RollbackAsync();
                AssertBaseBaseline(fake);
                Assert.Equal(baselineRoutes, fake.RouteLines());
                Assert.Equal(baselineAddresses, fake.AddressLines());
                Assert.Equal(6, session.SendCount);
                Assert.Equal(new[] { "snapshot", "snapshot", "snapshot", "mutate", "snapshot", "mutate" }, session.Ops.ToArray());
                Assert.Equal(2, fake.MutationCount);
                Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
            }
            finally
            {
                await platform.DisposeAsync();
            }
            Assert.Equal(1, session.DisposeCount);
            Assert.True(session.Disposed);
            await Assert.ThrowsAsync<ObjectDisposedException>(async () => await session.SendAsync("{\"op\":\"snapshot\"}"));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task SessionBackedMalformedMutationReturnFailsApplyClosedAndCompensates()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        var session = new FakeWindowsL3PowerShellSession(fake);
        string dir = NewStateDirectory();
        try
        {
            session.MutationResponseOverrides.Enqueue("not-json");
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir, session);
            L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.ApplyAsync(Lease(3), Planned(3)));
            Assert.Equal("l3.platform_apply_failed", failure.Code);
            WindowsPlatformBackendException? backendFailure = FindBackendFailure(failure);
            Assert.NotNull(backendFailure);
            Assert.Equal("write.parse", backendFailure!.Operation);
            AssertBaseBaseline(fake);
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task SessionBackedMutationOkFalseLabelsRestoreAndRetainsJournalUntilRetry()
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        var session = new FakeWindowsL3PowerShellSession(fake);
        string dir = NewStateDirectory();
        try
        {
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir, session);
            await platform.ApplyAsync(Lease(3), Planned(3));
            session.MutationResponseOverrides.Enqueue("{\"ok\":false}");

            L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
            Assert.Equal("l3.rollback_failed", failure.Code);
            WindowsPlatformBackendException? backendFailure = FindBackendFailure(failure);
            Assert.NotNull(backendFailure);
            Assert.Equal("write.restore", backendFailure!.Operation);
            Assert.Contains("did not report success", backendFailure.Message);
            Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));

            await platform.RollbackAsync();
            AssertBaseBaseline(fake);
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    private static async Task AssertRollbackFailsClosedThenRetryAfterRevertAsync(
        Func<FakeWindowsL3PowerShellRunner, Action> disrupt,
        string expectedOperation)
    {
        var fake = new FakeWindowsL3PowerShellRunner();
        string dir = NewStateDirectory();
        try
        {
            string[] baselineRoutes = fake.RouteLines();
            string[] baselineAddresses = fake.AddressLines();
            await using WindowsL3ClientTunPlatform platform = CreatePlatform(fake, dir);
            await platform.ApplyAsync(Lease(3), Planned(3));
            string[] appliedRoutes = fake.RouteLines();
            string[] appliedAddresses = fake.AddressLines();
            Action revert = disrupt(fake);
            int mutationsBefore = fake.MutationCount;
            int snapshotsBefore = fake.SnapshotCount;

            L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
            Assert.Equal("l3.rollback_failed", failure.Code);
            Assert.Contains("durable journal was retained", failure.Message);
            WindowsPlatformBackendException? backendFailure = FindBackendFailure(failure);
            Assert.NotNull(backendFailure);
            Assert.Equal(expectedOperation, backendFailure!.Operation);
            Assert.Equal(mutationsBefore, fake.MutationCount);
            Assert.Equal(snapshotsBefore + 1, fake.SnapshotCount);
            Assert.Equal(new[] { "RollbackFailed" }, JournalStatuses(dir));
            Assert.Equal(appliedRoutes, fake.RouteLines());
            Assert.Equal(appliedAddresses, fake.AddressLines());

            revert();
            await platform.RollbackAsync();
            AssertBaselineTun(fake);
            Assert.Equal(baselineRoutes, fake.RouteLines());
            Assert.Equal(baselineAddresses, fake.AddressLines());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    private static L3ClientPlatformRequest Request(string stateDirectory)
        => new(FakeWindowsL3PowerShellRunner.TunAlias, stateDirectory, "/usr/sbin/ip", new LinuxPlatformOptions());

    private static string OwnedFirewallRuleName(string protocol)
        => WindowsL3ClientTunPlanner.FirewallRulePrefix
            + WindowsL3ClientTunPlanner.FirewallGuidToken("{11111111-1111-1111-1111-111111111111}")
            + "-" + protocol;

    private static WindowsL3ClientTunPlatform CreatePlatform(FakeWindowsL3PowerShellRunner fake, string stateDirectory, IWindowsL3ClientTunPowerShellSession? session = null)
        => WindowsL3ClientTunPlatform.CreateForTesting(Request(stateDirectory), fake, session: session);

    private static L3LeaseSnapshot Lease(int mask = 3, ushort mtu = 1400, IPAddress? v4 = null, IPAddress? v6 = null,
        L3LeaseState state = L3LeaseState.Reserved, ulong leaseId = 0x10203040)
    {
        IPAddress v4Address = v4 ?? (((mask & 1) != 0) ? LeaseV4 : IPAddress.Any);
        IPAddress v6Address = v6 ?? (((mask & 2) != 0) ? LeaseV6 : IPAddress.IPv6Any);
        return new L3LeaseSnapshot(leaseId, state, (byte)mask, mtu, 600, v4Address, v6Address, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(600));
    }

    private static PlatformTunPlan PlannedFullTunnel(IEnumerable<IPAddress>? relays = null)
    {
        IPAddress[] relayArray = relays?.ToArray() ?? new[] { RelayV4, RelayV6 };
        ProtectionPolicy protections = ProtectionPolicy.Create(relayEndpoints: relayArray);
        CapturePlan capturePlan = CapturePlan.Create(CaptureConfiguration.FullTunnel, protections);
        return PlatformTunPlan.Create(capturePlan, new TunInterfaceRequest(FakeWindowsL3PowerShellRunner.TunAlias, LeaseV4, LeaseV6, 1400));
    }

    private static PlatformTunPlan Planned(int mask = 3, ushort mtu = 1400, IEnumerable<IPAddress>? relays = null, string alias = FakeWindowsL3PowerShellRunner.TunAlias)
        => PlanWithAddresses((mask & 1) != 0 ? LeaseV4 : null, (mask & 2) != 0 ? LeaseV6 : null, mtu, alias, mask, relays);

    private static PlatformTunPlan PlanWithAddresses(IPAddress? v4Address, IPAddress? v6Address, int mtu = 1400,
        string alias = FakeWindowsL3PowerShellRunner.TunAlias, int captureMask = 3, IEnumerable<IPAddress>? relays = null)
    {
        var prefixes = new List<IpPrefix>();
        if ((captureMask & 1) != 0) prefixes.Add(CaptureV4);
        if ((captureMask & 2) != 0) prefixes.Add(CaptureV6);
        IPAddress[] relayArray = relays?.ToArray() ?? ((captureMask & 3) == 3 ? new[] { RelayV4, RelayV6 } : (captureMask & 1) != 0 ? new[] { RelayV4 } : new[] { RelayV6 });
        ProtectionPolicy protections = ProtectionPolicy.Create(relayEndpoints: relayArray);
        CapturePlan capturePlan = CapturePlan.Create(CaptureConfiguration.Split(prefixes.ToArray()), protections);
        return PlatformTunPlan.Create(capturePlan, new TunInterfaceRequest(alias, v4Address, v6Address, mtu));
    }

    private static string[] TunAddresses(FakeWindowsL3PowerShellRunner fake)
        => fake.TunAddresses.Select(address => $"{address.AddressFamily}|{address.IPAddress}/{address.PrefixLength}|{address.PrefixOrigin}|{address.SuffixOrigin}")
            .OrderBy(text => text, StringComparer.Ordinal).ToArray();

    private static bool IsLocalSpecialPrefix(IpPrefix prefix)
        => LocalSpecialPrefixes.Any(special => special.IsIPv4 == prefix.IsIPv4 && IpPrefixMath.Intersect(new[] { prefix }, new[] { special }).Length != 0);

    private static void AssertAppliedDualStack(FakeWindowsL3PowerShellRunner fake, int expectedTunMetric = 5)
    {
        FakeWindowsL3PowerShellRunner.InterfaceState v4 = fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv4");
        FakeWindowsL3PowerShellRunner.InterfaceState v6 = fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv6");
        Assert.Equal(1400, v4.NlMtu);
        Assert.Equal(1400, v6.NlMtu);
        Assert.Equal(expectedTunMetric, v4.InterfaceMetric);
        Assert.Equal(expectedTunMetric, v6.InterfaceMetric);
        Assert.Equal("Disabled", v4.Dhcp);
        Assert.Equal("Disabled", v6.Dhcp);
        Assert.Equal("Disabled", v4.AutomaticMetric);
        Assert.Equal("Disabled", v6.AutomaticMetric);
        Assert.Equal("Disabled", v6.RouterDiscovery);
        Assert.Equal("Disabled", v6.ManagedAddressConfiguration);
        Assert.Equal("Disabled", v4.RouterDiscovery);
        Assert.Equal("Disabled", v4.ManagedAddressConfiguration);
        Assert.Equal(25, fake.Interface(FakeWindowsL3PowerShellRunner.PhysicalIndex, "IPv4").InterfaceMetric);
        Assert.Equal("Enabled", fake.Interface(FakeWindowsL3PowerShellRunner.PhysicalIndex, "IPv6").RouterDiscovery);
        Assert.Equal("Enabled", fake.Interface(FakeWindowsL3PowerShellRunner.PhysicalIndex, "IPv6").ManagedAddressConfiguration);
    }

    private static void AssertBaselineTun(FakeWindowsL3PowerShellRunner fake)
    {
        FakeWindowsL3PowerShellRunner.InterfaceState v4 = fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv4");
        FakeWindowsL3PowerShellRunner.InterfaceState v6 = fake.Interface(FakeWindowsL3PowerShellRunner.TunIndex, "IPv6");
        Assert.Equal(1500, v4.NlMtu);
        Assert.Equal(1500, v6.NlMtu);
        Assert.Equal(75, v4.InterfaceMetric);
        Assert.Equal(75, v6.InterfaceMetric);
        Assert.Equal("Enabled", v4.Dhcp);
        Assert.Equal("Enabled", v6.Dhcp);
        Assert.Equal("Enabled", v4.AutomaticMetric);
        Assert.Equal("Enabled", v6.AutomaticMetric);
        Assert.Equal("Disabled", v4.RouterDiscovery);
        Assert.Equal("Enabled", v6.RouterDiscovery);
        Assert.Equal("Disabled", v4.ManagedAddressConfiguration);
        Assert.Equal("Enabled", v6.ManagedAddressConfiguration);
        Assert.Equal(1, v4.DadTransmits);
        Assert.Equal(1, v6.DadTransmits);
    }

    private static void AssertBaseBaseline(FakeWindowsL3PowerShellRunner fake)
    {
        AssertBaselineTun(fake);
        Assert.Empty(fake.TunAddresses);
        Assert.DoesNotContain(fake.Routes, route => route.InterfaceIndex == FakeWindowsL3PowerShellRunner.TunIndex && route.Protocol != "Local");
    }

    private static void AssertBaseBaselineWithAuto(FakeWindowsL3PowerShellRunner fake, string[] baselineRoutes, string[] baselineAddresses)
    {
        AssertBaselineTun(fake);
        Assert.Equal(baselineRoutes, fake.RouteLines());
        Assert.Equal(baselineAddresses, fake.AddressLines());
    }

    private static async Task<WindowsPlatformBackendException> AssertApplyFailsAsync(
        WindowsL3ClientTunPlatform platform, L3LeaseSnapshot lease, PlatformTunPlan plan, string expectedOperation)
    {
        L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.ApplyAsync(lease, plan));
        Assert.Equal("l3.platform_apply_failed", failure.Code);
        WindowsPlatformBackendException? backendFailure = FindBackendFailure(failure);
        Assert.NotNull(backendFailure);
        Assert.True(backendFailure!.Operation == expectedOperation, $"Expected {expectedOperation}, got {backendFailure.Operation}: {backendFailure.Message}");
        return backendFailure;
    }

    private static WindowsPlatformBackendException? FindBackendFailure(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is WindowsPlatformBackendException backend) return backend;
        }
        return null;
    }

    private static T? FindException<T>(Exception exception) where T : Exception
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is T found) return found;
        }
        return null;
    }

    private static string[] JournalStatuses(string directory)
    {
        var statuses = new List<string>();
        foreach (string file in Directory.GetFiles(directory, "*.json", SearchOption.AllDirectories))
        {
            using JsonDocument document = JsonDocument.Parse(File.ReadAllText(file));
            statuses.Add(document.RootElement.GetProperty("Status").GetString() ?? "");
        }
        statuses.Sort(StringComparer.Ordinal);
        return statuses.ToArray();
    }

    private static string NewStateDirectory()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-l3-win-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        return directory;
    }

    private static void TryDelete(string directory)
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
