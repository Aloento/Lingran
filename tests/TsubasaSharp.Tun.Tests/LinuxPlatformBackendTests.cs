using System.Globalization;
using System.Net;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Platform;

namespace TsubasaSharp.Tun.Tests;

public sealed class LinuxPlatformBackendTests
{
    private const string IpPath = "/usr/sbin/ip";
    private static readonly IPAddress TunnelV4 = IPAddress.Parse("10.77.0.1");
    private static readonly IPAddress TunnelV6 = IPAddress.Parse("fd00:77::1");

    private static PlatformTunPlan Plan(CaptureConfiguration? capture = null, ProtectionPolicy? protections = null, TunInterfaceRequest? iface = null)
    {
        CapturePlan plan = CapturePlan.Create(capture ?? CaptureConfiguration.Default, protections);
        return PlatformTunPlan.Create(plan, iface ?? new TunInterfaceRequest("ts-tun0", TunnelV4, TunnelV6, 1380));
    }

    private static LinuxTunPlatformBackend Backend(FakeLinuxIpRunner runner, LinuxPlatformOptions? options = null)
        => LinuxTunPlatformBackend.CreateForTesting(runner, IpPath, options);

    [Fact]
    public async Task Prepare_DefaultPlan_OrdersLinkAddressCaptureAndBypassBeforeDispatchWithoutMutation()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        PlatformTunPlan plan = Plan();
        PlatformChangeSet set = await backend.PrepareAsync(plan);
        PlatformResourceChange[] changes = set.Changes.ToArray();
        Assert.True(changes.Length > 10);
        Assert.Equal(changes.Length, changes.Select(change => change.Key).Distinct().Count());
        Assert.Equal(new PlatformResourceKey("linux.link.mtu", "ts-tun0"), changes[0].Key);
        Assert.Equal("1380", changes[0].Value);
        Assert.Equal(new PlatformResourceKey("linux.link.state", "ts-tun0"), changes[1].Key);
        Assert.Equal("up", changes[1].Value);
        Assert.Equal(new PlatformResourceKey("linux.address", "4|ts-tun0|10.77.0.1/32"), changes[2].Key);
        Assert.Equal(new PlatformResourceKey("linux.address", "6|ts-tun0|fd00:77::1/128"), changes[3].Key);
        Assert.Contains("capture table 51820", set.Description, StringComparison.Ordinal);

        int lastCapture = changes.Select((change, index) => (change, index)).Where(item => item.change.Key.Area == "linux.route").Max(item => item.index);
        int firstRule = changes.Select((change, index) => (change, index)).Where(item => item.change.Key.Area == "linux.rule").Min(item => item.index);
        Assert.True(firstRule > lastCapture, "All capture routes must be prepared before any policy rule.");

        PlatformResourceChange v4Dispatch = Assert.Single(changes, change => change.Key == new PlatformResourceKey("linux.rule", "4|17000|all|lookup|51820"));
        Assert.Equal("from all lookup 51820", v4Dispatch.Value);
        PlatformResourceChange v6Dispatch = Assert.Single(changes, change => change.Key == new PlatformResourceKey("linux.rule", "6|17000|all|lookup|51820"));
        Assert.Equal("from all lookup 51820", v6Dispatch.Value);
        int v4DispatchIndex = Array.FindIndex(changes, change => change.Key == v4Dispatch.Key);
        int v6DispatchIndex = Array.FindIndex(changes, change => change.Key == v6Dispatch.Key);
        Assert.True(v4DispatchIndex < v6DispatchIndex);
        Assert.All(changes.Where(change => change.Key.Area == "linux.rule" && change.Key.Name.StartsWith("4|", StringComparison.Ordinal)).SkipLast(1), change => Assert.NotEqual("all", change.Key.Name.Split('|')[2]));
        Assert.All(changes.Where(change => change.Key.Area == "linux.rule" && change.Key.Name.StartsWith("6|", StringComparison.Ordinal)).SkipLast(1), change => Assert.NotEqual("all", change.Key.Name.Split('|')[2]));
        PlatformRouteRequirement[] v4Bypass = plan.BypassRoutes.Where(route => route.Prefix.IsIPv4).ToArray();
        PlatformRouteRequirement[] v6Bypass = plan.BypassRoutes.Where(route => route.Prefix.IsIPv6).ToArray();
        int loopbackIndex = Array.FindIndex(v4Bypass, route => route.Prefix.Contains(IPAddress.Loopback));
        int privateIndex = Array.FindIndex(v4Bypass, route => route.Prefix.Contains(IPAddress.Parse("10.0.0.1")));
        Assert.True(loopbackIndex >= 0);
        Assert.True(privateIndex >= 0);
        foreach ((PlatformRouteRequirement route, int index) in v4Bypass.Select((route, index) => (route, index)))
        {
            string key = $"4|{16000 + index}|{route.Prefix}|lookup|main";
            string selector = route.Prefix.HostBitLength == 0 ? route.Prefix.Network.ToString() : route.Prefix.ToString();
            Assert.Contains(changes, change => change.Key.Area == "linux.rule" && change.Key.Name == key && change.Value == $"from all to {selector} lookup main");
        }
        foreach ((PlatformRouteRequirement route, int index) in v6Bypass.Select((route, index) => (route, index)))
        {
            string key = $"6|{16000 + index}|{route.Prefix}|lookup|main";
            string selector = route.Prefix.HostBitLength == 0 ? route.Prefix.Network.ToString() : route.Prefix.ToString();
            Assert.Contains(changes, change => change.Key.Area == "linux.rule" && change.Key.Name == key && change.Value == $"from all to {selector} lookup main");
        }

        int captureCount = plan.CaptureRoutes.Length;
        Assert.Equal(captureCount, changes.Count(change => change.Key.Area == "linux.route" && change.Key.Name.StartsWith("4|51820|", StringComparison.Ordinal)) + changes.Count(change => change.Key.Area == "linux.route" && change.Key.Name.StartsWith("6|51820|", StringComparison.Ordinal)));
        Assert.All(changes.Where(change => change.Key.Area == "linux.route"), change => Assert.Equal(change.Key.Name.Split('|')[2], change.Value.Split(' ')[0]));
        foreach (PlatformResourceChange change in changes.Where(change => change.Key.Area == "linux.route"))
        {
            Assert.Equal($"{change.Key.Name.Split('|')[2]} dev ts-tun0 table 51820", change.Value);
        }

        Assert.False(runner.IsUp);
        Assert.Equal(1400, runner.LinkMtu);
        Assert.Empty(runner.Addresses(4));
        Assert.Empty(runner.Addresses(6));
        Assert.Empty(runner.DedicatedRouteLines(4, 51820));
        Assert.Empty(runner.DedicatedRouteLines(6, 51820));
        Assert.Equal(3, runner.Rules(4).Length);
        Assert.Equal(3, runner.Rules(6).Length);
        Assert.All(runner.Requests, request =>
        {
            Assert.Equal(IpPath, request.ExecutablePath);
            Assert.Contains("show", request.Arguments);
        });
    }

    [Fact]
    public async Task Prepare_SplitEmpty_PlansOnlyInterfaceSetupAndNoRoutingForInactiveFamilies()
    {
        FakeLinuxIpRunner runner = new();
        PlatformChangeSet set = await Backend(runner).PrepareAsync(Plan(CaptureConfiguration.SplitEmpty));
        Assert.DoesNotContain(set.Changes, change => change.Key.Area is "linux.route" or "linux.rule");
        Assert.Equal(4, set.Changes.Length);
        Assert.Equal(["linux.link.mtu", "linux.link.state", "linux.address", "linux.address"], set.Changes.Select(change => change.Key.Area).ToArray());
        Assert.All(runner.Requests, request => Assert.Contains("show", request.Arguments));
    }

    [Fact]
    public async Task Prepare_SingleFamilySplit_EmitsNoCommandsOrRulesForOtherFamily()
    {
        FakeLinuxIpRunner runner = new();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(TsubasaSharp.SplitTun.Addressing.IpPrefix.Parse("203.0.113.0/24")), iface: new TunInterfaceRequest("ts-tun0", TunnelV4, null, 1380));
        PlatformChangeSet set = await Backend(runner).PrepareAsync(plan);
        Assert.Contains(set.Changes, change => change.Key.Area == "linux.route" && change.Key.Name == "4|51820|203.0.113.0/24|ts-tun0");
        Assert.DoesNotContain(set.Changes, change => change.Key.Area == "linux.route" && change.Key.Name.StartsWith("6|", StringComparison.Ordinal));
        Assert.DoesNotContain(set.Changes, change => change.Key.Area == "linux.rule" && change.Key.Name.StartsWith("6|", StringComparison.Ordinal));
        Assert.Contains(set.Changes, change => change.Key == new PlatformResourceKey("linux.rule", "4|17000|all|lookup|51820"));
        Assert.All(runner.Requests, request => Assert.DoesNotContain("-6", request.Arguments));
    }

    [Fact]
    public async Task Prepare_BypassOnlyFamilyGetsBypassRulesBeforeItsDispatch()
    {
        FakeLinuxIpRunner runner = new();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(TsubasaSharp.SplitTun.Addressing.IpPrefix.Parse("2001:db8:42::/48")), iface: new TunInterfaceRequest("ts-tun0", null, TunnelV6, 1280));
        PlatformChangeSet set = await Backend(runner).PrepareAsync(plan);
        Assert.DoesNotContain(set.Changes, change => change.Key.Area == "linux.route" && change.Key.Name.StartsWith("4|", StringComparison.Ordinal));
        Assert.DoesNotContain(set.Changes, change => change.Key.Area == "linux.rule" && change.Key.Name.StartsWith("4|", StringComparison.Ordinal));
        PlatformResourceChange[] rules = set.Changes.Where(change => change.Key.Area == "linux.rule").ToArray();
        Assert.True(rules.Length > 1);
        Assert.EndsWith("|all|lookup|51820", rules[^1].Key.Name, StringComparison.Ordinal);
        Assert.StartsWith("6|17000|", rules[^1].Key.Name, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Prepare_MissingOrForeignLink_IsRejectedBeforeAnyAddressOrRoutePlanning()
    {
        FakeLinuxIpRunner missing = new() { LinkExists = false };
        LinuxPlatformBackendException noLink = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(missing).PrepareAsync(Plan()));
        Assert.Equal("link.required", noLink.Operation);
        Assert.Single(missing.Requests);

        FakeLinuxIpRunner foreign = new() { IsTunLink = false };
        LinuxPlatformBackendException wrongKind = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(foreign).PrepareAsync(Plan()));
        Assert.Equal("link.kind", wrongKind.Operation);
        Assert.Single(foreign.Requests);
    }

    [Fact]
    public async Task Prepare_RejectsUnrecoveredCaptureTableAndExistingInterfaceAddresses()
    {
        FakeLinuxIpRunner table = new();
        table.AddRoute(4, 51820, "203.0.113.0/24", "ts-tun0");
        LinuxPlatformBackendException tableError = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(table).PrepareAsync(Plan()));
        Assert.Equal("route.collision", tableError.Operation);

        FakeLinuxIpRunner address = new();
        address.AddAddress(4, "10.0.0.9/32");
        LinuxPlatformBackendException addressError = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(address).PrepareAsync(Plan()));
        Assert.Equal("address.collision", addressError.Operation);

        FakeLinuxIpRunner address6 = new();
        address6.AddAddress(6, "fd00:99::1/128");
        LinuxPlatformBackendException address6Error = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(address6).PrepareAsync(Plan()));
        Assert.Equal("address.collision", address6Error.Operation);
    }

    [Fact]
    public async Task Prepare_RejectsExistingCaptureLookupAndOccupiedRulePriorities()
    {
        foreach (string body in new[] { "from all lookup 51820", "from all lookup ts-tun0" })
        {
            FakeLinuxIpRunner runner = new();
            runner.AddRule(4, 123, body);
            LinuxPlatformBackendException exception = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(runner).PrepareAsync(Plan()));
            Assert.Equal("rule.collision", exception.Operation);
            Assert.DoesNotContain(runner.Requests, request => request.Arguments.Contains("add") || request.Arguments.Contains("replace"));
        }

        FakeLinuxIpRunner dispatchOccupied = new();
        dispatchOccupied.AddRule(4, 17000, "from all lookup main");
        LinuxPlatformBackendException dispatchError = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(dispatchOccupied).PrepareAsync(Plan()));
        Assert.Equal("rule.collision", dispatchError.Operation);

        FakeLinuxIpRunner bypassOccupied = new();
        bypassOccupied.AddRule(4, 16000, "from all lookup main");
        LinuxPlatformBackendException bypassError = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(bypassOccupied).PrepareAsync(Plan()));
        Assert.Equal("rule.collision", bypassError.Operation);
    }

    [Fact]
    public async Task Prepare_RejectsMainTableRouteIntersectingBypassButAllowsOtherLinks()
    {
        FakeLinuxIpRunner runner = new();
        runner.AddMainRoute(4, "10.0.0.0/8 dev ts-tun0");
        LinuxPlatformBackendException exception = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(runner).PrepareAsync(Plan()));
        Assert.Equal("route.main-collision", exception.Operation);
        Assert.Contains("10.0.0.0/8", exception.Message, StringComparison.Ordinal);

        // A pre-existing route through another link is not adopted, replaced or treated as a collision.
        FakeLinuxIpRunner otherDevice = new();
        otherDevice.AddMainRoute(4, "10.0.0.0/8 dev eth0");
        otherDevice.AddMainRoute(4, "203.0.113.0/24 dev ts-tun0");
        PlatformChangeSet set = await Backend(otherDevice).PrepareAsync(Plan());
        Assert.NotEmpty(set.Changes);
        Assert.All(otherDevice.Requests, request => Assert.Contains("show", request.Arguments));
    }

    [Fact]
    public async Task Prepare_InsufficientPriorityGap_IsExplicitError()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner, new LinuxPlatformOptions { BypassRuleBasePriority = 16999, DispatchRulePriority = 17000 });
        LinuxPlatformBackendException exception = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.PrepareAsync(Plan()));
        Assert.Equal("options.priority", exception.Operation);
    }

    [Fact]
    public async Task PrepareThenWriteAllChanges_IsIdempotentAndReadableBack()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        PlatformTunPlan plan = Plan();
        PlatformChangeSet set = await backend.PrepareAsync(plan);
        foreach (PlatformResourceChange change in set.Changes)
        {
            await backend.WriteAsync(change.Key, change.Value);
        }

        Assert.Equal(1380, runner.LinkMtu);
        Assert.True(runner.IsUp);
        Assert.Equal(["10.77.0.1/32"], runner.Addresses(4));
        Assert.Equal(["fd00:77::1/128"], runner.Addresses(6));
        Assert.Equal(plan.CaptureRoutes.Length, runner.DedicatedRouteLines(4, 51820).Length + runner.DedicatedRouteLines(6, 51820).Length);
        Assert.Contains(runner.Rules(4), rule => rule.Priority == 17000 && rule.Body == "from all lookup 51820");
        Assert.Contains(runner.Rules(6), rule => rule.Priority == 17000 && rule.Body == "from all lookup 51820");
        foreach (PlatformResourceChange change in set.Changes)
        {
            Assert.Equal(change.Value, await backend.ReadAsync(change.Key));
        }

        int mutationsAfterApply = runner.Requests.Count(request => request.Arguments.Contains("add") || request.Arguments.Contains("replace") || request.Arguments.Contains("del") || request.Arguments.Contains("set"));
        foreach (PlatformResourceChange change in set.Changes)
        {
            await backend.WriteAsync(change.Key, change.Value);
        }
        Assert.Equal(mutationsAfterApply, runner.Requests.Count(request => request.Arguments.Contains("add") || request.Arguments.Contains("replace") || request.Arguments.Contains("del") || request.Arguments.Contains("set")));
        Assert.All(set.Changes, change => Assert.NotEmpty(change.Key.ToString()));
    }

    [Fact]
    public async Task WriteThenRestoreOriginalsInReverse_RestoresBaselineAndAllowsNewPrepare()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        PlatformTunPlan plan = Plan();
        PlatformChangeSet set = await backend.PrepareAsync(plan);
        Dictionary<PlatformResourceKey, string?> originals = new();
        foreach (PlatformResourceChange change in set.Changes)
        {
            originals[change.Key] = await backend.ReadAsync(change.Key);
            await backend.WriteAsync(change.Key, change.Value);
        }
        Assert.True(runner.IsUp);
        Assert.NotEmpty(runner.Addresses(4));
        Assert.NotEmpty(runner.DedicatedRouteLines(4, 51820));
        Assert.True(runner.Rules(4).Length > 3);

        foreach (PlatformResourceChange change in set.Changes.Reverse())
        {
            await backend.WriteAsync(change.Key, originals[change.Key]);
        }
        Assert.False(runner.IsUp);
        Assert.Equal(1400, runner.LinkMtu);
        Assert.Empty(runner.Addresses(4));
        Assert.Empty(runner.Addresses(6));
        Assert.Empty(runner.DedicatedRouteLines(4, 51820));
        Assert.Empty(runner.DedicatedRouteLines(6, 51820));
        Assert.Equal(["0", "32766", "32767"], runner.Rules(4).Select(rule => rule.Priority.ToString()).ToArray());
        Assert.Equal(["0", "32766", "32767"], runner.Rules(6).Select(rule => rule.Priority.ToString()).ToArray());
        Assert.All(set.Changes, change => Assert.Equal(originals[change.Key], backend.ReadAsync(change.Key).AsTask().GetAwaiter().GetResult()));
        await backend.PrepareAsync(plan);
    }

    [Fact]
    public async Task Write_LinkAndMtu_ValidationAndIdempotence()
    {
        FakeLinuxIpRunner runner = new() { LinkMtu = 1400, IsUp = false };
        LinuxTunPlatformBackend backend = Backend(runner);
        PlatformResourceKey mtu = new("linux.link.mtu", "ts-tun0");
        PlatformResourceKey state = new("linux.link.state", "ts-tun0");
        await backend.WriteAsync(mtu, "1400");
        await backend.WriteAsync(state, "down");
        Assert.DoesNotContain(runner.Requests, request => request.Arguments.Contains("set"));
        await backend.WriteAsync(mtu, "1408");
        await backend.WriteAsync(state, "up");
        Assert.Equal(1408, runner.LinkMtu);
        Assert.True(runner.IsUp);
        Assert.Equal("1408", await backend.ReadAsync(mtu));
        Assert.Equal("up", await backend.ReadAsync(state));
        await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(mtu, "100"));
        await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(mtu, null));
        await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(state, "unknown"));
        await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(state, null));
    }

    [Fact]
    public async Task KernelIpv6LinkLocalOnLinkUp_IsIgnored_LeaseAddressAppliesAndRollbackRemovesOnlyLeaseAddress()
    {
        FakeLinuxIpRunner runner = new() { AutoAssignIpv6LinkLocalOnLinkUp = true };
        LinuxTunPlatformBackend backend = Backend(runner);
        PlatformTunPlan plan = Plan();
        PlatformChangeSet set = await backend.PrepareAsync(plan);
        Assert.Empty(runner.Addresses(6));

        Dictionary<PlatformResourceKey, string?> originals = new();
        foreach (PlatformResourceChange change in set.Changes)
        {
            originals[change.Key] = await backend.ReadAsync(change.Key);
            await backend.WriteAsync(change.Key, change.Value);
        }
        PlatformResourceKey lease = new("linux.address", "6|ts-tun0|fd00:77::1/128");
        Assert.True(runner.IsUp);
        Assert.Equal(["fe80::/64", "fd00:77::1/128"], runner.Addresses(6));
        Assert.Equal("fd00:77::1/128", await backend.ReadAsync(lease));

        await backend.WriteAsync(lease, null);
        Assert.True(runner.IsUp);
        Assert.Equal(["fe80::/64"], runner.Addresses(6));

        foreach (PlatformResourceChange change in set.Changes.Reverse())
        {
            if (change.Key == lease)
            {
                continue;
            }
            await backend.WriteAsync(change.Key, originals[change.Key]);
        }
        Assert.False(runner.IsUp);
        Assert.Equal(1400, runner.LinkMtu);
        Assert.Empty(runner.Addresses(4));
        Assert.Empty(runner.Addresses(6));
        Assert.DoesNotContain(runner.Requests, request => request.Arguments.Contains("fe80::/64"));
        await backend.PrepareAsync(plan);
    }

    [Fact]
    public async Task KernelIpv6LinkLocal_IsIgnoredButForeignGlobalIpv6AndIpv4AddressesStillCollide()
    {
        FakeLinuxIpRunner onlyLinkLocal = new() { IsUp = true };
        onlyLinkLocal.AddAddress(6, "fe80::1234/64");
        PlatformChangeSet prepared = await Backend(onlyLinkLocal).PrepareAsync(Plan());
        Assert.Contains(prepared.Changes, change => change.Key == new PlatformResourceKey("linux.address", "6|ts-tun0|fd00:77::1/128"));

        FakeLinuxIpRunner foreign = new() { IsUp = true };
        foreign.AddAddress(6, "fe80::1234/64");
        foreign.AddAddress(6, "fd00:99::1/128");
        LinuxPlatformBackendException sixException = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(foreign).PrepareAsync(Plan()));
        Assert.Equal("address.collision", sixException.Operation);
        Assert.Contains("fd00:99::1/128", sixException.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("fe80::/64", sixException.Message, StringComparison.Ordinal);

        FakeLinuxIpRunner v4LinkLocal = new();
        v4LinkLocal.AddAddress(4, "169.254.1.1/32");
        LinuxPlatformBackendException fourException = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(v4LinkLocal).PrepareAsync(Plan()));
        Assert.Equal("address.collision", fourException.Operation);
    }

    [Fact]
    public async Task Write_Address_RouteAndRule_RejectValueMismatchOrForeignCurrentState()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        PlatformResourceKey address = new("linux.address", "4|ts-tun0|10.77.0.1/32");
        PlatformResourceKey route = new("linux.route", "4|51820|203.0.113.0/24|ts-tun0");
        PlatformResourceKey rule = new("linux.rule", "4|17000|all|lookup|51820");
        await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(address, "10.77.0.2/32"));
        await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(route, "203.0.113.0/24 dev other table 51820"));
        await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(rule, "from all lookup main"));
        Assert.DoesNotContain(runner.Requests, request => request.Arguments.Contains("add") || request.Arguments.Contains("replace") || request.Arguments.Contains("del"));

        runner.AddAddress(4, "10.77.0.99/32");
        LinuxPlatformBackendException addressCollision = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(address, "10.77.0.1/32"));
        Assert.Equal("write.address-collision", addressCollision.Operation);
        await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(new PlatformResourceKey("linux.address", "4|ts-tun0|10.77.0.100/32"), null));

        runner.AddRoute(4, 51820, "203.0.113.0/24", "eth9");
        LinuxPlatformBackendException routeCollision = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(route, "203.0.113.0/24 dev ts-tun0 table 51820"));
        Assert.Equal("write.route-collision", routeCollision.Operation);

        runner.AddRule(4, 17000, "from all lookup main");
        LinuxPlatformBackendException ruleCollision = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(rule, "from all lookup 51820"));
        Assert.Equal("write.rule-collision", ruleCollision.Operation);
        Assert.DoesNotContain(runner.Requests, request => request.Arguments.Contains("add") || request.Arguments.Contains("replace") || request.Arguments.Contains("del"));
    }

    [Fact]
    public async Task Write_RemovalRefusesToDeleteMismatchedAddressRouteOrRule()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        PlatformResourceKey address = new("linux.address", "4|ts-tun0|10.77.0.1/32");
        PlatformResourceKey route = new("linux.route", "4|51820|203.0.113.0/24|ts-tun0");
        PlatformResourceKey rule = new("linux.rule", "4|17000|all|lookup|51820");
        await backend.WriteAsync(address, null);
        await backend.WriteAsync(route, null);
        await backend.WriteAsync(rule, null);
        Assert.DoesNotContain(runner.Requests, request => request.Arguments.Contains("add") || request.Arguments.Contains("replace") || request.Arguments.Contains("del"));

        runner.AddAddress(4, "10.77.0.99/32");
        await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(address, null));
        runner.AddRoute(4, 51820, "203.0.113.0/24", "eth9");
        await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(route, null));
        runner.AddRule(4, 17000, "from all lookup main");
        await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(rule, null));
        Assert.DoesNotContain(runner.Requests, request => request.Arguments.Contains("add") || request.Arguments.Contains("replace") || request.Arguments.Contains("del"));
    }

    [Fact]
    public async Task CommandFailure_ReportsOperationExitCodeAndBoundedDiagnostic()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        string longError = new('e', 700);
        runner.Interceptor = request => request.Arguments.Contains("mtu") ? new CommandResult(2, "", longError) : null;
        LinuxPlatformBackendException exception = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.WriteAsync(new PlatformResourceKey("linux.link.mtu", "ts-tun0"), "1408"));
        Assert.Equal("link.mtu", exception.Operation);
        Assert.Equal(2, exception.ExitCode);
        Assert.Contains("exited with code 2", exception.Message, StringComparison.Ordinal);
        Assert.Contains("...", exception.Message, StringComparison.Ordinal);
        Assert.True(exception.Message.Length < 700);
    }

    [Fact]
    public async Task Read_UnknownOrMalformedResourceKeys_AreRejected()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        await Assert.ThrowsAsync<ArgumentException>(async () => await backend.ReadAsync(new PlatformResourceKey("linux.unknown", "x")));
        await Assert.ThrowsAsync<ArgumentException>(async () => await backend.WriteAsync(new PlatformResourceKey("linux.unknown", "x"), "v"));
        await Assert.ThrowsAsync<ArgumentException>(async () => await backend.ReadAsync(new PlatformResourceKey("linux.address", "4|ts-tun0|10.77.0.1/24")));
        await Assert.ThrowsAsync<ArgumentException>(async () => await backend.ReadAsync(new PlatformResourceKey("linux.route", "4|51820|203.0.113.0/24|ts-tun0|extra")));
        await Assert.ThrowsAsync<ArgumentException>(async () => await backend.ReadAsync(new PlatformResourceKey("linux.rule", "4|17000|all|lookup|main")));
        Assert.Empty(runner.Requests);
    }

    [Fact]
    public void Constructor_RejectsRelativeExecutablePathAndInvalidOptions()
    {
        FakeLinuxIpRunner runner = new();
        Assert.Throws<ArgumentException>(() => LinuxTunPlatformBackend.CreateForTesting(runner, "ip"));
        Assert.Throws<ArgumentException>(() => LinuxTunPlatformBackend.CreateForTesting(runner, ""));
        Assert.Throws<ArgumentException>(() => LinuxTunPlatformBackend.CreateForTesting(runner, "/usr/sbin/ip\n"));
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxTunPlatformBackend.CreateForTesting(runner, IpPath, new LinuxPlatformOptions { CaptureTable = 254 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxTunPlatformBackend.CreateForTesting(runner, IpPath, new LinuxPlatformOptions { BypassRuleBasePriority = 17000, DispatchRulePriority = 17000 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => LinuxTunPlatformBackend.CreateForTesting(runner, IpPath, new LinuxPlatformOptions { DispatchRulePriority = 32766 }));
        Assert.Empty(runner.Requests);
    }

    [Fact]
    public async Task Prepare_FreshMissingFibTable_IsTreatedAsEmptyAndFirstApplyAllocatesIt()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        PlatformTunPlan plan = Plan();
        PlatformChangeSet set = await backend.PrepareAsync(plan);
        Assert.NotEmpty(set.Changes);
        Assert.False(runner.IsRouteTableAllocated(4, 51820));
        Assert.False(runner.IsRouteTableAllocated(6, 51820));
        Assert.All(runner.Requests, request => Assert.Contains("show", request.Arguments));

        // The first route write reads the still-missing table, then allocates it; later writes and
        // explicit rollback/removal see an allocated (or empty) table without failing.
        PlatformResourceChange firstRoute = set.Changes.First(change => change.Key.Area == "linux.route");
        await backend.WriteAsync(firstRoute.Key, firstRoute.Value);
        Assert.True(runner.IsRouteTableAllocated(int.Parse(firstRoute.Key.Name.Split('|')[0], CultureInfo.InvariantCulture), 51820));
        await backend.WriteAsync(firstRoute.Key, null);
        Assert.True(runner.IsRouteTableAllocated(int.Parse(firstRoute.Key.Name.Split('|')[0], CultureInfo.InvariantCulture), 51820));
        Assert.Equal(firstRoute.Value, (await backend.PrepareAsync(plan)).Changes.Single(change => change.Key == firstRoute.Key).Value);
    }

    [Fact]
    public async Task ReadFreshRouteKey_ReturnsNull_ButOtherRouteReadErrorsStillFail()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        PlatformResourceKey route = new("linux.route", "4|51820|203.0.113.0/24|ts-tun0");
        Assert.Null(await backend.ReadAsync(route));
        await backend.WriteAsync(route, null);
        Assert.DoesNotContain(runner.Requests, request => request.Arguments.Contains("replace") || request.Arguments.Contains("del"));

        runner.Interceptor = request => request.Arguments.Contains("show") && request.Arguments.Contains("51820")
            ? new CommandResult(2, "", "RTNETLINK answers: Permission denied")
            : null;
        LinuxPlatformBackendException readError = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.ReadAsync(route));
        Assert.Equal("route.inspect", readError.Operation);
        LinuxPlatformBackendException prepareError = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await backend.PrepareAsync(Plan()));
        Assert.Equal("route.inspect", prepareError.Operation);
    }

    [Fact]
    public async Task PublicConstructor_OnNonLinux_IsUnsupportedWithoutRunningACommand()
    {
        if (OperatingSystem.IsLinux()) return;
        Assert.Throws<PlatformNotSupportedException>(() => new LinuxTunPlatformBackend());
        await Task.CompletedTask;
    }

    [Fact]
    public async Task ApplyAndRollback_RoundtripFullTunnelHostRuleSelectorsInKernelCanonicalForm()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(backend, store);
        ProtectionPolicy protections = ProtectionPolicy.Create(
            relayEndpoints: [IPAddress.Parse("198.51.100.1"), IPAddress.Parse("2606:4700:4700::1111")],
            localInterfaces: [new LocalInterface(IPAddress.Parse("198.51.100.2"), 24), new LocalInterface(IPAddress.Parse("2606:4700:4700::2222"), 64)]);
        PlatformTunPlan plan = Plan(CaptureConfiguration.FullTunnel, protections);

        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        PlatformJournalEntry[] hostRules = prepared.Journal.Entries.Where(entry => entry.Key.Area == "linux.rule" && entry.Key.Name.Contains("/32|", StringComparison.Ordinal) || entry.Key.Area == "linux.rule" && entry.Key.Name.Contains("/128|", StringComparison.Ordinal)).ToArray();
        Assert.Equal(6, hostRules.Length);
        foreach ((string selector, string body) in new[]
        {
            ("198.51.100.1/32", "from all to 198.51.100.1 lookup main"),
            ("198.51.100.2/32", "from all to 198.51.100.2 lookup main"),
            ("198.51.100.255/32", "from all to 198.51.100.255 lookup main"),
            ("255.255.255.255/32", "from all to 255.255.255.255 lookup main"),
            ("2606:4700:4700::1111/128", "from all to 2606:4700:4700::1111 lookup main"),
            ("2606:4700:4700::2222/128", "from all to 2606:4700:4700::2222 lookup main"),
        })
        {
            PlatformJournalEntry entry = Assert.Single(hostRules, item => item.Key.Name.Contains($"|{selector}|lookup|main", StringComparison.Ordinal));
            Assert.Equal(body, entry.NewValue);
        }
        Assert.DoesNotContain(prepared.Journal.Entries, entry => entry.Key.Area == "linux.rule" && entry.NewValue is { } ruleValue && (ruleValue.Contains("/32 lookup", StringComparison.Ordinal) || ruleValue.Contains("/128 lookup", StringComparison.Ordinal)));

        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);
        Assert.Contains(runner.Rules(4), rule => rule.Body == "from all to 255.255.255.255 lookup main");
        Assert.Contains(runner.Rules(4), rule => rule.Body == "from all to 198.51.100.1 lookup main");
        Assert.Contains(runner.Rules(6), rule => rule.Body == "from all to 2606:4700:4700::1111 lookup main");
        foreach (PlatformJournalEntry entry in hostRules)
        {
            Assert.Equal(entry.NewValue, await backend.ReadAsync(entry.Key));
        }

        // A journal written by an earlier build may carry CIDR host selectors; accepting that spelling
        // must still be idempotent and must not alter or duplicate the installed rule.
        PlatformJournalEntry limitedBroadcast = Assert.Single(hostRules, item => item.Key.Name.Contains("|255.255.255.255/32|", StringComparison.Ordinal));
        int ruleCountBeforeLegacyWrite = runner.Rules(4).Length;
        await backend.WriteAsync(limitedBroadcast.Key, "from all to 255.255.255.255/32 lookup main");
        Assert.Equal(ruleCountBeforeLegacyWrite, runner.Rules(4).Length);

        PlatformTransactionJournal rolledBack = await manager.RollbackAsync(applied);
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        Assert.Equal(["0", "32766", "32767"], runner.Rules(4).Select(rule => rule.Priority.ToString()).ToArray());
        Assert.Equal(["0", "32766", "32767"], runner.Rules(6).Select(rule => rule.Priority.ToString()).ToArray());
        Assert.Empty(runner.DedicatedRouteLines(4, 51820));
        Assert.Empty(runner.DedicatedRouteLines(6, 51820));
        Assert.False(runner.IsUp);
        Assert.Equal(1400, runner.LinkMtu);
    }

    [Fact]
    public async Task ApplyAndRollback_RoundtripHostCaptureRoutesPrintedWithoutPrefixLength()
    {
        FakeLinuxIpRunner runner = new();
        LinuxTunPlatformBackend backend = Backend(runner);
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(backend, store);
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(
            TsubasaSharp.SplitTun.Addressing.IpPrefix.Parse("203.0.113.7/32"),
            TsubasaSharp.SplitTun.Addressing.IpPrefix.Parse("2606:4700:4700::1111/128")));

        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        PlatformJournalEntry[] hostRoutes = prepared.Journal.Entries.Where(entry => entry.Key.Area == "linux.route" && (entry.Key.Name.Contains("|203.0.113.7/32|", StringComparison.Ordinal) || entry.Key.Name.Contains("|2606:4700:4700::1111/128|", StringComparison.Ordinal))).ToArray();
        Assert.Equal(2, hostRoutes.Length);
        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);
        // FakeLinuxIpRunner now mirrors iproute2 printing bare host routes; the journal keeps CIDR values.
        Assert.Equal(["203.0.113.7 dev ts-tun0 table 51820"], runner.DedicatedRouteLines(4, 51820));
        Assert.Equal(["2606:4700:4700::1111 dev ts-tun0 table 51820"], runner.DedicatedRouteLines(6, 51820));
        foreach (PlatformJournalEntry entry in hostRoutes)
        {
            Assert.Equal(entry.NewValue, await backend.ReadAsync(entry.Key));
        }

        PlatformTransactionJournal rolledBack = await manager.RollbackAsync(applied);
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        Assert.Empty(runner.DedicatedRouteLines(4, 51820));
        Assert.Empty(runner.DedicatedRouteLines(6, 51820));
    }

    [Fact]
    public async Task Prepare_DetectsKernelStyleBareHostRoutesInMainTable()
    {
        FakeLinuxIpRunner ipv4 = new();
        ipv4.AddMainRoute(4, "255.255.255.255 dev ts-tun0");
        LinuxPlatformBackendException v4 = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(ipv4).PrepareAsync(Plan()));
        Assert.Equal("route.main-collision", v4.Operation);

        FakeLinuxIpRunner ipv6 = new();
        ipv6.AddMainRoute(6, "2606:4700:4700::1111 dev ts-tun0");
        ProtectionPolicy protections = ProtectionPolicy.Create(relayEndpoints: [IPAddress.Parse("2606:4700:4700::1111")]);
        LinuxPlatformBackendException v6 = await Assert.ThrowsAsync<LinuxPlatformBackendException>(async () => await Backend(ipv6).PrepareAsync(Plan(CaptureConfiguration.FullTunnel, protections)));
        Assert.Equal("route.main-collision", v6.Operation);
    }
}
