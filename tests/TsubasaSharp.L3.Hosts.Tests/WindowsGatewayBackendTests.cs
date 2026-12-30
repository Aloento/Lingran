// privacy-scan: allow-file ip.cgnat,ip.linklocal,ip.public reason="Synthetic Windows L3 tunnel test-fixture IP literals; not deployed hosts"
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TsubasaSharp.L3.Hosts;
using Xunit;

namespace TsubasaSharp.L3.Hosts.Tests;

public sealed class WindowsGatewayBackendTests : IDisposable
{
    private readonly string _dir;

    public WindowsGatewayBackendTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), "tsl3-win-backend-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static L3WindowsGatewayBackend NewBackend(L3WindowsGatewayOptions options, FakeWindowsHost host, FakeWindowsWfpState wfp)
        => new(options, host, () => new FakeWindowsWfp(wfp), host.CreateTunOpener(), enforceHost: false);

    private static string JournalPath(L3WindowsGatewayOptions options) => Path.Combine(options.StateDirectory, options.JournalFileName);

    private static void AssertNoMutations(FakeWindowsHost host)
    {
        string[] prefixes = ["SetForwarding", "SetMtu", "DisableAutoconfig", "AddAddress", "AddRoute", "RemoveRoute", "AddNat", "RemoveNat"];
        Assert.DoesNotContain(host.Calls, c => prefixes.Any(p => c.StartsWith(p + ":", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task IPv4Only_Start_AppliesOwnedState_RollbackRestoresOnlyOwnedState()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        var wfp = new FakeWindowsWfpState();
        var backend = NewBackend(options, host, wfp);

        L3WindowsRouteInfo defaultRouteV4 = host.RoutesV4.Single(r => r.DestinationPrefix == "0.0.0.0/0");
        L3WindowsRouteInfo[] baselineRoutesV6 = host.RoutesV6.ToArray();
        L3WindowsIpInterfaceInfo[] baselineInterfaces = host.Interfaces.Select(i => i with { }).ToArray();

        await backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, backend.State);
        Assert.Null(backend.LastError);
        Assert.Equal("tsl3s0", backend.TunDevice.Name);
        Assert.Equal(1500, backend.TunDevice.Mtu);
        Assert.True(File.Exists(JournalPath(options)));

        // Adapter and per-interface readback: only IPv4 was enabled, IPv6 rows stay untouched.
        L3WindowsAdapterInfo tun = Assert.Single(host.Adapters, a => a.Name == "tsl3s0");
        Assert.Equal(42u, tun.InterfaceIndex);
        Assert.Contains("Wintun", tun.InterfaceDescription, StringComparison.OrdinalIgnoreCase);
        L3WindowsIpInterfaceInfo tunV4 = Assert.Single(host.Interfaces, i => i.InterfaceIndex == 42 && !i.Ipv6);
        Assert.True(tunV4.ForwardingEnabled);
        Assert.True(tunV4.AutoconfigDisabled);
        Assert.Equal(1500u, tunV4.NlMtu);
        L3WindowsIpInterfaceInfo tunV6 = Assert.Single(host.Interfaces, i => i.InterfaceIndex == 42 && i.Ipv6);
        Assert.False(tunV6.ForwardingEnabled);
        Assert.False(tunV6.AutoconfigDisabled);
        Assert.Equal(1280u, tunV6.NlMtu);
        L3WindowsIpInterfaceInfo egressV4 = Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && !i.Ipv6);
        Assert.True(egressV4.ForwardingEnabled);
        L3WindowsIpInterfaceInfo egressV6 = Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && i.Ipv6);
        Assert.False(egressV6.ForwardingEnabled);

        // Addresses, routes and NAT.
        Assert.Contains(host.Addresses, a => a.InterfaceIndex == 42 && a.Address.Equals(IPAddress.Parse("100.64.10.1")) && a.PrefixLength == 32);
        Assert.DoesNotContain(host.Addresses, a => a.InterfaceIndex == 42 && a.Address.AddressFamily == AddressFamily.InterNetworkV6);
        L3WindowsRouteInfo poolRoute = Assert.Single(host.RoutesV4, r => r.DestinationPrefix == "100.64.10.0/24");
        Assert.Equal(42u, poolRoute.InterfaceIndex);
        Assert.Equal(IPAddress.Any, poolRoute.NextHop);
        Assert.Equal(4242, poolRoute.RouteMetric);
        Assert.Equal(3, host.RoutesV4.Count);
        L3WindowsRouteInfo defaultAfter = Assert.Single(host.RoutesV4, r => r.DestinationPrefix == "0.0.0.0/0");
        Assert.Equal(defaultRouteV4, defaultAfter);
        Assert.Equal(baselineRoutesV6, host.RoutesV6);
        L3WindowsNatInfo nat = Assert.Single(host.Nats);
        Assert.Equal("TsubasaSharp-L3-Gateway-v4", nat.Name);
        Assert.Equal("100.64.10.0/24", nat.InternalIPInterfaceAddressPrefix);
        Assert.Contains(host.Interfaces.Where(i => i.InterfaceIndex == 42), i => !i.Ipv6);

        // WFP: provider, sublayer, and the exact deny-only plan were installed in a committed transaction.
        Assert.Single(wfp.Providers);
        Assert.Equal("TsubasaSharp L3 Gateway", wfp.Providers[options.WfpProviderKey]);
        FakeWindowsWfpSublayer sublayer = Assert.Single(wfp.Sublayers.Values);
        Assert.Equal(options.WfpSublayerKey, sublayer.Key);
        Assert.Equal(options.WfpProviderKey, sublayer.ProviderKey);
        Assert.Equal(ushort.MaxValue, sublayer.Weight);
        L3WindowsWfpFilterPlan plan = L3WindowsWfpPlan.Build(options, 42, FakeWindowsHost.EgressIndex, tun.NetLuid, host.Addresses.Select(a => a.Address));
        Assert.Equal(plan.Filters.Count, wfp.Filters.Count);
        Assert.All(wfp.Filters.Values, f => Assert.Equal(L3WindowsWfpFilterAction.Block, f.Spec.Action));
        Assert.Contains(wfp.Filters.Values, f => f.Spec.Tag == "tsl3w:v1:ipforward-v4:deny-tun");

        // ClearLeaseAsync: only reserved/valid active leases without a WinNAT session for their addresses are clean.
        Assert.True(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease(state: L3LeaseState.Reserved)));
        Assert.True(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease()));
        Assert.True(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease(state: L3LeaseState.Revoking)));
        Assert.True(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease(state: L3LeaseState.Flushing)));
        Assert.False(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease(state: L3LeaseState.Quarantined)));
        Assert.False(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease(IPAddress.Parse("10.0.0.1"))));
        Assert.False(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease(v4: null, families: L3AddressFamilies.IPv4) with { Ipv4Address = null! }));
        Assert.False(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease(families: L3AddressFamilies.IPv6, v6: IPAddress.Parse("fd00:10::2"))));
        host.NatSessions.Add(new L3WindowsNatSessionInfo("TsubasaSharp-L3-Gateway-v4", IPAddress.Parse("100.64.10.9"), IPAddress.Parse("10.20.0.5"), "Tcp", "50000", "40000"));
        Assert.True(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease()));
        host.NatSessions.Add(new L3WindowsNatSessionInfo("TsubasaSharp-L3-Gateway-v4", IPAddress.Parse("100.64.10.2"), IPAddress.Parse("10.20.0.5"), "Icmp", null, null));
        Assert.False(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease()));
        host.NatSessions.Clear();
        host.NatSessions.Add(new L3WindowsNatSessionInfo("TsubasaSharp-L3-Gateway-v4", null, IPAddress.Parse("10.20.0.5"), "Udp", "1", "2"));
        Assert.False(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease()));
        host.NatSessions.Clear();
        host.FailWhen = op => op == "GetNatSessions" ? new InvalidOperationException("injected enumeration failure") : null;
        Assert.False(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease()));
        host.FailWhen = null;

        // Success, then rollback: owned objects gone and verified; unrelated state untouched.
        Assert.True(await backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
        Assert.Null(backend.LastError);
        Assert.Throws<InvalidOperationException>(() => backend.TunDevice);
        Assert.False(File.Exists(JournalPath(options)));
        Assert.DoesNotContain(host.Adapters, a => a.Name == "tsl3s0");
        Assert.DoesNotContain(host.Interfaces, i => i.InterfaceIndex == 42);
        Assert.DoesNotContain(host.Addresses, a => a.InterfaceIndex == 42);
        Assert.Equal(2, host.RoutesV4.Count);
        Assert.Equal(defaultRouteV4, Assert.Single(host.RoutesV4, r => r.DestinationPrefix == "0.0.0.0/0"));
        Assert.Equal(baselineRoutesV6, host.RoutesV6);
        Assert.Empty(host.Nats);
        Assert.Empty(wfp.Providers);
        Assert.Empty(wfp.Sublayers);
        Assert.Empty(wfp.Filters);
        L3WindowsIpInterfaceInfo restoredV4 = Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && !i.Ipv6);
        Assert.False(restoredV4.ForwardingEnabled);
        Assert.False(Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && i.Ipv6).ForwardingEnabled);
        FakePlatformTun tunDevice = Assert.Single(host.Tuns);
        Assert.True(tunDevice.Disposed);
        Assert.False(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease()));

        // Dispose releases the state lock, so a fresh deployment instance can start on the same directory.
        await backend.DisposeAsync();
        FakeWindowsHost host2 = FakeWindowsHost.CreateDefault();
        var wfp2 = new FakeWindowsWfpState();
        await using var backend2 = NewBackend(options, host2, wfp2);
        await backend2.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, backend2.State);
        Assert.True(await backend2.RollbackAsync());
        await backend2.DisposeAsync();
    }

    [Fact]
    public async Task Start_AcceptsWintunTunnelTypeDescriptionObservedOnRealRunner()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        var wfp = new FakeWindowsWfpState();
        var backend = new L3WindowsGatewayBackend(options, host, () => new FakeWindowsWfp(wfp), host.CreateTunOpener(options.TunTunnelType + " Tunnel"), enforceHost: false);
        await backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, backend.State);
        Assert.Equal(options.TunTunnelType + " Tunnel", Assert.Single(host.Adapters, a => a.Name == options.TunName).InterfaceDescription);
        Assert.True(await backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
        Assert.DoesNotContain(host.Adapters, a => a.Name == options.TunName);
    }

    [Fact]
    public async Task DualStack_WithWinNatAcceptingIPv6_AppliesBothFamilies_AndRollsBack()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.All);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        var wfp = new FakeWindowsWfpState();
        await using var backend = NewBackend(options, host, wfp);
        await backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, backend.State);

        L3WindowsAdapterInfo tun = Assert.Single(host.Adapters, a => a.Name == "tsl3s0");
        L3WindowsIpInterfaceInfo tunV6 = Assert.Single(host.Interfaces, i => i.InterfaceIndex == 42 && i.Ipv6);
        Assert.True(tunV6.ForwardingEnabled);
        Assert.True(tunV6.AutoconfigDisabled);
        Assert.Equal(1500u, tunV6.NlMtu);
        Assert.True(Assert.Single(host.Interfaces, i => i.InterfaceIndex == 42 && !i.Ipv6).ForwardingEnabled);
        Assert.True(Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && i.Ipv6).ForwardingEnabled);
        Assert.Contains(host.Addresses, a => a.InterfaceIndex == 42 && a.Address.Equals(IPAddress.Parse("fd00:10::1")) && a.PrefixLength == 128);
        L3WindowsRouteInfo v6Route = Assert.Single(host.RoutesV6, r => r.DestinationPrefix == "fd00:10::/64");
        Assert.Equal(42u, v6Route.InterfaceIndex);
        Assert.Equal(IPAddress.IPv6Any, v6Route.NextHop);
        Assert.Equal(4242, v6Route.RouteMetric);
        Assert.Equal(3, host.RoutesV6.Count);
        Assert.Equal(2, host.Nats.Count);
        Assert.Contains(host.Nats, n => n.Name == "TsubasaSharp-L3-Gateway-v6" && n.InternalIPInterfaceAddressPrefix == "fd00:10::/64");
        L3WindowsWfpFilterPlan plan = L3WindowsWfpPlan.Build(options, 42, FakeWindowsHost.EgressIndex, tun.NetLuid, host.Addresses.Select(a => a.Address));
        Assert.Equal(plan.Filters.Count, wfp.Filters.Count);
        Assert.True(plan.Filters.Count > 10);
        Assert.True(plan.MandatoryBlockCount > 30);

        L3LeaseSnapshot dual = WindowsHostTestOptions.Lease(v6: IPAddress.Parse("fd00:10::2"), families: L3AddressFamilies.All);
        Assert.True(await backend.ClearLeaseAsync(dual));
        host.NatSessions.Add(new L3WindowsNatSessionInfo("TsubasaSharp-L3-Gateway-v6", IPAddress.Parse("fd00:10::2"), IPAddress.Parse("2001:4860:4860::2"), "Tcp", "50000", "40000"));
        Assert.False(await backend.ClearLeaseAsync(dual));
        host.NatSessions.Clear();

        Assert.True(await backend.RollbackAsync());
        Assert.Empty(host.Nats);
        Assert.Empty(wfp.Providers);
        Assert.Empty(wfp.Sublayers);
        Assert.Empty(wfp.Filters);
        Assert.Equal(2, host.RoutesV6.Count);
        Assert.False(Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && i.Ipv6).ForwardingEnabled);
        Assert.False(Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && !i.Ipv6).ForwardingEnabled);
        Assert.DoesNotContain(host.Adapters, a => a.Name == "tsl3s0");
        Assert.False(File.Exists(JournalPath(options)));
    }

    [Fact]
    public async Task DualStack_WinNatRejectingIPv6_RollsBackAndFailsClosed()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.All);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        host.RejectIpv6Nat = true;
        var wfp = new FakeWindowsWfpState();
        await using var backend = NewBackend(options, host, wfp);

        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
        Assert.Contains("NAT66", ex.Message, StringComparison.Ordinal);
        Assert.Contains("not supported by WinNAT", ex.Message, StringComparison.Ordinal);
        Assert.Contains("was rolled back", ex.Message, StringComparison.Ordinal);
        Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
        Assert.False(File.Exists(JournalPath(options)));
        Assert.Contains(host.Calls, c => c.StartsWith("AddNat:TsubasaSharp-L3-Gateway-v4:", StringComparison.Ordinal));
        Assert.Contains(host.Calls, c => c.StartsWith("AddNat:TsubasaSharp-L3-Gateway-v6:", StringComparison.Ordinal));
        Assert.Contains(host.Calls, c => c.StartsWith("RemoveNat:TsubasaSharp-L3-Gateway-v4", StringComparison.Ordinal));
        Assert.Empty(host.Nats);
        Assert.Empty(wfp.Providers);
        Assert.Empty(wfp.Sublayers);
        Assert.Empty(wfp.Filters);
        Assert.DoesNotContain(host.Adapters, a => a.Name == "tsl3s0");
        Assert.DoesNotContain(host.Interfaces, i => i.InterfaceIndex == 42);
        Assert.DoesNotContain(host.RoutesV4, r => r.InterfaceIndex == 42);
        Assert.DoesNotContain(host.RoutesV6, r => r.InterfaceIndex == 42);
        Assert.Equal(2, host.RoutesV4.Count);
        Assert.Equal(2, host.RoutesV6.Count);
        Assert.False(Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && i.Ipv6).ForwardingEnabled);
        Assert.False(Assert.Single(host.Interfaces, i => i.InterfaceIndex == FakeWindowsHost.EgressIndex && !i.Ipv6).ForwardingEnabled);
        Assert.True(Assert.Single(host.Tuns).Disposed);
    }

    [Fact]
    public async Task NonEmptyPolicy_FailsClosedBeforeAnyHostWfpOrTunCall()
    {
        var rule = new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("1.1.1.1"), 32), L3TransportProtocols.Tcp, new L3PortRange(443, 443));
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4, L3PolicyTable.Create([rule]));
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        var wfp = new FakeWindowsWfpState();
        await using var backend = NewBackend(options, host, wfp);

        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
        Assert.Contains("fail-closed", ex.Message, StringComparison.Ordinal);
        Assert.Contains("IPFORWARD", ex.Message, StringComparison.Ordinal);
        Assert.Contains("1.1.1.1/32", ex.Message, StringComparison.Ordinal);
        Assert.Empty(host.Calls);
        Assert.Empty(host.Tuns);
        Assert.Empty(wfp.Providers);
        Assert.Empty(wfp.Sublayers);
        Assert.Empty(wfp.Filters);
        Assert.False(File.Exists(JournalPath(options)));
        Assert.Equal(L3GatewayBackendState.Stopped, backend.State);
    }

    [Fact]
    public async Task Preflight_ExistingTunAdapter_FailsClosedWithoutMutation()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        host.Adapters.Add(new L3WindowsAdapterInfo("tsl3s0", 99, 0x990000UL, "Foreign Wintun Adapter", "Up", Guid.NewGuid()));
        var wfp = new FakeWindowsWfpState();
        await using var backend = NewBackend(options, host, wfp);
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
        Assert.Contains("already exists", ex.Message, StringComparison.OrdinalIgnoreCase);
        AssertNoMutations(host);
        Assert.Empty(host.Tuns);
        Assert.Empty(wfp.Filters);
        Assert.False(File.Exists(JournalPath(options)));
    }

    [Fact]
    public async Task Preflight_MissingOrDownEgress_FailsClosedWithoutMutation()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        host.Adapters.RemoveAll(a => a.Name == "Ethernet");
        var wfp = new FakeWindowsWfpState();
        await using (var backend = NewBackend(options, host, wfp))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("was not found", ex.Message, StringComparison.Ordinal);
            AssertNoMutations(host);
        }
        FakeWindowsHost host2 = FakeWindowsHost.CreateDefault();
        int index = host2.Adapters.FindIndex(a => a.Name == "Ethernet");
        host2.Adapters[index] = host2.Adapters[index] with { Status = "Disconnected" };
        await using (var backend2 = NewBackend(options, host2, new FakeWindowsWfpState()))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend2.StartAsync());
            Assert.Contains("not Up", ex.Message, StringComparison.Ordinal);
            AssertNoMutations(host2);
        }
    }

    [Fact]
    public async Task Preflight_RoutePoolOverlapAndNoDefaultRoute_FailClosed()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost overlap = FakeWindowsHost.CreateDefault();
        overlap.RoutesV4.Add(new L3WindowsRouteInfo(false, "100.64.10.0/25", FakeWindowsHost.EgressIndex, "Ethernet", IPAddress.Parse("10.20.0.5"), 5, "NetMgmt", "Alive"));
        await using (var backend = NewBackend(options, overlap, new FakeWindowsWfpState()))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("overlaps the lease pool", ex.Message, StringComparison.Ordinal);
            AssertNoMutations(overlap);
        }
        FakeWindowsHost noDefault = FakeWindowsHost.CreateDefault();
        noDefault.RoutesV4.RemoveAll(r => r.DestinationPrefix == "0.0.0.0/0");
        await using (var backend = NewBackend(options, noDefault, new FakeWindowsWfpState()))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("no IPv4 default route", ex.Message, StringComparison.Ordinal);
            AssertNoMutations(noDefault);
        }
        FakeWindowsHost egressOverlap = FakeWindowsHost.CreateDefault();
        egressOverlap.Addresses[0] = new L3WindowsAddressInfo(FakeWindowsHost.EgressIndex, "Ethernet", IPAddress.Parse("100.64.10.5"), 24, false);
        await using (var backend = NewBackend(options, egressOverlap, new FakeWindowsWfpState()))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("ambiguous", ex.Message, StringComparison.Ordinal);
            AssertNoMutations(egressOverlap);
        }
    }

    [Fact]
    public async Task Preflight_WinNatAndWfpConflicts_FailClosedWithoutMutation()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost natConflict = FakeWindowsHost.CreateDefault();
        natConflict.Nats.Add(new L3WindowsNatInfo("TsubasaSharp-L3-Gateway-v4", "100.64.10.0/24", null));
        await using (var backend = NewBackend(options, natConflict, new FakeWindowsWfpState()))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("already exists", ex.Message, StringComparison.Ordinal);
            AssertNoMutations(natConflict);
        }
        FakeWindowsHost staleSession = FakeWindowsHost.CreateDefault();
        staleSession.NatSessions.Add(new L3WindowsNatSessionInfo("ForeignNat", IPAddress.Parse("100.64.10.7"), IPAddress.Parse("10.20.0.5"), "Tcp", "50000", "40000"));
        await using (var backend = NewBackend(options, staleSession, new FakeWindowsWfpState()))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("already has a session for pool address 100.64.10.7", ex.Message, StringComparison.Ordinal);
            AssertNoMutations(staleSession);
        }
        FakeWindowsHost unidentified = FakeWindowsHost.CreateDefault();
        unidentified.NatSessions.Add(new L3WindowsNatSessionInfo(null, null, null, null, null, null));
        await using (var backend = NewBackend(options, unidentified, new FakeWindowsWfpState()))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("without an internal source address", ex.Message, StringComparison.Ordinal);
            AssertNoMutations(unidentified);
        }
        var providerState = new FakeWindowsWfpState();
        providerState.Providers[options.WfpProviderKey] = "foreign";
        await using (var backend = NewBackend(options, FakeWindowsHost.CreateDefault(), providerState))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("WFP provider", ex.Message, StringComparison.Ordinal);
            Assert.Contains("already exists", ex.Message, StringComparison.Ordinal);
        }
        var sublayerState = new FakeWindowsWfpState();
        sublayerState.Sublayers[options.WfpSublayerKey] = new FakeWindowsWfpSublayer(options.WfpSublayerKey, Guid.NewGuid(), "foreign", 1);
        await using (var backend = NewBackend(options, FakeWindowsHost.CreateDefault(), sublayerState))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("WFP sublayer", ex.Message, StringComparison.Ordinal);
            Assert.Contains("already exists", ex.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Preflight_LinkLocalOnlyEgressAndMissingWintunDll_FailClosed()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        host.Addresses[0] = new L3WindowsAddressInfo(FakeWindowsHost.EgressIndex, "Ethernet", IPAddress.Parse("169.254.10.5"), 16, false);
        await using (var backend = NewBackend(options, host, new FakeWindowsWfpState()))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("no usable IPv4 unicast address", ex.Message, StringComparison.Ordinal);
            AssertNoMutations(host);
        }
        var withDll = options with { WintunDllPath = Path.Combine(_dir, "missing-wintun.dll") };
        FakeWindowsHost untouched = FakeWindowsHost.CreateDefault();
        await using (var backend = NewBackend(withDll, untouched, new FakeWindowsWfpState()))
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("wintun.dll was not found", ex.Message, StringComparison.Ordinal);
            Assert.Empty(untouched.Calls);
        }
    }

    [Fact]
    public async Task PreEnabledForwarding_IsRecordedAsUnchanged_AndPreservedByRollback()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host = FakeWindowsHost.CreateDefault();
        int i = host.Interfaces.FindIndex(x => x.InterfaceIndex == FakeWindowsHost.EgressIndex && !x.Ipv6);
        host.Interfaces[i] = host.Interfaces[i] with { Forwarding = "Enabled" };
        var wfp = new FakeWindowsWfpState();
        await using var backend = NewBackend(options, host, wfp);
        await backend.StartAsync();
        L3WindowsGatewayJournal journal = L3WindowsGatewayJournal.Deserialize(await File.ReadAllTextAsync(JournalPath(options)));
        L3WindowsJournalInterfaceEntry egressEntry = Assert.Single(journal.Interfaces, e => e.InterfaceIndex == FakeWindowsHost.EgressIndex);
        Assert.True(egressEntry.OriginalForwarding);
        Assert.True(egressEntry.AppliedForwarding);
        Assert.False(egressEntry.Changed);
        L3WindowsJournalInterfaceEntry tunEntry = Assert.Single(journal.Interfaces, e => e.InterfaceIndex == 42);
        Assert.False(tunEntry.OriginalForwarding);
        Assert.True(tunEntry.Changed);
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("SetForwarding:7:", StringComparison.Ordinal));
        Assert.Contains(host.Calls, c => c.StartsWith("SetForwarding:42:v4:Enabled", StringComparison.Ordinal));

        Assert.True(await backend.RollbackAsync());
        Assert.True(Assert.Single(host.Interfaces, x => x.InterfaceIndex == FakeWindowsHost.EgressIndex && !x.Ipv6).ForwardingEnabled);
        Assert.DoesNotContain(host.Calls, c => c.StartsWith("SetForwarding:7:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Lock_IsExclusive_AndReleasedAfterDispose()
    {
        var options = WindowsHostTestOptions.Create(_dir, L3AddressFamilies.IPv4);
        FakeWindowsHost host1 = FakeWindowsHost.CreateDefault();
        var wfp1 = new FakeWindowsWfpState();
        var backend1 = NewBackend(options, host1, wfp1);
        await backend1.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, backend1.State);

        FakeWindowsHost host2 = FakeWindowsHost.CreateDefault();
        var wfp2 = new FakeWindowsWfpState();
        await using var backend2 = NewBackend(options, host2, wfp2);
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend2.StartAsync());
        Assert.Contains("state lock", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(host2.Calls);

        Assert.True(await backend1.RollbackAsync());
        await backend1.DisposeAsync();
        await backend2.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, backend2.State);
        Assert.True(await backend2.RollbackAsync());
    }
}
