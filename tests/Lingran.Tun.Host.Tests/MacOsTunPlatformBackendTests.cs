// privacy-scan: allow-file ip.public ip.private ip.linklocal ip.cgnat reason="Documentation, loopback and private address fixtures for deterministic macOS route/address unit tests; no network probing or real hosts."
using System.Net;
using System.Net.Sockets;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Platform;
using Lingran.SplitTun.Protection;
using Lingran.SplitTun.Routing;
using Lingran.Tun.Host.Platforms;

namespace Lingran.Tun.Host.Tests;

/// <summary>
/// Exercises the macOS utun route/address backend ported into Tun.Host with its scripted ifconfig/route/netstat
/// command runner. No macOS system tool or route table is touched.
/// </summary>
public sealed class MacOsTunPlatformBackendTests
{
    private static readonly IPAddress TunnelV4 = IPAddress.Parse("10.77.0.1");
    private static readonly IPAddress TunnelV6 = IPAddress.Parse("fd00:77::1");
    private static readonly IpPrefix CaptureV4 = IpPrefix.Parse("198.18.0.0/24");
    private static readonly IpPrefix CaptureV6 = IpPrefix.Parse("2001:db8:77::/48");
    private static readonly IPAddress RelayV4 = IPAddress.Parse("198.51.100.10");
    private const string LinkMtuArea = "macos.link.mtu";
    private const string AddressV4Area = "macos.address.v4";
    private const string RouteV4Area = "macos.route.v4";
    private const string RouteV6Area = "macos.route.v6";

    [Fact]
    public async Task Transaction_applies_dual_stack_addresses_and_routes_then_rolls_back_exactly()
    {
        var system = new FakeMacOsSystem();
        string baselineRoutes = system.RouteSnapshotKey();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4, CaptureV6), WithRelay(), TunnelV4, TunnelV6, 1380);
        var store = new InMemoryPlatformJournalStore();
        var manager = new PlatformTunTransactionManager(Backend(system), store);
        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        Assert.Empty(system.MutationCommands());
        Assert.Equal(PlatformTransactionStatus.Prepared, prepared.Journal.Status);

        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);
        Assert.Equal(1380, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
        Assert.Equal(2, system.Interfaces[FakeMacOsSystem.Iface].Addresses.Count);
        Assert.Contains(system.Interfaces[FakeMacOsSystem.Iface].Addresses, address => address.Address.Equals(TunnelV4) && address.PrefixLength == 32);
        Assert.Contains(system.Interfaces[FakeMacOsSystem.Iface].Addresses, address => address.Address.Equals(TunnelV6) && address.PrefixLength == 128);
        Assert.Single(system.Routes, route => route.Prefix == CaptureV4 && route.Interface == FakeMacOsSystem.Iface && route.Gateway.StartsWith("link#", StringComparison.Ordinal));
        Assert.Single(system.Routes, route => route.Prefix == CaptureV6 && route.Interface == FakeMacOsSystem.Iface && route.Gateway.StartsWith("link#", StringComparison.Ordinal));
        Assert.Single(system.Routes, route => route.Prefix == IpPrefix.Parse("198.51.100.10/32") && route.Interface == FakeMacOsSystem.PhysicalIface && route.Gateway == FakeMacOsSystem.PhysicalGatewayV4);
        Assert.Single(system.Routes, route => route.Prefix == IpPrefix.IPv4All && route.Interface == FakeMacOsSystem.PhysicalIface && route.Gateway == FakeMacOsSystem.PhysicalGatewayV4);
        Assert.Single(system.Routes, route => route.Prefix == IpPrefix.IPv6All && route.Interface == FakeMacOsSystem.PhysicalIface && route.Gateway == FakeMacOsSystem.PhysicalGatewayV6 + "%en0");

        string[] commands = system.Commands.Select(static command => command.Executable + " " + string.Join(" ", command.Arguments)).ToArray();
        Assert.Contains("/sbin/ifconfig utun4 mtu 1380 up", commands);
        Assert.Contains("/sbin/ifconfig utun4 inet 10.77.0.1 10.77.0.1 netmask 255.255.255.255 up", commands);
        Assert.Contains("/sbin/ifconfig utun4 inet6 fd00:77::1 prefixlen 128 up", commands);
        Assert.Contains("/sbin/route -n add -net 198.18.0.0/24 -interface utun4", commands);
        Assert.Contains("/sbin/route -n add -inet6 -net 2001:db8:77::/48 -interface utun4", commands);
        Assert.Contains("/sbin/route -n add -net 198.51.100.10/32 192.0.2.1", commands);
        Assert.DoesNotContain(commands, command => command.Contains("0.0.0.0/0", StringComparison.Ordinal) || command.Contains("::/0", StringComparison.Ordinal));
        Assert.All(system.Commands, static command => Assert.Contains(command.Executable, new[] { FakeMacOsSystem.RoutePath, FakeMacOsSystem.IfconfigPath, FakeMacOsSystem.NetstatPath }));
        Assert.DoesNotContain(commands, command => command.Contains("networksetup", StringComparison.Ordinal) || command.Contains("scutil", StringComparison.Ordinal) || command.Contains("proxy", StringComparison.OrdinalIgnoreCase));

        PlatformTransactionJournal rolledBack = await manager.RollbackAsync(applied);
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        Assert.Equal(1500, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
        Assert.Empty(system.Interfaces[FakeMacOsSystem.Iface].Addresses);
        Assert.Equal(baselineRoutes, system.RouteSnapshotKey());
        Assert.Equal(PlatformTransactionStatus.RolledBack, (await store.LoadAsync(prepared.TransactionId))!.Status);

        int afterRollback = system.Commands.Count;
        for (int index = applied.Entries.Length - 1; index >= 0; index--)
        {
            PlatformJournalEntry entry = applied.Entries[index];
            await Backend(system).WriteAsync(entry.Key, entry.OriginalValue);
        }
        Assert.DoesNotContain(system.Commands.Skip(afterRollback), command => command.Executable == FakeMacOsSystem.RoutePath
            || (command.Executable == FakeMacOsSystem.IfconfigPath && command.Arguments.Length > 1));
        Assert.Equal(baselineRoutes, system.RouteSnapshotKey());
    }

    [Fact]
    public async Task Full_tunnel_with_relay_installs_compact_half_defaults_after_bypass_and_rolls_back()
    {
        var system = new FakeMacOsSystem();
        string baseline = system.RouteSnapshotKey();
        PlatformTunPlan plan = Plan(CaptureConfiguration.FullTunnel, WithRelay(), TunnelV4, TunnelV6, 1400);
        var manager = new PlatformTunTransactionManager(Backend(system), new InMemoryPlatformJournalStore());
        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        PlatformResourceChange[] changes = prepared.Journal.Entries
            .Select(static entry => new PlatformResourceChange { Key = entry.Key, Value = entry.NewValue! })
            .ToArray();
        Assert.Empty(system.MutationCommands());
        Assert.Contains(changes, static change => change.Key.Name == "compact|0.0.0.0/1|utun4");
        Assert.Contains(changes, static change => change.Key.Name == "compact|128.0.0.0/1|utun4");
        Assert.Contains(changes, static change => change.Key.Name == "compact|::/1|utun4");
        Assert.Contains(changes, static change => change.Key.Name == "compact|8000::/1|utun4");
        Assert.DoesNotContain(changes, static change => change.Key.Name.StartsWith("capture|", StringComparison.Ordinal));
        Assert.Contains(changes, static change => change.Key.Name == "bypass|198.51.100.10/32|en0|gw=192.0.2.1");
        string[] routeKeys = changes
            .Where(static change => change.Key.Area is RouteV4Area or RouteV6Area)
            .Select(static change => change.Key.Name)
            .ToArray();
        int lastBypass = Array.FindLastIndex(routeKeys, static key => key.StartsWith("bypass|", StringComparison.Ordinal));
        int firstCompact = Array.FindIndex(routeKeys, static key => key.StartsWith("compact|", StringComparison.Ordinal));
        Assert.True(lastBypass >= 0 && firstCompact > lastBypass, "Every bypass route must be installed before the compact half-default capture routes.");
        Assert.Contains("compact full-tunnel half-defaults: IPv4=True, IPv6=True", prepared.Journal.Description, StringComparison.Ordinal);
        Assert.DoesNotContain("0.0.0.0/0", routeKeys);
        Assert.DoesNotContain("::/0", routeKeys);

        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        foreach (string half in new[] { "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1" })
        {
            IpPrefix expected = IpPrefix.Parse(half);
            FakeMacOsSystem.FakeRoute route = Assert.Single(system.Routes, candidate => candidate.Prefix == expected);
            Assert.Equal(FakeMacOsSystem.Iface, route.Interface);
            Assert.StartsWith("link#", route.Gateway, StringComparison.Ordinal);
        }
        Assert.Single(system.Routes, route => route.Prefix == IpPrefix.Parse("198.51.100.10/32") && route.Interface == FakeMacOsSystem.PhysicalIface && route.Gateway == FakeMacOsSystem.PhysicalGatewayV4);
        Assert.Single(system.Routes, route => route.Prefix == IpPrefix.IPv4All && route.Interface == FakeMacOsSystem.PhysicalIface && route.Gateway == FakeMacOsSystem.PhysicalGatewayV4);
        Assert.Single(system.Routes, route => route.Prefix == IpPrefix.IPv6All && route.Interface == FakeMacOsSystem.PhysicalIface && route.Gateway == FakeMacOsSystem.PhysicalGatewayV6 + "%en0");
        Assert.DoesNotContain(system.Commands, static command => command.Executable is not (FakeMacOsSystem.RoutePath or FakeMacOsSystem.IfconfigPath or FakeMacOsSystem.NetstatPath));
        Assert.DoesNotContain(system.Commands, static command => command.Executable == FakeMacOsSystem.RoutePath && (command.Arguments.Contains("0.0.0.0/0") || command.Arguments.Contains("::/0")));

        await manager.RollbackAsync(applied);
        Assert.Equal(baseline, system.RouteSnapshotKey());
        Assert.Equal(1500, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
        Assert.Empty(system.Interfaces[FakeMacOsSystem.Iface].Addresses);
    }

    [Fact]
    public async Task Ipv6_only_minimum_mtu_uses_scoped_ipv6_path_and_repeats_write_idempotently()
    {
        var system = new FakeMacOsSystem();
        string baseline = system.RouteSnapshotKey();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV6), WithRelay(), null, TunnelV6, 1280);
        var manager = new PlatformTunTransactionManager(Backend(system), new InMemoryPlatformJournalStore());
        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        Assert.DoesNotContain(prepared.Journal.Entries, static entry => entry.Key.Area == AddressV4Area);
        Assert.Contains(prepared.Journal.Entries, static entry => entry.Key.Area == "macos.address.v6" && entry.Key.Name == "utun4|fd00:77::1/128");
        Assert.Contains(prepared.Journal.Entries, static entry => entry.Key.Area == RouteV6Area && entry.Key.Name == "capture|2001:db8:77::/48|utun4");

        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        Assert.Equal(1280, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
        Assert.Single(system.Interfaces[FakeMacOsSystem.Iface].Addresses);
        Assert.Contains("/sbin/ifconfig utun4 mtu 1280 up", system.Commands.Select(static command => command.Executable + " " + string.Join(" ", command.Arguments)));
        Assert.Contains("/sbin/route -n add -inet6 -net 2001:db8:77::/48 -interface utun4", system.Commands.Select(static command => command.Executable + " " + string.Join(" ", command.Arguments)));
        Assert.Contains(system.Routes, static route => route.Prefix == IpPrefix.Parse("fc00::/7") && route.Gateway == "fe80::1%en0" && route.Interface == "en0");

        int afterApply = system.Commands.Count;
        foreach (PlatformJournalEntry entry in applied.Entries)
            await Backend(system).WriteAsync(entry.Key, entry.NewValue);
        Assert.DoesNotContain(system.Commands.Skip(afterApply), command => command.Executable == FakeMacOsSystem.RoutePath
            || (command.Executable == FakeMacOsSystem.IfconfigPath && command.Arguments.Length > 1));

        await manager.RollbackAsync(applied);
        Assert.Empty(system.Interfaces[FakeMacOsSystem.Iface].Addresses);
        Assert.Equal(1500, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
        Assert.Equal(baseline, system.RouteSnapshotKey());
        Assert.DoesNotContain(system.MutationCommands(), static command => command.Contains("fe80::abcd:1", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Prepare_rejects_non_utun_interface_and_missing_ipv6_address()
    {
        var backend = Backend(new FakeMacOsSystem());
        PlatformTunPlan badName = Plan(CaptureConfiguration.Split(CaptureV4), WithRelay(), TunnelV4, null, 1380, iface: "en0");
        await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(async () => await backend.PrepareAsync(badName));
        PlatformTunPlan missingV6 = Plan(CaptureConfiguration.Split(CaptureV6), WithRelay(), null, null, 1380);
        await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(async () => await backend.PrepareAsync(missingV6));
        Assert.Equal(MacOsTunPlatformBackend.PlatformIdentifier, backend.PlatformId);
    }

    private static MacOsTunPlatformBackend Backend(FakeMacOsSystem system)
        => MacOsTunPlatformBackend.CreateForTesting(system, FakeMacOsSystem.RoutePath, FakeMacOsSystem.IfconfigPath, FakeMacOsSystem.NetstatPath);

    private static PlatformTunPlan Plan(
        CaptureConfiguration capture,
        ProtectionPolicy? protections = null,
        IPAddress? v4 = null,
        IPAddress? v6 = null,
        int mtu = 1380,
        string iface = FakeMacOsSystem.Iface)
    {
        CapturePlan plan = CapturePlan.Create(capture, protections);
        return PlatformTunPlan.Create(plan, new TunInterfaceRequest(iface, v4, v6, mtu));
    }

    private static ProtectionPolicy WithRelay() => ProtectionPolicy.Create(relayEndpoints: [RelayV4]);
}