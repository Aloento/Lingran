// privacy-scan: allow-file ip.public ip.private ip.linklocal ip.cgnat reason="Documentation and private address fixtures for deterministic macOS route/address unit tests; no network probing or real hosts."
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Host;
using TsubasaSharp.Tun.Platform;

namespace TsubasaSharp.L3.Hosts.Tests;

public sealed class MacOsL3ClientTunPlatformTests : IDisposable
{
    private readonly List<string> _tempDirectories = [];

    private static readonly IPAddress TunnelV4 = IPAddress.Parse("10.77.0.1");
    private static readonly IPAddress TunnelV6 = IPAddress.Parse("fd00:77::1");
    private static readonly IpPrefix CaptureV4 = IpPrefix.Parse("198.18.0.0/24");
    private static readonly IpPrefix CaptureV6 = IpPrefix.Parse("2001:db8:77::/48");
    private static readonly IPAddress RelayV4 = IPAddress.Parse("198.51.100.10");

    public void Dispose()
    {
        foreach (string directory in _tempDirectories)
        {
            try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private static MacOsTunPlatformBackend Backend(FakeMacOsSystem system)
        => MacOsTunPlatformBackend.CreateForTesting(system, FakeMacOsSystem.RoutePath, FakeMacOsSystem.IfconfigPath, FakeMacOsSystem.NetstatPath);

    private static PlatformTunPlan Plan(
        CaptureConfiguration? capture = null,
        ProtectionPolicy? protections = null,
        IPAddress? v4 = null,
        IPAddress? v6 = null,
        int mtu = 1380,
        string iface = FakeMacOsSystem.Iface)
    {
        CapturePlan plan = CapturePlan.Create(capture ?? CaptureConfiguration.Split(CaptureV4, CaptureV6), protections);
        return PlatformTunPlan.Create(plan, new TunInterfaceRequest(iface, v4, v6, mtu));
    }

    private static ProtectionPolicy WithRelay()
        => ProtectionPolicy.Create(relayEndpoints: [RelayV4]);

    private static L3LeaseSnapshot Lease(byte families, ushort mtu, IPAddress v4, IPAddress v6)
        => new(7, TsubasaSharp.L3.L3LeaseState.Active, families, mtu, 300, v4, v6, TimeSpan.Zero, TimeSpan.FromMinutes(5));

    private L3LeaseSnapshot LeaseFor(PlatformTunPlan plan)
    {
        bool hasV4 = plan.Interface.IPv4Address is not null;
        bool hasV6 = plan.Interface.IPv6Address is not null;
        byte families = (byte)((hasV4 ? TsubasaSharp.L3.L3AddressFamilies.IPv4 : 0) | (hasV6 ? TsubasaSharp.L3.L3AddressFamilies.IPv6 : 0));
        return Lease(families, (ushort)plan.Interface.Mtu, plan.Interface.IPv4Address ?? IPAddress.Any, plan.Interface.IPv6Address ?? IPAddress.IPv6Any);
    }

    private string NewStateDirectory()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-l3-mac-unit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        _tempDirectories.Add(directory);
        return directory;
    }

    private static L3ClientPlatformRequest Request(string stateDirectory, string iface = FakeMacOsSystem.Iface)
        => new(iface, stateDirectory, "/usr/sbin/ip", new LinuxPlatformOptions());

    [Fact]
    public async Task Prepare_SplitV4_IsReadOnly_OrdersBypassBeforeCapture_AndIncludesRelayBypass()
    {
        FakeMacOsSystem system = new();
        string baseline = system.RouteSnapshotKey();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4), WithRelay(), TunnelV4, null, 1380);
        PlatformChangeSet set = await Backend(system).PrepareAsync(plan);
        PlatformResourceChange[] changes = set.Changes.ToArray();

        Assert.Empty(system.MutationCommands());
        Assert.Equal(baseline, system.RouteSnapshotKey());
        Assert.Equal(changes.Length, changes.Select(static change => change.Key).Distinct().Count());
        Assert.Equal(MacOsTunPlatformBackend.LinkMtuArea, changes[0].Key.Area);
        Assert.Equal("utun4|1500|1380", changes[0].Key.Name);
        Assert.Equal("1380", changes[0].Value);
        Assert.Equal(MacOsTunPlatformBackend.AddressV4Area, changes[1].Key.Area);
        Assert.Equal("utun4|10.77.0.1/32", changes[1].Key.Name);
        Assert.Equal("10.77.0.1/32", changes[1].Value);

        PlatformResourceChange relay = Assert.Single(changes, static change => change.Key.Area == MacOsTunPlatformBackend.RouteV4Area && change.Key.Name.Contains("198.51.100.10/32", StringComparison.Ordinal));
        Assert.Equal("bypass|198.51.100.10/32|en0|gw=192.0.2.1", relay.Key.Name);
        Assert.Equal(relay.Key.Name, relay.Value);
        PlatformResourceChange capture = Assert.Single(changes, static change => change.Key.Name == "capture|198.18.0.0/24|utun4");
        Assert.Equal(MacOsTunPlatformBackend.RouteV4Area, capture.Key.Area);
        Assert.Equal(capture.Key.Name, capture.Value);
        Assert.True(Array.FindLastIndex(changes, static change => change.Key.Area == MacOsTunPlatformBackend.RouteV4Area && change.Key.Name.StartsWith("bypass|", StringComparison.Ordinal))
            < Array.FindIndex(changes, static change => change.Key.Area == MacOsTunPlatformBackend.RouteV4Area && change.Key.Name.StartsWith("capture|", StringComparison.Ordinal)));
        Assert.Contains("DNS/proxy settings are not replaced", set.Description, StringComparison.Ordinal);
        Assert.Contains("utun4", set.Description, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Transaction_Apply_CommandPlan_Readback_AndExactRollback_ForDualStack()
    {
        FakeMacOsSystem system = new();
        string baselineRoutes = system.RouteSnapshotKey();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4, CaptureV6), WithRelay(), TunnelV4, TunnelV6, 1380);
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(Backend(system), store);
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

        int afterApply = system.Commands.Count;
        foreach (PlatformJournalEntry entry in applied.Entries)
            await Backend(system).WriteAsync(entry.Key, entry.NewValue);
        Assert.All(system.Commands.Skip(afterApply), static command =>
        {
            bool readOnly = command.Executable == FakeMacOsSystem.NetstatPath
                || (command.Executable == FakeMacOsSystem.IfconfigPath && command.Arguments.Length == 1);
            Assert.True(readOnly, $"Idempotent write issued a mutation: {command.Executable} {string.Join(' ', command.Arguments)}");
        });
        int afterIdempotent = system.Commands.Count;
        Assert.DoesNotContain(system.Commands.Skip(afterApply).Take(afterIdempotent - afterApply), command => command.Executable == FakeMacOsSystem.RoutePath && command.Arguments.Contains("add"));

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
        Assert.DoesNotContain(system.Commands.Skip(afterRollback), command => command.Executable == FakeMacOsSystem.RoutePath || (command.Executable == FakeMacOsSystem.IfconfigPath && command.Arguments.Length > 1));
        Assert.Equal(baselineRoutes, system.RouteSnapshotKey());
    }

    [Fact]
    public async Task Transaction_Ipv6Only_MinimumMtu_AddsScopedGatewayBypass_AndIgnoresAutomaticLinkLocal()
    {
        FakeMacOsSystem system = new();
        string baseline = system.RouteSnapshotKey();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV6), WithRelay(), null, TunnelV6, 1280);
        PlatformTunTransactionManager manager = new(Backend(system), new InMemoryPlatformJournalStore());
        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        Assert.DoesNotContain(prepared.Journal.Entries, static entry => entry.Key.Area == MacOsTunPlatformBackend.AddressV4Area);
        Assert.Contains(prepared.Journal.Entries, static entry => entry.Key.Area == MacOsTunPlatformBackend.AddressV6Area && entry.Key.Name == "utun4|fd00:77::1/128");
        Assert.Contains(prepared.Journal.Entries, static entry => entry.Key.Area == MacOsTunPlatformBackend.RouteV6Area && entry.Key.Name == "capture|2001:db8:77::/48|utun4");

        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        Assert.Contains("/sbin/ifconfig utun4 mtu 1280 up", system.Commands.Select(static command => command.Executable + " " + string.Join(" ", command.Arguments)));
        Assert.Contains("/sbin/ifconfig utun4 inet6 fd00:77::1 prefixlen 128 up", system.Commands.Select(static command => command.Executable + " " + string.Join(" ", command.Arguments)));
        Assert.Contains("/sbin/route -n add -inet6 -net 2001:db8:77::/48 -interface utun4", system.Commands.Select(static command => command.Executable + " " + string.Join(" ", command.Arguments)));
        Assert.Contains(system.Routes, static route => route.Prefix == IpPrefix.Parse("fc00::/7") && route.Gateway == "fe80::1%en0" && route.Interface == "en0");
        Assert.Single(system.Interfaces[FakeMacOsSystem.Iface].Addresses);

        await manager.RollbackAsync(applied);
        Assert.Empty(system.Interfaces[FakeMacOsSystem.Iface].Addresses);
        Assert.Equal(1500, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
        Assert.Equal(baseline, system.RouteSnapshotKey());
        // The fake always renders an automatic link-local address in ifconfig output. Rollback leaving it untouched
        // demonstrates that only the owned lease address is removed.
        Assert.DoesNotContain(system.MutationCommands(), static command => command.Contains("fe80::abcd:1", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Prepare_AndApply_FullTunnel_UseCarvedEffectiveRoutes_NeverDefaultOrForeignRoutes()
    {
        FakeMacOsSystem system = new();
        string baseline = system.RouteSnapshotKey();
        PlatformTunPlan plan = Plan(CaptureConfiguration.FullTunnel, protections: null, TunnelV4, TunnelV6, 1400);
        PlatformTunTransactionManager manager = new(Backend(system), new InMemoryPlatformJournalStore());
        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        PlatformResourceChange[] captureChanges = prepared.Journal.Entries
            .Where(static entry => entry.Key.Area == MacOsTunPlatformBackend.RouteV4Area || entry.Key.Area == MacOsTunPlatformBackend.RouteV6Area)
            .Where(static entry => entry.Key.Name.StartsWith("capture|", StringComparison.Ordinal))
            .Select(static entry => new PlatformResourceChange { Key = entry.Key, Value = entry.NewValue! })
            .ToArray();
        Assert.True(captureChanges.Length > 2);
        Assert.Contains(captureChanges, static change => change.Key.Area == MacOsTunPlatformBackend.RouteV4Area);
        Assert.Contains(captureChanges, static change => change.Key.Area == MacOsTunPlatformBackend.RouteV6Area);
        Assert.DoesNotContain(captureChanges, static change => change.Key.Name.StartsWith("capture|0.0.0.0/0|", StringComparison.Ordinal) || change.Key.Name.StartsWith("capture|::/0|", StringComparison.Ordinal));
        foreach (PlatformResourceChange capture in captureChanges)
        {
            string prefixText = capture.Key.Name.Split('|')[1];
            IpPrefix prefix = IpPrefix.Parse(prefixText);
            Assert.True(prefix.PrefixLength > 0);
            Assert.Equal(prefix, IpPrefixMath.Coalesce([prefix])[0]);
        }
        Assert.Contains(captureChanges, static change => IpPrefix.Parse(change.Key.Name.Split('|')[1]).Contains(IPAddress.Parse("203.0.113.10")));
        Assert.Contains(captureChanges, static change => IpPrefix.Parse(change.Key.Name.Split('|')[1]).Contains(IPAddress.Parse("2001:db8::10")));
        Assert.DoesNotContain(captureChanges, static change => IpPrefix.Parse(change.Key.Name.Split('|')[1]).Contains(IPAddress.Parse("10.0.0.1")));

        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        Assert.Single(system.Routes, route => route.Prefix == IpPrefix.IPv4All && route.Gateway == FakeMacOsSystem.PhysicalGatewayV4 && route.Interface == FakeMacOsSystem.PhysicalIface);
        Assert.Single(system.Routes, route => route.Prefix == IpPrefix.IPv6All && route.Gateway == FakeMacOsSystem.PhysicalGatewayV6 + "%en0" && route.Interface == FakeMacOsSystem.PhysicalIface);
        Assert.DoesNotContain(system.Commands, static command => command.Executable == FakeMacOsSystem.RoutePath
            && command.Arguments.Contains("0.0.0.0/0"));
        Assert.DoesNotContain(system.Commands, static command => command.Executable == FakeMacOsSystem.RoutePath
            && command.Arguments.Contains("::/0"));
        Assert.Contains(system.Routes, static route => route.Prefix == IpPrefix.IPv4All && route.Interface == "en0");

        await manager.RollbackAsync(applied);
        Assert.Equal(baseline, system.RouteSnapshotKey());
        Assert.Equal(1500, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
    }

    [Fact]
    public async Task Prepare_FailsClosed_OnAddressRouteInterfaceAndBypassCollisions()
    {
        FakeMacOsSystem addressSystem = new();
        addressSystem.Interfaces[FakeMacOsSystem.Iface].Addresses.Add(new FakeMacOsSystem.FakeAddress(TunnelV4, 32));
        MacOsTunPlatformBackendException address = await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(async () => await Backend(addressSystem).PrepareAsync(Plan(CaptureConfiguration.Split(CaptureV4), null, TunnelV4, null)));
        Assert.Equal("address.collision", address.Operation);
        Assert.Empty(addressSystem.MutationCommands());

        FakeMacOsSystem exactSystem = new();
        exactSystem.Routes.Add(new FakeMacOsSystem.FakeRoute(CaptureV4, FakeMacOsSystem.PhysicalGatewayV4, FakeMacOsSystem.PhysicalIface, "UGSc"));
        MacOsTunPlatformBackendException exact = await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(async () => await Backend(exactSystem).PrepareAsync(Plan(CaptureConfiguration.Split(CaptureV4), null, TunnelV4, null)));
        Assert.Equal("route.collision", exact.Operation);
        Assert.Empty(exactSystem.MutationCommands());

        FakeMacOsSystem holeSystem = new();
        holeSystem.Routes.Add(new FakeMacOsSystem.FakeRoute(IpPrefix.Parse("198.18.0.0/25"), FakeMacOsSystem.PhysicalGatewayV4, FakeMacOsSystem.PhysicalIface, "UGSc"));
        MacOsTunPlatformBackendException hole = await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(async () => await Backend(holeSystem).PrepareAsync(Plan(CaptureConfiguration.Split(CaptureV4), null, TunnelV4, null)));
        Assert.Equal("route.collision", hole.Operation);

        FakeMacOsSystem tunSystem = new();
        tunSystem.Routes.Add(new FakeMacOsSystem.FakeRoute(IpPrefix.Parse("10.0.0.0/8"), "link#4", FakeMacOsSystem.Iface, "USc"));
        MacOsTunPlatformBackendException tun = await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(async () => await Backend(tunSystem).PrepareAsync(Plan(CaptureConfiguration.Split(CaptureV4), null, TunnelV4, null)));
        Assert.Equal("route.collision", tun.Operation);

        MacOsTunPlatformBackendException missing = await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(async () => await Backend(new FakeMacOsSystem()).PrepareAsync(Plan(CaptureConfiguration.Split(CaptureV4), null, TunnelV4, null, 1380, "utun9")));
        Assert.Equal("interface.missing", missing.Operation);
        MacOsTunPlatformBackendException wrongName = await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(async () => await Backend(new FakeMacOsSystem()).PrepareAsync(Plan(CaptureConfiguration.Split(CaptureV4), null, TunnelV4, null, 1380, "en0")));
        Assert.Equal("interface.name", wrongName.Operation);
        MacOsTunPlatformBackendException lowMtu = await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(async () => await Backend(new FakeMacOsSystem()).PrepareAsync(Plan(CaptureConfiguration.Split(CaptureV4), null, TunnelV4, null, 1279)));
        Assert.Equal("plan.mtu", lowMtu.Operation);
        MacOsTunPlatformBackendException highMtu = await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(async () => await Backend(new FakeMacOsSystem()).PrepareAsync(Plan(CaptureConfiguration.Split(CaptureV4), null, TunnelV4, null, 1501)));
        Assert.Equal("plan.mtu", highMtu.Operation);

        // Two pre-existing default paths are ambiguous for bypasses, but these split captures do not overlap any
        // bypass prefix: leave the ambiguous originals untouched instead of failing or guessing a default path.
        FakeMacOsSystem ambiguousSystem = new();
        ambiguousSystem.Routes.Add(new FakeMacOsSystem.FakeRoute(IpPrefix.IPv4All, "192.0.2.2", "en1", "UGScg"));
        string ambiguousBaseline = ambiguousSystem.RouteSnapshotKey();
        PlatformChangeSet ambiguousSet = await Backend(ambiguousSystem).PrepareAsync(Plan(CaptureConfiguration.Split(CaptureV4, CaptureV6), WithRelay(), TunnelV4, TunnelV6));
        Assert.Empty(ambiguousSystem.MutationCommands());
        Assert.Equal(ambiguousBaseline, ambiguousSystem.RouteSnapshotKey());
        Assert.DoesNotContain(ambiguousSet.Changes, static change => change.Key.Area == MacOsTunPlatformBackend.RouteV4Area && change.Key.Name.StartsWith("bypass|", StringComparison.Ordinal));
        Assert.Contains(ambiguousSet.Changes, static change => change.Key.Name == "capture|198.18.0.0/24|utun4");
        Assert.Contains(ambiguousSet.Changes, static change => change.Key.Name == "capture|2001:db8:77::/48|utun4");
    }

    [Fact]
    public async Task PartialFailure_DuringCaptureWrite_CompensatesEveryOwnedAddressRouteAndMtu()
    {
        FakeMacOsSystem system = new();
        string baseline = system.RouteSnapshotKey();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4, CaptureV6), WithRelay(), TunnelV4, TunnelV6, 1380);
        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(Backend(system), store);
        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        system.Interceptor = (executable, arguments) =>
            executable == FakeMacOsSystem.RoutePath
            && arguments.Contains("add")
            && arguments.Contains(CaptureV4.ToString())
                ? new L3CommandResult(1, string.Empty, "injected capture route failure")
                : null;

        MacOsTunPlatformBackendException failure = await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(async () => await manager.ApplyAsync(prepared));
        Assert.Equal("route.add", failure.Operation);
        Assert.Equal(1500, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
        Assert.Empty(system.Interfaces[FakeMacOsSystem.Iface].Addresses);
        Assert.Equal(baseline, system.RouteSnapshotKey());
        PlatformTransactionJournal journal = (await store.LoadAsync(prepared.TransactionId))!;
        Assert.Equal(PlatformTransactionStatus.RolledBack, journal.Status);
        // The write order was MTU/addresses/bypasses/capture, so at least one route delete must have compensated.
        Assert.Contains(system.Commands, static command => command.Executable == FakeMacOsSystem.RoutePath && command.Arguments.Contains("delete"));
    }

    [Fact]
    public async Task Platform_RollbackFailure_RetainsDurableJournal_ThenRetriesAndRollsBackCleanly()
    {
        FakeMacOsSystem system = new();
        string baseline = system.RouteSnapshotKey();
        string directory = NewStateDirectory();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4, CaptureV6), WithRelay(), TunnelV4, TunnelV6, 1380);
        L3ClientPlatformRequest request = Request(directory);
        MacOsL3ClientTunPlatform platform = MacOsL3ClientTunPlatform.CreateForTesting(request, system, FakeMacOsSystem.RoutePath, FakeMacOsSystem.IfconfigPath, FakeMacOsSystem.NetstatPath);
        await platform.ApplyAsync(LeaseFor(plan), plan);
        Assert.Equal(1380, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
        string[] journalFiles = Directory.GetFiles(Path.Combine(directory, "journals"), "*.json");
        Assert.Single(journalFiles);
        Assert.Contains("\"Status\":\"Applied\"", await File.ReadAllTextAsync(journalFiles[0]));

        system.Interceptor = (executable, arguments) =>
            executable == FakeMacOsSystem.RoutePath && arguments.Contains("delete")
                ? new L3CommandResult(1, string.Empty, "injected rollback delete failure")
                : null;
        L3TunHostException first = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
        Assert.Equal("l3.rollback_failed", first.Code);
        Assert.Contains("\"Status\":\"RollbackFailed\"", await File.ReadAllTextAsync(journalFiles[0]));
        Assert.NotEqual(baseline, system.RouteSnapshotKey());

        system.Interceptor = null;
        await platform.RollbackAsync();
        Assert.Equal(baseline, system.RouteSnapshotKey());
        Assert.Empty(system.Interfaces[FakeMacOsSystem.Iface].Addresses);
        Assert.Equal(1500, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
        await platform.DisposeAsync();

        using FilePlatformJournalStore store = FilePlatformJournalStore.Open(directory);
        PlatformTransactionJournal persisted = Assert.Single(await store.LoadAllAsync());
        Assert.Equal(PlatformTransactionStatus.RolledBack, persisted.Status);
    }

    [Fact]
    public async Task Platform_RejectsLeaseMismatch_BeforeAnyMutation_AndRecoveryCompletesIncompleteApply()
    {
        FakeMacOsSystem system = new();
        string directory = NewStateDirectory();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4), null, TunnelV4, null, 1380);
        L3ClientPlatformRequest request = Request(directory);
        await using (MacOsL3ClientTunPlatform mismatched = MacOsL3ClientTunPlatform.CreateForTesting(request, system, FakeMacOsSystem.RoutePath, FakeMacOsSystem.IfconfigPath, FakeMacOsSystem.NetstatPath))
        {
            L3LeaseSnapshot wrong = Lease(TsubasaSharp.L3.L3AddressFamilies.IPv4, 1400, TunnelV4, IPAddress.IPv6Any);
            L3TunHostException exception = await Assert.ThrowsAsync<L3TunHostException>(async () => await mismatched.ApplyAsync(wrong, plan));
            Assert.Equal("l3.offer_plan_mismatch", exception.Code);
            Assert.Empty(system.Commands);
        }

        // Trigger a partial apply failure and make compensation fail as well. The durable RollbackFailed journal must
        // survive disposal of the failed platform and a fresh platform must recover it before preparing new state.
        string baseline = system.RouteSnapshotKey();
        await using (MacOsL3ClientTunPlatform failing = MacOsL3ClientTunPlatform.CreateForTesting(request, system, FakeMacOsSystem.RoutePath, FakeMacOsSystem.IfconfigPath, FakeMacOsSystem.NetstatPath))
        {
            system.Interceptor = (executable, arguments) =>
            {
                if (executable != FakeMacOsSystem.RoutePath) return null;
                if (arguments.Contains("add") && arguments.Contains(CaptureV4.ToString()))
                    return new L3CommandResult(1, string.Empty, "injected apply failure");
                if (arguments.Contains("delete"))
                    return new L3CommandResult(1, string.Empty, "injected compensation failure");
                return null;
            };
            L3TunHostException failed = await Assert.ThrowsAsync<L3TunHostException>(async () => await failing.ApplyAsync(LeaseFor(plan), plan));
            Assert.Equal("l3.rollback_failed", failed.Code);
        }
        Assert.NotEqual(baseline, system.RouteSnapshotKey());
        string[] journalFiles = Directory.GetFiles(Path.Combine(directory, "journals"), "*.json");
        Assert.Contains(journalFiles, path => File.ReadAllText(path).Contains("\"Status\":\"RollbackFailed\"", StringComparison.Ordinal));

        system.Interceptor = null;
        await using (MacOsL3ClientTunPlatform recovered = MacOsL3ClientTunPlatform.CreateForTesting(request, system, FakeMacOsSystem.RoutePath, FakeMacOsSystem.IfconfigPath, FakeMacOsSystem.NetstatPath))
        {
            await recovered.ApplyAsync(LeaseFor(plan), plan);
            Assert.Equal(1380, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
            Assert.Single(system.Routes, route => route.Prefix == CaptureV4 && route.Interface == FakeMacOsSystem.Iface);
            await recovered.RollbackAsync();
        }
        Assert.Equal(baseline, system.RouteSnapshotKey());
    }

    [Fact]
    public async Task ExistingExactBypass_IsLeftUnowned_AndNetstatShorthandIsParsed()
    {
        FakeMacOsSystem system = new();
        system.Routes.Add(new FakeMacOsSystem.FakeRoute(IpPrefix.Parse("198.51.100.10/32"), FakeMacOsSystem.PhysicalGatewayV4, FakeMacOsSystem.PhysicalIface, "UGHS"));
        system.NetstatOverrideV4 = string.Join("\n",
            "Routing tables",
            string.Empty,
            "Internet:",
            "Destination        Gateway            Flags               Netif Expire",
            "default            192.0.2.1          UGScg                 en0",
            "127                127.0.0.1          UCS                   lo0",
            "169.254            link#3             UCa                   en0",
            "192.0.2            link#3             UCS                   en0",
            "224.0.0/4          link#3             UmCS                  en0",
            "198.51.100.10      192.0.2.1          UGHS                  en0",
            "255.255.255.255/32 link#3             UCS                   en0");
        system.NetstatOverrideV6 = string.Join("\n",
            "Routing tables",
            string.Empty,
            "Internet6:",
            "Destination                             Gateway                         Flags               Netif Expire",
            "default                                 fe80::1%en0                     UGcg                en0",
            "::1                                     ::1                             UHL                 lo0",
            "fe80::%lo0/64                           fe80::1%lo0                     UcI                 lo0",
            "fe80::%en0/64                           link#3                          UCI                 en0",
            "ff00::/8                                ::1                             UGRS                lo0");
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4), WithRelay(), TunnelV4, null, 1380);
        PlatformChangeSet set = await Backend(system).PrepareAsync(plan);
        Assert.DoesNotContain(set.Changes, static change => change.Key.Name.StartsWith("bypass|198.51.100.10/32|", StringComparison.Ordinal));
        Assert.DoesNotContain(set.Changes, static change => change.Key.Name.StartsWith("bypass|169.254.0.0/16|", StringComparison.Ordinal));
        Assert.DoesNotContain(set.Changes, static change => change.Key.Name.StartsWith("bypass|127.0.0.0/8|", StringComparison.Ordinal));
        Assert.Contains(set.Changes, static change => change.Key.Name.StartsWith("bypass|10.0.0.0/8|", StringComparison.Ordinal));
        Assert.Single(system.Routes, route => route.Prefix == IpPrefix.Parse("198.51.100.10/32") && route.Gateway == FakeMacOsSystem.PhysicalGatewayV4);

        system.NetstatOverrideV4 = system.NetstatOverrideV4.Replace("198.51.100.10      192.0.2.1          UGHS                  en0", "198.18.0.0/24      192.0.2.1          UGSc                  en0", StringComparison.Ordinal);
        MacOsTunPlatformBackendException collision = await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(async () => await Backend(system).PrepareAsync(plan));
        Assert.Equal("route.collision", collision.Operation);
    }

    [Fact]
    public async Task Prepare_ExplicitDefaultCapture_IsCarvedAndNeverEmitsDefaultRouteChanges()
    {
        FakeMacOsSystem system = new();
        IpPrefix four = IpPrefix.Parse("0.0.0.0/0");
        IpPrefix six = IpPrefix.Parse("::/0");
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(four, six), protections: null, TunnelV4, TunnelV6, 1380);
        var overlapCapture = Plan(CaptureConfiguration.Split(four), protections: null, TunnelV4, null, 1380);
        PlatformResourceChange[] changes = (await Backend(system).PrepareAsync(overlapCapture)).Changes.ToArray();
        Assert.All(changes.Where(static change => change.Key.Name.StartsWith("capture|", StringComparison.Ordinal)), static change =>
        {
            IpPrefix prefix = IpPrefix.Parse(change.Key.Name.Split('|')[1]);
            Assert.NotEqual(0, prefix.PrefixLength);
        });
        Assert.DoesNotContain(changes, static change => change.Key.Name.StartsWith("capture|0.0.0.0/0|", StringComparison.Ordinal));
        Assert.NotEmpty(plan.CaptureRoutes);
        await Task.CompletedTask;
    }

    [Fact]
    public async Task Prepare_SplitCapture_ToleratesAmbiguousNonTunBypassOriginals_ButStillInstallsRelayBypass()
    {
        // Real GitHub macOS runners (and VPN users) have several pre-existing utun interfaces with default IPv6 routes.
        // A split capture that does not overlap such a bypass prefix can leave the ambiguous original paths untouched.
        FakeMacOsSystem system = new();
        system.Routes.RemoveAll(static route => route.Prefix == IpPrefix.IPv6All);
        system.Routes.Add(new FakeMacOsSystem.FakeRoute(IpPrefix.IPv6All, "fe80::%utun0", "utun0", "UGcIg"));
        system.Routes.Add(new FakeMacOsSystem.FakeRoute(IpPrefix.IPv6All, "fe80::%utun1", "utun1", "UGcIg"));
        string baseline = system.RouteSnapshotKey();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4, CaptureV6), WithRelay(), TunnelV4, TunnelV6, 1380);

        PlatformChangeSet set = await Backend(system).PrepareAsync(plan);
        Assert.Empty(system.MutationCommands());
        PlatformResourceChange[] changes = set.Changes.ToArray();
        Assert.DoesNotContain(changes, static change => change.Key.Name.StartsWith("bypass|::/127|", StringComparison.Ordinal));
        Assert.DoesNotContain(changes, static change => change.Key.Name.StartsWith("bypass|fc00::/7|", StringComparison.Ordinal));
        Assert.Contains(changes, static change => change.Key.Name == "capture|198.18.0.0/24|utun4");
        Assert.Contains(changes, static change => change.Key.Name == "capture|2001:db8:77::/48|utun4");
        PlatformResourceChange relay = Assert.Single(changes, static change => change.Key.Area == MacOsTunPlatformBackend.RouteV4Area && change.Key.Name.StartsWith("bypass|198.51.100.10/32|", StringComparison.Ordinal));
        Assert.Equal("bypass|198.51.100.10/32|en0|gw=192.0.2.1", relay.Key.Name);

        InMemoryPlatformJournalStore store = new();
        PlatformTunTransactionManager manager = new(Backend(system), store);
        PlatformTunTransaction prepared = await manager.PrepareAsync(plan);
        PlatformTransactionJournal applied = await manager.ApplyAsync(prepared);
        Assert.Equal(2, system.Routes.Count(static route => route.Prefix == IpPrefix.IPv6All));
        Assert.Contains(system.Routes, static route => route.Prefix == IpPrefix.IPv6All && route.Interface == "utun0");
        Assert.Contains(system.Routes, static route => route.Prefix == IpPrefix.IPv6All && route.Interface == "utun1");
        Assert.DoesNotContain(system.Commands, static command => command.Executable == FakeMacOsSystem.RoutePath && command.Arguments.Contains("::/0"));
        await manager.RollbackAsync(applied);
        Assert.Equal(baseline, system.RouteSnapshotKey());
    }

    [Fact]
    public void ParseNetstat_TreatsUtunInterfaceNameAsDirectGateway_ForRealKernelReadback()
    {
        const string V4 = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n" +
            "198.18.0.0/24      utun4              USc                 utun4\n";
        const string V6 = "Routing tables\n\nInternet6:\nDestination                             Gateway                                 Flags               Netif Expire\n" +
            "2001:db8:77::/48                        utun4                                   USc                 utun4\n";
        MacOsTunPlatformBackend.RouteEntry route4 = Assert.Single(MacOsTunPlatformBackend.ParseNetstat(V4, AddressFamily.InterNetwork));
        Assert.True(route4.IsDirectGateway);
        Assert.Equal("utun4", route4.Gateway);
        Assert.Equal("utun4", route4.Interface);
        Assert.Null(route4.GatewayAddress);
        Assert.Equal(CaptureV4, route4.Prefix);
        MacOsTunPlatformBackend.RouteEntry route6 = Assert.Single(MacOsTunPlatformBackend.ParseNetstat(V6, AddressFamily.InterNetworkV6));
        Assert.True(route6.IsDirectGateway);
        Assert.Equal("utun4", route6.Gateway);
        Assert.Equal("utun4", route6.Interface);
        Assert.Null(route6.GatewayAddress);
        Assert.Equal(CaptureV6, route6.Prefix);
    }

    [Fact]
    public async Task Platform_ApplyCompensationFailure_RetainsJournal_ThenSamePlatformRollbackRetriesAndRestores()
    {
        FakeMacOsSystem system = new();
        string baseline = system.RouteSnapshotKey();
        string directory = NewStateDirectory();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4, CaptureV6), WithRelay(), TunnelV4, TunnelV6, 1380);
        await using MacOsL3ClientTunPlatform platform = MacOsL3ClientTunPlatform.CreateForTesting(
            Request(directory), system, FakeMacOsSystem.RoutePath, FakeMacOsSystem.IfconfigPath, FakeMacOsSystem.NetstatPath);
        system.Interceptor = (executable, arguments) =>
        {
            if (executable != FakeMacOsSystem.RoutePath) return null;
            if (arguments.Contains("add") && arguments.Contains(CaptureV4.ToString()))
                return new L3CommandResult(1, string.Empty, "injected apply failure");
            if (arguments.Contains("delete"))
                return new L3CommandResult(1, string.Empty, "injected compensation failure");
            return null;
        };

        L3TunHostException failed = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.ApplyAsync(LeaseFor(plan), plan));
        Assert.Equal("l3.rollback_failed", failed.Code);
        Assert.NotEqual(baseline, system.RouteSnapshotKey());
        string journalFile = Assert.Single(Directory.GetFiles(Path.Combine(directory, "journals"), "*.json"));
        Assert.Contains("\"Status\":\"RollbackFailed\"", await File.ReadAllTextAsync(journalFile));

        // The same platform instance must retry the persisted compensation instead of treating the missing
        // in-memory Applied journal as a no-op after ApplyAsync failed.
        system.Interceptor = null;
        await platform.RollbackAsync();
        Assert.Equal(baseline, system.RouteSnapshotKey());
        Assert.Empty(system.Interfaces[FakeMacOsSystem.Iface].Addresses);
        Assert.Equal(1500, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
        Assert.Contains("\"Status\":\"RolledBack\"", await File.ReadAllTextAsync(journalFile));
    }

    [Fact]
    public async Task Platform_BypassRouteChangedToOtherInterface_IsNotDeletedUntilOwnershipRestored()
    {
        FakeMacOsSystem system = new();
        string baseline = system.RouteSnapshotKey();
        string directory = NewStateDirectory();
        IpPrefix relay = IpPrefix.Parse("198.51.100.10/32");
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4), WithRelay(), TunnelV4, null, 1380);
        await using MacOsL3ClientTunPlatform platform = MacOsL3ClientTunPlatform.CreateForTesting(
            Request(directory), system, FakeMacOsSystem.RoutePath, FakeMacOsSystem.IfconfigPath, FakeMacOsSystem.NetstatPath);
        await platform.ApplyAsync(LeaseFor(plan), plan);
        FakeMacOsSystem.FakeRoute owned = system.Routes.Single(route => route.Prefix == relay);
        Assert.Equal(FakeMacOsSystem.PhysicalIface, owned.Interface);
        int relayIndex = system.Routes.IndexOf(owned);
        system.Routes[relayIndex] = owned with { Interface = "en1" };
        int commandsBeforeRollback = system.Commands.Count;

        L3TunHostException failed = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
        Assert.Equal("l3.rollback_failed", failed.Code);
        Assert.Contains(system.Routes, route => route.Prefix == relay && route.Interface == "en1" && route.Gateway == FakeMacOsSystem.PhysicalGatewayV4);
        Assert.DoesNotContain(system.Commands.Skip(commandsBeforeRollback), command =>
            command.Executable == FakeMacOsSystem.RoutePath && command.Arguments.Contains("delete") && command.Arguments.Contains(relay.ToString()));

        // A concurrent interface change is foreign state. Once the original owned path is back, retry may remove it.
        system.Routes[relayIndex] = owned;
        await platform.RollbackAsync();
        Assert.Equal(baseline, system.RouteSnapshotKey());
        Assert.DoesNotContain(system.Routes, route => route.Prefix == relay);
    }

    [Fact]
    public async Task Backend_WriteRoute_RejectsSameGatewayOnDifferentInterface_WithoutMutatingForeignRoute()
    {
        FakeMacOsSystem system = new();
        IpPrefix relay = IpPrefix.Parse("198.51.100.10/32");
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4), WithRelay(), TunnelV4, null, 1380);
        MacOsTunPlatformBackend backend = Backend(system);
        PlatformResourceChange relayChange = Assert.Single(
            (await backend.PrepareAsync(plan)).Changes,
            change => change.Key.Name.StartsWith("bypass|198.51.100.10/32|", StringComparison.Ordinal));
        system.Routes.Add(new FakeMacOsSystem.FakeRoute(relay, FakeMacOsSystem.PhysicalGatewayV4, "en1", "UGSc"));
        int commandsBeforeWrite = system.Commands.Count;

        MacOsTunPlatformBackendException collision = await Assert.ThrowsAsync<MacOsTunPlatformBackendException>(
            async () => await backend.WriteAsync(relayChange.Key, relayChange.Value));
        Assert.Equal("write.route-collision", collision.Operation);
        Assert.Contains(system.Routes, route => route.Prefix == relay && route.Interface == "en1" && route.Gateway == FakeMacOsSystem.PhysicalGatewayV4);
        Assert.DoesNotContain(system.Routes, route => route.Prefix == relay && route.Interface == FakeMacOsSystem.PhysicalIface);
        Assert.DoesNotContain(system.Commands.Skip(commandsBeforeWrite), command =>
            command.Executable == FakeMacOsSystem.RoutePath && command.Arguments.Contains(relay.ToString()));
    }

    [Fact]
    public async Task Prepare_SameGatewayDefaultsOnDifferentInterfaces_AreNotCollapsedIntoOneOriginalPath()
    {
        FakeMacOsSystem system = new();
        system.Routes.Add(new FakeMacOsSystem.FakeRoute(IpPrefix.IPv4All, FakeMacOsSystem.PhysicalGatewayV4, "en1", "UGScg"));
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4), WithRelay(), TunnelV4, null, 1380);
        PlatformChangeSet set = await Backend(system).PrepareAsync(plan);
        Assert.DoesNotContain(set.Changes, static change => change.Key.Name.StartsWith("bypass|198.51.100.10/32|", StringComparison.Ordinal));
        Assert.Contains(set.Changes, static change => change.Key.Name == "capture|198.18.0.0/24|utun4");
    }

    [Fact]
    public async Task Platform_AddressPrefixLengthChanged_IsNotDeletedAndCanRetryAfterOwnershipRestored()
    {
        FakeMacOsSystem system = new();
        string baseline = system.RouteSnapshotKey();
        string directory = NewStateDirectory();
        PlatformTunPlan plan = Plan(CaptureConfiguration.Split(CaptureV4), null, TunnelV4, null, 1380);
        await using MacOsL3ClientTunPlatform platform = MacOsL3ClientTunPlatform.CreateForTesting(
            Request(directory), system, FakeMacOsSystem.RoutePath, FakeMacOsSystem.IfconfigPath, FakeMacOsSystem.NetstatPath);
        await platform.ApplyAsync(LeaseFor(plan), plan);
        FakeMacOsSystem.FakeAddress owned = system.Interfaces[FakeMacOsSystem.Iface].Addresses.Single(address => address.Address.Equals(TunnelV4));
        int addressIndex = system.Interfaces[FakeMacOsSystem.Iface].Addresses.IndexOf(owned);
        system.Interfaces[FakeMacOsSystem.Iface].Addresses[addressIndex] = owned with { PrefixLength = 24 };
        int commandsBeforeRollback = system.Commands.Count;

        L3TunHostException failed = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.RollbackAsync());
        Assert.Equal("l3.rollback_failed", failed.Code);
        Assert.Contains(system.Interfaces[FakeMacOsSystem.Iface].Addresses, address => address.Address.Equals(TunnelV4) && address.PrefixLength == 24);
        Assert.DoesNotContain(system.Commands.Skip(commandsBeforeRollback), command =>
            command.Executable == FakeMacOsSystem.IfconfigPath && command.Arguments.Contains("delete") && command.Arguments.Contains(TunnelV4.ToString()));

        system.Interfaces[FakeMacOsSystem.Iface].Addresses[addressIndex] = owned;
        await platform.RollbackAsync();
        Assert.Equal(baseline, system.RouteSnapshotKey());
        Assert.Empty(system.Interfaces[FakeMacOsSystem.Iface].Addresses);
        Assert.Equal(1500, system.Interfaces[FakeMacOsSystem.Iface].Mtu);
    }

    [Fact]
    public void ParseNetstat_FailsClosedOnMalformedOrEmptyOutput_AndAcceptsExpireColumn()
    {
        AddressFamily v4 = AddressFamily.InterNetwork;
        string[] malformed =
        [
            string.Empty,
            "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n",
            "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\ngarbled\n",
            "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n198.18.0.0/24 192.0.2.1 ??? en0\n",
            "Routing tables\n\nInternet:\nDestination Gateway Flags\n198.18.0.0/24 192.0.2.1 UGSc en0\n",
        ];
        foreach (string output in malformed)
        {
            MacOsTunPlatformBackendException exception = Assert.Throws<MacOsTunPlatformBackendException>(
                () => MacOsTunPlatformBackend.ParseNetstat(output, v4));
            Assert.Equal("route.snapshot-parse", exception.Operation);
        }

        const string valid = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n" +
            "default            192.0.2.1          UGScg                 en0\n" +
            "169.254            link#3             UCa                   en0      !\n" +
            "198.18.0.0/24      utun4              USc                 utun4\n";
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> parsed = MacOsTunPlatformBackend.ParseNetstat(valid, v4);
        Assert.Equal(3, parsed.Count);
        Assert.Contains(parsed, static route => route.Interface == "en0" && route.Prefix == IpPrefix.Parse("169.254.0.0/16"));
    }
}
