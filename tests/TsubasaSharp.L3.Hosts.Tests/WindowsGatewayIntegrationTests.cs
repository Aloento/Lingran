// privacy-scan: allow-file ip.cgnat reason="Synthetic Windows L3 tunnel test-fixture IP literals; not deployed hosts"
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using TsubasaSharp.L3.Hosts;
using Xunit;
using Xunit.Abstractions;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// Real Windows kernel gates. These tests do nothing unless TSUBASHARP_L3_WINDOWS_GATEWAY_TEST=1 and the process is an
/// elevated Windows administrator (GitHub Actions windows-latest). They create a real Wintun adapter, WFP
/// provider/sublayer/filters, WinNAT instance, forwarding switches and pool route, verify everything by kernel
/// readback, then roll back and verify every owned object is gone. Any failure records the exact OS error.
/// </summary>
public sealed class WindowsGatewayIntegrationTests
{
    private const string GateVariable = "TSUBASHARP_L3_WINDOWS_GATEWAY_TEST";
    private readonly ITestOutputHelper _output;

    public WindowsGatewayIntegrationTests(ITestOutputHelper output) => _output = output;

    private static bool GateEnabled => OperatingSystem.IsWindows() && string.Equals(Environment.GetEnvironmentVariable(GateVariable), "1", StringComparison.Ordinal);
    private static readonly object EvidenceGate = new();

    private void Emit(string line)
    {
        _output.WriteLine(line);
        string? path = ResolveEvidencePath();
        if (!string.IsNullOrEmpty(path))
        {
            lock (EvidenceGate) File.AppendAllText(path, line + Environment.NewLine);
        }
    }

    // dotnet test runs with the working directory set to the bin folder; relative evidence paths are
    // resolved against the repository root (the directory holding global.json) and their directory is created.
    private static string? ResolveEvidencePath()
    {
        string? configured = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDOWS_GATEWAY_EVIDENCE");
        if (string.IsNullOrEmpty(configured)) return null;
        string full = configured;
        if (!Path.IsPathFullyQualified(full))
        {
            DirectoryInfo? directory = new(AppContext.BaseDirectory);
            while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "global.json"))) directory = directory.Parent;
            full = Path.GetFullPath(Path.Combine(directory?.FullName ?? Environment.CurrentDirectory, configured));
        }
        string? parent = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        return full;
    }

    private static string NewSuffix() => Guid.NewGuid().ToString("N")[..8];

    private static string ResolveWintunDll()
    {
        string? configured = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDOWS_WINTUN_DLL");
        if (!string.IsNullOrEmpty(configured)) return configured;
        string arch = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "win-arm64" : "win-x64";
        foreach (string start in new[] { Environment.CurrentDirectory, AppContext.BaseDirectory })
        {
            DirectoryInfo? directory = new(start);
            while (directory is not null)
            {
                string candidate = Path.Combine(directory.FullName, "native", arch, "wintun", "wintun.dll");
                if (File.Exists(candidate)) return candidate;
                directory = directory.Parent;
            }
        }
        throw new FileNotFoundException("wintun.dll was not found under native/" + arch + "/wintun; set TSUBASHARP_L3_WINDOWS_WINTUN_DLL.");
    }

    private static bool IsUsable(IPAddress address, bool ipv6)
    {
        if (!ipv6)
        {
            byte[] b = address.GetAddressBytes();
            return address.AddressFamily == AddressFamily.InterNetwork && !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.Broadcast) && !IPAddress.IsLoopback(address) && b[0] < 224 && !(b[0] == 169 && b[1] == 254);
        }
        return address.AddressFamily == AddressFamily.InterNetworkV6 && !address.Equals(IPAddress.IPv6Any) && !IPAddress.IsLoopback(address) && !address.IsIPv6LinkLocal && !address.IsIPv6Multicast;
    }

    private static async Task<L3WindowsAdapterInfo?> TryFindEgressAsync(L3WindowsPowerShellSystem host, bool requireV6)
    {
        IReadOnlyList<L3WindowsAdapterInfo> adapters = await host.GetAdaptersAsync();
        IReadOnlyList<L3WindowsIpInterfaceInfo> interfaces = await host.GetIpInterfacesAsync();
        IReadOnlyList<L3WindowsAddressInfo> addresses = await host.GetAddressesAsync();
        IReadOnlyList<L3WindowsRouteInfo> routes4 = await host.GetRoutesAsync(false);
        IReadOnlyList<L3WindowsRouteInfo> routes6 = requireV6 ? await host.GetRoutesAsync(true) : [];
        foreach (L3WindowsAdapterInfo adapter in adapters.Where(a => a.IsUp && a.InterfaceIndex != 1).OrderBy(a => a.InterfaceIndex))
        {
            L3WindowsIpInterfaceInfo? row4 = interfaces.FirstOrDefault(i => i.InterfaceIndex == adapter.InterfaceIndex && !i.Ipv6);
            if (row4 is null || !string.Equals(row4.ConnectionState, "Connected", StringComparison.OrdinalIgnoreCase)) continue;
            bool ok4 = routes4.Any(r => r.DestinationPrefix == "0.0.0.0/0" && r.InterfaceIndex == adapter.InterfaceIndex)
                && addresses.Any(a => a.InterfaceIndex == adapter.InterfaceIndex && IsUsable(a.Address, false));
            if (!ok4) continue;
            if (!requireV6) return adapter;
            L3WindowsIpInterfaceInfo? row6 = interfaces.FirstOrDefault(i => i.InterfaceIndex == adapter.InterfaceIndex && i.Ipv6);
            bool ok6 = row6 is not null && string.Equals(row6.ConnectionState, "Connected", StringComparison.OrdinalIgnoreCase)
                && routes6.Any(r => r.DestinationPrefix == "::/0" && r.InterfaceIndex == adapter.InterfaceIndex)
                && addresses.Any(a => a.InterfaceIndex == adapter.InterfaceIndex && IsUsable(a.Address, true));
            if (ok6) return adapter;
        }
        return null;
    }

    private static async Task<L3WindowsAdapterInfo> FindEgressAsync(L3WindowsPowerShellSystem host, bool requireV6)
    {
        L3WindowsAdapterInfo? found = await TryFindEgressAsync(host, requireV6);
        if (found is not null) return found;
        IReadOnlyList<L3WindowsAdapterInfo> adapters = await host.GetAdaptersAsync();
        throw new L3GatewayException("No usable egress adapter found. Adapters: " + string.Join("; ", adapters.Select(a => $"{a.Name}#{a.InterfaceIndex} status={a.Status} desc={a.InterfaceDescription}")));
    }

    private static L3WindowsGatewayOptions CreateOptions(string stateDirectory, string egressInterface, string suffix, L3LeaseOptions leaseOptions, L3PolicyTable? policy = null)
    {
        return new L3WindowsGatewayOptions
        {
            StateDirectory = stateDirectory,
            EgressInterface = egressInterface,
            TunName = "tsl3w" + suffix,
            WintunDllPath = ResolveWintunDll(),
            LeaseOptions = leaseOptions,
            Policy = policy ?? L3PolicyTable.Create([]),
            NatName = "Tsl3w-" + suffix,
            WfpProviderKey = Guid.NewGuid(),
            WfpSublayerKey = Guid.NewGuid(),
        };
    }

    private static void TryDeleteDirectory(string directory)
    {
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    [Fact]
    public async Task RealBackend_IPv4Only_InstallsReadsBackAndRollsBack()
    {
        if (!GateEnabled) return;
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("TSUBASHARP_L3_WINDOWS_GATEWAY_TEST=1 requires an elevated Administrator process.");
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        L3WindowsAdapterInfo egress = await FindEgressAsync(host, requireV6: false);
        string suffix = NewSuffix();
        string stateDir = Path.Combine(Path.GetTempPath(), "tsl3-win-it-" + suffix);
        L3WindowsGatewayOptions options = CreateOptions(stateDir, egress.Name, suffix, L3LeaseOptions.CreateDefault(L3AddressFamilies.IPv4));
        Emit($"WINDOWS_GATEWAY_INTEGRATION_ACTIVE egress='{egress.Name}' index={egress.InterfaceIndex} tun='{options.TunName}' nat='{options.NatName}'");
        Emit("environment OS=" + RuntimeInformation.OSDescription + " elevated=" + Environment.IsPrivilegedProcess);
        var backend = new L3WindowsGatewayBackend(options);
        try
        {
            IReadOnlyList<L3WindowsIpInterfaceInfo> baselineInterfaces = await host.GetIpInterfacesAsync();
            bool baselineForwarding = baselineInterfaces.Single(i => i.InterfaceIndex == egress.InterfaceIndex && !i.Ipv6).ForwardingEnabled;
            IReadOnlyList<L3WindowsRouteInfo> baselineRouteList = await host.GetRoutesAsync(false);
            List<L3WindowsRouteInfo> baselineDefaults = baselineRouteList.Where(r => r.DestinationPrefix == "0.0.0.0/0").Select(r => r with { }).OrderBy(r => r.InterfaceIndex).ToList();
            Assert.NotEmpty(baselineDefaults);

            try { await backend.StartAsync(); }
            catch (Exception ex)
            {
                Emit("REAL_IPV4_START_FAILED: " + ex);
                throw;
            }
            Emit("REAL_IPV4_START_OK state=" + backend.State);
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            Assert.Null(backend.LastError);

            IReadOnlyList<L3WindowsAdapterInfo> adapters = await host.GetAdaptersAsync();
            L3WindowsAdapterInfo tun = adapters.Single(a => string.Equals(a.Name, options.TunName, StringComparison.OrdinalIgnoreCase));
            // Win10.0.26100 reports '<TunTunnelType> Tunnel' as the description for a Wintun-created adapter.
            Assert.True(tun.InterfaceDescription.Contains("Wintun", StringComparison.OrdinalIgnoreCase)
                || string.Equals(tun.InterfaceDescription, options.TunTunnelType + " Tunnel", StringComparison.OrdinalIgnoreCase),
                $"Unexpected TUN adapter description '{tun.InterfaceDescription}'.");
            IReadOnlyList<L3WindowsIpInterfaceInfo> interfaces = await host.GetIpInterfacesAsync();
            L3WindowsIpInterfaceInfo tunRow = interfaces.Single(i => i.InterfaceIndex == tun.InterfaceIndex && !i.Ipv6);
            Assert.True(tunRow.ForwardingEnabled);
            Assert.True(tunRow.AutoconfigDisabled);
            Assert.Equal(1500u, tunRow.NlMtu);
            Assert.True(interfaces.Single(i => i.InterfaceIndex == egress.InterfaceIndex && !i.Ipv6).ForwardingEnabled);
            IReadOnlyList<L3WindowsAddressInfo> addresses = await host.GetAddressesAsync();
            Assert.Contains(addresses, a => a.InterfaceIndex == tun.InterfaceIndex && a.Address.Equals(IPAddress.Parse("100.64.10.1")) && a.PrefixLength == 32);
            IReadOnlyList<L3WindowsRouteInfo> routes = await host.GetRoutesAsync(false);
            L3WindowsRouteInfo poolRoute = Assert.Single(routes, r => r.DestinationPrefix == "100.64.10.0/24");
            Assert.Equal(tun.InterfaceIndex, poolRoute.InterfaceIndex);
            Assert.Equal(IPAddress.Any, poolRoute.NextHop);
            List<L3WindowsRouteInfo> defaultsAfter = routes.Where(r => r.DestinationPrefix == "0.0.0.0/0").Select(r => r with { }).OrderBy(r => r.InterfaceIndex).ToList();
            Assert.Equal(baselineDefaults, defaultsAfter);
            IReadOnlyList<L3WindowsNatInfo> nats = await host.GetNatsAsync();
            Assert.Contains(nats, n => string.Equals(n.Name, options.NatNameFor(false), StringComparison.OrdinalIgnoreCase) && n.InternalIPInterfaceAddressPrefix == "100.64.10.0/24");
            IReadOnlyList<L3WindowsNatSessionInfo> sessions = await host.GetNatSessionsAsync();
            Emit("WINNAT_SESSIONS_AFTER_START=" + sessions.Count);
            Assert.DoesNotContain(sessions, s => s.InternalSourceIPAddress is not null && options.LeaseOptions.Ipv4Pool!.Contains(s.InternalSourceIPAddress));
            Emit("REAL_HOST_READBACK_VERIFIED adapter forwarding mtu address route nat");

            L3WindowsGatewayJournal journal = L3WindowsGatewayJournal.Deserialize(await File.ReadAllTextAsync(Path.Combine(stateDir, options.JournalFileName)));
            Assert.Equal(tun.InterfaceIndex, journal.TunInterfaceIndex);
            Assert.NotEmpty(journal.Filters);
            using (L3WindowsWfpNative wfp = L3WindowsWfpNative.Open())
            {
                Assert.True(wfp.ProviderExists(options.WfpProviderKey));
                Assert.True(wfp.SublayerExists(options.WfpSublayerKey));
                foreach (L3WindowsJournalFilterEntry entry in journal.Filters)
                {
                    L3WindowsWfpFilterInfo? info = wfp.GetFilter(entry.FilterId);
                    Assert.NotNull(info);
                    Assert.Equal(entry.Key, info!.FilterKey);
                    Assert.Equal(options.WfpSublayerKey, info.SubLayerKey);
                    Assert.Equal(options.WfpProviderKey, info.ProviderKey);
                    Assert.Equal(L3WindowsWfpNative.ActionBlockValue, info.ActionType);
                    Assert.Equal(entry.Tag, info.DisplayName);
                    Assert.True(info.ConditionCount > 0);
                }
            }
            Emit($"WFP_READBACK_VERIFIED filters={journal.Filters.Count}");
            bool cleared = await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease());
            Emit("CLEAR_LEASE_NO_SESSION_RESULT=" + cleared);
            Assert.True(cleared);

            Assert.True(await backend.RollbackAsync());
            Emit("REAL_IPV4_ROLLBACK_OK");
            Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
            Assert.False(File.Exists(Path.Combine(stateDir, options.JournalFileName)));
            Assert.DoesNotContain(await host.GetAdaptersAsync(), a => string.Equals(a.Name, options.TunName, StringComparison.OrdinalIgnoreCase));
            bool restored = (await host.GetIpInterfacesAsync()).Single(i => i.InterfaceIndex == egress.InterfaceIndex && !i.Ipv6).ForwardingEnabled;
            Assert.Equal(baselineForwarding, restored);
            Assert.DoesNotContain(await host.GetRoutesAsync(false), r => r.DestinationPrefix == "100.64.10.0/24");
            List<L3WindowsRouteInfo> defaultsFinal = (await host.GetRoutesAsync(false)).Where(r => r.DestinationPrefix == "0.0.0.0/0").Select(r => r with { }).OrderBy(r => r.InterfaceIndex).ToList();
            Assert.Equal(baselineDefaults, defaultsFinal);
            Assert.DoesNotContain(await host.GetNatsAsync(), n => string.Equals(n.Name, options.NatNameFor(false), StringComparison.OrdinalIgnoreCase));
            using (L3WindowsWfpNative wfp = L3WindowsWfpNative.Open())
            {
                Assert.False(wfp.ProviderExists(options.WfpProviderKey));
                Assert.False(wfp.SublayerExists(options.WfpSublayerKey));
                foreach (L3WindowsJournalFilterEntry entry in journal.Filters) Assert.Null(wfp.GetFilter(entry.FilterId));
            }
            Emit("REAL_IPV4_LIFECYCLE_VERIFIED");
        }
        finally
        {
            await backend.DisposeAsync();
            TryDeleteDirectory(stateDir);
        }
    }

    [Fact]
    public async Task RealHost_WinNatIPv6Probe_RecordsExactFacilityResult()
    {
        if (!GateEnabled) return;
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        string suffix = NewSuffix();
        string name = "Tsl3wProbe-" + suffix;
        Emit("WINNAT_SESSIONS_BEFORE=" + (await host.GetNatSessionsAsync()).Count);
        try
        {
            try
            {
                await host.AddNatAsync(name, "fd00:10::/64");
                IReadOnlyList<L3WindowsNatInfo> nats = await host.GetNatsAsync();
                L3WindowsNatInfo? created = nats.SingleOrDefault(n => string.Equals(n.Name, name, StringComparison.OrdinalIgnoreCase));
                if (created is null)
                {
                    Emit("WINNAT_NAT66_PROBE: CREATED_BUT_NOT_LISTED");
                    Assert.Fail("New-NetNat returned success for an IPv6 prefix but Get-NetNat did not list the instance.");
                }
                Emit($"WINNAT_NAT66_PROBE: ACCEPTED name={created.Name} prefix={created.InternalIPInterfaceAddressPrefix}");
                Assert.Equal("fd00:10::/64", created.InternalIPInterfaceAddressPrefix);
            }
            catch (L3GatewayException ex)
            {
                Emit("WINNAT_NAT66_PROBE: REJECTED " + ex.Message);
            }
        }
        finally
        {
            try { await host.RemoveNatAsync(name); } catch (L3GatewayException) { }
            Assert.DoesNotContain(await host.GetNatsAsync(), n => string.Equals(n.Name, name, StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public async Task RealBackend_DualStack_StartOrFailClosedWithCleanRollback()
    {
        if (!GateEnabled) return;
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        L3WindowsAdapterInfo? egress = await TryFindEgressAsync(host, requireV6: true);
        if (egress is null)
        {
            Emit("DUAL_STACK_E2E: SKIPPED_NO_USABLE_IPV6_EGRESS default_route_and_global_address_required");
            return;
        }
        string suffix = NewSuffix();
        string stateDir = Path.Combine(Path.GetTempPath(), "tsl3-win-it6-" + suffix);
        L3WindowsGatewayOptions options = CreateOptions(stateDir, egress.Name, suffix, L3LeaseOptions.CreateDefault(L3AddressFamilies.All));
        var backend = new L3WindowsGatewayBackend(options);
        try
        {
            bool started = false;
            try
            {
                await backend.StartAsync();
                started = true;
            }
            catch (L3GatewayException ex)
            {
                Emit("DUAL_STACK_E2E_START_FAILED: " + ex.Message);
                Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
                Assert.False(File.Exists(Path.Combine(stateDir, options.JournalFileName)));
                Assert.DoesNotContain(await host.GetAdaptersAsync(), a => string.Equals(a.Name, options.TunName, StringComparison.OrdinalIgnoreCase));
                Assert.DoesNotContain(await host.GetNatsAsync(), n => string.Equals(n.Name, options.NatNameFor(true), StringComparison.OrdinalIgnoreCase) || string.Equals(n.Name, options.NatNameFor(false), StringComparison.OrdinalIgnoreCase));
                using L3WindowsWfpNative wfp = L3WindowsWfpNative.Open();
                Assert.False(wfp.ProviderExists(options.WfpProviderKey));
                Assert.False(wfp.SublayerExists(options.WfpSublayerKey));
                Emit("DUAL_STACK_E2E_FAILED_CLOSED_AND_ROLLED_BACK");
                return;
            }
            Assert.True(started);
            Emit("DUAL_STACK_E2E_STARTED state=" + backend.State);
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            IReadOnlyList<L3WindowsNatInfo> nats = await host.GetNatsAsync();
            Assert.Contains(nats, n => n.Name == options.NatNameFor(true) && n.InternalIPInterfaceAddressPrefix == "fd00:10::/64");
            Assert.Contains(await host.GetRoutesAsync(true), r => r.DestinationPrefix == "fd00:10::/64" && r.NextHop.Equals(IPAddress.IPv6Any));
            Assert.True(await backend.RollbackAsync());
            Assert.False(File.Exists(Path.Combine(stateDir, options.JournalFileName)));
            Assert.DoesNotContain(await host.GetNatsAsync(), n => string.Equals(n.Name, options.NatNameFor(true), StringComparison.OrdinalIgnoreCase) || string.Equals(n.Name, options.NatNameFor(false), StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(await host.GetAdaptersAsync(), a => string.Equals(a.Name, options.TunName, StringComparison.OrdinalIgnoreCase));
            Emit("DUAL_STACK_E2E_ROLLBACK_OK");
        }
        finally
        {
            await backend.DisposeAsync();
            TryDeleteDirectory(stateDir);
        }
    }

    [Fact]
    public async Task RealBackend_NonEmptyPolicy_FailsClosedWithoutHostMutation()
    {
        if (!GateEnabled) return;
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        L3WindowsAdapterInfo egress = await FindEgressAsync(host, requireV6: false);
        IReadOnlyList<L3WindowsAdapterInfo> beforeAdapters = await host.GetAdaptersAsync();
        IReadOnlyList<L3WindowsIpInterfaceInfo> beforeInterfaces = await host.GetIpInterfacesAsync();
        IReadOnlyList<L3WindowsRouteInfo> beforeRoutes = await host.GetRoutesAsync(false);
        IReadOnlyList<L3WindowsNatInfo> beforeNats = await host.GetNatsAsync();
        string suffix = NewSuffix();
        string stateDir = Path.Combine(Path.GetTempPath(), "tsl3-win-itp-" + suffix);
        var rule = new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("1.1.1.1"), 32), L3TransportProtocols.Tcp, new L3PortRange(443, 443));
        L3WindowsGatewayOptions options = CreateOptions(stateDir, egress.Name, suffix, L3LeaseOptions.CreateDefault(L3AddressFamilies.IPv4), L3PolicyTable.Create([rule]));
        var backend = new L3WindowsGatewayBackend(options);
        try
        {
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(async () => await backend.StartAsync());
            Assert.Contains("fail-closed", ex.Message, StringComparison.Ordinal);
            Emit("POLICY_FAIL_CLOSED_VERIFIED: " + ex.Message);
            Assert.False(File.Exists(Path.Combine(stateDir, options.JournalFileName)));
            Assert.Equal(beforeAdapters, await host.GetAdaptersAsync());
            Assert.Equal(beforeInterfaces, await host.GetIpInterfacesAsync());
            Assert.Equal(beforeRoutes, await host.GetRoutesAsync(false));
            Assert.Equal(beforeNats, await host.GetNatsAsync());
            using L3WindowsWfpNative wfp = L3WindowsWfpNative.Open();
            Assert.False(wfp.ProviderExists(options.WfpProviderKey));
            Assert.False(wfp.SublayerExists(options.WfpSublayerKey));
        }
        finally
        {
            await backend.DisposeAsync();
            TryDeleteDirectory(stateDir);
        }
    }
}
