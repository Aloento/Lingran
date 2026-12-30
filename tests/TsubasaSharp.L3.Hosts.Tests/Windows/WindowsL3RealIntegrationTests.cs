using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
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
/// Opt-in real Windows/Wintun gate. Runs only when TS_L3_CLIENT_WINDOWS_INTEGRATION=1 on an elevated Windows
/// process with the repository's official wintun.dll. It creates an isolated uniquely named Wintun adapter, applies
/// ONLY a test lease with documentation-range split capture prefixes (never a default route), verifies the real OS
/// state through fresh NetTCPIP snapshots, rolls back, and verifies the adapter and routing table are restored.
/// Full-tunnel capture is verified only at the command-plan/fake level; it is deliberately not installed on a runner.
/// </summary>
public sealed class WindowsL3RealIntegrationTests
{
    private const string GateVariable = "TS_L3_CLIENT_WINDOWS_INTEGRATION";
    private const string DllVariable = "TS_TUN_WINTUN_DLL";
    private static readonly IPAddress LeaseV4 = IPAddress.Parse("203.0.113.2");
    private static readonly IPAddress LeaseV6 = IPAddress.Parse("fd00:1337::2");
    private static readonly IPAddress RelayV4 = IPAddress.Parse("203.0.113.10");
    private static readonly IPAddress RelayV6 = IPAddress.Parse("2001:db8:ffff::10");
    private static readonly IpPrefix CaptureV4 = IpPrefix.Parse("198.51.100.0/24");
    private static readonly IpPrefix CaptureV6 = IpPrefix.Parse("2001:db8:1337::/64");

    [Fact]
    public async Task RealWintunAdapter_ApplyLimitedDualFamilyLease_VerifyAndRollback()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable(GateVariable), "1", StringComparison.Ordinal)) return;
        Assert.True(OperatingSystem.IsWindows(), "The real Wintun gate only runs on Windows.");
        Assert.True(IsAdministrator(), "The real Wintun gate requires an elevated process (administrator token).");
        string dllPath = ResolveWintunDllPath();
        Assert.True(File.Exists(dllPath), "wintun.dll does not exist at " + dllPath);
        string adapterName = "tsl3" + Guid.NewGuid().ToString("N")[..12];
        Guid requestedGuid = Guid.NewGuid();
        string stateDir = Path.Combine(Path.GetTempPath(), "tsubasa-l3-real-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stateDir);
        var backend = new WindowsL3ClientTunBackend(new SystemCommandRunner(), WindowsL3ClientTunBackend.DefaultPowerShellExecutable, null);
        WindowsTunDevice? device = null;
        WindowsL3ClientTunPlatform? platform = null;
        bool applied = false;
        try
        {
            Console.WriteLine($"[l3-real] dll={dllPath}; adapter={adapterName}; requestedGuid={requestedGuid:D}");
            device = WindowsTunDevice.Open(new WindowsTunOpenOptions
            {
                InterfaceName = adapterName,
                Mode = WindowsTunAdapterMode.Create,
                TunnelType = "TsubasaSharp",
                RequestedGuid = requestedGuid,
                Mtu = 1500,
                WintunDllPath = dllPath,
                RingCapacity = WindowsTunOpenOptions.MinimumRingCapacity,
                WriteBackpressureTimeout = TimeSpan.FromSeconds(2),
            });
            Assert.Equal(adapterName, device.Name);

            WindowsL3Snapshot ready = await WaitForAdapterReadyAsync(backend, adapterName);
            WindowsL3Adapter target = ready.Adapters.Single(adapter => string.Equals(adapter.Name, adapterName, StringComparison.OrdinalIgnoreCase));
            Assert.True(target.InterfaceIndex > 0);
            Assert.Equal(NormalizeGuid(requestedGuid.ToString("B")), NormalizeGuid(target.Guid));
            Console.WriteLine($"[l3-real] ready adapter index={target.InterfaceIndex}; guid={target.Guid}");
            Console.WriteLine("[l3-real] baseline snapshot:" + Environment.NewLine + DescribeSnapshot(ready, adapterName));

            const int leaseMtu = 1400;
            bool hasPhysicalIpv6Default = ready.Routes.Any(route => route.InterfaceIndex != target.InterfaceIndex
                && route.AddressFamily == "IPv6" && route.Prefix.PrefixLength == 0);
            var capturePrefixes = new List<IpPrefix> { CaptureV4 };
            var relays = new List<IPAddress> { RelayV4 };
            if (hasPhysicalIpv6Default)
            {
                capturePrefixes.Add(CaptureV6);
                relays.Add(RelayV6);
            }
            ProtectionPolicy protections = ProtectionPolicy.Create(relayEndpoints: relays);
            CapturePlan capturePlan = CapturePlan.Create(CaptureConfiguration.Split(capturePrefixes.ToArray()), protections);
            PlatformTunPlan plan = PlatformTunPlan.Create(capturePlan, new TunInterfaceRequest(adapterName, LeaseV4, LeaseV6, leaseMtu));
            var lease = new L3LeaseSnapshot(0x4C33434C, L3LeaseState.Reserved, 0x03, leaseMtu, 600, LeaseV4, LeaseV6, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(600));
            WindowsL3Requirements requirements = WindowsL3ClientTunPlanner.RequirementsFromPlan(plan);
            WindowsL3Decision decision = WindowsL3ClientTunPlanner.BuildDecision(ready, requirements, new WindowsPlatformOptions());
            Assert.DoesNotContain(decision.Desired.CaptureRoutes, route => route.DestinationPrefix is "0.0.0.0/0" or "::/0");
            Console.WriteLine($"[l3-real] plan: leaseV4={LeaseV4}/32 leaseV6={LeaseV6}/128 mtu={leaseMtu}; captures=[{string.Join(", ", plan.CaptureRoutes.Select(route => route.Prefix))}]; ipv6PhysicalDefault={hasPhysicalIpv6Default}; bypassAdds={decision.Desired.BypassRoutes.Count}");

            string dnsProxyBefore = await CaptureDnsProxyAsync();
            var request = new L3ClientPlatformRequest(adapterName, stateDir, "/usr/sbin/ip", new LinuxPlatformOptions());
            platform = new WindowsL3ClientTunPlatform(request);
            await platform.ApplyAsync(lease, plan);
            applied = true;
            Console.WriteLine("[l3-real] ApplyAsync completed; reading fresh live snapshot");

            WindowsL3Snapshot after = await backend.ReadSnapshotForTestingAsync();
            WindowsL3Adapter afterAdapter = after.Adapters.Single(adapter => string.Equals(adapter.Name, adapterName, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(target.InterfaceIndex, afterAdapter.InterfaceIndex);
            Assert.Equal(NormalizeGuid(target.Guid), NormalizeGuid(afterAdapter.Guid));
            Assert.Equal(NormalizeGuid(requestedGuid.ToString("B")), NormalizeGuid(afterAdapter.Guid));
            Assert.Equal("Up", afterAdapter.Status);
            Assert.Contains("Wintun", afterAdapter.DriverDescription + "|" + afterAdapter.ComponentId + "|" + afterAdapter.InterfaceDescription, StringComparison.OrdinalIgnoreCase);

            WindowsL3IpInterface before4 = ready.IpInterfaces.Single(row => row.InterfaceIndex == target.InterfaceIndex && row.AddressFamily == "IPv4");
            WindowsL3IpInterface before6 = ready.IpInterfaces.Single(row => row.InterfaceIndex == target.InterfaceIndex && row.AddressFamily == "IPv6");
            WindowsL3IpInterface after4 = after.IpInterfaces.Single(row => row.InterfaceIndex == target.InterfaceIndex && row.AddressFamily == "IPv4");
            WindowsL3IpInterface after6 = after.IpInterfaces.Single(row => row.InterfaceIndex == target.InterfaceIndex && row.AddressFamily == "IPv6");
            bool capturesV6 = capturePrefixes.Any(prefix => prefix.IsIPv6);
            Assert.Equal(leaseMtu, after4.Mtu);
            Assert.Equal(leaseMtu, after6.Mtu);
            Assert.Equal(Math.Min(before4.Metric, 5), after4.Metric);
            Assert.Equal(capturesV6 ? Math.Min(before6.Metric, 5) : before6.Metric, after6.Metric);
            Assert.Equal("Disabled", after4.Dhcp);
            Assert.Equal("Disabled", after6.Dhcp);
            Assert.Equal("Disabled", after6.RouterDiscovery);
            Assert.Equal("Disabled", after6.ManagedAddressConfiguration);
            Assert.Equal(after4.Metric != before4.Metric ? "Disabled" : before4.AutomaticMetric, after4.AutomaticMetric);
            Assert.Equal(after6.Metric != before6.Metric ? "Disabled" : before6.AutomaticMetric, after6.AutomaticMetric);
            Assert.Equal(before4.DadTransmits, after4.DadTransmits);
            Assert.Equal(before6.DadTransmits, after6.DadTransmits);

            HashSet<string> baselineTunAddresses = ready.Addresses.Where(address => address.InterfaceIndex == target.InterfaceIndex).Select(AddressKey).ToHashSet(StringComparer.Ordinal);
            HashSet<string> afterTunAddresses = after.Addresses.Where(address => address.InterfaceIndex == target.InterfaceIndex).Select(AddressKey).ToHashSet(StringComparer.Ordinal);
            var expectedTunAddresses = new HashSet<string>(baselineTunAddresses, StringComparer.Ordinal);
            foreach (WindowsL3OwnedAddress address in decision.Desired.Addresses)
            {
                string key = AddressKey(target.InterfaceIndex, address.AddressFamily, IPAddress.Parse(address.IpAddress), address.PrefixLength);
                Assert.Contains(key, afterTunAddresses);
                expectedTunAddresses.Add(key);
            }
            Assert.Equal(expectedTunAddresses.OrderBy(value => value, StringComparer.Ordinal), afterTunAddresses.OrderBy(value => value, StringComparer.Ordinal));
            Assert.Contains(after.Addresses, address => address.InterfaceIndex == target.InterfaceIndex && address.AddressFamily == "IPv4" && address.PrefixLength == 32 && Canonical(address.Address) == Canonical(LeaseV4));
            Assert.Contains(after.Addresses, address => address.InterfaceIndex == target.InterfaceIndex && address.AddressFamily == "IPv6" && address.PrefixLength == 128 && Canonical(address.Address) == Canonical(LeaseV6));

            HashSet<string> baselineRoutes = ready.Routes.Select(RouteKey).ToHashSet(StringComparer.Ordinal);
            HashSet<string> afterRoutes = after.Routes.Select(RouteKey).ToHashSet(StringComparer.Ordinal);
            var expectedAddedRoutes = new HashSet<string>(StringComparer.Ordinal);
            foreach (WindowsL3OwnedRoute capture in decision.Desired.CaptureRoutes)
            {
                string key = RouteKey(capture);
                Assert.Contains(key, afterRoutes);
                expectedAddedRoutes.Add(key);
            }
            foreach (WindowsL3OwnedRoute bypass in decision.Desired.BypassRoutes)
            {
                string key = RouteKey(bypass);
                Assert.Contains(key, afterRoutes);
                expectedAddedRoutes.Add(key);
            }
            Assert.All(baselineRoutes, route => Assert.Contains(route, afterRoutes));
            foreach (string added in afterRoutes.Where(route => !baselineRoutes.Contains(route)))
            {
                if (expectedAddedRoutes.Contains(added)) continue;
                // Windows may materialize kernel Local host routes for the newly added lease addresses.
                WindowsL3Route? extra = after.Routes.FirstOrDefault(route => RouteKey(route) == added);
                Assert.True(extra is not null && extra.InterfaceIndex == target.InterfaceIndex && extra.Protocol == "Local",
                    "Apply added an unexpected route that is neither a plan capture, a plan bypass, nor a kernel Local lease host route: " + added);
            }
            Assert.All(after.Routes.Where(route => route.InterfaceIndex == target.InterfaceIndex && route.Protocol != "Local" && route.Prefix.PrefixLength > 0),
                route => Assert.True(baselineRoutes.Contains(RouteKey(route)) || expectedAddedRoutes.Contains(RouteKey(route)),
                    "Unexpected non-Local TUN route after apply: " + RouteKey(route)));

            Assert.Equal(new[] { "Applied" }, JournalStatuses(stateDir));
            Assert.Equal(dnsProxyBefore, await CaptureDnsProxyAsync());
            Console.WriteLine("[l3-real] applied snapshot:" + Environment.NewLine + DescribeSnapshot(after, adapterName));

            await platform.RollbackAsync();
            applied = false;
            WindowsL3Snapshot restored = await backend.ReadSnapshotForTestingAsync();
            WindowsL3Adapter restoredAdapter = restored.Adapters.Single(adapter => string.Equals(adapter.Name, adapterName, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(target.InterfaceIndex, restoredAdapter.InterfaceIndex);
            Assert.Equal(NormalizeGuid(target.Guid), NormalizeGuid(restoredAdapter.Guid));
            AssertIpInterfaceEqual(before4, restored.IpInterfaces.Single(row => row.InterfaceIndex == target.InterfaceIndex && row.AddressFamily == "IPv4"));
            AssertIpInterfaceEqual(before6, restored.IpInterfaces.Single(row => row.InterfaceIndex == target.InterfaceIndex && row.AddressFamily == "IPv6"));
            Assert.Equal(AddressKeys(ready, target.InterfaceIndex), AddressKeys(restored, target.InterfaceIndex));
            Assert.Equal(RouteKeys(ready, target.InterfaceIndex), RouteKeys(restored, target.InterfaceIndex));
            Assert.Equal(ready.Routes.Select(RouteKey).OrderBy(value => value, StringComparer.Ordinal), restored.Routes.Select(RouteKey).OrderBy(value => value, StringComparer.Ordinal));
            Assert.Equal(dnsProxyBefore, await CaptureDnsProxyAsync());
            Assert.Equal(new[] { "RolledBack" }, JournalStatuses(stateDir));
            Console.WriteLine("[l3-real] rolled-back snapshot:" + Environment.NewLine + DescribeSnapshot(restored, adapterName));
        }
        catch (Exception exception)
        {
            string diagnostics = await TryDiagnosticsAsync(backend, adapterName, stateDir);
            Console.WriteLine("[l3-real] failure diagnostics:" + Environment.NewLine + diagnostics);
            throw new InvalidOperationException("Real Windows L3 client TUN integration gate failed." + Environment.NewLine + diagnostics, exception);
        }
        finally
        {
            if (platform is not null)
            {
                if (applied)
                {
                    try
                    {
                        await platform.RollbackAsync(CancellationToken.None);
                    }
                    catch (Exception rollbackException)
                    {
                        Console.WriteLine("[l3-real] cleanup rollback failed: " + rollbackException);
                    }
                }
                await platform.DisposeAsync();
            }
            if (device is not null) await device.DisposeAsync();
            TryDelete(stateDir);
        }
    }

    private static async Task<WindowsL3Snapshot> WaitForAdapterReadyAsync(WindowsL3ClientTunBackend backend, string adapterName)
    {
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(45);
        WindowsL3Snapshot? lastSnapshot = null;
        Exception? lastError = null;
        string? lastSignature = null;
        int stableReads = 0;
        DateTime? readySince = null;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                WindowsL3Snapshot snapshot = await backend.ReadSnapshotForTestingAsync();
                lastSnapshot = snapshot;
                WindowsL3Adapter? adapter = snapshot.Adapters.FirstOrDefault(candidate => string.Equals(candidate.Name, adapterName, StringComparison.OrdinalIgnoreCase));
                if (adapter is not null && adapter.InterfaceIndex > 0 && string.Equals(adapter.Status, "Up", StringComparison.OrdinalIgnoreCase))
                {
                    bool v4 = snapshot.IpInterfaces.Any(row => row.InterfaceIndex == adapter.InterfaceIndex && row.AddressFamily == "IPv4" && string.Equals(row.ConnectionState, "Connected", StringComparison.OrdinalIgnoreCase));
                    bool v6 = snapshot.IpInterfaces.Any(row => row.InterfaceIndex == adapter.InterfaceIndex && row.AddressFamily == "IPv6" && string.Equals(row.ConnectionState, "Connected", StringComparison.OrdinalIgnoreCase));
                    if (v4 && v6)
                    {
                        // Fresh Wintun adapters may start APIPA/DHCP auto-configuration seconds after creation. Wait at
                        // least 10 seconds, reject tentative addresses, and require several identical reads before Apply so
                        // a late OS address does not race the fail-closed baseline journal check.
                        readySince ??= DateTime.UtcNow;
                        bool tentative = snapshot.Addresses.Any(address => address.InterfaceIndex == adapter.InterfaceIndex
                            && string.Equals(address.AddressState, "Tentative", StringComparison.OrdinalIgnoreCase));
                        string signature = StateSignature(snapshot, adapter.InterfaceIndex);
                        if (tentative)
                        {
                            stableReads = 0;
                            lastSignature = null;
                        }
                        else if (lastSignature is not null && string.Equals(lastSignature, signature, StringComparison.Ordinal))
                        {
                            stableReads++;
                        }
                        else
                        {
                            lastSignature = signature;
                            stableReads = 1;
                        }
                        if (stableReads >= 4 && DateTime.UtcNow - readySince.Value >= TimeSpan.FromSeconds(10)) return snapshot;
                        await Task.Delay(500);
                        continue;
                    }
                }
            }
            catch (Exception exception)
            {
                lastError = exception;
            }
            await Task.Delay(500);
        }
        string detail = lastSnapshot is null ? "no snapshot was captured" : DescribeSnapshot(lastSnapshot, adapterName);
        throw new InvalidOperationException("The created Wintun adapter did not become Up/Connected for IPv4 and IPv6 with a stable snapshot within 45 seconds. Last error: " + lastError + Environment.NewLine + detail);
    }

    private static string StateSignature(WindowsL3Snapshot snapshot, int interfaceIndex)
    {
        var builder = new StringBuilder();
        foreach (WindowsL3IpInterface row in snapshot.IpInterfaces.Where(row => row.InterfaceIndex == interfaceIndex).OrderBy(row => row.AddressFamily, StringComparer.Ordinal))
        {
            builder.Append("I|").Append(row.InterfaceIndex).Append('|').Append(row.AddressFamily).Append('|').Append(row.Mtu).Append('|').Append(row.Metric).Append('|').Append(row.ConnectionState).Append('|').Append(row.Dhcp).Append('|').Append(row.AutomaticMetric).Append('\n');
        }
        foreach (WindowsL3Address address in snapshot.Addresses.Where(address => address.InterfaceIndex == interfaceIndex)
            .OrderBy(address => AddressKey(address), StringComparer.Ordinal))
        {
            builder.Append("A|").Append(AddressKey(address)).Append('|').Append(address.AddressState).Append('\n');
        }
        foreach (string route in RouteKeys(snapshot, interfaceIndex)) builder.Append("R|").Append(route).Append('\n');
        return builder.ToString();
    }

    private static string[] AddressKeys(WindowsL3Snapshot snapshot, int interfaceIndex)
        => snapshot.Addresses.Where(address => address.InterfaceIndex == interfaceIndex).Select(AddressKey).OrderBy(value => value, StringComparer.Ordinal).ToArray();

    private static string AddressKey(WindowsL3Address address)
        => $"{address.InterfaceIndex}|{address.AddressFamily}|{Canonical(address.Address)}/{address.PrefixLength}|{address.PrefixOrigin}|{address.SuffixOrigin}";

    private static string AddressKey(int interfaceIndex, string family, IPAddress address, int prefixLength)
        => $"{interfaceIndex}|{family}|{Canonical(address)}/{prefixLength}|Manual|Manual";

    private static string[] RouteKeys(WindowsL3Snapshot snapshot, int interfaceIndex)
        => snapshot.Routes.Where(route => route.InterfaceIndex == interfaceIndex).Select(RouteKey).OrderBy(value => value, StringComparer.Ordinal).ToArray();

    private static string RouteKey(WindowsL3Route route)
        => $"{route.InterfaceIndex}|{route.AddressFamily}|{route.Prefix}|{Canonical(route.NextHop)}|{route.RouteMetric}|{route.Protocol}";

    private static string RouteKey(WindowsL3OwnedRoute route)
        => $"{route.TargetInterfaceIndex}|{route.AddressFamily}|{route.DestinationPrefix}|{Canonical(IPAddress.Parse(route.NextHop))}|{route.RouteMetric}|NetMgmt";

    private static void AssertIpInterfaceEqual(WindowsL3IpInterface expected, WindowsL3IpInterface actual)
    {
        Assert.Equal(expected.InterfaceIndex, actual.InterfaceIndex);
        Assert.Equal(expected.AddressFamily, actual.AddressFamily);
        Assert.Equal(expected.Mtu, actual.Mtu);
        Assert.Equal(expected.Metric, actual.Metric);
        Assert.Equal(expected.ConnectionState, actual.ConnectionState);
        Assert.Equal(expected.Dhcp, actual.Dhcp);
        Assert.Equal(expected.RouterDiscovery, actual.RouterDiscovery);
        Assert.Equal(expected.AutomaticMetric, actual.AutomaticMetric);
        Assert.Equal(expected.ManagedAddressConfiguration, actual.ManagedAddressConfiguration);
        Assert.Equal(expected.OtherStatefulConfiguration, actual.OtherStatefulConfiguration);
        Assert.Equal(expected.DadTransmits, actual.DadTransmits);
    }

    private static string Canonical(IPAddress address) => WindowsL3ClientTunPlanner.CanonicalAddress(address);

    private static string NormalizeGuid(string guid) => guid.Trim().Trim('{', '}').ToLowerInvariant();

    private static string DescribeSnapshot(WindowsL3Snapshot snapshot, string adapterName)
    {
        var builder = new StringBuilder();
        WindowsL3Adapter? target = snapshot.Adapters.FirstOrDefault(adapter => string.Equals(adapter.Name, adapterName, StringComparison.OrdinalIgnoreCase));
        builder.AppendLine($"targetAdapter={target?.Name ?? "<missing>"} index={target?.InterfaceIndex} guid={target?.Guid} status={target?.Status} driver='{target?.DriverDescription}' component='{target?.ComponentId}' description='{target?.InterfaceDescription}'; adapterCount={snapshot.Adapters.Length}");
        if (target is not null)
        {
            foreach (WindowsL3IpInterface row in snapshot.IpInterfaces.Where(row => row.InterfaceIndex == target.InterfaceIndex).OrderBy(row => row.AddressFamily, StringComparer.Ordinal))
            {
                builder.AppendLine($"  iface {row.AddressFamily}: mtu={row.Mtu} metric={row.Metric} state={row.ConnectionState} dhcp={row.Dhcp} rd={row.RouterDiscovery} am={row.AutomaticMetric} mac={row.ManagedAddressConfiguration} dad={row.DadTransmits}");
            }
            foreach (WindowsL3Address address in snapshot.Addresses.Where(address => address.InterfaceIndex == target.InterfaceIndex))
            {
                builder.AppendLine($"  addr {address.AddressFamily} {Canonical(address.Address)}/{address.PrefixLength} origin={address.PrefixOrigin}/{address.SuffixOrigin} state={address.AddressState} skip={address.SkipAsSource}");
            }
            foreach (WindowsL3Route route in snapshot.Routes.Where(route => route.InterfaceIndex == target.InterfaceIndex))
            {
                builder.AppendLine($"  route {RouteKey(route)}");
            }
        }
        foreach (WindowsL3Route route in snapshot.Routes.Where(route => route.Prefix.PrefixLength == 0 || route.Prefix.ToString() == "203.0.113.10/32" || route.Prefix.ToString() == "2001:db8:ffff::10/128").Take(30))
        {
            builder.AppendLine($"  other/default route {RouteKey(route)}");
        }
        return builder.ToString();
    }

    private static async Task<string> TryDiagnosticsAsync(WindowsL3ClientTunBackend backend, string adapterName, string stateDir)
    {
        var builder = new StringBuilder();
        try
        {
            WindowsL3Snapshot snapshot = await backend.ReadSnapshotForTestingAsync();
            builder.AppendLine(DescribeSnapshot(snapshot, adapterName));
        }
        catch (Exception exception)
        {
            builder.AppendLine("Backend snapshot diagnostics failed: " + exception);
            try
            {
                string script = "$ErrorActionPreference='Continue'; " +
                    "Get-NetAdapter -Name '" + adapterName + "' -ErrorAction SilentlyContinue | Format-List Name,InterfaceIndex,InterfaceDescription,DriverDescription,ComponentID,Status,InterfaceGuid; " +
                    "Get-NetIPInterface -InterfaceAlias '" + adapterName + "' -ErrorAction SilentlyContinue | Format-Table InterfaceAlias,AddressFamily,NlMtu,InterfaceMetric,ConnectionState,Dhcp,RouterDiscovery,AutomaticMetric,ManagedAddressConfiguration -AutoSize; " +
                    "Get-NetIPAddress -InterfaceAlias '" + adapterName + "' -ErrorAction SilentlyContinue | Format-Table InterfaceAlias,AddressFamily,IPAddress,PrefixLength,PrefixOrigin,SuffixOrigin,AddressState -AutoSize; " +
                    "Get-NetRoute -InterfaceAlias '" + adapterName + "' -ErrorAction SilentlyContinue | Format-Table DestinationPrefix,InterfaceIndex,NextHop,RouteMetric,Protocol -AutoSize";
                builder.AppendLine(await RunReadOnlyPowerShellAsync(script));
            }
            catch (Exception rawException)
            {
                builder.AppendLine("Raw PowerShell diagnostics failed: " + rawException);
            }
        }
        try
        {
            builder.AppendLine("Journal statuses: " + string.Join(", ", JournalStatuses(stateDir)));
        }
        catch (Exception exception)
        {
            builder.AppendLine("Journal diagnostics failed: " + exception.Message);
        }
        return builder.ToString();
    }

    private static async Task<string> CaptureDnsProxyAsync()
    {
        string script = "$ErrorActionPreference='Stop'; " +
            "$dns = @(Get-DnsClientServerAddress | Sort-Object InterfaceIndex,AddressFamily | ForEach-Object { \"$($_.InterfaceIndex)|$($_.InterfaceAlias)|$($_.AddressFamily)|$(@($_.ServerAddresses) -join ',')\" }); " +
            "'DNS'; $dns; " +
            "'PROXY'; " +
            "$p = Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'; " +
            "\"ProxyEnable=$($p.ProxyEnable)\"; \"ProxyServer=$($p.ProxyServer)\"; \"ProxyOverride=$($p.ProxyOverride)\"; \"AutoConfigURL=$($p.AutoConfigURL)\"; " +
            "'WINHTTP'; netsh winhttp show proxy";
        return await RunReadOnlyPowerShellAsync(script);
    }

    private static async Task<string> RunReadOnlyPowerShellAsync(string script)
    {
        var runner = new SystemCommandRunner();
        var request = new CommandRequest(WindowsL3ClientTunBackend.DefaultPowerShellExecutable,
            ImmutableArray.Create("-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script));
        CommandResult result = await runner.RunAsync(request);
        return result.StandardOutput + result.StandardError;
    }

    private static bool IsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static string ResolveWintunDllPath()
    {
        string? configured = Environment.GetEnvironmentVariable(DllVariable);
        if (!string.IsNullOrEmpty(configured))
        {
            if (!Path.IsPathFullyQualified(configured) || configured.Contains('\0') || configured.Any(char.IsControl))
                throw new InvalidOperationException(DllVariable + " must be an absolute path without control characters.");
            if (!File.Exists(configured)) throw new InvalidOperationException(DllVariable + " names a file that does not exist: " + configured);
            return configured;
        }
        string? rid = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => "win-x64",
            Architecture.Arm64 => "win-arm64",
            _ => null,
        };
        if (rid is not null)
        {
            for (DirectoryInfo? directory = new(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
            {
                string candidate = Path.Combine(directory.FullName, "native", rid, "wintun", "wintun.dll");
                if (File.Exists(candidate)) return candidate;
            }
        }
        throw new InvalidOperationException("Official wintun.dll was not found; set " + DllVariable + " to its absolute path.");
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
