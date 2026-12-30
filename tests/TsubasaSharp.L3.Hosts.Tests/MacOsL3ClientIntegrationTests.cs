// privacy-scan: allow-file ip.public ip.private ip.linklocal ip.cgnat reason="Documentation and benchmark address fixtures for the privileged macOS utun integration gate; tests use non-default prefixes and never probe external hosts."
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Host;
using TsubasaSharp.Tun.Platform;
using TsubasaSharp.Tun.Primitives;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// Real-kernel macOS gate. Run with TSUBASA_MACOS_L3_GATE=1 as root (for example through the branch CI workflow).
/// It opens a kernel-assigned utun, installs ONLY non-default documentation/benchmark capture prefixes plus the
/// platform-plan bypass requirements, reads the state back with ifconfig/netstat/route, and rolls everything back.
/// It never installs a default route or a live full-tunnel plan; full-tunnel route planning is covered by the
/// deterministic fake-system unit tests. The methods return without doing anything when the gate is not enabled.
/// </summary>
public sealed class MacOsL3ClientIntegrationTests : IDisposable
{
    private const string GateVariable = "TSUBASA_MACOS_L3_GATE";
    private const string IfconfigPath = "/sbin/ifconfig";
    private const string RoutePath = "/sbin/route";
    private const string NetstatPath = "/usr/sbin/netstat";

    // Off-capture, off-bypass documentation addresses keep the live assertions unambiguous while still proving
    // that both accepted OFFER address families and the offered MTU are applied to the kernel-reported utunN.
    private static readonly IPAddress TunnelV4 = IPAddress.Parse("203.0.113.2");
    private static readonly IPAddress TunnelV6 = IPAddress.Parse("2001:db8:99::2");
    private static readonly IpPrefix CaptureV4 = IpPrefix.Parse("198.18.0.0/24");
    private static readonly IpPrefix CaptureV6 = IpPrefix.Parse("2001:db8:77::/48");
    private static readonly IPAddress RelayV4 = IPAddress.Parse("198.51.100.10");
    private static readonly IpPrefix CollisionPrefix = IpPrefix.Parse("203.0.113.0/24");

    private readonly List<string> _tempDirectories = [];

    public void Dispose()
    {
        foreach (string directory in _tempDirectories)
        {
            try { Directory.Delete(directory, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static void RecordGateSuccess(string marker, string iface)
    {
        string line = "[macos-l3-gate] " + marker + " completed";
        string? evidence = Environment.GetEnvironmentVariable("TSUBASA_MACOS_L3_GATE_EVIDENCE");
        if (!string.IsNullOrEmpty(evidence))
            File.AppendAllText(evidence, line + "\n");
        Console.WriteLine(line + " iface=" + iface);
    }

    private static bool GateEnabled()
    {
        if (Environment.GetEnvironmentVariable(GateVariable) != "1")
        {
            Console.WriteLine("[macos-l3-gate] skipped: " + GateVariable + " is not 1.");
            return false;
        }
        Assert.True(OperatingSystem.IsMacOS(), GateVariable + "=1 is only supported on macOS.");
        Assert.True(Environment.IsPrivilegedProcess, GateVariable + "=1 requires root privileges for utun and route configuration.");
        return true;
    }

    private string NewStateDirectory()
    {
        string directory = Path.Combine(Path.GetTempPath(), "tsubasa-l3-mac-gate-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        _tempDirectories.Add(directory);
        return directory;
    }

    private static L3ClientPlatformRequest Request(string iface, string stateDirectory)
        => new(iface, stateDirectory, "/usr/sbin/ip", new LinuxPlatformOptions());

    private static PlatformTunPlan Plan(string iface, IpPrefix? v4Capture = null, IpPrefix? v6Capture = null)
    {
        CapturePlan capture = CapturePlan.Create(
            CaptureConfiguration.Split(v4Capture ?? CaptureV4, v6Capture ?? CaptureV6),
            ProtectionPolicy.Create(relayEndpoints: [RelayV4]));
        return PlatformTunPlan.Create(capture, new TunInterfaceRequest(iface, TunnelV4, TunnelV6, 1380));
    }

    private static L3LeaseSnapshot LeaseFor(PlatformTunPlan plan)
    {
        bool hasV4 = plan.Interface.IPv4Address is not null;
        bool hasV6 = plan.Interface.IPv6Address is not null;
        byte families = (byte)((hasV4 ? TsubasaSharp.L3.L3AddressFamilies.IPv4 : 0) | (hasV6 ? TsubasaSharp.L3.L3AddressFamilies.IPv6 : 0));
        return new L3LeaseSnapshot(7, TsubasaSharp.L3.L3LeaseState.Active, families, (ushort)plan.Interface.Mtu, 300,
            plan.Interface.IPv4Address ?? IPAddress.Any, plan.Interface.IPv6Address ?? IPAddress.IPv6Any,
            TimeSpan.Zero, TimeSpan.FromMinutes(5));
    }

    private static async Task<L3CommandResult> ToolAsync(string executable, params string[] arguments)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = executable,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (string argument in arguments)
            startInfo.ArgumentList.Add(argument);
        using Process process = new() { StartInfo = startInfo };
        Assert.True(process.Start(), "Could not start " + executable + ".");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return new L3CommandResult(process.ExitCode, await stdout, await stderr);
    }

    private static async Task<string> IfconfigAsync(string iface)
    {
        L3CommandResult result = await ToolAsync(IfconfigPath, iface);
        Assert.True(result.ExitCode == 0, "ifconfig " + iface + " failed: " + result.StandardError);
        return result.StandardOutput;
    }

    private static int ParseMtu(string ifconfigOutput)
    {
        Match match = Regex.Match(ifconfigOutput, @"\bmtu\s+(\d+)\b");
        Assert.True(match.Success, "ifconfig output did not contain an MTU: " + ifconfigOutput);
        return int.Parse(match.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
    }

    private static async Task<IReadOnlyList<MacOsTunPlatformBackend.RouteEntry>> ReadRoutesAsync(string familyName)
    {
        L3CommandResult result = await ToolAsync(NetstatPath, "-rn", "-f", familyName);
        Assert.True(result.ExitCode == 0, "netstat -rn -f " + familyName + " failed: " + result.StandardError);
        AddressFamily family = familyName == "inet" ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
        return MacOsTunPlatformBackend.ParseNetstat(result.StandardOutput, family);
    }

    private static async Task<string?> RouteGetInterfaceAsync(string familyName, string destination)
    {
        L3CommandResult result = familyName == "inet6"
            ? await ToolAsync(RoutePath, "-n", "get", "-inet6", destination)
            : await ToolAsync(RoutePath, "-n", "get", destination);
        if (result.ExitCode != 0) return null;
        Match match = Regex.Match(result.StandardOutput, @"^\s*interface:\s*(\S+)", RegexOptions.Multiline);
        return match.Success ? match.Groups[1].Value : null;
    }

    private static string[] DefaultRouteKeys(IEnumerable<MacOsTunPlatformBackend.RouteEntry> routes)
    {
        return routes
            .Where(static route => route.Prefix.PrefixLength == 0)
            .Select(static route => route.Prefix + "|" + route.Gateway + "|" + route.Interface)
            .OrderBy(static key => key, StringComparer.Ordinal)
            .ToArray();
    }

    private static readonly IpPrefix IPv6LinkLocal = IpPrefix.Parse("fe80::/10");
    private static readonly IpPrefix IPv6Multicast = IpPrefix.Parse("ff00::/8");

    /// <summary>Adding an IPv6 address makes the kernel auto-create link-local and multicast routes on the utun; they are kernel state, not transaction ownership.</summary>
    private static bool IsKernelAutoRoute(MacOsTunPlatformBackend.RouteEntry route, string iface)
    {
        return string.Equals(route.Interface, iface, StringComparison.Ordinal)
            && route.Prefix.IsIPv6
            && (IPv6LinkLocal.IsSupersetOf(route.Prefix) || IPv6Multicast.IsSupersetOf(route.Prefix));
    }

    /// <summary>Plan prefixes and defaults; used with ifconfig checks to prove exact rollback/compensation. Kernel-managed auto link-local/multicast routes on the utun are excluded and disappear when the device closes.</summary>
    private static string RelevantRouteKey(
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> v4Routes,
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> v6Routes,
        PlatformTunPlan plan,
        string iface)
    {
        var prefixes = new HashSet<string>(StringComparer.Ordinal) { IpPrefix.IPv4All.ToString(), IpPrefix.IPv6All.ToString() };
        foreach (PlatformRouteRequirement requirement in plan.CaptureRoutes)
            prefixes.Add(requirement.Prefix.ToString());
        foreach (PlatformRouteRequirement requirement in plan.BypassRoutes)
            prefixes.Add(requirement.Prefix.ToString());
        return string.Join("\n", v4Routes.Concat(v6Routes)
            .Where(route => prefixes.Contains(route.Prefix.ToString()) && !IsKernelAutoRoute(route, iface))
            .Select(static route => route.Prefix + "|" + route.Gateway + "|" + route.Interface)
            .OrderBy(static key => key, StringComparer.Ordinal));
    }

    private static void AssertBypassesNotCaptured(
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> v4Routes,
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> v6Routes,
        PlatformTunPlan plan,
        string iface)
    {
        foreach (PlatformRouteRequirement bypass in plan.BypassRoutes)
        {
            IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> familyRoutes = bypass.Prefix.IsIPv4 ? v4Routes : v6Routes;
            MacOsTunPlatformBackend.RouteEntry[] captured = familyRoutes
                .Where(route => string.Equals(route.Interface, iface, StringComparison.Ordinal)
                    && route.Prefix.Overlaps(bypass.Prefix)
                    && !IsKernelAutoRoute(route, iface))
                .ToArray();
            Assert.True(captured.Length == 0,
                "Bypass prefix " + bypass.Prefix + " was routed into " + iface + ": " + string.Join(", ", captured.Select(static route => route.Prefix + " via " + route.Gateway)));
        }
    }

    [Fact]
    public async Task ProductionPlatform_AppliesDualStackNonDefaultPrefixes_ToKernelReportedUtun_ReadsBack_AndRollsBackOwnedState()
    {
        if (!GateEnabled()) return;
        if (!OperatingSystem.IsMacOS()) return;
        using MacOsUtunDevice device = MacOsUtunDevice.Open();
        string iface = device.InterfaceName;
        Assert.Matches("^utun[0-9]+$", iface);

        string stateDirectory = NewStateDirectory();
        string baselineIfconfig = await IfconfigAsync(iface);
        int baselineMtu = ParseMtu(baselineIfconfig);
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> baselineV4 = await ReadRoutesAsync("inet");
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> baselineV6 = await ReadRoutesAsync("inet6");
        string baselineDefaultsV4 = string.Join("|", DefaultRouteKeys(baselineV4));
        string baselineDefaultsV6 = string.Join("|", DefaultRouteKeys(baselineV6));
        PlatformTunPlan plan = Plan(iface);
        Assert.Contains(plan.BypassRoutes, requirement => requirement.Prefix == IpPrefix.Create(RelayV4, 32));
        string baselineKey = RelevantRouteKey(baselineV4, baselineV6, plan, iface);

        string journalDirectory = Path.Combine(stateDirectory, "journals");
        await using (IL3ClientTunPlatform platform = L3ClientTunPlatforms.Create(Request(iface, stateDirectory)))
        {
            Assert.IsType<MacOsL3ClientTunPlatform>(platform);
            await platform.ApplyAsync(LeaseFor(plan), plan);
            string journalFile = string.Empty;
            try
            {
                string appliedIfconfig = await IfconfigAsync(iface);
                Assert.Equal(1380, ParseMtu(appliedIfconfig));
                string[] v4Lines = appliedIfconfig.Split('\n').Where(static line => Regex.IsMatch(line, @"\binet\s+203\.0\.113\.2\b")).ToArray();
                Assert.Single(v4Lines);
                Assert.Contains("netmask 0xffffffff", v4Lines[0]);
                string[] v6Lines = appliedIfconfig.Split('\n').Where(static line => Regex.IsMatch(line, @"\binet6\s+2001:db8:99::2\b")).ToArray();
                Assert.Single(v6Lines);
                Assert.Contains("prefixlen 128", v6Lines[0]);

                IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> appliedV4 = await ReadRoutesAsync("inet");
                IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> appliedV6 = await ReadRoutesAsync("inet6");
                Assert.Contains(appliedV4, route => route.Prefix == CaptureV4 && route.Interface == iface);
                Assert.Contains(appliedV6, route => route.Prefix == CaptureV6 && route.Interface == iface);
                Assert.Equal(iface, await RouteGetInterfaceAsync("inet", "198.18.0.5"));
                Assert.Equal(iface, await RouteGetInterfaceAsync("inet6", "2001:db8:77::5"));
                Assert.Contains(appliedV4, route => route.Prefix == IpPrefix.Create(RelayV4, 32) && route.Interface != iface);
                AssertBypassesNotCaptured(appliedV4, appliedV6, plan, iface);
                Assert.Equal(baselineDefaultsV4, string.Join("|", DefaultRouteKeys(appliedV4)));
                Assert.Equal(baselineDefaultsV6, string.Join("|", DefaultRouteKeys(appliedV6)));

                string[] journalFiles = Directory.GetFiles(journalDirectory, "*.json");
                journalFile = Assert.Single(journalFiles);
                Assert.Contains("\"Status\":\"Applied\"", await File.ReadAllTextAsync(journalFile));
            }
            finally
            {
                // Always remove owned addresses/routes and restore the utun MTU even if a readback assertion fails,
                // so a failing gate never leaks bypass routes into the following scenario.
                await platform.RollbackAsync();
            }
            string rolledIfconfig = await IfconfigAsync(iface);
            Assert.Equal(baselineMtu, ParseMtu(rolledIfconfig));
            Assert.DoesNotContain("203.0.113.2", rolledIfconfig);
            Assert.DoesNotContain("2001:db8:99::2", rolledIfconfig);

            IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> rolledV4 = await ReadRoutesAsync("inet");
            IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> rolledV6 = await ReadRoutesAsync("inet6");
            Assert.DoesNotContain(rolledV4, route => route.Prefix == CaptureV4);
            Assert.DoesNotContain(rolledV6, route => route.Prefix == CaptureV6);
            Assert.NotEqual(iface, await RouteGetInterfaceAsync("inet", "198.18.0.5"));
            Assert.NotEqual(iface, await RouteGetInterfaceAsync("inet6", "2001:db8:77::5"));
            Assert.Equal(baselineDefaultsV4, string.Join("|", DefaultRouteKeys(rolledV4)));
            Assert.Equal(baselineDefaultsV6, string.Join("|", DefaultRouteKeys(rolledV6)));
            Assert.Equal(baselineKey, RelevantRouteKey(rolledV4, rolledV6, plan, iface));
            Assert.Contains("\"Status\":\"RolledBack\"", await File.ReadAllTextAsync(journalFile));
        }
        RecordGateSuccess("production-apply-rollback", iface);
    }

    [Fact]
    public async Task ProductionPlatform_FailsClosed_OnExistingCaptureRoute_WithoutMutatingUtunOrDefaults()
    {
        if (!GateEnabled()) return;
        if (!OperatingSystem.IsMacOS()) return;
        using MacOsUtunDevice device = MacOsUtunDevice.Open();
        string iface = device.InterfaceName;
        string stateDirectory = NewStateDirectory();
        string baselineIfconfig = await IfconfigAsync(iface);
        int baselineMtu = ParseMtu(baselineIfconfig);
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> baselineV4 = await ReadRoutesAsync("inet");
        Assert.DoesNotContain(baselineV4, route => route.Prefix == CollisionPrefix);

        L3CommandResult add = await ToolAsync(RoutePath, "-n", "add", "-net", CollisionPrefix.ToString(), "-interface", "lo0");
        Assert.True(add.ExitCode == 0, "Could not add the foreign test route: " + add.StandardError);
        try
        {
            IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> foreignV4 = await ReadRoutesAsync("inet");
            IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> baselineV6 = await ReadRoutesAsync("inet6");
            Assert.Contains(foreignV4, route => route.Prefix == CollisionPrefix && route.Interface == "lo0");
            PlatformTunPlan plan = Plan(iface, CollisionPrefix);
            string baselineKey = RelevantRouteKey(foreignV4, baselineV6, plan, iface);
            string baselineDefaultsV4 = string.Join("|", DefaultRouteKeys(foreignV4));
            string baselineDefaultsV6 = string.Join("|", DefaultRouteKeys(baselineV6));

            await using (IL3ClientTunPlatform platform = L3ClientTunPlatforms.Create(Request(iface, stateDirectory)))
            {
                L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.ApplyAsync(LeaseFor(plan), plan));
                Assert.Equal("l3.platform_apply_failed", failure.Code);

                string afterIfconfig = await IfconfigAsync(iface);
                Assert.Equal(baselineMtu, ParseMtu(afterIfconfig));
                Assert.DoesNotContain("203.0.113.2", afterIfconfig);
                Assert.DoesNotContain("2001:db8:99::2", afterIfconfig);
                IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> afterV4 = await ReadRoutesAsync("inet");
                IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> afterV6 = await ReadRoutesAsync("inet6");
                Assert.Contains(afterV4, route => route.Prefix == CollisionPrefix && route.Interface == "lo0");
                Assert.DoesNotContain(afterV4, route => route.Prefix == CollisionPrefix && route.Interface == iface);
                Assert.Equal(baselineKey, RelevantRouteKey(afterV4, afterV6, plan, iface));
                Assert.Equal(baselineDefaultsV4, string.Join("|", DefaultRouteKeys(afterV4)));
                Assert.Equal(baselineDefaultsV6, string.Join("|", DefaultRouteKeys(afterV6)));
            }
        }
        finally
        {
            L3CommandResult delete = await ToolAsync(RoutePath, "-n", "delete", "-net", CollisionPrefix.ToString(), "-interface", "lo0");
            if (delete.ExitCode != 0)
            {
                IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> check = await ReadRoutesAsync("inet");
                Assert.DoesNotContain(check, route => route.Prefix == CollisionPrefix);
            }
        }
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> finalV4 = await ReadRoutesAsync("inet");
        Assert.DoesNotContain(finalV4, route => route.Prefix == CollisionPrefix);
        RecordGateSuccess("collision-fail-closed", iface);
    }

    [Fact]
    public async Task PartialApplyFailure_OnRealKernel_CompensatesMtuAddressesAndBypassRoutes_AndJournalsRollback()
    {
        if (!GateEnabled()) return;
        if (!OperatingSystem.IsMacOS()) return;
        using MacOsUtunDevice device = MacOsUtunDevice.Open();
        string iface = device.InterfaceName;
        string stateDirectory = NewStateDirectory();
        string baselineIfconfig = await IfconfigAsync(iface);
        int baselineMtu = ParseMtu(baselineIfconfig);
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> baselineV4 = await ReadRoutesAsync("inet");
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> baselineV6 = await ReadRoutesAsync("inet6");
        PlatformTunPlan plan = Plan(iface);
        string baselineKey = RelevantRouteKey(baselineV4, baselineV6, plan, iface);
        string baselineDefaultsV4 = string.Join("|", DefaultRouteKeys(baselineV4));
        string baselineDefaultsV6 = string.Join("|", DefaultRouteKeys(baselineV6));

        var failingRunner = new FailOnCaptureAddRunner(new L3ProcessCommandRunner(), CaptureV4.ToString());
        await using (MacOsL3ClientTunPlatform platform = MacOsL3ClientTunPlatform.CreateForTesting(
            Request(iface, stateDirectory), failingRunner, RoutePath, IfconfigPath, NetstatPath))
        {
            L3TunHostException failure = await Assert.ThrowsAsync<L3TunHostException>(async () => await platform.ApplyAsync(LeaseFor(plan), plan));
            Assert.Equal("l3.platform_apply_failed", failure.Code);
        }
        Assert.Equal(1, failingRunner.Failures);

        string afterIfconfig = await IfconfigAsync(iface);
        Assert.Equal(baselineMtu, ParseMtu(afterIfconfig));
        Assert.DoesNotContain("203.0.113.2", afterIfconfig);
        Assert.DoesNotContain("2001:db8:99::2", afterIfconfig);
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> afterV4 = await ReadRoutesAsync("inet");
        IReadOnlyList<MacOsTunPlatformBackend.RouteEntry> afterV6 = await ReadRoutesAsync("inet6");
        Assert.DoesNotContain(afterV4, route => route.Prefix == CaptureV4);
        Assert.DoesNotContain(afterV6, route => route.Prefix == CaptureV6);
        Assert.NotEqual(iface, await RouteGetInterfaceAsync("inet", "198.18.0.5"));
        Assert.NotEqual(iface, await RouteGetInterfaceAsync("inet6", "2001:db8:77::5"));
        Assert.Equal(baselineKey, RelevantRouteKey(afterV4, afterV6, plan, iface));
        Assert.Equal(baselineDefaultsV4, string.Join("|", DefaultRouteKeys(afterV4)));
        Assert.Equal(baselineDefaultsV6, string.Join("|", DefaultRouteKeys(afterV6)));

        string[] journalFiles = Directory.GetFiles(Path.Combine(stateDirectory, "journals"), "*.json");
        string journalFile = Assert.Single(journalFiles);
        string journalText = await File.ReadAllTextAsync(journalFile);
        Assert.Contains("\"Status\":\"RolledBack\"", journalText);
        Assert.DoesNotContain("\"Status\":\"RollbackFailed\"", journalText);
        RecordGateSuccess("partial-failure-compensation", iface);
    }

    private sealed class FailOnCaptureAddRunner : IL3CommandRunner
    {
        private readonly IL3CommandRunner _inner;
        private readonly string _capturePrefix;

        public FailOnCaptureAddRunner(IL3CommandRunner inner, string capturePrefix)
        {
            _inner = inner;
            _capturePrefix = capturePrefix;
        }

        public int Failures { get; private set; }

        public ValueTask<L3CommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default)
        {
            if (Failures == 0 && executable == RoutePath && arguments.Contains("add") && arguments.Contains(_capturePrefix))
            {
                Failures = 1;
                return ValueTask.FromResult(new L3CommandResult(1, string.Empty, "injected capture-route add failure from the macOS gate"));
            }
            return _inner.RunAsync(executable, arguments, cancellationToken);
        }
    }
}
