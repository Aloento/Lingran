using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text;
using System.Text.RegularExpressions;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.Tun.Primitives;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// Real macOS kernel gate. Every test returns immediately unless its explicit environment variable is set, so normal
/// unit-test runs need no root/PF/utun privileges. The CI workflow runs these under sudo on a disposable runner with
/// an external /etc/pf.conf backup, PF-status record and EXIT cleanup; no default route is ever modified.
/// </summary>
[Collection("MacOsGatewayRealKernel")]
public sealed class MacOsGatewayIntegrationTests
{
    private const string Anchor = "tsl3gate";
    private const byte TestV4LastOctet = 10;
    private static readonly IPAddress Lease2 = IPAddress.Parse("100.64.10.2");
    private static readonly IPAddress Lease3 = IPAddress.Parse("100.64.10.3");
    private static readonly IPAddress Gateway4 = IPAddress.Parse("100.64.10.1");
    private static readonly IPAddress Target4 = IPAddress.Parse("1.1.1.1");
    private static readonly L3ProcessCommandRunner Runner = new();

    private static bool RealV4Enabled => Environment.GetEnvironmentVariable("TSUBASHARP_L3_MACOS_GATEWAY_TEST") == "1";

    private static async Task<L3CommandResult> RunAsync(string executable, params string[] args) => await Runner.RunAsync(executable, args);

    private static async Task<string> GetEgressAsync()
    {
        string? configured = Environment.GetEnvironmentVariable("TSUBASHARP_L3_MACOS_EGRESS");
        if (!string.IsNullOrWhiteSpace(configured)) return configured;
        L3CommandResult result = await RunAsync("/sbin/route", "-n", "get", "default");
        Assert.True(result.Succeeded, "route -n get default failed: " + result.StandardError);
        Assert.True(L3MacOsSystemProbe.TryParseRouteGet(result.StandardOutput, out L3MacRouteInfo info), "could not parse default route");
        return info.Interface!;
    }

    private static async Task<string> ReadDefaultSignatureAsync(bool ipv6 = false)
    {
        string[] args = ipv6 ? ["-n", "get", "-inet6", "default"] : ["-n", "get", "default"];
        L3CommandResult result = await Runner.RunAsync("/sbin/route", args);
        Assert.True(result.Succeeded, "default route read failed: " + result.StandardError);
        Assert.True(L3MacOsSystemProbe.TryParseRouteGet(result.StandardOutput, out L3MacRouteInfo info));
        return (info.Gateway ?? string.Empty) + "|" + (info.Interface ?? string.Empty);
    }

    private static async Task<string> ReadSysctlAsync(string key)
    {
        L3CommandResult result = await RunAsync("/usr/sbin/sysctl", "-n", key);
        return result.Succeeded ? result.StandardOutput.Trim() : "ERROR:" + result.StandardError.Trim();
    }

    private static string PfStatus(string combined)
    {
        Match match = Regex.Match(combined, "Status:\\s*(Enabled|Disabled)\\b");
        return match.Success ? match.Groups[1].Value : "Unknown";
    }

    private static async Task<string> PfStatusAsync()
    {
        L3CommandResult result = await RunAsync("/sbin/pfctl", "-si");
        return PfStatus(result.StandardOutput + "\n" + result.StandardError);
    }

    private static async Task<string> PfStatesAsync()
    {
        L3CommandResult result = await RunAsync("/sbin/pfctl", "-ss");
        Assert.True(result.Succeeded, "pfctl -ss failed: " + result.StandardError);
        return result.StandardOutput;
    }

    private static async Task WaitForStateAsync(string address, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        string output = string.Empty;
        while (sw.Elapsed < timeout)
        {
            output = await PfStatesAsync();
            if (output.Contains(address, StringComparison.Ordinal)) return;
            await Task.Delay(100);
        }
        throw new Xunit.Sdk.XunitException($"PF state for {address} did not appear within {timeout.TotalSeconds:0}s. Last pfctl -ss:\n{output}");
    }

    private static async Task<L3CommandResult> IfconfigAsync(params string[] args) => await RunAsync("/sbin/ifconfig", args);

    private sealed record Macore(int Mtu = 1500);

    private static L3PolicyTable AllowAllV4() => L3PolicyTable.Create([
        new L3PolicyRule(new L3IpPrefix(IPAddress.Any, 0), L3TransportProtocols.Tcp | L3TransportProtocols.Udp | L3TransportProtocols.Icmp, L3PortRange.Any),
    ]);

    private static L3LeaseOptions LeaseV4() => new()
    {
        EnabledFamilies = L3AddressFamilies.IPv4,
        Ipv4Pool = new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24),
        Ipv4Gateway = Gateway4,
        MaxSessions = 4,
        Mtu = 1500,
        TtlSeconds = 60,
    };

    private static L3MacOsGatewayOptions V4Options(string stateDir, string egress) => new()
    {
        StateDirectory = stateDir,
        EgressInterface = egress,
        TunName = "auto",
        PfAnchorName = Anchor,
        LeaseOptions = LeaseV4(),
        Policy = AllowAllV4(),
        PfConfPath = "/etc/pf.conf",
    };

    private static L3LeaseSnapshot Lease(IPAddress address, byte families = L3AddressFamilies.IPv4) => new(
        1, L3LeaseState.Active, families, 1500, 60, address, IPAddress.IPv6Any, TimeSpan.Zero, TimeSpan.FromSeconds(60));

    [Fact]
    public async Task Real_macos_gateway_ipv4_nat_filter_icmp_tcp_and_cleanup()
    {
        if (!RealV4Enabled) return;
        Assert.True(OperatingSystem.IsMacOS(), "Real test requires macOS.");
        Assert.True(Environment.IsPrivilegedProcess, "Real test requires root (sudo).");
        Assert.True(OperatingSystem.IsMacOSVersionAtLeast(14), "Real test requires macOS 14+.");

        string egress = await GetEgressAsync();
        string stateDir = Path.Combine(Path.GetTempPath(), "tsl3mac-real-" + Guid.NewGuid().ToString("N"));
        byte[] originalPfConf = await File.ReadAllBytesAsync("/etc/pf.conf");
        string originalFwd4 = await ReadSysctlAsync("net.inet.ip.forwarding");
        string originalFwd6 = await ReadSysctlAsync("net.inet6.ip6.forwarding");
        string initialPf = await PfStatusAsync();
        string defaultBefore = await ReadDefaultSignatureAsync();
        Assert.NotEqual("lo0", egress);

        var options = V4Options(stateDir, egress);
        var backend = new L3MacOsGatewayBackend(options);
        string? tunName = null;
        bool started = false;
        try
        {
            await backend.StartAsync();
            started = true;
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            tunName = backend.TunDevice.Name;
            Assert.Matches("^utun[0-9]+$", tunName);
            Assert.Equal("1", await ReadSysctlAsync("net.inet.ip.forwarding"));
            Assert.Equal(defaultBefore, await ReadDefaultSignatureAsync());

            string pfConfDuring = await File.ReadAllTextAsync("/etc/pf.conf");
            Assert.Contains("anchor \"" + Anchor + "\"", pfConfDuring);
            Assert.Contains("nat-anchor \"" + Anchor + "_nat\"", pfConfDuring);
            L3CommandResult routeGet4 = await RunAsync("/sbin/route", "-n", "get", "100.64.10.2");
            Assert.True(routeGet4.Succeeded);
            Assert.True(L3MacOsSystemProbe.TryParseRouteGet(routeGet4.StandardOutput, out L3MacRouteInfo poolRoute));
            Assert.True(L3MacOsSystemProbe.IsExactPoolRoute(poolRoute, new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24)));
            Assert.Equal(tunName, poolRoute.Interface);

            // 1. Host service isolation: a TCP listener on the host must not see a connection from the tunnel,
            // including the loopback and egress addresses, even though the policy is 0.0.0.0/0 allow-all.
            L3CommandResult egressIfconfig = await IfconfigAsync(egress);
            L3MacLinkInfo? egressLink = L3MacOsSystemProbe.ParseInterfaces(egressIfconfig.StandardOutput).FirstOrDefault();
            IPAddress egressV4 = egressLink!.Addresses.First(a => a.Address.AddressFamily == AddressFamily.InterNetwork && L3MacOsSystemProbe.IsUsableEgressAddress(a.Address)).Address;
            var listener = new TcpListener(IPAddress.Any, 0);
            listener.Start();
            try
            {
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                var targets = new (IPAddress Destination, int DestinationPort, ushort SourcePort)[]
                {
                    (IPAddress.Loopback, port, 41001),
                    (egressV4, port, 41002),
                    (IPAddress.Parse("10.255.255.1"), 80, 41003),
                    (IPAddress.Parse("169.254.169.254"), 80, 41004),
                    (Lease3, port, 41005),
                };
                foreach (var target in targets)
                    await backend.TunDevice.WritePacketAsync(RawPackets.Ipv4Tcp(Lease2, target.Destination, target.SourcePort, (ushort)target.DestinationPort, 0x11223344, 0, 0x02, 64240, 64));
                await Task.Delay(600);
                Assert.False(listener.Pending(), "Host listener accepted a tunnel-originated TCP connection; TUN-to-host isolation failed.");
                byte[]? leaked = await ReadMatchingAsync(backend.TunDevice, packet =>
                {
                    if (!RawPackets.TryParseIpv4(packet, out RawPackets.Ipv4Info info) || info.Protocol != 6) return false;
                    RawPackets.TcpInfo tcp = RawPackets.ParseTcp(info.Payload);
                    return targets.Any(t => info.Source.Equals(t.Destination) && tcp.SourcePort == t.DestinationPort && tcp.DestinationPort == t.SourcePort);
                }, TimeSpan.FromMilliseconds(800));
                Assert.Null(leaked);
            }
            finally { listener.Stop(); }

            // 1b. Pool/hairpin and private/link-local/loopback ICMP destinations are dropped silently.
            foreach ((string address, int index) in new[] { ("127.0.0.1", 1), ("10.255.255.1", 2), ("169.254.169.254", 3), ("100.64.10.3", 4) })
            {
                byte[] denied = RawPackets.Ipv4IcmpEcho(Lease2, IPAddress.Parse(address), (ushort)(0x5500 + index), 1, 64);
                await backend.TunDevice.WritePacketAsync(denied);
            }
            byte[]? deniedReply = await ReadMatchingAsync(backend.TunDevice, packet =>
                RawPackets.TryParseIpv4(packet, out RawPackets.Ipv4Info info) && info.Protocol == 1 && info.Destination.Equals(Lease2) && info.Payload.Length >= 1 && info.Payload[0] == 0,
                TimeSpan.FromMilliseconds(800));
            Assert.Null(deniedReply);

            // 2. Kernel ICMP echo reply through TUN -> forward/FORMAT NAT44 -> egress -> Internet -> state -> TUN.
            ushort icmpId = 0x6102, icmpSeq = 1;
            await backend.TunDevice.WritePacketAsync(RawPackets.Ipv4IcmpEcho(Lease2, Target4, icmpId, icmpSeq, 64));
            byte[]? echoReply = await ReadMatchingAsync(backend.TunDevice, packet =>
            {
                if (!RawPackets.TryParseIpv4(packet, out RawPackets.Ipv4Info info) || info.Protocol != 1 || !info.Source.Equals(Target4) || !info.Destination.Equals(Lease2)) return false;
                if (info.Payload.Length < 8 || info.Payload[0] != 0 || info.Payload[1] != 0) return false;
                return BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(4)) == icmpId && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(6)) == icmpSeq;
            }, TimeSpan.FromSeconds(8));
            if (echoReply is null)
            {
                await DumpDiagnosticsAsync(backend, "echo");
            }
            Assert.True(echoReply is not null, "No ICMP echo reply was returned to the lease through NAT44/PF state.");

            // 3. Kernel TCP state: raw SYN from the lease receives a translated SYN-ACK from the real Internet target.
            uint clientSeq = 0x10203040;
            ushort clientPort = 40200;
            await backend.TunDevice.WritePacketAsync(RawPackets.Ipv4Tcp(Lease2, Target4, clientPort, 443, clientSeq, 0, 0x02, 64240, 64));
            byte[]? synAck = await ReadMatchingAsync(backend.TunDevice, packet =>
            {
                if (!RawPackets.TryParseIpv4(packet, out RawPackets.Ipv4Info info) || info.Protocol != 6 || !info.Source.Equals(Target4) || !info.Destination.Equals(Lease2)) return false;
                RawPackets.TcpInfo tcp = RawPackets.ParseTcp(info.Payload);
                return tcp.SourcePort == 443 && tcp.DestinationPort == clientPort && (tcp.Flags & 0x12) == 0x12 && tcp.Ack == clientSeq + 1;
            }, TimeSpan.FromSeconds(8));
            Assert.True(synAck is not null, "No translated TCP SYN-ACK was returned to the lease through PF state/NAT44.");
            RawPackets.TryParseIpv4(synAck!, out RawPackets.Ipv4Info synInfo);
            RawPackets.TcpInfo synTcp = RawPackets.ParseTcp(synInfo.Payload);
            await backend.TunDevice.WritePacketAsync(RawPackets.Ipv4Tcp(Lease2, Target4, clientPort, 443, clientSeq + 1, synTcp.Sequence + 1, 0x14, 64240, 64));

            // 4. Per-lease PF state cleanup: establish UDP states for two leases, clear only .2 and prove by readback
            // that .2 is gone, .3 remains, then clear .3 and prove both are gone.
            await backend.TunDevice.WritePacketAsync(RawPackets.Ipv4Udp(Lease2, Target4, 40301, 33434, new byte[] { 1, 2, 3, 4 }, 64));
            await backend.TunDevice.WritePacketAsync(RawPackets.Ipv4Udp(Lease3, Target4, 40302, 33434, new byte[] { 5, 6, 7, 8 }, 64));
            await WaitForStateAsync("100.64.10.2", TimeSpan.FromSeconds(4));
            await WaitForStateAsync("100.64.10.3", TimeSpan.FromSeconds(4));
            Assert.True(await backend.ClearLeaseAsync(Lease(Lease2)));
            string after2 = await PfStatesAsync();
            Assert.DoesNotContain("100.64.10.2", after2);
            Assert.Contains("100.64.10.3", after2);
            Assert.True(await backend.ClearLeaseAsync(Lease(Lease3)));
            string after3 = await PfStatesAsync();
            Assert.DoesNotContain("100.64.10.2", after3);
            Assert.DoesNotContain("100.64.10.3", after3);
            Assert.Equal(defaultBefore, await ReadDefaultSignatureAsync());
        }
        finally
        {
            if (started)
            {
                bool rolledBack = await backend.RollbackAsync();
                string? lastError = backend.LastError;
                await backend.DisposeAsync();
                Assert.True(rolledBack, "Gateway rollback failed: " + lastError);
            }
            else
            {
                await backend.DisposeAsync();
            }
        }

        Assert.Equal(originalPfConf, await File.ReadAllBytesAsync("/etc/pf.conf"));
        Assert.Equal(originalFwd4, await ReadSysctlAsync("net.inet.ip.forwarding"));
        Assert.Equal(originalFwd6, await ReadSysctlAsync("net.inet6.ip6.forwarding"));
        Assert.Equal(initialPf, await PfStatusAsync());
        Assert.Equal(defaultBefore, await ReadDefaultSignatureAsync());
        L3CommandResult finalFilter = await RunAsync("/sbin/pfctl", "-sr");
        L3CommandResult finalNat = await RunAsync("/sbin/pfctl", "-sn");
        Assert.DoesNotContain("\"" + Anchor + "\"", finalFilter.StandardOutput);
        Assert.DoesNotContain("\"" + Anchor + "_nat\"", finalNat.StandardOutput);
        L3CommandResult absentRoute = await RunAsync("/sbin/route", "-n", "get", "100.64.10.2");
        if (absentRoute.Succeeded && L3MacOsSystemProbe.TryParseRouteGet(absentRoute.StandardOutput, out L3MacRouteInfo leftover))
            Assert.False(L3MacOsSystemProbe.IsExactPoolRoute(leftover, new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24)));
        Assert.DoesNotContain(tunName!, (await IfconfigAsync("-l")).StandardOutput.Split(' ', StringSplitOptions.RemoveEmptyEntries));
    }

    [Fact]
    public async Task Real_macos_gateway_translates_kernel_icmp_errors_for_nat44()
    {
        if (!RealV4Enabled) return;
        Assert.True(OperatingSystem.IsMacOS() && Environment.IsPrivilegedProcess);

        string egress = await GetEgressAsync();
        string stateDir = Path.Combine(Path.GetTempPath(), "tsl3mac-err-" + Guid.NewGuid().ToString("N"));
        byte[] originalPfConf = await File.ReadAllBytesAsync("/etc/pf.conf");
        string originalFwd4 = await ReadSysctlAsync("net.inet.ip.forwarding");
        string originalFwd6 = await ReadSysctlAsync("net.inet6.ip6.forwarding");
        string initialPf = await PfStatusAsync();
        string defaultBefore = await ReadDefaultSignatureAsync();
        var backend = new L3MacOsGatewayBackend(V4Options(stateDir, egress));
        try
        {
            await backend.StartAsync();
            // A normal-TTL UDP datagram to a closed public port makes the remote host return an ICMPv4
            // Destination Unreachable / Port Unreachable through the real network. The PF kernel state must match
            // that error and translate BOTH the outer IPv4 destination (1.1.1.1 -> lease) and the quoted inner
            // IPv4/UDP tuple back to the lease's original tuple (lease:sourcePort -> 1.1.1.1:33434).
            byte[]? matchedError = null;
            string lastState = string.Empty;
            ushort[] sourcePorts = [40403, 40404];
            for (int attempt = 0; attempt < sourcePorts.Length && matchedError is null; attempt++)
            {
                ushort sourcePort = sourcePorts[attempt];
                await backend.TunDevice.WritePacketAsync(RawPackets.Ipv4Udp(Lease2, Target4, sourcePort, 33434, Encoding.ASCII.GetBytes("tsl3-icmp-error-probe"), 64));
                matchedError = await ReadMatchingAsync(backend.TunDevice, packet => IsTranslatedPortUnreachable(packet, sourcePort), TimeSpan.FromSeconds(5));
                lastState = await PfStatesAsync();
            }
            Assert.True(matchedError is not null,
                "No kernel-translated ICMPv4 Port Unreachable was observed for the NAT44 UDP flow; this gate is not proven. pfctl -ss:\n" + lastState);
        }
        finally
        {
            bool rolledBack = await backend.RollbackAsync();
            string? lastError = backend.LastError;
            await backend.DisposeAsync();
            Assert.True(rolledBack, "Gateway rollback failed: " + lastError);
        }
        Assert.Equal(originalPfConf, await File.ReadAllBytesAsync("/etc/pf.conf"));
        Assert.Equal(originalFwd4, await ReadSysctlAsync("net.inet.ip.forwarding"));
        Assert.Equal(originalFwd6, await ReadSysctlAsync("net.inet6.ip6.forwarding"));
        Assert.Equal(initialPf, await PfStatusAsync());
        Assert.Equal(defaultBefore, await ReadDefaultSignatureAsync());
    }

    private static bool IsTranslatedPortUnreachable(byte[] packet, ushort sourcePort)
    {
        if (!RawPackets.TryParseIpv4(packet, out RawPackets.Ipv4Info outer) || outer.Protocol != 1) return false;
        if (!outer.Source.Equals(Target4) || !outer.Destination.Equals(Lease2)) return false;
        if (outer.Payload.Length < 8 + 20) return false;
        if (outer.Payload[0] != 3 || outer.Payload[1] != 3) return false;
        if (!RawPackets.TryParseIpv4(outer.Payload[8..], out RawPackets.Ipv4Info inner)) return false;
        if (inner.Protocol != 17 || !inner.Source.Equals(Lease2) || !inner.Destination.Equals(Target4)) return false;
        if (inner.Payload.Length < 8) return false;
        return BinaryPrimitives.ReadUInt16BigEndian(inner.Payload.AsSpan(0)) == sourcePort
            && BinaryPrimitives.ReadUInt16BigEndian(inner.Payload.AsSpan(2)) == 33434;
    }

    private static bool IsProbeUdp(byte[] packet, ushort sourcePort)
    {
        if (!RawPackets.TryParseIpv4(packet, out RawPackets.Ipv4Info info) || info.Protocol != 17 || info.Payload.Length < 8) return false;
        return BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(0)) == sourcePort
            && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == 33434;
    }

    [SupportedOSPlatform("macos")]
    private static async Task<byte[]?> ReadMatchingMacTunAsync(MacOsUtunDevice tun, Func<byte[], bool> predicate, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        byte[] buffer = new byte[4096];
        try
        {
            while (!cts.IsCancellationRequested)
            {
                int count = await tun.ReadPacketAsync(buffer, cts.Token);
                if (count <= 0) return null;
                byte[] packet = buffer.AsSpan(0, count).ToArray();
                if (predicate(packet)) return packet;
            }
        }
        catch (OperationCanceledException)
        {
        }
        return null;
    }

    [Fact]
    [SupportedOSPlatform("macos")]
    public async Task Real_macos_gateway_if_bound_state_not_admitted_on_second_interface()
    {
        if (!RealV4Enabled) return;
        Assert.True(OperatingSystem.IsMacOS() && Environment.IsPrivilegedProcess);
        Assert.True(OperatingSystem.IsMacOSVersionAtLeast(14));

        string egress = await GetEgressAsync();
        string stateDir = Path.Combine(Path.GetTempPath(), "tsl3mac-ifbound-" + Guid.NewGuid().ToString("N"));
        byte[] originalPfConf = await File.ReadAllBytesAsync("/etc/pf.conf");
        string originalFwd4 = await ReadSysctlAsync("net.inet.ip.forwarding");
        string originalFwd6 = await ReadSysctlAsync("net.inet6.ip6.forwarding");
        string initialPf = await PfStatusAsync();
        string defaultBefore = await ReadDefaultSignatureAsync();
        var backend = new L3MacOsGatewayBackend(V4Options(stateDir, egress));
        MacOsUtunDevice? second = null;
        string? secondName = null;
        bool secondRouteAdded = false;
        const ushort sourcePort = 40410;
        try
        {
            await backend.StartAsync();
            // 1. Create a real PF state on the configured egress for lease:40410 -> 1.1.1.1:33434 and prove the flow
            //    works there (kernel-translated ICMPv4 Port Unreachable returned to the lease).
            await backend.TunDevice.WritePacketAsync(RawPackets.Ipv4Udp(Lease2, Target4, sourcePort, 33434, Encoding.ASCII.GetBytes("tsl3-if-bound-probe"), 64));
            await WaitForStateAsync("100.64.10.2:" + sourcePort, TimeSpan.FromSeconds(5));
            byte[]? baselineError = await ReadMatchingAsync(backend.TunDevice, packet => IsTranslatedPortUnreachable(packet, sourcePort), TimeSpan.FromSeconds(6));
            Assert.True(baselineError is not null, "Baseline ICMPv4 Port Unreachable was not translated on the egress before the second-interface probe.");

            // 2. Open an independent second utun and route only the test target /32 through it. No default route is
            //    changed; the route is removed and the utun disposed in finally.
            second = MacOsUtunDevice.Open();
            secondName = second.InterfaceName;
            Assert.False(string.Equals(secondName, backend.TunDevice.Name, StringComparison.Ordinal));
            Assert.False(string.Equals(secondName, egress, StringComparison.Ordinal));
            L3CommandResult configured = await IfconfigAsync(secondName, "mtu", "1500", "up");
            Assert.True(configured.Succeeded, "Could not bring up second probe utun: " + configured.StandardError);
            configured = await IfconfigAsync(secondName, "inet", "100.64.20.1/32", "100.64.20.1", "up");
            Assert.True(configured.Succeeded, "Could not assign an address to second probe utun: " + configured.StandardError);
            L3CommandResult added = await RunAsync("/sbin/route", "-n", "add", "-net", Target4 + "/32", "-interface", secondName);
            Assert.True(added.Succeeded, "Could not add host route via second probe utun: " + added.StandardError);
            secondRouteAdded = true;
            L3CommandResult routed = await RunAsync("/sbin/route", "-n", "get", Target4.ToString());
            Assert.True(routed.Succeeded && L3MacOsSystemProbe.TryParseRouteGet(routed.StandardOutput, out L3MacRouteInfo routeInfo)
                && routeInfo.Interface == secondName, "Target was not routed via second probe utun: " + routed.StandardOutput);

            // 3. Replay the exact state tuple toward the second interface. PF state lookup happens before anchor rules;
            //    with a floating state the datagram would be admitted/NAT-translated on second. With the generated
            //    if-bound state rule it must not match on second and the pool outbound block silently drops it.
            await backend.TunDevice.WritePacketAsync(RawPackets.Ipv4Udp(Lease2, Target4, sourcePort, 33434, Encoding.ASCII.GetBytes("tsl3-if-bound-probe"), 64));
            byte[]? leaked = await ReadMatchingMacTunAsync(second, packet => IsProbeUdp(packet, sourcePort), TimeSpan.FromMilliseconds(1500));
            Assert.True(leaked is null, $"PF state created on {egress} was admitted on second interface {secondName} (floating-state leak): "
                + (leaked is null ? "" : Convert.ToHexString(leaked.AsSpan(0, Math.Min(leaked.Length, 60)))));

            // 4. Restore egress routing for the target: the same if-bound state on the original egress must still admit
            //    the flow and return the kernel-translated Port Unreachable.
            L3CommandResult removed = await RunAsync("/sbin/route", "-n", "delete", "-net", Target4 + "/32", "-interface", secondName);
            Assert.True(removed.Succeeded, "Could not remove second-interface host route: " + removed.StandardError);
            secondRouteAdded = false;
            await backend.TunDevice.WritePacketAsync(RawPackets.Ipv4Udp(Lease2, Target4, sourcePort, 33434, Encoding.ASCII.GetBytes("tsl3-if-bound-probe"), 64));
            byte[]? afterError = await ReadMatchingAsync(backend.TunDevice, packet => IsTranslatedPortUnreachable(packet, sourcePort), TimeSpan.FromSeconds(6));
            Assert.True(afterError is not null, "The if-bound state on the configured egress did not admit the flow after routing for the target returned to that egress.");
        }
        finally
        {
            if (secondRouteAdded && secondName is not null)
                _ = await RunAsync("/sbin/route", "-n", "delete", "-net", Target4 + "/32", "-interface", secondName);
            if (second is not null) await second.DisposeAsync();
            bool rolledBack = await backend.RollbackAsync();
            string? lastError = backend.LastError;
            await backend.DisposeAsync();
            Assert.True(rolledBack, "Gateway rollback failed: " + lastError);
        }
        Assert.Equal(originalPfConf, await File.ReadAllBytesAsync("/etc/pf.conf"));
        Assert.Equal(originalFwd4, await ReadSysctlAsync("net.inet.ip.forwarding"));
        Assert.Equal(originalFwd6, await ReadSysctlAsync("net.inet6.ip6.forwarding"));
        Assert.Equal(initialPf, await PfStatusAsync());
        Assert.Equal(defaultBefore, await ReadDefaultSignatureAsync());
    }

    private static async Task DumpDiagnosticsAsync(L3MacOsGatewayBackend backend, string tag)
    {
        try
        {
            var states = await RunAsync("/sbin/pfctl", "-ss");
            var verbose = await RunAsync("/sbin/pfctl", "-a", Anchor, "-v", "-sr");
            var route = await RunAsync("/sbin/route", "-n", "get", "100.64.10.2");
            var netstat = await RunAsync("/usr/sbin/netstat", "-rn", "-f", "inet");
            Console.WriteLine($"=== DIAG {tag} pfctl -ss ===\n{states.StandardOutput}\n{states.StandardError}");
            Console.WriteLine($"=== DIAG {tag} pfctl -vs ===\n{verbose.StandardOutput}\n{verbose.StandardError}");
            Console.WriteLine($"=== DIAG {tag} route get ===\n{route.StandardOutput}\n{route.StandardError}");
            Console.WriteLine($"=== DIAG {tag} netstat ===\n{netstat.StandardOutput}");
            var ifc = await IfconfigAsync(backend.TunDevice.Name);
            Console.WriteLine($"=== DIAG {tag} ifconfig ===\n{ifc.StandardOutput}");
            string egress = await GetEgressAsync();
            using var tcpdump = new Process
            {
                StartInfo = new ProcessStartInfo("/usr/sbin/tcpdump", $"-ni {egress} -l -c 8 host 1.1.1.1")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                },
            };
            tcpdump.Start();
            Task<string> dumpOut = tcpdump.StandardOutput.ReadToEndAsync();
            Task<string> dumpErr = tcpdump.StandardError.ReadToEndAsync();
            await Task.Delay(400);
            await backend.TunDevice.WritePacketAsync(RawPackets.Ipv4IcmpEcho(Lease2, Target4, 0x7777, 7, 64));
            await Task.Delay(1800);
            if (!tcpdump.HasExited) tcpdump.Kill(entireProcessTree: true);
            Console.WriteLine($"=== DIAG {tag} tcpdump ===\n{await dumpOut}\n{await dumpErr}");
            var states2 = await RunAsync("/sbin/pfctl", "-ss");
            Console.WriteLine($"=== DIAG {tag} pfctl -ss after tcpdump probe ===\n{states2.StandardOutput}");
        }
        catch (Exception ex) { Console.WriteLine("DIAG failed: " + ex); }
    }

    private static async Task<byte[]?> ReadMatchingAsync(IL3TunDevice tun, Func<byte[], bool> predicate, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        byte[] buffer = new byte[4096];
        bool debug = Environment.GetEnvironmentVariable("TSUBASHARP_L3_MACOS_GATEWAY_DEBUG") == "1";
        try
        {
            while (!cts.IsCancellationRequested)
            {
                int count = await tun.ReadPacketAsync(buffer, cts.Token);
                if (count <= 0) return null;
                byte[] packet = buffer.AsSpan(0, count).ToArray();
                if (debug)
                {
                    string summary = $"len={count} ver={packet[0] >> 4}";
                    if (RawPackets.TryParseIpv4(packet, out RawPackets.Ipv4Info diag))
                        summary += $" ipv4 {diag.Source}->{diag.Destination} proto={diag.Protocol} ttl={diag.Ttl} payload0={(diag.Payload.Length > 0 ? diag.Payload[0] : -1)}";
                    Console.WriteLine("TUN RX " + summary);
                }
                if (predicate(packet)) return packet;
            }
        }
        catch (OperationCanceledException)
        {
        }
        return null;
    }
}

internal static class RawPackets
{
    internal readonly record struct Ipv4Info(IPAddress Source, IPAddress Destination, byte Protocol, byte Ttl, byte[] Payload);
    internal readonly record struct TcpInfo(ushort SourcePort, ushort DestinationPort, uint Sequence, uint Ack, byte Flags, byte[] Payload);
    internal readonly record struct UdpInfo(ushort SourcePort, ushort DestinationPort, byte[] Payload);

    internal static bool TryParseIpv4(byte[] packet, out Ipv4Info info)
    {
        info = default;
        if (packet.Length < 20 || (packet[0] >> 4) != 4) return false;
        int ihl = (packet[0] & 0x0F) * 4;
        int total = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(2));
        if (ihl < 20 || total < ihl || total > packet.Length) return false;
        info = new Ipv4Info(
            new IPAddress(packet.AsSpan(12, 4)), new IPAddress(packet.AsSpan(16, 4)), packet[9], packet[8], packet.AsSpan(ihl, total - ihl).ToArray());
        return true;
    }

    internal static TcpInfo ParseTcp(byte[] payload)
    {
        int header = Math.Max(20, (payload[12] >> 4) * 4);
        return new TcpInfo(
            BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(0)), BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(2)),
            BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(4)), BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(8)),
            payload[13], payload.AsSpan(Math.Min(header, payload.Length)).ToArray());
    }

    internal static UdpInfo ParseUdp(byte[] payload) => new(
        BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(0)), BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(2)), payload.AsSpan(8).ToArray());

    private static ushort Checksum(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        for (int i = 0; i < data.Length; i += 2)
        {
            uint word = data[i];
            if (i + 1 < data.Length) word = (word << 8) | data[i + 1];
            else word <<= 8;
            sum += word;
        }
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static byte[] PseudoV4(IPAddress src, IPAddress dst, byte protocol, int length)
    {
        byte[] pseudo = new byte[12 + length];
        src.GetAddressBytes().CopyTo(pseudo, 0);
        dst.GetAddressBytes().CopyTo(pseudo, 4);
        pseudo[9] = protocol;
        BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(10), (ushort)length);
        return pseudo;
    }

    internal static byte[] Ipv4(IPAddress src, IPAddress dst, byte protocol, byte ttl, byte[] payload, bool df = true)
    {
        byte[] packet = new byte[20 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), (ushort)packet.Length);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), (ushort)(Environment.TickCount & 0xFFFF));
        packet[6] = df ? (byte)0x40 : (byte)0;
        packet[8] = ttl;
        packet[9] = protocol;
        src.GetAddressBytes().CopyTo(packet, 12);
        dst.GetAddressBytes().CopyTo(packet, 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10), Checksum(packet.AsSpan(0, 20)));
        payload.CopyTo(packet, 20);
        return packet;
    }

    internal static byte[] Ipv4IcmpEcho(IPAddress src, IPAddress dst, ushort id, ushort sequence, byte ttl)
    {
        byte[] icmp = new byte[8 + 16];
        icmp[0] = 8;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4), id);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6), sequence);
        for (int i = 8; i < icmp.Length; i++) icmp[i] = (byte)(i * 7 + 3);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2), Checksum(icmp));
        return Ipv4(src, dst, 1, ttl, icmp);
    }

    internal static byte[] Ipv4Udp(IPAddress src, IPAddress dst, ushort sourcePort, ushort destinationPort, byte[] payload, byte ttl)
    {
        byte[] udp = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(0), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4), (ushort)udp.Length);
        payload.CopyTo(udp, 8);
        return Ipv4(src, dst, 17, ttl, udp);
    }

    internal static byte[] Ipv4Tcp(IPAddress src, IPAddress dst, ushort sourcePort, ushort destinationPort, uint sequence, uint ack, byte flags, ushort window, byte ttl)
    {
        byte[] tcp = new byte[20];
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(0), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(2), destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(4), sequence);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(8), ack);
        tcp[12] = 0x50;
        tcp[13] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(14), window);
        byte[] pseudo = PseudoV4(src, dst, 6, tcp.Length);
        tcp.CopyTo(pseudo, 12);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(16), Checksum(pseudo));
        return Ipv4(src, dst, 6, ttl, tcp);
    }
}
