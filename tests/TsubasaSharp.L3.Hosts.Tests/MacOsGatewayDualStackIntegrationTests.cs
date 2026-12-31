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

[CollectionDefinition("MacOsGatewayRealKernel", DisableParallelization = true)]
public sealed class MacOsGatewayRealKernelCollection
{
}

/// <summary>
/// Real macOS dual-stack kernel gate. Every test returns unless TSUBASHARP_L3_MACOS_GATEWAY_TEST=1 and the process is
/// root on macOS 14+. The harness owns a second utun as a controlled upstream egress, assigns documentation/global
/// addresses to it, adds ONLY host routes for the two target addresses and never touches any default route. The
/// production macOS backend forwards/NATs the traffic; the harness only plays the remote host/router (echo replies,
/// TCP SYN-ACKs, and upstream ICMP errors). The only user-space ICMP in the product is the root-authorized, bounded
/// IPv4 PMTU fallback (RFC 792 type 3 code 4 for oversized DF lease packets); NAT and all other ICMP are kernel/PF.
/// </summary>
[Collection("MacOsGatewayRealKernel")]
[SupportedOSPlatform("macos")]
public sealed partial class MacOsGatewayDualStackIntegrationTests
{
    private const string Anchor = "tsl3gate";
    private static readonly IPAddress Lease2V4 = IPAddress.Parse("100.64.10.2");
    private static readonly IPAddress Lease3V4 = IPAddress.Parse("100.64.10.3");
    private static readonly IPAddress GatewayV4 = IPAddress.Parse("100.64.10.1");
    private static readonly IPAddress Lease2V6 = IPAddress.Parse("fd00:10::2");
    private static readonly IPAddress Lease3V6 = IPAddress.Parse("fd00:10::3");
    private static readonly IPAddress GatewayV6 = IPAddress.Parse("fd00:10::1");
    private static readonly IPAddress EgressV4 = IPAddress.Parse("192.0.2.10");
    private static readonly IPAddress EgressV6 = IPAddress.Parse("2001:db8:eeee::1");
    private static readonly IPAddress TargetV4 = IPAddress.Parse("1.1.1.1");
    private static readonly IPAddress TargetV6 = IPAddress.Parse("2606:4700:4700::1111");
    private static readonly L3ProcessCommandRunner Runner = new();

    private static bool RealGateEnabled => Environment.GetEnvironmentVariable("TSUBASHARP_L3_MACOS_GATEWAY_TEST") == "1";

    private static async Task<L3CommandResult> RunAsync(string executable, params string[] args) => await Runner.RunAsync(executable, args);

    private static async Task RunOkAsync(string what, string executable, params string[] args)
    {
        L3CommandResult result = await RunAsync(executable, args);
        Assert.True(result.Succeeded, what + " failed: exit " + result.ExitCode + " stderr=" + result.StandardError + " stdout=" + result.StandardOutput);
    }

    private static async Task<string> ReadDefaultSignatureAsync(bool ipv6)
    {
        L3CommandResult result = await RunAsync("/sbin/route", ipv6 ? ["-n", "get", "-inet6", "default"] : ["-n", "get", "default"]);
        if (L3MacOsSystemProbe.IsMissingRouteOutput(result.StandardError + "\n" + result.StandardOutput)) return "<absent>";
        if (!result.Succeeded)
            throw new Xunit.Sdk.XunitException("default route read failed: " + result.StandardError);
        if (!L3MacOsSystemProbe.TryParseRouteGet(result.StandardOutput, out L3MacRouteInfo info) || info.Destination != "default")
            throw new Xunit.Sdk.XunitException("could not parse default route: " + result.StandardOutput + " stderr=" + result.StandardError);
        return (info.Gateway ?? string.Empty) + "|" + (info.Interface ?? string.Empty);
    }

    private static async Task<string> ReadSysctlAsync(string key)
    {
        L3CommandResult result = await RunAsync("/usr/sbin/sysctl", "-n", key);
        return result.Succeeded ? result.StandardOutput.Trim() : "ERROR:" + result.StandardError.Trim();
    }

    private static async Task<string> PfStatusAsync()
    {
        L3CommandResult result = await RunAsync("/sbin/pfctl", "-si");
        Match match = Regex.Match(result.StandardOutput + "\n" + result.StandardError, "Status:\\s*(Enabled|Disabled)\\b");
        return match.Success ? match.Groups[1].Value : "Unknown";
    }

    private static async Task<string> PfStatesAsync()
    {
        L3CommandResult result = await RunAsync("/sbin/pfctl", "-ss");
        Assert.True(result.Succeeded, "pfctl -ss failed: " + result.StandardError);
        return result.StandardOutput;
    }

    private static async Task WaitForPfStateAsync(string token, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        string output = string.Empty;
        while (sw.Elapsed < timeout)
        {
            output = await PfStatesAsync();
            if (output.Contains(token, StringComparison.Ordinal)) return;
            await Task.Delay(100);
        }
        throw new Xunit.Sdk.XunitException($"PF state token '{token}' did not appear within {timeout.TotalSeconds:0}s. Last pfctl -ss:\n{output}");
    }

    private static L3PolicyTable AllowAllDualStack() => L3PolicyTable.Create([
        new L3PolicyRule(new L3IpPrefix(IPAddress.Any, 0), L3TransportProtocols.Tcp | L3TransportProtocols.Udp | L3TransportProtocols.Icmp, L3PortRange.Any),
        new L3PolicyRule(new L3IpPrefix(IPAddress.IPv6Any, 0), L3TransportProtocols.Tcp | L3TransportProtocols.Udp | L3TransportProtocols.Icmpv6, L3PortRange.Any),
    ]);

    private static L3LeaseOptions DualLeaseOptions() => new()
    {
        EnabledFamilies = L3AddressFamilies.All,
        Ipv4Pool = new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24),
        Ipv4Gateway = GatewayV4,
        Ipv6Pool = new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64),
        Ipv6Gateway = GatewayV6,
        MaxSessions = 4,
        Mtu = 1500,
        TtlSeconds = 60,
    };

    private static L3MacOsGatewayOptions DualOptions(string stateDir, string egress) => new()
    {
        StateDirectory = stateDir,
        EgressInterface = egress,
        TunName = "auto",
        PfAnchorName = Anchor,
        LeaseOptions = DualLeaseOptions(),
        Policy = AllowAllDualStack(),
        PfConfPath = "/etc/pf.conf",
    };

    private static L3LeaseSnapshot LeaseV6(IPAddress address) => new(
        1, L3LeaseState.Active, L3AddressFamilies.IPv6, 1500, 60, IPAddress.Any, address, TimeSpan.Zero, TimeSpan.FromSeconds(60));

    private sealed class DualStackHarness : IAsyncDisposable
    {
        public MacOsUtunDevice Egress = null!;
        public string EgressName = string.Empty;
        public string StateDirectory = string.Empty;
        public L3MacOsGatewayBackend Backend = null!;
        public bool Route4Added;
        public bool Route6Added;
        public bool Started;
        public readonly List<string> CleanupErrors = [];

        public static async Task<DualStackHarness> StartAsync(int egressMtu)
        {
            var h = new DualStackHarness();
            try
            {
                h.Egress = MacOsUtunDevice.Open();
                h.EgressName = h.Egress.InterfaceName;
                Assert.Matches("^utun[0-9]+$", h.EgressName);
                await RunOkAsync("configure egress MTU", "/sbin/ifconfig", h.EgressName, "mtu", egressMtu.ToString(System.Globalization.CultureInfo.InvariantCulture), "up");
                await RunOkAsync("configure egress IPv4", "/sbin/ifconfig", h.EgressName, "inet", EgressV4 + "/32", EgressV4.ToString(), "up");
                await RunOkAsync("configure egress IPv6", "/sbin/ifconfig", h.EgressName, "inet6", EgressV6 + "/128", "up");
                await WaitForEgressIpv6PreferredAsync(h.EgressName);
                await RunOkAsync("add target IPv4 host route", "/sbin/route", "-n", "add", "-net", TargetV4 + "/32", "-interface", h.EgressName);
                h.Route4Added = true;
                await RunOkAsync("add target IPv6 host route", "/sbin/route", "-n", "add", "-inet6", TargetV6 + "/128", "-interface", h.EgressName);
                h.Route6Added = true;
                await AssertRouteViaAsync(TargetV4.ToString(), false, h.EgressName);
                await AssertRouteViaAsync(TargetV6.ToString(), true, h.EgressName);
                h.StateDirectory = Path.Combine(Path.GetTempPath(), "tsl3mac-v6-" + Guid.NewGuid().ToString("N"));
                h.Backend = new L3MacOsGatewayBackend(DualOptions(h.StateDirectory, h.EgressName));
                await h.Backend.StartAsync();
                h.Started = true;
                return h;
            }
            catch
            {
                await h.DisposeAsync();
                throw;
            }
        }

        public async ValueTask DisposeAsync()
        {
            try
            {
                if (Backend is not null)
                {
                    try
                    {
                        if (Started) _ = await Backend.RollbackAsync();
                    }
                    catch (Exception ex) { CleanupErrors.Add("backend rollback: " + ex.Message); }
                    try { await Backend.DisposeAsync(); }
                    catch (Exception ex) { CleanupErrors.Add("backend dispose: " + ex.Message); }
                    Started = false;
                }
            }
            finally
            {
                if (Route4Added)
                {
                    L3CommandResult deleted = await RunAsync("/sbin/route", "-n", "delete", "-net", TargetV4 + "/32", "-interface", EgressName);
                    if (!deleted.Succeeded) CleanupErrors.Add("delete IPv4 target route: " + deleted.StandardError + deleted.StandardOutput);
                    Route4Added = false;
                }
                if (Route6Added)
                {
                    L3CommandResult deleted = await RunAsync("/sbin/route", "-n", "delete", "-inet6", TargetV6 + "/128", "-interface", EgressName);
                    if (!deleted.Succeeded) CleanupErrors.Add("delete IPv6 target route: " + deleted.StandardError + deleted.StandardOutput);
                    Route6Added = false;
                }
                if (Egress is not null)
                {
                    try { await Egress.DisposeAsync(); }
                    catch (Exception ex) { CleanupErrors.Add("egress dispose: " + ex.Message); }
                }
                foreach (string error in CleanupErrors) Console.WriteLine("HARNESS CLEANUP ERROR: " + error);
            }
        }
    }

    private static async Task WaitForEgressIpv6PreferredAsync(string iface)
    {
        // DAD on a fresh utun takes roughly a second; PF's nat66 source selection needs a preferred
        // (not tentative) egress address, so wait for the kernel to finish DAD before apply.
        DateTime deadline = DateTime.UtcNow.AddSeconds(8);
        string output = string.Empty;
        while (DateTime.UtcNow < deadline)
        {
            L3CommandResult result = await RunAsync("/sbin/ifconfig", iface);
            output = result.StandardOutput;
            if (result.Succeeded && output.Contains(EgressV6 + " prefixlen 128", StringComparison.Ordinal)
                && !output.Contains("tentative", StringComparison.OrdinalIgnoreCase)) return;
            await Task.Delay(100);
        }
        throw new Xunit.Sdk.XunitException("Egress IPv6 address did not become preferred: " + output);
    }

    private static async Task AssertRouteViaAsync(string destination, bool ipv6, string expectedInterface)
    {
        L3CommandResult result = await RunAsync("/sbin/route", ipv6 ? ["-n", "get", "-inet6", destination] : ["-n", "get", destination]);
        Assert.True(result.Succeeded, $"route get {destination} failed: {result.StandardError}");
        Assert.True(L3MacOsSystemProbe.TryParseRouteGet(result.StandardOutput, out L3MacRouteInfo info), "could not parse route get: " + result.StandardOutput);
        Assert.Equal(expectedInterface, info.Interface);
    }

    private static async Task AssertPoolRouteAbsentAsync(string destination, bool ipv6, L3IpPrefix pool)
    {
        L3CommandResult result = await RunAsync("/sbin/route", ipv6 ? ["-n", "get", "-inet6", destination] : ["-n", "get", destination]);
        if (result.Succeeded && L3MacOsSystemProbe.TryParseRouteGet(result.StandardOutput, out L3MacRouteInfo info))
            Assert.False(L3MacOsSystemProbe.IsExactPoolRoute(info, pool), $"owned route {pool} is still present via {info.Interface}");
    }

    [Fact]
    public async Task Real_macos_gateway_dual_stack_nat66_icmpv6_tcp_udp_mss_and_cleanup()
    {
        if (!RealGateEnabled) return;
        Assert.True(OperatingSystem.IsMacOS(), "Real test requires macOS.");
        Assert.True(Environment.IsPrivilegedProcess, "Real test requires root (sudo).");
        Assert.True(OperatingSystem.IsMacOSVersionAtLeast(14), "Real test requires macOS 14+.");

        byte[] originalPfConf = await File.ReadAllBytesAsync("/etc/pf.conf");
        string originalFwd4 = await ReadSysctlAsync("net.inet.ip.forwarding");
        string originalFwd6 = await ReadSysctlAsync("net.inet6.ip6.forwarding");
        string initialPf = await PfStatusAsync();
        string default4Before = await ReadDefaultSignatureAsync(false);
        string default6Before = await ReadDefaultSignatureAsync(true);

        DualStackHarness h = await DualStackHarness.StartAsync(egressMtu: 1280);
        string? tunName = null;
        try
        {
            Assert.Equal(L3GatewayBackendState.Running, h.Backend.State);
            tunName = h.Backend.TunDevice.Name;
            Assert.NotEqual(h.EgressName, tunName);
            Assert.Equal("1", await ReadSysctlAsync("net.inet.ip.forwarding"));
            Assert.Equal("1", await ReadSysctlAsync("net.inet6.ip6.forwarding"));
            Assert.Equal(default4Before, await ReadDefaultSignatureAsync(false));
            Assert.Equal(default6Before, await ReadDefaultSignatureAsync(true));
            string pfConfDuring = await File.ReadAllTextAsync("/etc/pf.conf");
            Assert.Contains("scrub-anchor \"" + Anchor + "_scrub\"", pfConfDuring);
            Assert.Contains("nat-anchor \"" + Anchor + "_nat\"", pfConfDuring);
            Assert.Contains("anchor \"" + Anchor + "\"", pfConfDuring);
            L3CommandResult poolRoute6 = await RunAsync("/sbin/route", "-n", "get", "-inet6", "fd00:10::2");
            Assert.True(poolRoute6.Succeeded && L3MacOsSystemProbe.TryParseRouteGet(poolRoute6.StandardOutput, out L3MacRouteInfo poolInfo6)
                && L3MacOsSystemProbe.IsExactPoolRoute(poolInfo6, new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64)) && poolInfo6.Interface == tunName,
                "IPv6 pool was not routed exactly via the owned utun: " + poolRoute6.StandardOutput);

            // 1. Mandatory IPv6 destination drops precede the allow-all policy: host self (loopback, egress address),
            //    pool peer, link-local and private ULA must not reach a host listener or emit any packet.
            var listener = new TcpListener(IPAddress.IPv6Any, 0);
            listener.Start();
            try
            {
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                IPAddress[] deniedDestinations = [IPAddress.IPv6Loopback, EgressV6, Lease3V6, IPAddress.Parse("fd00:abcd::1"), IPAddress.Parse("fe80::1")];
                ushort sourcePort = 42000;
                foreach (IPAddress destination in deniedDestinations)
                {
                    await h.Backend.TunDevice.WritePacketAsync(DualStackPackets.Ipv6Tcp(Lease2V6, destination, sourcePort++, (ushort)port, 0x11223344, 0, 0x02, 64240, 64));
                }
                for (int i = 0; i < deniedDestinations.Length; i++)
                {
                    await h.Backend.TunDevice.WritePacketAsync(DualStackPackets.Ipv6IcmpEcho(Lease2V6, deniedDestinations[i], (ushort)(0x6600 + i), 1, 64));
                }
                await Task.Delay(700);
                Assert.False(listener.Pending(), "IPv6 host listener accepted a tunnel-originated TCP connection; TUN-to-host isolation failed.");
                byte[]? deniedReply = await ReadMatchingTunAsync(h.Backend.TunDevice, packet =>
                    DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info) && info.Destination.Equals(Lease2V6)
                    && info.NextHeader == 58 && info.Payload.Length >= 1 && (info.Payload[0] == 129 || info.Payload[0] == 1 || info.Payload[0] == 3), TimeSpan.FromMilliseconds(800));
                Assert.Null(deniedReply);
                byte[]? deniedLeak = await ReadMatchingMacTunAsync(h.Egress, packet =>
                    DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info) && deniedDestinations.Any(d => d.Equals(info.Destination)), TimeSpan.FromMilliseconds(500));
                Assert.Null(deniedLeak);
            }
            finally { listener.Stop(); }

            // 2. Kernel ICMPv6 echo through TUN -> forward/NAT66 -> egress utun; upstream echo reply translated back.
            ushort echoId = 0x6202, echoSeq = 7;
            await h.Backend.TunDevice.WritePacketAsync(DualStackPackets.Ipv6IcmpEcho(Lease2V6, TargetV6, echoId, echoSeq, 64));
            byte[]? wireEcho = await ReadMatchingMacTunAsync(h.Egress, packet => PacketMatchesEgressIpv6(packet, TargetV6, 58, p => p.Length >= 8 && p[0] == 128), TimeSpan.FromSeconds(4));
            Assert.True(wireEcho is not null, "NAT66 ICMPv6 echo request was not emitted on the controlled egress; pfctl -ss:\n" + await PfStatesAsync());
            Assert.True(DualStackPackets.TryParseIpv6(wireEcho!, out DualStackPackets.Ipv6Info wireEchoInfo));
            Console.WriteLine($"NAT66 echo egress src={wireEchoInfo.Source} dst={wireEchoInfo.Destination} id=0x{BinaryPrimitives.ReadUInt16BigEndian(wireEchoInfo.Payload.AsSpan(4)):x4}");
            Assert.False(wireEchoInfo.Source.Equals(Lease2V6), "NAT66 did not translate the IPv6 lease source address.");
            ushort translatedEchoId = BinaryPrimitives.ReadUInt16BigEndian(wireEchoInfo.Payload.AsSpan(4));
            await h.Egress.WritePacketAsync(DualStackPackets.Ipv6IcmpEchoReply(TargetV6, wireEchoInfo.Source, translatedEchoId, echoSeq, 64));
            byte[]? tunEcho = await ReadMatchingTunAsync(h.Backend.TunDevice, packet =>
            {
                if (!DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info) || info.NextHeader != 58 || !info.Source.Equals(TargetV6) || !info.Destination.Equals(Lease2V6)) return false;
                return info.Payload.Length >= 8 && info.Payload[0] == 129 && info.Payload[1] == 0
                    && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(4)) == echoId && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(6)) == echoSeq;
            }, TimeSpan.FromSeconds(4));
            Assert.True(tunEcho is not null, "No NAT66-translated ICMPv6 echo reply returned to the lease.");

            // 3. NAT66 UDP request/reply, proving stateful translation in both directions.
            byte[] v6ProbePayload = Encoding.ASCII.GetBytes("tsl3-v6-udp");
            await h.Backend.TunDevice.WritePacketAsync(DualStackPackets.Ipv6Udp(Lease2V6, TargetV6, 40500, 33434, v6ProbePayload, 64));
            byte[]? wireUdp = await ReadMatchingMacTunAsync(h.Egress, packet => PacketMatchesEgressIpv6(packet, TargetV6, 17, p => p.Length >= 8 && BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(2)) == 33434), TimeSpan.FromSeconds(4));
            Assert.True(wireUdp is not null, "NAT66 UDP datagram was not emitted on the controlled egress; pfctl -ss:\n" + await PfStatesAsync());
            Assert.True(DualStackPackets.TryParseIpv6(wireUdp!, out DualStackPackets.Ipv6Info wireUdpInfo));
            DualStackPackets.UdpInfo wireUdpHeader = DualStackPackets.ParseUdp(wireUdpInfo.Payload);
            // PF NAT66 may remap the UDP source port; the reply and stateful translation use the wire port.
            Assert.NotEqual((ushort)0, wireUdpHeader.SourcePort);
            Assert.Equal((ushort)33434, wireUdpHeader.DestinationPort);
            Assert.False(wireUdpInfo.Source.Equals(Lease2V6));
            Assert.Equal(v6ProbePayload, wireUdpHeader.Payload);
            await h.Egress.WritePacketAsync(DualStackPackets.Ipv6Udp(TargetV6, wireUdpInfo.Source, 33434, wireUdpHeader.SourcePort, Encoding.ASCII.GetBytes("tsl3-v6-reply"), 64));
            byte[]? tunUdpReply = await ReadMatchingTunAsync(h.Backend.TunDevice, packet =>
            {
                if (!DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info) || info.NextHeader != 17 || !info.Source.Equals(TargetV6) || !info.Destination.Equals(Lease2V6) || info.Payload.Length < 8) return false;
                DualStackPackets.UdpInfo udp = DualStackPackets.ParseUdp(info.Payload);
                return udp.SourcePort == 33434 && udp.DestinationPort == 40500 && Encoding.ASCII.GetString(udp.Payload) == "tsl3-v6-reply";
            }, TimeSpan.FromSeconds(4));
            Assert.True(tunUdpReply is not null, "No NAT66-translated IPv6 UDP reply returned to the lease.");

            // 4. NAT66 TCP handshake + outbound/inbound MSS clamp at egress MTU 1280 (IPv6 clamp 1220).
            uint v6ClientSeq = 0x10203040;
            await h.Backend.TunDevice.WritePacketAsync(DualStackPackets.Ipv6Tcp(Lease2V6, TargetV6, 40600, 443, v6ClientSeq, 0, 0x02, 64240, 64, mss: 1460));
            byte[]? wireV6Syn = await ReadMatchingMacTunAsync(h.Egress, packet => PacketMatchesEgressIpv6(packet, TargetV6, 6, p => p.Length >= 20 && BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(2)) == 443 && (p[13] & 0x02) != 0), TimeSpan.FromSeconds(4));
            Assert.True(wireV6Syn is not null, "NAT66 TCP SYN was not emitted on the controlled egress; pfctl -ss:\n" + await PfStatesAsync());
            Assert.True(DualStackPackets.TryParseIpv6(wireV6Syn!, out DualStackPackets.Ipv6Info wireV6SynInfo));
            DualStackPackets.TcpInfo wireV6Transport = DualStackPackets.ParseTcp(wireV6SynInfo.Payload);
            Assert.False(wireV6SynInfo.Source.Equals(Lease2V6));
            Assert.Equal((ushort?)1220, wireV6Transport.Mss);
            await h.Egress.WritePacketAsync(DualStackPackets.Ipv6Tcp(TargetV6, wireV6SynInfo.Source, 443, wireV6Transport.SourcePort, 0x55667788, v6ClientSeq + 1, 0x12, 64240, 64, mss: 1440));
            byte[]? tunV6SynAck = await ReadMatchingTunAsync(h.Backend.TunDevice, packet =>
            {
                if (!DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info) || info.NextHeader != 6 || !info.Source.Equals(TargetV6) || !info.Destination.Equals(Lease2V6) || info.Payload.Length < 20) return false;
                DualStackPackets.TcpInfo tcp = DualStackPackets.ParseTcp(info.Payload);
                return tcp.SourcePort == 443 && tcp.DestinationPort == 40600 && (tcp.Flags & 0x12) == 0x12 && tcp.Ack == v6ClientSeq + 1 && tcp.Sequence == 0x55667788;
            }, TimeSpan.FromSeconds(4));
            Assert.True(tunV6SynAck is not null, "No NAT66-translated TCP SYN-ACK returned to the IPv6 lease.");
            DualStackPackets.TryParseIpv6(tunV6SynAck!, out DualStackPackets.Ipv6Info tunV6SynAckInfo);
            Assert.Equal((ushort?)1220, DualStackPackets.ParseTcp(tunV6SynAckInfo.Payload).Mss);

            // 5. NAT44 TCP handshake + outbound/inbound MSS clamp at egress MTU 1280 (IPv4 clamp 1240).
            uint v4ClientSeq = 0x20304050;
            await h.Backend.TunDevice.WritePacketAsync(DualStackPackets.Ipv4Tcp(Lease2V4, TargetV4, 40700, 443, v4ClientSeq, 0, 0x02, 64240, 64, mss: 1460));
            byte[]? wireV4Syn = await ReadMatchingMacTunAsync(h.Egress, packet =>
            {
                if (!DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) || info.Protocol != 6 || !info.Destination.Equals(TargetV4) || info.Payload.Length < 20) return false;
                DualStackPackets.TcpInfo tcp = DualStackPackets.ParseTcp(info.Payload);
                return tcp.DestinationPort == 443 && (tcp.Flags & 0x02) != 0;
            }, TimeSpan.FromSeconds(4));
            Assert.True(wireV4Syn is not null, "NAT44 TCP SYN was not emitted on the controlled egress; pfctl -ss:\n" + await PfStatesAsync());
            Assert.True(DualStackPackets.TryParseIpv4(wireV4Syn!, out DualStackPackets.Ipv4Info wireV4SynInfo));
            Assert.Equal(EgressV4, wireV4SynInfo.Source);
            DualStackPackets.TcpInfo wireV4Transport = DualStackPackets.ParseTcp(wireV4SynInfo.Payload);
            Assert.Equal((ushort?)1240, wireV4Transport.Mss);
            await h.Egress.WritePacketAsync(DualStackPackets.Ipv4Tcp(TargetV4, wireV4SynInfo.Source, 443, wireV4Transport.SourcePort, 0x66778899, v4ClientSeq + 1, 0x12, 64240, 64, mss: 1440));
            byte[]? tunV4SynAck = await ReadMatchingTunAsync(h.Backend.TunDevice, packet =>
            {
                if (!DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) || info.Protocol != 6 || !info.Source.Equals(TargetV4) || !info.Destination.Equals(Lease2V4) || info.Payload.Length < 20) return false;
                DualStackPackets.TcpInfo tcp = DualStackPackets.ParseTcp(info.Payload);
                return tcp.SourcePort == 443 && tcp.DestinationPort == 40700 && (tcp.Flags & 0x12) == 0x12 && tcp.Ack == v4ClientSeq + 1 && tcp.Sequence == 0x66778899;
            }, TimeSpan.FromSeconds(4));
            Assert.True(tunV4SynAck is not null, "No NAT44-translated TCP SYN-ACK returned to the IPv4 lease.");
            DualStackPackets.TryParseIpv4(tunV4SynAck!, out DualStackPackets.Ipv4Info tunV4SynAckInfo);
            Assert.Equal((ushort?)1240, DualStackPackets.ParseTcp(tunV4SynAckInfo.Payload).Mss);

            // 6. Kernel PF translates an upstream ICMPv6 Destination Unreachable / Port Unreachable: outer destination and
            //    the quoted original UDP tuple are restored to the lease's original addresses and ports.
            await h.Backend.TunDevice.WritePacketAsync(DualStackPackets.Ipv6Udp(Lease2V6, TargetV6, 40501, 33435, Encoding.ASCII.GetBytes("v6-unreachable-probe"), 64));
            byte[]? wireUnreach = await ReadMatchingMacTunAsync(h.Egress, packet => PacketMatchesEgressIpv6(packet, TargetV6, 17, p => p.Length >= 8 && BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(2)) == 33435), TimeSpan.FromSeconds(4));
            Assert.True(wireUnreach is not null, "ICMPv6 error probe UDP datagram was not emitted on egress.");
            Assert.True(DualStackPackets.TryParseIpv6(wireUnreach!, out DualStackPackets.Ipv6Info wireUnreachInfo));
            byte[] icmp6Unreach = DualStackPackets.Ipv6IcmpError(TargetV6, wireUnreachInfo.Source, type: 1, code: 4, mtu: 0, quoted: wireUnreach!);
            await h.Egress.WritePacketAsync(icmp6Unreach);
            byte[]? tunUnreach = await ReadMatchingTunAsync(h.Backend.TunDevice, packet =>
            {
                if (!DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info) || info.NextHeader != 58 || !info.Source.Equals(TargetV6) || !info.Destination.Equals(Lease2V6)) return false;
                if (info.Payload.Length < 8 + 40 + 8 || info.Payload[0] != 1 || info.Payload[1] != 4) return false;
                if (!DualStackPackets.TryParseIpv6(info.Payload[8..], out DualStackPackets.Ipv6Info inner) || inner.NextHeader != 17 || !inner.Source.Equals(Lease2V6) || !inner.Destination.Equals(TargetV6)) return false;
                DualStackPackets.UdpInfo udp = DualStackPackets.ParseUdp(inner.Payload);
                return udp.SourcePort == 40501 && udp.DestinationPort == 33435;
            }, TimeSpan.FromSeconds(4));
            if (tunUnreach is null)
                Console.WriteLine("DIAG no translated ICMPv6 port unreachable; states:\n" + await PfStatesAsync() + "\negress ifconfig:\n" + (await RunAsync("/sbin/ifconfig", h.EgressName)).StandardOutput);
            Assert.True(tunUnreach is not null, "No kernel-translated ICMPv6 Port Unreachable was delivered to the IPv6 lease.");

            // 7. Per-lease PF state cleanup for IPv6: establish two flows from two leases, clear ::2 only, prove by
            //    readback that ::2 is gone and ::3 remains, then clear ::3 and prove both are gone.
            await h.Backend.TunDevice.WritePacketAsync(DualStackPackets.Ipv6Udp(Lease2V6, TargetV6, 40801, 33434, new byte[] { 1, 2, 3, 4 }, 64));
            await h.Backend.TunDevice.WritePacketAsync(DualStackPackets.Ipv6Udp(Lease3V6, TargetV6, 40802, 33434, new byte[] { 5, 6, 7, 8 }, 64));
            await WaitForPfStateAsync("40801", TimeSpan.FromSeconds(4));
            await WaitForPfStateAsync("40802", TimeSpan.FromSeconds(4));
            Assert.True(await h.Backend.ClearLeaseAsync(LeaseV6(Lease2V6)), "ClearLeaseAsync failed for IPv6 lease ::2; states:\n" + await PfStatesAsync());
            string afterV6Lease2 = await PfStatesAsync();
            Assert.DoesNotContain("fd00:10::2", afterV6Lease2);
            Assert.Contains("fd00:10::3", afterV6Lease2);
            Assert.True(await h.Backend.ClearLeaseAsync(LeaseV6(Lease3V6)), "ClearLeaseAsync failed for IPv6 lease ::3; states:\n" + await PfStatesAsync());
            string afterV6Lease3 = await PfStatesAsync();
            Assert.DoesNotContain("fd00:10::2", afterV6Lease3);
            Assert.DoesNotContain("fd00:10::3", afterV6Lease3);

            // 8. Rollback restores exact pf.conf, sysctls, PF status, default routes and removes owned routes/TUN.
            bool rolledBack = await h.Backend.RollbackAsync();
            Assert.True(rolledBack, "Gateway rollback failed: " + h.Backend.LastError);
            h.Started = false;
            Assert.Equal(originalPfConf, await File.ReadAllBytesAsync("/etc/pf.conf"));
            Assert.Equal(originalFwd4, await ReadSysctlAsync("net.inet.ip.forwarding"));
            Assert.Equal(originalFwd6, await ReadSysctlAsync("net.inet6.ip6.forwarding"));
            Assert.Equal(initialPf, await PfStatusAsync());
            Assert.Equal(default4Before, await ReadDefaultSignatureAsync(false));
            Assert.Equal(default6Before, await ReadDefaultSignatureAsync(true));
            L3CommandResult finalFilter = await RunAsync("/sbin/pfctl", "-sr");
            L3CommandResult finalNat = await RunAsync("/sbin/pfctl", "-sn");
            Assert.DoesNotContain("\"" + Anchor + "\"", finalFilter.StandardOutput);
            Assert.DoesNotContain("\"" + Anchor + "_scrub\"", finalFilter.StandardOutput);
            Assert.DoesNotContain("\"" + Anchor + "_nat\"", finalNat.StandardOutput);
            await AssertPoolRouteAbsentAsync("100.64.10.2", false, new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24));
            await AssertPoolRouteAbsentAsync("fd00:10::2", true, new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64));
            Assert.DoesNotContain(tunName!, (await RunAsync("/sbin/ifconfig", "-l")).StandardOutput.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        }
        finally
        {
            await h.DisposeAsync();
        }
        Assert.Empty(h.CleanupErrors);
        Assert.Equal(originalPfConf, await File.ReadAllBytesAsync("/etc/pf.conf"));
        Assert.Equal(initialPf, await PfStatusAsync());
        Assert.Equal(default4Before, await ReadDefaultSignatureAsync(false));
        Assert.Equal(default6Before, await ReadDefaultSignatureAsync(true));
    }

    [Fact]
    public async Task Real_macos_gateway_kernel_pmtu_and_time_exceeded_dual_stack()
    {
        if (!RealGateEnabled) return;
        Assert.True(OperatingSystem.IsMacOS(), "Real test requires macOS.");
        Assert.True(Environment.IsPrivilegedProcess, "Real test requires root (sudo).");
        Assert.True(OperatingSystem.IsMacOSVersionAtLeast(14), "Real test requires macOS 14+.");

        byte[] originalPfConf = await File.ReadAllBytesAsync("/etc/pf.conf");
        string originalFwd4 = await ReadSysctlAsync("net.inet.ip.forwarding");
        string originalFwd6 = await ReadSysctlAsync("net.inet6.ip6.forwarding");
        string initialPf = await PfStatusAsync();
        string default4Before = await ReadDefaultSignatureAsync(false);
        string default6Before = await ReadDefaultSignatureAsync(true);

        DualStackHarness h = await DualStackHarness.StartAsync(egressMtu: 1280);
        try
        {
            Assert.Equal(L3GatewayBackendState.Running, h.Backend.State);
            var failures = new List<string>();
            // 0. Kernel-generated IPv4 Time Exceeded: TTL=1 arriving from the tunnel is never forwarded and must be
            //    answered by the kernel itself with type 11 code 0 quoting the original lease tuple.
            Dictionary<string, int> countersBeforeTtl1 = await NetstatCounterSnapshotAsync();
            await h.Backend.TunDevice.WritePacketAsync(RawPackets.Ipv4Udp(Lease2V4, TargetV4, 40900, 33434, Encoding.ASCII.GetBytes("ttl1-v4"), 1));
            byte[]? localTime4 = await ReadMatchingTunAsync(h.Backend.TunDevice, packet =>
            {
                if (!DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info outer) || outer.Protocol != 1 || !outer.Destination.Equals(Lease2V4)) return false;
                if (outer.Payload.Length < 8 + 20 || outer.Payload[0] != 11 || outer.Payload[1] != 0) return false;
                if (!DualStackPackets.TryParseIpv4(outer.Payload[8..], out DualStackPackets.Ipv4Info inner) || inner.Protocol != 17 || !inner.Source.Equals(Lease2V4) || !inner.Destination.Equals(TargetV4)) return false;
                if (inner.Payload.Length < 8) return false;
                return BinaryPrimitives.ReadUInt16BigEndian(inner.Payload.AsSpan(0)) == 40900 && BinaryPrimitives.ReadUInt16BigEndian(inner.Payload.AsSpan(2)) == 33434;
            }, TimeSpan.FromSeconds(4));
            if (localTime4 is null)
            {
                string delta = await NetstatDeltaAsync(countersBeforeTtl1);
                string diag = await GatewayDiagnosticsAsync(h.Backend.TunDevice.Name);
                Console.WriteLine("DIAG local TTL1 TimeExceeded absent\nNETSTAT DELTA:\n" + delta + "\n" + diag);
                failures.Add("The macOS kernel did not deliver its local IPv4 Time Exceeded (type 11 code 0) for a TTL=1 forward attempt.\nNETSTAT DELTA:\n" + delta + "\n" + diag);
            }
            else
            {
                Console.WriteLine("DIAG local TTL1 TimeExceeded delivered: " + DescribePacket(localTime4));
            }

            // IPv4 Fragmentation Needed is covered by the scoped fallback test
            // Real_macos_gateway_ipv4_pmtu_fallback_delivers_frag_needed_for_tcp_udp_icmp_and_cleans_up because XNU
            // discards its kernel-generated kernel error before PF; this test covers the gates the kernel delivers.
            // 1. Kernel-generated IPv6 Packet Too Big: an oversized IPv6 datagram from the lease to an egress MTU 1280
            //    must produce ICMPv6 type 2 code 0 with MTU 1280, translated back to the lease's original tuple.
            byte[] largeV6Payload = new byte[1400];
            for (int i = 0; i < largeV6Payload.Length; i++) largeV6Payload[i] = (byte)(i * 17 + 9);
            await h.Backend.TunDevice.WritePacketAsync(DualStackPackets.Ipv6Udp(Lease2V6, TargetV6, 40902, 33434, largeV6Payload, 64));
            byte[]? packetTooBig = await ReadMatchingTunAsync(h.Backend.TunDevice, packet =>
            {
                if (!DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info outer) || outer.NextHeader != 58 || !outer.Destination.Equals(Lease2V6)) return false;
                if (outer.Payload.Length < 8 + 40 + 8 || outer.Payload[0] != 2 || outer.Payload[1] != 0) return false;
                if (BinaryPrimitives.ReadUInt32BigEndian(outer.Payload.AsSpan(4)) != 1280) return false;
                if (!DualStackPackets.TryParseIpv6(outer.Payload[8..], out DualStackPackets.Ipv6Info inner) || inner.NextHeader != 17 || !inner.Source.Equals(Lease2V6) || !inner.Destination.Equals(TargetV6)) return false;
                if (inner.Payload.Length < 8) return false;
                return BinaryPrimitives.ReadUInt16BigEndian(inner.Payload.AsSpan(0)) == 40902 && BinaryPrimitives.ReadUInt16BigEndian(inner.Payload.AsSpan(2)) == 33434;
            }, TimeSpan.FromSeconds(4));
            if (packetTooBig is null)
            {
                byte[]? leaked = await ReadMatchingMacTunAsync(h.Egress, packet =>
                {
                    if (!DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info) || info.NextHeader != 17 || !info.Destination.Equals(TargetV6)) return false;
                    if (info.Payload.Length < 8 || BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) != 33434) return false;
                    return info.Payload.Length - 8 == largeV6Payload.Length && info.Payload.AsSpan(8).SequenceEqual(largeV6Payload);
                }, TimeSpan.FromMilliseconds(500));
                string diag = await GatewayDiagnosticsAsync(h.Backend.TunDevice.Name);
                Console.WriteLine("DIAG PTB absent; egress oversized datagram=" + (leaked is null ? "none" : leaked.Length.ToString()) + "\n" + diag);
                failures.Add("The macOS kernel did not return a translated IPv6 Packet Too Big (type 2 code 0, MTU 1280) to the lease for an oversized IPv6 datagram.\n" + diag);
            }

            // 3. IPv4 Time Exceeded: the lease sends UDP with TTL 2; the macOS kernel forwards it with TTL 1 to the
            //    controlled upstream, which returns ICMPv4 Time Exceeded (as a real first-hop router would). PF must
            //    translate outer destination and quoted original tuple back to the lease.
            await h.Backend.TunDevice.WritePacketAsync(RawPackets.Ipv4Udp(Lease2V4, TargetV4, 40903, 33434, Encoding.ASCII.GetBytes("ttl2-v4"), 2));
            byte[]? wireTtl4 = await ReadMatchingMacTunAsync(h.Egress, packet =>
            {
                if (!DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) || info.Protocol != 17 || !info.Destination.Equals(TargetV4) || !info.Source.Equals(EgressV4)) return false;
                return info.Payload.Length >= 15 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2)) == 33434
                    && Encoding.ASCII.GetString(info.Payload, 8, 7) == "ttl2-v4";
            }, TimeSpan.FromSeconds(4));
            if (wireTtl4 is null)
            {
                failures.Add("IPv4 TTL-2 probe was not forwarded to the controlled upstream egress with translated source.\n" + await GatewayDiagnosticsAsync(h.Backend.TunDevice.Name));
            }
            else
            {
                Assert.True(DualStackPackets.TryParseIpv4(wireTtl4, out DualStackPackets.Ipv4Info wireTtl4Info));
                if (wireTtl4Info.Ttl != 1) failures.Add($"IPv4 forwarded TTL was {wireTtl4Info.Ttl}, expected kernel decrement to 1.");
                byte[] icmp4Time = DualStackPackets.Ipv4IcmpError(TargetV4, wireTtl4Info.Source, type: 11, code: 0, mtu: 0, quoted: wireTtl4);
                await h.Egress.WritePacketAsync(icmp4Time);
                byte[]? tunTime4 = await ReadMatchingTunAsync(h.Backend.TunDevice, packet =>
                {
                    if (!DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info outer) || outer.Protocol != 1 || !outer.Source.Equals(TargetV4) || !outer.Destination.Equals(Lease2V4)) return false;
                    if (outer.Payload.Length < 8 + 20 || outer.Payload[0] != 11 || outer.Payload[1] != 0) return false;
                    if (!DualStackPackets.TryParseIpv4(outer.Payload[8..], out DualStackPackets.Ipv4Info inner) || inner.Protocol != 17 || !inner.Source.Equals(Lease2V4) || !inner.Destination.Equals(TargetV4)) return false;
                    if (inner.Payload.Length < 8) return false;
                    return BinaryPrimitives.ReadUInt16BigEndian(inner.Payload.AsSpan(0)) == 40903 && BinaryPrimitives.ReadUInt16BigEndian(inner.Payload.AsSpan(2)) == 33434;
                }, TimeSpan.FromSeconds(4));
                if (tunTime4 is null) failures.Add("No kernel-translated IPv4 Time Exceeded was delivered to the lease.\n" + await GatewayDiagnosticsAsync(h.Backend.TunDevice.Name));
            }

            // 4. IPv6 Time Exceeded: the lease sends UDP with hop limit 2; the kernel forwards with hop limit 1 and the
            //    upstream router returns ICMPv6 Time Exceeded, which PF translates back to the lease.
            await h.Backend.TunDevice.WritePacketAsync(DualStackPackets.Ipv6Udp(Lease2V6, TargetV6, 40904, 33434, Encoding.ASCII.GetBytes("hop2-v6"), 2));
            byte[]? wireTtl6 = await ReadMatchingMacTunAsync(h.Egress, packet =>
                PacketMatchesEgressIpv6(packet, TargetV6, 17, p => p.Length >= 15 && BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(2)) == 33434
                    && Encoding.ASCII.GetString(p, 8, 7) == "hop2-v6"), TimeSpan.FromSeconds(4));
            if (wireTtl6 is null)
            {
                failures.Add("IPv6 hop-limit-2 probe was not forwarded to the controlled upstream egress with translated source.\n" + await GatewayDiagnosticsAsync(h.Backend.TunDevice.Name));
            }
            else
            {
                Assert.True(DualStackPackets.TryParseIpv6(wireTtl6, out DualStackPackets.Ipv6Info wireTtl6Info));
                if (wireTtl6Info.HopLimit != 1) failures.Add($"IPv6 forwarded hop limit was {wireTtl6Info.HopLimit}, expected kernel decrement to 1.");
                byte[] icmp6Time = DualStackPackets.Ipv6IcmpError(TargetV6, wireTtl6Info.Source, type: 3, code: 0, mtu: 0, quoted: wireTtl6);
                await h.Egress.WritePacketAsync(icmp6Time);
                byte[]? tunTime6 = await ReadMatchingTunAsync(h.Backend.TunDevice, packet =>
                {
                    if (!DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info outer) || outer.NextHeader != 58 || !outer.Source.Equals(TargetV6) || !outer.Destination.Equals(Lease2V6)) return false;
                    if (outer.Payload.Length < 8 + 40 + 8 || outer.Payload[0] != 3 || outer.Payload[1] != 0) return false;
                    if (!DualStackPackets.TryParseIpv6(outer.Payload[8..], out DualStackPackets.Ipv6Info inner) || inner.NextHeader != 17 || !inner.Source.Equals(Lease2V6) || !inner.Destination.Equals(TargetV6)) return false;
                    if (inner.Payload.Length < 8) return false;
                    return BinaryPrimitives.ReadUInt16BigEndian(inner.Payload.AsSpan(0)) == 40904 && BinaryPrimitives.ReadUInt16BigEndian(inner.Payload.AsSpan(2)) == 33434;
                }, TimeSpan.FromSeconds(4));
                if (tunTime6 is null) failures.Add("No kernel-translated IPv6 Time Exceeded was delivered to the lease.\n" + await GatewayDiagnosticsAsync(h.Backend.TunDevice.Name));
            }
            Assert.True(failures.Count == 0, string.Join("\n---\n", failures));

            bool rolledBack = await h.Backend.RollbackAsync();
            Assert.True(rolledBack, "Gateway rollback failed: " + h.Backend.LastError);
            h.Started = false;
            Assert.Equal(originalPfConf, await File.ReadAllBytesAsync("/etc/pf.conf"));
            Assert.Equal(originalFwd4, await ReadSysctlAsync("net.inet.ip.forwarding"));
            Assert.Equal(originalFwd6, await ReadSysctlAsync("net.inet6.ip6.forwarding"));
            Assert.Equal(initialPf, await PfStatusAsync());
            Assert.Equal(default4Before, await ReadDefaultSignatureAsync(false));
            Assert.Equal(default6Before, await ReadDefaultSignatureAsync(true));
        }
        finally
        {
            await h.DisposeAsync();
        }
        Assert.Empty(h.CleanupErrors);
    }

    [Fact]
    public async Task Real_macos_gateway_ipv4_pmtu_fallback_delivers_frag_needed_for_tcp_udp_icmp_and_cleans_up()
    {
        if (!RealGateEnabled) return;
        Assert.True(OperatingSystem.IsMacOS(), "Real test requires macOS.");
        Assert.True(Environment.IsPrivilegedProcess, "Real test requires root (sudo).");
        Assert.True(OperatingSystem.IsMacOSVersionAtLeast(14), "Real test requires macOS 14+.");

        byte[] originalPfConf = await File.ReadAllBytesAsync("/etc/pf.conf");
        string originalFwd4 = await ReadSysctlAsync("net.inet.ip.forwarding");
        string originalFwd6 = await ReadSysctlAsync("net.inet6.ip6.forwarding");
        string initialPf = await PfStatusAsync();
        string default4Before = await ReadDefaultSignatureAsync(false);
        string default6Before = await ReadDefaultSignatureAsync(true);

        DualStackHarness h = await DualStackHarness.StartAsync(egressMtu: 1280);
        try
        {
            Assert.Equal(L3GatewayBackendState.Running, h.Backend.State);
            var fallback = Assert.IsType<L3MacOsPmtuFallbackTunDevice>(h.Backend.TunDevice);
            // XNU 12377.101.15 ip_forward() drops its kernel-generated IPv4 Fragmentation Needed because
            // m_dup_pkthdr returns 1 on success while the caller only copies the header when it returns 0. The
            // root-authorized scoped fallback intercepts complete oversized IPv4 DF lease packets before the kernel
            // TUN write and queues one RFC 792 type 3 code 4 (MTU 1280, original header + 8 bytes) for the TUN return
            // path. These real macOS checks prove UDP, TCP and ICMPv4 echo delivery, no oversized egress leak,
            // compliant forwarding through kernel NAT/PF, per-lease cleanup, rate limiting and full rollback.
            byte[] largePayload = new byte[1400];
            for (int i = 0; i < largePayload.Length; i++) largePayload[i] = (byte)(i * 13 + 5);

            // 1. Oversized DF UDP: fallback type 3 code 4 with MTU 1280 and exact original header + 8 quote.
            byte[] originalUdp = RawPackets.Ipv4Udp(Lease2V4, TargetV4, 40901, 33434, largePayload, 64);
            await fallback.WritePacketAsync(originalUdp);
            byte[]? icmpUdp = await ReadMatchingTunAsync(fallback, packet => PacketMatchesFallback(packet, Lease2V4, TargetV4, 17, originalUdp.AsSpan(20, 8).ToArray()), TimeSpan.FromSeconds(3));
            Assert.NotNull(icmpUdp);
            AssertFallbackFragNeeded(icmpUdp!, originalUdp, Lease2V4);
            Assert.Null(await ReadMatchingMacTunAsync(h.Egress, packet => PacketMatchesV4Egress(packet, TargetV4, 17, 33434), TimeSpan.FromMilliseconds(350)));

            // 2. A compliant (total 1228 <= 1280) UDP datagram is still forwarded unchanged by the kernel/NAT path.
            byte[] smallPayload = new byte[1200];
            for (int i = 0; i < smallPayload.Length; i++) smallPayload[i] = (byte)(i * 7 + 11);
            await fallback.WritePacketAsync(RawPackets.Ipv4Udp(Lease2V4, TargetV4, 40902, 33434, smallPayload, 64));
            byte[]? forwardedSmallUdp = await ReadMatchingMacTunAsync(h.Egress, packet =>
                DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) && info.Destination.Equals(TargetV4) && info.Protocol == 17
                && info.Payload.Length >= 8 && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2, 2)) == 33434
                && info.Payload.Length - 8 == smallPayload.Length && info.Payload.AsSpan(8).SequenceEqual(smallPayload), TimeSpan.FromSeconds(3));
            Assert.NotNull(forwardedSmallUdp);

            // 3. Oversized DF TCP segment: fallback quotes its TCP header while the original never reaches egress.
            byte[] tcpPayload = new byte[1400];
            for (int i = 0; i < tcpPayload.Length; i++) tcpPayload[i] = (byte)(i * 3 + 7);
            byte[] originalTcp = DualStackPackets.Ipv4TcpData(Lease2V4, TargetV4, 40701, 443, 0x11223344, 0x55667788, 0x18, 64240, 64, tcpPayload);
            await fallback.WritePacketAsync(originalTcp);
            byte[]? icmpTcp = await ReadMatchingTunAsync(fallback, packet => PacketMatchesFallback(packet, Lease2V4, TargetV4, 6, originalTcp.AsSpan(20, 8).ToArray()), TimeSpan.FromSeconds(3));
            Assert.NotNull(icmpTcp);
            AssertFallbackFragNeeded(icmpTcp!, originalTcp, Lease2V4);
            Assert.Null(await ReadMatchingMacTunAsync(h.Egress, packet => PacketMatchesV4Egress(packet, TargetV4, 6, 443), TimeSpan.FromMilliseconds(350)));

            // 4. A compliant TCP SYN (MSS 1460) is forwarded and the kernel PF scrub still clamps MSS to 1240.
            await fallback.WritePacketAsync(DualStackPackets.Ipv4Tcp(Lease2V4, TargetV4, 40702, 443, 0x11223345, 0, 0x02, 64240, 64, mss: 1460));
            byte[]? wireSyn = await ReadMatchingMacTunAsync(h.Egress, packet => PacketMatchesV4Egress(packet, TargetV4, 6, 443), TimeSpan.FromSeconds(3));
            Assert.NotNull(wireSyn);
            Assert.True(DualStackPackets.TryParseIpv4(wireSyn!, out DualStackPackets.Ipv4Info wireSynInfo));
            Assert.Equal(6, wireSynInfo.Protocol);
            Assert.Equal((ushort?)1240, DualStackPackets.ParseTcp(wireSynInfo.Payload).Mss);

            // 5. Oversized DF ICMPv4 echo request: fallback quotes its ICMP header; no oversized echo reaches egress.
            byte[] icmpPayload = new byte[1400];
            for (int i = 0; i < icmpPayload.Length; i++) icmpPayload[i] = (byte)(i * 17 + 9);
            byte[] originalIcmp = DualStackPackets.Ipv4IcmpEchoData(Lease2V4, TargetV4, 0x1234, 9, icmpPayload);
            await fallback.WritePacketAsync(originalIcmp);
            byte[]? icmpEchoError = await ReadMatchingTunAsync(fallback, packet => PacketMatchesFallback(packet, Lease2V4, TargetV4, 1, originalIcmp.AsSpan(20, 8).ToArray()), TimeSpan.FromSeconds(3));
            Assert.NotNull(icmpEchoError);
            AssertFallbackFragNeeded(icmpEchoError!, originalIcmp, Lease2V4);
            Assert.Null(await ReadMatchingMacTunAsync(h.Egress, packet =>
                DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) && info.Destination.Equals(TargetV4) && info.Protocol == 1 && info.Payload.Length >= 8 && info.Payload[0] == 8, TimeSpan.FromMilliseconds(350)));

            // 6. A small ICMPv4 echo request is forwarded by the kernel. PF NAT may remap the ICMP identifier on the
            //    wire (like UDP/TCP ports), so the egress probe matches the echo type and original sequence, not the ID.
            await fallback.WritePacketAsync(RawPackets.Ipv4IcmpEcho(Lease2V4, TargetV4, 0x4321, 3, 64));
            byte[]? wireEcho = await ReadMatchingMacTunAsync(h.Egress, packet =>
                DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) && info.Destination.Equals(TargetV4) && info.Protocol == 1
                && info.Payload.Length >= 8 && info.Payload[0] == 8 && info.Payload[1] == 0
                && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(6, 2)) == 3, TimeSpan.FromSeconds(3));
            Assert.NotNull(wireEcho);

            // 7. An oversized DF packet to a denied pool destination gets no ICMP response and is never forwarded.
            await fallback.WritePacketAsync(RawPackets.Ipv4Udp(Lease2V4, Lease3V4, 40910, 33434, largePayload, 64));
            Assert.Null(await ReadMatchingTunAsync(fallback, packet =>
                DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) && info.Protocol == 1 && info.Destination.Equals(Lease2V4)
                && info.Payload.Length >= 8 && info.Payload[0] == 3 && info.Payload[1] == 4, TimeSpan.FromMilliseconds(350)));
            Assert.Null(await ReadMatchingMacTunAsync(h.Egress, packet => PacketMatchesV4Egress(packet, Lease3V4, 17, 33434), TimeSpan.FromMilliseconds(350)));

            // 8. Per-lease cleanup removes a queued fallback response before it can reach the TUN/QUIC server.
            var lease3V4 = new L3LeaseSnapshot(3, L3LeaseState.Active, L3AddressFamilies.IPv4, 1500, 60, Lease3V4, IPAddress.IPv6Any, TimeSpan.Zero, TimeSpan.FromSeconds(60));
            await fallback.WritePacketAsync(RawPackets.Ipv4Udp(Lease3V4, TargetV4, 40911, 33434, largePayload, 64));
            Assert.True(await h.Backend.ClearLeaseAsync(lease3V4), "ClearLeaseAsync failed for IPv4 lease 100.64.10.3; states:\n" + await PfStatesAsync());
            long staleBefore = fallback.StaleDroppedCount;
            Assert.Null(await ReadMatchingTunAsync(fallback, packet =>
                DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) && info.Protocol == 1 && info.Destination.Equals(Lease3V4), TimeSpan.FromMilliseconds(500)));
            Assert.True(fallback.StaleDroppedCount > staleBefore, "Queued fallback response for the cleared lease was not discarded as stale.");

            // 9. Per-lease rate limiting: a 48-packet burst is capped by the 16-token bucket (plus measured refill).
            long generatedBefore = fallback.GeneratedCount;
            long rateLimitedBefore = fallback.RateLimitedCount;
            var burstWatch = Stopwatch.StartNew();
            for (int i = 0; i < 48; i++)
            {
                long g0 = fallback.GeneratedCount;
                byte[] burstOriginal = RawPackets.Ipv4Udp(Lease3V4, TargetV4, (ushort)(41200 + i), 33434, largePayload, 64);
                await fallback.WritePacketAsync(burstOriginal);
                if (fallback.GeneratedCount > g0)
                {
                    byte[]? response = await ReadMatchingTunAsync(fallback, packet =>
                        DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info) && info.Protocol == 1 && info.Destination.Equals(Lease3V4)
                        && info.Payload.Length >= 8 && info.Payload[0] == 3 && info.Payload[1] == 4, TimeSpan.FromSeconds(1));
                    Assert.NotNull(response);
                    AssertFallbackFragNeeded(response!, burstOriginal, Lease3V4);
                }
            }
            burstWatch.Stop();
            long generatedDelta = fallback.GeneratedCount - generatedBefore;
            long rateLimitedDelta = fallback.RateLimitedCount - rateLimitedBefore;
            Console.WriteLine($"PMTU fallback burst: generated={generatedDelta} rateLimited={rateLimitedDelta} elapsedMs={burstWatch.ElapsedMilliseconds} pending={fallback.PendingSyntheticCount}");
            Assert.True(generatedDelta >= 1);
            Assert.True(rateLimitedDelta >= 1, "A 48-packet fallback burst was not rate-limited.");
            long allowedByTime = L3MacOsPmtuFallbackTunDevice.PmtuBurstCapacity + (long)Math.Ceiling(burstWatch.Elapsed.TotalSeconds * L3MacOsPmtuFallbackTunDevice.PmtuRefillPerSecond);
            Assert.True(generatedDelta <= allowedByTime, $"Generated {generatedDelta} responses in {burstWatch.ElapsedMilliseconds} ms, exceeding burst+refill bound {allowedByTime}.");
            Assert.Null(await ReadMatchingMacTunAsync(h.Egress, packet => PacketMatchesV4Egress(packet, TargetV4, 17, 33434), TimeSpan.FromMilliseconds(300)));

            bool rolledBack = await h.Backend.RollbackAsync();
            Assert.True(rolledBack, "Gateway rollback failed: " + h.Backend.LastError);
            h.Started = false;
            Assert.Equal(originalPfConf, await File.ReadAllBytesAsync("/etc/pf.conf"));
            Assert.Equal(originalFwd4, await ReadSysctlAsync("net.inet.ip.forwarding"));
            Assert.Equal(originalFwd6, await ReadSysctlAsync("net.inet6.ip6.forwarding"));
            Assert.Equal(initialPf, await PfStatusAsync());
            Assert.Equal(default4Before, await ReadDefaultSignatureAsync(false));
            Assert.Equal(default6Before, await ReadDefaultSignatureAsync(true));
        }
        finally
        {
            await h.DisposeAsync();
        }
        Assert.Empty(h.CleanupErrors);
    }

    private static bool PacketMatchesFallback(byte[] packet, IPAddress lease, IPAddress target, byte innerProtocol, byte[] quotedFirst8)
    {
        if (!DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info outer)) return false;
        if (!outer.Source.Equals(GatewayV4) || !outer.Destination.Equals(lease) || outer.Protocol != 1) return false;
        if (outer.Payload.Length != 8 + 28 || outer.Payload[0] != 3 || outer.Payload[1] != 4) return false;
        if (BinaryPrimitives.ReadUInt16BigEndian(outer.Payload.AsSpan(6, 2)) != 1280) return false;
        byte[] quote = outer.Payload[8..];
        if (quote[9] != innerProtocol) return false;
        return new IPAddress(quote.AsSpan(12, 4)).Equals(lease) && new IPAddress(quote.AsSpan(16, 4)).Equals(target)
            && quote.AsSpan(20, 8).SequenceEqual(quotedFirst8);
    }

    private static void AssertFallbackFragNeeded(byte[] response, byte[] original, IPAddress lease)
    {
        Assert.True(DualStackPackets.TryParseIpv4(response, out DualStackPackets.Ipv4Info outer));
        Assert.Equal(GatewayV4, outer.Source);
        Assert.Equal(lease, outer.Destination);
        Assert.Equal((byte)1, outer.Protocol);
        Assert.Equal((byte)64, outer.Ttl);
        Assert.Equal(0, L3IpPacket.ComputeIpv4HeaderChecksum(response.AsSpan(0, 20)));
        Assert.Equal(56, response.Length);
        Assert.Equal(8 + 28, outer.Payload.Length);
        Assert.Equal((byte)3, outer.Payload[0]);
        Assert.Equal((byte)4, outer.Payload[1]);
        Assert.Equal((ushort)1280, BinaryPrimitives.ReadUInt16BigEndian(outer.Payload.AsSpan(6, 2)));
        Assert.Equal(0, L3IpPacket.ComputeIpv4HeaderChecksum(outer.Payload));
        Assert.Equal(original[..28], outer.Payload[8..]);
    }

    private static bool PacketMatchesV4Egress(byte[] packet, IPAddress target, byte protocol, ushort destinationPort)
    {
        if (!DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info info)) return false;
        return info.Destination.Equals(target) && info.Protocol == protocol && info.Payload.Length >= 8
            && BinaryPrimitives.ReadUInt16BigEndian(info.Payload.AsSpan(2, 2)) == destinationPort;
    }

    private static bool PacketMatchesEgressIpv6(byte[] packet, IPAddress destination, byte nextHeader, Func<byte[], bool> payloadPredicate)
    {
        if (!DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info info)) return false;
        if (!info.Destination.Equals(destination) || info.NextHeader != nextHeader || info.Source.Equals(Lease2V6) || info.Source.Equals(Lease3V6)) return false;
        return payloadPredicate(info.Payload);
    }

    private static async Task<string> GatewayDiagnosticsAsync(string tun)
    {
        var sb = new StringBuilder();
        sb.AppendLine("pfctl -ss:").AppendLine(await PfStatesAsync());
        L3CommandResult labels = await RunAsync("/sbin/pfctl", "-sl");
        sb.AppendLine("pfctl -sl:").AppendLine((labels.StandardOutput + labels.StandardError).Trim());
        L3CommandResult filterRules = await RunAsync("/sbin/pfctl", "-a", Anchor, "-sr", "-vv");
        sb.AppendLine("pfctl -a tsl3gate -sr -vv:").AppendLine((filterRules.StandardOutput + filterRules.StandardError).Trim());
        L3CommandResult natRules = await RunAsync("/sbin/pfctl", "-a", Anchor + "_nat", "-sn", "-vv");
        sb.AppendLine("pfctl -a tsl3gate_nat -sn -vv:").AppendLine((natRules.StandardOutput + natRules.StandardError).Trim());
        L3CommandResult states = await RunAsync("/sbin/pfctl", "-si");
        sb.AppendLine("pfctl -si:").AppendLine((states.StandardOutput + states.StandardError).Trim());
        foreach (string family in new[] { "ip", "icmp", "ip6", "icmp6" })
        {
            L3CommandResult stats = await RunAsync("/usr/sbin/netstat", "-s", "-p", family);
            string text = (stats.StandardOutput + stats.StandardError).Trim();
            if (text.Length > 1800) text = text[^1800..];
            sb.Append("netstat -s -p ").Append(family).Append(" (exit ").Append(stats.ExitCode).AppendLine("):").AppendLine(text);
        }
        L3CommandResult ifc = await RunAsync("/sbin/ifconfig", tun);
        sb.Append("ifconfig ").Append(tun).AppendLine(":").AppendLine((ifc.StandardOutput + ifc.StandardError).Trim());
        return sb.ToString();
    }

    private static async Task<Dictionary<string, int>> NetstatCounterSnapshotAsync()
    {
        var snapshot = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (string family in new[] { "ip", "icmp" })
        {
            L3CommandResult stats = await RunAsync("/usr/sbin/netstat", "-s", "-p", family);
            foreach (string raw in (stats.StandardOutput + "\n" + stats.StandardError).Split('\n'))
            {
                string line = raw.Trim();
                int space = line.IndexOf(' ');
                if (space <= 0 || !int.TryParse(line[..space], out int value)) continue;
                string key = family + ": " + line[(space + 1)..].Trim();
                snapshot[key] = snapshot.GetValueOrDefault(key) + value;
            }
        }
        return snapshot;
    }

    private static async Task<string> NetstatDeltaAsync(Dictionary<string, int> before)
    {
        Dictionary<string, int> after = await NetstatCounterSnapshotAsync();
        return string.Join("\n", after.Select(pair => (pair.Key, Delta: pair.Value - before.GetValueOrDefault(pair.Key)))
            .Where(entry => entry.Delta != 0)
            .Select(entry => $"{entry.Delta:+#;-#;0} {entry.Key}"));
    }

    private static async Task<byte[]?> ReadMatchingTunAsync(IL3TunDevice tun, Func<byte[], bool> predicate, TimeSpan timeout)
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
                if (debug) Console.WriteLine("TUN RX " + DescribePacket(packet));
                if (predicate(packet)) return packet;
            }
        }
        catch (OperationCanceledException)
        {
        }
        return null;
    }

    private static async Task<byte[]?> ReadMatchingMacTunAsync(MacOsUtunDevice tun, Func<byte[], bool> predicate, TimeSpan timeout)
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
                if (debug) Console.WriteLine("EGRESS RX " + DescribePacket(packet));
                if (predicate(packet)) return packet;
            }
        }
        catch (OperationCanceledException)
        {
        }
        return null;
    }

    private static string DescribePacket(byte[] packet)
    {
        string summary = "len=" + packet.Length + " ver=" + (packet.Length > 0 ? packet[0] >> 4 : -1);
        if (DualStackPackets.TryParseIpv4(packet, out DualStackPackets.Ipv4Info v4))
            summary += $" ipv4 {v4.Source}->{v4.Destination} proto={v4.Protocol} ttl={v4.Ttl} payload0={(v4.Payload.Length > 0 ? v4.Payload[0] : -1)}";
        else if (DualStackPackets.TryParseIpv6(packet, out DualStackPackets.Ipv6Info v6))
            summary += $" ipv6 {v6.Source}->{v6.Destination} next={v6.NextHeader} hop={v6.HopLimit} payload0={(v6.Payload.Length > 0 ? v6.Payload[0] : -1)}";
        return summary;
    }
}

internal static class DualStackPackets
{
    internal readonly record struct Ipv4Info(IPAddress Source, IPAddress Destination, byte Protocol, byte Ttl, byte[] Payload);
    internal readonly record struct Ipv6Info(IPAddress Source, IPAddress Destination, byte NextHeader, byte HopLimit, byte[] Payload);
    internal readonly record struct TcpInfo(ushort SourcePort, ushort DestinationPort, uint Sequence, uint Ack, byte Flags, byte[] Payload, ushort? Mss);
    internal readonly record struct UdpInfo(ushort SourcePort, ushort DestinationPort, byte[] Payload);

    internal static bool TryParseIpv4(byte[] packet, out Ipv4Info info)
    {
        info = default;
        if (packet.Length < 20 || (packet[0] >> 4) != 4) return false;
        int ihl = (packet[0] & 0x0F) * 4;
        int total = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(2));
        if (ihl < 20 || total < ihl) return false;
        // Kernel-generated ICMP errors quote only the original header plus 8 bytes while ip_len keeps the original
        // datagram length; parse the bytes actually present instead of rejecting the truncated quote.
        int available = Math.Min(total, packet.Length);
        info = new Ipv4Info(new IPAddress(packet.AsSpan(12, 4)), new IPAddress(packet.AsSpan(16, 4)), packet[9], packet[8], packet.AsSpan(ihl, available - ihl).ToArray());
        return true;
    }

    internal static bool TryParseIpv6(byte[] packet, out Ipv6Info info)
    {
        info = default;
        if (packet.Length < 40 || (packet[0] >> 4) != 6) return false;
        int total = 40 + BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(4));
        int available = Math.Min(total, packet.Length);
        info = new Ipv6Info(new IPAddress(packet.AsSpan(8, 16)), new IPAddress(packet.AsSpan(24, 16)), packet[6], packet[7], packet.AsSpan(40, available - 40).ToArray());
        return true;
    }

    internal static TcpInfo ParseTcp(byte[] payload)
    {
        int header = Math.Max(20, (payload[12] >> 4) * 4);
        ushort? mss = null;
        int i = 20;
        while (i < header && i < payload.Length)
        {
            byte kind = payload[i];
            if (kind == 0) break;
            if (kind == 1) { i++; continue; }
            if (i + 1 >= header) break;
            int len = payload[i + 1];
            if (len < 2 || i + len > header) break;
            if (kind == 2 && len == 4) mss = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(i + 2));
            i += len;
        }
        return new TcpInfo(
            BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(0)), BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(2)),
            BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(4)), BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(8)),
            payload[13], payload.AsSpan(Math.Min(header, payload.Length)).ToArray(), mss);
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

    private static byte[] PseudoV6(IPAddress src, IPAddress dst, byte nextHeader, ReadOnlySpan<byte> payload)
    {
        byte[] pseudo = new byte[40 + payload.Length];
        src.GetAddressBytes().CopyTo(pseudo, 0);
        dst.GetAddressBytes().CopyTo(pseudo, 16);
        BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(32), (uint)payload.Length);
        pseudo[39] = nextHeader;
        payload.CopyTo(pseudo.AsSpan(40));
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

    internal static byte[] Ipv6(IPAddress src, IPAddress dst, byte nextHeader, byte hopLimit, byte[] payload)
    {
        byte[] packet = new byte[40 + payload.Length];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), (ushort)payload.Length);
        packet[6] = nextHeader;
        packet[7] = hopLimit;
        src.GetAddressBytes().CopyTo(packet, 8);
        dst.GetAddressBytes().CopyTo(packet, 24);
        payload.CopyTo(packet, 40);
        return packet;
    }

    internal static byte[] Ipv4Tcp(IPAddress src, IPAddress dst, ushort sourcePort, ushort destinationPort, uint sequence, uint ack, byte flags, ushort window, byte ttl, ushort? mss = null)
    {
        int headerLength = mss.HasValue ? 24 : 20;
        byte[] tcp = new byte[headerLength];
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(0), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(2), destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(4), sequence);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(8), ack);
        tcp[12] = (byte)((headerLength / 4) << 4);
        tcp[13] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(14), window);
        if (mss.HasValue)
        {
            tcp[20] = 2;
            tcp[21] = 4;
            BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(22), mss.Value);
        }
        byte[] pseudo = PseudoV4(src, dst, 6, tcp.Length);
        tcp.CopyTo(pseudo, 12);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(16), Checksum(pseudo));
        return Ipv4(src, dst, 6, ttl, tcp);
    }

    internal static byte[] Ipv6Tcp(IPAddress src, IPAddress dst, ushort sourcePort, ushort destinationPort, uint sequence, uint ack, byte flags, ushort window, byte hopLimit, ushort? mss = null)
    {
        int headerLength = mss.HasValue ? 24 : 20;
        byte[] tcp = new byte[headerLength];
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(0), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(2), destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(4), sequence);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(8), ack);
        tcp[12] = (byte)((headerLength / 4) << 4);
        tcp[13] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(14), window);
        if (mss.HasValue)
        {
            tcp[20] = 2;
            tcp[21] = 4;
            BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(22), mss.Value);
        }
        byte[] checksumInput = PseudoV6(src, dst, 6, tcp);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(16), Checksum(checksumInput));
        return Ipv6(src, dst, 6, hopLimit, tcp);
    }

    internal static byte[] Ipv6Udp(IPAddress src, IPAddress dst, ushort sourcePort, ushort destinationPort, byte[] payload, byte hopLimit)
    {
        byte[] udp = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(0), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4), (ushort)udp.Length);
        payload.CopyTo(udp, 8);
        ushort checksum = Checksum(PseudoV6(src, dst, 17, udp));
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(6), checksum == 0 ? (ushort)0xFFFF : checksum);
        return Ipv6(src, dst, 17, hopLimit, udp);
    }

    internal static byte[] Ipv6IcmpEcho(IPAddress src, IPAddress dst, ushort id, ushort sequence, byte hopLimit)
    {
        byte[] icmp = BuildIcmpEcho(src, dst, 128, id, sequence);
        return Ipv6(src, dst, 58, hopLimit, icmp);
    }

    internal static byte[] Ipv6IcmpEchoReply(IPAddress src, IPAddress dst, ushort id, ushort sequence, byte hopLimit)
    {
        byte[] icmp = BuildIcmpEcho(src, dst, 129, id, sequence);
        return Ipv6(src, dst, 58, hopLimit, icmp);
    }

    private static byte[] BuildIcmpEcho(IPAddress src, IPAddress dst, byte type, ushort id, ushort sequence)
    {
        byte[] icmp = new byte[8 + 16];
        icmp[0] = type;
        icmp[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4), id);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6), sequence);
        for (int i = 8; i < icmp.Length; i++) icmp[i] = (byte)(i * 7 + 3);
        ushort checksum = Checksum(PseudoV6(src, dst, 58, icmp));
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2), checksum == 0 ? (ushort)0xFFFF : checksum);
        return icmp;
    }

    internal static byte[] Ipv4IcmpError(IPAddress src, IPAddress dst, byte type, byte code, uint mtu, byte[] quoted)
    {
        byte[] icmp = new byte[8 + quoted.Length];
        icmp[0] = type;
        icmp[1] = code;
        if (type == 3 && code == 4) BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6), (ushort)mtu);
        quoted.CopyTo(icmp, 8);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2), Checksum(icmp));
        return Ipv4(src, dst, 1, 64, icmp);
    }

    internal static byte[] Ipv6IcmpError(IPAddress src, IPAddress dst, byte type, byte code, uint mtu, byte[] quoted)
    {
        byte[] icmp = new byte[8 + quoted.Length];
        icmp[0] = type;
        icmp[1] = code;
        if (type == 2) BinaryPrimitives.WriteUInt32BigEndian(icmp.AsSpan(4), mtu);
        quoted.CopyTo(icmp, 8);
        ushort checksum = Checksum(PseudoV6(src, dst, 58, icmp));
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2), checksum == 0 ? (ushort)0xFFFF : checksum);
        return Ipv6(src, dst, 58, 64, icmp);
    }

    internal static byte[] Ipv4TcpData(IPAddress src, IPAddress dst, ushort sourcePort, ushort destinationPort, uint sequence, uint ack, byte flags, ushort window, byte ttl, byte[] payload)
    {
        byte[] tcp = new byte[20 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(0), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(2), destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(4), sequence);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(8), ack);
        tcp[12] = 0x50;
        tcp[13] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(14), window);
        payload.CopyTo(tcp, 20);
        byte[] pseudo = PseudoV4(src, dst, 6, tcp.Length);
        tcp.CopyTo(pseudo, 12);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(16), Checksum(pseudo));
        return Ipv4(src, dst, 6, ttl, tcp);
    }

    internal static byte[] Ipv4IcmpEchoData(IPAddress src, IPAddress dst, ushort id, ushort sequence, byte[] payload)
    {
        byte[] icmp = new byte[8 + payload.Length];
        icmp[0] = 8;
        icmp[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4), id);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6), sequence);
        payload.CopyTo(icmp, 8);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2), Checksum(icmp));
        return Ipv4(src, dst, 1, 64, icmp);
    }
}
