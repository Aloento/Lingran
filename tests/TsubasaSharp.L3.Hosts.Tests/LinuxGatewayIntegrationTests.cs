using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// Real-kernel gate. Must be launched by scripts/v1/l3-linux-netns-test.sh (or an equivalent topology) as root inside a
/// gateway network namespace with a veth egress (default veth-gw), a peer namespace (default tsl3peer) that owns
/// 8.8.8.8, 1.1.1.1, 10.0.0.1, 169.254.169.254, 2606:4700:4700::1111 and fc00::1 on loopback, and no default route
/// from the peer (so replies only return when NAT worked). It does not run when the gate variable is unset.
/// </summary>
public sealed class LinuxGatewayIntegrationTests
{
    private const string GateVariable = "TSUBASHARP_L3_LINUX_GATEWAY_TEST";
    private const string InsideVariable = "TSUBASHARP_L3_GATEWAY_TEST_INSIDE";

    private static string IpPath => File.Exists("/usr/sbin/ip") ? "/usr/sbin/ip" : "/sbin/ip";
    private static string NftPath => File.Exists("/usr/sbin/nft") ? "/usr/sbin/nft" : "/sbin/nft";

    private sealed record IpView(int Version, byte Protocol, IPAddress Source, IPAddress Destination, int Offset, byte[] Packet);

    private static IpView ParseIp(byte[] packet)
    {
        int version = packet[0] >> 4;
        if (version == 4)
        {
            int ihl = (packet[0] & 0x0f) * 4;
            return new IpView(4, packet[9], new IPAddress(packet.AsSpan(12, 4)), new IPAddress(packet.AsSpan(16, 4)), ihl, packet);
        }
        if (version == 6) return new IpView(6, packet[6], new IPAddress(packet.AsSpan(8, 16)), new IPAddress(packet.AsSpan(24, 16)), 40, packet);
        throw new InvalidDataException("Unexpected IP version.");
    }

    private static ushort FoldChecksum(uint sum)
    {
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)~sum;
    }

    private static uint SumBytes(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        int i = 0;
        for (; i + 1 < data.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(i, 2));
        if (i < data.Length) sum += (uint)data[i] << 8;
        return sum;
    }

    private static ushort Checksum(ReadOnlySpan<byte> data) => FoldChecksum(SumBytes(data));

    private static ushort TransportChecksum(IPAddress source, IPAddress destination, byte protocol, ReadOnlySpan<byte> payload)
    {
        bool v6 = source.AddressFamily == AddressFamily.InterNetworkV6;
        byte[] pseudo = new byte[(v6 ? 40 : 12) + payload.Length];
        source.GetAddressBytes().CopyTo(pseudo, 0);
        destination.GetAddressBytes().CopyTo(pseudo, v6 ? 16 : 4);
        if (v6)
        {
            BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(32, 4), (uint)payload.Length);
            pseudo[39] = protocol;
        }
        else
        {
            pseudo[9] = protocol;
            BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(10, 2), (ushort)payload.Length);
        }
        payload.CopyTo(pseudo.AsSpan(v6 ? 40 : 12));
        return Checksum(pseudo);
    }

    private static byte[] WrapIp(IPAddress source, IPAddress destination, byte protocol, ReadOnlySpan<byte> payload)
    {
        bool v6 = source.AddressFamily == AddressFamily.InterNetworkV6;
        if (v6)
        {
            byte[] packet = new byte[40 + payload.Length];
            packet[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)payload.Length);
            packet[6] = protocol;
            packet[7] = 64;
            source.GetAddressBytes().CopyTo(packet, 8);
            destination.GetAddressBytes().CopyTo(packet, 24);
            payload.CopyTo(packet.AsSpan(40));
            return packet;
        }
        else
        {
            byte[] packet = new byte[20 + payload.Length];
            packet[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)(20 + payload.Length));
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)Random.Shared.Next(1, 60000));
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), 0x4000);
            packet[8] = 64;
            packet[9] = protocol;
            source.GetAddressBytes().CopyTo(packet, 12);
            destination.GetAddressBytes().CopyTo(packet, 16);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), Checksum(packet.AsSpan(0, 20)));
            payload.CopyTo(packet.AsSpan(20));
            return packet;
        }
    }

    private static byte[] BuildEcho(IPAddress source, IPAddress destination, ushort id, ushort sequence, ReadOnlySpan<byte> data)
    {
        bool v6 = source.AddressFamily == AddressFamily.InterNetworkV6;
        byte[] icmp = new byte[8 + data.Length];
        icmp[0] = v6 ? (byte)128 : (byte)8;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4, 2), id);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6, 2), sequence);
        data.CopyTo(icmp.AsSpan(8));
        ushort sum = v6 ? TransportChecksum(source, destination, 58, icmp) : Checksum(icmp);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), sum);
        return WrapIp(source, destination, v6 ? (byte)58 : (byte)1, icmp);
    }

    private static byte[] BuildUdp(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, ReadOnlySpan<byte> data)
    {
        bool v6 = source.AddressFamily == AddressFamily.InterNetworkV6;
        byte[] udp = new byte[8 + data.Length];
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(0, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4, 2), (ushort)udp.Length);
        data.CopyTo(udp.AsSpan(8));
        ushort sum = TransportChecksum(source, destination, 17, udp);
        if (sum == 0) sum = 0xffff;
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(6, 2), sum);
        return WrapIp(source, destination, 17, udp);
    }

    private static byte[] BuildTcpSyn(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, uint sequence, ushort mss, byte flags = 0x02)
    {
        bool v6 = source.AddressFamily == AddressFamily.InterNetworkV6;
        byte[] options = [2, 4, (byte)(mss >> 8), (byte)mss, 1, 1, 1, 1];
        byte[] tcp = new byte[20 + options.Length];
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(0, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.AsSpan(4, 4), sequence);
        tcp[12] = (byte)((tcp.Length / 4) << 4);
        tcp[13] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(14, 2), 65535);
        options.CopyTo(tcp.AsSpan(20));
        ushort sum = TransportChecksum(source, destination, 6, tcp);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(16, 2), sum);
        return WrapIp(source, destination, 6, tcp);
    }

    private static ushort ParseTcpMss(byte[] packet)
    {
        IpView view = ParseIp(packet);
        ReadOnlySpan<byte> tcp = view.Packet.AsSpan(view.Offset);
        int offset = (tcp[12] >> 4) * 4;
        int i = 20;
        while (i < offset)
        {
            byte kind = tcp[i];
            if (kind == 0) break;
            if (kind == 1) { i++; continue; }
            if (i + 1 >= offset) break;
            int length = tcp[i + 1];
            if (length < 2 || i + length > offset) break;
            if (kind == 2 && length == 4) return BinaryPrimitives.ReadUInt16BigEndian(tcp.Slice(i + 2, 2));
            i += length;
        }
        throw new InvalidDataException("TCP packet has no MSS option.");
    }

    private static bool IsEchoReply(byte[] packet, IPAddress source, IPAddress destination, ushort id, ushort sequence)
    {
        try
        {
            IpView view = ParseIp(packet);
            if (!view.Source.Equals(source) || !view.Destination.Equals(destination)) return false;
            ReadOnlySpan<byte> icmp = view.Packet.AsSpan(view.Offset);
            if (view.Version == 4) return view.Protocol == 1 && icmp[0] == 0 && BinaryPrimitives.ReadUInt16BigEndian(icmp.Slice(4, 2)) == id && BinaryPrimitives.ReadUInt16BigEndian(icmp.Slice(6, 2)) == sequence;
            return view.Protocol == 58 && icmp[0] == 129 && BinaryPrimitives.ReadUInt16BigEndian(icmp.Slice(4, 2)) == id && BinaryPrimitives.ReadUInt16BigEndian(icmp.Slice(6, 2)) == sequence;
        }
        catch (Exception) { return false; }
    }

    private static bool IsPortUnreachable(byte[] packet, int version, IPAddress source, IPAddress destination, ushort embeddedDestinationPort)
    {
        try
        {
            IpView view = ParseIp(packet);
            if (view.Version != version || !view.Source.Equals(source) || !view.Destination.Equals(destination)) return false;
            ReadOnlySpan<byte> icmp = view.Packet.AsSpan(view.Offset);
            if (version == 4)
            {
                if (view.Protocol != 1 || icmp[0] != 3 || icmp[1] != 3) return false;
            }
            else
            {
                if (view.Protocol != 58 || icmp[0] != 1 || icmp[1] != 4) return false;
            }
            ReadOnlySpan<byte> inner = icmp.Slice(8);
            int innerOffset = version == 4 ? (inner[0] & 0x0f) * 4 : 40;
            return inner[version == 4 ? 9 : 6] == 17 && BinaryPrimitives.ReadUInt16BigEndian(inner.Slice(innerOffset + 2, 2)) == embeddedDestinationPort;
        }
        catch (Exception) { return false; }
    }

    private static byte[]? TryRead(IL3TunDevice tun, int timeoutMs)
    {
        byte[] buffer = new byte[2048];
        using var cts = new CancellationTokenSource(timeoutMs);
        try
        {
            int read = tun.ReadPacketAsync(buffer, cts.Token).AsTask().GetAwaiter().GetResult();
            return read > 0 ? buffer.AsSpan(0, read).ToArray() : null;
        }
        catch (OperationCanceledException) { return null; }
    }

    private static async Task<byte[]> ReadMatchingAsync(IL3TunDevice tun, Func<byte[], bool> match, int timeoutMs)
    {
        byte[] buffer = new byte[2048];
        using var cts = new CancellationTokenSource(timeoutMs);
        try
        {
            while (true)
            {
                int read = await tun.ReadPacketAsync(buffer, cts.Token).ConfigureAwait(false);
                byte[] packet = buffer.AsSpan(0, read).ToArray();
                if (match(packet)) return packet;
            }
        }
        catch (OperationCanceledException)
        {
            throw new TimeoutException("Timed out waiting for the expected packet from the TUN device.");
        }
    }

    private static bool IsClientPoolDestination(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        return address.AddressFamily == AddressFamily.InterNetwork
            ? bytes[0] == 100 && bytes[1] == 64 && bytes[2] == 10
            : bytes[0] == 0xfd && bytes[1] == 0x00 && bytes[2] == 0x00 && bytes[3] == 0x10;
    }

    private static async Task AssertSilentAsync(IL3TunDevice tun, int timeoutMs = 650)
    {
        byte[] buffer = new byte[2048];
        using var cts = new CancellationTokenSource(timeoutMs);
        try
        {
            while (true)
            {
                int read = await tun.ReadPacketAsync(buffer, cts.Token).ConfigureAwait(false);
                // The host kernel legitimately emits IPv6 link-local control reports (MLD/RS/NS) on the gateway TUN
                // interface itself (multicast ff02::/16, never addressed to a client pool address). Those are not
                // responses to the denied client packet; L3QuicServer drops them because no lease owns that destination.
                // Only packets addressed into the client pools would indicate that a denied flow was answered.
                byte[] packet = buffer.AsSpan(0, read).ToArray();
                IpView view = ParseIp(packet);
                if (!IsClientPoolDestination(view.Destination)) continue;
                throw new InvalidOperationException("Expected the packet to be dropped, but the TUN device received " + Convert.ToHexString(packet));
            }
        }
        catch (OperationCanceledException) { }
    }

    private static async Task<L3CommandResult> RunAsync(string executable, params string[] arguments)
    {
        return await new L3ProcessCommandRunner().RunAsync(executable, arguments, CancellationToken.None).ConfigureAwait(false);
    }

    private static async Task RunCheckedAsync(string executable, params string[] arguments)
    {
        L3CommandResult result = await RunAsync(executable, arguments).ConfigureAwait(false);
        if (!result.Succeeded) throw new InvalidOperationException(executable + " " + string.Join(' ', arguments) + " failed: " + result.StandardError + " " + result.StandardOutput);
    }

    private static async Task RunInNsAsync(string ip, string ns, params string[] arguments)
    {
        await RunCheckedAsync(ip, ["netns", "exec", ns, .. arguments]).ConfigureAwait(false);
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> condition, string description, int timeoutMs = 2500)
    {
        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.ElapsedMilliseconds < timeoutMs)
        {
            if (await condition().ConfigureAwait(false)) return;
            await Task.Delay(50).ConfigureAwait(false);
        }
        throw new TimeoutException("Timed out waiting for " + description + ".");
    }

    // Linux 7.0 no longer exposes /proc/net/nf_conntrack; query the same ctnetlink dump path the production
    // cleaner uses. A negative result is a netlink failure, never evidence of absence.
    private static async Task<int> CountConntrackAsync(IPAddress address)
    {
        int count = await new L3NetlinkConntrackCleaner().CountAddressAsync(address).ConfigureAwait(false);
        if (count < 0) throw new InvalidOperationException("ctnetlink diagnostic dump failed for " + address + ".");
        return count;
    }

    private static L3LeaseSnapshot Lease(byte families, IPAddress? v4, IPAddress? v6) => new()
    {
        LeaseId = 1,
        State = L3LeaseState.Active,
        FamilyMask = families,
        Mtu = 1500,
        TtlSeconds = 300,
        Ipv4Address = v4 ?? IPAddress.Any,
        Ipv6Address = v6 ?? IPAddress.IPv6Any,
        CreatedAt = TimeSpan.Zero,
        ExpiresAt = TimeSpan.FromMinutes(10),
    };

    private static L3LinuxGatewayOptions CreateOptions(string dir, L3PolicyTable policy, string egress)
    {
        return new L3LinuxGatewayOptions
        {
            StateDirectory = dir,
            EgressInterface = egress,
            TunName = "tsl3it0",
            NftTableName = "tsl3it",
            RouteTable = 4250,
            RulePriority = 4250,
            LeaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.All),
            Policy = policy,
            IpCommandPath = IpPath,
            NftCommandPath = NftPath,
        };
    }

    private static L3PolicyTable StrictPolicy() => L3PolicyTable.Create([
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("8.8.8.8"), 32), L3TransportProtocols.Icmp),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("8.8.8.8"), 32), L3TransportProtocols.Tcp, L3PortRange.Any),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("8.8.8.8"), 32), L3TransportProtocols.Udp, new L3PortRange(53, 53)),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2606:4700:4700::1111"), 128), L3TransportProtocols.Icmpv6),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2606:4700:4700::1111"), 128), L3TransportProtocols.Tcp, L3PortRange.Any),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2606:4700:4700::1111"), 128), L3TransportProtocols.Udp, new L3PortRange(53, 53)),
    ]);

    private static L3PolicyTable BroadPolicy() => L3PolicyTable.Create([
        new L3PolicyRule(new L3IpPrefix(IPAddress.Any, 0), L3TransportProtocols.Icmp | L3TransportProtocols.Tcp | L3TransportProtocols.Udp, L3PortRange.Any),
        new L3PolicyRule(new L3IpPrefix(IPAddress.IPv6Any, 0), L3TransportProtocols.Icmpv6 | L3TransportProtocols.Tcp | L3TransportProtocols.Udp, L3PortRange.Any),
    ]);

    private static async Task AssertCleanAsync(L3LinuxGatewayOptions options, string ipPath, string nftPath, string dir)
    {
        Assert.False(File.Exists(Path.Combine(dir, options.JournalFileName)), "journal must be removed");
        L3CommandResult table = await RunAsync(nftPath, "list", "table", "inet", options.NftTableName).ConfigureAwait(false);
        Assert.False(table.Succeeded, "owned nft table must be absent");
        L3CommandResult link = await RunAsync(ipPath, "link", "show", "dev", options.TunName).ConfigureAwait(false);
        Assert.False(link.Succeeded, "owned TUN must be absent");
        L3CommandResult rule4 = await RunAsync(ipPath, "-4", "rule", "show").ConfigureAwait(false);
        L3CommandResult rule6 = await RunAsync(ipPath, "-6", "rule", "show").ConfigureAwait(false);
        Assert.False(L3LinuxGatewayBackend.ContainsPriority(rule4.StandardOutput, options.RulePriority), "owned IPv4 rule must be absent");
        Assert.False(L3LinuxGatewayBackend.ContainsPriority(rule6.StandardOutput, options.RulePriority), "owned IPv6 rule must be absent");
        L3CommandResult route4 = await RunAsync(ipPath, "-4", "route", "show", "table", options.RouteTable.ToString(System.Globalization.CultureInfo.InvariantCulture)).ConfigureAwait(false);
        L3CommandResult route6 = await RunAsync(ipPath, "-6", "route", "show", "table", options.RouteTable.ToString(System.Globalization.CultureInfo.InvariantCulture)).ConfigureAwait(false);
        Assert.True(string.IsNullOrWhiteSpace(route4.StandardOutput), "owned IPv4 route table must be empty: " + route4.StandardOutput);
        Assert.True(string.IsNullOrWhiteSpace(route6.StandardOutput), "owned IPv6 route table must be empty: " + route6.StandardOutput);
        Assert.Equal("0", (await File.ReadAllTextAsync("/proc/sys/net/ipv4/ip_forward")).Trim());
        Assert.Equal("0", (await File.ReadAllTextAsync("/proc/sys/net/ipv6/conf/all/forwarding")).Trim());
    }

    private static void WriteSysctl(string key, string value)
    {
        string path = "/proc/sys/" + key.Replace('.', '/');
        File.WriteAllText(path, value);
    }

    private static string ReadSysctl(string key) => File.ReadAllText("/proc/sys/" + key.Replace('.', '/')).Trim();

    private static async Task CreateOrphanStateAsync(L3LinuxGatewayOptions options, int egressMtu, string dir, string nftPath)
    {
        L3GatewayJournal journal = L3GatewayJournal.Create(options, egressMtu);
        // Only global sysctls survive the vanished process/TUN; per-TUN controls must be skipped by recovery.
        (string Key, string Original, string Applied)[] entries =
        [
            ("net.ipv4.ip_forward", "0", "1"),
            ("net.ipv4.conf.tsl3it0.rp_filter", "1", "2"),
            ("net.ipv6.conf.all.forwarding", "0", "1"),
            ("net.ipv6.conf.tsl3it0.accept_ra", "1", "0"),
            ("net.ipv6.conf.tsl3it0.autoconf", "1", "0"),
        ];
        foreach ((string key, string original, string applied) in entries)
        {
            journal.Sysctls.Add(new L3SysctlJournalEntry { Key = key, Original = original, Applied = applied });
        }
        File.WriteAllText(Path.Combine(dir, options.JournalFileName), JsonSerializer.Serialize(journal));
        WriteSysctl("net.ipv4.ip_forward", "1");
        WriteSysctl("net.ipv6.conf.all.forwarding", "1");
        await RunCheckedAsync(IpPath, "-4", "rule", "add", "priority", options.RulePriority.ToString(System.Globalization.CultureInfo.InvariantCulture), "to", options.LeaseOptions.Ipv4Pool!.ToString(), "lookup", options.RouteTable.ToString(System.Globalization.CultureInfo.InvariantCulture)).ConfigureAwait(false);
        await RunCheckedAsync(IpPath, "-6", "rule", "add", "priority", options.RulePriority.ToString(System.Globalization.CultureInfo.InvariantCulture), "to", options.LeaseOptions.Ipv6Pool!.ToString(), "lookup", options.RouteTable.ToString(System.Globalization.CultureInfo.InvariantCulture)).ConfigureAwait(false);
        string script = L3LinuxNftables.BuildScript(options, egressMtu);
        string scriptPath = Path.Combine(dir, "orphan.nft");
        await File.WriteAllTextAsync(scriptPath, script).ConfigureAwait(false);
        try
        {
            await RunCheckedAsync(nftPath, "-f", scriptPath).ConfigureAwait(false);
        }
        finally
        {
            File.Delete(scriptPath);
        }
    }

    private sealed class FailOnceRouteAddRunner(IL3CommandRunner inner) : IL3CommandRunner
    {
        public int FailuresInjected { get; private set; }

        public ValueTask<L3CommandResult> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken cancellationToken = default)
        {
            if (FailuresInjected == 0 && arguments.Count >= 3 && arguments[0] == "-4" && arguments[1] == "route" && arguments[2] == "add")
            {
                FailuresInjected++;
                return ValueTask.FromResult(new L3CommandResult(1, "", "injected early failure before route creation"));
            }
            return inner.RunAsync(executable, arguments, cancellationToken);
        }
    }

    private const string PeerHelperScript = """
import socket,struct,sys,threading
family=sys.argv[1]
iface='veth-peer'
if family=='4':
    addr='8.8.8.8'; af=socket.AF_INET; ethertype=0x0800
else:
    addr='2606:4700:4700::1111'; af=socket.AF_INET6; ethertype=0x86dd
raw=socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
raw.bind((iface,0))
srv=socket.socket(af, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((addr, 80))
srv.listen(4)
def accept_loop():
    while True:
        try:
            c,a=srv.accept()
            threading.Timer(5.0, c.close).start()
        except Exception:
            return
threading.Thread(target=accept_loop, daemon=True).start()
print('READY', flush=True)
while True:
    pkt,_=raw.recvfrom(65535)
    if len(pkt)<14: continue
    et=struct.unpack('!H',pkt[12:14])[0]
    if et!=ethertype: continue
    if family=='4':
        ip=pkt[14:]
        if len(ip)<20 or ip[0]>>4!=4 or ip[9]!=6: continue
        ihl=(ip[0]&15)*4
        src=socket.inet_ntop(socket.AF_INET,ip[12:16]); dst=socket.inet_ntop(socket.AF_INET,ip[16:20])
        if src!='198.51.100.1' or dst!='8.8.8.8': continue
        tcp=ip[ihl:]
    else:
        ip=pkt[14:]
        if len(ip)<40 or ip[0]>>4!=6 or ip[6]!=6: continue
        src=socket.inet_ntop(socket.AF_INET6,ip[8:24]); dst=socket.inet_ntop(socket.AF_INET6,ip[24:40])
        if src!='fd00:200::1' or dst!='2606:4700:4700::1111': continue
        tcp=ip[40:]
    if len(tcp)<20: continue
    off=(tcp[12]>>4)*4
    flags=tcp[13]
    if (flags & 0x02)==0 or (flags & 0x10)!=0: continue
    mss=None
    i=20
    while i<off:
        kind=tcp[i]
        if kind==0: break
        if kind==1: i+=1; continue
        if i+1>=off: break
        ln=tcp[i+1]
        if ln<2 or i+ln>off: break
        if kind==2 and ln==4: mss=struct.unpack('!H',tcp[i+2:i+4])[0]
        i+=ln
    print('SYN',mss,flush=True)
""";

    private sealed class PeerTcpHelper : IAsyncDisposable
    {
        private readonly Process _process;
        private readonly Task<string> _stderr;
        private PeerTcpHelper(Process process)
        {
            _process = process;
            _stderr = process.StandardError.ReadToEndAsync();
        }

        public static async Task<PeerTcpHelper> StartAsync(string ipPath, string peerNamespace, string family)
        {
            var psi = new ProcessStartInfo { FileName = ipPath, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            psi.ArgumentList.Add("netns");
            psi.ArgumentList.Add("exec");
            psi.ArgumentList.Add(peerNamespace);
            psi.ArgumentList.Add("python3");
            psi.ArgumentList.Add("-u");
            psi.ArgumentList.Add("-c");
            psi.ArgumentList.Add(PeerHelperScript);
            psi.ArgumentList.Add(family);
            psi.Environment.Remove("LD_PRELOAD");
            var process = Process.Start(psi) ?? throw new InvalidOperationException("Could not start peer python helper.");
            var helper = new PeerTcpHelper(process);
            string? line = await process.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            if (line != "READY") throw new InvalidOperationException("Peer helper did not become ready: " + line + " " + await helper._stderr.ConfigureAwait(false));
            return helper;
        }

        public async Task<int> ReadSynMssAsync(int timeoutMs = 3000)
        {
            using var cts = new CancellationTokenSource(timeoutMs);
            while (true)
            {
                string? line;
                try { line = await _process.StandardOutput.ReadLineAsync(cts.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { throw new TimeoutException("Timed out waiting for peer SYN MSS; stderr: " + await _stderr.ConfigureAwait(false)); }
                if (line is null) throw new InvalidOperationException("Peer helper exited before capturing SYN; stderr: " + await _stderr.ConfigureAwait(false));
                if (line.StartsWith("SYN ", StringComparison.Ordinal))
                {
                    string value = line[4..].Trim();
                    return int.Parse(value, System.Globalization.CultureInfo.InvariantCulture);
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            try { if (!_process.HasExited) _process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            try { await _process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); } catch (Exception) { }
            _process.Dispose();
        }
    }

    [Fact]
    [Trait("Category", "LinuxRootIntegration")]
    public async Task Real_linux_netns_gateway_handles_l3_icmp_nat_policy_mss_conntrack_and_recovery()
    {
        if (!OperatingSystem.IsLinux()) return;
        if (Environment.GetEnvironmentVariable(GateVariable) != "1") return;
        Assert.True(Environment.IsPrivilegedProcess, GateVariable + "=1 requires root/CAP_NET_ADMIN.");
        Assert.True(Environment.GetEnvironmentVariable(InsideVariable) == "1", "Run scripts/v1/l3-linux-netns-test.sh; this test requires the prepared gateway network namespace.");
        Assert.True(File.Exists(IpPath), "iproute2 is required.");
        Assert.True(File.Exists(NftPath), "nftables is required.");
        string egress = Environment.GetEnvironmentVariable("TSUBASHARP_L3_GATEWAY_TEST_EGRESS") ?? "veth-gw";
        string peer = Environment.GetEnvironmentVariable("TSUBASHARP_L3_GATEWAY_TEST_PEER") ?? "tsl3peer";
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-real-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        L3LinuxGatewayOptions strictOptions = CreateOptions(dir, StrictPolicy(), egress);
        L3LinuxGatewayOptions broadOptions = strictOptions with { Policy = BroadPolicy() };
        IPAddress v4Client = IPAddress.Parse("100.64.10.2");
        IPAddress v6Client = IPAddress.Parse("fd00:10::2");
        IPAddress v4Public = IPAddress.Parse("8.8.8.8");
        IPAddress v6Public = IPAddress.Parse("2606:4700:4700::1111");
        IPAddress egressV4 = IPAddress.Parse("198.51.100.1");
        L3LinuxGatewayBackend? backend = null;
        try
        {
            // ---------- Phase A: strict policy, IPv4/IPv6 echo, ICMP errors, policy drops, conntrack cleanup ----------
            backend = new L3LinuxGatewayBackend(strictOptions);
            await backend.StartAsync();
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            Assert.Equal("1", ReadSysctl("net.ipv4.ip_forward"));
            Assert.Equal("1", ReadSysctl("net.ipv6.conf.all.forwarding"));
            Assert.Equal("tsl3it0", backend.TunDevice.Name);
            IL3TunDevice tun = backend.TunDevice;

            await tun.WritePacketAsync(BuildEcho(v4Client, v4Public, 0x1234, 1, [1, 2, 3, 4]), CancellationToken.None);
            byte[] v4Reply = await ReadMatchingAsync(tun, p => IsEchoReply(p, v4Public, v4Client, 0x1234, 1), 3000);
            Assert.Equal(4, ParseIp(v4Reply).Version);

            await tun.WritePacketAsync(BuildEcho(v6Client, v6Public, 0x2345, 1, [5, 6, 7, 8]), CancellationToken.None);
            byte[] v6Reply = await ReadMatchingAsync(tun, p => IsEchoReply(p, v6Public, v6Client, 0x2345, 1), 3000);
            Assert.Equal(6, ParseIp(v6Reply).Version);

            // UDP/53 is allowed and peer has no listener: it generates ICMP(v6) port unreachable,
            // which the gateway conntrack translates and forwards back into the TUN.
            await tun.WritePacketAsync(BuildUdp(v4Client, v4Public, 41000, 53, [1, 2, 3]), CancellationToken.None);
            _ = await ReadMatchingAsync(tun, p => IsPortUnreachable(p, 4, v4Public, v4Client, 53), 3000);
            await tun.WritePacketAsync(BuildUdp(v6Client, v6Public, 41001, 53, [1, 2, 3]), CancellationToken.None);
            _ = await ReadMatchingAsync(tun, p => IsPortUnreachable(p, 6, v6Public, v6Client, 53), 3000);

            // UDP/54 is not in the allowlist (53 only) and 1.1.1.1 is not allowed for ICMP.
            await tun.WritePacketAsync(BuildUdp(v4Client, v4Public, 41002, 54, [1]), CancellationToken.None);
            await AssertSilentAsync(tun);
            await tun.WritePacketAsync(BuildUdp(v6Client, v6Public, 41003, 54, [1]), CancellationToken.None);
            await AssertSilentAsync(tun);
            await tun.WritePacketAsync(BuildEcho(v4Client, IPAddress.Parse("1.1.1.1"), 0x3456, 1, [1]), CancellationToken.None);
            await AssertSilentAsync(tun);

            await WaitUntilAsync(async () => await CountConntrackAsync(v4Client) > 0, "IPv4 lease conntrack entry");
            await WaitUntilAsync(async () => await CountConntrackAsync(v6Client) > 0, "IPv6 lease conntrack entry");
            Assert.True(await backend.ClearLeaseAsync(Lease(L3AddressFamilies.IPv4, v4Client, null)), "per-lease IPv4 conntrack cleanup must succeed");
            await WaitUntilAsync(async () => await CountConntrackAsync(v4Client) == 0, "IPv4 conntrack entries including related ICMP errors to be removed");
            Assert.True(await backend.ClearLeaseAsync(Lease(L3AddressFamilies.IPv6, null, v6Client)), "per-lease IPv6 conntrack cleanup must succeed");
            await WaitUntilAsync(async () => await CountConntrackAsync(v6Client) == 0, "IPv6 conntrack entries including related ICMP errors to be removed");

            Assert.True(await backend.RollbackAsync());
            await backend.DisposeAsync();
            backend = null;
            await AssertCleanAsync(strictOptions, IpPath, NftPath, dir);

            // ---------- Phase B: broad allowlist still cannot reach special/pool/local destinations ----------
            backend = new L3LinuxGatewayBackend(broadOptions);
            await backend.StartAsync();
            tun = backend.TunDevice;
            await tun.WritePacketAsync(BuildEcho(v4Client, v4Public, 0x4234, 1, [1]), CancellationToken.None);
            _ = await ReadMatchingAsync(tun, p => IsEchoReply(p, v4Public, v4Client, 0x4234, 1), 3000);

            foreach ((IPAddress destination, ushort id) in new[] { (IPAddress.Parse("10.0.0.1"), (ushort)0x5001), (IPAddress.Parse("169.254.169.254"), (ushort)0x5002), (IPAddress.Parse("100.64.10.1"), (ushort)0x5003) })
            {
                await tun.WritePacketAsync(BuildEcho(v4Client, destination, id, 1, [1, 2]), CancellationToken.None);
                await AssertSilentAsync(tun, 450);
            }
            await tun.WritePacketAsync(BuildEcho(v6Client, IPAddress.Parse("fc00::1"), 0x5004, 1, [1, 2]), CancellationToken.None);
            await AssertSilentAsync(tun, 450);
            await tun.WritePacketAsync(BuildEcho(v6Client, IPAddress.Parse("fd00:10::1"), 0x5005, 1, [1, 2]), CancellationToken.None);
            await AssertSilentAsync(tun, 450);

            Assert.True(await backend.RollbackAsync());
            await backend.DisposeAsync();
            backend = null;
            await AssertCleanAsync(broadOptions, IpPath, NftPath, dir);

            // ---------- Phase C: conditional MSS clamp on SYN and SYN-ACK for real egress MTUs 1280/1400/1500 ----------
            foreach (int egressMtu in new[] { 1280, 1400, 1500 })
            {
                try
                {
                    await RunCheckedAsync(IpPath, "link", "set", "dev", egress, "mtu", egressMtu.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    backend = new L3LinuxGatewayBackend(strictOptions);
                    await backend.StartAsync();
                    tun = backend.TunDevice;
                    int expectedV4 = Math.Min(1500, egressMtu) - 40;
                    int expectedV6 = Math.Min(1500, egressMtu) - 60;

                    await using (var helper4 = await PeerTcpHelper.StartAsync(IpPath, peer, "4"))
                    {
                        await tun.WritePacketAsync(BuildTcpSyn(v4Client, v4Public, 42000, 80, 1000, 1460), CancellationToken.None);
                        Assert.Equal(expectedV4, await helper4.ReadSynMssAsync());
                        byte[] synAck4 = await ReadMatchingAsync(tun, p =>
                        {
                            try
                            {
                                IpView view = ParseIp(p);
                                if (view.Version != 4 || view.Protocol != 6 || !view.Source.Equals(v4Public) || !view.Destination.Equals(v4Client)) return false;
                                byte flags = view.Packet[view.Offset + 13];
                                return (flags & 0x12) == 0x12;
                            }
                            catch (Exception) { return false; }
                        }, 3000);
                        Assert.Equal((ushort)expectedV4, ParseTcpMss(synAck4));
                    }

                    await using (var helper6 = await PeerTcpHelper.StartAsync(IpPath, peer, "6"))
                    {
                        await tun.WritePacketAsync(BuildTcpSyn(v6Client, v6Public, 42001, 80, 1000, 1440), CancellationToken.None);
                        Assert.Equal(expectedV6, await helper6.ReadSynMssAsync());
                        byte[] synAck6 = await ReadMatchingAsync(tun, p =>
                        {
                            try
                            {
                                IpView view = ParseIp(p);
                                if (view.Version != 6 || view.Protocol != 6 || !view.Source.Equals(v6Public) || !view.Destination.Equals(v6Client)) return false;
                                byte flags = view.Packet[view.Offset + 13];
                                return (flags & 0x12) == 0x12;
                            }
                            catch (Exception) { return false; }
                        }, 3000);
                        Assert.Equal((ushort)expectedV6, ParseTcpMss(synAck6));
                    }

                    Assert.True(await backend.RollbackAsync());
                    await backend.DisposeAsync();
                    backend = null;
                    await AssertCleanAsync(strictOptions, IpPath, NftPath, dir);
                }
                finally
                {
                    if (backend is not null)
                    {
                        _ = await backend.RollbackAsync();
                        await backend.DisposeAsync();
                        backend = null;
                    }
                    await RunCheckedAsync(IpPath, "link", "set", "dev", egress, "mtu", "1500");
                }
            }

            // ---------- Phase D: crash recovery on a real kernel (orphan nft table/rules/global sysctls/journal, no TUN) ----------
            await CreateOrphanStateAsync(strictOptions, 1500, dir, NftPath);
            Assert.True(File.Exists(Path.Combine(dir, strictOptions.JournalFileName)));
            Assert.Equal("1", ReadSysctl("net.ipv4.ip_forward"));
            backend = new L3LinuxGatewayBackend(strictOptions);
            await backend.StartAsync();
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            Assert.Equal("1", ReadSysctl("net.ipv4.ip_forward"));
            Assert.Equal("1", ReadSysctl("net.ipv6.conf.all.forwarding"));
            L3GatewayJournal fresh = L3GatewayJournal.Deserialize(await File.ReadAllTextAsync(Path.Combine(dir, strictOptions.JournalFileName)));
            Assert.Equal("0", fresh.Sysctls.Single(s => s.Key == "net.ipv4.ip_forward").Original);
            Assert.Equal("0", fresh.Sysctls.Single(s => s.Key == "net.ipv6.conf.all.forwarding").Original);
            // New TUN defaults come from the kernel's per-interface defaults in this namespace, not from the vanished interface.
            Assert.Contains(fresh.Sysctls, s => s.Key == "net.ipv4.conf.tsl3it0.rp_filter");
            Assert.Contains(fresh.Sysctls, s => s.Key == "net.ipv6.conf.tsl3it0.accept_ra");
            Assert.All(fresh.Sysctls, s => Assert.True(s.Original.Length > 0 && s.Original.All(char.IsAsciiDigit)));

            Assert.True(await backend.RollbackAsync());
            await backend.DisposeAsync();
            backend = null;
            await AssertCleanAsync(strictOptions, IpPath, NftPath, dir);

            // ---------- Phase E: never-allocated FIB tables (fresh namespaces) early-failure rollback + orphan recovery ----------
            // A fresh network namespace fails "ip route show table N" with exit 2 "FIB table does not exist" until the
            // first route is added. Tables 4251/4252 have never been allocated in this gateway namespace, unlike 4250
            // used by Phases A-D. Rollback and recovery must treat only that exact error as an empty owned table.
            L3LinuxGatewayOptions fresh1Options = strictOptions with
            {
                StateDirectory = Path.Combine(dir, "fresh-early"),
                RouteTable = strictOptions.RouteTable + 1,
                RulePriority = strictOptions.RulePriority + 1,
            };
            Directory.CreateDirectory(fresh1Options.StateDirectory);
            L3CommandResult fresh1Probe = await RunAsync(IpPath, "-4", "route", "show", "table", fresh1Options.RouteTable.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Assert.False(fresh1Probe.Succeeded, "private IPv4 FIB table 4251 must never have been allocated");
            Assert.Contains("FIB table does not exist", fresh1Probe.StandardError + fresh1Probe.StandardOutput, StringComparison.Ordinal);
            var realRunner = new L3ProcessCommandRunner();
            var failingRunner = new FailOnceRouteAddRunner(realRunner);
            backend = new L3LinuxGatewayBackend(fresh1Options, failingRunner, sysctl: null, conntrack: null, openTun: null, enforceHost: true);
            L3GatewayException earlyFailure = await Assert.ThrowsAsync<L3GatewayException>(() => backend.StartAsync().AsTask());
            Assert.Contains("rolled back", earlyFailure.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(1, failingRunner.FailuresInjected);
            Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
            Assert.False(File.Exists(Path.Combine(fresh1Options.StateDirectory, fresh1Options.JournalFileName)), "early-failure automatic rollback must remove the journal");
            await AssertCleanAsync(fresh1Options, IpPath, NftPath, fresh1Options.StateDirectory);
            // Same backend and state directory: the fresh table is still unallocated, preflight tolerates the
            // missing-FIB result, and the real first route allocation now succeeds.
            await backend.StartAsync();
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            Assert.True(await backend.RollbackAsync());
            await backend.DisposeAsync();
            backend = null;
            await AssertCleanAsync(fresh1Options, IpPath, NftPath, fresh1Options.StateDirectory);

            L3LinuxGatewayOptions fresh2Options = strictOptions with
            {
                StateDirectory = Path.Combine(dir, "fresh-orphan"),
                RouteTable = strictOptions.RouteTable + 2,
                RulePriority = strictOptions.RulePriority + 2,
            };
            Directory.CreateDirectory(fresh2Options.StateDirectory);
            L3CommandResult fresh2Probe = await RunAsync(IpPath, "-6", "route", "show", "table", fresh2Options.RouteTable.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Assert.False(fresh2Probe.Succeeded, "private IPv6 FIB table 4252 must never have been allocated");
            Assert.Contains("FIB table does not exist", fresh2Probe.StandardError + fresh2Probe.StandardOutput, StringComparison.Ordinal);
            // Crash residue: journal + nft table/rules + global forwarding sysctls, but no TUN and never any route.
            await CreateOrphanStateAsync(fresh2Options, 1500, fresh2Options.StateDirectory, NftPath);
            backend = new L3LinuxGatewayBackend(fresh2Options);
            await backend.StartAsync();
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            Assert.Equal("1", ReadSysctl("net.ipv4.ip_forward"));
            Assert.Equal("1", ReadSysctl("net.ipv6.conf.all.forwarding"));
            L3GatewayJournal fresh2Journal = L3GatewayJournal.Deserialize(await File.ReadAllTextAsync(Path.Combine(fresh2Options.StateDirectory, fresh2Options.JournalFileName)));
            Assert.Equal("0", fresh2Journal.Sysctls.Single(s => s.Key == "net.ipv4.ip_forward").Original);
            Assert.Equal("0", fresh2Journal.Sysctls.Single(s => s.Key == "net.ipv6.conf.all.forwarding").Original);
            Assert.True(await backend.RollbackAsync());
            await backend.DisposeAsync();
            backend = null;
            await AssertCleanAsync(fresh2Options, IpPath, NftPath, fresh2Options.StateDirectory);
        }
        finally
        {
            if (backend is not null)
            {
                _ = await backend.RollbackAsync();
                await backend.DisposeAsync();
            }
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}
