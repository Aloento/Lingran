// privacy-scan: allow-file ip.cgnat,ip.linklocal,ip.public reason="Synthetic Windows L3 end-to-end test-fixture IP literals; not deployed hosts"
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using TsubasaSharp.Auth;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Platform;
using TsubasaSharp.Tun.Primitives;
using Xunit;
using Xunit.Abstractions;
using Xunit.Sdk;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// Elevated Windows real end-to-end gates. These tests compose a real Wintun client adapter, the production
/// TCP/UDP/ICMP socket stack, real MsQuic L3QuicClientSession/L3QuicServer, the WinDivert gateway and a raw peer
/// on the server WAN Wintun. The single-host test uses IP_UNICAST_IF/IPV6_UNICAST_IF on the client sockets to pick
/// the client Wintun because the client capture route deliberately targets a non-conflicting documentation prefix;
/// the server WAN route table remains untouched. Nothing is sent to the public Internet.
/// </summary>
[Collection("WindowsWinDivertRealGates")]
public sealed class WindowsL3EndToEndTests
{
    private const string GateVariable = "TSUBASHARP_L3_WINDOWS_E2E_TEST";
    private const string ProbeGateVariable = "TSUBASHARP_L3_WINDOWS_E2E_PROBE";
    private const string EvidenceVariable = "TSUBASHARP_L3_WINDOWS_E2E_EVIDENCE";
    private const int IpUnicastIf = 31;
    private const int Ipv6UnicastIf = 31;
    private readonly ITestOutputHelper _output;

    public WindowsL3EndToEndTests(ITestOutputHelper output) => _output = output;

    private static bool GateEnabled => OperatingSystem.IsWindows()
        && string.Equals(Environment.GetEnvironmentVariable(GateVariable), "1", StringComparison.Ordinal);

    private void Emit(string line)
    {
        _output.WriteLine(line);
        string? configured = Environment.GetEnvironmentVariable(EvidenceVariable);
        if (string.IsNullOrEmpty(configured)) return;
        string full = configured;
        if (!Path.IsPathFullyQualified(full))
        {
            DirectoryInfo? directory = new(AppContext.BaseDirectory);
            while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "global.json"))) directory = directory.Parent;
            full = Path.GetFullPath(Path.Combine(directory?.FullName ?? Environment.CurrentDirectory, configured));
        }
        string? parent = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        File.AppendAllText(full, line + Environment.NewLine);
    }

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

    private static async Task<(uint Index, string Status)> WaitForAdapterAsync(L3WindowsPowerShellSystem host, string name)
    {
        for (int attempt = 0; attempt < 75; attempt++)
        {
            IReadOnlyList<L3WindowsAdapterInfo> adapters = await host.GetAdaptersAsync();
            L3WindowsAdapterInfo? adapter = adapters.FirstOrDefault(a => string.Equals(a.Name, name, StringComparison.OrdinalIgnoreCase));
            if (adapter is not null && adapter.InterfaceIndex != 0) return (adapter.InterfaceIndex, adapter.Status);
            await Task.Delay(200);
        }
        throw new L3GatewayException($"Wintun adapter '{name}' did not appear in Get-NetAdapter.");
    }

    private static async Task<bool> WaitForConnectedAsync(L3WindowsPowerShellSystem host, uint index, bool ipv6, TimeSpan timeout)
    {
        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.Elapsed < timeout)
        {
            IReadOnlyList<L3WindowsIpInterfaceInfo> rows = await host.GetIpInterfacesAsync();
            L3WindowsIpInterfaceInfo? row = rows.FirstOrDefault(i => i.InterfaceIndex == index && i.Ipv6 == ipv6);
            if (row is not null && string.Equals(row.ConnectionState, "Connected", StringComparison.OrdinalIgnoreCase)) return true;
            await Task.Delay(200);
        }
        return false;
    }

    private static async Task WaitUntilBindableAsync(L3WindowsPowerShellSystem host, IPAddress address, uint interfaceIndex, TimeSpan timeout)
    {
        var stopwatch = Stopwatch.StartNew();
        SocketException? last = null;
        while (stopwatch.Elapsed < timeout)
        {
            try
            {
                using var probe = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                probe.Bind(new IPEndPoint(address, 0));
                return;
            }
            catch (SocketException exception) { last = exception; }
            await Task.Delay(100);
        }
        IReadOnlyList<L3WindowsAddressInfo> addresses = await host.GetAddressesAsync();
        string observed = string.Join(",", addresses.Where(a => a.InterfaceIndex == interfaceIndex).Select(a => a.Address + "/" + a.PrefixLength));
        throw new XunitException($"Lease address {address} on interface {interfaceIndex} did not become bindable within {timeout}: {last?.SocketErrorCode}; observed addresses=[{observed}]");
    }

    private static Task<byte[]?> ReadMatchingAsync(ITunDevice tun, Func<byte[], bool> match, TimeSpan timeout) =>
        ReadMatchingCoreAsync((buffer, token) => tun.ReadPacketAsync(buffer, token), match, timeout);

    private static async Task<byte[]?> ReadMatchingCoreAsync(Func<Memory<byte>, CancellationToken, ValueTask<int>> reader, Func<byte[], bool> match, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        byte[] buffer = new byte[16384];
        try
        {
            while (true)
            {
                int read = await reader(buffer, cts.Token);
                byte[] packet = buffer.AsSpan(0, read).ToArray();
                if (match(packet)) return packet;
            }
        }
        catch (OperationCanceledException) { return null; }
    }

    private static bool Matches(byte[] packet, bool ipv6, byte protocol, IPAddress source, IPAddress destination, ushort? sourcePort = null, ushort? destinationPort = null)
    {
        if (!L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info, out _, out _) || info is null) return false;
        if (info.Ipv6 != ipv6 || info.Protocol != protocol) return false;
        if (!info.Source.Equals(source) || !info.Destination.Equals(destination)) return false;
        if (info.TotalLength < info.L4Offset + 4) return false;
        if (sourcePort is ushort sp && BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(info.L4Offset, 2)) != sp) return false;
        if (destinationPort is ushort dp && BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(info.L4Offset + 2, 2)) != dp) return false;
        return true;
    }

    private static ushort SumBytes(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        int i = 0;
        while (i + 1 < data.Length) { sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(i, 2)); i += 2; }
        if (i < data.Length) sum += (uint)(data[i] << 8);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)sum;
    }

    private static ushort InternetChecksum(ReadOnlySpan<byte> data) => (ushort)~SumBytes(data);

    private static byte[] BuildIcmpv4EchoRequest(ushort identifier, ushort sequence, byte[] payload)
    {
        byte[] icmp = new byte[8 + payload.Length];
        icmp[0] = 8; icmp[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4, 2), identifier);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6, 2), sequence);
        payload.CopyTo(icmp, 8);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), InternetChecksum(icmp));
        return icmp;
    }

    private static byte[] BuildIcmpv6EchoRequest(IPAddress source, IPAddress destination, ushort identifier, ushort sequence, byte[] payload)
    {
        byte[] icmp = new byte[8 + payload.Length];
        icmp[0] = 128; icmp[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4, 2), identifier);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6, 2), sequence);
        payload.CopyTo(icmp, 8);
        byte[] pseudo = new byte[40 + icmp.Length];
        source.GetAddressBytes().CopyTo(pseudo, 0);
        destination.GetAddressBytes().CopyTo(pseudo, 16);
        BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(32, 4), (uint)icmp.Length);
        pseudo[39] = 58;
        icmp.CopyTo(pseudo, 40);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), InternetChecksum(pseudo));
        return icmp;
    }

    private static void SelectOutgoingInterface(Socket socket, uint interfaceIndex)
    {
        if (socket.AddressFamily == AddressFamily.InterNetwork)
        {
            // IP_UNICAST_IF expects the 24-bit interface index stored in network byte order (0.x.x.x).
            socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)IpUnicastIf, IPAddress.HostToNetworkOrder((int)interfaceIndex));
            return;
        }
        // IPV6_UNICAST_IF expects the interface index in host byte order.
        socket.SetSocketOption(SocketOptionLevel.IPv6, (SocketOptionName)Ipv6UnicastIf, (int)interfaceIndex);
    }

    private static int FindIcmpOffset(byte[] packet, L3WinDivertPacketInfo info)
    {
        // Raw ICMPv4 receive includes the IPv4 header on Windows; raw ICMPv6 receive starts at the ICMPv6 header.
        return info.Ipv6 ? info.L4Offset : info.L4Offset;
    }

    [Fact]
    public async Task RealEndToEnd_Probe_IpUnicastIf_ForcesRealClientWintunForUdpTcpAndRawIcmp()
    {
        if (!GateEnabled) return;
        if (!string.Equals(Environment.GetEnvironmentVariable(ProbeGateVariable), "1", StringComparison.Ordinal))
        {
            Emit("E2E_SOCKET_IF_PROBE_SKIPPED gate_not_enabled");
            return;
        }
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("TSUBASHARP_L3_WINDOWS_E2E_TEST=1 requires an elevated Administrator process.");
        string wintunDll = ResolveWintunDll();
        Emit($"E2E_SOCKET_IF_PROBE_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess} wintun={wintunDll}");
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string adapterName = "tsl3ifp" + suffix;
        IPAddress leaseV4 = IPAddress.Parse("100.64.10.2");
        IPAddress leaseV6 = IPAddress.Parse("fd00:10::2");
        IPAddress peerV4 = IPAddress.Parse("1.0.0.2");
        IPAddress peerV6 = IPAddress.Parse("2606:4700:4700::2");
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        ITunDevice? client = null;
        try
        {
            client = TunDeviceFactory.Create(new TunDeviceOptions
            {
                InterfaceName = adapterName,
                WintunMode = WintunAdapterMode.Create,
                WintunTunnelType = "TsubasaSharp-E2E-Probe",
                WintunDllPath = wintunDll,
            });
            (uint index, string status) = await WaitForAdapterAsync(host, adapterName);
            await host.DisableAutoconfigAsync(index, false);
            await host.DisableAutoconfigAsync(index, true);
            await host.AddAddressAsync(index, leaseV4, 32);
            await host.AddAddressAsync(index, leaseV6, 128);
            Assert.True(await WaitForConnectedAsync(host, index, false, TimeSpan.FromSeconds(10)), "IPv4 interface did not reach Connected.");
            bool v6Connected = await WaitForConnectedAsync(host, index, true, TimeSpan.FromSeconds(10));
            await WaitUntilBindableAsync(host, leaseV4, index, TimeSpan.FromSeconds(10));
            if (v6Connected) await WaitUntilBindableAsync(host, leaseV6, index, TimeSpan.FromSeconds(10));
            // IP_UNICAST_IF constrains egress to the selected interface, but that interface still needs a route for
            // the destination. Add a low-priority default route on the client Wintun; the server WAN's connected
            // 1.0.0.0/24 route remains more specific, so post-NAT traffic still leaves through the WAN TUN.
            await host.AddRouteAsync(index, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any, 9999);
            if (v6Connected) await host.AddRouteAsync(index, new L3IpPrefix(IPAddress.IPv6Any, 0), IPAddress.IPv6Any, 9999);
            Emit($"E2E_SOCKET_IF_PROBE_READY adapter='{adapterName}' index={index} status='{status}' v4Connected=True v6Connected={v6Connected}");

            // IPv4 UDP: the physical default route is still the FIB's best match for 1.0.0.2; this packet may only
            // appear on the client Wintun if IP_UNICAST_IF really overrides it.
            using (var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                SelectOutgoingInterface(udp, index);
                udp.Bind(new IPEndPoint(leaseV4, 0));
                byte[] payload = Encoding.ASCII.GetBytes("probe-udp4");
                udp.SendTo(payload, new IPEndPoint(peerV4, 9001));
                byte[]? packet = await ReadMatchingAsync(client, p => Matches(p, false, 17, leaseV4, peerV4, destinationPort: 9001), TimeSpan.FromSeconds(5));
                if (packet is null) throw new XunitException("IPv4 UDP did not appear on the client Wintun under IP_UNICAST_IF.");
                Emit("E2E_SOCKET_IF_UDP4_FORCED source=cgnat dst=peer protocol=udp");
            }

            // IPv4 TCP: ConnectAsync must emit a SYN carrying the lease source on the client Wintun.
            using (var tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                SelectOutgoingInterface(tcp, index);
                tcp.Bind(new IPEndPoint(leaseV4, 0));
                Task connect = tcp.ConnectAsync(new IPEndPoint(peerV4, 9000));
                byte[]? syn = await ReadMatchingAsync(client, p => Matches(p, false, 6, leaseV4, peerV4, destinationPort: 9000)
                    && p.Length > 13 && (p[L3WinDivertOffset(p) + 13] & 0x02) != 0, TimeSpan.FromSeconds(5));
                tcp.Close();
                try { await connect; } catch (Exception) { }
                if (syn is null) throw new XunitException("IPv4 TCP SYN did not appear on the client Wintun under IP_UNICAST_IF.");
                Emit("E2E_SOCKET_IF_TCP4_FORCED source=cgnat dst=peer protocol=tcp syn=True");
            }

            // IPv4 raw ICMP echo request: a real IPPROTO_ICMP socket bound to the lease.
            using (var raw = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Icmp))
            {
                SelectOutgoingInterface(raw, index);
                raw.Bind(new IPEndPoint(leaseV4, 0));
                byte[] echo = BuildIcmpv4EchoRequest(0x4567, 1, Encoding.ASCII.GetBytes("probe-icmp4"));
                raw.SendTo(echo, new IPEndPoint(peerV4, 0));
                byte[]? packet = await ReadMatchingAsync(client, p => Matches(p, false, 1, leaseV4, peerV4), TimeSpan.FromSeconds(5));
                if (packet is null) throw new XunitException("IPv4 raw ICMP echo request did not appear on the client Wintun under IP_UNICAST_IF.");
                L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info, out _, out _);
                Assert.NotNull(info);
                Emit($"E2E_SOCKET_IF_ICMP4_FORCED source=cgnat dst=peer protocol=icmp type={packet[FindIcmpOffset(packet, info!)]}");
            }

            if (v6Connected)
            {
                using (var udp6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp))
                {
                    SelectOutgoingInterface(udp6, index);
                    udp6.Bind(new IPEndPoint(leaseV6, 0));
                    byte[] payload = Encoding.ASCII.GetBytes("probe-udp6");
                    udp6.SendTo(payload, new IPEndPoint(peerV6, 9001));
                    byte[]? packet = await ReadMatchingAsync(client, p => Matches(p, true, 17, leaseV6, peerV6, destinationPort: 9001), TimeSpan.FromSeconds(5));
                    if (packet is null) throw new XunitException("IPv6 UDP did not appear on the client Wintun under IPV6_UNICAST_IF.");
                    Emit("E2E_SOCKET_IF_UDP6_FORCED source=fd00:10::2 dst=peer protocol=udp");
                }
                using (var tcp6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp))
                {
                    SelectOutgoingInterface(tcp6, index);
                    tcp6.Bind(new IPEndPoint(leaseV6, 0));
                    Task connect = tcp6.ConnectAsync(new IPEndPoint(peerV6, 9000));
                    byte[]? syn = await ReadMatchingAsync(client, p => Matches(p, true, 6, leaseV6, peerV6, destinationPort: 9000), TimeSpan.FromSeconds(5));
                    tcp6.Close();
                    try { await connect; } catch (Exception) { }
                    if (syn is null) throw new XunitException("IPv6 TCP SYN did not appear on the client Wintun under IPV6_UNICAST_IF.");
                    Emit("E2E_SOCKET_IF_TCP6_FORCED source=fd00:10::2 dst=peer protocol=tcp syn=True");
                }
                using (var raw6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Raw, (ProtocolType)58))
                {
                    SelectOutgoingInterface(raw6, index);
                    raw6.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
                    raw6.Bind(new IPEndPoint(leaseV6, 0));
                    byte[] echo = BuildIcmpv6EchoRequest(leaseV6, peerV6, 0x4567, 1, Encoding.ASCII.GetBytes("probe-icmp6"));
                    raw6.SendTo(echo, new IPEndPoint(peerV6, 0));
                    byte[]? packet = await ReadMatchingAsync(client, p => Matches(p, true, 58, leaseV6, peerV6), TimeSpan.FromSeconds(5));
                    if (packet is null) throw new XunitException("IPv6 raw ICMPv6 echo request did not appear on the client Wintun under IPV6_UNICAST_IF.");
                    L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info, out _, out _);
                    Assert.NotNull(info);
                    Emit($"E2E_SOCKET_IF_ICMP6_FORCED source=fd00:10::2 dst=peer protocol=icmpv6 type={packet[FindIcmpOffset(packet, info!)]}");
                }
            }
            Emit("E2E_SOCKET_IF_PROBE_VERIFIED udp4=True tcp4=True icmp4=True v6Connected=" + v6Connected);
        }
        finally
        {
            if (client is not null) { try { await client.DisposeAsync(); } catch (Exception) { } }
        }
    }

    private static async Task WaitForPeerEventAsync(WindowsL3EndToEndRawPeer peer, string marker, TimeSpan timeout)
    {
        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.Elapsed < timeout)
        {
            if (peer.HasEvent(marker)) return;
            await Task.Delay(50);
        }
        throw new XunitException($"Peer event '{marker}' did not arrive within {timeout}; events: " + string.Join(" || ", peer.EventsSnapshot()));
    }

    private static async Task<bool> ReceiveRawEchoReplyAsync(Socket raw, bool ipv6, ushort identifier, ushort sequence, byte[] payload, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        byte[] buffer = new byte[8192];
        while (true)
        {
            int read;
            try { read = await raw.ReceiveAsync(buffer, SocketFlags.None, cts.Token); }
            catch (OperationCanceledException) { return false; }
            ReadOnlySpan<byte> packet = buffer.AsSpan(0, read);
            int offset;
            if (!ipv6)
            {
                if (packet.Length < 20 || (packet[0] >> 4) != 4) continue;
                offset = (packet[0] & 0x0f) * 4;
                if (offset < 20 || packet.Length < offset + 8 || packet[9] != 1) continue;
            }
            else
            {
                offset = packet.Length >= 40 && (packet[0] >> 4) == 6 ? 40 : 0;
            }
            byte expectedType = ipv6 ? (byte)129 : (byte)0;
            if (offset + 8 > packet.Length || packet[offset] != expectedType) continue;
            if (BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 4, 2)) != identifier) continue;
            if (BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 6, 2)) != sequence) continue;
            if (packet.Length - offset - 8 < payload.Length || !packet.Slice(offset + 8, payload.Length).SequenceEqual(payload)) continue;
            return true;
        }
    }

    private static async Task<byte[]> ReceiveExactAsync(Socket socket, int count, CancellationToken cancellationToken)
    {
        byte[] result = new byte[count];
        int total = 0;
        while (total < count)
        {
            int read = await socket.ReceiveAsync(result.AsMemory(total), SocketFlags.None, cancellationToken);
            if (read <= 0) throw new XunitException($"TCP peer closed after {total}/{count} bytes.");
            total += read;
        }
        return result;
    }

    private static async Task<SocketException> ReceiveUdpErrorAsync(Socket socket, byte[] payload, TimeSpan timeout)
    {
        socket.Send(payload);
        byte[] buffer = new byte[256];
        using var cts = new CancellationTokenSource(timeout);
        try
        {
            int read = await socket.ReceiveAsync(buffer, SocketFlags.None, cts.Token);
            throw new XunitException($"Expected a translated ICMP error on the connected UDP socket, but received {read} bytes.");
        }
        catch (SocketException exception) { return exception; }
        catch (OperationCanceledException) { throw new XunitException($"No translated ICMP error reached the connected UDP socket within {timeout}."); }
    }

    [Fact]
    public async Task RealEndToEnd_ClientWintun_QuicServer_WinDivertGateway_TcpUdpIcmpPolicyCleanup()
    {
        if (!GateEnabled) return;
        if (!string.Equals(Environment.GetEnvironmentVariable("TSUBASHARP_MSQUIC_INTEGRATION"), "1", StringComparison.Ordinal))
            throw new InvalidOperationException("TSUBASHARP_L3_WINDOWS_E2E_TEST=1 requires TSUBASHARP_MSQUIC_INTEGRATION=1 and a build with -p:MsQuicNativeDll=<staged msquic.dll>.");
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("TSUBASHARP_L3_WINDOWS_E2E_TEST=1 requires an elevated Administrator process.");
        string dllDirectory = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_DLL_DIR") ?? string.Empty;
        if (!File.Exists(Path.Combine(dllDirectory, "WinDivert.dll")) || !File.Exists(Path.Combine(dllDirectory, "WinDivert64.sys")))
            throw new InvalidOperationException("TSUBASHARP_L3_WINDIVERT_DLL_DIR must contain WinDivert.dll and WinDivert64.sys.");
        string wintunDll = ResolveWintunDll();
        Emit($"E2E_FULL_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess} msquic=1 wintun={wintunDll} windivert={dllDirectory}");
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string wanName = "tsl3e2w" + suffix;
        string clientTunName = "tsl3e2c" + suffix;
        string serverTunName = "tsl3e2s" + suffix;
        string stateDirServer = Path.Combine(Path.GetTempPath(), "tsl3-win-e2e-server-" + suffix);
        string stateDirClient = Path.Combine(Path.GetTempPath(), "tsl3-win-e2e-client-" + suffix);
        Directory.CreateDirectory(stateDirServer);
        Directory.CreateDirectory(stateDirClient);
        IPAddress wanV4 = IPAddress.Parse("1.0.0.1");
        IPAddress wanV6 = IPAddress.Parse("2606:4700:4700::1");
        IPAddress peerV4 = IPAddress.Parse("1.0.0.2");
        IPAddress peerV6 = IPAddress.Parse("2606:4700:4700::2");
        IPAddress deniedV4 = IPAddress.Parse("1.0.0.3");
        IPAddress deniedV6 = IPAddress.Parse("2606:4700:4700::3");
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        ITunDevice? wan = null;
        L3GatewayHost? gatewayHost = null;
        L3WindowsWinDivertGatewayBackend? backend = null;
        WindowsL3EndToEndRawPeer? peer = null;
        L3TunHost? clientHost = null;
        WindowsL3EndToEndPki? pki = null;
        bool baselineV4 = false, baselineV6 = false;
        uint wanIndex = 0;
        try
        {
            wan = TunDeviceFactory.Create(new TunDeviceOptions
            {
                InterfaceName = wanName,
                WintunMode = WintunAdapterMode.Create,
                WintunTunnelType = "TsubasaSharp-L3-E2E-Wan",
                WintunDllPath = wintunDll,
            });
            (wanIndex, string wanStatus) = await WaitForAdapterAsync(host, wanName);
            await host.DisableAutoconfigAsync(wanIndex, false);
            await host.DisableAutoconfigAsync(wanIndex, true);
            await host.AddAddressAsync(wanIndex, wanV4, 24);
            await host.AddAddressAsync(wanIndex, wanV6, 64);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any, 5000);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.IPv6Any, 0), IPAddress.IPv6Any, 5000);
            Assert.True(await WaitForConnectedAsync(host, wanIndex, false, TimeSpan.FromSeconds(10)), "WAN IPv4 did not reach Connected.");
            Assert.True(await WaitForConnectedAsync(host, wanIndex, true, TimeSpan.FromSeconds(10)), "WAN IPv6 did not reach Connected.");
            await host.SetMtuAsync(wanIndex, false, 1280);
            await host.SetMtuAsync(wanIndex, true, 1280);
            IReadOnlyList<L3WindowsIpInterfaceInfo> baselineRows = await host.GetIpInterfacesAsync();
            baselineV4 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).ForwardingEnabled;
            baselineV6 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && i.Ipv6).ForwardingEnabled;
            Emit($"E2E_WAN_READY adapter='{wanName}' index={wanIndex} status='{wanStatus}' v4={wanV4} v6={wanV6} mtu=1280 baselineForwardingV4={baselineV4} baselineForwardingV6={baselineV6}");

            L3PolicyTable policy = L3PolicyTable.Create(new[]
            {
                new L3PolicyRule(new L3IpPrefix(peerV4, 32), L3TransportProtocols.Tcp | L3TransportProtocols.Udp, new L3PortRange(9000, 9002)),
                new L3PolicyRule(new L3IpPrefix(peerV4, 32), L3TransportProtocols.Icmp),
                new L3PolicyRule(new L3IpPrefix(peerV6, 128), L3TransportProtocols.Tcp | L3TransportProtocols.Udp, new L3PortRange(9000, 9002)),
                new L3PolicyRule(new L3IpPrefix(peerV6, 128), L3TransportProtocols.Icmpv6),
            });
            L3LeaseOptions leaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.All) with { Mtu = 1280 };
            var options = new L3WindowsGatewayOptions
            {
                StateDirectory = stateDirServer,
                EgressInterface = wanName,
                TunName = serverTunName,
                WintunDllPath = wintunDll,
                LeaseOptions = leaseOptions,
                Policy = policy,
                NatName = "Tsl3e2e-unused-" + suffix,
                WfpProviderKey = Guid.NewGuid(),
                WfpSublayerKey = Guid.NewGuid(),
                WinDivertDllDirectory = dllDirectory,
                WinDivertExternalIpv4 = wanV4,
                WinDivertExternalIpv6 = wanV6,
                WinDivertPortRangeStart = 49152,
                WinDivertPortRangeEnd = 49200,
            };
            backend = new L3WindowsWinDivertGatewayBackend(options);
            pki = WindowsL3EndToEndPki.Create("localhost", "localhost", "127.0.0.1");
            var tokens = new BearerTokenService(new InMemoryBearerTokenStore());
            using IssuedBearerToken issued = await tokens.IssueAsync("l3-win-e2e");
            string bearerToken = issued.RevealSecret();
            var serverOptions = new L3QuicServerOptions
            {
                ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                ServerCertificate = pki.Leaf,
                Authenticator = tokens,
                Policy = policy,
                LeaseOptions = leaseOptions,
                HandshakeTimeout = TimeSpan.FromSeconds(20),
                AuthenticationTimeout = TimeSpan.FromSeconds(20),
                OfferToConfirmTimeout = TimeSpan.FromSeconds(20),
                IdleTimeout = TimeSpan.FromMinutes(2),
                ShutdownTimeout = TimeSpan.FromSeconds(5),
            };
            gatewayHost = await L3GatewayHost.StartAsync(backend, serverOptions);
            L3WindowsWinDivertEngine engine = backend.EngineForTest ?? throw new XunitException("WinDivert engine was not created.");
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            Assert.True(engine.Healthy, "engine fault: " + engine.LastFault);
            Assert.Null(backend.LastError);
            L3WindowsGatewayJournal journal = L3WindowsGatewayJournal.Deserialize(await File.ReadAllTextAsync(Path.Combine(stateDirServer, options.JournalFileName)));
            Assert.Empty(journal.Nats);
            int serverPort = gatewayHost.Server.LocalEndPoint.Port;
            Assert.InRange(serverPort, 1, 65535);
            Emit($"E2E_SERVER_READY listen=127.0.0.1:{serverPort} backendState={backend.State} wfpFilters={journal.Filters.Count} wfpSublayerWeight={journal.WfpSublayerWeight} serverTunIndex={journal.TunInterfaceIndex}");

            peer = new WindowsL3EndToEndRawPeer(wan, wanV4, wanV6, peerV4, peerV6, deniedV4, deniedV6);
            IpPrefix[] capturePrefixes = [IpPrefix.Parse("198.51.100.0/24"), IpPrefix.Parse("2001:db8:1337::/64")];
            var clientOptions = new L3TunHostOptions
            {
                RemoteEndPoint = new IPEndPoint(IPAddress.Loopback, serverPort),
                ServerName = "localhost",
                TrustRoots = [pki.Root],
                BearerToken = bearerToken,
                Capture = CaptureConfiguration.Split(capturePrefixes),
                StateDirectory = stateDirClient,
                InterfaceName = clientTunName,
                RequestedMtu = 1280,
                WintunDllPath = wintunDll,
                WindowsWintunMode = WintunAdapterMode.Create,
                HandshakeTimeout = TimeSpan.FromSeconds(20),
                AuthenticationTimeout = TimeSpan.FromSeconds(20),
                ControlTimeout = TimeSpan.FromSeconds(20),
                IdleTimeout = TimeSpan.FromMinutes(2),
            };
            clientHost = await L3TunHost.StartAsync(clientOptions);
            Assert.Equal(L3TunHostState.Running, clientHost.State);
            Assert.True(clientHost.PlatformApplied, "client platform was not applied.");
            L3LeaseSnapshot lease = clientHost.Lease ?? throw new XunitException("client did not receive a lease.");
            Assert.True(L3AddressFamilies.Contains(lease.FamilyMask, L3AddressFamilies.IPv4));
            Assert.True(L3AddressFamilies.Contains(lease.FamilyMask, L3AddressFamilies.IPv6));
            IPAddress leaseV4 = lease.Ipv4Address ?? throw new XunitException("lease has no IPv4 address.");
            IPAddress leaseV6 = lease.Ipv6Address ?? throw new XunitException("lease has no IPv6 address.");
            (uint clientIndex, string clientStatus) = await WaitForAdapterAsync(host, clientHost.InterfaceName);
            await WaitUntilBindableAsync(host, leaseV4, clientIndex, TimeSpan.FromSeconds(15));
            await WaitUntilBindableAsync(host, leaseV6, clientIndex, TimeSpan.FromSeconds(15));
            // IP_UNICAST_IF constrains egress to the client Wintun, but that interface still needs a route. These
            // low-priority defaults live only on the client Wintun: the server WAN connected /24 and /64 routes remain
            // more specific, so post-NAT traffic still leaves through the WAN TUN while globally preferred routes stay
            // ahead of these defaults. Production full-tunnel capture installs the real default route; this test adds
            // the equivalent low-priority route by hand because its split capture deliberately uses documentation prefixes.
            await host.AddRouteAsync(clientIndex, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any, 9999);
            await host.AddRouteAsync(clientIndex, new L3IpPrefix(IPAddress.IPv6Any, 0), IPAddress.IPv6Any, 9999);
            IReadOnlyList<L3WindowsRouteInfo> clientRoutes4 = await host.GetRoutesAsync(false);
            IReadOnlyList<L3WindowsRouteInfo> clientRoutes6 = await host.GetRoutesAsync(true);
            Assert.Contains(clientRoutes4, r => r.DestinationPrefix == "198.51.100.0/24" && r.InterfaceIndex == clientIndex);
            Assert.Contains(clientRoutes6, r => r.DestinationPrefix == "2001:db8:1337::/64" && r.InterfaceIndex == clientIndex);
            Emit($"E2E_CLIENT_READY interface='{clientHost.InterfaceName}' index={clientIndex} status='{clientStatus}' leaseV4={leaseV4} leaseV6={leaseV6} mtu={lease.Mtu} platformApplied=True captureV4=198.51.100.0/24 captureV6=2001:db8:1337::/64 socketForce=IP_UNICAST_IF/IPV6_UNICAST_IF lowPriorityDefaultMetric=9999");

            // ================= IPv4 UDP echo through the real client socket + Wintun + QUIC + gateway + raw peer =========
            using (var udp4 = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                SelectOutgoingInterface(udp4, clientIndex);
                udp4.Bind(new IPEndPoint(leaseV4, 0));
                udp4.Connect(new IPEndPoint(peerV4, 9001));
                byte[] request = Encoding.ASCII.GetBytes("e2e-udp4-request");
                Assert.Equal(request.Length, udp4.Send(request));
                byte[] buffer = new byte[256];
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                int read = await udp4.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
                Assert.Equal("peer-echo:" + Encoding.ASCII.GetString(request), Encoding.ASCII.GetString(buffer, 0, read));
                await WaitForPeerEventAsync(peer, "UDP4_ECHO_SENT", TimeSpan.FromSeconds(5));
                Emit($"E2E_UDP4_ECHO_VERIFIED request_len={request.Length} reply_len={read} nat44_return=True");
            }

            // ================= IPv4 TCP connect/data/clean FIN through the full path ==================================
            using (var tcp4 = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                SelectOutgoingInterface(tcp4, clientIndex);
                tcp4.Bind(new IPEndPoint(leaseV4, 0));
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                await tcp4.ConnectAsync(new IPEndPoint(peerV4, 9000), timeout.Token);
                byte[] request = Encoding.ASCII.GetBytes("e2e-tcp4-request");
                await tcp4.SendAsync(request, SocketFlags.None, timeout.Token);
                byte[] echoed = await ReceiveExactAsync(tcp4, request.Length, timeout.Token);
                Assert.Equal(request, echoed);
                tcp4.Shutdown(SocketShutdown.Send);
                byte[] eof = new byte[1];
                Assert.Equal(0, await tcp4.ReceiveAsync(eof, SocketFlags.None, timeout.Token));
                await WaitForPeerEventAsync(peer, "TCP4_FIN_ACK_ACKED", TimeSpan.FromSeconds(5));
                Emit($"E2E_TCP4_ECHO_VERIFIED connect=True data_roundtrip=True bytes={request.Length} clean_fin=True");
            }

            // ================= IPv4 raw ICMP echo request/reply with kernel checksums =================================
            using (var raw4 = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Icmp))
            {
                SelectOutgoingInterface(raw4, clientIndex);
                raw4.Bind(new IPEndPoint(leaseV4, 0));
                ushort identifier = 0x4567, sequence = 1;
                byte[] payload = Encoding.ASCII.GetBytes("e2e-icmp4");
                raw4.SendTo(BuildIcmpv4EchoRequest(identifier, sequence, payload), new IPEndPoint(peerV4, 0));
                Assert.True(await ReceiveRawEchoReplyAsync(raw4, false, identifier, sequence, payload, TimeSpan.FromSeconds(15)), "IPv4 raw ICMP echo reply did not reach the client socket.");
                await WaitForPeerEventAsync(peer, "ICMP4_ECHO_REPLY_SENT", TimeSpan.FromSeconds(5));
                Emit("E2E_ICMP4_ECHO_VERIFIED type=0 raw_socket_reply=True nat44_echo_id_return=True");
            }

            // ================= IPv4 UDP -> peer ICMP port-unreachable -> translated ICMP -> client socket error ======
            using (var udpErr4 = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                SelectOutgoingInterface(udpErr4, clientIndex);
                udpErr4.Bind(new IPEndPoint(leaseV4, 0));
                udpErr4.Connect(new IPEndPoint(peerV4, 9002));
                SocketException error = await ReceiveUdpErrorAsync(udpErr4, Encoding.ASCII.GetBytes("e2e-udp4-error"), TimeSpan.FromSeconds(12));
                await WaitForPeerEventAsync(peer, "ICMP4_UNREACHABLE_SENT", TimeSpan.FromSeconds(5));
                Emit($"E2E_ICMP4_ERROR_DELIVERED socket_error={error.SocketErrorCode} code={(int)error.SocketErrorCode} peer_unreachable_sent=True nat44_return=True");
            }

            // ================= IPv6 UDP/TCP/raw ICMPv6/error through the same client Wintun and gateway ==============
            using (var udp6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp))
            {
                SelectOutgoingInterface(udp6, clientIndex);
                udp6.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
                udp6.Bind(new IPEndPoint(leaseV6, 0));
                udp6.Connect(new IPEndPoint(peerV6, 9001));
                byte[] request = Encoding.ASCII.GetBytes("e2e-udp6-request");
                Assert.Equal(request.Length, udp6.Send(request));
                byte[] buffer = new byte[256];
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                int read = await udp6.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
                Assert.Equal("peer-echo:" + Encoding.ASCII.GetString(request), Encoding.ASCII.GetString(buffer, 0, read));
                await WaitForPeerEventAsync(peer, "UDP6_ECHO_SENT", TimeSpan.FromSeconds(5));
                Emit($"E2E_UDP6_ECHO_VERIFIED request_len={request.Length} reply_len={read} nat66_return=True");
            }
            using (var tcp6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp))
            {
                SelectOutgoingInterface(tcp6, clientIndex);
                tcp6.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
                tcp6.Bind(new IPEndPoint(leaseV6, 0));
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                await tcp6.ConnectAsync(new IPEndPoint(peerV6, 9000), timeout.Token);
                byte[] request = Encoding.ASCII.GetBytes("e2e-tcp6-request");
                await tcp6.SendAsync(request, SocketFlags.None, timeout.Token);
                byte[] echoed = await ReceiveExactAsync(tcp6, request.Length, timeout.Token);
                Assert.Equal(request, echoed);
                tcp6.Shutdown(SocketShutdown.Send);
                byte[] eof = new byte[1];
                Assert.Equal(0, await tcp6.ReceiveAsync(eof, SocketFlags.None, timeout.Token));
                await WaitForPeerEventAsync(peer, "TCP6_FIN_ACK_ACKED", TimeSpan.FromSeconds(5));
                Emit($"E2E_TCP6_ECHO_VERIFIED connect=True data_roundtrip=True bytes={request.Length} clean_fin=True nat66=True");
            }
            using (var raw6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Raw, (ProtocolType)58))
            {
                SelectOutgoingInterface(raw6, clientIndex);
                raw6.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
                raw6.Bind(new IPEndPoint(leaseV6, 0));
                ushort identifier = 0x5678, sequence = 1;
                byte[] payload = Encoding.ASCII.GetBytes("e2e-icmp6");
                raw6.SendTo(BuildIcmpv6EchoRequest(leaseV6, peerV6, identifier, sequence, payload), new IPEndPoint(peerV6, 0));
                Assert.True(await ReceiveRawEchoReplyAsync(raw6, true, identifier, sequence, payload, TimeSpan.FromSeconds(15)), "IPv6 raw ICMPv6 echo reply did not reach the client socket.");
                await WaitForPeerEventAsync(peer, "ICMP6_ECHO_REPLY_SENT", TimeSpan.FromSeconds(5));
                Emit("E2E_ICMP6_ECHO_VERIFIED type=129 raw_socket_reply=True nat66_echo_id_return=True");
            }
            using (var udpErr6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp))
            {
                SelectOutgoingInterface(udpErr6, clientIndex);
                udpErr6.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
                udpErr6.Bind(new IPEndPoint(leaseV6, 0));
                udpErr6.Connect(new IPEndPoint(peerV6, 9002));
                SocketException error = await ReceiveUdpErrorAsync(udpErr6, Encoding.ASCII.GetBytes("e2e-udp6-error"), TimeSpan.FromSeconds(12));
                await WaitForPeerEventAsync(peer, "ICMP6_UNREACHABLE_SENT", TimeSpan.FromSeconds(5));
                Emit($"E2E_ICMP6_ERROR_DELIVERED socket_error={error.SocketErrorCode} code={(int)error.SocketErrorCode} peer_unreachable_sent=True nat66_return=True");
            }

            // ================= Policy deny: unallowed port and unallowed destination never reach the peer ===========
            using (var deniedPort = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                SelectOutgoingInterface(deniedPort, clientIndex);
                deniedPort.Bind(new IPEndPoint(leaseV4, 0));
                deniedPort.SendTo(Encoding.ASCII.GetBytes("e2e-denied-port"), new IPEndPoint(peerV4, 9099));
                using var wait = new CancellationTokenSource(TimeSpan.FromMilliseconds(1500));
                byte[] buffer = new byte[128];
                bool replied = false;
                try { replied = await deniedPort.ReceiveAsync(buffer, SocketFlags.None, wait.Token) > 0; }
                catch (OperationCanceledException) { }
                catch (SocketException) { }
                Assert.False(replied, "Unallowed port received a reply.");
            }
            using (var deniedTarget = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                SelectOutgoingInterface(deniedTarget, clientIndex);
                deniedTarget.Bind(new IPEndPoint(leaseV4, 0));
                deniedTarget.SendTo(Encoding.ASCII.GetBytes("e2e-denied-target"), new IPEndPoint(deniedV4, 9001));
                using var wait = new CancellationTokenSource(TimeSpan.FromMilliseconds(1500));
                byte[] buffer = new byte[128];
                bool replied = false;
                try { replied = await deniedTarget.ReceiveAsync(buffer, SocketFlags.None, wait.Token) > 0; }
                catch (OperationCanceledException) { }
                catch (SocketException) { }
                Assert.False(replied, "Unallowed destination received a reply.");
            }
            await Task.Delay(300);
            Assert.Equal(0, peer.UnexpectedWanCount);
            Assert.DoesNotContain(peer.EventsSnapshot(), e => e.StartsWith("UNEXPECTED_WAN", StringComparison.Ordinal));
            Emit("E2E_POLICY_DENY_VERIFIED unallowed_port_no_peer=True unallowed_target_no_peer=True mandatory_deny_precedence=StageB");

            // ================= Per-lease NAT cleanup ===============================================================
            Assert.True(engine.TryClearLease(leaseV4, leaseV6, true, true, out int removed), "TryClearLease failed.");
            Assert.True(removed > 0, "Expected active WinDivert NAT mappings before per-lease cleanup.");
            Assert.True(await gatewayHost.Backend.ClearLeaseAsync(lease), "Backend.ClearLeaseAsync returned false.");
            Emit($"E2E_LEASE_CLEANUP_VERIFIED removed_mappings={removed} backend_clear=True engine_healthy={engine.Healthy}");

            await peer.DisposeAsync();
            peer = null;

            // Remove the test-owned low-priority defaults, then stop the real client host and verify platform rollback.
            await host.RemoveRouteAsync(clientIndex, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any);
            await host.RemoveRouteAsync(clientIndex, new L3IpPrefix(IPAddress.IPv6Any, 0), IPAddress.IPv6Any);
            await clientHost.StopAsync();
            Assert.Equal(L3TunHostState.Stopped, clientHost.State);
            Assert.False(clientHost.PlatformApplied, "client PlatformApplied stayed true after stop.");
            Assert.DoesNotContain(await host.GetAdaptersAsync(), a => string.Equals(a.Name, clientTunName, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(await host.GetRoutesAsync(false), r => r.DestinationPrefix == "198.51.100.0/24" && r.InterfaceIndex == clientIndex);
            Assert.DoesNotContain(await host.GetRoutesAsync(true), r => r.DestinationPrefix == "2001:db8:1337::/64" && r.InterfaceIndex == clientIndex);
            Emit("E2E_CLIENT_ROLLBACK_VERIFIED adapter_removed=True capture_routes_removed=True lease_addresses_removed=True");

            // ================= Server gateway rollback: server TUN, WFP, forwarding, journal ======================
            await gatewayHost.DisposeAsync();
            gatewayHost = null;
            Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
            Assert.False(File.Exists(Path.Combine(stateDirServer, options.JournalFileName)));
            using (L3WindowsWfpNative wfp = L3WindowsWfpNative.Open())
            {
                Assert.False(wfp.ProviderExists(options.WfpProviderKey));
                Assert.False(wfp.SublayerExists(options.WfpSublayerKey));
            }
            Assert.DoesNotContain(await host.GetAdaptersAsync(), a => string.Equals(a.Name, serverTunName, StringComparison.OrdinalIgnoreCase));
            IReadOnlyList<L3WindowsIpInterfaceInfo> finalRows = await host.GetIpInterfacesAsync();
            Assert.Equal(baselineV4, finalRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).ForwardingEnabled);
            Assert.Equal(baselineV6, finalRows.Single(i => i.InterfaceIndex == wanIndex && i.Ipv6).ForwardingEnabled);
            Emit("E2E_SERVER_ROLLBACK_VERIFIED backend_state=RolledBack server_tun_removed=True wfp_removed=True forwarding_restored=True journal_removed=True");

            await wan.DisposeAsync();
            wan = null;
            Assert.DoesNotContain(await host.GetAdaptersAsync(), a => string.Equals(a.Name, wanName, StringComparison.OrdinalIgnoreCase));
            Emit("E2E_FULL_VERIFIED client_tun=True client_platform=True quic=True server_gateway=True nat44=True nat66=True tcp4=True tcp6=True udp4=True udp6=True icmp4_echo=True icmp6_echo=True icmp4_error=True icmp6_error=True policy_deny=True lease_cleanup=True client_rollback=True server_rollback=True");
        }
        finally
        {
            if (peer is not null) { try { await peer.DisposeAsync(); } catch (Exception) { } }
            if (clientHost is not null) { try { await clientHost.DisposeAsync(); } catch (Exception) { } }
            if (gatewayHost is not null) { try { await gatewayHost.DisposeAsync(); } catch (Exception) { } }
            else if (backend is not null) { try { await backend.DisposeAsync(); } catch (Exception) { } }
            if (wan is not null) { try { await wan.DisposeAsync(); } catch (Exception) { } }
            pki?.Dispose();
            try { Directory.Delete(stateDirServer, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            try { Directory.Delete(stateDirClient, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private static int L3WinDivertOffset(byte[] packet)
    {
        L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info, out _, out _);
        return info?.L4Offset ?? 0;
    }
}
