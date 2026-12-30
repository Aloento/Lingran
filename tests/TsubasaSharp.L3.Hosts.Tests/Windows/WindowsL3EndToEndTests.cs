// privacy-scan: allow-file ip.cgnat,ip.linklocal,ip.public reason="Synthetic Windows L3 end-to-end test-fixture IP literals; not deployed hosts"
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.L3.Quic;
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

    private static int L3WinDivertOffset(byte[] packet)
    {
        L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info, out _, out _);
        return info?.L4Offset ?? 0;
    }
}
