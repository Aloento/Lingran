// privacy-scan: allow-file ip.cgnat,ip.linklocal,ip.public reason="Synthetic Windows L3 end-to-end test-fixture IP literals; not deployed hosts"
using System.Buffers.Binary;
using System.Collections.Concurrent;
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
/// Elevated Windows real gates. The probe composes real client Wintun adapters with production UDP/TCP/raw-ICMP sockets
/// via IP_UNICAST_IF/IPV6_UNICAST_IF. The composition test covers the real client platform, MsQuic, WinDivert gateway,
/// forward NAT44, policy deny and rollback, and asserts the single-host return blocker: the lease address is local on
/// the client Wintun, so Windows local delivery shadows the server TUN return. Socket-level echo/TCP/ICMP return is
/// intentionally NOT claimed; it needs two isolated network stacks (two hosts, or a supported Windows namespace).
/// The client capture route deliberately targets a non-conflicting documentation prefix; the server WAN route table
/// remains untouched. Nothing is sent to the public Internet.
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

    private static byte[] BuildRawUdp4Packet(IPAddress source, ushort sourcePort, IPAddress destination, ushort destinationPort, byte[] payload)
    {
        byte[] packet = new byte[20 + 8 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 0x1234);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), 0x4000);
        packet[8] = 64;
        packet[9] = 17;
        source.GetAddressBytes().CopyTo(packet, 12);
        destination.GetAddressBytes().CopyTo(packet, 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), InternetChecksum(packet.AsSpan(0, 20)));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(24, 2), (ushort)(8 + payload.Length));
        payload.CopyTo(packet, 28);
        byte[] pseudo = new byte[12 + 8 + payload.Length];
        source.GetAddressBytes().CopyTo(pseudo, 0);
        destination.GetAddressBytes().CopyTo(pseudo, 4);
        pseudo[9] = 17;
        BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(10, 2), (ushort)(8 + payload.Length));
        packet.AsSpan(20).CopyTo(pseudo.AsSpan(12));
        ushort checksum = InternetChecksum(pseudo);
        if (checksum == 0) checksum = 0xffff;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(26, 2), checksum);
        return packet;
    }

    private static async Task RunPowerShellAsync(string command)
    {
        var psi = new ProcessStartInfo("powershell.exe")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add(command);
        using Process process = Process.Start(psi) ?? throw new XunitException("Failed to start powershell.exe.");
        string stdout = await process.StandardOutput.ReadToEndAsync();
        string stderr = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        if (process.ExitCode != 0) throw new XunitException($"PowerShell command failed ({process.ExitCode}): {command} stdout={stdout} stderr={stderr}");
    }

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

    private static async Task WaitForEngineEventAsync(L3WindowsWinDivertEngine engine, string marker, TimeSpan timeout)
    {
        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.Elapsed < timeout)
        {
            if (engine.EventsSnapshot().Any(e => e.Contains(marker, StringComparison.Ordinal))) return;
            await Task.Delay(50);
        }
        throw new XunitException($"Engine event '{marker}' did not arrive within {timeout}; events: " + string.Join(" || ", engine.EventsSnapshot().TakeLast(30)));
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
    public async Task RealEndToEnd_ClientWintun_QuicServer_WinDivertGateway_ForwardNatPolicyCleanup()
    {
        if (!GateEnabled) return;
        if (!string.Equals(Environment.GetEnvironmentVariable("TSUBASHARP_MSQUIC_INTEGRATION"), "1", StringComparison.Ordinal))
            throw new InvalidOperationException("TSUBASHARP_L3_WINDOWS_E2E_TEST=1 requires TSUBASHARP_MSQUIC_INTEGRATION=1 and a build with -p:MsQuicNativeDll=<staged msquic.dll>.");
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("TSUBASHARP_L3_WINDOWS_E2E_TEST=1 requires an elevated Administrator process.");
        string dllDirectory = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_DLL_DIR") ?? string.Empty;
        if (!File.Exists(Path.Combine(dllDirectory, "WinDivert.dll")) || !File.Exists(Path.Combine(dllDirectory, "WinDivert64.sys")))
            throw new InvalidOperationException("TSUBASHARP_L3_WINDIVERT_DLL_DIR must contain WinDivert.dll and WinDivert64.sys.");
        string wintunDll = ResolveWintunDll();
        Emit($"E2E_PARTIAL_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess} msquic=1 wintun={wintunDll} windivert={dllDirectory}");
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
        bool baselineV4 = false;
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
            await host.AddAddressAsync(wanIndex, wanV4, 24);
            Assert.True(await WaitForConnectedAsync(host, wanIndex, false, TimeSpan.FromSeconds(10)), "WAN IPv4 did not reach Connected.");
            await host.SetMtuAsync(wanIndex, false, 1280);
            // Gateway preflight requires an egress default route. The peer is on-link in 1.0.0.0/24, so the test
            // removes this default after gateway startup and before the Windows client platform plans bypass routes:
            // the production platform correctly refuses to install bypasses beside a Wintun WAN default route.
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any, 5000);
            IReadOnlyList<L3WindowsIpInterfaceInfo> baselineRows = await host.GetIpInterfacesAsync();
            baselineV4 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).ForwardingEnabled;
            Emit($"E2E_WAN_READY adapter='{wanName}' index={wanIndex} status='{wanStatus}' v4={wanV4} mtu=1280 baselineForwardingV4={baselineV4} defaultRoute=added_for_gateway_preflight peerRoute=onlink-1.0.0.0/24");

            L3PolicyTable policy = L3PolicyTable.Create(new[]
            {
                new L3PolicyRule(new L3IpPrefix(peerV4, 32), L3TransportProtocols.Tcp | L3TransportProtocols.Udp, new L3PortRange(9000, 9002)),
                new L3PolicyRule(new L3IpPrefix(peerV4, 32), L3TransportProtocols.Icmp),
            });
            // Full client-host E2E is IPv4 in this gate: the single-host runner has no non-Wintun IPv6 default route,
            // so the production Windows client platform correctly refuses to add IPv6 bypass routes next to a Wintun
            // WAN default. Real NAT66/ICMPv6 gateway behavior and IPv6 socket forcing are covered separately.
            L3LeaseOptions leaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.IPv4) with { Mtu = 1280 };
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
            var serverTunReads = new ConcurrentQueue<string>();
            var observedBackend = new WindowsL3EndToEndObservedBackend(backend, serverTunReads);
            gatewayHost = await L3GatewayHost.StartAsync(observedBackend, serverOptions);
            L3WindowsWinDivertEngine engine = backend.EngineForTest ?? throw new XunitException("WinDivert engine was not created.");
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            Assert.True(engine.Healthy, "engine fault: " + engine.LastFault);
            Assert.Null(backend.LastError);
            L3WindowsGatewayJournal journal = L3WindowsGatewayJournal.Deserialize(await File.ReadAllTextAsync(Path.Combine(stateDirServer, options.JournalFileName)));
            Assert.Empty(journal.Nats);
            int serverPort = gatewayHost.Server.LocalEndPoint.Port;
            Assert.InRange(serverPort, 1, 65535);
            Emit($"E2E_SERVER_READY listen=127.0.0.1:{serverPort} backendState={backend.State} wfpFilters={journal.Filters.Count} wfpSublayerWeight={journal.WfpSublayerWeight} serverTunIndex={journal.TunInterfaceIndex}");
            await host.RemoveRouteAsync(wanIndex, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any);
            Emit("E2E_WAN_DEFAULT_REMOVED_AFTER_GATEWAY_START reason=client_platform_bypass_requires_non_wintun_default route=0.0.0.0/0 peer_onlink=1.0.0.0/24");

            peer = new WindowsL3EndToEndRawPeer(wan, wanV4, wanV6, peerV4, peerV6, deniedV4, deniedV6);
            IpPrefix[] capturePrefixes = [IpPrefix.Parse("198.51.100.0/24")];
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
            Assert.False(L3AddressFamilies.Contains(lease.FamilyMask, L3AddressFamilies.IPv6));
            IPAddress leaseV4 = lease.Ipv4Address ?? throw new XunitException("lease has no IPv4 address.");
            (uint clientIndex, string clientStatus) = await WaitForAdapterAsync(host, clientHost.InterfaceName);
            await WaitUntilBindableAsync(host, leaseV4, clientIndex, TimeSpan.FromSeconds(15));
            // IP_UNICAST_IF constrains egress to the client Wintun, but that interface still needs a route. The
            // low-priority default lives only on the client Wintun: the WAN connected 1.0.0.0/24 route is more specific,
            // so post-NAT traffic still leaves through the WAN TUN while globally preferred routes stay ahead of it.
            // Production full-tunnel capture installs the real default route; this test adds the equivalent
            // low-priority route by hand because its split capture deliberately uses a documentation prefix.
            await host.AddRouteAsync(clientIndex, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any, 9999);
            IReadOnlyList<L3WindowsRouteInfo> clientRoutes4 = await host.GetRoutesAsync(false);
            Assert.Contains(clientRoutes4, r => r.DestinationPrefix == "198.51.100.0/24" && r.InterfaceIndex == clientIndex);
            Emit($"E2E_CLIENT_READY interface='{clientHost.InterfaceName}' index={clientIndex} status='{clientStatus}' leaseV4={leaseV4} mtu={lease.Mtu} platformApplied=True captureV4=198.51.100.0/24 socketForce=IP_UNICAST_IF lowPriorityDefaultMetric=9999 ipv6HostE2E=not_installed_no_physical_v6_default");

            // ================= IPv4 UDP forward/NAT44 half through the real client socket + Wintun + QUIC + gateway + peer
            // The full return leg is blocked on a single Windows host by the shared local-address table: the lease address
            // 100.64.10.2 is assigned to the client Wintun, so the WinDivert return Send (dst=lease) is local delivery and
            // never reaches the server Wintun read ring that L3QuicServer pumps. Windows has no user-creatable network
            // namespace on this runner to separate the stacks. Assert the exact blocked signature instead of faking echo.
            using (var udp4 = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                SelectOutgoingInterface(udp4, clientIndex);
                udp4.Bind(new IPEndPoint(leaseV4, 0));
                udp4.Connect(new IPEndPoint(peerV4, 9001));
                byte[] request = Encoding.ASCII.GetBytes("e2e-udp4-request");
                Assert.Equal(request.Length, udp4.Send(request));
                await WaitForPeerEventAsync(peer, "UDP4_ECHO_SENT", TimeSpan.FromSeconds(15));
                await WaitForEngineEventAsync(engine, "FORWARD_UDP", TimeSpan.FromSeconds(5));
                await WaitForEngineEventAsync(engine, "RETURN_UDP", TimeSpan.FromSeconds(5));
                using var replyWait = new CancellationTokenSource(TimeSpan.FromMilliseconds(750));
                byte[] buffer = new byte[256];
                try
                {
                    int unexpected = await udp4.ReceiveAsync(buffer, SocketFlags.None, replyWait.Token);
                    throw new XunitException($"Unexpected UDP4 echo reached the client socket on the single-host path: len={unexpected} bytes.");
                }
                catch (OperationCanceledException)
                {
                }
                L3QuicServerStatistics serverStats = gatewayHost.Server.Statistics;
                L3QuicClientStatistics clientStats = clientHost.Statistics;
                IReadOnlyList<L3WindowsAddressInfo> hostAddresses = await host.GetAddressesAsync();
                bool leaseLocalOnClient = hostAddresses.Any(a => a.InterfaceIndex == clientIndex && a.Address.Equals(leaseV4));
                Assert.True(leaseLocalOnClient, "The client lease address is not assigned to the client Wintun; the single-host blocker signature changed.");
                Assert.True(serverStats.DatagramsReceived >= 1 && serverStats.PacketsToTun >= 1, "The request did not cross QUIC/server into the gateway TUN: " + serverStats);
                Assert.Equal(0, serverStats.PacketsToClients);
                Assert.Equal(0, serverStats.DatagramsSent);
                Assert.Equal(serverStats.PacketsFromTun, serverStats.UnknownLeaseDropped);
                Assert.Equal(0, clientStats.DatagramsReceived);
                Assert.Contains(gatewayHost.Server.GetLeaseSnapshots(), l => l.State == L3LeaseState.Active && l.Ipv4Address is not null && l.Ipv4Address.Equals(leaseV4));
                Assert.DoesNotContain(serverTunReads, r => r.Contains("dst=v4:" + leaseV4, StringComparison.Ordinal));
                Emit($"E2E_UDP4_FORWARD_NAT44_VERIFIED request_len={request.Length} client_socket_to_wintun=True quic=True server_tun_to_wan=True nat44=True peer_echo_sent=True engine_return_translated=True");
                Emit($"E2E_RETURN_BLOCKED_SINGLE_HOST_LEASE_LOCAL lease={leaseV4} lease_local_on_client_wintun=True server_packets_from_tun={serverStats.PacketsFromTun} server_packets_to_clients={serverStats.PacketsToClients} server_datagrams_sent={serverStats.DatagramsSent} client_datagrams_received={clientStats.DatagramsReceived} server_tun_saw_lease_return=False missing_isolation=windows_network_namespace");
            }
            // TCP connect/data/FIN, raw ICMP echo and translated ICMP socket-error tests are deliberately not attempted:
            // they all require the blocked return leg. The StageB elevated tests prove those kernel/NAT paths in isolation.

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

            // ================= Return-leg proof without the single-host local-address shadow =======================
            // Keep the client Wintun up with a non-lease address, remove the lease address from the host local table,
            // send a raw IPv4 UDP request spoofing the lease source, and observe the de-encapsulated reply at the
            // network-layer inbound hook of the client Wintun with a WinDivert observer. This proves server TUN return ->
            // L3QuicServer -> client session -> client Wintun write without claiming a normal socket receive.
            await host.AddAddressAsync(clientIndex, IPAddress.Parse("198.51.100.254"), 32);
            await RunPowerShellAsync($"Remove-NetIPAddress -InterfaceIndex {clientIndex} -AddressFamily IPv4 -IPAddress {leaseV4} -PrefixLength 32 -Confirm:$false");
            Stopwatch removeWait = Stopwatch.StartNew();
            while (removeWait.Elapsed < TimeSpan.FromSeconds(5) && (await host.GetAddressesAsync()).Any(a => a.InterfaceIndex == clientIndex && a.Address.Equals(leaseV4))) await Task.Delay(100);
            Assert.DoesNotContain(await host.GetAddressesAsync(), a => a.InterfaceIndex == clientIndex && a.Address.Equals(leaseV4));
            var rawInbound = new ConcurrentQueue<string>();
            byte[] rawPayload = Encoding.ASCII.GetBytes("e2e-udp4-raw-return-probe");
            const ushort rawSourcePort = 52272;
            string observerFilter = $"inbound and ip and ip.DstAddr == {leaseV4}";
            using (var observer = new L3WinDivert(dllDirectory))
            {
                observer.Open(observerFilter, L3WinDivert.LayerNetwork, 100, 0);
                Task observerTask = Task.Run(() =>
                {
                    try
                    {
                        byte[] observed = new byte[4096];
                        while (true)
                        {
                            if (!observer.TryReceive(observed, out int observedLen, out L3WinDivertAddress observedAddress, out int recvError))
                            {
                                rawInbound.Enqueue($"recv_end err={recvError}");
                                break;
                            }
                            if (observedLen >= 28 && (observed[0] >> 4) == 4 && observed[9] == 17)
                            {
                                int ihl = (observed[0] & 0x0f) * 4;
                                if (ihl >= 20 && observedLen >= ihl + 8)
                                {
                                    int sport = BinaryPrimitives.ReadUInt16BigEndian(observed.AsSpan(ihl, 2));
                                    int dport = BinaryPrimitives.ReadUInt16BigEndian(observed.AsSpan(ihl + 2, 2));
                                    int udpLength = BinaryPrimitives.ReadUInt16BigEndian(observed.AsSpan(ihl + 4, 2));
                                    int payloadLength = Math.Max(0, Math.Min(observedLen - (ihl + 8), udpLength - 8));
                                    string payloadText = payloadLength > 0 ? Encoding.ASCII.GetString(observed, ihl + 8, payloadLength) : string.Empty;
                                    rawInbound.Enqueue($"ifIdx={observedAddress.IfIdx} outbound={observedAddress.Outbound} loopback={observedAddress.Loopback} sport={sport} dport={dport} payload={payloadText}");
                                }
                            }
                            else { rawInbound.Enqueue($"non_udp4 len={observedLen} first=0x{observed[0]:x2}"); }
                        }
                    }
                    catch (Exception ex) { rawInbound.Enqueue("observer_exception=" + ex.GetType().Name + ": " + ex.Message); }
                });
                try
                {
                    // Windows refuses IP_HDRINCL with a source address that is no longer local, so drive the forward leg
                    // into the gateway TUN directly (the same write L3QuicServer performs). The forward QUIC/client-socket
                    // leg was already proven above; this sub-gate proves server TUN read -> L3QuicServer -> QUIC return ->
                    // client session -> client Wintun inbound write while the lease is active but not locally assigned.
                    byte[] rawPacket = BuildRawUdp4Packet(leaseV4, rawSourcePort, peerV4, 9001, rawPayload);
                    await backend.TunDevice.WritePacketAsync(rawPacket);
                    await WaitForPeerEventAsync(peer, $"payload_len={rawPayload.Length}", TimeSpan.FromSeconds(15));
                    string expectedPayload = "payload=peer-echo:" + Encoding.ASCII.GetString(rawPayload);
                    Stopwatch inboundWait = Stopwatch.StartNew();
                    string? matchedInbound = null;
                    while (inboundWait.Elapsed < TimeSpan.FromSeconds(15))
                    {
                        matchedInbound = rawInbound.FirstOrDefault(e => e.Contains($"ifIdx={clientIndex} outbound=False", StringComparison.Ordinal) && e.Contains($"dport={rawSourcePort}", StringComparison.Ordinal) && e.Contains(expectedPayload, StringComparison.Ordinal));
                        if (matchedInbound is not null) break;
                        await Task.Delay(50);
                    }
                    if (matchedInbound is null)
                        throw new XunitException("Raw UDP return was not observed on client Wintun inbound. observer=" + string.Join(" || ", rawInbound) + " peerEvents=" + string.Join(" || ", peer.EventsSnapshot().TakeLast(8)) + " engineEvents=" + string.Join(" || ", engine.EventsSnapshot().TakeLast(20)) + " serverStats=" + gatewayHost.Server.Statistics + " clientStats=" + clientHost.Statistics + " serverTunReads=" + string.Join(" || ", serverTunReads.TakeLast(8)));
                    Emit($"E2E_UDP4_RETURN_PATH_RAW_VERIFIED lease_address_removed_from_host=True raw_source_spoof=lease client_tun_out={clientIndex} server_tun_return=True quic_return=True client_wintun_inbound=True {matchedInbound}");
                }
                finally
                {
                    observer.Shutdown(L3WinDivert.ShutdownBoth);
                    try { await observerTask.WaitAsync(TimeSpan.FromSeconds(3)); } catch (Exception) { }
                }
            }
            await host.AddAddressAsync(clientIndex, leaseV4, 32);

            // ================= Per-lease NAT cleanup ===============================================================
            Assert.True(engine.TryClearLease(leaseV4, null, true, false, out int removed), "TryClearLease failed.");
            Assert.True(removed > 0, "Expected active WinDivert NAT mappings before per-lease cleanup.");
            Assert.True(await gatewayHost.Backend.ClearLeaseAsync(lease), "Backend.ClearLeaseAsync returned false.");
            Emit($"E2E_LEASE_CLEANUP_VERIFIED removed_mappings={removed} backend_clear=True engine_healthy={engine.Healthy}");

            await peer.DisposeAsync();
            peer = null;

            // Remove the test-owned low-priority default, then stop the real client host and verify platform rollback.
            await host.RemoveRouteAsync(clientIndex, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any);
            await clientHost.StopAsync();
            Assert.Equal(L3TunHostState.Stopped, clientHost.State);
            Assert.False(clientHost.PlatformApplied, "client PlatformApplied stayed true after stop.");
            Assert.DoesNotContain(await host.GetAdaptersAsync(), a => string.Equals(a.Name, clientTunName, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(await host.GetRoutesAsync(false), r => r.DestinationPrefix == "198.51.100.0/24" && r.InterfaceIndex == clientIndex);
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
            Emit("E2E_SERVER_ROLLBACK_VERIFIED backend_state=RolledBack server_tun_removed=True wfp_removed=True forwarding_restored=True journal_removed=True");

            await wan.DisposeAsync();
            wan = null;
            Assert.DoesNotContain(await host.GetAdaptersAsync(), a => string.Equals(a.Name, wanName, StringComparison.OrdinalIgnoreCase));
            Emit("E2E_PARTIAL_VERIFIED client_tun=True client_platform=True quic=True server_gateway=True nat44_forward=True family=ipv4 tcp4=False udp4_echo=False icmp4_echo=False icmp4_error=False policy_deny=True lease_cleanup=True client_rollback=True server_rollback=True ipv6_host_e2e=not_installed_no_physical_v6_default ipv6_gateway=E2E_STAGE_B_ONLY return_blocker=single_host_lease_address_is_local_on_client_wintun");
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

/// <summary>Diagnostic-only non-owning TUN wrapper that records what the server actually reads from the gateway TUN.</summary>
internal sealed class WindowsL3EndToEndObservedTun(IL3TunDevice inner, ConcurrentQueue<string> reads) : IL3TunDevice
{
    public string Name => inner.Name;
    public int Mtu => inner.Mtu;

    public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int read = await inner.ReadPacketAsync(buffer, cancellationToken).ConfigureAwait(false);
        string dst = "?";
        if (read > 0)
        {
            ReadOnlySpan<byte> packet = buffer.Span;
            if ((packet[0] >> 4) == 4 && read >= 20) dst = "v4:" + new IPAddress(packet.Slice(12, 4));
            else if ((packet[0] >> 4) == 6 && read >= 40) dst = "v6:" + new IPAddress(packet.Slice(24, 16));
        }
        reads.Enqueue($"len={read} dst={dst} buf={buffer.Length}");
        return read;
    }

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) => inner.WritePacketAsync(packet, cancellationToken);

    // The real backend keeps ownership of the TUN device.
    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

/// <summary>Diagnostic-only backend wrapper; every lifecycle operation is delegated unchanged to the real backend.</summary>
internal sealed class WindowsL3EndToEndObservedBackend(IL3GatewayBackend inner, ConcurrentQueue<string> reads) : IL3GatewayBackend
{
    private IL3TunDevice? _tun;
    public L3GatewayBackendState State => inner.State;
    public string? LastError => inner.LastError;
    public IL3TunDevice TunDevice => _tun ??= new WindowsL3EndToEndObservedTun(inner.TunDevice, reads);
    public IL3LeaseCleaner LeaseCleaner => inner.LeaseCleaner;
    public L3LeaseOptions LeaseOptions => inner.LeaseOptions;
    public L3PolicyTable Policy => inner.Policy;
    public event Action<string>? Faulted { add => inner.Faulted += value; remove => inner.Faulted -= value; }
    public ValueTask StartAsync(CancellationToken cancellationToken = default) => inner.StartAsync(cancellationToken);
    public ValueTask<bool> RollbackAsync(CancellationToken cancellationToken = default) => inner.RollbackAsync(cancellationToken);
    public ValueTask<bool> ClearLeaseAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken = default) => inner.ClearLeaseAsync(lease, cancellationToken);
    public ValueTask DisposeAsync() => inner.DisposeAsync();
}
