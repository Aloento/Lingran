// privacy-scan: allow-file ip.cgnat,ip.linklocal,ip.public reason="Synthetic Windows L3 tunnel test-fixture IP literals; not deployed hosts"
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.Tun.Primitives;
using Xunit;
using Xunit.Abstractions;
using Xunit.Sdk;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// Phase-2 Model R elevated gates (stage B): stateful TCP/UDP NAT44/NAT66 with port allocation, ICMP error / PTB
/// translation with embedded headers, mandatory denies beating the allowlist, fragment / extension-header handling,
/// kernel PMTU at WAN MTU 1280, flow idle expiry, lease cleanup and rollback. Real Wintun TUNs + WinDivert on an
/// elevated windows-latest runner; peers are raw packets written into the WAN TUN so nothing leaves the runner.
/// </summary>
[Collection("WindowsWinDivertRealGates")]
public sealed class WindowsWinDivertIntegrationTestsStageB
{
    private const string GateVariable = "TSUBASHARP_L3_WINDOWS_WINDIVERT_TEST";
    private static readonly object EvidenceGate = new();
    private readonly ITestOutputHelper _output;

    public WindowsWinDivertIntegrationTestsStageB(ITestOutputHelper output) => _output = output;

    private static bool GateEnabled => OperatingSystem.IsWindows() && string.Equals(Environment.GetEnvironmentVariable(GateVariable), "1", StringComparison.Ordinal);

    private void Emit(string line)
    {
        _output.WriteLine(line);
        string? configured = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDOWS_WINDIVERT_EVIDENCE");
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
        lock (EvidenceGate) File.AppendAllText(full, line + Environment.NewLine);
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

    private static async Task WaitForConnectedAsync(L3WindowsPowerShellSystem host, uint index, bool ipv6)
    {
        for (int attempt = 0; attempt < 50; attempt++)
        {
            IReadOnlyList<L3WindowsIpInterfaceInfo> rows = await host.GetIpInterfacesAsync();
            L3WindowsIpInterfaceInfo? row = rows.FirstOrDefault(i => i.InterfaceIndex == index && i.Ipv6 == ipv6);
            if (row is not null && string.Equals(row.ConnectionState, "Connected", StringComparison.OrdinalIgnoreCase)) return;
            await Task.Delay(200);
        }
        throw new L3GatewayException($"Wintun WAN interface {index} did not reach Connected (ipv6={ipv6}).");
    }

    private static void AddIpv4HeaderChecksum(byte[] packet)
    {
        int headerLength = (packet[0] & 0x0f) * 4;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), 0);
        uint sum = 0;
        for (int i = 0; i < headerLength; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(i, 2));
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), (ushort)~sum);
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

    private static ushort TransportChecksum(IPAddress source, IPAddress destination, byte protocol, ReadOnlySpan<byte> transport)
    {
        byte[] pseudo = new byte[source.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 40 : 12];
        source.GetAddressBytes().CopyTo(pseudo, 0);
        destination.GetAddressBytes().CopyTo(pseudo, source.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 16 : 4);
        if (source.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(32, 4), (uint)transport.Length);
            pseudo[39] = protocol;
        }
        else
        {
            pseudo[9] = protocol;
            BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(10, 2), (ushort)transport.Length);
        }
        byte[] buffer = new byte[pseudo.Length + transport.Length];
        pseudo.CopyTo(buffer, 0);
        transport.CopyTo(buffer.AsSpan(pseudo.Length));
        ushort folded = (ushort)~SumBytes(buffer);
        return folded == 0 ? (ushort)0xffff : folded;
    }

    private static byte[] BuildUdpV4(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[] payload, bool withOptions = false, bool df = false, ushort fragments = 0, ushort identification = 0x4343)
    {
        int ihl = withOptions ? 6 : 5;
        int headerLength = ihl * 4;
        int udpOffset = headerLength;
        byte[] packet = new byte[headerLength + 8 + payload.Length];
        packet[0] = (byte)(0x40 | ihl);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), identification);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), (ushort)((df ? 0x4000 : 0) | fragments));
        packet[8] = 64;
        packet[9] = 17;
        source.GetAddressBytes().CopyTo(packet, 12);
        destination.GetAddressBytes().CopyTo(packet, 16);
        AddIpv4HeaderChecksum(packet);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 4, 2), (ushort)(8 + payload.Length));
        payload.CopyTo(packet, udpOffset + 8);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 6, 2), TransportChecksum(source, destination, 17, packet.AsSpan(udpOffset)));
        return packet;
    }

    private static byte[] BuildUdpV6(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[] payload, bool destinationOptions = false)
    {
        int extLength = destinationOptions ? 8 : 0;
        int udpOffset = 40 + extLength;
        int udpLength = 8 + payload.Length;
        byte[] packet = new byte[udpOffset + udpLength];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)(extLength + udpLength));
        packet[6] = destinationOptions ? (byte)60 : (byte)17;
        packet[7] = 64;
        source.GetAddressBytes().CopyTo(packet, 8);
        destination.GetAddressBytes().CopyTo(packet, 24);
        if (destinationOptions)
        {
            packet[40] = 17;
            packet[41] = 0;
        }
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 4, 2), (ushort)udpLength);
        payload.CopyTo(packet, udpOffset + 8);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 6, 2), TransportChecksum(source, destination, 17, packet.AsSpan(udpOffset)));
        return packet;
    }

    private static byte[] BuildUdpV6WithExtensionHeader(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[] payload, byte extensionHeader)
    {
        int udpOffset = 48;
        int udpLength = 8 + payload.Length;
        byte[] packet = new byte[udpOffset + udpLength];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)(8 + udpLength));
        packet[6] = extensionHeader;
        packet[7] = 64;
        source.GetAddressBytes().CopyTo(packet, 8);
        destination.GetAddressBytes().CopyTo(packet, 24);
        packet[40] = 17;
        if (extensionHeader == 44)
        {
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(42, 2), 0x0001); // fragment offset 0, M=1
            BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(44, 4), 0x11223344);
        }
        else if (extensionHeader == 43)
        {
            packet[42] = 0; // routing type 0
            packet[43] = 0; // segments left
        }
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 4, 2), (ushort)udpLength);
        payload.CopyTo(packet, udpOffset + 8);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 6, 2), TransportChecksum(source, destination, 17, packet.AsSpan(udpOffset)));
        return packet;
    }

    private static byte[] BuildTcp(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, uint sequence, uint acknowledgment, byte flags, byte[] payload, bool ipv6)
    {
        int ipHeaderLength = ipv6 ? 40 : 20;
        byte[] packet = new byte[ipHeaderLength + 20 + payload.Length];
        if (ipv6)
        {
            packet[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)(20 + payload.Length));
            packet[6] = 6;
            packet[7] = 64;
            source.GetAddressBytes().CopyTo(packet, 8);
            destination.GetAddressBytes().CopyTo(packet, 24);
        }
        else
        {
            packet[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 0x4545);
            packet[8] = 64;
            packet[9] = 6;
            source.GetAddressBytes().CopyTo(packet, 12);
            destination.GetAddressBytes().CopyTo(packet, 16);
            AddIpv4HeaderChecksum(packet);
        }
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(ipHeaderLength, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(ipHeaderLength + 2, 2), destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(ipHeaderLength + 4, 4), sequence);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(ipHeaderLength + 8, 4), acknowledgment);
        packet[ipHeaderLength + 12] = 0x50;
        packet[ipHeaderLength + 13] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(ipHeaderLength + 14, 2), 65535);
        payload.CopyTo(packet, ipHeaderLength + 20);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(ipHeaderLength + 16, 2), TransportChecksum(source, destination, 6, packet.AsSpan(ipHeaderLength)));
        return packet;
    }

    private static byte[] BuildIcmpv4Echo(IPAddress source, IPAddress destination, byte type, ushort identifier, ushort sequence, byte[] payload)
    {
        byte[] packet = new byte[20 + 8 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 0x4242);
        packet[8] = 64;
        packet[9] = 1;
        source.GetAddressBytes().CopyTo(packet, 12);
        destination.GetAddressBytes().CopyTo(packet, 16);
        AddIpv4HeaderChecksum(packet);
        packet[20] = type;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(24, 2), identifier);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(26, 2), sequence);
        payload.CopyTo(packet, 28);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22, 2), (ushort)~SumBytes(packet.AsSpan(20)));
        return packet;
    }

    private static byte[] BuildIcmpv6Echo(IPAddress source, IPAddress destination, byte type, ushort identifier, ushort sequence, byte[] payload)
    {
        byte[] packet = new byte[40 + 8 + payload.Length];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)(8 + payload.Length));
        packet[6] = 58;
        packet[7] = 64;
        source.GetAddressBytes().CopyTo(packet, 8);
        destination.GetAddressBytes().CopyTo(packet, 24);
        packet[40] = type;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(44, 2), identifier);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(46, 2), sequence);
        payload.CopyTo(packet, 48);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(42, 2), TransportChecksum(source, destination, 58, packet.AsSpan(40)));
        return packet;
    }

    private static byte[] BuildIcmpv4Error(IPAddress source, IPAddress destination, byte type, byte code, uint rest, byte[] embedded)
    {
        byte[] packet = new byte[20 + 8 + embedded.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 0x4646);
        packet[8] = 64;
        packet[9] = 1;
        source.GetAddressBytes().CopyTo(packet, 12);
        destination.GetAddressBytes().CopyTo(packet, 16);
        AddIpv4HeaderChecksum(packet);
        packet[20] = type;
        packet[21] = code;
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(24, 4), rest);
        embedded.CopyTo(packet, 28);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22, 2), (ushort)~SumBytes(packet.AsSpan(20)));
        return packet;
    }

    private static byte[] BuildIcmpv6Error(IPAddress source, IPAddress destination, byte type, byte code, uint rest, byte[] embedded)
    {
        byte[] packet = new byte[40 + 8 + embedded.Length];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)(8 + embedded.Length));
        packet[6] = 58;
        packet[7] = 64;
        source.GetAddressBytes().CopyTo(packet, 8);
        destination.GetAddressBytes().CopyTo(packet, 24);
        packet[40] = type;
        packet[41] = code;
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(44, 4), rest);
        embedded.CopyTo(packet, 48);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(42, 2), TransportChecksum(source, destination, 58, packet.AsSpan(40)));
        return packet;
    }

    private static L3WinDivertPacketInfo Parse(byte[] packet)
    {
        if (!L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info, out _, out _) || info is null)
            throw new XunitException($"Packet did not parse: len={packet.Length} version={(packet.Length > 0 ? packet[0] >> 4 : -1)}");
        return info;
    }

    private static Task<byte[]?> ReadMatchingAsync(ITunDevice tun, Func<byte[], bool> match, TimeSpan timeout, List<string>? skipped = null) =>
        ReadMatchingCoreAsync((buffer, token) => tun.ReadPacketAsync(buffer, token), match, timeout, skipped);

    private static Task<byte[]?> ReadMatchingAsync(IL3TunDevice tun, Func<byte[], bool> match, TimeSpan timeout, List<string>? skipped = null) =>
        ReadMatchingCoreAsync((buffer, token) => tun.ReadPacketAsync(buffer, token), match, timeout, skipped);

    private static async Task<byte[]?> ReadMatchingCoreAsync(Func<Memory<byte>, CancellationToken, ValueTask<int>> reader, Func<byte[], bool> match, TimeSpan timeout, List<string>? skipped = null)
    {
        using var cts = new CancellationTokenSource(timeout);
        byte[] buffer = new byte[8192];
        try
        {
            while (true)
            {
                int read = await reader(buffer, cts.Token);
                byte[] packet = buffer.AsSpan(0, read).ToArray();
                if (match(packet)) return packet;
                if (skipped is not null && skipped.Count < 12) skipped.Add($"len={read} first={(read > 0 ? packet[0] : (byte)0):x2} proto={(read > 9 ? (packet[0] >> 4) == 6 ? packet[6] : packet[9] : -1)}");
            }
        }
        catch (OperationCanceledException) { return null; }
    }

    private static async Task<List<byte[]>> CollectMatchingAsync(ITunDevice tun, Func<byte[], bool> match, int max, TimeSpan timeout)
    {
        var list = new List<byte[]>();
        using var cts = new CancellationTokenSource(timeout);
        byte[] buffer = new byte[8192];
        try
        {
            while (list.Count < max)
            {
                int read = await tun.ReadPacketAsync(buffer, cts.Token);
                byte[] packet = buffer.AsSpan(0, read).ToArray();
                if (match(packet)) list.Add(packet);
            }
        }
        catch (OperationCanceledException) { }
        return list;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, string message)
    {
        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.Elapsed < timeout)
        {
            if (condition()) return;
            await Task.Delay(50);
        }
        throw new XunitException(message);
    }

    private static void AssertTcpFlags(byte[] packet, L3WinDivertPacketInfo info, byte expected)
    {
        Assert.Equal(expected, packet[info.L4Offset + 13]);
    }

    private static void AssertNoWanLeak(byte[]? packet, string what)
    {
        if (packet is not null) throw new XunitException($"{what} leaked to the WAN TUN (len={packet.Length}).");
    }

    private static bool Matches(byte[] packet, bool ipv6, byte protocol, IPAddress? source, IPAddress? destination, ushort? sourcePort = null, ushort? destinationPort = null)
    {
        if (!L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info, out _, out _) || info is null) return false;
        if (info.Ipv6 != ipv6 || info.Protocol != protocol) return false;
        if (source is not null && !info.Source.Equals(source)) return false;
        if (destination is not null && !info.Destination.Equals(destination)) return false;
        if (info.TotalLength < info.L4Offset + 4) return false;
        if (sourcePort is ushort sp && BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(info.L4Offset, 2)) != sp) return false;
        if (destinationPort is ushort dp && BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(info.L4Offset + 2, 2)) != dp) return false;
        return true;
    }

    [Fact]
    public async Task RealGateway_StageB_TcpUdpNat44Nat66_IcmpErrors_FragmentExt_MandatoryDeny_Pmtu_Cleanup_Rollback()
    {
        if (!GateEnabled) return;
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("TSUBASHARP_L3_WINDOWS_WINDIVERT_TEST=1 requires an elevated Administrator process.");
        string dllDirectory = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_DLL_DIR") ?? string.Empty;
        if (!File.Exists(Path.Combine(dllDirectory, "WinDivert.dll")) || !File.Exists(Path.Combine(dllDirectory, "WinDivert64.sys")))
            throw new InvalidOperationException("TSUBASHARP_L3_WINDIVERT_DLL_DIR must contain WinDivert.dll and WinDivert64.sys.");
        Emit($"STAGEB_WINDIVERT_GATEWAY_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess}");
        string wintunDll = ResolveWintunDll();
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string wanName = "tsl3w3w" + suffix;
        string tunName = "tsl3w3c" + suffix;
        string stateDir = Path.Combine(Path.GetTempPath(), "tsl3-win-w3-" + suffix);
        IPAddress wanV4 = IPAddress.Parse("1.0.0.1");
        IPAddress wanV6 = IPAddress.Parse("2606:4700:4700::1");
        IPAddress peerV4 = IPAddress.Parse("1.0.0.2");
        IPAddress peerV6 = IPAddress.Parse("2606:4700:4700::2");
        IPAddress deniedV4 = IPAddress.Parse("1.0.0.3");
        IPAddress deniedV6 = IPAddress.Parse("2606:4700:4700::3");
        IPAddress leaseV4 = IPAddress.Parse("100.64.10.2");
        IPAddress leaseV6 = IPAddress.Parse("fd00:10::2");
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        ITunDevice? wan = null;
        L3WindowsWinDivertGatewayBackend? backend = null;
        uint wanIndex = 0;
        bool baselineV4 = false, baselineV6 = false;
        try
        {
            wan = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = wanName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-L3-Wan-B", WintunDllPath = wintunDll });
            (wanIndex, string wanStatus) = await WaitForAdapterAsync(host, wanName);
            await host.DisableAutoconfigAsync(wanIndex, false);
            await host.DisableAutoconfigAsync(wanIndex, true);
            await host.AddAddressAsync(wanIndex, wanV4, 24);
            await host.AddAddressAsync(wanIndex, wanV6, 64);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any, 5000);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.IPv6Any, 0), IPAddress.IPv6Any, 5000);
            // Specific routes keep mandatory-deny probes on the WAN TUN instead of the runner's internet default route.
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.Parse("198.18.0.0"), 15), IPAddress.Any, 1);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.Parse("fd00:abcd::"), 64), IPAddress.IPv6Any, 1);
            await WaitForConnectedAsync(host, wanIndex, ipv6: false);
            await WaitForConnectedAsync(host, wanIndex, ipv6: true);
            // Set the WAN MTU after the interface and its addresses are connected so the setting cannot be overwritten by
            // IPv6 initialization, then read it back before the gateway starts.
            await host.SetMtuAsync(wanIndex, false, 1280);
            await host.SetMtuAsync(wanIndex, true, 1280);
            IReadOnlyList<L3WindowsIpInterfaceInfo> baselineRows = await host.GetIpInterfacesAsync();
            baselineV4 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).ForwardingEnabled;
            baselineV6 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && i.Ipv6).ForwardingEnabled;
            uint wanMtu4 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).NlMtu;
            uint wanMtu6 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && i.Ipv6).NlMtu;
            Assert.Equal(1280u, wanMtu4);
            Assert.Equal(1280u, wanMtu6);
            Emit($"STAGEB_WAN_READY adapter='{wanName}' index={wanIndex} status='{wanStatus}' v4={wanV4} v6={wanV6} mtuV4={wanMtu4} mtuV6={wanMtu6} baselineForwardingV4={baselineV4} baselineForwardingV6={baselineV6}");

            L3PolicyTable policy = L3PolicyTable.Create(new[]
            {
                new L3PolicyRule(new L3IpPrefix(peerV4, 32), L3TransportProtocols.Tcp | L3TransportProtocols.Udp, new L3PortRange(9000, 9002)),
                new L3PolicyRule(new L3IpPrefix(peerV4, 32), L3TransportProtocols.Icmp),
                new L3PolicyRule(new L3IpPrefix(peerV6, 128), L3TransportProtocols.Tcp | L3TransportProtocols.Udp, new L3PortRange(9000, 9002)),
                new L3PolicyRule(new L3IpPrefix(peerV6, 128), L3TransportProtocols.Icmpv6),
                // These two broad rules contain special ranges on purpose: a destination inside them must still be denied by
                // the mandatory deny step before the allowlist is consulted.
                new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("198.0.0.0"), 8), L3TransportProtocols.Tcp | L3TransportProtocols.Udp | L3TransportProtocols.Icmp, L3PortRange.Any),
                new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("f000::"), 4), L3TransportProtocols.Tcp | L3TransportProtocols.Udp | L3TransportProtocols.Icmpv6, L3PortRange.Any),
            });
            var options = new L3WindowsGatewayOptions
            {
                StateDirectory = stateDir,
                EgressInterface = wanName,
                TunName = tunName,
                WintunDllPath = wintunDll,
                LeaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.All),
                Policy = policy,
                NatName = "Tsl3w-unused-" + suffix,
                WfpProviderKey = Guid.NewGuid(),
                WfpSublayerKey = Guid.NewGuid(),
                WinDivertDllDirectory = dllDirectory,
                WinDivertExternalIpv4 = wanV4,
                WinDivertExternalIpv6 = wanV6,
                WinDivertPortRangeStart = 49152,
                WinDivertPortRangeEnd = 49155,
            };
            backend = new L3WindowsWinDivertGatewayBackend(options);
            await backend.StartAsync();
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            Assert.Null(backend.LastError);
            L3WindowsWinDivertEngine engine = backend.EngineForTest ?? throw new XunitException("WinDivert engine was not created.");
            Assert.True(engine.Healthy, "engine fault: " + engine.LastFault);
            L3WindowsGatewayJournal stageBJournal = L3WindowsGatewayJournal.Deserialize(await File.ReadAllTextAsync(Path.Combine(stateDir, options.JournalFileName)));
            Assert.Empty(stageBJournal.Nats);
            Emit($"STAGEB_START_OK state={backend.State} wfpFilters={stageBJournal.Filters.Count} wfpSublayerWeight={stageBJournal.WfpSublayerWeight} port_range=49152-49155 tunIndex={stageBJournal.TunInterfaceIndex}");

            // ================= G6 UDP NAT44 =================
            byte[] udp4RequestPayload = Encoding.ASCII.GetBytes("stageb-udp4-request");
            await backend.TunDevice.WritePacketAsync(BuildUdpV4(leaseV4, peerV4, 40001, 9001, udp4RequestPayload));
            var wanSkipped = new List<string>();
            byte[]? udp4Forward = await ReadMatchingAsync(wan, p => Matches(p, false, 17, wanV4, peerV4, destinationPort: 9001), TimeSpan.FromSeconds(10), wanSkipped);
            if (wanSkipped.Count > 0) Emit("STAGEB_WAN_SKIPPED_V4: " + string.Join(" | ", wanSkipped));
            if (udp4Forward is null) throw new XunitException("UDPv4 request was not translated to WAN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo udp4ForwardInfo = Parse(udp4Forward);
            ushort udp4ExternalPort = BinaryPrimitives.ReadUInt16BigEndian(udp4Forward.AsSpan(udp4ForwardInfo.L4Offset, 2));
            Assert.InRange(udp4ExternalPort, (ushort)49152, (ushort)49155);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udp4Forward, udp4ForwardInfo, 6), "translated UDPv4 checksum invalid");
            Assert.Equal(udp4RequestPayload, udp4Forward.AsSpan(udp4ForwardInfo.L4Offset + 8).ToArray());
            Emit($"STAGEB_NAT44_UDP_TRANSLATED src={wanV4}:{udp4ExternalPort} dst={peerV4}:9001 lease={leaseV4}:40001 checksum=valid ext_port_in_range=True");
            byte[] udp4ReplyPayload = Encoding.ASCII.GetBytes("stageb-udp4-reply");
            await wan.WritePacketAsync(BuildUdpV4(peerV4, wanV4, 9001, udp4ExternalPort, udp4ReplyPayload));
            byte[]? udp4Return = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, false, 17, peerV4, leaseV4, sourcePort: 9001, destinationPort: 40001), TimeSpan.FromSeconds(10));
            if (udp4Return is null) throw new XunitException("UDPv4 reply was not de-NATed to TUN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo udp4ReturnInfo = Parse(udp4Return);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udp4Return, udp4ReturnInfo, 6), "de-NATed UDPv4 checksum invalid");
            Assert.Equal(udp4ReplyPayload, udp4Return.AsSpan(udp4ReturnInfo.L4Offset + 8).ToArray());
            Emit($"STAGEB_NAT44_UDP_REPLY_DENATTED dst={leaseV4}:40001 ext_port={udp4ExternalPort} checksum=valid payload=True");

            // ================= G6 + G10 UDP NAT66 with a Destination Options extension header =================
            byte[] udp6RequestPayload = Encoding.ASCII.GetBytes("stageb-udp6-request");
            await backend.TunDevice.WritePacketAsync(BuildUdpV6(leaseV6, peerV6, 40001, 9001, udp6RequestPayload, destinationOptions: true));
            byte[]? udp6Forward = await ReadMatchingAsync(wan, p => Matches(p, true, 17, wanV6, peerV6, destinationPort: 9001), TimeSpan.FromSeconds(10));
            if (udp6Forward is null) throw new XunitException("UDPv6 request with Destination Options was not translated to WAN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo udp6ForwardInfo = Parse(udp6Forward);
            ushort udp6ExternalPort = BinaryPrimitives.ReadUInt16BigEndian(udp6Forward.AsSpan(udp6ForwardInfo.L4Offset, 2));
            Assert.InRange(udp6ExternalPort, (ushort)49152, (ushort)49155);
            Assert.NotEqual(udp4ExternalPort, udp6ExternalPort);
            Assert.Equal(1, udp6ForwardInfo.ExtensionHeaderCount);
            Assert.Equal(48, udp6ForwardInfo.L4Offset);
            Assert.Equal((byte)60, udp6Forward[6]);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udp6Forward, udp6ForwardInfo, 6), "translated UDPv6 checksum invalid");
            Assert.Equal(udp6RequestPayload, udp6Forward.AsSpan(udp6ForwardInfo.L4Offset + 8).ToArray());
            Emit($"STAGEB_NAT66_UDP_TRANSLATED_EXT_HEADER src={wanV6}:{udp6ExternalPort} dst={peerV6}:9001 lease={leaseV6}:40001 ext_headers=1 l4Offset=48 checksum=valid");
            byte[] udp6ReplyPayload = Encoding.ASCII.GetBytes("stageb-udp6-reply");
            await wan.WritePacketAsync(BuildUdpV6(peerV6, wanV6, 9001, udp6ExternalPort, udp6ReplyPayload));
            byte[]? udp6Return = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, true, 17, peerV6, leaseV6, sourcePort: 9001, destinationPort: 40001), TimeSpan.FromSeconds(10));
            if (udp6Return is null) throw new XunitException("UDPv6 reply was not de-NATed to TUN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo udp6ReturnInfo = Parse(udp6Return);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udp6Return, udp6ReturnInfo, 6), "de-NATed UDPv6 checksum invalid");
            Assert.Equal(udp6ReplyPayload, udp6Return.AsSpan(udp6ReturnInfo.L4Offset + 8).ToArray());
            Emit($"STAGEB_NAT66_UDP_REPLY_DENATTED dst={leaseV6}:40001 ext_port={udp6ExternalPort} checksum=valid payload=True");

            // ================= G5 TCP NAT44: handshake, data both ways, FIN, stable tuple =================
            await backend.TunDevice.WritePacketAsync(BuildTcp(leaseV4, peerV4, 40010, 9000, 1000, 0, 0x02, [], ipv6: false));
            byte[]? tcp4Syn = await ReadMatchingAsync(wan, p => Matches(p, false, 6, wanV4, peerV4, destinationPort: 9000), TimeSpan.FromSeconds(10));
            if (tcp4Syn is null) throw new XunitException("TCPv4 SYN was not translated; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo tcp4SynInfo = Parse(tcp4Syn);
            ushort tcp4ExternalPort = BinaryPrimitives.ReadUInt16BigEndian(tcp4Syn.AsSpan(tcp4SynInfo.L4Offset, 2));
            Assert.InRange(tcp4ExternalPort, (ushort)49152, (ushort)49155);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp4Syn, tcp4SynInfo, 16), "translated TCPv4 SYN checksum invalid");
            AssertTcpFlags(tcp4Syn, tcp4SynInfo, 0x02);
            Assert.Equal(1000u, BinaryPrimitives.ReadUInt32BigEndian(tcp4Syn.AsSpan(tcp4SynInfo.L4Offset + 4, 4)));
            await wan.WritePacketAsync(BuildTcp(peerV4, wanV4, 9000, tcp4ExternalPort, 5000, 1001, 0x12, [], ipv6: false));
            byte[]? tcp4SynAck = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, false, 6, peerV4, leaseV4, sourcePort: 9000, destinationPort: 40010), TimeSpan.FromSeconds(10));
            if (tcp4SynAck is null) throw new XunitException("TCPv4 SYN-ACK was not de-NATed to TUN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo tcp4SynAckInfo = Parse(tcp4SynAck);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp4SynAck, tcp4SynAckInfo, 16));
            AssertTcpFlags(tcp4SynAck, tcp4SynAckInfo, 0x12);
            Assert.Equal(5000u, BinaryPrimitives.ReadUInt32BigEndian(tcp4SynAck.AsSpan(tcp4SynAckInfo.L4Offset + 4, 4)));
            Assert.Equal(1001u, BinaryPrimitives.ReadUInt32BigEndian(tcp4SynAck.AsSpan(tcp4SynAckInfo.L4Offset + 8, 4)));
            await backend.TunDevice.WritePacketAsync(BuildTcp(leaseV4, peerV4, 40010, 9000, 1001, 5001, 0x10, [], ipv6: false));
            byte[]? tcp4Ack = await ReadMatchingAsync(wan, p => Matches(p, false, 6, wanV4, peerV4, sourcePort: tcp4ExternalPort, destinationPort: 9000), TimeSpan.FromSeconds(10));
            if (tcp4Ack is null) throw new XunitException("TCPv4 ACK was not translated.");
            L3WinDivertPacketInfo tcp4AckInfo = Parse(tcp4Ack);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp4Ack, tcp4AckInfo, 16));
            AssertTcpFlags(tcp4Ack, tcp4AckInfo, 0x10);
            byte[] tcp4Request = Encoding.ASCII.GetBytes("tcp4-request");
            await backend.TunDevice.WritePacketAsync(BuildTcp(leaseV4, peerV4, 40010, 9000, 1001, 5001, 0x18, tcp4Request, ipv6: false));
            byte[]? tcp4Data = await ReadMatchingAsync(wan, p => Matches(p, false, 6, wanV4, peerV4, sourcePort: tcp4ExternalPort, destinationPort: 9000), TimeSpan.FromSeconds(10));
            if (tcp4Data is null) throw new XunitException("TCPv4 data segment was not translated.");
            L3WinDivertPacketInfo tcp4DataInfo = Parse(tcp4Data);
            Assert.Equal(tcp4Request, tcp4Data.AsSpan(tcp4DataInfo.L4Offset + 20).ToArray());
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp4Data, tcp4DataInfo, 16));
            byte[] tcp4Reply = Encoding.ASCII.GetBytes("tcp4-reply");
            await wan.WritePacketAsync(BuildTcp(peerV4, wanV4, 9000, tcp4ExternalPort, 5001, 1001 + (uint)tcp4Request.Length, 0x18, tcp4Reply, ipv6: false));
            byte[]? tcp4Return = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, false, 6, peerV4, leaseV4, sourcePort: 9000, destinationPort: 40010), TimeSpan.FromSeconds(10));
            if (tcp4Return is null) throw new XunitException("TCPv4 reply data was not de-NATed.");
            L3WinDivertPacketInfo tcp4ReturnInfo = Parse(tcp4Return);
            Assert.Equal(tcp4Reply, tcp4Return.AsSpan(tcp4ReturnInfo.L4Offset + 20).ToArray());
            Assert.Equal(1001u + (uint)tcp4Request.Length, BinaryPrimitives.ReadUInt32BigEndian(tcp4Return.AsSpan(tcp4ReturnInfo.L4Offset + 8, 4)));
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp4Return, tcp4ReturnInfo, 16));
            uint tcp4ClientSeq = 1001u + (uint)tcp4Request.Length;
            uint tcp4PeerSeq = 5001u + (uint)tcp4Reply.Length;
            await backend.TunDevice.WritePacketAsync(BuildTcp(leaseV4, peerV4, 40010, 9000, tcp4ClientSeq, tcp4PeerSeq, 0x11, [], ipv6: false));
            byte[]? tcp4Fin = await ReadMatchingAsync(wan, p => Matches(p, false, 6, wanV4, peerV4, sourcePort: tcp4ExternalPort, destinationPort: 9000), TimeSpan.FromSeconds(10));
            if (tcp4Fin is null) throw new XunitException("TCPv4 FIN was not translated.");
            L3WinDivertPacketInfo tcp4FinInfo = Parse(tcp4Fin);
            AssertTcpFlags(tcp4Fin, tcp4FinInfo, 0x11);
            await wan.WritePacketAsync(BuildTcp(peerV4, wanV4, 9000, tcp4ExternalPort, tcp4PeerSeq, tcp4ClientSeq + 1, 0x11, [], ipv6: false));
            byte[]? tcp4FinAck = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, false, 6, peerV4, leaseV4, sourcePort: 9000, destinationPort: 40010), TimeSpan.FromSeconds(10));
            if (tcp4FinAck is null) throw new XunitException("TCPv4 FIN-ACK was not de-NATed.");
            L3WinDivertPacketInfo tcp4FinAckInfo = Parse(tcp4FinAck);
            AssertTcpFlags(tcp4FinAck, tcp4FinAckInfo, 0x11);
            await backend.TunDevice.WritePacketAsync(BuildTcp(leaseV4, peerV4, 40010, 9000, tcp4ClientSeq + 1, tcp4PeerSeq + 1, 0x10, [], ipv6: false));
            byte[]? tcp4LastAck = await ReadMatchingAsync(wan, p => Matches(p, false, 6, wanV4, peerV4, sourcePort: tcp4ExternalPort, destinationPort: 9000), TimeSpan.FromSeconds(10));
            if (tcp4LastAck is null) throw new XunitException("TCPv4 final ACK was not translated through the same tuple.");
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp4LastAck, Parse(tcp4LastAck), 16));
            Emit($"STAGEB_NAT44_TCP_HANDSHAKE_VERIFIED external_port={tcp4ExternalPort} segments=7 seq_ack_preserved=True tuple_stable=True checksum=valid");

            // ================= G5 TCP NAT66: handshake, data both ways, FIN, stable tuple =================
            await backend.TunDevice.WritePacketAsync(BuildTcp(leaseV6, peerV6, 40010, 9000, 2000, 0, 0x02, [], ipv6: true));
            byte[]? tcp6Syn = await ReadMatchingAsync(wan, p => Matches(p, true, 6, wanV6, peerV6, destinationPort: 9000), TimeSpan.FromSeconds(10));
            if (tcp6Syn is null) throw new XunitException("TCPv6 SYN was not translated; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo tcp6SynInfo = Parse(tcp6Syn);
            ushort tcp6ExternalPort = BinaryPrimitives.ReadUInt16BigEndian(tcp6Syn.AsSpan(tcp6SynInfo.L4Offset, 2));
            Assert.InRange(tcp6ExternalPort, (ushort)49152, (ushort)49155);
            Assert.NotEqual(tcp4ExternalPort, tcp6ExternalPort);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp6Syn, tcp6SynInfo, 16));
            AssertTcpFlags(tcp6Syn, tcp6SynInfo, 0x02);
            await wan.WritePacketAsync(BuildTcp(peerV6, wanV6, 9000, tcp6ExternalPort, 6000, 2001, 0x12, [], ipv6: true));
            byte[]? tcp6SynAck = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, true, 6, peerV6, leaseV6, sourcePort: 9000, destinationPort: 40010), TimeSpan.FromSeconds(10));
            if (tcp6SynAck is null) throw new XunitException("TCPv6 SYN-ACK was not de-NATed; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo tcp6SynAckInfo = Parse(tcp6SynAck);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp6SynAck, tcp6SynAckInfo, 16));
            AssertTcpFlags(tcp6SynAck, tcp6SynAckInfo, 0x12);
            Assert.Equal(6000u, BinaryPrimitives.ReadUInt32BigEndian(tcp6SynAck.AsSpan(tcp6SynAckInfo.L4Offset + 4, 4)));
            Assert.Equal(2001u, BinaryPrimitives.ReadUInt32BigEndian(tcp6SynAck.AsSpan(tcp6SynAckInfo.L4Offset + 8, 4)));
            byte[] tcp6Request = Encoding.ASCII.GetBytes("tcp6-request");
            await backend.TunDevice.WritePacketAsync(BuildTcp(leaseV6, peerV6, 40010, 9000, 2001, 6001, 0x18, tcp6Request, ipv6: true));
            byte[]? tcp6Data = await ReadMatchingAsync(wan, p => Matches(p, true, 6, wanV6, peerV6, sourcePort: tcp6ExternalPort, destinationPort: 9000), TimeSpan.FromSeconds(10));
            if (tcp6Data is null) throw new XunitException("TCPv6 data segment was not translated.");
            L3WinDivertPacketInfo tcp6DataInfo = Parse(tcp6Data);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp6Data, tcp6DataInfo, 16));
            Assert.Equal(tcp6Request, tcp6Data.AsSpan(tcp6DataInfo.L4Offset + 20).ToArray());
            byte[] tcp6Reply = Encoding.ASCII.GetBytes("tcp6-reply");
            await wan.WritePacketAsync(BuildTcp(peerV6, wanV6, 9000, tcp6ExternalPort, 6001, 2001 + (uint)tcp6Request.Length, 0x18, tcp6Reply, ipv6: true));
            byte[]? tcp6Return = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, true, 6, peerV6, leaseV6, sourcePort: 9000, destinationPort: 40010), TimeSpan.FromSeconds(10));
            if (tcp6Return is null) throw new XunitException("TCPv6 reply data was not de-NATed.");
            L3WinDivertPacketInfo tcp6ReturnInfo = Parse(tcp6Return);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp6Return, tcp6ReturnInfo, 16));
            Assert.Equal(tcp6Reply, tcp6Return.AsSpan(tcp6ReturnInfo.L4Offset + 20).ToArray());
            uint tcp6ClientSeq = 2001u + (uint)tcp6Request.Length;
            uint tcp6PeerSeq = 6001u + (uint)tcp6Reply.Length;
            await backend.TunDevice.WritePacketAsync(BuildTcp(leaseV6, peerV6, 40010, 9000, tcp6ClientSeq, tcp6PeerSeq, 0x11, [], ipv6: true));
            byte[]? tcp6Fin = await ReadMatchingAsync(wan, p => Matches(p, true, 6, wanV6, peerV6, sourcePort: tcp6ExternalPort, destinationPort: 9000), TimeSpan.FromSeconds(10));
            if (tcp6Fin is null) throw new XunitException("TCPv6 FIN was not translated.");
            AssertTcpFlags(tcp6Fin, Parse(tcp6Fin), 0x11);
            await wan.WritePacketAsync(BuildTcp(peerV6, wanV6, 9000, tcp6ExternalPort, tcp6PeerSeq, tcp6ClientSeq + 1, 0x11, [], ipv6: true));
            byte[]? tcp6FinAck = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, true, 6, peerV6, leaseV6, sourcePort: 9000, destinationPort: 40010), TimeSpan.FromSeconds(10));
            if (tcp6FinAck is null) throw new XunitException("TCPv6 FIN-ACK was not de-NATed.");
            AssertTcpFlags(tcp6FinAck, Parse(tcp6FinAck), 0x11);
            await backend.TunDevice.WritePacketAsync(BuildTcp(leaseV6, peerV6, 40010, 9000, tcp6ClientSeq + 1, tcp6PeerSeq + 1, 0x10, [], ipv6: true));
            byte[]? tcp6LastAck = await ReadMatchingAsync(wan, p => Matches(p, true, 6, wanV6, peerV6, sourcePort: tcp6ExternalPort, destinationPort: 9000), TimeSpan.FromSeconds(10));
            if (tcp6LastAck is null) throw new XunitException("TCPv6 final ACK was not translated through the same tuple.");
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp6LastAck, Parse(tcp6LastAck), 16));
            Emit($"STAGEB_NAT66_TCP_HANDSHAKE_VERIFIED external_port={tcp6ExternalPort} segments=6 seq_ack_preserved=True tuple_stable=True checksum=valid");

            // G5 port exhaustion is proven in RealGateway_StageB_UdpAndTcpIdleExpiry_PortExhaustion_Reuse_And_Rollback with
            // a two-port range; external ports are namespaced by (family, protocol) as in any NAT, so the four flows above
            // hold four distinct external ports and stay stateful until cleanup.
            Assert.Equal(4, engine.ActiveFlows);
            Assert.Equal(4, new[] { udp4ExternalPort, udp6ExternalPort, tcp4ExternalPort, tcp6ExternalPort }.Distinct().Count());

            // ================= G7 outbound ICMPv4 error from client: embedded reply header is translated =================
            byte[] outboundError = BuildIcmpv4Error(leaseV4, peerV4, 3, 3, 0, udp4Return);
            await backend.TunDevice.WritePacketAsync(outboundError);
            byte[]? outboundErrorForward = await ReadMatchingAsync(wan, p => Matches(p, false, 1, wanV4, peerV4), TimeSpan.FromSeconds(10));
            if (outboundErrorForward is null) throw new XunitException("Outbound ICMPv4 error was not translated to WAN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo outboundErrorInfo = Parse(outboundErrorForward);
            Assert.Equal((byte)3, outboundErrorForward[outboundErrorInfo.L4Offset]);
            Assert.Equal((byte)3, outboundErrorForward[outboundErrorInfo.L4Offset + 1]);
            Assert.True(L3WinDivertPackets.VerifyIcmpv4Checksums(outboundErrorForward, outboundErrorInfo.L4Offset), "translated outbound ICMPv4 error checksum invalid");
            byte[] outboundEmbedded = outboundErrorForward.AsSpan(outboundErrorInfo.L4Offset + 8).ToArray();
            L3WinDivertPacketInfo outboundEmbeddedInfo = Parse(outboundEmbedded);
            // The embedded packet was received by the client from the peer: its source stays the peer, its destination
            // (the lease address) must be rewritten to the external address and its destination port remapped.
            Assert.Equal(peerV4, outboundEmbeddedInfo.Source);
            Assert.Equal(wanV4, outboundEmbeddedInfo.Destination);
            Assert.Equal(udp4ExternalPort, BinaryPrimitives.ReadUInt16BigEndian(outboundEmbedded.AsSpan(outboundEmbeddedInfo.L4Offset + 2, 2)));
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(outboundEmbedded, outboundEmbeddedInfo, 6), "translated embedded UDP header checksum invalid");
            Emit($"STAGEB_OUTBOUND_ICMPV4_ERROR_TRANSLATED type=3 code=3 embedded_dst={wanV4}:{udp4ExternalPort} embedded_checksum=valid");

            // ================= G7 inbound ICMPv4 Fragmentation Needed (PTB) with embedded packet =================
            long returnedIcmpErrorsBefore = engine.ReturnedIcmpErrors;
            byte[] fragNeeded = BuildIcmpv4Error(peerV4, wanV4, 3, 4, 1280, udp4Forward);
            await wan.WritePacketAsync(fragNeeded);
            byte[]? fragNeededReturn = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, false, 1, peerV4, leaseV4) && p.Length > 20 && p[20] == 3 && p[21] == 4, TimeSpan.FromSeconds(10));
            if (fragNeededReturn is null) throw new XunitException("ICMPv4 Fragmentation Needed was not translated to the client TUN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo fragNeededInfo = Parse(fragNeededReturn);
            Assert.True(L3WinDivertPackets.VerifyIcmpv4Checksums(fragNeededReturn, fragNeededInfo.L4Offset), "translated ICMPv4 Frag Needed checksum invalid");
            Assert.Equal((ushort)1280, BinaryPrimitives.ReadUInt16BigEndian(fragNeededReturn.AsSpan(fragNeededInfo.L4Offset + 6, 2)));
            byte[] fragNeededEmbedded = fragNeededReturn.AsSpan(fragNeededInfo.L4Offset + 8).ToArray();
            L3WinDivertPacketInfo fragNeededEmbeddedInfo = Parse(fragNeededEmbedded);
            Assert.Equal(leaseV4, fragNeededEmbeddedInfo.Source);
            Assert.Equal(peerV4, fragNeededEmbeddedInfo.Destination);
            Assert.Equal((ushort)40001, BinaryPrimitives.ReadUInt16BigEndian(fragNeededEmbedded.AsSpan(fragNeededEmbeddedInfo.L4Offset, 2)));
            Assert.Equal((ushort)9001, BinaryPrimitives.ReadUInt16BigEndian(fragNeededEmbedded.AsSpan(fragNeededEmbeddedInfo.L4Offset + 2, 2)));
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(fragNeededEmbedded, fragNeededEmbeddedInfo, 6), "translated embedded ICMPv4 error UDP checksum invalid");
            Assert.True(engine.ReturnedIcmpErrors >= returnedIcmpErrorsBefore + 1, "ReturnedIcmpErrors counter did not increment.");
            Emit($"STAGEB_INBOUND_ICMPV4_FRAG_NEEDED_TRANSLATED type=3 code=4 mtu=1280 embedded_src={leaseV4}:40001 embedded_dst={peerV4}:9001 embedded_checksum=valid returned_icmp_errors={engine.ReturnedIcmpErrors}");

            // ================= G8 inbound ICMPv6 Packet Too Big with embedded packet carrying Destination Options =================
            returnedIcmpErrorsBefore = engine.ReturnedIcmpErrors;
            byte[] packetTooBig = BuildIcmpv6Error(peerV6, wanV6, 2, 0, 1280, udp6Forward);
            await wan.WritePacketAsync(packetTooBig);
            byte[]? packetTooBigReturn = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, true, 58, peerV6, leaseV6) && p.Length > 40 && p[40] == 2 && p[41] == 0, TimeSpan.FromSeconds(10));
            if (packetTooBigReturn is null) throw new XunitException("ICMPv6 Packet Too Big was not translated to the client TUN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo packetTooBigInfo = Parse(packetTooBigReturn);
            Assert.True(L3WinDivertPackets.VerifyIcmpv6Checksum(packetTooBigReturn, 40), "translated ICMPv6 PTB checksum invalid");
            Assert.Equal((uint)1280, BinaryPrimitives.ReadUInt32BigEndian(packetTooBigReturn.AsSpan(44, 4)));
            byte[] ptbEmbedded = packetTooBigReturn.AsSpan(48).ToArray();
            L3WinDivertPacketInfo ptbEmbeddedInfo = Parse(ptbEmbedded);
            Assert.Equal(leaseV6, ptbEmbeddedInfo.Source);
            Assert.Equal(peerV6, ptbEmbeddedInfo.Destination);
            Assert.Equal(1, ptbEmbeddedInfo.ExtensionHeaderCount);
            Assert.Equal((ushort)40001, BinaryPrimitives.ReadUInt16BigEndian(ptbEmbedded.AsSpan(ptbEmbeddedInfo.L4Offset, 2)));
            Assert.Equal((ushort)9001, BinaryPrimitives.ReadUInt16BigEndian(ptbEmbedded.AsSpan(ptbEmbeddedInfo.L4Offset + 2, 2)));
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(ptbEmbedded, ptbEmbeddedInfo, 6), "translated embedded ICMPv6 PTB UDP checksum invalid");
            Assert.True(engine.ReturnedIcmpErrors >= returnedIcmpErrorsBefore + 1, "ReturnedIcmpErrors counter did not increment for PTB.");
            Emit($"STAGEB_INBOUND_ICMPV6_PTB_TRANSLATED type=2 code=0 mtu=1280 embedded_src={leaseV6}:40001 embedded_dst={peerV6}:9001 embedded_ext_headers=1 embedded_checksum=valid returned_icmp_errors={engine.ReturnedIcmpErrors}");

            // ================= G10 IPv4 options positive: same flow tuple keeps the external port =================
            byte[] udp4OptionsPayload = Encoding.ASCII.GetBytes("stageb-udp4-options");
            await backend.TunDevice.WritePacketAsync(BuildUdpV4(leaseV4, peerV4, 40001, 9001, udp4OptionsPayload, withOptions: true));
            byte[]? udp4OptionsForward = await ReadMatchingAsync(wan, p => Matches(p, false, 17, wanV4, peerV4, destinationPort: 9001) && (p[0] & 0x0f) == 6, TimeSpan.FromSeconds(10));
            if (udp4OptionsForward is null) throw new XunitException("UDPv4 packet with IPv4 options was not translated; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo udp4OptionsInfo = Parse(udp4OptionsForward);
            Assert.Equal(24, udp4OptionsInfo.IpHeaderLength);
            Assert.Equal(24, udp4OptionsInfo.L4Offset);
            Assert.Equal(udp4ExternalPort, BinaryPrimitives.ReadUInt16BigEndian(udp4OptionsForward.AsSpan(24, 2)));
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udp4OptionsForward, udp4OptionsInfo, 6));
            Assert.Equal(udp4OptionsPayload, udp4OptionsForward.AsSpan(32).ToArray());
            Emit("STAGEB_IPV4_OPTIONS_TRANSLATED ihl=6 l4Offset=24 checksum=valid mapped_port_reused=True");

            // ================= G10 fragments and unsupported IPv6 extension headers fail closed (no WAN leak) =================
            long droppedFragmentsBefore = engine.DroppedFragments;
            long droppedUnsupportedBefore = engine.DroppedUnsupportedExtensions;
            byte[] fragmentPayload = Encoding.ASCII.GetBytes("fragment4");
            await backend.TunDevice.WritePacketAsync(BuildUdpV4(leaseV4, peerV4, 40060, 9001, fragmentPayload, fragments: 0x2000, identification: 0x5555));
            byte[]? fragmentLeak = await ReadMatchingAsync(wan, p => p.Length >= 20 && (p[0] >> 4) == 4 && BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(4, 2)) == 0x5555, TimeSpan.FromMilliseconds(1200));
            AssertNoWanLeak(fragmentLeak, "IPv4 fragment");
            byte[] extPayload = Encoding.ASCII.GetBytes("extension6");
            await backend.TunDevice.WritePacketAsync(BuildUdpV6WithExtensionHeader(leaseV6, peerV6, 40061, 9001, extPayload, 43));
            byte[]? routingLeak = await ReadMatchingAsync(wan, p => Matches(p, true, 17, wanV6, peerV6, destinationPort: 9001), TimeSpan.FromMilliseconds(1200));
            AssertNoWanLeak(routingLeak, "IPv6 Routing-header packet");
            await backend.TunDevice.WritePacketAsync(BuildUdpV6WithExtensionHeader(leaseV6, peerV6, 40062, 9002, extPayload, 44));
            byte[]? fragment6Leak = await ReadMatchingAsync(wan, p => Matches(p, true, 17, wanV6, peerV6, destinationPort: 9002), TimeSpan.FromMilliseconds(1200));
            AssertNoWanLeak(fragment6Leak, "IPv6 Fragment-header packet");
            await Task.Delay(250);
            long droppedFragmentsDelta = engine.DroppedFragments - droppedFragmentsBefore;
            long droppedUnsupportedDelta = engine.DroppedUnsupportedExtensions - droppedUnsupportedBefore;
            Assert.True(engine.Healthy, "engine fault during fragment/extension-header tests: " + engine.LastFault);
            Emit($"STAGEB_FRAGMENT_AND_EXT_FAILCLOSED_VERIFIED v4_fragment_no_leak=True v6_fragment_no_leak=True v6_routing_header_no_leak=True droppedFragmentsDelta={droppedFragmentsDelta} droppedUnsupportedExtensionsDelta={droppedUnsupportedDelta}");

            // ================= G8 kernel PMTU: Windows generates authentic PTB / Fragmentation Needed =================
            // Oversized IPv6 and IPv4-DF packets are re-injected unchanged at the forwarding layer so the Windows IP stack,
            // not user-mode code, performs MTU handling: it emits the authentic ICMPv6 PTB / ICMPv4 Fragmentation Needed
            // to the client lease and drops the oversized packet. The engine captures that kernel error statefully (pending
            // key from the re-injected original), delivers it to the TUN, and rejects any unsolicited error.
            long pmtuRequestedBefore = engine.KernelPmtuRequested;
            long pmtuDeliveredBefore = engine.KernelPmtuDelivered;
            long pmtuRejectedBefore = engine.KernelPmtuRejected;
            long droppedMtuBefore6 = engine.DroppedMtu;
            byte[] oversize6 = BuildUdpV6(leaseV6, peerV6, 40050, 9001, new byte[1400]);
            await backend.TunDevice.WritePacketAsync(oversize6);
            byte[]? kernelPtb = await ReadMatchingAsync(backend.TunDevice, p => p.Length >= 48 && (p[0] >> 4) == 6 && p[6] == 58 && p[40] == 2 && p[41] == 0, TimeSpan.FromMilliseconds(3500));
            Assert.True(kernelPtb is not null, "Windows kernel did not deliver ICMPv6 PTB to the TUN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            Assert.True(L3WinDivertPackets.VerifyIcmpv6Checksum(kernelPtb!, 40), "kernel IPv6 PTB checksum invalid");
            Assert.Equal((uint)1280, BinaryPrimitives.ReadUInt32BigEndian(kernelPtb.AsSpan(44, 4)));
            L3WinDivertPacketInfo ptbOuter = Parse(kernelPtb!);
            Assert.Equal(wanV6, ptbOuter.Source);
            Assert.Equal(leaseV6, ptbOuter.Destination);
            Assert.True(L3WinDivertPackets.TryParse(kernelPtb.AsSpan(ptbOuter.L4Offset + 8), out L3WinDivertPacketInfo? kernelPtbInner, out _, out _, allowTruncated: true) && kernelPtbInner is not null, "PTB embedded packet did not parse");
            Assert.Equal(leaseV6, kernelPtbInner!.Source);
            Assert.Equal(peerV6, kernelPtbInner!.Destination);
            Assert.Equal((byte)17, kernelPtbInner!.Protocol);
            Assert.Equal(1448, kernelPtbInner!.DeclaredLength);
            Assert.Equal((ushort)40050, BinaryPrimitives.ReadUInt16BigEndian(kernelPtb.AsSpan(ptbOuter.L4Offset + 8 + kernelPtbInner!.L4Offset, 2)));
            Assert.Equal((ushort)9001, BinaryPrimitives.ReadUInt16BigEndian(kernelPtb.AsSpan(ptbOuter.L4Offset + 8 + kernelPtbInner!.L4Offset + 2, 2)));
            byte[]? oversize6Leak = await ReadMatchingAsync(wan, p => Matches(p, true, 17, wanV6, peerV6, destinationPort: 9001) && p.Length > 1280, TimeSpan.FromMilliseconds(800));
            AssertNoWanLeak(oversize6Leak, "IPv6 oversized packet");
            long mtuDropped6 = engine.DroppedMtu - droppedMtuBefore6;
            Assert.Equal(0, mtuDropped6);
            Assert.Equal(1, engine.KernelPmtuRequested - pmtuRequestedBefore);
            Assert.Equal(1, engine.KernelPmtuDelivered - pmtuDeliveredBefore);
            Emit($"STAGEB_KERNEL_PMTU_IPV6_VERIFIED kernel_ptb_emitted=True mtu=1280 src={ptbOuter.Source} lease={ptbOuter.Destination} embedded_sport=40050 embedded_len=1448 engine_mtu_dropped_delta={mtuDropped6} kernel_pmtu_requested=1 kernel_pmtu_delivered=1 wan_mtu=1280 no_oversize_forwarded=True");

            long droppedMtuBefore4 = engine.DroppedMtu;
            byte[] oversize4 = BuildUdpV4(leaseV4, peerV4, 40050, 9002, new byte[1400], df: true);
            await backend.TunDevice.WritePacketAsync(oversize4);
            byte[]? kernelFragNeeded = await ReadMatchingAsync(backend.TunDevice, p => p.Length >= 28 && (p[0] >> 4) == 4 && p[9] == 1 && p[(p[0] & 0x0f) * 4] == 3 && p[(p[0] & 0x0f) * 4 + 1] == 4, TimeSpan.FromMilliseconds(3500));
            Assert.True(kernelFragNeeded is not null, "Windows kernel did not deliver ICMPv4 Fragmentation Needed to the TUN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo fragOuter = Parse(kernelFragNeeded!);
            Assert.True(L3WinDivertPackets.VerifyIcmpv4Checksums(kernelFragNeeded!, fragOuter.L4Offset), "kernel IPv4 Frag Needed checksum invalid");
            ushort kernelFragMtu = BinaryPrimitives.ReadUInt16BigEndian(kernelFragNeeded.AsSpan(fragOuter.L4Offset + 6, 2));
            Assert.Equal((ushort)1280, kernelFragMtu);
            Assert.Equal(wanV4, fragOuter.Source);
            Assert.Equal(leaseV4, fragOuter.Destination);
            Assert.True(L3WinDivertPackets.TryParse(kernelFragNeeded.AsSpan(fragOuter.L4Offset + 8), out L3WinDivertPacketInfo? kernelFragInner, out _, out _, allowTruncated: true) && kernelFragInner is not null, "Frag Needed embedded packet did not parse");
            Assert.Equal(leaseV4, kernelFragInner!.Source);
            Assert.Equal(peerV4, kernelFragInner!.Destination);
            Assert.Equal((byte)17, kernelFragInner!.Protocol);
            Assert.Equal(1428, kernelFragInner!.DeclaredLength);
            Assert.Equal((ushort)40050, BinaryPrimitives.ReadUInt16BigEndian(kernelFragNeeded.AsSpan(fragOuter.L4Offset + 8 + kernelFragInner!.L4Offset, 2)));
            Assert.Equal((ushort)9002, BinaryPrimitives.ReadUInt16BigEndian(kernelFragNeeded.AsSpan(fragOuter.L4Offset + 8 + kernelFragInner!.L4Offset + 2, 2)));
            byte[]? oversize4Leak = await ReadMatchingAsync(wan, p => Matches(p, false, 17, wanV4, peerV4, destinationPort: 9002) && p.Length > 1280, TimeSpan.FromMilliseconds(800));
            AssertNoWanLeak(oversize4Leak, "IPv4 DF oversized packet");
            long mtuDropped4 = engine.DroppedMtu - droppedMtuBefore4;
            Assert.Equal(0, mtuDropped4);
            Assert.Equal(2, engine.KernelPmtuRequested - pmtuRequestedBefore);
            Assert.Equal(2, engine.KernelPmtuDelivered - pmtuDeliveredBefore);
            Emit($"STAGEB_KERNEL_PMTU_IPV4_VERIFIED kernel_frag_needed_emitted=True mtu={kernelFragMtu} src={fragOuter.Source} lease={fragOuter.Destination} embedded_sport=40050 embedded_len=1428 engine_mtu_dropped_delta={mtuDropped4} wan_mtu=1280 no_oversize_forwarded=True");
            Emit($"STAGEB_KERNEL_PMTU_VERIFIED ipv6_kernel_ptb=True ipv4_kernel_frag_needed=True ipv6_mtu=1280 ipv4_mtu={kernelFragMtu} engine_mtu_dropped_delta=0 kernel_pmtu_requested=2 kernel_pmtu_delivered=2 wan_mtu=1280 no_oversize_forwarded=True g8_kernel_pmtu_proven=True");
            // Non-DF oversized IPv4: NAT first (reusing the existing UDPv4 flow), then Windows fragments the translated packet.
            byte[] nonDfOversize = BuildUdpV4(leaseV4, peerV4, 40001, 9001, new byte[1400], df: false);
            Task<List<byte[]>> nonDfFragsTask = CollectMatchingAsync(wan, p => p.Length >= 20 && (p[0] >> 4) == 4 && p[9] == 17 && new IPAddress(p.AsSpan(12, 4)).Equals(wanV4) && new IPAddress(p.AsSpan(16, 4)).Equals(peerV4), 2, TimeSpan.FromSeconds(2.5));
            await backend.TunDevice.WritePacketAsync(nonDfOversize);
            List<byte[]> nonDfFrags = await nonDfFragsTask;
            Assert.True(nonDfFrags.Count == 2, $"Expected 2 kernel fragments for oversized IPv4 non-DF UDP, got {nonDfFrags.Count}; events: " + string.Join(" || ", engine.EventsSnapshot()));
            int nonDfIhl0 = (nonDfFrags[0][0] & 0x0f) * 4, nonDfIhl1 = (nonDfFrags[1][0] & 0x0f) * 4;
            ushort nonDfFlags0 = BinaryPrimitives.ReadUInt16BigEndian(nonDfFrags[0].AsSpan(6, 2));
            ushort nonDfFlags1 = BinaryPrimitives.ReadUInt16BigEndian(nonDfFrags[1].AsSpan(6, 2));
            Assert.Equal(0x2000, nonDfFlags0 & 0x2000);
            Assert.Equal(0, nonDfFlags0 & 0x1fff);
            Assert.Equal(0, nonDfFlags1 & 0x2000);
            int nonDfOffset = (nonDfFlags1 & 0x1fff) * 8;
            Assert.True(nonDfOffset > 0 && nonDfOffset % 8 == 0);
            Assert.Equal(1428, nonDfIhl0 + nonDfOffset + (nonDfFrags[1].Length - nonDfIhl1));
            byte[] reassembledNonDf = new byte[1428];
            nonDfFrags[0].AsSpan(0, nonDfFrags[0].Length).CopyTo(reassembledNonDf.AsSpan(0));
            nonDfFrags[1].AsSpan(nonDfIhl1).CopyTo(reassembledNonDf.AsSpan(nonDfIhl0 + nonDfOffset));
            BinaryPrimitives.WriteUInt16BigEndian(reassembledNonDf.AsSpan(2, 2), (ushort)reassembledNonDf.Length);
            BinaryPrimitives.WriteUInt16BigEndian(reassembledNonDf.AsSpan(6, 2), 0);
            L3WinDivertPackets.WriteIpv4HeaderChecksum(reassembledNonDf, 0);
            L3WinDivertPacketInfo nonDfInfo = Parse(reassembledNonDf);
            Assert.Equal(1428, nonDfInfo.TotalLength);
            Assert.Equal(wanV4, nonDfInfo.Source);
            Assert.Equal(peerV4, nonDfInfo.Destination);
            Assert.Equal((byte)17, nonDfInfo.Protocol);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(reassembledNonDf, nonDfInfo, 6), "reassembled translated UDP checksum invalid");
            Assert.Equal((ushort)9001, BinaryPrimitives.ReadUInt16BigEndian(reassembledNonDf.AsSpan(nonDfInfo.L4Offset + 2, 2)));
            ushort nonDfExternalSport = BinaryPrimitives.ReadUInt16BigEndian(reassembledNonDf.AsSpan(nonDfInfo.L4Offset, 2));
            Assert.InRange(nonDfExternalSport, (ushort)49152, (ushort)49155);
            Emit($"STAGEB_NONDF_OVERSIZE_FRAGMENTED_VERIFIED fragments=2 lengths={nonDfFrags[0].Length}+{nonDfFrags[1].Length} offset={nonDfOffset} src={nonDfInfo.Source}:{nonDfExternalSport} dst={nonDfInfo.Destination}:9001 reassembled={reassembledNonDf.Length} checksum=valid mtu=1280");

            // Unsolicited/forged ICMPv6 PTB sent by a WAN peer directly to a lease: captured by the PMTU filter but rejected
            // because the source is not a local host address and no pending kernel-PMTU request exists; never reaches the TUN.
            long pmtuRejectedBeforeForge = engine.KernelPmtuRejected;
            byte[] forgedPtb = BuildIcmpv6Error(peerV6, leaseV6, 2, 0, 1280, BuildUdpV6(leaseV6, peerV6, 40053, 9001, new byte[8]));
            await wan.WritePacketAsync(forgedPtb);
            byte[]? forgedDelivered = await ReadMatchingAsync(backend.TunDevice, p => p.Length >= 48 && (p[0] >> 4) == 6 && p[6] == 58 && p[40] == 2, TimeSpan.FromMilliseconds(800));
            AssertNoWanLeak(forgedDelivered, "Unsolicited ICMPv6 PTB addressed directly to a lease");
            await WaitUntilAsync(() => engine.KernelPmtuRejected >= pmtuRejectedBeforeForge + 1, TimeSpan.FromSeconds(2), "Unsolicited PMTU error was not counted as rejected; events: " + string.Join(" || ", engine.EventsSnapshot()));
            Assert.True(engine.Healthy, "engine fault after unsolicited PMTU error: " + engine.LastFault);
            Emit($"STAGEB_UNSOLICITED_PMTU_REJECTED delivered=False rejected_delta={engine.KernelPmtuRejected - pmtuRejectedBeforeForge} healthy=True");
            _ = pmtuRejectedBefore;

            // ================= G9 mandatory deny beats matching allowlist rules on both families (special destinations) =================
            IPAddress specialV4 = IPAddress.Parse("198.18.0.5");
            IPAddress specialV6 = IPAddress.Parse("fd00:abcd::5");
            long droppedForwardBefore = engine.DroppedForward;
            await backend.TunDevice.WritePacketAsync(BuildIcmpv4Echo(leaseV4, specialV4, 8, 0x1111, 1, Encoding.ASCII.GetBytes("must-deny")));
            await backend.TunDevice.WritePacketAsync(BuildTcp(leaseV4, specialV4, 40070, 80, 1, 0, 0x02, [], ipv6: false));
            await backend.TunDevice.WritePacketAsync(BuildIcmpv6Echo(leaseV6, specialV6, 128, 0x2222, 1, Encoding.ASCII.GetBytes("must-deny")));
            byte[]? mandatoryLeak = await ReadMatchingAsync(wan, p =>
            {
                if (!L3WinDivertPackets.TryParse(p, out L3WinDivertPacketInfo? info, out _, out _) || info is null) return false;
                return info.Destination.Equals(specialV4) || info.Destination.Equals(specialV6);
            }, TimeSpan.FromMilliseconds(1500));
            AssertNoWanLeak(mandatoryLeak, "Special-purpose destination despite matching broad allowlist rule");
            await WaitUntilAsync(() => engine.DroppedForward >= droppedForwardBefore + 3, TimeSpan.FromSeconds(5), "Mandatory-deny probes were not all counted as dropped; events: " + string.Join(" || ", engine.EventsSnapshot()));
            Assert.Equal(4, engine.ActiveFlows);
            Assert.Contains(engine.EventsSnapshot(), e => e.Contains("DENY_MANDATORY", StringComparison.Ordinal));
            Emit($"STAGEB_MANDATORY_DENY_BEFORE_ALLOWLIST_VERIFIED v4_icmp=True v4_tcp=True v6_icmp=True dropped_forward_delta={engine.DroppedForward - droppedForwardBefore} active_flows=4 mandatory_events=True");

            // ================= G11 ClearLease removes all flow state; expired/replayed tuples are not delivered to TUN =================
            int mappingsBeforeClear = engine.ActiveMappings;
            Assert.True(mappingsBeforeClear >= 4, "Expected at least four active flow mappings, got " + mappingsBeforeClear);
            long returnedBeforeReplay = engine.ReturnedToTun;
            L3LeaseSnapshot lease = WindowsHostTestOptions.Lease(leaseV4, leaseV6, L3AddressFamilies.All);
            Assert.True(await backend.ClearLeaseAsync(lease));
            Assert.Equal(0, engine.ActiveFlows);
            Assert.Equal(0, engine.ActiveMappings);
            await wan.WritePacketAsync(BuildUdpV6(peerV6, wanV6, 9001, udp6ExternalPort, udp6ReplyPayload));
            byte[]? replayedReply = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, true, 17, peerV6, leaseV6, sourcePort: 9001, destinationPort: 40001), TimeSpan.FromMilliseconds(1200));
            AssertNoWanLeak(replayedReply, "Reply using a cleared lease flow");
            Assert.Equal(returnedBeforeReplay, engine.ReturnedToTun);
            Emit($"STAGEB_CLEAR_LEASE_FLOW_CLEANUP_VERIFIED removed={mappingsBeforeClear} remaining={engine.ActiveMappings} replayedReplyBlocked=True returned_to_tun_unchanged=True");
            byte[] afterClearPayload = Encoding.ASCII.GetBytes("after-clear-reuse");
            await backend.TunDevice.WritePacketAsync(BuildUdpV4(leaseV4, peerV4, 40001, 9001, afterClearPayload));
            byte[]? afterClearForward = await ReadMatchingAsync(wan, p => Matches(p, false, 17, wanV4, peerV4, destinationPort: 9001), TimeSpan.FromSeconds(10));
            if (afterClearForward is null) throw new XunitException("UDPv4 flow after ClearLease was not translated; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo afterClearInfo = Parse(afterClearForward);
            ushort afterClearPort = BinaryPrimitives.ReadUInt16BigEndian(afterClearForward.AsSpan(afterClearInfo.L4Offset, 2));
            Assert.InRange(afterClearPort, (ushort)49152, (ushort)49155);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(afterClearForward, afterClearInfo, 6));
            Assert.Equal(1, engine.ActiveFlows);
            Emit($"STAGEB_PORT_REUSE_AFTER_CLEAR_VERIFIED ext_port={afterClearPort} active_flows=1 checksum=valid");

            // ================= G12 rollback removes every owned object and restores egress forwarding =================
            Assert.True(await backend.RollbackAsync());
            Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
            Assert.False(File.Exists(Path.Combine(stateDir, options.JournalFileName)));
            using (L3WindowsWfpNative wfp = L3WindowsWfpNative.Open())
            {
                Assert.False(wfp.ProviderExists(options.WfpProviderKey));
                Assert.False(wfp.SublayerExists(options.WfpSublayerKey));
            }
            Assert.DoesNotContain(await host.GetAdaptersAsync(), a => string.Equals(a.Name, tunName, StringComparison.OrdinalIgnoreCase));
            IReadOnlyList<L3WindowsIpInterfaceInfo> finalRows = await host.GetIpInterfacesAsync();
            Assert.Equal(baselineV4, finalRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).ForwardingEnabled);
            Assert.Equal(baselineV6, finalRows.Single(i => i.InterfaceIndex == wanIndex && i.Ipv6).ForwardingEnabled);
            Assert.DoesNotContain(await host.GetRoutesAsync(false), r => r.DestinationPrefix == "100.64.10.0/24");
            Assert.DoesNotContain(await host.GetRoutesAsync(true), r => r.DestinationPrefix == "fd00:10::/64");
            Emit("STAGEB_ROLLBACK_VERIFIED owned_wfp_tun_routes_removed=True egress_forwarding_restored=True");
        }
        finally
        {
            if (backend is not null) { try { await backend.DisposeAsync(); } catch (Exception) { } }
            if (wan is not null) { try { await wan.DisposeAsync(); } catch (Exception) { } }
            try { Directory.Delete(stateDir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task RealGateway_StageB_UdpAndTcpIdleExpiry_PortExhaustion_Reuse_And_Rollback()
    {
        if (!GateEnabled) return;
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("TSUBASHARP_L3_WINDOWS_WINDIVERT_TEST=1 requires an elevated Administrator process.");
        string dllDirectory = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_DLL_DIR") ?? string.Empty;
        if (!File.Exists(Path.Combine(dllDirectory, "WinDivert.dll")) || !File.Exists(Path.Combine(dllDirectory, "WinDivert64.sys")))
            throw new InvalidOperationException("TSUBASHARP_L3_WINDIVERT_DLL_DIR must contain WinDivert.dll and WinDivert64.sys.");
        Emit($"STAGEB_IDLE_TEST_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess}");
        string wintunDll = ResolveWintunDll();
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string wanName = "tsl3w4w" + suffix;
        string tunName = "tsl3w4c" + suffix;
        string stateDir = Path.Combine(Path.GetTempPath(), "tsl3-win-w4-" + suffix);
        IPAddress wanV4 = IPAddress.Parse("1.0.0.1");
        IPAddress peerV4 = IPAddress.Parse("1.0.0.2");
        IPAddress leaseV4 = IPAddress.Parse("100.64.10.2");
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        ITunDevice? wan = null;
        L3WindowsWinDivertGatewayBackend? backend = null;
        uint wanIndex = 0;
        bool baselineV4 = false;
        try
        {
            wan = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = wanName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-L3-Wan-I", WintunDllPath = wintunDll });
            (wanIndex, string wanStatus) = await WaitForAdapterAsync(host, wanName);
            await host.SetMtuAsync(wanIndex, false, 1500);
            await host.DisableAutoconfigAsync(wanIndex, false);
            await host.AddAddressAsync(wanIndex, wanV4, 24);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any, 5000);
            await WaitForConnectedAsync(host, wanIndex, ipv6: false);
            IReadOnlyList<L3WindowsIpInterfaceInfo> baselineRows = await host.GetIpInterfacesAsync();
            baselineV4 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).ForwardingEnabled;
            Emit($"STAGEB_IDLE_WAN_READY adapter='{wanName}' index={wanIndex} status='{wanStatus}' v4={wanV4} baselineForwardingV4={baselineV4}");
            L3PolicyTable policy = L3PolicyTable.Create(new[]
            {
                new L3PolicyRule(new L3IpPrefix(peerV4, 32), L3TransportProtocols.Tcp | L3TransportProtocols.Udp, new L3PortRange(9000, 9002)),
                new L3PolicyRule(new L3IpPrefix(peerV4, 32), L3TransportProtocols.Icmp),
            });
            var options = new L3WindowsGatewayOptions
            {
                StateDirectory = stateDir,
                EgressInterface = wanName,
                TunName = tunName,
                WintunDllPath = wintunDll,
                LeaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.IPv4),
                Policy = policy,
                NatName = "Tsl3w-unused-idle-" + suffix,
                WfpProviderKey = Guid.NewGuid(),
                WfpSublayerKey = Guid.NewGuid(),
                WinDivertDllDirectory = dllDirectory,
                WinDivertExternalIpv4 = wanV4,
                WinDivertUdpIdleSeconds = 4,
                WinDivertTcpIdleSeconds = 1,
                WinDivertIcmpIdleSeconds = 1,
                WinDivertPortRangeStart = 49152,
                WinDivertPortRangeEnd = 49153,
            };
            backend = new L3WindowsWinDivertGatewayBackend(options);
            await backend.StartAsync();
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            L3WindowsWinDivertEngine engine = backend.EngineForTest ?? throw new XunitException("WinDivert engine was not created.");
            Assert.True(engine.Healthy, "engine fault: " + engine.LastFault);
            Emit("STAGEB_IDLE_START_OK port_range=49152-49153 udp_idle=4 tcp_idle=1 icmp_idle=1");

            // Two UDP flows fill the two-port range; a third distinct flow is denied with PORT_EXHAUSTED and no WAN leak.
            byte[] udpAPayload = Encoding.ASCII.GetBytes("idle-udp-a");
            byte[] udpBPayload = Encoding.ASCII.GetBytes("idle-udp-b");
            await backend.TunDevice.WritePacketAsync(BuildUdpV4(leaseV4, peerV4, 40001, 9001, udpAPayload));
            byte[]? udpA = await ReadMatchingAsync(wan, p => Matches(p, false, 17, wanV4, peerV4, destinationPort: 9001), TimeSpan.FromSeconds(10));
            if (udpA is null) throw new XunitException("First UDP flow was not translated; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo udpAInfo = Parse(udpA);
            ushort extA = BinaryPrimitives.ReadUInt16BigEndian(udpA.AsSpan(udpAInfo.L4Offset, 2));
            Assert.InRange(extA, (ushort)49152, (ushort)49153);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udpA, udpAInfo, 6));
            await backend.TunDevice.WritePacketAsync(BuildUdpV4(leaseV4, peerV4, 40002, 9001, udpBPayload));
            byte[]? udpB = await ReadMatchingAsync(wan, p => Matches(p, false, 17, wanV4, peerV4, destinationPort: 9001), TimeSpan.FromSeconds(10));
            if (udpB is null) throw new XunitException("Second UDP flow was not translated; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo udpBInfo = Parse(udpB);
            ushort extB = BinaryPrimitives.ReadUInt16BigEndian(udpB.AsSpan(udpBInfo.L4Offset, 2));
            Assert.InRange(extB, (ushort)49152, (ushort)49153);
            Assert.NotEqual(extA, extB);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udpB, udpBInfo, 6));
            long exhaustedBefore = engine.PortExhausted;
            await backend.TunDevice.WritePacketAsync(BuildUdpV4(leaseV4, peerV4, 40003, 9001, Encoding.ASCII.GetBytes("idle-udp-c")));
            await WaitUntilAsync(() => engine.PortExhausted >= exhaustedBefore + 1, TimeSpan.FromSeconds(5), "Third UDP flow was not counted as PORT_EXHAUSTED; events: " + string.Join(" || ", engine.EventsSnapshot()));
            byte[]? exhaustedLeak = await ReadMatchingAsync(wan, p => Matches(p, false, 17, wanV4, peerV4, destinationPort: 9001), TimeSpan.FromMilliseconds(1000));
            AssertNoWanLeak(exhaustedLeak, "Port-exhausted UDP flow");
            Assert.Equal(2, engine.ActiveFlows);
            Emit($"STAGEB_IDLE_TEST_PORT_EXHAUSTION_VERIFIED port_range=49152-49153 active_flows=2 port_exhausted={engine.PortExhausted} no_wan_leak=True");

            // UDP idle expiry removes both mappings; a reply to an expired tuple is reinjected to the host, never returned to TUN.
            // The 4-second UDP idle timer leaves deterministic headroom for the 1-second negative-WAN read above.
            long expiredBefore = engine.ExpiredMappings;
            await WaitUntilAsync(() => engine.ActiveFlows == 0 && engine.ExpiredMappings >= expiredBefore + 2, TimeSpan.FromSeconds(12), "UDP flows did not expire on the 4-second idle timer; events: " + string.Join(" || ", engine.EventsSnapshot()));
            Emit($"STAGEB_IDLE_EXPIRY_VERIFIED udp_idle_seconds=4 expired_mappings_delta={engine.ExpiredMappings - expiredBefore} active_flows=0");
            long reinjectedBefore = engine.ReinjectedHost;
            await wan.WritePacketAsync(BuildUdpV4(peerV4, wanV4, 9001, extA, Encoding.ASCII.GetBytes("expired-reply")));
            byte[]? expiredReturn = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, false, 17, peerV4, leaseV4, sourcePort: 9001), TimeSpan.FromMilliseconds(1000));
            AssertNoWanLeak(expiredReturn, "Reply to expired UDP mapping");
            await WaitUntilAsync(() => engine.ReinjectedHost >= reinjectedBefore + 1, TimeSpan.FromSeconds(3), "Reply to expired UDP mapping was not reinjected to the host.");
            Emit($"STAGEB_EXPIRED_REPLY_REINJECTED_NOT_DELIVERED_TO_TUN reinjected_delta={engine.ReinjectedHost - reinjectedBefore} delivered_to_tun=False");

            // One TCP flow on a free port expires on the 1-second TCP idle timer; its old SYN-ACK is not delivered to TUN.
            await backend.TunDevice.WritePacketAsync(BuildTcp(leaseV4, peerV4, 40010, 9000, 1000, 0, 0x02, [], ipv6: false));
            byte[]? tcpSyn = await ReadMatchingAsync(wan, p => Matches(p, false, 6, wanV4, peerV4, destinationPort: 9000), TimeSpan.FromSeconds(10));
            if (tcpSyn is null) throw new XunitException("TCP SYN for idle-expiry test was not translated; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo tcpSynInfo = Parse(tcpSyn);
            ushort tcpExtPort = BinaryPrimitives.ReadUInt16BigEndian(tcpSyn.AsSpan(tcpSynInfo.L4Offset, 2));
            Assert.InRange(tcpExtPort, (ushort)49152, (ushort)49153);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcpSyn, tcpSynInfo, 16));
            long expiredBeforeTcp = engine.ExpiredMappings;
            await WaitUntilAsync(() => engine.ActiveFlows == 0 && engine.ExpiredMappings >= expiredBeforeTcp + 1, TimeSpan.FromSeconds(6), "TCP flow did not expire on the 1-second idle timer; events: " + string.Join(" || ", engine.EventsSnapshot()));
            Emit($"STAGEB_TCP_IDLE_EXPIRY_VERIFIED tcp_idle_seconds=1 expired_mappings_delta={engine.ExpiredMappings - expiredBeforeTcp} active_flows=0");
            await wan.WritePacketAsync(BuildTcp(peerV4, wanV4, 9000, tcpExtPort, 5000, 1001, 0x12, [], ipv6: false));
            byte[]? expiredSynAck = await ReadMatchingAsync(backend.TunDevice, p => Matches(p, false, 6, peerV4, leaseV4, sourcePort: 9000), TimeSpan.FromMilliseconds(1000));
            AssertNoWanLeak(expiredSynAck, "SYN-ACK for expired TCP mapping");

            // A fresh flow after expiry reuses the port range and translates with a valid checksum, then ClearLease empties state.
            await backend.TunDevice.WritePacketAsync(BuildUdpV4(leaseV4, peerV4, 40001, 9001, Encoding.ASCII.GetBytes("after-expiry")));
            byte[]? reused = await ReadMatchingAsync(wan, p => Matches(p, false, 17, wanV4, peerV4, destinationPort: 9001), TimeSpan.FromSeconds(10));
            if (reused is null) throw new XunitException("Flow after idle expiry was not translated; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo reusedInfo = Parse(reused);
            ushort reusedPort = BinaryPrimitives.ReadUInt16BigEndian(reused.AsSpan(reusedInfo.L4Offset, 2));
            Assert.InRange(reusedPort, (ushort)49152, (ushort)49153);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(reused, reusedInfo, 6));
            Assert.Equal(1, engine.ActiveFlows);
            Emit($"STAGEB_PORT_REUSE_AFTER_EXPIRY_VERIFIED ext_port={reusedPort} active_flows=1 checksum=valid");
            Assert.True(await backend.ClearLeaseAsync(WindowsHostTestOptions.Lease(leaseV4, null, L3AddressFamilies.IPv4)));
            Assert.Equal(0, engine.ActiveFlows);
            Assert.Equal(0, engine.ActiveMappings);
            Emit("STAGEB_IDLE_TEST_CLEAR_LEASE_VERIFIED remaining=0");

            Assert.True(await backend.RollbackAsync());
            Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
            Assert.False(File.Exists(Path.Combine(stateDir, options.JournalFileName)));
            using (L3WindowsWfpNative wfp = L3WindowsWfpNative.Open())
            {
                Assert.False(wfp.ProviderExists(options.WfpProviderKey));
                Assert.False(wfp.SublayerExists(options.WfpSublayerKey));
            }
            Assert.DoesNotContain(await host.GetAdaptersAsync(), a => string.Equals(a.Name, tunName, StringComparison.OrdinalIgnoreCase));
            IReadOnlyList<L3WindowsIpInterfaceInfo> finalRows = await host.GetIpInterfacesAsync();
            Assert.Equal(baselineV4, finalRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).ForwardingEnabled);
            Assert.DoesNotContain(await host.GetRoutesAsync(false), r => r.DestinationPrefix == "100.64.10.0/24");
            Emit("STAGEB_IDLE_TEST_ROLLBACK_VERIFIED owned_objects_removed=True egress_forwarding_restored=True");
        }
        finally
        {
            if (backend is not null) { try { await backend.DisposeAsync(); } catch (Exception) { } }
            if (wan is not null) { try { await wan.DisposeAsync(); } catch (Exception) { } }
            try { Directory.Delete(stateDir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private static byte[] TruncateIpv4TcpQuote(byte[] tcpPacket)
    {
        byte[] quote = tcpPacket.AsSpan(0, 28).ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(quote.AsSpan(2, 2), 28);
        L3WinDivertPackets.WriteIpv4HeaderChecksum(quote, 0);
        return quote;
    }

    [Fact]
    public async Task RealGateway_StageB_ReviewRegressions_ShortTcpQuote_Checksum_Offload_SpecialSource_ForgedPmtu()
    {
        if (!GateEnabled) return;
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("TSUBASHARP_L3_WINDOWS_WINDIVERT_TEST=1 requires an elevated Administrator process.");
        string dllDirectory = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_DLL_DIR") ?? string.Empty;
        if (!File.Exists(Path.Combine(dllDirectory, "WinDivert.dll")) || !File.Exists(Path.Combine(dllDirectory, "WinDivert64.sys")))
            throw new InvalidOperationException("TSUBASHARP_L3_WINDIVERT_DLL_DIR must contain WinDivert.dll and WinDivert64.sys.");
        Emit($"STAGEB_REVIEW_REGRESSIONS_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess}");
        string wintunDll = ResolveWintunDll();
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string wanName = "tsl3rvw" + suffix;
        string tunName = "tsl3rvc" + suffix;
        string stateDir = Path.Combine(Path.GetTempPath(), "tsl3-win-review-" + suffix);
        IPAddress wanV4 = IPAddress.Parse("1.0.0.1");
        IPAddress peerV4 = IPAddress.Parse("1.0.0.2");
        IPAddress leaseV4 = IPAddress.Parse("100.64.10.2");
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        ITunDevice? wan = null;
        L3WindowsWinDivertGatewayBackend? backend = null;
        uint wanIndex = 0;
        bool baselineV4 = false;
        try
        {
            wan = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = wanName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-L3-Wan-Review", WintunDllPath = wintunDll });
            (wanIndex, string wanStatus) = await WaitForAdapterAsync(host, wanName);
            await host.DisableAutoconfigAsync(wanIndex, false);
            await host.AddAddressAsync(wanIndex, wanV4, 24);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any, 5000);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.Parse("198.18.0.0"), 15), IPAddress.Any, 1);
            await WaitForConnectedAsync(host, wanIndex, ipv6: false);
            await host.SetMtuAsync(wanIndex, false, 1280);
            IReadOnlyList<L3WindowsIpInterfaceInfo> baselineRows = await host.GetIpInterfacesAsync();
            baselineV4 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).ForwardingEnabled;
            Emit($"STAGEB_REVIEW_WAN_READY adapter='{wanName}' index={wanIndex} status='{wanStatus}' v4={wanV4} baselineForwardingV4={baselineV4}");

            L3PolicyTable policy = L3PolicyTable.Create(new[]
            {
                new L3PolicyRule(new L3IpPrefix(peerV4, 32), L3TransportProtocols.Tcp | L3TransportProtocols.Udp, new L3PortRange(9000, 9002)),
                new L3PolicyRule(new L3IpPrefix(peerV4, 32), L3TransportProtocols.Icmp),
            });
            var options = new L3WindowsGatewayOptions
            {
                StateDirectory = stateDir,
                EgressInterface = wanName,
                TunName = tunName,
                WintunDllPath = wintunDll,
                LeaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.IPv4),
                Policy = policy,
                NatName = "Tsl3review-unused-" + suffix,
                WfpProviderKey = Guid.NewGuid(),
                WfpSublayerKey = Guid.NewGuid(),
                WinDivertDllDirectory = dllDirectory,
                WinDivertExternalIpv4 = wanV4,
                WinDivertPortRangeStart = 49152,
                WinDivertPortRangeEnd = 49155,
            };
            backend = new L3WindowsWinDivertGatewayBackend(options);
            await backend.StartAsync();
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            L3WindowsWinDivertEngine engine = backend.EngineForTest ?? throw new XunitException("WinDivert engine was not created.");
            Assert.True(engine.Healthy, "engine fault: " + engine.LastFault);
            L3LeaseSnapshot lease = WindowsHostTestOptions.Lease(leaseV4, null, L3AddressFamilies.IPv4);

            // B4 forward: a pool-source UDP packet with a bad checksum must be dropped with a counter and never translated.
            long badForwardBefore = engine.DroppedBadChecksumForward;
            byte[] badUdp = BuildUdpV4(leaseV4, peerV4, 40001, 9001, Encoding.ASCII.GetBytes("bad-checksum-must-drop"));
            badUdp[26] ^= 0x01; if (badUdp[26] == 0 && badUdp[27] == 0) badUdp[27] ^= 0x01;
            await backend.TunDevice.WritePacketAsync(badUdp);
            byte[]? badLeak = await ReadMatchingAsync(wan, p => Matches(p, false, 17, wanV4, peerV4, destinationPort: 9001), TimeSpan.FromMilliseconds(1000));
            AssertNoWanLeak(badLeak, "UDP with bad checksum from the lease");
            await WaitUntilAsync(() => engine.DroppedBadChecksumForward >= badForwardBefore + 1, TimeSpan.FromSeconds(3), "Forward bad UDP checksum was not counted; events: " + string.Join(" || ", engine.EventsSnapshot()));
            Assert.True(engine.Healthy, "engine fault after bad forward checksum: " + engine.LastFault);
            Emit($"STAGEB_REVIEW_FORWARD_BAD_CHECKSUM_REJECTED dropped_bad_forward_delta={engine.DroppedBadChecksumForward - badForwardBefore} no_wan_leak=True healthy=True");

            // B5: UDP NAT44 flow + an inbound ICMPv4 error whose outer source is link-local/special.
            byte[] udpPayload = Encoding.ASCII.GetBytes("review-udp");
            await backend.TunDevice.WritePacketAsync(BuildUdpV4(leaseV4, peerV4, 40001, 9001, udpPayload));
            byte[]? udpForward = await ReadMatchingAsync(wan, p => Matches(p, false, 17, wanV4, peerV4, destinationPort: 9001), TimeSpan.FromSeconds(10));
            if (udpForward is null) throw new XunitException("Review UDP flow was not translated; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo udpForwardInfo = Parse(udpForward);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udpForward, udpForwardInfo, 6));
            ushort udpExternalPort = BinaryPrimitives.ReadUInt16BigEndian(udpForward.AsSpan(udpForwardInfo.L4Offset, 2));
            Assert.InRange(udpExternalPort, (ushort)49152, (ushort)49155);
            byte[] specialSourceError = BuildIcmpv4Error(IPAddress.Parse("169.254.10.1"), wanV4, 3, 3, 0, udpForward);
            await wan.WritePacketAsync(specialSourceError);
            byte[]? specialReturn = await ReadMatchingAsync(backend.TunDevice, p =>
            {
                if (p.Length < 20 + 8 + 20 || (p[0] >> 4) != 4 || p[9] != 1) return false;
                if (!new IPAddress(p.AsSpan(12, 4)).Equals(wanV4) || !new IPAddress(p.AsSpan(16, 4)).Equals(leaseV4)) return false;
                return true;
            }, TimeSpan.FromSeconds(5));
            if (specialReturn is null) throw new XunitException("Inbound ICMPv4 error with special outer source was not rewritten to the TUN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo specialOuter = Parse(specialReturn);
            Assert.Equal(wanV4, specialOuter.Source);
            Assert.Equal(leaseV4, specialOuter.Destination);
            Assert.True(L3WinDivertPackets.VerifyIcmpv4Checksums(specialReturn, specialOuter.L4Offset), "rewritten special-source ICMPv4 outer checksum invalid");
            Assert.True(L3WinDivertPackets.TryParse(specialReturn.AsSpan(specialOuter.L4Offset + 8), out L3WinDivertPacketInfo? specialEmbedded, out _, out _, allowTruncated: true) && specialEmbedded is not null, "rewritten ICMPv4 embedded packet did not parse");
            Assert.Equal(leaseV4, specialEmbedded!.Source);
            Assert.Equal(peerV4, specialEmbedded.Destination);
            Assert.Equal((ushort)40001, BinaryPrimitives.ReadUInt16BigEndian(specialReturn.AsSpan(specialOuter.L4Offset + 8 + specialEmbedded.L4Offset, 2)));
            Assert.Equal((ushort)9001, BinaryPrimitives.ReadUInt16BigEndian(specialReturn.AsSpan(specialOuter.L4Offset + 8 + specialEmbedded.L4Offset + 2, 2)));
            Assert.True(L3QuicPacketValidation.TryValidate(specialReturn, lease, requireSourceIsLease: false, requireDestinationIsLease: true, out _, out L3IpPacketError quicError), "rewritten special-source ICMPv4 error failed L3Quic lease validation: " + quicError);
            Assert.False(L3SpecialAddresses.IsSpecial(specialOuter.Source));
            Emit($"STAGEB_REVIEW_SPECIAL_SOURCE_REWRITTEN outer_src={specialOuter.Source} outer_dst={specialOuter.Destination} embedded_src={specialEmbedded.Source} embedded_dst={specialEmbedded.Destination} lease_validation=ok checksum=valid");

            // B3: establish TCP NAT44, then quote only 8 TCP bytes in outbound and inbound ICMPv4 errors.
            await backend.TunDevice.WritePacketAsync(BuildTcp(leaseV4, peerV4, 40010, 9000, 1000, 0, 0x02, [], ipv6: false));
            byte[]? tcpSynWan = await ReadMatchingAsync(wan, p => Matches(p, false, 6, wanV4, peerV4, destinationPort: 9000), TimeSpan.FromSeconds(10));
            if (tcpSynWan is null) throw new XunitException("Review TCP SYN was not translated; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo tcpSynInfo = Parse(tcpSynWan);
            Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcpSynWan, tcpSynInfo, 16));
            ushort tcpExternalPort = BinaryPrimitives.ReadUInt16BigEndian(tcpSynWan.AsSpan(tcpSynInfo.L4Offset, 2));
            Assert.InRange(tcpExternalPort, (ushort)49152, (ushort)49155);
            Assert.NotEqual(udpExternalPort, tcpExternalPort);

            byte[] outboundQuote = TruncateIpv4TcpQuote(BuildTcp(peerV4, leaseV4, 9000, 40010, 5000, 1001, 0x12, [], ipv6: false));
            byte[] outboundShortError = BuildIcmpv4Error(leaseV4, peerV4, 3, 3, 0, outboundQuote);
            await backend.TunDevice.WritePacketAsync(outboundShortError);
            byte[]? outboundShortWan = await ReadMatchingAsync(wan, p =>
            {
                if (p.Length < 20 + 8 + 28 || (p[0] >> 4) != 4 || p[9] != 1 || p[20] != 3 || p[21] != 3) return false;
                return new IPAddress(p.AsSpan(12, 4)).Equals(wanV4) && new IPAddress(p.AsSpan(16, 4)).Equals(peerV4);
            }, TimeSpan.FromSeconds(5));
            if (outboundShortWan is null) throw new XunitException("Outbound ICMPv4 error with 8-byte TCP quote was not translated; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo outboundShortOuter = Parse(outboundShortWan);
            Assert.True(L3WinDivertPackets.VerifyIcmpv4Checksums(outboundShortWan, outboundShortOuter.L4Offset));
            Assert.True(L3WinDivertPackets.TryParse(outboundShortWan.AsSpan(outboundShortOuter.L4Offset + 8), out L3WinDivertPacketInfo? outboundShortEmbedded, out _, out _, allowTruncated: true) && outboundShortEmbedded is not null);
            Assert.Equal(peerV4, outboundShortEmbedded!.Source);
            Assert.Equal(wanV4, outboundShortEmbedded.Destination);
            Assert.Equal(28, outboundShortEmbedded.TotalLength);
            Assert.Equal((ushort)9000, BinaryPrimitives.ReadUInt16BigEndian(outboundShortWan.AsSpan(outboundShortOuter.L4Offset + 8 + outboundShortEmbedded.L4Offset, 2)));
            Assert.Equal(tcpExternalPort, BinaryPrimitives.ReadUInt16BigEndian(outboundShortWan.AsSpan(outboundShortOuter.L4Offset + 8 + outboundShortEmbedded.L4Offset + 2, 2)));
            Emit($"STAGEB_REVIEW_SHORT_TCP_QUOTE_OUTBOUND_TRANSLATED embedded_len=28 sport=9000 dport={tcpExternalPort} checksum=valid");

            byte[] inboundQuote = TruncateIpv4TcpQuote(tcpSynWan);
            byte[] inboundShortError = BuildIcmpv4Error(peerV4, wanV4, 3, 3, 0, inboundQuote);
            await wan.WritePacketAsync(inboundShortError);
            byte[]? inboundShortTun = await ReadMatchingAsync(backend.TunDevice, p =>
            {
                if (p.Length < 20 + 8 + 28 || (p[0] >> 4) != 4 || p[9] != 1 || p[20] != 3 || p[21] != 3) return false;
                return new IPAddress(p.AsSpan(12, 4)).Equals(peerV4) && new IPAddress(p.AsSpan(16, 4)).Equals(leaseV4);
            }, TimeSpan.FromSeconds(5));
            if (inboundShortTun is null) throw new XunitException("Inbound ICMPv4 error with 8-byte TCP quote was not translated; events: " + string.Join(" || ", engine.EventsSnapshot()));
            L3WinDivertPacketInfo inboundShortOuter = Parse(inboundShortTun);
            Assert.True(L3WinDivertPackets.VerifyIcmpv4Checksums(inboundShortTun, inboundShortOuter.L4Offset));
            Assert.True(L3WinDivertPackets.TryParse(inboundShortTun.AsSpan(inboundShortOuter.L4Offset + 8), out L3WinDivertPacketInfo? inboundShortEmbedded, out _, out _, allowTruncated: true) && inboundShortEmbedded is not null);
            Assert.Equal(leaseV4, inboundShortEmbedded!.Source);
            Assert.Equal(peerV4, inboundShortEmbedded.Destination);
            Assert.Equal(28, inboundShortEmbedded.TotalLength);
            Assert.Equal((ushort)40010, BinaryPrimitives.ReadUInt16BigEndian(inboundShortTun.AsSpan(inboundShortOuter.L4Offset + 8 + inboundShortEmbedded.L4Offset, 2)));
            Assert.Equal((ushort)9000, BinaryPrimitives.ReadUInt16BigEndian(inboundShortTun.AsSpan(inboundShortOuter.L4Offset + 8 + inboundShortEmbedded.L4Offset + 2, 2)));
            Assert.True(L3QuicPacketValidation.TryValidate(inboundShortTun, lease, requireSourceIsLease: false, requireDestinationIsLease: true, out _, out L3IpPacketError shortError), "translated short-quote ICMP error failed L3Quic validation: " + shortError);
            Emit($"STAGEB_REVIEW_SHORT_TCP_QUOTE_INBOUND_TRANSLATED embedded_len=28 sport=40010 dport=9000 checksum=valid lease_validation=ok");

            // B4 negative: forged IPv4 kernel-PMTU error with a corrupted embedded IPv4 header must be rejected, never delivered.
            long pmtuRejectedBefore = engine.KernelPmtuRejected;
            byte[] badEmbeddedQuote = (byte[])udpForward.Clone();
            badEmbeddedQuote[10] ^= 0xFF; // invalid embedded IPv4 header checksum; outer packet is otherwise valid
            byte[] forgedV4Pmtu = BuildIcmpv4Error(wanV4, leaseV4, 3, 4, 1280, badEmbeddedQuote);
            await backend.TunDevice.WritePacketAsync(forgedV4Pmtu);
            byte[]? forgedDelivered = await ReadMatchingAsync(backend.TunDevice, p => p.Length >= 28 && (p[0] >> 4) == 4 && p[9] == 1 && p[20] == 3 && p[21] == 4, TimeSpan.FromMilliseconds(800));
            AssertNoWanLeak(forgedDelivered, "Forged IPv4 Fragmentation Needed with bad embedded header checksum");
            await WaitUntilAsync(() => engine.KernelPmtuRejected >= pmtuRejectedBefore + 1, TimeSpan.FromSeconds(3), "Forged IPv4 PMTU packet was not rejected; events: " + string.Join(" || ", engine.EventsSnapshot()));
            Assert.Contains(engine.EventsSnapshot(), e => e.Contains("KERNEL_PMTU_REJECTED EMBEDDED_BAD_IPV4_HEADER_CHECKSUM", StringComparison.Ordinal));
            Assert.True(engine.Healthy, "engine fault after forged IPv4 PMTU: " + engine.LastFault);
            Emit($"STAGEB_REVIEW_FORGED_IPV4_PMTU_REJECTED rejected_delta={engine.KernelPmtuRejected - pmtuRejectedBefore} delivered=False reason=EMBEDDED_BAD_IPV4_HEADER_CHECKSUM healthy=True");

            Assert.True(await backend.RollbackAsync());
            Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
            Assert.False(File.Exists(Path.Combine(stateDir, options.JournalFileName)));
            Assert.DoesNotContain(await host.GetAdaptersAsync(), a => string.Equals(a.Name, tunName, StringComparison.OrdinalIgnoreCase));
            IReadOnlyList<L3WindowsIpInterfaceInfo> finalRows = await host.GetIpInterfacesAsync();
            Assert.Equal(baselineV4, finalRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).ForwardingEnabled);
            Emit("STAGEB_REVIEW_ROLLBACK_VERIFIED owned_objects_removed=True egress_forwarding_restored=True");
        }
        finally
        {
            if (backend is not null) { try { await backend.DisposeAsync(); } catch (Exception) { } }
            if (wan is not null) { try { await wan.DisposeAsync(); } catch (Exception) { } }
            try { Directory.Delete(stateDir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}





