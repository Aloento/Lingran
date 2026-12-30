// privacy-scan: allow-file ip.cgnat,ip.public reason="Synthetic Windows L3 tunnel test-fixture IP literals; not deployed hosts"
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.Tun.Primitives;
using Xunit;
using Xunit.Abstractions;
using Xunit.Sdk;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// Phase-2 Model R elevated gates (stage A): real Wintun TUNs, WFP deny-only backstop with lowered sublayer weight and
/// WinDivert forward + inbound before-local handles. Does nothing unless TSUBASHARP_L3_WINDOWS_WINDIVERT_TEST=1 and the
/// process is elevated. The WAN side is a second Wintun adapter configured as the gateway egress with on-link peers;
/// replies are written into the WAN TUN as inbound traffic so nothing leaves the runner.
/// </summary>
[Collection("WindowsWinDivertRealGates")]
public sealed class WindowsWinDivertIntegrationTests
{
    private const string GateVariable = "TSUBASHARP_L3_WINDOWS_WINDIVERT_TEST";
    private static readonly object EvidenceGate = new();
    private readonly ITestOutputHelper _output;

    public WindowsWinDivertIntegrationTests(ITestOutputHelper output) => _output = output;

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

    private static async Task WaitForConnectedAsync(L3WindowsPowerShellSystem host, uint index)
    {
        for (int attempt = 0; attempt < 50; attempt++)
        {
            IReadOnlyList<L3WindowsIpInterfaceInfo> rows = await host.GetIpInterfacesAsync();
            L3WindowsIpInterfaceInfo? v4 = rows.FirstOrDefault(i => i.InterfaceIndex == index && !i.Ipv6);
            L3WindowsIpInterfaceInfo? v6 = rows.FirstOrDefault(i => i.InterfaceIndex == index && i.Ipv6);
            if (v4 is not null && v6 is not null
                && string.Equals(v4.ConnectionState, "Connected", StringComparison.OrdinalIgnoreCase)
                && string.Equals(v6.ConnectionState, "Connected", StringComparison.OrdinalIgnoreCase)) return;
            await Task.Delay(200);
        }
        throw new L3GatewayException($"Wintun WAN interface {index} did not reach Connected on both families.");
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
        L3WindowsWinDivertEngine.WriteIcmpv6Checksum(packet, 40);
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
        packet[20] = type;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(24, 2), identifier);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(26, 2), sequence);
        payload.CopyTo(packet, 28);
        L3WindowsWinDivertEngine.WriteIcmpv4Checksums(packet, 20);
        return packet;
    }

    private static ushort Fold(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        int i = 0;
        while (i + 1 < data.Length) { sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(i, 2)); i += 2; }
        if (i < data.Length) sum += (uint)(data[i] << 8);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)~sum;
    }

    private static byte[] BuildUdp(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[] payload, bool ipv6)
    {
        byte[] packet;
        int udpOffset;
        byte[] pseudo;
        if (ipv6)
        {
            udpOffset = 40;
            packet = new byte[40 + 8 + payload.Length];
            packet[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)(8 + payload.Length));
            packet[6] = 17;
            packet[7] = 64;
            source.GetAddressBytes().CopyTo(packet, 8);
            destination.GetAddressBytes().CopyTo(packet, 24);
            pseudo = new byte[40];
            source.GetAddressBytes().CopyTo(pseudo, 0);
            destination.GetAddressBytes().CopyTo(pseudo, 16);
            BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(32, 4), (uint)(8 + payload.Length));
            pseudo[39] = 17;
        }
        else
        {
            udpOffset = 20;
            packet = new byte[20 + 8 + payload.Length];
            packet[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 0x4343);
            packet[8] = 64;
            packet[9] = 17;
            source.GetAddressBytes().CopyTo(packet, 12);
            destination.GetAddressBytes().CopyTo(packet, 16);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), Fold(packet.AsSpan(0, 20)));
            pseudo = new byte[12];
            source.GetAddressBytes().CopyTo(pseudo, 0);
            destination.GetAddressBytes().CopyTo(pseudo, 4);
            pseudo[9] = 17;
            BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(10, 2), (ushort)(8 + payload.Length));
        }
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 4, 2), (ushort)(8 + payload.Length));
        payload.CopyTo(packet, udpOffset + 8);
        byte[] buffer = new byte[pseudo.Length + 8 + payload.Length];
        pseudo.CopyTo(buffer, 0);
        packet.AsSpan(udpOffset).CopyTo(buffer.AsSpan(pseudo.Length));
        ushort checksum = Fold(buffer);
        if (checksum == 0) checksum = 0xffff;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udpOffset + 6, 2), checksum);
        return packet;
    }

    private static Task<byte[]?> ReadIcmpv6Async(ITunDevice tun, byte echoType, TimeSpan timeout, List<string>? skipped = null) =>
        ReadIcmpv6CoreAsync((buffer, token) => tun.ReadPacketAsync(buffer, token), echoType, timeout, skipped);

    private static Task<byte[]?> ReadIcmpv6Async(IL3TunDevice tun, byte echoType, TimeSpan timeout, List<string>? skipped = null) =>
        ReadIcmpv6CoreAsync((buffer, token) => tun.ReadPacketAsync(buffer, token), echoType, timeout, skipped);

    private static async Task<byte[]?> ReadIcmpv6CoreAsync(Func<Memory<byte>, CancellationToken, ValueTask<int>> reader, byte echoType, TimeSpan timeout, List<string>? skipped = null)
    {
        using var cts = new CancellationTokenSource(timeout);
        byte[] buffer = new byte[4096];
        try
        {
            while (true)
            {
                int read = await reader(buffer, cts.Token);
                if (read < 48 || (buffer[0] >> 4) != 6 || buffer[6] != 58 || buffer[40] != echoType)
                {
                    if (skipped is not null) skipped.Add($"len={read} v={(read > 0 ? buffer[0] >> 4 : -1)} nh={(read > 6 ? buffer[6] : -1)} type={(read > 40 ? buffer[40] : -1)}");
                    continue;
                }
                return buffer.AsSpan(0, read).ToArray();
            }
        }
        catch (OperationCanceledException) { return null; }
    }

    private static Task<byte[]?> ReadIcmpv4Async(ITunDevice tun, byte echoType, TimeSpan timeout, List<string>? skipped = null) =>
        ReadIcmpv4CoreAsync((buffer, token) => tun.ReadPacketAsync(buffer, token), echoType, timeout, skipped);

    private static Task<byte[]?> ReadIcmpv4Async(IL3TunDevice tun, byte echoType, TimeSpan timeout, List<string>? skipped = null) =>
        ReadIcmpv4CoreAsync((buffer, token) => tun.ReadPacketAsync(buffer, token), echoType, timeout, skipped);

    private static async Task<byte[]?> ReadIcmpv4CoreAsync(Func<Memory<byte>, CancellationToken, ValueTask<int>> reader, byte echoType, TimeSpan timeout, List<string>? skipped = null)
    {
        using var cts = new CancellationTokenSource(timeout);
        byte[] buffer = new byte[4096];
        try
        {
            while (true)
            {
                int read = await reader(buffer, cts.Token);
                if (read < 28 || (buffer[0] >> 4) != 4)
                {
                    if (skipped is not null) skipped.Add($"len={read} v={(read > 0 ? buffer[0] >> 4 : -1)}");
                    continue;
                }
                int ihl = (buffer[0] & 0x0f) * 4;
                if (ihl < 20 || read < ihl + 8 || buffer[9] != 1 || buffer[ihl] != echoType)
                {
                    if (skipped is not null) skipped.Add($"len={read} proto={buffer[9]} ihl={ihl} type={(read > ihl ? buffer[ihl] : -1)}");
                    continue;
                }
                return buffer.AsSpan(0, read).ToArray();
            }
        }
        catch (OperationCanceledException) { return null; }
    }

    private static async Task<bool> TryReceiveAsync(UdpClient client, byte[] expected, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        try
        {
            UdpReceiveResult result = await client.ReceiveAsync(cts.Token);
            return result.Buffer.AsSpan().SequenceEqual(expected);
        }
        catch (OperationCanceledException) { return false; }
    }

    private static async Task<(int ExitCode, string Output)> RunNetshAsync(params string[] arguments)
    {
        var startInfo = new ProcessStartInfo("netsh.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string argument in arguments) startInfo.ArgumentList.Add(argument);
        using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("netsh.exe could not be started.");
        string stdout = await process.StandardOutput.ReadToEndAsync();
        string stderr = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return (process.ExitCode, stdout + stderr);
    }

    [Fact]
    public async Task RealGateway_DualStack_ModelR_IcmpEcho_Deny_HostReinject_Cleanup_EngineDeath_Rollback()
    {
        if (!GateEnabled) return;
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("TSUBASHARP_L3_WINDOWS_WINDIVERT_TEST=1 requires an elevated Administrator process.");
        string dllDirectory = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_DLL_DIR") ?? string.Empty;
        if (!File.Exists(Path.Combine(dllDirectory, "WinDivert.dll")) || !File.Exists(Path.Combine(dllDirectory, "WinDivert64.sys")))
            throw new InvalidOperationException("TSUBASHARP_L3_WINDIVERT_DLL_DIR must contain WinDivert.dll and WinDivert64.sys.");
        Emit($"PHASE2_WINDIVERT_GATEWAY_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess} window={RuntimeInformation.FrameworkDescription}");
        string wintunDll = ResolveWintunDll();
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string wanName = "tsl3w2w" + suffix;
        string tunName = "tsl3w2c" + suffix;
        string stateDir = Path.Combine(Path.GetTempPath(), "tsl3-win-w2-" + suffix);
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
        string firewallRuleName = "TsubasaL3Phase2Test-" + suffix;
        bool firewallRuleAdded = false;
        try
        {
            wan = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = wanName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-L3-Wan", WintunDllPath = wintunDll });
            (wanIndex, string wanStatus) = await WaitForAdapterAsync(host, wanName);
            await host.SetMtuAsync(wanIndex, false, 1500);
            await host.SetMtuAsync(wanIndex, true, 1500);
            await host.DisableAutoconfigAsync(wanIndex, false);
            await host.DisableAutoconfigAsync(wanIndex, true);
            await host.AddAddressAsync(wanIndex, wanV4, 24);
            await host.AddAddressAsync(wanIndex, wanV6, 64);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any, 5000);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.IPv6Any, 0), IPAddress.IPv6Any, 5000);
            await WaitForConnectedAsync(host, wanIndex);
            IReadOnlyList<L3WindowsIpInterfaceInfo> baselineRows = await host.GetIpInterfacesAsync();
            baselineV4 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).ForwardingEnabled;
            baselineV6 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && i.Ipv6).ForwardingEnabled;
            Emit($"PHASE2_WAN_READY adapter='{wanName}' index={wanIndex} initialStatus='{wanStatus}' v4={wanV4} v6={wanV6} baselineForwardingV4={baselineV4} baselineForwardingV6={baselineV6}");

            L3PolicyTable policy = L3PolicyTable.Create(new[]
            {
                new L3PolicyRule(new L3IpPrefix(peerV4, 32), L3TransportProtocols.Icmp),
                new L3PolicyRule(new L3IpPrefix(peerV6, 128), L3TransportProtocols.Icmpv6),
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
            };
            backend = new L3WindowsWinDivertGatewayBackend(options);
            await backend.StartAsync();
            Assert.Equal(L3GatewayBackendState.Running, backend.State);
            Assert.Null(backend.LastError);
            L3WindowsWinDivertEngine engine = backend.EngineForTest ?? throw new XunitException("WinDivert engine was not created.");
            Assert.True(engine.Healthy, "engine fault: " + engine.LastFault);
            L3WindowsGatewayJournal journal = L3WindowsGatewayJournal.Deserialize(await File.ReadAllTextAsync(Path.Combine(stateDir, options.JournalFileName)));
            Assert.Empty(journal.Nats);
            Assert.NotEmpty(journal.Filters);
            Assert.Equal(32768, journal.WfpSublayerWeight);
            Emit($"PHASE2_START_OK state={backend.State} wfpFilters={journal.Filters.Count} wfpSublayerWeight={journal.WfpSublayerWeight} tunIndex={journal.TunInterfaceIndex} egressIndex={wanIndex}");
            Emit("PHASE2_ENGINE_EVENTS_AT_START: " + string.Join(" || ", engine.EventsSnapshot()));

            byte[] payload = Encoding.ASCII.GetBytes("tsubasa-l3-phase2-model-r-echo");
            // ---- G2/G3: IPv6 ICMPv6 echo outbound NAT66 and inbound de-NAT to TUN ----
            const ushort originalId6 = 0x1234;
            const ushort sequence6 = 7;
            byte[] request6 = BuildIcmpv6Echo(leaseV6, peerV6, 128, originalId6, sequence6, payload);
            await backend.TunDevice.WritePacketAsync(request6);
            var wanSkipped = new List<string>();
            byte[]? forwarded6 = await ReadIcmpv6Async(wan, 128, TimeSpan.FromSeconds(10), wanSkipped);
            if (wanSkipped.Count > 0) Emit("PHASE2_WAN_V6_SKIPPED: " + string.Join(" | ", wanSkipped.Take(6)));
            if (forwarded6 is null) throw new XunitException("Translated ICMPv6 echo request did not reach WAN TUN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            ushort forwardedId6 = BinaryPrimitives.ReadUInt16BigEndian(forwarded6.AsSpan(44, 2));
            Assert.Equal(wanV6, new IPAddress(forwarded6.AsSpan(8, 16)));
            Assert.Equal(peerV6, new IPAddress(forwarded6.AsSpan(24, 16)));
            Assert.NotEqual(originalId6, forwardedId6);
            Assert.True(L3WindowsWinDivertEngine.VerifyIcmpv6Checksum(forwarded6, 40), "translated ICMPv6 checksum is invalid");
            Assert.Equal(payload, forwarded6.AsSpan(48).ToArray());
            Emit($"PHASE2_NAT66_ECHO_REQUEST_TRANSLATED src={wanV6} dst={peerV6} id=0x{forwardedId6:x4} original_id=0x{originalId6:x4} checksum=valid payload_bytes={forwarded6.Length - 48}");
            byte[] reply6 = BuildIcmpv6Echo(peerV6, wanV6, 129, forwardedId6, sequence6, payload);
            await wan.WritePacketAsync(reply6);
            var clientSkipped = new List<string>();
            byte[]? returned6 = await ReadIcmpv6Async(backend.TunDevice, 129, TimeSpan.FromSeconds(10), clientSkipped);
            if (clientSkipped.Count > 0) Emit("PHASE2_CLIENT_V6_SKIPPED: " + string.Join(" | ", clientSkipped.Take(6)));
            if (returned6 is null) throw new XunitException("De-NATed ICMPv6 echo reply did not reach client TUN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            Assert.Equal(peerV6, new IPAddress(returned6.AsSpan(8, 16)));
            Assert.Equal(leaseV6, new IPAddress(returned6.AsSpan(24, 16)));
            Assert.Equal(originalId6, BinaryPrimitives.ReadUInt16BigEndian(returned6.AsSpan(44, 2)));
            Assert.True(L3WindowsWinDivertEngine.VerifyIcmpv6Checksum(returned6, 40), "de-NATed ICMPv6 checksum is invalid");
            Assert.Equal(payload, returned6.AsSpan(48).ToArray());
            Emit($"PHASE2_NAT66_ECHO_REPLY_DENATTED src={peerV6} dst={leaseV6} id=0x{originalId6:x4} external_id=0x{forwardedId6:x4} checksum=valid");

            // ---- G2/G3: IPv4 ICMP echo outbound NAT44 and inbound de-NAT to TUN ----
            const ushort originalId4 = 0x2345;
            const ushort sequence4 = 3;
            byte[] request4 = BuildIcmpv4Echo(leaseV4, peerV4, 8, originalId4, sequence4, payload);
            await backend.TunDevice.WritePacketAsync(request4);
            byte[]? forwarded4 = await ReadIcmpv4Async(wan, 8, TimeSpan.FromSeconds(10));
            if (forwarded4 is null) throw new XunitException("Translated ICMPv4 echo request did not reach WAN TUN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            ushort forwardedId4 = BinaryPrimitives.ReadUInt16BigEndian(forwarded4.AsSpan(24, 2));
            Assert.Equal(wanV4, new IPAddress(forwarded4.AsSpan(12, 4)));
            Assert.Equal(peerV4, new IPAddress(forwarded4.AsSpan(16, 4)));
            Assert.NotEqual(originalId4, forwardedId4);
            Assert.True(L3WindowsWinDivertEngine.VerifyIcmpv4Checksums(forwarded4, 20), "translated ICMPv4 checksums are invalid");
            Assert.Equal(payload, forwarded4.AsSpan(28).ToArray());
            Emit($"PHASE2_NAT44_ECHO_REQUEST_TRANSLATED src={wanV4} dst={peerV4} id=0x{forwardedId4:x4} original_id=0x{originalId4:x4} checksum=valid payload_bytes={forwarded4.Length - 28}");
            byte[] reply4 = BuildIcmpv4Echo(peerV4, wanV4, 0, forwardedId4, sequence4, payload);
            await wan.WritePacketAsync(reply4);
            byte[]? returned4 = await ReadIcmpv4Async(backend.TunDevice, 0, TimeSpan.FromSeconds(10));
            if (returned4 is null) throw new XunitException("De-NATed ICMPv4 echo reply did not reach client TUN; events: " + string.Join(" || ", engine.EventsSnapshot()));
            Assert.Equal(peerV4, new IPAddress(returned4.AsSpan(12, 4)));
            Assert.Equal(leaseV4, new IPAddress(returned4.AsSpan(16, 4)));
            Assert.Equal(originalId4, BinaryPrimitives.ReadUInt16BigEndian(returned4.AsSpan(24, 2)));
            Assert.True(L3WindowsWinDivertEngine.VerifyIcmpv4Checksums(returned4, 20), "de-NATed ICMPv4 checksums are invalid");
            Assert.Equal(payload, returned4.AsSpan(28).ToArray());
            Emit($"PHASE2_NAT44_ECHO_REPLY_DENATTED src={peerV4} dst={leaseV4} id=0x{originalId4:x4} external_id=0x{forwardedId4:x4} checksum=valid");

            // ---- G9: allowlist deny on both families (destinations are on-link via the WAN TUN, so a leak would be visible) ----
            long droppedBefore = engine.DroppedForward;
            await backend.TunDevice.WritePacketAsync(BuildIcmpv6Echo(leaseV6, deniedV6, 128, 0x2222, 1, payload));
            byte[]? leaked6 = await ReadIcmpv6Async(wan, 128, TimeSpan.FromMilliseconds(1500));
            Assert.True(leaked6 is null, "An ICMPv6 destination outside the allowlist reached the WAN TUN.");
            await backend.TunDevice.WritePacketAsync(BuildIcmpv4Echo(leaseV4, deniedV4, 8, 0x2223, 1, payload));
            byte[]? leaked4 = await ReadIcmpv4Async(wan, 8, TimeSpan.FromMilliseconds(1500));
            Assert.True(leaked4 is null, "An ICMPv4 destination outside the allowlist reached the WAN TUN.");
            for (int i = 0; i < 20 && engine.DroppedForward < droppedBefore + 2; i++) await Task.Delay(100);
            Assert.True(engine.DroppedForward >= droppedBefore + 2, $"Expected both denied packets to be counted as dropped; droppedBefore={droppedBefore} dropped={engine.DroppedForward} events={string.Join(" || ", engine.EventsSnapshot())}");
            Assert.True(engine.Healthy);
            Emit($"PHASE2_ALLOWLIST_DENY_VERIFIED v6=True v4=True dropped_forward={engine.DroppedForward}");

            // ---- G4: unmatched inbound packets to the external addresses are re-injected unchanged so host services keep working ----
            // The runner's Windows Firewall is enabled on all profiles; allow only the two test UDP host-service ports as
            // test-fixture setup, and remove the rule in finally. The gateway itself never modifies the firewall.
            (int addRuleExit, string addRuleOutput) = await RunNetshAsync("advfirewall", "firewall", "add", "rule", "name=" + firewallRuleName, "dir=in", "action=allow", "protocol=UDP", "localport=23456-23457");
            Assert.True(addRuleExit == 0, "Could not add the test-only inbound UDP firewall rule: " + addRuleOutput);
            firewallRuleAdded = true;
            Emit($"PHASE2_TEST_FIREWALL_RULE_ADDED name={firewallRuleName} protocol=UDP localport=23456-23457 fixture_only=True");
            long capturedInboundBefore = engine.CapturedInbound;
            long reinjectedBefore = engine.ReinjectedHost;
            long rejectedBefore = engine.RejectedInbound;
            using var udp6 = new UdpClient(AddressFamily.InterNetworkV6);
            udp6.Client.Bind(new IPEndPoint(wanV6, 23456));
            using var udp4 = new UdpClient(new IPEndPoint(wanV4, 23457));
            byte[] udpPayload6 = Encoding.ASCII.GetBytes("host-service-udp6");
            byte[] udpPayload4 = Encoding.ASCII.GetBytes("host-service-udp4");
            await wan.WritePacketAsync(BuildUdp(peerV6, wanV6, 40000, 23456, udpPayload6, ipv6: true));
            await wan.WritePacketAsync(BuildUdp(peerV4, wanV4, 40001, 23457, udpPayload4, ipv6: false));
            bool got6 = await TryReceiveAsync(udp6, udpPayload6, TimeSpan.FromSeconds(6));
            bool got4 = await TryReceiveAsync(udp4, udpPayload4, TimeSpan.FromSeconds(6));
            if (!got6 || !got4)
            {
                Emit($"PHASE2_HOST_UDP_REINJECT_MISSING v6={got6} v4={got4} capturedInboundDelta={engine.CapturedInbound - capturedInboundBefore} reinjectedDelta={engine.ReinjectedHost - reinjectedBefore} rejectedDelta={engine.RejectedInbound - rejectedBefore} events={string.Join(" || ", engine.EventsSnapshot().TakeLast(12))}");
            }
            Assert.True(got6, "Host UDP service on the external IPv6 address did not receive the re-injected packet.");
            Assert.True(got4, "Host UDP service on the external IPv4 address did not receive the re-injected packet.");
            Assert.True(engine.CapturedInbound >= capturedInboundBefore + 2);
            Assert.True(engine.ReinjectedHost >= reinjectedBefore + 2);
            Assert.Equal(rejectedBefore, engine.RejectedInbound);
            long reinjectedAfterUdp = engine.ReinjectedHost;
            await Task.Delay(600);
            Assert.Equal(reinjectedAfterUdp, engine.ReinjectedHost); // no self-capture loop of re-injected packets
            Assert.True(engine.Healthy, "engine fault after host reinjection: " + engine.LastFault);
            Emit($"PHASE2_HOST_UDP_REINJECT_VERIFIED v6=True v4=True capturedInboundDelta={engine.CapturedInbound - capturedInboundBefore} reinjectedDelta={engine.ReinjectedHost - reinjectedBefore} rejectedDelta=0 stableAfter600ms=True");

            // Unmatched inbound ICMP echo to the host address is re-injected too; the kernel may answer it (logged, not required).
            await wan.WritePacketAsync(BuildIcmpv6Echo(peerV6, wanV6, 128, 0x5555, 1, payload));
            byte[]? hostReply6 = await ReadIcmpv6Async(wan, 129, TimeSpan.FromSeconds(2));
            await wan.WritePacketAsync(BuildIcmpv4Echo(peerV4, wanV4, 8, 0x5556, 1, payload));
            byte[]? hostReply4 = await ReadIcmpv4Async(wan, 0, TimeSpan.FromSeconds(2));
            Emit($"PHASE2_HOST_ICMP_OBSERVED v6Reply={hostReply6 is not null} v4Reply={hostReply4 is not null} reinjected={engine.ReinjectedHost} healthy={engine.Healthy}");
            Assert.True(engine.Healthy);

            // ---- G11: per-lease cleanup removes all mappings; replayed old reply must not reach the TUN ----
            int mappingsBefore = engine.ActiveMappings;
            Assert.True(mappingsBefore >= 2, "Expected at least two active ICMP mappings, got " + mappingsBefore);
            L3LeaseSnapshot lease = WindowsHostTestOptions.Lease(leaseV4, leaseV6, L3AddressFamilies.All);
            long returnedBefore = engine.ReturnedToTun;
            int reinjectedBeforeReplay = (int)engine.ReinjectedHost;
            Assert.True(await backend.ClearLeaseAsync(lease));
            Assert.Equal(0, engine.ActiveMappings);
            await wan.WritePacketAsync(reply6);
            byte[]? replayed = await ReadIcmpv6Async(backend.TunDevice, 129, TimeSpan.FromMilliseconds(1200));
            Assert.True(replayed is null, "A reply using a cleared lease mapping was still delivered to the client TUN.");
            Assert.Equal(returnedBefore, engine.ReturnedToTun);
            Emit($"PHASE2_LEASE_CLEANUP_VERIFIED removed={mappingsBefore} remaining={engine.ActiveMappings} replayedReplyBlocked=True reinjectedDelta={engine.ReinjectedHost - reinjectedBeforeReplay}");

            // ---- G1: with engine handles closed, the WFP deny-only backstop must drop pool traffic fail-closed ----
            engine.Dispose();
            await Task.Delay(400);
            Assert.False(await backend.ClearLeaseAsync(lease));
            long sentBefore = engine.SentForward;
            await backend.TunDevice.WritePacketAsync(BuildIcmpv6Echo(leaseV6, peerV6, 128, 0x7777, 1, payload));
            await backend.TunDevice.WritePacketAsync(BuildIcmpv4Echo(leaseV4, peerV4, 8, 0x7778, 1, payload));
            byte[]? afterDeath6 = await ReadIcmpv6Async(wan, 128, TimeSpan.FromMilliseconds(1800));
            byte[]? afterDeath4 = await ReadIcmpv4Async(wan, 8, TimeSpan.FromMilliseconds(1800));
            Assert.True(afterDeath6 is null, "After the WinDivert engine stopped, an IPv6 packet reached the WAN TUN (WFP backstop did not block).");
            Assert.True(afterDeath4 is null, "After the WinDivert engine stopped, an IPv4 packet reached the WAN TUN (WFP backstop did not block).");
            Assert.Equal(sentBefore, engine.SentForward);
            Assert.False(await backend.ClearLeaseAsync(lease));
            Emit("PHASE2_ENGINE_DEATH_FAIL_CLOSED_VERIFIED wfp_deny_only_backstop_blocked_v4_and_v6=True");

            // ---- G12: rollback removes every owned object and restores egress forwarding ----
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
            Emit("PHASE2_ROLLBACK_VERIFIED owned_wfp_tun_routes_removed=true egress_forwarding_restored=true");
        }
        finally
        {
            if (backend is not null) { try { await backend.DisposeAsync(); } catch (Exception) { } }
            if (wan is not null) { try { await wan.DisposeAsync(); } catch (Exception) { } }
            if (firewallRuleAdded)
            {
                try
                {
                    (int deleteExit, string deleteOutput) = await RunNetshAsync("advfirewall", "firewall", "delete", "rule", "name=" + firewallRuleName);
                    Emit($"PHASE2_TEST_FIREWALL_RULE_REMOVED rc={deleteExit}" + (deleteExit == 0 ? string.Empty : " output=" + deleteOutput.Trim()));
                }
                catch (Exception ex) { Emit("PHASE2_TEST_FIREWALL_RULE_REMOVE_ERROR " + ex.Message); }
            }
            try { Directory.Delete(stateDir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}
