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

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>Temporary architecture probe: does a NETWORK-layer (OUTBOUND_IPPACKET) WinDivert handle see TUN-forwarded
/// traffic, and where does Windows evaluate MTU/PTB relative to that layer and outbound reinjection? Gated like stage A/B.</summary>
[Collection("WindowsWinDivertRealGates")]
public sealed class WindowsWinDivertIntegrationTestsModelOProbe
{
    private const string GateVariable = "TSUBASHARP_L3_WINDOWS_WINDIVERT_TEST";
    private static readonly object EvidenceGate = new();
    private readonly ITestOutputHelper _output;
    public WindowsWinDivertIntegrationTestsModelOProbe(ITestOutputHelper output) => _output = output;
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
            DirectoryInfo? d = new(start);
            while (d is not null) { string c = Path.Combine(d.FullName, "native", arch, "wintun", "wintun.dll"); if (File.Exists(c)) return c; d = d.Parent; }
        }
        throw new FileNotFoundException("wintun.dll not found");
    }
    private static async Task<(uint Index, string Status)> WaitAdapterAsync(L3WindowsPowerShellSystem host, string name)
    {
        for (int i = 0; i < 75; i++)
        {
            L3WindowsAdapterInfo? a = (await host.GetAdaptersAsync()).FirstOrDefault(x => string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase));
            if (a is not null && a.InterfaceIndex != 0) return (a.InterfaceIndex, a.Status);
            await Task.Delay(200);
        }
        throw new L3GatewayException("adapter did not appear: " + name);
    }
    private static async Task WaitConnectedAsync(L3WindowsPowerShellSystem host, uint index)
    {
        for (int i = 0; i < 50; i++)
        {
            IReadOnlyList<L3WindowsIpInterfaceInfo> rows = await host.GetIpInterfacesAsync();
            if (rows.Count(x => x.InterfaceIndex == index && x.ConnectionState == "Connected") >= 2) return;
            await Task.Delay(200);
        }
        throw new L3GatewayException("interface did not connect: " + index);
    }
    private static byte[] BuildUdpV6(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[] payload)
    {
        byte[] p = new byte[40 + 8 + payload.Length];
        p[0] = 0x60; BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(4, 2), (ushort)(8 + payload.Length)); p[6] = 17; p[7] = 64;
        source.GetAddressBytes().CopyTo(p, 8); destination.GetAddressBytes().CopyTo(p, 24);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(40, 2), sourcePort); BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(42, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(44, 2), (ushort)(8 + payload.Length)); payload.CopyTo(p, 48);
        byte[] pseudo = new byte[40]; source.GetAddressBytes().CopyTo(pseudo, 0); destination.GetAddressBytes().CopyTo(pseudo, 16);
        BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(32, 4), (uint)(8 + payload.Length)); pseudo[39] = 17;
        byte[] all = new byte[40 + 8 + payload.Length]; pseudo.CopyTo(all, 0); p.AsSpan(40).CopyTo(all.AsSpan(40));
        uint sum = 0; for (int i = 0; i < all.Length; i += 2) { if (i + 1 < all.Length) sum += BinaryPrimitives.ReadUInt16BigEndian(all.AsSpan(i, 2)); else sum += (uint)(all[i] << 8); }
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16); ushort c = (ushort)~sum; if (c == 0) c = 0xffff;
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(46, 2), c);
        return p;
    }
    private static byte[] BuildUdpV4Df(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[] payload)
    {
        byte[] p = new byte[20 + 8 + payload.Length];
        p[0] = 0x45; BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2, 2), (ushort)p.Length); BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(6, 2), 0x4000); p[8] = 64; p[9] = 17;
        source.GetAddressBytes().CopyTo(p, 12); destination.GetAddressBytes().CopyTo(p, 16);
        uint h = 0; for (int i = 0; i < 20; i += 2) h += BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(i, 2)); while ((h >> 16) != 0) h = (h & 0xffff) + (h >> 16);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(10, 2), (ushort)~h);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(20, 2), sourcePort); BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(22, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(24, 2), (ushort)(8 + payload.Length)); payload.CopyTo(p, 28);
        byte[] pseudo = new byte[12]; source.GetAddressBytes().CopyTo(pseudo, 0); destination.GetAddressBytes().CopyTo(pseudo, 4); pseudo[9] = 17;
        BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(10, 2), (ushort)(8 + payload.Length));
        byte[] all = new byte[12 + 8 + payload.Length]; pseudo.CopyTo(all, 0); p.AsSpan(20).CopyTo(all.AsSpan(12));
        uint sum = 0; for (int i = 0; i < all.Length; i += 2) { if (i + 1 < all.Length) sum += BinaryPrimitives.ReadUInt16BigEndian(all.AsSpan(i, 2)); else sum += (uint)(all[i] << 8); }
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16); ushort c = (ushort)~sum; if (c == 0) c = 0xffff;
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(26, 2), c);
        return p;
    }
    private sealed class Capture
    {
        public byte[] Packet = [];
        public L3WinDivertAddress Address;
        public int Length;
        public bool Got;
        public int Error;
    }
    private static Task<Capture> ReceiveOneAsync(L3WinDivert wd) => Task.Run(() =>
    {
        var c = new Capture(); byte[] buffer = new byte[16384];
        if (wd.TryReceive(buffer, out int len, out L3WinDivertAddress addr, out int err))
        { c.Packet = buffer.AsSpan(0, len).ToArray(); c.Address = addr; c.Length = len; c.Got = true; }
        else c.Error = err;
        return c;
    });
    private static async Task<byte[]?> ReadUntilAsync(ITunDevice tun, Func<byte[], bool> match, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout); byte[] buffer = new byte[16384];
        try { while (true) { int n = await tun.ReadPacketAsync(buffer, cts.Token); byte[] p = buffer.AsSpan(0, n).ToArray(); if (match(p)) return p; } }
        catch (OperationCanceledException) { return null; }
    }
    [Fact]
    public async Task Probe_OutboundNetworkLayer_SeesForwardedAndReinjectionEmitsKernelPmtu()
    {
        if (!GateEnabled) return;
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("Probe requires elevation.");
        string dllDirectory = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_DLL_DIR") ?? string.Empty;
        string wintunDll = ResolveWintunDll(); string suffix = Guid.NewGuid().ToString("N")[..8];
        string wanName = "tsl3pww" + suffix, cliName = "tsl3pwc" + suffix;
        IPAddress wanV4 = IPAddress.Parse("1.0.0.1"), wanV6 = IPAddress.Parse("2606:4700:4700::1");
        IPAddress peerV4 = IPAddress.Parse("1.0.0.2"), peerV6 = IPAddress.Parse("2606:4700:4700::2");
        IPAddress leaseV4 = IPAddress.Parse("100.64.10.2"), leaseV6 = IPAddress.Parse("fd00:10::2");
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        ITunDevice? wan = null, cli = null;
        try
        {
            Emit($"MODELO_PROBE_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess}");
            wan = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = wanName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-Probe-Wan", WintunDllPath = wintunDll });
            (uint wanIndex, string wanStatus) = await WaitAdapterAsync(host, wanName);
            await host.DisableAutoconfigAsync(wanIndex, false); await host.DisableAutoconfigAsync(wanIndex, true);
            await host.AddAddressAsync(wanIndex, wanV4, 24); await host.AddAddressAsync(wanIndex, wanV6, 64);
            await WaitConnectedAsync(host, wanIndex);
            await host.SetMtuAsync(wanIndex, false, 1280); await host.SetMtuAsync(wanIndex, true, 1280);
            cli = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = cliName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-Probe-Cli", WintunDllPath = wintunDll });
            (uint cliIndex, _) = await WaitAdapterAsync(host, cliName);
            await host.DisableAutoconfigAsync(cliIndex, false); await host.DisableAutoconfigAsync(cliIndex, true);
            await host.AddAddressAsync(cliIndex, IPAddress.Parse("100.64.10.1"), 24); await host.AddAddressAsync(cliIndex, IPAddress.Parse("fd00:10::1"), 64);
            await WaitConnectedAsync(host, cliIndex);
            await host.SetForwardingAsync(wanIndex, false, true); await host.SetForwardingAsync(wanIndex, true, true);
            await host.SetForwardingAsync(cliIndex, false, true); await host.SetForwardingAsync(cliIndex, true, true);
            IReadOnlyList<L3WindowsIpInterfaceInfo> rows = await host.GetIpInterfacesAsync();
            Emit($"MODELO_PROBE_NET_READY wan='{wanName}' wanIndex={wanIndex} cliIndex={cliIndex} wanStatus='{wanStatus}' wanMtuV4={rows.Single(x => x.InterfaceIndex == wanIndex && !x.Ipv6).NlMtu} wanMtuV6={rows.Single(x => x.InterfaceIndex == wanIndex && x.Ipv6).NlMtu} cliMtuV4={rows.Single(x => x.InterfaceIndex == cliIndex && !x.Ipv6).NlMtu} cliMtuV6={rows.Single(x => x.InterfaceIndex == cliIndex && x.Ipv6).NlMtu}");
            string filter = $"outbound and ifIdx == {wanIndex} and ((ip and ip.SrcAddr >= 100.64.10.0 and ip.SrcAddr <= 100.64.10.255) or (ipv6 and ipv6.SrcAddr >= fd00:10:: and ipv6.SrcAddr <= fd00:10::ffff:ffff:ffff:ffff))";
            Emit("MODELO_PROBE_FILTER " + filter);
            byte[] payload = Encoding.ASCII.GetBytes("probe-payload");
            // --- small IPv6 packet ---
            using (L3WinDivert wd = new(dllDirectory))
            {
                wd.Open(filter, L3WinDivert.LayerNetwork, 0, 0);
                byte[] small = BuildUdpV6(leaseV6, peerV6, 40001, 9001, payload);
                Task<Capture> recvTask = ReceiveOneAsync(wd);
                Task<byte[]?> wanTask = ReadUntilAsync(wan, p => p.Length >= 48 && (p[0] >> 4) == 6 && p[6] == 17, TimeSpan.FromMilliseconds(1500));
                await cli.WritePacketAsync(small);
                Task completed = await Task.WhenAny(recvTask, Task.Delay(1200));
                Capture? cap = completed == recvTask ? await recvTask : null;
                byte[]? wanPacket = await wanTask;
                if (cap is null) { try { wd.Shutdown(L3WinDivert.ShutdownBoth); } catch { } cap = await recvTask; }
                Emit($"MODELO_PROBE_SMALL captured_at_outbound={cap.Got} outboundFlag={(cap.Got ? cap.Address.Outbound.ToString() : "n/a")} ifIdx={(cap.Got ? cap.Address.IfIdx : 0)} wan_saw_unblocked={wanPacket is not null} recv_error={cap.Error}");
                if (cap.Got)
                {
                    Task<byte[]?> wanAfterTask = ReadUntilAsync(wan, p => p.Length >= 48 && (p[0] >> 4) == 6 && p[6] == 17, TimeSpan.FromMilliseconds(1500));
                    bool sent = wd.TrySend(cap.Packet, cap.Length, ref cap.Address, out int sendError);
                    byte[]? wanAfter = await wanAfterTask;
                    Emit($"MODELO_PROBE_SMALL_REINJECT outbound_send_ok={sent} send_error={sendError} wan_saw_after=Falsecheck wan_after_len={(wanAfter?.Length ?? 0)}");
                }
            }
            // --- oversized IPv6 ---
            using (L3WinDivert wd = new(dllDirectory))
            {
                wd.Open(filter, L3WinDivert.LayerNetwork, 0, 0);
                byte[] big = BuildUdpV6(leaseV6, peerV6, 40002, 9001, new byte[1400]);
                Task<Capture> recvTask = ReceiveOneAsync(wd);
                Task<byte[]?> ptbTask = ReadUntilAsync(cli, p => p.Length >= 48 && (p[0] >> 4) == 6 && p[6] == 58 && p[40] == 2 && p[41] == 0, TimeSpan.FromMilliseconds(1500));
                Task<byte[]?> wanTask = ReadUntilAsync(wan, p => p.Length >= 48 && (p[0] >> 4) == 6 && p[6] == 17, TimeSpan.FromMilliseconds(1500));
                await cli.WritePacketAsync(big);
                Task completed = await Task.WhenAny(recvTask, Task.Delay(800));
                Capture? cap = completed == recvTask ? await recvTask : null;
                byte[]? ptbBefore = await ptbTask; byte[]? wanBefore = await wanTask;
                if (cap is null) { try { wd.Shutdown(L3WinDivert.ShutdownBoth); } catch { } cap = await recvTask; }
                Emit($"MODELO_PROBE_BIG_V6 captured_at_outbound={cap.Got} outboundFlag={(cap.Got ? cap.Address.Outbound.ToString() : "n/a")} ifIdx={(cap.Got ? cap.Address.IfIdx : 0)} len={(cap.Got ? cap.Length : 0)} ptb_before_reinject={ptbBefore is not null} wan_before_reinject={wanBefore is not null} recv_error={cap.Error}");
                if (cap.Got)
                {
                    Task<byte[]?> ptbAfterTask = ReadUntilAsync(cli, p => p.Length >= 48 && (p[0] >> 4) == 6 && p[6] == 58 && p[40] == 2 && p[41] == 0, TimeSpan.FromMilliseconds(1500));
                    Task<byte[]?> wanAfterTask = ReadUntilAsync(wan, p => p.Length >= 48 && (p[0] >> 4) == 6 && p[6] == 17, TimeSpan.FromMilliseconds(1500));
                    bool sent = wd.TrySend(cap.Packet, cap.Length, ref cap.Address, out int sendError);
                    byte[]? ptbAfter = await ptbAfterTask; byte[]? wanAfter = await wanAfterTask;
                    Emit($"MODELO_PROBE_BIG_V6_REINJECT outbound_send_ok={sent} send_error={sendError} ptb_after_unchanged_reinject={ptbAfter is not null} wan_after_unchanged_reinject={wanAfter is not null} wan_after_len={(wanAfter?.Length ?? 0)}");
                    if (ptbAfter is not null) Emit($"MODELO_PROBE_BIG_V6_PTB mtu={BinaryPrimitives.ReadUInt32BigEndian(ptbAfter.AsSpan(44, 4))} src={new IPAddress(ptbAfter.AsSpan(8, 16))} dst={new IPAddress(ptbAfter.AsSpan(24, 16))}");
                }
            }
            // --- oversized IPv4 DF ---
            using (L3WinDivert wd = new(dllDirectory))
            {
                wd.Open(filter, L3WinDivert.LayerNetwork, 0, 0);
                byte[] big = BuildUdpV4Df(leaseV4, peerV4, 40003, 9002, new byte[1400]);
                Task<Capture> recvTask = ReceiveOneAsync(wd);
                Task<byte[]?> ptbTask = ReadUntilAsync(cli, p => p.Length >= 28 && (p[0] >> 4) == 4 && p[9] == 1 && p[(p[0] & 0x0f) * 4] == 3 && p[(p[0] & 0x0f) * 4 + 1] == 4, TimeSpan.FromMilliseconds(1500));
                Task<byte[]?> wanTask = ReadUntilAsync(wan, p => p.Length >= 20 && (p[0] >> 4) == 4 && p[9] == 17, TimeSpan.FromMilliseconds(1500));
                await cli.WritePacketAsync(big);
                Task completed = await Task.WhenAny(recvTask, Task.Delay(800));
                Capture? cap = completed == recvTask ? await recvTask : null;
                byte[]? ptbBefore = await ptbTask; byte[]? wanBefore = await wanTask;
                if (cap is null) { try { wd.Shutdown(L3WinDivert.ShutdownBoth); } catch { } cap = await recvTask; }
                Emit($"MODELO_PROBE_BIG_V4DF captured_at_outbound={cap.Got} outboundFlag={(cap.Got ? cap.Address.Outbound.ToString() : "n/a")} len={(cap.Got ? cap.Length : 0)} fragneeded_before_reinject={ptbBefore is not null} wan_before_reinject={wanBefore is not null} recv_error={cap.Error}");
                if (cap.Got)
                {
                    Task<byte[]?> ptbAfterTask = ReadUntilAsync(cli, p => p.Length >= 28 && (p[0] >> 4) == 4 && p[9] == 1 && p[(p[0] & 0x0f) * 4] == 3 && p[(p[0] & 0x0f) * 4 + 1] == 4, TimeSpan.FromMilliseconds(1500));
                    Task<byte[]?> wanAfterTask = ReadUntilAsync(wan, p => p.Length >= 20 && (p[0] >> 4) == 4 && p[9] == 17, TimeSpan.FromMilliseconds(1500));
                    bool sent = wd.TrySend(cap.Packet, cap.Length, ref cap.Address, out int sendError);
                    byte[]? ptbAfter = await ptbAfterTask; byte[]? wanAfter = await wanAfterTask;
                    Emit($"MODELO_PROBE_BIG_V4DF_REINJECT outbound_send_ok={sent} send_error={sendError} fragneeded_after_unchanged_reinject={ptbAfter is not null} wan_after_unchanged_reinject={wanAfter is not null} wan_after_len={(wanAfter?.Length ?? 0)}");
                    if (ptbAfter is not null) { int l4 = (ptbAfter[0] & 0x0f) * 4; Emit($"MODELO_PROBE_BIG_V4DF_FRAGNEEDED mtu={BinaryPrimitives.ReadUInt16BigEndian(ptbAfter.AsSpan(l4 + 6, 2))} src={new IPAddress(ptbAfter.AsSpan(12, 4))} dst={new IPAddress(ptbAfter.AsSpan(16, 4))}"); }
                }
            }
            Emit("MODELO_PROBE_DONE");
        }
        finally
        {
            if (cli is not null) { try { await cli.DisposeAsync(); } catch (Exception) { } }
            if (wan is not null) { try { await wan.DisposeAsync(); } catch (Exception) { } }
        }
    }

    private static bool IsIcmpv6Ptb(byte[] p) => p.Length >= 48 && (p[0] >> 4) == 6 && p[6] == 58 && p[40] == 2 && p[41] == 0;
    private static bool IsFragNeededV4(byte[] p) => p.Length >= 28 && (p[0] >> 4) == 4 && p[9] == 1 && p[(p[0] & 0x0f) * 4] == 3 && p[(p[0] & 0x0f) * 4 + 1] == 4;
    private static bool IsUdpV6From(byte[] p, ushort port) => p.Length >= 48 && (p[0] >> 4) == 6 && p[6] == 17 && BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(42, 2)) == port;
    private static bool IsUdpV4From(byte[] p, ushort port) => p.Length >= 28 && (p[0] >> 4) == 4 && p[9] == 17 && ((p[0] & 0x0f) * 4) + 4 <= p.Length && BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan((p[0] & 0x0f) * 4, 2)) == port;
    private static byte[] BuildUdpV4NoDf(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[] payload)
    {
        byte[] p = BuildUdpV4Df(source, destination, sourcePort, destinationPort, payload);
        p[6] = 0; BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(10, 2), 0);
        uint h = 0; for (int i = 0; i < 20; i += 2) h += BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(i, 2));
        while ((h >> 16) != 0) h = (h & 0xffff) + (h >> 16);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(10, 2), (ushort)~h);
        return p;
    }
    private static async Task DrainTunAsync(ITunDevice tun, int ms)
    {
        using var cts = new CancellationTokenSource(ms); byte[] b = new byte[16384];
        try { while (true) _ = await tun.ReadPacketAsync(b, cts.Token); } catch (OperationCanceledException) { }
    }
    private static async Task<List<byte[]>> CollectTunAsync(ITunDevice tun, Func<byte[], bool> match, int max, int ms)
    {
        var list = new List<byte[]>(); using var cts = new CancellationTokenSource(ms); byte[] b = new byte[16384];
        try { while (list.Count < max) { int n = await tun.ReadPacketAsync(b, cts.Token); byte[] p = b.AsSpan(0, n).ToArray(); if (match(p)) list.Add(p); } }
        catch (OperationCanceledException) { }
        return list;
    }
    [Fact]
    public async Task Probe2_NetworkLayerCaptureVariants_AndOutboundInjectionKernelMtu()
    {
        if (!GateEnabled) return;
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("Probe requires elevation.");
        string dllDirectory = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_DLL_DIR") ?? string.Empty;
        string wintunDll = ResolveWintunDll(); string suffix = Guid.NewGuid().ToString("N")[..8];
        string wanName = "tsl3p2w" + suffix, cliName = "tsl3p2c" + suffix;
        IPAddress wanV4 = IPAddress.Parse("1.0.0.1"), wanV6 = IPAddress.Parse("2606:4700:4700::1");
        IPAddress peerV4 = IPAddress.Parse("1.0.0.2"), peerV6 = IPAddress.Parse("2606:4700:4700::2");
        IPAddress leaseV4 = IPAddress.Parse("100.64.10.2"), leaseV6 = IPAddress.Parse("fd00:10::2");
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        ITunDevice? wan = null, cli = null;
        try
        {
            Emit($"MODELO2_PROBE_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess}");
            wan = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = wanName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-Probe2-Wan", WintunDllPath = wintunDll });
            (uint wanIndex, _) = await WaitAdapterAsync(host, wanName);
            await host.DisableAutoconfigAsync(wanIndex, false); await host.DisableAutoconfigAsync(wanIndex, true);
            await host.AddAddressAsync(wanIndex, wanV4, 24); await host.AddAddressAsync(wanIndex, wanV6, 64);
            await WaitConnectedAsync(host, wanIndex);
            await host.SetMtuAsync(wanIndex, false, 1280); await host.SetMtuAsync(wanIndex, true, 1280);
            cli = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = cliName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-Probe2-Cli", WintunDllPath = wintunDll });
            (uint cliIndex, _) = await WaitAdapterAsync(host, cliName);
            await host.DisableAutoconfigAsync(cliIndex, false); await host.DisableAutoconfigAsync(cliIndex, true);
            await host.AddAddressAsync(cliIndex, IPAddress.Parse("100.64.10.1"), 24); await host.AddAddressAsync(cliIndex, IPAddress.Parse("fd00:10::1"), 64);
            await WaitConnectedAsync(host, cliIndex);
            await host.SetMtuAsync(cliIndex, false, 1500); await host.SetMtuAsync(cliIndex, true, 1500);
            await host.SetForwardingAsync(wanIndex, false, true); await host.SetForwardingAsync(wanIndex, true, true);
            await host.SetForwardingAsync(cliIndex, false, true); await host.SetForwardingAsync(cliIndex, true, true);
            Emit($"MODELO2_NET_READY wanIndex={wanIndex} cliIndex={cliIndex}");
            byte[] payload = Encoding.ASCII.GetBytes("probe2-payload");
            // Host-originated outbound sanity: NETWORK + outbound captures packets generated by the local host stack.
            using (L3WinDivert sniff = new(dllDirectory))
            {
                sniff.Open("outbound", L3WinDivert.LayerNetwork, 0, 1);
                Task<Capture> recv = ReceiveOneAsync(sniff);
                using (Socket s = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
                {
                    s.Bind(new IPEndPoint(wanV4, 45678)); _ = s.SendTo(new byte[] { 1, 2, 3, 4 }, new IPEndPoint(peerV4, 9999));
                }
                Capture? c = await Task.WhenAny(recv, Task.Delay(1200)) == recv ? await recv : null;
                if (c is null) { try { sniff.Shutdown(L3WinDivert.ShutdownBoth); } catch { } c = await recv; }
                Emit($"MODELO2_HOST_ORIGINATED_OUTBOUND captured={c.Got} outbound={(c.Got ? c.Address.Outbound.ToString() : "n/a")} ifIdx={(c.Got ? c.Address.IfIdx : 0)} len={c.Length} error={c.Error}");
            }
            await DrainTunAsync(wan, 150);
            // Forwarded packets probed with several NETWORK-layer filter variants (sniff handles never block).
            string poolTerm = "((ip and ip.SrcAddr >= 100.64.10.0 and ip.SrcAddr <= 100.64.10.255) or (ipv6 and ipv6.SrcAddr >= fd00:10:: and ipv6.SrcAddr <= fd00:10::ffff:ffff:ffff:ffff))";
            (string Label, string Filter)[] variants =
            [
                ("ifidx_pool_src_no_outbound", $"ifIdx == {wanIndex} and {poolTerm}"),
                ("pool_src_only", poolTerm),
                ("outbound_pool_src_no_ifidx", $"outbound and {poolTerm}"),
            ];
            foreach ((string label, string filter) in variants)
            {
                using L3WinDivert sniff = new(dllDirectory);
                sniff.Open(filter, L3WinDivert.LayerNetwork, 0, 1);
                Task<Capture> recv = ReceiveOneAsync(sniff);
                await cli.WritePacketAsync(BuildUdpV6(leaseV6, peerV6, 40011, 9001, payload));
                Capture? c = await Task.WhenAny(recv, Task.Delay(900)) == recv ? await recv : null;
                if (c is null) { try { sniff.Shutdown(L3WinDivert.ShutdownBoth); } catch { } c = await recv; }
                Emit($"MODELO2_FORWARDED_CAPTURE variant={label} captured={c.Got} outbound={(c.Got ? c.Address.Outbound.ToString() : "n/a")} ifIdx={(c.Got ? c.Address.IfIdx : 0)} len={c.Length} error={c.Error} filter='{filter}'");
                await DrainTunAsync(wan, 200); await DrainTunAsync(cli, 100);
            }
            // Outbound NETWORK-layer injection: does Windows evaluate egress MTU/PMTU/fragmentation for injected packets?
            using (L3WinDivert send = new(dllDirectory))
            {
                send.Open("false", L3WinDivert.LayerNetwork, 10, 8);
                L3WinDivertAddress v6Addr = new() { Flags = (1u << 17) | (1u << 20) };
                Task<byte[]?> wanSmallTask = ReadUntilAsync(wan, p => IsUdpV6From(p, 40021), TimeSpan.FromMilliseconds(1500));
                byte[] small = BuildUdpV6(leaseV6, peerV6, 40021, 9001, payload);
                bool smallOk = send.TrySend(small, small.Length, ref v6Addr, out int smallErr);
                byte[]? wanSmall = await wanSmallTask;
                Emit($"MODELO2_INJECT_SMALL_V6 send_ok={smallOk} error={smallErr} wan_saw={wanSmall is not null} wan_len={wanSmall?.Length ?? 0} src={(wanSmall is not null ? new IPAddress(wanSmall.AsSpan(8, 16)).ToString() : "n/a")} dst={(wanSmall is not null ? new IPAddress(wanSmall.AsSpan(24, 16)).ToString() : "n/a")}");
                await DrainTunAsync(wan, 100);
                Task<byte[]?> ptbTask = ReadUntilAsync(cli, IsIcmpv6Ptb, TimeSpan.FromMilliseconds(1800));
                Task<byte[]?> wanBigTask = ReadUntilAsync(wan, p => IsUdpV6From(p, 40022), TimeSpan.FromMilliseconds(1800));
                byte[] big = BuildUdpV6(leaseV6, peerV6, 40022, 9001, new byte[1400]);
                bool bigOk = send.TrySend(big, big.Length, ref v6Addr, out int bigErr);
                byte[]? ptb = await ptbTask; byte[]? wanBig = await wanBigTask;
                string ptbSrc = ptb is not null && ptb.Length >= 48 ? new IPAddress(ptb.AsSpan(8, 16)).ToString() : "n/a";
                string ptbDst = ptb is not null && ptb.Length >= 48 ? new IPAddress(ptb.AsSpan(24, 16)).ToString() : "n/a";
                uint ptbMtu = ptb is not null && ptb.Length >= 48 ? BinaryPrimitives.ReadUInt32BigEndian(ptb.AsSpan(44, 4)) : 0;
                Emit($"MODELO2_INJECT_BIG_V6 send_ok={bigOk} error={bigErr} ptb_received={ptb is not null} ptb_mtu={ptbMtu} ptb_src={ptbSrc} ptb_dst={ptbDst} ptb_dst_is_lease={ptbDst == leaseV6.ToString()} wan_saw={wanBig is not null} wan_len={wanBig?.Length ?? 0}");
                await DrainTunAsync(wan, 100); await DrainTunAsync(cli, 100);
                L3WinDivertAddress v4Addr = new() { Flags = (1u << 17) };
                Task<byte[]?> fragTask = ReadUntilAsync(cli, IsFragNeededV4, TimeSpan.FromMilliseconds(1800));
                Task<byte[]?> wanBig4Task = ReadUntilAsync(wan, p => IsUdpV4From(p, 40023), TimeSpan.FromMilliseconds(1800));
                byte[] big4 = BuildUdpV4Df(leaseV4, peerV4, 40023, 9002, new byte[1400]);
                bool big4Ok = send.TrySend(big4, big4.Length, ref v4Addr, out int big4Err);
                byte[]? frag = await fragTask; byte[]? wanBig4 = await wanBig4Task;
                int l4 = frag is not null && frag.Length >= 28 ? (frag[0] & 0x0f) * 4 : 0;
                string fragSrc = frag is not null && frag.Length >= 28 ? new IPAddress(frag.AsSpan(12, 4)).ToString() : "n/a";
                string fragDst = frag is not null && frag.Length >= 28 ? new IPAddress(frag.AsSpan(16, 4)).ToString() : "n/a";
                ushort fragMtu = frag is not null && frag.Length >= l4 + 8 ? BinaryPrimitives.ReadUInt16BigEndian(frag.AsSpan(l4 + 6, 2)) : (ushort)0;
                Emit($"MODELO2_INJECT_BIG_V4DF send_ok={big4Ok} error={big4Err} fragneeded_received={frag is not null} fragneeded_mtu={fragMtu} fragneeded_src={fragSrc} fragneeded_dst={fragDst} fragneeded_dst_is_lease={fragDst == leaseV4.ToString()} wan_saw={wanBig4 is not null} wan_len={wanBig4?.Length ?? 0}");
                await DrainTunAsync(wan, 100); await DrainTunAsync(cli, 100);
                Task<List<byte[]>> fragsTask = CollectTunAsync(wan, p => p.Length >= 20 && (p[0] >> 4) == 4 && p[9] == 17 && new IPAddress(p.AsSpan(12, 4)).Equals(leaseV4), 2, 1800);
                byte[] bigNoDf = BuildUdpV4NoDf(leaseV4, peerV4, 40024, 9002, new byte[1400]);
                bool noDfOk = send.TrySend(bigNoDf, bigNoDf.Length, ref v4Addr, out int noDfErr);
                List<byte[]> frags = await fragsTask;
                string fragDesc = string.Join(",", frags.Select(p => $"len={p.Length}:off={(BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(6, 2)) & 0x1fff) * 8}:mf={((BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(6, 2)) & 0x2000) != 0)}"));
                Emit($"MODELO2_INJECT_BIG_V4_NODF send_ok={noDfOk} error={noDfErr} wan_fragments={frags.Count} [{fragDesc}]");
            }
            Emit("MODELO2_PROBE_DONE");
        }
        finally
        {
            if (cli is not null) { try { await cli.DisposeAsync(); } catch (Exception) { } }
            if (wan is not null) { try { await wan.DisposeAsync(); } catch (Exception) { } }
        }
    }

    private static string DescribePacket(byte[] p)
    {
        if (p.Length == 0) return "empty";
        int version = p[0] >> 4;
        if (version == 4 && p.Length >= 20)
        {
            int ihl = (p[0] & 0x0f) * 4; byte proto = p[9];
            string src = new IPAddress(p.AsSpan(12, 4)).ToString(), dst = new IPAddress(p.AsSpan(16, 4)).ToString();
            string extra = proto switch
            {
                1 when p.Length >= ihl + 2 => "icmpType=" + p[ihl] + " code=" + p[ihl + 1],
                6 or 17 when p.Length >= ihl + 4 => "sport=" + BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(ihl, 2)) + " dport=" + BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(ihl + 2, 2)),
                _ => "",
            };
            return "v4 len=" + p.Length + " ihl=" + ihl + " proto=" + proto + " src=" + src + " dst=" + dst + " " + extra;
        }
        if (version == 6 && p.Length >= 40)
        {
            byte proto = p[6]; string src = new IPAddress(p.AsSpan(8, 16)).ToString(), dst = new IPAddress(p.AsSpan(24, 16)).ToString();
            string extra = proto switch
            {
                58 when p.Length >= 42 => "icmpv6Type=" + p[40] + " code=" + p[41],
                6 or 17 when p.Length >= 44 => "sport=" + BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(40, 2)) + " dport=" + BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(42, 2)),
                _ => "",
            };
            return "v6 len=" + p.Length + " next=" + proto + " src=" + src + " dst=" + dst + " " + extra;
        }
        return "unknown len=" + p.Length + " first=0x" + p[0].ToString("x2");
    }
    private static async Task<List<Capture>> ReceiveAvailableAsync(L3WinDivert wd, int max, int totalMs)
    {
        var list = new List<Capture>(); long start = Environment.TickCount64;
        while (list.Count < max)
        {
            int remain = totalMs - (int)(Environment.TickCount64 - start);
            if (remain <= 0) break;
            Task<Capture> recv = ReceiveOneAsync(wd);
            Capture? c = await Task.WhenAny(recv, Task.Delay(remain)) == recv ? await recv : null;
            if (c is null) { try { wd.Shutdown(L3WinDivert.ShutdownBoth); } catch { } c = await recv; break; }
            if (!c.Got) break;
            list.Add(c);
        }
        return list;
    }
    [Fact]
    public async Task Probe3_ForwardInjectionMtu_NetworkInjectionIpv6_AndSniffDecode()
    {
        if (!GateEnabled) return;
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("Probe requires elevation.");
        string dllDirectory = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_DLL_DIR") ?? string.Empty;
        string wintunDll = ResolveWintunDll(); string suffix = Guid.NewGuid().ToString("N")[..8];
        string wanName = "tsl3p3w" + suffix, cliName = "tsl3p3c" + suffix;
        IPAddress wanV4 = IPAddress.Parse("1.0.0.1"), wanV6 = IPAddress.Parse("2606:4700:4700::1");
        IPAddress peerV4 = IPAddress.Parse("1.0.0.2"), peerV6 = IPAddress.Parse("2606:4700:4700::2");
        IPAddress leaseV4 = IPAddress.Parse("100.64.10.2"), leaseV6 = IPAddress.Parse("fd00:10::2");
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        ITunDevice? wan = null, cli = null;
        try
        {
            Emit($"MODELO3_PROBE_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess}");
            wan = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = wanName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-Probe3-Wan", WintunDllPath = wintunDll });
            (uint wanIndex, _) = await WaitAdapterAsync(host, wanName);
            await host.DisableAutoconfigAsync(wanIndex, false); await host.DisableAutoconfigAsync(wanIndex, true);
            await host.AddAddressAsync(wanIndex, wanV4, 24); await host.AddAddressAsync(wanIndex, wanV6, 64);
            await WaitConnectedAsync(host, wanIndex);
            await host.SetMtuAsync(wanIndex, false, 1280); await host.SetMtuAsync(wanIndex, true, 1280);
            cli = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = cliName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-Probe3-Cli", WintunDllPath = wintunDll });
            (uint cliIndex, _) = await WaitAdapterAsync(host, cliName);
            await host.DisableAutoconfigAsync(cliIndex, false); await host.DisableAutoconfigAsync(cliIndex, true);
            await host.AddAddressAsync(cliIndex, IPAddress.Parse("100.64.10.1"), 24); await host.AddAddressAsync(cliIndex, IPAddress.Parse("fd00:10::1"), 64);
            await WaitConnectedAsync(host, cliIndex);
            await host.SetMtuAsync(cliIndex, false, 1500); await host.SetMtuAsync(cliIndex, true, 1500);
            await host.SetForwardingAsync(wanIndex, false, true); await host.SetForwardingAsync(wanIndex, true, true);
            await host.SetForwardingAsync(cliIndex, false, true); await host.SetForwardingAsync(cliIndex, true, true);
            Emit($"MODELO3_NET_READY wanIndex={wanIndex} cliIndex={cliIndex}");
            byte[] payload = Encoding.ASCII.GetBytes("probe3-payload");
            await DrainTunAsync(wan, 150); await DrainTunAsync(cli, 150);
            // A) Decode what NETWORK-layer sniff handles see for lease-sourced traffic and gateway/lease ND.
            using (L3WinDivert sniffNd = new(dllDirectory))
            {
                sniffNd.Open("ipv6 and (ipv6.SrcAddr == fd00:10::2 or ipv6.DstAddr == fd00:10::2 or ipv6.SrcAddr == fd00:10::1 or ipv6.DstAddr == fd00:10::1)", L3WinDivert.LayerNetwork, 0, 1);
                await cli.WritePacketAsync(BuildUdpV6(leaseV6, peerV6, 40031, 9001, payload));
                List<Capture> caps = await ReceiveAvailableAsync(sniffNd, 12, 900);
                Emit($"MODELO3_NETWORK_SNIFF_LEASE_ND count={caps.Count}");
                int idx = 0; foreach (Capture c in caps) Emit($"MODELO3_NETWORK_SNIFF_LEASE_ND[{idx++}] outbound={c.Address.Outbound} ifIdx={c.Address.IfIdx} pkt={DescribePacket(c.Packet)}");
            }
            await DrainTunAsync(wan, 150);
            using (L3WinDivert sniffLease = new(dllDirectory))
            {
                sniffLease.Open("ip.SrcAddr == 100.64.10.2 or ipv6.SrcAddr == fd00:10::2", L3WinDivert.LayerNetwork, 0, 1);
                await cli.WritePacketAsync(BuildUdpV4Df(leaseV4, peerV4, 40032, 9002, payload));
                await cli.WritePacketAsync(BuildUdpV6(leaseV6, peerV6, 40033, 9001, payload));
                List<Capture> caps = await ReceiveAvailableAsync(sniffLease, 8, 900);
                Emit($"MODELO3_NETWORK_SNIFF_LEASE_SRC count={caps.Count}");
                int idx = 0; foreach (Capture c in caps) Emit($"MODELO3_NETWORK_SNIFF_LEASE_SRC[{idx++}] outbound={c.Address.Outbound} ifIdx={c.Address.IfIdx} pkt={DescribePacket(c.Packet)}");
            }
            await DrainTunAsync(wan, 150);
            // B) FORWARD-layer injection with original lease source: does kernel generate PTB/FragNeeded and does WAN see the packet?
            using (L3WinDivert fwd = new(dllDirectory))
            {
                fwd.Open("false", L3WinDivert.LayerNetworkForward, 10, 8);
                L3WinDivertAddress fwdV6 = new() { Flags = (1u << 17) | (1u << 20), IfIdx = wanIndex };
                Task<byte[]?> wanSmall6 = ReadUntilAsync(wan, p => IsUdpV6From(p, 40041), TimeSpan.FromMilliseconds(1500));
                byte[] pSmall6 = BuildUdpV6(leaseV6, peerV6, 40041, 9001, payload);
                bool s6ok = fwd.TrySend(pSmall6, pSmall6.Length, ref fwdV6, out int s6err);
                byte[]? wSmall6 = await wanSmall6;
                Emit($"MODELO3_FWD_INJECT_SMALL_V6 send_ok={s6ok} error={s6err} wan_saw={wSmall6 is not null} pkt={(wSmall6 is not null ? DescribePacket(wSmall6) : "n/a")}");
                Task<byte[]?> ptbTask = ReadUntilAsync(cli, IsIcmpv6Ptb, TimeSpan.FromMilliseconds(1800));
                Task<byte[]?> wanBig6Task = ReadUntilAsync(wan, p => IsUdpV6From(p, 40042), TimeSpan.FromMilliseconds(1800));
                byte[] pBig6 = BuildUdpV6(leaseV6, peerV6, 40042, 9001, new byte[1400]);
                fwd.TrySend(pBig6, pBig6.Length, ref fwdV6, out int b6err);
                byte[]? ptb = await ptbTask; byte[]? wBig6 = await wanBig6Task;
                Emit($"MODELO3_FWD_INJECT_BIG_V6 send_error={b6err} ptb_received={ptb is not null} ptb_pkt={(ptb is not null ? DescribePacket(ptb) : "n/a")} ptb_mtu={(ptb is not null && ptb.Length >= 48 ? BinaryPrimitives.ReadUInt32BigEndian(ptb.AsSpan(44, 4)) : 0)} ptb_dst_is_lease={(ptb is not null && ptb.Length >= 48 && new IPAddress(ptb.AsSpan(24, 16)).Equals(leaseV6))} wan_saw={wBig6 is not null} pkt={(wBig6 is not null ? DescribePacket(wBig6) : "n/a")}");
                await DrainTunAsync(cli, 100);
                L3WinDivertAddress fwdV4 = new() { Flags = (1u << 17), IfIdx = wanIndex };
                Task<byte[]?> fnTask = ReadUntilAsync(cli, IsFragNeededV4, TimeSpan.FromMilliseconds(1800));
                Task<byte[]?> wanBig4Task = ReadUntilAsync(wan, p => IsUdpV4From(p, 40043), TimeSpan.FromMilliseconds(1800));
                byte[] pBig4 = BuildUdpV4Df(leaseV4, peerV4, 40043, 9002, new byte[1400]);
                fwd.TrySend(pBig4, pBig4.Length, ref fwdV4, out int b4err);
                byte[]? fn = await fnTask; byte[]? wBig4 = await wanBig4Task;
                int fnL4 = fn is not null && fn.Length >= 28 ? (fn[0] & 0x0f) * 4 : 0;
                Emit($"MODELO3_FWD_INJECT_BIG_V4DF send_error={b4err} fragneeded_received={fn is not null} fn_pkt={(fn is not null ? DescribePacket(fn) : "n/a")} fn_mtu={(fn is not null && fn.Length >= fnL4 + 8 ? BinaryPrimitives.ReadUInt16BigEndian(fn.AsSpan(fnL4 + 6, 2)) : 0)} fn_dst_is_lease={(fn is not null && fn.Length >= 20 && new IPAddress(fn.AsSpan(16, 4)).Equals(leaseV4))} wan_saw={wBig4 is not null} pkt={(wBig4 is not null ? DescribePacket(wBig4) : "n/a")}");
                await DrainTunAsync(cli, 100);
                Task<byte[]?> wanSmall4Task = ReadUntilAsync(wan, p => IsUdpV4From(p, 40044), TimeSpan.FromMilliseconds(1500));
                byte[] pSmall4 = BuildUdpV4Df(leaseV4, peerV4, 40044, 9002, payload);
                fwd.TrySend(pSmall4, pSmall4.Length, ref fwdV4, out int s4err);
                byte[]? wSmall4 = await wanSmall4Task;
                Emit($"MODELO3_FWD_INJECT_SMALL_V4 send_error={s4err} wan_saw={wSmall4 is not null} pkt={(wSmall4 is not null ? DescribePacket(wSmall4) : "n/a")}");
            }
            await DrainTunAsync(wan, 150); await DrainTunAsync(cli, 150);
            // C) NETWORK outbound injection diagnostics.
            using (L3WinDivert sniffV6 = new(dllDirectory))
            using (L3WinDivert send = new(dllDirectory))
            {
                sniffV6.Open("(ip and ip.SrcAddr == 100.64.10.2) or (ip and ip.SrcAddr == 1.0.0.1) or (ipv6 and ipv6.SrcAddr == fd00:10::2) or (ipv6 and ipv6.SrcAddr == 2606:4700:4700::1)", L3WinDivert.LayerNetwork, 0, 1);
                send.Open("false", L3WinDivert.LayerNetwork, 10, 8);
                L3WinDivertAddress v6Addr = new() { Flags = (1u << 17) | (1u << 20) };
                Task<byte[]?> wan51 = ReadUntilAsync(wan, p => IsUdpV6From(p, 40051), TimeSpan.FromMilliseconds(1200));
                byte[] p51 = BuildUdpV6(leaseV6, peerV6, 40051, 9001, payload);
                send.TrySend(p51, p51.Length, ref v6Addr, out int e51);
                byte[]? w51 = await wan51;
                List<Capture> caps = await ReceiveAvailableAsync(sniffV6, 16, 700);
                Emit($"MODELO3_NET_INJECT_V6_LEASE_SRC send_error={e51} wan_saw={w51 is not null} pkt={(w51 is not null ? DescribePacket(w51) : "n/a")} sniff_count={caps.Count}");
                int idx = 0; foreach (Capture c in caps) Emit($"MODELO3_NET_INJECT_V6_SNIFF[{idx++}] outbound={c.Address.Outbound} ifIdx={c.Address.IfIdx} pkt={DescribePacket(c.Packet)}");
                await DrainTunAsync(wan, 100);
                Task<byte[]?> wan52 = ReadUntilAsync(wan, p => IsUdpV6From(p, 40052), TimeSpan.FromMilliseconds(1200));
                byte[] p52 = BuildUdpV6(wanV6, peerV6, 40052, 9001, payload);
                send.TrySend(p52, p52.Length, ref v6Addr, out int e52);
                byte[]? w52 = await wan52;
                Emit($"MODELO3_NET_INJECT_V6_LOCAL_SRC send_error={e52} wan_saw={w52 is not null} pkt={(w52 is not null ? DescribePacket(w52) : "n/a")}");
                await DrainTunAsync(wan, 100);
                L3WinDivertAddress v6If = new() { Flags = (1u << 17) | (1u << 20), IfIdx = wanIndex };
                Task<byte[]?> wan54 = ReadUntilAsync(wan, p => IsUdpV6From(p, 40054), TimeSpan.FromMilliseconds(1200));
                byte[] p54 = BuildUdpV6(leaseV6, peerV6, 40054, 9001, payload);
                send.TrySend(p54, p54.Length, ref v6If, out int e54);
                byte[]? w54 = await wan54;
                Emit($"MODELO3_NET_INJECT_V6_LEASE_SRC_IFIDX send_error={e54} wan_saw={w54 is not null} pkt={(w54 is not null ? DescribePacket(w54) : "n/a")}");
                await DrainTunAsync(wan, 100);
                L3WinDivertAddress v4Addr = new() { Flags = (1u << 17) };
                Task<byte[]?> wan53 = ReadUntilAsync(wan, p => IsUdpV4From(p, 40053), TimeSpan.FromMilliseconds(1200));
                byte[] p53 = BuildUdpV4Df(leaseV4, peerV4, 40053, 9002, payload);
                send.TrySend(p53, p53.Length, ref v4Addr, out int e53);
                byte[]? w53 = await wan53;
                Emit($"MODELO3_NET_INJECT_V4_LEASE_SRC send_error={e53} wan_saw={w53 is not null} pkt={(w53 is not null ? DescribePacket(w53) : "n/a")}");
            }
            Emit("MODELO3_PROBE_DONE");
        }
        finally
        {
            if (cli is not null) { try { await cli.DisposeAsync(); } catch (Exception) { } }
            if (wan is not null) { try { await wan.DisposeAsync(); } catch (Exception) { } }
        }
    }

    [Fact]
    public async Task Probe4_CaptureKernelPmtuAndReinjectToTun_AndTranslatedNonDfFragmentation()
    {
        if (!GateEnabled) return;
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("Probe requires elevation.");
        string dllDirectory = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_DLL_DIR") ?? string.Empty;
        string wintunDll = ResolveWintunDll(); string suffix = Guid.NewGuid().ToString("N")[..8];
        string wanName = "tsl3p4w" + suffix, cliName = "tsl3p4c" + suffix;
        IPAddress wanV4 = IPAddress.Parse("1.0.0.1"), wanV6 = IPAddress.Parse("2606:4700:4700::1");
        IPAddress peerV4 = IPAddress.Parse("1.0.0.2"), peerV6 = IPAddress.Parse("2606:4700:4700::2");
        IPAddress leaseV4 = IPAddress.Parse("100.64.10.2"), leaseV6 = IPAddress.Parse("fd00:10::2");
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        ITunDevice? wan = null, cli = null;
        try
        {
            Emit($"MODELO4_PROBE_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess}");
            wan = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = wanName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-Probe4-Wan", WintunDllPath = wintunDll });
            (uint wanIndex, _) = await WaitAdapterAsync(host, wanName);
            await host.DisableAutoconfigAsync(wanIndex, false); await host.DisableAutoconfigAsync(wanIndex, true);
            await host.AddAddressAsync(wanIndex, wanV4, 24); await host.AddAddressAsync(wanIndex, wanV6, 64);
            await WaitConnectedAsync(host, wanIndex);
            await host.SetMtuAsync(wanIndex, false, 1280); await host.SetMtuAsync(wanIndex, true, 1280);
            cli = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = cliName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-Probe4-Cli", WintunDllPath = wintunDll });
            (uint cliIndex, _) = await WaitAdapterAsync(host, cliName);
            await host.DisableAutoconfigAsync(cliIndex, false); await host.DisableAutoconfigAsync(cliIndex, true);
            await host.AddAddressAsync(cliIndex, IPAddress.Parse("100.64.10.1"), 24); await host.AddAddressAsync(cliIndex, IPAddress.Parse("fd00:10::1"), 64);
            await WaitConnectedAsync(host, cliIndex);
            await host.SetMtuAsync(cliIndex, false, 1500); await host.SetMtuAsync(cliIndex, true, 1500);
            await host.SetForwardingAsync(wanIndex, false, true); await host.SetForwardingAsync(wanIndex, true, true);
            await host.SetForwardingAsync(cliIndex, false, true); await host.SetForwardingAsync(cliIndex, true, true);
            Emit($"MODELO4_NET_READY wanIndex={wanIndex} cliIndex={cliIndex}");
            byte[] payload = Encoding.ASCII.GetBytes("probe4-payload");
            await DrainTunAsync(wan, 200); await DrainTunAsync(cli, 200);
            // Forward-layer capture of kernel-generated PTB/FragNeeded, then reinject to client TUN.
            using (L3WinDivert cap = new(dllDirectory))
            using (L3WinDivert sendFwd = new(dllDirectory))
            {
                string capFilter = "(ip and ip.DstAddr >= 100.64.10.0 and ip.DstAddr <= 100.64.10.255 and icmp.Type == 3 and icmp.Code == 4) or (ipv6 and ipv6.DstAddr >= fd00:10:: and ipv6.DstAddr <= fd00:10::ffff:ffff:ffff:ffff and icmpv6.Type == 2)";
                cap.Open(capFilter, L3WinDivert.LayerNetworkForward, 0, 0);
                sendFwd.Open("false", L3WinDivert.LayerNetworkForward, 10, 8);
                L3WinDivertAddress sendV6 = new() { Flags = (1u << 17) | (1u << 20), IfIdx = wanIndex };
                L3WinDivertAddress sendV4 = new() { Flags = (1u << 17), IfIdx = wanIndex };
                Task<Capture> ptbRecv = ReceiveOneAsync(cap);
                byte[] p6 = BuildUdpV6(leaseV6, peerV6, 40062, 9001, new byte[1400]);
                bool s6 = sendFwd.TrySend(p6, p6.Length, ref sendV6, out int e6);
                Capture? ptbCap = await Task.WhenAny(ptbRecv, Task.Delay(1500)) == ptbRecv ? await ptbRecv : null;
                if (ptbCap is null) { try { cap.Shutdown(L3WinDivert.ShutdownBoth); } catch { } ptbCap = await ptbRecv; }
                Emit($"MODELO4_FWD_CAPTURE_PTB send_ok={s6} error={e6} captured={ptbCap.Got} ifidx={(ptbCap.Got ? ptbCap.Address.IfIdx : 0)} pkt={(ptbCap.Got ? DescribePacket(ptbCap.Packet) : "n/a")} errorcode={ptbCap.Error}");
                if (ptbCap.Got)
                {
                    Task<byte[]?> cliPtb = ReadUntilAsync(cli, IsIcmpv6Ptb, TimeSpan.FromMilliseconds(1500));
                    L3WinDivertAddress toTun6 = new() { Flags = (1u << 17) | (1u << 20), IfIdx = cliIndex };
                    bool reinj = cap.TrySend(ptbCap.Packet, ptbCap.Length, ref toTun6, out int re);
                    byte[]? got = await cliPtb;
                    Emit($"MODELO4_REINJECT_PTB reinject_ok={reinj} error={re} cli_ptb={got is not null} pkt={(got is not null ? DescribePacket(got) : "n/a")}");
                }
            }
            using (L3WinDivert cap = new(dllDirectory))
            using (L3WinDivert sendFwd = new(dllDirectory))
            {
                string capFilter = "ip and ip.DstAddr >= 100.64.10.0 and ip.DstAddr <= 100.64.10.255 and icmp.Type == 3 and icmp.Code == 4";
                cap.Open(capFilter, L3WinDivert.LayerNetworkForward, 0, 0);
                sendFwd.Open("false", L3WinDivert.LayerNetworkForward, 10, 8);
                L3WinDivertAddress sendV4 = new() { Flags = (1u << 17), IfIdx = wanIndex };
                Task<Capture> fnRecv = ReceiveOneAsync(cap);
                byte[] p4 = BuildUdpV4Df(leaseV4, peerV4, 40064, 9002, new byte[1400]);
                bool s4 = sendFwd.TrySend(p4, p4.Length, ref sendV4, out int e4);
                Capture? fnCap = await Task.WhenAny(fnRecv, Task.Delay(1500)) == fnRecv ? await fnRecv : null;
                if (fnCap is null) { try { cap.Shutdown(L3WinDivert.ShutdownBoth); } catch { } fnCap = await fnRecv; }
                Emit($"MODELO4_FWD_CAPTURE_FRAGNEEDED send_ok={s4} error={e4} captured={fnCap.Got} ifidx={(fnCap.Got ? fnCap.Address.IfIdx : 0)} pkt={(fnCap.Got ? DescribePacket(fnCap.Packet) : "n/a")} errorcode={fnCap.Error}");
                if (fnCap.Got)
                {
                    Task<byte[]?> cliFn = ReadUntilAsync(cli, IsFragNeededV4, TimeSpan.FromMilliseconds(1500));
                    L3WinDivertAddress toTun4 = new() { Flags = (1u << 17), IfIdx = cliIndex };
                    bool reinj = cap.TrySend(fnCap.Packet, fnCap.Length, ref toTun4, out int re);
                    byte[]? got = await cliFn;
                    Emit($"MODELO4_REINJECT_FRAGNEEDED reinject_ok={reinj} error={re} cli_fragneeded={got is not null} pkt={(got is not null ? DescribePacket(got) : "n/a")}");
                }
            }
            await DrainTunAsync(wan, 150); await DrainTunAsync(cli, 150);
            // Forward-layer injection of a translated (external source) oversized IPv4 non-DF packet: kernel fragmentation?
            using (L3WinDivert sendFwd = new(dllDirectory))
            {
                sendFwd.Open("false", L3WinDivert.LayerNetworkForward, 10, 8);
                L3WinDivertAddress a4 = new() { Flags = (1u << 17), IfIdx = wanIndex };
                Task<List<byte[]>> fragsTask = CollectTunAsync(wan, p => p.Length >= 20 && (p[0] >> 4) == 4 && p[9] == 17 && new IPAddress(p.AsSpan(12, 4)).Equals(wanV4), 2, 1800);
                byte[] pNoDf = BuildUdpV4NoDf(wanV4, peerV4, 49152, 9002, new byte[1400]);
                bool ok = sendFwd.TrySend(pNoDf, pNoDf.Length, ref a4, out int err);
                List<byte[]> frags = await fragsTask;
                string desc = string.Join(",", frags.Select(p => "len=" + p.Length + ":off=" + ((BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(6, 2)) & 0x1fff) * 8) + ":mf=" + ((BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(6, 2)) & 0x2000) != 0)));
                Emit($"MODELO4_FWD_INJECT_V4_NODF_TRANSLATED send_ok={ok} error={err} wan_fragments={frags.Count} [{desc}]");
                await DrainTunAsync(wan, 100);
                L3WinDivertAddress a6 = new() { Flags = (1u << 17) | (1u << 20), IfIdx = wanIndex };
                Task<List<byte[]>> anyTask = CollectTunAsync(wan, p => true, 4, 1200);
                byte[] pSmall6 = BuildUdpV6(wanV6, peerV6, 40063, 9001, payload);
                bool ok6 = sendFwd.TrySend(pSmall6, pSmall6.Length, ref a6, out int err6);
                List<byte[]> frames = await anyTask;
                Emit($"MODELO4_FWD_INJECT_SMALL_V6_TRANSLATED send_ok={ok6} error={err6} frames={frames.Count} [" + string.Join(" | ", frames.Select(DescribePacket)) + "]");
            }
            Emit("MODELO4_PROBE_DONE");
        }
        finally
        {
            if (cli is not null) { try { await cli.DisposeAsync(); } catch (Exception) { } }
            if (wan is not null) { try { await wan.DisposeAsync(); } catch (Exception) { } }
        }
    }
}
