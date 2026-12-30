using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.Tun.Primitives;
using Xunit;
using Xunit.Abstractions;
using Xunit.Sdk;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// Feasibility-spike gate for the WinDivert NETWORK_FORWARD NAT66 probe. Does nothing unless
/// TSUBASHARP_L3_WINDIVERT_TEST=1 and the process is elevated (GitHub Actions windows-latest). It creates two
/// Wintun adapters (client-pool side and a synthetic WAN side; the hosted runner has no IPv6 egress), forwards a real
/// ICMPv6 echo request through kernel forwarding, lets the WinDivert user-mode engine translate source+identifier to a
/// routed NAT prefix, echoes it from the WAN peer, and requires the de-NATed reply to come back through the client TUN.
/// </summary>
public sealed class WindowsGatewayWinDivertSpikeTests
{
    private const string GateVariable = "TSUBASHARP_L3_WINDIVERT_TEST";
    private static readonly object EvidenceGate = new();
    private readonly ITestOutputHelper _output;

    public WindowsGatewayWinDivertSpikeTests(ITestOutputHelper output) => _output = output;

    private static bool GateEnabled => OperatingSystem.IsWindows() && string.Equals(Environment.GetEnvironmentVariable(GateVariable), "1", StringComparison.Ordinal);

    private void Emit(string line)
    {
        _output.WriteLine(line);
        string? path = ResolveEvidencePath();
        if (!string.IsNullOrEmpty(path))
        {
            lock (EvidenceGate) File.AppendAllText(path, line + Environment.NewLine);
        }
    }

    private static string? ResolveEvidencePath()
    {
        string? configured = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_EVIDENCE");
        if (string.IsNullOrEmpty(configured)) return null;
        string full = configured;
        if (!Path.IsPathFullyQualified(full))
        {
            DirectoryInfo? directory = new(AppContext.BaseDirectory);
            while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "global.json"))) directory = directory.Parent;
            full = Path.GetFullPath(Path.Combine(directory?.FullName ?? Environment.CurrentDirectory, configured));
        }
        string? parent = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        return full;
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

    private static async Task<(uint Client, uint Wan)> WaitForAdaptersAsync(L3WindowsPowerShellSystem host, string clientName, string wanName)
    {
        for (int attempt = 0; attempt < 60; attempt++)
        {
            IReadOnlyList<L3WindowsAdapterInfo> adapters = await host.GetAdaptersAsync();
            L3WindowsAdapterInfo? client = adapters.FirstOrDefault(a => string.Equals(a.Name, clientName, StringComparison.OrdinalIgnoreCase));
            L3WindowsAdapterInfo? wan = adapters.FirstOrDefault(a => string.Equals(a.Name, wanName, StringComparison.OrdinalIgnoreCase));
            if (client is not null && wan is not null && client.InterfaceIndex != 0 && wan.InterfaceIndex != 0)
                return (client.InterfaceIndex, wan.InterfaceIndex);
            await Task.Delay(200);
        }
        throw new L3GatewayException($"Wintun spike adapters '{clientName}'/'{wanName}' did not appear in Get-NetAdapter.");
    }

    private static async Task<byte[]?> TryReadAsync(ITunDevice tun, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        byte[] buffer = new byte[4096];
        try
        {
            int read = await tun.ReadPacketAsync(buffer, cts.Token);
            return buffer.AsSpan(0, read).ToArray();
        }
        catch (OperationCanceledException)
        {
            return null;
        }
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
        packet[41] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(44, 2), identifier);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(46, 2), sequence);
        payload.CopyTo(packet, 48);
        L3WinDivertNat66Engine.WriteIcmpv6Checksum(packet);
        return packet;
    }

    private static string Describe(byte[] packet)
    {
        if (packet.Length < 48) return $"len={packet.Length}";
        return $"type={packet[40]} src={new IPAddress(packet.AsSpan(8, 16))} dst={new IPAddress(packet.AsSpan(24, 16))} id=0x{BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(44, 2)):x4}";
    }

    [Fact]
    public async Task WinDivert_ForwardLayer_Nat66Icmpv6Echo_WithAllowlistAndLeaseCleanup()
    {
        if (!GateEnabled) return;
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException("TSUBASHARP_L3_WINDIVERT_TEST=1 requires an elevated Windows Administrator process.");
        Emit("WINDIVERT_SPIKE_ACTIVE");
        string dllDirectory = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_DLL_DIR") ?? string.Empty;
        if (dllDirectory.Length == 0 || !File.Exists(Path.Combine(dllDirectory, "WinDivert.dll")) || !File.Exists(Path.Combine(dllDirectory, "WinDivert64.sys")))
            throw new InvalidOperationException("TSUBASHARP_L3_WINDIVERT_DLL_DIR must point at the extracted official WinDivert x64 directory containing WinDivert.dll and WinDivert64.sys.");
        Emit($"environment OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess} layer=NETWORK_FORWARD filter='{L3WinDivertNat66Engine.CaptureFilter}' windivert_dir={dllDirectory}");

        string wintunDll = ResolveWintunDll();
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string clientName = "tsl3spc" + suffix;
        string wanName = "tsl3spw" + suffix;
        IPAddress clientGateway = IPAddress.Parse("fd00:10::1");
        IPAddress lease = IPAddress.Parse("fd00:10::2");
        var poolPrefix = new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64);
        IPAddress wanAddress = IPAddress.Parse("2606:4700:4700::1");
        IPAddress externalAddress = IPAddress.Parse("2606:4700:4700::1000");
        IPAddress peerAddress = IPAddress.Parse("2606:4700:4700::2");
        IPAddress deniedAddress = IPAddress.Parse("2606:4700:4701::2");
        var allowedPrefix = new L3IpPrefix(IPAddress.Parse("2606:4700:4700::"), 48);

        var host = new L3WindowsPowerShellSystem("powershell.exe");
        IL3CommandRunner runner = new L3ProcessCommandRunner();
        ITunDevice? client = null;
        ITunDevice? wan = null;
        L3WinDivertNat66Engine? engine = null;
        bool restoreGlobalForwarding = false;
        try
        {
            client = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = clientName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-L3-Spike", WintunDllPath = wintunDll });
            wan = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = wanName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-L3-Spike", WintunDllPath = wintunDll });
            (uint clientIndex, uint wanIndex) = await WaitForAdaptersAsync(host, clientName, wanName);
            Emit($"WINDIVERT_TUNS client={clientName}#{clientIndex} wan={wanName}#{wanIndex}");
            foreach (uint index in new[] { clientIndex, wanIndex })
            {
                await host.SetMtuAsync(index, true, 1500);
                await host.DisableAutoconfigAsync(index, true);
                await host.SetForwardingAsync(index, true, true);
            }
            await host.AddAddressAsync(clientIndex, clientGateway, 128);
            await host.AddAddressAsync(wanIndex, wanAddress, 64);
            await host.AddRouteAsync(clientIndex, poolPrefix, IPAddress.IPv6Any, 4242);
            await host.AddRouteAsync(clientIndex, new L3IpPrefix(externalAddress, 128), IPAddress.IPv6Any, 4242);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.Parse("2606:4700:4701::"), 64), IPAddress.IPv6Any, 4242);

            L3CommandResult show = await runner.RunAsync("netsh.exe", new[] { "interface", "ipv6", "show", "global" });
            string showText = (show.StandardOutput + "\n" + show.StandardError).Replace("\r", string.Empty);
            Emit($"NETSH_IPV6_SHOW_GLOBAL exit={show.ExitCode}: " + showText.Replace("\n", " | ").Trim());
            string baselineForwarding = Regex.Match(showText, @"(?im)^\s*Forwarding\s*:\s*(Enabled|Disabled)").Groups[1].Value;
            if (baselineForwarding.Length == 0) baselineForwarding = "Disabled";
            if (show.ExitCode == 0 && !string.Equals(baselineForwarding, "Enabled", StringComparison.OrdinalIgnoreCase))
            {
                L3CommandResult set = await runner.RunAsync("netsh.exe", new[] { "interface", "ipv6", "set", "global", "forwarding=enabled" });
                Emit($"NETSH_IPV6_GLOBAL_FORWARDING_ENABLE exit={set.ExitCode} out={set.StandardOutput.Trim()} err={set.StandardError.Trim()}");
                if (set.ExitCode != 0) throw new L3GatewayException("netsh interface ipv6 set global forwarding=enabled failed with exit code " + set.ExitCode);
                restoreGlobalForwarding = true;
            }

            L3PolicyTable policy = L3PolicyTable.Create(new[] { new L3PolicyRule(allowedPrefix, L3TransportProtocols.Icmpv6) });
            engine = new L3WinDivertNat66Engine(dllDirectory, poolPrefix, externalAddress, policy);
            Emit("WINDIVERT_HANDLE_OPENED layer=NETWORK_FORWARD priority=0 flags=0");

            byte[] payload = Encoding.ASCII.GetBytes("tsubasa-l3-windivert-nat66-echo");
            const ushort originalId = 0x1234;
            const ushort sequence = 7;
            byte[] request = BuildIcmpv6Echo(lease, peerAddress, 128, originalId, sequence, payload);
            await client.WritePacketAsync(request);
            Emit($"WINDIVERT_CLIENT_INJECTED_ECHO_REQUEST src={lease} dst={peerAddress} id=0x{originalId:x4}");
            byte[]? forwarded = await TryReadAsync(wan, TimeSpan.FromSeconds(10));
            if (forwarded is null)
            {
                Emit("WINDIVERT_EVENTS_AT_TIMEOUT: " + string.Join(" || ", engine.EventsSnapshot()));
                throw new XunitException("The translated ICMPv6 echo request did not reach the WAN TUN within 10 s; see WINDIVERT_EVENTS_AT_TIMEOUT.");
            }
            IPAddress forwardedSource = new(forwarded.AsSpan(8, 16));
            IPAddress forwardedDestination = new(forwarded.AsSpan(24, 16));
            ushort forwardedId = BinaryPrimitives.ReadUInt16BigEndian(forwarded.AsSpan(44, 2));
            Assert.Equal(6, forwarded[0] >> 4);
            Assert.Equal(58, forwarded[6]);
            Assert.Equal(128, forwarded[40]);
            Assert.Equal(externalAddress, forwardedSource);
            Assert.Equal(peerAddress, forwardedDestination);
            Assert.NotEqual(originalId, forwardedId);
            Assert.True(L3WinDivertNat66Engine.VerifyIcmpv6Checksum(forwarded), "translated ICMPv6 checksum is invalid");
            Assert.Equal(payload, forwarded.AsSpan(48).ToArray());
            Emit($"WINDIVERT_NAT66_ECHO_REQUEST_TRANSLATED src={forwardedSource} dst={forwardedDestination} id=0x{forwardedId:x4} original_id=0x{originalId:x4} checksum=valid payload_bytes={forwarded.Length - 48}");

            byte[] reply = BuildIcmpv6Echo(peerAddress, externalAddress, 129, forwardedId, sequence, payload);
            await wan.WritePacketAsync(reply);
            byte[]? returned = await TryReadAsync(client, TimeSpan.FromSeconds(10));
            if (returned is null)
            {
                Emit("WINDIVERT_EVENTS_AT_TIMEOUT: " + string.Join(" || ", engine.EventsSnapshot()));
                throw new XunitException("The de-NATed ICMPv6 echo reply did not reach the client TUN within 10 s; see WINDIVERT_EVENTS_AT_TIMEOUT.");
            }
            IPAddress returnedSource = new(returned.AsSpan(8, 16));
            IPAddress returnedDestination = new(returned.AsSpan(24, 16));
            ushort returnedId = BinaryPrimitives.ReadUInt16BigEndian(returned.AsSpan(44, 2));
            Assert.Equal(6, returned[0] >> 4);
            Assert.Equal(58, returned[6]);
            Assert.Equal(129, returned[40]);
            Assert.Equal(peerAddress, returnedSource);
            Assert.Equal(lease, returnedDestination);
            Assert.Equal(originalId, returnedId);
            Assert.True(L3WinDivertNat66Engine.VerifyIcmpv6Checksum(returned), "de-NATed ICMPv6 checksum is invalid");
            Assert.Equal(payload, returned.AsSpan(48).ToArray());
            Emit($"WINDIVERT_NAT66_ECHO_REPLY_DENATTED src={returnedSource} dst={returnedDestination} id=0x{returnedId:x4} external_id=0x{forwardedId:x4} checksum=valid payload_bytes={returned.Length - 48}");

            byte[] denied = BuildIcmpv6Echo(lease, deniedAddress, 128, 0x2222, 1, payload);
            await client.WritePacketAsync(denied);
            byte[]? leaked = await TryReadAsync(wan, TimeSpan.FromMilliseconds(1500));
            if (leaked is not null) Emit("WINDIVERT_UNEXPECTED_WAN_PACKET: " + Describe(leaked));
            Assert.True(leaked is null, "A packet to a destination outside the ICMPv6 allowlist reached the WAN TUN.");
            Emit($"WINDIVERT_ALLOWLIST_DENY_VERIFIED dst={deniedAddress} state_count={engine.ActiveStateCount} captured={engine.CapturedPackets} sent={engine.SentPackets} dropped={engine.DroppedPackets}");

            Assert.Equal(1, engine.ActiveStateCount);
            Assert.Equal(1, engine.ClearLease(lease));
            Assert.Equal(0, engine.ActiveStateCount);
            Assert.Equal(0, engine.ClearLease(lease));
            Emit("WINDIVERT_LEASE_CLEANUP_VERIFIED removed=1 remaining=0");
            Emit("WINDIVERT_EVENTS: " + string.Join(" || ", engine.EventsSnapshot()));
            Emit("WINDIVERT_NAT66_ECHO_E2E_VERIFIED");
        }
        finally
        {
            engine?.Dispose();
            if (client is not null) await client.DisposeAsync();
            if (wan is not null) await wan.DisposeAsync();
            if (restoreGlobalForwarding)
            {
                L3CommandResult restore = await runner.RunAsync("netsh.exe", new[] { "interface", "ipv6", "set", "global", "forwarding=disabled" });
                Emit($"NETSH_IPV6_GLOBAL_FORWARDING_RESTORED exit={restore.ExitCode}");
            }
        }
    }
}
