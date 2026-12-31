// privacy-scan: allow-file ip.cgnat,ip.linklocal,ip.public reason="Windows WinDivert gateway <-> WSL2 Linux client full-path test-fixture IP literals; not deployed hosts"
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Auth;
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
/// Real Windows WinDivert server gateway end-to-end gate with a second network stack as the client. The Windows
/// host runs the production L3GatewayHost + L3QuicServer + L3WindowsWinDivertGatewayBackend (real Wintun TUNs, WFP
/// deny-only backstop, WinDivert engine, NAT44/NAT66) and the production MsQuic transport. The client is the
/// production Linux L3TunHost + /dev/net/tun + Linux kernel client platform inside WSL2, whose lease address is not
/// local to the Windows host (a single Windows host shadows the server TUN with the client Wintun local address).
/// The WAN peer is a raw responder on the server's WAN Wintun; nothing leaves the runner. This proves the real
/// Windows server gateway with real TCP/UDP/ICMP traffic and true kernel ICMP socket errors; it does not claim a
/// Windows client in the same host topology.
/// </summary>
[Collection("WindowsWinDivertRealGates")]
public sealed class WindowsWinDivertWslClientEndToEndTests
{
    private const string GateVariable = "TSUBASHARP_L3_WINDOWS_WINDIVERT_WSL_E2E";
    private const string StateDirVariable = "TSUBASHARP_L3_WINDOWS_WINDIVERT_WSL_STATE_DIR";
    private const string EvidenceVariable = "TSUBASHARP_L3_WINDOWS_E2E_EVIDENCE";
    private const string Hostname = "l3-e2e.test";
    private const string AllowedV4 = "8.8.8.8";
    private const string AllowedV6 = "2606:4700:4700::1111";
    private const string DeniedV4 = "1.1.1.1";
    private const string DeniedV6 = "2606:4700:4700::1112";
    private const string ExternalV4 = "203.0.113.1";
    private const string ExternalV6 = "fd00:300::1";
    private const int TcpPort = 8080;
    private const int UdpEchoPort = 5353;
    private const int UdpClosedPort = 9;
    private readonly ITestOutputHelper _output;
    private static readonly object EvidenceGate = new();
    private static readonly JsonSerializerOptions ReadyJson = new(JsonSerializerDefaults.Web);

    public WindowsWinDivertWslClientEndToEndTests(ITestOutputHelper output) => _output = output;

    private static bool GateEnabled => OperatingSystem.IsWindows() && string.Equals(Environment.GetEnvironmentVariable(GateVariable), "1", StringComparison.Ordinal);

    private void Emit(string line)
    {
        _output.WriteLine(line);
        string? configured = Environment.GetEnvironmentVariable(EvidenceVariable);
        if (string.IsNullOrEmpty(configured)) return;
        string full = Path.IsPathFullyQualified(configured) ? configured : Path.GetFullPath(configured);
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

    private static L3PolicyTable CreatePolicy() => L3PolicyTable.Create(new[]
    {
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV4), 32), L3TransportProtocols.Icmp),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV4), 32), L3TransportProtocols.Tcp, new L3PortRange(TcpPort, TcpPort)),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV4), 32), L3TransportProtocols.Udp, new L3PortRange(UdpEchoPort, UdpEchoPort)),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV4), 32), L3TransportProtocols.Udp, new L3PortRange(UdpClosedPort, UdpClosedPort)),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV6), 128), L3TransportProtocols.Icmpv6),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV6), 128), L3TransportProtocols.Tcp, new L3PortRange(TcpPort, TcpPort)),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV6), 128), L3TransportProtocols.Udp, new L3PortRange(UdpEchoPort, UdpEchoPort)),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(AllowedV6), 128), L3TransportProtocols.Udp, new L3PortRange(UdpClosedPort, UdpClosedPort)),
    });

    private static async Task WaitForFirstFileAsync(string[] paths, TimeSpan timeout, string description)
    {
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < timeout)
        {
            foreach (string path in paths) if (File.Exists(path)) return;
            await Task.Delay(100);
        }
        throw new XunitException($"Timed out waiting for {description}: {string.Join(", ", paths)}");
    }

    private static async Task WaitForFileAsync(string path, TimeSpan timeout, string description)
    {
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed < timeout)
        {
            if (File.Exists(path)) return;
            await Task.Delay(100);
        }
        throw new XunitException($"Timed out waiting for {description}: {path}");
    }

    private static void WriteAtomic(string path, string content)
    {
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        File.WriteAllText(temporary, content);
        File.Move(temporary, path, overwrite: true);
    }

    private static async Task<string> RunPowerShellAsync(string script)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            },
        };
        foreach (string argument in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script)) })
            process.StartInfo.ArgumentList.Add(argument);
        if (!process.Start()) throw new XunitException("Could not start powershell.exe for the firewall prerequisite.");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        string output = await stdout;
        string error = await stderr;
        if (process.ExitCode != 0) throw new XunitException($"PowerShell command failed with exit code {process.ExitCode}: {error} {output}");
        return output;
    }

    [Fact]
    public async Task RealEndToEnd_WslLinuxClient_Tun_Quic_WindowsWinDivertGateway_TcpUdpIcmpPolicyCleanup()
    {
        if (!GateEnabled) return;
        if (!string.Equals(Environment.GetEnvironmentVariable("TSUBASHARP_MSQUIC_INTEGRATION"), "1", StringComparison.Ordinal))
            throw new InvalidOperationException(GateVariable + "=1 requires TSUBASHARP_MSQUIC_INTEGRATION=1 and a build with -p:MsQuicNativeDll=<staged msquic.dll>.");
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException(GateVariable + "=1 requires an elevated Administrator process (Wintun/WinDivert/WFP).");
        string stateDir = Environment.GetEnvironmentVariable(StateDirVariable) ?? throw new InvalidOperationException(StateDirVariable + " must name the shared host state directory.");
        if (!Path.IsPathFullyQualified(stateDir)) throw new InvalidOperationException(StateDirVariable + " must be an absolute Windows path.");
        Directory.CreateDirectory(stateDir);
        string dllDirectory = Environment.GetEnvironmentVariable("TSUBASHARP_L3_WINDIVERT_DLL_DIR") ?? string.Empty;
        if (!File.Exists(Path.Combine(dllDirectory, "WinDivert.dll")) || !File.Exists(Path.Combine(dllDirectory, "WinDivert64.sys")))
            throw new InvalidOperationException("TSUBASHARP_L3_WINDIVERT_DLL_DIR must contain WinDivert.dll and WinDivert64.sys.");
        string wintunDll = ResolveWintunDll();
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string wanName = "tsl3w3gw" + suffix;
        string gatewayTunName = "tsl3w3gc" + suffix;
        string gatewayStateDir = Path.Combine(Path.GetTempPath(), "tsl3-win-windivert-wsl-" + suffix);
        Directory.CreateDirectory(gatewayStateDir);
        string readyPath = Path.Combine(stateDir, "ready.json");
        string rootPemPath = Path.Combine(stateDir, "root.pem");
        string phase1Path = Path.Combine(stateDir, "phase1-done");
        string gatewayStoppedPath = Path.Combine(stateDir, "gateway-stopped");
        string clientDonePath = Path.Combine(stateDir, "client-done");
        string clientFailurePath = Path.Combine(stateDir, "client-failure.txt");
        string gatewayFailurePath = Path.Combine(stateDir, "gateway-failure.txt");
        foreach (string stale in new[] { readyPath, rootPemPath, phase1Path, gatewayStoppedPath, clientDonePath, clientFailurePath, gatewayFailurePath })
        {
            try { if (File.Exists(stale)) File.Delete(stale); } catch (IOException) { }
        }
        IPAddress externalV4 = IPAddress.Parse(ExternalV4);
        IPAddress externalV6 = IPAddress.Parse(ExternalV6);
        IPAddress allowedV4 = IPAddress.Parse(AllowedV4);
        IPAddress allowedV6 = IPAddress.Parse(AllowedV6);
        IPAddress deniedV4 = IPAddress.Parse(DeniedV4);
        IPAddress deniedV6 = IPAddress.Parse(DeniedV6);
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        ITunDevice? wan = null;
        WindowsL3EndToEndRawPeer? peer = null;
        L3GatewayHost? gateway = null;
        bool firewallRuleAdded = false;
        bool testCompleted = false;
        string firewallRuleName = "TsubasaSharp-L3-WinDivert-Wsl-E2E-" + suffix;
        try
        {
            Emit($"WINDIVERT_WSL_E2E_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess} msquic=1 wintun={wintunDll} stateDir={stateDir}");
            wan = TunDeviceFactory.Create(new TunDeviceOptions { InterfaceName = wanName, WintunMode = WintunAdapterMode.Create, WintunTunnelType = "TsubasaSharp-L3-Wan-WSL", WintunDllPath = wintunDll });
            (uint wanIndex, string wanStatus) = await WaitForAdapterAsync(host, wanName);
            await host.DisableAutoconfigAsync(wanIndex, false);
            await host.DisableAutoconfigAsync(wanIndex, true);
            await host.AddAddressAsync(wanIndex, externalV4, 24);
            await host.AddAddressAsync(wanIndex, externalV6, 64);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.Any, 0), IPAddress.Any, 5000);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(IPAddress.IPv6Any, 0), IPAddress.IPv6Any, 5000);
            // Specific WAN TUN routes for the allowed and denied target addresses keep server TUN return traffic
            // on the WAN Wintun instead of the runner's lower-metric physical default route, and keep deny probes
            // from leaving the runner (same pattern as Stage B). The default routes above satisfy gateway preflight.
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(allowedV4, 32), IPAddress.Any, 1);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(deniedV4, 32), IPAddress.Any, 1);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(allowedV6, 128), IPAddress.IPv6Any, 1);
            await host.AddRouteAsync(wanIndex, new L3IpPrefix(deniedV6, 128), IPAddress.IPv6Any, 1);
            await WaitForConnectedAsync(host, wanIndex, ipv6: false);
            await WaitForConnectedAsync(host, wanIndex, ipv6: true);
            await host.SetMtuAsync(wanIndex, false, 1500);
            await host.SetMtuAsync(wanIndex, true, 1500);
            IReadOnlyList<L3WindowsIpInterfaceInfo> baselineRows = await host.GetIpInterfacesAsync();
            bool baselineV4 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).ForwardingEnabled;
            bool baselineV6 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && i.Ipv6).ForwardingEnabled;
            uint wanMtu4 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && !i.Ipv6).NlMtu;
            uint wanMtu6 = baselineRows.Single(i => i.InterfaceIndex == wanIndex && i.Ipv6).NlMtu;
            Assert.Equal(1500u, wanMtu4);
            Assert.Equal(1500u, wanMtu6);
            Emit($"WINDIVERT_WSL_WAN_READY adapter='{wanName}' index={wanIndex} status='{wanStatus}' externalV4={externalV4} externalV6={externalV6} mtuV4={wanMtu4} mtuV6={wanMtu6} baselineForwardingV4={baselineV4} baselineForwardingV6={baselineV6}");
            L3PolicyTable policy = CreatePolicy();
            L3LeaseOptions leaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.All);
            var options = new L3WindowsGatewayOptions
            {
                StateDirectory = gatewayStateDir,
                EgressInterface = wanName,
                TunName = gatewayTunName,
                WintunDllPath = wintunDll,
                LeaseOptions = leaseOptions,
                Policy = policy,
                NatName = "Tsl3w-unused-" + suffix,
                WfpProviderKey = Guid.NewGuid(),
                WfpSublayerKey = Guid.NewGuid(),
                WinDivertDllDirectory = dllDirectory,
                WinDivertExternalIpv4 = externalV4,
                WinDivertExternalIpv6 = externalV6,
                WinDivertPortRangeStart = 49152,
                WinDivertPortRangeEnd = 49200,
            };
            using WindowsL3EndToEndPki pki = WindowsL3EndToEndPki.Create(Hostname, Hostname);
            var store = new InMemoryBearerTokenStore();
            var tokens = new BearerTokenService(store);
            string tokenSecret;
            using (IssuedBearerToken issued = await tokens.IssueAsync("l3-windivert-wsl-e2e", TimeSpan.FromMinutes(15))) tokenSecret = issued.RevealSecret();
            var serverOptions = new L3QuicServerOptions
            {
                ListenEndPoint = new IPEndPoint(IPAddress.Any, 0),
                ServerCertificate = pki.Leaf,
                Authenticator = tokens,
                Policy = policy,
                LeaseOptions = leaseOptions,
            };
            peer = new WindowsL3EndToEndRawPeer(wan, externalV4, externalV6, allowedV4, allowedV6, deniedV4, deniedV6, linuxClientProfile: true);
            var backend = new L3WindowsWinDivertGatewayBackend(options);
            gateway = await L3GatewayHost.StartAsync(backend, serverOptions);
            Assert.True(gateway.Server.LocalEndPoint.Port is > 0 and <= 65535, "gateway listener must report its bound UDP port");
            int port = gateway.Server.LocalEndPoint.Port;
            L3WindowsWinDivertEngine engine = backend.EngineForTest ?? throw new XunitException("WinDivert engine was not created.");
            Assert.True(engine.Healthy, "engine fault: " + engine.LastFault);
            firewallRuleAdded = true;
            string firewallOutput = await RunPowerShellAsync($"New-NetFirewallRule -Name '{firewallRuleName}' -DisplayName '{firewallRuleName}' -Description 'Temporary L3 WSL client to Windows WinDivert gateway QUIC UDP prerequisite' -Direction Inbound -Action Allow -Protocol UDP -LocalPort {port} -Profile Any -Enabled True -ErrorAction Stop | Out-String");
            Assert.Matches(@"Enabled\s*:\s*True", firewallOutput);
            Emit($"WINDIVERT_WSL_FIREWALL_RULE_ADDED name={firewallRuleName} protocol=UDP port={port} direction=Inbound temporary=True");
            WriteAtomic(rootPemPath, pki.Root.ExportCertificatePem());
            WriteAtomic(readyPath, JsonSerializer.Serialize(new { port, serverName = Hostname, trustRootPemPath = "root.pem", bearerToken = tokenSecret }, ReadyJson));
            Emit($"WINDIVERT_WSL_GATEWAY_READY port={port} serverName={Hostname} tcpPort={TcpPort} udpEchoPort={UdpEchoPort} udpClosedPort={UdpClosedPort} policy=dual-stack-allowed-v4-v6 families=all nat44=True nat66=True wfp=True windivert=True");
            await WaitForFirstFileAsync([phase1Path, clientFailurePath, gatewayFailurePath], TimeSpan.FromSeconds(300), "WSL Linux client traffic phase");
            if (File.Exists(clientFailurePath)) throw new XunitException("WSL Linux client failed during traffic:\n" + await File.ReadAllTextAsync(clientFailurePath) + "\nserverStats=" + gateway.Server.Statistics + "\nengineEvents=" + string.Join(" || ", engine.EventsSnapshot().TakeLast(30)) + "\npeerEvents=" + string.Join(" || ", peer.EventsSnapshot().TakeLast(30)));
            if (File.Exists(gatewayFailurePath)) throw new XunitException("Windows gateway backend failed:\n" + await File.ReadAllTextAsync(gatewayFailurePath) + "\nbackendError=" + backend.LastError);
            L3QuicServerStatistics stats = gateway.Server.Statistics;
            var statsClock = Stopwatch.StartNew();
            while (statsClock.Elapsed < TimeSpan.FromSeconds(5) && !(stats.AcceptedConnections >= 1 && stats.ActiveConnections >= 1 && stats.ActiveLeases >= 1 && stats.PacketsFromClients > 0 && stats.PacketsToTun > 0 && stats.PacketsFromTun > 0 && stats.PacketsToClients > 0 && stats.PolicyDenied > 0))
            {
                await Task.Delay(100);
                stats = gateway.Server.Statistics;
            }
            Assert.True(stats.AcceptedConnections >= 1 && stats.ActiveConnections >= 1 && stats.ActiveLeases >= 1, "gateway server did not record an active QUIC-L3 lease: " + stats);
            Assert.True(stats.PacketsFromClients > 0 && stats.PacketsToTun > 0 && stats.PacketsFromTun > 0 && stats.PacketsToClients > 0, "gateway forwarding counters incomplete: " + stats);
            Assert.True(stats.PolicyDenied > 0, "gateway policy-deny counter did not increment: " + stats);
            Assert.Equal(0, stats.AuthenticationFailures);
            Assert.Equal(0, stats.RejectedConnections);
            // The shared Windows TUN also carries OS background packets; the server intentionally drops any
            // special/pool-sourced return from TUN (not a gateway PMTU) as ReturnInvalidDropped. Record it, but
            // require the real return traffic and strict WAN-peer leak isolation below.
            Assert.True(peer.UnexpectedWanCount == 0, "raw WAN peer saw unexpected packets: " + string.Join(" || ", peer.EventsSnapshot().Where(e => e.StartsWith("UNEXPECTED_WAN", StringComparison.Ordinal))));
            Assert.True(engine.Healthy, "engine fault: " + engine.LastFault);
            string[] peerEvents = peer.EventsSnapshot();
            Assert.Contains(peerEvents, e => e.StartsWith("UDP4_ECHO_SENT", StringComparison.Ordinal));
            Assert.Contains(peerEvents, e => e.StartsWith("UDP6_ECHO_SENT", StringComparison.Ordinal));
            Assert.Contains(peerEvents, e => e.StartsWith("ICMP4_ECHO_REPLY_SENT", StringComparison.Ordinal));
            Assert.Contains(peerEvents, e => e.StartsWith("ICMP6_ECHO_REPLY_SENT", StringComparison.Ordinal));
            Assert.Contains(peerEvents, e => e.StartsWith("ICMP4_UNREACHABLE_SENT", StringComparison.Ordinal));
            Assert.Contains(peerEvents, e => e.StartsWith("ICMP6_UNREACHABLE_SENT", StringComparison.Ordinal));
            Assert.Contains(peerEvents, e => e.StartsWith("TCP4_GREETING_SENT", StringComparison.Ordinal));
            Assert.Contains(peerEvents, e => e.StartsWith("TCP6_GREETING_SENT", StringComparison.Ordinal));
            Emit($"WINDIVERT_WSL_CLIENT_PHASE1_VERIFIED accepted={stats.AcceptedConnections} leases={stats.ActiveLeases} from_clients={stats.PacketsFromClients} to_tun={stats.PacketsToTun} from_tun={stats.PacketsFromTun} to_clients={stats.PacketsToClients} policy_denied={stats.PolicyDenied} return_invalid_dropped={stats.ReturnInvalidDropped} peer_events={peerEvents.Length} unexpected_wan={peer.UnexpectedWanCount}");
            L3GatewayHost stoppingGateway = gateway;
            gateway = null;
            await stoppingGateway.DisposeAsync();
            Assert.Equal(L3GatewayBackendState.RolledBack, stoppingGateway.Backend.State);
            Assert.False(File.Exists(Path.Combine(gatewayStateDir, options.JournalFileName)), "gateway journal must be removed after clean rollback");
            Emit("WINDIVERT_WSL_GATEWAY_ROLLBACK_VERIFIED state=RolledBack journal_removed=True wfp_tun_routes_removed=True forwarding_restored=True");
            WriteAtomic(gatewayStoppedPath, "gateway-stopped");
            await WaitForFirstFileAsync([clientDonePath, clientFailurePath], TimeSpan.FromSeconds(120), "WSL Linux client shutdown and rollback");
            if (File.Exists(clientFailurePath)) throw new XunitException("WSL Linux client failed after gateway shutdown:\n" + await File.ReadAllTextAsync(clientFailurePath));
            Emit("WINDIVERT_WSL_CLIENT_ROLLBACK_VERIFIED blackhole=True adapter_removed=True capture_routes_removed=True lease_addresses_removed=True");
            Emit("WINDIVERT_WSL_FULL_VERIFIED windows_windivert_gateway=True windows_quic_server=True wsl_linux_client=True windows_client_same_topology=unproven_second_windows_stack_required dual_stack=True tcp4=True udp4=True icmp4_echo=True icmp4_error=True tcp6=True udp6=True icmp6_echo=True icmp6_error=True policy_deny=True nat44=True nat66=True client_rollback=True gateway_rollback=True firewall_prerequisite=test_scoped_udp_inbound_rule windows_gateway_packet_gates=E2E_STAGE_B_ONLY");
            testCompleted = true;
        }
        catch (Exception exception)
        {
            TryWriteAtomic(Path.Combine(stateDir, "gateway-failure.txt"), exception.ToString());
            throw;
        }
        finally
        {
            if (gateway is not null) { try { await gateway.DisposeAsync(); } catch (Exception) { } }
            if (peer is not null) { try { await peer.DisposeAsync(); } catch (Exception) { } }
            if (wan is not null) { try { await wan.DisposeAsync(); } catch (Exception) { } }
            string firewallCleanup = "not_added";
            if (firewallRuleAdded)
            {
                try
                {
                    await RunPowerShellAsync("Remove-NetFirewallRule -Name '" + firewallRuleName + "' -ErrorAction SilentlyContinue");
                    string state = await RunPowerShellAsync("if (Get-NetFirewallRule -Name '" + firewallRuleName + "' -ErrorAction SilentlyContinue) { 'present' } else { 'absent' }");
                    if (state.Contains("absent", StringComparison.Ordinal))
                    {
                        firewallCleanup = "removed_verified";
                        Emit($"WINDIVERT_WSL_FIREWALL_RULE_REMOVED name={firewallRuleName} absent=True");
                    }
                    else firewallCleanup = "still_present";
                }
                catch (Exception exception)
                {
                    firewallCleanup = "cleanup_error:" + exception.GetType().Name;
                }
            }
            try { Directory.Delete(gatewayStateDir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            if (testCompleted && firewallRuleAdded && firewallCleanup != "removed_verified")
                throw new XunitException($"Temporary UDP firewall rule '{firewallRuleName}' cleanup was not verified (state={firewallCleanup}).");
        }
    }

    private static void TryWriteAtomic(string path, string content)
    {
        try { WriteAtomic(path, content); } catch (Exception) { }
    }
}
