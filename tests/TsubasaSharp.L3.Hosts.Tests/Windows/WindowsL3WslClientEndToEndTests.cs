// privacy-scan: allow-file ip.cgnat,ip.linklocal,ip.public reason="Synthetic Windows-client to WSL2 Linux-gateway L3 end-to-end test-fixture IP literals; not deployed hosts and never sent to the public Internet"
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.L3.Hosts.Windows;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;
using TsubasaSharp.Tun.Primitives;
using Xunit;
using Xunit.Abstractions;
using Xunit.Sdk;

namespace TsubasaSharp.L3.Hosts.Tests;

/// <summary>
/// Full Windows-client socket-level gate with a real second network stack. The Windows client uses the production
/// L3TunHost, Wintun adapter, Windows client TUN platform (addresses/capture routes/bypass routes/journal) and real
/// MsQuic L3QuicClientSession. The server is the existing Linux E2E gateway role running inside WSL2 (separate Linux
/// kernel and network namespace, real TUN + nftables NAT44/NAT66 + L3QuicServer) with the Linux target helper in its
/// own namespace. Moving the WSL vNIC into the gateway namespace makes the listener reachable from Windows while the
/// client lease address is not local to the Linux stack, so de-NATted returns reach the server TUN and the client
/// Wintun; the single-host Windows Wintun/WinDivert topology remains covered separately (and its local-address shadow
/// blocker is documented in WindowsL3EndToEndTests). In split mode the client capture covers only the target/denied
/// /32 and /128 fixtures. With TSUBASHARP_L3_WINDOWS_WSL_E2E_FULL_TUNNEL=1 it uses production
/// CaptureConfiguration.FullTunnel: the Windows platform installs compact 0.0.0.0/0 and ::/0 capture defaults on
/// Wintun plus explicit protected bypass routes outside TUN (the test pins the Azure host-service prefix
/// 168.63.129.16/32 through the production PlatformReservedPrefixes option). In both modes normal Windows sockets
/// and ICMP use the production capture routes with no socket forcing. Nothing leaves the runner: the Linux target
/// namespace owns the destination addresses on loopback.
/// </summary>
[Collection("WindowsWinDivertRealGates")]
public sealed class WindowsL3WslClientEndToEndTests
{
    private const string GateVariable = "TSUBASHARP_L3_WINDOWS_WSL_E2E";
    private const string StateDirVariable = "TSUBASHARP_L3_WINDOWS_WSL_STATE_DIR";
    private const string EvidenceVariable = "TSUBASHARP_L3_WINDOWS_E2E_EVIDENCE";
    private const string Ipv6Variable = "TSUBASHARP_L3_WINDOWS_WSL_E2E_IPV6";
    private const string FullTunnelVariable = "TSUBASHARP_L3_WINDOWS_WSL_E2E_FULL_TUNNEL";
    private const string FullTunnelReservedV4 = "168.63.129.16/32";
    private const string AllowedV4 = "8.8.8.8";
    private const string AllowedV6 = "2606:4700:4700::1111";
    private const string DeniedV4 = "1.1.1.1";
    private const string DeniedV6 = "2606:4700:4700::1112";
    private const int TcpPort = 8080;
    private const int UdpEchoPort = 5353;
    private const int UdpClosedPort = 9;
    private const int UdpPolicyDeniedPort = 5354;
    private const int TcpPolicyDeniedPort = 8081;
    private readonly ITestOutputHelper _output;

    public WindowsL3WslClientEndToEndTests(ITestOutputHelper output) => _output = output;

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

    private static string ReadWslIp(string stateDir)
    {
        string path = Path.Combine(stateDir, "wsl-ip.txt");
        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.Elapsed < TimeSpan.FromSeconds(10))
        {
            if (File.Exists(path))
            {
                string text = File.ReadAllText(path).Trim();
                if (IPAddress.TryParse(text, out IPAddress? parsed) && parsed.AddressFamily == AddressFamily.InterNetwork) return text;
            }
            Thread.Sleep(100);
        }
        throw new XunitException("WSL gateway did not publish wsl-ip.txt in " + stateDir + ".");
    }

    private static async Task WaitForFileAsync(string path, string description, TimeSpan timeout)
    {
        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.Elapsed < timeout)
        {
            if (File.Exists(path)) return;
            await Task.Delay(100);
        }
        throw new TimeoutException($"Timed out waiting for {description} ({path}).");
    }

    private static async Task<string> ReadLineAsync(NetworkStream stream, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        var builder = new StringBuilder();
        byte[] one = new byte[1];
        try
        {
            while (true)
            {
                int read = await stream.ReadAsync(one.AsMemory(0, 1), cts.Token);
                if (read == 0) break;
                if (one[0] == (byte)'\n') break;
                if (one[0] != (byte)'\r') builder.Append((char)one[0]);
            }
        }
        catch (OperationCanceledException)
        {
            throw new XunitException("Timed out reading a line from the Linux target through the Windows client tunnel.");
        }
        return builder.ToString();
    }

    private static void WriteMarker(string stateDir, string name, string content)
    {
        string path = Path.Combine(stateDir, name);
        string temp = path + ".tmp." + Environment.ProcessId;
        File.WriteAllText(temp, content);
        File.Move(temp, path, overwrite: true);
    }

    private static async Task<int> SendUdpExpectReplyAsync(IPAddress lease, IPAddress target, int port, byte[] request, TimeSpan timeout, string context)
    {
        using var socket = new Socket(target.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(lease, 0));
        socket.Connect(new IPEndPoint(target, port));
        await socket.SendAsync(request, SocketFlags.None);
        byte[] buffer = new byte[2048];
        using var cts = new CancellationTokenSource(timeout);
        try { return await socket.ReceiveAsync(buffer, SocketFlags.None, cts.Token); }
        catch (OperationCanceledException) { throw new XunitException("Timed out waiting for UDP echo from " + target + ":" + port + " (" + context + ")."); }
    }

    private static async Task<byte[]> ReceiveUdpAsync(IPAddress lease, IPAddress target, int port, byte[] request, TimeSpan timeout)
    {
        using var socket = new Socket(target.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(lease, 0));
        socket.Connect(new IPEndPoint(target, port));
        await socket.SendAsync(request, SocketFlags.None);
        byte[] buffer = new byte[2048];
        using var cts = new CancellationTokenSource(timeout);
        try
        {
            int read = await socket.ReceiveAsync(buffer, SocketFlags.None, cts.Token);
            return buffer.AsSpan(0, read).ToArray();
        }
        catch (OperationCanceledException) { throw new XunitException("Timed out waiting for UDP reply from " + target + ":" + port + "."); }
    }

    private static async Task<string> CaptureRawIpv4Async(Socket raw, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[2048];
        string last = "no_ipv4_icmp_received";
        while (!cancellationToken.IsCancellationRequested)
        {
            int length;
            try { length = await raw.ReceiveAsync(buffer, SocketFlags.None, cancellationToken); }
            catch (OperationCanceledException) { return last + " (capture_timeout)"; }
            catch (SocketException exception) { return "raw_ip_receive_error=" + exception.SocketErrorCode; }
            if (length < 20 || (buffer[0] >> 4) != 4) { last = "non_ipv4_len=" + length; continue; }
            int ihl = (buffer[0] & 0x0f) * 4;
            if (ihl < 20 || length < ihl + 8) { last = "short_ipv4_len=" + length; continue; }
            if (buffer[9] != 1) { last = "outer_proto=" + buffer[9] + " outer_src=" + new IPAddress(buffer.AsSpan(12, 4)) + " outer_dst=" + new IPAddress(buffer.AsSpan(16, 4)); continue; }
            var description = new StringBuilder();
            description.Append("len=").Append(length).Append(" outer_src=").Append(new IPAddress(buffer.AsSpan(12, 4)))
                .Append(" outer_dst=").Append(new IPAddress(buffer.AsSpan(16, 4))).Append(" proto=1")
                .Append(" type=").Append(buffer[ihl]).Append(" code=").Append(buffer[ihl + 1]);
            int quoted = ihl + 8;
            if (quoted + 20 <= length && (buffer[quoted] >> 4) == 4)
            {
                int quotedIhl = (buffer[quoted] & 0x0f) * 4;
                description.Append(" quoted_src=").Append(new IPAddress(buffer.AsSpan(quoted + 12, 4)))
                    .Append(" quoted_dst=").Append(new IPAddress(buffer.AsSpan(quoted + 16, 4)))
                    .Append(" quoted_proto=").Append(buffer[quoted + 9]);
                if (quoted + quotedIhl + 4 <= length)
                {
                    int sports = quoted + quotedIhl;
                    description.Append(" quoted_sport=").Append((buffer[sports] << 8) | buffer[sports + 1])
                        .Append(" quoted_dport=").Append((buffer[sports + 2] << 8) | buffer[sports + 3]);
                }
            }
            last = description.ToString();
            if (buffer[ihl] == 3 && buffer[ihl + 1] == 3) return last;
        }
        return last;
    }

    private static async Task<string> CaptureRawIcmp4Async(Socket raw, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[2048];
        string last = "no_icmp_received";
        while (!cancellationToken.IsCancellationRequested)
        {
            int length;
            try { length = await raw.ReceiveAsync(buffer, SocketFlags.None, cancellationToken); }
            catch (OperationCanceledException) { return last + " (capture_timeout)"; }
            catch (SocketException exception) { return "raw_receive_error=" + exception.SocketErrorCode; }
            int offset = 0;
            if (length >= 20 && (buffer[0] >> 4) == 4) offset = (buffer[0] & 0x0f) * 4;
            if (length < offset + 8) { last = "short_icmp_len=" + length; continue; }
            byte type = buffer[offset];
            byte code = buffer[offset + 1];
            var description = new StringBuilder();
            description.Append("len=").Append(length).Append(" icmp_offset=").Append(offset)
                .Append(" type=").Append(type).Append(" code=").Append(code);
            int quoted = offset + 8;
            if (quoted + 20 <= length && (buffer[quoted] >> 4) == 4)
            {
                int quotedIhl = (buffer[quoted] & 0x0f) * 4;
                IPAddress quotedSource = new(buffer.AsSpan(quoted + 12, 4));
                IPAddress quotedDestination = new(buffer.AsSpan(quoted + 16, 4));
                description.Append(" quoted_src=").Append(quotedSource).Append(" quoted_dst=").Append(quotedDestination)
                    .Append(" quoted_proto=").Append(buffer[quoted + 9]);
                if (quoted + quotedIhl + 4 <= length)
                {
                    int sports = quoted + quotedIhl;
                    int quotedSport = (buffer[sports] << 8) | buffer[sports + 1];
                    int quotedDport = (buffer[sports + 2] << 8) | buffer[sports + 3];
                    description.Append(" quoted_sport=").Append(quotedSport).Append(" quoted_dport=").Append(quotedDport);
                }
            }
            last = description.ToString();
            if (type == 3 && code == 3) return last;
        }
        return last;
    }

    private static async Task<string> CaptureRawIcmp6Async(Socket raw, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[4096];
        string last = "no_icmpv6_received";
        while (!cancellationToken.IsCancellationRequested)
        {
            int length;
            try { length = await raw.ReceiveAsync(buffer, SocketFlags.None, cancellationToken); }
            catch (OperationCanceledException) { return last + " (capture_timeout)"; }
            catch (SocketException exception) { return "raw_receive_error=" + exception.SocketErrorCode; }
            int offset = 0;
            if (length >= 40 && (buffer[0] >> 4) == 6) offset = 40;
            if (length < offset + 8) { last = "short_icmpv6_len=" + length; continue; }
            byte type = buffer[offset];
            byte code = buffer[offset + 1];
            var description = new StringBuilder();
            description.Append("len=").Append(length).Append(" icmpv6_offset=").Append(offset)
                .Append(" type=").Append(type).Append(" code=").Append(code);
            int quoted = offset + 8;
            if (quoted + 40 <= length && (buffer[quoted] >> 4) == 6)
            {
                description.Append(" quoted_src=").Append(new IPAddress(buffer.AsSpan(quoted + 8, 16)))
                    .Append(" quoted_dst=").Append(new IPAddress(buffer.AsSpan(quoted + 24, 16)))
                    .Append(" quoted_proto=").Append(buffer[quoted + 6]);
                if (quoted + 44 <= length)
                {
                    int sports = quoted + 40;
                    description.Append(" quoted_sport=").Append((buffer[sports] << 8) | buffer[sports + 1])
                        .Append(" quoted_dport=").Append((buffer[sports + 2] << 8) | buffer[sports + 3]);
                }
            }
            last = description.ToString();
            if (type == 1 && code == 4) return last;
        }
        return last;
    }

    private static async Task<string> RunPowerShellAsync(string command, bool required = false)
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo("powershell.exe", "-NoProfile -NonInteractive -Command " + "\"" + command.Replace("\"", "\\\"") + "\"") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false })!;
            string stdout = await process.StandardOutput.ReadToEndAsync();
            string stderr = await process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();
            string combined = (stdout + " " + stderr).Trim();
            if (required && process.ExitCode != 0) throw new XunitException("PowerShell command failed (exit=" + process.ExitCode + "): " + combined);
            return combined;
        }
        catch (XunitException) { throw; }
        catch (Exception exception)
        {
            if (required) throw new XunitException("PowerShell command failed to start: " + exception.GetType().Name + ":" + exception.Message);
            return "powershell_error=" + exception.GetType().Name + ":" + exception.Message;
        }
    }

    private static async Task AssertUdpSilentAsync(IPAddress lease, IPAddress target, int port, int timeoutMs)
    {
        using var socket = new Socket(target.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(lease, 0));
        socket.Connect(new IPEndPoint(target, port));
        byte[] request = Encoding.UTF8.GetBytes("win-wsl-denied-udp");
        await socket.SendAsync(request, SocketFlags.None);
        byte[] buffer = new byte[256];
        using var cts = new CancellationTokenSource(timeoutMs);
        try
        {
            int read = await socket.ReceiveAsync(buffer, SocketFlags.None, cts.Token);
            throw new XunitException($"Denied UDP {target}:{port} unexpectedly returned {read} bytes.");
        }
        catch (OperationCanceledException) { }
        catch (SocketException exception)
        {
            throw new XunitException($"Denied UDP {target}:{port} produced a socket error instead of a silent drop: {exception.SocketErrorCode}.");
        }
    }

    private static async Task AssertTcpDeniedAsync(IPAddress lease, IPAddress target, int port, int timeoutMs)
    {
        using var socket = new Socket(target.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(lease, 0));
        using var cts = new CancellationTokenSource(timeoutMs);
        try
        {
            await socket.ConnectAsync(new IPEndPoint(target, port), cts.Token);
            throw new XunitException($"Denied TCP {target}:{port} unexpectedly connected.");
        }
        catch (OperationCanceledException) { }
        catch (SocketException)
        {
            // A TCP RST would also mean the gateway allowed the flow to reach the target; wait, an RST from the
            // gateway is not expected because policy drops are silent. Treat any immediate error as suspicious only
            // if it is not the local timeout; SocketException from ConnectAsync on Windows is usually WSAECONNREFUSED
            // which would indicate a real refusal. Do not accept it as a silent drop.
            throw;
        }
    }

    private static async Task<string> ReadTargetLogAsync(string path, bool expectIpv6)
    {
        await WaitForFileAsync(path, "target helper log", TimeSpan.FromSeconds(10));
        var kinds = new List<(string Kind, int Family, string Local, string Peer)>();
        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.Elapsed < TimeSpan.FromSeconds(5))
        {
            kinds.Clear();
            // The Linux target helper keeps target.jsonl open for append through the WSL 9p share; File.ReadAllLinesAsync
            // requests a restrictive share mode and fails with a sharing violation on Windows. Open explicitly with
            // FileShare.ReadWrite and tolerate a partially appended final line while polling.
            string text;
            try
            {
                using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(file, Encoding.UTF8);
                text = await reader.ReadToEndAsync();
            }
            catch (IOException) { await Task.Delay(100); continue; }
            foreach (string line in text.Split('\n'))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                try
                {
                    using JsonDocument document = JsonDocument.Parse(line);
                    JsonElement root = document.RootElement;
                    kinds.Add((root.GetProperty("kind").GetString() ?? string.Empty, root.GetProperty("family").GetInt32(),
                        root.GetProperty("local").GetString() ?? string.Empty, root.GetProperty("peer").GetString() ?? string.Empty));
                }
                catch (JsonException) { /* partial line from the still-running writer */ }
            }
            bool v4Tcp = kinds.Any(e => e.Kind == "tcp" && e.Family == 4 && e.Local == AllowedV4 && e.Peer == "203.0.113.1");
            bool v4Udp = kinds.Any(e => e.Kind == "udp" && e.Family == 4 && e.Local == AllowedV4 && e.Peer == "203.0.113.1");
            bool v6Tcp = kinds.Any(e => e.Kind == "tcp" && e.Family == 6 && e.Local == AllowedV6 && e.Peer == "fd00:300::1");
            bool v6Udp = kinds.Any(e => e.Kind == "udp" && e.Family == 6 && e.Local == AllowedV6 && e.Peer == "fd00:300::1");
            if (v4Tcp && v4Udp && (!expectIpv6 || (v6Tcp && v6Udp))) break;
            await Task.Delay(100);
        }
        Assert.Contains(kinds, e => e.Kind == "tcp" && e.Family == 4 && e.Local == AllowedV4 && e.Peer == "203.0.113.1");
        Assert.Contains(kinds, e => e.Kind == "udp" && e.Family == 4 && e.Local == AllowedV4 && e.Peer == "203.0.113.1");
        if (expectIpv6)
        {
            Assert.Contains(kinds, e => e.Kind == "tcp" && e.Family == 6 && e.Local == AllowedV6 && e.Peer == "fd00:300::1");
            Assert.Contains(kinds, e => e.Kind == "udp" && e.Family == 6 && e.Local == AllowedV6 && e.Peer == "fd00:300::1");
        }
        Assert.DoesNotContain(kinds, e => e.Kind.StartsWith("denied", StringComparison.Ordinal));
        Assert.DoesNotContain(kinds, e => e.Peer.StartsWith("100.64.10.", StringComparison.Ordinal) || e.Peer.StartsWith("fd00:10:", StringComparison.Ordinal));
        return string.Join(" | ", kinds.Select(e => $"{e.Kind}/v{e.Family}/{e.Local}<-{e.Peer}"));
    }

    [Fact]
    public async Task RealEndToEnd_WindowsClientWintun_To_WslLinuxGateway_TcpUdpIcmp()
    {
        if (!GateEnabled) return;
        if (!string.Equals(Environment.GetEnvironmentVariable("TSUBASHARP_MSQUIC_INTEGRATION"), "1", StringComparison.Ordinal))
            throw new InvalidOperationException(GateVariable + "=1 requires TSUBASHARP_MSQUIC_INTEGRATION=1 and a build with -p:MsQuicNativeDll=<staged msquic.dll>.");
        if (!Environment.IsPrivilegedProcess) throw new InvalidOperationException(GateVariable + "=1 requires an elevated Administrator process (Wintun adapter creation and routes).");
        string stateDir = Environment.GetEnvironmentVariable(StateDirVariable) ?? throw new InvalidOperationException(StateDirVariable + " must name the shared host state directory.");
        if (!Path.IsPathFullyQualified(stateDir)) throw new InvalidOperationException(StateDirVariable + " must be an absolute Windows path.");
        Directory.CreateDirectory(stateDir);
        bool dualStack = string.Equals(Environment.GetEnvironmentVariable(Ipv6Variable), "1", StringComparison.Ordinal);
        bool fullTunnel = string.Equals(Environment.GetEnvironmentVariable(FullTunnelVariable), "1", StringComparison.Ordinal);
        if (fullTunnel && !dualStack) throw new InvalidOperationException(FullTunnelVariable + "=1 requires " + Ipv6Variable + "=1 because full tunnel captures both IPv4 and IPv6.");
        string captureMode = fullTunnel ? "full-tunnel-compact-defaults" : "target-and-denied-split";
        string wintunDll = ResolveWintunDll();
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string clientTunName = "tsl3wslc" + suffix;
        string clientStateDir = Path.Combine(Path.GetTempPath(), "tsl3-win-wsl-client-" + suffix);
        Directory.CreateDirectory(clientStateDir);
        var host = new L3WindowsPowerShellSystem("powershell.exe");
        L3TunHost? clientHost = null;
        ITunDevice? preOpenedTun = null;
        WindowsL3PowerShellSession? readinessSession = null;
        var clientTunWrites = new ConcurrentQueue<string>();
        WindowsL3WslObservedClientPlatform? platformObserver = null;
        WindowsL3Route[]? fullTunnelAddedBypassRoutes = null;
        string? productFirewallToken = null;
        var productFirewallRuleNames = new List<string>();
        bool productFirewallCleanupVerified = false;
        bool testCompleted = false;
        try
        {
            Emit($"WSL_E2E_ACTIVE OS={RuntimeInformation.OSDescription} elevated={Environment.IsPrivilegedProcess} msquic=1 wintun={wintunDll} stateDir={stateDir} dualStack={dualStack} captureMode={captureMode}");
            string readyPath = Path.Combine(stateDir, "ready.json");
            string failurePath = Path.Combine(stateDir, "gateway-failure.txt");
            var readyWait = Stopwatch.StartNew();
            while (readyWait.Elapsed < TimeSpan.FromSeconds(150))
            {
                if (File.Exists(failurePath)) throw new XunitException("WSL Linux gateway failed before readiness:\n" + await File.ReadAllTextAsync(failurePath));
                if (File.Exists(readyPath)) break;
                await Task.Delay(150);
            }
            if (!File.Exists(readyPath)) throw new XunitException("WSL Linux gateway did not publish ready.json within 150s.");
            string wslIp = ReadWslIp(stateDir);
            using JsonDocument ready = JsonDocument.Parse(await File.ReadAllTextAsync(readyPath));
            int port = ready.RootElement.GetProperty("port").GetInt32();
            string serverName = ready.RootElement.GetProperty("serverName").GetString() ?? throw new XunitException("ready.json has no serverName.");
            string bearerToken = ready.RootElement.GetProperty("bearerToken").GetString() ?? throw new XunitException("ready.json has no bearerToken.");
            using X509Certificate2 trustRoot = X509Certificate2.CreateFromPem(await File.ReadAllTextAsync(Path.Combine(stateDir, "root.pem")));
            if (dualStack)
            {
                // No IPv6 default-path fixture is installed. When the host has no non-Wintun IPv6 default route, the
                // production Windows client platform leaves non-relay IPv6 protected bypass prefixes explicitly unrouted
                // outside TUN (capture routes are carved and validated disjoint); relay endpoints still fail closed
                // when their family has no physical default path. Target /128 capture routes alone reach the Wintun.
                Emit("WSL_E2E_IPV6_DEFAULT_PATH_NOT_ADDED production_bypass_policy=True test_owned_route=False test_owned_address=False");
            }
            var capturePrefixes = new List<IpPrefix> { IpPrefix.Parse(AllowedV4 + "/32"), IpPrefix.Parse(DeniedV4 + "/32") };
            if (dualStack)
            {
                capturePrefixes.Add(IpPrefix.Parse(AllowedV6 + "/128"));
                capturePrefixes.Add(IpPrefix.Parse(DeniedV6 + "/128"));
            }
            IpPrefix[] fullTunnelReservedPrefixes = fullTunnel ? [IpPrefix.Parse(FullTunnelReservedV4)] : [];
            // Pin the same local-interface snapshot the host planner resolves at confirm time so this test can
            // independently reconstruct the semantic full-tunnel plan and compare it with the applied routes.
            IReadOnlyList<LocalInterface> pinnedLocalInterfaces = fullTunnel ? ResolveLocalInterfacesForPlan() : [];
            // Create the real Wintun adapter ahead of the handshake and let Windows finish its asynchronous adapter/
            // auto-configuration (link-local/APIPA/routes) before the platform transaction snapshots the baseline.
            // The same pre-warmed PowerShell worker is later handed to the production platform, so readiness polling
            // does not add a second cold start. L3TunHost remains the owner of the real device through its documented
            // test/embedding seam; no platform code is bypassed.
            preOpenedTun = TunDeviceFactory.Create(new TunDeviceOptions
            {
                InterfaceName = clientTunName,
                WintunMode = WintunAdapterMode.Create,
                WintunTunnelType = "TsubasaSharp-L3-Wsl-Client",
                WintunDllPath = wintunDll,
            });
            readinessSession = new WindowsL3PowerShellSession(WindowsL3ClientTunBackend.DefaultPowerShellExecutable, WindowsL3ClientTunBackend.PowerShellWorkerScript);
            using (var warmupTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30)))
            {
                await readinessSession.WarmupAsync(warmupTimeout.Token);
            }
            var readinessBackend = new WindowsL3ClientTunBackend(readinessSession, options: null);
            var readinessClock = Stopwatch.StartNew();
            WindowsL3Snapshot baselineSnapshot = await WaitForStableAdapterBaselineAsync(readinessBackend, clientTunName, TimeSpan.FromSeconds(75));
            Emit($"WSL_E2E_ADAPTER_BASELINE_STABLE interface={clientTunName} wait_ms={readinessClock.ElapsedMilliseconds} min_settle_ms=12000 stable_reads=5 poll_ms=400 tentative_rejected=True");
            WindowsL3Adapter? baselineTunAdapter = baselineSnapshot.Adapters.FirstOrDefault(a => string.Equals(a.Name, clientTunName, StringComparison.OrdinalIgnoreCase));
            if (baselineTunAdapter is not null)
            {
                WindowsL3IpInterface? base4 = baselineSnapshot.IpInterfaces.FirstOrDefault(i => i.InterfaceIndex == baselineTunAdapter.InterfaceIndex && i.AddressFamily == "IPv4");
                WindowsL3IpInterface? base6 = baselineSnapshot.IpInterfaces.FirstOrDefault(i => i.InterfaceIndex == baselineTunAdapter.InterfaceIndex && i.AddressFamily == "IPv6");
                if (base4 is not null && base6 is not null)
                {
                    Emit($"WSL_E2E_BASELINE_TUN_INTERFACE metric_v4={base4.Metric} auto_metric_v4={base4.AutomaticMetric} dhcp_v4={base4.Dhcp} mtu_v4={base4.Mtu} metric_v6={base6.Metric} auto_metric_v6={base6.AutomaticMetric} dhcp_v6={base6.Dhcp} mtu_v6={base6.Mtu}");
                }
            }
            var clientOptions = new L3TunHostOptions
            {
                RemoteEndPoint = new IPEndPoint(IPAddress.Parse(wslIp), port),
                ServerName = serverName,
                TrustRoots = [trustRoot],
                BearerToken = bearerToken,
                Capture = fullTunnel ? CaptureConfiguration.FullTunnel : CaptureConfiguration.Split(capturePrefixes.ToArray()),
                StateDirectory = clientStateDir,
                InterfaceName = clientTunName,
                LocalInterfaces = fullTunnel ? pinnedLocalInterfaces : null,
                PlatformReservedPrefixes = fullTunnel ? fullTunnelReservedPrefixes : null,
                RequestedMtu = L3LeaseOptions.CreateDefault(L3AddressFamilies.All).Mtu,
                WintunDllPath = wintunDll,
                WindowsWintunMode = WintunAdapterMode.Create,
                OpenTunDevice = _ =>
                {
                    ITunDevice handoff = preOpenedTun ?? throw new XunitException("The pre-opened real Wintun device was not available for handoff.");
                    preOpenedTun = null;
                    return new WindowsL3WslObservedClientTun(handoff, clientTunWrites);
                },
                CreatePlatform = request =>
                {
                    WindowsL3PowerShellSession warmSession = readinessSession ?? throw new XunitException("The pre-warmed Windows PowerShell session was not available for the client platform.");
                    var platform = WindowsL3ClientTunPlatform.CreateForTesting(request, new TsubasaSharp.Tun.Platform.SystemCommandRunner(), WindowsL3ClientTunBackend.DefaultPowerShellExecutable, windowsOptions: null, session: warmSession);
                    platformObserver = new WindowsL3WslObservedClientPlatform(platform);
                    return platformObserver;
                },
            };
            using var startTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(210));
            clientHost = await L3TunHost.StartAsync(clientOptions, startTimeout.Token);
            Assert.Equal(L3TunHostState.Running, clientHost.State);
            Assert.True(clientHost.PlatformApplied, "client platform was not applied.");
            Assert.NotNull(platformObserver);
            Assert.True(platformObserver!.ApplySucceeded, "observed Windows client platform apply did not complete successfully.");
            Assert.Equal(1, platformObserver.ApplyCount);
            Assert.True(platformObserver.ApplyElapsed < TimeSpan.FromSeconds(10),
                $"Windows client platform apply took {platformObserver.ApplyElapsed.TotalMilliseconds:F0} ms, exceeding the fixed 10-second lease reservation/control budget.");
            bool warmWorker = readinessSession is not null && readinessSession.ProcessStartCount == 1 && readinessSession.HasLiveProcess;
            Assert.True(warmWorker, "The client platform apply did not reuse the single pre-warmed Windows PowerShell worker process.");
            Emit($"WSL_E2E_PLATFORM_APPLY_VERIFIED elapsed_ms={platformObserver.ApplyElapsed.TotalMilliseconds:F0} apply_count=1 default_reservation_ms=10000 default_control_timeout_ms=10000 default_offer_to_confirm_ms=10000 timeout_overrides=none warm_worker={warmWorker} worker_process_starts={readinessSession!.ProcessStartCount} worker_live={readinessSession.HasLiveProcess}");
            L3LeaseSnapshot lease = clientHost.Lease ?? throw new XunitException("client did not receive a lease.");
            Assert.True(L3AddressFamilies.Contains(lease.FamilyMask, L3AddressFamilies.IPv4), "lease has no IPv4 family.");
            IPAddress leaseV4 = lease.Ipv4Address ?? throw new XunitException("lease has no IPv4 address.");
            byte[] leaseOctets = leaseV4.GetAddressBytes();
            Assert.True(leaseOctets[0] == 100 && leaseOctets[1] == 64 && leaseOctets[2] == 10 && leaseOctets[3] > 1 && leaseOctets[3] < 255, "lease IPv4 is outside the 100.64.10.0/24 client pool: " + leaseV4);
            IPAddress? leaseV6 = lease.Ipv6Address;
            if (dualStack)
            {
                Assert.True(L3AddressFamilies.Contains(lease.FamilyMask, L3AddressFamilies.IPv6), "lease has no IPv6 family.");
                Assert.NotNull(leaseV6);
            }
            PlatformTunPlan? fullTunnelPlan = null;
            if (fullTunnel)
            {
                ProtectionPolicy fullTunnelProtections = ProtectionPolicy.Create(
                    remotePrivateOptIns: null,
                    relayEndpoints: [IPAddress.Parse(wslIp)],
                    localInterfaces: pinnedLocalInterfaces,
                    platformReservedPrefixes: fullTunnelReservedPrefixes);
                CapturePlan fullTunnelCapture = CapturePlan.Create(CaptureConfiguration.FullTunnel, fullTunnelProtections);
                Assert.Equal(CaptureMode.FullTunnel, fullTunnelCapture.Capture.Mode);
                foreach (string target in new[] { AllowedV4, DeniedV4, AllowedV6, DeniedV6 })
                    Assert.True(fullTunnelCapture.Capture.CapturesDestination(IPAddress.Parse(target)), "full tunnel plan does not capture " + target);
                fullTunnelPlan = PlatformTunPlan.Create(fullTunnelCapture, new TunInterfaceRequest(clientTunName, leaseV4, leaseV6, lease.Mtu));
            }
            (uint clientIndex, string clientStatus) = await WaitForAdapterAsync(host, clientHost.InterfaceName);
            await WaitUntilBindableAsync(host, leaseV4, clientIndex, TimeSpan.FromSeconds(15));
            IReadOnlyList<L3WindowsRouteInfo> routes4 = await host.GetRoutesAsync(false);
            if (!fullTunnel)
            {
                Assert.Contains(routes4, r => r.DestinationPrefix == AllowedV4 + "/32" && r.InterfaceIndex == clientIndex);
                Assert.Contains(routes4, r => r.DestinationPrefix == DeniedV4 + "/32" && r.InterfaceIndex == clientIndex);
            }
            if (dualStack && leaseV6 is not null)
            {
                await WaitUntilBindableAsync(host, leaseV6, clientIndex, TimeSpan.FromSeconds(15));
                if (!fullTunnel)
                {
                    IReadOnlyList<L3WindowsRouteInfo> routes6 = await host.GetRoutesAsync(true);
                    Assert.Contains(routes6, r => r.InterfaceIndex == clientIndex && r.DestinationPrefix.StartsWith("2606:4700:4700::1111", StringComparison.OrdinalIgnoreCase));
                    Assert.Contains(routes6, r => r.InterfaceIndex == clientIndex && r.DestinationPrefix.StartsWith("2606:4700:4700::1112", StringComparison.OrdinalIgnoreCase));
                }
            }
            // Windows default inbound firewall rules do not reliably deliver translated ICMP Destination Unreachable
            // errors to the tunnel sockets. The production Windows client platform now owns the scoped inbound
            // ICMPv4 type 3 and ICMPv6 type 1 allowances on the tunnel adapter and lease addresses as part of its
            // durable journaled transaction. Verify the product snapshot and the raw Windows Firewall state; the
            // test creates no temporary firewall rules of its own.
            WindowsL3Snapshot appliedSnapshot = await readinessBackend.ReadSnapshotForTestingAsync();
            Assert.True(appliedSnapshot.FirewallAccessible, "Windows Firewall state was unexpectedly inaccessible after client apply: " + appliedSnapshot.FirewallError);
            WindowsL3Adapter appliedAdapter = Assert.Single(appliedSnapshot.Adapters, a => string.Equals(a.Name, clientTunName, StringComparison.OrdinalIgnoreCase));
            productFirewallToken = WindowsL3ClientTunPlanner.FirewallGuidToken(appliedAdapter.Guid);
            string firewallRuleName4 = WindowsL3ClientTunPlanner.FirewallRulePrefix + productFirewallToken + "-ICMPv4";
            string firewallRuleName6 = WindowsL3ClientTunPlanner.FirewallRulePrefix + productFirewallToken + "-ICMPv6";
            productFirewallRuleNames.Add(firewallRuleName4);
            if (dualStack && leaseV6 is not null) productFirewallRuleNames.Add(firewallRuleName6);
            AssertProductFirewallRule(appliedSnapshot, firewallRuleName4, "ICMPv4", 3, clientTunName, leaseV4);
            Emit($"WSL_E2E_CLIENT_FIREWALL_RULE_ADDED name={firewallRuleName4} protocol=ICMPv4 icmp_type=3 direction=Inbound interface={clientTunName} local_address={leaseV4} temporary=False owner=windows_l3_client_platform");
            if (dualStack && leaseV6 is not null)
            {
                AssertProductFirewallRule(appliedSnapshot, firewallRuleName6, "ICMPv6", 1, clientTunName, leaseV6);
                Emit($"WSL_E2E_CLIENT_FIREWALL_RULE_ADDED name={firewallRuleName6} protocol=ICMPv6 icmp_type=1 direction=Inbound interface={clientTunName} local_address={leaseV6} temporary=False owner=windows_l3_client_platform");
            }
            string firewallQuery = "$rules = @(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName 'MSFT_NetFirewallRule' -ErrorAction Stop | Where-Object { $_.ElementName -like 'TsubasaSharp-L3-*' } | Where-Object { @((Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $_ -ErrorAction Stop).InterfaceAlias) -contains '" + clientTunName + "' }); foreach ($rule in $rules) { $addr = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop; $iface = Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop; $port = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop; Write-Output ($rule.ElementName + '|' + $rule.DisplayName + '|' + $rule.Description + '|' + $rule.Direction + '|' + $rule.Action + '|' + $port.Protocol + '|' + $port.IcmpType + '|' + ($iface.InterfaceAlias -join ',') + '|' + ($addr.LocalAddress -join ',') + '|' + $rule.Profile + '|' + $rule.Enabled) }";
            string firewallOutput = await RunPowerShellAsync(firewallQuery, required: true);
            string[] firewallLines = firewallOutput.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Where(line => line.Contains('|', StringComparison.Ordinal)).ToArray();
            Assert.Equal(productFirewallRuleNames.Count, firewallLines.Length);
            AssertRawProductFirewallRule(firewallLines, firewallRuleName4, "ICMPv4", "1", 3, clientTunName, leaseV4);
            if (dualStack && leaseV6 is not null)
            {
                AssertRawProductFirewallRule(firewallLines, firewallRuleName6, "ICMPv6", "58", 1, clientTunName, leaseV6);
            }
            if (fullTunnel)
            {
                fullTunnelAddedBypassRoutes = AssertFullTunnelApplied(baselineSnapshot, appliedSnapshot, (int)clientIndex, fullTunnelPlan!, wslIp);
            }
            Emit($"WSL_E2E_CLIENT_READY interface='{clientHost.InterfaceName}' index={clientIndex} status='{clientStatus}' leaseV4={leaseV4} leaseV6={leaseV6} mtu={lease.Mtu} platformApplied=True server={wslIp}:{port} capture={captureMode}");

            // ================= IPv4 UDP echo: normal Windows socket -> production capture route -> client Wintun -> QUIC -> WSL Linux gateway -> target
            byte[] udpRequest = Encoding.UTF8.GetBytes("win-wsl-udp4");
            byte[] udpReplyBytes = await ReceiveUdpAsync(leaseV4, IPAddress.Parse(AllowedV4), UdpEchoPort, udpRequest, TimeSpan.FromSeconds(15));
            string udpReply = Encoding.UTF8.GetString(udpReplyBytes);
            Assert.Contains("udp peer=203.0.113.1 data=win-wsl-udp4", udpReply);
            Assert.DoesNotContain(leaseV4.ToString(), udpReply);
            Emit($"WSL_E2E_UDP4_ECHO_VERIFIED reply_len={udpReplyBytes.Length} nat_peer=203.0.113.1 lease_source_translated=True");

            // ================= IPv4 TCP connect, greeting, data echo, FIN close
            using (var tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                tcp.Bind(new IPEndPoint(leaseV4, 0));
                using (var connectCts = new CancellationTokenSource(TimeSpan.FromSeconds(15))) await tcp.ConnectAsync(new IPEndPoint(IPAddress.Parse(AllowedV4), TcpPort), connectCts.Token);
                using var stream = new NetworkStream(tcp, ownsSocket: false);
                string greeting = await ReadLineAsync(stream, TimeSpan.FromSeconds(15));
                Assert.Contains("local=8.8.8.8", greeting);
                Assert.Contains("peer=203.0.113.1", greeting);
                Assert.DoesNotContain(leaseV4.ToString(), greeting);
                byte[] tcpRequest = Encoding.UTF8.GetBytes("win-wsl-tcp4\n");
                await stream.WriteAsync(tcpRequest);
                string echo = await ReadLineAsync(stream, TimeSpan.FromSeconds(15));
                Assert.Equal("win-wsl-tcp4", echo);
                tcp.Shutdown(SocketShutdown.Send);
                byte[] tail = new byte[64];
                using var eofCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                int eof = await stream.ReadAsync(tail, eofCts.Token);
                Assert.Equal(0, eof);
                Emit("WSL_E2E_TCP4_ECHO_VERIFIED connect=True greeting_nat_peer=203.0.113.1 data_echo=True fin_close_eof=True");
            }

            // ================= IPv4 ICMP echo (production Ping/ICMP stack, lease source through client capture route)
            using (var ping = new Ping())
            {
                byte[] pingPayload = new byte[56];
                Random.Shared.NextBytes(pingPayload);
                PingReply pingReply = await ping.SendPingAsync(IPAddress.Parse(AllowedV4), 10000, pingPayload);
                if (pingReply.Status != IPStatus.Success) throw new XunitException($"ICMPv4 echo through the Windows client tunnel failed: {pingReply.Status} (roundtrip={pingReply.RoundtripTime}ms).");
                Emit($"WSL_E2E_ICMP4_ECHO_VERIFIED payload=56 status={pingReply.Status} roundtrip_ms={pingReply.RoundtripTime}");
            }

            // ================= Translated ICMPv4 port-unreachable for connected UDP (closed port 9 is allowed by policy)
            bool icmpErrorDelivered = false;
            string udpErrorOutcome;
            using (var errorSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                errorSocket.Bind(new IPEndPoint(leaseV4, 0));
                errorSocket.Connect(new IPEndPoint(IPAddress.Parse(AllowedV4), UdpClosedPort));
                byte[] buffer = new byte[128];
                // Diagnostic observer: capture the raw ICMPv4 error (if any) the Windows stack receives on the lease
                // address, so a timeout distinguishes "not delivered to Windows" from "delivered but not matched to the
                // connected UDP socket". It does not alter packet handling and the gate still requires WSAECONNRESET.
                Socket? rawIcmp = null;
                CancellationTokenSource? rawCts = null;
                Task<string>? rawTask = null;
                Socket? rawIp = null;
                CancellationTokenSource? rawIpCts = null;
                Task<string>? rawIpTask = null;
                try
                {
                    rawIcmp = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Icmp);
                    rawIcmp.Bind(new IPEndPoint(leaseV4, 0));
                    rawCts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
                    rawTask = CaptureRawIcmp4Async(rawIcmp, rawCts.Token);
                }
                catch (SocketException exception)
                {
                    rawTask = Task.FromResult("raw_socket_unavailable=" + exception.SocketErrorCode);
                }
                try
                {
                    rawIp = new Socket(AddressFamily.InterNetwork, SocketType.Raw, (ProtocolType)0);
                    rawIp.Bind(new IPEndPoint(leaseV4, 0));
                    rawIpCts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
                    rawIpTask = CaptureRawIpv4Async(rawIp, rawIpCts.Token);
                }
                catch (SocketException exception)
                {
                    rawIpTask = Task.FromResult("raw_ip_unavailable=" + exception.SocketErrorCode);
                }
                try
                {
                    await errorSocket.SendAsync(Encoding.UTF8.GetBytes("win-wsl-closed-port"), SocketFlags.None);
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                    _ = await errorSocket.ReceiveAsync(buffer, SocketFlags.None, cts.Token);
                    udpErrorOutcome = "unexpected_udp_reply";
                }
                catch (SocketException exception)
                {
                    udpErrorOutcome = "socket_error=" + exception.SocketErrorCode + ":" + exception.NativeErrorCode;
                    icmpErrorDelivered = exception.SocketErrorCode == SocketError.ConnectionReset;
                }
                catch (OperationCanceledException)
                {
                    udpErrorOutcome = "receive_timeout_10s";
                }
                string rawObservation = "not_started";
                if (rawTask is not null)
                {
                    try { rawObservation = await rawTask.WaitAsync(TimeSpan.FromSeconds(3)); }
                    catch (TimeoutException) { rawObservation = "raw_capture_still_waiting"; }
                }
                string rawIpObservation = "not_started";
                if (rawIpTask is not null)
                {
                    try { rawIpObservation = await rawIpTask.WaitAsync(TimeSpan.FromSeconds(3)); }
                    catch (TimeoutException) { rawIpObservation = "raw_ip_capture_still_waiting"; }
                }
                rawCts?.Cancel();
                rawIcmp?.Dispose();
                rawIpCts?.Cancel();
                rawIp?.Dispose();
                if (!icmpErrorDelivered)
                {
                    string firewall = await RunPowerShellAsync("Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction | Format-Table -AutoSize | Out-String -Width 200");
                    string rules = await RunPowerShellAsync("Get-NetFirewallRule -DisplayName \"*Destination Unreachable*\" | Select-Object DisplayName,Enabled,Profile,Direction,Action | Format-Table -AutoSize | Out-String -Width 240");
                    string profiles = await RunPowerShellAsync("Get-NetConnectionProfile | Select-Object InterfaceAlias,NetworkCategory,IPv4Connectivity,IPv6Connectivity | Format-Table -AutoSize | Out-String -Width 200");
                    string icmpWrites = string.Join(" || ", clientTunWrites.Where(w => w.Contains("proto=1", StringComparison.Ordinal)).TakeLast(4));
                    throw new XunitException($"Connected UDP socket did not receive the translated ICMPv4 port-unreachable as WSAECONNRESET within 10s (outcome={udpErrorOutcome}; raw_icmp={rawObservation}; raw_ip={rawIpObservation}; client_tun_icmp_writes=[{icmpWrites}]; firewall={firewall.Trim()}; rules={rules.Trim()}; profiles={profiles.Trim()}; client_stats={clientHost?.Statistics}).");
                }
            }
            Assert.True(icmpErrorDelivered, "Translated ICMPv4 port-unreachable was not surfaced to the Windows UDP socket as WSAECONNRESET.");
            Emit("WSL_E2E_ICMP4_ERROR_VERIFIED socket_error=WSAECONNRESET closed_port=9 translation=nat44");

            // ================= Policy deny: unallowed port and unallowed destination must be silently dropped before target
            await AssertUdpSilentAsync(leaseV4, IPAddress.Parse(AllowedV4), UdpPolicyDeniedPort, 2000);
            await AssertUdpSilentAsync(leaseV4, IPAddress.Parse(DeniedV4), UdpEchoPort, 2000);
            await AssertTcpDeniedAsync(leaseV4, IPAddress.Parse(AllowedV4), TcpPolicyDeniedPort, 2500);
            await AssertTcpDeniedAsync(leaseV4, IPAddress.Parse(DeniedV4), TcpPort, 2500);
            using (var ping = new Ping())
            {
                PingReply deniedPing = await ping.SendPingAsync(IPAddress.Parse(DeniedV4), 2000, new byte[56]);
                Assert.NotEqual(IPStatus.Success, deniedPing.Status);
            }
            Emit("WSL_E2E_POLICY_DENY_VERIFIED denied_port_udp=True denied_target_udp=True denied_port_tcp=True denied_target_tcp=True denied_target_icmp4=True");

            // ================= Optional IPv6 host path (only when the runner exposes a non-Wintun IPv6 default path)
            if (dualStack && leaseV6 is not null)
            {
                byte[] udp6Request = Encoding.UTF8.GetBytes("win-wsl-udp6");
                byte[] udp6ReplyBytes = await ReceiveUdpAsync(leaseV6, IPAddress.Parse(AllowedV6), UdpEchoPort, udp6Request, TimeSpan.FromSeconds(15));
                string udp6Reply = Encoding.UTF8.GetString(udp6ReplyBytes);
                Assert.Contains("udp peer=fd00:300::1 data=win-wsl-udp6", udp6Reply);
                Assert.DoesNotContain(leaseV6.ToString(), udp6Reply);
                Emit($"WSL_E2E_UDP6_ECHO_VERIFIED reply_len={udp6ReplyBytes.Length} nat_peer=fd00:300::1 lease_source_translated=True");
                using (var tcp6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp))
                {
                    tcp6.Bind(new IPEndPoint(leaseV6, 0));
                    using (var connectCts = new CancellationTokenSource(TimeSpan.FromSeconds(15))) await tcp6.ConnectAsync(new IPEndPoint(IPAddress.Parse(AllowedV6), TcpPort), connectCts.Token);
                    using var stream6 = new NetworkStream(tcp6, ownsSocket: false);
                    string greeting6 = await ReadLineAsync(stream6, TimeSpan.FromSeconds(15));
                    Assert.Contains("local=2606:4700:4700::1111", greeting6);
                    Assert.Contains("peer=fd00:300::1", greeting6);
                    Assert.DoesNotContain(leaseV6.ToString(), greeting6);
                    await stream6.WriteAsync(Encoding.UTF8.GetBytes("win-wsl-tcp6\n"));
                    Assert.Equal("win-wsl-tcp6", await ReadLineAsync(stream6, TimeSpan.FromSeconds(15)));
                    tcp6.Shutdown(SocketShutdown.Send);
                    byte[] tail6 = new byte[64];
                    using var eofCts6 = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                    Assert.Equal(0, await stream6.ReadAsync(tail6, eofCts6.Token));
                    Emit("WSL_E2E_TCP6_ECHO_VERIFIED connect=True greeting_nat_peer=fd00:300::1 data_echo=True fin_close_eof=True");
                }
                using (var ping6 = new Ping())
                {
                    PingReply pingReply6 = await ping6.SendPingAsync(IPAddress.Parse(AllowedV6), 10000, new byte[56]);
                    if (pingReply6.Status != IPStatus.Success) throw new XunitException($"ICMPv6 echo through the Windows client tunnel failed: {pingReply6.Status}.");
                    Emit($"WSL_E2E_ICMP6_ECHO_VERIFIED payload=56 status={pingReply6.Status} roundtrip_ms={pingReply6.RoundtripTime}");
                }
                bool icmpv6ErrorDelivered = false;
                using (var errorSocket6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp))
                {
                    errorSocket6.Bind(new IPEndPoint(leaseV6, 0));
                    errorSocket6.Connect(new IPEndPoint(IPAddress.Parse(AllowedV6), UdpClosedPort));
                    byte[] buffer6 = new byte[128];
                    Socket? rawIcmp6 = null;
                    CancellationTokenSource? rawCts6 = null;
                    Task<string>? rawTask6 = null;
                    try
                    {
                        rawIcmp6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Raw, (ProtocolType)58);
                        rawIcmp6.Bind(new IPEndPoint(leaseV6, 0));
                        rawCts6 = new CancellationTokenSource(TimeSpan.FromSeconds(12));
                        rawTask6 = CaptureRawIcmp6Async(rawIcmp6, rawCts6.Token);
                    }
                    catch (SocketException exception)
                    {
                        rawTask6 = Task.FromResult("raw_socket_unavailable=" + exception.SocketErrorCode);
                    }
                    string udp6ErrorOutcome;
                    try
                    {
                        await errorSocket6.SendAsync(Encoding.UTF8.GetBytes("win-wsl-closed-port-v6"), SocketFlags.None);
                        using var cts6 = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                        _ = await errorSocket6.ReceiveAsync(buffer6, SocketFlags.None, cts6.Token);
                        udp6ErrorOutcome = "unexpected_udp_reply";
                    }
                    catch (SocketException exception)
                    {
                        udp6ErrorOutcome = "socket_error=" + exception.SocketErrorCode + ":" + exception.NativeErrorCode;
                        icmpv6ErrorDelivered = exception.SocketErrorCode == SocketError.ConnectionReset;
                    }
                    catch (OperationCanceledException)
                    {
                        udp6ErrorOutcome = "receive_timeout_10s";
                    }
                    string rawObservation6 = "not_started";
                    if (rawTask6 is not null)
                    {
                        try { rawObservation6 = await rawTask6.WaitAsync(TimeSpan.FromSeconds(3)); }
                        catch (TimeoutException) { rawObservation6 = "raw_capture_still_waiting"; }
                    }
                    rawCts6?.Cancel();
                    rawIcmp6?.Dispose();
                    if (!icmpv6ErrorDelivered)
                    {
                        string fw6 = await RunPowerShellAsync("Get-NetFirewallRule -DisplayName '*ICMPv6*' | Select-Object DisplayName,Enabled,Profile,Direction,Action | Format-Table -AutoSize | Out-String -Width 240");
                        string writes6 = string.Join(" || ", clientTunWrites.Where(w => w.Contains(" v6 ", StringComparison.Ordinal) && w.Contains("proto=58", StringComparison.Ordinal)).TakeLast(6));
                        throw new XunitException($"Connected IPv6 UDP socket did not receive the translated ICMPv6 port-unreachable as WSAECONNRESET within 10s (outcome={udp6ErrorOutcome}; raw_icmpv6={rawObservation6}; client_tun_icmpv6_writes=[{writes6}]; client_stats={clientHost.Statistics}; firewall_icmpv6_rules={fw6.Trim()}).");
                    }
                }
                Assert.True(icmpv6ErrorDelivered, "Translated ICMPv6 port-unreachable was not surfaced to the Windows UDP socket as WSAECONNRESET.");
                Emit("WSL_E2E_ICMP6_ERROR_VERIFIED socket_error=WSAECONNRESET closed_port=9 translation=nat66");
                await AssertUdpSilentAsync(leaseV6, IPAddress.Parse(AllowedV6), UdpPolicyDeniedPort, 2000);
                await AssertUdpSilentAsync(leaseV6, IPAddress.Parse(DeniedV6), UdpEchoPort, 2000);
                await AssertTcpDeniedAsync(leaseV6, IPAddress.Parse(AllowedV6), TcpPolicyDeniedPort, 2500);
                await AssertTcpDeniedAsync(leaseV6, IPAddress.Parse(DeniedV6), TcpPort, 2500);
                using (var ping6 = new Ping())
                {
                    PingReply deniedPing6 = await ping6.SendPingAsync(IPAddress.Parse(DeniedV6), 2000, new byte[56]);
                    Assert.NotEqual(IPStatus.Success, deniedPing6.Status);
                }
                Emit("WSL_E2E_POLICY_DENY_V6_VERIFIED denied_port_udp=True denied_target_udp=True denied_port_tcp=True denied_target_tcp=True denied_target_icmp6=True");
            }

            string targetSummary = await ReadTargetLogAsync(Path.Combine(stateDir, "target.jsonl"), dualStack);
            Emit($"WSL_E2E_TARGET_LOG_VERIFIED {targetSummary}");

            // ================= Gateway shutdown, client fault/blackhole, explicit client rollback
            WriteMarker(stateDir, "phase1-done", "phase1-done");
            string stoppedPath = Path.Combine(stateDir, "gateway-stopped");
            string gatewayFailurePath = Path.Combine(stateDir, "gateway-failure.txt");
            var stopWait = Stopwatch.StartNew();
            while (stopWait.Elapsed < TimeSpan.FromSeconds(90))
            {
                if (File.Exists(gatewayFailurePath)) throw new XunitException("WSL Linux gateway failed during shutdown/cleanup:\n" + await File.ReadAllTextAsync(gatewayFailurePath));
                if (File.Exists(stoppedPath)) break;
                await Task.Delay(150);
            }
            if (!File.Exists(stoppedPath)) throw new XunitException("WSL Linux gateway did not publish gateway-stopped within 90s.");
            using (var completionWait = new CancellationTokenSource(TimeSpan.FromSeconds(15)))
            {
                await clientHost.Completion.WaitAsync(completionWait.Token);
            }
            Assert.Equal(L3TunHostState.Faulted, clientHost.State);
            Assert.True(clientHost.PlatformApplied, "unexpected session loss must keep the client TUN/capture routes in place until explicit stop.");
            Assert.Equal("l3.session_closed", clientHost.LastErrorCode);
            IReadOnlyList<L3WindowsRouteInfo> heldRoutes4 = await host.GetRoutesAsync(false);
            if (fullTunnel)
            {
                Assert.Contains(heldRoutes4, r => r.InterfaceIndex == clientIndex && r.DestinationPrefix == "0.0.0.0/0");
                IReadOnlyList<L3WindowsRouteInfo> heldRoutes6 = await host.GetRoutesAsync(true);
                Assert.Contains(heldRoutes6, r => r.InterfaceIndex == clientIndex && r.DestinationPrefix == "::/0");
            }
            else
            {
                Assert.Contains(heldRoutes4, r => r.InterfaceIndex == clientIndex && r.DestinationPrefix == AllowedV4 + "/32");
            }
            // Blackhole proof for captured destinations: while the host is Faulted the Wintun capture routes remain,
            // no traffic falls back to a physical path, and a fresh real TCP connect receives no response.
            await AssertTcpDeniedAsync(leaseV4, IPAddress.Parse(AllowedV4), TcpPort, 1500);
            bool blackholeV6TimedOut = false;
            if (dualStack && leaseV6 is not null)
            {
                await AssertTcpDeniedAsync(leaseV6, IPAddress.Parse(AllowedV6), TcpPort, 1500);
                blackholeV6TimedOut = true;
            }
            Emit($"WSL_E2E_BLACKHOLE_AFTER_SERVER_SHUTDOWN client_state=Faulted platform_kept=True last_error=l3.session_closed capture_mode={captureMode} capture_routes_retained=True");
            Emit($"WSL_E2E_CAPTURE_BLACKHOLE_NO_LEAK_VERIFIED connect_v4={AllowedV4}:{TcpPort} timeout_v4=True connect_v6={AllowedV6}:{TcpPort} timeout_v6={blackholeV6TimedOut} physical_fallback=False scope=captured_destinations");

            L3TunHost stopping = clientHost;
            await stopping.StopAsync();
            clientHost = null;
            Assert.Equal(L3TunHostState.Stopped, stopping.State);
            Assert.False(stopping.PlatformApplied, "explicit stop must clear the applied client platform transaction.");
            Assert.DoesNotContain(await host.GetAdaptersAsync(), a => string.Equals(a.Name, clientTunName, StringComparison.OrdinalIgnoreCase));
            IReadOnlyList<L3WindowsRouteInfo> finalRoutes4 = await host.GetRoutesAsync(false);
            if (fullTunnel)
            {
                Assert.DoesNotContain(finalRoutes4, r => r.InterfaceIndex == clientIndex && r.DestinationPrefix == "0.0.0.0/0");
                IReadOnlyList<L3WindowsRouteInfo> finalRoutes6 = await host.GetRoutesAsync(true);
                Assert.DoesNotContain(finalRoutes6, r => r.InterfaceIndex == clientIndex && r.DestinationPrefix == "::/0");
            }
            else
            {
                Assert.DoesNotContain(finalRoutes4, r => r.InterfaceIndex == clientIndex && r.DestinationPrefix == AllowedV4 + "/32");
                Assert.DoesNotContain(finalRoutes4, r => r.InterfaceIndex == clientIndex && r.DestinationPrefix == DeniedV4 + "/32");
            }
            // The platform owns and disposes the pre-warmed session it was handed on stop; verify rollback through a fresh
            // product snapshot session rather than reusing the disposed readiness session.
            WindowsL3Snapshot rolledBackSnapshot;
            await using (var rollbackReadSession = new WindowsL3PowerShellSession(WindowsL3ClientTunBackend.DefaultPowerShellExecutable, WindowsL3ClientTunBackend.PowerShellWorkerScript))
            {
                using var rollbackReadTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                await rollbackReadSession.WarmupAsync(rollbackReadTimeout.Token);
                var rollbackReadBackend = new WindowsL3ClientTunBackend(rollbackReadSession, options: null);
                rolledBackSnapshot = await rollbackReadBackend.ReadSnapshotForTestingAsync();
            }
            Assert.True(rolledBackSnapshot.FirewallAccessible, "Windows Firewall state was unexpectedly inaccessible after client rollback: " + rolledBackSnapshot.FirewallError);
            Assert.DoesNotContain(rolledBackSnapshot.FirewallRules, r => productFirewallRuleNames.Contains(r.Name, StringComparer.Ordinal));
            if (fullTunnel)
            {
                Assert.NotNull(fullTunnelAddedBypassRoutes);
                AssertNoFullTunnelRouteResidue(rolledBackSnapshot, fullTunnelAddedBypassRoutes!, (int)clientIndex);
                Emit($"WSL_E2E_FULL_TUNNEL_ROLLBACK_VERIFIED bypass_owned_routes_removed={fullTunnelAddedBypassRoutes!.Length} capture_tun_routes_removed=True no_owned_route_residue=True");
            }
            string firewallAbsence = await RunPowerShellAsync("$rules = @(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName 'MSFT_NetFirewallRule' -ErrorAction Stop | Where-Object { $_.ElementName -like 'TsubasaSharp-L3-*' } | Where-Object { @((Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $_ -ErrorAction Stop).InterfaceAlias) -contains '" + clientTunName + "' }); if ($rules.Count -eq 0) { 'absent' } else { 'present:' + ($rules.ElementName -join ',') }", required: true);
            if (!firewallAbsence.Contains("absent", StringComparison.Ordinal) || firewallAbsence.Contains("present:", StringComparison.Ordinal))
                throw new XunitException("Product-owned ICMP firewall rules were not removed by client rollback: " + firewallAbsence);
            foreach (string ruleName in productFirewallRuleNames)
            {
                Emit($"WSL_E2E_CLIENT_FIREWALL_RULE_REMOVED name={ruleName} absent=True owner=windows_l3_client_platform");
            }
            productFirewallCleanupVerified = true;
            Emit("WSL_E2E_CLIENT_ROLLBACK_VERIFIED adapter_removed=True capture_routes_removed=True lease_addresses_removed=True product_owned_firewall_rules_removed=True");
            WriteMarker(stateDir, "client-done", "client-done");
            Emit($"WSL_E2E_FULL_VERIFIED client_tun=True client_platform=True quic=True server_stack=wsl2_linux_kernel gateway_linux=True nat44=True tcp4_echo=True udp4_echo=True icmp4_echo=True icmp4_error=True policy_deny4=True client_rollback=True ipv6_host_e2e={dualStack} ipv6_gateway_wsl={dualStack} capture_mode={captureMode} full_tunnel={fullTunnel} platform_reserved={(fullTunnel ? FullTunnelReservedV4 : "none")} firewall_allowance=product_owned_scoped_icmpv4_type3_and_icmpv6_type1 windows_windivert_gateway_host_path=E2E_STAGE_B_ONLY windows_server_same_topology=blocked_container_driver_install_single_host_lease_local");
            testCompleted = true;
        }
        catch (Exception exception)
        {
            try { WriteMarker(stateDir, "client-failure.txt", exception.ToString()); } catch (Exception) { }
            throw;
        }
        finally
        {
            if (preOpenedTun is not null) { try { await preOpenedTun.DisposeAsync(); } catch (Exception) { } }
            if (clientHost is not null) { try { await clientHost.DisposeAsync(); } catch (Exception) { } }
            if (readinessSession is not null) { try { await readinessSession.DisposeAsync(); } catch (Exception) { } }
            string firewallCleanup = productFirewallCleanupVerified ? "removed_by_product_verified" : "not_checked";
            if (!productFirewallCleanupVerified)
            {
                try
                {
                    // Failure-path safety net only: remove any product-owned rule still attached to this test's unique
                    // tunnel alias. The success path above must already have observed rollback removing the rules.
                    string aliasFilter = "Where-Object { @((Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue).InterfaceAlias) -contains '" + clientTunName + "' }";
                    string cleanupCommand =
                        "$found = @(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName 'MSFT_NetFirewallRule' -ErrorAction Stop | Where-Object { $_.ElementName -like 'TsubasaSharp-L3-*' } | " + aliasFilter + "); "
                        + "foreach ($rule in $found) { Remove-NetFirewallRule -Name $rule.ElementName -Confirm:$false -ErrorAction Stop }; "
                        + "$remaining = @(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName 'MSFT_NetFirewallRule' -ErrorAction Stop | Where-Object { $_.ElementName -like 'TsubasaSharp-L3-*' } | " + aliasFilter + "); "
                        + "Write-Output ('found=' + $found.Count + ';remaining=' + $(if ($remaining.Count -eq 0) { 'absent' } else { 'present:' + ($remaining.ElementName -join ',') }) + ';names=' + ($found.ElementName -join ','))";
                    string firewallState = await RunPowerShellAsync(cleanupCommand, required: true);
                    if (firewallState.Contains(";remaining=absent", StringComparison.Ordinal))
                    {
                        int foundMarker = firewallState.IndexOf("found=", StringComparison.Ordinal);
                        int foundEnd = firewallState.IndexOf(';', foundMarker);
                        int foundCount = foundMarker >= 0 && foundEnd > foundMarker && int.TryParse(firewallState[(foundMarker + 6)..foundEnd], out int parsed) ? parsed : -1;
                        if (foundCount > 0)
                        {
                            firewallCleanup = "removed_by_test_fallback_verified";
                            List<string> removedNames = productFirewallRuleNames.Count > 0
                                ? productFirewallRuleNames
                                : firewallState.Split(";names=", 2, StringSplitOptions.None)[1].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
                            foreach (string ruleName in removedNames)
                            {
                                Emit($"WSL_E2E_CLIENT_FIREWALL_RULE_REMOVED name={ruleName} absent=True owner=test_fallback_cleanup");
                            }
                        }
                        else
                        {
                            firewallCleanup = productFirewallRuleNames.Count > 0 ? "already_absent_verified" : "not_owned";
                        }
                    }
                    else
                    {
                        firewallCleanup = "still_present";
                    }
                }
                catch (Exception exception)
                {
                    firewallCleanup = "cleanup_error:" + exception.GetType().Name;
                }
            }
            try { Directory.Delete(clientStateDir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            bool firewallRulesCleanupVerified = firewallCleanup is "removed_by_product_verified" or "removed_by_test_fallback_verified" or "already_absent_verified" or "not_owned";
            if (testCompleted && productFirewallRuleNames.Count > 0 && !firewallRulesCleanupVerified)
            {
                throw new XunitException($"Product-owned ICMP firewall rules cleanup was not verified (state={firewallCleanup}).");
            }
        }
    }

    private static IReadOnlyList<LocalInterface> ResolveLocalInterfacesForPlan()
    {
        var interfaces = new List<LocalInterface>();
        foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.OperationalStatus != OperationalStatus.Up || adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;
            foreach (UnicastIPAddressInformation unicast in adapter.GetIPProperties().UnicastAddresses)
            {
                if (unicast.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    interfaces.Add(new LocalInterface(unicast.Address, unicast.PrefixLength));
            }
        }
        return interfaces;
    }

    private static int InterfaceMetric(WindowsL3Snapshot snapshot, int interfaceIndex, string addressFamily)
    {
        WindowsL3IpInterface row = snapshot.IpInterfaces.First(candidate => candidate.InterfaceIndex == interfaceIndex
            && string.Equals(candidate.AddressFamily, addressFamily, StringComparison.OrdinalIgnoreCase));
        return row.Metric;
    }

    private static string RouteKey(WindowsL3Route route)
        => string.Join("|", route.InterfaceIndex, route.AddressFamily, route.Prefix, route.NextHop, route.RouteMetric, route.Protocol);

    private static void AssertNoFullTunnelRouteResidue(WindowsL3Snapshot rolledBack, WindowsL3Route[] addedBypassRoutes, int clientIndex)
    {
        Assert.DoesNotContain(rolledBack.Routes, route => route.InterfaceIndex == clientIndex);
        HashSet<string> addedKeys = addedBypassRoutes.Select(RouteKey).ToHashSet(StringComparer.Ordinal);
        WindowsL3Route[] remaining = rolledBack.Routes.Where(route => addedKeys.Contains(RouteKey(route))).ToArray();
        Assert.True(remaining.Length == 0, "Platform-owned full-tunnel bypass routes remain after rollback: "
            + string.Join(", ", remaining.Select(route => route.InterfaceIndex + ":" + route.Prefix + "->" + route.NextHop)));
    }

    private WindowsL3Route[] AssertFullTunnelApplied(WindowsL3Snapshot baseline, WindowsL3Snapshot applied, int clientIndex, PlatformTunPlan plan, string relayV4)
    {
        WindowsL3Route[] added = applied.Routes
            .Where(route => !baseline.Routes.Any(existing => RouteKey(existing) == RouteKey(route)))
            .ToArray();
        WindowsL3Route[] addedTunDefaults = added.Where(route => route.InterfaceIndex == clientIndex && route.Prefix.PrefixLength == 0).ToArray();
        Assert.Equal(2, addedTunDefaults.Length);
        WindowsL3Route default4 = Assert.Single(addedTunDefaults, route => route.Prefix == IpPrefix.IPv4All);
        WindowsL3Route default6 = Assert.Single(addedTunDefaults, route => route.Prefix == IpPrefix.IPv6All);
        Assert.Equal(IPAddress.Any, default4.NextHop);
        Assert.Equal(IPAddress.IPv6Any, default6.NextHop);
        Assert.All(addedTunDefaults, route => Assert.Equal(1, route.RouteMetric));
        Assert.All(addedTunDefaults, route => Assert.Equal("NetMgmt", route.Protocol, ignoreCase: true));
        Assert.All(added.Where(route => route.InterfaceIndex == clientIndex && route.Prefix.PrefixLength > 0), route =>
            Assert.Contains(plan.BypassRoutes, bypass => bypass.Prefix.IsIPv4 == route.Prefix.IsIPv4
                && bypass.Prefix.PrefixLength <= route.Prefix.PrefixLength
                && IpPrefixMath.Intersect([route.Prefix], [bypass.Prefix]).Length != 0));

        WindowsL3Route[] addedBypass = added.Where(route => route.InterfaceIndex != clientIndex
            && string.Equals(route.Protocol, "NetMgmt", StringComparison.OrdinalIgnoreCase)).ToArray();
        Assert.NotEmpty(addedBypass);
        Assert.All(addedBypass, route => Assert.Contains(plan.BypassRoutes, bypass => bypass.Prefix.IsIPv4 == route.Prefix.IsIPv4
            && bypass.Prefix.PrefixLength <= route.Prefix.PrefixLength
            && IpPrefixMath.Intersect([route.Prefix], [bypass.Prefix]).Length != 0));

        IpPrefix[] nonTunPrefixes4 = applied.Routes.Where(route => route.InterfaceIndex != clientIndex && route.Prefix.IsIPv4 && route.Prefix.PrefixLength > 0).Select(route => route.Prefix).ToArray();
        IpPrefix[] nonTunPrefixes6 = applied.Routes.Where(route => route.InterfaceIndex != clientIndex && !route.Prefix.IsIPv4 && route.Prefix.PrefixLength > 0).Select(route => route.Prefix).ToArray();
        foreach (PlatformRouteRequirement bypass in plan.BypassRoutes)
        {
            IpPrefix[] covering = bypass.Prefix.IsIPv4 ? nonTunPrefixes4 : nonTunPrefixes6;
            Assert.True(IpPrefixMath.Subtract([bypass.Prefix], covering).Length == 0,
                $"Protected full-tunnel bypass prefix {bypass.Prefix} is not fully covered by non-TUN routes with prefix length > 0.");
        }
        IpPrefix relayPrefix = IpPrefix.Create(IPAddress.Parse(relayV4), 32);
        Assert.True(IpPrefixMath.Subtract([relayPrefix], nonTunPrefixes4).Length == 0,
            $"Full-tunnel relay endpoint {relayV4}/32 is not covered by a non-TUN IPv4 route.");

        foreach (string targetText in new[] { AllowedV4, DeniedV4, AllowedV6, DeniedV6 })
        {
            IPAddress target = IPAddress.Parse(targetText);
            bool targetIsV4 = target.AddressFamily == AddressFamily.InterNetwork;
            Assert.DoesNotContain(applied.Routes, route => route.InterfaceIndex != clientIndex && route.Prefix.IsIPv4 == targetIsV4
                && route.Prefix.PrefixLength > 0 && route.Prefix.Contains(target));
        }

        int tunEffective4 = InterfaceMetric(applied, clientIndex, "IPv4") + default4.RouteMetric;
        int tunEffective6 = InterfaceMetric(applied, clientIndex, "IPv6") + default6.RouteMetric;
        foreach (WindowsL3Route physicalDefault in applied.Routes.Where(route => route.InterfaceIndex != clientIndex && route.Prefix.PrefixLength == 0))
        {
            int physicalEffective = InterfaceMetric(applied, physicalDefault.InterfaceIndex, physicalDefault.AddressFamily) + physicalDefault.RouteMetric;
            int tunEffective = physicalDefault.Prefix.IsIPv4 ? tunEffective4 : tunEffective6;
            Assert.True(tunEffective < physicalEffective,
                $"Full-tunnel default {physicalDefault.Prefix} on interface {physicalDefault.InterfaceIndex} has effective metric {physicalEffective}, not worse than the Wintun capture default effective metric {tunEffective}.");
        }
        Emit($"WSL_E2E_FULL_TUNNEL_ROUTES_VERIFIED capture_defaults=0.0.0.0/0,::/0 tun_capture_routes=2 tun_effective_metric_v4={tunEffective4} tun_effective_metric_v6={tunEffective6} bypass_plan_prefixes={plan.BypassRoutes.Length} bypass_routes_owned_added={addedBypass.Length} all_bypass_prefixes_covered=True relay_v4_covered_by_non_tun=True target_more_specific_non_tun_routes=0 platform_reserved={FullTunnelReservedV4}");
        return addedBypass;
    }

    private static void AssertProductFirewallRule(WindowsL3Snapshot snapshot, string name, string protocol, int icmpType, string interfaceAlias, IPAddress localAddress)
    {
        WindowsL3FirewallRule rule = Assert.Single(snapshot.FirewallRules, candidate => string.Equals(candidate.Name, name, StringComparison.Ordinal));
        Assert.Equal(name, rule.DisplayName);
        Assert.StartsWith("TsubasaSharp L3 client inbound " + protocol + " type " + icmpType.ToString(System.Globalization.CultureInfo.InvariantCulture), rule.Description, StringComparison.Ordinal);
        Assert.Equal("Inbound", rule.Direction);
        Assert.Equal("Allow", rule.Action);
        Assert.Equal(protocol, rule.Protocol);
        Assert.Equal(icmpType, rule.IcmpType);
        Assert.Equal(interfaceAlias, rule.InterfaceAlias);
        Assert.Equal(localAddress.ToString(), rule.LocalAddress);
        Assert.Equal("Any", rule.Profile);
        Assert.True(rule.Enabled);
        Assert.Equal(string.Empty, snapshot.FirewallError);
    }

    private static void AssertRawProductFirewallRule(string[] lines, string name, string protocol, string protocolNumber, int icmpType, string interfaceAlias, IPAddress localAddress)
    {
        string line = Assert.Single(lines, candidate => candidate.StartsWith(name + "|", StringComparison.Ordinal));
        string[] fields = line.Split('|');
        Assert.Equal(11, fields.Length);
        Assert.Equal(name, fields[0]);
        Assert.Equal(name, fields[1]);
        Assert.StartsWith("TsubasaSharp L3 client inbound " + protocol + " type " + icmpType.ToString(System.Globalization.CultureInfo.InvariantCulture), fields[2], StringComparison.Ordinal);
        Assert.Equal("Inbound", fields[3]);
        Assert.Equal("Allow", fields[4]);
        Assert.True(string.Equals(fields[5], protocol, StringComparison.OrdinalIgnoreCase) || fields[5] == protocolNumber,
            $"Raw firewall rule protocol '{fields[5]}' was neither {protocol} nor numeric {protocolNumber}.");
        Assert.Equal(icmpType.ToString(), fields[6]);
        Assert.Equal(interfaceAlias, fields[7]);
        Assert.Equal(localAddress.ToString(), fields[8]);
        Assert.Contains("Any", fields[9].Split(',', StringSplitOptions.TrimEntries));
        Assert.Equal("True", fields[10]);
    }

    private static async Task<(int ExitCode, string Output)> RunProcessAsync(string fileName, params string[] arguments)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(fileName)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            },
        };
        foreach (string argument in arguments) process.StartInfo.ArgumentList.Add(argument);
        if (!process.Start()) throw new XunitException("Could not start " + fileName + ".");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return (process.ExitCode, ((await stdout) + " " + (await stderr)).Trim());
    }

    // Fresh Wintun adapters can add APIPA/link-local addresses and Local routes several seconds after creation.
    // The platform deliberately refuses to journal a baseline that changes between PrepareAsync and ReadAsync, so
    // the real-device gate must wait for OS auto-configuration to settle before the handshake starts. Readiness uses
    // the production snapshot reader and the same relevant-state projection as the baseline (adapter/interface,
    // TUN addresses and routes, all default routes, and routes intersecting the capture prefixes).
    private static async Task<WindowsL3Snapshot> WaitForStableAdapterBaselineAsync(WindowsL3ClientTunBackend backend, string adapterName, TimeSpan timeout)
    {
        var clock = Stopwatch.StartNew();
        var readyClock = new Stopwatch();
        string? lastSignature = null;
        int stableReads = 0;
        WindowsL3Snapshot? last = null;
        while (clock.Elapsed < timeout)
        {
            WindowsL3Snapshot snapshot = await backend.ReadSnapshotForTestingAsync();
            last = snapshot;
            WindowsL3Adapter? adapter = snapshot.Adapters.FirstOrDefault(candidate => string.Equals(candidate.Name, adapterName, StringComparison.OrdinalIgnoreCase));
            if (adapter is not null && adapter.InterfaceIndex > 0 && string.Equals(adapter.Status, "Up", StringComparison.OrdinalIgnoreCase))
            {
                bool ready4 = snapshot.IpInterfaces.Any(row => row.InterfaceIndex == adapter.InterfaceIndex && row.AddressFamily == "IPv4" && string.Equals(row.ConnectionState, "Connected", StringComparison.OrdinalIgnoreCase));
                bool ready6 = snapshot.IpInterfaces.Any(row => row.InterfaceIndex == adapter.InterfaceIndex && row.AddressFamily == "IPv6" && string.Equals(row.ConnectionState, "Connected", StringComparison.OrdinalIgnoreCase));
                if (ready4 && ready6)
                {
                    if (!readyClock.IsRunning) readyClock.Start();
                    bool tentative = snapshot.Addresses.Any(address => address.InterfaceIndex == adapter.InterfaceIndex
                        && string.Equals(address.AddressState, "Tentative", StringComparison.OrdinalIgnoreCase));
                    string signature = AdapterBaselineSignature(snapshot, adapter.InterfaceIndex);
                    if (tentative)
                    {
                        stableReads = 0;
                        lastSignature = null;
                    }
                    else if (lastSignature is not null && string.Equals(lastSignature, signature, StringComparison.Ordinal))
                    {
                        stableReads++;
                    }
                    else
                    {
                        lastSignature = signature;
                        stableReads = 1;
                    }
                    if (stableReads >= 5 && readyClock.Elapsed >= TimeSpan.FromSeconds(12))
                    {
                        return snapshot;
                    }
                }
            }
            await Task.Delay(400);
        }
        string detail = last is null
            ? "no snapshot was captured"
            : $"adapters={last.Adapters.Length} addresses={last.Addresses.Length} routes={last.Routes.Length} stable_reads={stableReads} ready_ms={(readyClock.IsRunning ? readyClock.ElapsedMilliseconds : -1)}";
        throw new XunitException($"The Wintun adapter '{adapterName}' did not reach a stable Up/Connected IPv4+IPv6 baseline within {timeout.TotalSeconds:F0}s ({detail}).");
    }

    private static string AdapterBaselineSignature(WindowsL3Snapshot snapshot, int interfaceIndex)
    {
        IpPrefix[] captures =
        [
            IpPrefix.Parse(AllowedV4 + "/32"),
            IpPrefix.Parse(DeniedV4 + "/32"),
            IpPrefix.Parse(AllowedV6 + "/128"),
            IpPrefix.Parse(DeniedV6 + "/128"),
        ];
        var lines = new List<string>();
        foreach (WindowsL3Adapter adapter in snapshot.Adapters.Where(candidate => candidate.InterfaceIndex == interfaceIndex))
        {
            lines.Add($"adapter|{adapter.Name}|{adapter.InterfaceIndex}|{adapter.InterfaceDescription}|{adapter.DriverDescription}|{adapter.ComponentId}|{adapter.Status}|{adapter.Guid}");
        }
        foreach (WindowsL3IpInterface row in snapshot.IpInterfaces.Where(candidate => candidate.InterfaceIndex == interfaceIndex))
        {
            lines.Add($"interface|{row.AddressFamily}|{row.Mtu}|{row.Metric}|{row.ConnectionState}|{row.Dhcp}|{row.RouterDiscovery}|{row.AutomaticMetric}|{row.ManagedAddressConfiguration}|{row.OtherStatefulConfiguration}|{row.DadTransmits}");
        }
        foreach (WindowsL3Address address in snapshot.Addresses.Where(candidate => candidate.InterfaceIndex == interfaceIndex))
        {
            lines.Add($"address|{address.AddressFamily}|{address.Address}|{address.PrefixLength}|{address.PrefixOrigin}|{address.SuffixOrigin}|{address.AddressState}|{address.SkipAsSource}");
        }
        foreach (WindowsL3Route route in snapshot.Routes.Where(candidate => candidate.InterfaceIndex == interfaceIndex
            || candidate.Prefix.PrefixLength == 0
            || captures.Any(capture => capture.IsIPv4 == candidate.Prefix.IsIPv4 && IpPrefixMath.Intersect([candidate.Prefix], [capture]).Length != 0)))
        {
            lines.Add($"route|{route.AddressFamily}|{route.Prefix}|{route.InterfaceIndex}|{route.NextHop}|{route.RouteMetric}|{route.Protocol}");
        }
        lines.Sort(StringComparer.Ordinal);
        return string.Join("\n", lines);
    }
}

/// <summary>Diagnostic-only non-owning client TUN wrapper that records packets the production client session writes to the real Wintun adapter.</summary>
internal sealed class WindowsL3WslObservedClientTun(ITunDevice inner, ConcurrentQueue<string> writes) : ITunDevice
{
    public string? InterfaceName => inner.InterfaceName;

    public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        inner.ReadPacketAsync(buffer, cancellationToken);

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        ReadOnlySpan<byte> data = packet.Span;
        var description = new StringBuilder();
        description.Append("len=").Append(data.Length);
        if (data.Length >= 20 && (data[0] >> 4) == 4)
        {
            int ihl = (data[0] & 0x0f) * 4;
            byte protocol = data[9];
            description.Append(" v4 src=").Append(new IPAddress(data.Slice(12, 4)))
                .Append(" dst=").Append(new IPAddress(data.Slice(16, 4)))
                .Append(" proto=").Append(protocol);
            if (protocol == 1 && data.Length >= ihl + 4)
            {
                description.Append(" icmp_type=").Append(data[ihl]).Append(" icmp_code=").Append(data[ihl + 1]);
                int quoted = ihl + 8;
                if (quoted + 20 <= data.Length && (data[quoted] >> 4) == 4)
                {
                    int quotedIhl = (data[quoted] & 0x0f) * 4;
                    description.Append(" quoted_src=").Append(new IPAddress(data.Slice(quoted + 12, 4)))
                        .Append(" quoted_dst=").Append(new IPAddress(data.Slice(quoted + 16, 4)))
                        .Append(" quoted_proto=").Append(data[quoted + 9]);
                    if (quoted + quotedIhl + 4 <= data.Length)
                    {
                        int sports = quoted + quotedIhl;
                        description.Append(" quoted_sport=").Append((data[sports] << 8) | data[sports + 1])
                            .Append(" quoted_dport=").Append((data[sports + 2] << 8) | data[sports + 3]);
                    }
                }
            }
        }
        else if (data.Length >= 40 && (data[0] >> 4) == 6)
        {
            byte next = data[6];
            description.Append(" v6 src=").Append(new IPAddress(data.Slice(8, 16)))
                .Append(" dst=").Append(new IPAddress(data.Slice(24, 16)))
                .Append(" proto=").Append(next);
            if (next == 58 && data.Length >= 44)
            {
                description.Append(" icmp_type=").Append(data[40]).Append(" icmp_code=").Append(data[41]);
                if (data[40] == 1)
                {
                    description.Append(" hop_limit=").Append(data[7]).Append(" hex=").Append(Convert.ToHexString(data));
                }
                int quoted = 48;
                if (quoted + 40 <= data.Length && (data[quoted] >> 4) == 6)
                {
                    description.Append(" quoted_src=").Append(new IPAddress(data.Slice(quoted + 8, 16)))
                        .Append(" quoted_dst=").Append(new IPAddress(data.Slice(quoted + 24, 16)))
                        .Append(" quoted_proto=").Append(data[quoted + 6]);
                    if (quoted + 44 <= data.Length)
                    {
                        int sports = quoted + 40;
                        description.Append(" quoted_sport=").Append((data[sports] << 8) | data[sports + 1])
                            .Append(" quoted_dport=").Append((data[sports + 2] << 8) | data[sports + 3]);
                    }
                }
            }
        }
        writes.Enqueue(description.ToString());
        return inner.WritePacketAsync(packet, cancellationToken);
    }

    public ValueTask DisposeAsync() => inner.DisposeAsync();
}

/// <summary>Non-owning observer of the production Windows client platform used only to measure the apply transaction duration.</summary>
internal sealed class WindowsL3WslObservedClientPlatform(IL3ClientTunPlatform inner) : IL3ClientTunPlatform
{
    private readonly object _lock = new();

    public int ApplyCount { get; private set; }
    public bool ApplySucceeded { get; private set; }
    public TimeSpan ApplyElapsed { get; private set; }

    public async ValueTask ApplyAsync(L3LeaseSnapshot lease, PlatformTunPlan plan, CancellationToken cancellationToken = default)
    {
        var stopwatch = Stopwatch.StartNew();
        try
        {
            await inner.ApplyAsync(lease, plan, cancellationToken).ConfigureAwait(false);
            stopwatch.Stop();
            lock (_lock)
            {
                ApplyCount++;
                ApplyElapsed = stopwatch.Elapsed;
                ApplySucceeded = true;
            }
        }
        catch
        {
            stopwatch.Stop();
            lock (_lock)
            {
                ApplyCount++;
                ApplyElapsed = stopwatch.Elapsed;
                ApplySucceeded = false;
            }
            throw;
        }
    }

    public ValueTask RollbackAsync(CancellationToken cancellationToken = default) => inner.RollbackAsync(cancellationToken);

    public ValueTask DisposeAsync() => inner.DisposeAsync();
}
