using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Lingran.FastTcp.Experiment;

/// <summary>
/// Owns the isolated two-namespace topology for the FairBench FastTCP raw product runner. The helper is invoked
/// by the runner spec through setup/cleanup commands and only ever creates, reports and deletes its own fixed
/// lab objects inside the dedicated runner namespaces. FairBench runs in the host namespace and reaches the
/// product CLI SOCKS listener through an unshaped host veth pair and the product ServerHost exit target through
/// a second unshaped host veth pair. All raw tunnel traffic crosses the two TUN/veth namespaces shaped with
/// tc netem exactly like the product-raw-matrix fixture (forward loss only, RTT/2 on each egress).
/// </summary>
internal static class RawFairBenchRunner
{
    private const string NsClient = "lfrawc";
    private const string NsServer = "lfraws";
    private const string RawVethClient = "frvc";
    private const string RawVethServer = "frvs";
    private const string TunName = "t2tun";
    private const string HostSocksLink = "frc-h";
    private const string HostSocksPeer = "frc-c";
    private const string HostTargetLink = "frs-h";
    private const string HostTargetPeer = "frs-s";
    private const string HostSocksIp = "10.99.0.1";
    private const string NsSocksIp = "10.99.0.2";
    private const string HostTargetIp = "10.98.0.1";
    private const string NsTargetIp = "10.98.0.2";
    private const string RawClientIp = "10.77.0.1";
    private const string RawServerIp = "10.77.0.2";
    private const string UnderlayClientIp = "10.88.0.1";
    private const string UnderlayServerIp = "10.88.0.2";
    private const string CoverName = "cover.example";
    private const string EtcNetnsRoot = "/etc/netns";
    private const string EtcNetnsDir = "/etc/netns/lfrawc";
    private const string OwnedMarkerName = "raw-fairbench-owned.json";
    private const string MarkerOwner = "lingran-raw-fairbench-runner-v1";
    private const string RunnerIpExe = "/usr/sbin/ip";
    private const string HostInputRuleComment = "lingran-raw-fairbench-input";

    public static async Task<int> RunNetAsync(string[] args)
    {
        string mode = "", runDir = "";
        int coverPort = 0, rawPort = 0, socksPort = 0, targetPort = 0, queueKib = 1024;
        double rttMs = 0, lossPct = 0, reverseLossPct = 0, linkMbps = 100;
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            string Value() => i + 1 < args.Length ? args[++i] : throw new ArgumentException("Missing value after " + arg);
            switch (arg)
            {
                case "--mode": mode = Value().ToLowerInvariant(); break;
                case "--run-dir": runDir = Value(); break;
                case "--cover-port": coverPort = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--raw-port": rawPort = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--socks-port": socksPort = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--target-port": targetPort = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--rtt-ms": rttMs = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--loss-pct": lossPct = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--reverse-loss-pct": reverseLossPct = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--mbps": linkMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--queue-kib": queueKib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                default: throw new ArgumentException("Unknown raw-fairbench-net argument: " + arg);
            }
        }
        if (!OperatingSystem.IsLinux())
        {
            Console.Error.WriteLine("raw-fairbench-net requires Linux ip/tc/netns/TUN support; nothing was changed.");
            return 3;
        }
        if (string.IsNullOrWhiteSpace(runDir)) throw new ArgumentException("--run-dir is required.");
        runDir = Path.GetFullPath(runDir);
        Directory.CreateDirectory(runDir);
        try
        {
            switch (mode)
            {
                case "setup":
                    ValidatePort(coverPort, "--cover-port");
                    ValidatePort(rawPort, "--raw-port");
                    ValidatePort(socksPort, "--socks-port");
                    ValidatePort(targetPort, "--target-port");
                    if (coverPort == rawPort) throw new ArgumentException("--cover-port and --raw-port must differ.");
                    if (rttMs is < 0 or > 10000) throw new ArgumentException("--rtt-ms must be in 0..10000.");
                    if (lossPct is < 0 or > 100 || reverseLossPct is < 0 or > 100) throw new ArgumentException("Loss percentage must be in 0..100.");
                    if (linkMbps <= 0) throw new ArgumentException("--mbps must be positive.");
                    if (queueKib < 1) throw new ArgumentException("--queue-kib must be positive.");
                    await SetupAsync(runDir, coverPort, rawPort, socksPort, targetPort, rttMs, lossPct, reverseLossPct, linkMbps, queueKib).ConfigureAwait(false);
                    return 0;
                case "cleanup":
                    await CleanupAsync(runDir).ConfigureAwait(false);
                    return 0;
                case "status":
                    await PrintStatusAsync(runDir).ConfigureAwait(false);
                    return 0;
                default:
                    throw new ArgumentException("--mode must be setup, cleanup or status.");
            }
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("RAW_FAIRBENCH_NET_ERROR mode=" + mode + " " + exception);
            return 1;
        }
    }

    private static void ValidatePort(int port, string name)
    {
        if (port is < 1 or > 65535) throw new ArgumentException(name + " must be in 1..65535.");
    }

    private static async Task<(int ExitCode, string Output)> RunCaptureAsync(string file, IEnumerable<string> arguments)
    {
        var startInfo = new ProcessStartInfo(file)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (string argument in arguments) startInfo.ArgumentList.Add(argument);
        using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("failed to start " + file);
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().ConfigureAwait(false);
        string output = ((await stdout.ConfigureAwait(false)) + " " + (await stderr.ConfigureAwait(false))).Trim();
        return (process.ExitCode, output);
    }

    private static async Task<string> RunCheckedAsync(string file, IEnumerable<string> arguments, bool ignoreFailure = false)
    {
        string[] materialized = arguments.ToArray();
        (int exitCode, string output) = await RunCaptureAsync(file, materialized).ConfigureAwait(false);
        if (exitCode != 0 && !ignoreFailure)
            throw new InvalidOperationException(file + " " + string.Join(" ", materialized) + " failed (exit " + exitCode + "): " + output);
        return output;
    }

    private static async Task NsRunAsync(string ns, string command, IEnumerable<string> arguments)
    {
        var all = new List<string> { "netns", "exec", ns, command };
        all.AddRange(arguments);
        await RunCheckedAsync("ip", all).ConfigureAwait(false);
    }

    private static async Task<string> NsCaptureAsync(string ns, string command, IEnumerable<string> arguments)
    {
        var all = new List<string> { "netns", "exec", ns, command };
        all.AddRange(arguments);
        return await RunCheckedAsync("ip", all, ignoreFailure: true).ConfigureAwait(false);
    }

    private static async Task<bool> NamespaceExistsAsync(string name)
    {
        string output = await RunCheckedAsync("ip", new[] { "netns", "list" }).ConfigureAwait(false);
        foreach (string line in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            string candidate = line.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
            if (string.Equals(candidate, name, StringComparison.Ordinal)) return true;
        }
        return false;
    }

    private static async Task<bool> LinkExistsAsync(string name)
    {
        (int exitCode, _) = await RunCaptureAsync("ip", new[] { "link", "show", "dev", name }).ConfigureAwait(false);
        return exitCode == 0;
    }

    private static async Task EnsureLinkAbsentBeforeSetupAsync(string name)
    {
        if (await LinkExistsAsync(name).ConfigureAwait(false))
            throw new InvalidOperationException("Refusing to touch existing host link '" + name + "'; it was not created by this runner instance.");
    }

    private static async Task SetupAsync(string runDir, int coverPort, int rawPort, int socksPort, int targetPort,
        double rttMs, double lossPct, double reverseLossPct, double linkMbps, int queueKib)
    {
        if (await NamespaceExistsAsync(NsClient).ConfigureAwait(false) || await NamespaceExistsAsync(NsServer).ConfigureAwait(false))
            throw new InvalidOperationException("Refusing to touch existing network namespace '" + NsClient + "' or '" + NsServer + "'; clean up the owning window before starting another run.");
        await EnsureLinkAbsentBeforeSetupAsync(HostSocksLink).ConfigureAwait(false);
        await EnsureLinkAbsentBeforeSetupAsync(HostTargetLink).ConfigureAwait(false);
        if (Directory.Exists(EtcNetnsDir) || File.Exists(EtcNetnsDir))
            throw new InvalidOperationException("Refusing to overwrite existing " + EtcNetnsDir + ".");
        if (!File.Exists(RunnerIpExe))
            throw new InvalidOperationException("Runner spec expects " + RunnerIpExe + " (iproute2 'ip'); install iproute2 or update the runner exe path.");
        string markerPath = Path.Combine(runDir, OwnedMarkerName);
        if (File.Exists(markerPath)) File.Delete(markerPath);
        bool clientNs = false, serverNs = false, socksLink = false, targetLink = false, etcNetnsDirCreated = false, hostInputRuleAdded = false;
        bool etcNetnsRootExisted = Directory.Exists(EtcNetnsRoot);
        try
        {
            await RunCheckedAsync("ip", new[] { "netns", "add", NsClient }).ConfigureAwait(false);
            clientNs = true;
            await RunCheckedAsync("ip", new[] { "netns", "add", NsServer }).ConfigureAwait(false);
            serverNs = true;
            foreach (string ns in new[] { NsClient, NsServer })
                await NsRunAsync(ns, "ip", new[] { "link", "set", "lo", "up" }).ConfigureAwait(false);

            // Unshaped host access pair for FairBench SOCKS5 ingress to the CLI listener inside the client namespace.
            await RunCheckedAsync("ip", new[] { "link", "add", HostSocksLink, "type", "veth", "peer", "name", HostSocksPeer }).ConfigureAwait(false);
            socksLink = true;
            await RunCheckedAsync("ip", new[] { "link", "set", HostSocksPeer, "netns", NsClient }).ConfigureAwait(false);
            await RunCheckedAsync("ip", new[] { "addr", "add", HostSocksIp + "/30", "dev", HostSocksLink }).ConfigureAwait(false);
            await RunCheckedAsync("ip", new[] { "link", "set", HostSocksLink, "up" }).ConfigureAwait(false);
            await NsRunAsync(NsClient, "ip", new[] { "addr", "add", NsSocksIp + "/30", "dev", HostSocksPeer }).ConfigureAwait(false);
            await NsRunAsync(NsClient, "ip", new[] { "link", "set", HostSocksPeer, "up" }).ConfigureAwait(false);

            // Unshaped host access pair for the ServerHost TcpExit target listener bound by FairBench on 10.98.0.1.
            await RunCheckedAsync("ip", new[] { "link", "add", HostTargetLink, "type", "veth", "peer", "name", HostTargetPeer }).ConfigureAwait(false);
            targetLink = true;
            await RunCheckedAsync("ip", new[] { "link", "set", HostTargetPeer, "netns", NsServer }).ConfigureAwait(false);
            await RunCheckedAsync("ip", new[] { "addr", "add", HostTargetIp + "/30", "dev", HostTargetLink }).ConfigureAwait(false);
            await RunCheckedAsync("ip", new[] { "link", "set", HostTargetLink, "up" }).ConfigureAwait(false);
            await NsRunAsync(NsServer, "ip", new[] { "addr", "add", NsTargetIp + "/30", "dev", HostTargetPeer }).ConfigureAwait(false);
            await NsRunAsync(NsServer, "ip", new[] { "link", "set", HostTargetPeer, "up" }).ConfigureAwait(false);

            // Product raw TUNs and the two-namespace raw veth pair identical to RawTunWeakNetExperiment.SetupTopologyAsync.
            await NsRunAsync(NsClient, "ip", new[] { "tuntap", "add", "dev", TunName, "mode", "tun" }).ConfigureAwait(false);
            await NsRunAsync(NsServer, "ip", new[] { "tuntap", "add", "dev", TunName, "mode", "tun" }).ConfigureAwait(false);
            await NsRunAsync(NsClient, "ip", new[] { "link", "add", RawVethClient, "type", "veth", "peer", "name", RawVethServer, "netns", NsServer }).ConfigureAwait(false);
            await NsRunAsync(NsClient, "ip", new[] { "link", "set", TunName, "up", "mtu", "1500" }).ConfigureAwait(false);
            await NsRunAsync(NsServer, "ip", new[] { "link", "set", TunName, "up", "mtu", "1500" }).ConfigureAwait(false);
            await NsRunAsync(NsClient, "ip", new[] { "addr", "add", UnderlayClientIp + "/30", "dev", RawVethClient }).ConfigureAwait(false);
            await NsRunAsync(NsServer, "ip", new[] { "addr", "add", UnderlayServerIp + "/30", "dev", RawVethServer }).ConfigureAwait(false);
            await NsRunAsync(NsClient, "ip", new[] { "link", "set", RawVethClient, "up", "mtu", "1500" }).ConfigureAwait(false);
            await NsRunAsync(NsServer, "ip", new[] { "link", "set", RawVethServer, "up", "mtu", "1500" }).ConfigureAwait(false);
            foreach (string ns in new[] { NsClient, NsServer })
            {
                await NsRunAsync(ns, "sysctl", new[]
                {
                    "-qw", "net.ipv4.ip_forward=1", "net.ipv4.ip_nonlocal_bind=1",
                    "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0",
                    "net.ipv4.conf.all.accept_local=1", "net.ipv4.conf." + TunName + ".rp_filter=0",
                    "net.ipv4.conf.all.route_localnet=1", "net.ipv4.conf.default.route_localnet=1",
                }).ConfigureAwait(false);
            }
            // Host->namespace SOCKS readiness connects to the namespace's veth address and is DNATed to the
            // CLI's 127.0.0.1 listener. Linux drops 127/8 packets arriving on a non-loopback interface as
            // martians unless route_localnet is enabled on that ingress interface (and the default/all keys).
            await NsRunAsync(NsClient, "sysctl", new[]
            {
                "-qw", "net.ipv4.conf." + HostSocksPeer + ".route_localnet=1",
                "net.ipv4.conf." + RawVethClient + ".route_localnet=1",
            }).ConfigureAwait(false);
            await NsRunAsync(NsClient, "ip", new[] { "route", "add", RawServerIp + "/32", "via", UnderlayServerIp, "dev", RawVethClient }).ConfigureAwait(false);
            await NsRunAsync(NsClient, "ip", new[] { "route", "add", RawClientIp + "/32", "dev", TunName }).ConfigureAwait(false);
            await NsRunAsync(NsServer, "ip", new[] { "route", "add", RawServerIp + "/32", "dev", TunName }).ConfigureAwait(false);
            await NsRunAsync(NsServer, "ip", new[] { "route", "add", RawClientIp + "/32", "via", UnderlayClientIp, "dev", RawVethServer }).ConfigureAwait(false);

            await ApplyNetemAsync(NsClient, RawVethClient, rttMs, lossPct, linkMbps, queueKib).ConfigureAwait(false);
            await ApplyNetemAsync(NsServer, RawVethServer, rttMs, reverseLossPct, linkMbps, queueKib).ConfigureAwait(false);

            string iptables = await AddCoverSourceNatAsync(coverPort).ConfigureAwait(false);
            await AddSocksDestinationNatAsync(iptables, socksPort).ConfigureAwait(false);
            // The host firewall on the benchmark machine may default-DROP INPUT. FairBench's exit target
            // listener runs in the host namespace at 10.98.0.1:<targetPort>; allow only the ServerHost namespace
            // veth peer to reach that single synthetic target port, at the top of INPUT (before any policy/drop
            // rules), and remove exactly this rule on rollback/cleanup.
            await AddHostTargetInputRuleAsync(targetPort).ConfigureAwait(false);
            hostInputRuleAdded = true;

            Directory.CreateDirectory(EtcNetnsDir);
            etcNetnsDirCreated = true;
            File.WriteAllText(Path.Combine(EtcNetnsDir, "hosts"), UnderlayServerIp + " " + CoverName + "\n", new UTF8Encoding(false));
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(Path.Combine(EtcNetnsDir, "hosts"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            }
            await WriteMarkerAsync(markerPath, runDir, coverPort, rawPort, socksPort, targetPort, rttMs, lossPct, reverseLossPct, linkMbps, queueKib,
                !etcNetnsRootExisted).ConfigureAwait(false);
            await DumpTopologyAsync(runDir, iptables, coverPort, socksPort, targetPort, rttMs, lossPct, reverseLossPct, linkMbps, queueKib).ConfigureAwait(false);
            Console.WriteLine("RAW_FAIRBENCH_NET_READY nsClient=" + NsClient + " nsServer=" + NsServer + " coverPort=" + coverPort +
                " rawPort=" + rawPort + " socksPort=" + socksPort + " targetPort=" + targetPort + " hostSocks=" + NsSocksIp + " hostTarget=" + HostTargetIp);
        }
        catch
        {
            await RollbackAsync(clientNs, serverNs, socksLink, targetLink, etcNetnsDirCreated, hostInputRuleAdded, targetPort, markerPath, runDir).ConfigureAwait(false);
            throw;
        }
    }

    private static async Task RollbackAsync(bool clientNs, bool serverNs, bool socksLink, bool targetLink, bool etcNetnsDirCreated,
        bool hostInputRuleAdded, int targetPort, string markerPath, string runDir)
    {
        if (hostInputRuleAdded) await DeleteHostTargetInputRuleAsync(targetPort, ignoreFailure: true).ConfigureAwait(false);
        if (serverNs) await RunCheckedAsync("ip", new[] { "netns", "del", NsServer }, ignoreFailure: true).ConfigureAwait(false);
        if (clientNs) await RunCheckedAsync("ip", new[] { "netns", "del", NsClient }, ignoreFailure: true).ConfigureAwait(false);
        if (socksLink) await RunCheckedAsync("ip", new[] { "link", "del", HostSocksLink }, ignoreFailure: true).ConfigureAwait(false);
        if (targetLink) await RunCheckedAsync("ip", new[] { "link", "del", HostTargetLink }, ignoreFailure: true).ConfigureAwait(false);
        if (etcNetnsDirCreated)
        {
            try { if (Directory.Exists(EtcNetnsDir)) Directory.Delete(EtcNetnsDir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        try { if (File.Exists(markerPath)) File.Delete(markerPath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        _ = runDir;
        await Task.CompletedTask.ConfigureAwait(false);
    }

    private static async Task ApplyNetemAsync(string ns, string device, double rttMs, double lossPct, double linkMbps, int queueKib)
    {
        int limitPackets = Math.Max(16, (int)Math.Ceiling(queueKib * 1024.0 / 1500.0));
        var arguments = new List<string>
        {
            "qdisc", "add", "dev", device, "root", "netem",
            "delay", (rttMs / 2.0).ToString("0.###", CultureInfo.InvariantCulture) + "ms",
            "rate", linkMbps.ToString("0.###", CultureInfo.InvariantCulture) + "mbit",
            "limit", limitPackets.ToString(CultureInfo.InvariantCulture),
        };
        if (lossPct > 0)
        {
            arguments.Add("loss");
            arguments.Add(lossPct.ToString("0.###", CultureInfo.InvariantCulture) + "%");
        }
        await NsRunAsync(ns, "tc", arguments).ConfigureAwait(false);
    }

    private static async Task<string> AddCoverSourceNatAsync(int coverPort)
    {
        var errors = new List<string>();
        foreach (string binary in new[] { "iptables", "iptables-nft", "iptables-legacy" })
        {
            (int exitCode, string output) = await RunCaptureAsync("ip", new[]
            {
                "netns", "exec", NsClient, binary, "-t", "nat", "-A", "POSTROUTING", "-o", RawVethClient,
                "-p", "tcp", "--dport", coverPort.ToString(CultureInfo.InvariantCulture), "-j", "SNAT", "--to-source", RawClientIp,
            }).ConfigureAwait(false);
            if (exitCode == 0) return binary;
            errors.Add(binary + ": " + output);
        }
        throw new InvalidOperationException("raw FairBench runner needs netfilter NAT inside its own client namespace for cover-only source NAT. " + string.Join(" || ", errors));
    }

    private static async Task AddSocksDestinationNatAsync(string iptables, int socksPort)
    {
        string port = socksPort.ToString(CultureInfo.InvariantCulture);
        await NsRunAsync(NsClient, iptables, new[]
        {
            "-t", "nat", "-A", "PREROUTING", "-i", HostSocksPeer, "-p", "tcp", "--dport", port,
            "-j", "DNAT", "--to-destination", "127.0.0.1:" + port,
        }).ConfigureAwait(false);
        // The product CLI's loopback-only SOCKS entry accepts only loopback client sources. Host test traffic
        // reaches the namespace over veth with source 10.99.0.1; after DNAT it is locally delivered through
        // PREROUTING -> INPUT (POSTROUTING is not traversed). iptables allows the SNAT target in nat POSTROUTING
        // and INPUT, so rewrite the ingress source in INPUT after DNAT; conntrack reverses the reply mapping.
        await NsRunAsync(NsClient, iptables, new[]
        {
            "-t", "nat", "-A", "INPUT", "-i", HostSocksPeer, "-p", "tcp", "-s", "10.99.0.0/30",
            "-d", "127.0.0.1", "--dport", port, "-j", "SNAT", "--to-source", "127.0.0.1",
        }).ConfigureAwait(false);
    }

    private static string[] HostTargetInputRuleArgs(string action, bool insertAtTop, int targetPort)
    {
        var args = new List<string> { action, "INPUT" };
        if (insertAtTop) { args.Add("1"); }
        args.AddRange(new[]
        {
            "-i", HostTargetLink, "-p", "tcp", "-s", NsTargetIp + "/32", "-d", HostTargetIp,
            "--dport", targetPort.ToString(CultureInfo.InvariantCulture), "-m", "comment", "--comment", HostInputRuleComment, "-j", "ACCEPT",
        });
        return args.ToArray();
    }

    private static async Task AddHostTargetInputRuleAsync(int targetPort)
    {
        (int existingExit, _) = await RunCaptureAsync("iptables", HostTargetInputRuleArgs("-C", false, targetPort)).ConfigureAwait(false);
        if (existingExit == 0)
            throw new InvalidOperationException("Refusing to add a duplicate host INPUT allow rule for " + HostTargetIp + ":" + targetPort.ToString(CultureInfo.InvariantCulture) + "; inspect iptables -S INPUT manually.");
        await RunCheckedAsync("iptables", HostTargetInputRuleArgs("-I", true, targetPort)).ConfigureAwait(false);
        (int verifyExit, string verifyOutput) = await RunCaptureAsync("iptables", HostTargetInputRuleArgs("-C", false, targetPort)).ConfigureAwait(false);
        if (verifyExit != 0)
            throw new InvalidOperationException("Failed to verify the host INPUT allow rule for " + HostTargetIp + ":" + targetPort.ToString(CultureInfo.InvariantCulture) + ": " + verifyOutput);
    }

    private static async Task<bool> HostTargetInputRuleExistsAsync(int targetPort)
    {
        (int exitCode, _) = await RunCaptureAsync("iptables", HostTargetInputRuleArgs("-C", false, targetPort)).ConfigureAwait(false);
        return exitCode == 0;
    }

    private static async Task DeleteHostTargetInputRuleAsync(int targetPort, bool ignoreFailure)
    {
        for (int i = 0; i < 8; i++)
        {
            if (!await HostTargetInputRuleExistsAsync(targetPort).ConfigureAwait(false)) return;
            (int deleteExit, string output) = await RunCaptureAsync("iptables", HostTargetInputRuleArgs("-D", false, targetPort)).ConfigureAwait(false);
            if (deleteExit != 0)
            {
                if (ignoreFailure) return;
                throw new InvalidOperationException("Failed to delete the host INPUT allow rule for " + HostTargetIp + ":" + targetPort.ToString(CultureInfo.InvariantCulture) + ": " + output);
            }
        }
        if (await HostTargetInputRuleExistsAsync(targetPort).ConfigureAwait(false))
        {
            if (ignoreFailure) return;
            throw new InvalidOperationException("Host INPUT allow rule for " + HostTargetIp + ":" + targetPort.ToString(CultureInfo.InvariantCulture) + " is still present after deletion attempts.");
        }
    }

    private static async Task WriteMarkerAsync(string path, string runDir, int coverPort, int rawPort, int socksPort, int targetPort,
        double rttMs, double lossPct, double reverseLossPct, double linkMbps, int queueKib, bool createdEtcNetnsRoot)
    {
        var marker = new Dictionary<string, object?>
        {
            ["owner"] = MarkerOwner,
            ["createdUtc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            ["runDir"] = runDir,
            ["nsClient"] = NsClient,
            ["nsServer"] = NsServer,
            ["hostLinks"] = new[] { HostSocksLink, HostTargetLink },
            ["hostInputRuleComment"] = HostInputRuleComment,
            ["etcNetnsDir"] = EtcNetnsDir,
            ["createdEtcNetnsRoot"] = createdEtcNetnsRoot,
            ["coverPort"] = coverPort, ["rawPort"] = rawPort, ["socksPort"] = socksPort, ["targetPort"] = targetPort,
            ["rttMs"] = rttMs, ["lossPct"] = lossPct, ["reverseLossPct"] = reverseLossPct, ["linkMbps"] = linkMbps, ["queueKib"] = queueKib,
        };
        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(marker, new JsonSerializerOptions { WriteIndented = true })).ConfigureAwait(false);
    }

    private static async Task DumpTopologyAsync(string runDir, string iptables, int coverPort, int socksPort, int targetPort,
        double rttMs, double lossPct, double reverseLossPct, double linkMbps, int queueKib)
    {
        var text = new StringBuilder();
        text.AppendLine("Lingran FastTCP raw FairBench runner topology (runner-owned tc-netem, two dedicated namespaces)");
        text.AppendLine(FormattableString.Invariant($"parameters: rttMs={rttMs} lossPct={lossPct} reverseLossPct={reverseLossPct} mbps={linkMbps} queueKib={queueKib} coverPort={coverPort} socksPort={socksPort} targetPort={targetPort}"));
        text.AppendLine("namespaces: " + NsClient + " (product CLI raw client), " + NsServer + " (product ServerHost raw server)");
        text.AppendLine("raw path: " + NsClient + ":" + TunName + " -> " + NsClient + ":" + RawVethClient + " (tc netem forward loss) -> " + NsServer + ":" + RawVethServer + " (tc netem reverse, no loss by default) -> " + NsServer + ":" + TunName);
        text.AppendLine("cover listener: " + UnderlayServerIp + ":" + coverPort + " (DNS " + CoverName + " via /etc/netns/" + NsClient + "/hosts -> " + UnderlayServerIp + ")");
        text.AppendLine("cover source NAT (inside " + NsClient + "): " + iptables + " -t nat -A POSTROUTING -o " + RawVethClient + " -p tcp --dport " + coverPort.ToString(CultureInfo.InvariantCulture) + " -j SNAT --to-source " + RawClientIp);
        text.AppendLine("socks DSNAT (inside " + NsClient + "): " + iptables + " -t nat -A PREROUTING -i " + HostSocksPeer + " -p tcp --dport " + socksPort.ToString(CultureInfo.InvariantCulture) + " -j DNAT --to-destination 127.0.0.1:" + socksPort.ToString(CultureInfo.InvariantCulture));
        text.AppendLine("host socks link: " + HostSocksLink + "=" + HostSocksIp + "/30 <-> " + NsClient + ":" + HostSocksPeer + "=" + NsSocksIp + "/30");
        text.AppendLine("host target link: " + HostTargetLink + "=" + HostTargetIp + "/30 <-> " + NsServer + ":" + HostTargetPeer + "=" + NsTargetIp + "/30 (FairBench TCP target listens on " + HostTargetIp + ":" + targetPort.ToString(CultureInfo.InvariantCulture) + ")");
        text.AppendLine("host target INPUT allow (only this runner-owned frs-h veth and target port, inserted at INPUT top): iptables -I " + string.Join(" ", HostTargetInputRuleArgs("-I", true, targetPort).Skip(1)));
        text.AppendLine();
        text.AppendLine("$ ip netns list");
        text.AppendLine(await RunCheckedAsync("ip", new[] { "netns", "list" }).ConfigureAwait(false));
        foreach ((string ns, string rawDevice) in new[] { (NsClient, RawVethClient), (NsServer, RawVethServer) })
        {
            foreach ((string cmd, string[] a) in new[]
            {
                ("ip", new[] { "-d", "link", "show" }), ("ip", new[] { "addr", "show" }), ("ip", new[] { "route", "show" }),
                ("tc", new[] { "qdisc", "show", "dev", rawDevice }),
            })
            {
                text.AppendLine();
                text.AppendLine("$ ip netns exec " + ns + " " + cmd + " " + string.Join(" ", a));
                text.AppendLine(await NsCaptureAsync(ns, cmd, a).ConfigureAwait(false));
            }
        }
        await File.WriteAllTextAsync(Path.Combine(runDir, "raw-topology.txt"), text.ToString()).ConfigureAwait(false);
    }

    private static async Task CleanupAsync(string runDir)
    {
        string markerPath = Path.Combine(runDir, OwnedMarkerName);
        if (!File.Exists(markerPath))
        {
            Console.WriteLine("RAW_FAIRBENCH_NET_CLEANUP_NOTHING_OWNED");
            return;
        }
        using JsonDocument marker = JsonDocument.Parse(await File.ReadAllTextAsync(markerPath).ConfigureAwait(false));
        JsonElement root = marker.RootElement;
        string owner = root.TryGetProperty("owner", out JsonElement ownerElement) ? ownerElement.GetString() ?? "" : "";
        if (!string.Equals(owner, MarkerOwner, StringComparison.Ordinal))
            throw new InvalidOperationException("Refusing cleanup: marker file " + markerPath + " was not written by this runner.");
        bool createdEtcNetnsRoot = root.TryGetProperty("createdEtcNetnsRoot", out JsonElement parentElement) && parentElement.ValueKind == JsonValueKind.True;
        int targetPort = root.TryGetProperty("targetPort", out JsonElement targetPortElement) && targetPortElement.TryGetInt32(out int markerTargetPort) ? markerTargetPort : 0;

        if (targetPort is >= 1 and <= 65535)
            await DeleteHostTargetInputRuleAsync(targetPort, ignoreFailure: false).ConfigureAwait(false);

        // Only fixed self-owned names are touched; existing namespaces/links outside this list are never inspected for deletion.
        await RunCheckedAsync("ip", new[] { "netns", "del", NsServer }, ignoreFailure: true).ConfigureAwait(false);
        await RunCheckedAsync("ip", new[] { "netns", "del", NsClient }, ignoreFailure: true).ConfigureAwait(false);
        await RunCheckedAsync("ip", new[] { "link", "del", HostTargetLink }, ignoreFailure: true).ConfigureAwait(false);
        await RunCheckedAsync("ip", new[] { "link", "del", HostSocksLink }, ignoreFailure: true).ConfigureAwait(false);
        if (Directory.Exists(EtcNetnsDir)) Directory.Delete(EtcNetnsDir, recursive: true);
        if (createdEtcNetnsRoot && Directory.Exists(EtcNetnsRoot))
        {
            try { Directory.Delete(EtcNetnsRoot, recursive: false); } catch (IOException) { }
        }
        bool leftovers = await NamespaceExistsAsync(NsClient).ConfigureAwait(false)
            || await NamespaceExistsAsync(NsServer).ConfigureAwait(false)
            || await LinkExistsAsync(HostSocksLink).ConfigureAwait(false)
            || await LinkExistsAsync(HostTargetLink).ConfigureAwait(false)
            || Directory.Exists(EtcNetnsDir)
            || (targetPort is >= 1 and <= 65535 && await HostTargetInputRuleExistsAsync(targetPort).ConfigureAwait(false));
        if (leftovers)
            throw new InvalidOperationException("raw FairBench runner cleanup left owned objects behind; inspect ip netns/link state manually.");
        File.Delete(markerPath);
        Console.WriteLine("RAW_FAIRBENCH_NET_CLEANED nsClient=" + NsClient + " nsServer=" + NsServer + " hostLinks=" + HostSocksLink + "," + HostTargetLink + " etcNetns=" + EtcNetnsDir);
        await Task.CompletedTask.ConfigureAwait(false);
    }

    private static async Task PrintStatusAsync(string runDir)
    {
        bool nc = await NamespaceExistsAsync(NsClient).ConfigureAwait(false);
        bool ns = await NamespaceExistsAsync(NsServer).ConfigureAwait(false);
        bool l1 = await LinkExistsAsync(HostSocksLink).ConfigureAwait(false);
        bool l2 = await LinkExistsAsync(HostTargetLink).ConfigureAwait(false);
        int statusTargetPort = 0;
        string markerPath = Path.Combine(runDir, OwnedMarkerName);
        if (File.Exists(markerPath))
        {
            try
            {
                using JsonDocument marker = JsonDocument.Parse(await File.ReadAllTextAsync(markerPath).ConfigureAwait(false));
                if (marker.RootElement.TryGetProperty("targetPort", out JsonElement tp) && tp.TryGetInt32(out int parsed)) statusTargetPort = parsed;
            }
            catch (JsonException) { }
        }
        bool hostInputRule = statusTargetPort is >= 1 and <= 65535 && await HostTargetInputRuleExistsAsync(statusTargetPort).ConfigureAwait(false);
        Console.WriteLine("raw-fairbench-net status nsClient=" + nc + " nsServer=" + ns + " hostSocksLink=" + l1 + " hostTargetLink=" + l2 +
            " hostInputRule=" + hostInputRule +
            " etcNetns=" + Directory.Exists(EtcNetnsDir) + " marker=" + File.Exists(Path.Combine(runDir, OwnedMarkerName)));
    }
}
