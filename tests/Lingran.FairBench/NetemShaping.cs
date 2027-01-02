using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace Lingran.FairBench;

/// <summary>Recorded kernel tc/netem configuration and post-run state for one tcp-netem proxy run.</summary>
public sealed class NetemInfo
{
    public string Mode { get; set; } = "tcp-netem";
    public string Topology { get; set; } = NetemShaping.IsolatedTopology;
    public string? Netns { get; set; }
    public string Device { get; set; } = "lo";
    public int Port { get; set; }
    public double RttMs { get; set; }
    public double HalfDelayMs { get; set; }
    public double LossPctForward { get; set; }
    public double LossPctReverse { get; set; }
    public double Mbps { get; set; }
    public int QueuePacketsLimit { get; set; }
    public string? QdiscShowBefore { get; set; }
    public string? QdiscShowAfterApply { get; set; }
    public string? QdiscShowAfterTeardown { get; set; }
    public string? TeardownError { get; set; }
    public List<string> Commands { get; set; } = new();
    public List<string> Outputs { get; set; } = new();
    public string Limitation { get; set; } =
        "Kernel tc/netem runs in softirq context; its CPU is not attributed to any process in this report and is excluded from the CPU totals. netem random loss uses the kernel PRNG, which is not seed-controlled. netem limit is a packet count (derived from queue-kib at 1500 bytes/packet), not the byte-serialization queue used by the UDP shaper. The u32 filters select by IPv4 port only, without a protocol selector: filters named TCP ports shape UDP packets using that same port too (for example a Tsubasa/yamabiko UDP tunnel port).";
}

/// <summary>
/// Linux packet-level transport shaping for --transport-shape tcp-netem (historical option name). The outer invocation
/// creates a dedicated network namespace and re-executes FairBench inside it; the inner invocation applies tc prio +
/// netem qdiscs and u32 port filters on the namespace loopback (MTU 1500). Only IPv4 packets with the proxy server port
/// as destination (forward band) or source (reverse band) are shaped, so SOCKS5 and exit-target traffic on other ports
/// stay direct. The u32 expressions carry no protocol selector, so both TCP and UDP packets using that port are shaped.
/// The namespace and all qdiscs are deleted afterwards.
/// </summary>
public static class NetemShaping
{
    public const string InsideEnvironment = "LINGRAN_FAIRBENCH_NETEM_INSIDE";
    public const string NetnsEnvironment = "LINGRAN_FAIRBENCH_NETNS";
    public const string TopologyEnvironment = "LINGRAN_FAIRBENCH_NETEM_TOPOLOGY";
    public const string IsolatedTopology = "isolated-loopback";
    public const string RoutedTopology = "routed-veth-nat";

    [DllImport("libc")]
    private static extern uint geteuid();

    private static string F(double value) => value.ToString("R", CultureInfo.InvariantCulture);

    private static async Task<(int ExitCode, string Output)> RunAsync(string fileName, IReadOnlyList<string> arguments)
    {
        var startInfo = new ProcessStartInfo(fileName)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (string argument in arguments) startInfo.ArgumentList.Add(argument);
        using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("failed to start " + fileName);
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().ConfigureAwait(false);
        string output = ((await stdout.ConfigureAwait(false)) + (await stderr.ConfigureAwait(false))).Trim();
        return (process.ExitCode, output);
    }

    private static string Display(string fileName, IReadOnlyList<string> arguments)
        => fileName + " " + string.Join(" ", arguments.Select(a => a.Any(char.IsWhiteSpace) ? "'" + a.Replace("'", "'\\''") + "'" : a));

    private static async Task IpAsync(IReadOnlyList<string> arguments)
    {
        (int code, string output) = await RunAsync("ip", arguments).ConfigureAwait(false);
        if (code != 0)
            throw new InvalidOperationException("ip " + string.Join(" ", arguments) + " failed (exit " + code + "): " + output);
    }

    public static async Task<int> RunInNetnsAsync(string[] originalArgs, string exitAddress, bool routed = false, string resolveHost = "")
    {
        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("--transport-shape tcp-netem requires Linux with ip/tc (netem, prio, u32) and root privileges.");
        if (geteuid() != 0)
            throw new UnauthorizedAccessException("--transport-shape tcp-netem requires root privileges (effective uid is not 0) to create a network namespace and tc qdiscs.");
        string id = Guid.NewGuid().ToString("N")[..8];
        string netns = "lfair-" + id;
        string hostVeth = "lfh" + id;
        string nsVeth = "lfn" + id;
        string natTable = "lfair_" + id;
        string host = Environment.ProcessPath ?? "dotnet";
        string assembly = typeof(RunCommand).Assembly.Location;
        string? uplink = null, iptables = null, nft = null, oldForward = null, dnsDir = null;
        string natKind = "";
        bool netnsCreated = false, vethCreated = false, forwardingChanged = false;
        try
        {
            await IpAsync(new[] { "netns", "add", netns }).ConfigureAwait(false);
            netnsCreated = true;
            await IpAsync(new[] { "netns", "exec", netns, "ip", "link", "set", "lo", "up" }).ConfigureAwait(false);
            await IpAsync(new[] { "netns", "exec", netns, "ip", "link", "set", "lo", "mtu", "1500" }).ConfigureAwait(false);
            if (routed)
            {
                const string hostCidr = "192.0.2.1/30";
                const string nsCidr = "192.0.2.2/30";
                const string gateway = "192.0.2.1";
                const string nsAddress = "192.0.2.2";
                uplink = FindDefaultIpv4Interface();
                iptables = FindOnPath("iptables");
                nft = FindOnPath("nft");
                if (iptables is null && nft is null)
                    throw new InvalidOperationException("routed netem requires iptables or nft for NAT, but neither was found on PATH or in /usr/sbin, /sbin, /usr/bin, /bin.");
                vethCreated = true;
                foreach (string[] command in BuildRoutedSetupCommands(netns, hostVeth, nsVeth, hostCidr, nsCidr, gateway))
                    await IpAsync(command).ConfigureAwait(false);
                oldForward = File.ReadAllText("/proc/sys/net/ipv4/ip_forward").Trim();
                if (oldForward != "1")
                {
                    File.WriteAllText("/proc/sys/net/ipv4/ip_forward", "1");
                    forwardingChanged = true;
                }
                natKind = iptables is not null ? iptables : nft!;
                foreach (string[] command in BuildRoutedNatCommands(iptables is not null, natTable, hostVeth, uplink, nsAddress, add: true))
                {
                    (int natCode, string natOutput) = await RunAsync(natKind, command).ConfigureAwait(false);
                    if (natCode != 0)
                        throw new InvalidOperationException(natKind + " " + string.Join(" ", command) + " failed (exit " + natCode + "): " + natOutput);
                }
                if (!string.IsNullOrWhiteSpace(resolveHost))
                {
                    ValidateResolveHostname(resolveHost);
                    IPAddress[] resolved = await Dns.GetHostAddressesAsync(resolveHost).ConfigureAwait(false);
                    string[] ipv4 = resolved.Where(static address => address.AddressFamily == AddressFamily.InterNetwork)
                        .Select(static address => address.ToString()).Distinct(StringComparer.Ordinal).ToArray();
                    dnsDir = Path.Combine("/etc/netns", netns);
                    Directory.CreateDirectory(dnsDir);
                    File.WriteAllText(Path.Combine(dnsDir, "hosts"), BuildRoutedHostsContent(ipv4, resolveHost));
                    if (File.Exists("/etc/resolv.conf"))
                    {
                        // Avoid copying a systemd-resolved 127.0.0.53 stub into the namespace, where host loopback is unreachable.
                        string resolvPath = File.Exists("/run/systemd/resolve/resolv.conf") ? "/run/systemd/resolve/resolv.conf" : "/etc/resolv.conf";
                        File.WriteAllText(Path.Combine(dnsDir, "resolv.conf"), File.ReadAllText(resolvPath));
                    }
                }
            }
            if (!string.IsNullOrWhiteSpace(exitAddress))
            {
                await IpAsync(new[] { "netns", "exec", netns, "ip", "link", "add", "lfair0", "type", "dummy" }).ConfigureAwait(false);
                await IpAsync(new[] { "netns", "exec", netns, "ip", "addr", "add", exitAddress + "/32", "dev", "lfair0" }).ConfigureAwait(false);
                await IpAsync(new[] { "netns", "exec", netns, "ip", "link", "set", "lfair0", "up" }).ConfigureAwait(false);
            }
            // ip netns exec execs the command after setns, so this child is the inner FairBench process itself.
            List<string> arguments = BuildReexecArguments(host, assembly, netns, originalArgs);
            var startInfo = new ProcessStartInfo("ip")
            {
                UseShellExecute = false,
                WorkingDirectory = Environment.CurrentDirectory,
            };
            foreach (string argument in arguments) startInfo.ArgumentList.Add(argument);
            startInfo.Environment[InsideEnvironment] = "1";
            startInfo.Environment[NetnsEnvironment] = netns;
            startInfo.Environment[TopologyEnvironment] = routed ? RoutedTopology : IsolatedTopology;
            using Process child = Process.Start(startInfo) ?? throw new InvalidOperationException("failed to start inner FairBench inside network namespace " + netns);
            await child.WaitForExitAsync().ConfigureAwait(false);
            return child.ExitCode;
        }
        finally
        {
            if (natKind.Length > 0)
            {
                try
                {
                    foreach (string[] command in BuildRoutedNatCommands(iptables is not null, natTable, hostVeth, uplink!, "192.0.2.2", add: false))
                    {
                        (int code, string output) = await RunAsync(natKind, command).ConfigureAwait(false);
                        if (code != 0) Console.Error.WriteLine("fairbench: routed netem cleanup command failed (exit " + code + "): " + natKind + " " + string.Join(" ", command) + ": " + output);
                    }
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("fairbench: routed netem cleanup failed: " + ex.GetType().Name + ": " + ex.Message);
                }
            }
            if (dnsDir is not null)
            {
                try { if (Directory.Exists(dnsDir)) Directory.Delete(dnsDir, recursive: true); }
                catch (Exception ex) { Console.Error.WriteLine("fairbench: failed to remove routed netns DNS directory " + dnsDir + ": " + ex.Message); }
            }
            if (forwardingChanged && oldForward is not null)
            {
                try { File.WriteAllText("/proc/sys/net/ipv4/ip_forward", oldForward); }
                catch (Exception ex) { Console.Error.WriteLine("fairbench: failed to restore ip_forward=" + oldForward + ": " + ex.Message); }
            }
            try
            {
                if (netnsCreated)
                {
                    (int code, string output) = await RunAsync("ip", new[] { "netns", "del", netns }).ConfigureAwait(false);
                    if (code != 0) Console.Error.WriteLine("fairbench: failed to delete network namespace " + netns + " (exit " + code + "): " + output);
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("fairbench: failed to delete network namespace " + netns + ": " + ex.GetType().Name + ": " + ex.Message);
            }
            if (vethCreated)
            {
                try
                {
                    if (File.Exists("/sys/class/net/" + hostVeth))
                    {
                        (int code, string output) = await RunAsync("ip", new[] { "link", "del", hostVeth }).ConfigureAwait(false);
                        if (code != 0) Console.Error.WriteLine("fairbench: failed to delete host veth " + hostVeth + " (exit " + code + "): " + output);
                    }
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("fairbench: failed to clean host veth " + hostVeth + ": " + ex.Message);
                }
            }
        }
    }

    private static string? FindOnPath(string executable)
    {
        string[] directories = (Environment.GetEnvironmentVariable("PATH") ?? "")
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Concat(new[] { "/usr/sbin", "/sbin", "/usr/bin", "/bin" })
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        foreach (string directory in directories)
        {
            string candidate = Path.Combine(directory, executable);
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    private static string FindDefaultIpv4Interface()
    {
        if (!File.Exists("/proc/net/route"))
            throw new InvalidOperationException("routed netem cannot read /proc/net/route to find the IPv4 default-route uplink.");
        foreach (string line in File.ReadLines("/proc/net/route").Skip(1))
        {
            string[] fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 8 || fields[1] != "00000000" || fields[7] != "00000000") continue;
            if (!int.TryParse(fields[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int flags) || (flags & 1) == 0) continue;
            return fields[0];
        }
        throw new InvalidOperationException("routed netem requires an IPv4 default route (none found in /proc/net/route).");
    }

    public static void ValidateResolveHostname(string hostname)
    {
        if (string.IsNullOrWhiteSpace(hostname) || hostname.Length > 253 || hostname.StartsWith('.') || hostname.EndsWith('.')
            || hostname.Any(static c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '-')))
            throw new ArgumentException("--netem-resolve-host must be a DNS hostname (letters, digits, '.' and '-').", nameof(hostname));
    }

    public static List<string[]> BuildRoutedSetupCommands(string netns, string hostVeth, string nsVeth, string hostCidr, string netnsCidr, string gateway)
    {
        return new List<string[]>
        {
            new[] { "link", "add", hostVeth, "type", "veth", "peer", "name", nsVeth },
            new[] { "link", "set", nsVeth, "netns", netns },
            new[] { "link", "set", hostVeth, "up" },
            new[] { "addr", "add", hostCidr, "dev", hostVeth },
            new[] { "netns", "exec", netns, "ip", "link", "set", nsVeth, "up" },
            new[] { "netns", "exec", netns, "ip", "addr", "add", netnsCidr, "dev", nsVeth },
            new[] { "netns", "exec", netns, "ip", "route", "add", "default", "via", gateway, "dev", nsVeth },
        };
    }

    public static List<string[]> BuildRoutedNatCommands(bool useIptables, string tableName, string hostVeth, string uplink, string netnsAddress, bool add)
    {
        string source = netnsAddress + "/32";
        if (useIptables)
        {
            if (add)
            {
                return new List<string[]>
                {
                    new[] { "-t", "nat", "-A", "POSTROUTING", "-s", source, "-o", uplink, "-j", "MASQUERADE" },
                    new[] { "-I", "FORWARD", "1", "-i", hostVeth, "-o", uplink, "-s", source, "-j", "ACCEPT" },
                    new[] { "-I", "FORWARD", "1", "-i", uplink, "-o", hostVeth, "-d", source, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT" },
                };
            }
            return new List<string[]>
            {
                new[] { "-D", "FORWARD", "-i", uplink, "-o", hostVeth, "-d", source, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT" },
                new[] { "-D", "FORWARD", "-i", hostVeth, "-o", uplink, "-s", source, "-j", "ACCEPT" },
                new[] { "-t", "nat", "-D", "POSTROUTING", "-s", source, "-o", uplink, "-j", "MASQUERADE" },
            };
        }
        if (add)
        {
            return new List<string[]>
            {
                new[] { "add", "table", "inet", tableName },
                new[] { "add", "chain", "inet", tableName, "postrouting", "{", "type", "nat", "hook", "postrouting", "priority", "100", ";", "}" },
                new[] { "add", "rule", "inet", tableName, "postrouting", "ip", "saddr", source, "oifname", uplink, "masquerade" },
                new[] { "add", "chain", "inet", tableName, "forward", "{", "type", "filter", "hook", "forward", "priority", "10", ";", "}" },
                new[] { "add", "rule", "inet", tableName, "forward", "ip", "saddr", source, "oifname", hostVeth, "accept" },
                new[] { "add", "rule", "inet", tableName, "forward", "iifname", uplink, "ip", "daddr", source, "ct", "state", "established,related", "accept" },
            };
        }
        return new List<string[]> { new[] { "delete", "table", "inet", tableName } };
    }

    public static string BuildRoutedHostsContent(IEnumerable<string> ipv4Addresses, string hostname)
    {
        ValidateResolveHostname(hostname);
        string[] addresses = ipv4Addresses.Where(static address => IPAddress.TryParse(address, out IPAddress? parsed) && parsed.AddressFamily == AddressFamily.InterNetwork)
            .Distinct(StringComparer.Ordinal).ToArray();
        if (addresses.Length == 0) throw new InvalidOperationException("--netem-resolve-host " + hostname + " resolved to no IPv4 address on the host.");
        return "127.0.0.1 localhost\n" + string.Join("\n", addresses.Select(address => address + " " + hostname)) + "\n";
    }

    public static int QueuePackets(int queueKiB) => Math.Max(16, (int)Math.Ceiling(queueKiB * 1024.0 / 1500.0));

    /// <summary>Builds the inner-process argv; the "run" subcommand must be preserved after host/assembly.</summary>
    public static List<string> BuildReexecArguments(string host, string assembly, string netns, IReadOnlyList<string> runArguments)
    {
        var arguments = new List<string> { "netns", "exec", netns, host };
        if (Path.GetFileNameWithoutExtension(host).Equals("dotnet", StringComparison.OrdinalIgnoreCase)) arguments.Add(assembly);
        arguments.Add("run");
        arguments.AddRange(runArguments);
        return arguments;
    }

    /// <summary>Builds the tc argv list for an isolated namespace loopback (MTU 1500); exposed for unit tests without root.</summary>
    public static List<string[]> BuildTcCommands(int port, double rttMs, double lossPct, double reverseLossPct, double mbps, int queueKiB)
    {
        double halfDelayMs = rttMs / 2.0;
        int packets = QueuePackets(queueKiB);
        var commands = new List<string[]>
        {
            new[] { "qdisc", "show", "dev", "lo" },
            new[] { "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", "3", "priomap", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0" },
        };
        var forward = new List<string> { "qdisc", "add", "dev", "lo", "parent", "1:2", "handle", "20:", "netem", "delay", F(halfDelayMs) + "ms", "rate", F(mbps) + "mbit", "limit", packets.ToString(CultureInfo.InvariantCulture) };
        if (lossPct > 0) { forward.Add("loss"); forward.Add(F(lossPct) + "%"); }
        commands.Add(forward.ToArray());
        var reverse = new List<string> { "qdisc", "add", "dev", "lo", "parent", "1:3", "handle", "30:", "netem", "delay", F(halfDelayMs) + "ms", "rate", F(mbps) + "mbit", "limit", packets.ToString(CultureInfo.InvariantCulture) };
        if (reverseLossPct > 0) { reverse.Add("loss"); reverse.Add(F(reverseLossPct) + "%"); }
        commands.Add(reverse.ToArray());
        commands.Add(new[] { "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", "1", "u32", "match", "ip", "dport", port.ToString(CultureInfo.InvariantCulture), "0xffff", "flowid", "1:2" });
        commands.Add(new[] { "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", "1", "u32", "match", "ip", "sport", port.ToString(CultureInfo.InvariantCulture), "0xffff", "flowid", "1:3" });
        commands.Add(new[] { "qdisc", "show", "dev", "lo" });
        commands.Add(new[] { "filter", "show", "dev", "lo", "parent", "1:" });
        return commands;
    }

    public static async Task ApplyAsync(NetemInfo info, string runDir, int port, double rttMs, double lossPct, double reverseLossPct, double mbps, int queueKiB)
    {
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("tcp-netem requires Linux.");
        info.Netns = Environment.GetEnvironmentVariable(NetnsEnvironment);
        info.Topology = Environment.GetEnvironmentVariable(TopologyEnvironment) ?? IsolatedTopology;
        info.Device = "lo";
        info.Port = port;
        info.RttMs = rttMs;
        info.HalfDelayMs = rttMs / 2.0;
        info.LossPctForward = lossPct;
        info.LossPctReverse = reverseLossPct;
        info.Mbps = mbps;
        info.QueuePacketsLimit = QueuePackets(queueKiB);
        if (info.Topology == RoutedTopology)
            info.Limitation += " Routed veth+NAT provides external connectivity and host-resolved destination hosts for auxiliary handshakes such as Xray REALITY; measured proxy payload remains on loopback and only packets matching the proxy loopback port are shaped by tc. Routed veth traffic is not shaped.";
        string logPath = Path.Combine(runDir, "netem.log");
        List<string[]> commands = BuildTcCommands(port, rttMs, lossPct, reverseLossPct, mbps, queueKiB);
        foreach (string[] command in commands)
        {
            string display = Display("tc", command);
            (int code, string output) = await RunAsync("tc", command).ConfigureAwait(false);
            info.Commands.Add(display);
            info.Outputs.Add(output);
            File.AppendAllText(logPath, "$ " + display + "\n" + output + "\n");
            if (command.Length >= 3 && command[0] == "qdisc" && command[1] == "show")
                info.QdiscShowBefore ??= output;
            if (code != 0)
                throw new InvalidOperationException("tc command failed (exit " + code + "): " + display + " => " + output);
            if (command[0] == "qdisc" && command[1] == "show" && info.Commands.Count > 2)
                info.QdiscShowAfterApply = output;
        }
    }

    public static async Task RemoveAsync(NetemInfo? info, string runDir)
    {
        if (info is null || !OperatingSystem.IsLinux()) return;
        try
        {
            string logPath = Path.Combine(runDir, "netem.log");
            var delete = new[] { "qdisc", "del", "dev", "lo", "root" };
            (int code, string output) = await RunAsync("tc", delete).ConfigureAwait(false);
            File.AppendAllText(logPath, "$ " + Display("tc", delete) + "\n" + output + "\n");
            (int showCode, string showOutput) = await RunAsync("tc", new[] { "qdisc", "show", "dev", "lo" }).ConfigureAwait(false);
            info.QdiscShowAfterTeardown = showOutput;
            File.AppendAllText(logPath, "$ tc qdisc show dev lo\n" + showOutput + "\n");
            if (code != 0) info.TeardownError = "tc qdisc del exit " + code + ": " + output;
            if (showCode != 0) info.TeardownError = (info.TeardownError is null ? "" : info.TeardownError + "; ") + "tc qdisc show exit " + showCode;
        }
        catch (Exception ex)
        {
            info.TeardownError = ex.GetType().Name + ": " + ex.Message;
        }
    }
}
