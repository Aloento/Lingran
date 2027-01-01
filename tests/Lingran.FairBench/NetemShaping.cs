using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace Lingran.FairBench;

/// <summary>Recorded kernel tc/netem configuration and post-run state for one tcp-netem proxy run.</summary>
public sealed class NetemInfo
{
    public string Mode { get; set; } = "tcp-netem";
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

    public static async Task<int> RunInNetnsAsync(string[] originalArgs, string exitAddress)
    {
        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("--transport-shape tcp-netem requires Linux with ip/tc (netem, prio, u32) and root privileges.");
        if (geteuid() != 0)
            throw new UnauthorizedAccessException("--transport-shape tcp-netem requires root privileges (effective uid is not 0) to create a network namespace and tc qdiscs.");
        string netns = "lfair-" + Guid.NewGuid().ToString("N")[..8];
        string host = Environment.ProcessPath ?? "dotnet";
        string assembly = typeof(RunCommand).Assembly.Location;
        try
        {
            await IpAsync(new[] { "netns", "add", netns }).ConfigureAwait(false);
            await IpAsync(new[] { "netns", "exec", netns, "ip", "link", "set", "lo", "up" }).ConfigureAwait(false);
            await IpAsync(new[] { "netns", "exec", netns, "ip", "link", "set", "lo", "mtu", "1500" }).ConfigureAwait(false);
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
            using Process child = Process.Start(startInfo) ?? throw new InvalidOperationException("failed to start inner FairBench inside network namespace " + netns);
            await child.WaitForExitAsync().ConfigureAwait(false);
            return child.ExitCode;
        }
        finally
        {
            try
            {
                (int code, string output) = await RunAsync("ip", new[] { "netns", "del", netns }).ConfigureAwait(false);
                if (code != 0) Console.Error.WriteLine("fairbench: failed to delete network namespace " + netns + " (exit " + code + "): " + output);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("fairbench: failed to delete network namespace " + netns + ": " + ex.GetType().Name + ": " + ex.Message);
            }
        }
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
        info.Device = "lo";
        info.Port = port;
        info.RttMs = rttMs;
        info.HalfDelayMs = rttMs / 2.0;
        info.LossPctForward = lossPct;
        info.LossPctReverse = reverseLossPct;
        info.Mbps = mbps;
        info.QueuePacketsLimit = QueuePackets(queueKiB);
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
