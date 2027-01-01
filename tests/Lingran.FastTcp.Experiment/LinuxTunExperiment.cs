using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using Lingran.FastTcp.Linux;
using Lingran.FastTcp.Transparent;

namespace Lingran.FastTcp.Experiment;

/// <summary>
/// Linux experiment harness for the shared transparent FastTCP front end over /dev/net/tun. This command never
/// creates interfaces or routes: the operator prepares a dedicated TUN interface with a connected /30 inside an
/// isolated network namespace, then runs this command as a user that can open /dev/net/tun. A kernel TCP client
/// inside that namespace connects to the virtual target IP; the resulting raw TCP segments arrive on the TUN and
/// are terminated by the user-space FastTcp engine, which relays accepted byte streams to a loopback HTTP/1.1 backend.
/// This is a raw-TCP transport experiment only: it does not present TLS, certificates, authentication or a cover.
/// </summary>
public static partial class WindivertExperiment
{
    private sealed class LinuxTunOptions
    {
        public string InterfaceName { get; set; } = "";
        public string LocalIp { get; set; } = "198.18.0.1";
        public string TargetIp { get; set; } = "198.18.0.2";
        public int Port { get; set; } = 18080;
        public int BodyBytes { get; set; } = 65536;
        public int BenchmarkBodyBytes { get; set; } = 262144;
        public int Flows { get; set; } = 3;
        public int RequestsPerFlow { get; set; } = 10;
        public string Algorithm { get; set; } = "cubic";
        public bool AllowUnboundedNegativeControl { get; set; }
        public bool Baseline { get; set; }
        public string? EvidencePath { get; set; }
    }

    public static async Task<int> RunLinuxTunAsync(string[] args)
    {
        if (!OperatingSystem.IsLinux())
        {
            Console.Error.WriteLine("linux-tun requires Linux with /dev/net/tun and a dedicated operator-configured TUN interface; nothing was opened on this host.");
            return 3;
        }

        LinuxTunOptions options = ParseLinuxTunOptions(args);
        if (!IPAddress.TryParse(options.LocalIp, out IPAddress? localIp) || !IPAddress.TryParse(options.TargetIp, out IPAddress? targetIp))
        {
            throw new ArgumentException("--local-ip and --target-ip must be IPv4 addresses.");
        }

        LinuxTunPreflight.ValidateConfiguration(options.InterfaceName, localIp, targetIp);
        string algorithm = options.Algorithm.ToLowerInvariant();
        FastTcpCongestionControl congestion = algorithm switch
        {
            "cubic" => FastTcpCongestionControl.Cubic,
            "reno" => FastTcpCongestionControl.Reno,
            "unbounded" when options.AllowUnboundedNegativeControl => FastTcpCongestionControl.Unbounded,
            "unbounded" => throw new ArgumentException("--algo unbounded is a negative control only; pass --allow-unbounded-negative-control explicitly."),
            _ => throw new ArgumentException("--algo must be cubic, reno or unbounded (the last only with --allow-unbounded-negative-control)."),
        };
        bool negativeControl = congestion == FastTcpCongestionControl.Unbounded;
        FastTcpOptions engineOptions = new()
        {
            CongestionControl = congestion,
            AllowUnboundedNegativeControl = negativeControl,
        };

        NetworkInterface? targetInterface = NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(candidate => string.Equals(candidate.Name, options.InterfaceName, StringComparison.Ordinal));
        if (targetInterface is null)
        {
            Console.Error.WriteLine("TUN PREFLIGHT BLOCKED: network interface '" + options.InterfaceName + "' was not found in this network namespace. Create the dedicated interface with the documented setup first; this harness does not create interfaces or routes.");
            PrintTunSetupHint(options);
            return 4;
        }

        bool hasLocalAddress = targetInterface.GetIPProperties().UnicastAddresses
            .Any(unicast => unicast.Address.Equals(localIp));
        if (!hasLocalAddress)
        {
            Console.Error.WriteLine("TUN PREFLIGHT BLOCKED: local IPv4 address " + options.LocalIp + " is not assigned to interface '" + options.InterfaceName + "'. Configure the connected /30 route and address first; this harness does not modify routing.");
            PrintTunSetupHint(options);
            return 4;
        }

        EnsurePortFree(options.Port);
        await using BackendHttpServer backend = new();
        Console.WriteLine("experimental FastTcp Linux TUN transparent front end (not product-wired; raw TCP relay to a loopback HTTP/1.1 backend; no TLS/authentication/cover claimed)");
        Console.WriteLine($"TUN run: interface={options.InterfaceName} localIp={options.LocalIp} targetIp={options.TargetIp} port={options.Port.ToString(CultureInfo.InvariantCulture)} algo={algorithm}{(negativeControl ? " (NEGATIVE CONTROL)" : "")} flows={options.Flows.ToString(CultureInfo.InvariantCulture)} requestsPerFlow={options.RequestsPerFlow.ToString(CultureInfo.InvariantCulture)} benchBody={options.BenchmarkBodyBytes.ToString(CultureInfo.InvariantCulture)} backendLoopbackPort={backend.Port.ToString(CultureInfo.InvariantCulture)}");

        LinuxTunPacketChannel rawChannel;
        try
        {
            rawChannel = new LinuxTunPacketChannel(options.InterfaceName);
        }
        catch (Exception exception) when (exception is Win32Exception or IOException or PlatformNotSupportedException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("TUN PREFLIGHT BLOCKED: " + exception.Message);
            PrintTunSetupHint(options);
            Console.Error.WriteLine("No packets were captured or injected. This is a host-privilege/driver preflight blocker, not a transport pass.");
            return 4;
        }

        string filterScope = $"TCP destination port {options.Port.ToString(CultureInfo.InvariantCulture)} only (other/malformed packets counted and dropped before the engine); dedicated TUN interface {options.InterfaceName} bound to local address {options.LocalIp}/30; operator routes virtual target {options.TargetIp} via {options.InterfaceName}";
        TcpDestinationPortPacketChannel channel = new(rawChannel, options.Port);
        await using (channel)
        await using (TransparentTcpFrontEnd frontEnd = new(channel, engineOptions))
        {
            RelayCounters counters = new();
            using CancellationTokenSource stop = new();
            Task frontEndTask = frontEnd.RunAsync(stop.Token);
            Task acceptTask = Task.Run(() => AcceptLoopAsync(frontEnd, backend.Port, counters, stop.Token), CancellationToken.None);
            int exitCode = 0;
            bool selftestOk = false;
            BenchmarkReport? benchmark = null;
            BenchmarkReport? baseline = null;
            try
            {
                selftestOk = await RunSelfTestAsync(options.Port, options.BodyBytes, backend, counters, options.TargetIp).ConfigureAwait(false);
                if (selftestOk)
                {
                    benchmark = await RunBenchmarkAsync("transparentFastTcpTun", targetIp, options.Port, options.BenchmarkBodyBytes, options.Flows, options.RequestsPerFlow, stop.Token).ConfigureAwait(false);
                    PrintBenchmark(benchmark, algorithm, negativeControl);
                    if (options.Baseline)
                    {
                        baseline = await RunBenchmarkAsync("kernelTcpLoopbackBaseline", IPAddress.Loopback, backend.Port, options.BenchmarkBodyBytes, options.Flows, options.RequestsPerFlow, stop.Token).ConfigureAwait(false);
                        PrintBenchmark(baseline, "kernel-loopback", negativeControl: false);
                    }

                    int expectedBackendRequests = 2 + (options.Flows * options.RequestsPerFlow * (options.Baseline ? 2 : 1));
                    await WaitForRelaysAsync(backend, counters, expectedBackendRequests, TimeSpan.FromSeconds(15)).ConfigureAwait(false);
                    bool benchmarkOk = benchmark.CompletedRequests == options.Flows * options.RequestsPerFlow && benchmark.FailedRequests == 0
                        && (baseline is null || (baseline.CompletedRequests == options.Flows * options.RequestsPerFlow && baseline.FailedRequests == 0));
                    exitCode = benchmarkOk ? 0 : 1;
                }
                else
                {
                    exitCode = 1;
                }

                FastTcpStatistics statistics = frontEnd.Terminator.GetStatistics();
                FastTcpConnectionSnapshot[] snapshots = frontEnd.Terminator.GetConnectionSnapshots();
                long captured = frontEnd.CapturedPackets;
                long injected = frontEnd.InjectedPackets;
                long injectionFailures = frontEnd.InjectionFailures;
                long droppedByPortFilter = channel.DroppedPackets;
                string evidencePath = options.EvidencePath ?? Path.Combine("tmp", "t2-linux-tun-evidence.json");
                WriteLinuxTunEvidence(evidencePath, options, algorithm, negativeControl, filterScope, selftestOk, benchmark, baseline, statistics, snapshots, captured, injected, injectionFailures, droppedByPortFilter, counters, backend.RequestsServed, exitCode);
                Console.WriteLine($"frontend: captured={captured} injected={injected} injectionFailures={injectionFailures} droppedByPortFilter={droppedByPortFilter}");
                Console.WriteLine($"terminator: accepted={statistics.AcceptedConnections} closed={statistics.ClosedConnections} active={statistics.ActiveConnections} packetsIn={statistics.PacketsReceived} packetsOut={statistics.PacketsSent} bytesToApp={statistics.BytesToApplication} bytesFromApp={statistics.BytesFromApplication} retransmissions={statistics.Retransmissions} fastRetransmits={statistics.FastRetransmits} timeoutRetransmissions={statistics.TimeoutRetransmissions} outOfOrder={statistics.OutOfOrderSegments} duplicateAcks={statistics.DuplicateAcks} windowUpdates={statistics.WindowUpdates} sendCallbackErrors={statistics.SendCallbackErrors} invalidPackets={statistics.InvalidPackets}");
                Console.WriteLine($"relay: started={Volatile.Read(ref counters.Started)} completed={Volatile.Read(ref counters.Completed)} active={Volatile.Read(ref counters.Active)} failures={Volatile.Read(ref counters.Failures)} backendRequests={backend.RequestsServed}");
                Console.WriteLine("LINUX TUN TRANSPARENT SELFTEST+BENCHMARK " + (exitCode == 0 ? "PASS" : "FAIL"));
            }
            finally
            {
                stop.Cancel();
                try
                {
                    await frontEndTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
                catch (System.Threading.Channels.ChannelClosedException)
                {
                }

                try
                {
                    await acceptTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is OperationCanceledException or TimeoutException or System.Threading.Channels.ChannelClosedException)
                {
                }
            }

            return exitCode;
        }
    }

    private static LinuxTunOptions ParseLinuxTunOptions(string[] args)
    {
        LinuxTunOptions options = new();
        for (int index = 0; index < args.Length; index++)
        {
            string option = args[index];
            string Value() => index + 1 < args.Length ? args[++index] : throw new ArgumentException("missing value for " + option);
            switch (option)
            {
                case "--interface": options.InterfaceName = Value(); break;
                case "--local-ip": options.LocalIp = Value(); break;
                case "--target-ip": options.TargetIp = Value(); break;
                case "--port": options.Port = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--body": options.BodyBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--bench-body": options.BenchmarkBodyBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--flows": options.Flows = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--requests": options.RequestsPerFlow = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--algo": options.Algorithm = Value(); break;
                case "--baseline": options.Baseline = true; break;
                case "--evidence": options.EvidencePath = Value(); break;
                case "--allow-unbounded-negative-control": options.AllowUnboundedNegativeControl = true; break;
                default: throw new ArgumentException("unknown option: " + option);
            }
        }

        if (string.IsNullOrWhiteSpace(options.InterfaceName))
        {
            throw new ArgumentException("--interface is required (a dedicated pre-created TUN interface name in this network namespace, e.g. lingran-t2).");
        }

        if (options.Port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(args), options.Port, "--port must be between 1 and 65535.");
        }

        if (options.BodyBytes is < 1 or > 8 * 1024 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(args), options.BodyBytes, "--body must be between 1 and 8388608 bytes.");
        }

        if (options.BenchmarkBodyBytes is < 1 or > 8 * 1024 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(args), options.BenchmarkBodyBytes, "--bench-body must be between 1 and 8388608 bytes.");
        }

        if (options.Flows is < 1 or > 16)
        {
            throw new ArgumentOutOfRangeException(nameof(args), options.Flows, "--flows must be between 1 and 16.");
        }

        if (options.RequestsPerFlow is < 1 or > 1000)
        {
            throw new ArgumentOutOfRangeException(nameof(args), options.RequestsPerFlow, "--requests must be between 1 and 1000.");
        }

        return options;
    }

    private static void PrintTunSetupHint(LinuxTunOptions options)
    {
        Console.Error.WriteLine("Expected operator setup inside a dedicated network namespace (this harness never creates interfaces or routes):");
        Console.Error.WriteLine("  sudo -n ip netns add <unique-ns>");
        Console.Error.WriteLine("  sudo -n ip netns exec <unique-ns> ip link set lo up");
        Console.Error.WriteLine("  sudo -n ip netns exec <unique-ns> ip tuntap add dev " + options.InterfaceName + " mode tun");
        Console.Error.WriteLine("  sudo -n ip netns exec <unique-ns> ip link set " + options.InterfaceName + " up");
        Console.Error.WriteLine("  sudo -n ip netns exec <unique-ns> ip addr add " + options.LocalIp + "/30 dev " + options.InterfaceName);
        Console.Error.WriteLine("  sudo -n ip netns exec <unique-ns> ./Lingran.FastTcp.Experiment tun --interface " + options.InterfaceName + " --local-ip " + options.LocalIp + " --target-ip " + options.TargetIp + " --port " + options.Port.ToString(CultureInfo.InvariantCulture) + " ...");
        Console.Error.WriteLine("Cleanup: sudo -n ip netns del <unique-ns> (removes only that namespace, the dedicated TUN and its route).");
    }

    private static void WriteLinuxTunEvidence(string path, LinuxTunOptions options, string algorithm, bool negativeControl, string filterScope, bool selftestOk, BenchmarkReport? benchmark, BenchmarkReport? baseline, FastTcpStatistics statistics, FastTcpConnectionSnapshot[] snapshots, long captured, long injected, long injectionFailures, long droppedByPortFilter, RelayCounters counters, int backendRequests, int exitCode)
    {
        string fullPath = Path.GetFullPath(path);
        string? directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        object evidence = new
        {
            timestampUtc = DateTimeOffset.UtcNow,
            host = Environment.MachineName,
            os = Environment.OSVersion.ToString(),
            osDescription = RuntimeInformation.OSDescription,
            processArchitecture = RuntimeInformation.ProcessArchitecture.ToString(),
            command = "tun",
            interfaceName = options.InterfaceName,
            localIp = options.LocalIp,
            targetIp = options.TargetIp,
            routeScope = filterScope,
            algorithm,
            negativeControl,
            port = options.Port,
            selftestOk,
            exitCode,
            boundary = "experimental raw-TCP transparent TUN relay to loopback HTTP/1.1 backend; no TLS/authentication/cover claimed",
            benchmark,
            baseline,
            frontend = new { captured, injected, injectionFailures, droppedByPortFilter },
            terminator = statistics,
            connections = snapshots,
            relay = new { started = Volatile.Read(ref counters.Started), active = Volatile.Read(ref counters.Active), completed = Volatile.Read(ref counters.Completed), failures = Volatile.Read(ref counters.Failures), backendRequests },
        };
        File.WriteAllText(fullPath, JsonSerializer.Serialize(evidence, new JsonSerializerOptions
        {
            WriteIndented = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        }));
        Console.WriteLine("evidence written: " + fullPath);
    }
}
