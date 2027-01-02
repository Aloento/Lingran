using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Lingran.FastTcp;
using Lingran.FastTcp.Experiment;
using Lingran.FastTcp.Simulation;

namespace Lingran.FastTcp.Experiment;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        string command = args.Length == 0 ? "help" : args[0];
        string[] rest = args.Length > 1 ? args[1..] : [];
        try
        {
            return command switch
            {
                "sim" => RunSimulation(rest),
                "loopback" => await RunLoopbackAsync(rest).ConfigureAwait(false),
                "windivert" => await WindivertExperiment.RunAsync(rest).ConfigureAwait(false),
                "elevated" => await WindivertExperiment.RunElevatedAsync(rest).ConfigureAwait(false),
                "tun" or "linux-tun" => await WindivertExperiment.RunLinuxTunAsync(rest).ConfigureAwait(false),
                "appearance-server" => await V2AppearanceExperiment.RunServerAsync(rest).ConfigureAwait(false),
                "appearance-transparent-client" => await V2AppearanceExperiment.RunTransparentClientAsync(rest).ConfigureAwait(false),
                "layer-bench" => await LayerBenchmarkExperiment.RunAsync(rest).ConfigureAwait(false),
                "endpoint-bench" => await EndpointBenchmarkExperiment.RunAsync(rest).ConfigureAwait(false),
                "weaknet-fasttcp" => await FastTcpWeakNetBench.RunAsync(rest).ConfigureAwait(false),
                "raw-weaknet" => await RawTunWeakNetExperiment.RunRoleAsync(rest).ConfigureAwait(false),
                "raw-tun-matrix" => await RawTunWeakNetExperiment.RunMatrixAsync(rest).ConfigureAwait(false),
                "product-raw-tun" => await ProductRawTunExperiment.RunRoleAsync(rest).ConfigureAwait(false),
                "product-raw-matrix" => await ProductRawTunExperiment.RunMatrixAsync(rest).ConfigureAwait(false),
                "product-raw-selftest" => await ProductRawTunExperiment.RunSelfCheckAsync().ConfigureAwait(false),
                "raw-fairbench-net" => await RawFairBenchRunner.RunNetAsync(rest).ConfigureAwait(false),
                "help" or "--help" or "-h" => Help(),
                _ => Unknown(command),
            };
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("error: " + exception);
            return 2;
        }
    }

    private static int Help()
    {
        Console.WriteLine("Lingran.FastTcp.Experiment — experimental FastTCP prototype harness (not product-wired)");
        Console.WriteLine("  sim [--scenario cubic3|reno3|cubic1|unbounded3|mixed2c2u|all] [--warmup ms] [--measure ms]");
        Console.WriteLine("      [--capacity pps] [--delay ms] [--queue packets] [--json path]");
        Console.WriteLine("  loopback [--serve] [--port n] [--loss percent] [--delay ms] [--jitter ms]");
        Console.WriteLine("      [--algo cubic|reno] [--cert-dir dir] [--body bytes] [--seed n]");
        Console.WriteLine("      Default mode runs curl.exe/TLS/HTTP self-tests through the loopback shim; --serve keeps it running.");
        Console.WriteLine("  windivert --dll-dir dir [--port n] [--body bytes] [--algo cubic|reno] [--serve]");
        Console.WriteLine("      Verifies an operator-supplied official WinDivert 2.2.2 x64 directory, installs a narrow capture");
        Console.WriteLine("      filter for the prototype port and runs a transparent FastTCP relay before curl.exe HTTP probes.");
        Console.WriteLine("      Requires an elevated Administrator token; non-elevated runs fail closed with the Win32 error.");
        Console.WriteLine("  elevated --dll-dir dir [--port n] [--body bytes] [--bench-body bytes] [--flows 1..16]");
        Console.WriteLine("      [--requests n] [--algo cubic|reno|unbounded] [--allow-unbounded-negative-control] [--baseline]");
        Console.WriteLine("      [--evidence path] — prints C# token/elevation facts, runs the WinDivert preflight, then (if");
        Console.WriteLine("      elevated) curl selftest and concurrent real-TCP HTTP benchmark with JSON evidence.");
        Console.WriteLine("  tun --interface name [--local-ip 198.18.0.1] [--target-ip 198.18.0.2] [--port n] [--body bytes]");
        Console.WriteLine("      [--bench-body bytes] [--flows 1..16] [--requests n] [--algo cubic|reno|unbounded]");
        Console.WriteLine("      [--allow-unbounded-negative-control] [--baseline] [--evidence path]");
        Console.WriteLine("      Linux-only: attaches a dedicated, operator-configured TUN interface in the current network namespace,");
        Console.WriteLine("      runs the raw-TCP transparent FastTCP front end, curl selftest and real kernel-TCP HTTP benchmark.");
        Console.WriteLine("      The operator must create the interface, /30 address and route first; this harness never modifies routing.");
        Console.WriteLine("  appearance-server --interface name --fixtures-dir dir [--server-ip 10.77.0.2] [--port n] [--http-port n]");
        Console.WriteLine("      [--exit-after-sessions n] [--no-cover] [--max-seconds n] [--profile default|big] [--initial-rate-mbps n] [--stats path]");
        Console.WriteLine("      Linux TUN v2 lab server: unreliable fake-TCP appearance -> StreamCore FEC/HARQ/TLS1.3/TS1Q -> TcpExit -> loopback HTTP backend.");
        Console.WriteLine("  appearance-transparent-client --interface name --fixtures-dir dir [--intercept-ip 10.77.0.99] [--intercept-port 80]");
        Console.WriteLine("      [--local-ip 10.77.0.1] [--server-ip 10.77.0.2] [--port n] [--exit-port n] [--base-port n] [--max-connections n]");
        Console.WriteLine("      [--timeout-seconds n] [--profile default|big] [--initial-rate-mbps n] [--stats path] — Linux TUN raw-TCP capture for curl -> local FastTcp terminator -> pseudo-TCP appearance -> StreamCore TLS1.3/TS1Q/TcpExit.");
        Console.WriteLine("  layer-bench --layer terminator|appearance|streamcore|full [--bytes n] [--initial-rate-mbps n] [--out path]");
        Console.WriteLine("      [--wire pooled|legacy] [--symbol-bytes n] [--record-look on|off] [--tcp-timestamps on|off]");
        Console.WriteLine("      [--flow-window-bytes n] [--relay-buffer-bytes n] [--copy-buffer-bytes n]");
        Console.WriteLine("      Local single-run attribution (both endpoints/share one process, not a gate benchmark): synthetic TCP terminator,");
        Console.WriteLine("      synthetic 1439B appearance datagrams, StreamCore over loopback UDP, or kernel-TCP-listener entry -> shared session full path.");
        Console.WriteLine("  endpoint-bench --role server|client --fixtures-dir dir [--bytes n] [--record-look on|off] [--symbol-bytes n]");
        Console.WriteLine("      [--flow-window-bytes n] [--relay-buffer-bytes n] [--copy-buffer-bytes n] [--udp-port n] [--control-port n]");
        Console.WriteLine("      Two-process same-host attribution: separate client/server processes exchange appearance IP packets as UDP/loopback");
        Console.WriteLine("      datagrams and report per-endpoint CPU plus cross-process per-chunk p95. Not a WAN benchmark.");
        Console.WriteLine("  weaknet-fasttcp [--loss-pct n] [--reverse-loss-pct n] [--rtt-ms n] [--link-mbps n] [--rate-mbps n]");
        Console.WriteLine("      [--bytes-mib n] [--warmup-mib n] [--queue-kib n] [--flow-window-bytes n] [--symbol-bytes n] [--record-look on|off]");
        Console.WriteLine("      [--tail-skip-percent n] [--seed n] [--label text] [--out path] [--layer full|tls] — local-only synthetic shim for FastTCP full-stack");
        Console.WriteLine("      [--cc bbr|fate] [--parity adaptive|fixed] [--parity-rows n] [--max-parity-rows n] [--extra-repair-rows n]");
        Console.WriteLine("      [--initial-loss x] [--failure-target x] [--loss-ewma-alpha x] [--mid-loss-rows n] [--probe-rows n]");
        Console.WriteLine("      [--repair-redundancy n] [--repair-max-per-report n] [--max-data-repairs n] [--repair-bytes-per-report n]");
        Console.WriteLine("      weak-network directional validation (not WAN/hard gate); forward loss applies client->server payload.");
        Console.WriteLine("      cc/parity/repair flags are explicit experiment overrides only; product defaults are never changed by this harness.");
        Console.WriteLine("  raw-weaknet --role server|client --run-dir dir --interface name ... — Linux root TUN raw-carrier server/client role.");
        Console.WriteLine("  raw-tun-matrix --run-dir newdir [--cells '1/20;1/120;5/20;5/120'] [--reps n] [--out path] — root Linux");
        Console.WriteLine("      orchestrator: two own netns with TUN each + veth + tc-netem; real raw-packet/TUN lab (not WAN/hard gate).");
        Console.WriteLine("      wireBytes = forward(client carrier sent) + reverse(server listener sent); each packet is counted once.");
        Console.WriteLine("      raw-weaknet/raw-tun-matrix also accept the weaknet-fasttcp cc/parity/repair tuning flags; raw JSON adds");
        Console.WriteLine("      cpuMeasuredAlignedSeconds (server warmup->final + client post-warmup->CompleteWrites) alongside whole-run CPU.");
        Console.WriteLine("      --raw-transport-mode full|direct selects full-mux (default) or the product direct-wire control (TcpExit over TLS without TunnelCore mux/frames).");
        Console.WriteLine("  product-raw-tun --role server|client --run-dir dir --interface name [--server-ip 10.77.0.2] [--client-ip 10.77.0.1]");
        Console.WriteLine("      [--port 18443] [--cover-port 19443] [--bytes-mib 32] [--warmup-mib 8] [--flows n] [--seed n] [--timeout-seconds n]");
        Console.WriteLine("      Linux root TUN lab running the actual StreamCoreServerHost, real Kestrel HTTPS bootstrap + bearer store,");
        Console.WriteLine("      FastTcpRawServerRuntime/FastTcpRawExitSession, and ClientHost bootstrap with the lossyWan profile (shared mux).");
        Console.WriteLine("  product-raw-matrix --run-dir newdir [--cells '1/20;1/120;5/20;5/120'] [--reps n] [--bytes-mib 32] [--warmup-mib 8]");
        Console.WriteLine("      [--flows n] [--link-mbps n] [--queue-kib n] [--seed n] [--timeout-seconds n] [--out path] [--prefix text]");
        Console.WriteLine("      Two own netns + TUN + veth/tc-netem; real product raw lab (not WAN, not WinDivert), one JSONL record per run.");
        Console.WriteLine("  product-raw-selftest — non-root, non-Linux schema check of the generated ServerHost config and PKI fixture (no sockets opened).");
        return 0;
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine("unknown command: " + command);
        return 2;
    }

    private static int RunSimulation(string[] args)
    {
        string scenario = "all";
        int? warmup = null;
        int? measure = null;
        double? capacity = null;
        int? delay = null;
        int? queue = null;
        string? jsonPath = null;
        for (int index = 0; index < args.Length; index++)
        {
            string option = args[index];
            string Value() => index + 1 < args.Length ? args[++index] : throw new ArgumentException("missing value for " + option);
            switch (option)
            {
                case "--scenario": scenario = Value(); break;
                case "--warmup": warmup = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--measure": measure = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--capacity": capacity = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--delay": delay = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--queue": queue = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--json": jsonPath = Value(); break;
                default: throw new ArgumentException("unknown option: " + option);
            }
        }

        FastTcpSimulationOptions Make(FastTcpCongestionControl value, FastTcpCongestionControl[]? algorithms = null, int flows = 3) => new()
        {
            FlowCount = algorithms?.Length ?? flows,
            CongestionControl = value,
            FlowAlgorithms = algorithms,
            WarmupMs = warmup ?? 2000,
            MeasurementMs = measure ?? 10000,
            CapacityPacketsPerSecond = capacity ?? 500,
            OneWayDelayMs = delay ?? 20,
            QueueCapacityPackets = queue ?? 40,
        };

        Dictionary<string, FastTcpSimulationResult> results = new();
        if (scenario is "all" or "cubic3")
        {
            results["cubic3"] = FastTcpBottleneckSimulator.Run(Make(FastTcpCongestionControl.Cubic));
        }

        if (scenario is "all" or "reno3")
        {
            results["reno3"] = FastTcpBottleneckSimulator.Run(Make(FastTcpCongestionControl.Reno));
        }

        if (scenario is "cubic1")
        {
            results["cubic1"] = FastTcpBottleneckSimulator.Run(Make(FastTcpCongestionControl.Cubic, flows: 1));
        }

        if (scenario is "all" or "unbounded3")
        {
            results["unbounded3"] = FastTcpBottleneckSimulator.Run(Make(FastTcpCongestionControl.Unbounded));
        }

        if (scenario is "all" or "mixed2c2u")
        {
            results["mixed2c2u"] = FastTcpBottleneckSimulator.Run(Make(
                FastTcpCongestionControl.Cubic,
                [FastTcpCongestionControl.Cubic, FastTcpCongestionControl.Cubic, FastTcpCongestionControl.Unbounded, FastTcpCongestionControl.Unbounded]));
        }

        if (results.Count == 0)
        {
            throw new ArgumentException("unknown scenario: " + scenario);
        }

        foreach ((string name, FastTcpSimulationResult result) in results)
        {
            Console.WriteLine($"scenario {name}: fairness(Jain)={result.JainFairness:F3} total={result.TotalGoodputMbps:F3} Mbps utilization={result.LinkUtilization:F3} queueDropRate={result.QueueDropRate:P2} ({result.QueueDrops}/{result.QueueDrops + result.QueueAdmitted}) maxQueue={result.MaxQueueDepth} maxQueueWaitMs={result.MaxQueueWaitMs} avgQueueWaitMs={result.AverageQueueWaitMs:F1}");
            foreach (FastTcpFlowSimulationResult flow in result.Flows)
            {
                Console.WriteLine($"  flow {flow.FlowIndex} {flow.CongestionControl,-26} goodput={flow.GoodputMbps:F3} Mbps retrans={flow.Retransmissions} fast={flow.FastRetransmits} timeout={flow.TimeoutRetransmissions} drops={flow.DroppedPackets} finalCwnd={flow.FinalCwndBytes} finalSrtt={flow.FinalSrttMs:F1} finalState={flow.FinalState}");
            }
        }

        if (jsonPath is not null)
        {
            File.WriteAllText(jsonPath, JsonSerializer.Serialize(results, new JsonSerializerOptions { WriteIndented = true }));
            Console.WriteLine("json written: " + jsonPath);
        }

        return 0;
    }

    private static async Task<int> RunLoopbackAsync(string[] args)
    {
        bool serve = false;
        int port = 0;
        double loss = 0;
        int delay = 0;
        int jitter = 0;
        string algorithm = "cubic";
        string? certificateDirectory = null;
        int bodyBytes = 65536;
        int seed = 1;
        for (int index = 0; index < args.Length; index++)
        {
            string option = args[index];
            string Value() => index + 1 < args.Length ? args[++index] : throw new ArgumentException("missing value for " + option);
            switch (option)
            {
                case "--serve": serve = true; break;
                case "--port": port = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--loss": loss = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--delay": delay = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--jitter": jitter = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--algo": algorithm = Value(); break;
                case "--cert-dir": certificateDirectory = Value(); break;
                case "--body": bodyBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--seed": seed = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                default: throw new ArgumentException("unknown option: " + option);
            }
        }

        FastTcpCongestionControl congestion = algorithm.ToLowerInvariant() switch
        {
            "cubic" => FastTcpCongestionControl.Cubic,
            "reno" => FastTcpCongestionControl.Reno,
            _ => throw new ArgumentException("--algo must be cubic or reno"),
        };
        LoopbackExperimentOptions options = new()
        {
            Port = port,
            LossPercent = loss,
            DelayMs = delay,
            JitterMs = jitter,
            CongestionControl = congestion,
            Seed = seed,
            CertificateDirectory = certificateDirectory,
        };
        await using LoopbackTlsServer server = LoopbackTlsServer.Start(options);
        Console.WriteLine("experimental FastTcp loopback shim listening on https://127.0.0.1:" + server.Port.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("CA certificate (test only): " + server.CaCertificatePath);
        Console.WriteLine("NOTE: a local kernel TCP listener terminates curl/TCP; its bytes are translated into TCP segments for the FastTcp user-space engine over an in-process lossy link. This is NOT raw-packet/TUN interception.");

        if (serve)
        {
            Console.WriteLine("Press Ctrl+C to stop.");
            TaskCompletionSource stop = new(TaskCreationOptions.RunContinuationsAsynchronously);
            ConsoleCancelEventHandler handler = (_, eventArgs) =>
            {
                eventArgs.Cancel = true;
                stop.TrySetResult();
            };
            Console.CancelKeyPress += handler;
            try
            {
                await Task.WhenAny(stop.Task, Task.Delay(Timeout.Infinite)).ConfigureAwait(false);
            }
            finally
            {
                Console.CancelKeyPress -= handler;
            }

            PrintCounters(server.GetCounters());
            return 0;
        }

        bool passed = true;
        string directory = Path.GetDirectoryName(server.CaCertificatePath)!;
        string bodyPath = Path.Combine(directory, "body.bin");
        ProcessResult curlVersion = RunProcess("curl.exe", ["--version"], 10000);
        Console.WriteLine("curl: " + FirstLine(curlVersion.StdOut));

        ProcessResult trusted = RunProcess("curl.exe",
            ["--silent", "--show-error", "--ssl-no-revoke", "--cacert", server.CaCertificatePath, "--output", bodyPath,
             "--write-out", "http_code=%{http_code};ssl_verify_result=%{ssl_verify_result};size_download=%{size_download};http_version=%{http_version}",
             "https://127.0.0.1:" + server.Port.ToString(CultureInfo.InvariantCulture) + "/bytes/" + bodyBytes.ToString(CultureInfo.InvariantCulture)], 30000);
        byte[] downloaded = File.Exists(bodyPath) ? File.ReadAllBytes(bodyPath) : [];
        bool bodyPatternOk = downloaded.Length == bodyBytes;
        for (int index = 0; bodyPatternOk && index < downloaded.Length; index++)
        {
            if (downloaded[index] != (byte)('A' + (index % 26)))
            {
                bodyPatternOk = false;
            }
        }

        bool trustedOk = trusted.ExitCode == 0 && trusted.StdOut.Contains("http_code=200", StringComparison.Ordinal)
            && trusted.StdOut.Contains("ssl_verify_result=0", StringComparison.Ordinal) && bodyPatternOk;
        Console.WriteLine("trusted curl download: exit=" + trusted.ExitCode.ToString(CultureInfo.InvariantCulture) + " result=" + trusted.StdOut + " bodyLength=" + downloaded.Length.ToString(CultureInfo.InvariantCulture) + " -> " + (trustedOk ? "PASS" : "FAIL"));
        if (!string.IsNullOrWhiteSpace(trusted.StdErr))
        {
            Console.WriteLine("  curl stderr: " + trusted.StdErr.Trim());
        }

        passed &= trustedOk;

        ProcessResult health = RunProcess("curl.exe",
            ["--silent", "--show-error", "--ssl-no-revoke", "--cacert", server.CaCertificatePath, "https://127.0.0.1:" + server.Port.ToString(CultureInfo.InvariantCulture) + "/health"], 15000);
        bool healthOk = health.ExitCode == 0 && health.StdOut.Trim() == "ok";
        Console.WriteLine("trusted curl /health: exit=" + health.ExitCode.ToString(CultureInfo.InvariantCulture) + " body=" + health.StdOut.Trim() + " -> " + (healthOk ? "PASS" : "FAIL"));
        passed &= healthOk;

        ProcessResult untrusted = RunProcess("curl.exe",
            ["--silent", "--show-error", "--max-time", "10", "--output", "NUL", "https://127.0.0.1:" + server.Port.ToString(CultureInfo.InvariantCulture) + "/"], 20000);
        bool untrustedRejected = untrusted.ExitCode != 0;
        Console.WriteLine("untrusted curl (no --cacert): exit=" + untrusted.ExitCode.ToString(CultureInfo.InvariantCulture) + " stderr=" + untrusted.StdErr.Trim() + " -> " + (untrustedRejected ? "PASS (certificate rejected)" : "FAIL"));
        passed &= untrustedRejected;

        ProcessResult plainHttp = RunProcess("curl.exe",
            ["--silent", "--show-error", "--max-time", "10", "http://127.0.0.1:" + server.Port.ToString(CultureInfo.InvariantCulture) + "/"], 20000);
        bool plainRejected = plainHttp.ExitCode != 0;
        Console.WriteLine("plain HTTP curl against TLS port: exit=" + plainHttp.ExitCode.ToString(CultureInfo.InvariantCulture) + " stderr=" + plainHttp.StdErr.Trim() + " -> " + (plainRejected ? "PASS (not served as HTTP)" : "FAIL"));
        passed &= plainRejected;

        string rawProbe = await RawProbeAsync(server.Port).ConfigureAwait(false);
        bool rawOk = rawProbe.StartsWith("closed", StringComparison.Ordinal) || rawProbe.StartsWith("bytes=0", StringComparison.Ordinal) || rawProbe.Contains("TLS", StringComparison.OrdinalIgnoreCase);
        Console.WriteLine("raw TCP probe: " + rawProbe + " -> " + (rawOk ? "PASS (no plain HTTP)" : "FAIL"));
        passed &= rawOk;

        await server.WaitForIdleAsync(TimeSpan.FromSeconds(20)).ConfigureAwait(false);
        PrintCounters(server.GetCounters());
        Console.WriteLine("LOOPBACK SELFTEST " + (passed ? "PASS" : "FAIL"));
        return passed ? 0 : 1;
    }

    private static async Task<string> RawProbeAsync(int port)
    {
        try
        {
            using System.Net.Sockets.TcpClient client = new();
            await client.ConnectAsync("127.0.0.1", port).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            using System.Net.Sockets.NetworkStream stream = client.GetStream();
            byte[] request = "PROBE / HTTP/1.0\r\n\r\n"u8.ToArray();
            await stream.WriteAsync(request).ConfigureAwait(false);
            byte[] buffer = new byte[64];
            int read = await stream.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            return read == 0
                ? "closed with no plaintext bytes"
                : "bytes=" + read.ToString(CultureInfo.InvariantCulture) + " first=0x" + buffer[0].ToString("X2", CultureInfo.InvariantCulture);
        }
        catch (Exception exception)
        {
            return "closed (" + exception.GetType().Name + ")";
        }
    }

    private static void PrintCounters(LoopbackExperimentCounters counters)
    {
        Console.WriteLine($"counters: connections={counters.ConnectionsAccepted} requests={counters.RequestsServed} tlsHandshakeFailures={counters.TlsHandshakeFailures} serverPacketsSent={counters.ServerPacketsSent} serverPacketsReceived={counters.ServerPacketsReceived} linkDropped={counters.LinkDropped} bytesDownloaded={counters.BytesDownloaded} retransmissions={counters.Retransmissions} fastRetransmits={counters.FastRetransmits} timeoutRetransmissions={counters.TimeoutRetransmissions} windowUpdates={counters.WindowUpdates} lastTlsProtocol={counters.LastTlsProtocol}");
    }

    private static string FirstLine(string text)
    {
        int newline = text.IndexOfAny(['\r', '\n']);
        return (newline >= 0 ? text[..newline] : text).Trim();
    }

    internal sealed record ProcessResult(int ExitCode, string StdOut, string StdErr);

    internal static ProcessResult RunProcess(string fileName, IReadOnlyList<string> arguments, int timeoutMs)
    {
        ProcessStartInfo startInfo = new()
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("Failed to start " + fileName);
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(timeoutMs))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (Exception)
            {
            }

            return new ProcessResult(-1, "", "timed out after " + timeoutMs.ToString(CultureInfo.InvariantCulture) + " ms");
        }

        process.WaitForExit();
        return new ProcessResult(process.ExitCode, stdout.GetAwaiter().GetResult(), stderr.GetAwaiter().GetResult());
    }
}
