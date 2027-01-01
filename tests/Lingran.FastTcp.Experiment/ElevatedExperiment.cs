using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Lingran.FastTcp.Transparent;
using Lingran.FastTcp.WinDivert;

namespace Lingran.FastTcp.Experiment;

/// <summary>
/// One-shot elevated Windows preflight + transparent selftest + HTTP benchmark. On a non-elevated token it prints the
/// token facts, runs the real supply gate and WinDivertOpen preflight, and fails closed without fabricating results.
/// On an elevated host it runs the same curl selftest as the windivert command and then drives concurrent real OS TCP
/// clients through the captured port, recording throughput, Jain fairness and latency percentiles as ignored JSON evidence.
/// </summary>
public static partial class WindivertExperiment
{
    private sealed class ElevatedOptions
    {
        public string? DllDirectory { get; set; }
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

    private sealed class BenchmarkFlowResult
    {
        public int Flow { get; set; }
        public int Completed { get; set; }
        public int Failed { get; set; }
        public long BodyBytes { get; set; }
        public double ElapsedMs { get; set; }
        public double GoodputMbps { get; set; }
    }

    private sealed class BenchmarkReport
    {
        public string Name { get; set; } = "";
        public string TargetAddress { get; set; } = "";
        public int TargetPort { get; set; }
        public int Flows { get; set; }
        public int RequestsPerFlow { get; set; }
        public int BodyBytes { get; set; }
        public int CompletedRequests { get; set; }
        public int FailedRequests { get; set; }
        public double WallMs { get; set; }
        public double TotalGoodputMbps { get; set; }
        public double JainFairness { get; set; }
        public double LatencyP50Ms { get; set; }
        public double LatencyP95Ms { get; set; }
        public double LatencyP99Ms { get; set; }
        public List<BenchmarkFlowResult> FlowResults { get; set; } = [];
    }

    public static async Task<int> RunElevatedAsync(string[] args)
    {
        WindowsTokenInfo token;
        try
        {
            token = WindowsTokenInfo.Probe();
        }
        catch (Exception exception) when (exception is Win32Exception or PlatformNotSupportedException)
        {
            Console.Error.WriteLine("elevation probe failed: " + exception.Message);
            return 3;
        }

        Console.WriteLine("elevation probe: " + token.Summary);
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("elevated mode requires Windows + the WinDivert x64 supply; the prepared Linux TUN path is not wired into this command.");
            return 3;
        }

        ElevatedOptions options = ParseElevatedOptions(args);
        if (string.IsNullOrWhiteSpace(options.DllDirectory))
        {
            throw new ArgumentException("--dll-dir is required (operator-supplied official WinDivert 2.2.2 x64 directory containing WinDivert.dll and WinDivert64.sys).");
        }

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

        try
        {
            WinDivertSupply.ValidateDirectory(options.DllDirectory);
        }
        catch (WinDivertSupplyException exception)
        {
            Console.Error.WriteLine("WINDIVERT SUPPLY REJECTED: " + exception.Message);
            return 3;
        }

        Console.WriteLine($"WinDivert supply verified: official {WinDivertSupply.Version} x64 WinDivert.dll/WinDivert64.sys SHA-256 pins and WinDivert64.sys Authenticode.");
        string filter = WinDivertDivertChannel.BuildFilter(options.Port);
        Console.WriteLine("capture filter: " + filter);
        EnsurePortFree(options.Port);

        await using BackendHttpServer backend = new();
        WinDivertDivertChannel channel;
        try
        {
            channel = new WinDivertDivertChannel(options.DllDirectory, filter);
        }
        catch (WinDivertException exception)
        {
            Console.Error.WriteLine("WINDIVERT PREFLIGHT BLOCKED: " + exception.Message);
            if (!token.IsElevated)
            {
                Console.Error.WriteLine("The current token is not elevated (" + token.Summary + "). Rerun the exact command from an elevated Administrator PowerShell; this harness does not request or bypass UAC.");
            }

            Console.Error.WriteLine("No packets were captured or injected. This is a host-privilege/driver preflight blocker, not a transport pass.");
            return 4;
        }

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
                Console.WriteLine($"elevated run: port={options.Port.ToString(CultureInfo.InvariantCulture)} algo={algorithm}{(negativeControl ? " (NEGATIVE CONTROL)" : "")} flows={options.Flows.ToString(CultureInfo.InvariantCulture)} requestsPerFlow={options.RequestsPerFlow.ToString(CultureInfo.InvariantCulture)} benchBody={options.BenchmarkBodyBytes.ToString(CultureInfo.InvariantCulture)}");
                selftestOk = await RunSelfTestAsync(options.Port, options.BodyBytes, backend, counters).ConfigureAwait(false);
                if (selftestOk)
                {
                    benchmark = await RunBenchmarkAsync("transparentFastTcp", IPAddress.Loopback, options.Port, options.BenchmarkBodyBytes, options.Flows, options.RequestsPerFlow, stop.Token).ConfigureAwait(false);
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
                string evidencePath = options.EvidencePath ?? Path.Combine("tmp", "t2-elevated-evidence.json");
                WriteElevatedEvidence(evidencePath, token, options, algorithm, negativeControl, filter, selftestOk, benchmark, baseline, statistics, snapshots, captured, injected, injectionFailures, counters, backend.RequestsServed, exitCode);

                Console.WriteLine($"frontend: captured={captured} injected={injected} injectionFailures={injectionFailures}");
                Console.WriteLine($"terminator: accepted={statistics.AcceptedConnections} closed={statistics.ClosedConnections} active={statistics.ActiveConnections} packetsIn={statistics.PacketsReceived} packetsOut={statistics.PacketsSent} bytesToApp={statistics.BytesToApplication} bytesFromApp={statistics.BytesFromApplication} retransmissions={statistics.Retransmissions} fastRetransmits={statistics.FastRetransmits} timeoutRetransmissions={statistics.TimeoutRetransmissions} outOfOrder={statistics.OutOfOrderSegments} duplicateAcks={statistics.DuplicateAcks} windowUpdates={statistics.WindowUpdates} sendCallbackErrors={statistics.SendCallbackErrors} invalidPackets={statistics.InvalidPackets}");
                Console.WriteLine($"relay: started={Volatile.Read(ref counters.Started)} completed={Volatile.Read(ref counters.Completed)} active={Volatile.Read(ref counters.Active)} failures={Volatile.Read(ref counters.Failures)} backendRequests={backend.RequestsServed}");
                Console.WriteLine("ELEVATED SELFTEST+BENCHMARK " + (exitCode == 0 ? "PASS" : "FAIL"));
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

    private static ElevatedOptions ParseElevatedOptions(string[] args)
    {
        ElevatedOptions options = new();
        for (int index = 0; index < args.Length; index++)
        {
            string option = args[index];
            string Value() => index + 1 < args.Length ? args[++index] : throw new ArgumentException("missing value for " + option);
            switch (option)
            {
                case "--dll-dir": options.DllDirectory = Value(); break;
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

    private static async Task<BenchmarkReport> RunBenchmarkAsync(string name, IPAddress targetAddress, int targetPort, int bodyBytes, int flows, int requestsPerFlow, CancellationToken cancellationToken)
    {
        Stopwatch wall = Stopwatch.StartNew();
        List<double> latencies = [];
        Task<BenchmarkFlowResult>[] tasks = new Task<BenchmarkFlowResult>[flows];
        for (int flow = 0; flow < flows; flow++)
        {
            int capturedFlow = flow;
            tasks[flow] = Task.Run(() => RunBenchmarkFlowAsync(capturedFlow, targetAddress, targetPort, bodyBytes, requestsPerFlow, latencies, cancellationToken), CancellationToken.None);
        }

        BenchmarkFlowResult[] results = await Task.WhenAll(tasks).ConfigureAwait(false);
        wall.Stop();
        int completed = results.Sum(result => result.Completed);
        int failed = results.Sum(result => result.Failed);
        long totalBytes = results.Sum(result => result.BodyBytes);
        double[] goodputs = results.Select(result => result.GoodputMbps).ToArray();
        double sum = goodputs.Sum();
        double sumSquares = goodputs.Sum(value => value * value);
        double jain = sumSquares > 0 ? (sum * sum) / (goodputs.Length * sumSquares) : 0;
        latencies.Sort();
        double wallMs = Math.Max(0.001, wall.Elapsed.TotalMilliseconds);
        return new BenchmarkReport
        {
            Name = name,
            TargetAddress = targetAddress.ToString(),
            TargetPort = targetPort,
            Flows = flows,
            RequestsPerFlow = requestsPerFlow,
            BodyBytes = bodyBytes,
            CompletedRequests = completed,
            FailedRequests = failed,
            WallMs = wallMs,
            TotalGoodputMbps = totalBytes * 8.0 / wallMs / 1000.0,
            JainFairness = jain,
            LatencyP50Ms = Percentile(latencies, 0.50),
            LatencyP95Ms = Percentile(latencies, 0.95),
            LatencyP99Ms = Percentile(latencies, 0.99),
            FlowResults = [.. results],
        };
    }

    private static async Task<BenchmarkFlowResult> RunBenchmarkFlowAsync(int flow, IPAddress targetAddress, int targetPort, int bodyBytes, int requestsPerFlow, List<double> latencySink, CancellationToken cancellationToken)
    {
        BenchmarkFlowResult result = new() { Flow = flow };
        Stopwatch flowWatch = Stopwatch.StartNew();
        for (int request = 0; request < requestsPerFlow; request++)
        {
            using CancellationTokenSource perRequest = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            perRequest.CancelAfter(TimeSpan.FromSeconds(20));
            Stopwatch latencyWatch = Stopwatch.StartNew();
            try
            {
                using TcpClient client = new();
                await client.ConnectAsync(targetAddress, targetPort, perRequest.Token).AsTask().WaitAsync(perRequest.Token).ConfigureAwait(false);
                await using NetworkStream stream = client.GetStream();
                byte[] requestBytes = Encoding.ASCII.GetBytes("GET /bytes/" + bodyBytes.ToString(CultureInfo.InvariantCulture) + " HTTP/1.1\r\nHost: " + targetAddress.ToString() + ":" + targetPort.ToString(CultureInfo.InvariantCulture) + "\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(requestBytes, perRequest.Token).ConfigureAwait(false);
                await ReadAndValidateHttpBodyAsync(stream, bodyBytes, perRequest.Token).ConfigureAwait(false);
                latencyWatch.Stop();
                lock (latencySink)
                {
                    latencySink.Add(latencyWatch.Elapsed.TotalMilliseconds);
                }

                result.Completed++;
                result.BodyBytes += bodyBytes;
            }
            catch (Exception exception) when (exception is IOException or SocketException or OperationCanceledException or TimeoutException or InvalidDataException)
            {
                result.Failed++;
                if (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
            }
        }

        flowWatch.Stop();
        result.ElapsedMs = Math.Max(0.001, flowWatch.Elapsed.TotalMilliseconds);
        result.GoodputMbps = result.BodyBytes * 8.0 / result.ElapsedMs / 1000.0;
        return result;
    }

    private static async Task ReadAndValidateHttpBodyAsync(NetworkStream stream, int bodyBytes, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[16384];
        using MemoryStream header = new();
        int bodyAlreadyRead = 0;
        int contentLength = -1;
        bool headerDone = false;
        while (!headerDone)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new InvalidDataException("Connection closed before HTTP response headers completed.");
            }

            header.Write(buffer, 0, read);
            byte[] all = header.GetBuffer();
            int headerEnd = FindHeaderEnd(all, (int)header.Length);
            if (headerEnd < 0)
            {
                if (header.Length > 65536)
                {
                    throw new InvalidDataException("HTTP response headers exceed 64 KiB.");
                }

                continue;
            }

            string headerText = Encoding.ASCII.GetString(all, 0, headerEnd);
            if (!headerText.StartsWith("HTTP/1.1 200", StringComparison.Ordinal))
            {
                throw new InvalidDataException("Unexpected HTTP status line: " + headerText.Split("\r\n", 2, StringSplitOptions.None)[0]);
            }

            contentLength = ParseContentLength(headerText);
            if (contentLength != bodyBytes)
            {
                throw new InvalidDataException($"Unexpected Content-Length {contentLength}, expected {bodyBytes}.");
            }

            bodyAlreadyRead = (int)header.Length - headerEnd - 4;
            if (bodyAlreadyRead > 0)
            {
                ValidatePattern(all, headerEnd + 4, bodyAlreadyRead, 0);
            }

            headerDone = true;
        }

        int offset = bodyAlreadyRead;
        while (offset < bodyBytes)
        {
            int want = Math.Min(buffer.Length, bodyBytes - offset);
            int read = await stream.ReadAsync(buffer.AsMemory(0, want), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new InvalidDataException($"Connection closed after {offset} of {bodyBytes} body bytes.");
            }

            ValidatePattern(buffer, 0, read, offset);
            offset += read;
        }
    }

    private static int FindHeaderEnd(byte[] data, int length)
    {
        for (int index = 0; index + 3 < length; index++)
        {
            if (data[index] == (byte)'\r' && data[index + 1] == (byte)'\n' && data[index + 2] == (byte)'\r' && data[index + 3] == (byte)'\n')
            {
                return index;
            }
        }

        return -1;
    }

    private static int ParseContentLength(string headerText)
    {
        foreach (string line in headerText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)
                && int.TryParse(line["Content-Length:".Length..].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int value))
            {
                return value;
            }
        }

        return -1;
    }

    private static void ValidatePattern(byte[] data, int offset, int count, int bodyOffset)
    {
        for (int index = 0; index < count; index++)
        {
            byte expected = (byte)('A' + ((bodyOffset + index) % 26));
            if (data[offset + index] != expected)
            {
                throw new InvalidDataException("HTTP body pattern mismatch at offset " + (bodyOffset + index).ToString(CultureInfo.InvariantCulture) + ".");
            }
        }
    }

    private static double Percentile(List<double> sortedValues, double percentile)
    {
        if (sortedValues.Count == 0)
        {
            return 0;
        }

        int index = (int)Math.Ceiling(percentile * sortedValues.Count) - 1;
        index = Math.Clamp(index, 0, sortedValues.Count - 1);
        return sortedValues[index];
    }

    private static void PrintBenchmark(BenchmarkReport report, string algorithm, bool negativeControl)
    {
        Console.WriteLine($"benchmark {report.Name}: algo={algorithm}{(negativeControl ? " (NEGATIVE CONTROL, not a product mode)" : "")} flows={report.Flows.ToString(CultureInfo.InvariantCulture)} requestsPerFlow={report.RequestsPerFlow.ToString(CultureInfo.InvariantCulture)} completed={report.CompletedRequests.ToString(CultureInfo.InvariantCulture)} failed={report.FailedRequests.ToString(CultureInfo.InvariantCulture)} body={report.BodyBytes.ToString(CultureInfo.InvariantCulture)} wallMs={report.WallMs:F1} totalGoodputMbps={report.TotalGoodputMbps:F3} jain={report.JainFairness:F3} latencyMs(p50/p95/p99)={report.LatencyP50Ms:F2}/{report.LatencyP95Ms:F2}/{report.LatencyP99Ms:F2}");
        foreach (BenchmarkFlowResult flow in report.FlowResults)
        {
            Console.WriteLine($"  flow {flow.Flow}: completed={flow.Completed.ToString(CultureInfo.InvariantCulture)} failed={flow.Failed.ToString(CultureInfo.InvariantCulture)} bytes={flow.BodyBytes.ToString(CultureInfo.InvariantCulture)} elapsedMs={flow.ElapsedMs:F1} goodputMbps={flow.GoodputMbps:F3}");
        }
    }

    private static void WriteElevatedEvidence(string path, WindowsTokenInfo token, ElevatedOptions options, string algorithm, bool negativeControl, string filter, bool selftestOk, BenchmarkReport? benchmark, BenchmarkReport? baseline, FastTcpStatistics statistics, FastTcpConnectionSnapshot[] snapshots, long captured, long injected, long injectionFailures, RelayCounters counters, int backendRequests, int exitCode)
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
            command = "elevated",
            token,
            filter,
            algorithm,
            negativeControl,
            port = options.Port,
            selftestOk,
            exitCode,
            benchmark,
            baseline,
            frontend = new { captured, injected, injectionFailures },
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
