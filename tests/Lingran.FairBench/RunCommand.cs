using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Lingran.Auth;

namespace Lingran.FairBench;

/// <summary>Orchestrates one fair shaped run and writes its raw JSON report.</summary>
public static partial class RunCommand
{
    private const long MiB = 1024L * 1024L;

    public static int Run(string[] args) => RunAsync(args).GetAwaiter().GetResult();

    private static string F(double value) => value.ToString("R", CultureInfo.InvariantCulture);
    private static string Hex(byte[] bytes) => Convert.ToHexStringLower(bytes);

    private static string SafeFileName(string value)
    {
        StringBuilder builder = new();
        foreach (char ch in value)
            builder.Append(char.IsLetterOrDigit(ch) || ch is '-' or '_' or '.' ? ch : '-');
        return builder.ToString();
    }

    private static int[] AllocatePorts(int count)
    {
        var used = new HashSet<int>();
        int[] result = new int[count];
        for (int i = 0; i < count; i++)
        {
            while (true)
            {
                int port;
                if (i % 2 == 0)
                {
                    using var listener = new TcpListener(IPAddress.Loopback, 0);
                    listener.Start();
                    port = ((IPEndPoint)listener.LocalEndpoint).Port;
                    listener.Stop();
                }
                else
                {
                    using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                    socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                    port = ((IPEndPoint)socket.LocalEndPoint!).Port;
                }
                if (used.Add(port)) { result[i] = port; break; }
            }
        }
        // Give every role a distinct port.
        var distinct = new HashSet<int>();
        for (int i = 0; i < result.Length; i++)
        {
            while (!distinct.Add(result[i]))
            {
                using var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                result[i] = ((IPEndPoint)listener.LocalEndpoint).Port;
                listener.Stop();
            }
        }
        return result;
    }

    private static ChildProcess StartTool(string label, IReadOnlyList<string> toolArgs, string runDir, string logName)
    {
        string host = Environment.ProcessPath ?? "dotnet";
        string dll = typeof(RunCommand).Assembly.Location;
        var arguments = new List<string>();
        if (string.Equals(Path.GetFileNameWithoutExtension(host), "dotnet", StringComparison.OrdinalIgnoreCase))
            arguments.Add(dll);
        arguments.AddRange(toolArgs);
        return ChildProcess.Start(label, host, arguments, runDir, Path.Combine(runDir, logName));
    }

    private static async Task<TcpClient> ConnectSocks5Async(string host, int port, string targetHost, int targetPort, CancellationToken cancellationToken)
    {
        var client = new TcpClient { NoDelay = true };
        try
        {
            await client.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, cancellationToken).ConfigureAwait(false);
            byte[] greeting = new byte[2];
            await stream.ReadExactlyAsync(greeting, cancellationToken).ConfigureAwait(false);
            if (greeting[0] != 5 || greeting[1] != 0)
                throw new IOException("SOCKS5 no-auth greeting rejected, method=" + greeting[1]);
            byte[] ip = IPAddress.Parse(targetHost).GetAddressBytes();
            byte[] request = new byte[4 + ip.Length + 2];
            request[0] = 5; request[1] = 1; request[2] = 0; request[3] = 1;
            ip.CopyTo(request, 4);
            request[4 + ip.Length] = (byte)(targetPort >> 8);
            request[5 + ip.Length] = (byte)(targetPort & 0xFF);
            await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
            byte[] reply = new byte[4];
            await stream.ReadExactlyAsync(reply, cancellationToken).ConfigureAwait(false);
            if (reply[0] != 5 || reply[1] != 0)
                throw new IOException("SOCKS5 CONNECT failed, code=" + reply[1]);
            int addressLength = reply[3] switch
            {
                1 => 4,
                4 => 16,
                3 => await ReadSingleByteAsync(stream, cancellationToken).ConfigureAwait(false),
                _ => throw new IOException("SOCKS5 CONNECT returned unknown address type " + reply[3]),
            };
            byte[] trailer = new byte[addressLength + 2];
            await stream.ReadExactlyAsync(trailer, cancellationToken).ConfigureAwait(false);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static async Task<int> ReadSingleByteAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        byte[] one = new byte[1];
        await stream.ReadExactlyAsync(one, cancellationToken).ConfigureAwait(false);
        return one[0];
    }

    private static JsonElement? ReadJson(string path)
    {
        if (!File.Exists(path)) return null;
        try
        {
            using JsonDocument document = JsonDocument.Parse(File.ReadAllText(path));
            return document.RootElement.Clone();
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string ResolveRunPath(string path, string runDir)
    {
        string full = Path.IsPathRooted(path) ? path : Path.Combine(runDir, path);
        return Path.GetFullPath(full);
    }

    private static async Task<Dictionary<string, object?>> RunAuxCommandAsync(string phase, int index, RunnerSetup setup, PlaceholderMap placeholders,
        string upstreamDir, string runDir, string label, double atSeconds, CancellationToken cancelToken = default)
    {
        string exe = ResolveExe(setup.Exe, upstreamDir, placeholders);
        var args = setup.Args.Select(placeholders.Substitute).ToList();
        string logPath = Path.Combine(runDir, phase + "-" + index.ToString(CultureInfo.InvariantCulture) + ".log");
        var startInfo = new ProcessStartInfo
        {
            FileName = exe,
            WorkingDirectory = runDir,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            CreateNoWindow = true,
        };
        foreach (string argument in args) startInfo.ArgumentList.Add(argument);
        foreach (KeyValuePair<string, string> pair in ResolveEnvironment(setup.Env, placeholders)) startInfo.Environment[pair.Key] = pair.Value;
        var watch = Stopwatch.StartNew();
        using Process? process = Process.Start(startInfo) ?? throw new InvalidOperationException("failed to start " + phase + " command " + exe);
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        double timeoutSeconds = setup.TimeoutSeconds > 0 ? setup.TimeoutSeconds : 60;
        bool timedOut = false, cancelled = false;
        using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds)))
        using (var linked = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, cancelToken))
        {
            try
            {
                await process.WaitForExitAsync(linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                cancelled = cancelToken.IsCancellationRequested;
                timedOut = !cancelled;
                try { process.Kill(entireProcessTree: true); } catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException) { }
                try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch (Exception ex) when (ex is TimeoutException or InvalidOperationException) { }
            }
        }
        string log = "";
        try { log = await stdout.ConfigureAwait(false) + await stderr.ConfigureAwait(false); } catch (Exception ex) when (ex is IOException or ObjectDisposedException) { }
        File.WriteAllText(logPath, log);
        int exitCode = timedOut || cancelled ? -1 : process.ExitCode;
        return new Dictionary<string, object?>
        {
            ["phase"] = phase,
            ["index"] = index,
            ["label"] = label,
            ["atSeconds"] = atSeconds,
            ["exe"] = exe,
            ["args"] = args,
            ["envNames"] = setup.Env.Keys.ToArray(),
            ["logPath"] = logPath,
            ["exitCode"] = exitCode,
            ["timedOut"] = timedOut,
            ["cancelled"] = cancelled,
            ["elapsedMs"] = Math.Round(watch.Elapsed.TotalMilliseconds, 1),
            ["ok"] = !timedOut && !cancelled && exitCode == 0,
        };
    }

    private static async Task<List<object>> RunSetupAsync(RunnerSpec spec, PlaceholderMap placeholders, string upstreamDir, string runDir)
    {
        var results = new List<object>();
        int index = 0;
        foreach (RunnerSetup setup in spec.Setup)
        {
            Dictionary<string, object?> result = await RunAuxCommandAsync("setup", index, setup, placeholders, upstreamDir, runDir, "", 0).ConfigureAwait(false);
            results.Add(result);
            if (!(bool)result["ok"]!)
                throw new InvalidOperationException("setup command exited " + result["exitCode"] + " (timedOut=" + result["timedOut"] + "): " + result["exe"] + Environment.NewLine + File.ReadAllText((string)result["logPath"]!));
            index++;
        }
        return results;
    }

    private static async Task<List<object>> RunCleanupAsync(RunnerSpec spec, PlaceholderMap placeholders, string upstreamDir, string runDir, List<string> errors)
    {
        var results = new List<object>();
        int index = 0;
        foreach (RunnerSetup setup in spec.Cleanup)
        {
            try
            {
                Dictionary<string, object?> result = await RunAuxCommandAsync("cleanup", index, setup, placeholders, upstreamDir, runDir, "", 0).ConfigureAwait(false);
                results.Add(result);
                if (!(bool)result["ok"]!) errors.Add("cleanup-" + index.ToString(CultureInfo.InvariantCulture) + ": " + result["exe"] + " exit=" + result["exitCode"] + " timedOut=" + result["timedOut"]);
            }
            catch (Exception ex)
            {
                string message = "cleanup-" + index.ToString(CultureInfo.InvariantCulture) + ": " + ex.GetType().Name + ": " + ex.Message;
                errors.Add(message);
                results.Add(new Dictionary<string, object?> { ["phase"] = "cleanup", ["index"] = index, ["error"] = message, ["ok"] = false });
            }
            index++;
        }
        return results;
    }

    private static async Task RunTriggersAsync(IReadOnlyList<RunnerTrigger> triggers, PlaceholderMap placeholders, string upstreamDir, string runDir,
        List<object> results, List<string> errors, object sync, CancellationToken cancelToken)
    {
        var clock = Stopwatch.StartNew();
        List<RunnerTrigger> ordered = triggers.OrderBy(item => item.AtSeconds).ToList();
        void RecordSkipped(int skippedIndex, RunnerTrigger trigger, string reason)
        {
            lock (sync)
            {
                results.Add(new Dictionary<string, object?>
                {
                    ["phase"] = "trigger",
                    ["index"] = skippedIndex,
                    ["label"] = trigger.Label,
                    ["atSeconds"] = trigger.AtSeconds,
                    ["required"] = trigger.Required,
                    ["ok"] = false,
                    ["skipped"] = true,
                    ["reason"] = reason,
                });
                if (trigger.Required) errors.Add("trigger '" + trigger.Label + "' not run: " + reason);
            }
        }
        for (int index = 0; index < ordered.Count; index++)
        {
            RunnerTrigger trigger = ordered[index];
            if (cancelToken.IsCancellationRequested)
            {
                for (int skipped = index; skipped < ordered.Count; skipped++) RecordSkipped(skipped, ordered[skipped], "transfer ended before scheduled time");
                return;
            }
            double remainingMs = trigger.AtSeconds * 1000.0 - clock.Elapsed.TotalMilliseconds;
            if (remainingMs > 0)
            {
                try { await Task.Delay(TimeSpan.FromMilliseconds(remainingMs), cancelToken).ConfigureAwait(false); }
                catch (OperationCanceledException)
                {
                    for (int skipped = index; skipped < ordered.Count; skipped++) RecordSkipped(skipped, ordered[skipped], "transfer ended before scheduled time");
                    return;
                }
            }
            double invokedAtSeconds = Math.Round(clock.Elapsed.TotalSeconds, 3);
            try
            {
                var setup = new RunnerSetup { Exe = trigger.Exe, Args = trigger.Args, Env = trigger.Env, TimeoutSeconds = trigger.TimeoutSeconds };
                Dictionary<string, object?> result = await RunAuxCommandAsync("trigger", index, setup, placeholders, upstreamDir, runDir, trigger.Label, trigger.AtSeconds, cancelToken).ConfigureAwait(false);
                result["invokedAtSeconds"] = invokedAtSeconds;
                result["required"] = trigger.Required;
                lock (sync) results.Add(result);
                if ((bool)result["cancelled"]!)
                {
                    for (int skipped = index + 1; skipped < ordered.Count; skipped++) RecordSkipped(skipped, ordered[skipped], "transfer ended while an earlier trigger was running");
                    return;
                }
                if (!(bool)result["ok"]!)
                {
                    string message = "trigger '" + trigger.Label + "' failed (exit=" + result["exitCode"] + " timedOut=" + result["timedOut"] + " log=" + result["logPath"] + ")";
                    if (trigger.Required) lock (sync) errors.Add(message);
                }
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex)
            {
                string message = "trigger '" + trigger.Label + "': " + ex.GetType().Name + ": " + ex.Message;
                lock (sync)
                {
                    results.Add(new Dictionary<string, object?> { ["phase"] = "trigger", ["index"] = index, ["label"] = trigger.Label, ["atSeconds"] = trigger.AtSeconds, ["invokedAtSeconds"] = invokedAtSeconds, ["required"] = trigger.Required, ["error"] = message, ["ok"] = false });
                    if (trigger.Required) errors.Add(message);
                }
            }
        }
    }

    private static string ResolveExe(string exe, string upstreamDir, PlaceholderMap placeholders)
    {
        string substituted = placeholders.Substitute(exe);
        if (Path.IsPathRooted(substituted)) return substituted;
        return Path.GetFullPath(Path.Combine(upstreamDir, substituted));
    }

    private static IPAddress FindNonLoopbackIPv4()
    {
        foreach (NetworkInterface networkInterface in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (networkInterface.OperationalStatus != OperationalStatus.Up
                || networkInterface.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;
            foreach (UnicastIPAddressInformation unicast in networkInterface.GetIPProperties().UnicastAddresses)
            {
                if (unicast.Address.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(unicast.Address))
                    continue;
                if (unicast.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal))
                    continue;
                return unicast.Address;
            }
        }
        throw new InvalidOperationException("The runner needs one active non-loopback IPv4 interface for the {exitHost} exit target.");
    }

    private static Dictionary<string, string> ResolveEnvironment(IReadOnlyDictionary<string, string>? environment, PlaceholderMap placeholders)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (environment is not null)
            foreach (KeyValuePair<string, string> pair in environment)
                result[placeholders.Substitute(pair.Key)] = placeholders.Substitute(pair.Value);
        // Framework-dependent apphosts launched from a non-default dotnet install need DOTNET_ROOT to locate the runtime.
        if (!result.ContainsKey("DOTNET_ROOT") && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DOTNET_ROOT")))
        {
            string? host = Environment.ProcessPath;
            string? hostDirectory = host is null ? null : Path.GetDirectoryName(host);
            string? hostName = host is null ? null : Path.GetFileNameWithoutExtension(host);
            if (!string.IsNullOrEmpty(hostDirectory) && string.Equals(hostName, "dotnet", StringComparison.OrdinalIgnoreCase))
                result["DOTNET_ROOT"] = hostDirectory;
        }
        return result;
    }

    private static async Task WaitReadyLogsAsync(ChildProcess child, RunnerProcess process, PlaceholderMap placeholders, TimeSpan timeout, bool delayWhenEmpty)
    {
        var logs = new List<string>();
        if (!string.IsNullOrWhiteSpace(process.ReadyLog)) logs.Add(process.ReadyLog!);
        logs.AddRange(process.ReadyLogs);
        var regexes = process.ReadyRegexes.Where(item => !string.IsNullOrWhiteSpace(item)).ToList();
        if (logs.Count == 0 && regexes.Count == 0)
        {
            if (delayWhenEmpty) await Task.Delay(400).ConfigureAwait(false);
            return;
        }
        TimeSpan effective = process.ReadyTimeoutSeconds > 0 ? TimeSpan.FromSeconds(process.ReadyTimeoutSeconds) : timeout;
        foreach (string log in logs) child.WaitForLog(placeholders.Substitute(log), effective);
        foreach (string regex in regexes) child.WaitForRegex(placeholders.Substitute(regex), effective);
    }

    private static async Task<Dictionary<string, object?>?> ReadStatsFileAsync(string? path, IReadOnlyDictionary<string, string> fields)
    {
        if (path is null) return null;
        var file = new Dictionary<string, object?>
        {
            ["path"] = path,
            ["exists"] = File.Exists(path),
            ["configured"] = true,
        };
        if (!File.Exists(path))
        {
            file["mapped"] = JsonFieldMap.Map(null, fields);
            return file;
        }
        try
        {
            byte[] bytes = await File.ReadAllBytesAsync(path).ConfigureAwait(false);
            file["lengthBytes"] = bytes.Length;
            file["sha256"] = Hex(SHA256.HashData(bytes));
            using JsonDocument document = JsonDocument.Parse(bytes);
            JsonElement root = document.RootElement.Clone();
            file["raw"] = root;
            file["mapped"] = JsonFieldMap.Map(root, fields);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            file["error"] = ex.GetType().Name + ": " + ex.Message;
            file["mapped"] = JsonFieldMap.Map(null, fields);
        }
        return file;
    }

    private static bool HasMappedValue(object? fileObject, string field)
    {
        if (fileObject is not Dictionary<string, object?> file || file.TryGetValue("mapped", out object? mappedObject) != true || mappedObject is not Dictionary<string, object?> mapped)
            return false;
        if (!mapped.TryGetValue(field, out object? value) || value is null) return false;
        return value is not JsonElement element || element.ValueKind != JsonValueKind.Null;
    }

    private static async Task<(Dictionary<string, object?> Report, List<string> MissingRequired)> CaptureRunnerStatsAsync(RunnerSpec spec, PlaceholderMap placeholders, string runDir)
    {
        string? clientPath = spec.Stats.ClientPath is null ? null : ResolveRunPath(placeholders.Substitute(spec.Stats.ClientPath), runDir);
        string? serverPath = spec.Stats.ServerPath is null ? null : ResolveRunPath(placeholders.Substitute(spec.Stats.ServerPath), runDir);
        var wait = Stopwatch.StartNew();
        double waitSeconds = Math.Max(0, spec.Stats.WaitSeconds);
        while (waitSeconds > 0 && wait.Elapsed.TotalSeconds < waitSeconds
            && ((clientPath is not null && !File.Exists(clientPath)) || (serverPath is not null && !File.Exists(serverPath))))
            await Task.Delay(50).ConfigureAwait(false);
        Dictionary<string, object?>? client = await ReadStatsFileAsync(clientPath, spec.Stats.Fields).ConfigureAwait(false);
        Dictionary<string, object?>? server = await ReadStatsFileAsync(serverPath, spec.Stats.Fields).ConfigureAwait(false);
        var missing = spec.Stats.RequiredFields.Where(field => !HasMappedValue(client, field) && !HasMappedValue(server, field)).ToList();
        var report = new Dictionary<string, object?>
        {
            ["client"] = client,
            ["server"] = server,
            ["fields"] = spec.Stats.Fields,
            ["requiredFields"] = spec.Stats.RequiredFields,
            ["missingRequiredFields"] = missing,
        };
        return (report, missing);
    }

    private static List<object> CaptureEvidenceFiles(RunnerSpec spec, PlaceholderMap placeholders, string runDir)
    {
        var results = new List<object>();
        foreach (string raw in spec.EvidenceFiles)
        {
            string path = ResolveRunPath(placeholders.Substitute(raw), runDir);
            var entry = new Dictionary<string, object?> { ["path"] = path };
            try
            {
                if (!File.Exists(path))
                {
                    entry["exists"] = false;
                }
                else
                {
                    byte[] bytes = File.ReadAllBytes(path);
                    entry["exists"] = true;
                    entry["lengthBytes"] = bytes.Length;
                    entry["sha256"] = Hex(SHA256.HashData(bytes));
                    if (bytes.Length <= 1024 * 1024 && Array.IndexOf(bytes, (byte)0) < 0)
                    {
                        string text = Encoding.UTF8.GetString(bytes);
                        JsonElement? json = ReadJson(path);
                        if (json is not null)
                        {
                            entry["json"] = json;
                            entry["text"] = null;
                        }
                        else
                        {
                            entry["text"] = text;
                            entry["textTruncated"] = false;
                        }
                    }
                    else
                    {
                        entry["text"] = null;
                        entry["textTruncated"] = true;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                entry["exists"] = false;
                entry["error"] = ex.GetType().Name + ": " + ex.Message;
            }
            results.Add(entry);
        }
        return results;
    }

    private static async Task<int> RunAsync(string[] args)
    {
        var bag = new OptionBag(args, 0, "--steady-state", "--netem-routed");
        bag.AllowOnly("--arm", "--bytes-mib", "--warmup-mib", "--chunk-kib", "--seed", "--rtt-ms", "--loss-pct", "--reverse-loss-pct", "--loss-ge-burst-mean",
            "--mbps", "--queue-kib", "--label", "--out", "--run-dir", "--runner", "--upstream-dir", "--initial-rate-mbps", "--floor-mbps", "--timeout-seconds", "--io-mode",
            "--transport-shape", "--netem-address", "--netem-routed", "--netem-resolve-host", "--streamcore-rate-control", "--streamcore-rate-mbps",
            "--steady-state", "--steady-state-skip-percent");
        string arm = bag.Required("--arm").ToLowerInvariant();
        if (arm is not ("streamcore" or "proxy" or "direct")) throw new ArgumentException("--arm must be streamcore, proxy or direct");
        string transportShape = bag.String("--transport-shape", "udp").ToLowerInvariant();
        if (transportShape is not ("udp" or "tcp-netem" or "none")) throw new ArgumentException("--transport-shape must be udp, tcp-netem or none");
        if (transportShape != "udp" && arm != "proxy") throw new ArgumentException("--transport-shape tcp-netem/none applies only to --arm proxy");
        bool tcpNetem = transportShape == "tcp-netem";
        bool loopbackDirect = transportShape == "none";
        string netemAddress = bag.String("--netem-address", "");
        if (tcpNetem && netemAddress.Length > 0 && (!IPAddress.TryParse(netemAddress, out IPAddress? exitCandidate) || exitCandidate.AddressFamily != AddressFamily.InterNetwork))
            throw new ArgumentException("--netem-address must be an IPv4 address for the netns dummy exit interface");
        bool netemRouted = bag.Has("--netem-routed");
        string netemResolveHost = bag.String("--netem-resolve-host", "");
        if (!tcpNetem && (netemRouted || netemResolveHost.Length > 0))
            throw new ArgumentException("--netem-routed/--netem-resolve-host require --transport-shape tcp-netem");
        if (netemResolveHost.Length > 0)
        {
            if (!netemRouted) throw new ArgumentException("--netem-resolve-host requires --netem-routed");
            NetemShaping.ValidateResolveHostname(netemResolveHost);
        }
        if (tcpNetem && Environment.GetEnvironmentVariable(NetemShaping.InsideEnvironment) != "1")
            return await NetemShaping.RunInNetnsAsync(args, netemAddress, netemRouted, netemResolveHost).ConfigureAwait(false);
        int bytesMiB = bag.Int("--bytes-mib", 192);
        int warmupMiB = bag.Int("--warmup-mib", 64);
        int chunkKiB = bag.Int("--chunk-kib", 64);
        long seedLong = bag.Long("--seed", 1);
        ulong seed = unchecked((ulong)seedLong);
        double rttMs = bag.Double("--rtt-ms", 20);
        double lossPct = bag.Double("--loss-pct", 0);
        double reverseLossPct = bag.Double("--reverse-loss-pct", 0);
        double? lossGeBurstMean = bag.Has("--loss-ge-burst-mean") ? bag.Double("--loss-ge-burst-mean", 0) : null;
        double mbps = bag.Double("--mbps", 100);
        int queueKiB = bag.Int("--queue-kib", 1024);
        string label = bag.String("--label", arm);
        string outPath = Path.GetFullPath(bag.Required("--out"));
        string? runnerPath = bag.Get("--runner");
        string upstreamDir = Path.GetFullPath(bag.String("--upstream-dir", Path.Combine(Environment.CurrentDirectory, "tmp", "fair", "upstream")));
        double initialRateMbps = bag.Double("--initial-rate-mbps", 50.0);
        double floorMbps = bag.Double("--floor-mbps", 1.0);
        string ioMode = bag.String("--io-mode", "auto").ToLowerInvariant();
        if (ioMode is not ("auto" or "managed" or "batch")) throw new ArgumentException("--io-mode must be auto, managed or batch");
        bool steadyState = bag.Has("--steady-state");
        double steadyStateSkipPercent = bag.Double("--steady-state-skip-percent", GoodputWindow.DefaultSteadyStateSkipPercent);
        if (!steadyState && bag.Has("--steady-state-skip-percent")) throw new ArgumentException("--steady-state-skip-percent requires --steady-state");
        if (steadyState) GoodputWindow.ValidateSkipPercent(steadyStateSkipPercent);
        if (bytesMiB <= warmupMiB || warmupMiB < 1) throw new ArgumentException("--bytes-mib must exceed --warmup-mib >= 1");
        if (chunkKiB < 4 || warmupMiB * 1024 % chunkKiB != 0 || bytesMiB * 1024 % chunkKiB != 0) throw new ArgumentException("MiB sizes must be multiples of --chunk-kib");
        if (arm == "proxy" && string.IsNullOrWhiteSpace(runnerPath)) throw new ArgumentException("--arm proxy requires --runner PATH");
        if (rttMs < 0 || rttMs > 10000) throw new ArgumentException("--rtt-ms out of range");
        if (lossPct is < 0 or > 100 || reverseLossPct is < 0 or > 100) throw new ArgumentException("loss percentage out of range");
        if (lossGeBurstMean is { } burstMean)
        {
            if (!(burstMean > 0) || burstMean > 1_000_000) throw new ArgumentException("--loss-ge-burst-mean must be positive and at most 1000000");
            if (lossPct == 0 && reverseLossPct == 0) throw new ArgumentException("--loss-ge-burst-mean requires a positive forward or reverse loss percentage");
            if (lossPct >= 100 || reverseLossPct >= 100) throw new ArgumentException("--loss-ge-burst-mean requires every enabled loss percentage to be below 100");
            if (arm == "direct" || transportShape != "udp")
                throw new ArgumentException("--loss-ge-burst-mean is implemented only by the FairBench UDP shaper (--arm streamcore, or --arm proxy with --transport-shape udp); tc-netem and runner-owned shaping reject it instead of silently falling back to iid loss");
        }
        if (!(mbps > 0)) throw new ArgumentException("--mbps must be positive");
        string? streamCoreRateControl = bag.Get("--streamcore-rate-control")?.ToLowerInvariant();
        if (streamCoreRateControl is not (null or "fate" or "brutal" or "bbr"))
            throw new ArgumentException("--streamcore-rate-control must be fate, brutal or bbr");
        double? streamCoreRateMbps = bag.Has("--streamcore-rate-mbps") ? bag.Double("--streamcore-rate-mbps", 0) : null;
        if (streamCoreRateControl == "brutal")
        {
            if (streamCoreRateMbps is not { } brutalRate || !double.IsFinite(brutalRate) || brutalRate <= 0 || brutalRate > 100000)
                throw new ArgumentException("--streamcore-rate-mbps must be in (0, 100000] with --streamcore-rate-control brutal");
        }
        else if (streamCoreRateMbps is not null)
        {
            throw new ArgumentException("--streamcore-rate-mbps requires --streamcore-rate-control brutal");
        }
        var streamCoreRateArgs = new List<string>();
        if (streamCoreRateControl is not null)
        {
            streamCoreRateArgs.Add("--streamcore-rate-control");
            streamCoreRateArgs.Add(streamCoreRateControl);
        }
        if (streamCoreRateMbps is { } configuredRate)
        {
            streamCoreRateArgs.Add("--streamcore-rate-mbps");
            streamCoreRateArgs.Add(F(configuredRate));
        }

        long totalBytes = bytesMiB * MiB;
        long warmupBytes = warmupMiB * MiB;
        long chunkBytes = chunkKiB * 1024L;
        double timeoutSeconds = bag.Double("--timeout-seconds", Math.Max(120.0, totalBytes * 8.0 / 1.5e6 + 30.0));
        if (!(timeoutSeconds > 0)) throw new ArgumentException("--timeout-seconds must be positive");
        string runDir = Path.GetFullPath(bag.Get("--run-dir") ?? Path.Combine(Environment.CurrentDirectory, "tmp", "fair", "runs",
            SafeFileName(label) + "-" + DateTime.UtcNow.ToString("yyyyMMddTHHmmssfffZ", CultureInfo.InvariantCulture)));
        Directory.CreateDirectory(runDir);
        string? outDirectory = Path.GetDirectoryName(outPath);
        if (!string.IsNullOrEmpty(outDirectory)) Directory.CreateDirectory(outDirectory);
        string startedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        bool shaped = arm != "direct" && !loopbackDirect;

        int[] ports = AllocatePorts(7);
        int shaperClientPort = ports[0], shaperServerPort = ports[1], serverPort = ports[2], socksPort = ports[3], targetPort = ports[4];
        int coverPort = ports[5], listenerPort = ports[6];
        string shaperStatsPath = Path.Combine(runDir, "shaper.json");
        string statePath = Path.Combine(runDir, "state.bin");
        using RunState state = RunState.Create(statePath, totalBytes, warmupBytes, chunkBytes);

        var children = new List<ChildProcess>();
        var benchProcess = Process.GetCurrentProcess();
        double BenchCpu() { benchProcess.Refresh(); return benchProcess.TotalProcessorTime.TotalSeconds; }
        Dictionary<string, double> Snapshot()
        {
            var snapshot = new Dictionary<string, double>(StringComparer.Ordinal);
            foreach (ChildProcess child in children) snapshot[child.Label] = child.CpuSeconds();
            snapshot["bench"] = BenchCpu();
            return snapshot;
        }
        var snapshotLock = new object();
        Dictionary<string, double>? cpuStart = null, cpuEnd = null;
        void CaptureStart() { lock (snapshotLock) { cpuStart ??= Snapshot(); } }
        void CaptureEnd() { lock (snapshotLock) { cpuEnd ??= Snapshot(); } }

        string failure = "";
        void AddFailure(string message) { failure = failure.Length == 0 ? message : failure + "; " + message; }
        string? runnerName = null;
        bool runnerMultiEndpoint = false;
        object? upstreamInfo = null;
        object? streamCoreInfo = null;
        JsonElement? shaperStats = null;
        NetemInfo? netemInfo = null;
        string? serverStatsPath = null, clientStatsPath = null;
        ChildProcess? shaper = null, serverProcess = null, clientProcess = null;
        RunnerSpec? runnerSpec = null;
        PlaceholderMap? runnerPlaceholders = null;
        bool runnerShapingShaped = false;
        Dictionary<string, object?>? runnerShapingReport = null;
        List<object> setupResults = new(), cleanupResults = new(), triggerResults = new();
        List<string> cleanupErrors = new(), triggerErrors = new();
        object triggerSync = new();
        LogEntry[]? clientLogSnapshot = null, serverLogSnapshot = null;

        try
        {
            if (arm == "proxy")
            {
                RunnerSpec spec = RunnerSpec.Load(runnerPath!);
                runnerSpec = spec;
                RunnerShapingValidation.Validate(spec.Shaping, shaped);
                runnerName = spec.Name;
                runnerMultiEndpoint = spec.MultiEndpoint;
                var placeholders = new PlaceholderMap();
                runnerPlaceholders = placeholders;
                placeholders.Set("runDir", runDir.Replace('\\', '/'));
                placeholders.Set("upstreamDir", upstreamDir.Replace('\\', '/'));
                placeholders.Set("shaperClientPort", shaperClientPort.ToString(CultureInfo.InvariantCulture));
                placeholders.Set("shaperServerPort", shaperServerPort.ToString(CultureInfo.InvariantCulture));
                placeholders.Set("serverPort", serverPort.ToString(CultureInfo.InvariantCulture));
                placeholders.Set("socksPort", socksPort.ToString(CultureInfo.InvariantCulture));
                placeholders.Set("targetPort", targetPort.ToString(CultureInfo.InvariantCulture));
                placeholders.Set("proxyPort", (tcpNetem || loopbackDirect ? serverPort : shaperClientPort).ToString(CultureInfo.InvariantCulture));
                placeholders.Set("uuid", Guid.NewGuid().ToString());
                placeholders.Set("shortId", Guid.NewGuid().ToString("N")[..8]);
                placeholders.Set("coverPort", coverPort.ToString(CultureInfo.InvariantCulture));
                placeholders.Set("listenerPort", listenerPort.ToString(CultureInfo.InvariantCulture));
                placeholders.Set("mbps", F(mbps));
                placeholders.Set("rttMs", F(rttMs));
                placeholders.Set("halfRttMs", F(rttMs / 2.0));
                placeholders.Set("lossPct", F(lossPct));
                placeholders.Set("reverseLossPct", F(reverseLossPct));
                placeholders.Set("lossGeBurstMean", lossGeBurstMean is { } placeholderBurst ? F(placeholderBurst) : "");
                placeholders.Set("queueKiB", queueKiB.ToString(CultureInfo.InvariantCulture));
                placeholders.Set("netemQueuePackets", NetemShaping.QueuePackets(queueKiB).ToString(CultureInfo.InvariantCulture));
                placeholders.Set("netns", Environment.GetEnvironmentVariable(NetemShaping.NetnsEnvironment) ?? "");
                placeholders.Set("transportShape", transportShape);
                placeholders.Set("seed", seedLong.ToString(CultureInfo.InvariantCulture));
                placeholders.Set("bytesMiB", bytesMiB.ToString(CultureInfo.InvariantCulture));
                placeholders.Set("warmupMiB", warmupMiB.ToString(CultureInfo.InvariantCulture));
                placeholders.Set("chunkKiB", chunkKiB.ToString(CultureInfo.InvariantCulture));
                string placeholderValue = "lf-" + Guid.NewGuid().ToString("N")[..16];
                if (File.ReadAllText(Path.GetFullPath(runnerPath!)).Contains("{exitHost}", StringComparison.Ordinal))
                    placeholders.Set("exitHost", FindNonLoopbackIPv4().ToString());
                object? fixtureInfo = null;
                if (spec.Fixtures.Pki is { } pki)
                {
                    var resolvedPki = new RunnerPki
                    {
                        Root = placeholders.Substitute(pki.Root),
                        Certificate = placeholders.Substitute(pki.Certificate),
                        PrivateKey = placeholders.Substitute(pki.PrivateKey),
                        CommonName = pki.CommonName,
                        SubjectAlternativeNames = pki.SubjectAlternativeNames,
                    };
                    PkiFixture.Generate(resolvedPki);
                    fixtureInfo = new { pkiRoot = resolvedPki.Root, pkiCertificate = resolvedPki.Certificate, pkiPrivateKey = resolvedPki.PrivateKey };
                }
                string? tokenStoreDirectory = null;
                if (!string.IsNullOrWhiteSpace(spec.Fixtures.BearerTokenStore))
                {
                    tokenStoreDirectory = placeholders.Substitute(spec.Fixtures.BearerTokenStore!);
                    // The store creates the dedicated directory itself with its protected ACL; pre-creating it would force a DACL rewrite.
                    var tokens = new BearerTokenService(new JsonFileBearerTokenStore(tokenStoreDirectory));
                    using IssuedBearerToken issued = await tokens.IssueAsync("fairbench-" + spec.Name, TimeSpan.FromMinutes(30)).ConfigureAwait(false);
                    placeholderValue = issued.RevealSecret();
                }
                placeholders.Set("credential", placeholderValue);
                if (spec.Fixtures.X25519KeyPair)
                {
                    (string realitySecret, string realityPublic) = RealityKeyFixture.Generate();
                    placeholders.Set("realityPrivateKey", realitySecret);
                    placeholders.Set("realityPublicKey", realityPublic);
                }
                var writtenFiles = new List<string>();
                foreach (RunnerFile file in spec.Files)
                {
                    string path = placeholders.Substitute(file.Path);
                    if (!Path.IsPathRooted(path)) path = Path.Combine(runDir, path);
                    path = Path.GetFullPath(path);
                    string? directory = Path.GetDirectoryName(path);
                    if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
                    File.WriteAllText(path, placeholders.Substitute(file.Content), new UTF8Encoding(false));
                    writtenFiles.Add(path);
                }
                if (spec.Shaping.Shaped || !spec.Shaping.Owner.Equals("none", StringComparison.OrdinalIgnoreCase)
                    || !spec.Shaping.Kind.Equals("none", StringComparison.OrdinalIgnoreCase) || spec.Shaping.Commands.Count > 0)
                {
                    runnerShapingShaped = spec.Shaping.Shaped;
                    runnerShapingReport = new Dictionary<string, object?>
                    {
                        ["owner"] = spec.Shaping.Owner,
                        ["kind"] = spec.Shaping.Kind,
                        ["shaped"] = spec.Shaping.Shaped,
                        ["topology"] = spec.Shaping.Topology,
                        ["description"] = spec.Shaping.Description,
                        ["declaredCommands"] = spec.Shaping.Commands.ToList(),
                        ["resolvedCommands"] = spec.Shaping.Commands.Select(placeholders.Substitute).ToList(),
                        ["limitations"] = spec.Shaping.Limitations.ToList(),
                        ["kernelSoftirqCpuExcluded"] = spec.Shaping.KernelSoftirqCpuExcluded,
                        ["cpuAccounting"] = spec.Shaping.CpuAccounting,
                        ["processCpuNote"] = "Runner-declared shaping is outside FairBench's own UDP shaper/tc-netem: FairBench did not create or tear down this topology and its kernel softirq CPU is not visible in these process counters. Setup/trigger/cleanup command processes and logs are recorded under runnerAux and evidenceFiles; inspect those and runner tc state before citing a shaped result.",
                    };
                }
                setupResults = await RunSetupAsync(spec, placeholders, upstreamDir, runDir).ConfigureAwait(false);

                string serverExe = ResolveExe(spec.Server.Exe, upstreamDir, placeholders);
                string clientExe = ResolveExe(spec.Client.Exe, upstreamDir, placeholders);
                bool runnerAcceptsRateArgs = spec.Server.Args.Contains("{streamcoreRateArgs}") || spec.Client.Args.Contains("{streamcoreRateArgs}");
                if (streamCoreRateArgs.Count > 0 && !runnerAcceptsRateArgs)
                    throw new ArgumentException("--streamcore-rate-control/--streamcore-rate-mbps require a StreamCoreV1 runner whose args contain {streamcoreRateArgs}");
                List<string> ExpandArgs(List<string> rawArgs)
                {
                    var expanded = new List<string>();
                    foreach (string raw in rawArgs)
                    {
                        if (raw == "{streamcoreRateArgs}") expanded.AddRange(streamCoreRateArgs);
                        else expanded.Add(placeholders.Substitute(raw));
                    }
                    return expanded;
                }
                List<string> serverArgs = ExpandArgs(spec.Server.Args);
                List<string> clientArgs = ExpandArgs(spec.Client.Args);
                string serverLog = Path.Combine(runDir, "upstream-server.log");
                string clientLog = Path.Combine(runDir, "upstream-client.log");
                string targetHost = placeholders.Substitute(spec.TargetHost);
                if (!IPAddress.TryParse(targetHost, out IPAddress? targetAddress) || targetAddress.AddressFamily != AddressFamily.InterNetwork)
                    throw new ArgumentException("runner targetHost must resolve to an IPv4 address: " + targetHost);
                upstreamInfo = new
                {
                    runnerName = spec.Name,
                    runnerPath = Path.GetFullPath(runnerPath!),
                    serverExe,
                    serverExeSha256 = File.Exists(serverExe) ? Hex(SHA256.HashData(File.ReadAllBytes(serverExe))) : null,
                    clientExe,
                    clientExeSha256 = File.Exists(clientExe) ? Hex(SHA256.HashData(File.ReadAllBytes(clientExe))) : null,
                    serverArgs,
                    clientArgs,
                    serverEnvNames = spec.Server.Env.Keys.ToArray(),
                    clientEnvNames = spec.Client.Env.Keys.ToArray(),
                    targetHost,
                    fixtures = fixtureInfo,
                    bearerTokenStoreDirectory = tokenStoreDirectory,
                    writtenFiles,
                    serverLog,
                    clientLog,
                    socksListen = "127.0.0.1:" + socksPort.ToString(CultureInfo.InvariantCulture),
                };

                if (tcpNetem)
                {
                    netemInfo = new NetemInfo();
                    await NetemShaping.ApplyAsync(netemInfo, runDir, serverPort, rttMs, lossPct, reverseLossPct, mbps, queueKiB).ConfigureAwait(false);
                }
                else if (!loopbackDirect)
                {
                    var shaperArgs = new List<string> { "shaper", "--listen", "127.0.0.1:" + shaperClientPort.ToString(CultureInfo.InvariantCulture),
                        "--bind", "127.0.0.1:" + shaperServerPort.ToString(CultureInfo.InvariantCulture),
                        "--server", "127.0.0.1:" + serverPort.ToString(CultureInfo.InvariantCulture),
                        "--rtt-ms", F(rttMs), "--loss-pct", F(lossPct), "--reverse-loss-pct", F(reverseLossPct), "--mbps", F(mbps),
                        "--seed", seedLong.ToString(CultureInfo.InvariantCulture), "--queue-kib", queueKiB.ToString(CultureInfo.InvariantCulture),
                        "--stats", shaperStatsPath };
                    if (lossGeBurstMean is { } proxyBurst) { shaperArgs.Add("--loss-ge-burst-mean"); shaperArgs.Add(F(proxyBurst)); }
                    if (spec.MultiEndpoint) shaperArgs.Add("--multi-endpoint");
                    shaper = StartTool("shaper", shaperArgs, runDir, "shaper.log");
                    children.Add(shaper);
                    shaper.WaitForLog("SHAPER_READY", TimeSpan.FromSeconds(15));
                }

                using var listener = new TcpListener(targetAddress, targetPort);
                listener.Start(1);

                serverProcess = ChildProcess.Start("server", serverExe, serverArgs, runDir, serverLog, ResolveEnvironment(spec.Server.Env, placeholders));
                children.Add(serverProcess);
                await WaitReadyLogsAsync(serverProcess, spec.Server, placeholders, TimeSpan.FromSeconds(25), delayWhenEmpty: true).ConfigureAwait(false);
                clientProcess = ChildProcess.Start("client", clientExe, clientArgs, runDir, clientLog, ResolveEnvironment(spec.Client.Env, placeholders));
                children.Add(clientProcess);
                await WaitReadyLogsAsync(clientProcess, spec.Client, placeholders, TimeSpan.FromSeconds(25), delayWhenEmpty: false).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(spec.Client.ReadyTcp))
                    await ChildProcess.WaitForTcpAsync(placeholders.Substitute(spec.Client.ReadyTcp!), TimeSpan.FromSeconds(25)).ConfigureAwait(false);
                await Task.Delay(250).ConfigureAwait(false);

                using var socksClient = await ConnectSocks5Async(spec.Socks5.Host, socksPort, targetHost, targetPort, new CancellationTokenSource(TimeSpan.FromSeconds(15)).Token).ConfigureAwait(false);
                socksClient.NoDelay = true;
                using var targetClient = await listener.AcceptTcpClientAsync(new CancellationTokenSource(TimeSpan.FromSeconds(15)).Token).ConfigureAwait(false);
                targetClient.NoDelay = true;
                NetworkStream ingress = socksClient.GetStream();
                NetworkStream targetStream = targetClient.GetStream();
                Task<ReceiveResult> receiveTask = ChunkIo.ReceiveAsync(targetStream, state, CaptureStart, CaptureEnd, CancellationToken.None);
                using var triggerCts = new CancellationTokenSource();
                Task triggerTask = spec.Triggers.Count == 0
                    ? Task.CompletedTask
                    : Task.Run(() => RunTriggersAsync(spec.Triggers, placeholders, upstreamDir, runDir, triggerResults, triggerErrors, triggerSync, triggerCts.Token));
                try
                {
                    try
                    {
                        await ChunkIo.UploadAsync(ingress, state, seed, CancellationToken.None).ConfigureAwait(false);
                        socksClient.Client.Shutdown(SocketShutdown.Send);
                    }
                    catch (Exception ex) { failure = "upload: " + ex.GetType().Name + ": " + ex.Message; }
                    try { await receiveTask.WaitAsync(TimeSpan.FromSeconds(timeoutSeconds)).ConfigureAwait(false); }
                    catch (Exception ex) { if (failure.Length == 0) failure = "receive: " + ex.GetType().Name + ": " + ex.Message; }
                }
                finally
                {
                    triggerCts.Cancel();
                    try { await triggerTask.ConfigureAwait(false); } catch (OperationCanceledException) { }
                }
                CaptureEnd();
            }
            else if (arm == "streamcore")
            {
                var streamCoreShaperArgs = new List<string> { "shaper", "--listen", "127.0.0.1:" + shaperClientPort.ToString(CultureInfo.InvariantCulture),
                    "--bind", "127.0.0.1:" + shaperServerPort.ToString(CultureInfo.InvariantCulture),
                    "--server", "127.0.0.1:" + serverPort.ToString(CultureInfo.InvariantCulture),
                    "--rtt-ms", F(rttMs), "--loss-pct", F(lossPct), "--reverse-loss-pct", F(reverseLossPct), "--mbps", F(mbps),
                    "--seed", seedLong.ToString(CultureInfo.InvariantCulture), "--queue-kib", queueKiB.ToString(CultureInfo.InvariantCulture),
                    "--stats", shaperStatsPath };
                if (lossGeBurstMean is { } streamCoreBurst) { streamCoreShaperArgs.Add("--loss-ge-burst-mean"); streamCoreShaperArgs.Add(F(streamCoreBurst)); }
                shaper = StartTool("shaper", streamCoreShaperArgs, runDir, "shaper.log");
                children.Add(shaper);
                shaper.WaitForLog("SHAPER_READY", TimeSpan.FromSeconds(15));

                serverStatsPath = Path.Combine(runDir, "streamcore-server.json");
                clientStatsPath = Path.Combine(runDir, "streamcore-client.json");
                serverProcess = StartTool("streamcore-server", new[] { "streamcore-server",
                    "--bind", "127.0.0.1:" + serverPort.ToString(CultureInfo.InvariantCulture),
                    "--peer", "127.0.0.1:" + shaperServerPort.ToString(CultureInfo.InvariantCulture),
                    "--shm", statePath, "--stats", serverStatsPath,
                    "--initial-rate-mbps", F(initialRateMbps), "--floor-mbps", F(floorMbps), "--io-mode", ioMode }, runDir, "streamcore-server.log");
                children.Add(serverProcess);
                serverProcess.WaitForLog("SC_SERVER_READY", TimeSpan.FromSeconds(15));
                clientProcess = StartTool("streamcore-client", new[] { "streamcore-client",
                    "--server", "127.0.0.1:" + shaperClientPort.ToString(CultureInfo.InvariantCulture),
                    "--shm", statePath, "--stats", clientStatsPath, "--seed", seedLong.ToString(CultureInfo.InvariantCulture),
                    "--initial-rate-mbps", F(initialRateMbps), "--floor-mbps", F(floorMbps), "--io-mode", ioMode }, runDir, "streamcore-client.log");
                children.Add(clientProcess);
                clientProcess.WaitForLog("SC_CLIENT_START", TimeSpan.FromSeconds(15));

                // Independent CPU sampler aligned to the receiver QPC ticks; robust when the orchestration
                // thread is not scheduled exactly at warmup/completion boundaries.
                var samples = new List<(long Ticks, Dictionary<string, double> Cpu)>();
                int sampling = 1;
                var sampler = new Thread(() =>
                {
                    while (Volatile.Read(ref sampling) != 0)
                    {
                        var snapshot = Snapshot();
                        lock (samples) samples.Add((Stopwatch.GetTimestamp(), snapshot));
                        Thread.Sleep(20);
                    }
                })
                { IsBackground = true, Name = "fairbench-cpu-sampler" };
                sampler.Start();

                var watch = Stopwatch.StartNew();
                while (!state.IsWarmupDone && !state.IsDone && watch.Elapsed.TotalSeconds < timeoutSeconds) Thread.Sleep(1);
                if (state.IsWarmupDone) CaptureStart();
                while (!state.IsDone && watch.Elapsed.TotalSeconds < timeoutSeconds) Thread.Sleep(1);
                if (!state.IsDone) failure = "timed out waiting for StreamCore transfer";
                CaptureEnd();
                Volatile.Write(ref sampling, 0);
                sampler.Join(1000);
                long warmupTick = state.GetWindowStartTicks();
                long finalTick = state.GetWindowEndTicks();
                Dictionary<string, double>? PickNearest(long target)
                {
                    lock (samples)
                    {
                        Dictionary<string, double>? best = null;
                        long bestDistance = long.MaxValue;
                        foreach (var sample in samples)
                        {
                            long distance = Math.Abs(sample.Ticks - target);
                            if (distance < bestDistance) { bestDistance = distance; best = sample.Cpu; }
                        }
                        return best;
                    }
                }
                if (warmupTick > 0 && finalTick > warmupTick)
                {
                    Dictionary<string, double>? sampledStart = PickNearest(warmupTick);
                    Dictionary<string, double>? sampledEnd = PickNearest(finalTick);
                    if (sampledStart is not null && sampledEnd is not null)
                    {
                        cpuStart = sampledStart;
                        cpuEnd = sampledEnd;
                    }
                }
            }
            else
            {
                using var listener = new TcpListener(IPAddress.Loopback, targetPort);
                listener.Start(1);
                using var client = new TcpClient { NoDelay = true };
                await client.ConnectAsync(IPAddress.Loopback, targetPort).ConfigureAwait(false);
                using var targetClient = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                targetClient.NoDelay = true;
                NetworkStream ingress = client.GetStream();
                NetworkStream targetStream = targetClient.GetStream();
                Task<ReceiveResult> receiveTask = ChunkIo.ReceiveAsync(targetStream, state, CaptureStart, CaptureEnd, CancellationToken.None);
                try
                {
                    await ChunkIo.UploadAsync(ingress, state, seed, CancellationToken.None).ConfigureAwait(false);
                    client.Client.Shutdown(SocketShutdown.Send);
                }
                catch (Exception ex) { failure = "upload: " + ex.GetType().Name + ": " + ex.Message; }
                try { await receiveTask.WaitAsync(TimeSpan.FromSeconds(timeoutSeconds)).ConfigureAwait(false); }
                catch (Exception ex) { if (failure.Length == 0) failure = "receive: " + ex.GetType().Name + ": " + ex.Message; }
                CaptureEnd();
            }
        }
        catch (Exception ex)
        {
            failure = ex.GetType().Name + ": " + ex.Message;
            Console.Error.WriteLine("fairbench run failed: " + ex);
            CaptureEnd();
        }
        finally
        {
            foreach (ChildProcess child in children)
            {
                if (child.Label is "client" or "server")
                {
                    CaptureEnd();
                    if (arm == "proxy" && runnerSpec is not null && runnerPlaceholders is not null)
                    {
                        RunnerProcess process = child.Label == "client" ? runnerSpec.Client : runnerSpec.Server;
                        if (!string.IsNullOrWhiteSpace(process.StopLine) && !child.HasExited)
                        {
                            child.SendLine(process.StopLine!);
                            child.WaitForExit(TimeSpan.FromSeconds(process.StopTimeoutSeconds > 0 ? process.StopTimeoutSeconds : 5));
                        }
                        if (child.Label == "client") clientLogSnapshot = child.SnapshotLog();
                        else serverLogSnapshot = child.SnapshotLog();
                    }
                    child.Kill();
                }
            }
            if (arm == "proxy" && runnerSpec is not null && runnerPlaceholders is not null)
            {
                try
                {
                    cleanupResults = await RunCleanupAsync(runnerSpec, runnerPlaceholders, upstreamDir, runDir, cleanupErrors).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    cleanupErrors.Add("cleanup: " + ex.GetType().Name + ": " + ex.Message);
                }
            }
            if (tcpNetem) await NetemShaping.RemoveAsync(netemInfo, runDir).ConfigureAwait(false);
            if (shaper is not null)
            {
                if (!shaper.HasExited)
                {
                    shaper.SendLine("stop");
                    shaper.WaitForExit(TimeSpan.FromSeconds(20));
                }
                if (shaper.HasExited)
                {
                    shaperStats = ReadJson(shaperStatsPath);
                }
            }
            if (arm == "streamcore" && clientProcess is not null)
            {
                clientProcess.SendLine("exit");
                clientProcess.WaitForExit(TimeSpan.FromSeconds(8));
            }
            if (arm == "streamcore" && serverProcess is not null)
            {
                serverProcess.SendLine("exit");
                serverProcess.WaitForExit(TimeSpan.FromSeconds(8));
            }
            foreach (ChildProcess child in children) child.Dispose();
        }

        // Runner-specific statistics, log observations and evidence are collected after cleanup so late files and
        // stop-line flush output are captured without baking any T2 schema into FairBench.
        Dictionary<string, object?>? runnerStatsReport = null;
        var missingStatsFields = new List<string>();
        var observationsReport = new Dictionary<string, object?> { ["client"] = Array.Empty<object>(), ["server"] = Array.Empty<object>() };
        var evidenceFiles = new List<object>();
        if (arm == "proxy" && runnerSpec is not null && runnerPlaceholders is not null)
        {
            try
            {
                (runnerStatsReport, missingStatsFields) = await CaptureRunnerStatsAsync(runnerSpec, runnerPlaceholders, runDir).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                AddFailure("runner stats capture: " + ex.GetType().Name + ": " + ex.Message);
            }
            try
            {
                List<ObservedLogMatch> clientObserved = RunnerObservationEvaluator.Evaluate(clientLogSnapshot ?? Array.Empty<LogEntry>(), runnerSpec.Observations.Client);
                List<ObservedLogMatch> serverObserved = RunnerObservationEvaluator.Evaluate(serverLogSnapshot ?? Array.Empty<LogEntry>(), runnerSpec.Observations.Server);
                observationsReport["client"] = clientObserved;
                observationsReport["server"] = serverObserved;
                foreach (string missing in RunnerObservationEvaluator.MissingRequired(clientObserved, "client"))
                    AddFailure("required log marker not observed: " + missing);
                foreach (string missing in RunnerObservationEvaluator.MissingRequired(serverObserved, "server"))
                    AddFailure("required log marker not observed: " + missing);
            }
            catch (ArgumentException ex)
            {
                AddFailure("runner observations: " + ex.Message);
            }
            if (missingStatsFields.Count > 0)
                AddFailure("runner stats missing required fields: " + string.Join(", ", missingStatsFields));
            evidenceFiles = CaptureEvidenceFiles(runnerSpec, runnerPlaceholders, runDir);
        }
        lock (triggerSync)
        {
            foreach (string message in triggerErrors) AddFailure(message);
        }

        // Give peer stats files a short moment to land after the completion flag.
        if (arm == "streamcore")
        {
            var wait = Stopwatch.StartNew();
            while (wait.Elapsed.TotalSeconds < 10 && (serverStatsPath is null || !File.Exists(serverStatsPath) || clientStatsPath is null || !File.Exists(clientStatsPath)))
                await Task.Delay(50).ConfigureAwait(false);
            var info = new Dictionary<string, object?>
            {
                ["serverStats"] = serverStatsPath is null ? null : ReadJson(serverStatsPath),
                ["clientStats"] = clientStatsPath is null ? null : ReadJson(clientStatsPath),
                ["serverStatsPath"] = serverStatsPath,
                ["clientStatsPath"] = clientStatsPath,
                ["initialRateMbps"] = initialRateMbps,
                ["floorMbps"] = floorMbps,
            };
            // Check peer processes' own errors.
            JsonElement? serverJson = serverStatsPath is not null ? ReadJson(serverStatsPath) : null;
            JsonElement? clientJson = clientStatsPath is not null ? ReadJson(clientStatsPath) : null;
            if (serverJson is { } sj && sj.TryGetProperty("complete", out JsonElement sc) && !sc.GetBoolean() && failure.Length == 0)
                failure = "streamcore server: " + (sj.TryGetProperty("error", out JsonElement se) ? se.GetString() : "incomplete");
            if (clientJson is { } cj && cj.TryGetProperty("complete", out JsonElement cc) && !cc.GetBoolean() && failure.Length == 0)
                failure = "streamcore client: " + (cj.TryGetProperty("error", out JsonElement ce) ? ce.GetString() : "incomplete");
            streamCoreInfo = info;
        }

        // Validate end-to-end exactness and SHA-256 against an independent regeneration of the seeded stream.
        byte[] senderHash = state.GetExpectedHash();
        byte[] receiverHash = state.GetHash();
        byte[] canonicalHash = ChunkIo.ComputeExpectedHash(seed, totalBytes);
        long receivedBytes = state.GetBytesReceived();
        bool bytesExact = receivedBytes == totalBytes;
        bool hashMatch = receiverHash.AsSpan().SequenceEqual(canonicalHash);
        bool senderHashMatch = senderHash.AsSpan().SequenceEqual(canonicalHash);
        bool stateValid = state.IsDone && state.GetError() == 0 && state.IsWarmupDone;
        bool valid = failure.Length == 0 && stateValid && bytesExact && hashMatch && senderHashMatch;

        var resultDict = new Dictionary<string, object?>
        {
            ["valid"] = valid,
            ["failure"] = failure.Length == 0 ? null : failure,
            ["stateDone"] = state.IsDone,
            ["stateError"] = state.GetError(),
            ["warmupDone"] = state.IsWarmupDone,
            ["receivedBytes"] = receivedBytes,
            ["expectedBytes"] = totalBytes,
            ["bytesExact"] = bytesExact,
            ["receiverSha256"] = Hex(receiverHash),
            ["senderExpectedSha256"] = Hex(senderHash),
            ["canonicalSha256"] = Hex(canonicalHash),
            ["sha256Match"] = hashMatch,
            ["senderExpectedMatchesCanonical"] = senderHashMatch,
        };

        double measuredBytes = totalBytes - warmupBytes;
        double measuredGiB = measuredBytes / (double)(1L << 30);
        LatencySummary? latency = null;
        double windowSeconds = 0, goodputMbps = 0;
        long windowStartTicks = state.WarmupChunks < state.ChunkCount ? state.GetSubmitTick(state.WarmupChunks) : 0;
        long windowEndTicks = state.GetWindowEndTicks();
        if (windowStartTicks > 0 && windowEndTicks > windowStartTicks && state.IsDone && state.GetError() == 0)
        {
            windowSeconds = (windowEndTicks - windowStartTicks) / (double)Stopwatch.Frequency;
            goodputMbps = measuredBytes * 8.0 / windowSeconds / 1e6;
        }
        try
        {
            if (state.IsDone && state.GetError() == 0 && state.IsWarmupDone) latency = ChunkIo.MeasureLatency(state);
        }
        catch (InvalidOperationException ex)
        {
            if (failure.Length == 0) failure = ex.Message;
            valid = false;
        }
        resultDict["windowSeconds"] = windowSeconds > 0 ? windowSeconds : null;
        resultDict["goodputMbps"] = windowSeconds > 0 ? goodputMbps : null;
        resultDict["chunkLatencyMs"] = latency;
        resultDict["measuredChunks"] = state.ChunkCount - state.WarmupChunks;
        resultDict["measuredBytes"] = measuredBytes;
        Dictionary<string, object?>? steadyStateReport = steadyState ? BuildSteadyStateReport(state, steadyStateSkipPercent) : null;
        if (steadyStateReport is not null) resultDict["steadyState"] = steadyStateReport;

        // CPU accounting. Missing snapshots make the CPU rows null and invalidate only the CPU claim.
        List<object> cpuProcesses = new();
        double totalCpu = 0, endpointCpu = 0, shaperCpu = 0, harnessCpu = 0;
        bool cpuAvailable = cpuStart is not null && cpuEnd is not null && measuredGiB > 0;
        if (cpuAvailable)
        {
            foreach (KeyValuePair<string, double> pair in cpuStart!)
            {
                double end = cpuEnd!.TryGetValue(pair.Key, out double value) ? value : pair.Value;
                double seconds = Math.Max(0, end - pair.Value);
                string role = pair.Key == "bench" ? "harness" : pair.Key == "shaper" ? "shaper" : "endpoint";
                double perGb = seconds / measuredGiB;
                totalCpu += seconds;
                if (role == "endpoint") endpointCpu += seconds;
                else if (role == "shaper") shaperCpu += seconds;
                else harnessCpu += seconds;
                cpuProcesses.Add(new
                {
                    name = pair.Key,
                    role,
                    startCpuSeconds = pair.Value,
                    endCpuSeconds = end,
                    cpuSeconds = seconds,
                    cpuSecondsPerGB = perGb,
                });
            }
        }
        string cpuAccountingText = "Delta of process user+kernel CPU (OS process counters via Process.TotalProcessorTime: Windows GetProcessTimes, Linux procfs clock ticks) between the warmup-boundary completion snapshot and the final-chunk completion snapshot. total = endpoint proxy processes + shaper process + bench harness; nothing is hidden. For arm=streamcore the generator and receiver are inside the streamcore client/server processes and bench is orchestration/polling; for arm=proxy the bench also contains the TCP generator/target; for arm=direct the bench is generator+target. For --transport-shape tcp-netem no userspace shaper process exists: tc/netem work runs in kernel softirq, is not attributed to any process here and is excluded from total; endpoint and harness processes are still included. Counters include loopback kernel UDP/TCP handling, i.e. they are inclusive process CPU, not per-byte protocol CPU.";
        if (arm == "proxy" && runnerShapingShaped && runnerShapingReport is not null)
        {
            string excludedText = runnerShapingReport["kernelSoftirqCpuExcluded"] is bool excluded ? (excluded ? "true" : "false") : "unspecified";
            cpuAccountingText += " Runner-declared external shaping (owner=" + runnerShapingReport["owner"] + ", kind=" + runnerShapingReport["kind"] + ", kernelSoftirqCpuExcluded=" + excludedText + "): " + runnerShapingReport["cpuAccounting"] + " FairBench did not create this shaping path; setup/trigger/cleanup command processes and logs are recorded under runnerAux and evidenceFiles, and kernel softirq/qdisc work is not attributed to any process here.";
        }
        var cpuDict = new Dictionary<string, object?>
        {
            ["available"] = cpuAvailable,
            ["accounting"] = cpuAccountingText,
            ["windowStartSnapshot"] = cpuStart,
            ["windowEndSnapshot"] = cpuEnd,
            ["processes"] = cpuProcesses,
            ["summary"] = cpuAvailable ? new
            {
                endpointCpuSeconds = endpointCpu,
                shaperCpuSeconds = shaperCpu,
                harnessCpuSeconds = harnessCpu,
                totalCpuSeconds = totalCpu,
                endpointCpuSecondsPerGB = endpointCpu / measuredGiB,
                shaperCpuSecondsPerGB = shaperCpu / measuredGiB,
                harnessCpuSecondsPerGB = harnessCpu / measuredGiB,
                totalCpuSecondsPerGB = totalCpu / measuredGiB,
                totalCpuSecondsPerGiB = totalCpu / measuredGiB,
                endpointCpuSecondsPerGiB = endpointCpu / measuredGiB,
                shaperCpuSecondsPerGiB = shaperCpu / measuredGiB,
                harnessCpuSecondsPerGiB = harnessCpu / measuredGiB,
            } : null,
        };

        bool effectiveShaped = arm != "direct" && (shaped || (arm == "proxy" && runnerShapingShaped));
        string shapingOwner = arm == "direct" ? "none" : tcpNetem ? "fairbench-tc-netem" : shaped ? "fairbench-udp-shaper" : runnerShapingShaped ? "runner:" + (runnerShapingReport?["kind"] ?? "declared") : "none";
        var configDict = new Dictionary<string, object?>
        {
            ["arm"] = arm,
            ["bytesMiB"] = bytesMiB,
            ["warmupMiB"] = warmupMiB,
            ["chunkKiB"] = chunkKiB,
            ["totalBytes"] = totalBytes,
            ["warmupBytes"] = warmupBytes,
            ["measuredBytes"] = (long)measuredBytes,
            ["seed"] = seedLong,
            ["rttMs"] = rttMs,
            ["delayEachWayMs"] = rttMs / 2.0,
            ["lossPctForward"] = lossPct,
            ["lossPctReverse"] = reverseLossPct,
            ["lossModel"] = lossGeBurstMean is null ? "iid" : "gilbert-elliott",
            ["lossGeBurstMeanPackets"] = lossGeBurstMean,
            ["mbpsBidirectional"] = mbps,
            ["queueKiB"] = queueKiB,
            ["timeoutSeconds"] = timeoutSeconds,
            ["shaped"] = effectiveShaped,
            ["fairbenchShapingActive"] = shaped,
            ["shapingOwner"] = shapingOwner,
            ["transportShape"] = arm == "proxy" ? transportShape : null,
            ["multiEndpoint"] = arm == "proxy" && runnerMultiEndpoint && shaped && !tcpNetem,
            ["shaper"] = shaped && !tcpNetem ? "Lingran.FairBench shaper: UDP payload relay, forward loss only unless reverse-loss-pct set, byte-serialization bandwidth cap and RTT/2 propagation each way, bounded in-system buffer" : null,
            ["netem"] = tcpNetem ? "Linux tc netem inside a dedicated network namespace on lo (MTU 1500) with a prio root qdisc and u32 port filters selecting IPv4 packets to/from the proxy server port (no protocol selector: TCP and UDP on that port are both shaped); forward dport band delay=RTT/2+loss+rate, reverse sport band delay=RTT/2+rate; queue limit is netem packet count derived from queue-kib using 1500-byte packets" : null,
            ["initialRateMbps"] = arm == "streamcore" ? initialRateMbps : null,
            ["floorMbps"] = arm == "streamcore" ? floorMbps : null,
            ["ioModeRequested"] = arm == "streamcore" ? ioMode : null,
            ["chunkLatencyDefinition"] = "per measured chunk: QPC timestamp when the receiver read loop first reaches byte (k+1)*chunkBytes minus QPC timestamp at application WriteAsync call start for chunk index k (k >= warmup chunks); includes protocol queueing, shaper delay/queue and TCP/QUIC/application buffering; nearest-rank p95 over measured chunks",
            ["goodputDefinition"] = "measured application bytes (total minus warmup bytes, SHA-256 verified at receiver) * 8 / seconds from the QPC timestamp at application WriteAsync call start of the first measured chunk to receiver completion of the final chunk; excludes handshake, warmup bytes and teardown; any warmup backlog ahead of the first measured chunk stays inside the window, so steady-state queue occupancy is not double-counted as throughput",
            ["lossDefinition"] = tcpNetem
                ? "tc netem random loss applied to IPv4 packets selected by port to/from the proxy server port inside the netns (forward = dport band, reverse = sport band); the kernel netem PRNG is not seed-controlled. TCP retransmits lost packets; a UDP-based proxy transport using the same port is shaped too and relies on its own recovery. Payload --seed controls only the deterministic application byte stream."
                : lossGeBurstMean is null
                    ? "forward loss is iid Bernoulli per UDP datagram seen by the shaper from client to server; reverse loss applies independently only if reverse-loss-pct is set; queue overflow drops are counted separately by the shaper"
                    : "two-state Gilbert-Elliott loss per UDP datagram in the FairBench shaper: Good never loses, Bad always loses, starts Good, transitions before every datagram; P(Good->Bad) = (loss/100)/(meanBurst*(1-loss/100)), P(Bad->Good) = 1/meanBurst, so stationary average loss = lossPct and mean consecutive dropped datagrams = loss-ge-burst-mean; the shaper PRNG is seeded and deterministic; queue overflow drops are counted separately. GE burst loss is not supported by tc-netem in this runner",
        };
        if (steadyState)
        {
            configDict["steadyStateRequested"] = true;
            configDict["steadyStateSkipPercent"] = steadyStateSkipPercent;
            configDict["steadyStateDefinitions"] = new Dictionary<string, object?>
            {
                ["postWarmup"] = GoodputWindow.PostWarmupDefinition,
                ["tail"] = GoodputWindow.TailDefinition,
                ["cpuAccounting"] = GoodputWindow.CpuAccounting,
            };
        }

        Dictionary<string, object?>? transportMetrics = BuildTransportMetrics(shaperStats, streamCoreInfo, totalBytes, measuredBytes);
        List<object> triggerSnapshot;
        List<string> triggerErrorsSnapshot;
        lock (triggerSync)
        {
            triggerSnapshot = triggerResults.ToList();
            triggerErrorsSnapshot = triggerErrors.ToList();
        }
        var report = new Dictionary<string, object?>
        {
            ["kind"] = "lingran-fair-run",
            ["version"] = 1,
            ["label"] = label,
            ["arm"] = arm,
            ["valid"] = valid,
            ["failure"] = failure.Length == 0 ? null : failure,
            ["startedUtc"] = startedUtc,
            ["timestampUtc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            ["environment"] = new
            {
                machine = Environment.MachineName,
                os = RuntimeInformation.OSDescription,
                framework = RuntimeInformation.FrameworkDescription,
                processorCount = Environment.ProcessorCount,
                processArchitecture = RuntimeInformation.ProcessArchitecture.ToString(),
                commit = Environment.GetEnvironmentVariable("LINGRAN_FAIR_COMMIT") ?? "unset",
                workingDirectory = Environment.CurrentDirectory,
                user = Environment.UserName,
            },
            ["config"] = configDict,
            ["result"] = resultDict,
            ["cpu"] = cpuDict,
            ["shaperStats"] = shaperStats,
            ["transportMetrics"] = transportMetrics,
            ["netem"] = netemInfo,
            ["streamCore"] = streamCoreInfo,
            ["upstream"] = upstreamInfo,
            ["runnerShaping"] = runnerShapingReport,
            ["runnerAux"] = new Dictionary<string, object?>
            {
                ["setup"] = setupResults,
                ["cleanup"] = cleanupResults,
                ["cleanupErrors"] = cleanupErrors.ToList(),
                ["triggers"] = triggerSnapshot,
                ["triggerErrors"] = triggerErrorsSnapshot,
            },
            ["observations"] = observationsReport,
            ["runnerStats"] = runnerStatsReport,
            ["evidenceFiles"] = evidenceFiles,
            ["runnerName"] = runnerName,
            ["artifacts"] = new
            {
                runDir,
                statePath,
                shaperStatsPath = shaped && !tcpNetem ? (File.Exists(shaperStatsPath) ? shaperStatsPath : null) : null,
                shaperLog = shaped && !tcpNetem ? Path.Combine(runDir, "shaper.log") : null,
                netemLog = tcpNetem ? Path.Combine(runDir, "netem.log") : null,
                streamCoreServerLog = arm == "streamcore" ? Path.Combine(runDir, "streamcore-server.log") : null,
                streamCoreClientLog = arm == "streamcore" ? Path.Combine(runDir, "streamcore-client.log") : null,
                upstreamServerLog = arm == "proxy" ? Path.Combine(runDir, "upstream-server.log") : null,
                upstreamClientLog = arm == "proxy" ? Path.Combine(runDir, "upstream-client.log") : null,
            },
            ["arguments"] = Environment.GetCommandLineArgs(),
        };
        string json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(outPath, json);
        string goodputText = windowSeconds > 0 ? goodputMbps.ToString("F3", CultureInfo.InvariantCulture) : "n/a";
        string p95Text = latency is not null ? latency.P95Ms.ToString("F2", CultureInfo.InvariantCulture) : "n/a";
        string totalCpuText = cpuAvailable ? (totalCpu / measuredGiB).ToString("F2", CultureInfo.InvariantCulture) : "n/a";
        Console.WriteLine("FAIRBENCH_RESULT label=" + label + " arm=" + arm + " valid=" + (valid ? "true" : "false")
            + " goodput_mbps=" + goodputText + " p95_ms=" + p95Text + " total_cpu_s_per_gib=" + totalCpuText + " out=" + outPath);
        if (steadyStateReport is not null)
        {
            string SteadyText(string name, string field)
            {
                if (steadyStateReport[name] is Dictionary<string, object?> window && window[field] is double number)
                    return number.ToString("F3", CultureInfo.InvariantCulture);
                return "n/a";
            }
            Console.WriteLine("FAIRBENCH_STEADY_STATE label=" + label + " arm=" + arm
                + " post_warmup_mbps=" + SteadyText("postWarmup", "goodputMbps")
                + " tail_mbps=" + SteadyText("tail", "goodputMbps")
                + " tail_window_s=" + SteadyText("tail", "windowSeconds")
                + " skip_percent=" + steadyStateSkipPercent.ToString("R", CultureInfo.InvariantCulture));
        }
        Console.Out.Flush();
        return valid ? 0 : 1;
    }

    private static Dictionary<string, object?>? BuildTransportMetrics(JsonElement? shaperStats, object? streamCoreInfo, long totalBytes, double measuredBytes)
    {
        var metrics = new Dictionary<string, object?>();
        if (shaperStats is { } shaperNullable && shaperNullable.ValueKind == JsonValueKind.Object)
        {
            JsonElement shaper = shaperNullable;
            if (shaper.TryGetProperty("forward", out JsonElement forward) && forward.ValueKind == JsonValueKind.Object
                && shaper.TryGetProperty("reverse", out JsonElement reverse) && reverse.ValueKind == JsonValueKind.Object)
            {
                static long ReadLong(JsonElement element, string name)
                {
                    if (!element.TryGetProperty(name, out JsonElement value) || value.ValueKind != JsonValueKind.Number) return 0;
                    if (value.TryGetInt64(out long integer)) return integer;
                    return value.TryGetDouble(out double number) && double.IsFinite(number) ? (long)number : 0;
                }
                long forwardBytesIn = ReadLong(forward, "BytesIn"), forwardBytesOut = ReadLong(forward, "BytesOut");
                long forwardPacketsIn = ReadLong(forward, "PacketsIn"), forwardPacketsOut = ReadLong(forward, "PacketsOut");
                long reverseBytesIn = ReadLong(reverse, "BytesIn"), reverseBytesOut = ReadLong(reverse, "BytesOut");
                long reversePacketsIn = ReadLong(reverse, "PacketsIn"), reversePacketsOut = ReadLong(reverse, "PacketsOut");
                long randomLossPackets = ReadLong(forward, "RandomLossPackets") + ReadLong(reverse, "RandomLossPackets");
                long queueDropPackets = ReadLong(forward, "QueueDropPackets") + ReadLong(reverse, "QueueDropPackets");
                long sendErrors = ReadLong(forward, "SendErrors") + ReadLong(reverse, "SendErrors");
                double elapsedSeconds = shaper.TryGetProperty("elapsedSeconds", out JsonElement elapsedElement) && elapsedElement.TryGetDouble(out double elapsed) ? elapsed : 0;
                long totalWireBytes = forwardBytesIn + reverseBytesIn;
                long totalPacketsIn = forwardPacketsIn + reversePacketsIn;
                metrics["scope"] = "Whole shaper process lifetime, including handshake, warmup, reverse-direction traffic and recovery retransmissions; not limited to the measured goodput window. Byte counters are UDP payload bytes and exclude IP/UDP headers.";
                metrics["shaper"] = new Dictionary<string, object?>
                {
                    ["forwardWireBytesIn"] = forwardBytesIn,
                    ["forwardDeliveredBytesOut"] = forwardBytesOut,
                    ["forwardPacketsIn"] = forwardPacketsIn,
                    ["forwardPacketsOut"] = forwardPacketsOut,
                    ["reverseBytesIn"] = reverseBytesIn,
                    ["reverseDeliveredBytesOut"] = reverseBytesOut,
                    ["reversePacketsIn"] = reversePacketsIn,
                    ["reversePacketsOut"] = reversePacketsOut,
                    ["wireBytesInTotal"] = totalWireBytes,
                    ["applicationTotalBytes"] = totalBytes,
                    ["applicationMeasuredBytes"] = measuredBytes,
                    ["wireToAppTotal"] = totalBytes > 0 ? totalWireBytes / (double)totalBytes : (double?)null,
                    ["forwardWireToAppTotal"] = totalBytes > 0 ? forwardBytesIn / (double)totalBytes : (double?)null,
                    ["forwardWireToAppMeasured"] = measuredBytes > 0 ? forwardBytesIn / measuredBytes : (double?)null,
                    ["forwardDeliveredToAppTotal"] = totalBytes > 0 ? forwardBytesOut / (double)totalBytes : (double?)null,
                    ["packetsInTotal"] = totalPacketsIn,
                    ["shaperElapsedSeconds"] = elapsedSeconds,
                    ["forwardPacketsPerSecondIn"] = elapsedSeconds > 0 ? forwardPacketsIn / elapsedSeconds : (double?)null,
                    ["totalPacketsPerSecondIn"] = elapsedSeconds > 0 ? totalPacketsIn / elapsedSeconds : (double?)null,
                    ["randomLossPackets"] = randomLossPackets,
                    ["queueDropPackets"] = queueDropPackets,
                    ["sendErrors"] = sendErrors,
                };
            }
        }
        if (streamCoreInfo is Dictionary<string, object?> info)
        {
            var roles = new Dictionary<string, object?>();
            foreach ((string role, string key) in new[] { ("server", "serverStats"), ("client", "clientStats") })
            {
                if (!info.TryGetValue(key, out object? raw) || raw is not JsonElement { ValueKind: JsonValueKind.Object } report)
                    continue;
                if (!report.TryGetProperty("session", out JsonElement session) || session.ValueKind != JsonValueKind.Object)
                    continue;
                var picked = new Dictionary<string, object?>();
                foreach (string name in new[]
                {
                    "BlocksSent", "BlocksReceived", "BlocksRecoveredWithFec", "BlocksCompletedDirect", "DecodeFailures",
                    "HarqRedundantRepairs", "ExtraRepairRowsSent", "HarqRepairPacketsSent", "ExtraRepairPacketsReceived",
                    "HarqRepairPacketsReceived", "DuplicatePackets", "RepairQueueDropped", "BlocksSealedWithZeroParity",
                    "CurrentBaseParityRows", "ControlCongestionEvents", "ControlProbes", "ControlLossEwma", "ControlLossFactor", "PacingRateMbps",
                })
                {
                    if (!session.TryGetProperty(name, out JsonElement value) || value.ValueKind != JsonValueKind.Number) continue;
                    if (value.TryGetInt64(out long integer)) picked[name] = integer;
                    else if (value.TryGetDouble(out double number)) picked[name] = number;
                }
                if (picked.Count > 0) roles[role] = picked;
            }
            if (roles.Count > 0)
            {
                metrics["streamCoreRecovery"] = new Dictionary<string, object?>
                {
                    ["source"] = "Raw StreamCore peer --arm streamcore session stats JSON only; final snapshot at transfer end, not window-scoped. Complete product proxy rows do not expose these fields unless the runner maps equivalent stats/observations.",
                    ["roles"] = roles,
                };
            }
        }
        return metrics.Count == 0 ? null : metrics;
    }

    private static Dictionary<string, object?> BuildSteadyStateReport(RunState state, double skipPercent)
    {
        SteadyStateWindows windows = GoodputWindow.Measure(state, skipPercent);
        Dictionary<string, object?> WindowReport(WindowMetrics window, string definition) => new()
        {
            ["available"] = window.Available,
            ["unavailableReason"] = window.UnavailableReason,
            ["goodputMbps"] = window.Available ? window.GoodputMbps : null,
            ["windowSeconds"] = window.Available ? window.WindowSeconds : null,
            ["measuredBytes"] = window.Available ? window.MeasuredBytes : null,
            ["windowStartTicks"] = window.Available ? window.WindowStartTicks : null,
            ["windowEndTicks"] = window.Available ? window.WindowEndTicks : null,
            ["startAfterChunkIndex"] = window.StartAfterChunkIndex,
            ["endChunkIndex"] = window.EndChunkIndex,
            ["skippedMeasuredChunks"] = window.SkippedMeasuredChunks,
            ["countedChunks"] = window.CountedChunks,
            ["definition"] = definition,
        };
        return new Dictionary<string, object?>
        {
            ["available"] = windows.Available,
            ["unavailableReason"] = windows.UnavailableReason,
            ["requestedSkipPercent"] = windows.RequestedSkipPercent,
            ["totalChunks"] = windows.TotalChunks,
            ["warmupChunks"] = windows.WarmupChunks,
            ["measuredChunks"] = windows.MeasuredChunks,
            ["skipMeasuredChunks"] = windows.SkipMeasuredChunks,
            ["warmupDoneMinusFirstMeasuredSubmitSeconds"] = windows.WarmupDoneMinusFirstMeasuredSubmitSeconds,
            ["warmupDrainInsideOfficialWindowSeconds"] = windows.WarmupDrainInsideOfficialWindowSeconds,
            ["postWarmup"] = WindowReport(windows.PostWarmup, GoodputWindow.PostWarmupDefinition),
            ["tail"] = WindowReport(windows.Tail, GoodputWindow.TailDefinition),
            ["cpuAccounting"] = GoodputWindow.CpuAccounting,
            ["officialUnchanged"] = true,
        };
    }
}
