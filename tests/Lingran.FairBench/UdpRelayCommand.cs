using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Lingran.FairBench;

/// <summary>Complete-stack-free UDP relay workload: paced deterministic datagrams through client/server relay to a UDP echo target and back.</summary>
public static class UdpRelayCommand
{
    private const long MiB = 1024L * 1024L;
    private const int HeaderBytes = 12;
    private const uint Magic = 0x54535542u;

    private static readonly JsonSerializerOptions ReportJson = new() { WriteIndented = true };

    public static int Run(string[] args) => RunAsync(args).GetAwaiter().GetResult();

    /// <summary>Datagram wire format: magic, sequence, payload length, reserved zero; integers little-endian.</summary>
    public static void WriteHeader(Span<byte> destination, uint sequence, ushort payloadLength)
    {
        if (destination.Length < HeaderBytes) throw new ArgumentException("header buffer too small");
        BinaryPrimitives.WriteUInt32LittleEndian(destination[0..4], Magic);
        BinaryPrimitives.WriteUInt32LittleEndian(destination[4..8], sequence);
        BinaryPrimitives.WriteUInt16LittleEndian(destination[8..10], payloadLength);
        BinaryPrimitives.WriteUInt16LittleEndian(destination[10..12], 0);
    }

    public static bool TryParseDatagram(ReadOnlySpan<byte> datagram, out uint sequence, out ushort payloadLength)
    {
        sequence = 0;
        payloadLength = 0;
        if (datagram.Length < HeaderBytes) return false;
        if (BinaryPrimitives.ReadUInt32LittleEndian(datagram[0..4]) != Magic) return false;
        if (BinaryPrimitives.ReadUInt16LittleEndian(datagram[10..12]) != 0) return false;
        sequence = BinaryPrimitives.ReadUInt32LittleEndian(datagram[4..8]);
        payloadLength = BinaryPrimitives.ReadUInt16LittleEndian(datagram[8..10]);
        return datagram.Length == HeaderBytes + payloadLength;
    }

    private static string F(double value) => value.ToString("R", CultureInfo.InvariantCulture);
    private static string Hex(byte[] bytes) => Convert.ToHexStringLower(bytes);

    private static string SafeFileName(string value)
    {
        var builder = new StringBuilder();
        foreach (char ch in value) builder.Append(char.IsLetterOrDigit(ch) || ch is '-' or '_' or '.' ? ch : '-');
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
        return result;
    }

    private static ChildProcess StartTool(string label, IReadOnlyList<string> toolArgs, string runDir, string logName)
    {
        string host = Environment.ProcessPath ?? "dotnet";
        string dll = typeof(UdpRelayCommand).Assembly.Location;
        var arguments = new List<string>();
        if (string.Equals(Path.GetFileNameWithoutExtension(host), "dotnet", StringComparison.OrdinalIgnoreCase)) arguments.Add(dll);
        arguments.AddRange(toolArgs);
        return ChildProcess.Start(label, host, arguments, runDir, Path.Combine(runDir, logName));
    }

    private static string ResolveExe(string exe, string upstreamDir, PlaceholderMap placeholders)
    {
        string substituted = placeholders.Substitute(exe);
        if (Path.IsPathRooted(substituted)) return substituted;
        return Path.GetFullPath(Path.Combine(upstreamDir, substituted));
    }

    private static Dictionary<string, string> ResolveEnvironment(IReadOnlyDictionary<string, string>? environment, PlaceholderMap placeholders)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (environment is not null)
            foreach (KeyValuePair<string, string> pair in environment)
                result[placeholders.Substitute(pair.Key)] = placeholders.Substitute(pair.Value);
        return result;
    }

    private static async Task WaitReadyLogsAsync(ChildProcess child, RunnerProcess process, PlaceholderMap placeholders, TimeSpan timeout, bool delayWhenEmpty)
    {
        var logs = new List<string>();
        if (!string.IsNullOrWhiteSpace(process.ReadyLog)) logs.Add(process.ReadyLog!);
        logs.AddRange(process.ReadyLogs);
        if (logs.Count == 0)
        {
            if (delayWhenEmpty) await Task.Delay(400).ConfigureAwait(false);
            return;
        }
        foreach (string log in logs) child.WaitForLog(placeholders.Substitute(log), timeout);
    }

    private static string? CaptureVersion(string exe, string workingDirectory)
    {
        try
        {
            var info = new ProcessStartInfo
            {
                FileName = exe,
                WorkingDirectory = workingDirectory,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            info.ArgumentList.Add("-version");
            using Process? process = Process.Start(info);
            if (process is null) return null;
            Task<string> stdout = process.StandardOutput.ReadToEndAsync();
            Task<string> stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(5000))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return null;
            }
            string output = (stdout.GetAwaiter().GetResult() + " " + stderr.GetAwaiter().GetResult()).Trim();
            return output.Length == 0 ? null : output;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            return null;
        }
    }

    private static JsonElement? ReadJson(string path)
    {
        if (!File.Exists(path)) return null;
        try
        {
            using JsonDocument document = JsonDocument.Parse(File.ReadAllText(path));
            return document.RootElement.Clone();
        }
        catch (JsonException) { return null; }
    }

    private static void WaitUntil(long targetTicks)
    {
        double freq = Stopwatch.Frequency;
        while (true)
        {
            long now = Stopwatch.GetTimestamp();
            if (now >= targetTicks) return;
            double remainingMs = (targetTicks - now) * 1000.0 / freq;
            if (remainingMs >= 0.4) Thread.Sleep(Math.Max(1, (int)Math.Floor(remainingMs)));
            else Thread.SpinWait(8);
        }
    }

    private static async Task<int> RunAsync(string[] args)
    {
        var bag = new OptionBag(args, 0);
        bag.AllowOnly("--arm", "--runner", "--upstream-dir", "--bytes-mib", "--warmup-mib", "--seed", "--rtt-ms", "--loss-pct", "--reverse-loss-pct",
            "--mbps", "--queue-kib", "--label", "--out", "--run-dir", "--timeout-seconds", "--transport-shape", "--datagram-bytes", "--send-rate-mbps");
        string arm = bag.Required("--arm").ToLowerInvariant();
        if (arm != "udp-relay") throw new ArgumentException("--arm must be udp-relay");
        string runnerPath = Path.GetFullPath(bag.Required("--runner"));
        string upstreamDir = Path.GetFullPath(bag.String("--upstream-dir", Path.Combine(Environment.CurrentDirectory, "tmp", "fair", "upstream")));
        int bytesMiB = bag.Int("--bytes-mib", 32);
        int warmupMiB = bag.Int("--warmup-mib", 8);
        long seedLong = bag.Long("--seed", 1);
        ulong seed = unchecked((ulong)seedLong);
        double rttMs = bag.Double("--rtt-ms", 20);
        double lossPct = bag.Double("--loss-pct", 0);
        double reverseLossPct = bag.Double("--reverse-loss-pct", 0);
        double mbps = bag.Double("--mbps", 100);
        int queueKiB = bag.Int("--queue-kib", 1024);
        int datagramBytes = bag.Int("--datagram-bytes", 1200);
        double sendRateMbps = bag.Double("--send-rate-mbps", 0);
        string transportShape = bag.String("--transport-shape", "udp").ToLowerInvariant();
        string label = bag.String("--label", "udp-relay");
        string outPath = Path.GetFullPath(bag.Required("--out"));
        if (transportShape is not ("udp" or "none")) throw new ArgumentException("--transport-shape for udp-relay must be udp or none");
        if (!(mbps > 0) || !double.IsFinite(mbps)) throw new ArgumentException("--mbps must be positive and finite");
        if (rttMs < 0 || rttMs > 10000) throw new ArgumentException("--rtt-ms out of range");
        if (lossPct is < 0 or > 100 || reverseLossPct is < 0 or > 100) throw new ArgumentException("loss percentage out of range");
        if (queueKiB <= 0) throw new ArgumentException("--queue-kib must be positive");
        if (datagramBytes < 64 || datagramBytes > 65000) throw new ArgumentException("--datagram-bytes must be in [64, 65000]");
        if (sendRateMbps < 0 || !double.IsFinite(sendRateMbps) || sendRateMbps > 100000) throw new ArgumentException("--send-rate-mbps must be 0 (unpaced) or in (0, 100000]");
        if (bytesMiB <= warmupMiB || warmupMiB < 1) throw new ArgumentException("--bytes-mib must exceed --warmup-mib >= 1");
        long totalBytes = bytesMiB * MiB;
        long warmupBytes = warmupMiB * MiB;
        long totalDatagrams = (totalBytes + datagramBytes - 1) / datagramBytes;
        long warmupDatagrams = warmupBytes / datagramBytes;
        if (warmupDatagrams < 1 || warmupDatagrams >= totalDatagrams) throw new ArgumentException("warmup must contain at least one datagram and leave at least one measured datagram");
        int measuredDatagrams = checked((int)(totalDatagrams - warmupDatagrams));
        long measuredBoundaryBytes = warmupDatagrams * datagramBytes;
        long measuredExpectedBytes = totalBytes - measuredBoundaryBytes;
        if (totalDatagrams > int.MaxValue) throw new ArgumentException("too many datagrams");
        double timeoutSeconds = bag.Double("--timeout-seconds", Math.Max(120.0, totalBytes * 8.0 / (mbps * 1e6) + 30.0));
        if (!(timeoutSeconds > 0) || !double.IsFinite(timeoutSeconds)) throw new ArgumentException("--timeout-seconds must be positive");
        string runDir = Path.GetFullPath(bag.Get("--run-dir") ?? Path.Combine(Environment.CurrentDirectory, "tmp", "fair", "runs",
            SafeFileName(label) + "-" + DateTime.UtcNow.ToString("yyyyMMddTHHmmssfffZ", CultureInfo.InvariantCulture)));
        Directory.CreateDirectory(runDir);
        string? outDirectory = Path.GetDirectoryName(outPath);
        if (!string.IsNullOrEmpty(outDirectory)) Directory.CreateDirectory(outDirectory);
        string startedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        bool shaped = transportShape == "udp";

        RunnerSpec spec = RunnerSpec.Load(runnerPath);
        if (!spec.UdpRelay) throw new ArgumentException("--arm udp-relay requires a runner spec with udpRelay: true");
        if (spec.Setup.Count > 0) throw new ArgumentException("udp-relay runner does not support setup commands");
        if (spec.Fixtures.Pki is not null || !string.IsNullOrWhiteSpace(spec.Fixtures.BearerTokenStore) || spec.Fixtures.X25519KeyPair)
            throw new ArgumentException("udp-relay runner does not support proxy fixture generation");

        int[] ports = AllocatePorts(8);
        int shaperClientPort = ports[0], shaperServerPort = ports[1], serverPort = ports[2], targetPort = ports[4], relayListenPort = ports[7];
        int proxyPort = shaped ? shaperClientPort : serverPort;
        string shaperStatsPath = Path.Combine(runDir, "shaper.json");
        string serverLog = Path.Combine(runDir, "upstream-server.log");
        string clientLog = Path.Combine(runDir, "upstream-client.log");
        var placeholders = new PlaceholderMap();
        placeholders.Set("runDir", runDir.Replace('\\', '/'));
        placeholders.Set("upstreamDir", upstreamDir.Replace('\\', '/'));
        placeholders.Set("shaperClientPort", shaperClientPort.ToString(CultureInfo.InvariantCulture));
        placeholders.Set("shaperServerPort", shaperServerPort.ToString(CultureInfo.InvariantCulture));
        placeholders.Set("serverPort", serverPort.ToString(CultureInfo.InvariantCulture));
        placeholders.Set("targetPort", targetPort.ToString(CultureInfo.InvariantCulture));
        placeholders.Set("relayListenPort", relayListenPort.ToString(CultureInfo.InvariantCulture));
        placeholders.Set("proxyPort", proxyPort.ToString(CultureInfo.InvariantCulture));
        placeholders.Set("mbps", F(mbps));
        placeholders.Set("rttMs", F(rttMs));
        placeholders.Set("lossPct", F(lossPct));
        placeholders.Set("seed", seedLong.ToString(CultureInfo.InvariantCulture));
        placeholders.Set("bytesMiB", bytesMiB.ToString(CultureInfo.InvariantCulture));
        placeholders.Set("warmupMiB", warmupMiB.ToString(CultureInfo.InvariantCulture));
        placeholders.Set("datagramBytes", datagramBytes.ToString(CultureInfo.InvariantCulture));
        string placeholderSecret = "lf-" + Guid.NewGuid().ToString("N")[..16];
        placeholders.Set("credential", placeholderSecret);
        string targetHost = placeholders.Substitute(spec.TargetHost);
        if (!IPAddress.TryParse(targetHost, out IPAddress? targetAddress) || targetAddress.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("runner targetHost must resolve to an IPv4 address: " + targetHost);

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

        string serverExe = ResolveExe(spec.Server.Exe, upstreamDir, placeholders);
        string clientExe = ResolveExe(spec.Client.Exe, upstreamDir, placeholders);
        List<string> serverArgs = spec.Server.Args.Select(placeholders.Substitute).ToList();
        List<string> clientArgs = spec.Client.Args.Select(placeholders.Substitute).ToList();
        List<string> recordedServerArgs = serverArgs.Select(a => a.Replace(placeholderSecret, "{credential}", StringComparison.Ordinal)).ToList();
        List<string> recordedClientArgs = clientArgs.Select(a => a.Replace(placeholderSecret, "{credential}", StringComparison.Ordinal)).ToList();
        string? serverVersion = File.Exists(serverExe) ? CaptureVersion(serverExe, runDir) : null;
        string? clientVersion = File.Exists(clientExe) ? CaptureVersion(clientExe, runDir) : null;
        object upstreamInfo = new
        {
            runnerName = spec.Name,
            runnerPath,
            protocol = "udp-relay",
            scope = "relay-only: SOCKS5-less UDP client/server packet relay to a UDP echo target; no TLS, TUN, TCP-stream proxy or full product stack",
            serverExe,
            serverExeSha256 = File.Exists(serverExe) ? Hex(SHA256.HashData(File.ReadAllBytes(serverExe))) : null,
            clientExe,
            clientExeSha256 = File.Exists(clientExe) ? Hex(SHA256.HashData(File.ReadAllBytes(clientExe))) : null,
            serverVersion,
            clientVersion,
            serverArgs = recordedServerArgs,
            clientArgs = recordedClientArgs,
            serverEnvNames = spec.Server.Env.Keys.ToArray(),
            clientEnvNames = spec.Client.Env.Keys.ToArray(),
            targetHost,
            writtenFiles,
            serverLog,
            clientLog,
        };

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
        JsonElement? shaperStats = null;
        ChildProcess? shaper = null, serverProcess = null, clientProcess = null;
        Socket? echoSocket = null, appSocket = null;
        Thread? echoThread = null, receiverThread = null;
        string threadError = "", echoError = "";
        using var runCts = new CancellationTokenSource();
        using var recvCts = new CancellationTokenSource();
        bool timerPeriodSet = false;
        long totalReceivedDatagrams = 0, corruptPackets = 0, unknownPackets = 0, duplicatePackets = 0;
        long deliveredTotal = 0, warmupDelivered = 0, measuredDelivered = 0, measuredDeliveredBytes = 0, payloadBytes = 0;
        long lastAnyRecvTicks = 0, lastMeasuredRecvTicks = 0;
        long sentDatagrams = 0;
        bool allSent = false;
        long windowStartTicks = 0, sendDoneTicks = 0;
        long echoDatagrams = 0, echoBytes = 0;
        var latencyTicks = new List<long>();

        byte[] expected = new byte[totalBytes];
        new PayloadGenerator(seed).Fill(expected);
        byte[] canonicalHash = SHA256.HashData(expected);
        byte[] receivedPayload = new byte[totalBytes];
        bool[] seen = new bool[totalDatagrams];
        long[] sendTicks = new long[totalDatagrams];
        Array.Fill(sendTicks, -1L);

        void ReceiveLoop()
        {
            byte[] recvBuffer = new byte[65536];
            while (!recvCts.IsCancellationRequested)
            {
                int n;
                long tick;
                try
                {
                    n = appSocket!.Receive(recvBuffer, 0, recvBuffer.Length, SocketFlags.None);
                    tick = Stopwatch.GetTimestamp();
                }
                catch (SocketException ex)
                {
                    if (ex.SocketErrorCode == SocketError.TimedOut) continue;
                    if (!recvCts.IsCancellationRequested) threadError = "receiver: SocketException: " + ex.Message;
                    break;
                }
                catch (ObjectDisposedException) { break; }
                catch (Exception ex) { if (!recvCts.IsCancellationRequested) threadError = "receiver: " + ex.GetType().Name + ": " + ex.Message; break; }
                Interlocked.Increment(ref totalReceivedDatagrams);
                Volatile.Write(ref lastAnyRecvTicks, tick);
                if (!TryParseDatagram(recvBuffer.AsSpan(0, n), out uint seq, out ushort payloadLen))
                {
                    Interlocked.Increment(ref unknownPackets);
                    continue;
                }
                if (seq >= (uint)totalDatagrams)
                {
                    Interlocked.Increment(ref unknownPackets);
                    continue;
                }
                long offset = (long)seq * datagramBytes;
                int expectedLen = (int)Math.Min(datagramBytes, totalBytes - offset);
                if (payloadLen != expectedLen || !recvBuffer.AsSpan(HeaderBytes, payloadLen).SequenceEqual(expected.AsSpan((int)offset, expectedLen)))
                {
                    Interlocked.Increment(ref corruptPackets);
                    continue;
                }
                if (seen[seq])
                {
                    Interlocked.Increment(ref duplicatePackets);
                    continue;
                }
                seen[seq] = true;
                recvBuffer.AsSpan(HeaderBytes, payloadLen).CopyTo(receivedPayload.AsSpan((int)offset, expectedLen));
                Interlocked.Increment(ref deliveredTotal);
                Interlocked.Add(ref payloadBytes, payloadLen);
                if (seq < warmupDatagrams)
                {
                    Interlocked.Increment(ref warmupDelivered);
                }
                else
                {
                    Interlocked.Increment(ref measuredDelivered);
                    Interlocked.Add(ref measuredDeliveredBytes, payloadLen);
                    Volatile.Write(ref lastMeasuredRecvTicks, tick);
                    long submitTick = Volatile.Read(ref sendTicks[seq]);
                    if (submitTick > 0) latencyTicks.Add(tick - submitTick);
                }
            }
        }

        try
        {
            if (shaped)
            {
                var shaperArgs = new List<string> { "shaper", "--listen", "127.0.0.1:" + shaperClientPort.ToString(CultureInfo.InvariantCulture),
                    "--bind", "127.0.0.1:" + shaperServerPort.ToString(CultureInfo.InvariantCulture),
                    "--server", "127.0.0.1:" + serverPort.ToString(CultureInfo.InvariantCulture),
                    "--rtt-ms", F(rttMs), "--loss-pct", F(lossPct), "--reverse-loss-pct", F(reverseLossPct), "--mbps", F(mbps),
                    "--seed", seedLong.ToString(CultureInfo.InvariantCulture), "--queue-kib", queueKiB.ToString(CultureInfo.InvariantCulture),
                    "--stats", shaperStatsPath };
                shaper = StartTool("shaper", shaperArgs, runDir, "shaper.log");
                children.Add(shaper);
                shaper.WaitForLog("SHAPER_READY", TimeSpan.FromSeconds(15));
            }

            echoSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try { echoSocket.ReceiveBufferSize = 16 * 1024 * 1024; echoSocket.SendBufferSize = 16 * 1024 * 1024; } catch (SocketException) { }
            echoSocket.Bind(new IPEndPoint(targetAddress, targetPort));
            echoSocket.ReceiveTimeout = 100;
            void EchoLoop()
            {
                byte[] buffer = new byte[65536];
                while (!runCts.IsCancellationRequested)
                {
                    try
                    {
                        EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                        int n = echoSocket!.ReceiveFrom(buffer, 0, buffer.Length, SocketFlags.None, ref remote);
                        Interlocked.Increment(ref echoDatagrams);
                        Interlocked.Add(ref echoBytes, n);
                        echoSocket.SendTo(buffer, 0, n, SocketFlags.None, remote);
                    }
                    catch (SocketException ex)
                    {
                        if (ex.SocketErrorCode == SocketError.TimedOut) continue;
                        if (!runCts.IsCancellationRequested) echoError = "SocketException: " + ex.Message;
                        break;
                    }
                    catch (ObjectDisposedException) { break; }
                    catch (Exception ex) { if (!runCts.IsCancellationRequested) echoError = ex.GetType().Name + ": " + ex.Message; break; }
                }
            }
            echoThread = new Thread(EchoLoop) { IsBackground = true, Name = "fairbench-udp-echo" };
            echoThread.Start();

            serverProcess = ChildProcess.Start("server", serverExe, serverArgs, runDir, serverLog, ResolveEnvironment(spec.Server.Env, placeholders));
            children.Add(serverProcess);
            await WaitReadyLogsAsync(serverProcess, spec.Server, placeholders, TimeSpan.FromSeconds(25), delayWhenEmpty: true).ConfigureAwait(false);
            clientProcess = ChildProcess.Start("client", clientExe, clientArgs, runDir, clientLog, ResolveEnvironment(spec.Client.Env, placeholders));
            children.Add(clientProcess);
            await WaitReadyLogsAsync(clientProcess, spec.Client, placeholders, TimeSpan.FromSeconds(25), delayWhenEmpty: false).ConfigureAwait(false);
            await Task.Delay(250).ConfigureAwait(false);

            appSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try { appSocket.ReceiveBufferSize = 16 * 1024 * 1024; appSocket.SendBufferSize = 16 * 1024 * 1024; } catch (SocketException) { }
            appSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            appSocket.Connect(new IPEndPoint(IPAddress.Loopback, relayListenPort));
            appSocket.ReceiveTimeout = 100;
            receiverThread = new Thread(ReceiveLoop) { IsBackground = true, Name = "fairbench-udp-receiver" };
            receiverThread.Start();

            if (OperatingSystem.IsWindows())
            {
                NativeTimer.TimeBeginPeriod(1);
                timerPeriodSet = true;
            }
            byte[] datagram = new byte[HeaderBytes + datagramBytes];
            double tickFreq = Stopwatch.Frequency;
            double ticksPerByte = sendRateMbps > 0 ? tickFreq / (sendRateMbps * 1e6 / 8.0) : 0;
            long paceStart = Stopwatch.GetTimestamp();
            long payloadOffset = 0;
            try
            {
                for (int seq = 0; seq < totalDatagrams; seq++)
                {
                    if (sendRateMbps > 0) WaitUntil(paceStart + (long)(payloadOffset * ticksPerByte));
                    if (seq == warmupDatagrams)
                    {
                        windowStartTicks = Stopwatch.GetTimestamp();
                        CaptureStart();
                    }
                    int len = (int)Math.Min(datagramBytes, totalBytes - (long)seq * datagramBytes);
                    WriteHeader(datagram.AsSpan(0, HeaderBytes), (uint)seq, (ushort)len);
                    expected.AsSpan((int)((long)seq * datagramBytes), len).CopyTo(datagram.AsSpan(HeaderBytes));
                    long sendTick = Stopwatch.GetTimestamp();
                    Volatile.Write(ref sendTicks[seq], sendTick);
                    appSocket.Send(datagram, 0, HeaderBytes + len, SocketFlags.None);
                    Interlocked.Increment(ref sentDatagrams);
                    payloadOffset += len;
                }
                allSent = true;
                sendDoneTicks = Stopwatch.GetTimestamp();
            }
            catch (Exception ex)
            {
                failure = "send: " + ex.GetType().Name + ": " + ex.Message;
            }

            if (windowStartTicks > 0)
            {
                long deadlineTicks = windowStartTicks + (long)(timeoutSeconds * tickFreq);
                long gapTicks = (long)(Math.Max(0.5, 2.0 * rttMs / 1000.0 + 0.3) * tickFreq);
                while (true)
                {
                    if (Interlocked.Read(ref deliveredTotal) >= totalDatagrams) break;
                    long now = Stopwatch.GetTimestamp();
                    if (now >= deadlineTicks) break;
                    if (allSent && sendDoneTicks > 0)
                    {
                        long lastAny = Volatile.Read(ref lastAnyRecvTicks);
                        long reference = Math.Max(sendDoneTicks, lastAny);
                        if (now - reference >= gapTicks) break;
                    }
                    await Task.Delay(2).ConfigureAwait(false);
                }
            }
            CaptureEnd();
        }
        catch (Exception ex)
        {
            failure = ex.GetType().Name + ": " + ex.Message;
            Console.Error.WriteLine("fairbench udp-relay run failed: " + ex);
            CaptureEnd();
        }
        finally
        {
            recvCts.Cancel();
            appSocket?.Close();
            receiverThread?.Join(3000);
            appSocket?.Dispose();
            if (failure.Length == 0 && threadError.Length > 0) failure = threadError;
            runCts.Cancel();
            echoSocket?.Close();
            echoThread?.Join(3000);
            echoSocket?.Dispose();
            if (failure.Length == 0 && echoError.Length > 0) failure = "echo: " + echoError;
            foreach (ChildProcess child in children)
            {
                if (child.Label is "client" or "server")
                {
                    CaptureEnd();
                    child.Kill();
                }
            }
            if (shaper is not null)
            {
                if (!shaper.HasExited)
                {
                    shaper.SendLine("stop");
                    shaper.WaitForExit(TimeSpan.FromSeconds(20));
                }
                if (shaper.HasExited) shaperStats = ReadJson(shaperStatsPath);
            }
            foreach (ChildProcess child in children) child.Dispose();
            if (timerPeriodSet) NativeTimer.TimeEndPeriod(1);
        }

        long receivedDatagramsFinal = deliveredTotal;
        long payloadBytesFinal = payloadBytes;
        bool payloadIntegrityOk = corruptPackets == 0 && unknownPackets == 0;
        bool allDelivered = receivedDatagramsFinal == totalDatagrams && payloadBytesFinal == totalBytes;
        bool bytesExact = payloadBytesFinal == totalBytes;
        byte[] receiverHash = SHA256.HashData(receivedPayload);
        bool shaMatch = receiverHash.AsSpan().SequenceEqual(canonicalHash);
        if (failure.Length == 0 && !allSent) failure = "not all datagrams were sent";
        if (failure.Length == 0 && !payloadIntegrityOk) failure = "payload integrity failed: corrupt=" + corruptPackets.ToString(CultureInfo.InvariantCulture) + " unknown=" + unknownPackets.ToString(CultureInfo.InvariantCulture);
        if (failure.Length == 0 && !allDelivered) failure = "incomplete delivery: " + receivedDatagramsFinal.ToString(CultureInfo.InvariantCulture) + " of " + totalDatagrams.ToString(CultureInfo.InvariantCulture) + " datagrams";
        if (failure.Length == 0 && !shaMatch) failure = "receiver SHA-256 does not match the canonical seeded payload";
        bool valid = failure.Length == 0 && allSent && payloadIntegrityOk && allDelivered && shaMatch && bytesExact;

        double freq = Stopwatch.Frequency;
        long windowEndTicks = Math.Max(sendDoneTicks, lastMeasuredRecvTicks);
        double windowSeconds = 0, goodputMbps = 0;
        if (windowStartTicks > 0 && windowEndTicks > windowStartTicks)
        {
            windowSeconds = (windowEndTicks - windowStartTicks) / freq;
            goodputMbps = measuredDeliveredBytes * 8.0 / windowSeconds / 1e6;
        }
        double[] latencyMs = latencyTicks.Select(t => t * 1000.0 / freq).ToArray();
        Array.Sort(latencyMs);
        LatencySummary? latency = latencyMs.Length == 0 ? null : new LatencySummary(
            MinMs: latencyMs[0],
            MeanMs: latencyMs.Average(),
            P50Ms: ArgUtil.Percentile(latencyMs, 0.50),
            P95Ms: ArgUtil.Percentile(latencyMs, 0.95),
            P99Ms: ArgUtil.Percentile(latencyMs, 0.99),
            MaxMs: latencyMs[^1],
            Samples: latencyMs.Length);

        double measuredGiB = measuredDeliveredBytes / (double)(1L << 30);
        var cpuProcesses = new List<object>();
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
        var cpuDict = new Dictionary<string, object?>
        {
            ["available"] = cpuAvailable,
            ["accounting"] = "Delta of process user+kernel CPU (OS Process.TotalProcessorTime) between the snapshot at the first measured datagram send and the snapshot after all datagrams arrived or the idle drain ended. total = relay endpoint processes (client+server) + FairBench shaper process + bench harness (datagram generator, UDP echo target, receiver and orchestration). Nothing is hidden; Windows CPU counters have roughly 15.6 ms granularity. Normalized by delivered measured payload GiB; for incomplete runs CPU is still shown but valid=false.",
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

        var resultDict = new Dictionary<string, object?>
        {
            ["valid"] = valid,
            ["failure"] = failure.Length == 0 ? null : failure,
            ["allSent"] = allSent,
            ["sentDatagrams"] = sentDatagrams,
            ["payloadIntegrityOk"] = payloadIntegrityOk,
            ["allDatagramsDelivered"] = allDelivered,
            ["bytesExact"] = bytesExact,
            ["sha256Match"] = shaMatch,
            ["receivedBytes"] = payloadBytesFinal,
            ["receivedDatagrams"] = receivedDatagramsFinal,
            ["expectedBytes"] = totalBytes,
            ["expectedDatagrams"] = totalDatagrams,
            ["warmupDeliveredDatagrams"] = warmupDelivered,
            ["measuredDeliveredDatagrams"] = measuredDelivered,
            ["measuredExpectedBytes"] = measuredExpectedBytes,
            ["measuredDeliveredBytes"] = measuredDeliveredBytes,
            ["deliveryRatio"] = (double)receivedDatagramsFinal / totalDatagrams,
            ["measuredDeliveryRatio"] = (double)measuredDelivered / measuredDatagrams,
            ["corruptPackets"] = corruptPackets,
            ["unknownPackets"] = unknownPackets,
            ["duplicatePackets"] = duplicatePackets,
            ["totalReceivedDatagrams"] = totalReceivedDatagrams,
            ["echoDatagrams"] = echoDatagrams,
            ["echoBytes"] = echoBytes,
            ["receiverSha256"] = Hex(receiverHash),
            ["canonicalSha256"] = Hex(canonicalHash),
            ["windowStartTicks"] = windowStartTicks,
            ["windowEndTicks"] = windowEndTicks,
            ["windowSeconds"] = windowSeconds > 0 ? windowSeconds : null,
            ["goodputMbps"] = windowSeconds > 0 ? goodputMbps : null,
            ["datagramRttMs"] = latency,
            ["measuredDatagrams"] = measuredDatagrams,
        };

        var configDict = new Dictionary<string, object?>
        {
            ["arm"] = "udp-relay",
            ["workload"] = "udp-echo-relay",
            ["bytesMiB"] = bytesMiB,
            ["warmupMiB"] = warmupMiB,
            ["totalBytes"] = totalBytes,
            ["warmupBytes"] = warmupBytes,
            ["measuredBoundaryBytes"] = measuredBoundaryBytes,
            ["measuredExpectedBytes"] = measuredExpectedBytes,
            ["seed"] = seedLong,
            ["datagramBytes"] = datagramBytes,
            ["headerBytes"] = HeaderBytes,
            ["totalDatagrams"] = totalDatagrams,
            ["warmupDatagrams"] = warmupDatagrams,
            ["measuredDatagrams"] = measuredDatagrams,
            ["sendRateMbps"] = sendRateMbps > 0 ? sendRateMbps : null,
            ["paced"] = sendRateMbps > 0,
            ["rttMs"] = rttMs,
            ["delayEachWayMs"] = rttMs / 2.0,
            ["lossPctForward"] = lossPct,
            ["lossPctReverse"] = reverseLossPct,
            ["mbpsBidirectional"] = mbps,
            ["queueKiB"] = queueKiB,
            ["timeoutSeconds"] = timeoutSeconds,
            ["shaped"] = shaped,
            ["transportShape"] = transportShape,
            ["multiEndpoint"] = false,
            ["shaper"] = shaped ? "Lingran.FairBench shaper: UDP payload relay, forward random loss when loss-pct>0 and reverse random loss when reverse-loss-pct>0, byte-serialization bandwidth cap each direction, RTT/2 propagation each way, bounded in-system queue" : null,
            ["datagramLatencyDefinition"] = "per measured datagram: Stopwatch/QPC timestamp immediately after application socket receives the echoed datagram minus timestamp immediately before application socket send; includes client/server relay queueing, shaper delay/queue, echo turnaround and reverse path; nearest-rank p95 over measured datagrams",
            ["goodputDefinition"] = "SHA-256 verified delivered measured application payload bytes * 8 / seconds from timestamp just before the first measured datagram send to the later of the last measured datagram send and the last measured echo receive; excludes handshake, warmup datagrams, teardown and idle drain after the final receive",
            ["lossDefinition"] = "shaper forward random loss on UDP datagrams from relay client to server and optional independent reverse loss; queue overflow drops are counted separately by the shaper. Datagram loss of the relay protocol may be repaired by the upstream FEC/HARQ or left unrecovered; unrecovered loss makes delivery incomplete and valid=false.",
            ["pacingDefinition"] = sendRateMbps > 0 ? "application payload token schedule: payload bytes * 8 / sendRateMbps seconds from the first warmup datagram send; wire rate includes relay protocol, UDP/IP headers and all warmup traffic, so wire rate can exceed the application pacing rate" : "unpaced: application sends datagrams as fast as the socket accepts them",
        };

        var report = new Dictionary<string, object?>
        {
            ["kind"] = "lingran-fair-run",
            ["version"] = 1,
            ["label"] = label,
            ["arm"] = "udp-relay",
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
            ["upstream"] = upstreamInfo,
            ["runnerName"] = spec.Name,
            ["artifacts"] = new
            {
                runDir,
                shaperStatsPath = shaped && File.Exists(shaperStatsPath) ? shaperStatsPath : null,
                shaperLog = shaped ? Path.Combine(runDir, "shaper.log") : null,
                upstreamServerLog = serverLog,
                upstreamClientLog = clientLog,
            },
            ["arguments"] = Environment.GetCommandLineArgs(),
        };
        File.WriteAllText(outPath, JsonSerializer.Serialize(report, ReportJson));
        string goodputText = windowSeconds > 0 ? goodputMbps.ToString("F3", CultureInfo.InvariantCulture) : "n/a";
        string p95Text = latency is not null ? latency.P95Ms.ToString("F2", CultureInfo.InvariantCulture) : "n/a";
        string totalCpuText = cpuAvailable ? (totalCpu / measuredGiB).ToString("F2", CultureInfo.InvariantCulture) : "n/a";
        Console.WriteLine("FAIRBENCH_RESULT label=" + label + " arm=udp-relay valid=" + (valid ? "true" : "false")
            + " goodput_mbps=" + goodputText + " p95_ms=" + p95Text + " total_cpu_s_per_gib=" + totalCpuText + " out=" + outPath);
        Console.Out.Flush();
        return valid ? 0 : 1;
    }

    private static class NativeTimer
    {
        [DllImport("winmm.dll", EntryPoint = "timeBeginPeriod")]
        internal static extern uint TimeBeginPeriod(uint milliseconds);
        [DllImport("winmm.dll", EntryPoint = "timeEndPeriod")]
        internal static extern uint TimeEndPeriod(uint milliseconds);
    }
}
