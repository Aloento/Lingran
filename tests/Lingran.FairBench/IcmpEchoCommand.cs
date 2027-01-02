using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Lingran.FairBench;

public sealed class IcmpEchoConfigReport
{
    public string Command { get; set; } = "icmp-echo";
    public string Family { get; set; } = "ipv4";
    public string Target { get; set; } = "";
    public int Count { get; set; }
    public int SizeBytes { get; set; }
    public double IntervalMs { get; set; }
    public int TimeoutMs { get; set; }
    public long Seed { get; set; }
    public string Backend { get; set; } = "System.Net.NetworkInformation.Ping";
    public string PayloadDefinition { get; set; } = "Each echo request carries size deterministic PayloadGenerator(seed) bytes. Application bytes = matched reply payloads (ICMP/IP headers excluded). ExpectedPayloadSha256 is SHA-256 of count copies of the canonical payload; count=0 uses SHA-256 of the empty byte string.";
    public string RttDefinition { get; set; } = "RTT is Stopwatch elapsed time around Ping.SendPingAsync per matched reply, including API scheduling overhead; OS Ping.RoundtripTime is not used because loopback rounds to integer milliseconds.";
}

public sealed class IcmpEchoMetricsReport
{
    public int SentPackets { get; set; }
    public int RepliesReceived { get; set; }
    public int SuccessfulOsReplies { get; set; }
    public int MatchedReplies { get; set; }
    public int MismatchedReplies { get; set; }
    public int Timeouts { get; set; }
    public int PingErrors { get; set; }
    public double? EchoSuccessRate { get; set; }
    public double? LossRate { get; set; }
    public TrafficLatencySummary RttMs { get; set; } = new();
    public long AppPayloadBytesSent { get; set; }
    public long AppPayloadBytesMatched { get; set; }
    public double? GoodputMbps { get; set; }
    public double? PpsSent { get; set; }
    public double? PpsMatched { get; set; }
    public string ExpectedPayloadSha256 { get; set; } = "";
    public string? ReceivedPayloadSha256 { get; set; }
    public bool ExactPayloadSha256 { get; set; }
    public string ReorderObservability { get; set; } = "not_observable_with_System.Net.NetworkInformation.Ping";
    public string DuplicateObservability { get; set; } = "not_observable_with_System.Net.NetworkInformation.Ping";
    public string Accounting { get; set; } = "MatchedReplies requires successful ICMP echo status and a reply buffer byte-for-byte equal to the sent payload. exactPayloadSha256 requires every requested echo matched, zero mismatches, zero Ping errors and zero timeouts; incomplete data never reports exact=true or a received hash.";
}

public sealed class IcmpEchoReport
{
    public string SchemaVersion { get; set; } = "fair3-traffic-v1";
    public string Traffic { get; set; } = "icmp-echo";
    public string Family { get; set; } = "ipv4";
    public string Target { get; set; } = "";
    public string Entry { get; set; } = "local-socket";
    public string Status { get; set; } = "failed";
    public bool Success { get; set; }
    public double SuccessRate { get; set; }
    public bool Valid { get; set; }
    public string FailureClass { get; set; } = "";
    public string Failure { get; set; } = "";
    public string? BlockedReason { get; set; }
    public string StartedUtc { get; set; } = "";
    public string StoppedUtc { get; set; } = "";
    public double ElapsedSeconds { get; set; }
    public IcmpEchoConfigReport Config { get; set; } = new();
    public IcmpEchoMetricsReport Metrics { get; set; } = new();
    public TrafficLatencySummary LatencyMs { get; set; } = new();
    public TrafficCpuReport Cpu { get; set; } = new();
    public TrafficWireReport Wire { get; set; } = new();
    public Dictionary<string, object?>? Runner { get; set; }
    public List<string> Warnings { get; set; } = new();
}

public static class IcmpEchoCommand
{
    public static int Run(string[] args) => RunAsync(args).GetAwaiter().GetResult();

    private static async Task<int> RunAsync(string[] args)
    {
        var bag = new OptionBag(args, 0);
        bag.AllowOnly("--family", "--target", "--count", "--size", "--interval-ms", "--timeout-ms", "--seed", "--label", "--out", "--runner", "--upstream-dir", "--transport-shape", "--run-dir");
        string family = bag.String("--family", "ipv4").Trim().ToLowerInvariant();
        if (family is not ("ipv4" or "ipv6")) throw new ArgumentException("--family must be ipv4 or ipv6");
        string targetText = bag.Required("--target");
        if (!IPAddress.TryParse(targetText, out IPAddress? target) || target.AddressFamily != (family == "ipv4" ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6))
            throw new ArgumentException("--target must be an IP literal matching --family " + family);
        int count = bag.Int("--count", 10);
        int sizeBytes = bag.Int("--size", 64);
        double intervalMs = bag.Double("--interval-ms", 50);
        int timeoutMs = bag.Int("--timeout-ms", 1000);
        ulong seed = unchecked((ulong)bag.Long("--seed", 1));
        string label = bag.String("--label", "icmp-echo");
        string outPath = Path.GetFullPath(bag.Required("--out"));
        string? runnerPath = bag.Get("--runner") is { } runner ? Path.GetFullPath(runner) : null;
        string upstreamDir = Path.GetFullPath(bag.String("--upstream-dir", Path.Combine(Environment.CurrentDirectory, "tmp", "fair", "upstream")));
        string transportShape = bag.String("--transport-shape", "none").Trim().ToLowerInvariant();
        string runDir = Path.GetFullPath(bag.Get("--run-dir") ?? Path.Combine(Environment.CurrentDirectory, "tmp", "fair", "runs", TrafficReportJson.SafeFileName(label)));
        Directory.CreateDirectory(runDir);
        if (count < 0 || count > 1_000_000) throw new ArgumentException("--count must be in [0, 1000000]");
        if (sizeBytes < 0 || sizeBytes > 65500) throw new ArgumentException("--size must be in [0, 65500]");
        if (!(intervalMs >= 0) || !double.IsFinite(intervalMs)) throw new ArgumentException("--interval-ms must be finite and >= 0");
        if (timeoutMs < 1) throw new ArgumentException("--timeout-ms must be positive");
        if (transportShape != "none") throw new ArgumentException("--transport-shape must be none for icmp-echo: no shaper is attached to this traffic command; runner shaping must be declared in the runner spec");
        if (runnerPath is not null && transportShape != "none") throw new ArgumentException("icmp runner entry requires --transport-shape none");
        string startedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        string capabilityKey = family == "ipv4" ? "icmp4" : "icmp6";
        var config = new IcmpEchoConfigReport { Family = family, Target = targetText, Count = count, SizeBytes = sizeBytes, IntervalMs = intervalMs, TimeoutMs = timeoutMs, Seed = unchecked((long)seed) };
        RunnerSpec? spec = null;
        Dictionary<string, object?>? runnerEvidence = null;
        TrafficRunnerSession? session = null;
        string entry = runnerPath is null ? "local-socket" : "runner";
        if (runnerPath is not null)
        {
            spec = RunnerSpec.Load(runnerPath);
            var (capStatus, reason, capability) = RunnerFair3Validation.Evaluate(spec, capabilityKey);
            runnerEvidence = TrafficRunnerSession.BuildCapabilityEvidence(spec, runnerPath, capabilityKey, capStatus, reason, capability);
            if (capStatus != "ready")
            {
                var blockedReport = BuildReport(family, targetText, entry, startedUtc, Stopwatch.StartNew(), config, new IcmpEchoMetricsReport(), new TrafficCpuReport(), new TrafficWireReport { Available = false, Reason = "runner capability " + capStatus + ": " + reason }, runnerEvidence, capStatus, false, false, capStatus, reason, reason, Array.Empty<string>());
                TrafficReportJson.Write(outPath, blockedReport);
                Console.WriteLine("FAIR3_ICMP_ECHO status=" + capStatus + " reason=" + reason);
                return 3;
            }
            var placeholders = new PlaceholderMap();
            placeholders.Set("runDir", runDir.Replace('\\', '/'));
            placeholders.Set("upstreamDir", upstreamDir.Replace('\\', '/'));
            placeholders.Set("targetHost", target.ToString());
            placeholders.Set("seed", unchecked((long)seed).ToString(CultureInfo.InvariantCulture));
            placeholders.Set("count", count.ToString(CultureInfo.InvariantCulture));
            placeholders.Set("sizeBytes", sizeBytes.ToString(CultureInfo.InvariantCulture));
            try { session = await TrafficRunnerSession.StartAsync(spec, runnerPath, upstreamDir, runDir, placeholders).ConfigureAwait(false); }
            catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or IOException or System.ComponentModel.Win32Exception)
            {
                var failedReport = BuildReport(family, targetText, entry, startedUtc, Stopwatch.StartNew(), config, new IcmpEchoMetricsReport(), new TrafficCpuReport(), new TrafficWireReport(), runnerEvidence, "failed", false, false, "runnerStart", ex.Message, null, Array.Empty<string>());
                TrafficReportJson.Write(outPath, failedReport);
                return 1;
            }
        }
        Func<double> cpuSnapshot = () =>
        {
            Process current = Process.GetCurrentProcess();
            double value = current.TotalProcessorTime.TotalSeconds;
            if (session is not null) value += session.ChildrenCpuSeconds();
            return value;
        };
        double totalStart = cpuSnapshot();
        var clock = Stopwatch.StartNew();
        byte[] payload = new byte[sizeBytes];
        new PayloadGenerator(seed).Fill(payload);
        using var expectedHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var receivedHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        for (int i = 0; i < count; i++) expectedHash.AppendData(payload);
        byte[] expectedDigest = expectedHash.GetHashAndReset();
        int sent = 0, repliesReceived = 0, successfulOsReplies = 0, matchedReplies = 0, mismatchedReplies = 0, timeouts = 0, pingErrors = 0;
        long appBytesSent = 0, appBytesMatched = 0;
        var latencies = new List<double>();
        var errorMessages = new List<string>();
        bool blocked = false;
        string blockedReason = "";
        string failureClass = "", failure = "";
        double? windowCpuStart = null;
        double windowCpu = 0;
        long firstSendTick = 0, lastReplyTick = 0;
        var intervalClock = Stopwatch.StartNew();
        try
        {
            using var ping = new Ping();
            var options = new PingOptions(64, true);
            for (int i = 0; i < count; i++)
            {
                double sinceLast = i == 0 ? intervalMs : intervalClock.Elapsed.TotalMilliseconds;
                if (i > 0 && intervalMs > sinceLast) await Task.Delay(TimeSpan.FromMilliseconds(intervalMs - sinceLast)).ConfigureAwait(false);
                intervalClock.Restart();
                if (windowCpuStart is null) windowCpuStart = cpuSnapshot();
                long sendTick = Stopwatch.GetTimestamp();
                if (firstSendTick == 0) firstSendTick = sendTick;
                PingReply reply;
                try
                {
                    reply = await ping.SendPingAsync(targetText, timeoutMs, payload, options).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is PingException or SocketException or InvalidOperationException or PlatformNotSupportedException)
                {
                    pingErrors++;
                    string message = ex.GetType().Name + ": " + ex.GetBaseException().Message;
                    errorMessages.Add(message);
                    if (matchedReplies == 0 && IsCapabilityBlockedMessage(message))
                    {
                        blocked = true; blockedReason = message + " (family=" + family + ", target=" + targetText + ", base host Ping permission/protocol capability limitation; no raw-socket or permission bypass attempted)";
                        lastReplyTick = Stopwatch.GetTimestamp();
                        break;
                    }
                    continue;
                }
                sent++;
                appBytesSent += sizeBytes;
                lastReplyTick = Stopwatch.GetTimestamp();
                double rttMs = (Stopwatch.GetTimestamp() - sendTick) * 1000.0 / Stopwatch.Frequency;
                if (reply.Status == IPStatus.Success)
                {
                    repliesReceived++;
                    successfulOsReplies++;
                    byte[]? returned = reply.Buffer;
                    if (returned is not null && returned.Length == sizeBytes && returned.AsSpan().SequenceEqual(payload))
                    {
                        matchedReplies++;
                        appBytesMatched += sizeBytes;
                        latencies.Add(rttMs);
                        receivedHash.AppendData(returned);
                    }
                    else
                    {
                        mismatchedReplies++;
                    }
                }
                else if (reply.Status == IPStatus.TimedOut)
                {
                    timeouts++;
                }
                else
                {
                    pingErrors++;
                    errorMessages.Add("PingReply status " + reply.Status);
                }
            }
            if (windowCpuStart is double startCpu) windowCpu = Math.Max(0, cpuSnapshot() - startCpu);
        }
        catch (Exception ex) when (ex is PingException or SocketException or InvalidOperationException or PlatformNotSupportedException)
        {
            string message = ex.GetType().Name + ": " + ex.GetBaseException().Message;
            errorMessages.Add(message);
            if (IsCapabilityBlockedMessage(message))
            {
                blocked = true; blockedReason = message + " (family=" + family + ", target=" + targetText + ", base host Ping permission/protocol capability limitation; no raw-socket or permission bypass attempted)";
            }
            else
            {
                failureClass = "icmpError"; failure = message;
            }
        }
        double totalCpu = 0;
        if (session is not null)
        {
            totalCpu = Math.Max(0, cpuSnapshot() - totalStart);
            var finalEvidence = await session.StopAndCollectAsync().ConfigureAwait(false);
            if (runnerEvidence is not null) foreach (KeyValuePair<string, object?> pair in finalEvidence) runnerEvidence[pair.Key] = pair.Value;
            if (runnerEvidence is not null)
            {
                runnerEvidence["status"] = "ready";
                runnerEvidence["blockedReason"] = null;
                runnerEvidence["capability"] = new Dictionary<string, object?> { ["status"] = "ready", ["reason"] = "" };
            }
            if (finalEvidence.TryGetValue("missingRequiredObservations", out object? m) && m is List<string> missing && missing.Count > 0)
            { if (failure.Length == 0) failure = "required observations/stats missing: " + string.Join(",", missing); failureClass = "runnerEvidence"; }
            session.Dispose();
        }
        else
        {
            totalCpu = Math.Max(0, cpuSnapshot() - totalStart);
        }
        bool exact = !blocked && sent == count && matchedReplies == count && mismatchedReplies == 0 && pingErrors == 0 && timeouts == 0;
        string? receivedDigestHex = exact ? TrafficMath.Hex(receivedHash.GetHashAndReset()) : null;
        if (!exact) receivedHash.GetHashAndReset();
        double elapsed = Math.Max(clock.Elapsed.TotalSeconds, 1e-9);
        double? successRate = count > 0 ? matchedReplies / (double)count : null;
        double? lossRate = count > 0 ? (count - matchedReplies) / (double)count : null;
        double windowSeconds = firstSendTick > 0 && lastReplyTick > firstSendTick ? (lastReplyTick - firstSendTick) / (double)Stopwatch.Frequency : 0;
        double? goodputMbps = windowSeconds > 0 ? appBytesMatched * 8.0 / windowSeconds / 1e6 : null;
        var latency = TrafficMath.Summarize(latencies);
        var metrics = new IcmpEchoMetricsReport
        {
            SentPackets = sent, RepliesReceived = repliesReceived, SuccessfulOsReplies = successfulOsReplies,
            MatchedReplies = matchedReplies, MismatchedReplies = mismatchedReplies, Timeouts = timeouts, PingErrors = pingErrors,
            EchoSuccessRate = successRate, LossRate = lossRate, RttMs = latency,
            AppPayloadBytesSent = appBytesSent, AppPayloadBytesMatched = appBytesMatched,
            GoodputMbps = goodputMbps,
            PpsSent = sent / elapsed, PpsMatched = matchedReplies / elapsed,
            ExpectedPayloadSha256 = TrafficMath.Hex(expectedDigest), ReceivedPayloadSha256 = exact ? receivedDigestHex : null, ExactPayloadSha256 = exact,
        };
        var cpuReport = new TrafficCpuReport
        {
            TotalCpuSeconds = totalCpu, MeasuredWindowCpuSeconds = windowCpu,
            CpuSecondsPerDeliveredGiB = windowCpu > 0 && appBytesMatched > 0 ? windowCpu / (appBytesMatched / 1073741824.0) : null,
            CpuSecondsPerOfferedGiB = windowCpu > 0 && appBytesSent > 0 ? windowCpu / (appBytesSent / 1073741824.0) : null,
            Components = new List<string> { entry == "runner" ? "bench-process+runner-children (see runner evidence)" : "bench-process (System.Net.NetworkInformation.Ping; OS ICMP worker CPU outside process is not included)" },
            Accounting = "ICMP empty-echo control flow: CPU per payload GiB is dominated by per-ping OS/API overhead and payload size choices; it is reported for completeness, not throughput ranking. Measured window spans first echo send through last completion/timeout; total includes setup and runner stop prep.",
        };
        var wire = new TrafficWireReport
        {
            Available = false, Reason = "System.Net.NetworkInformation.Ping hides ICMP/IP header bytes and OS processing; wireBytes unavailable, only app payload bytes are reported",
            ApplicationPayloadBytesSent = appBytesSent, BenchHeaderBytesSent = 0, BenchDatagramBytesSent = appBytesSent,
        };
        string status; bool success; bool valid;
        if (blocked)
        {
            status = "blocked"; success = false; valid = false; failureClass = "blocked"; failure = blockedReason;
        }
        else if (failure.Length > 0 || (pingErrors > 0 && matchedReplies + repliesReceived == 0))
        {
            status = "failed"; success = false; valid = false;
            if (failureClass.Length == 0) failureClass = pingErrors > 0 ? "icmpError" : "runnerEvidence";
            if (failure.Length == 0) failure = errorMessages.Count > 0 ? string.Join("; ", errorMessages.Distinct()) : "ICMP echo failed";
        }
        else
        {
            success = true; valid = mismatchedReplies == 0 && pingErrors == 0;
            status = valid ? "completed" : "invalid";
            if (pingErrors > 0 && errorMessages.Count > 0) { failureClass = "icmpError"; failure = string.Join("; ", errorMessages.Distinct()); }
        }
        var report = BuildReport(family, targetText, entry, startedUtc, clock, config, metrics, cpuReport, wire, runnerEvidence, status, success, valid, failureClass, failure, blocked ? blockedReason : null, errorMessages);
        TrafficReportJson.Write(outPath, report);
        Console.WriteLine("FAIR3_ICMP_ECHO status=" + status + " matched=" + matchedReplies + "/" + count + " out=" + outPath);
        return status == "completed" ? 0 : status == "blocked" ? 3 : 1;
    }

    /// <summary>Classifies OS Ping capability limitations (permissions/protocol unsupported) as blocked; transient network errors remain failures. No bypass is attempted.</summary>
    public static bool IsCapabilityBlockedMessage(string message)
    {
        string lower = (message ?? "").ToLowerInvariant();
        return lower.Contains("permission") || lower.Contains("access") || lower.Contains("privilege") || lower.Contains("elevat")
            || lower.Contains("not permitted") || lower.Contains("not supported") || lower.Contains("no such device")
            || lower.Contains("requires") || lower.Contains("capability");
    }


    private static IcmpEchoReport BuildReport(string family, string target, string entry, string startedUtc, Stopwatch clock, IcmpEchoConfigReport config,
        IcmpEchoMetricsReport metrics, TrafficCpuReport cpu, TrafficWireReport wire, Dictionary<string, object?>? runner,
        string status, bool success, bool valid, string failureClass, string failure, string? blockedReason, IReadOnlyList<string> errors)
    {
        config.Family = family; config.Target = target;
        var report = new IcmpEchoReport
        {
            Family = family, Target = target, Entry = entry, Status = status, Success = success, SuccessRate = success ? 1 : 0, Valid = valid,
            FailureClass = failureClass, Failure = failure, BlockedReason = blockedReason, StartedUtc = startedUtc,
            StoppedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture), ElapsedSeconds = clock.Elapsed.TotalSeconds,
            Config = config, Metrics = metrics, LatencyMs = metrics.RttMs, Cpu = cpu, Wire = wire, Runner = runner,
        };
        foreach (string error in errors) report.Warnings.Add(error);
        return report;
    }
}
