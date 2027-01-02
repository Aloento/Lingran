using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using Lingran.FairBench;

namespace Lingran.FairBench.Tests;

public sealed class Fair3TrafficTests
{
    [Fact]
    public void TrafficPacketCodec_HeaderLayoutRoundTripAndEchoReply()
    {
        byte[] payload = Enumerable.Range(0, 37).Select(i => (byte)(i * 7 + 3)).ToArray();
        var original = new TrafficHeader(TrafficPacketCodec.KindEchoRequest, TrafficPacketCodec.DirectionClient, 0x11223344u, (ushort)payload.Length, 0x0102030405060708L, 0xA1B2C3D4E5F60718UL);
        byte[] packet = TrafficPacketCodec.BuildPacket(original, payload);
        Assert.Equal(32 + payload.Length, packet.Length);
        Assert.Equal(0x314E5254u, BitConverter.ToUInt32(packet, 0));
        Assert.Equal((byte)1, packet[4]);
        Assert.Equal(TrafficPacketCodec.KindEchoRequest, packet[5]);
        Assert.Equal(TrafficPacketCodec.DirectionClient, packet[6]);
        Assert.Equal(0x11223344u, BitConverter.ToUInt32(packet, 8));
        Assert.Equal((ushort)payload.Length, BitConverter.ToUInt16(packet, 12));
        Assert.Equal(0x0102030405060708L, BitConverter.ToInt64(packet, 16));
        Assert.Equal(0xA1B2C3D4E5F60718UL, BitConverter.ToUInt64(packet, 24));
        Assert.True(TrafficPacketCodec.TryParseHeader(packet, out TrafficHeader parsed));
        Assert.Equal(original, parsed);
        Assert.Equal(payload, packet.AsSpan(32).ToArray());

        Span<byte> reply = packet.AsSpan();
        TrafficPacketCodec.RewriteAsEchoReply(reply);
        Assert.True(TrafficPacketCodec.TryParseHeader(reply, out TrafficHeader replied));
        Assert.Equal(TrafficPacketCodec.KindEchoReply, replied.Kind);
        Assert.Equal(TrafficPacketCodec.DirectionClient, replied.Direction);
        Assert.Equal(original.Sequence, replied.Sequence);
        Assert.Equal(original.SendTicks, replied.SendTicks);
        Assert.Equal(payload, reply[32..].ToArray());

        byte[] badMagic = packet.ToArray(); badMagic[0] ^= 0xFF;
        Assert.False(TrafficPacketCodec.TryParseHeader(badMagic, out _));
        byte[] truncated = packet[..31];
        Assert.False(TrafficPacketCodec.TryParseHeader(truncated, out _));
        byte[] wrongLength = packet.ToArray(); BitConverter.GetBytes((ushort)(payload.Length + 1)).CopyTo(wrongLength, 12);
        Assert.True(TrafficPacketCodec.TryParseHeader(wrongLength, out TrafficHeader wrongHeader));
        Assert.Equal((ushort)(payload.Length + 1), wrongHeader.PayloadLength);
        Assert.Throws<ArgumentException>(() => TrafficPacketCodec.RewriteAsEchoReply(wrongLength));
    }

    [Fact]
    public void TrafficPayloadPlan_IsDeterministicWithVariableLastDatagramAndZeroBoundary()
    {
        var plan = new TrafficPayloadPlan(5, 4, 16);
        Assert.Equal(4, plan.Datagrams);
        Assert.Equal(64, plan.TotalPayloadBytes);
        Assert.Equal([16, 16, 16, 16], Enumerable.Range(0, 4).Select(plan.PayloadLength).ToArray());
        byte[] canonical = new byte[64];
        new PayloadGenerator(5).Fill(canonical);
        Assert.Equal(canonical, plan.Payload);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(canonical)).ToLowerInvariant(), TrafficMath.Hex(plan.Sha256));

        var partial = new TrafficPayloadPlan(5, 4, 16, 50);
        Assert.Equal(50, partial.TotalPayloadBytes);
        Assert.Equal([16, 16, 16, 2], Enumerable.Range(0, 4).Select(partial.PayloadLength).ToArray());
        Assert.Equal(canonical.AsSpan(0, 50).ToArray(), partial.Payload);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(canonical.AsSpan(0, 50))).ToLowerInvariant(), TrafficMath.Hex(partial.Sha256));
        Assert.NotEqual(plan.Sha256, new TrafficPayloadPlan(6, 4, 16).Sha256);

        var empty = new TrafficPayloadPlan(5, 0, 0);
        Assert.Equal(0, empty.TotalPayloadBytes);
        Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", TrafficMath.Hex(empty.Sha256));
        var boundary = new TrafficDirectionTracker("empty", empty, 0, "rtt", "test", false);
        var report = boundary.Finalize(1.0);
        Assert.Equal(0, report.ExpectedDatagrams);
        Assert.Equal(0, report.DeliveredAppBytes);
        Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", report.ExpectedPayloadSha256);
        Assert.Equal(report.ExpectedPayloadSha256, report.ReceivedPayloadSha256);
        Assert.True(report.ExactPayloadSha256);
        Assert.Null(report.GoodputMbps);
        Assert.Null(report.DeliveryRate);
    }

    [Fact]
    public void TrafficDirectionTracker_ExactShaOnlyWhenCompleteAndClean()
    {
        var plan = new TrafficPayloadPlan(11, 4, 8);
        var tracker = new TrafficDirectionTracker("forward", plan, 1, "one-way", "same-host-test", false);
        for (int i = 0; i < 4; i++) tracker.RecordSent(i, 1000 + i * 100);
        Assert.Equal(TrafficValidation.Delivered, tracker.RecordReceived(1, plan.PayloadFor(1), 1100, 1500, out _));
        Assert.Equal(TrafficValidation.Delivered, tracker.RecordReceived(2, plan.PayloadFor(2), 1200, 1600, out _));
        Assert.Equal(TrafficValidation.Delivered, tracker.RecordReceived(3, plan.PayloadFor(3), 1300, 1700, out _));
        Assert.Equal(TrafficValidation.Delivered, tracker.RecordReceived(0, plan.PayloadFor(0), 1000, 1800, out _));
        Assert.Equal(TrafficValidation.Duplicate, tracker.RecordReceived(2, plan.PayloadFor(2), 1200, 1900, out _));
        var report = tracker.Finalize(2.0);
        Assert.True(report.ExactPayloadSha256);
        Assert.Equal(report.ExpectedPayloadSha256, report.ReceivedPayloadSha256);
        Assert.Equal(4, report.UniqueValidDatagrams);
        Assert.Equal(0, report.MissingDatagrams);
        Assert.Equal(1, report.DuplicateDatagrams);
        Assert.Equal(0, report.CorruptDatagrams);
        Assert.Equal(0, report.UnknownDatagrams);
        Assert.Equal(1, report.OutOfOrderDatagrams);
        Assert.Equal(3, report.MeasuredDatagrams);
        Assert.Equal(24, report.MeasuredDeliveredAppBytes);
        Assert.Equal(32, report.DeliveredAppBytes);
        Assert.Equal(4 * 32, report.BenchHeaderBytesSent);
        Assert.Equal(4 * (32 + 8), report.BenchDatagramBytesSent);
        Assert.Equal(1.0, report.DeliveryRate);
        Assert.NotNull(report.GoodputMbps);
        Assert.True(report.GoodputMbps > 0);
        Assert.Equal(3, report.LatencyMs.Samples);
        Assert.Throws<InvalidOperationException>(() => tracker.Finalize(2.0));
    }

    [Fact]
    public void TrafficDirectionTracker_MissingCorruptUnknownAndOutOfOrderNeverFakeExact()
    {
        var plan = new TrafficPayloadPlan(3, 3, 4);
        var missingTracker = new TrafficDirectionTracker("forward", plan, 0, "one-way", "test", false);
        for (int i = 0; i < 3; i++) missingTracker.RecordSent(i, 100);
        missingTracker.RecordReceived(2, plan.PayloadFor(2), 100, 200, out _);
        missingTracker.RecordReceived(1, plan.PayloadFor(1), 100, 210, out _);
        var missing = missingTracker.Finalize(1);
        Assert.False(missing.ExactPayloadSha256);
        Assert.Null(missing.ReceivedPayloadSha256);
        Assert.Equal(1, missing.MissingDatagrams);
        Assert.Equal(1, missing.OutOfOrderDatagrams);
        Assert.Equal(TrafficMath.Hex(plan.Sha256), missing.ExpectedPayloadSha256);

        var corruptTracker = new TrafficDirectionTracker("forward", plan, 0, "one-way", "test", false);
        for (int i = 0; i < 3; i++) corruptTracker.RecordSent(i, 100);
        for (int i = 0; i < 3; i++) corruptTracker.RecordReceived(i, plan.PayloadFor(i), 100, 200, out _);
        byte[] wrong = plan.PayloadFor(1).ToArray(); wrong[0] ^= 0x01;
        Assert.Equal(TrafficValidation.Corrupt, corruptTracker.RecordReceived(1, wrong, 100, 200, out _));
        Assert.Equal(TrafficValidation.Corrupt, corruptTracker.RecordMalformed());
        Assert.Equal(TrafficValidation.Unknown, corruptTracker.RecordReceived(99, plan.PayloadFor(0), 100, 200, out _));
        var corrupt = corruptTracker.Finalize(1);
        Assert.False(corrupt.ExactPayloadSha256);
        Assert.Null(corrupt.ReceivedPayloadSha256);
        Assert.Equal(2, corrupt.CorruptDatagrams);
        Assert.Equal(1, corrupt.UnknownDatagrams);
        Assert.Equal(3, corrupt.UniqueValidDatagrams);

        var unsentTracker = new TrafficDirectionTracker("forward", plan, 0, "one-way", "test", false);
        unsentTracker.RecordSent(0, 100); unsentTracker.RecordSent(1, 100);
        unsentTracker.RecordReceived(0, plan.PayloadFor(0), 100, 200, out _);
        unsentTracker.RecordReceived(1, plan.PayloadFor(1), 100, 200, out _);
        Assert.False(unsentTracker.Finalize(1).ExactPayloadSha256);
    }

    [Fact]
    public void RunnerFair3Validation_DistinguishesBlockedNotRunAndReady()
    {
        var blocked = new RunnerSpec { Fair3 = new RunnerFair3 { Entry = "x", BaseCommit = "abc", Capabilities = new Dictionary<string, RunnerTrafficCapability>(StringComparer.OrdinalIgnoreCase) { ["udp-echo"] = new() { Status = "blocked", Reason = "not wired" } } } };
        var blockedResult = RunnerFair3Validation.Evaluate(blocked, "udp-echo");
        Assert.Equal("blocked", blockedResult.Status);
        Assert.Equal("not wired", blockedResult.Reason);
        var missing = RunnerFair3Validation.Evaluate(blocked, "udp-stream");
        Assert.Equal("blocked", missing.Status);
        Assert.Contains("udp-stream", missing.Reason);
        var noFair3 = RunnerFair3Validation.Evaluate(new RunnerSpec(), "icmp4");
        Assert.Equal("blocked", noFair3.Status);
        Assert.Contains("fair3", noFair3.Reason);
        var notRun = new RunnerSpec { Fair3 = new RunnerFair3 { Capabilities = new Dictionary<string, RunnerTrafficCapability>(StringComparer.OrdinalIgnoreCase) { ["icmp6"] = new() { Status = "not_run", Reason = "no window" } } } };
        var notRunResult = RunnerFair3Validation.Evaluate(notRun, "icmp6");
        Assert.Equal("not_run", notRunResult.Status);
        Assert.Equal("no window", notRunResult.Reason);
        var ready = new RunnerSpec { Fair3 = new RunnerFair3 { Capabilities = new Dictionary<string, RunnerTrafficCapability>(StringComparer.OrdinalIgnoreCase) { ["UDP-ECHO"] = new() { Status = " Ready ", Reason = "" } } } };
        Assert.Equal("ready", RunnerFair3Validation.Evaluate(ready, "udp-echo").Status);

        string dir = NewTempDir("runner-validation");
        try
        {
            string path = Path.Combine(dir, "invalid.json");
            File.WriteAllText(path, "{\"server\":{\"exe\":\"s\"},\"client\":{\"exe\":\"c\"},\"socks5\":{\"port\":\"1\"},\"fair3\":{\"capabilities\":{\"udp-echo\":{\"status\":\"supported\"}}}}");
            Assert.Throws<ArgumentException>(() => RunnerSpec.Load(path));
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public void CommittedFair3Templates_LoadAndDeclareAllCapabilitiesBlocked()
    {
        string examples = Path.Combine(RepoRoot(), "tests", "Lingran.FairBench", "examples");
        foreach (string file in new[] { "fair3.product-cli-serverhost.global-tun.template.runner.json", "fair3.tls-tcp.linux-arm64.template.runner.json" })
        {
            RunnerSpec spec = RunnerSpec.Load(Path.Combine(examples, file));
            Assert.NotNull(spec.Fair3);
            Assert.Equal("f45ee3ddb03806dd71dbd68e8ca6edd38de86145", spec.Fair3!.BaseCommit);
            Assert.False(string.IsNullOrWhiteSpace(spec.Fair3.Entry));
            Assert.False(string.IsNullOrWhiteSpace(spec.Fair3.Scope));
            Assert.Equal(4, spec.Fair3.Capabilities.Count);
            foreach (string key in new[] { "udp-echo", "udp-stream", "icmp4", "icmp6" })
            {
                Assert.True(spec.Fair3.Capabilities.TryGetValue(key, out var capability), file + " missing " + key);
                Assert.Equal("blocked", capability!.Status);
                Assert.False(string.IsNullOrWhiteSpace(capability.Reason));
                Assert.Contains("f45ee3dd", capability.Reason);
            }
        }
        RunnerSpec product = RunnerSpec.Load(Path.Combine(examples, "fair3.product-cli-serverhost.global-tun.template.runner.json"));
        RunnerSpec tls = RunnerSpec.Load(Path.Combine(examples, "fair3.tls-tcp.linux-arm64.template.runner.json"));
        Assert.Equal("product-cli-serverhost-global-tun", product.Fair3!.Entry);
        Assert.Equal("tls-tcp", tls.Fair3!.Entry);
        Assert.Equal("product/server/Lingran.ServerHost", product.Server.Exe);
        Assert.Equal("server/Lingran.ServerHost", tls.Server.Exe);
        Assert.Equal(2, tls.Files.Count);
    }

    [Fact]
    public async Task UdpBench_BlockedRunnerTemplates_ExitThreeWithoutLaunching()
    {
        string dir = NewTempDir("blocked-runner");
        try
        {
            string bench = LocateBenchDll();
            string examples = Path.Combine(RepoRoot(), "tests", "Lingran.FairBench", "examples");
            string[] udpArgs = ["udp-bench", "--mode", "echo", "--runner", Path.Combine(examples, "fair3.product-cli-serverhost.global-tun.template.runner.json"), "--upstream-dir", Path.Combine(dir, "missing-product"), "--transport-shape", "none", "--out", Path.Combine(dir, "udp.json"), "--run-dir", Path.Combine(dir, "run-udp")];
            var udp = await RunBenchAsync(bench, udpArgs);
            Assert.True(udp.Exit == 3, udp.Stdout + udp.Stderr);
            using (JsonDocument doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "udp.json"))))
            {
                JsonElement root = doc.RootElement;
                Assert.Equal("blocked", root.GetProperty("status").GetString());
                Assert.False(root.GetProperty("valid").GetBoolean());
                Assert.Equal("udp-echo", root.GetProperty("traffic").GetString());
                Assert.Equal("blocked", root.GetProperty("failureClass").GetString());
                Assert.Contains("f45ee3dd", root.GetProperty("blockedReason").GetString());
                Assert.Equal("blocked", root.GetProperty("runner").GetProperty("status").GetString());
                Assert.True(root.GetProperty("runner").GetProperty("blocked").GetBoolean());
                Assert.False(root.GetProperty("runner").TryGetProperty("runnerAux", out _));
                Assert.Equal("product-cli-serverhost-global-tun", root.GetProperty("runner").GetProperty("entry").GetString());
                Assert.False(root.GetProperty("application").GetProperty("exactPayloadSha256").GetBoolean());
            }
            string[] icmpArgs = ["icmp-echo", "--family", "ipv4", "--target", "127.0.0.1", "--count", "5", "--runner", Path.Combine(examples, "fair3.tls-tcp.linux-arm64.template.runner.json"), "--upstream-dir", Path.Combine(dir, "missing-t1"), "--transport-shape", "none", "--out", Path.Combine(dir, "icmp.json"), "--run-dir", Path.Combine(dir, "run-icmp")];
            var icmp = await RunBenchAsync(bench, icmpArgs);
            Assert.True(icmp.Exit == 3, icmp.Stdout + icmp.Stderr);
            using (JsonDocument doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "icmp.json"))))
            {
                JsonElement root = doc.RootElement;
                Assert.Equal("blocked", root.GetProperty("status").GetString());
                Assert.Equal("blocked", root.GetProperty("failureClass").GetString());
                Assert.False(root.GetProperty("valid").GetBoolean());
                Assert.Equal(0, root.GetProperty("metrics").GetProperty("sentPackets").GetInt64());
                Assert.False(root.GetProperty("metrics").GetProperty("exactPayloadSha256").GetBoolean());
                Assert.Contains("ICMPv4", root.GetProperty("blockedReason").GetString());
                Assert.Equal("tls-tcp", root.GetProperty("runner").GetProperty("entry").GetString());
                Assert.True(root.GetProperty("runner").GetProperty("blocked").GetBoolean());
            }
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public async Task UdpBench_LocalEchoPaced_CompletesExactShaAndMetrics()
    {
        string dir = NewTempDir("local-echo");
        try
        {
            string bench = LocateBenchDll();
            string outPath = Path.Combine(dir, "echo.json");
            var run = await RunBenchAsync(bench, ["udp-bench", "--mode", "echo", "--local-loopback", "--datagrams", "1000", "--warmup-datagrams", "100", "--datagram-bytes", "1000", "--seed", "3", "--send-rate-mbps", "20", "--drain-ms", "1000", "--timeout-seconds", "20", "--label", "test-local-echo", "--out", outPath, "--run-dir", Path.Combine(dir, "run")]);
            Assert.True(run.Exit == 0, run.Stdout + run.Stderr);
            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(outPath));
            JsonElement root = doc.RootElement;
            Assert.Equal("completed", root.GetProperty("status").GetString());
            Assert.True(root.GetProperty("valid").GetBoolean());
            Assert.Equal("local-loopback", root.GetProperty("entry").GetString());
            JsonElement app = root.GetProperty("application");
            Assert.True(app.GetProperty("exactPayloadSha256").GetBoolean());
            Assert.True(app.GetProperty("allDirectionsExactPayloadSha256").GetBoolean());
            Assert.Equal(1_000_000, app.GetProperty("deliveredPayloadBytes").GetInt64());
            Assert.Equal(900_000, app.GetProperty("measuredDeliveredAppBytes").GetInt64());
            var plan = new TrafficPayloadPlan(3, 1000, 1000);
            string expectedHash = TrafficMath.Hex(plan.Sha256);
            Assert.Equal(expectedHash, app.GetProperty("receivedPayloadSha256").GetString());
            JsonElement echo = root.GetProperty("directions").GetProperty("echo");
            Assert.Equal(1000, echo.GetProperty("uniqueValidDatagrams").GetInt32());
            Assert.Equal(0, echo.GetProperty("missingDatagrams").GetInt32());
            Assert.Equal(0, echo.GetProperty("corruptDatagrams").GetInt32());
            Assert.Equal("rtt", echo.GetProperty("latencyKind").GetString());
            Assert.False(echo.GetProperty("crossHostLatencyValid").GetBoolean());
            Assert.True(echo.GetProperty("latencyMs").GetProperty("p95Ms").GetDouble() > 0);
            Assert.False(root.GetProperty("wire").GetProperty("available").GetBoolean());
            Assert.True(root.GetProperty("cpu").GetProperty("totalCpuSeconds").GetDouble() > 0);
            Assert.True(root.GetProperty("cpu").GetProperty("cpuSecondsPerDeliveredGiB").GetDouble() > 0);
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public async Task UdpBench_LocalBidirectionalStreamPaced_ExactBothDirectionsAndDistinctSeeds()
    {
        string dir = NewTempDir("local-bidir");
        try
        {
            string bench = LocateBenchDll();
            string outPath = Path.Combine(dir, "bidir.json");
            var run = await RunBenchAsync(bench, ["udp-bench", "--mode", "stream", "--bidirectional", "--local-loopback", "--datagrams", "80", "--warmup-datagrams", "8", "--datagram-bytes", "512", "--seed", "7", "--send-rate-mbps", "5", "--drain-ms", "1500", "--timeout-seconds", "20", "--label", "test-local-bidir", "--out", outPath, "--run-dir", Path.Combine(dir, "run")]);
            Assert.True(run.Exit == 0, run.Stdout + run.Stderr);
            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(outPath));
            JsonElement root = doc.RootElement;
            Assert.Equal("completed", root.GetProperty("status").GetString());
            Assert.True(root.GetProperty("valid").GetBoolean());
            Assert.Equal("stream", root.GetProperty("mode").GetString());
            Assert.True(root.GetProperty("bidirectional").GetBoolean());
            JsonElement app = root.GetProperty("application");
            Assert.True(app.GetProperty("allDirectionsExactPayloadSha256").GetBoolean());
            Assert.Equal(81_920, app.GetProperty("deliveredPayloadBytes").GetInt64());
            JsonElement forward = root.GetProperty("directions").GetProperty("forward");
            JsonElement reverse = root.GetProperty("directions").GetProperty("reverse");
            Assert.True(forward.GetProperty("exactPayloadSha256").GetBoolean());
            Assert.True(reverse.GetProperty("exactPayloadSha256").GetBoolean());
            Assert.Equal(80, forward.GetProperty("uniqueValidDatagrams").GetInt32());
            Assert.Equal(80, reverse.GetProperty("uniqueValidDatagrams").GetInt32());
            Assert.Equal(0, forward.GetProperty("corruptDatagrams").GetInt32());
            Assert.Equal(0, reverse.GetProperty("corruptDatagrams").GetInt32());
            Assert.Equal("one-way", forward.GetProperty("latencyKind").GetString());
            Assert.Equal("same-host-stopwatch-monotonic", forward.GetProperty("latencyClockDomain").GetString());
            Assert.False(forward.GetProperty("crossHostLatencyValid").GetBoolean());
            Assert.False(reverse.GetProperty("crossHostLatencyValid").GetBoolean());
            Assert.NotEqual(forward.GetProperty("expectedPayloadSha256").GetString(), reverse.GetProperty("expectedPayloadSha256").GetString());
            Assert.Equal(forward.GetProperty("expectedPayloadSha256").GetString(), forward.GetProperty("receivedPayloadSha256").GetString());
            Assert.Equal(reverse.GetProperty("expectedPayloadSha256").GetString(), reverse.GetProperty("receivedPayloadSha256").GetString());
            Assert.Equal(72, forward.GetProperty("measuredDatagrams").GetInt32());
            Assert.True(forward.GetProperty("latencyMs").GetProperty("p95Ms").GetDouble() >= 0);
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public async Task UdpBench_ExternalPeerEcho_CompletesExactSha()
    {
        string dir = NewTempDir("external-peer");
        Process? peer = null;
        try
        {
            string bench = LocateBenchDll();
            string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
            var startInfo = new ProcessStartInfo(host)
            {
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true, CreateNoWindow = true,
            };
            startInfo.ArgumentList.Add(bench);
            foreach (string arg in new[] { "udp-peer", "--listen", "127.0.0.1:0", "--mode", "echo", "--stats", Path.Combine(dir, "peer-stats.json") }) startInfo.ArgumentList.Add(arg);
            peer = Process.Start(startInfo) ?? throw new InvalidOperationException("failed to start udp-peer");
            string ready = await ReadLineWithTimeoutAsync(peer.StandardOutput, 15000);
            Assert.StartsWith("UDP_PEER_READY mode=echo", ready);
            int port = int.Parse(ready.Split("port=")[1].Trim());
            string outPath = Path.Combine(dir, "echo.json");
            var run = await RunBenchAsync(bench, ["udp-bench", "--mode", "echo", "--target", "127.0.0.1:" + port, "--datagrams", "60", "--warmup-datagrams", "6", "--datagram-bytes", "512", "--seed", "9", "--send-rate-mbps", "5", "--drain-ms", "700", "--timeout-seconds", "20", "--label", "test-external-echo", "--out", outPath, "--run-dir", Path.Combine(dir, "run")]);
            Assert.True(run.Exit == 0, run.Stdout + run.Stderr);
            using (JsonDocument doc = JsonDocument.Parse(File.ReadAllText(outPath)))
            {
                JsonElement root = doc.RootElement;
                Assert.Equal("completed", root.GetProperty("status").GetString());
                Assert.True(root.GetProperty("valid").GetBoolean());
                Assert.Equal("target", root.GetProperty("entry").GetString());
                Assert.True(root.GetProperty("application").GetProperty("exactPayloadSha256").GetBoolean());
                Assert.Equal(30_720, root.GetProperty("application").GetProperty("deliveredPayloadBytes").GetInt64());
                Assert.Equal("rtt", root.GetProperty("directions").GetProperty("echo").GetProperty("latencyKind").GetString());
                Assert.True(root.GetProperty("directions").GetProperty("echo").GetProperty("crossHostLatencyValid").GetBoolean());
            }
            peer.StandardInput.WriteLine("stop");
            peer.StandardInput.Flush();
            Assert.True(peer.WaitForExit(5000), "udp-peer did not stop after stdin line");
            Assert.Equal(0, peer.ExitCode);
            Assert.True(File.Exists(Path.Combine(dir, "peer-stats.json")));
            using (JsonDocument peerDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "peer-stats.json"))))
            {
                Assert.Equal(60, peerDoc.RootElement.GetProperty("echoed").GetInt64());
                Assert.Equal(60, peerDoc.RootElement.GetProperty("receivedValid").GetInt64());
                Assert.Equal(0, peerDoc.RootElement.GetProperty("corrupt").GetInt64());
            }
        }
        finally
        {
            if (peer is not null)
            {
                try { if (!peer.HasExited) peer.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                peer.Dispose();
            }
            TryDelete(dir);
        }
    }

    [Fact]
    public async Task IcmpEcho_LocalLoopback_CompletesExactForBothFamiliesOrReportsExplicitBlocked()
    {
        string dir = NewTempDir("icmp-local");
        try
        {
            string bench = LocateBenchDll();
            byte[] payload = new byte[64];
            new PayloadGenerator(2).Fill(payload);
            using var expected = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            for (int i = 0; i < 6; i++) expected.AppendData(payload);
            string expectedHash = TrafficMath.Hex(expected.GetHashAndReset());
            foreach ((string family, string target) in new[] { ("ipv4", "127.0.0.1"), ("ipv6", "::1") })
            {
                string outPath = Path.Combine(dir, family + ".json");
                var run = await RunBenchAsync(bench, ["icmp-echo", "--family", family, "--target", target, "--count", "6", "--size", "64", "--interval-ms", "5", "--timeout-ms", "500", "--seed", "2", "--out", outPath, "--run-dir", Path.Combine(dir, "run-" + family)]);
                Assert.True(run.Exit is 0 or 3, family + ": " + run.Stdout + run.Stderr);
                using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(outPath));
                JsonElement root = doc.RootElement;
                Assert.Equal(family, root.GetProperty("family").GetString());
                Assert.Equal("local-socket", root.GetProperty("entry").GetString());
                if (run.Exit == 0)
                {
                    Assert.Equal("completed", root.GetProperty("status").GetString());
                    Assert.True(root.GetProperty("valid").GetBoolean());
                    JsonElement metrics = root.GetProperty("metrics");
                    Assert.Equal(6, metrics.GetProperty("matchedReplies").GetInt64());
                    Assert.Equal(6, metrics.GetProperty("sentPackets").GetInt64());
                    Assert.True(metrics.GetProperty("exactPayloadSha256").GetBoolean());
                    Assert.Equal(expectedHash, metrics.GetProperty("expectedPayloadSha256").GetString());
                    Assert.Equal(expectedHash, metrics.GetProperty("receivedPayloadSha256").GetString());
                    Assert.Equal(384, metrics.GetProperty("appPayloadBytesMatched").GetInt64());
                }
                else
                {
                    Assert.Equal("blocked", root.GetProperty("status").GetString());
                    Assert.Equal("blocked", root.GetProperty("failureClass").GetString());
                    Assert.False(root.GetProperty("valid").GetBoolean());
                    Assert.Contains(family, root.GetProperty("blockedReason").GetString());
                    Assert.Contains("no raw-socket", root.GetProperty("blockedReason").GetString());
                    Assert.Equal(0, root.GetProperty("metrics").GetProperty("matchedReplies").GetInt64());
                    Assert.False(root.GetProperty("metrics").GetProperty("exactPayloadSha256").GetBoolean());
                }
            }
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public void IcmpCapabilityClassifier_DistinguishesPermissionUnsupportedFromTransientErrors()
    {
        Assert.True(IcmpEchoCommand.IsCapabilityBlockedMessage("System.Net.NetworkInformation.PingException: An operation was attempted on a nonexistent network device. No such device"));
        Assert.True(IcmpEchoCommand.IsCapabilityBlockedMessage("System.Net.NetworkInformation.PingException: Operation not permitted"));
        Assert.True(IcmpEchoCommand.IsCapabilityBlockedMessage("System.Net.Sockets.SocketException: Permission denied"));
        Assert.True(IcmpEchoCommand.IsCapabilityBlockedMessage("System.Net.NetworkInformation.PingException: Protocol not supported"));
        Assert.True(IcmpEchoCommand.IsCapabilityBlockedMessage("System.Net.NetworkInformation.PingException: Access is denied"));
        Assert.True(IcmpEchoCommand.IsCapabilityBlockedMessage("Ping requires elevation"));
        Assert.False(IcmpEchoCommand.IsCapabilityBlockedMessage("No route to host"));
        Assert.False(IcmpEchoCommand.IsCapabilityBlockedMessage("Request timed out"));
        Assert.False(IcmpEchoCommand.IsCapabilityBlockedMessage("Network is unreachable"));
    }

    [Fact]
    public async Task UdpBench_ReadyRunner_EchoAdapterCollectsObservationsStatsEvidenceAndExactBytes()
    {
        string dir = NewTempDir("ready-runner");
        try
        {
            string bench = LocateBenchDll();
            string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
            int targetPort = AllocateUdpPort();
            string serverStats = Path.Combine(dir, "server-stats.json");
            string clientStats = Path.Combine(dir, "client-stats.json");
            var spec = new Dictionary<string, object?>
            {
                ["name"] = "synthetic-udp-peer-adapter-test",
                ["targetHost"] = "127.0.0.1",
                ["server"] = new Dictionary<string, object?>
                {
                    ["exe"] = host,
                    ["args"] = new[] { bench, "udp-peer", "--listen", "127.0.0.1:{targetPort}", "--mode", "echo", "--stats", serverStats },
                    ["readyLogs"] = new[] { "UDP_PEER_READY mode=echo host=127.0.0.1" },
                    ["readyTimeoutSeconds"] = 10,
                    ["stopLine"] = "stop",
                    ["stopTimeoutSeconds"] = 5,
                },
                ["client"] = new Dictionary<string, object?>
                {
                    ["exe"] = host,
                    ["args"] = new[] { bench, "udp-peer", "--listen", "127.0.0.1:0", "--mode", "sink", "--stats", clientStats },
                    ["readyLogs"] = new[] { "UDP_PEER_READY mode=sink" },
                    ["readyTimeoutSeconds"] = 10,
                    ["stopLine"] = "stop",
                    ["stopTimeoutSeconds"] = 5,
                },
                ["socks5"] = new Dictionary<string, object?> { ["host"] = "127.0.0.1", ["port"] = "{targetPort}" },
                ["observations"] = new Dictionary<string, object?>
                {
                    ["server"] = new[] { new Dictionary<string, object?> { ["name"] = "peerReady", ["pattern"] = "UDP_PEER_READY mode=echo", ["required"] = true } },
                    ["client"] = new[] { new Dictionary<string, object?> { ["name"] = "sinkReady", ["pattern"] = "UDP_PEER_READY mode=sink", ["required"] = true } },
                },
                ["stats"] = new Dictionary<string, object?>
                {
                    ["clientPath"] = clientStats,
                    ["serverPath"] = serverStats,
                    ["waitSeconds"] = 3,
                    ["fields"] = new Dictionary<string, object?> { ["serverReceived"] = "receivedValid", ["serverEchoed"] = "echoed", ["clientMode"] = "mode" },
                    ["requiredFields"] = new[] { "serverReceived", "serverEchoed" },
                },
                ["evidenceFiles"] = new[] { serverStats },
                ["fair3"] = new Dictionary<string, object?>
                {
                    ["entry"] = "synthetic-udp-peer-runner",
                    ["scope"] = "Adapter mechanics test only; not a product or carrier measurement.",
                    ["baseCommit"] = "test-only",
                    ["description"] = "Uses FairBench udp-peer as runner server/client to verify the ready runner lifecycle.",
                    ["capabilities"] = new Dictionary<string, object?>
                    {
                        ["udp-echo"] = new Dictionary<string, object?> { ["status"] = "ready", ["reason"] = "" },
                        ["udp-stream"] = new Dictionary<string, object?> { ["status"] = "not_run", ["reason"] = "runner adapter stream requires peer report channel" },
                        ["icmp4"] = new Dictionary<string, object?> { ["status"] = "blocked", ["reason"] = "not an ICMP entry" },
                        ["icmp6"] = new Dictionary<string, object?> { ["status"] = "blocked", ["reason"] = "not an ICMP entry" },
                    },
                    ["notes"] = new[] { "Synthetic adapter test fixture." },
                },
            };
            string specPath = Path.Combine(dir, "runner.json");
            File.WriteAllText(specPath, JsonSerializer.Serialize(spec));
            string outPath = Path.Combine(dir, "ready.json");
            string runDir = Path.Combine(dir, "run");
            var run = await RunBenchAsync(bench, ["udp-bench", "--mode", "echo", "--target", "127.0.0.1:" + targetPort, "--runner", specPath, "--upstream-dir", dir, "--transport-shape", "none", "--datagrams", "60", "--warmup-datagrams", "6", "--datagram-bytes", "512", "--seed", "11", "--send-rate-mbps", "5", "--drain-ms", "700", "--timeout-seconds", "20", "--label", "test-ready-runner", "--out", outPath, "--run-dir", runDir]);
            Assert.True(run.Exit == 0, run.Stdout + run.Stderr + (File.Exists(Path.Combine(runDir, "server.log")) ? File.ReadAllText(Path.Combine(runDir, "server.log")) : ""));
            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(outPath));
            JsonElement root = doc.RootElement;
            Assert.Equal("completed", root.GetProperty("status").GetString());
            Assert.True(root.GetProperty("valid").GetBoolean());
            Assert.True(root.GetProperty("application").GetProperty("exactPayloadSha256").GetBoolean());
            Assert.Equal(30_720, root.GetProperty("application").GetProperty("deliveredPayloadBytes").GetInt64());
            JsonElement runner = root.GetProperty("runner");
            Assert.Equal("ready", runner.GetProperty("status").GetString());
            Assert.Equal("synthetic-udp-peer-runner", runner.GetProperty("entry").GetString());
            Assert.Equal(1, runner.GetProperty("observations").GetProperty("server").GetArrayLength());
            Assert.Equal(1, runner.GetProperty("observations").GetProperty("client").GetArrayLength());
            Assert.Equal(0, runner.GetProperty("missingRequiredObservations").GetArrayLength());
            Assert.Equal(60, runner.GetProperty("stats").GetProperty("server").GetProperty("mapped").GetProperty("serverEchoed").GetInt64());
            Assert.Equal(60, runner.GetProperty("stats").GetProperty("server").GetProperty("mapped").GetProperty("serverReceived").GetInt64());
            Assert.Equal("sink", runner.GetProperty("stats").GetProperty("client").GetProperty("mapped").GetProperty("clientMode").GetString());
            Assert.Equal(0, runner.GetProperty("childExits").GetProperty("server").GetProperty("exitCode").GetInt32());
            Assert.Equal(0, runner.GetProperty("childExits").GetProperty("client").GetProperty("exitCode").GetInt32());
            Assert.True(runner.GetProperty("runnerAux").GetArrayLength() >= 0);
            Assert.Equal(1, runner.GetProperty("evidenceFiles").GetArrayLength());
            Assert.True(runner.GetProperty("evidenceFiles")[0].GetProperty("exists").GetBoolean());
            Assert.Contains("sha256", runner.GetProperty("evidenceFiles")[0].GetRawText());
            Assert.Equal(0, runner.GetProperty("cleanupFailures").GetArrayLength());
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public async Task TrafficCommands_RejectTransportShapeUdpWhenNoShaperIsAttached()
    {
        string dir = NewTempDir("no-fake-shaping");
        try
        {
            string bench = LocateBenchDll();
            string udpOut = Path.Combine(dir, "udp.json");
            var udp = await RunBenchAsync(bench, ["udp-bench", "--mode", "echo", "--local-loopback", "--datagrams", "5", "--warmup-datagrams", "0", "--datagram-bytes", "100", "--transport-shape", "udp", "--out", udpOut, "--run-dir", Path.Combine(dir, "udp-run")]);
            Assert.NotEqual(0, udp.Exit);
            Assert.Contains("must be none for udp-bench", udp.Stderr + udp.Stdout);
            Assert.False(File.Exists(udpOut));
            string icmpOut = Path.Combine(dir, "icmp.json");
            var icmp = await RunBenchAsync(bench, ["icmp-echo", "--family", "ipv4", "--target", "127.0.0.1", "--count", "2", "--transport-shape", "udp", "--out", icmpOut, "--run-dir", Path.Combine(dir, "icmp-run")]);
            Assert.NotEqual(0, icmp.Exit);
            Assert.Contains("must be none for icmp-echo", icmp.Stderr + icmp.Stdout);
            Assert.False(File.Exists(icmpOut));
        }
        finally { TryDelete(dir); }
    }

    private static int AllocateUdpPort()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    private static async Task<string> ReadLineWithTimeoutAsync(StreamReader reader, int timeoutMs)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        string? line = await reader.ReadLineAsync(cts.Token);
        return line ?? throw new InvalidOperationException("child exited before ready line");
    }

    private static string RepoRoot()
    {
        string directory = Path.GetDirectoryName(typeof(Fair3TrafficTests).Assembly.Location)!;
        string configuration = directory.Contains(Path.DirectorySeparatorChar + "Release" + Path.DirectorySeparatorChar, StringComparison.Ordinal) ? "Release" : "Debug";
        // Test bin is <repo>/tests/Lingran.FairBench.Tests/bin/<config>/net11.0.
        string root = Path.GetFullPath(Path.Combine(directory, "..", "..", "..", "..", ".."));
        if (!File.Exists(Path.Combine(root, "tests", "Lingran.FairBench", "examples", "fair3.product-cli-serverhost.global-tun.template.runner.json")))
            throw new DirectoryNotFoundException("cannot locate repo tests/Lingran.FairBench/examples from " + directory + " (config " + configuration + ")");
        return root;
    }

    private static string LocateBenchDll()
    {
        string? overridePath = Environment.GetEnvironmentVariable("LINGRAN_FAIRBENCH_DLL");
        if (!string.IsNullOrWhiteSpace(overridePath)) return Path.GetFullPath(overridePath);
        string directory = Path.GetDirectoryName(typeof(UdpBenchCommand).Assembly.Location)!;
        string configuration = directory.Contains(Path.DirectorySeparatorChar + "Release" + Path.DirectorySeparatorChar, StringComparison.Ordinal) ? "Release" : "Debug";
        string root = Path.GetFullPath(Path.Combine(directory, "..", "..", "..", ".."));
        string candidate = Path.Combine(root, "Lingran.FairBench", "bin", configuration, "net11.0", "Lingran.FairBench.dll");
        if (!File.Exists(candidate)) throw new FileNotFoundException("FairBench.dll not found; set LINGRAN_FAIRBENCH_DLL", candidate);
        return candidate;
    }

    private static async Task<(int Exit, string Stdout, string Stderr)> RunBenchAsync(string benchDll, string[] args)
    {
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
        var startInfo = new ProcessStartInfo(host)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        startInfo.ArgumentList.Add(benchDll);
        foreach (string argument in args) startInfo.ArgumentList.Add(argument);
        using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("failed to start benchmark");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        using var cts = new CancellationTokenSource(60000);
        await process.WaitForExitAsync(cts.Token);
        return (process.ExitCode, await stdout, await stderr);
    }

    private static string NewTempDir(string name)
    {
        string dir = Path.Combine(Path.GetTempPath(), "LingranFair3_" + name + "_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void TryDelete(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
