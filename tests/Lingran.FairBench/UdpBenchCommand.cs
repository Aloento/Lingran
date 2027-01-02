using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Lingran.FairBench;

public sealed class UdpTrafficConfigReport
{
    public string Command { get; set; } = "udp-bench";
    public string Traffic { get; set; } = "udp-echo";
    public string Mode { get; set; } = "echo";
    public bool Bidirectional { get; set; }
    public string Entry { get; set; } = "local-loopback";
    public string Target { get; set; } = "";
    public int HeaderBytes { get; set; } = TrafficPacketCodec.HeaderBytes;
    public int Datagrams { get; set; }
    public int WarmupDatagrams { get; set; }
    public int DatagramBytes { get; set; }
    public long Seed { get; set; }
    public double SendRateMbps { get; set; }
    public double TimeoutSeconds { get; set; }
    public double DrainMs { get; set; }
    public string PayloadDefinition { get; set; } = "Application payload = deterministic PayloadGenerator(seed) bytes split by datagram index; stream reverse uses seed xor 0xD1B54A32D192ED03. The 32-byte benchmark header is framing, excluded from application payload and not claimed as IP/UDP wire bytes.";
    public string OfficialWindowDefinition { get; set; } = "Goodput uses measured datagrams after warmup, window from first measured send timestamp to final measured valid arrival; delivery and duplicate/corrupt/reorder counters cover the whole run.";
}

public sealed class TrafficAppSummary
{
    public string PrimaryDirection { get; set; } = "echo";
    public long ExpectedPayloadBytes { get; set; }
    public long DeliveredPayloadBytes { get; set; }
    public long MeasuredSentAppBytes { get; set; }
    public long MeasuredDeliveredAppBytes { get; set; }
    public double? DeliveryRate { get; set; }
    public string ExpectedPayloadSha256 { get; set; } = "";
    public string? ReceivedPayloadSha256 { get; set; }
    public bool ExactPayloadSha256 { get; set; }
    public bool AllDirectionsExactPayloadSha256 { get; set; }
    public string Accounting { get; set; } = "Expected/delivered bytes are application payload only (zero-length payload is 0 bytes; empty expected SHA-256 is e3b0c442...). exactPayloadSha256 is true only when every expected datagram was delivered uniquely, every payload byte matched, and corrupt/unknown datagrams are zero; incomplete data has null received hash and exact=false. Duplicates are reported separately and do not by themselves hide an exact complete delivery.";
}

public sealed class TrafficCpuReport
{
    public double TotalCpuSeconds { get; set; }
    public double MeasuredWindowCpuSeconds { get; set; }
    public double? CpuSecondsPerDeliveredGiB { get; set; }
    public double? CpuSecondsPerOfferedGiB { get; set; }
    public List<string> Components { get; set; } = new();
    public string Accounting { get; set; } = "Measured-window CPU divided by delivered or offered measured application payload GiB (1 GiB = 1073741824 bytes); null when the denominator is zero. Local loopback covers the single benchmark process (including its in-process peer threads). Runner mode adds spawned runner clients only when recorded. Kernel netem/qdisc softirq CPU is excluded only when runner shaping declares kernelSoftirqCpuExcluded=true.";
}

public sealed class TrafficWireReport
{
    public bool Available { get; set; }
    public string? Reason { get; set; }
    public string Accounting { get; set; } = "Application payload excludes the 32-byte benchmark header. Wire bytes are available only when a FairBench UDP shaper reports its own lifetime counters; local sockets, tc-netem and System.Net.NetworkInformation.Ping do not expose reliable wire/IP header bytes, so wireBytes is null and no wire/app ratio is claimed.";
    public long ApplicationPayloadBytesSent { get; set; }
    public long BenchHeaderBytesSent { get; set; }
    public long BenchDatagramBytesSent { get; set; }
    public long? WireBytes { get; set; }
    public double? WireToAppRatio { get; set; }
    public string? Scope { get; set; } = "not_measured";
}

public sealed class UdpBenchReport
{
    public string SchemaVersion { get; set; } = "fair3-traffic-v1";
    public string Traffic { get; set; } = "udp-echo";
    public string Mode { get; set; } = "echo";
    public bool Bidirectional { get; set; }
    public string Entry { get; set; } = "local-loopback";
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
    public UdpTrafficConfigReport Config { get; set; } = new();
    public Dictionary<string, TrafficDirectionReport> Directions { get; set; } = new();
    public TrafficAppSummary Application { get; set; } = new();
    public TrafficCpuReport Cpu { get; set; } = new();
    public TrafficWireReport Wire { get; set; } = new();
    public Dictionary<string, object?>? Runner { get; set; }
    public List<string> Warnings { get; set; } = new();
}

public sealed class UdpBenchOptions
{
    public string Mode { get; set; } = "echo";
    public bool Bidirectional { get; set; }
    public bool LocalLoopback { get; set; }
    public string? TargetText { get; set; }
    public IPEndPoint? Target { get; set; }
    public string? RunnerPath { get; set; }
    public string? UpstreamDir { get; set; }
    public string TransportShape { get; set; } = "none";
    public int Datagrams { get; set; } = 1200;
    public int WarmupDatagrams { get; set; } = 100;
    public int DatagramBytes { get; set; } = 1200;
    public ulong Seed { get; set; } = 1;
    public double SendRateMbps { get; set; }
    public double TimeoutSeconds { get; set; } = 30;
    public double DrainMs { get; set; } = 1000;
    public string Label { get; set; } = "udp-bench";
    public string OutPath { get; set; } = "";
    public string RunDir { get; set; } = "";
    public string TrafficKey => Mode == "echo" ? "udp-echo" : "udp-stream";
    public string TrafficName => Mode == "echo" ? "udp-echo" : (Bidirectional ? "udp-stream-bidirectional" : "udp-stream");
    public bool HasMeasuredDatagrams => Datagrams > WarmupDatagrams;
}

internal static class TrafficEndpointParser
{
    public static IPEndPoint Parse(string value, string option, bool allowZeroPort = false)
    {
        string host;
        string portText;
        if (value.StartsWith('['))
        {
            int close = value.IndexOf(']');
            if (close < 0 || close + 1 >= value.Length || value[close + 1] != ':') throw new ArgumentException(option + ": expected [IPv6]:PORT or IPv4:PORT");
            host = value[1..close];
            portText = value[(close + 2)..];
        }
        else
        {
            int colon = value.LastIndexOf(':');
            if (colon <= 0 || colon == value.Length - 1) throw new ArgumentException(option + ": expected IPv4:PORT or [IPv6]:PORT");
            host = value[..colon];
            portText = value[(colon + 1)..];
            if (host.Contains(':')) throw new ArgumentException(option + ": IPv6 endpoints require [address]:port brackets");
        }
        if (!IPAddress.TryParse(host, out IPAddress? address)) throw new ArgumentException(option + ": invalid IP literal '" + host + "'");
        if (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 0 or > 65535 || (port == 0 && !allowZeroPort))
            throw new ArgumentException(option + ": invalid UDP port in '" + value + "'");
        return new IPEndPoint(address, port);
    }
}

internal sealed class TrafficCpuRecorder
{
    private readonly Func<double> _snapshot;
    private readonly double _totalStart;
    private double? _windowStart;
    private double _windowEnd;
    private bool _windowEnded;
    private double? _frozenTotal;

    public TrafficCpuRecorder(Func<double> snapshot)
    {
        _snapshot = snapshot;
        _totalStart = snapshot();
    }

    public void OnMeasuredStart()
    {
        if (_windowStart is null) _windowStart = _snapshot();
    }

    public void OnMeasuredEnd()
    {
        if (_windowStart is not null && !_windowEnded)
        {
            _windowEnd = _snapshot();
            _windowEnded = true;
        }
    }

    public double TotalSeconds() => Math.Max(0, (_frozenTotal ?? _snapshot()) - _totalStart);
    public double WindowSeconds() => _windowStart is { } start && _windowEnded ? Math.Max(0, _windowEnd - start) : 0;
    public void FreezeTotal() { if (_frozenTotal is null) _frozenTotal = _snapshot(); }
}

public static class UdpBenchCommand
{
    private const ulong ReverseSeedOffset = 0xD1B54A32D192ED03UL;

    public static int Run(string[] args) => RunAsync(args).GetAwaiter().GetResult();

    private static void WaitUntilTick(long targetTicks)
    {
        while (true)
        {
            long now = Stopwatch.GetTimestamp();
            if (now >= targetTicks) return;
            double remainingMs = (targetTicks - now) * 1000.0 / Stopwatch.Frequency;
            if (remainingMs >= 0.5) Thread.Sleep(Math.Max(1, (int)Math.Floor(remainingMs)));
            else Thread.SpinWait(8);
        }
    }

    private static void SendDatagrams(Socket socket, IPEndPoint target, TrafficPayloadPlan plan, int warmupDatagrams,
        double sendRateMbps, double timeoutSeconds, Stopwatch runClock, byte kind, byte direction, ulong flowTag,
        TrafficDirectionTracker tracker, Action onMeasuredStart)
    {
        if (sendRateMbps > 0)
        {
            double bytesPerSecond = sendRateMbps * 1e6 / 8.0;
            long rateStart = Stopwatch.GetTimestamp();
            long scheduledBytes = 0;
            for (int seq = 0; seq < plan.Datagrams; seq++)
            {
                if (runClock.Elapsed.TotalSeconds > timeoutSeconds) throw new TimeoutException("send exceeded timeout");
                long due = rateStart + (long)(scheduledBytes / bytesPerSecond * Stopwatch.Frequency);
                WaitUntilTick(due);
                long tick = Stopwatch.GetTimestamp();
                if (seq == warmupDatagrams) onMeasuredStart();
                SendOne(seq);
                scheduledBytes += TrafficPacketCodec.HeaderBytes + plan.PayloadLength(seq);
            }
        }
        else
        {
            for (int seq = 0; seq < plan.Datagrams; seq++)
            {
                if (runClock.Elapsed.TotalSeconds > timeoutSeconds) throw new TimeoutException("send exceeded timeout");
                long tick = Stopwatch.GetTimestamp();
                if (seq == warmupDatagrams) onMeasuredStart();
                SendOne(seq);
            }
        }

        void SendOne(int sequence)
        {
            long tick = Stopwatch.GetTimestamp();
            ReadOnlySpan<byte> payload = plan.PayloadFor(sequence);
            byte[] packet = TrafficPacketCodec.BuildPacket(new TrafficHeader(kind, direction, (uint)sequence, (ushort)payload.Length, tick, flowTag), payload);
            int sent = socket.SendTo(packet, SocketFlags.None, target);
            if (sent != packet.Length) throw new IOException("UDP SendTo returned " + sent.ToString(CultureInfo.InvariantCulture) + " of " + packet.Length.ToString(CultureInfo.InvariantCulture));
            tracker.RecordSent(sequence, tick);
        }
    }

    private static void ReceiveEchoLoop(Socket clientSocket, TrafficDirectionTracker tracker, CancellationTokenSource stop, ConcurrentQueue<string> errors)
    {
        byte[] buffer = new byte[65536];
        EndPoint any = new IPEndPoint(clientSocket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!stop.IsCancellationRequested)
        {
            int n;
            try { n = clientSocket.ReceiveFrom(buffer, ref any); }
            catch (SocketException ex)
            {
                if (stop.IsCancellationRequested) break;
                if (ex.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock or SocketError.Interrupted) continue;
                errors.Enqueue("echo receiver: SocketException " + ex.SocketErrorCode + ": " + ex.Message);
                break;
            }
            catch (ObjectDisposedException) { break; }
            catch (Exception ex) { if (!stop.IsCancellationRequested) errors.Enqueue("echo receiver: " + ex.GetType().Name + ": " + ex.Message); break; }
            long recvTick = Stopwatch.GetTimestamp();
            if (!TrafficPacketCodec.TryParseHeader(buffer.AsSpan(0, n), out TrafficHeader header)
                || n != TrafficPacketCodec.HeaderBytes + header.PayloadLength
                || header.Kind != TrafficPacketCodec.KindEchoReply
                || header.Direction != TrafficPacketCodec.DirectionClient)
            {
                tracker.RecordMalformed();
                continue;
            }
            int seq = header.Sequence <= int.MaxValue ? (int)header.Sequence : -1;
            tracker.RecordReceived(seq, buffer.AsSpan(TrafficPacketCodec.HeaderBytes, header.PayloadLength), header.SendTicks, recvTick, out _);
        }
    }

    private static void LocalEchoPeerLoop(Socket peerSocket, TrafficDirectionTracker tracker, CancellationTokenSource stop, ConcurrentQueue<string> errors)
    {
        byte[] buffer = new byte[65536];
        EndPoint any = new IPEndPoint(peerSocket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!stop.IsCancellationRequested)
        {
            int n;
            EndPoint remote = any;
            try { n = peerSocket.ReceiveFrom(buffer, ref remote); }
            catch (SocketException ex)
            {
                if (stop.IsCancellationRequested) break;
                if (ex.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock or SocketError.Interrupted) continue;
                errors.Enqueue("local echo peer: SocketException " + ex.SocketErrorCode + ": " + ex.Message);
                break;
            }
            catch (ObjectDisposedException) { break; }
            catch (Exception ex) { if (!stop.IsCancellationRequested) errors.Enqueue("local echo peer: " + ex.GetType().Name + ": " + ex.Message); break; }
            if (!TrafficPacketCodec.TryParseHeader(buffer.AsSpan(0, n), out TrafficHeader header)
                || n != TrafficPacketCodec.HeaderBytes + header.PayloadLength
                || header.Kind != TrafficPacketCodec.KindEchoRequest
                || header.Direction != TrafficPacketCodec.DirectionClient)
                continue;
            Span<byte> reply = buffer.AsSpan(0, n);
            TrafficPacketCodec.RewriteAsEchoReply(reply);
            try { peerSocket.SendTo(buffer, 0, n, SocketFlags.None, remote); }
            catch (SocketException ex) { errors.Enqueue("local echo peer send: SocketException " + ex.SocketErrorCode + ": " + ex.Message); break; }
            catch (ObjectDisposedException) { break; }
        }
    }

    private static void StreamReceiverLoop(Socket socket, TrafficDirectionTracker tracker, byte expectedDirection, CancellationTokenSource stop, ConcurrentQueue<string> errors, string label)
    {
        byte[] buffer = new byte[65536];
        EndPoint any = new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!stop.IsCancellationRequested)
        {
            int n;
            try { n = socket.ReceiveFrom(buffer, ref any); }
            catch (SocketException ex)
            {
                if (stop.IsCancellationRequested) break;
                if (ex.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock or SocketError.Interrupted) continue;
                errors.Enqueue(label + ": SocketException " + ex.SocketErrorCode + ": " + ex.Message);
                break;
            }
            catch (ObjectDisposedException) { break; }
            catch (Exception ex) { if (!stop.IsCancellationRequested) errors.Enqueue(label + ": " + ex.GetType().Name + ": " + ex.Message); break; }
            long recvTick = Stopwatch.GetTimestamp();
            if (!TrafficPacketCodec.TryParseHeader(buffer.AsSpan(0, n), out TrafficHeader header)
                || n != TrafficPacketCodec.HeaderBytes + header.PayloadLength
                || header.Kind != TrafficPacketCodec.KindStream
                || header.Direction != expectedDirection)
            {
                tracker.RecordMalformed();
                continue;
            }
            int seq = header.Sequence <= int.MaxValue ? (int)header.Sequence : -1;
            tracker.RecordReceived(seq, buffer.AsSpan(TrafficPacketCodec.HeaderBytes, header.PayloadLength), header.SendTicks, recvTick, out _);
        }
    }

    private static void StopSocket(Socket? socket)
    {
        try { socket?.Close(); } catch { }
    }

    private static void Join(IEnumerable<Thread> threads)
    {
        foreach (Thread thread in threads)
            if (!thread.Join(2000)) { /* socket close should unblock; a stuck background thread is left to process exit */ }
    }

    private static (Dictionary<string, TrafficDirectionReport> Directions, string FailureClass, string Failure) ExecuteLocal(UdpBenchOptions options, TrafficCpuRecorder cpu)
    {
        var directions = new Dictionary<string, TrafficDirectionReport>(StringComparer.Ordinal);
        var errors = new ConcurrentQueue<string>();
        var clock = Stopwatch.StartNew();
        string failureClass = "", failure = "";
        Socket? client = null, peer = null;
        var stop = new CancellationTokenSource();
        var threads = new List<Thread>();
        TrafficDirectionTracker? forward = null, reverse = null;
        var measuredStarted = 0;
        Action onMeasuredStart = () => { if (Interlocked.Exchange(ref measuredStarted, 1) == 0) cpu.OnMeasuredStart(); };
        try
        {
            var forwardPlan = new TrafficPayloadPlan(options.Seed, options.Datagrams, options.DatagramBytes);
            client = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { ReceiveTimeout = 50 };
            client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            peer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { ReceiveTimeout = 50 };
            peer.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var clientEndpoint = (IPEndPoint)client.LocalEndPoint!;
            var peerEndpoint = (IPEndPoint)peer.LocalEndPoint!;
            if (options.Mode == "echo")
            {
            forward = new TrafficDirectionTracker("echo", forwardPlan, options.WarmupDatagrams, "rtt", "rtt-stopwatch-no-clock-sync", false);
                var receiver = new Thread(() => ReceiveEchoLoop(client, forward, stop, errors)) { IsBackground = true, Name = "udp-echo-receiver" };
                var echoPeer = new Thread(() => LocalEchoPeerLoop(peer, forward, stop, errors)) { IsBackground = true, Name = "udp-echo-peer" };
                receiver.Start(); echoPeer.Start(); threads.Add(receiver); threads.Add(echoPeer);
                SendDatagrams(client, peerEndpoint, forwardPlan, options.WarmupDatagrams, options.SendRateMbps, options.TimeoutSeconds, clock,
                    TrafficPacketCodec.KindEchoRequest, TrafficPacketCodec.DirectionClient, options.Seed, forward, onMeasuredStart);
                WaitForCompletion(forward, options, clock);
            }
            else if (options.Mode == "stream" && !options.Bidirectional)
            {
                forward = new TrafficDirectionTracker("forward", forwardPlan, options.WarmupDatagrams, "one-way", "same-host-stopwatch-monotonic", false);
                var receiver = new Thread(() => StreamReceiverLoop(peer, forward, TrafficPacketCodec.DirectionClient, stop, errors, "stream peer receiver")) { IsBackground = true, Name = "udp-stream-peer-receiver" };
                receiver.Start(); threads.Add(receiver);
                SendDatagrams(client, peerEndpoint, forwardPlan, options.WarmupDatagrams, options.SendRateMbps, options.TimeoutSeconds, clock,
                    TrafficPacketCodec.KindStream, TrafficPacketCodec.DirectionClient, options.Seed, forward, onMeasuredStart);
                WaitForCompletion(forward, options, clock);
            }
            else if (options.Mode == "stream" && options.Bidirectional)
            {
                var reversePlan = new TrafficPayloadPlan(options.Seed ^ ReverseSeedOffset, options.Datagrams, options.DatagramBytes);
                forward = new TrafficDirectionTracker("forward", forwardPlan, options.WarmupDatagrams, "one-way", "same-host-stopwatch-monotonic", false);
                reverse = new TrafficDirectionTracker("reverse", reversePlan, options.WarmupDatagrams, "one-way", "same-host-stopwatch-monotonic", false);
                var peerReceiver = new Thread(() => StreamReceiverLoop(peer, forward, TrafficPacketCodec.DirectionClient, stop, errors, "forward peer receiver")) { IsBackground = true, Name = "udp-bidir-peer-receiver" };
                var clientReceiver = new Thread(() => StreamReceiverLoop(client, reverse, TrafficPacketCodec.DirectionPeer, stop, errors, "reverse client receiver")) { IsBackground = true, Name = "udp-bidir-client-receiver" };
                peerReceiver.Start(); clientReceiver.Start(); threads.Add(peerReceiver); threads.Add(clientReceiver);
                var peerSender = new Thread(() =>
                {
                    try
                    {
                        SendDatagrams(peer, clientEndpoint, reversePlan, options.WarmupDatagrams, options.SendRateMbps, options.TimeoutSeconds, clock,
                            TrafficPacketCodec.KindStream, TrafficPacketCodec.DirectionPeer, options.Seed ^ ReverseSeedOffset, reverse, onMeasuredStart);
                    }
                    catch (Exception ex) { errors.Enqueue("reverse sender: " + ex.GetType().Name + ": " + ex.Message); }
                }) { IsBackground = true, Name = "udp-bidir-peer-sender" };
                peerSender.Start(); threads.Add(peerSender);
                SendDatagrams(client, peerEndpoint, forwardPlan, options.WarmupDatagrams, options.SendRateMbps, options.TimeoutSeconds, clock,
                    TrafficPacketCodec.KindStream, TrafficPacketCodec.DirectionClient, options.Seed, forward, onMeasuredStart);
                WaitForCompletionBoth(forward, reverse!, options, clock);
            }
            else
            {
                throw new ArgumentException("unsupported UDP benchmark mode");
            }
        }
        catch (TimeoutException ex) { failureClass = "timeout"; failure = ex.Message; }
        catch (Exception ex) when (ex is SocketException or IOException) { failureClass = "io"; failure = ex.GetType().Name + ": " + ex.Message; }
        finally
        {
            cpu.OnMeasuredEnd();
            stop.Cancel();
            StopSocket(client); StopSocket(peer);
            Join(threads);
            stop.Dispose();
        }
        if (errors.TryDequeue(out string? loopError)) { if (failure.Length == 0) failure = loopError; if (failureClass.Length == 0) failureClass = "io"; }
        double elapsed = Math.Max(clock.Elapsed.TotalSeconds, 1e-9);
        if (options.Mode == "stream" && forward is not null)
        {
            directions["forward"] = forward.Finalize(elapsed);
            if (reverse is not null) directions["reverse"] = reverse.Finalize(elapsed);
        }
        else if (forward is not null)
        {
            directions["echo"] = forward.Finalize(elapsed);
        }
        return (directions, failureClass, failure);
    }

    private static void WaitForCompletion(TrafficDirectionTracker tracker, UdpBenchOptions options, Stopwatch clock)
    {
        long deadline = Stopwatch.GetTimestamp() + (long)(options.DrainMs / 1000.0 * Stopwatch.Frequency);
        double overallDeadline = Math.Min(options.TimeoutSeconds, clock.Elapsed.TotalSeconds + Math.Max(options.DrainMs / 1000.0, 0.001));
        while (!(tracker.UniqueValidDatagrams >= tracker.ExpectedDatagrams))
        {
            if (Stopwatch.GetTimestamp() >= deadline || clock.Elapsed.TotalSeconds >= overallDeadline) break;
            Thread.Sleep(2);
        }
    }

    private static void WaitForCompletionBoth(TrafficDirectionTracker forward, TrafficDirectionTracker reverse, UdpBenchOptions options, Stopwatch clock)
    {
        long deadline = Stopwatch.GetTimestamp() + (long)(options.DrainMs / 1000.0 * Stopwatch.Frequency);
        double overallDeadline = Math.Min(options.TimeoutSeconds, clock.Elapsed.TotalSeconds + Math.Max(options.DrainMs / 1000.0, 0.001));
        while (!(forward.UniqueValidDatagrams >= forward.ExpectedDatagrams && reverse.UniqueValidDatagrams >= reverse.ExpectedDatagrams))
        {
            if (Stopwatch.GetTimestamp() >= deadline || clock.Elapsed.TotalSeconds >= overallDeadline) break;
            Thread.Sleep(2);
        }
    }

    private static UdpBenchReport BuildReport(UdpBenchOptions options, string startedUtc, Stopwatch clock, TrafficCpuRecorder cpu,
        Dictionary<string, TrafficDirectionReport> directions, string status, bool success, bool valid, string failureClass, string failure,
        Dictionary<string, object?>? runner, string? blockedReason, string entry, string targetText)
    {
        string primary = options.Mode == "echo" ? "echo" : "forward";
        TrafficDirectionReport? first = directions.TryGetValue(primary, out TrafficDirectionReport? p) ? p : null;
        long expectedBytes = 0, deliveredBytes = 0, measuredSent = 0, measuredDelivered = 0;
        int expectedDatagrams = 0, uniqueValid = 0;
        bool allExact = directions.Count > 0;
        foreach (TrafficDirectionReport direction in directions.Values)
        {
            expectedBytes += direction.ExpectedAppBytes;
            deliveredBytes += direction.DeliveredAppBytes;
            measuredSent += direction.MeasuredSentAppBytes;
            measuredDelivered += direction.MeasuredDeliveredAppBytes;
            expectedDatagrams += direction.ExpectedDatagrams;
            uniqueValid += direction.UniqueValidDatagrams;
            allExact &= direction.ExactPayloadSha256;
        }
        double? deliveryRate = expectedDatagrams > 0 ? uniqueValid / (double)expectedDatagrams : null;
        long benchHeader = directions.Values.Sum(d => d.BenchHeaderBytesSent);
        long benchDatagrams = directions.Values.Sum(d => d.BenchDatagramBytesSent);
        double totalCpu = cpu.TotalSeconds();
        double windowCpu = cpu.WindowSeconds();
        var report = new UdpBenchReport
        {
            Traffic = options.TrafficName,
            Mode = options.Mode,
            Bidirectional = options.Bidirectional,
            Entry = entry,
            Status = status,
            Success = success,
            SuccessRate = success ? 1 : 0,
            Valid = valid,
            FailureClass = failureClass,
            Failure = failure,
            BlockedReason = blockedReason,
            StartedUtc = startedUtc,
            StoppedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            ElapsedSeconds = clock.Elapsed.TotalSeconds,
            Directions = directions,
            Config = new UdpTrafficConfigReport
            {
                Traffic = options.TrafficName, Mode = options.Mode, Bidirectional = options.Bidirectional, Entry = entry,
                Target = targetText, Datagrams = options.Datagrams, WarmupDatagrams = options.WarmupDatagrams,
                DatagramBytes = options.DatagramBytes, Seed = unchecked((long)options.Seed), SendRateMbps = options.SendRateMbps,
                TimeoutSeconds = options.TimeoutSeconds, DrainMs = options.DrainMs,
            },
            Application = new TrafficAppSummary
            {
                PrimaryDirection = primary, ExpectedPayloadBytes = expectedBytes, DeliveredPayloadBytes = deliveredBytes,
                MeasuredSentAppBytes = measuredSent, MeasuredDeliveredAppBytes = measuredDelivered, DeliveryRate = deliveryRate,
                ExpectedPayloadSha256 = first?.ExpectedPayloadSha256 ?? TrafficMath.Hex(SHA256.HashData(Array.Empty<byte>())),
                ReceivedPayloadSha256 = first?.ReceivedPayloadSha256, ExactPayloadSha256 = first?.ExactPayloadSha256 ?? false,
                AllDirectionsExactPayloadSha256 = allExact,
            },
            Cpu = new TrafficCpuReport
            {
                TotalCpuSeconds = totalCpu, MeasuredWindowCpuSeconds = windowCpu,
                CpuSecondsPerDeliveredGiB = windowCpu > 0 && measuredDelivered > 0 ? windowCpu / (measuredDelivered / 1073741824.0) : null,
                CpuSecondsPerOfferedGiB = windowCpu > 0 && measuredSent > 0 ? windowCpu / (measuredSent / 1073741824.0) : null,
                Components = new List<string> { entry == "runner" ? "bench-process+runner-children (see runner evidence)" : "bench-process (in-process local peer threads included)" },
            },
            Wire = new TrafficWireReport
            {
                Available = false, Reason = "local socket/runner entry did not provide FairBench UDP shaper wire counters for this run",
                ApplicationPayloadBytesSent = directions.Values.Sum(d => d.SentAppBytes),
                BenchHeaderBytesSent = benchHeader, BenchDatagramBytesSent = benchDatagrams,
            },
            Runner = runner,
        };
        return report;
    }

    private static async Task<int> RunAsync(string[] args)
    {
        var bag = new OptionBag(args, 0, "--bidirectional", "--local-loopback");
        bag.AllowOnly("--mode", "--bidirectional", "--local-loopback", "--target", "--runner", "--upstream-dir", "--transport-shape",
            "--datagrams", "--warmup-datagrams", "--datagram-bytes", "--seed", "--send-rate-mbps", "--timeout-seconds", "--drain-ms", "--label", "--out", "--run-dir");
        var options = new UdpBenchOptions
        {
            Mode = bag.String("--mode", "echo").Trim().ToLowerInvariant(),
            Bidirectional = bag.Has("--bidirectional"),
            LocalLoopback = bag.Has("--local-loopback"),
            TargetText = bag.Get("--target"),
            RunnerPath = bag.Get("--runner") is { } runner ? Path.GetFullPath(runner) : null,
            UpstreamDir = Path.GetFullPath(bag.String("--upstream-dir", Path.Combine(Environment.CurrentDirectory, "tmp", "fair", "upstream"))),
            TransportShape = bag.String("--transport-shape", "none").Trim().ToLowerInvariant(),
            Datagrams = bag.Int("--datagrams", 1200),
            WarmupDatagrams = bag.Int("--warmup-datagrams", 100),
            DatagramBytes = bag.Int("--datagram-bytes", 1200),
            Seed = unchecked((ulong)bag.Long("--seed", 1)),
            SendRateMbps = bag.Double("--send-rate-mbps", 0),
            TimeoutSeconds = bag.Double("--timeout-seconds", 30),
            DrainMs = bag.Double("--drain-ms", 1000),
            Label = bag.String("--label", "udp-bench"),
            OutPath = Path.GetFullPath(bag.Required("--out")),
        };
        if (options.Mode is not ("echo" or "stream")) throw new ArgumentException("--mode must be echo or stream");
        if (options.Bidirectional && options.Mode != "stream") throw new ArgumentException("--bidirectional requires --mode stream");
        if (options.LocalLoopback && (options.TargetText is not null || options.RunnerPath is not null)) throw new ArgumentException("--local-loopback cannot be combined with --target or --runner");
        if (options.Datagrams < 0 || options.Datagrams > 10_000_000) throw new ArgumentException("--datagrams must be in [0, 10000000]");
        if (options.WarmupDatagrams < 0 || options.WarmupDatagrams > options.Datagrams) throw new ArgumentException("--warmup-datagrams must be in [0, --datagrams]");
        if (options.DatagramBytes < 0 || options.DatagramBytes > TrafficPacketCodec.MaxPayloadBytes) throw new ArgumentException("--datagram-bytes must be in [0, 65000]");
        if (!(options.SendRateMbps >= 0) || !double.IsFinite(options.SendRateMbps)) throw new ArgumentException("--send-rate-mbps must be finite and >= 0 (0 = unpaced)");
        if (!(options.TimeoutSeconds > 0) || !double.IsFinite(options.TimeoutSeconds)) throw new ArgumentException("--timeout-seconds must be positive and finite");
        if (!(options.DrainMs >= 0) || !double.IsFinite(options.DrainMs)) throw new ArgumentException("--drain-ms must be finite and >= 0");
        if (options.TransportShape != "none") throw new ArgumentException("--transport-shape must be none for udp-bench: no FairBench UDP shaper is attached to this traffic command; a shaped entry must use a runner with a declared shaped topology (never silently run unshaped or claim shaping)");
        if (options.RunnerPath is not null && options.TransportShape != "none") throw new ArgumentException("traffic runner entry requires --transport-shape none; declare runner-owned shaping in the runner spec");
        if (options.RunnerPath is null && options.TargetText is null) options.LocalLoopback = true;
        if (!options.LocalLoopback && options.RunnerPath is null && options.TargetText is null) throw new ArgumentException("specify --local-loopback, --target, or --runner");
        if (!options.LocalLoopback && options.RunnerPath is null)
        {
            options.Target = TrafficEndpointParser.Parse(options.TargetText!, "--target");
            if (options.Mode != "echo") throw new ArgumentException("stream mode requires --local-loopback; an external target cannot report receiver-side one-way stream delivery without a peer report channel");
        }
        options.RunDir = Path.GetFullPath(bag.Get("--run-dir") ?? Path.Combine(Environment.CurrentDirectory, "tmp", "fair", "runs", TrafficReportJson.SafeFileName(options.Label)));
        Directory.CreateDirectory(options.RunDir);
        string startedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        var clock = Stopwatch.StartNew();
        string entry = options.RunnerPath is not null ? "runner" : options.LocalLoopback ? "local-loopback" : "target";
        string targetText = options.TargetText ?? "loopback:in-process-peer";
        TrafficRunnerSession? session = null;
        RunnerSpec? spec = null;
        string requestedMode = options.TrafficKey;
        if (options.RunnerPath is not null)
        {
            spec = RunnerSpec.Load(options.RunnerPath);
            var (capStatus, reason, capability) = RunnerFair3Validation.Evaluate(spec, requestedMode);
            var runnerEvidence = TrafficRunnerSession.BuildCapabilityEvidence(spec, options.RunnerPath, requestedMode, capStatus, reason, capability);
            if (capStatus != "ready")
            {
                var blockedCpu = new TrafficCpuRecorder(() => Process.GetCurrentProcess().TotalProcessorTime.TotalSeconds);
                var blocked = BuildReport(options, startedUtc, clock, blockedCpu, new(), capStatus, false, false, capStatus, reason,
                    runnerEvidence, reason, "runner", targetText);
                TrafficReportJson.Write(options.OutPath, blocked);
                Console.WriteLine("FAIR3_UDP_BENCH status=" + capStatus + " reason=" + reason);
                return 3;
            }
            if (options.Mode != "echo") throw new ArgumentException("ready runner entry currently supports --mode echo only; stream receiver-side delivery requires a peer report channel");
            if (options.TargetText is null) throw new ArgumentException("--target is required with --runner");
            options.Target = TrafficEndpointParser.Parse(options.TargetText, "--target");
            var placeholders = new PlaceholderMap();
            placeholders.Set("runDir", options.RunDir.Replace('\\', '/'));
            placeholders.Set("upstreamDir", options.UpstreamDir.Replace('\\', '/'));
            placeholders.Set("targetHost", options.Target.Address.ToString());
            placeholders.Set("targetPort", options.Target.Port.ToString(CultureInfo.InvariantCulture));
            placeholders.Set("seed", unchecked((long)options.Seed).ToString(CultureInfo.InvariantCulture));
            placeholders.Set("datagrams", options.Datagrams.ToString(CultureInfo.InvariantCulture));
            placeholders.Set("warmupDatagrams", options.WarmupDatagrams.ToString(CultureInfo.InvariantCulture));
            placeholders.Set("datagramBytes", options.DatagramBytes.ToString(CultureInfo.InvariantCulture));
            try { session = await TrafficRunnerSession.StartAsync(spec, options.RunnerPath, options.UpstreamDir, options.RunDir, placeholders).ConfigureAwait(false); }
            catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or IOException or System.ComponentModel.Win32Exception)
            {
                runnerEvidence["status"] = "failed"; runnerEvidence["blockedReason"] = null; runnerEvidence["failure"] = ex.Message;
                var failedCpu = new TrafficCpuRecorder(() => Process.GetCurrentProcess().TotalProcessorTime.TotalSeconds);
                var failed = BuildReport(options, startedUtc, clock, failedCpu, new(), "failed", false, false, "runnerStart", ex.Message, runnerEvidence, null, entry, targetText);
                TrafficReportJson.Write(options.OutPath, failed);
                Console.WriteLine("FAIR3_UDP_BENCH status=failed failureClass=runnerStart failure=" + ex.Message);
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
        var cpu = new TrafficCpuRecorder(cpuSnapshot);
        var directions = new Dictionary<string, TrafficDirectionReport>(StringComparer.Ordinal);
        string failureClass = "", failure = "";
        Dictionary<string, object?>? runnerEvidenceFinal = spec is null ? null : TrafficRunnerSession.BuildCapabilityEvidence(spec, options.RunnerPath!, requestedMode, "ready", "", null);
        try
        {
            if (options.Mode == "echo" && !options.LocalLoopback && options.Target is not null)
            {
                var echo = ExecuteEchoTarget(options, options.Target, cpu);
                directions = echo.Directions; failureClass = echo.FailureClass; failure = echo.Failure;
            }
            else
            {
                var local = ExecuteLocal(options, cpu);
                directions = local.Directions; failureClass = local.FailureClass; failure = local.Failure;
            }
        }
        catch (Exception ex) when (ex is SocketException or IOException or TimeoutException)
        {
            failureClass = ex is TimeoutException ? "timeout" : "io"; failure = ex.GetType().Name + ": " + ex.Message;
        }
        finally
        {
            if (session is not null)
            {
                cpu.FreezeTotal();
                var evidence = await session.StopAndCollectAsync().ConfigureAwait(false);
                if (runnerEvidenceFinal is not null) foreach (KeyValuePair<string, object?> pair in evidence) runnerEvidenceFinal[pair.Key] = pair.Value;
                string? missing = evidence.TryGetValue("missingRequiredObservations", out object? m) && m is List<string> missingList && missingList.Count > 0 ? string.Join(",", missingList) : null;
                if (missing is not null) { if (failure.Length == 0) failure = "required observations missing: " + missing; if (failureClass.Length == 0) failureClass = "runnerEvidence"; }
                session.Dispose();
            }
        }
        if (spec is not null && runnerEvidenceFinal is not null)
        {
            runnerEvidenceFinal["status"] = "ready";
            runnerEvidenceFinal["blockedReason"] = null;
            runnerEvidenceFinal["capability"] = new Dictionary<string, object?> { ["status"] = "ready", ["reason"] = "" };
        }
        bool completed = failure.Length == 0;
        bool valid = completed && directions.Values.All(d => d.CorruptDatagrams == 0 && d.UnknownDatagrams == 0);
        string status = valid ? "completed" : completed ? "invalid" : "failed";
        bool success = completed;
        var report = BuildReport(options, startedUtc, clock, cpu, directions, status, success, valid, failureClass, failure,
            runnerEvidenceFinal, null, entry, targetText);
        if (spec is not null && !string.IsNullOrWhiteSpace(spec.Fair3?.BaseCommit)) report.Warnings.Add("runner capability declaration baseCommit=" + spec.Fair3!.BaseCommit);
        TrafficReportJson.Write(options.OutPath, report);
        Console.WriteLine("FAIR3_UDP_BENCH status=" + status + " success=" + (success ? "true" : "false") + " valid=" + (valid ? "true" : "false") + " deliveredBytes=" + report.Application.DeliveredPayloadBytes + " out=" + options.OutPath);
        return valid ? 0 : 1;
    }

    private static (Dictionary<string, TrafficDirectionReport> Directions, string FailureClass, string Failure) ExecuteEchoTarget(UdpBenchOptions options, IPEndPoint target, TrafficCpuRecorder cpu)
    {
        var directions = new Dictionary<string, TrafficDirectionReport>(StringComparer.Ordinal);
        var errors = new ConcurrentQueue<string>();
        var clock = Stopwatch.StartNew();
        string failureClass = "", failure = "";
        Socket? client = null;
        var stop = new CancellationTokenSource();
        var threads = new List<Thread>();
        TrafficDirectionTracker? tracker = null;
        try
        {
            var plan = new TrafficPayloadPlan(options.Seed, options.Datagrams, options.DatagramBytes);
            tracker = new TrafficDirectionTracker("echo", plan, options.WarmupDatagrams, "rtt", "rtt-stopwatch-no-clock-sync", true);
            var family = target.AddressFamily;
            client = new Socket(family, SocketType.Dgram, ProtocolType.Udp) { ReceiveTimeout = 50 };
            client.Bind(new IPEndPoint(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
            var receiver = new Thread(() => ReceiveEchoLoop(client, tracker, stop, errors)) { IsBackground = true, Name = "udp-echo-target-receiver" };
            receiver.Start(); threads.Add(receiver);
            SendDatagrams(client, target, plan, options.WarmupDatagrams, options.SendRateMbps, options.TimeoutSeconds, clock,
                TrafficPacketCodec.KindEchoRequest, TrafficPacketCodec.DirectionClient, options.Seed, tracker, cpu.OnMeasuredStart);
            WaitForCompletion(tracker, options, clock);
        }
        catch (TimeoutException ex) { failureClass = "timeout"; failure = ex.Message; }
        catch (Exception ex) when (ex is SocketException or IOException) { failureClass = "io"; failure = ex.GetType().Name + ": " + ex.Message; }
        finally
        {
            cpu.OnMeasuredEnd();
            stop.Cancel(); StopSocket(client); Join(threads); stop.Dispose();
        }
        if (errors.TryDequeue(out string? loopError)) { if (failure.Length == 0) failure = loopError; if (failureClass.Length == 0) failureClass = "io"; }
        double elapsed = Math.Max(clock.Elapsed.TotalSeconds, 1e-9);
        if (tracker is not null) directions["echo"] = tracker.Finalize(elapsed);
        return (directions, failureClass, failure);
    }
}

/// <summary>Standalone UDP echo target for local socket/runner tests. Not a proxy or product entry.</summary>
public static class UdpPeerCommand
{
    public static int Run(string[] args)
    {
        var bag = new OptionBag(args, 0);
        bag.AllowOnly("--listen", "--mode", "--stats");
        IPEndPoint endpoint = TrafficEndpointParser.Parse(bag.Required("--listen"), "--listen", allowZeroPort: true);
        string mode = bag.String("--mode", "echo").Trim().ToLowerInvariant();
        if (mode is not ("echo" or "sink")) throw new ArgumentException("--mode must be echo or sink");
        string? statsPath = bag.Get("--stats") is { } stats ? Path.GetFullPath(stats) : null;
        using var socket = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp) { ReceiveTimeout = 100 };
        socket.Bind(endpoint);
        IPEndPoint actual = (IPEndPoint)socket.LocalEndPoint!;
        Console.WriteLine("UDP_PEER_READY mode=" + mode + " host=" + actual.Address + " port=" + actual.Port.ToString(CultureInfo.InvariantCulture));
        Console.Out.Flush();
        var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
        var stdinThread = new Thread(() =>
        {
            try { if (Console.In.ReadLine() is not null) stop.Cancel(); }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
        }) { IsBackground = true, Name = "udp-peer-stdin" };
        stdinThread.Start();
        byte[] buffer = new byte[65536];
        long receivedValid = 0, echoed = 0, corrupt = 0, unknown = 0;
        EndPoint any = new IPEndPoint(endpoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!stop.IsCancellationRequested)
        {
            int n;
            EndPoint remote = any;
            try { n = socket.ReceiveFrom(buffer, ref remote); }
            catch (SocketException ex)
            {
                if (stop.IsCancellationRequested) break;
                if (ex.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock or SocketError.Interrupted) continue;
                Console.Error.WriteLine("udp-peer: SocketException " + ex.SocketErrorCode + ": " + ex.Message);
                return 1;
            }
            if (!TrafficPacketCodec.TryParseHeader(buffer.AsSpan(0, n), out TrafficHeader header) || n != TrafficPacketCodec.HeaderBytes + header.PayloadLength)
            {
                corrupt++;
                continue;
            }
            if (mode == "sink") { receivedValid++; continue; }
            if (header.Kind != TrafficPacketCodec.KindEchoRequest || header.Direction != TrafficPacketCodec.DirectionClient) { unknown++; continue; }
            receivedValid++;
            Span<byte> reply = buffer.AsSpan(0, n);
            TrafficPacketCodec.RewriteAsEchoReply(reply);
            socket.SendTo(buffer, 0, n, SocketFlags.None, remote);
            echoed++;
        }
        var statsDocument = new Dictionary<string, object?> { ["mode"] = mode, ["receivedValid"] = receivedValid, ["echoed"] = echoed, ["corrupt"] = corrupt, ["unknown"] = unknown };
        if (statsPath is not null)
        {
            TrafficReportJson.Write(statsPath, statsDocument);
            Console.WriteLine("UDP_PEER_STATS " + statsPath);
            Console.Out.Flush();
        }
        return 0;
    }
}
