using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Transparent;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.FastTcp.Experiment;

/// <summary>
/// Single-run, local-only layer attribution for FastTCP. Not a product benchmark: all endpoints share one process,
/// so CPU-s/GiB includes both sides plus the synthetic lab wire/peer. Each layer runs in its own process invocation.
/// </summary>
internal static class LayerBenchmarkExperiment
{
    private const int ChunkBytes = 16 * 1024;
    private static bool Debug => Environment.GetEnvironmentVariable("LAYERBENCH_DEBUG") == "1";
    private static bool UsePooledWire = true;
    private static bool UseRecordLook = false;
    private static bool UseTcpTimestamps = false;
    private static int SymbolBytes = 1412;
    private static int FlowWindowBytes = 256 * 1024;
    private static int RelayBufferBytes = 64 * 1024;
    private static int CopyBufferBytes = ChunkBytes;

    public static async Task<int> RunAsync(string[] args)
    {
        string layer = "appearance";
        long bytes = 32L << 20;
        double initialRateMbps = 500;
        string? outPath = null;
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            string Value() => i + 1 < args.Length ? args[++i] : throw new ArgumentException("Missing value after " + arg);
            switch (arg)
            {
                case "--layer": layer = Value(); break;
                case "--bytes": bytes = long.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--initial-rate-mbps": initialRateMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--out": outPath = Value(); break;
                case "--wire":
                    UsePooledWire = Value() switch
                    {
                        "pooled" => true,
                        "legacy" => false,
                        _ => throw new ArgumentException("--wire must be pooled or legacy."),
                    };
                    break;
                case "--symbol-bytes": SymbolBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--record-look": UseRecordLook = ParseBool(Value(), "--record-look"); break;
                case "--tcp-timestamps": UseTcpTimestamps = ParseBool(Value(), "--tcp-timestamps"); break;
                case "--flow-window-bytes": FlowWindowBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--relay-buffer-bytes": RelayBufferBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--copy-buffer-bytes": CopyBufferBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                default: throw new ArgumentException("Unknown layer-bench argument: " + arg);
            }
        }
        if (bytes < ChunkBytes) throw new ArgumentException("--bytes must be at least 16384.");
        if (SymbolBytes is < 64 or > StreamCoreWire.WireMaxSymbolBytes) throw new ArgumentException("--symbol-bytes must be 64..1412.");
        if (UseRecordLook)
            FakeTcpStreamCoreGeometry.ValidateForRecordLook(CreateProtocol(initialRateMbps), isIpv6: false, UseTcpTimestamps);
        if (FlowWindowBytes is < 512 or > TunnelProtocol.MaxFlowWindowBytes) throw new ArgumentException("--flow-window-bytes is out of range.");
        if (RelayBufferBytes is < 512 or > 1024 * 1024) throw new ArgumentException("--relay-buffer-bytes must be 512..1048576.");
        if (CopyBufferBytes is < 512 or > 1024 * 1024) throw new ArgumentException("--copy-buffer-bytes must be 512..1048576.");
        string line = layer switch
        {
            "terminator" => await RunTerminatorAsync(bytes).ConfigureAwait(false),
            "appearance" => await RunAppearanceAsync(bytes).ConfigureAwait(false),
            "streamcore" => await RunStreamCoreAsync(bytes, initialRateMbps).ConfigureAwait(false),
            "full" => await RunFullStackAsync(bytes, initialRateMbps).ConfigureAwait(false),
            _ => throw new ArgumentException("Unknown layer (expected terminator|appearance|streamcore|full): " + layer),
        };
        Console.WriteLine("LAYERBENCH " + line);
        if (!string.IsNullOrEmpty(outPath))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
            File.AppendAllText(outPath, line + Environment.NewLine);
        }
        return 0;
    }

    private static ProtocolConfig CreateProtocol(double initialRateMbps)
    {
        var config = new ProtocolConfig
        {
            RateControlMode = RateControlMode.Bbr,
            K = 64, SymbolBytes = SymbolBytes, MtuBytes = 1500,
            AdaptiveMaxBaseParityRows = 8, ReportIntervalMs = 5,
            InitialRateMbps = initialRateMbps, TailFlushMs = 5,
        };
        StreamCoreFairRatePolicy.EnsureFairCapacity(config);
        config.Validate();
        return config;
    }

    private static long AlignChunks(long bytes) => bytes / ChunkBytes * ChunkBytes;
    private static bool ParseBool(string value, string name) => value.ToLowerInvariant() switch
    {
        "on" or "true" or "1" => true,
        "off" or "false" or "0" => false,
        _ => throw new ArgumentException(name + " must be on or off."),
    };
    private static byte[] MakeChunk()
    {
        byte[] chunk = new byte[ChunkBytes];
        for (int i = 0; i < chunk.Length; i++) chunk[i] = (byte)(i * 31 + 17);
        return chunk;
    }

    private static double PercentileMs(long[] sendTicks, long[] recvTicks)
    {
        var samples = new List<double>(sendTicks.Length);
        for (int i = 0; i < sendTicks.Length; i++)
        {
            if (sendTicks[i] == 0 || recvTicks[i] == 0) continue;
            samples.Add((recvTicks[i] - sendTicks[i]) * 1000.0 / Stopwatch.Frequency);
        }
        if (samples.Count == 0) return double.NaN;
        samples.Sort();
        return samples[Math.Clamp((int)Math.Ceiling(samples.Count * 0.95) - 1, 0, samples.Count - 1)];
    }

    private static void PrintLatencyDiagnostics(long[] sendTicks, long[] recvTicks, double elapsedMs)
    {
        int n = sendTicks.Length;
        var lat = new double[n];
        for (int i = 0; i < n; i++) lat[i] = (recvTicks[i] - sendTicks[i]) * 1000.0 / Stopwatch.Frequency;
        var sorted = (double[])lat.Clone();
        Array.Sort(sorted);
        double P(double q) => sorted[Math.Clamp((int)Math.Ceiling(sorted.Length * q) - 1, 0, sorted.Length - 1)];
        Console.Error.WriteLine(string.Format(CultureInfo.InvariantCulture,
            "DIAG latency-ms min={0:F2} p10={1:F2} p50={2:F2} p75={3:F2} p90={4:F2} p95={5:F2} p99={6:F2} max={7:F2}",
            sorted[0], P(0.10), P(0.50), P(0.75), P(0.90), P(0.95), P(0.99), sorted[^1]));
        long t0 = sendTicks[0];
        var sendOrder = Enumerable.Range(0, n).OrderBy(i => sendTicks[i]).ToArray();
        var recvOrder = Enumerable.Range(0, n).OrderBy(i => recvTicks[i]).ToArray();
        int recvCursor = 0;
        var inFlightChunks = new int[n];
        for (int rank = 0; rank < n; rank++)
        {
            int i = sendOrder[rank];
            while (recvCursor < n && recvTicks[recvOrder[recvCursor]] <= sendTicks[i]) recvCursor++;
            inFlightChunks[i] = rank + 1 - recvCursor;
        }
        Console.Error.WriteLine("DIAG slowest chunks: " + string.Join(", ", sendOrder.OrderByDescending(i => lat[i]).Take(6)
            .Select(i => $"#{i}:send={(sendTicks[i]-t0)*1000.0/Stopwatch.Frequency:F1}ms lat={lat[i]:F1}ms inflight={inFlightChunks[i]}")));
        Console.Error.WriteLine("DIAG first-chunks: " + string.Join(", ", Enumerable.Range(0, Math.Min(8, n)).Select(i => $"{lat[i]:F2}")));
        for (int bucket = 0; bucket < 10; bucket++)
        {
            double lo = elapsedMs * bucket / 10.0, hi = elapsedMs * (bucket + 1) / 10.0;
            var sendIdx = Enumerable.Range(0, n).Where(i => (sendTicks[i] - t0) * 1000.0 / Stopwatch.Frequency >= lo && (sendTicks[i] - t0) * 1000.0 / Stopwatch.Frequency < hi).ToArray();
            var recvIdx = Enumerable.Range(0, n).Where(i => (recvTicks[i] - t0) * 1000.0 / Stopwatch.Frequency >= lo && (recvTicks[i] - t0) * 1000.0 / Stopwatch.Frequency < hi).ToArray();
            if (sendIdx.Length == 0 && recvIdx.Length == 0) continue;
            double sendP95 = 0;
            if (sendIdx.Length > 0)
            {
                var sendLats = sendIdx.Select(i => lat[i]).OrderBy(v => v).ToArray();
                sendP95 = sendLats[Math.Clamp((int)Math.Ceiling(sendLats.Length * 0.95) - 1, 0, sendLats.Length - 1)];
            }
            Console.Error.WriteLine(string.Format(CultureInfo.InvariantCulture,
                "DIAG bucket {0,2}: send={1,4} recv={2,4} sendAvg={3,7:F2}ms sendP95={4,7:F2}ms recvAvgLat={5,7:F2}ms maxInflight={6,4}chunks ({7:F1}KiB) recvKiB/s={8:F0}",
                bucket, sendIdx.Length, recvIdx.Length,
                sendIdx.Length == 0 ? 0 : sendIdx.Average(i => lat[i]), sendP95,
                recvIdx.Length == 0 ? 0 : recvIdx.Average(i => lat[i]),
                sendIdx.Length == 0 ? 0 : sendIdx.Max(i => inFlightChunks[i]), (sendIdx.Length == 0 ? 0 : sendIdx.Max(i => inFlightChunks[i])) * ChunkBytes / 1024.0,
                recvIdx.Length * ChunkBytes * 1024.0 / Math.Max(1.0, elapsedMs / 10.0)));
        }
    }

    private static string Result(string layer, long bytes, double elapsedMs, double cpuMs, double p95Ms,
        long datagrams, long wireBytes, string notes, object? stats = null)
    {
        double seconds = elapsedMs / 1000.0;
        double gib = bytes / 1073741824.0;
        var result = new Dictionary<string, object?>
        {
            ["layer"] = layer,
            ["bytes"] = bytes,
            ["elapsedMs"] = Math.Round(elapsedMs, 2),
            ["cpuMs"] = Math.Round(cpuMs, 2),
            ["cpuSecondsPerGiB"] = Math.Round(cpuMs / 1000.0 / gib, 4),
            ["mbps"] = Math.Round(bytes * 8.0 / 1e6 / seconds, 2),
            ["datagramsPerSecond"] = Math.Round(datagrams / seconds, 1),
            ["wireBytes"] = wireBytes,
            ["p95Ms"] = Math.Round(p95Ms, 4),
            ["p95Unit"] = layer == "appearance" ? "per-datagram enqueue-to-receive" : "per-16KiB chunk source-timestamp-to-sink-boundary",
            ["notes"] = notes,
            ["stats"] = stats,
        };
        return JsonSerializer.Serialize(result);
    }

    private static async Task<string> RunTerminatorAsync(long bytes)
    {
        bytes = AlignChunks(bytes);
        int chunkCount = (int)(bytes / ChunkBytes);
        IPAddress clientIp = IPAddress.Parse("10.0.0.2"), serverIp = IPAddress.Parse("203.0.113.10");
        const ushort clientPort = 40000, serverPort = 443;
        const uint clientIsn = 1000;
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        using var terminator = new FastTcpTransparentTerminator(new FastTcpOptions { EnableTimers = false }, initialSequenceNumberFactory: () => 5000);
        byte[] syn = FastTcpPacketWriter.Build(clientIp, clientPort, serverIp, serverPort, clientIsn, 0, FastTcpFlags.Syn, 65535, default, FastTcpPacketWriter.BuildSynOptions(1460, -1, false));
        terminator.ProcessIncoming(syn);
        byte[] synAckRaw = await terminator.OutboundPackets.ReadAsync(timeout.Token).ConfigureAwait(false);
        if (!FastTcpPacketCodec.TryParse(synAckRaw, out FastTcpPacket synAck, out FastTcpParseError error)) throw new InvalidOperationException("bad SYN-ACK: " + error);
        uint serverNextSequence = unchecked(synAck.SequenceNumber + 1);
        uint clientNextSequence = unchecked(clientIsn + 1);
        terminator.ProcessIncoming(FastTcpPacketWriter.Build(clientIp, clientPort, serverIp, serverPort, clientNextSequence, serverNextSequence, FastTcpFlags.Ack, 65535));
        FastTcpClient accepted = await terminator.AcceptAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5), timeout.Token).ConfigureAwait(false);
        byte[] request = "GET /bench HTTP/1.0\r\nHost: bench\r\n\r\n"u8.ToArray();
        terminator.ProcessIncoming(FastTcpPacketWriter.Build(clientIp, clientPort, serverIp, serverPort, clientNextSequence, serverNextSequence, FastTcpFlags.Ack | FastTcpFlags.Psh, 65535, request));
        clientNextSequence = unchecked(clientNextSequence + (uint)request.Length);

        long[] sendTicks = new long[chunkCount];
        long[] recvTicks = new long[chunkCount];
        long received = 0, serverPackets = 0, serverBytes = 0;
        int boundary = 0;
        using var peerCts = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        Task peerTask = Task.Run(async () =>
        {
            uint expected = serverNextSequence;
            while (received < bytes && !peerCts.IsCancellationRequested)
            {
                byte[] raw = await terminator.OutboundPackets.ReadAsync(peerCts.Token).ConfigureAwait(false);
                serverPackets++;
                serverBytes += raw.Length;
                if (!FastTcpPacketCodec.TryParse(raw, out FastTcpPacket packet, out _)) continue;
                if (!packet.SourceAddress.Equals(serverIp) || packet.SourcePort != serverPort) continue;
                if (packet.Payload.Length > 0)
                {
                    if (packet.SequenceNumber == expected)
                    {
                        expected = unchecked(expected + (uint)packet.Payload.Length);
                        received += packet.Payload.Length;
                        long now = Stopwatch.GetTimestamp();
                        while (boundary < chunkCount && received >= (long)(boundary + 1) * ChunkBytes)
                        {
                            recvTicks[boundary] = now;
                            boundary++;
                        }
                    }
                }
                byte[] ack = FastTcpPacketWriter.Build(clientIp, clientPort, serverIp, serverPort, clientNextSequence, expected, FastTcpFlags.Ack, 65535);
                terminator.ProcessIncoming(ack);
            }
        }, peerCts.Token);
        byte[] chunk = MakeChunk();
        Process process = Process.GetCurrentProcess();
        TimeSpan cpuStart = process.TotalProcessorTime;
        Stopwatch timer = Stopwatch.StartNew();
        for (int i = 0; i < chunkCount; i++)
        {
            sendTicks[i] = Stopwatch.GetTimestamp();
            await accepted.Stream.WriteAsync(chunk, timeout.Token).ConfigureAwait(false);
        }
        await peerTask.ConfigureAwait(false);
        timer.Stop();
        TimeSpan cpuEnd = process.TotalProcessorTime;
        double elapsedMs = timer.Elapsed.TotalMilliseconds;
        double cpuMs = (cpuEnd - cpuStart).TotalMilliseconds;
        if (received < bytes) throw new IOException("terminator peer received only " + received + " of " + bytes + " bytes.");
        string stats = JsonSerializer.Serialize(new { terminator = terminator.GetStatistics(), accepted = accepted.GetSnapshot() });
        await accepted.DisposeAsync().ConfigureAwait(false);
        return Result("terminator", bytes, elapsedMs, cpuMs, PercentileMs(sendTicks, recvTicks), serverPackets, serverBytes,
            "in-process synthetic TCP peer, immediate ACK, no TUN/kernel/client relay; FastTcpOptions.EnableTimers=false; peer harness CPU included", stats);
    }

    private static async Task<string> RunAppearanceAsync(long bytes)
    {
        int innerPayloadBytes = StreamCoreWire.CompactHeaderBytes + SymbolBytes;
        long count = bytes / innerPayloadBytes;
        bytes = count * innerPayloadBytes;
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        byte[] admissionKey = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var serverEndPoint = new IPEndPoint(IPAddress.Loopback, 18080);
        FakeTcpAppearanceServer? serverRef = null;
        FakeTcpAppearanceClient? clientRef = null;
        LabWire? wire = null;
        wire = UsePooledWire
            ? new PooledWirePump(packet => clientRef!.ProcessIncomingPacket(packet), packet => serverRef!.ProcessIncomingPacket(packet))
            : new LegacyWirePump(packet => clientRef!.ProcessIncomingPacket(packet), packet => serverRef!.ProcessIncomingPacket(packet));
        FakeTcpAppearanceServer server = new(new FakeTcpAppearanceServerOptions
        {
            ListenEndPoint = serverEndPoint, AdmissionKey = admissionKey, RequireAdmission = !UseRecordLook, EnableCover = false,
            EnableTlsRecordLook = UseRecordLook, EnableTcpTimestamps = UseTcpTimestamps,
        }, wire.ServerSink);
        serverRef = server;
        FakeTcpAppearanceClient client = new(new FakeTcpAppearanceClientOptions
        {
            LocalAddress = IPAddress.Loopback, ServerEndPoint = serverEndPoint, AdmissionKey = admissionKey,
            EnableTlsRecordLook = UseRecordLook, SendSynAdmissionToken = !UseRecordLook,
            EnableTcpTimestamps = UseTcpTimestamps,
            SynRetryMs = 50, MaxSynAttempts = 10,
        }, wire.ClientSink);
        clientRef = client;
        try
        {
            FakeTcpAppearanceSessionTransport clientTransport = await client.ConnectAsync(0, timeout.Token).ConfigureAwait(false);
            byte[] payload = new byte[innerPayloadBytes];
            for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 17 + 3);
            if (UseRecordLook)
            {
                // Tokenless hardened appearance classifies the first payload as a StreamCore-looking flow;
                // the rest stays opaque lab data and is never handed to a StreamCore/TLS session.
                payload[0] = (byte)'T'; payload[1] = (byte)'S';
                payload[2] = StreamCoreWire.Version3; payload[3] = (byte)StreamCorePacketKind.Data;
            }
            // Appearance accept is published on the first data packet; send one warm-up datagram and drain it.
            clientTransport.Send(payload);
            FakeTcpAppearanceAcceptedClient accepted = await server.AcceptAsync(timeout.Token).ConfigureAwait(false);
            byte[] warmBuffer = new byte[innerPayloadBytes];
            int warmLength = await accepted.Transport.ReceiveAsync(warmBuffer, timeout.Token).ConfigureAwait(false);
            if (warmLength != innerPayloadBytes) throw new IOException("appearance warm-up length " + warmLength);
            if (Debug) Console.Error.WriteLine("appearance: handshake complete, count=" + count);
            long[] sendTicks = new long[count];
            long[] recvTicks = new long[count];
            long received = 0;
            Task receiveTask = Task.Run(() =>
            {
                var batch = new StreamCoreInboundDatagram[32];
                while (received < count)
                {
                    int n = accepted.Transport.ReceiveBatch(batch, timeout.Token);
                    long now = Stopwatch.GetTimestamp();
                    for (int i = 0; i < n && received < count; i++)
                    {
                        recvTicks[received++] = now;
                        accepted.Transport.Release(batch[i]);
                    }
                    Volatile.Write(ref received, received);
                    if (Debug && received % 4096 == 0) Console.Error.WriteLine("appearance receiver: " + received);
                }
            }, timeout.Token);
            Process process = Process.GetCurrentProcess();
            TimeSpan cpuStart = process.TotalProcessorTime;
            Stopwatch timer = Stopwatch.StartNew();
            for (long i = 0; i < count; i++)
            {
                // Lab flow control keeps the receiver under the default 4096-datagram inbound limit; drops would
                // otherwise be intentional appearance behaviour and the receiver would wait for missing datagrams.
                while (i - Volatile.Read(ref received) > 1024) Thread.Yield();
                sendTicks[i] = Stopwatch.GetTimestamp();
                clientTransport.Send(payload);
                if (Debug && (i + 1) % 1024 == 0) Console.Error.WriteLine("appearance sender: " + (i + 1));
            }
            await receiveTask.ConfigureAwait(false);
            timer.Stop();
            TimeSpan cpuEnd = process.TotalProcessorTime;
            FakeTcpAppearanceTransportStats stats = clientTransport.GetStats();
            if (received != count) throw new IOException("appearance received " + received + " of " + count + " datagrams.");
            string result = Result("appearance", bytes, timer.Elapsed.TotalMilliseconds, (cpuEnd - cpuStart).TotalMilliseconds,
                PercentileMs(sendTicks, recvTicks), count, stats.WireBytesSent,
                "in-process synthetic unreliable appearance wire, " + innerPayloadBytes + "B inner payload per PSH|ACK segment, recordLook=" + UseRecordLook + ", tcpTimestamps=" + UseTcpTimestamps + ", no StreamCore/TLS; " + (UsePooledWire ? "pooled batch wire pump" : "BlockingCollection pump") + " and batch receiver included; server inbound queue default limits may drop if receiver falls behind", stats);
            return result;
        }
        finally
        {
            await wire.DisposeAsync().ConfigureAwait(false);
            if (clientRef is not null) await clientRef.DisposeAsync().ConfigureAwait(false);
            if (serverRef is not null) await serverRef.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static async Task<string> RunStreamCoreAsync(long bytes, double initialRateMbps)
    {
        bytes = AlignChunks(bytes);
        int chunkCount = (int)(bytes / ChunkBytes);
        ProtocolConfig config = CreateProtocol(initialRateMbps);
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        using Socket serverSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        serverSocket.ReceiveBufferSize = 8 << 20;
        serverSocket.SendBufferSize = 8 << 20;
        serverSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        using Socket clientSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        clientSocket.ReceiveBufferSize = 8 << 20;
        clientSocket.SendBufferSize = 8 << 20;
        clientSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        clientSocket.Connect(serverSocket.LocalEndPoint!);
        serverSocket.Connect(clientSocket.LocalEndPoint!);
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        using StreamCoreDuplexSession client = new(clientSocket, new StreamCoreSessionContext(id, StreamCoreRole.Initiator), config, leaveOpen: false);
        using StreamCoreDuplexSession server = new(serverSocket, new StreamCoreSessionContext(id, StreamCoreRole.Responder), config, leaveOpen: false);
        long[] sendTicks = new long[chunkCount];
        long[] recvTicks = new long[chunkCount];
        byte[] chunk = MakeChunk();
        Process process = Process.GetCurrentProcess();
        TimeSpan cpuStart = process.TotalProcessorTime;
        Stopwatch timer = Stopwatch.StartNew();
        Task writer = Task.Run(async () =>
        {
            for (int i = 0; i < chunkCount; i++)
            {
                sendTicks[i] = Stopwatch.GetTimestamp();
                await client.Stream.WriteAsync(chunk, timeout.Token).ConfigureAwait(false);
            }
            await client.CompleteWritingAsync(timeout.Token).ConfigureAwait(false);
        }, timeout.Token);
        long received = 0;
        int boundary = 0;
        byte[] buffer = new byte[ChunkBytes];
        while (received < bytes)
        {
            int n = await server.Stream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false);
            if (n == 0) throw new EndOfStreamException("StreamCore UDP reader ended after " + received + " bytes.");
            received += n;
            long now = Stopwatch.GetTimestamp();
            while (boundary < chunkCount && received >= (long)(boundary + 1) * ChunkBytes)
            {
                recvTicks[boundary] = now;
                boundary++;
            }
        }
        await writer.ConfigureAwait(false);
        timer.Stop();
        TimeSpan cpuEnd = process.TotalProcessorTime;
        StreamCoreSessionStats clientStats = client.GetStats();
        StreamCoreSessionStats serverStats = server.GetStats();
        double p95 = PercentileMs(sendTicks, recvTicks);
        return Result("streamcore", bytes, timer.Elapsed.TotalMilliseconds, (cpuEnd - cpuStart).TotalMilliseconds, p95,
            clientStats.DatagramsSent, (long)clientStats.DatagramsSent * config.PacketWireBytes,
            "real UDP sockets on loopback 127.0.0.1, BBR/FEC/HARQ wired, no TLS/mux/appearance; client and server session CPU both counted", new { client = clientStats, server = serverStats });
    }

    private static async Task<string> RunFullStackAsync(long bytes, double initialRateMbps)
    {
        bytes = AlignChunks(bytes);
        int chunkCount = (int)(bytes / ChunkBytes);
        ProtocolConfig config = CreateProtocol(initialRateMbps);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        using V2CarrierLabFixtures fixtures = V2CarrierLabFixtures.Create("localhost");
        var muxOptions = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = FlowWindowBytes,
            MaxConcurrentFlows = 8,
            FlowOpenTimeout = TimeSpan.FromSeconds(5),
            IdleTimeout = TimeSpan.FromSeconds(20),
        };
        var clientTlsOptions = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost",
            TrustRoots = new X509Certificate2Collection { fixtures.Root },
            BearerToken = fixtures.BearerToken,
            ProtocolConfig = config,
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        var serverTlsOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = fixtures.Leaf,
            Authenticator = fixtures.Tokens,
            ProtocolConfig = config,
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        using var entry = new TcpListener(IPAddress.Loopback, 0);
        entry.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
        int entryPort = ((IPEndPoint)entry.LocalEndpoint).Port;
        var serverEndPoint = new IPEndPoint(IPAddress.Loopback, 18080);
        FakeTcpStreamCoreServer? streamServerRef = null;
        FakeTcpAppearanceClient? appClientRef = null;
        LabWire? wire = null;
        FakeTcpAppearanceSessionTransport? serverTransport = null;
        StreamCoreTlsSession? serverTls = null;
        StreamCoreTlsSession? clientTls = null;
        TunnelSessionServer? tunnelServer = null;
        TunnelClientSession? tunnelClient = null;
        TunnelFlow? flow = null;
        Task backendTask = Task.CompletedTask;
        Task toFlow = Task.CompletedTask;
        Task fromFlow = Task.CompletedTask;
        try
        {
            wire = UsePooledWire
                ? new PooledWirePump(packet => appClientRef!.ProcessIncomingPacket(packet), packet => streamServerRef!.ProcessIncomingPacket(packet))
                : new LegacyWirePump(packet => appClientRef!.ProcessIncomingPacket(packet), packet => streamServerRef!.ProcessIncomingPacket(packet));
            FakeTcpStreamCoreServer streamServer = new(new FakeTcpAppearanceServerOptions
            {
                ListenEndPoint = serverEndPoint, AdmissionKey = fixtures.AdmissionKey, RequireAdmission = !UseRecordLook, EnableCover = false,
                EnableTlsRecordLook = UseRecordLook, EnableTcpTimestamps = UseTcpTimestamps,
            }, wire.ServerSink, protocolConfig: config);
            streamServerRef = streamServer;
            FakeTcpAppearanceClient appClient = new(new FakeTcpAppearanceClientOptions
            {
                LocalAddress = IPAddress.Loopback, ServerEndPoint = serverEndPoint, AdmissionKey = fixtures.AdmissionKey,
                EnableTlsRecordLook = UseRecordLook, SendSynAdmissionToken = !UseRecordLook,
                EnableTcpTimestamps = UseTcpTimestamps,
                SynRetryMs = 50, MaxSynAttempts = 10,
            }, wire.ClientSink);
            appClientRef = appClient;
            tunnelServer = new TunnelSessionServer(new TunnelEstablishedServerOptions
            {
                Authorizer = new AllowAllExitAuthorizer(),
                Connector = new SocketTcpExitConnector(),
                MuxOptions = muxOptions,
                MaxConcurrentSessions = 2,
                MaxConcurrentFlows = 8,
                RelayBufferSize = RelayBufferBytes,
                ConnectTimeout = TimeSpan.FromSeconds(5),
            });
            TunnelSessionServer admittedServer = tunnelServer;
            var serverReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task serverTask = Task.Run(async () =>
            {
                try
                {
                    FakeTcpStreamCoreAcceptedSession accepted = await streamServer.AcceptAsync(timeout.Token).ConfigureAwait(false);
                    serverTransport = accepted.Transport;
                    serverTls = await StreamCoreTlsSecurity.CreateServerAsync(accepted.Transport, accepted.Context, serverTlsOptions, timeout.Token).ConfigureAwait(false);
                    if (!admittedServer.TryStartAdmittedSession(serverTls)) throw new IOException("TunnelSessionServer refused admitted TLS session.");
                    serverReady.TrySetResult();
                }
                catch (Exception exception)
                {
                    serverReady.TrySetException(exception);
                }
            }, timeout.Token);
            FakeTcpAppearanceSessionTransport clientTransport = await appClient.ConnectAsync(0, timeout.Token).ConfigureAwait(false);
            clientTls = await StreamCoreTlsSecurity.CreateClientAsync(clientTransport, clientTlsOptions, timeout.Token).ConfigureAwait(false);
            tunnelClient = TunnelClientSession.CreateAdmitted(clientTls, muxOptions);
            await serverReady.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
            await serverTask.ConfigureAwait(false);
            using var localTest = new TcpClient();
            await localTest.ConnectAsync(IPAddress.Loopback, entryPort, timeout.Token).ConfigureAwait(false);
            using var localAccepted = await entry.AcceptTcpClientAsync(timeout.Token).ConfigureAwait(false);
            byte[] openPayload = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, backendPort));
            flow = await tunnelClient.OpenFlowAsync(openPayload, timeout.Token).ConfigureAwait(false);
            NetworkStream localStream = localAccepted.GetStream();
            NetworkStream testStream = localTest.GetStream();
            long[] sendTicks = new long[chunkCount];
            long[] recvTicks = new long[chunkCount];
            byte[] chunk = MakeChunk();
            backendTask = Task.Run(async () =>
            {
                using TcpClient backendClient = await backend.AcceptTcpClientAsync(timeout.Token).ConfigureAwait(false);
                NetworkStream stream = backendClient.GetStream();
                byte[] trigger = new byte[1];
                int read = 0;
                while (read < 1)
                {
                    int n = await stream.ReadAsync(trigger.AsMemory(read, 1), timeout.Token).ConfigureAwait(false);
                    if (n == 0) throw new EndOfStreamException("backend trigger EOF.");
                    read += n;
                }
                for (int i = 0; i < chunkCount; i++)
                {
                    sendTicks[i] = Stopwatch.GetTimestamp();
                    await stream.WriteAsync(chunk, timeout.Token).ConfigureAwait(false);
                }
                await stream.FlushAsync(timeout.Token).ConfigureAwait(false);
            }, timeout.Token);
            toFlow = Task.Run(async () =>
            {
                byte[] buffer = new byte[CopyBufferBytes];
                int n;
                while ((n = await localStream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false)) > 0)
                    await flow.WriteAsync(buffer.AsMemory(0, n), timeout.Token).ConfigureAwait(false);
                await flow.CompleteWritesAsync(timeout.Token).ConfigureAwait(false);
            }, timeout.Token);
            fromFlow = Task.Run(async () =>
            {
                byte[] buffer = new byte[CopyBufferBytes];
                int n;
                while ((n = await flow.ReadAsync(buffer, timeout.Token).ConfigureAwait(false)) > 0)
                    await localStream.WriteAsync(buffer.AsMemory(0, n), timeout.Token).ConfigureAwait(false);
            }, timeout.Token);
            Process process = Process.GetCurrentProcess();
            TimeSpan cpuStart = process.TotalProcessorTime;
            Stopwatch timer = Stopwatch.StartNew();
            await testStream.WriteAsync(new byte[] { 1 }, timeout.Token).ConfigureAwait(false);
            long received = 0;
            int boundary = 0;
            byte[] readBuffer = new byte[ChunkBytes];
            while (received < bytes)
            {
                int n = await testStream.ReadAsync(readBuffer, timeout.Token).ConfigureAwait(false);
                if (n == 0) throw new EndOfStreamException("local kernel TCP entry ended after " + received + " bytes.");
                received += n;
                long now = Stopwatch.GetTimestamp();
                while (boundary < chunkCount && received >= (long)(boundary + 1) * ChunkBytes)
                {
                    recvTicks[boundary] = now;
                    boundary++;
                }
            }
            timer.Stop();
            TimeSpan cpuEnd = process.TotalProcessorTime;
            if (Environment.GetEnvironmentVariable("LAYERBENCH_DIAG") == "1")
                PrintLatencyDiagnostics(sendTicks, recvTicks, timer.Elapsed.TotalMilliseconds);
            FakeTcpAppearanceTransportStats appearanceStats = serverTransport!.GetStats();
            StreamCoreSessionStats? streamStats = serverTls?.GetStreamCoreStats();
            TunnelServerSessionStats tunnelStats = tunnelServer.GetStats();
            double p95 = PercentileMs(sendTicks, recvTicks);
            return Result("full", bytes, timer.Elapsed.TotalMilliseconds, (cpuEnd - cpuStart).TotalMilliseconds, p95,
                appearanceStats.DatagramsSent, appearanceStats.WireBytesSent,
                "local kernel TCP listener entry -> one appearance stream + one StreamCore TLS1.3/TS1Q -> TunnelCore shared session admitted -> one TcpExit flow -> loopback backend; both endpoints and synthetic wire in one process; kernel TCP entry replaces TUN terminator; wire=" + (UsePooledWire ? "pooled" : "legacy") + "; recordLook=" + UseRecordLook + "; tcpTimestamps=" + UseTcpTimestamps + "; symbol=" + SymbolBytes + "; window=" + FlowWindowBytes + "; relay=" + RelayBufferBytes + "; copy=" + CopyBufferBytes, new { appearance = appearanceStats, streamCore = streamStats, tunnel = tunnelStats });
        }
        finally
        {
            timeout.Cancel();
            try { if (flow is not null) await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (wire is not null) await wire.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (tunnelClient is not null) await tunnelClient.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (tunnelServer is not null) await tunnelServer.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (appClientRef is not null) await appClientRef.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (streamServerRef is not null) await streamServerRef.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { await Task.WhenAll(backendTask, toFlow, fromFlow).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private sealed class AllowAllExitAuthorizer : ITcpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(true);
    }

    private interface LabWire : IAsyncDisposable
    {
        IFakeTcpPacketSink ClientSink { get; }
        IFakeTcpPacketSink ServerSink { get; }
    }

    private sealed class LegacyPacketSink : IFakeTcpPacketSink
    {
        private readonly Action<byte[]> _enqueue;
        public LegacyPacketSink(Action<byte[]> enqueue) => _enqueue = enqueue;
        public void Send(ReadOnlySpan<byte> packet) => _enqueue(packet.ToArray());
    }

    /// <summary>Lab-only in-process raw packet wire: each direction is a blocking collection drained by one pump task.</summary>
    private sealed class LegacyWirePump : LabWire
    {
        private readonly BlockingCollection<byte[]> _toClient = new(new ConcurrentQueue<byte[]>());
        private readonly BlockingCollection<byte[]> _toServer = new(new ConcurrentQueue<byte[]>());
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _clientPump;
        private readonly Task _serverPump;
        private int _clientQueued, _serverQueued;
        private long _clientBytes, _serverBytes;

        public LegacyWirePump(Action<ReadOnlyMemory<byte>> deliverToClient, Action<ReadOnlyMemory<byte>> deliverToServer)
        {
            _clientPump = Task.Run(() => Pump(_toClient, deliverToClient), _stop.Token);
            _serverPump = Task.Run(() => Pump(_toServer, deliverToServer), _stop.Token);
            ClientSink = new LegacyPacketSink(packet => EnqueueClient(packet));
            ServerSink = new LegacyPacketSink(packet => EnqueueServer(packet));
        }

        public IFakeTcpPacketSink ClientSink { get; }
        public IFakeTcpPacketSink ServerSink { get; }

        public void EnqueueClient(byte[] packet) { Interlocked.Increment(ref _serverQueued); Interlocked.Add(ref _serverBytes, packet.Length); _toServer.Add(packet); }
        public void EnqueueServer(byte[] packet) { Interlocked.Increment(ref _clientQueued); Interlocked.Add(ref _clientBytes, packet.Length); _toClient.Add(packet); }

        private Task Pump(BlockingCollection<byte[]> queue, Action<ReadOnlyMemory<byte>> deliver)
        {
            try
            {
                foreach (byte[] packet in queue.GetConsumingEnumerable(_stop.Token)) deliver(packet);
            }
            catch (OperationCanceledException) { }
            catch (InvalidOperationException) { }
            return Task.CompletedTask;
        }

        public async ValueTask DisposeAsync()
        {
            _stop.Cancel();
            _toClient.CompleteAdding();
            _toServer.CompleteAdding();
            try { await Task.WhenAll(_clientPump, _serverPump).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception) { }
            _toClient.Dispose();
            _toServer.Dispose();
            _stop.Dispose();
        }
    }

    /// <summary>Lab-only pooled wire: one dedicated consumer per direction, batched queue handoff, no per-packet GC allocation.</summary>
    private sealed class PooledWirePump : LabWire
    {
        private readonly PooledWireQueue _toClient;
        private readonly PooledWireQueue _toServer;

        public PooledWirePump(Action<ReadOnlyMemory<byte>> deliverToClient, Action<ReadOnlyMemory<byte>> deliverToServer)
        {
            _toClient = new PooledWireQueue(deliverToClient);
            _toServer = new PooledWireQueue(deliverToServer);
            ClientSink = _toServer;
            ServerSink = _toClient;
        }

        public IFakeTcpPacketSink ClientSink { get; }
        public IFakeTcpPacketSink ServerSink { get; }

        public async ValueTask DisposeAsync()
        {
            await _toClient.DisposeAsync().ConfigureAwait(false);
            await _toServer.DisposeAsync().ConfigureAwait(false);
        }
    }

    private sealed class PooledWireQueue : IFakeTcpPacketSink, IAsyncDisposable
    {
        private readonly struct WirePacket
        {
            public WirePacket(byte[] buffer, int length) { Buffer = buffer; Length = length; }
            public byte[] Buffer { get; }
            public int Length { get; }
        }

        private readonly Action<ReadOnlyMemory<byte>> _deliver;
        private readonly object _gate = new();
        private readonly Queue<WirePacket> _pending = new();
        private readonly Thread _thread;
        private readonly WirePacket[] _batch = new WirePacket[32];
        private bool _waiting;
        private int _stopping;

        public PooledWireQueue(Action<ReadOnlyMemory<byte>> deliver)
        {
            _deliver = deliver;
            _thread = new Thread(Run) { IsBackground = true, Name = "LayerBench-wire" };
            _thread.Start();
        }

        public void Send(ReadOnlySpan<byte> packet)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(packet.Length);
            packet.CopyTo(buffer);
            lock (_gate)
            {
                if (Volatile.Read(ref _stopping) != 0)
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                    return;
                }
                _pending.Enqueue(new WirePacket(buffer, packet.Length));
                if (_waiting)
                {
                    _waiting = false;
                    Monitor.Pulse(_gate);
                }
            }
        }

        private void Run()
        {
            while (true)
            {
                int count = 0;
                lock (_gate)
                {
                    while (_pending.Count == 0 && Volatile.Read(ref _stopping) == 0)
                    {
                        _waiting = true;
                        Monitor.Wait(_gate);
                    }
                    if (_pending.Count == 0) break;
                    while (count < _batch.Length && _pending.Count > 0) _batch[count++] = _pending.Dequeue();
                }
                for (int i = 0; i < count; i++)
                {
                    try { _deliver(_batch[i].Buffer.AsMemory(0, _batch[i].Length)); }
                    catch (Exception) { }
                    ArrayPool<byte>.Shared.Return(_batch[i].Buffer);
                    _batch[i] = default;
                }
                if (Volatile.Read(ref _stopping) != 0) break;
            }
        }

        public async ValueTask DisposeAsync()
        {
            Interlocked.Exchange(ref _stopping, 1);
            lock (_gate) Monitor.PulseAll(_gate);
            try { _thread.Join(TimeSpan.FromSeconds(2)); } catch (Exception) { }
            List<WirePacket>? drained = null;
            lock (_gate)
            {
                while (_pending.Count > 0) (drained ??= []).Add(_pending.Dequeue());
            }
            if (drained is not null)
                foreach (WirePacket packet in drained) ArrayPool<byte>.Shared.Return(packet.Buffer);
            await ValueTask.CompletedTask.ConfigureAwait(false);
        }
    }
}
