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
    private const int AppearanceDatagramBytes = 1439; // StreamCore wire v3: 27B header + 1412B symbol
    private static bool Debug => Environment.GetEnvironmentVariable("LAYERBENCH_DEBUG") == "1";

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
                default: throw new ArgumentException("Unknown layer-bench argument: " + arg);
            }
        }
        if (bytes < ChunkBytes) throw new ArgumentException("--bytes must be at least 16384.");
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
            K = 64, SymbolBytes = 1412, MtuBytes = 1500,
            AdaptiveMaxBaseParityRows = 8, ReportIntervalMs = 5,
            InitialRateMbps = initialRateMbps, TailFlushMs = 5,
        };
        StreamCoreFairRatePolicy.EnsureFairCapacity(config);
        config.Validate();
        return config;
    }

    private static long AlignChunks(long bytes) => bytes / ChunkBytes * ChunkBytes;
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
        long count = bytes / AppearanceDatagramBytes;
        bytes = count * AppearanceDatagramBytes;
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        byte[] admissionKey = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var serverEndPoint = new IPEndPoint(IPAddress.Loopback, 18080);
        FakeTcpAppearanceServer? serverRef = null;
        FakeTcpAppearanceClient? clientRef = null;
        WirePump? wire = null;
        FakeTcpAppearanceServer server = new(new FakeTcpAppearanceServerOptions
        {
            ListenEndPoint = serverEndPoint, AdmissionKey = admissionKey, RequireAdmission = true, EnableCover = false, EnableTlsRecordLook = false,
        }, packet => wire!.EnqueueServer(packet));
        serverRef = server;
        FakeTcpAppearanceClient client = new(new FakeTcpAppearanceClientOptions
        {
            LocalAddress = IPAddress.Loopback, ServerEndPoint = serverEndPoint, AdmissionKey = admissionKey,
            EnableTlsRecordLook = false, SendSynAdmissionToken = true, SynRetryMs = 50, MaxSynAttempts = 10,
        }, packet => wire!.EnqueueClient(packet));
        clientRef = client;
        wire = new WirePump(packet => clientRef.ProcessIncomingPacket(packet), packet => serverRef.ProcessIncomingPacket(packet));
        try
        {
            FakeTcpAppearanceSessionTransport clientTransport = await client.ConnectAsync(0, timeout.Token).ConfigureAwait(false);
            byte[] payload = new byte[AppearanceDatagramBytes];
            for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 17 + 3);
            // Appearance accept is published on the first data packet; send one warm-up datagram and drain it.
            clientTransport.Send(payload);
            FakeTcpAppearanceAcceptedClient accepted = await server.AcceptAsync(timeout.Token).ConfigureAwait(false);
            byte[] warmBuffer = new byte[AppearanceDatagramBytes];
            int warmLength = await accepted.Transport.ReceiveAsync(warmBuffer, timeout.Token).ConfigureAwait(false);
            if (warmLength != AppearanceDatagramBytes) throw new IOException("appearance warm-up length " + warmLength);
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
                "in-process synthetic unreliable appearance wire, 1439B payload per PSH|ACK segment, no StreamCore/TLS; BlockingCollection pump and batch receiver included; server inbound queue default limits may drop if receiver falls behind", stats);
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
            FlowReceiveWindowBytes = 256 * 1024,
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
        WirePump? wire = null;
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
            FakeTcpStreamCoreServer streamServer = new(new FakeTcpAppearanceServerOptions
            {
                ListenEndPoint = serverEndPoint, AdmissionKey = fixtures.AdmissionKey, RequireAdmission = true, EnableCover = false, EnableTlsRecordLook = false,
            }, packet => wire!.EnqueueServer(packet));
            streamServerRef = streamServer;
            FakeTcpAppearanceClient appClient = new(new FakeTcpAppearanceClientOptions
            {
                LocalAddress = IPAddress.Loopback, ServerEndPoint = serverEndPoint, AdmissionKey = fixtures.AdmissionKey,
                EnableTlsRecordLook = false, SendSynAdmissionToken = true, SynRetryMs = 50, MaxSynAttempts = 10,
            }, packet => wire!.EnqueueClient(packet));
            appClientRef = appClient;
            wire = new WirePump(packet => appClientRef.ProcessIncomingPacket(packet), packet => streamServerRef.ProcessIncomingPacket(packet));
            tunnelServer = new TunnelSessionServer(new TunnelEstablishedServerOptions
            {
                Authorizer = new AllowAllExitAuthorizer(),
                Connector = new SocketTcpExitConnector(),
                MuxOptions = muxOptions,
                MaxConcurrentSessions = 2,
                MaxConcurrentFlows = 8,
                RelayBufferSize = 64 * 1024,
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
                byte[] buffer = new byte[ChunkBytes];
                int n;
                while ((n = await localStream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false)) > 0)
                    await flow.WriteAsync(buffer.AsMemory(0, n), timeout.Token).ConfigureAwait(false);
                await flow.CompleteWritesAsync(timeout.Token).ConfigureAwait(false);
            }, timeout.Token);
            fromFlow = Task.Run(async () =>
            {
                byte[] buffer = new byte[ChunkBytes];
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
            FakeTcpAppearanceTransportStats appearanceStats = serverTransport!.GetStats();
            StreamCoreSessionStats? streamStats = serverTls?.GetStreamCoreStats();
            TunnelServerSessionStats tunnelStats = tunnelServer.GetStats();
            double p95 = PercentileMs(sendTicks, recvTicks);
            return Result("full", bytes, timer.Elapsed.TotalMilliseconds, (cpuEnd - cpuStart).TotalMilliseconds, p95,
                appearanceStats.DatagramsSent, appearanceStats.WireBytesSent,
                "local kernel TCP listener entry -> one appearance stream + one StreamCore TLS1.3/TS1Q -> TunnelCore shared session admitted -> one TcpExit flow -> loopback backend; both endpoints and synthetic wire in one process; kernel TCP entry replaces TUN terminator", new { appearance = appearanceStats, streamCore = streamStats, tunnel = tunnelStats });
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

    /// <summary>Lab-only in-process raw packet wire: each direction is a blocking collection drained by one pump task.</summary>
    private sealed class WirePump : IAsyncDisposable
    {
        private readonly BlockingCollection<byte[]> _toClient = new(new ConcurrentQueue<byte[]>());
        private readonly BlockingCollection<byte[]> _toServer = new(new ConcurrentQueue<byte[]>());
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _clientPump;
        private readonly Task _serverPump;
        private int _clientQueued, _serverQueued;
        private long _clientBytes, _serverBytes;

        public WirePump(Action<ReadOnlyMemory<byte>> deliverToClient, Action<ReadOnlyMemory<byte>> deliverToServer)
        {
            _clientPump = Task.Run(() => Pump(_toClient, deliverToClient), _stop.Token);
            _serverPump = Task.Run(() => Pump(_toServer, deliverToServer), _stop.Token);
        }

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
}
