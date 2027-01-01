using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.FastTcp.Experiment;

/// <summary>
/// Two-process (endpoint-separated) lab attribution: client and server run in separate OS processes and exchange
/// appearance IP packets as UDP/loopback datagrams. Same-host only: fixtures/ready files are shared through a
/// temporary directory and both processes use the same monotonic clock for per-chunk latency. Not a WAN benchmark.
/// </summary>
internal static class EndpointBenchmarkExperiment
{
    private const int ChunkBytes = 16 * 1024;
    private const int ListenPort = 18080;

    private sealed class Options
    {
        public string Role = "client";
        public string FixturesDir = "";
        public long Bytes = 32L << 20;
        public double InitialRateMbps = 500;
        public bool UseRecordLook = false;
        public int SymbolBytes = 1412;
        public int FlowWindowBytes = 4 * 1024 * 1024;
        public int RelayBufferBytes = 64 * 1024;
        public int CopyBufferBytes = ChunkBytes;
        public int UdpPort = 19000;
        public int ControlPort = 19001;
        public int TimeoutSeconds = 90;
    }

    public static async Task<int> RunAsync(string[] args)
    {
        var options = Parse(args);
        if (options.Role == "server") return await RunServerAsync(options).ConfigureAwait(false);
        if (options.Role == "client") return await RunClientAsync(options).ConfigureAwait(false);
        throw new ArgumentException("--role must be server or client.");
    }

    private static Options Parse(string[] args)
    {
        var o = new Options();
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            string Value() => i + 1 < args.Length ? args[++i] : throw new ArgumentException("Missing value after " + arg);
            switch (arg)
            {
                case "--role": o.Role = Value(); break;
                case "--fixtures-dir": o.FixturesDir = Value(); break;
                case "--bytes": o.Bytes = long.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--initial-rate-mbps": o.InitialRateMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--record-look": o.UseRecordLook = ParseBool(Value(), arg); break;
                case "--symbol-bytes": o.SymbolBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--flow-window-bytes": o.FlowWindowBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--relay-buffer-bytes": o.RelayBufferBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--copy-buffer-bytes": o.CopyBufferBytes = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--udp-port": o.UdpPort = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--control-port": o.ControlPort = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--timeout-seconds": o.TimeoutSeconds = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                default: throw new ArgumentException("Unknown endpoint-bench argument: " + arg);
            }
        }
        if (string.IsNullOrWhiteSpace(o.FixturesDir)) throw new ArgumentException("--fixtures-dir is required.");
        if (o.Bytes < ChunkBytes || o.Bytes % ChunkBytes != 0) throw new ArgumentException("--bytes must be a positive multiple of 16384.");
        if (o.SymbolBytes is < 64 or > StreamCoreWire.WireMaxSymbolBytes) throw new ArgumentException("--symbol-bytes out of range.");
        if (o.FlowWindowBytes is < 512 or > TunnelProtocol.MaxFlowWindowBytes) throw new ArgumentException("--flow-window-bytes out of range.");
        if (o.RelayBufferBytes is < 512 or > 1024 * 1024) throw new ArgumentException("--relay-buffer-bytes out of range.");
        if (o.CopyBufferBytes is < 512 or > 1024 * 1024) throw new ArgumentException("--copy-buffer-bytes out of range.");
        if (o.TimeoutSeconds is < 5 or > 600) throw new ArgumentException("--timeout-seconds out of range.");
        if (o.UseRecordLook) FakeTcpStreamCoreGeometry.ValidateForRecordLook(CreateProtocol(o.SymbolBytes, o.InitialRateMbps), isIpv6: false, tcpTimestamps: false);
        return o;
    }

    private static bool ParseBool(string value, string name) => value.ToLowerInvariant() switch
    {
        "on" or "true" or "1" => true,
        "off" or "false" or "0" => false,
        _ => throw new ArgumentException(name + " must be on or off."),
    };

    private static ProtocolConfig CreateProtocol(int symbolBytes, double initialRateMbps)
    {
        var config = new ProtocolConfig
        {
            RateControlMode = RateControlMode.Bbr,
            K = 64, SymbolBytes = symbolBytes, MtuBytes = 1500,
            AdaptiveMaxBaseParityRows = 8, ReportIntervalMs = 5,
            InitialRateMbps = initialRateMbps, TailFlushMs = 5,
        };
        StreamCoreFairRatePolicy.EnsureFairCapacity(config);
        config.Validate();
        return config;
    }

    private static TunnelFlowMuxOptions CreateMuxOptions(Options o) => new()
    {
        FlowReceiveWindowBytes = o.FlowWindowBytes,
        MaxConcurrentFlows = 8,
        FlowOpenTimeout = TimeSpan.FromSeconds(5),
        IdleTimeout = TimeSpan.FromSeconds(20),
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

    private sealed class UdpPacketSink : IFakeTcpPacketSink
    {
        private readonly UdpRelay _relay;
        public UdpPacketSink(UdpRelay relay) => _relay = relay;
        public void Send(ReadOnlySpan<byte> packet) => _relay.Send(packet);
    }

    private sealed class UdpRelay : IAsyncDisposable
    {
        private readonly Socket _socket;
        private readonly EndPoint? _fixedPeer;
        private readonly bool _learnPeer;
        private volatile EndPoint? _peer;
        private readonly byte[] _receiveBuffer = new byte[4096];

        public UdpRelay(int localPort, EndPoint? fixedPeer, bool learnPeer)
        {
            _fixedPeer = fixedPeer;
            _learnPeer = learnPeer;
            _peer = fixedPeer;
            _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                _socket.ReceiveBufferSize = 16 * 1024 * 1024;
                _socket.SendBufferSize = 16 * 1024 * 1024;
            }
            catch (SocketException) { }
            _socket.Bind(new IPEndPoint(IPAddress.Loopback, localPort));
        }

        public int Port => ((IPEndPoint)_socket.LocalEndPoint!).Port;
        public IFakeTcpPacketSink Sink => new UdpPacketSink(this);

        public void Send(ReadOnlySpan<byte> packet)
        {
            EndPoint? peer = _peer;
            if (peer is null) return;
            try { _socket.SendTo(packet, SocketFlags.None, peer); }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
        }

        public Task RunAsync(Action<ReadOnlyMemory<byte>> deliver, CancellationToken cancellationToken)
        {
            return Task.Run(() =>
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    try
                    {
                        EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                        int n = _socket.ReceiveFrom(_receiveBuffer, ref from);
                        if (_learnPeer) _peer = from;
                        if (n > 0) deliver(_receiveBuffer.AsMemory(0, n));
                    }
                    catch (ObjectDisposedException) { break; }
                    catch (SocketException) when (cancellationToken.IsCancellationRequested) { break; }
                    catch (SocketException) { }
                    catch (Exception exception) { Console.Error.WriteLine("endpoint-bench udp deliver: " + exception.Message); }
                }
            }, cancellationToken);
        }

        public ValueTask DisposeAsync()
        {
            try { _socket.Close(); } catch (Exception) { }
            _socket.Dispose();
            return ValueTask.CompletedTask;
        }
    }

    private static async Task WriteLineAsync(Stream stream, string line, CancellationToken cancellationToken)
        => await stream.WriteAsync(Encoding.ASCII.GetBytes(line + "\n"), cancellationToken).ConfigureAwait(false);

    private static async Task<string?> ReadLineAsync(Stream stream, CancellationToken cancellationToken)
    {
        byte[] one = new byte[1];
        var builder = new StringBuilder();
        while (true)
        {
            int n = await stream.ReadAsync(one.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
            if (n == 0) return builder.Length == 0 ? null : builder.ToString();
            if (one[0] == (byte)'\n') return builder.ToString();
            if (one[0] != (byte)'\r') builder.Append((char)one[0]);
        }
    }

    private static async Task ReadExactAsync(Stream stream, Memory<byte> destination, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < destination.Length)
        {
            int n = await stream.ReadAsync(destination.Slice(offset), cancellationToken).ConfigureAwait(false);
            if (n == 0) throw new EndOfStreamException("control stream ended early.");
            offset += n;
        }
    }

    private sealed class AllowAllEndpointAuthorizer : ITcpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(true);
    }

    private static async Task<int> RunServerAsync(Options o)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(o.TimeoutSeconds));
        CancellationToken token = timeout.Token;
        using var fixtures = V2CarrierLabFixtures.Create("localhost");
        Directory.CreateDirectory(o.FixturesDir);
        fixtures.WriteClientFixtures(o.FixturesDir);
        var config = CreateProtocol(o.SymbolBytes, o.InitialRateMbps);
        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        using var control = new TcpListener(IPAddress.Loopback, o.ControlPort);
        control.Start();
        await using var relay = new UdpRelay(o.UdpPort, null, learnPeer: true);
        await using var streamServer = new FakeTcpStreamCoreServer(new FakeTcpAppearanceServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, ListenPort),
            AdmissionKey = fixtures.AdmissionKey, RequireAdmission = !o.UseRecordLook, EnableCover = false,
            EnableTlsRecordLook = o.UseRecordLook, EnableTcpTimestamps = false, MtuBytes = 1500,
        }, relay.Sink, protocolConfig: config);
        await using var tunnelServer = new TunnelSessionServer(new TunnelEstablishedServerOptions
        {
            Authorizer = new AllowAllEndpointAuthorizer(),
            Connector = new SocketTcpExitConnector(),
            MuxOptions = CreateMuxOptions(o),
            MaxConcurrentSessions = 2,
            MaxConcurrentFlows = 8,
            RelayBufferSize = o.RelayBufferBytes,
            ConnectTimeout = TimeSpan.FromSeconds(5),
        });
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
        int udpPort = relay.Port;
        int controlPort = ((IPEndPoint)control.LocalEndpoint).Port;
        string readyPath = Path.Combine(o.FixturesDir, "ready.json");
        string temporaryReady = readyPath + ".tmp";
        File.WriteAllText(temporaryReady, JsonSerializer.Serialize(new { udpPort, controlPort, backendPort }));
        File.Move(temporaryReady, readyPath, overwrite: true);
        Task udpTask = relay.RunAsync(packet => streamServer.ProcessIncomingPacket(packet), token);
        using var controlClient = await control.AcceptTcpClientAsync(token).ConfigureAwait(false);
        NetworkStream stream = controlClient.GetStream();
        string? command = await ReadLineAsync(stream, token).ConfigureAwait(false);
        if (command != "GO") throw new IOException("Expected GO on endpoint-bench control stream, got: " + command);
        var serverTlsOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = fixtures.Leaf, Authenticator = fixtures.Tokens, ProtocolConfig = config,
            HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        FakeTcpAppearanceSessionTransport? acceptedTransport = null;
        StreamCoreTlsSession? serverTlsSession = null;
        Task serverTask = Task.Run(async () =>
        {
            FakeTcpStreamCoreAcceptedSession accepted = await streamServer.AcceptAsync(token).ConfigureAwait(false);
            StreamCoreTlsSession tls = await StreamCoreTlsSecurity.CreateServerAsync(accepted.Transport, accepted.Context, serverTlsOptions, token).ConfigureAwait(false);
            if (!tunnelServer.TryStartAdmittedSession(tls)) throw new IOException("TunnelSessionServer refused admitted TLS session.");
            acceptedTransport = accepted.Transport;
            serverTlsSession = tls;
        }, token);
        int chunkCount = (int)(o.Bytes / ChunkBytes);
        long[] sendTicks = new long[chunkCount];
        Process process = Process.GetCurrentProcess();
        Stopwatch timer = new();
        long transferCpuStartTicks = -1;
        Task backendTask = Task.Run(async () =>
        {
            using TcpClient backendClient = await backend.AcceptTcpClientAsync(token).ConfigureAwait(false);
            NetworkStream backendStream = backendClient.GetStream();
            byte[] trigger = new byte[1];
            int read = 0;
            while (read < 1)
            {
                int n = await backendStream.ReadAsync(trigger.AsMemory(read, 1), token).ConfigureAwait(false);
                if (n == 0) throw new EndOfStreamException("backend trigger EOF.");
                read += n;
            }
            Volatile.Write(ref transferCpuStartTicks, process.TotalProcessorTime.Ticks);
            timer.Start();
            byte[] chunk = MakeChunk();
            for (int i = 0; i < chunkCount; i++)
            {
                sendTicks[i] = Stopwatch.GetTimestamp();
                await backendStream.WriteAsync(chunk, token).ConfigureAwait(false);
            }
            await backendStream.FlushAsync(token).ConfigureAwait(false);
        }, token);
        string? done = await ReadLineAsync(stream, token).ConfigureAwait(false);
        if (done != "DONE") throw new IOException("Expected DONE on endpoint-bench control stream, got: " + done);
        await backendTask.ConfigureAwait(false);
        await serverTask.ConfigureAwait(false);
        timer.Stop();
        TimeSpan cpuEnd = process.TotalProcessorTime;
        long cpuStartTicks = Volatile.Read(ref transferCpuStartTicks);
        if (cpuStartTicks < 0) throw new InvalidOperationException("Backend trigger never arrived on server.");
        double cpuMs = TimeSpan.FromTicks(cpuEnd.Ticks - cpuStartTicks).TotalMilliseconds;
        var stats = new Dictionary<string, object?>
        {
            ["serverCpuMs"] = Math.Round(cpuMs, 2),
            ["serverElapsedMs"] = Math.Round(timer.Elapsed.TotalMilliseconds, 2),
            ["serverCpuSecondsPerGiB"] = Math.Round(cpuMs / 1000.0 / (o.Bytes / 1073741824.0), 4),
            ["tunnel"] = tunnelServer.GetStats(),
            ["appearance"] = acceptedTransport?.GetStats(),
            ["streamCore"] = serverTlsSession?.GetStreamCoreStats(),
        };
        await WriteLineAsync(stream, "SERVERSTATS " + JsonSerializer.Serialize(stats), token).ConfigureAwait(false);
        await WriteLineAsync(stream, "TICKS " + chunkCount.ToString(CultureInfo.InvariantCulture), token).ConfigureAwait(false);
        byte[] tickBytes = new byte[chunkCount * 8];
        Buffer.BlockCopy(sendTicks, 0, tickBytes, 0, tickBytes.Length);
        await stream.WriteAsync(tickBytes, token).ConfigureAwait(false);
        await stream.FlushAsync(token).ConfigureAwait(false);
        var result = new Dictionary<string, object?>
        {
            ["role"] = "server", ["bytes"] = o.Bytes, ["recordLook"] = o.UseRecordLook, ["symbolBytes"] = o.SymbolBytes,
            ["udpPort"] = udpPort, ["controlPort"] = controlPort, ["backendPort"] = backendPort,
            ["elapsedMs"] = Math.Round(timer.Elapsed.TotalMilliseconds, 2), ["cpuMs"] = Math.Round(cpuMs, 2),
            ["cpuSecondsPerGiB"] = Math.Round(cpuMs / 1000.0 / (o.Bytes / 1073741824.0), 4),
            ["tunnel"] = tunnelServer.GetStats(),
            ["appearance"] = acceptedTransport?.GetStats(),
            ["streamCore"] = serverTlsSession?.GetStreamCoreStats(),
        };
        Console.WriteLine("ENDPOINTBENCH " + JsonSerializer.Serialize(result));
        timeout.Cancel();
        try { await udpTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception) { }
        return 0;
    }

    private static async Task<int> RunClientAsync(Options o)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(o.TimeoutSeconds));
        CancellationToken token = timeout.Token;
        string readyPath = Path.Combine(o.FixturesDir, "ready.json");
        string readyText = "";
        using (var readyWait = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            readyWait.CancelAfter(TimeSpan.FromSeconds(30));
            while (true)
            {
                if (File.Exists(readyPath)) { readyText = File.ReadAllText(readyPath); if (readyText.Length > 0) break; }
                await Task.Delay(50, readyWait.Token).ConfigureAwait(false);
            }
        }
        using var readyDoc = JsonDocument.Parse(readyText);
        int udpPort = readyDoc.RootElement.GetProperty("udpPort").GetInt32();
        int controlPort = readyDoc.RootElement.GetProperty("controlPort").GetInt32();
        int backendPort = readyDoc.RootElement.GetProperty("backendPort").GetInt32();
        var (root, bearerToken, admissionKey) = V2CarrierLabFixtures.ReadClientFixtures(o.FixturesDir);
        var config = CreateProtocol(o.SymbolBytes, o.InitialRateMbps);
        var muxOptions = CreateMuxOptions(o);
        var clientTlsOptions = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost", TrustRoots = new X509Certificate2Collection { root }, BearerToken = bearerToken,
            ProtocolConfig = config, HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        await using var relay = new UdpRelay(0, new IPEndPoint(IPAddress.Loopback, udpPort), learnPeer: false);
        await using var appClient = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions
        {
            LocalAddress = IPAddress.Loopback, ServerEndPoint = new IPEndPoint(IPAddress.Loopback, ListenPort),
            AdmissionKey = admissionKey, EnableTlsRecordLook = o.UseRecordLook, SendSynAdmissionToken = !o.UseRecordLook,
            EnableTcpTimestamps = false, SynRetryMs = 50, MaxSynAttempts = 10, MtuBytes = 1500,
        }, relay.Sink);
        Task udpTask = relay.RunAsync(packet => appClient.ProcessIncomingPacket(packet), token);
        using var control = new TcpClient();
        await control.ConnectAsync(IPAddress.Loopback, controlPort, token).ConfigureAwait(false);
        NetworkStream controlStream = control.GetStream();
        await WriteLineAsync(controlStream, "GO", token).ConfigureAwait(false);
        await controlStream.FlushAsync(token).ConfigureAwait(false);
        TunnelClientSession? tunnelClient = null;
        TunnelFlow? flow = null;
        Task toFlow = Task.CompletedTask, fromFlow = Task.CompletedTask;
        try
        {
            FakeTcpAppearanceSessionTransport clientTransport = await appClient.ConnectAsync(0, token).ConfigureAwait(false);
            StreamCoreTlsSession clientTls = await StreamCoreTlsSecurity.CreateClientAsync(clientTransport, clientTlsOptions, token).ConfigureAwait(false);
            tunnelClient = TunnelClientSession.CreateAdmitted(clientTls, muxOptions);
            using var entry = new TcpListener(IPAddress.Loopback, 0);
            entry.Start();
            int entryPort = ((IPEndPoint)entry.LocalEndpoint).Port;
            using var localTest = new TcpClient();
            await localTest.ConnectAsync(IPAddress.Loopback, entryPort, token).ConfigureAwait(false);
            using var localAccepted = await entry.AcceptTcpClientAsync(token).ConfigureAwait(false);
            byte[] openPayload = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, backendPort));
            flow = await tunnelClient.OpenFlowAsync(openPayload, token).ConfigureAwait(false);
            NetworkStream localStream = localAccepted.GetStream();
            NetworkStream testStream = localTest.GetStream();
            int chunkCount = (int)(o.Bytes / ChunkBytes);
            long[] recvTicks = new long[chunkCount];
            toFlow = Task.Run(async () =>
            {
                byte[] buffer = new byte[o.CopyBufferBytes];
                int n;
                while ((n = await localStream.ReadAsync(buffer, token).ConfigureAwait(false)) > 0)
                    await flow.WriteAsync(buffer.AsMemory(0, n), token).ConfigureAwait(false);
                await flow.CompleteWritesAsync(token).ConfigureAwait(false);
            }, token);
            fromFlow = Task.Run(async () =>
            {
                byte[] buffer = new byte[o.CopyBufferBytes];
                int n;
                while ((n = await flow.ReadAsync(buffer, token).ConfigureAwait(false)) > 0)
                    await localStream.WriteAsync(buffer.AsMemory(0, n), token).ConfigureAwait(false);
            }, token);
            Process process = Process.GetCurrentProcess();
            TimeSpan cpuStart = process.TotalProcessorTime;
            Stopwatch timer = Stopwatch.StartNew();
            await testStream.WriteAsync(new byte[] { 1 }, token).ConfigureAwait(false);
            long received = 0;
            int boundary = 0;
            byte[] readBuffer = new byte[ChunkBytes];
            while (received < o.Bytes)
            {
                int n = await testStream.ReadAsync(readBuffer, token).ConfigureAwait(false);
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
            double cpuMs = (cpuEnd - cpuStart).TotalMilliseconds;
            await WriteLineAsync(controlStream, "DONE", token).ConfigureAwait(false);
            await controlStream.FlushAsync(token).ConfigureAwait(false);
            string? serverLine = await ReadLineAsync(controlStream, token).ConfigureAwait(false);
            if (serverLine is null || !serverLine.StartsWith("SERVERSTATS ", StringComparison.Ordinal))
                throw new IOException("Missing SERVERSTATS line: " + serverLine);
            string? ticksHeader = await ReadLineAsync(controlStream, token).ConfigureAwait(false);
            if (ticksHeader is null || !ticksHeader.StartsWith("TICKS ", StringComparison.Ordinal))
                throw new IOException("Missing TICKS header: " + ticksHeader);
            int tickCount = int.Parse(ticksHeader.AsSpan(6), CultureInfo.InvariantCulture);
            byte[] tickBytes = new byte[tickCount * 8];
            await ReadExactAsync(controlStream, tickBytes, token).ConfigureAwait(false);
            long[] sendTicks = new long[tickCount];
            Buffer.BlockCopy(tickBytes, 0, sendTicks, 0, tickBytes.Length);
            double p95 = PercentileMs(sendTicks, recvTicks);
            var samples = new List<double>();
            var firstChunks = new List<double>();
            for (int i = 0; i < sendTicks.Length && i < recvTicks.Length; i++)
            {
                if (sendTicks[i] == 0 || recvTicks[i] == 0) continue;
                double ms = (recvTicks[i] - sendTicks[i]) * 1000.0 / Stopwatch.Frequency;
                samples.Add(ms);
                if (firstChunks.Count < 8) firstChunks.Add(Math.Round(ms, 3));
            }
            samples.Sort();
            double minLatencyMs = samples.Count > 0 ? Math.Round(samples[0], 3) : double.NaN;
            double p50LatencyMs = samples.Count > 0 ? Math.Round(samples[samples.Count / 2], 3) : double.NaN;
            double maxLatencyMs = samples.Count > 0 ? Math.Round(samples[^1], 3) : double.NaN;
            double gib = o.Bytes / 1073741824.0;
            using var serverDoc = JsonDocument.Parse(serverLine[12..]);
            double serverCpuMs = serverDoc.RootElement.GetProperty("serverCpuMs").GetDouble();
            double elapsedMs = timer.Elapsed.TotalMilliseconds;
            var result = new Dictionary<string, object?>
            {
                ["role"] = "client", ["bytes"] = o.Bytes, ["recordLook"] = o.UseRecordLook, ["symbolBytes"] = o.SymbolBytes,
                ["symbol"] = o.SymbolBytes, ["window"] = o.FlowWindowBytes, ["relay"] = o.RelayBufferBytes, ["copy"] = o.CopyBufferBytes,
                ["elapsedMs"] = Math.Round(elapsedMs, 2), ["mbps"] = Math.Round(o.Bytes * 8.0 / 1e6 / (elapsedMs / 1000.0), 2),
                ["clientCpuMs"] = Math.Round(cpuMs, 2), ["clientCpuSecondsPerGiB"] = Math.Round(cpuMs / 1000.0 / gib, 4),
                ["p95Ms"] = Math.Round(p95, 4),
                ["latencyMs"] = new { min = minLatencyMs, p50 = p50LatencyMs, p95 = Math.Round(p95, 3), max = maxLatencyMs, count = samples.Count },
                ["firstChunksMs"] = firstChunks,
                ["appearance"] = clientTransport.GetStats(), ["streamCore"] = clientTls.GetStreamCoreStats(),
                ["server"] = serverDoc.RootElement.Clone(),
                ["aggregateCpuMs"] = Math.Round(cpuMs + serverCpuMs, 2),
                ["aggregateCpuSecondsPerGiB"] = Math.Round((cpuMs + serverCpuMs) / 1000.0 / gib, 4),
            };
            Console.WriteLine("ENDPOINTBENCH " + JsonSerializer.Serialize(result));
            timeout.Cancel();
            try { await Task.WhenAll(toFlow, fromFlow).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception) { }
            try { await udpTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception) { }
            return 0;
        }
        finally
        {
            try { if (flow is not null) await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (tunnelClient is not null) await tunnelClient.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }
}
