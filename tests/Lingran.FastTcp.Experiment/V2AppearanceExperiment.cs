using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Linux;
using Lingran.FastTcp.Transparent;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;

namespace Lingran.FastTcp.Experiment;

/// <summary>Lab-only v2 harness: unreliable fake-TCP appearance segments carry one StreamCore datagram each;
/// StreamCore FEC/HARQ/pacing is the sole WAN capacity authority. Local TUN TCP termination is separate.</summary>
public static class V2AppearanceExperiment
{
public sealed record V2SessionResult(int Session, long BytesFromClient, long BytesToClient, double ElapsedMs, string? Error, StreamCoreSessionStats? StreamCore);
public sealed record V2ClientConnectionResult(int Connection, int LocalPseudoPort, long BytesToExit, long BytesToClient, double ElapsedMs, string? Error, StreamCoreSessionStats? StreamCore);

    internal static ProtocolConfig Protocol(string profile = "default", double initialRateMbps = 50)
    {
        bool big = profile switch
        {
            "default" => false,
            "big" => true,
            _ => throw new ArgumentException("--profile must be default (K=16/Symbol=1200/MTU=1300) or big (K=64/Symbol=1400/MTU=1500)."),
        };
        if (double.IsNaN(initialRateMbps) || initialRateMbps <= 0 || initialRateMbps > 100000) throw new ArgumentOutOfRangeException(nameof(initialRateMbps));
        var config = new ProtocolConfig
        {
            RateControlMode = RateControlMode.Bbr,
            K = big ? 64 : 16, SymbolBytes = big ? 1400 : 1200, MtuBytes = big ? 1500 : 1300,
            AdaptiveMaxBaseParityRows = 8, ReportIntervalMs = 5, InitialRateMbps = initialRateMbps, TailFlushMs = 5,
        };
        StreamCoreFairRatePolicy.EnsureFairCapacity(config);
        return config;
    }

    private static async Task ReadExactAsync(StreamCoreTlsSession session, byte[] destination, int offset, int count, CancellationToken cancellationToken)
    {
        int read = 0;
        while (read < count)
        {
            int got = await session.ReadAsync(destination.AsMemory(offset + read, count - read), cancellationToken).ConfigureAwait(false);
            if (got == 0) throw new EndOfStreamException("TLS stream ended before the expected bytes arrived.");
            read += got;
        }
    }

    private static async Task ReadExactAsync(StreamCoreTlsSession session, byte[] destination, CancellationToken cancellationToken)
        => await ReadExactAsync(session, destination, 0, destination.Length, cancellationToken).ConfigureAwait(false);

    private sealed class OrderedPacketSink : IAsyncDisposable
    {
        private readonly Channel<byte[]> _queue = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
        private readonly LinuxTunPacketChannel _channel;
        private readonly CancellationToken _cancellationToken;
        private readonly Task _pump;
        private int _disposed;

        public OrderedPacketSink(LinuxTunPacketChannel channel, CancellationToken cancellationToken)
        {
            _channel = channel; _cancellationToken = cancellationToken; _pump = Task.Run(PumpAsync);
        }

        public void Enqueue(ReadOnlyMemory<byte> packet) => _queue.Writer.TryWrite(packet.ToArray());

        private async Task PumpAsync()
        {
            try
            {
                await foreach (byte[] packet in _queue.Reader.ReadAllAsync(_cancellationToken).ConfigureAwait(false))
                {
                    try { await _channel.SendReplyAsync(packet, loopback: false, _cancellationToken).ConfigureAwait(false); }
                    catch (OperationCanceledException) when (_cancellationToken.IsCancellationRequested) { break; }
                    catch (Exception) { }
                }
            }
            catch (OperationCanceledException) { }
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            _queue.Writer.TryComplete();
            try { await _pump.ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private static bool TryGetTcpEndpoints(byte[] packet, out IPAddress sourceAddress, out int sourcePort, out IPAddress destinationAddress, out int destinationPort)
    {
        sourceAddress = IPAddress.None; sourcePort = 0; destinationAddress = IPAddress.None; destinationPort = 0;
        if (packet.Length < 40) return false;
        int version = packet[0] >> 4;
        if (version == 4)
        {
            int ihl = (packet[0] & 0x0f) * 4;
            if (ihl < 20 || packet.Length < ihl + 20 || packet[9] != 6) return false;
            sourcePort = (packet[ihl] << 8) | packet[ihl + 1]; destinationPort = (packet[ihl + 2] << 8) | packet[ihl + 3];
            sourceAddress = new IPAddress(packet.AsSpan(12, 4)); destinationAddress = new IPAddress(packet.AsSpan(16, 4));
            return true;
        }
        if (version == 6)
        {
            if (packet.Length < 60 || packet[6] != 6) return false;
            sourcePort = (packet[40] << 8) | packet[41]; destinationPort = (packet[42] << 8) | packet[43];
            sourceAddress = new IPAddress(packet.AsSpan(8, 16)); destinationAddress = new IPAddress(packet.AsSpan(24, 16));
            return true;
        }
        return false;
    }

    private sealed class V2LoopbackHttpBackend : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _acceptLoop;
        private readonly object _gate = new();
        private readonly List<Task> _connections = [];
        private long _accepted;
        private int _disposed;

        public V2LoopbackHttpBackend(int port)
        {
            _listener = new TcpListener(IPAddress.Loopback, port); _listener.Start(64);
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptLoop = Task.Run(AcceptLoopAsync);
        }

        public int Port { get; }
        public long AcceptedConnections => Interlocked.Read(ref _accepted);

        private async Task AcceptLoopAsync()
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    TcpClient client = await _listener.AcceptTcpClientAsync(_stop.Token).ConfigureAwait(false);
                    Interlocked.Increment(ref _accepted);
                    Task task = Task.Run(() => HandleAsync(client));
                    lock (_gate) _connections.Add(task);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
        }

        private static async Task HandleAsync(TcpClient client)
        {
            try
            {
                using (client)
                {
                    using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
                    CancellationToken token = timeoutCts.Token;
                    NetworkStream stream = client.GetStream();
                    byte[] buffer = new byte[16384];
                    int got = 0;
                    while (got < buffer.Length)
                    {
                        int read = await stream.ReadAsync(buffer.AsMemory(got, buffer.Length - got), token).ConfigureAwait(false);
                        if (read == 0) break;
                        got += read;
                        if (Encoding.ASCII.GetString(buffer, 0, got).Contains("\r\n\r\n", StringComparison.Ordinal)) break;
                    }
                    string request = Encoding.ASCII.GetString(buffer, 0, got);
                    string firstLine = request.Split('\n', 2)[0].Trim();
                    string[] parts = firstLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    byte[] headers, body;
                    if (parts.Length >= 2 && parts[0] == "GET" && parts[1] == "/health")
                    {
                        body = Encoding.ASCII.GetBytes("ok\n");
                        headers = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nServer: lingran-exit-http\r\nContent-Type: text/plain; charset=ascii\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                    }
                    else if (parts.Length >= 2 && parts[0] == "GET" && parts[1].StartsWith("/bytes/", StringComparison.Ordinal)
                        && int.TryParse(parts[1].AsSpan(7), NumberStyles.None, CultureInfo.InvariantCulture, out int count) && count >= 0 && count <= 16 * 1024 * 1024)
                    {
                        body = new byte[count];
                        for (int i = 0; i < body.Length; i++) body[i] = (byte)('A' + i % 26);
                        headers = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nServer: lingran-exit-http\r\nContent-Type: text/plain; charset=ascii\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                    }
                    else
                    {
                        body = Encoding.ASCII.GetBytes("not found\n");
                        headers = Encoding.ASCII.GetBytes($"HTTP/1.1 404 Not Found\r\nServer: lingran-exit-http\r\nContent-Type: text/plain; charset=ascii\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                    }
                    await stream.WriteAsync(headers, token).ConfigureAwait(false);
                    if (body.Length > 0) await stream.WriteAsync(body, token).ConfigureAwait(false);
                    await stream.FlushAsync(token).ConfigureAwait(false);
                    try { client.Client.Shutdown(SocketShutdown.Send); } catch (Exception) { }
                }
            }
            catch (Exception) { }
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { await _stop.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
            try { _listener.Stop(); } catch (Exception) { }
            try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); } catch (Exception) { }
            Task[] tasks; lock (_gate) tasks = [.. _connections];
            if (tasks.Length > 0) { try { await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch (Exception) { } }
            _stop.Dispose();
        }
    }

    private static async Task PumpServerChannelAsync(LinuxTunPacketChannel channel, FakeTcpStreamCoreServer server, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            CapturedPacket captured = await channel.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            server.ProcessIncomingPacket(captured.Data);
        }
    }

    public static async Task<int> RunServerAsync(string[] args)
    {
        string interfaceName = "", fixturesDirectory = "", serverIpText = "10.77.0.2";
        int port = 18080, httpPort = 18082, exitAfterSessions = 0;
        string profile = "default"; double initialRateMbps = 50;
        bool cover = true; double maxSeconds = 45; string? statsPath = null;
        for (int index = 0; index < args.Length; index++)
        {
            string option = args[index];
            string Value() => index + 1 < args.Length ? args[++index] : throw new ArgumentException("missing value for " + option);
            switch (option)
            {
                case "--interface": interfaceName = Value(); break;
                case "--fixtures-dir": fixturesDirectory = Value(); break;
                case "--server-ip": serverIpText = Value(); break;
                case "--port": port = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--http-port": httpPort = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--profile": profile = Value(); break;
                case "--initial-rate-mbps": initialRateMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--exit-after-sessions": exitAfterSessions = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--no-cover": cover = false; break;
                case "--max-seconds": maxSeconds = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--stats": statsPath = Value(); break;
                default: throw new ArgumentException("unknown option: " + option);
            }
        }
        if (string.IsNullOrWhiteSpace(interfaceName) || string.IsNullOrWhiteSpace(fixturesDirectory)) throw new ArgumentException("appearance-server requires --interface and --fixtures-dir");
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("appearance-server requires Linux TUN.");
        if (port is < 1 or > 65535 || httpPort is < 1 or > 65535 || exitAfterSessions < 0) throw new ArgumentException("ports out of range or negative --exit-after-sessions");
        IPAddress serverIp = IPAddress.Parse(serverIpText);
        using V2CarrierLabFixtures fixtures = V2CarrierLabFixtures.Create();
        fixtures.WriteClientFixtures(fixturesDirectory);
        await using var httpBackend = new V2LoopbackHttpBackend(httpPort);
        await using var tun = new LinuxTunPacketChannel(interfaceName);
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(maxSeconds));
        await using var outgoing = new OrderedPacketSink(tun, lifetime.Token);
        await using var server = new FakeTcpStreamCoreServer(new FakeTcpAppearanceServerOptions
        {
            ListenEndPoint = new IPEndPoint(serverIp, port), AdmissionKey = fixtures.AdmissionKey, RequireAdmission = true, EnableCover = cover, EnableTlsRecordLook = false,
        }, packet => outgoing.Enqueue(packet));
        Task pump = PumpServerChannelAsync(tun, server, lifetime.Token);
        var serverTlsOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = fixtures.Leaf, Authenticator = fixtures.Tokens, ProtocolConfig = Protocol(profile, initialRateMbps),
            HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        var results = new ConcurrentBag<V2SessionResult>();
        var active = new List<Task>();
        var gate = new object();
        int accepted = 0;
        Console.WriteLine($"FASTTCP V2 SERVER READY interface={interfaceName} server={serverIp}:{port} httpPort={httpBackend.Port} cover={cover} tls=Tls13 alpn=ts1-streamcore/1");
        Console.Out.Flush();

        async Task HandleSessionAsync(int session, FakeTcpStreamCoreAcceptedSession acceptedSession)
        {
            var watch = Stopwatch.StartNew();
            long fromClient = 0, toClient = 0; string? error = null;
            StreamCoreTlsSession? tls = null;
            StreamCoreSessionStats? coreStats = null;
            using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
            sessionCts.CancelAfter(TimeSpan.FromSeconds(Math.Max(25, maxSeconds)));
            CancellationToken ct = sessionCts.Token;
            try
            {
                tls = await StreamCoreTlsSecurity.CreateServerAsync(acceptedSession.Transport, acceptedSession.Context, serverTlsOptions, ct).ConfigureAwait(false);
                byte[] prefix = new byte[5];
                await ReadExactAsync(tls, prefix, ct).ConfigureAwait(false);
                int addressBytes = prefix[2] switch { 4 => 4, 6 => 16, _ => throw new IOException("Unsupported TcpExit address family.") };
                byte[] requestBytes = new byte[5 + addressBytes];
                prefix.CopyTo(requestBytes, 0);
                await ReadExactAsync(tls, requestBytes, 5, addressBytes, ct).ConfigureAwait(false);
                if (!TcpExitProtocol.TryDecodeRequest(requestBytes, out TcpExitRequest? request, out TcpExitProtocolError protocolError)
                    || request is null || !request.DestinationAddress.Equals(IPAddress.Loopback) || request.DestinationPort != httpBackend.Port)
                {
                    error = "TcpExit request rejected (" + (request is null ? protocolError.ToString() : "destination not allowed") + ")";
                    await tls.WriteAsync(TcpExitProtocol.EncodeResponse(TcpExitStatus.ConnectionRefused), ct).ConfigureAwait(false);
                    await tls.FlushAsync(ct).ConfigureAwait(false);
                    await tls.CompleteWritingAsync(ct).ConfigureAwait(false);
                    return;
                }
                using var backend = new TcpClient();
                await backend.ConnectAsync(IPAddress.Loopback, httpBackend.Port, ct).ConfigureAwait(false);
                await tls.WriteAsync(TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), ct).ConfigureAwait(false);
                await tls.FlushAsync(ct).ConfigureAwait(false);
                NetworkStream backendStream = backend.GetStream();
                async Task UploadAsync()
                {
                    byte[] buffer = new byte[16 * 1024];
                    while (true)
                    {
                        int read = await tls.ReadAsync(buffer, ct).ConfigureAwait(false);
                        if (read == 0) { try { backend.Client.Shutdown(SocketShutdown.Send); } catch (Exception) { } return; }
                        await backendStream.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                        Interlocked.Add(ref fromClient, read);
                    }
                }
                async Task DownloadAsync()
                {
                    byte[] buffer = new byte[16 * 1024];
                    while (true)
                    {
                        int read = await backendStream.ReadAsync(buffer, ct).ConfigureAwait(false);
                        if (read == 0) { await tls.CompleteWritingAsync(ct).ConfigureAwait(false); return; }
                        await tls.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                        await tls.FlushAsync(ct).ConfigureAwait(false);
                        Interlocked.Add(ref toClient, read);
                    }
                }
                Task upload = UploadAsync(); Task download = DownloadAsync();
                await download.ConfigureAwait(false);
                try { await upload.WaitAsync(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false); } catch (Exception) { }
            }
            catch (Exception ex) { error = ex.GetType().Name + ": " + ex.Message; }
            finally
            {
                if (tls is not null) { try { coreStats = tls.GetStreamCoreStats(); } catch (Exception) { } }
                if (tls is not null) { try { await tls.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
            }
            watch.Stop();
            results.Add(new V2SessionResult(session, Interlocked.Read(ref fromClient), Interlocked.Read(ref toClient), watch.Elapsed.TotalMilliseconds, error, coreStats));
            Console.WriteLine($"FASTTCP V2 SERVER SESSION {session} remote={acceptedSession.RemoteEndPoint} bytesFromClient={Interlocked.Read(ref fromClient)} bytesToClient={Interlocked.Read(ref toClient)} elapsedMs={watch.Elapsed.TotalMilliseconds:F1} tls=Tls13 alpn=ts1-streamcore/1 error={(error is null ? "none" : error)} coreRateMbps={coreStats?.PacingRateMbps:F2} state={coreStats?.ControlState} lossEwma={coreStats?.ControlLossEwma:F4} baseRows={coreStats?.CurrentBaseParityRows} fecBlocks={coreStats?.BlocksRecoveredWithFec} directBlocks={coreStats?.BlocksCompletedDirect} repairQ={coreStats?.RepairQueueCount} repairQDrop={coreStats?.RepairQueueDropped} extraRepairRows={coreStats?.ExtraRepairRowsSent} invalid={coreStats?.InvalidPackets}");
        }

        try
        {
            while (!lifetime.IsCancellationRequested && (exitAfterSessions == 0 || accepted < exitAfterSessions))
            {
                FakeTcpStreamCoreAcceptedSession acceptedSession;
                try { acceptedSession = await server.AcceptAsync(lifetime.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
                int session = accepted++;
                Task task = Task.Run(() => HandleSessionAsync(session, acceptedSession));
                lock (gate) active.Add(task);
            }
            if (exitAfterSessions > 0 && !lifetime.IsCancellationRequested)
            {
                Task[] snapshot; lock (gate) snapshot = [.. active];
                try { await Task.WhenAll(snapshot).WaitAsync(lifetime.Token).ConfigureAwait(false); } catch (Exception) { }
            }
        }
        finally
        {
            lifetime.Cancel();
            try { await pump.ConfigureAwait(false); } catch (Exception) { }
            Task[] snapshot; lock (gate) snapshot = [.. active];
            if (snapshot.Length > 0) { try { await Task.WhenAll(snapshot).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch (Exception) { } }
        }
        V2SessionResult[] ordered = [.. results.OrderBy(r => r.Session)];
        var appearance = server.Appearance;
        var evidence = new
        {
            timestampUtc = DateTimeOffset.UtcNow, role = "appearance-server", interfaceName, serverIp = serverIpText, port, httpPort = httpBackend.Port, cover,
            acceptedSessions = accepted, completedSessions = ordered.Length, activeTransports = appearance.ActiveTransportCount,
            sessions = ordered, failures = ordered.Count(r => r.Error is not null),
            bytesFromClient = ordered.Sum(r => r.BytesFromClient), bytesToClient = ordered.Sum(r => r.BytesToClient),
            httpBackendAccepted = httpBackend.AcceptedConnections,
            appearance = new
            {
                synReceived = appearance.SynReceived, rejectedSyns = appearance.RejectedSyns, acceptedSessions = appearance.AcceptedSessions,
                coverHandshakes = appearance.CoverHandshakes, coverResponses = appearance.CoverResponses, invalidPackets = appearance.InvalidPackets,
                ignoredPackets = appearance.IgnoredPackets, dataPackets = appearance.DataPackets, resets = appearance.Resets, finPackets = appearance.FinPackets,
                pendingLimitDrops = appearance.PendingLimitDrops,
            },
            handshakeDroppedDatagrams = server.HandshakeDroppedDatagrams, lastHandshakeError = server.LastHandshakeError?.ToString(),
            tls = "Tls13", alpn = "ts1-streamcore/1", tcpExit = true, streamCoreOnly = true,
        };
        string json = JsonSerializer.Serialize(evidence, new JsonSerializerOptions { WriteIndented = true });
        if (!string.IsNullOrWhiteSpace(statsPath)) { File.WriteAllText(statsPath, json); Console.WriteLine("FASTTCP V2 SERVER STATS " + statsPath); }
        Console.WriteLine($"FASTTCP V2 SERVER DONE accepted={accepted} completed={ordered.Length} failures={ordered.Count(r => r.Error is not null)} bytesFromClient={ordered.Sum(r => r.BytesFromClient)} bytesToClient={ordered.Sum(r => r.BytesToClient)} coverHandshakes={appearance.CoverHandshakes} coverResponses={appearance.CoverResponses} rejectedSyns={appearance.RejectedSyns}");
        return ordered.All(r => r.Error is null) ? 0 : 1;
    }

    private sealed class AppearanceTransparentChannel : IPacketChannel
    {
        private readonly LinuxTunPacketChannel _tun;
        private readonly FakeTcpAppearanceClient _appearance;
        private readonly OrderedPacketSink _outgoing;
        private readonly IPAddress _serverIp;
        private readonly int _serverPort;
        private readonly IPAddress _interceptIp;
        private readonly int _interceptPort;
        private long _dropped;
        private readonly ConcurrentQueue<string> _dropSamples = new();

        public AppearanceTransparentChannel(LinuxTunPacketChannel tun, FakeTcpAppearanceClient appearance, OrderedPacketSink outgoing,
            IPAddress serverIp, int serverPort, IPAddress interceptIp, int interceptPort)
        {
            _tun = tun; _appearance = appearance; _outgoing = outgoing; _serverIp = serverIp; _serverPort = serverPort; _interceptIp = interceptIp; _interceptPort = interceptPort;
        }

        public long DroppedPackets => Interlocked.Read(ref _dropped);
        public string[] DropSamples => [.. _dropSamples];

        public async ValueTask<CapturedPacket> ReceiveAsync(CancellationToken cancellationToken)
        {
            while (true)
            {
                CapturedPacket captured = await _tun.ReceiveAsync(cancellationToken).ConfigureAwait(false);
                if (TryGetTcpEndpoints(captured.Data, out IPAddress source, out int sourcePort, out IPAddress destination, out int destinationPort))
                {
                    bool toServer = destinationPort == _serverPort && destination.Equals(_serverIp);
                    bool fromServer = sourcePort == _serverPort && source.Equals(_serverIp);
                    if (toServer || fromServer)
                    {
                        _appearance.ProcessIncomingPacket(captured.Data);
                        continue;
                    }
                    if (destinationPort == _interceptPort && destination.Equals(_interceptIp)) return captured with { Loopback = false };
                }
                Interlocked.Increment(ref _dropped);
                if (_dropSamples.Count < 8)
                {
                    string summary = $"len={captured.Data.Length} ver={(captured.Data.Length > 0 ? captured.Data[0] >> 4 : -1)} proto={(captured.Data.Length > 9 ? captured.Data[9] : -1)}";
                    if (TryGetTcpEndpoints(captured.Data, out IPAddress ds, out int dsPort, out IPAddress dd, out int ddPort)) summary += $" {ds}:{dsPort} -> {dd}:{ddPort}";
                    _dropSamples.Enqueue(summary);
                }
            }
        }

        public ValueTask SendReplyAsync(byte[] packet, bool loopback, CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested) return ValueTask.FromCanceled(cancellationToken);
            _outgoing.Enqueue(packet);
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    public static async Task<int> RunTransparentClientAsync(string[] args)
    {
        string interfaceName = "", fixturesDirectory = "", localIpText = "10.77.0.1", serverIpText = "10.77.0.2", interceptIpText = "10.77.0.99";
        int port = 18080, exitPort = 18082, interceptPort = 80, baseLocalPort = 41000, maxConnections = 8;
        string profile = "default"; double initialRateMbps = 50;
        double timeoutSeconds = 40; string? statsPath = null;
        for (int index = 0; index < args.Length; index++)
        {
            string option = args[index];
            string Value() => index + 1 < args.Length ? args[++index] : throw new ArgumentException("missing value for " + option);
            switch (option)
            {
                case "--interface": interfaceName = Value(); break;
                case "--fixtures-dir": fixturesDirectory = Value(); break;
                case "--local-ip": localIpText = Value(); break;
                case "--server-ip": serverIpText = Value(); break;
                case "--intercept-ip": interceptIpText = Value(); break;
                case "--port": port = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--exit-port": exitPort = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--profile": profile = Value(); break;
                case "--initial-rate-mbps": initialRateMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--intercept-port": interceptPort = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--base-port": baseLocalPort = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--max-connections": maxConnections = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--timeout-seconds": timeoutSeconds = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--stats": statsPath = Value(); break;
                default: throw new ArgumentException("unknown option: " + option);
            }
        }
        if (string.IsNullOrWhiteSpace(interfaceName) || string.IsNullOrWhiteSpace(fixturesDirectory)) throw new ArgumentException("appearance-transparent-client requires --interface and --fixtures-dir");
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException("appearance-transparent-client requires Linux TUN.");
        if (maxConnections is < 1 or > 64) throw new ArgumentException("--max-connections must be 1..64");
        if (port is < 1 or > 65535 || exitPort is < 1 or > 65535 || interceptPort is < 1 or > 65535 || baseLocalPort is < 1 or > 65000) throw new ArgumentException("ports out of range");
        var (root, token, admissionKey) = V2CarrierLabFixtures.ReadClientFixtures(fixturesDirectory);
        using X509Certificate2 rootCertificate = root;
        IPAddress localIp = IPAddress.Parse(localIpText); IPAddress serverIp = IPAddress.Parse(serverIpText); IPAddress interceptIp = IPAddress.Parse(interceptIpText);
        var serverEndPoint = new IPEndPoint(serverIp, port);
        byte[] openPayload = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, exitPort));
        var tun = new LinuxTunPacketChannel(interfaceName);
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
        await using var outgoing = new OrderedPacketSink(tun, lifetime.Token);
        await using var appearance = new FakeTcpAppearanceClient(new FakeTcpAppearanceClientOptions
        {
            LocalAddress = localIp, ServerEndPoint = serverEndPoint, AdmissionKey = admissionKey, EnableTlsRecordLook = false, SendSynAdmissionToken = true, SynRetryMs = 200, MaxSynAttempts = 6,
        }, packet => outgoing.Enqueue(packet));
        var relayChannel = new AppearanceTransparentChannel(tun, appearance, outgoing, serverIp, port, interceptIp, interceptPort);
        await using var frontEnd = new TransparentTcpFrontEnd(relayChannel, new FastTcpOptions());
        Task frontEndTask = frontEnd.RunAsync(lifetime.Token);
        var results = new ConcurrentBag<V2ClientConnectionResult>();
        var active = new List<Task>();
        var process = Process.GetCurrentProcess();
        TimeSpan cpuStart = process.TotalProcessorTime;
        var totalWatch = Stopwatch.StartNew();
        Console.WriteLine($"FASTTCP V2 TRANSPARENT CLIENT READY intercept=http://{interceptIp}:{interceptPort} pseudoServer={serverIp}:{port} exitHttp=127.0.0.1:{exitPort} interface={interfaceName} maxConnections={maxConnections} tls=Tls13 alpn=ts1-streamcore/1");
        Console.Out.Flush();

        async Task HandleRawAsync(int connection, FastTcpClient rawClient)
        {
            await using (rawClient)
            {
                var watch = Stopwatch.StartNew();
                int localPort = baseLocalPort + connection;
                FakeTcpAppearanceSessionTransport? transport = null;
                StreamCoreTlsSession? tls = null;
                StreamCoreSessionStats? coreStats = null;
                long uploaded = 0, downloaded = 0; string? error = null;
                using var connectionCts = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
                connectionCts.CancelAfter(TimeSpan.FromSeconds(Math.Max(20, timeoutSeconds)));
                CancellationToken ct = connectionCts.Token;
                try
                {
                    transport = await appearance.ConnectAsync((ushort)localPort, ct).ConfigureAwait(false);
                    var clientOptions = new StreamCoreTlsClientOptions
                    {
                        TargetHost = "localhost", TrustRoots = [rootCertificate], BearerToken = token, ProtocolConfig = Protocol(profile, initialRateMbps),
                        HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10),
                    };
                    tls = await StreamCoreTlsSecurity.CreateClientAsync(transport, clientOptions, ct).ConfigureAwait(false);
                    transport = null;
                    await tls.WriteAsync(openPayload, ct).ConfigureAwait(false);
                    await tls.FlushAsync(ct).ConfigureAwait(false);
                    byte[] statusBytes = new byte[TcpExitProtocol.ResponseLength];
                    await ReadExactAsync(tls, statusBytes, ct).ConfigureAwait(false);
                    if (!TcpExitProtocol.TryDecodeResponse(statusBytes, out TcpExitStatus status, out TcpExitProtocolError statusError) || status != TcpExitStatus.Success)
                        throw new IOException("TcpExit open failed: " + statusError + " status=" + status);
                    Stream rawStream = rawClient.Stream;
                    StreamCoreTlsSession activeTls = tls;
                    using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    CancellationToken relayToken = relayCts.Token;
                    async Task<long> UploadAsync()
                    {
                        byte[] buffer = new byte[16 * 1024]; long count = 0;
                        while (true)
                        {
                            int read = await rawStream.ReadAsync(buffer, relayToken).ConfigureAwait(false);
                            if (read == 0) { await activeTls.CompleteWritingAsync(relayToken).ConfigureAwait(false); return count; }
                            await activeTls.WriteAsync(buffer.AsMemory(0, read), relayToken).ConfigureAwait(false);
                            await activeTls.FlushAsync(relayToken).ConfigureAwait(false);
                            Interlocked.Add(ref uploaded, read); count += read;
                        }
                    }
                    async Task<long> DownloadAsync()
                    {
                        byte[] buffer = new byte[16 * 1024]; long count = 0;
                        while (true)
                        {
                            int read = await activeTls.ReadAsync(buffer, relayToken).ConfigureAwait(false);
                            if (read == 0) return count;
                            await rawStream.WriteAsync(buffer.AsMemory(0, read), relayToken).ConfigureAwait(false);
                            Interlocked.Add(ref downloaded, read); count += read;
                        }
                    }
                    Task<long> uploadTask = UploadAsync(); Task<long> downloadTask = DownloadAsync();
                    Task first = await Task.WhenAny(uploadTask, downloadTask).ConfigureAwait(false);
                    if (first == downloadTask)
                    {
                        await downloadTask.ConfigureAwait(false);
                        try { await ((FastTcpStream)rawClient.Stream).CompleteWritingAsync(CancellationToken.None).ConfigureAwait(false); } catch (Exception) { }
                        relayCts.Cancel();
                        try { await uploadTask.ConfigureAwait(false); } catch (OperationCanceledException) when (relayCts.IsCancellationRequested) { } catch (ObjectDisposedException) { }
                    }
                    else
                    {
                        await uploadTask.ConfigureAwait(false);
                        await downloadTask.ConfigureAwait(false);
                    }
                    // The local TUN terminator owns a separate reliable TCP face toward curl. WriteAsync only queues into
                    // that local connection: disposing it immediately after the relay can discard bytes still waiting for
                    // local ACKs/window and leaves curl blocked until timeout. Complete the local FIN and wait until the
                    // local connection is fully drained/closed before releasing it.
                    await ((FastTcpStream)rawClient.Stream).CompleteWritingAsync(ct).ConfigureAwait(false);
                    using var drainCts = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
                    drainCts.CancelAfter(TimeSpan.FromSeconds(5));
                    while (!string.Equals(rawClient.GetSnapshot().State, "Closed", StringComparison.Ordinal))
                        await Task.Delay(5, drainCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { error = "connection lifetime elapsed"; }
                catch (Exception ex) { error = ex.GetType().Name + ": " + ex.Message; }
                finally
                {
                    if (tls is not null) { try { coreStats = tls.GetStreamCoreStats(); } catch (Exception) { } }
                    if (tls is not null) { try { await tls.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
                    else if (transport is not null) { try { await transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
                    if (error is null) { try { await ((FastTcpStream)rawClient.Stream).CompleteWritingAsync(CancellationToken.None).ConfigureAwait(false); } catch (Exception) { } }
                }
                watch.Stop();
                uploaded = Interlocked.Read(ref uploaded); downloaded = Interlocked.Read(ref downloaded);
                results.Add(new V2ClientConnectionResult(connection, localPort, uploaded, downloaded, watch.Elapsed.TotalMilliseconds, error, coreStats));
                Console.WriteLine($"FASTTCP V2 TRANSPARENT CONN {connection} intercept={interceptIp}:{interceptPort} localPseudoPort={localPort} bytesToExit={uploaded} bytesToClient={downloaded} elapsedMs={watch.Elapsed.TotalMilliseconds:F1} error={(error is null ? "none" : error)} tls=Tls13 alpn=ts1-streamcore/1 state={rawClient.GetSnapshot().State} coreRateMbps={coreStats?.PacingRateMbps:F2} stateCore={coreStats?.ControlState} lossEwma={coreStats?.ControlLossEwma:F4} baseRows={coreStats?.CurrentBaseParityRows} fecBlocks={coreStats?.BlocksRecoveredWithFec} directBlocks={coreStats?.BlocksCompletedDirect} repairQ={coreStats?.RepairQueueCount} repairQDrop={coreStats?.RepairQueueDropped} extraRepairRows={coreStats?.ExtraRepairRowsSent} invalid={coreStats?.InvalidPackets}");
            }
        }

        int accepted = 0;
        while (!lifetime.IsCancellationRequested && accepted < maxConnections)
        {
            FastTcpClient rawClient;
            try { rawClient = await frontEnd.Terminator.AcceptAsync(lifetime.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            int connection = accepted++;
            active.Add(Task.Run(() => HandleRawAsync(connection, rawClient)));
        }
        try { await Task.WhenAll(active).WaitAsync(TimeSpan.FromSeconds(Math.Max(1, timeoutSeconds + 5))).ConfigureAwait(false); } catch (Exception) { }
        totalWatch.Stop();
        TimeSpan cpuUsed = process.TotalProcessorTime - cpuStart;
        V2ClientConnectionResult[] ordered = [.. results.OrderBy(r => r.Connection)];
        FastTcpStatistics rawStats = frontEnd.Terminator.GetStatistics();
        long frontEndCaptured = frontEnd.CapturedPackets, frontEndInjected = frontEnd.InjectedPackets, frontEndInjectionFailures = frontEnd.InjectionFailures;
        lifetime.Cancel();
        try { await frontEndTask.ConfigureAwait(false); } catch (Exception) { }
        await frontEnd.DisposeAsync().ConfigureAwait(false);
        await appearance.DisposeAsync().ConfigureAwait(false);
        int failures = ordered.Count(r => r.Error is not null);
        var evidence = new
        {
            timestampUtc = DateTimeOffset.UtcNow, role = "appearance-transparent-client", interfaceName, localIp = localIpText, serverIp = serverIpText,
            port, exitPort, interceptIp = interceptIpText, interceptPort, baseLocalPort, maxConnections, acceptedConnections = accepted,
            totalWallMs = totalWatch.Elapsed.TotalMilliseconds, cpuTotalMs = cpuUsed.TotalMilliseconds,
            connections = ordered, failures, bytesToExit = ordered.Sum(r => r.BytesToExit), bytesToClient = ordered.Sum(r => r.BytesToClient),
            appearanceClient = new
            {
                synSent = appearance.SynSent, synAckReceived = appearance.SynAckReceived, invalidPackets = appearance.InvalidPackets,
                ignoredPackets = appearance.IgnoredPackets, resets = appearance.Resets, finPackets = appearance.FinPackets,
            },
            rawTerminator = rawStats, frontEndCapturedPackets = frontEndCaptured, frontEndInjectedPackets = frontEndInjected,
            frontEndInjectionFailures = frontEndInjectionFailures, rawDroppedPackets = relayChannel.DroppedPackets, rawDropSamples = relayChannel.DropSamples,
            tls = "Tls13", alpn = "ts1-streamcore/1", tcpExit = true, streamCoreOnly = true,
        };
        string json = JsonSerializer.Serialize(evidence, new JsonSerializerOptions { WriteIndented = true });
        if (!string.IsNullOrWhiteSpace(statsPath)) { File.WriteAllText(statsPath, json); Console.WriteLine("FASTTCP V2 TRANSPARENT CLIENT STATS " + statsPath); }
        Console.WriteLine($"FASTTCP V2 TRANSPARENT CLIENT DONE accepted={accepted} failures={failures} bytesToExit={ordered.Sum(r => r.BytesToExit)} bytesToClient={ordered.Sum(r => r.BytesToClient)} wallMs={totalWatch.Elapsed.TotalMilliseconds:F1} rawPackets={rawStats.PacketsReceived}/{rawStats.PacketsSent} rawRetrans={rawStats.Retransmissions} synSent={appearance.SynSent} synAck={appearance.SynAckReceived} dropped={relayChannel.DroppedPackets}");
        return accepted > 0 && failures == 0 ? 0 : 1;
    }
}
