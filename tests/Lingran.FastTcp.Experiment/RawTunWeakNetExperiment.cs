using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.FastTcp.Experiment;

/// <summary>
/// Real Linux TUN/raw-packet runner for the FastTCP full stack. Two roles run in separate pre-created network
/// namespaces (TUN devices, veth pair and tc-netem are set up by the matrix orchestrator or an operator). This file
/// adds no shell/python helper; the Linux commands are executed from C# using ip/tc. Synthetic shim measurements are
/// still separate (FastTcpWeakNetBench); only a root/A1 run of this command may be reported as raw-packet/TUN data.
/// </summary>
internal static class RawTunWeakNetExperiment
{
    private const int ChunkBytes = FastTcpWeakNetBench.ChunkBytes;
    private const double TailSkipPercent = 25.0;
    private const string TunName = "t2tun";

    [DllImport("libc")]
    private static extern uint geteuid();

    public static async Task<int> RunRoleAsync(string[] args)
    {
        string role = "";
        string runDir = "";
        string iface = TunName;
        string serverIpText = "10.77.0.2";
        string clientIpText = "10.77.0.1";
        int port = 18443;
        int totalMib = 16, warmupMib = 4;
        long flowWindowBytes = 4L << 20;
        double rateMbps = 50.0;
        ulong seed = 7;
        int timeoutSeconds = 120;
        bool directRaw = false;
        var tuning = new FastTcpWeakNetBench.ProtocolTuning();
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            string Value() => i + 1 < args.Length ? args[++i] : throw new ArgumentException("Missing value after " + arg);
            if (FastTcpWeakNetBench.TrySetTuningOption(tuning, arg, Value)) continue;
            switch (arg)
            {
                case "--role": role = Value().ToLowerInvariant(); break;
                case "--run-dir": runDir = Value(); break;
                case "--interface": iface = Value(); break;
                case "--server-ip": serverIpText = Value(); break;
                case "--client-ip": clientIpText = Value(); break;
                case "--port": port = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--bytes-mib": totalMib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--warmup-mib": warmupMib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--flow-window-bytes": flowWindowBytes = long.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--rate-mbps": rateMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--seed": seed = ulong.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--timeout-seconds": timeoutSeconds = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--raw-transport-mode":
                    string mode = Value().ToLowerInvariant();
                    directRaw = mode switch
                    {
                        "full" or "full-mux" => false,
                        "direct" or "direct-product-wire" => true,
                        _ => throw new ArgumentException("--raw-transport-mode must be full or direct."),
                    };
                    break;
                default: throw new ArgumentException("Unknown raw-weaknet argument: " + arg);
            }
        }
        FastTcpWeakNetBench.ValidateTuning(tuning);
        if (role is not ("server" or "client")) throw new ArgumentException("--role must be server or client.");
        if (string.IsNullOrWhiteSpace(runDir)) throw new ArgumentException("--run-dir is required.");
        if (!OperatingSystem.IsLinux()) { Console.Error.WriteLine("raw-weaknet requires Linux TUN and root/CAP_NET_ADMIN; nothing was opened."); return 3; }
        if (totalMib < 1 || warmupMib < 1 || warmupMib >= totalMib || totalMib * 1024 * 1024 % ChunkBytes != 0 || warmupMib * 1024 * 1024 % ChunkBytes != 0)
            throw new ArgumentException("--bytes-mib/--warmup-mib must be positive, aligned to 64 KiB chunks and warmup < total.");
        runDir = Path.GetFullPath(runDir);
        Directory.CreateDirectory(runDir);
        IPAddress serverIp = IPAddress.Parse(serverIpText), clientIp = IPAddress.Parse(clientIpText);
        try
        {
            if (role == "server") await RunServerAsync(runDir, iface, serverIp, clientIp, port, totalMib, warmupMib, flowWindowBytes, rateMbps, seed, timeoutSeconds, tuning, directRaw).ConfigureAwait(false);
            else await RunClientAsync(runDir, iface, serverIp, clientIp, port, totalMib, warmupMib, flowWindowBytes, rateMbps, seed, timeoutSeconds, tuning, directRaw).ConfigureAwait(false);
            return 0;
        }
        catch (Exception exception)
        {
            string errorPath = Path.Combine(runDir, role + "-error.txt");
            try { File.WriteAllText(errorPath, exception.ToString()); } catch (Exception) { }
            Console.Error.WriteLine("RAW_TUN_WEAKNET_ERROR " + exception);
            return 1;
        }
    }

    private static TunnelFlowMuxOptions CreateMuxOptions(long flowWindowBytes, FastTcpWeakNetBench.ProtocolTuning tuning) => new()
    {
        FlowReceiveWindowBytes = (int)flowWindowBytes,
        AdaptiveFlowWindow = tuning.AdaptiveFlowWindow,
        AdaptiveFlowWindowMinBytes = tuning.AdaptiveFlowWindowMinBytes,
        AdaptiveFlowWindowBdpFactor = tuning.AdaptiveFlowWindowBdpFactor,
        AdaptiveFlowWindowUpgradeMbps = tuning.AdaptiveFlowWindowUpgradeMbps,
        MaxConcurrentFlows = 8,
        FlowOpenTimeout = TimeSpan.FromSeconds(10),
        IdleTimeout = TimeSpan.FromSeconds(30),
    };

    private static ProtocolConfig BuildLabProtocol(double rateMbps, int symbolBytes, FastTcpWeakNetBench.ProtocolTuning tuning)
        => FastTcpWeakNetBench.CreateProtocol(rateMbps, symbolBytes, recordLook: true, tuning);

    private static FakeTcpAppearanceServerOptions CreateServerAppearance(IPEndPoint listen, byte[] admissionKey) => new()
    {
        ListenEndPoint = listen,
        AdmissionKey = admissionKey.ToArray(),
        RequireAdmission = false,
        EnableCover = false,
        EnableTlsRecordLook = true,
        EnableTcpTimestamps = false,
        OsTemplate = FakeTcpAppearanceOsTemplate.Linux,
    };

    private static FakeTcpAppearanceClientOptions CreateClientAppearance(IPAddress localIp, IPEndPoint server, byte[] admissionKey) => new()
    {
        LocalAddress = localIp,
        ServerEndPoint = server,
        AdmissionKey = admissionKey.ToArray(),
        SendSynAdmissionToken = false,
        EnableTlsRecordLook = true,
        EnableTcpTimestamps = false,
        OsTemplate = FakeTcpAppearanceOsTemplate.Linux,
        SynRetryMs = 200,
        MaxSynAttempts = 20,
    };

    private static async Task RunServerAsync(string runDir, string iface, IPAddress serverIp, IPAddress clientIp, int port,
        int totalMib, int warmupMib, long flowWindowBytes, double rateMbps, ulong seed, int timeoutSeconds, FastTcpWeakNetBench.ProtocolTuning tuning, bool directRaw)
    {
        long totalBytes = (long)totalMib * 1024 * 1024;
        int chunkCount = (int)(totalBytes / ChunkBytes);
        int warmupChunks = (int)((long)warmupMib * 1024 * 1024 / ChunkBytes);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
        using V2CarrierLabFixtures fixtures = V2CarrierLabFixtures.Create("localhost");
        fixtures.WriteClientFixtures(runDir);
        var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
        var serverEndpoint = new IPEndPoint(serverIp, port);
        await using IFastTcpPacketDevice device = new FastTcpRawDeviceOptions { LinuxTunInterface = iface, ReceiveBatchSize = 32, PollMilliseconds = 20 }.Open();
        FakeTcpAppearanceServerOptions appearanceOptions = CreateServerAppearance(serverEndpoint, fixtures.AdmissionKey);
        ProtocolConfig serverProtocol = appearanceOptions.CreateSessionProtocolConfig(s => BuildLabProtocol(rateMbps, s, tuning));
        await using var listener = new FastTcpRawListener(device, appearanceOptions, protocolConfig: serverProtocol, receiveBatchSize: 32, sendBatchSize: 32, outboundCapacity: 4096);
        TunnelSessionServer? tunnelServer = directRaw ? null : new(new TunnelEstablishedServerOptions
        {
            Authorizer = new AllowAllExitAuthorizer(),
            Connector = new SocketTcpExitConnector(),
            MuxOptions = CreateMuxOptions(flowWindowBytes, tuning),
            MaxConcurrentSessions = 2,
            MaxConcurrentFlows = 8,
            RelayBufferSize = 64 * 1024,
            ConnectTimeout = TimeSpan.FromSeconds(15),
        });
        var serverTlsOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = fixtures.Leaf,
            Authenticator = fixtures.Tokens,
            ProtocolConfig = serverProtocol,
            HandshakeTimeout = TimeSpan.FromSeconds(30),
            AdmissionTimeout = TimeSpan.FromSeconds(30),
        };
        long[] completionTicks = new long[chunkCount];
        byte[]? actualHash = null;
        long bytesReceived = 0;
        TimeSpan cpuStart = default, cpuEnd = default;
        var readyPath = Path.Combine(runDir, "ready.json");
        File.WriteAllText(readyPath, JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["backendPort"] = backendPort,
            ["serverPort"] = port,
            ["serverIp"] = serverIp.ToString(),
            ["clientIp"] = clientIp.ToString(),
            ["pid"] = Environment.ProcessId,
        }));
        Console.WriteLine("RAW_TUN_SERVER_READY pid=" + Environment.ProcessId + " backendPort=" + backendPort + " interface=" + iface);
        FastTcpRawTlsServerSession? tlsSession = null;
        Process process = Process.GetCurrentProcess();
        Task<FastTcpRawTlsServerSession> acceptTask = listener.AcceptTlsAsync(serverTlsOptions, timeout.Token);
        Task backendTask = Task.Run(async () =>
        {
            using TcpClient backendClient = await backend.AcceptTcpClientAsync(timeout.Token).ConfigureAwait(false);
            NetworkStream stream = backendClient.GetStream();
            byte[] buffer = new byte[ChunkBytes];
            using IncrementalHash actual = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long received = 0;
            int boundary = 0;
            while (received < totalBytes)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(), timeout.Token).ConfigureAwait(false);
                if (n == 0) throw new EndOfStreamException("TcpExit backend ended after " + received + " bytes.");
                actual.AppendData(buffer, 0, n);
                received += n;
                long now = Stopwatch.GetTimestamp();
                while (boundary < chunkCount && received >= (long)(boundary + 1) * ChunkBytes)
                {
                    completionTicks[boundary] = now;
                    boundary++;
                    if (boundary == warmupChunks) { process.Refresh(); cpuStart = process.TotalProcessorTime; }
                    if (boundary == chunkCount) { process.Refresh(); cpuEnd = process.TotalProcessorTime; }
                }
            }
            bytesReceived = received;
            actualHash = actual.GetHashAndReset();
        }, timeout.Token);
        try
        {
            tlsSession = await acceptTask.WaitAsync(timeout.Token).ConfigureAwait(false);
            Task directTask = Task.CompletedTask;
            if (tunnelServer is not null)
            {
                if (!tunnelServer.TryStartAdmittedSession(tlsSession.Session)) throw new IOException("TunnelSessionServer refused admitted TLS session.");
                File.WriteAllText(Path.Combine(runDir, "admitted"), "ok");
                await backendTask.WaitAsync(timeout.Token).ConfigureAwait(false);
            }
            else
            {
                // Raw-product-wire control: one TLS session carries the TcpExit open header and payload directly,
                // without TunnelCore frames, flow credit or the adaptive flow window (mirrors FastTcpRawServerRuntime default).
                File.WriteAllText(Path.Combine(runDir, "admitted"), "ok");
                directTask = ServeDirectOnceAsync(tlsSession.Session, backendPort, timeout.Token);
                await Task.WhenAll(backendTask, directTask).WaitAsync(timeout.Token).ConfigureAwait(false);
            }
            string resultPath = Path.Combine(runDir, "server-result.json");
            File.WriteAllText(resultPath, JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["role"] = "server",
                ["transportMode"] = directRaw ? "direct-product-wire" : "full-mux",
                ["totalBytes"] = totalBytes,
                ["bytesReceived"] = bytesReceived,
                ["expectedChunks"] = chunkCount,
                ["completionTicks"] = completionTicks,
                ["actualSha256"] = actualHash is null ? null : Convert.ToHexString(actualHash),
                ["cpuSeconds"] = (cpuEnd - cpuStart).TotalSeconds,
                ["cpuAccounting"] = "server process CPU from warmup-boundary completion to final backend read",
                ["elapsedSeconds"] = completionTicks[^1] > 0 ? (completionTicks[^1] - completionTicks[0]) / (double)Stopwatch.Frequency : 0,
                ["appearance"] = tlsSession.AppearanceTransport.GetStats(),
                ["streamCore"] = tlsSession.Session.GetStreamCoreStats(),
                ["listener"] = new Dictionary<string, object?>
                {
                    ["packetsSent"] = listener.PacketsSent, ["packetsReceived"] = listener.PacketsReceived,
                    ["bytesSent"] = listener.BytesSent, ["bytesReceived"] = listener.BytesReceived,
                    ["sendBatches"] = listener.SendBatches, ["receiveBatches"] = listener.ReceiveBatches,
                    ["outboundDroppedPackets"] = listener.OutboundDroppedPackets,
                },
                ["tunnel"] = tunnelServer?.GetStats(),
            }));
            Console.WriteLine("RAW_TUN_SERVER_DONE bytes=" + bytesReceived + " sha=" + (actualHash is null ? "" : Convert.ToHexString(actualHash)));
        }
        finally
        {
            timeout.Cancel();
            try { if (tlsSession is not null) await tlsSession.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (tunnelServer is not null) await tunnelServer.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { backend.Stop(); } catch (Exception) { }
            try { await Task.WhenAny(acceptTask, Task.Delay(500)).ConfigureAwait(false); } catch (Exception) { }
            try { await Task.WhenAny(backendTask, Task.Delay(500)).ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private static async Task RunClientAsync(string runDir, string iface, IPAddress serverIp, IPAddress clientIp, int port,
        int totalMib, int warmupMib, long flowWindowBytes, double rateMbps, ulong seed, int timeoutSeconds, FastTcpWeakNetBench.ProtocolTuning tuning, bool directRaw)
    {
        long totalBytes = (long)totalMib * 1024 * 1024;
        int chunkCount = (int)(totalBytes / ChunkBytes);
        string readyPath = Path.Combine(runDir, "ready.json");
        await WaitForFileAsync(readyPath, timeoutSeconds, "server ready.json").ConfigureAwait(false);
        using JsonDocument ready = JsonDocument.Parse(File.ReadAllText(readyPath));
        int backendPort = ready.RootElement.GetProperty("backendPort").GetInt32();
        (var root, string token, byte[] admissionKey) = V2CarrierLabFixtures.ReadClientFixtures(runDir);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
        var serverEndpoint = new IPEndPoint(serverIp, port);
        await using IFastTcpPacketDevice device = new FastTcpRawDeviceOptions { LinuxTunInterface = iface, ReceiveBatchSize = 32, PollMilliseconds = 20 }.Open();
        FakeTcpAppearanceClientOptions appearanceOptions = CreateClientAppearance(clientIp, serverEndpoint, admissionKey);
        ProtocolConfig clientProtocol = appearanceOptions.CreateSessionProtocolConfig(s => BuildLabProtocol(rateMbps, s, tuning));
        await using var carrier = new FastTcpRawCarrier(device, appearanceOptions, receiveBatchSize: 32, sendBatchSize: 32, outboundCapacity: 4096);
        var clientTlsOptions = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost",
            TrustRoots = new System.Security.Cryptography.X509Certificates.X509Certificate2Collection { root },
            BearerToken = token,
            ProtocolConfig = clientProtocol,
            HandshakeTimeout = TimeSpan.FromSeconds(30),
            AdmissionTimeout = TimeSpan.FromSeconds(30),
        };
        TunnelClientSession? tunnelClient = null;
        TunnelFlow? flow = null;
        FastTcpRawTlsClientSession? tlsSession = null;
        long[] submitTicks = new long[chunkCount];
        try
        {
            tlsSession = await carrier.ConnectTlsAsync(clientTlsOptions, 0, timeout.Token).ConfigureAwait(false);
            await WaitForFileAsync(Path.Combine(runDir, "admitted"), timeoutSeconds, "server admitted marker").ConfigureAwait(false);
            if (directRaw)
            {
                await tlsSession.Session.WriteAsync(TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, backendPort)), timeout.Token).ConfigureAwait(false);
                await tlsSession.Session.FlushAsync(timeout.Token).ConfigureAwait(false);
                byte[] statusBytes = new byte[TcpExitProtocol.ResponseLength];
                await ReadExactlyRoleAsync(tlsSession.Session, statusBytes, timeout.Token).ConfigureAwait(false);
                if (!TcpExitProtocol.TryDecodeResponse(statusBytes, out TcpExitStatus status, out _) || status != TcpExitStatus.Success)
                    throw new IOException("Direct raw TcpExit open failed: " + status);
            }
            else
            {
                tunnelClient = TunnelClientSession.CreateAdmitted(tlsSession.Session, CreateMuxOptions(flowWindowBytes, tuning));
                flow = await tunnelClient.OpenFlowAsync(TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, backendPort)), timeout.Token).ConfigureAwait(false);
            }
            Process process = Process.GetCurrentProcess();
            int warmupChunks = (int)((long)warmupMib * 1024 * 1024 / ChunkBytes);
            TimeSpan cpuBefore = process.TotalProcessorTime;
            TimeSpan cpuWarmupEnd = cpuBefore;
            long startTick = Stopwatch.GetTimestamp();
            byte[] chunk = new byte[ChunkBytes];
            for (int i = 0; i < chunkCount; i++)
            {
                FastTcpWeakNetBench.FillChunk(chunk, i, seed);
                submitTicks[i] = Stopwatch.GetTimestamp();
                if (directRaw)
                {
                    await tlsSession.Session.WriteAsync(chunk, timeout.Token).ConfigureAwait(false);
                    await tlsSession.Session.FlushAsync(timeout.Token).ConfigureAwait(false);
                }
                else await flow!.WriteAsync(chunk, timeout.Token).ConfigureAwait(false);
                if (i + 1 == warmupChunks) { process.Refresh(); cpuWarmupEnd = process.TotalProcessorTime; }
            }
            if (directRaw) await tlsSession.Session.CompleteWritingAsync(timeout.Token).ConfigureAwait(false);
            else await flow!.CompleteWritesAsync(timeout.Token).ConfigureAwait(false);
            process.Refresh();
            TimeSpan cpuAfter = process.TotalProcessorTime;
            long endTick = Stopwatch.GetTimestamp();
            await WaitForFileAsync(Path.Combine(runDir, "server-result.json"), timeoutSeconds, "server-result.json").ConfigureAwait(false);
            File.WriteAllText(Path.Combine(runDir, "client-result.json"), JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["role"] = "client",
                ["transportMode"] = directRaw ? "direct-product-wire" : "full-mux",
                ["totalBytes"] = totalBytes,
                ["expectedChunks"] = chunkCount,
                ["submitTicks"] = submitTicks,
                ["cpuSecondsTotal"] = (cpuAfter - cpuBefore).TotalSeconds,
                ["cpuSecondsWarmupAndSetup"] = (cpuWarmupEnd - cpuBefore).TotalSeconds,
                ["cpuSecondsAfterWarmup"] = (cpuAfter - cpuWarmupEnd).TotalSeconds,
                ["cpuAccounting"] = directRaw
                    ? "client process CPU from before first direct TLS write to after CompleteWritingAsync (whole run), split at the write completion of the last warmup chunk"
                    : "client process CPU from before first TunnelFlow write to after CompleteWritesAsync (whole run), split at the write completion of the last warmup chunk into setup+warmup and post-warmup phases",
                ["elapsedSeconds"] = (endTick - startTick) / (double)Stopwatch.Frequency,
                ["appearance"] = tlsSession.AppearanceTransport.GetStats(),
                ["streamCore"] = tlsSession.Session.GetStreamCoreStats(),
                ["carrier"] = new Dictionary<string, object?>
                {
                    ["packetsSent"] = carrier.PacketsSent, ["packetsReceived"] = carrier.PacketsReceived,
                    ["bytesSent"] = carrier.BytesSent, ["bytesReceived"] = carrier.BytesReceived,
                    ["sendBatches"] = carrier.SendBatches, ["receiveBatches"] = carrier.ReceiveBatches,
                    ["outboundDroppedPackets"] = carrier.OutboundDroppedPackets,
                },
            }));
            Console.WriteLine("RAW_TUN_CLIENT_DONE bytes=" + totalBytes + " cpu=" + (cpuAfter - cpuBefore).TotalSeconds.ToString("F3", CultureInfo.InvariantCulture));
        }
        finally
        {
            timeout.Cancel();
            try { if (flow is not null) await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (tunnelClient is not null) await tunnelClient.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { if (tlsSession is not null) await tlsSession.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private static async Task WaitForFileAsync(string path, int timeoutSeconds, string what)
    {
        long deadline = Stopwatch.GetTimestamp() + (long)(timeoutSeconds * Stopwatch.Frequency);
        while (!File.Exists(path))
        {
            if (Stopwatch.GetTimestamp() >= deadline) throw new TimeoutException("Timed out waiting for " + what + ": " + path);
            await Task.Delay(50).ConfigureAwait(false);
        }
    }

    private static async Task<bool> ReadExactlyRoleAsync(StreamCoreTlsSession session, Memory<byte> destination, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < destination.Length)
        {
            int read = await session.ReadAsync(destination[offset..], cancellationToken).ConfigureAwait(false);
            if (read <= 0) return false;
            offset += read;
        }
        return true;
    }

    private static async Task ServeDirectOnceAsync(StreamCoreTlsSession session, int backendPort, CancellationToken cancellationToken)
    {
        byte[] header = new byte[TcpExitProtocol.MaxRequestLength];
        if (!await ReadExactlyRoleAsync(session, header.AsMemory(0, TcpExitProtocol.RequestPrefixLength), cancellationToken).ConfigureAwait(false))
            throw new EndOfStreamException("Direct raw server ended before the TcpExit open header.");
        if (!TcpExitProtocol.TryDecodeRequest(header.AsSpan(0, TcpExitProtocol.RequestPrefixLength), out _, out TcpExitProtocolError prefixError)
            && prefixError != TcpExitProtocolError.Truncated)
            throw new InvalidDataException("Direct raw server received an invalid TcpExit open prefix: " + prefixError);
        int totalLength = header[2] == 4 ? TcpExitProtocol.MinRequestLength : TcpExitProtocol.MaxRequestLength;
        if (!await ReadExactlyRoleAsync(session, header.AsMemory(TcpExitProtocol.RequestPrefixLength, totalLength - TcpExitProtocol.RequestPrefixLength), cancellationToken).ConfigureAwait(false)
            || !TcpExitProtocol.TryDecodeRequest(header.AsSpan(0, totalLength), out TcpExitRequest? request, out _) || request is null)
            throw new InvalidDataException("Direct raw server received a malformed TcpExit open header.");
        using var backendClient = new TcpClient();
        await backendClient.ConnectAsync(IPAddress.Loopback, backendPort, cancellationToken).ConfigureAwait(false);
        await session.WriteAsync(TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), cancellationToken).ConfigureAwait(false);
        await session.FlushAsync(cancellationToken).ConfigureAwait(false);
        NetworkStream backendStream = backendClient.GetStream();
        byte[] buffer = new byte[64 * 1024];
        long forwarded = 0;
        while (true)
        {
            int read = await session.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read <= 0) break;
            await backendStream.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            forwarded += read;
        }
        backendClient.Client.Shutdown(SocketShutdown.Send);
    }

    public static async Task<int> RunMatrixAsync(string[] args)
    {
        string runDir = "";
        string cells = "1/20;1/120;5/20;5/120";
        int totalMib = 16, warmupMib = 4, queueKib = 1024, reps = 1, timeoutSeconds = 120;
        long flowWindowBytes = 4L << 20;
        double linkMbps = 100.0, rateMbps = 50.0;
        ulong seed = 7;
        bool directRaw = false;
        string? outPath = null;
        string prefix = "";
        var tuning = new FastTcpWeakNetBench.ProtocolTuning();
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            string Value() => i + 1 < args.Length ? args[++i] : throw new ArgumentException("Missing value after " + arg);
            if (FastTcpWeakNetBench.TrySetTuningOption(tuning, arg, Value)) continue;
            switch (arg)
            {
                case "--run-dir": runDir = Value(); break;
                case "--cells": cells = Value(); break;
                case "--bytes-mib": totalMib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--warmup-mib": warmupMib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--queue-kib": queueKib = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--flow-window-bytes": flowWindowBytes = long.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--link-mbps": linkMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--rate-mbps": rateMbps = double.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--seed": seed = ulong.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--reps": reps = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--timeout-seconds": timeoutSeconds = int.Parse(Value(), CultureInfo.InvariantCulture); break;
                case "--raw-transport-mode":
                    string mode = Value().ToLowerInvariant();
                    directRaw = mode switch
                    {
                        "full" or "full-mux" => false,
                        "direct" or "direct-product-wire" => true,
                        _ => throw new ArgumentException("--raw-transport-mode must be full or direct."),
                    };
                    break;
                case "--out": outPath = Value(); break;
                case "--prefix": prefix = Value(); break;
                default: throw new ArgumentException("Unknown raw-tun-matrix argument: " + arg);
            }
        }
        FastTcpWeakNetBench.ValidateTuning(tuning);
        if (!OperatingSystem.IsLinux()) { Console.Error.WriteLine("raw-tun-matrix requires Linux root, ip/tc netem and TUN support; nothing was changed."); return 3; }
        if (geteuid() != 0) { Console.Error.WriteLine("raw-tun-matrix requires root (effective uid is not 0) for its own network namespaces; nothing was changed."); return 1; }
        if (string.IsNullOrWhiteSpace(runDir)) throw new ArgumentException("--run-dir is required.");
        runDir = Path.GetFullPath(runDir);
        if (Directory.Exists(runDir) && Directory.EnumerateFileSystemEntries(runDir).Any()) throw new ArgumentException("--run-dir must be empty/new: " + runDir);
        Directory.CreateDirectory(runDir);
        string suffix = Guid.NewGuid().ToString("N")[..6];
        if (string.IsNullOrEmpty(prefix)) prefix = "t2raw-" + suffix;
        if (!File.Exists("/dev/net/tun")) { Console.Error.WriteLine("raw-tun-matrix: /dev/net/tun is missing; nothing was changed."); return 1; }
        string nsClient = prefix + "-c", nsServer = prefix + "-s";
        string existingNamespaces = await RunCaptureAsync("ip", new[] { "netns", "list" }).ConfigureAwait(false);
        foreach (string line in existingNamespaces.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            string existing = line.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
            if (existing == nsClient || existing == nsServer)
                throw new InvalidOperationException("Refusing to touch existing network namespace '" + existing + "'; choose another prefix or clean only your own previous run.");
        }
        Console.WriteLine("RAW_TUN_MATRIX_START runDir=" + runDir + " nsClient=" + nsClient + " nsServer=" + nsServer + " cells=" + cells + " reps=" + reps);
        string vethClient = "vc" + suffix, vethServer = "vs" + suffix;
        string? host = Environment.ProcessPath;
        bool hostIsDotnet = host is not null && Path.GetFileNameWithoutExtension(host).Equals("dotnet", StringComparison.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(host)) throw new InvalidOperationException("Environment.ProcessPath is unavailable.");
        string hostAssembly = Path.Combine(AppContext.BaseDirectory, "Lingran.FastTcp.Experiment.dll");
        bool anyInvalid = false;
        bool stop = false;
        try
        {
            foreach (string cell in cells.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string[] parts = cell.Split('/', StringSplitOptions.TrimEntries);
                if (parts.Length != 2 || !double.TryParse(parts[0], NumberStyles.Float, CultureInfo.InvariantCulture, out double lossPct) ||
                    !double.TryParse(parts[1], NumberStyles.Float, CultureInfo.InvariantCulture, out double rttMs))
                    throw new ArgumentException("cell must look like lossPct/rttMs: " + cell);
                if (stop) break;
                for (int rep = 1; rep <= reps; rep++)
                {
                    if (stop) break;
                    string label = "raw-loss" + lossPct.ToString(CultureInfo.InvariantCulture) + "-rtt" + rttMs.ToString(CultureInfo.InvariantCulture) + "-r" + rep;
                    string cellDir = Path.Combine(runDir, label);
                    Directory.CreateDirectory(cellDir);
                    string? failure = null;
                    Process? serverProcess = null, clientProcess = null;
                    Task<string>? serverOut = null, serverErr = null, clientOut = null, clientErr = null;
                    try
                    {
                        await SetupTopologyAsync(nsClient, nsServer, vethClient, vethServer, rttMs, lossPct, 0.0, linkMbps, queueKib).ConfigureAwait(false);
                        await DumpTopologyAsync(cellDir, nsClient, nsServer, vethClient, vethServer).ConfigureAwait(false);
                        List<string> baseArgs = new() { "--interface", TunName, "--port", "18443", "--bytes-mib", totalMib.ToString(CultureInfo.InvariantCulture), "--warmup-mib", warmupMib.ToString(CultureInfo.InvariantCulture), "--flow-window-bytes", flowWindowBytes.ToString(CultureInfo.InvariantCulture), "--rate-mbps", rateMbps.ToString(CultureInfo.InvariantCulture), "--seed", seed.ToString(CultureInfo.InvariantCulture), "--timeout-seconds", timeoutSeconds.ToString(CultureInfo.InvariantCulture) };
                        baseArgs.Add("--raw-transport-mode");
                        baseArgs.Add(directRaw ? "direct" : "full");
                        FastTcpWeakNetBench.AppendTuningArgs(baseArgs, tuning);
                        (serverProcess, serverOut, serverErr) = StartRole(host, hostIsDotnet, hostAssembly, nsServer, cellDir, "server", baseArgs);
                        await WaitReadyOrExitAsync(Path.Combine(cellDir, "ready.json"), serverProcess, 25, serverOut, serverErr).ConfigureAwait(false);
                        (clientProcess, clientOut, clientErr) = StartRole(host, hostIsDotnet, hostAssembly, nsClient, cellDir, "client", baseArgs);
                        bool serverOk = await WaitExitAsync(serverProcess, timeoutSeconds + 20).ConfigureAwait(false);
                        bool clientOk = await WaitExitAsync(clientProcess, timeoutSeconds + 20).ConfigureAwait(false);
                        if (!serverOk || !clientOk) failure = "role process timeout or exit failure: serverOk=" + serverOk + " clientOk=" + clientOk;
                        else if (serverProcess.ExitCode != 0 || clientProcess.ExitCode != 0) failure = "role exit codes server=" + serverProcess.ExitCode + " client=" + clientProcess.ExitCode;
                        if (failure is null)
                        {
                            string serverResultPath = Path.Combine(cellDir, "server-result.json");
                            string clientResultPath = Path.Combine(cellDir, "client-result.json");
                            if (!File.Exists(serverResultPath) || !File.Exists(clientResultPath)) failure = "missing role result JSON files";
                            else
                            {
                                using JsonDocument serverDoc = JsonDocument.Parse(File.ReadAllText(serverResultPath));
                                using JsonDocument clientDoc = JsonDocument.Parse(File.ReadAllText(clientResultPath));
                                string rawResult = BuildRawResult(label, lossPct, rttMs, linkMbps, rateMbps, totalMib, warmupMib, queueKib, flowWindowBytes, seed, serverDoc.RootElement, clientDoc.RootElement, serverProcess.ExitCode, clientProcess.ExitCode, vethClient, vethServer, nsClient, nsServer, tuning, directRaw);
                                Console.WriteLine("WEAKNET_FASTTCP_RAW " + rawResult);
                                if (!string.IsNullOrEmpty(outPath))
                                {
                                    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
                                    File.AppendAllText(outPath, rawResult + Environment.NewLine);
                                }
                                using JsonDocument check = JsonDocument.Parse(rawResult);
                                if (!check.RootElement.GetProperty("valid").GetBoolean()) anyInvalid = true;
                            }
                        }
                    }
                    catch (Exception exception)
                    {
                        failure = exception.Message;
                        Console.Error.WriteLine("raw-tun-matrix cell error " + label + ": " + exception);
                    }
                    finally
                    {
                        foreach (Process? p in new[] { serverProcess, clientProcess })
                        {
                            if (p is null) continue;
                            try
                            {
                                if (!p.HasExited) p.Kill(entireProcessTree: true);
                                await p.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
                            }
                            catch (Exception) { }
                        }
                        await DumpRoleLogAsync(cellDir, "server.out", serverOut).ConfigureAwait(false);
                        await DumpRoleLogAsync(cellDir, "server.err", serverErr).ConfigureAwait(false);
                        await DumpRoleLogAsync(cellDir, "client.out", clientOut).ConfigureAwait(false);
                        await DumpRoleLogAsync(cellDir, "client.err", clientErr).ConfigureAwait(false);
                        try { serverProcess?.Dispose(); } catch (Exception) { }
                        try { clientProcess?.Dispose(); } catch (Exception) { }
                        try { await RunCheckedAsync("ip", new[] { "netns", "del", nsClient }, ignoreFailure: true).ConfigureAwait(false); } catch (Exception) { }
                        try { await RunCheckedAsync("ip", new[] { "netns", "del", nsServer }, ignoreFailure: true).ConfigureAwait(false); } catch (Exception) { }
                    }
                    if (failure is not null)
                    {
                        anyInvalid = true;
                        string errorLine = JsonSerializer.Serialize(new Dictionary<string, object?>
                        {
                            ["kind"] = "fasttcp-weaknet-raw-tun", ["label"] = label, ["valid"] = false, ["error"] = failure,
                            ["lossPct"] = lossPct, ["rttMs"] = rttMs, ["linkMbps"] = linkMbps, ["rateMbps"] = rateMbps,
                            ["flowWindowBytes"] = flowWindowBytes, ["seed"] = seed,
                        });
                        Console.WriteLine("WEAKNET_FASTTCP_RAW " + errorLine);
                        if (!string.IsNullOrEmpty(outPath))
                        {
                            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
                            File.AppendAllText(outPath, errorLine + Environment.NewLine);
                        }
                        stop = true;
                    }
                }
            }
        }
        finally
        {
            try { await RunCheckedAsync("ip", new[] { "netns", "del", nsClient }, ignoreFailure: true).ConfigureAwait(false); } catch (Exception) { }
            try { await RunCheckedAsync("ip", new[] { "netns", "del", nsServer }, ignoreFailure: true).ConfigureAwait(false); } catch (Exception) { }
        }
        return anyInvalid ? 1 : 0;
    }

    private static async Task DumpTopologyAsync(string cellDir, string nsClient, string nsServer, string vethClient, string vethServer)
    {
        try
        {
            string routesClient = await RunCaptureAsync("ip", new[] { "netns", "exec", nsClient, "ip", "route" }).ConfigureAwait(false);
            string routesServer = await RunCaptureAsync("ip", new[] { "netns", "exec", nsServer, "ip", "route" }).ConfigureAwait(false);
            string tcClient = await RunCaptureAsync("ip", new[] { "netns", "exec", nsClient, "tc", "-s", "qdisc", "show", "dev", vethClient }).ConfigureAwait(false);
            string tcServer = await RunCaptureAsync("ip", new[] { "netns", "exec", nsServer, "tc", "-s", "qdisc", "show", "dev", vethServer }).ConfigureAwait(false);
            await File.WriteAllTextAsync(Path.Combine(cellDir, "topology.txt"), "routes client:\n" + routesClient + "\nroutes server:\n" + routesServer + "\ntc client:\n" + tcClient + "\ntc server:\n" + tcServer + Environment.NewLine).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            try { await File.WriteAllTextAsync(Path.Combine(cellDir, "topology.txt"), "topology capture failed: " + exception.Message + Environment.NewLine).ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private static async Task<string> RunCaptureAsync(string file, string[] args)
    {
        var startInfo = new ProcessStartInfo(file) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (string a in args) startInfo.ArgumentList.Add(a);
        using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("failed to start " + file);
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().ConfigureAwait(false);
        return ((await stdout.ConfigureAwait(false)) + (await stderr.ConfigureAwait(false))).Trim();
    }

    private static async Task DumpRoleLogAsync(string cellDir, string fileName, Task<string>? content)
    {
        if (content is null) return;
        try
        {
            string text = await content.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            await File.WriteAllTextAsync(Path.Combine(cellDir, fileName), text).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            try { await File.WriteAllTextAsync(Path.Combine(cellDir, fileName), "log capture failed: " + exception.Message + Environment.NewLine).ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private static async Task SetupTopologyAsync(string nsClient, string nsServer, string vethClient, string vethServer,
        double rttMs, double lossPct, double reverseLossPct, double linkMbps, int queueKib)
    {
        await RunCheckedAsync("ip", new[] { "netns", "add", nsClient }).ConfigureAwait(false);
        await RunCheckedAsync("ip", new[] { "netns", "add", nsServer }).ConfigureAwait(false);
        foreach (string ns in new[] { nsClient, nsServer })
        {
            await NsRunAsync(ns, "ip", new[] { "link", "set", "lo", "up" }).ConfigureAwait(false);
        }
        await NsRunAsync(nsClient, "ip", new[] { "tuntap", "add", "dev", TunName, "mode", "tun" }).ConfigureAwait(false);
        await NsRunAsync(nsServer, "ip", new[] { "tuntap", "add", "dev", TunName, "mode", "tun" }).ConfigureAwait(false);
        // Create the veth pair directly inside the client namespace with its peer in the server namespace; no
        // temporary link exists in the host namespace, and deleting either owned namespace reaps the pair.
        await NsRunAsync(nsClient, "ip", new[] { "link", "add", vethClient, "type", "veth", "peer", "name", vethServer, "netns", nsServer }).ConfigureAwait(false);
        await NsRunAsync(nsClient, "ip", new[] { "link", "set", TunName, "up", "mtu", "1500" }).ConfigureAwait(false);
        await NsRunAsync(nsServer, "ip", new[] { "link", "set", TunName, "up", "mtu", "1500" }).ConfigureAwait(false);
        await NsRunAsync(nsClient, "ip", new[] { "addr", "add", "10.88.0.1/30", "dev", vethClient }).ConfigureAwait(false); // privacy-scan: allow ip.private reason="synthetic addresses inside isolated netns/veth experiment"
        await NsRunAsync(nsServer, "ip", new[] { "addr", "add", "10.88.0.2/30", "dev", vethServer }).ConfigureAwait(false); // privacy-scan: allow ip.private reason="synthetic addresses inside isolated netns/veth experiment"
        await NsRunAsync(nsClient, "ip", new[] { "link", "set", vethClient, "up", "mtu", "1500" }).ConfigureAwait(false);
        await NsRunAsync(nsServer, "ip", new[] { "link", "set", vethServer, "up", "mtu", "1500" }).ConfigureAwait(false);
        foreach (string ns in new[] { nsClient, nsServer })
        {
            await NsRunAsync(ns, "sysctl", new[] { "-qw", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0", "net.ipv4.conf.all.accept_local=1", "net.ipv4.conf." + TunName + ".rp_filter=0" }).ConfigureAwait(false);
        }
        // Raw virtual endpoint IPs are not assigned to any local interface. Kernel traffic to our own endpoint must
        // be delivered to our TUN (carrier/listener read); traffic to the peer endpoint must leave the Ethernet veth
        // via the peer's outer address so ARP resolves on the veth subnet. Without the via/gateway, Linux tries to
        // ARP for the non-local 10.77.0.x address and the peer never answers (proxy_arp=0) -> all SYNs would stall.
        await NsRunAsync(nsClient, "ip", new[] { "route", "add", "10.77.0.2/32", "via", "10.88.0.2", "dev", vethClient }).ConfigureAwait(false); // privacy-scan: allow ip.private reason="synthetic addresses inside isolated netns/veth experiment"
        await NsRunAsync(nsClient, "ip", new[] { "route", "add", "10.77.0.1/32", "dev", TunName }).ConfigureAwait(false);
        await NsRunAsync(nsServer, "ip", new[] { "route", "add", "10.77.0.2/32", "dev", TunName }).ConfigureAwait(false);
        await NsRunAsync(nsServer, "ip", new[] { "route", "add", "10.77.0.1/32", "via", "10.88.0.1", "dev", vethServer }).ConfigureAwait(false); // privacy-scan: allow ip.private reason="synthetic addresses inside isolated netns/veth experiment"
        await ApplyNetemAsync(nsClient, vethClient, rttMs, lossPct, linkMbps, queueKib).ConfigureAwait(false);
        await ApplyNetemAsync(nsServer, vethServer, rttMs, reverseLossPct, linkMbps, queueKib).ConfigureAwait(false);
    }

    private static async Task ApplyNetemAsync(string ns, string dev, double rttMs, double lossPct, double linkMbps, int queueKib)
    {
        int limitPackets = Math.Max(16, (int)Math.Ceiling(queueKib * 1024.0 / 1500.0));
        var args = new List<string> { "qdisc", "add", "dev", dev, "root", "netem", "delay", (rttMs / 2.0).ToString("0.###", CultureInfo.InvariantCulture) + "ms", "rate", linkMbps.ToString("0.###", CultureInfo.InvariantCulture) + "mbit", "limit", limitPackets.ToString(CultureInfo.InvariantCulture) };
        if (lossPct > 0)
        {
            args.Add("loss");
            args.Add(lossPct.ToString("0.###", CultureInfo.InvariantCulture) + "%");
        }
        await NsRunAsync(ns, "tc", args.ToArray()).ConfigureAwait(false);
    }

    private static async Task NsRunAsync(string ns, string command, string[] commandArgs)
    {
        var args = new List<string> { "netns", "exec", ns, command };
        args.AddRange(commandArgs);
        await RunCheckedAsync("ip", args.ToArray()).ConfigureAwait(false);
    }

    private static async Task RunCheckedAsync(string file, string[] args, bool ignoreFailure = false)
    {
        var startInfo = new ProcessStartInfo(file) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (string a in args) startInfo.ArgumentList.Add(a);
        using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("failed to start " + file);
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().ConfigureAwait(false);
        string output = ((await stdout.ConfigureAwait(false)) + " " + (await stderr.ConfigureAwait(false))).Trim();
        if (process.ExitCode != 0 && !ignoreFailure)
            throw new InvalidOperationException(file + " " + string.Join(" ", args) + " failed (exit " + process.ExitCode + "): " + output);
    }

    private static (Process Process, Task<string> StdOut, Task<string> StdErr) StartRole(string host, bool hostIsDotnet, string assembly, string ns, string runDir, string role, List<string> baseArgs)
    {
        var startInfo = new ProcessStartInfo("ip") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        startInfo.ArgumentList.Add("netns"); startInfo.ArgumentList.Add("exec"); startInfo.ArgumentList.Add(ns);
        startInfo.ArgumentList.Add(host);
        if (hostIsDotnet) startInfo.ArgumentList.Add(assembly);
        startInfo.ArgumentList.Add("raw-weaknet");
        startInfo.ArgumentList.Add("--role"); startInfo.ArgumentList.Add(role);
        startInfo.ArgumentList.Add("--run-dir"); startInfo.ArgumentList.Add(runDir);
        foreach (string a in baseArgs) startInfo.ArgumentList.Add(a);
        Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("failed to start raw role " + role);
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        return (process, stdout, stderr);
    }

    private static async Task WaitReadyOrExitAsync(string readyPath, Process process, int timeoutSeconds, Task<string> stdout, Task<string> stderr)
    {
        long deadline = Stopwatch.GetTimestamp() + (long)(timeoutSeconds * Stopwatch.Frequency);
        while (!File.Exists(readyPath))
        {
            if (process.HasExited) throw new InvalidOperationException("server exited before ready (exit " + process.ExitCode + "): " + (await stdout.ConfigureAwait(false)) + " / " + (await stderr.ConfigureAwait(false)));
            if (Stopwatch.GetTimestamp() >= deadline)
            {
                try { process.Kill(entireProcessTree: true); } catch (Exception) { }
                throw new TimeoutException("timed out waiting for server ready: " + readyPath);
            }
            await Task.Delay(50).ConfigureAwait(false);
        }
    }

    private static async Task<bool> WaitExitAsync(Process process, int timeoutSeconds)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
        try
        {
            await process.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch (Exception) { }
            return false;
        }
    }

    private static string BuildRawResult(string label, double lossPct, double rttMs, double linkMbps, double rateMbps, int totalMib, int warmupMib, int queueKib, long flowWindowBytes, ulong seed, JsonElement server, JsonElement client, int serverExit, int clientExit, string vethClient, string vethServer, string nsClient, string nsServer, FastTcpWeakNetBench.ProtocolTuning tuning, bool directRaw)
    {
        int chunkCount = (int)((long)totalMib * 1024 * 1024 / ChunkBytes);
        int warmupChunks = (int)((long)warmupMib * 1024 * 1024 / ChunkBytes);
        int measuredChunks = chunkCount - warmupChunks;
        long[] completionTicks = server.GetProperty("completionTicks").EnumerateArray().Select(x => x.GetInt64()).ToArray();
        long[] submitTicks = client.GetProperty("submitTicks").EnumerateArray().Select(x => x.GetInt64()).ToArray();
        if (completionTicks.Length != chunkCount || submitTicks.Length != chunkCount) throw new InvalidCastException("role tick arrays have unexpected lengths.");
        long bytesReceived = server.GetProperty("bytesReceived").GetInt64();
        long totalBytes = server.GetProperty("totalBytes").GetInt64();
        byte[] expectedHash = FastTcpWeakNetBench.ExpectedHash(chunkCount, seed);
        string expectedHex = Convert.ToHexString(expectedHash);
        string actualHex = server.TryGetProperty("actualSha256", out JsonElement a) && a.ValueKind == JsonValueKind.String ? a.GetString() ?? "" : "";
        bool exact = bytesReceived == totalBytes && completionTicks[^1] > 0;
        bool shaMatch = string.Equals(expectedHex, actualHex, StringComparison.OrdinalIgnoreCase);
        double freq = Stopwatch.Frequency;
        long endTick = completionTicks[^1];
        long windowBytes = totalBytes - (long)warmupMib * 1024 * 1024;
        double windowSeconds = (endTick - submitTicks[warmupChunks]) / freq;
        double postWarmupSeconds = (endTick - completionTicks[warmupChunks - 1]) / freq;
        int skipChunks = (int)(measuredChunks * TailSkipPercent / 100.0);
        int tailBoundaryIndex = warmupChunks + skipChunks - 1;
        int tailChunks = chunkCount - (tailBoundaryIndex + 1);
        double tailSeconds = (endTick - completionTicks[tailBoundaryIndex]) / freq;
        var lat = new double[measuredChunks];
        for (int i = 0; i < measuredChunks; i++) lat[i] = (completionTicks[warmupChunks + i] - submitTicks[warmupChunks + i]) * 1000.0 / freq;
        var sorted = (double[])lat.Clone(); Array.Sort(sorted);
        double serverCpu = server.GetProperty("cpuSeconds").GetDouble();
        double clientCpu = client.GetProperty("cpuSecondsTotal").GetDouble();
        double cpuSeconds = serverCpu + clientCpu;
        double clientPostWarmupCpu = client.TryGetProperty("cpuSecondsAfterWarmup", out JsonElement cw) && cw.ValueKind == JsonValueKind.Number ? cw.GetDouble() : 0.0;
        double cpuMeasuredAligned = serverCpu + clientPostWarmupCpu;
        double windowGib = windowBytes / (double)(1L << 30);
        // Count each wire packet once per direction using the sending endpoint's counters. The previous 75da1b33/
        // dbaed985 raw-tun JSON summed client+server sent AND client+server received counters, double-counting every
        // packet (e.g. 19.23MB real -> 38.29MB reported); forward=client carrier sent, reverse=server listener sent.
        long wireBytesForward = GetNestedLong(client, "carrier", "bytesSent");
        long wireBytesReverse = GetNestedLong(server, "listener", "bytesSent");
        long wireBytesSent = wireBytesForward + wireBytesReverse;
        long wireBytesReceived = GetNestedLong(server, "listener", "bytesReceived") + GetNestedLong(client, "carrier", "bytesReceived");
        long wirePackets = GetNestedLong(client, "carrier", "packetsSent") + GetNestedLong(server, "listener", "packetsSent");
        Dictionary<string, object?> rawConfig = FastTcpWeakNetBench.DescribeTuning(tuning);
        rawConfig["lossPct"] = lossPct; rawConfig["reverseLossPct"] = 0.0; rawConfig["rttMs"] = rttMs; rawConfig["linkMbps"] = linkMbps; rawConfig["rateMbps"] = rateMbps;
        rawConfig["bytesMiB"] = totalMib; rawConfig["warmupMiB"] = warmupMib; rawConfig["chunkKiB"] = ChunkBytes / 1024; rawConfig["queueKiB"] = queueKib;
        rawConfig["flowWindowBytes"] = flowWindowBytes; rawConfig["symbolBytes"] = 1408; rawConfig["recordLook"] = true; rawConfig["seed"] = seed;
        rawConfig["tailFlushMs"] = 1; rawConfig["flowWindowRttFactor"] = 1.25;
        rawConfig["rawPacketIo"] = true; rawConfig["transport"] = "linux-tun";
        rawConfig["topology"] = "two netns, TUN+t2tun each, veth " + vethClient + "/" + vethServer + ", tc netem on both veth egress";
        rawConfig["namespaces"] = nsClient + "," + nsServer;
        rawConfig["rawTransportMode"] = directRaw ? "direct-product-wire" : "full-mux";
        var result = new Dictionary<string, object?>
        {
            ["kind"] = "fasttcp-weaknet-raw-tun",
            ["layer"] = "full",
            ["label"] = label,
            ["valid"] = exact && shaMatch,
            ["exactBytes"] = exact,
            ["sha256Match"] = shaMatch,
            ["sha256Skipped"] = false,
            ["expectedSha256"] = expectedHex,
            ["actualSha256"] = actualHex,
            ["bytesRead"] = bytesReceived,
            ["totalBytes"] = totalBytes,
            ["warmupBytes"] = (long)warmupMib * 1024 * 1024,
            ["windowBytes"] = windowBytes,
            ["chunkBytes"] = ChunkBytes,
            ["windowSeconds"] = Math.Round(windowSeconds, 6),
            ["postWarmupSeconds"] = Math.Round(postWarmupSeconds, 6),
            ["tailSeconds"] = Math.Round(tailSeconds, 6),
            ["goodputMbps"] = Math.Round(windowBytes * 8.0 / windowSeconds / 1e6, 3),
            ["postWarmupMbps"] = Math.Round(windowBytes * 8.0 / postWarmupSeconds / 1e6, 3),
            ["tailMbps"] = Math.Round((double)tailChunks * ChunkBytes * 8.0 / tailSeconds / 1e6, 3),
            ["tailSkipPercent"] = TailSkipPercent,
            ["tailChunks"] = tailChunks,
            ["cpuSeconds"] = Math.Round(cpuSeconds, 6),
            ["cpuSecondsPerGiB"] = Math.Round(cpuSeconds / windowGib, 3),
            ["cpuAccounting"] = "APPROXIMATE two-process whole-run CPU: server warmup-boundary->final backend read + client before first write->after CompleteWrites; includes client warmup/setup, not identical to synthetic official CPU window",
            ["serverCpuSeconds"] = Math.Round(serverCpu, 6),
            ["clientCpuWarmupAndSetupSeconds"] = Math.Round(client.TryGetProperty("cpuSecondsWarmupAndSetup", out JsonElement cu) && cu.ValueKind == JsonValueKind.Number ? cu.GetDouble() : 0.0, 6),
            ["clientCpuAfterWarmupSeconds"] = Math.Round(clientPostWarmupCpu, 6),
            ["cpuMeasuredAlignedSeconds"] = Math.Round(cpuMeasuredAligned, 6),
            ["cpuMeasuredAlignedSecondsPerGiB"] = Math.Round(cpuMeasuredAligned / windowGib, 3),
            ["cpuMeasuredAlignedAccounting"] = "server process CPU from warmup read boundary to final backend read + client process CPU from after last warmup write to after CompleteWrites; excludes client setup and warmup writes, but two-process phases do not share an instant boundary",
            ["latencyP50Ms"] = Math.Round(sorted[Math.Clamp((int)Math.Ceiling(sorted.Length * 0.50) - 1, 0, sorted.Length - 1)], 4),
            ["latencyP95Ms"] = Math.Round(sorted[Math.Clamp((int)Math.Ceiling(sorted.Length * 0.95) - 1, 0, sorted.Length - 1)], 4),
            ["latencyMaxMs"] = Math.Round(sorted[^1], 4),
            ["wireBytes"] = wireBytesSent,
            ["wireBytesForward"] = wireBytesForward,
            ["wireBytesReverse"] = wireBytesReverse,
            ["wireBytesReceivedCrossCheck"] = wireBytesReceived,
            ["wireTotalBytes"] = wireBytesSent,
            ["wireTotalPackets"] = wirePackets,
            ["wireTotalPps"] = Math.Round(wirePackets / windowSeconds, 2),
            ["wirePps"] = Math.Round(wirePackets / windowSeconds, 2),
            ["config"] = rawConfig,
            ["serverExitCode"] = serverExit,
            ["clientExitCode"] = clientExit,
            ["notes"] = directRaw
                ? "Real Linux TUN/raw-packet direct-wire control: client appearance/TLS/TcpExit header and payload without TunnelCore mux/frames or flow credit, loopback TcpExit backend read. Mirrors the product raw default direct path; root/netns lab measurement, NOT WAN/hard-gate; wireBytes counts forward+reverse sent once per packet; cpuSeconds is whole-run and cpuMeasuredAlignedSeconds is a two-process warmup-aligned approximation."
                : "Real Linux TUN/raw-packet path: FastTcpRawCarrier/Listener over LinuxTunPacketProvider in two root network namespaces connected by veth with tc-netem delay/loss/rate; client TunnelFlow write -> appearance/TLS/TunnelCore -> TcpExit loopback backend read. Root/netns lab measurement, NOT WAN/hard-gate; wireBytes counts forward+reverse sent once per packet; cpuSeconds is whole-run and cpuMeasuredAlignedSeconds is a two-process warmup-aligned approximation.",
            ["server"] = server.Clone(),
            ["client"] = client.Clone(),
        };
        return JsonSerializer.Serialize(result);
    }

    private static long GetNestedLong(JsonElement root, string parent, string child)
    {
        if (root.TryGetProperty(parent, out JsonElement p) && p.ValueKind == JsonValueKind.Object && p.TryGetProperty(child, out JsonElement v) && v.ValueKind == JsonValueKind.Number)
            return v.GetInt64();
        return 0;
    }

    private sealed class AllowAllExitAuthorizer : ITcpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default) => ValueTask.FromResult(true);
    }
}
