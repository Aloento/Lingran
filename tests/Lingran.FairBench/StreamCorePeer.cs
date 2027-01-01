using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Lingran.StreamCore;

namespace Lingran.FairBench;

/// <summary>
/// Raw StreamCore engine peer processes. They exercise the product engine defaults minus the TLS 1.3/TS1Q
/// security layer and TCP-exit host path; see README.md for the scope of this comparison.
/// </summary>
public static class StreamCorePeer
{
    private static ProtocolConfig BuildConfig(OptionBag bag)
    {
        double initialRate = bag.Double("--initial-rate-mbps", 50.0);
        double floor = bag.Double("--floor-mbps", 1.0);
        string ioMode = bag.String("--io-mode", "auto").ToLowerInvariant();
        bool batch = ioMode switch
        {
            "auto" => OperatingSystem.IsLinux(),
            "batch" => true,
            "managed" => false,
            _ => throw new ArgumentException("--io-mode must be auto, managed or batch"),
        };
        var config = new ProtocolConfig
        {
            InitialRateMbps = initialRate,
            FloorMbps = floor,
            EnableLinuxBatchIo = batch,
        };
        config.Validate();
        return config;
    }

    private static object DescribeConfig(ProtocolConfig cfg) => new
    {
        cfg.K, cfg.SymbolBytes, cfg.PacketWireBytes, cfg.DatagramBytes,
        cfg.BurstPackets, cfg.PrequeuePackets, cfg.ReportIntervalMs, cfg.TailFlushMs, cfg.KeepAliveIntervalMs,
        cfg.WarmupDurationMs, cfg.InitialRateMbps, cfg.FloorMbps, cfg.WindowBlocks, cfg.FlowWindowBytes,
        cfg.MaxSendBufferBytes, cfg.MaxReceiveBufferBytes, cfg.CloseTimeoutMs, cfg.AdaptiveParity, cfg.AdaptiveMaxBaseParityRows,
        cfg.EnableLinuxBatchIo, cfg.BaseParityRows, cfg.MaxExtraRepairRows, cfg.RoundMs, cfg.ProbeGain, cfg.ProbeIntervalRounds,
    };

    private static void WriteStatsFile(string path, object report)
    {
        string json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
        string fullPath = Path.GetFullPath(path);
        string? directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.WriteAllText(fullPath, json);
    }

    private static void WaitForExitSignal()
    {
        try
        {
            while (true)
            {
                string? line = Console.In.ReadLine();
                if (line is null || string.Equals(line.Trim(), "exit", StringComparison.OrdinalIgnoreCase)) break;
            }
        }
        catch
        {
            // Closed stdin means the orchestrator is shutting down.
        }
    }

    public static async Task<int> RunServer(string[] args)
    {
        var bag = new OptionBag(args, 0);
        bag.AllowOnly("--bind", "--peer", "--shm", "--stats", "--initial-rate-mbps", "--floor-mbps", "--io-mode");
        ProtocolConfig config = BuildConfig(bag);
        IPEndPoint bind = ArgUtil.ParseEndpoint(bag.Required("--bind"), "--bind");
        IPEndPoint peer = ArgUtil.ParseEndpoint(bag.Required("--peer"), "--peer");
        string shm = bag.Required("--shm");
        string statsPath = bag.Required("--stats");

        using RunState state = RunState.Open(shm);
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.ReceiveBufferSize = 16 << 20;
        socket.SendBufferSize = 16 << 20;
        socket.Bind(bind);
        socket.Connect(peer);
        Console.WriteLine("SC_SERVER_READY bind=" + ArgUtil.FormatEndpoint((IPEndPoint)socket.LocalEndPoint!) + " peer=" + ArgUtil.FormatEndpoint(peer));
        Console.Out.Flush();

        StreamCoreDuplexSession? session = null;
        StreamCoreSessionStats? sessionStats = null;
        double handshakeMs = 0;
        double receiveSeconds = 0;
        long bytesReceived = 0;
        int chunksCompleted = 0;
        string error = "";
        try
        {
            var handshakeWatch = Stopwatch.StartNew();
            using var handshakeTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            StreamCoreSessionContext context = await StreamCoreHandshake.AcceptAsync(
                socket,
                new StreamCoreHandshakeServerOptions { PendingHandshakeTimeoutMs = 55000 },
                handshakeTimeout.Token);
            handshakeWatch.Stop();
            handshakeMs = handshakeWatch.Elapsed.TotalMilliseconds;
            Console.WriteLine("SC_SERVER_HANDSHAKEN handshakeMs=" + handshakeMs.ToString("F1", CultureInfo.InvariantCulture));
            Console.Out.Flush();
            session = new StreamCoreDuplexSession(socket, context, config, leaveOpen: true);
            var receiveWatch = Stopwatch.StartNew();
            ReceiveResult result = await ChunkIo.ReceiveAsync(session.Stream, state, cancellationToken: CancellationToken.None);
            receiveWatch.Stop();
            receiveSeconds = receiveWatch.Elapsed.TotalSeconds;
            bytesReceived = result.BytesReceived;
            chunksCompleted = result.ChunksCompleted;
            sessionStats = session.GetStats();
            Console.WriteLine("SC_SERVER_RECEIVED bytes=" + bytesReceived + " seconds=" + receiveSeconds.ToString("F3", CultureInfo.InvariantCulture));
            Console.Out.Flush();
            await session.CompleteWritingAsync();
        }
        catch (Exception ex)
        {
            error = ex.GetType().Name + ": " + ex.Message;
            state.SetError(2);
            state.SetDone();
        }
        WriteStatsFile(statsPath, new
        {
            role = "streamcore-server",
            complete = error.Length == 0,
            error,
            handshakeMs,
            receiveSeconds,
            bytesReceived,
            chunksCompleted,
            config = DescribeConfig(config),
            session = sessionStats ?? (session is not null ? session.GetStats() : null),
            timestampUtc = DateTimeOffset.UtcNow.ToString("O"),
        });
        WaitForExitSignal();
        if (session is not null) await session.DisposeAsync();
        return error.Length == 0 && state.GetError() == 0 ? 0 : 1;
    }

    public static async Task<int> RunClient(string[] args)
    {
        var bag = new OptionBag(args, 0);
        bag.AllowOnly("--server", "--shm", "--stats", "--seed", "--initial-rate-mbps", "--floor-mbps", "--io-mode");
        ProtocolConfig config = BuildConfig(bag);
        IPEndPoint server = ArgUtil.ParseEndpoint(bag.Required("--server"), "--server");
        string shm = bag.Required("--shm");
        string statsPath = bag.Required("--stats");
        ulong seed = unchecked((ulong)bag.Long("--seed", 1));

        using RunState state = RunState.Open(shm);
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.ReceiveBufferSize = 16 << 20;
        socket.SendBufferSize = 16 << 20;
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        socket.Connect(server);
        Console.WriteLine("SC_CLIENT_START server=" + ArgUtil.FormatEndpoint(server));
        Console.Out.Flush();

        StreamCoreDuplexSession? session = null;
        StreamCoreSessionStats? sessionStats = null;
        double handshakeMs = 0;
        double uploadSeconds = 0;
        double waitSeconds = 0;
        string error = "";
        try
        {
            var handshakeWatch = Stopwatch.StartNew();
            using var handshakeTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            StreamCoreSessionContext context = await StreamCoreHandshake.ConnectAsync(
                socket,
                new StreamCoreHandshakeOptions { HandshakeTimeoutMs = 55000, RetransmitMs = 50 },
                handshakeTimeout.Token);
            handshakeWatch.Stop();
            handshakeMs = handshakeWatch.Elapsed.TotalMilliseconds;
            Console.WriteLine("SC_CLIENT_HANDSHAKEN handshakeMs=" + handshakeMs.ToString("F1", CultureInfo.InvariantCulture));
            Console.Out.Flush();
            session = new StreamCoreDuplexSession(socket, context, config);
            Task drainTask = Task.Run(async () =>
            {
                byte[] drain = new byte[4096];
                while (await session.Stream.ReadAsync(drain) > 0) { }
            });
            Console.WriteLine("SC_CLIENT_UPLOAD_BEGIN");
            Console.Out.Flush();
            var uploadWatch = Stopwatch.StartNew();
            await ChunkIo.UploadAsync(session.Stream, state, seed, CancellationToken.None);
            await session.CompleteWritingAsync();
            uploadWatch.Stop();
            uploadSeconds = uploadWatch.Elapsed.TotalSeconds;
            Console.WriteLine("SC_CLIENT_UPLOAD_DONE seconds=" + uploadSeconds.ToString("F3", CultureInfo.InvariantCulture));
            Console.Out.Flush();
            var waitWatch = Stopwatch.StartNew();
            while (!state.IsDone && waitWatch.Elapsed.TotalSeconds < 300) await Task.Delay(2);
            waitWatch.Stop();
            waitSeconds = waitWatch.Elapsed.TotalSeconds;
            if (!state.IsDone)
            {
                error = "timed out waiting for receiver completion";
                state.SetError(6);
                state.SetDone();
            }
            else if (state.GetError() != 0)
            {
                error = "receiver reported error " + state.GetError();
            }
            await Task.WhenAny(drainTask, Task.Delay(3000));
            sessionStats = session.GetStats();
            Console.WriteLine("SC_CLIENT_DONE uploadSeconds=" + uploadSeconds.ToString("F3", CultureInfo.InvariantCulture)
                + " waitSeconds=" + waitSeconds.ToString("F3", CultureInfo.InvariantCulture)
                + " error=" + (error.Length == 0 ? "none" : error));
            Console.Out.Flush();
        }
        catch (Exception ex)
        {
            error = ex.GetType().Name + ": " + ex.Message;
            state.SetError(3);
            state.SetDone();
        }
        WriteStatsFile(statsPath, new
        {
            role = "streamcore-client",
            complete = error.Length == 0 && state.GetError() == 0,
            error,
            handshakeMs,
            uploadSeconds,
            waitSeconds,
            bytesReceivedByPeer = state.GetBytesReceived(),
            config = DescribeConfig(config),
            session = sessionStats ?? (session is not null ? session.GetStats() : null),
            timestampUtc = DateTimeOffset.UtcNow.ToString("O"),
        });
        WaitForExitSignal();
        if (session is not null) await session.DisposeAsync();
        return error.Length == 0 ? 0 : 1;
    }
}
