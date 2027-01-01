using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Meziantou.Framework.MsQuic;
using Lingran.Auth;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.MsQuic;
using Lingran.Nodes;
using Lingran.QuicFec;
using Xunit.Abstractions;

namespace Lingran.QuicStreams.Tests;

/// <summary>
/// Repeatable loopback benchmark for the thin QUIC-STREAM/1 TCP relay. It is opt-in on top of the
/// native gate so ordinary native contract runs do not spend time on measurements:
/// set LINGRAN_MSQUIC_INTEGRATION=1, LINGRAN_THINQUIC_BENCH=1 and optionally
/// LINGRAN_THINQUIC_BENCH_MB (payload MiB per timed round, default 96) and
/// LINGRAN_THINQUIC_BENCH_ROUNDS (default 2). It only measures the local loopback path on the
/// host RID (client session - MsQuic - server session - real 127.0.0.1 TCP echo socket) in one
/// process; it is not a remote, WAN or Tsubasa/VLESS comparison.
/// </summary>
[AttributeUsage(AttributeTargets.Method)]
internal sealed class ThinQuicBenchmarkFactAttribute : FactAttribute
{
    public const string EnableEnvironmentVariable = "LINGRAN_THINQUIC_BENCH";

    public ThinQuicBenchmarkFactAttribute()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable(ThinQuicFactAttribute.EnableEnvironmentVariable), "1", StringComparison.Ordinal) ||
            !string.Equals(Environment.GetEnvironmentVariable(EnableEnvironmentVariable), "1", StringComparison.Ordinal))
        {
            Skip = "Repeatable thin-QUIC loopback benchmark. Set " + ThinQuicFactAttribute.EnableEnvironmentVariable +
                   "=1 and " + EnableEnvironmentVariable + "=1 and build with -p:MsQuicNativeDll=<path-to-MsQuic-2.6.5-library>.";
        }
    }
}

[Collection(QuicStreamCollection.Name)]
public sealed class ThinQuicThroughputBenchmarkTests
{
    private const int KiB = 1024;
    private const int MiB = 1024 * 1024;
    private readonly ITestOutputHelper _output;

    public ThinQuicThroughputBenchmarkTests(ITestOutputHelper output) => _output = output;

    private static int EnvInt(string name, int fallback) =>
        int.TryParse(Environment.GetEnvironmentVariable(name), out int value) && value > 0 ? value : fallback;

    private static int PayloadMiB => EnvInt("LINGRAN_THINQUIC_BENCH_MB", 96);
    private static int Rounds => EnvInt("LINGRAN_THINQUIC_BENCH_ROUNDS", 2);

    private static ITcpExitConnector RealConnector() => new SocketTcpExitConnector();

    [ThinQuicBenchmarkFact]
    public async Task Thin_quic_relay_throughput_by_server_buffer_and_client_chunk()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(6));
        CancellationToken ct = timeout.Token;
        await using LoopbackEchoServer echo = LoopbackEchoServer.Start(256 * KiB);
        (int ServerBuffer, int ClientChunk)[] configs =
        [
            (16 * KiB, 16 * KiB),
            (16 * KiB, 256 * KiB),
            (64 * KiB, 64 * KiB),
            (64 * KiB, 256 * KiB),
            (256 * KiB, 256 * KiB),
            (1024 * KiB, 256 * KiB),
        ];
        foreach ((int serverBuffer, int clientChunk) in configs)
        {
            await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
                new ThinServerSpec { StreamBufferSize = serverBuffer }, connector: new TestConnector { Handler = (request, c) => RealConnector().ConnectAsync(request, c) }, cancellationToken: ct);
            await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(120)));
            await session.StartAsync(ct);
            string label = $"serverBuffer={serverBuffer / KiB}KiB clientChunk={clientChunk / KiB}KiB";
            await MeasureAndReportAsync(session, echo.Port, label, clientChunk, PayloadMiB * MiB, Rounds, ct);
            ReportConnectionStatistics(harness, session, label);
            await session.CloseAsync();
        }
    }

    [ThinQuicBenchmarkFact]
    public async Task Thin_quic_relay_throughput_by_congestion_control()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(4));
        CancellationToken ct = timeout.Token;
        await using LoopbackEchoServer echo = LoopbackEchoServer.Start(256 * KiB);
        foreach (MsQuicCongestionControlAlgorithm algorithm in new[] { MsQuicCongestionControlAlgorithm.Cubic, MsQuicCongestionControlAlgorithm.Bbr })
        {
            await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
                new ThinServerSpec { StreamBufferSize = 64 * KiB, CongestionControlAlgorithm = algorithm },
                connector: new TestConnector { Handler = (request, c) => RealConnector().ConnectAsync(request, c) }, cancellationToken: ct);
            await using QuicStreamExitSession session = harness.CreateSession(
                harness.Token, options: harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(120), congestion: algorithm));
            await session.StartAsync(ct);
            string label = $"cc={algorithm} serverBuffer=64KiB clientChunk=256KiB";
            await MeasureAndReportAsync(session, echo.Port, label, 256 * KiB, PayloadMiB * MiB, Rounds, ct);
            ReportConnectionStatistics(harness, session, label);
            await session.CloseAsync();
        }
    }

    [ThinQuicBenchmarkFact]
    public async Task Thin_quic_plain_and_fec_loss_recovery_are_measured_separately()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        CancellationToken ct = timeout.Token;
        await using LoopbackEchoServer echo = LoopbackEchoServer.Start(256 * KiB);
        int plainBytes = 8 * MiB;
        int fecBytes = 2 * MiB;
        const int dropEveryNth = 37;
        var fec = new QuicFecOptions { Enabled = true, TcpFec = true, MaxBlockK = 16, MaxSymbolBytes = 1200, BlockFlushMs = 5, ReportIntervalMs = 10 };

        foreach (bool useFec in new[] { false, true })
        {
            var connector = new TestConnector { Handler = (request, c) => RealConnector().ConnectAsync(request, c) };
            ThinServerSpec spec = useFec ? new ThinServerSpec { Fec = fec } : new ThinServerSpec();
            await using ThinServerHarness harness = await ThinServerHarness.StartAsync(spec, connector: connector, cancellationToken: ct);
            await using var proxy = new LossyUdpProxy(harness.Server.LocalEndPoint);
            var endpoint = new Uri("https://127.0.0.1:" + proxy.FrontEndPoint.Port + "/", UriKind.Absolute);
            QuicStreamClientOptions options = harness.ClientOptions(
                idleTimeout: TimeSpan.FromSeconds(120), fec: useFec ? fec : null);
            await using var session = new QuicStreamExitSession(
                ThinQuicTestData.NodeA, endpoint, ThinServerHarness.Hostname,
                Ts1Credential.FromToken(ThinQuicTestData.NodeA, harness.Token), options);
            await session.StartAsync(ct);
            proxy.SetDropEveryNth(dropEveryNth);
            string label = $"profile={(useFec ? "quic-fec" : "plain")} dropEveryNth={dropEveryNth}";
            int bytes = useFec ? fecBytes : plainBytes;
            RoundResult result = await MeasureRoundAsync(session, echo.Port, bytes, 64 * KiB, TimeSpan.FromSeconds(120), ct);
            _output.WriteLine($"[loss] {label} bytes={bytes} wall={result.WallSeconds:F3}s throughput={result.MiBPerSecond:F1}MiB/s cpu={result.CpuSeconds:F3}s alloc={result.AllocatedMiBPerGiB:F1}MiB/GiB") ;
            _output.WriteLine($"[loss] {label} proxyDropped={proxy.Dropped} serverCompletedFlows={harness.Server.Statistics.CompletedFlows} exitIoErrors={harness.Server.Statistics.ExitIoErrors} clientAborts={harness.Server.Statistics.ClientAborts}");
            ReportConnectionStatistics(harness, session, label);
            await session.CloseAsync();
        }
    }

    private async Task MeasureAndReportAsync(QuicStreamExitSession session, int port, string label, int chunkSize, int bytes, int rounds, CancellationToken ct)
    {
        await MeasureRoundAsync(session, port, Math.Min(bytes, 16 * MiB), chunkSize, TimeSpan.FromSeconds(120), ct);
        var results = new List<RoundResult>();
        for (int round = 0; round < rounds; round++)
        {
            results.Add(await MeasureRoundAsync(session, port, bytes, chunkSize, TimeSpan.FromSeconds(120), ct));
        }
        results.Sort(static (a, b) => a.WallSeconds.CompareTo(b.WallSeconds));
        RoundResult median = results[results.Count / 2];
        string roundList = string.Join(",", results.Select(static r => $"{r.MiBPerSecond:F1}"));
        _output.WriteLine($"[bench] {label} bytes={bytes} median={median.MiBPerSecond:F1}MiB/s rounds=[{roundList}] wall={median.WallSeconds:F3}s cpu={median.CpuSeconds:F3}s cpu/GiB={median.CpuSecondsPerGiB:F2}s alloc/GiB={median.AllocatedMiBPerGiB:F1}MiB peakWorkingSet={Process.GetCurrentProcess().PeakWorkingSet64 / MiB}MiB");
    }

    private static void ReportConnectionStatistics(ThinServerHarness harness, QuicStreamExitSession session, string label)
    {
        foreach (MsQuicConnectionStatisticsSnapshot snapshot in session.GetConnectionStatisticsSnapshots())
        {
            Console.WriteLine($"[stats] {label} client rtt={snapshot.SmoothedRoundTripTime.TotalMilliseconds:F2}ms lost={snapshot.PacketsLost} congestion={snapshot.CongestionEvents} cwnd={snapshot.CongestionWindow} bytesSent={snapshot.BytesSent} bytesReceived={snapshot.BytesReceived} streamSent={snapshot.StreamBytesSent} streamReceived={snapshot.StreamBytesReceived}");
        }
        foreach (MsQuicConnectionStatisticsSnapshot snapshot in harness.Server.GetConnectionStatisticsSnapshots())
        {
            Console.WriteLine($"[stats] {label} server rtt={snapshot.SmoothedRoundTripTime.TotalMilliseconds:F2}ms lost={snapshot.PacketsLost} congestion={snapshot.CongestionEvents} cwnd={snapshot.CongestionWindow} bytesSent={snapshot.BytesSent} bytesReceived={snapshot.BytesReceived} streamSent={snapshot.StreamBytesSent} streamReceived={snapshot.StreamBytesReceived}");
        }
    }

    internal static async Task<RoundResult> MeasureRoundAsync(QuicStreamExitSession session, int port, int totalBytes, int chunkSize, TimeSpan roundTimeout, CancellationToken ct)
    {
        using var roundCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        roundCts.CancelAfter(roundTimeout);
        CancellationToken token = roundCts.Token;
        IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, port), token);
        try
        {
            byte[] receive = new byte[chunkSize];
            Process process = Process.GetCurrentProcess();
            long allocBefore = GC.GetTotalAllocatedBytes(precise: true);
            process.Refresh();
            TimeSpan cpuBefore = process.TotalProcessorTime;
            Stopwatch stopwatch = Stopwatch.StartNew();
            Task writer = WriteAllAsync(flow, totalBytes, chunkSize, token);
            int received = 0;
            while (received < totalBytes)
            {
                int take = Math.Min(chunkSize, totalBytes - received);
                int read = await flow.ReadAsync(receive.AsMemory(0, take), token);
                if (read <= 0) throw new EndOfStreamException($"Echo flow ended early at {received} of {totalBytes} bytes.");
                int expectedFirst = (received % chunkSize) * 31 + 7;
                int expectedLast = ((received + read - 1) % chunkSize) * 31 + 7;
                if (receive[0] != (byte)expectedFirst || receive[read - 1] != (byte)expectedLast)
                    throw new InvalidDataException($"Echo payload differs at offset {received}.");
                received += read;
            }
            int eofRead = await flow.ReadAsync(receive.AsMemory(0, 1), token);
            if (eofRead != 0) throw new InvalidDataException("The echo flow did not end with FIN after all bytes were relayed.");
            await writer.WaitAsync(token);
            stopwatch.Stop();
            process.Refresh();
            TimeSpan cpuAfter = process.TotalProcessorTime;
            long allocAfter = GC.GetTotalAllocatedBytes(precise: true);
            return new RoundResult(stopwatch.Elapsed.TotalSeconds, (cpuAfter - cpuBefore).TotalSeconds, allocAfter - allocBefore, totalBytes);
        }
        finally
        {
            await flow.DisposeAsync();
        }
    }

    internal static async Task WriteAllAsync(IEntryTcpFlow flow, int totalBytes, int chunkSize, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[chunkSize];
        for (int i = 0; i < buffer.Length; i++) buffer[i] = (byte)(i * 31 + 7);
        int remaining = totalBytes;
        while (remaining > 0)
        {
            int take = Math.Min(chunkSize, remaining);
            await flow.WriteAsync(buffer.AsMemory(0, take), cancellationToken);
            remaining -= take;
        }
        await flow.CompleteWritesAsync(cancellationToken);
    }

    internal readonly record struct RoundResult(double WallSeconds, double CpuSeconds, long AllocatedBytes, int Bytes)
    {
        public double MiBPerSecond => Bytes / MiB / WallSeconds;
        public double CpuSecondsPerGiB => CpuSeconds / (Bytes / (double)(1024 * MiB));
        public double AllocatedMiBPerGiB => AllocatedBytes / (double)MiB / (Bytes / (double)(1024 * MiB));
    }
}

/// <summary>Loopback TCP echo server with one sequential socket pump per connection and no per-read allocation.</summary>
internal sealed class LoopbackEchoServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly int _bufferSize;

    private LoopbackEchoServer(TcpListener listener, int bufferSize)
    {
        _listener = listener;
        _bufferSize = bufferSize;
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    public int Port { get; }

    public static LoopbackEchoServer Start(int bufferSize)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return new LoopbackEchoServer(listener, bufferSize);
    }

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                Socket socket = await _listener.AcceptSocketAsync(_cts.Token);
                _ = Task.Run(() => EchoAsync(socket));
            }
        }
        catch (Exception)
        {
        }
    }

    private async Task EchoAsync(Socket socket)
    {
        using (socket)
        {
            socket.NoDelay = true;
            byte[] buffer = new byte[_bufferSize];
            try
            {
                while (true)
                {
                    int read = await socket.ReceiveAsync(buffer, SocketFlags.None, _cts.Token);
                    if (read == 0) break;
                    int offset = 0;
                    while (offset < read)
                    {
                        int sent = await socket.SendAsync(buffer.AsMemory(offset, read - offset), SocketFlags.None, _cts.Token);
                        if (sent <= 0) return;
                        offset += sent;
                    }
                }
                try { socket.Shutdown(SocketShutdown.Send); } catch (SocketException) { }
            }
            catch (Exception)
            {
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _listener.Stop();
        try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        _cts.Dispose();
    }
}
