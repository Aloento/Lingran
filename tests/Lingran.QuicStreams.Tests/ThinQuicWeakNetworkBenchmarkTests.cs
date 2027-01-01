using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Meziantou.Framework.MsQuic;
using Lingran.Auth;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.MsQuic;
using Lingran.Nodes;
using Xunit.Abstractions;

namespace Lingran.QuicStreams.Tests;

/// <summary>
/// Opt-in weak-network matrix for the thin QUIC-STREAM/1 TCP relay. It compares CUBIC and BBR
/// with and without an in-process UDP delay/loss proxy and varies the thin-QUIC receive window,
/// stream receive buffer and server relay buffer. Every round verifies the echoed payload and
/// FIN. A small probe flow on the same QUIC connection measures application echo RTT
/// (p50/p95 nearest-rank); this is not TCP RTT. The harness is local; an external host-level
/// impairment (for example tc netem on lo on A1) can be applied outside the test.
/// Set LINGRAN_MSQUIC_INTEGRATION=1 and LINGRAN_THINQUIC_BENCH=1, optionally
/// LINGRAN_WEAKNET_PAYLOAD_MB (default 24), LINGRAN_WEAKNET_ROUNDS (default 3),
/// LINGRAN_WEAKNET_CCS (default "cubic,bbr"), LINGRAN_WEAKNET_CONDITIONS
/// (default "loopback,delay,delay-loss"; delay = 20 ms one way, delay-loss adds 1% loss each
/// direction) and LINGRAN_WEAKNET_TUNINGS (default "default,wide"; "small" is available too).
/// CPU and allocation are whole-process values and include the test proxy and probe.
/// </summary>
[Collection(QuicStreamCollection.Name)]
public sealed class ThinQuicWeakNetworkBenchmarkTests
{
    private const int KiB = 1024;
    private const int MiB = 1024 * 1024;
    private const int ClientChunk = 256 * KiB;
    private readonly ITestOutputHelper _output;

    public ThinQuicWeakNetworkBenchmarkTests(ITestOutputHelper output) => _output = output;

    private static int EnvPositive(string name, int fallback) =>
        int.TryParse(Environment.GetEnvironmentVariable(name), out int value) && value > 0 ? value : fallback;

    private static string[] EnvList(string name, string fallback) =>
        (Environment.GetEnvironmentVariable(name) ?? fallback).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    [ThinQuicBenchmarkFact]
    public async Task Thin_quic_relay_cubic_vs_bbr_under_emulated_weak_network()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(30));
        CancellationToken ct = timeout.Token;
        int payloadBytes = EnvPositive("LINGRAN_WEAKNET_PAYLOAD_MB", 24) * MiB;
        int rounds = EnvPositive("LINGRAN_WEAKNET_ROUNDS", 3);
        MsQuicCongestionControlAlgorithm[] algorithms = EnvList("LINGRAN_WEAKNET_CCS", "cubic,bbr").Select(ParseCc).ToArray();
        NetworkCondition[] conditions = EnvList("LINGRAN_WEAKNET_CONDITIONS", "loopback,delay,delay-loss").Select(ParseCondition).ToArray();
        TuningProfile[] tunings = EnvList("LINGRAN_WEAKNET_TUNINGS", "default,wide").Select(ParseTuning).ToArray();
        _output.WriteLine($"[weak-plan] host={System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier} loopback-only payload={payloadBytes / MiB}MiB rounds={rounds} conditions=[{string.Join(",", conditions.Select(static c => c.Name))}] tunings=[{string.Join(",", tunings.Select(static t => t.Name))}] cc=[{string.Join(",", algorithms)}]");

        int block = 0;
        foreach (NetworkCondition condition in conditions)
        {
            foreach (TuningProfile tuning in tunings)
            {
                MsQuicCongestionControlAlgorithm[] order = block % 2 == 0 ? algorithms : algorithms.Reverse().ToArray();
                block++;
                foreach (MsQuicCongestionControlAlgorithm algorithm in order)
                    await RunConfigurationAsync(condition, tuning, algorithm, payloadBytes, rounds, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task RunConfigurationAsync(
        NetworkCondition condition, TuningProfile tuning, MsQuicCongestionControlAlgorithm algorithm,
        int payloadBytes, int rounds, CancellationToken ct)
    {
        string label = $"condition={condition.Name} tuning={tuning.Name} cc={algorithm}";
        await using LoopbackEchoServer echo = LoopbackEchoServer.Start(256 * KiB);
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(
            new ThinServerSpec
            {
                StreamBufferSize = tuning.ServerRelayBufferBytes,
                StreamReceiveWindowBytes = tuning.StreamWindowBytes,
                StreamReceiveBufferBytes = tuning.StreamBufferBytes,
                ConnectionFlowControlWindowBytes = tuning.ConnectionWindowBytes,
                CongestionControlAlgorithm = algorithm,
            },
            connector: new TestConnector { Handler = (request, c) => new SocketTcpExitConnector().ConnectAsync(request, c) },
            cancellationToken: ct).ConfigureAwait(false);
        WeakNetworkUdpProxy? proxy = null;
        QuicStreamExitSession? session = null;
        try
        {
            QuicStreamClientOptions clientOptions = harness.ClientOptions(
                streamWindow: tuning.StreamWindowBytes,
                streamBuffer: tuning.StreamBufferBytes,
                connectionWindow: tuning.ConnectionWindowBytes,
                idleTimeout: TimeSpan.FromSeconds(120),
                congestion: algorithm);
            if (condition.OneWayDelayMs > 0 || condition.LossC2S > 0 || condition.LossS2C > 0)
            {
                proxy = new WeakNetworkUdpProxy(harness.Server.LocalEndPoint);
                var endpoint = new Uri("https://127.0.0.1:" + proxy.FrontEndPoint.Port + "/", UriKind.Absolute);
                session = new QuicStreamExitSession(
                    ThinQuicTestData.NodeA, endpoint, ThinServerHarness.Hostname,
                    Ts1Credential.FromToken(ThinQuicTestData.NodeA, harness.Token), clientOptions);
            }
            else
            {
                session = harness.CreateSession(harness.Token, options: clientOptions);
            }

            await session.StartAsync(ct).ConfigureAwait(false);
            proxy?.Configure(TimeSpan.FromMilliseconds(condition.OneWayDelayMs), condition.LossC2S, condition.LossS2C);

            await using EchoProbe probe = await EchoProbe.StartAsync(session, echo.Port, ct).ConfigureAwait(false);
            await ThinQuicThroughputBenchmarkTests.MeasureRoundAsync(
                session, echo.Port, Math.Min(payloadBytes, 8 * MiB), ClientChunk, TimeSpan.FromSeconds(120), ct).ConfigureAwait(false);
            ThrowIfProbeFailed(probe, label);

            var results = new List<WeakRoundResult>();
            for (int round = 0; round < rounds; round++)
            {
                int probeStart = probe.SampleCount;
                ThinQuicThroughputBenchmarkTests.RoundResult result = await ThinQuicThroughputBenchmarkTests.MeasureRoundAsync(
                    session, echo.Port, payloadBytes, ClientChunk, TimeSpan.FromSeconds(120), ct).ConfigureAwait(false);
                double[] samples = probe.Snapshot(probeStart);
                ThrowIfProbeFailed(probe, label);
                double p50 = Percentile(samples, 0.50);
                double p95 = Percentile(samples, 0.95);
                results.Add(new WeakRoundResult(round, result, p50, p95, samples.Length));
                _output.WriteLine($"[weak] {label} round={round} throughput={result.MiBPerSecond:F2}MiB/s wall={result.WallSeconds:F3}s cpu={result.CpuSeconds:F3}s cpu/GiB={result.CpuSecondsPerGiB:F2}s alloc/GiB={result.AllocatedMiBPerGiB:F1}MiB p50Rtt={p50:F2}ms p95Rtt={p95:F2}ms samples={samples.Length}");
            }

            ReportSummary(label, payloadBytes, tuning, condition, results);
            if (proxy is not null)
                _output.WriteLine($"[weak-proxy] {label} clientToServerDropped={proxy.C2SDropped} serverToClientDropped={proxy.S2CDropped} clientToServerForwarded={proxy.C2SForwarded} serverToClientForwarded={proxy.S2CForwarded}");
            _output.WriteLine($"[weak-flow] {label} serverCompletedFlows={harness.Server.Statistics.CompletedFlows} exitIoErrors={harness.Server.Statistics.ExitIoErrors} clientAborts={harness.Server.Statistics.ClientAborts}");
            ReportConnectionStatistics(harness, session, label);
        }
        finally
        {
            if (session is not null)
            {
                try { await session.CloseAsync().ConfigureAwait(false); } catch (Exception) { }
                await session.DisposeAsync().ConfigureAwait(false);
            }
            if (proxy is not null) await proxy.DisposeAsync().ConfigureAwait(false);
        }
    }

    private void ReportSummary(string label, int payloadBytes, TuningProfile tuning, NetworkCondition condition, List<WeakRoundResult> results)
    {
        double medianThroughput = Median(results.Select(static r => r.Result.MiBPerSecond));
        double minThroughput = results.Min(static r => r.Result.MiBPerSecond);
        double maxThroughput = results.Max(static r => r.Result.MiBPerSecond);
        double medianWall = Median(results.Select(static r => r.Result.WallSeconds));
        double medianCpuGiB = Median(results.Select(static r => r.Result.CpuSecondsPerGiB));
        double medianAllocGiB = Median(results.Select(static r => r.Result.AllocatedMiBPerGiB));
        double medianP50 = Median(results.Select(static r => r.P50RttMs));
        double medianP95 = Median(results.Select(static r => r.P95RttMs));
        double minP95 = results.Min(static r => r.P95RttMs);
        double maxP95 = results.Max(static r => r.P95RttMs);
        string throughputs = string.Join(",", results.Select(static r => $"{r.Result.MiBPerSecond:F1}"));
        string p95s = string.Join(",", results.Select(static r => $"{r.P95RttMs:F1}"));
        _output.WriteLine($"[weak-summary] {label} payload={payloadBytes / MiB}MiB rounds={results.Count} throughputMedian={medianThroughput:F1}MiB/s throughputRange={minThroughput:F1}..{maxThroughput:F1}MiB/s throughputRounds=[{throughputs}] medianWall={medianWall:F3}s medianCpu/GiB={medianCpuGiB:F2}s medianAlloc/GiB={medianAllocGiB:F1}MiB medianP50Rtt={medianP50:F2}ms medianP95Rtt={medianP95:F2}ms p95Range={minP95:F2}..{maxP95:F2}ms p95Rounds=[{p95s}] serverRelayBuffer={tuning.ServerRelayBufferBytes / KiB}KiB streamWindow={tuning.StreamWindowBytes / MiB}MiB streamBuffer={tuning.StreamBufferBytes / KiB}KiB connectionWindow={tuning.ConnectionWindowBytes / MiB}MiB delay={condition.OneWayDelayMs}ms/direction loss={condition.LossC2S / 100.0:F2}%/{condition.LossS2C / 100.0:F2}% payloadVerified=true");
    }

    private static void ReportConnectionStatistics(ThinServerHarness harness, QuicStreamExitSession session, string label)
    {
        foreach (MsQuicConnectionStatisticsSnapshot snapshot in session.GetConnectionStatisticsSnapshots())
        {
            Console.WriteLine($"[weak-stats] {label} client rtt={snapshot.SmoothedRoundTripTime.TotalMilliseconds:F2}ms lost={snapshot.PacketsLost} congestion={snapshot.CongestionEvents} cwnd={snapshot.CongestionWindow} bytesSent={snapshot.BytesSent} bytesReceived={snapshot.BytesReceived}");
        }
        foreach (MsQuicConnectionStatisticsSnapshot snapshot in harness.Server.GetConnectionStatisticsSnapshots())
        {
            Console.WriteLine($"[weak-stats] {label} server rtt={snapshot.SmoothedRoundTripTime.TotalMilliseconds:F2}ms lost={snapshot.PacketsLost} congestion={snapshot.CongestionEvents} cwnd={snapshot.CongestionWindow} bytesSent={snapshot.BytesSent} bytesReceived={snapshot.BytesReceived}");
        }
    }

    private static void ThrowIfProbeFailed(EchoProbe probe, string label)
    {
        if (probe.Failure is { } failure)
            throw new InvalidOperationException($"Echo probe failed for {label}: {failure.Message}", failure);
    }

    private static double Percentile(double[] samples, double percentile)
    {
        if (samples.Length == 0) return double.NaN;
        double[] sorted = [.. samples];
        Array.Sort(sorted);
        int index = Math.Clamp((int)Math.Ceiling(percentile * sorted.Length) - 1, 0, sorted.Length - 1);
        return sorted[index];
    }

    private static double Median(IEnumerable<double> values)
    {
        double[] sorted = values.ToArray();
        Array.Sort(sorted);
        return sorted.Length == 0 ? double.NaN : sorted[sorted.Length / 2];
    }

    private static NetworkCondition ParseCondition(string name) => name switch
    {
        "loopback" => new NetworkCondition("loopback", 0, 0, 0),
        "delay" => new NetworkCondition("delay", 20, 0, 0),
        "delay-loss" => new NetworkCondition("delay-loss", 20, 100, 100),
        _ => throw new ArgumentException("Unknown LINGRAN_WEAKNET_CONDITIONS entry: " + name),
    };

    private static TuningProfile ParseTuning(string name) => name switch
    {
        "default" => new TuningProfile("default", 16 * MiB, 64 * KiB, 64 * MiB, 16 * KiB),
        "wide" => new TuningProfile("wide", 16 * MiB, 256 * KiB, 64 * MiB, 64 * KiB),
        "small" => new TuningProfile("small", 1 * MiB, 64 * KiB, 8 * MiB, 16 * KiB),
        _ => throw new ArgumentException("Unknown LINGRAN_WEAKNET_TUNINGS entry: " + name),
    };

    private static MsQuicCongestionControlAlgorithm ParseCc(string name) => name.ToLowerInvariant() switch
    {
        "cubic" => MsQuicCongestionControlAlgorithm.Cubic,
        "bbr" => MsQuicCongestionControlAlgorithm.Bbr,
        _ => throw new ArgumentException("Unknown LINGRAN_WEAKNET_CCS entry: " + name),
    };
}

internal sealed record NetworkCondition(string Name, int OneWayDelayMs, int LossC2S, int LossS2C);

internal sealed record TuningProfile(
    string Name, int StreamWindowBytes, int StreamBufferBytes, int ConnectionWindowBytes, int ServerRelayBufferBytes);

internal readonly record struct WeakRoundResult(
    int Round, ThinQuicThroughputBenchmarkTests.RoundResult Result, double P50RttMs, double P95RttMs, int Samples);

/// <summary>Application echo probe on a second TCP flow sharing the same QUIC connection.</summary>
internal sealed class EchoProbe : IAsyncDisposable
{
    private const int ProbeIntervalMs = 20;
    private readonly IEntryTcpFlow _flow;
    private readonly CancellationTokenSource _cts = new();
    private readonly object _gate = new();
    private readonly List<double> _samples = [];
    private Exception? _failure;
    private Task _loop = Task.CompletedTask;

    private EchoProbe(IEntryTcpFlow flow) => _flow = flow;

    public int SampleCount { get { lock (_gate) return _samples.Count; } }
    public Exception? Failure => Volatile.Read(ref _failure);

    public static async Task<EchoProbe> StartAsync(QuicStreamExitSession session, int port, CancellationToken ct)
    {
        IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, port), ct).ConfigureAwait(false);
        var probe = new EchoProbe(flow);
        probe._loop = Task.Run(() => probe.RunAsync(probe._cts.Token), CancellationToken.None);
        return probe;
    }

    public double[] Snapshot(int startIndex)
    {
        lock (_gate)
        {
            int from = Math.Clamp(startIndex, 0, _samples.Count);
            return _samples.GetRange(from, _samples.Count - from).ToArray();
        }
    }

    private async Task RunAsync(CancellationToken ct)
    {
        byte[] send = new byte[8];
        byte[] receive = new byte[8];
        uint sequence = 0;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                send[0] = (byte)sequence;
                send[1] = (byte)(sequence >> 8);
                send[2] = (byte)(sequence >> 16);
                send[3] = (byte)(sequence >> 24);
                for (int i = 4; i < send.Length; i++) send[i] = (byte)(0xA5 ^ i);
                long started = Stopwatch.GetTimestamp();
                await _flow.WriteAsync(send.AsMemory(), ct).ConfigureAwait(false);
                int read = 0;
                while (read < receive.Length)
                {
                    int count = await _flow.ReadAsync(receive.AsMemory(read, receive.Length - read), ct).ConfigureAwait(false);
                    if (count <= 0) throw new EndOfStreamException("The echo probe flow ended early.");
                    read += count;
                }
                if (!receive.AsSpan().SequenceEqual(send))
                    throw new InvalidDataException("The echo probe payload was altered.");
                double elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                lock (_gate) _samples.Add(elapsed);
                sequence++;
                await Task.Delay(ProbeIntervalMs, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            Volatile.Write(ref _failure, exception);
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try { await _loop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch (Exception) { }
        try { await _flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        _cts.Dispose();
    }
}

/// <summary>
/// Loopback UDP relay with optional constant one-way delay and deterministic per-direction
/// random packet loss. Impairments are configured after the QUIC admission handshake; FIFO
/// channels preserve datagram order while forwarding scheduled packets without serializing them.
/// </summary>
internal sealed class WeakNetworkUdpProxy : IAsyncDisposable
{
    private const int ReceiveBufferSize = 4096;
    private const int QueueCapacity = 8192;
    private readonly Socket _front;
    private readonly Socket _back;
    private readonly IPEndPoint _server;
    private readonly CancellationTokenSource _cts = new();
    private readonly Channel<Packet> _c2s = Channel.CreateBounded<Packet>(
        new BoundedChannelOptions(QueueCapacity) { SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait });
    private readonly Channel<Packet> _s2c = Channel.CreateBounded<Packet>(
        new BoundedChannelOptions(QueueCapacity) { SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait });
    private readonly Task[] _pumps;
    private volatile EndPoint? _client;
    private long _delayTicks;
    private int _lossC2SPerTenThousand;
    private int _lossS2CPerTenThousand;
    private uint _randomC2S = 0x9E3779B9;
    private uint _randomS2C = 0x85EBCA6B;
    private long _c2sDropped;
    private long _s2cDropped;
    private long _c2sForwarded;
    private long _s2cForwarded;

    internal WeakNetworkUdpProxy(IPEndPoint server)
    {
        _server = server;
        _front = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _back = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _front.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        _back.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        try
        {
            _front.ReceiveBufferSize = 4 * 1024 * 1024;
            _front.SendBufferSize = 4 * 1024 * 1024;
            _back.ReceiveBufferSize = 4 * 1024 * 1024;
            _back.SendBufferSize = 4 * 1024 * 1024;
        }
        catch (SocketException)
        {
        }
        FrontEndPoint = (IPEndPoint)_front.LocalEndPoint!;
        _pumps =
        [
            Task.Run(() => ReceiveLoopAsync(clientToServer: true, _cts.Token)),
            Task.Run(() => SendLoopAsync(clientToServer: true, _cts.Token)),
            Task.Run(() => ReceiveLoopAsync(clientToServer: false, _cts.Token)),
            Task.Run(() => SendLoopAsync(clientToServer: false, _cts.Token)),
        ];
    }

    internal IPEndPoint FrontEndPoint { get; }
    internal long C2SDropped => Volatile.Read(ref _c2sDropped);
    internal long S2CDropped => Volatile.Read(ref _s2cDropped);
    internal long C2SForwarded => Volatile.Read(ref _c2sForwarded);
    internal long S2CForwarded => Volatile.Read(ref _s2cForwarded);

    internal void Configure(TimeSpan oneWayDelay, int lossC2SPerTenThousand, int lossS2CPerTenThousand)
    {
        if (oneWayDelay < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(oneWayDelay));
        Volatile.Write(ref _delayTicks, (long)(oneWayDelay.TotalSeconds * Stopwatch.Frequency));
        Volatile.Write(ref _lossC2SPerTenThousand, Math.Clamp(lossC2SPerTenThousand, 0, 10000));
        Volatile.Write(ref _lossS2CPerTenThousand, Math.Clamp(lossS2CPerTenThousand, 0, 10000));
    }

    private static bool ShouldDrop(ref uint state, int perTenThousand)
    {
        if (perTenThousand <= 0) return false;
        uint value = state;
        value ^= value << 13;
        value ^= value >> 17;
        value ^= value << 5;
        state = value;
        return value % 10000 < (uint)perTenThousand;
    }

    private async Task ReceiveLoopAsync(bool clientToServer, CancellationToken ct)
    {
        Socket socket = clientToServer ? _front : _back;
        Channel<Packet> channel = clientToServer ? _c2s : _s2c;
        EndPoint any = new IPEndPoint(IPAddress.Any, 0);
        byte[]? buffer = null;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                buffer ??= ArrayPool<byte>.Shared.Rent(ReceiveBufferSize);
                SocketReceiveFromResult received = await socket.ReceiveFromAsync(buffer.AsMemory(0, ReceiveBufferSize), SocketFlags.None, any, ct).ConfigureAwait(false);
                long stamp = Stopwatch.GetTimestamp();
                if (clientToServer)
                {
                    _client = received.RemoteEndPoint;
                    if (ShouldDrop(ref _randomC2S, Volatile.Read(ref _lossC2SPerTenThousand)))
                    {
                        Interlocked.Increment(ref _c2sDropped);
                        ArrayPool<byte>.Shared.Return(buffer);
                        buffer = null;
                        continue;
                    }
                }
                else if (_client is null)
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                    buffer = null;
                    continue;
                }
                else if (ShouldDrop(ref _randomS2C, Volatile.Read(ref _lossS2CPerTenThousand)))
                {
                    Interlocked.Increment(ref _s2cDropped);
                    ArrayPool<byte>.Shared.Return(buffer);
                    buffer = null;
                    continue;
                }
                var packet = new Packet(buffer, received.ReceivedBytes, stamp);
                buffer = null;
                await channel.Writer.WriteAsync(packet, ct).ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
        }
        finally
        {
            if (buffer is not null) ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task SendLoopAsync(bool clientToServer, CancellationToken ct)
    {
        Channel<Packet> channel = clientToServer ? _c2s : _s2c;
        try
        {
            while (await channel.Reader.WaitToReadAsync(ct).ConfigureAwait(false))
            {
                while (channel.Reader.TryRead(out Packet packet))
                {
                    try
                    {
                        long delayTicks = Volatile.Read(ref _delayTicks);
                        if (delayTicks > 0)
                        {
                            long target = packet.ReceivedAt + delayTicks;
                            while (true)
                            {
                                long remaining = target - Stopwatch.GetTimestamp();
                                if (remaining <= 0) break;
                                double milliseconds = remaining * 1000.0 / Stopwatch.Frequency;
                                if (milliseconds >= 1) await Task.Delay((int)Math.Ceiling(milliseconds), ct).ConfigureAwait(false);
                                else await Task.Yield();
                            }
                        }
                        if (clientToServer)
                        {
                            await _back.SendToAsync(packet.Buffer.AsMemory(0, packet.Length), SocketFlags.None, _server, ct).ConfigureAwait(false);
                            Interlocked.Increment(ref _c2sForwarded);
                        }
                        else
                        {
                            EndPoint? client = _client;
                            if (client is null) continue;
                            await _front.SendToAsync(packet.Buffer.AsMemory(0, packet.Length), SocketFlags.None, client, ct).ConfigureAwait(false);
                            Interlocked.Increment(ref _s2cForwarded);
                        }
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(packet.Buffer);
                    }
                }
            }
        }
        catch (Exception)
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _c2s.Writer.TryComplete();
        _s2c.Writer.TryComplete();
        _front.Dispose();
        _back.Dispose();
        try { await Task.WhenAll(_pumps).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch (Exception) { }
        _cts.Dispose();
    }

    private readonly record struct Packet(byte[] Buffer, int Length, long ReceivedAt);
}
