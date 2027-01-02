using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using Lingran.ClientHost;
using Lingran.Exit;
using ClientHostType = Lingran.ClientHost.ClientHost;

namespace Lingran.TlsTcp.Tests;

/// <summary>
/// Env-gated TLS-TCP loopback benchmark: real ClientHost SOCKS5 ingress -> TLS-TCP mux -> real TlsTcpServer ->
/// SocketTcpExitConnector -> real TCP echo target. All peers live in this process, so CPU-s/GiB is the combined
/// client + server + echo + harness CPU and excludes kernel network shaping (for example tc netem).
/// Enable with LINGRAN_TLS_TCP_BENCH=1; optional LINGRAN_TLS_TCP_BENCH_MIB (total MiB, default 16),
/// LINGRAN_TLS_TCP_BENCH_WARMUP_MIB (default 2), LINGRAN_TLS_TCP_BENCH_CHUNK_KIB (default 64),
/// LINGRAN_TLS_TCP_BENCH_FLOWS (concurrent SOCKS5 flows over one TLS/TCP mux session, default 1),
/// LINGRAN_TLS_TCP_BENCH_FLOW_WINDOW_KIB (default 4096) and LINGRAN_TLS_TCP_BENCH_LABEL.
/// </summary>
public sealed class TlsTcpBenchmark
{
    [Fact]
    public async Task TlsTcp_SOCKS5_real_TCP_echo_benchmark_env_gated()
    {
        if (Environment.GetEnvironmentVariable("LINGRAN_TLS_TCP_BENCH") != "1") return;
        int totalMiB = EnvInt("LINGRAN_TLS_TCP_BENCH_MIB", 16);
        int warmupMiB = EnvInt("LINGRAN_TLS_TCP_BENCH_WARMUP_MIB", 2);
        int chunkKiB = EnvInt("LINGRAN_TLS_TCP_BENCH_CHUNK_KIB", 64);
        int flowWindowKiB = EnvInt("LINGRAN_TLS_TCP_BENCH_FLOW_WINDOW_KIB", 4096);
        int flows = EnvInt("LINGRAN_TLS_TCP_BENCH_FLOWS", 1);
        string label = Environment.GetEnvironmentVariable("LINGRAN_TLS_TCP_BENCH_LABEL") ?? "tls-tcp-loopback";
        if (totalMiB < 1 || warmupMiB < 0 || warmupMiB >= totalMiB || chunkKiB < 4 || flowWindowKiB < 4 || flowWindowKiB > 16384 || flows < 1 || flows > 16)
            throw new ArgumentException("Invalid LINGRAN_TLS_TCP_BENCH parameters.");
        int chunkBytes = chunkKiB * 1024;
        long warmupBytes = (long)warmupMiB * 1024 * 1024;
        long measuredBytes = (long)(totalMiB - warmupMiB) * 1024 * 1024;
        if (warmupBytes % flows != 0 || measuredBytes % flows != 0)
            throw new ArgumentException("Warmup and measured bytes must divide evenly across LINGRAN_TLS_TCP_BENCH_FLOWS.");
        long warmupPerFlow = warmupBytes / flows;
        long measuredPerFlow = measuredBytes / flows;
        if (warmupPerFlow % chunkBytes != 0 || measuredPerFlow % chunkBytes != 0)
            throw new ArgumentException("Per-flow warmup and measured bytes must be a multiple of LINGRAN_TLS_TCP_BENCH_CHUNK_KIB.");
        int warmupChunksPerFlow = (int)(warmupPerFlow / chunkBytes);
        int measuredChunksPerFlow = (int)(measuredPerFlow / chunkBytes);
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        IPAddress targetAddress = TlsTcpTestData.LocalNonLoopbackIPv4();
        var echoListener = new TcpListener(targetAddress, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(10));
        CancellationToken ct = cts.Token;
        Task echoTask = EchoLoopAsync(echoListener, ct);
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(
            cert, TlsTcpTestData.RealStreamFactory, flowWindow: flowWindowKiB * 1024, connector: new SocketTcpExitConnector(), idleTimeout: TimeSpan.FromMinutes(5));
        ClientHostNode node = TlsTcpTestData.Node(new IPEndPoint(IPAddress.Loopback, server.EndPoint.Port));
        using ClientHostSecrets secrets = TlsTcpTestData.Secrets(server.Token);
        TlsTcpClientOptions clientOptions = TlsTcpTestData.ClientOptions(cert, TlsTcpTestData.RealStreamFactory, flowWindow: flowWindowKiB * 1024);
        await using ClientHostType host = TlsTcpClientHostComposer.CreateHost(
            TlsTcpTestData.Plan(node), TlsTcpTestData.CompilePolicy(), secrets, clientOptions,
            new ClientHostOptions
            {
                FlowEstablishTimeout = TimeSpan.FromSeconds(15),
                RelayPollInterval = TimeSpan.FromMilliseconds(1),
                RelayBufferSize = 256 * 1024,
                MaxConnections = 16,
                MaxConnectionsPerSource = 8,
            });
        var sockets = new List<Socket>();
        var streams = new List<NetworkStream>();
        try
        {
            await host.StartAsync(ct);
            IPEndPoint proxy = host.Status.LocalProxyEndPoint!;
            for (int flow = 0; flow < flows; flow++)
            {
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                await socket.ConnectAsync(proxy, ct);
                sockets.Add(socket);
                var network = new NetworkStream(socket, ownsSocket: true);
                streams.Add(network);
                await SocksConnectAsync(network, targetAddress, echoPort, ct);
            }
            async Task RunFlowAsync(int flow, long phaseBase, int chunks, bool measure, List<double>? latencies)
            {
                NetworkStream stream = streams[flow];
                var stamps = measure ? new ConcurrentQueue<long>() : null;
                byte[] sendBuffer = new byte[chunkBytes];
                byte[] expectedBuffer = new byte[chunkBytes];
                async Task WriteAsync()
                {
                    for (int i = 0; i < chunks; i++)
                    {
                        long chunkIndex = phaseBase + (long)flow * chunks + i;
                        FillChunk(sendBuffer, chunkBytes, chunkIndex);
                        if (measure) stamps!.Enqueue(Stopwatch.GetTimestamp());
                        await stream.WriteAsync(sendBuffer, ct);
                    }
                    await stream.FlushAsync(ct);
                }
                Task write = WriteAsync();
                async Task ReadAndVerifyAsync()
                {
                    byte[] check = new byte[chunkBytes];
                    for (int i = 0; i < chunks; i++)
                    {
                        long chunkIndex = phaseBase + (long)flow * chunks + i;
                        await stream.ReadExactlyAsync(check, ct);
                        FillChunk(expectedBuffer, chunkBytes, chunkIndex);
                        if (!check.AsSpan().SequenceEqual(expectedBuffer.AsSpan()))
                            throw new InvalidDataException("TLS-TCP benchmark echo mismatch at chunk " + chunkIndex);
                        if (measure && stamps!.TryDequeue(out long stamp))
                            latencies!.Add((Stopwatch.GetTimestamp() - stamp) * 1000.0 / Stopwatch.Frequency);
                    }
                }
                await Task.WhenAll(write, ReadAndVerifyAsync());
            }
            async Task RunPhaseAsync(long phaseBase, int chunksPerFlow, List<double>? latencies)
            {
                var perFlow = new List<double>[flows];
                for (int flow = 0; flow < flows; flow++) perFlow[flow] = new List<double>();
                var tasks = new List<Task>(flows);
                for (int flow = 0; flow < flows; flow++)
                    tasks.Add(RunFlowAsync(flow, phaseBase, chunksPerFlow, latencies is not null, perFlow[flow]));
                await Task.WhenAll(tasks);
                if (latencies is not null)
                    for (int flow = 0; flow < flows; flow++) latencies.AddRange(perFlow[flow]);
            }
            long measuredPhaseBase = (long)flows * warmupChunksPerFlow;
            if (warmupBytes > 0) await RunPhaseAsync(0, warmupChunksPerFlow, null);
            var latencies = new List<double>();
            GC.Collect(); GC.WaitForPendingFinalizers();
            Process process = Process.GetCurrentProcess();
            process.Refresh();
            TimeSpan cpuBefore = process.TotalProcessorTime;
            long start = Stopwatch.GetTimestamp();
            await RunPhaseAsync(measuredPhaseBase, measuredChunksPerFlow, latencies);
            long end = Stopwatch.GetTimestamp();
            process.Refresh();
            TimeSpan cpuAfter = process.TotalProcessorTime;
            double elapsedSeconds = (end - start) / (double)Stopwatch.Frequency;
            double goodputMbps = measuredBytes * 8.0 / elapsedSeconds / 1_000_000.0;
            double cpuSecondsPerGiB = (cpuAfter - cpuBefore).TotalSeconds / (measuredBytes / (1024.0 * 1024.0 * 1024.0));
            double[] sorted = [.. latencies.OrderBy(static x => x)];
            double P(double percentile) => sorted.Length == 0 ? 0 : sorted[Math.Clamp((int)Math.Ceiling(percentile / 100.0 * sorted.Length) - 1, 0, sorted.Length - 1)];
            var report = new
            {
                label,
                surface = "TLS-TCP",
                path = "ClientHost SOCKS5 -> TLS-TCP/TLS 1.3 mux -> TlsTcpServer -> SocketTcpExitConnector -> local TCP echo",
                tlsBackend = TlsTcpTestData.RealStreamFactory.GetType().Name,
                os = RuntimeInformation.OSDescription,
                arch = RuntimeInformation.ProcessArchitecture.ToString(),
                dotnet = RuntimeInformation.FrameworkDescription,
                flows,
                warmupMiB,
                measuredMiB = measuredBytes / (1024 * 1024),
                chunkKiB,
                flowWindowKiB,
                elapsedMs = elapsedSeconds * 1000.0,
                goodputMbps,
                cpuSecondsPerGiB,
                cpuScope = "single process: ClientHost + TlsTcpServer + echo target + harness; excludes kernel tc shaping",
                p50Ms = P(50),
                p95Ms = P(95),
                p99Ms = P(99),
                chunks = sorted.Length,
                exactBytes = true,
                stats = server.Server.GetStats(),
            };
            Console.WriteLine("TLS_TCP_BENCH_JSON:" + JsonSerializer.Serialize(report));
            TlsTcpServerStats stats = server.Server.GetStats();
            Assert.True(stats.AcceptedSessions >= 1 && stats.FlowsOpened >= flows, "TLS-TCP session/flow was not opened for every benchmark flow.");
            Assert.True(stats.BytesToExit >= warmupBytes + measuredBytes, "Exit bytes below payload.");
            Assert.True(stats.BytesToClient >= warmupBytes + measuredBytes, "Client bytes below payload.");
            Assert.True(sorted.Length == flows * measuredChunksPerFlow, "Missing latency samples.");
        }
        finally
        {
            foreach (NetworkStream stream in streams) { try { await stream.DisposeAsync(); } catch (Exception) { } }
            foreach (Socket socket in sockets) { try { socket.Dispose(); } catch (Exception) { } }
            try { await host.StopAsync(); } catch (Exception) { }
            cts.Cancel();
            echoListener.Stop();
            try { await echoTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        }
    }

    private static int EnvInt(string name, int fallback)
        => int.TryParse(Environment.GetEnvironmentVariable(name), out int value) ? value : fallback;

    private static void FillChunk(byte[] buffer, int count, long chunkIndex)
    {
        ulong state = (ulong)chunkIndex * 0x9E3779B97F4A7C15UL + 0xD1B54A32D192ED03UL;
        for (int i = 0; i < count; i++)
        {
            state ^= state << 13; state ^= state >> 7; state ^= state << 17;
            buffer[i] = (byte)state;
        }
    }

    private static async Task EchoLoopAsync(TcpListener listener, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                Socket client = await listener.AcceptSocketAsync(ct);
                _ = Task.Run(async () =>
                {
                    using Socket socket = client;
                    await using NetworkStream stream = new(socket, ownsSocket: false);
                    byte[] buffer = new byte[256 * 1024];
                    try
                    {
                        while (true)
                        {
                            int n = await stream.ReadAsync(buffer, ct);
                            if (n == 0) break;
                            await stream.WriteAsync(buffer.AsMemory(0, n), ct);
                        }
                    }
                    catch (Exception) { }
                });
            }
        }
        catch (Exception) { }
    }

    private static async Task SocksConnectAsync(NetworkStream stream, IPAddress address, int port, CancellationToken ct)
    {
        await stream.WriteAsync(new byte[] { 5, 1, 0 }, ct);
        byte[] greeting = new byte[2];
        await stream.ReadExactlyAsync(greeting, ct);
        if (greeting[0] != 5 || greeting[1] != 0) throw new IOException("SOCKS5 greeting failed.");
        byte[] ip = address.GetAddressBytes();
        byte[] request = new byte[6 + ip.Length];
        request[0] = 5; request[1] = 1; request[2] = 0; request[3] = ip.Length == 4 ? (byte)1 : (byte)4;
        ip.CopyTo(request, 4); request[^2] = (byte)(port >> 8); request[^1] = (byte)port;
        await stream.WriteAsync(request, ct);
        byte[] reply = new byte[4];
        await stream.ReadExactlyAsync(reply, ct);
        if (reply[0] != 5 || reply[1] != 0) throw new IOException("SOCKS5 connect failed with " + reply[1]);
        int rest = reply[3] == 1 ? 6 : reply[3] == 4 ? 18 : throw new IOException("Unexpected SOCKS5 address type.");
        byte[] tail = new byte[rest];
        await stream.ReadExactlyAsync(tail, ct);
    }
}
