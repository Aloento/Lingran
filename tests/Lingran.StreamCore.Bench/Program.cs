using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Lingran.StreamCore;

if (args.Length > 0 && args[0] == "--weaknet")
{
    return await Lingran.StreamCore.Bench.WeakNetBench.RunAsync(args);
}

const int MB = 1024 * 1024;
int parsedOneWay = 0, parsedDuplex = 0; double parsedRate = 0;
int oneWayMB = args.Length > 0 && int.TryParse(args[0], out parsedOneWay) ? parsedOneWay : 384;
int duplexEachMB = args.Length > 1 && int.TryParse(args[1], out parsedDuplex) ? parsedDuplex : 256;
double initialRate = args.Length > 2 && double.TryParse(args[2], out parsedRate) ? parsedRate : 1200.0;
bool enableLinuxBatchIo = !(args.Length > 3 && string.Equals(args[3], "managed", StringComparison.OrdinalIgnoreCase));
bool enableLinuxUdpOffload = enableLinuxBatchIo && args.Length > 4 && string.Equals(args[4], "offload", StringComparison.OrdinalIgnoreCase);

var cfg = new ProtocolConfig
{
    AdaptiveParity = true, AdaptiveMaxBaseParityRows = 20, K = 64, SymbolBytes = 1400,
    TailFlushMs = 1, KeepAliveIntervalMs = 0, WarmupDurationMs = 0, ReportIntervalMs = 5,
    BurstPackets = 64, PrequeuePackets = 192, MaxSendBufferBytes = 8 << 20, MaxReceiveBufferBytes = 8 << 20,
    FlowWindowBytes = 64L << 20, WindowBlocks = 512, CloseTimeoutMs = 3000,
    InitialRateMbps = initialRate, FloorMbps = 100.0,
    EnableLinuxBatchIo = enableLinuxBatchIo,
    EnableLinuxUdpOffload = enableLinuxUdpOffload,
};
cfg.Validate();

static (Socket a, Socket b) CreatePair()
{
    Socket a = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    Socket b = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
    a.ReceiveBufferSize = 8 << 20; b.ReceiveBufferSize = 8 << 20;
    a.SendBufferSize = 8 << 20; b.SendBufferSize = 8 << 20;
    a.Bind(new IPEndPoint(IPAddress.Loopback, 0)); b.Bind(new IPEndPoint(IPAddress.Loopback, 0));
    a.Connect((IPEndPoint)b.LocalEndPoint!); b.Connect((IPEndPoint)a.LocalEndPoint!);
    return (a, b);
}

static async Task<(StreamCoreDuplexSession client, StreamCoreDuplexSession server)> ConnectAsync(ProtocolConfig cfg)
{
    var (a, b) = CreatePair();
    Task<StreamCoreSessionContext> ct = StreamCoreHandshake.ConnectAsync(a);
    Task<StreamCoreSessionContext> st = StreamCoreHandshake.AcceptAsync(b);
    StreamCoreSessionContext[] contexts = await Task.WhenAll(ct, st);
    return (new StreamCoreDuplexSession(a, contexts[0], cfg), new StreamCoreDuplexSession(b, contexts[1], cfg));
}

byte[] MakePattern(int length)
{
    byte[] data = new byte[length]; uint state = 0x12345678u;
    for (int i = 0; i < length; i++) { state ^= state << 13; state ^= state >> 17; state ^= state << 5; data[i] = (byte)state; }
    return data;
}

Process process = Process.GetCurrentProcess();
string machine = Environment.MachineName;
string framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription;

// Handshake latency sample (5 fresh pairs).
var hsTimes = new List<double>();
for (int i = 0; i < 5; i++)
{
    var (a, b) = CreatePair();
    var swHs = Stopwatch.StartNew();
    var ct = StreamCoreHandshake.ConnectAsync(a); var st = StreamCoreHandshake.AcceptAsync(b);
    await Task.WhenAll(ct, st);
    swHs.Stop(); hsTimes.Add(swHs.Elapsed.TotalMilliseconds);
    a.Dispose(); b.Dispose();
}
hsTimes.Sort();

async Task<object> OneWayAsync(int totalMB)
{
    var (client, server) = await ConnectAsync(cfg);
    int totalBytes = totalMB * MB; int warmBytes = totalBytes / 3;
    byte[] chunk = MakePattern(MB); byte[] rb = new byte[MB];
    Task writer = Task.Run(async () =>
    {
        int remaining = totalBytes;
        while (remaining > 0) { int n = Math.Min(chunk.Length, remaining); await client.Stream.WriteAsync(chunk.AsMemory(0, n)); remaining -= n; }
        await client.Stream.CompleteWritingAsync();
    });
    long read = 0, windowStartBytes = 0; long windowStartTicks = 0; TimeSpan cpuStart = default, cpuEnd = default;
    while (true)
    {
        int n = await server.Stream.ReadAsync(rb);
        if (n == 0) break;
        read += n;
        if (windowStartTicks == 0 && read >= warmBytes)
        {
            windowStartBytes = read; windowStartTicks = Stopwatch.GetTimestamp();
            process.Refresh(); cpuStart = process.TotalProcessorTime;
        }
    }
    long endTicks = Stopwatch.GetTimestamp();
    process.Refresh(); cpuEnd = process.TotalProcessorTime;
    await writer;
    await server.Stream.CompleteWritingAsync(); await ReadToEnd(client.Stream);
    for (int i = 0; i < 400 && !client.GetStats().IsFullyDelivered; i++) await Task.Delay(5);
    var cs = client.GetStats(); var ss = server.GetStats();
    double seconds = (endTicks - windowStartTicks) / (double)Stopwatch.Frequency;
    long windowBytes = read - windowStartBytes;
    object result = new
    {
        totalMB, windowMB = windowBytes / (double)MB, seconds, mbps = windowBytes * 8.0 / seconds / 1e6,
        cpuSeconds = (cpuEnd - cpuStart).TotalSeconds, cpuSecondsPerGB = (cpuEnd - cpuStart).TotalSeconds / (windowBytes / (double)(1024 * 1024 * 1024)),
        totalRead = read, exactLength = read == totalBytes,
        client = cs, server = ss,
    };
    await client.DisposeAsync(); await server.DisposeAsync();
    return result;
}

async Task<object> DuplexAsync(int eachMB)
{
    var (client, server) = await ConnectAsync(cfg);
    int eachBytes = eachMB * MB; byte[] chunk = MakePattern(MB);
    Task writerC = Task.Run(async () => { int remaining = eachBytes; while (remaining > 0) { int n = Math.Min(chunk.Length, remaining); await client.Stream.WriteAsync(chunk.AsMemory(0, n)); remaining -= n; } await client.Stream.CompleteWritingAsync(); });
    Task writerS = Task.Run(async () => { int remaining = eachBytes; while (remaining > 0) { int n = Math.Min(chunk.Length, remaining); await server.Stream.WriteAsync(chunk.AsMemory(0, n)); remaining -= n; } await server.Stream.CompleteWritingAsync(); });
    long readC = 0, readS = 0; long startTicks = 0; long startC = 0, startS = 0; TimeSpan cpuStart = default, cpuEnd = default;
    Task readerC = Task.Run(async () => { byte[] rb = new byte[MB]; while (true) { int n = await client.Stream.ReadAsync(rb); if (n == 0) break; readC += n; if (startTicks == 0 && readC + readS >= eachBytes / 2) { startC = readC; startS = readS; startTicks = Stopwatch.GetTimestamp(); process.Refresh(); cpuStart = process.TotalProcessorTime; } } });
    Task readerS = Task.Run(async () => { byte[] rb = new byte[MB]; while (true) { int n = await server.Stream.ReadAsync(rb); if (n == 0) break; readS += n; } });
    await Task.WhenAll(writerC, writerS, readerC, readerS);
    long endTicks = Stopwatch.GetTimestamp(); process.Refresh(); cpuEnd = process.TotalProcessorTime;
    for (int i = 0; i < 400 && !(client.GetStats().IsFullyDelivered && server.GetStats().IsFullyDelivered); i++) await Task.Delay(5);
    var cs = client.GetStats(); var ss = server.GetStats();
    double seconds = (endTicks - startTicks) / (double)Stopwatch.Frequency;
    long windowBytes = (readC + readS) - (startC + startS);
    object result = new
    {
        eachMB, seconds, aggregateMbps = windowBytes * 8.0 / seconds / 1e6, perDirectionMbps = windowBytes * 8.0 / seconds / 1e6 / 2.0,
        cpuSeconds = (cpuEnd - cpuStart).TotalSeconds, cpuSecondsPerGB = (cpuEnd - cpuStart).TotalSeconds / (windowBytes / (double)(1024 * 1024 * 1024)),
        readClient = readC, readServer = readS, exactLengths = readC == eachBytes && readS == eachBytes,
        client = cs, server = ss,
    };
    await client.DisposeAsync(); await server.DisposeAsync();
    return result;
}

var oneWay = await OneWayAsync(oneWayMB);
var duplex = await DuplexAsync(duplexEachMB);
var report = new
{
    timestampUtc = DateTimeOffset.UtcNow.ToString("O"), machine, framework,
    os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
    config = new { cfg.K, cfg.SymbolBytes, cfg.PacketWireBytes, cfg.DatagramBytes, cfg.Ipv6DatagramBytes, cfg.BurstPackets, cfg.ReportIntervalMs, cfg.TailFlushMs, cfg.InitialRateMbps, cfg.AdaptiveParity, cfg.MaxSendBufferBytes, cfg.MaxReceiveBufferBytes, cfg.FlowWindowBytes, cfg.EnableLinuxBatchIo, cfg.EnableLinuxUdpOffload },
    handshakeMs = new { median = hsTimes[hsTimes.Count / 2], min = hsTimes[0], max = hsTimes[^1] },
    oneWay, duplex,
};
string json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
Console.WriteLine(json);
string outDir = Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "..", "tmp-dev");
Directory.CreateDirectory(Path.GetFullPath(outDir));
string outPath = Path.Combine(Path.GetFullPath(outDir), "streamcore-local-bench-" + DateTimeOffset.UtcNow.ToString("yyyyMMddTHHmmssfffZ") + ".json");
File.WriteAllText(outPath, json);
Console.Error.WriteLine("WROTE " + outPath);
return 0;

static async Task<byte[]> ReadToEnd(Stream stream)
{
    using var ms = new MemoryStream(); byte[] b = new byte[64 << 10];
    while (true) { int n = await stream.ReadAsync(b); if (n == 0) break; ms.Write(b, 0, n); }
    return ms.ToArray();
}
