using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Lingran.FairBench;

/// <summary>Deterministic software WAN emulator sitting between a client and a server over UDP.</summary>
public static class Shaper
{
    [DllImport("winmm.dll", EntryPoint = "timeBeginPeriod")]
    private static extern uint TimeBeginPeriod(uint milliseconds);

    [DllImport("winmm.dll", EntryPoint = "timeEndPeriod")]
    private static extern uint TimeEndPeriod(uint milliseconds);

    private sealed class DirectionState
    {
        public required string Name;
        public required double LossPct;
        public required long QueueLimitBytes;
        public SplitMix64 Rng;
        public long PacketsIn, BytesIn, PacketsOut, BytesOut;
        public long RandomLossPackets, RandomLossBytes;
        public long QueueDropPackets, QueueDropBytes;
        public long SendErrors;
        public long NextFreeTicks;
    }

    private sealed class Pending
    {
        public required DirectionState Direction;
        public required byte[] Data;
        public required Socket Target;
        public required IPEndPoint Destination;
    }

    public static int Run(string[] args)
    {
        var bag = new OptionBag(args, 0);
        bag.AllowOnly("--listen", "--bind", "--server", "--rtt-ms", "--loss-pct", "--reverse-loss-pct", "--mbps", "--seed", "--queue-kib", "--stats");
        IPEndPoint listen = ArgUtil.ParseEndpoint(bag.Required("--listen"), "--listen");
        IPEndPoint bind = ArgUtil.ParseEndpoint(bag.Required("--bind"), "--bind");
        IPEndPoint server = ArgUtil.ParseEndpoint(bag.Required("--server"), "--server");
        double rttMs = bag.Double("--rtt-ms", 0);
        double lossPct = bag.Double("--loss-pct", 0);
        double reverseLossPct = bag.Double("--reverse-loss-pct", 0);
        double mbps = bag.Double("--mbps", 100);
        long seed = bag.Long("--seed", 1);
        int queueKiB = bag.Int("--queue-kib", 1024);
        string statsPath = bag.Required("--stats");
        if (rttMs < 0 || rttMs > 10000) throw new ArgumentException("--rtt-ms must be in 0..10000");
        if (lossPct is < 0 or > 100) throw new ArgumentException("--loss-pct must be in 0..100");
        if (reverseLossPct is < 0 or > 100) throw new ArgumentException("--reverse-loss-pct must be in 0..100");
        if (!(mbps > 0)) throw new ArgumentException("--mbps must be positive");
        if (queueKiB < 1) throw new ArgumentException("--queue-kib must be positive");
        long queueLimitBytes = (long)queueKiB * 1024;
        long freq = Stopwatch.Frequency;
        double delayTicks = rttMs / 2.0 / 1000.0 * freq;

        using var facingClient = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using var facingServer = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        facingClient.ReceiveBufferSize = 16 << 20;
        facingClient.SendBufferSize = 16 << 20;
        facingServer.ReceiveBufferSize = 16 << 20;
        facingServer.SendBufferSize = 16 << 20;
        facingClient.Bind(listen);
        facingServer.Bind(bind);

        var forward = new DirectionState
        {
            Name = "clientToServer", LossPct = lossPct, QueueLimitBytes = queueLimitBytes,
            Rng = new SplitMix64(unchecked((ulong)seed * 2UL + 1UL)),
        };
        var reverse = new DirectionState
        {
            Name = "serverToClient", LossPct = reverseLossPct, QueueLimitBytes = queueLimitBytes,
            Rng = new SplitMix64(unchecked((ulong)seed * 2UL + 2UL)),
        };
        var queue = new PriorityQueue<Pending, (long Due, long Seq)>();
        long sequence = 0;
        IPEndPoint? clientEndPoint = null;
        byte[] receiveBuffer = new byte[65535];
        int stopRequested = 0;
        bool timerRaised = false;
        if (OperatingSystem.IsWindows())
        {
            TimeBeginPeriod(1);
            timerRaised = true;
        }

        try
        {
            var stdinThread = new Thread(() =>
            {
                try
                {
                    while (true)
                    {
                        string? line = Console.In.ReadLine();
                        if (line is null || string.Equals(line.Trim(), "stop", StringComparison.OrdinalIgnoreCase)) break;
                    }
                }
                catch
                {
                    // A closed stdin is a stop request.
                }
                Volatile.Write(ref stopRequested, 1);
            })
            {
                IsBackground = true,
                Name = "fair-shaper-stdin",
            };
            stdinThread.Start();

            Console.WriteLine("SHAPER_READY listen=" + ArgUtil.FormatEndpoint(listen) + " bind=" + ArgUtil.FormatEndpoint(bind)
                + " server=" + ArgUtil.FormatEndpoint(server) + " rttMs=" + rttMs.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + " lossPct=" + lossPct.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + " mbps=" + mbps.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + " seed=" + seed);
            Console.Out.Flush();

            void Enqueue(DirectionState direction, ReadOnlySpan<byte> payload, bool forwardDirection)
            {
                long now = Stopwatch.GetTimestamp();
                direction.PacketsIn++;
                direction.BytesIn += payload.Length;
                if (direction.LossPct > 0 && direction.Rng.NextDouble() * 100.0 < direction.LossPct)
                {
                    direction.RandomLossPackets++;
                    direction.RandomLossBytes += payload.Length;
                    return;
                }
                IPEndPoint? destination = forwardDirection ? server : clientEndPoint;
                if (destination is null)
                {
                    direction.QueueDropPackets++;
                    direction.QueueDropBytes += payload.Length;
                    return;
                }
                long serializationTicks = (long)Math.Ceiling(payload.Length * 8.0 * freq / (mbps * 1e6));
                long start = Math.Max(now, direction.NextFreeTicks);
                long finish = start + serializationTicks;
                // Queue occupancy excludes propagation delay: with FIFO serialization at a constant rate,
                // bytes still awaiting the wire equal (NextFreeTicks - now) * rate.
                double pendingSeconds = Math.Max(0, direction.NextFreeTicks - now) / (double)freq;
                double queuedBytes = pendingSeconds * (mbps * 1e6 / 8.0);
                if (queuedBytes + payload.Length > direction.QueueLimitBytes)
                {
                    direction.QueueDropPackets++;
                    direction.QueueDropBytes += payload.Length;
                    return;
                }
                direction.NextFreeTicks = finish;
                byte[] copy = payload.ToArray();
                queue.Enqueue(new Pending
                {
                    Direction = direction,
                    Data = copy,
                    Target = forwardDirection ? facingServer : facingClient,
                    Destination = destination,
                }, (finish + (long)delayTicks, sequence++));
            }

            void Drain(Socket socket, bool fromClient)
            {
                while (socket.Available > 0)
                {
                    EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                    int received;
                    try
                    {
                        received = socket.ReceiveFrom(receiveBuffer, ref remote);
                    }
                    catch (SocketException ex) when (ex.SocketErrorCode is SocketError.WouldBlock or SocketError.ConnectionReset or SocketError.MessageSize or SocketError.Interrupted or SocketError.NoBufferSpaceAvailable)
                    {
                        // Never spin on a pending ICMP error (ConnectionReset) while Available stays non-zero:
                        // the main loop retries on the next iteration and can observe stdin stop promptly.
                        break;
                    }
                    if (received <= 0) continue;
                    var endpoint = (IPEndPoint)remote;
                    if (fromClient)
                    {
                        if (clientEndPoint is null) clientEndPoint = new IPEndPoint(endpoint.Address, endpoint.Port);
                        else if (!clientEndPoint.Equals(endpoint)) continue;
                        Enqueue(forward, receiveBuffer.AsSpan(0, received), forwardDirection: true);
                    }
                    else
                    {
                        if (!endpoint.Equals(server)) continue;
                        Enqueue(reverse, receiveBuffer.AsSpan(0, received), forwardDirection: false);
                    }
                }
            }

            void Deliver(Pending pending)
            {
                try
                {
                    pending.Target.SendTo(pending.Data, 0, pending.Data.Length, SocketFlags.None, pending.Destination);
                    pending.Direction.PacketsOut++;
                    pending.Direction.BytesOut += pending.Data.Length;
                }
                catch (SocketException ex) when (ex.SocketErrorCode is SocketError.WouldBlock or SocketError.ConnectionReset or SocketError.ConnectionRefused or SocketError.MessageSize or SocketError.NoBufferSpaceAvailable)
                {
                    pending.Direction.SendErrors++;
                }
            }

            List<Socket> readable = new(2);
            List<Socket> writable = new();
            while (true)
            {
                long now = Stopwatch.GetTimestamp();
                while (queue.TryPeek(out Pending? pending, out var priority) && priority.Due <= now)
                {
                    queue.Dequeue();
                    Deliver(pending);
                }
                Drain(facingClient, fromClient: true);
                Drain(facingServer, fromClient: false);
                if (Volatile.Read(ref stopRequested) != 0 && queue.Count == 0) break;
                long wakeAt = queue.TryPeek(out _, out var next) ? next.Due : now + freq;
                long waitTicks = Math.Max(0, wakeAt - Stopwatch.GetTimestamp());
                int timeoutMicroseconds = (int)Math.Clamp(waitTicks * 1_000_000L / freq, 0, 1000);
                readable.Clear();
                readable.Add(facingClient);
                readable.Add(facingServer);
                writable.Clear();
                try
                {
                    Socket.Select(readable, writable, null, timeoutMicroseconds);
                }
                catch (SocketException ex) when (ex.SocketErrorCode is SocketError.Interrupted or SocketError.WouldBlock)
                {
                }
            }
        }
        finally
        {
            if (timerRaised) TimeEndPeriod(1);
        }

        var report = new
        {
            kind = "lingran-fair-shaper",
            version = 1,
            timestampUtc = DateTimeOffset.UtcNow.ToString("O"),
            config = new
            {
                listen = ArgUtil.FormatEndpoint(listen),
                bind = ArgUtil.FormatEndpoint(bind),
                server = ArgUtil.FormatEndpoint(server),
                rttMs,
                delayEachWayMs = rttMs / 2.0,
                lossPctForward = lossPct,
                lossPctReverse = reverseLossPct,
                mbpsBidirectional = mbps,
                seed,
                queueLimitBytes,
                model = "byte-serialization at mbps + RTT/2 propagation each way; forward random loss applies to client->server only unless reverse-loss-pct is set; queue limit bounds bytes awaiting serialization at the bottleneck (propagation-delayed bytes are excluded); byte counters are UDP payload bytes",
            },
            forward = new
            {
                direction = forward.Name,
                forward.PacketsIn, forward.BytesIn, forward.PacketsOut, forward.BytesOut,
                forward.RandomLossPackets, forward.RandomLossBytes, forward.QueueDropPackets, forward.QueueDropBytes, forward.SendErrors,
                queuedBytesAtStop = Math.Max(0, forward.NextFreeTicks - Stopwatch.GetTimestamp()) * (mbps * 1e6 / 8.0) / freq,
            },
            reverse = new
            {
                direction = reverse.Name,
                reverse.PacketsIn, reverse.BytesIn, reverse.PacketsOut, reverse.BytesOut,
                reverse.RandomLossPackets, reverse.RandomLossBytes, reverse.QueueDropPackets, reverse.QueueDropBytes, reverse.SendErrors,
                queuedBytesAtStop = Math.Max(0, reverse.NextFreeTicks - Stopwatch.GetTimestamp()) * (mbps * 1e6 / 8.0) / freq,
            },
            processCpuSeconds = Process.GetCurrentProcess().TotalProcessorTime.TotalSeconds,
            arguments = Environment.GetCommandLineArgs(),
        };
        string json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
        string fullPath = Path.GetFullPath(statsPath);
        string? directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.WriteAllText(fullPath, json);
        Console.WriteLine("SHAPER_STOPPED stats=" + fullPath);
        Console.Out.Flush();
        return 0;
    }
}
