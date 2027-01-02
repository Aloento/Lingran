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
        public double GeMeanBurstPackets;
        public double GeGoodToBadProbability;
        public double GeBadToGoodProbability;
        public bool GeBad;
        public long LossBursts;
        public long CurrentBurstPackets;
        public long MaxLossBurstPackets;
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

    private sealed class RelayEndpoint
    {
        public required IPEndPoint Client;
        public required Socket ServerFacing;
        public required string ServerFacingText;
    }

    public static int Run(string[] args)
    {
        var bag = new OptionBag(args, 0, "--multi-endpoint");
        bag.AllowOnly("--listen", "--bind", "--server", "--rtt-ms", "--loss-pct", "--reverse-loss-pct", "--loss-ge-burst-mean", "--mbps", "--seed", "--queue-kib", "--stats", "--multi-endpoint");
        IPEndPoint listen = ArgUtil.ParseEndpoint(bag.Required("--listen"), "--listen");
        IPEndPoint bind = ArgUtil.ParseEndpoint(bag.Required("--bind"), "--bind");
        IPEndPoint server = ArgUtil.ParseEndpoint(bag.Required("--server"), "--server");
        double rttMs = bag.Double("--rtt-ms", 0);
        double lossPct = bag.Double("--loss-pct", 0);
        double reverseLossPct = bag.Double("--reverse-loss-pct", 0);
        double? geBurstMean = bag.Has("--loss-ge-burst-mean") ? bag.Double("--loss-ge-burst-mean", 0) : null;
        double mbps = bag.Double("--mbps", 100);
        long seed = bag.Long("--seed", 1);
        int queueKiB = bag.Int("--queue-kib", 1024);
        string statsPath = bag.Required("--stats");
        bool multiEndpoint = bag.Has("--multi-endpoint");
        if (rttMs < 0 || rttMs > 10000) throw new ArgumentException("--rtt-ms must be in 0..10000");
        if (lossPct is < 0 or > 100) throw new ArgumentException("--loss-pct must be in 0..100");
        if (reverseLossPct is < 0 or > 100) throw new ArgumentException("--reverse-loss-pct must be in 0..100");
        if (geBurstMean is { } burstMean)
        {
            if (!(burstMean > 0) || burstMean > 1_000_000) throw new ArgumentException("--loss-ge-burst-mean must be positive and at most 1000000");
            if (lossPct >= 100 || reverseLossPct >= 100) throw new ArgumentException("--loss-ge-burst-mean requires every enabled loss percentage to be below 100");
            if (lossPct == 0 && reverseLossPct == 0) throw new ArgumentException("--loss-ge-burst-mean requires a positive forward or reverse loss percentage");
        }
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
        void ConfigureGe(DirectionState direction, double? meanBurst)
        {
            if (meanBurst is not { } mean || direction.LossPct <= 0) return;
            double loss = direction.LossPct / 100.0;
            double badToGood = 1.0 / mean;
            double goodToBad = loss * badToGood / (1.0 - loss);
            if (goodToBad > 1.0)
                throw new ArgumentException("loss-ge-burst-mean is too short for loss percentage " + direction.LossPct.ToString(System.Globalization.CultureInfo.InvariantCulture) + " in " + direction.Name + ": mean burst must be at least loss/(1-loss)");
            direction.GeMeanBurstPackets = mean;
            direction.GeGoodToBadProbability = goodToBad;
            direction.GeBadToGoodProbability = badToGood;
        }
        ConfigureGe(forward, geBurstMean);
        ConfigureGe(reverse, geBurstMean);
        var queue = new PriorityQueue<Pending, (long Due, long Seq)>();
        long sequence = 0;
        var relays = new List<RelayEndpoint>();
        var relaysByClient = new Dictionary<IPEndPoint, RelayEndpoint>();
        var dynamicSockets = new List<Socket>();

        bool TryGetOrCreateRelay(IPEndPoint endpoint, out RelayEndpoint? relay)
        {
            var key = new IPEndPoint(endpoint.Address, endpoint.Port);
            if (relaysByClient.TryGetValue(key, out relay)) return true;
            if (!multiEndpoint && relaysByClient.Count > 0)
            {
                relay = null;
                return false;
            }
            Socket serverFacing;
            if (relaysByClient.Count == 0)
            {
                // Preserve the historical single-endpoint wire: the first client endpoint uses the requested bind port.
                serverFacing = facingServer;
            }
            else
            {
                // StreamCoreV1 opens one UDP socket per proxied TCP flow. Each distinct client source endpoint needs a
                // distinct server-facing source port so the server can demultiplex replies back to the right flow.
                serverFacing = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)
                {
                    ReceiveBufferSize = 16 << 20,
                    SendBufferSize = 16 << 20,
                };
                serverFacing.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                dynamicSockets.Add(serverFacing);
            }
            relay = new RelayEndpoint
            {
                Client = key,
                ServerFacing = serverFacing,
                ServerFacingText = ArgUtil.FormatEndpoint((IPEndPoint)serverFacing.LocalEndPoint!),
            };
            relaysByClient.Add(key, relay);
            relays.Add(relay);
            return true;
        }
        byte[] receiveBuffer = new byte[65535];
        int stopRequested = 0;
        var runWatch = new Stopwatch();
        string startedUtc = "";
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
                + " lossGeBurstMean=" + (geBurstMean is { } readyMean ? readyMean.ToString(System.Globalization.CultureInfo.InvariantCulture) : "none")
                + " mbps=" + mbps.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + " seed=" + seed);
            Console.Out.Flush();
            runWatch = Stopwatch.StartNew();
            startedUtc = DateTimeOffset.UtcNow.ToString("O");

            void Enqueue(DirectionState direction, ReadOnlySpan<byte> payload, bool forwardDirection, RelayEndpoint relay)
            {
                long now = Stopwatch.GetTimestamp();
                direction.PacketsIn++;
                direction.BytesIn += payload.Length;
                bool randomLoss = false;
                if (direction.LossPct > 0 && direction.GeMeanBurstPackets > 0)
                {
                    // Two-state Gilbert-Elliott model over UDP datagrams: Good never loses, Bad never delivers.
                    // Transition first each packet; stationary P(Bad) = GoodToBad/(GoodToBad+BadToGood) = loss/100
                    // and mean consecutive Bad packets = 1/BadToGood = GeMeanBurstPackets.
                    bool wasBad = direction.GeBad;
                    if (wasBad)
                    {
                        if (direction.Rng.NextDouble() < direction.GeBadToGoodProbability)
                        {
                            direction.GeBad = false;
                            direction.CurrentBurstPackets = 0;
                        }
                    }
                    else if (direction.Rng.NextDouble() < direction.GeGoodToBadProbability)
                    {
                        direction.GeBad = true;
                    }
                    if (direction.GeBad)
                    {
                        if (!wasBad) direction.LossBursts++;
                        direction.CurrentBurstPackets++;
                        if (direction.CurrentBurstPackets > direction.MaxLossBurstPackets)
                            direction.MaxLossBurstPackets = direction.CurrentBurstPackets;
                        randomLoss = true;
                    }
                }
                else if (direction.LossPct > 0 && direction.Rng.NextDouble() * 100.0 < direction.LossPct)
                {
                    randomLoss = true;
                }
                if (randomLoss)
                {
                    direction.RandomLossPackets++;
                    direction.RandomLossBytes += payload.Length;
                    return;
                }
                IPEndPoint destination = forwardDirection ? server : relay.Client;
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
                    Target = forwardDirection ? relay.ServerFacing : facingClient,
                    Destination = destination,
                }, (finish + (long)delayTicks, sequence++));
            }

            void DrainClient()
            {
                while (facingClient.Available > 0)
                {
                    EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                    int received;
                    try
                    {
                        received = facingClient.ReceiveFrom(receiveBuffer, ref remote);
                    }
                    catch (SocketException ex) when (ex.SocketErrorCode is SocketError.WouldBlock or SocketError.ConnectionReset or SocketError.MessageSize or SocketError.Interrupted or SocketError.NoBufferSpaceAvailable)
                    {
                        // Never spin on a pending ICMP error (ConnectionReset) while Available stays non-zero:
                        // the main loop retries on the next iteration and can observe stdin stop promptly.
                        break;
                    }
                    if (received <= 0) continue;
                    var endpoint = (IPEndPoint)remote;
                    if (!TryGetOrCreateRelay(endpoint, out RelayEndpoint? relay)) continue;
                    Enqueue(forward, receiveBuffer.AsSpan(0, received), forwardDirection: true, relay!);
                }
            }

            void DrainRelay(RelayEndpoint relay)
            {
                Socket socket = relay.ServerFacing;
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
                        break;
                    }
                    if (received <= 0) continue;
                    if (!((IPEndPoint)remote).Equals(server)) continue;
                    Enqueue(reverse, receiveBuffer.AsSpan(0, received), forwardDirection: false, relay);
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

            List<Socket> readable = new(4);
            List<Socket> writable = new();
            while (true)
            {
                long now = Stopwatch.GetTimestamp();
                while (queue.TryPeek(out Pending? pending, out var priority) && priority.Due <= now)
                {
                    queue.Dequeue();
                    Deliver(pending);
                }
                DrainClient();
                for (int index = 0; index < relays.Count; index++) DrainRelay(relays[index]);
                if (Volatile.Read(ref stopRequested) != 0 && queue.Count == 0) break;
                long wakeAt = queue.TryPeek(out _, out var next) ? next.Due : now + freq;
                long waitTicks = Math.Max(0, wakeAt - Stopwatch.GetTimestamp());
                int timeoutMicroseconds = (int)Math.Clamp(waitTicks * 1_000_000L / freq, 0, 1000);
                readable.Clear();
                readable.Add(facingClient);
                foreach (RelayEndpoint relay in relays) readable.Add(relay.ServerFacing);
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
            foreach (Socket socket in dynamicSockets)
            {
                try { socket.Dispose(); } catch { }
            }
            if (timerRaised) TimeEndPeriod(1);
        }
        runWatch.Stop();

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
                lossGeBurstMeanPackets = geBurstMean,
                multiEndpoint,
                clientEndpointCount = relays.Count,
                model = geBurstMean is null
                    ? "iid Bernoulli loss per UDP datagram at lossPct; byte-serialization at mbps + RTT/2 propagation each way; forward loss applies to client->server only unless reverse-loss-pct is set; queue limit bounds bytes awaiting serialization at the bottleneck (propagation-delayed bytes are excluded); byte counters are UDP payload bytes"
                    : "two-state Gilbert-Elliott loss per UDP datagram: Good never loses, Bad always loses, start Good, transition before each packet; Good->Bad probability = (loss/100)/(meanBurst*(1-loss/100)), Bad->Good probability = 1/meanBurst, so stationary average loss = lossPct and mean consecutive loss burst = loss-ge-burst-mean packets; byte-serialization at mbps + RTT/2 propagation each way; queue limit bounds bytes awaiting serialization (propagation-delayed bytes excluded); byte counters are UDP payload bytes",
            },
            startedUtc,
            stoppedUtc = DateTimeOffset.UtcNow.ToString("O"),
            elapsedSeconds = runWatch.Elapsed.TotalSeconds,
            clientEndpoints = relays.Select(relay => new
            {
                client = ArgUtil.FormatEndpoint(relay.Client),
                serverFacing = relay.ServerFacingText,
            }).ToArray(),
            forward = new
            {
                direction = forward.Name,
                forward.PacketsIn, forward.BytesIn, forward.PacketsOut, forward.BytesOut,
                forward.RandomLossPackets, forward.RandomLossBytes, forward.QueueDropPackets, forward.QueueDropBytes, forward.SendErrors,
                lossModel = forward.GeMeanBurstPackets > 0 ? "gilbert-elliott" : "iid",
                geMeanBurstPackets = forward.GeMeanBurstPackets > 0 ? forward.GeMeanBurstPackets : (double?)null,
                geGoodToBadProbability = forward.GeMeanBurstPackets > 0 ? forward.GeGoodToBadProbability : (double?)null,
                geBadToGoodProbability = forward.GeMeanBurstPackets > 0 ? forward.GeBadToGoodProbability : (double?)null,
                lossBursts = forward.LossBursts,
                maxLossBurstPackets = forward.MaxLossBurstPackets,
                geBadAtStop = forward.GeBad,
                queuedBytesAtStop = Math.Max(0, forward.NextFreeTicks - Stopwatch.GetTimestamp()) * (mbps * 1e6 / 8.0) / freq,
            },
            reverse = new
            {
                direction = reverse.Name,
                reverse.PacketsIn, reverse.BytesIn, reverse.PacketsOut, reverse.BytesOut,
                reverse.RandomLossPackets, reverse.RandomLossBytes, reverse.QueueDropPackets, reverse.QueueDropBytes, reverse.SendErrors,
                lossModel = reverse.GeMeanBurstPackets > 0 ? "gilbert-elliott" : "iid",
                geMeanBurstPackets = reverse.GeMeanBurstPackets > 0 ? reverse.GeMeanBurstPackets : (double?)null,
                geGoodToBadProbability = reverse.GeMeanBurstPackets > 0 ? reverse.GeGoodToBadProbability : (double?)null,
                geBadToGoodProbability = reverse.GeMeanBurstPackets > 0 ? reverse.GeBadToGoodProbability : (double?)null,
                lossBursts = reverse.LossBursts,
                maxLossBurstPackets = reverse.MaxLossBurstPackets,
                geBadAtStop = reverse.GeBad,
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
