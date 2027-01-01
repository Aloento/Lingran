using System.Net;

namespace Lingran.FastTcp.Simulation;

/// <summary>Parameters for the deterministic single-bottleneck, packet-level FastTCP simulation.</summary>
public sealed class FastTcpSimulationOptions
{
    public int FlowCount { get; init; } = 3;

    /// <summary>Per-flow algorithm override; when omitted every flow uses <see cref="CongestionControl"/>.</summary>
    public FastTcpCongestionControl[]? FlowAlgorithms { get; init; }

    public FastTcpCongestionControl CongestionControl { get; init; } = FastTcpCongestionControl.Cubic;
    public int MssBytes { get; init; } = 1400;
    public double CapacityPacketsPerSecond { get; init; } = 500;
    public int OneWayDelayMs { get; init; } = 20;
    public int QueueCapacityPackets { get; init; } = 40;
    public int WarmupMs { get; init; } = 2000;
    public int MeasurementMs { get; init; } = 10000;
    public int PeerWindowBytes { get; init; } = 4 << 20;
    public int SendBufferBytes { get; init; } = 1 << 20;
    public int ReceiveBufferBytes { get; init; } = 1 << 20;
    public int InitialCwndSegments { get; init; } = 10;
    public int InitialRtoMs { get; init; } = 1000;
    public int MinRtoMs { get; init; } = 200;
    public int MaxRtoMs { get; init; } = 60000;
    public int MaxRetransmissions { get; init; } = 24;
}

/// <summary>Measured result for one simulated flow.</summary>
public sealed record FastTcpFlowSimulationResult
{
    public int FlowIndex { get; init; }
    public string CongestionControl { get; init; } = "";
    public double GoodputMbps { get; init; }
    public long BytesDeliveredInWindow { get; init; }
    public long BytesDeliveredTotal { get; init; }
    public long Retransmissions { get; init; }
    public long FastRetransmits { get; init; }
    public long TimeoutRetransmissions { get; init; }
    public long DroppedPackets { get; init; }
    public long FinalCwndBytes { get; init; }
    public double FinalSrttMs { get; init; }
    public double FinalRtoMs { get; init; }
    public long FinalBytesReceived { get; init; }
    public string FinalState { get; init; } = "";
}

/// <summary>Measured result for one simulated scenario.</summary>
public sealed record FastTcpSimulationResult
{
    public double JainFairness { get; init; }
    public double TotalGoodputMbps { get; init; }
    public double LinkCapacityMbps { get; init; }
    public double LinkUtilization { get; init; }
    public long QueueDrops { get; init; }
    public long QueueAdmitted { get; init; }
    public double QueueDropRate { get; init; }
    public int MaxQueueDepth { get; init; }
    public long MaxQueueWaitMs { get; init; }
    public double AverageQueueWaitMs { get; init; }
    public FastTcpFlowSimulationResult[] Flows { get; init; } = [];
}

/// <summary>
/// Deterministic packet-level bottleneck simulation reusing the real <see cref="FastTcpStack"/> sender and a
/// minimal simulated TCP receiver. It is a model, not a kernel/network measurement: integer-millisecond ticks,
/// fixed packet serialization, drop-tail FIFO queue, propagation delay, ACK clocking on the reverse path, no
/// reverse-path loss and an unlimited data source. Same options always produce the same result.
/// </summary>
public static class FastTcpBottleneckSimulator
{
    private sealed class FlowState
    {
        public int Index;
        public string Algorithm = "";
        public FastTcpStack Stack = null!;
        public FastTcpClient Client = null!;
        public FastTcpStream Stream = null!;
        public IPAddress ClientAddress = null!;
        public int ClientPort;
        public IPAddress ServerAddress = null!;
        public int ServerPort;
        public uint ClientSequence;
        public uint PeerReceiveNext;
        public List<byte[]> Outbox = [];
        public Dictionary<uint, byte[]> OutOfOrder = [];
        public long DeliveredTotal;
        public long DeliveredInWindow;
        public long Dropped;
        public byte[] FillBuffer = null!;
    }

    public static FastTcpSimulationResult Run(FastTcpSimulationOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.FlowCount < 1 || options.FlowCount > 32)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "FlowCount must be between 1 and 32.");
        }

        FastTcpCongestionControl[] algorithms = options.FlowAlgorithms
            ?? Enumerable.Repeat(options.CongestionControl, options.FlowCount).ToArray();
        if (algorithms.Length != options.FlowCount)
        {
            throw new ArgumentException("FlowAlgorithms length must equal FlowCount.", nameof(options));
        }

        if (options.MssBytes is < 256 or > 65495 || options.CapacityPacketsPerSecond <= 0 || options.OneWayDelayMs < 1
            || options.QueueCapacityPackets < 1 || options.MeasurementMs < 100 || options.WarmupMs < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Invalid simulation parameters.");
        }

        long serializationMs = Math.Max(1, (long)Math.Round(1000.0 / options.CapacityPacketsPerSecond));
        int oneWayDelayMs = options.OneWayDelayMs;
        long currentNow = 0;
        long eventSequence = 0;
        long linkFreeAtMs = 0;
        int waitingInQueue = 0;
        long queueDrops = 0;
        long queueAdmitted = 0;
        int maxQueueDepth = 0;
        long maxQueueWaitMs = 0;
        long totalQueueWaitMs = 0;

        PriorityQueue<Action, (long Time, long Sequence)> events = new(
            Comparer<(long Time, long Sequence)>.Create((left, right) =>
            {
                int timeComparison = left.Time.CompareTo(right.Time);
                return timeComparison != 0 ? timeComparison : left.Sequence.CompareTo(right.Sequence);
            }));

        void Schedule(long timeMs, Action action)
        {
            events.Enqueue(action, (timeMs, eventSequence++));
        }

        static int SeqDiff(uint a, uint b) => unchecked((int)(a - b));

        List<FlowState> flows = [];

        for (int index = 0; index < options.FlowCount; index++)
        {
            FastTcpCongestionControl algorithm = algorithms[index];
            FastTcpOptions tcpOptions = new()
            {
                EnableTimers = false,
                CongestionControl = algorithm,
                AllowUnboundedNegativeControl = true,
                MssBytes = options.MssBytes,
                SendBufferBytes = options.SendBufferBytes,
                ReceiveBufferBytes = options.ReceiveBufferBytes,
                InitialCwndSegments = options.InitialCwndSegments,
                InitialRtoMs = options.InitialRtoMs,
                MinRtoMs = options.MinRtoMs,
                MaxRtoMs = options.MaxRtoMs,
                MaxRetransmissions = options.MaxRetransmissions,
            };
            FastTcpStack stack = new(
                tcpOptions,
                () => unchecked((uint)(100_000 + (index * 1_000_000))),
                () => currentNow);
            FastTcpListener listener = stack.ListenAny();
            FlowState flow = new()
            {
                Index = index,
                Algorithm = algorithm.ToString(),
                Stack = stack,
                ClientAddress = IPAddress.Parse("10.0.0." + (2 + index).ToString(System.Globalization.CultureInfo.InvariantCulture)),
                ClientPort = 40000 + index,
                ServerAddress = IPAddress.Parse("203.0.113.10"),
                ServerPort = 443,
                FillBuffer = new byte[65536],
            };
            flow.Outbox.Clear();
            stack.OnPacketSend = packet => flow.Outbox.Add(packet.ToArray());

            uint clientIsn = unchecked((uint)(1000 + index));
            byte[] synOptions = FastTcpPacketWriter.BuildSynOptions(options.MssBytes, 7, true);
            byte[] syn = FastTcpPacketWriter.Build(
                flow.ClientAddress,
                flow.ClientPort,
                flow.ServerAddress,
                flow.ServerPort,
                clientIsn,
                0,
                FastTcpFlags.Syn,
                65535,
                default,
                synOptions);
            stack.ProcessIncoming(syn);
            if (flow.Outbox.Count != 1 || !FastTcpPacketCodec.TryParse(flow.Outbox[0], out FastTcpPacket synAck, out _))
            {
                throw new InvalidOperationException("Simulation handshake failed to produce a SYN-ACK.");
            }

            flow.Outbox.Clear();
            flow.ClientSequence = unchecked(clientIsn + 1);
            flow.PeerReceiveNext = unchecked(synAck.SequenceNumber + 1);
            ushort peerWindowField = (ushort)Math.Min(65535, options.PeerWindowBytes >> 7);
            byte[] thirdAck = FastTcpPacketWriter.Build(
                flow.ClientAddress,
                flow.ClientPort,
                flow.ServerAddress,
                flow.ServerPort,
                flow.ClientSequence,
                flow.PeerReceiveNext,
                FastTcpFlags.Ack,
                peerWindowField);
            stack.ProcessIncoming(thirdAck);
            flow.Outbox.Clear();
            flow.Client = listener.AcceptAsync().AsTask().GetAwaiter().GetResult();
            flow.Stream = (FastTcpStream)flow.Client.Stream;
            flows.Add(flow);
        }

        void SendPeerAck(FlowState flow, long arrivalTimeMs)
        {
            ushort peerWindowField = (ushort)Math.Min(65535, options.PeerWindowBytes >> 7);
            List<FastTcpSackBlock> blocks = [];
            uint? blockStart = null;
            uint blockEnd = 0;
            foreach (KeyValuePair<uint, byte[]> pair in flow.OutOfOrder)
            {
                uint start = pair.Key;
                uint end = unchecked(pair.Key + (uint)pair.Value.Length);
                if (blockStart is null)
                {
                    blockStart = start;
                    blockEnd = end;
                }
                else if (unchecked((int)(start - blockEnd)) <= 0)
                {
                    if (unchecked((int)(end - blockEnd)) > 0)
                    {
                        blockEnd = end;
                    }
                }
                else
                {
                    blocks.Add(new FastTcpSackBlock(blockStart.Value, blockEnd));
                    if (blocks.Count == 4)
                    {
                        break;
                    }

                    blockStart = start;
                    blockEnd = end;
                }
            }

            if (blockStart is not null && blocks.Count < 4)
            {
                blocks.Add(new FastTcpSackBlock(blockStart.Value, blockEnd));
            }

            byte[] sackOptions = FastTcpPacketWriter.BuildSackOptions(blocks);
            byte[] ack = FastTcpPacketWriter.Build(
                flow.ClientAddress,
                flow.ClientPort,
                flow.ServerAddress,
                flow.ServerPort,
                flow.ClientSequence,
                flow.PeerReceiveNext,
                FastTcpFlags.Ack,
                peerWindowField,
                default,
                sackOptions);
            long deliverAt = arrivalTimeMs + oneWayDelayMs;
            Schedule(deliverAt, () =>
            {
                flow.Stack.ProcessIncoming(ack);
                RouteOutgoing(flow, deliverAt);
            });
        }

        void DeliverData(FlowState flow, byte[] raw, long arrivalTimeMs)
        {
            if (!FastTcpPacketCodec.TryParse(raw, out FastTcpPacket packet, out _) || packet.Payload.IsEmpty)
            {
                return;
            }

            uint sequence = packet.SequenceNumber;
            int length = packet.Payload.Length;
            if (SeqDiff(sequence, flow.PeerReceiveNext) == 0)
            {
                byte[] payload = packet.Payload.ToArray();
                DeliverInOrder(flow, payload, arrivalTimeMs);
                while (flow.OutOfOrder.Remove(flow.PeerReceiveNext, out byte[]? next))
                {
                    DeliverInOrder(flow, next, arrivalTimeMs);
                }
            }
            else if (SeqDiff(sequence, flow.PeerReceiveNext) > 0 && !flow.OutOfOrder.ContainsKey(sequence) && flow.OutOfOrder.Count < 8192)
            {
                flow.OutOfOrder.Add(sequence, packet.Payload.ToArray());
            }

            _ = length;
            SendPeerAck(flow, arrivalTimeMs);
        }

        void DeliverInOrder(FlowState flow, byte[] payload, long arrivalTimeMs)
        {
            flow.PeerReceiveNext = unchecked(flow.PeerReceiveNext + (uint)payload.Length);
            flow.DeliveredTotal += payload.Length;
            if (arrivalTimeMs >= options.WarmupMs && arrivalTimeMs < options.WarmupMs + options.MeasurementMs)
            {
                flow.DeliveredInWindow += payload.Length;
            }
        }

        void RouteOutgoing(FlowState flow, long nowMs)
        {
            if (flow.Outbox.Count == 0)
            {
                return;
            }

            byte[][] packets = [.. flow.Outbox];
            flow.Outbox.Clear();
            foreach (byte[] raw in packets)
            {
                if (!FastTcpPacketCodec.TryParse(raw, out FastTcpPacket packet, out _))
                {
                    continue;
                }

                if (packet.Payload.IsEmpty)
                {
                    continue; // Pure ACKs from the engine carry no application data and are ignored by the model receiver.
                }

                if (waitingInQueue >= options.QueueCapacityPackets)
                {
                    flow.Dropped++;
                    queueDrops++;
                    continue;
                }

                queueAdmitted++;
                waitingInQueue++;
                long startMs = Math.Max(nowMs, linkFreeAtMs);
                long finishMs = startMs + serializationMs;
                linkFreeAtMs = finishMs;
                long arrivalMs = finishMs + oneWayDelayMs;
                long queueWaitMs = finishMs - nowMs;
                totalQueueWaitMs += queueWaitMs;
                if (queueWaitMs > maxQueueWaitMs)
                {
                    maxQueueWaitMs = queueWaitMs;
                }

                if (waitingInQueue > maxQueueDepth)
                {
                    maxQueueDepth = waitingInQueue;
                }
                Schedule(finishMs, () => waitingInQueue--);
                Schedule(arrivalMs, () => DeliverData(flow, raw, arrivalMs));
            }
        }

        long endMs = options.WarmupMs + options.MeasurementMs;
        for (long now = 0; now <= endMs; now++)
        {
            while (events.TryPeek(out _, out (long Time, long Sequence) key) && key.Time <= now)
            {
                Action action = events.Dequeue();
                currentNow = key.Time;
                action();
            }

            currentNow = now;
            foreach (FlowState flow in flows)
            {
                flow.Stack.PollTimers(now);
                RouteOutgoing(flow, now);
            }

            foreach (FlowState flow in flows)
            {
                while (true)
                {
                    int written;
                    if (!flow.Stream.TryWrite(flow.FillBuffer, out written) || written == 0)
                    {
                        break;
                    }
                }

                RouteOutgoing(flow, now);
            }
        }

        FastTcpFlowSimulationResult[] flowResults = new FastTcpFlowSimulationResult[flows.Count];
        double sumGoodput = 0;
        double sumSquares = 0;
        long totalDropped = 0;
        for (int index = 0; index < flows.Count; index++)
        {
            FlowState flow = flows[index];
            FastTcpConnectionSnapshot snapshot = flow.Client.GetSnapshot();
            FastTcpStatistics statistics = flow.Stack.GetStatistics();
            double goodputMbps = flow.DeliveredInWindow * 8.0 / (options.MeasurementMs / 1000.0) / 1_000_000.0;
            sumGoodput += goodputMbps;
            sumSquares += goodputMbps * goodputMbps;
            totalDropped += flow.Dropped;
            flowResults[index] = new FastTcpFlowSimulationResult
            {
                FlowIndex = index,
                CongestionControl = flow.Algorithm,
                GoodputMbps = goodputMbps,
                BytesDeliveredInWindow = flow.DeliveredInWindow,
                BytesDeliveredTotal = flow.DeliveredTotal,
                Retransmissions = statistics.Retransmissions,
                FastRetransmits = statistics.FastRetransmits,
                TimeoutRetransmissions = statistics.TimeoutRetransmissions,
                DroppedPackets = flow.Dropped,
                FinalCwndBytes = snapshot.CwndBytes,
                FinalSrttMs = snapshot.SrttMs,
                FinalRtoMs = snapshot.RtoMs,
                FinalBytesReceived = snapshot.BytesReceived,
                FinalState = snapshot.State,
            };
        }

        foreach (FlowState flow in flows)
        {
            flow.Stack.Dispose();
        }

        double fairness = sumSquares > 0 ? (sumGoodput * sumGoodput) / (flows.Count * sumSquares) : 0;
        double capacityMbps = options.CapacityPacketsPerSecond * options.MssBytes * 8.0 / 1_000_000.0;
        return new FastTcpSimulationResult
        {
            JainFairness = fairness,
            TotalGoodputMbps = sumGoodput,
            LinkCapacityMbps = capacityMbps,
            LinkUtilization = capacityMbps > 0 ? sumGoodput / capacityMbps : 0,
            QueueDrops = queueDrops,
            QueueAdmitted = queueAdmitted,
            QueueDropRate = queueDrops + queueAdmitted > 0 ? (double)queueDrops / (queueDrops + queueAdmitted) : 0,
            MaxQueueDepth = maxQueueDepth,
            MaxQueueWaitMs = maxQueueWaitMs,
            AverageQueueWaitMs = queueAdmitted > 0 ? (double)totalQueueWaitMs / queueAdmitted : 0,
            Flows = flowResults,
        };
    }
}
