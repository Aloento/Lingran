using System.Buffers;
using System.Runtime.InteropServices;
using System.Text;

namespace Lingran.UdpCarrier;

public sealed class LucSimOptions
{
    public string Label { get; set; } = "sim";
    public double LinkMbps { get; set; } = 1000;
    public double RttMs { get; set; } = 120;
    public double LossPercent { get; set; } = 0;
    public int QueueLimitPackets { get; set; } = 1000;
    public long WarmupUs { get; set; } = 1_000_000;
    public long MeasureUs { get; set; } = 4_000_000;
    public long DrainUs { get; set; } = 1_000_000;
    public long OfferIntervalUs { get; set; } = 100;
    public LucFlowKind FlowKind { get; set; } = LucFlowKind.Datagram;
    public int DatagramBytes { get; set; } = 1100;
    public bool UseAead { get; set; } = false;
    public bool FecEnabled { get; set; } = true;
    public bool FixedRate { get; set; }
    public double FixedRateMbps { get; set; } = 950;
    public double InitialRateMbps { get; set; } = 100;
    public double MaxRateMbps { get; set; } = 2000;
    public double MaxOverheadRatio { get; set; } = 0.5;
    public double TargetResidual { get; set; } = 0.002;
    public int MaxParityR { get; set; } = 32;
    public int BlockFlushUs { get; set; } = 4_000;
    public long FeedbackMinIntervalUs { get; set; } = 500;
    public double MinRateMbps { get; set; } = 2;
    public double StartupGain { get; set; } = 1.12;
    public double DrainGain { get; set; } = 0.95;
    public double CruiseGain { get; set; } = 0.98;
    public double ProbeGain { get; set; } = 1.01;
    public int CruiseRounds { get; set; } = 6;
    public double BandwidthWindowRtts { get; set; } = 2.0;
    public double CwndGain { get; set; } = 2.0;
    public double StartupCwndGain { get; set; } = 1.05;
    public double StartupMinGrowthFraction { get; set; } = 0.05;
    public uint RekeyThresholdPackets { get; set; } = 0x20000000U;
    public long LossNormalizationHoldoffUs { get; set; } = 500_000;
    public double MaxLossNormalization { get; set; } = 1.25;
    public double MinCwndBytes { get; set; } = 512 * 1024;
    public double QueueDelayMinUs { get; set; } = 1_500;
    public double QueueDelayMinRttFraction { get; set; } = 0.015;
    public int Seed { get; set; } = 1;
    public int BlockK { get; set; } = 64;
    public int SymbolBytes { get; set; } = 1102;
    public bool Echo { get; set; } = true;
    public byte[] Psk { get; set; } = Encoding.ASCII.GetBytes("luc1-sim-secret-token-0123456789");

    public LucCarrierOptions BuildCarrierOptions(bool isServer)
    {
        return new LucCarrierOptions
        {
            BlockK = BlockK,
            SymbolBytes = SymbolBytes,
            FecEnabled = FecEnabled,
            TargetResidual = TargetResidual,
            MaxOverheadRatio = MaxOverheadRatio,
            MaxParityR = MaxParityR,
            BlockFlushUs = BlockFlushUs,
            FeedbackMinIntervalUs = FeedbackMinIntervalUs,
            MinRateMbps = MinRateMbps,
            StartupGain = StartupGain,
            DrainGain = DrainGain,
            CruiseGain = CruiseGain,
            ProbeGain = ProbeGain,
            CruiseRounds = CruiseRounds,
            BandwidthWindowRtts = BandwidthWindowRtts,
            CwndGain = CwndGain,
            StartupCwndGain = StartupCwndGain,
            StartupMinGrowthFraction = StartupMinGrowthFraction,
            RekeyThresholdPackets = RekeyThresholdPackets,
            LossNormalizationHoldoffUs = LossNormalizationHoldoffUs,
            MaxLossNormalization = MaxLossNormalization,
            MinCwndBytes = MinCwndBytes,
            QueueDelayMinUs = QueueDelayMinUs,
            QueueDelayMinRttFraction = QueueDelayMinRttFraction,
            FixedRate = FixedRate,
            FixedRateMbps = FixedRateMbps,
            InitialRateMbps = InitialRateMbps,
            MaxRateMbps = MaxRateMbps,
            UseAead = UseAead,
            Psk = Psk,
            ClientSessionId = 0x51C0A1B2U,
            FixedClientNonce = 0x1111222233334444UL,
            FixedServerNonce = 0x5555666677778888UL,
            Authorizer = isServer ? static _ => LucFlowOpenStatus.Ok : null,
        };
    }
}

/// <summary>
/// Deterministic virtual-time network simulator. It drives the real LucSession code over modelled
/// point-to-point channels: HTB-like serialization at LinkMbps (L3 = frame + 28-byte IP/UDP),
/// one-way propagation RttMs/2, independent random loss per direction applied AFTER the link
/// is made busy (loss does not free link capacity), and tail-drop when the queue wait would
/// exceed QueueLimitPackets * max-frame serialization time. It is a model, not a network.
/// </summary>
public static class LucSimulator
{
    private sealed class SimChannel
    {
        public long BusyUntilNs;
        public double LossProbability;
        public long LinkBitsPerSecond;
        public long PropagationUs;
        public long QueueDelayLimitNs;
        public long FramesOffered, FramesLost, FramesQueueDropped;
        public long BytesOfferedL3, BytesLostL3, BytesQueueDroppedL3;
        public long LastNowUs = long.MinValue, BurstSameNow, MaxBurstSameNow, MaxQueueDelayNs, MaxBurstL3BytesSameNow, BurstL3BytesSameNow;
    }

    private sealed class SimEvent
    {
        public byte[] Buffer = null!;
        public int Length;
        public int Target; // 0 = client, 1 = server
    }

    private sealed class EchoServer
    {
        private readonly LucSession _session;
        private readonly LucFlowKind _kind;
        private readonly Dictionary<uint, Queue<byte[]>> _pending = new();
        private readonly Dictionary<uint, int> _headOffsets = new();
        private readonly HashSet<uint> _finReceived = new();
        private readonly HashSet<uint> _finSent = new();
        public long NowUs;
        public long Drops;

        public EchoServer(LucSession session, LucFlowKind kind) { _session = session; _kind = kind; }

        public void OnUnit(uint flowId, ReadOnlySpan<byte> payload)
        {
            if (_kind == LucFlowKind.Datagram)
            {
                if (!_session.TrySendDatagram(flowId, payload, NowUs)) Drops++;
                return;
            }
            if (!_pending.TryGetValue(flowId, out Queue<byte[]>? queue)) { queue = new Queue<byte[]>(); _pending[flowId] = queue; }
            queue.Enqueue(payload.ToArray());
            Flush();
        }

        public void OnStreamFinished(uint flowId)
        {
            _finReceived.Add(flowId);
            Flush();
        }

        public void Flush()
        {
            if (_kind != LucFlowKind.Stream) return;
            foreach ((uint flowId, Queue<byte[]> queue) in _pending)
            {
                int head = _headOffsets.TryGetValue(flowId, out int h) ? h : 0;
                while (queue.Count > 0)
                {
                    byte[] chunk = queue.Peek();
                    int written = _session.WriteStream(flowId, chunk.AsSpan(head), NowUs);
                    if (written == 0) break;
                    head += written;
                    if (head >= chunk.Length) { queue.Dequeue(); head = 0; }
                }
                _headOffsets[flowId] = head;
                if (queue.Count == 0 && _finReceived.Contains(flowId) && !_finSent.Contains(flowId))
                {
                    _session.CompleteStream(flowId, NowUs);
                    _finSent.Add(flowId);
                }
            }
        }
    }

    private sealed class Snap
    {
        public long CAccUnits, CAccBytes, CDelUnits, CDelBytes, SAccUnits, SDelBytes;
        public long CWireSent, SWireSent, CDataSent, SDataSent, CParitySent, SParitySent, CRetrSent, SRetrSent;
        public long CDataRecv, SDataRecv, CParityRecv, SParityRecv;
        public long CBlocksSealed, SBlocksSealed, CDecoded, SDecoded, CAllData, SAllData, CFailed, SFailed, CRecovered, SRecovered, CFecFailed, SFecFailed;
        public long FramesOffered, FramesLost, FramesQueueDropped, BytesOfferedL3, BytesLostL3, BytesQueueDroppedL3;
        public long Corrupted, Duplicates;
    }

    private static Snap TakeSnap(LucSession c, LucSession s, SimChannel toServer, SimChannel toClient, DatagramVerifier? dv, StreamVerifier? sv)
    {
        return new Snap
        {
            CAccUnits = c.Stats.AppDatagramsAccepted,
            CAccBytes = c.Stats.AppBytesAccepted + c.Stats.AppStreamBytesAccepted,
            CDelUnits = c.Stats.AppDatagramsDelivered,
            CDelBytes = c.Stats.AppBytesDelivered,
            SAccUnits = s.Stats.AppDatagramsAccepted,
            SDelBytes = s.Stats.AppBytesDelivered,
            CWireSent = c.Stats.BytesSentWire,
            SWireSent = s.Stats.BytesSentWire,
            CDataSent = c.Stats.DataFramesSent,
            SDataSent = s.Stats.DataFramesSent,
            CParitySent = c.Stats.ParityFramesSent,
            SParitySent = s.Stats.ParityFramesSent,
            CRetrSent = c.Stats.RetransmitFramesSent,
            SRetrSent = s.Stats.RetransmitFramesSent,
            CDataRecv = c.Stats.DataFramesReceived,
            SDataRecv = s.Stats.DataFramesReceived,
            CParityRecv = c.Stats.ParityFramesReceived,
            SParityRecv = s.Stats.ParityFramesReceived,
            CBlocksSealed = c.Stats.BlocksSealed,
            SBlocksSealed = s.Stats.BlocksSealed,
            CDecoded = c.Stats.BlocksDecoded,
            SDecoded = s.Stats.BlocksDecoded,
            CAllData = c.Stats.BlocksAllData,
            SAllData = s.Stats.BlocksAllData,
            CFailed = c.Stats.BlocksFailed,
            SFailed = s.Stats.BlocksFailed,
            CRecovered = c.Stats.FecRecoveredUnits,
            SRecovered = s.Stats.FecRecoveredUnits,
            CFecFailed = c.Stats.FecFailedUnits,
            SFecFailed = s.Stats.FecFailedUnits,
            FramesOffered = toServer.FramesOffered + toClient.FramesOffered,
            FramesLost = toServer.FramesLost + toClient.FramesLost,
            FramesQueueDropped = toServer.FramesQueueDropped + toClient.FramesQueueDropped,
            BytesOfferedL3 = toServer.BytesOfferedL3 + toClient.BytesOfferedL3,
            BytesLostL3 = toServer.BytesLostL3 + toClient.BytesLostL3,
            BytesQueueDroppedL3 = toServer.BytesQueueDroppedL3 + toClient.BytesQueueDroppedL3,
            Corrupted = dv?.Corrupted ?? 0,
            Duplicates = dv?.Duplicates ?? 0,
        };
    }

    public static LucRunResult Run(LucSimOptions sim)
    {
        if (sim.DatagramBytes + 2 > sim.SymbolBytes) throw new ArgumentException("DatagramBytes + 2 must fit SymbolBytes.");
        if (sim.BlockK < 1 || sim.BlockK > LucProtocol.MaxBlockK) throw new ArgumentException("BlockK must be 1..64.");
        if (sim.SymbolBytes < LucProtocol.MinSymbolBytes || sim.SymbolBytes > LucProtocol.MaxSymbolBytes) throw new ArgumentException("SymbolBytes out of range.");
        if (sim.FlowKind == LucFlowKind.Stream && sim.DatagramBytes > sim.SymbolBytes - 2) throw new ArgumentException("Stream write chunk too large.");
        LucRunResult result = new()
        {
            Label = sim.Label,
            Mode = "sim",
            StartedAtUtc = DateTimeOffset.UtcNow.ToString("o"),
            Commit = Environment.GetEnvironmentVariable("LUC_COMMIT") ?? "unset",
            Arguments = string.Join(' ', Environment.GetCommandLineArgs().Skip(1)),
            HostOs = RuntimeInformation.OSDescription,
            Framework = RuntimeInformation.FrameworkDescription,
            ProcessArchitecture = RuntimeInformation.ProcessArchitecture.ToString(),
            ProcessorCount = Environment.ProcessorCount,
            HostCpuModel = Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER"),
            MeasurementBoundary = "Virtual-time FIFO link model (HTB-like serialization, netem-like per-direction loss, propagation RTT, tail-drop queue); drives the real LucSession code; NOT a real network, A1, or Hysteria2 measurement.",
            IsNetworkResult = false,
            IsProcessCpuMeasured = false,
            Protector = sim.UseAead ? "aes-256-gcm" : "null-test-only",
            CcMode = sim.FixedRate ? "fixed" : "auto",
            FlowKind = sim.FlowKind.ToString(),
            Echo = sim.Echo,
            FecEnabled = sim.FecEnabled,
            BlockK = sim.BlockK,
            SymbolBytes = sim.SymbolBytes,
            DatagramBytes = sim.DatagramBytes,
            LinkMbps = sim.LinkMbps,
            RttMs = sim.RttMs,
            LossPercent = sim.LossPercent,
            Seed = sim.Seed,
            WarmupMs = sim.WarmupUs / 1000.0,
            MeasureMs = sim.MeasureUs / 1000.0,
            DrainMs = sim.DrainUs / 1000.0,
        };

        long baseUs = 1_000_000;
        long linkBps = Math.Max(1, (long)Math.Round(sim.LinkMbps * 1e6));
        long propUs = Math.Max(0, (long)Math.Round(sim.RttMs * 1000.0 / 2.0));
        long maxFrameL3 = LucProtocol.HeaderLength + sim.SymbolBytes + LucProtocol.AeadTagLength + LucProtocol.IpUdpOverheadBytes;
        // Sub-microsecond serialization accounting (nanoseconds) avoids integer-microsecond quantization
        // that would otherwise inflate a 9.232 us frame slot to 10 us and cap the link ~8% low.
        long queueDelayLimitNs = Math.Max(1, (long)sim.QueueLimitPackets * maxFrameL3 * 8L * 1_000_000_000L / linkBps);
        var toServer = new SimChannel { LossProbability = Math.Clamp(sim.LossPercent / 100.0, 0, 1), LinkBitsPerSecond = linkBps, PropagationUs = propUs, QueueDelayLimitNs = queueDelayLimitNs };
        var toClient = new SimChannel { LossProbability = Math.Clamp(sim.LossPercent / 100.0, 0, 1), LinkBitsPerSecond = linkBps, PropagationUs = propUs, QueueDelayLimitNs = queueDelayLimitNs };
        var rng = new Random(sim.Seed);
        var events = new PriorityQueue<SimEvent, (long DueUs, long Seq)>();
        long eventSeq = 0;

        void Enqueue(SimChannel channel, int target, ReadOnlySpan<byte> packet, long nowUs)
        {
            long l3 = packet.Length + LucProtocol.IpUdpOverheadBytes;
            channel.FramesOffered++;
            channel.BytesOfferedL3 += l3;
            if (nowUs != channel.LastNowUs) { channel.LastNowUs = nowUs; channel.BurstSameNow = 0; channel.BurstL3BytesSameNow = 0; }
            channel.BurstSameNow++; channel.BurstL3BytesSameNow += l3;
            if (channel.BurstSameNow > channel.MaxBurstSameNow) channel.MaxBurstSameNow = channel.BurstSameNow;
            if (channel.BurstL3BytesSameNow > channel.MaxBurstL3BytesSameNow) channel.MaxBurstL3BytesSameNow = channel.BurstL3BytesSameNow;
            long nowNs = nowUs * 1000L;
            long startNs = Math.Max(nowNs, channel.BusyUntilNs);
            long queueDelayNs = startNs - nowNs;
            if (queueDelayNs > channel.MaxQueueDelayNs) channel.MaxQueueDelayNs = queueDelayNs;
            if (queueDelayNs > channel.QueueDelayLimitNs)
            {
                channel.FramesQueueDropped++;
                channel.BytesQueueDroppedL3 += l3;
                return;
            }
            long txNs = (l3 * 8L * 1_000_000_000L + channel.LinkBitsPerSecond - 1) / channel.LinkBitsPerSecond;
            channel.BusyUntilNs = startNs + txNs;
            if (channel.LossProbability > 0 && rng.NextDouble() < channel.LossProbability)
            {
                channel.FramesLost++;
                channel.BytesLostL3 += l3;
                return;
            }
            byte[] rented = ArrayPool<byte>.Shared.Rent(packet.Length);
            packet.CopyTo(rented);
            long due = (startNs + txNs + 999) / 1000 + channel.PropagationUs;
            long seq = eventSeq++;
            events.Enqueue(new SimEvent { Buffer = rented, Length = packet.Length, Target = target }, (due, seq));
        }

        LucCarrierOptions clientOptions = sim.BuildCarrierOptions(false);
        LucCarrierOptions serverOptions = sim.BuildCarrierOptions(true);
        var client = new LucSession(true, clientOptions, (packet, now) => Enqueue(toServer, 1, packet, now), baseUs);
        var server = new LucSession(false, serverOptions, (packet, now) => Enqueue(toClient, 0, packet, now), baseUs);
        DatagramVerifier? datagramVerifier = sim.FlowKind == LucFlowKind.Datagram ? new DatagramVerifier() : null;
        StreamVerifier? streamVerifier = sim.FlowKind == LucFlowKind.Stream ? new StreamVerifier() : null;
        DatagramVerifier? serverDatagramVerifier = sim.FlowKind == LucFlowKind.Datagram ? new DatagramVerifier() : null;
        StreamVerifier? serverStreamVerifier = sim.FlowKind == LucFlowKind.Stream ? new StreamVerifier() : null;
        EchoServer? echo = sim.Echo ? new EchoServer(server, sim.FlowKind) : null;
        if (sim.FlowKind == LucFlowKind.Datagram)
        {
            client.UnitReceived = (_, payload) => datagramVerifier!.OnPayload(payload);
            server.UnitReceived = (id, payload) => { serverDatagramVerifier!.OnPayload(payload); if (echo != null) echo.OnUnit(id, payload); };
        }
        else
        {
            client.UnitReceived = (_, payload) => streamVerifier!.OnPayload(payload);
            server.UnitReceived = (id, payload) => { serverStreamVerifier!.OnPayload(payload); if (echo != null) echo.OnUnit(id, payload); };
            if (echo != null) server.StreamFinished = id => echo!.OnStreamFinished(id);
        }

        byte[] payloadBuffer = new byte[sim.DatagramBytes];
        ulong datagramCounter = 0;
        long streamSendOffset = 0;
        uint flowId = 0;
        bool streamFinSent = false;
        long flowOpenUs = 0, measureStartUs = 0, measureEndUs = 0, runEndUs = 0;
        Snap? startSnap = null, measureEndSnap = null, endSnap = null, offerEndSnap = null;
        long nextOfferUs = baseUs;
        long nextOpenTryUs = baseUs;
        long hardLimitUs = baseUs + 3_000_000 + sim.WarmupUs + sim.MeasureUs + sim.DrainUs + 3_000_000;
        long now = baseUs;
        long triedOffers = 0, rejectedOffers = 0;
        long echoDropsAtStart = 0, echoDropsAtEnd = 0;
        bool startedMeasuring = false;

        void Deliver(SimEvent ev, long atUs)
        {
            if (ev.Target == 0) client.OnPacket(ev.Buffer.AsSpan(0, ev.Length), atUs);
            else server.OnPacket(ev.Buffer.AsSpan(0, ev.Length), atUs);
            ArrayPool<byte>.Shared.Return(ev.Buffer);
        }

        client.Start(now);
        while (true)
        {
            long nextEventUs = events.TryPeek(out _, out (long DueUs, long Seq) priority) ? priority.DueUs : long.MaxValue;
            long candidate = Math.Min(nextEventUs, nextOfferUs);
            long dueC = client.NextDueUs(now);
            long dueS = server.NextDueUs(now);
            if (dueC >= 0) candidate = Math.Min(candidate, dueC);
            if (dueS >= 0) candidate = Math.Min(candidate, dueS);
            if (runEndUs > 0) candidate = Math.Min(candidate, runEndUs);
            candidate = Math.Min(candidate, hardLimitUs);
            if (candidate > now) now = candidate;

            while (events.TryPeek(out SimEvent? peek, out (long DueUs, long Seq) pr) && pr.DueUs <= now)
            {
                SimEvent ev = events.Dequeue();
                Deliver(ev, now);
                _ = peek;
            }
            if (echo != null) echo.NowUs = now;
            client.Tick(now);
            server.Tick(now);

            if (flowId == 0 && client.IsEstablished && now >= nextOpenTryUs)
            {
                if (client.TryOpenFlow(sim.FlowKind, out uint opened, now)) flowId = opened;
                nextOpenTryUs = now + 10_000;
            }
            if (flowId != 0 && flowOpenUs == 0 && client.IsFlowOpen(flowId))
            {
                flowOpenUs = now;
                measureStartUs = flowOpenUs + sim.WarmupUs;
                measureEndUs = measureStartUs + sim.MeasureUs;
                runEndUs = measureEndUs + sim.DrainUs;
            }

            if (flowOpenUs != 0 && now >= measureStartUs && !startedMeasuring)
            {
                startSnap = TakeSnap(client, server, toServer, toClient, datagramVerifier, streamVerifier);
                echoDropsAtStart = echo?.Drops ?? 0;
                startedMeasuring = true;
            }

            if (flowOpenUs != 0 && now < measureEndUs && client.IsFlowOpen(flowId))
            {
                if (sim.FlowKind == LucFlowKind.Datagram)
                {
                    int budget = 512;
                    while (budget-- > 0)
                    {
                        PayloadPattern.FillDatagram(payloadBuffer, datagramCounter);
                        triedOffers++;
                        if (!client.TrySendDatagram(flowId, payloadBuffer, now)) { rejectedOffers++; break; }
                        datagramCounter++;
                    }
                }
                else if (!streamFinSent)
                {
                    int budget = 128;
                    while (budget-- > 0)
                    {
                        int pos = (int)(streamSendOffset % PayloadPattern.MaxLength);
                        ReadOnlySpan<byte> chunk = PayloadPattern.Span(PayloadPattern.MaxLength).Slice(pos);
                        triedOffers++;
                        int written = client.WriteStream(flowId, chunk, now);
                        if (written == 0) { rejectedOffers++; break; }
                        streamSendOffset += written;
                    }
                }
            }
            if (flowOpenUs != 0 && now >= measureEndUs && offerEndSnap == null)
            {
                if (startSnap == null) startSnap = TakeSnap(client, server, toServer, toClient, datagramVerifier, streamVerifier);
                offerEndSnap = TakeSnap(client, server, toServer, toClient, datagramVerifier, streamVerifier);
                // Offered/delivered snapshot for the scored window is taken at the exact window end.
                measureEndSnap = offerEndSnap;
                echoDropsAtEnd = echo?.Drops ?? 0;
                result.FecLossEstimateAtMeasureEnd = client.LossEstimateUpper;
                result.FecLossRawObservedAtMeasureEnd = client.LossRawObserved;
                if (sim.FlowKind == LucFlowKind.Stream && sim.Echo && !streamFinSent)
                {
                    client.CompleteStream(flowId, now);
                    streamFinSent = true;
                }
            }
            if (echo != null) { echo.NowUs = now; echo.Flush(); }
            client.Tick(now);
            server.Tick(now);

            if (runEndUs > 0 && now >= runEndUs)
            {
                endSnap = TakeSnap(client, server, toServer, toClient, datagramVerifier, streamVerifier);
                break;
            }
            if (flowOpenUs == 0 && now >= baseUs + 3_000_000)
            {
                endSnap = TakeSnap(client, server, toServer, toClient, datagramVerifier, streamVerifier);
                result.Error = "flow did not open within 3 s of virtual time: " + (client.FailureReason ?? "handshake stalled");
                break;
            }
            if (now >= hardLimitUs)
            {
                endSnap = TakeSnap(client, server, toServer, toClient, datagramVerifier, streamVerifier);
                result.Error = "hard simulation time limit reached";
                break;
            }
            if (now >= nextOfferUs) nextOfferUs = now + Math.Max(1, sim.OfferIntervalUs);
        }

        result.OfferedUnitsTotalRun = client.Stats.AppDatagramsAccepted;
        result.AcceptedBytesTotalRun = client.Stats.AppBytesAccepted;
        result.EchoBackpressureDrops = echo?.Drops ?? 0;
        result.EchoBackpressureDropsWindow = echoDropsAtEnd - echoDropsAtStart;
        result.CorruptedUnitsTotalRun = datagramVerifier?.Corrupted ?? streamVerifier?.CorruptedBytes ?? 0;
        result.DuplicateUnitsTotalRun = datagramVerifier?.Duplicates ?? 0;
        if (startSnap != null && measureEndSnap != null && endSnap != null)
        {
            double windowUs = Math.Max(1, measureEndUs - measureStartUs);
            long acceptedBytesWindow = measureEndSnap.CAccBytes - startSnap.CAccBytes;
            long acceptedUnitsWindow = measureEndSnap.CAccUnits - startSnap.CAccUnits;
            long deliveredBytesWindow = measureEndSnap.CDelBytes - startSnap.CDelBytes;
            long deliveredUnitsWindow = measureEndSnap.CDelUnits - startSnap.CDelUnits;
            long deliveredBytesFinal = endSnap.CDelBytes - startSnap.CDelBytes;
            long deliveredUnitsFinal = endSnap.CDelUnits - startSnap.CDelUnits;
            long forwardBytesWindow = measureEndSnap.SDelBytes - startSnap.SDelBytes;
            long forwardBytesFinal = endSnap.SDelBytes - startSnap.SDelBytes;
            result.OfferedUnits = acceptedUnitsWindow;
            result.DeliveredUnits = deliveredUnitsFinal;
            result.DeliveredBytes = deliveredBytesWindow;
            result.ForwardDeliveredUnits = sim.FlowKind == LucFlowKind.Datagram ? (measureEndSnap.SAccUnits - startSnap.SAccUnits) : 0;
            result.AppMbps = deliveredBytesWindow * 8.0 / windowUs * 1_000_000.0 / 1e6;
            result.ForwardAppMbps = forwardBytesWindow * 8.0 / windowUs * 1_000_000.0 / 1e6;
            result.OfferedAppMbps = acceptedBytesWindow * 8.0 / windowUs * 1_000_000.0 / 1e6;
            // Delivery ratio = of all app bytes/units accepted during the scored window, the fraction
            // verified delivered by the end of the run (drain included). ID/byte-range based, so backlog
            // accepted before the window or after it cannot inflate the ratio.
            if (sim.FlowKind == LucFlowKind.Datagram)
            {
                long delAccepted = datagramVerifier!.CountDeliveredInRange((ulong)startSnap.CAccUnits, (ulong)measureEndSnap.CAccUnits);
                long fwdAccepted = serverDatagramVerifier!.CountDeliveredInRange((ulong)startSnap.CAccUnits, (ulong)measureEndSnap.CAccUnits);
                result.DeliveredUnits = delAccepted;
                result.DeliveryRatioUnits = acceptedUnitsWindow > 0 ? (double)delAccepted / acceptedUnitsWindow : 0;
                result.DeliveryRatioBytes = acceptedBytesWindow > 0 ? (double)(delAccepted * (long)sim.DatagramBytes) / acceptedBytesWindow : 0;
                result.ForwardDeliveryRatioBytes = acceptedBytesWindow > 0 ? (double)(fwdAccepted * (long)sim.DatagramBytes) / acceptedBytesWindow : 0;
                result.ForwardDeliveredUnits = fwdAccepted;
            }
            else
            {
                long delAcceptedBytes = Math.Clamp((long)streamVerifier!.VerifiedBytes - startSnap.CAccBytes, 0, Math.Max(0, acceptedBytesWindow));
                long fwdAcceptedBytes = Math.Clamp((long)serverStreamVerifier!.VerifiedBytes - startSnap.CAccBytes, 0, Math.Max(0, acceptedBytesWindow));
                result.DeliveryRatioBytes = acceptedBytesWindow > 0 ? (double)delAcceptedBytes / acceptedBytesWindow : 0;
                result.ForwardDeliveryRatioBytes = acceptedBytesWindow > 0 ? (double)fwdAcceptedBytes / acceptedBytesWindow : 0;
                result.DeliveryRatioUnits = result.DeliveryRatioBytes;
            }
            result.CorruptedUnits = (endSnap.Corrupted + endSnap.Duplicates) - (startSnap.Corrupted + startSnap.Duplicates);
            result.DuplicateUnits = (endSnap.Duplicates - startSnap.Duplicates);
            result.ProtocolWireAppRatio = deliveredBytesWindow > 0 ? (double)((measureEndSnap.CWireSent - startSnap.CWireSent) + (measureEndSnap.SWireSent - startSnap.SWireSent)) / deliveredBytesWindow : 0;
            result.LinkL3WireAppRatio = deliveredBytesWindow > 0 ? (double)(measureEndSnap.BytesOfferedL3 - startSnap.BytesOfferedL3) / deliveredBytesWindow : 0;
            long dataSent = (measureEndSnap.CDataSent - startSnap.CDataSent) + (measureEndSnap.SDataSent - startSnap.SDataSent);
            long paritySent = (measureEndSnap.CParitySent - startSnap.CParitySent) + (measureEndSnap.SParitySent - startSnap.SParitySent);
            result.FecSymbolOverheadRatio = dataSent > 0 ? (double)paritySent / dataSent : 0;
            result.DataFramesSent = dataSent;
            result.ParityFramesSent = paritySent;
            result.RetransmitFramesSent = (measureEndSnap.CRetrSent - startSnap.CRetrSent) + (measureEndSnap.SRetrSent - startSnap.SRetrSent);
            result.DataFramesReceived = (endSnap.CDataRecv - startSnap.CDataRecv) + (endSnap.SDataRecv - startSnap.SDataRecv);
            result.ParityFramesReceived = (endSnap.CParityRecv - startSnap.CParityRecv) + (endSnap.SParityRecv - startSnap.SParityRecv);
            result.RetransmitFramesReceived = client.Stats.RetransmitFramesReceived + server.Stats.RetransmitFramesReceived;
            result.BlocksSealed = (measureEndSnap.CBlocksSealed - startSnap.CBlocksSealed) + (measureEndSnap.SBlocksSealed - startSnap.SBlocksSealed);
            result.BlocksDecoded = (endSnap.CDecoded - startSnap.CDecoded) + (endSnap.SDecoded - startSnap.SDecoded);
            result.BlocksAllData = (endSnap.CAllData - startSnap.CAllData) + (endSnap.SAllData - startSnap.SAllData);
            result.BlocksFailed = (endSnap.CFailed - startSnap.CFailed) + (endSnap.SFailed - startSnap.SFailed);
            result.FecRecoveredUnits = (endSnap.CRecovered - startSnap.CRecovered) + (endSnap.SRecovered - startSnap.SRecovered);
            result.FecFailedUnits = (endSnap.CFecFailed - startSnap.CFecFailed) + (endSnap.SFecFailed - startSnap.SFecFailed);
            result.LinkFramesOffered = endSnap.FramesOffered - startSnap.FramesOffered;
            result.LinkFramesLost = endSnap.FramesLost - startSnap.FramesLost;
            result.LinkFramesQueueDropped = endSnap.FramesQueueDropped - startSnap.FramesQueueDropped;
            result.LinkBytesOfferedL3 = endSnap.BytesOfferedL3 - startSnap.BytesOfferedL3;
            result.LinkBytesLostL3 = endSnap.BytesLostL3 - startSnap.BytesLostL3;
            result.LinkBytesQueueDroppedL3 = endSnap.BytesQueueDroppedL3 - startSnap.BytesQueueDroppedL3;
        }
        else
        {
            result.Error ??= "simulation ended before the measurement window";
        }
        FillCommon(result, client, server, sim);
        client.Dispose();
        server.Dispose();
        return result;
    }

    private static void FillCommon(LucRunResult result, LucSession client, LucSession server, LucSimOptions sim)
    {
        LucSessionStats c = client.Stats;
        LucSessionStats s = server.Stats;
        result.FlushedBlocks = c.FlushedBlocks + s.FlushedBlocks;
        result.SenderBlockTimeouts = c.SenderBlockTimeouts + s.SenderBlockTimeouts;
        result.BackpressureRejections = c.BackpressureRejections + s.BackpressureRejections;
        result.NacksSent = c.NacksSent + s.NacksSent;
        result.NacksReceived = c.NacksReceived + s.NacksReceived;
        result.FeedbackSent = c.FeedbackSent + s.FeedbackSent;
        result.FeedbackReceived = c.FeedbackReceived + s.FeedbackReceived;
        result.SenderBlockReports = c.SenderBlockReports + s.SenderBlockReports;
        result.HandshakeRetransmits = c.HandshakeRetransmits + s.HandshakeRetransmits;
        result.ControlRetransmits = c.ControlRetransmits + s.ControlRetransmits;
        result.RekeysSent = c.RekeysSent + s.RekeysSent;
        result.RekeysReceived = c.RekeysReceived + s.RekeysReceived;
        result.RekeyRetransmits = c.RekeyRetransmits + s.RekeyRetransmits;
        result.RekeyAcksSent = c.RekeyAcksSent + s.RekeyAcksSent;
        result.RekeyAcksReceived = c.RekeyAcksReceived + s.RekeyAcksReceived;
        result.FinAckRetransmits = c.FinAckRetransmits + s.FinAckRetransmits;
        result.IdleTimeouts = c.IdleTimeouts + s.IdleTimeouts;
        result.BlocksSettled = c.BlocksSettled + s.BlocksSettled;
        result.FlushedBlocks = c.FlushedBlocks + s.FlushedBlocks;
        result.PacketsMalformed = c.PacketsMalformed + s.PacketsMalformed;
        result.PacketsDroppedAuth = c.PacketsDroppedAuth + s.PacketsDroppedAuth;
        result.PacketsDroppedReplay = c.PacketsDroppedReplay + s.PacketsDroppedReplay;
        result.PacketsDroppedSession = c.PacketsDroppedSession + s.PacketsDroppedSession;
        result.PacketsDroppedUnknownFlow = c.PacketsDroppedUnknownFlow + s.PacketsDroppedUnknownFlow;
        result.PacketsDroppedOverflow = c.PacketsDroppedOverflow + s.PacketsDroppedOverflow;
        result.DuplicateSymbols = c.DuplicateSymbols + s.DuplicateSymbols;
        result.LatePackets = c.LatePackets + s.LatePackets;
        result.AntiAmplificationBlocked = c.AntiAmplificationBlocked + s.AntiAmplificationBlocked;
        result.AuthFailures = c.AuthFailures + s.AuthFailures;
        result.FecLossEstimate = client.LossEstimateUpper;
        result.FecLossRawObserved = client.LossRawObserved;
        LucCongestionController cc = client.Controller;
        result.CcFinalState = cc.StateName;
        result.CcBandwidthMbps = cc.BandwidthBps / 1e6;
        result.CcPacingMbps = cc.PacingRateBps / 1e6;
        result.CcPacingGain = cc.PacingGain;
        result.CcMinRttMs = cc.MinRttUs / 1000.0;
        result.CcSrttMs = cc.SrttUs / 1000.0;
        result.CcCwndBytes = cc.CwndBytes;
        result.CcRounds = cc.RoundCount;
        result.CcRateSamples = cc.RateSamples;
        result.RttSamples = c.RttSamplesUs.Count;
        result.RttP50Ms = LucResultMath.Percentile(c.RttSamplesUs, 0.50);
        result.RttP95Ms = LucResultMath.Percentile(c.RttSamplesUs, 0.95);
        result.RttP99Ms = LucResultMath.Percentile(c.RttSamplesUs, 0.99);
    }
}
