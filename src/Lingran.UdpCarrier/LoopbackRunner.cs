using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace Lingran.UdpCarrier;

public sealed class LucLoopbackOptions
{
    public string Label { get; set; } = "loopback";
    public int DatagramBytes { get; set; } = 1100;
    public int SymbolBytes { get; set; } = 1102;
    public int BlockK { get; set; } = 64;
    public int WarmupMs { get; set; } = 1000;
    public int MeasureMs { get; set; } = 3000;
    public int DrainMs { get; set; } = 300;
    public bool UseAead { get; set; }
    public bool FixedRate { get; set; }
    public double FixedRateMbps { get; set; } = 950;
    public double InitialRateMbps { get; set; } = 100;
    public double MaxRateMbps { get; set; } = 2000;
    public bool FecEnabled { get; set; } = true;
    public double TargetResidual { get; set; } = 0.002;
    public double MaxOverheadRatio { get; set; } = 0.5;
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
    /// <summary>Loopback is sub-millisecond RTT; a larger inflight floor avoids feedback-timer quantization limiting throughput. WAN default stays 512 KiB.</summary>
    public double MinCwndBytes { get; set; } = 2 * 1024 * 1024;
    public double QueueDelayMinUs { get; set; } = 1_500;
    public double QueueDelayMinRttFraction { get; set; } = 0.015;
    public LucFlowKind FlowKind { get; set; } = LucFlowKind.Datagram;
    public int SocketBufferMegabytes { get; set; } = 16;
    public LucUdpIoMode IoMode { get; set; } = LucUdpIoMode.Auto;
    public int IoBatchSize { get; set; } = 64;
    public byte[] Psk { get; set; } = Encoding.ASCII.GetBytes("luc1-loopback-secret-token-012345");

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
            ClientSessionId = 0x4C0C0B01U,
            FixedClientNonce = 0x1020304050607080UL,
            FixedServerNonce = 0x8877665544332211UL,
            Authorizer = isServer ? static _ => LucFlowOpenStatus.Ok : null,
        };
    }
}

/// <summary>
/// Real OS-socket loopback benchmark: two UDP sockets on 127.0.0.1 in one process, real LucSession
/// endpoints, echo server, 1100-byte app datagrams, AEAD optional. There is NO HTB, netem, loss,
/// RTT injection or A1 host involved. CPU is strict in-window process CPU / delivered app GB.
/// The single-threaded driver is a tight poll loop (spins briefly when idle), so loopback CPU
/// includes driver/poll cost and is a conservative syscall-path bound, not a kernel-bypass result.
/// </summary>
public static class LucLoopback
{
    private sealed class LbEcho
    {
        private readonly LucSession _session;
        private readonly LucFlowKind _kind;
        private readonly Dictionary<uint, Queue<byte[]>> _pending = new();
        private readonly Dictionary<uint, int> _head = new();
        private readonly HashSet<uint> _fin = new();
        private readonly HashSet<uint> _finSent = new();
        public Func<long> NowUs = () => 0;
        public long Drops;

        public LbEcho(LucSession session, LucFlowKind kind) { _session = session; _kind = kind; }

        public void OnUnit(uint flowId, ReadOnlySpan<byte> payload)
        {
            if (_kind == LucFlowKind.Datagram)
            {
                if (!_session.TrySendDatagram(flowId, payload, NowUs())) Drops++;
                return;
            }
            if (!_pending.TryGetValue(flowId, out Queue<byte[]>? q)) { q = new Queue<byte[]>(); _pending[flowId] = q; }
            q.Enqueue(payload.ToArray());
            Flush();
        }

        public void OnFinished(uint flowId) { _fin.Add(flowId); Flush(); }

        public void Flush()
        {
            if (_kind != LucFlowKind.Stream) return;
            long now = NowUs();
            foreach ((uint flowId, Queue<byte[]> q) in _pending)
            {
                int head = _head.TryGetValue(flowId, out int h) ? h : 0;
                while (q.Count > 0)
                {
                    byte[] chunk = q.Peek();
                    int written = _session.WriteStream(flowId, chunk.AsSpan(head), now);
                    if (written == 0) break;
                    head += written;
                    if (head >= chunk.Length) { q.Dequeue(); head = 0; }
                }
                _head[flowId] = head;
                if (q.Count == 0 && _fin.Contains(flowId) && !_finSent.Contains(flowId))
                {
                    _session.CompleteStream(flowId, now);
                    _finSent.Add(flowId);
                }
            }
        }
    }

    private sealed class LbSnap
    {
        public long CAccUnits, CAccBytes, CDelUnits, CDelBytes, SAccUnits, SDelBytes;
        public long CWireSent, SWireSent, CDataSent, SDataSent, CParitySent, SParitySent, CRetrSent, SRetrSent;
        public long CDataRecv, SDataRecv, CParityRecv, SParityRecv;
        public long CBlocksSealed, SBlocksSealed, CDecoded, SDecoded, CAllData, SAllData, CFailed, SFailed, CRecovered, SRecovered, CFecFailed, SFecFailed;
        public long Corrupted, Duplicates;
    }

    private static LbSnap TakeSnap(LucSession c, LucSession s, DatagramVerifier? clientDv, DatagramVerifier? serverDv, StreamVerifier? clientSv, StreamVerifier? serverSv)
    {
        return new LbSnap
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
            Corrupted = (clientDv?.Corrupted ?? 0) + (serverDv?.Corrupted ?? 0) + (clientSv?.CorruptedBytes ?? 0) + (serverSv?.CorruptedBytes ?? 0),
            Duplicates = (clientDv?.Duplicates ?? 0) + (serverDv?.Duplicates ?? 0),
        };
    }

    public static LucRunResult Run(LucLoopbackOptions options)
    {
        if (options.DatagramBytes + 2 > options.SymbolBytes) throw new ArgumentException("DatagramBytes + 2 must fit SymbolBytes.");
        if (options.BlockK < 1 || options.BlockK > LucProtocol.MaxBlockK) throw new ArgumentException("BlockK must be 1..64.");
        if (options.SymbolBytes < LucProtocol.MinSymbolBytes || options.SymbolBytes > LucProtocol.MaxSymbolBytes) throw new ArgumentException("SymbolBytes out of range.");
        if (options.WarmupMs < 100 || options.MeasureMs < 200 || options.DrainMs < 50) throw new ArgumentException("Warmup/measure/drain windows are too small.");
        LucRunResult result = new()
        {
            Label = options.Label,
            Mode = "loopback",
            StartedAtUtc = DateTimeOffset.UtcNow.ToString("o"),
            Commit = Environment.GetEnvironmentVariable("LUC_COMMIT") ?? "unset",
            Arguments = string.Join(' ', Environment.GetCommandLineArgs().Skip(1)),
            HostOs = RuntimeInformation.OSDescription,
            Framework = RuntimeInformation.FrameworkDescription,
            ProcessArchitecture = RuntimeInformation.ProcessArchitecture.ToString(),
            ProcessorCount = Environment.ProcessorCount,
            HostCpuModel = Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER"),
            MeasurementBoundary = $"Single-process OS-socket loopback (127.0.0.1 UDP, both endpoints in-process, tight poll driver, requested I/O {options.IoMode}); no HTB/netem/loss/RTT injection; not an A1 host, not a real network and not a Hysteria2 comparison.",
            IoRequestedMode = options.IoMode.ToString().ToLowerInvariant(),
            IoBatchSize = options.IoBatchSize,
            IoNativeBatchAvailable = LucUdpBatchIo.IsNativeBatchAvailable,
            IsNetworkResult = false,
            IsProcessCpuMeasured = true,
            Protector = options.UseAead ? "aes-256-gcm" : "null-test-only",
            CcMode = options.FixedRate ? "fixed" : "auto",
            FlowKind = options.FlowKind.ToString(),
            Echo = true,
            FecEnabled = options.FecEnabled,
            BlockK = options.BlockK,
            SymbolBytes = options.SymbolBytes,
            DatagramBytes = options.DatagramBytes,
            LinkMbps = 0,
            RttMs = 0,
            LossPercent = 0,
            Seed = 0,
            WarmupMs = options.WarmupMs,
            MeasureMs = options.MeasureMs,
            DrainMs = options.DrainMs,
        };
        long baseUs = 1_000_000;
        int bufferBytes = Math.Max(1, options.SocketBufferMegabytes) * 1024 * 1024;
        using Socket clientSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using Socket serverSocket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        clientSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        serverSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        clientSocket.Blocking = false;
        serverSocket.Blocking = false;
        try { clientSocket.SendBufferSize = bufferBytes; clientSocket.ReceiveBufferSize = bufferBytes; } catch (SocketException) { }
        try { serverSocket.SendBufferSize = bufferBytes; serverSocket.ReceiveBufferSize = bufferBytes; } catch (SocketException) { }
        result.EffectiveSendBufferBytes = Math.Min(clientSocket.SendBufferSize, serverSocket.SendBufferSize);
        result.EffectiveReceiveBufferBytes = Math.Min(clientSocket.ReceiveBufferSize, serverSocket.ReceiveBufferSize);
        EndPoint clientEp = clientSocket.LocalEndPoint!;
        EndPoint serverEp = serverSocket.LocalEndPoint!;
        // Connected UDP sockets let the Linux batch path use sendmmsg/recvmmsg without per-message
        // destination addresses; the managed fallback uses Socket.Send/Receive on the same sockets.
        clientSocket.Connect(serverEp);
        serverSocket.Connect(clientEp);
        if (options.IoBatchSize is < 1 or > LucUdpBatchIo.MaxBatchLimit) throw new ArgumentException($"IoBatchSize must be 1..{LucUdpBatchIo.MaxBatchLimit}.");
        using var clientIo = new LucUdpBatchIo(clientSocket, options.IoMode, options.IoBatchSize, 2048);
        using var serverIo = new LucUdpBatchIo(serverSocket, options.IoMode, options.IoBatchSize, 2048);
        result.IoEffectiveMode = clientIo.EffectiveMode;

        LucCarrierOptions clientOptions = options.BuildCarrierOptions(false);
        LucCarrierOptions serverOptions = options.BuildCarrierOptions(true);
        var client = new LucSession(true, clientOptions, (packet, now) => { _ = now; clientIo.EnqueueSend(packet); }, baseUs);
        var server = new LucSession(false, serverOptions, (packet, now) => { _ = now; serverIo.EnqueueSend(packet); }, baseUs);
        DatagramVerifier? datagramVerifier = options.FlowKind == LucFlowKind.Datagram ? new DatagramVerifier() : null;
        StreamVerifier? streamVerifier = options.FlowKind == LucFlowKind.Stream ? new StreamVerifier() : null;
        DatagramVerifier? serverDatagramVerifier = options.FlowKind == LucFlowKind.Datagram ? new DatagramVerifier() : null;
        StreamVerifier? serverStreamVerifier = options.FlowKind == LucFlowKind.Stream ? new StreamVerifier() : null;
        var echo = new LbEcho(server, options.FlowKind);
        Stopwatch sw = Stopwatch.StartNew();
        long NowUs() => baseUs + (long)(sw.ElapsedTicks * 1_000_000.0 / Stopwatch.Frequency);
        echo.NowUs = NowUs;
        if (options.FlowKind == LucFlowKind.Datagram)
        {
            client.UnitReceived = (_, payload) => datagramVerifier!.OnPayload(payload);
            server.UnitReceived = (id, payload) => { serverDatagramVerifier!.OnPayload(payload); echo.OnUnit(id, payload); };
        }
        else
        {
            client.UnitReceived = (_, payload) => streamVerifier!.OnPayload(payload);
            server.UnitReceived = (id, payload) => { serverStreamVerifier!.OnPayload(payload); echo.OnUnit(id, payload); };
            server.StreamFinished = id => echo.OnFinished(id);
        }

        byte[] payloadBuffer = new byte[options.DatagramBytes];
        ulong datagramCounter = 0;
        long streamSendOffset = 0;
        uint flowId = 0;
        bool streamFinSent = false;
        long flowOpenUs = 0, measureStartUs = 0, measureEndUs = 0, runEndUs = 0;
        LbSnap? startSnap = null, measureEndSnap = null, endSnap = null;
        Process proc = Process.GetCurrentProcess();
        TimeSpan cpuStart = default, cpuEnd = default;
        long wallStartTs = 0, wallEndTs = 0, allocStart = 0, allocEnd = 0;
        bool started = false;
        bool timedOut = false;
        long deadlineUs = baseUs + 120_000_000;
        long totalOffersAttempted = 0;
        long echoDropsAtStart = 0, echoDropsAtEnd = 0;

        // Cache one handler delegate per endpoint. A lambda written inside the poll loop would
        // allocate a closure + delegate on every iteration (twice per iteration), polluting the
        // process allocation metric with driver-only garbage while no datagram is being processed.
        LucDatagramHandler clientHandler = (packet, at) => client.OnPacket(packet, at);
        LucDatagramHandler serverHandler = (packet, at) => server.OnPacket(packet, at);

        client.Start(NowUs());
        while (true)
        {
            long now = NowUs();
            if (now > deadlineUs) { timedOut = true; break; }
            int received = clientIo.ReceiveBatch(now, clientHandler);
            received += serverIo.ReceiveBatch(now, serverHandler);
            client.Tick(now);
            server.Tick(now);
            if (flowId == 0 && client.IsEstablished)
            {
                if (client.TryOpenFlow(options.FlowKind, out uint opened, now)) flowId = opened;
            }
            if (flowId != 0 && flowOpenUs == 0 && client.IsFlowOpen(flowId))
            {
                flowOpenUs = now;
                measureStartUs = flowOpenUs + options.WarmupMs * 1000L;
                measureEndUs = measureStartUs + options.MeasureMs * 1000L;
                runEndUs = measureEndUs + options.DrainMs * 1000L;
            }
            if (flowOpenUs != 0 && !started && now >= measureStartUs)
            {
                started = true;
                startSnap = TakeSnap(client, server, datagramVerifier, serverDatagramVerifier, streamVerifier, serverStreamVerifier);
                echoDropsAtStart = echo.Drops;
                proc.Refresh();
                cpuStart = proc.TotalProcessorTime;
                wallStartTs = Stopwatch.GetTimestamp();
                allocStart = GC.GetTotalAllocatedBytes(false);
            }
            if (flowOpenUs != 0 && now < measureEndUs && client.IsFlowOpen(flowId))
            {
                if (options.FlowKind == LucFlowKind.Datagram)
                {
                    int budget = 512;
                    while (budget-- > 0)
                    {
                        PayloadPattern.FillDatagram(payloadBuffer, datagramCounter);
                        totalOffersAttempted++;
                        if (!client.TrySendDatagram(flowId, payloadBuffer, now)) break;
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
                        totalOffersAttempted++;
                        int written = client.WriteStream(flowId, chunk, now);
                        if (written == 0) break;
                        streamSendOffset += written;
                    }
                }
            }
            if (flowOpenUs != 0 && measureEndSnap == null && now >= measureEndUs)
            {
                if (startSnap == null) { startSnap = TakeSnap(client, server, datagramVerifier, serverDatagramVerifier, streamVerifier, serverStreamVerifier); started = true; }
                measureEndSnap = TakeSnap(client, server, datagramVerifier, serverDatagramVerifier, streamVerifier, serverStreamVerifier);
                echoDropsAtEnd = echo.Drops;
                result.FecLossEstimateAtMeasureEnd = client.LossEstimateUpper;
                result.FecLossRawObservedAtMeasureEnd = client.LossRawObserved;
                proc.Refresh();
                cpuEnd = proc.TotalProcessorTime;
                wallEndTs = Stopwatch.GetTimestamp();
                allocEnd = GC.GetTotalAllocatedBytes(false);
                if (options.FlowKind == LucFlowKind.Stream && !streamFinSent)
                {
                    client.CompleteStream(flowId, now);
                    streamFinSent = true;
                }
            }
            echo.Flush();
            client.Tick(now);
            server.Tick(now);
            clientIo.FlushSend();
            serverIo.FlushSend();
            if (flowOpenUs != 0 && now >= runEndUs)
            {
                endSnap = TakeSnap(client, server, datagramVerifier, serverDatagramVerifier, streamVerifier, serverStreamVerifier);
                break;
            }
            bool progressed = received > 0 || (flowOpenUs != 0 && now < measureEndUs);
            if (!progressed) Thread.SpinWait(24);
        }

        if (timedOut) result.Error = "loopback run exceeded 120 s wall time";
        else if (flowOpenUs == 0) result.Error = "handshake/flow open did not complete within 120 s (client: " + (client.FailureReason ?? "no detail") + ")";
        LucUdpIoCounters ci = clientIo.Snapshot();
        LucUdpIoCounters si = serverIo.Snapshot();
        result.IoSendCalls = ci.SendCalls + si.SendCalls;
        result.IoSendMessages = ci.SendMessages + si.SendMessages;
        result.IoRecvCalls = ci.RecvCalls + si.RecvCalls;
        result.IoRecvMessages = ci.RecvMessages + si.RecvMessages;
        result.IoPartialSendCalls = ci.PartialSendCalls + si.PartialSendCalls;
        result.IoSendWouldBlock = ci.SendWouldBlock + si.SendWouldBlock;
        result.IoSendRetries = ci.SendRetries + si.SendRetries;
        result.IoSendQueueDrops = ci.SendQueueDrops + si.SendQueueDrops;
        result.IoTruncatedDatagrams = ci.TruncatedDatagrams + si.TruncatedDatagrams;
        result.SocketSendWouldBlockDrops = ci.SendWouldBlock + si.SendWouldBlock + ci.SendQueueDrops + si.SendQueueDrops;
        result.EchoBackpressureDrops = echo.Drops;
        result.EchoBackpressureDropsWindow = echoDropsAtEnd - echoDropsAtStart;
        result.OfferedUnitsTotalRun = client.Stats.AppDatagramsAccepted;
        result.AcceptedBytesTotalRun = client.Stats.AppBytesAccepted;
        result.CorruptedUnitsTotalRun = (datagramVerifier?.Corrupted ?? 0) + (serverDatagramVerifier?.Corrupted ?? 0) + (streamVerifier?.CorruptedBytes ?? 0) + (serverStreamVerifier?.CorruptedBytes ?? 0);
        result.DuplicateUnitsTotalRun = (datagramVerifier?.Duplicates ?? 0) + (serverDatagramVerifier?.Duplicates ?? 0);
        result.PerByteVerified = true;
        if (startSnap != null && measureEndSnap != null && endSnap != null)
        {
            double wallSec = (wallEndTs - wallStartTs) / (double)Stopwatch.Frequency;
            if (!(wallSec > 0)) wallSec = Math.Max(0.001, (measureEndUs - measureStartUs) / 1e6);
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
            result.ForwardDeliveredUnits = options.FlowKind == LucFlowKind.Datagram ? (measureEndSnap.SAccUnits - startSnap.SAccUnits) : 0;
            result.AppMbps = deliveredBytesWindow * 8.0 / wallSec / 1e6;
            result.ForwardAppMbps = forwardBytesWindow * 8.0 / wallSec / 1e6;
            result.OfferedAppMbps = acceptedBytesWindow * 8.0 / wallSec / 1e6;
            // Delivery ratio is counter/byte-range based over datagrams accepted in the scored window,
            // verified delivered by the end of the run (drain included); backlog before/after cannot inflate it.
            if (options.FlowKind == LucFlowKind.Datagram)
            {
                long delAccepted = datagramVerifier!.CountDeliveredInRange((ulong)startSnap.CAccUnits, (ulong)measureEndSnap.CAccUnits);
                long fwdAccepted = serverDatagramVerifier!.CountDeliveredInRange((ulong)startSnap.CAccUnits, (ulong)measureEndSnap.CAccUnits);
                result.DeliveredUnits = delAccepted;
                result.ForwardDeliveredUnits = fwdAccepted;
                result.DeliveryRatioUnits = acceptedUnitsWindow > 0 ? (double)delAccepted / acceptedUnitsWindow : 0;
                result.DeliveryRatioBytes = acceptedBytesWindow > 0 ? (double)(delAccepted * (long)options.DatagramBytes) / acceptedBytesWindow : 0;
                result.ForwardDeliveryRatioBytes = acceptedBytesWindow > 0 ? (double)(fwdAccepted * (long)options.DatagramBytes) / acceptedBytesWindow : 0;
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
            result.DuplicateUnits = endSnap.Duplicates - startSnap.Duplicates;
            result.ProtocolWireAppRatio = deliveredBytesWindow > 0 ? (double)((measureEndSnap.CWireSent - startSnap.CWireSent) + (measureEndSnap.SWireSent - startSnap.SWireSent)) / deliveredBytesWindow : 0;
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
            result.MeasureWallSeconds = wallSec;
            result.ProcessCpuSeconds = (cpuEnd - cpuStart).TotalSeconds;
            result.StrictCpuSecondsPerGb = deliveredBytesWindow > 0 ? (cpuEnd - cpuStart).TotalSeconds / (deliveredBytesWindow / 1e9) : null;
            long allocDelta = allocEnd - allocStart;
            result.ProcessAllocatedBytesPerGb = deliveredBytesWindow > 0 ? allocDelta / (double)(deliveredBytesWindow / 1e9) : null;
        }
        FillCommon(result, client, server, options);
        client.Dispose();
        server.Dispose();
        return result;
    }

    private static void FillCommon(LucRunResult result, LucSession client, LucSession server, LucLoopbackOptions options)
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
        _ = options;
    }
}
