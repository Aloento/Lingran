using System.Net;
using System.Net.Sockets;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

internal static class TestSupport
{
    public static ProtocolConfig DirectConfig(int symbolBytes = 1400, int symbolCount = 64, int baseRows = 12, int extraRows = 8, int tailFlushMs = 10, int maxReceiveBytes = 4 << 20, int maxSendBytes = 4 << 20, long flowWindowBytes = 32L << 20, int repairMaxPerReport = 4, int repairBytesPerReport = 8192, int repairBytesPerSecond = 8 << 20, int maxRepairQueueItems = 1024, int maxRepairQueueBytes = 2 << 20, long flowWindowMinBytes = 0, double flowWindowRttFactor = 1.25, bool adaptiveParity = false, double adaptiveInitialLossEstimate = 0.02, double adaptiveBlockFailureTarget = 0.30, int adaptiveMidLossMaxBaseRows = 3, bool adaptivePartialBlockParityScaling = false, bool adaptiveParitySuppressCongestionExpansion = false, int adaptiveMinDeltaPackets = 64, double adaptiveLossEwmaAlpha = 0.20, double? adaptiveInitialLoss = null, RateControlMode rateControlMode = RateControlMode.Fate) => new()
    {
        K = symbolCount,
        SymbolBytes = symbolBytes,
        BaseParityRows = baseRows,
        MaxExtraRepairRows = extraRows,
        RateControlMode = rateControlMode,
        AdaptiveParity = adaptiveParity,
        AdaptiveInitialLossEstimate = adaptiveInitialLoss ?? adaptiveInitialLossEstimate,
        AdaptiveBlockFailureTarget = adaptiveBlockFailureTarget,
        AdaptiveMidLossMaxBaseRows = adaptiveMidLossMaxBaseRows,
        AdaptivePartialBlockParityScaling = adaptivePartialBlockParityScaling,
        AdaptiveParitySuppressCongestionExpansion = adaptiveParitySuppressCongestionExpansion,
        AdaptiveMinDeltaPackets = adaptiveMinDeltaPackets,
        AdaptiveLossEwmaAlpha = adaptiveLossEwmaAlpha,
        WindowBlocks = 512,
        FlowWindowBytes = flowWindowBytes,
        FlowWindowMinBytes = flowWindowMinBytes,
        FlowWindowRttFactor = flowWindowRttFactor,
        PrequeuePackets = Math.Max(192, symbolCount + baseRows + extraRows),
        BurstPackets = 128,
        ReportIntervalMs = 5,
        MaxReportEntries = 32,
        InitialRateMbps = 10000.0,
        FloorMbps = 100.0,
        TailFlushMs = tailFlushMs,
        KeepAliveIntervalMs = 1000,
        WarmupDurationMs = 0,
        MaxSendBufferBytes = maxSendBytes,
        MaxReceiveBufferBytes = maxReceiveBytes,
        MaxRepairQueueItems = maxRepairQueueItems,
        MaxRepairQueueBytes = maxRepairQueueBytes,
        RepairBytesPerReport = repairBytesPerReport,
        RepairBytesPerSecond = repairBytesPerSecond,
        RepairMaxPerReport = repairMaxPerReport,
        RepairMinIntervalMs = 25,
        CloseTimeoutMs = 800,
    };

    public static ProtocolConfig LoopbackConfig(int coreCount = 64, int tailFlushMs = 2, int maxSendBytes = 4 << 20, int maxReceiveBytes = 4 << 20, long flowWindowBytes = 32L << 20, int keepAliveMs = 20, bool enableWireV3 = true, bool enableSharedBatchReceive = true) => new()
    {
        EnableWireV3 = enableWireV3,
        EnableSharedBatchReceive = enableSharedBatchReceive,
        AdaptiveParity = true,
        AdaptiveMaxBaseParityRows = 20,
        K = coreCount,
        SymbolBytes = 1400,
        TailFlushMs = tailFlushMs,
        KeepAliveIntervalMs = keepAliveMs,
        WarmupDurationMs = 60,
        ReportIntervalMs = 5,
        BurstPackets = 128,
        MaxSendBufferBytes = maxSendBytes,
        MaxReceiveBufferBytes = maxReceiveBytes,
        FlowWindowBytes = flowWindowBytes,
        CloseTimeoutMs = 1000,
    };

    public static (Socket a, Socket b) CreateUdpPair()
    {
        Socket a = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        Socket b = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        a.ReceiveBufferSize = 8 << 20; b.ReceiveBufferSize = 8 << 20;
        a.SendBufferSize = 8 << 20; b.SendBufferSize = 8 << 20;
        a.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        b.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        a.Connect((IPEndPoint)b.LocalEndPoint!);
        b.Connect((IPEndPoint)a.LocalEndPoint!);
        return (a, b);
    }

    public static async Task<(StreamCoreDuplexSession client, StreamCoreDuplexSession server)> CreateSessionPairAsync(ProtocolConfig? config = null)
    {
        config ??= LoopbackConfig();
        var (a, b) = CreateUdpPair();
        Task<StreamCoreSessionContext> clientHs = StreamCoreHandshake.ConnectAsync(a);
        Task<StreamCoreSessionContext> serverHs = StreamCoreHandshake.AcceptAsync(b);
        StreamCoreSessionContext[] contexts = await Task.WhenAll(clientHs, serverHs);
        var client = new StreamCoreDuplexSession(a, contexts[0], config, leaveOpen: false);
        var server = new StreamCoreDuplexSession(b, contexts[1], config, leaveOpen: false);
        return (client, server);
    }

    public static byte[] MakePattern(int seed, int length)
    {
        byte[] bytes = new byte[length];
        uint state = (uint)(seed * 2654435761u + 1u);
        for (int i = 0; i < length; i++)
        {
            state ^= state << 13; state ^= state >> 17; state ^= state << 5;
            bytes[i] = (byte)state;
        }
        return bytes;
    }

    public static byte[] ReportBuffer(ProtocolConfig cfg) => new byte[StreamCoreWire.ReportLength(cfg.MaxReportEntries)];

    public static (StreamSender sender, StreamReceiver receiver, ByteRingBuffer sendRing, ByteRingBuffer recvRing, StreamCoreSessionContext senderCtx, StreamCoreSessionContext receiverCtx) CreateDirectPair(ProtocolConfig? cfg = null, StreamCoreSessionId? session = null)
    {
        var (sender, receiver, sendRing, recvRing, senderCtx, receiverCtx, _) = CreateDirectPairWithController(cfg, session);
        return (sender, receiver, sendRing, recvRing, senderCtx, receiverCtx);
    }

    public static (StreamSender sender, StreamReceiver receiver, ByteRingBuffer sendRing, ByteRingBuffer recvRing, StreamCoreSessionContext senderCtx, StreamCoreSessionContext receiverCtx, IRateController controller) CreateDirectPairWithController(ProtocolConfig? cfg = null, StreamCoreSessionId? session = null)
    {
        cfg ??= DirectConfig();
        cfg.Validate();
        StreamCoreSessionId id = session ?? StreamCoreSessionId.CreateRandom();
        var senderCtx = new StreamCoreSessionContext(id, StreamCoreRole.Initiator);
        var receiverCtx = new StreamCoreSessionContext(id, StreamCoreRole.Responder);
        var sendRing = new ByteRingBuffer(cfg.MaxSendBufferBytes);
        var recvRing = new ByteRingBuffer(cfg.MaxReceiveBufferBytes);
        var controller = RateControllerFactory.Create(cfg);
        var sender = new StreamSender(cfg, sendRing, controller, senderCtx);
        var receiver = new StreamReceiver(cfg, recvRing, receiverCtx);
        return (sender, receiver, sendRing, recvRing, senderCtx, receiverCtx, controller);
    }

    public static int PumpOnce(StreamSender sender, StreamReceiver receiver, ProtocolConfig cfg, long nowUs, Func<OutgoingPacket, bool>? drop = null, bool deliverReports = true, byte[]? reportBuffer = null)
    {
        var batch = new List<OutgoingPacket>();
        sender.CollectSendBatch(nowUs, cfg.BurstPackets, batch);
        byte[] packet = new byte[cfg.PacketWireBytes];
        int receiverGot = 0;
        foreach (OutgoingPacket p in batch)
        {
            sender.WritePacket(p, packet);
            int len = StreamCoreWire.HeaderBytes + p.PayloadLength;
            if (drop is not null && drop(p)) continue;
            receiver.OnPacket(packet.AsSpan(0, len), nowUs);
            receiverGot++;
        }
        if (deliverReports)
        {
            reportBuffer ??= ReportBuffer(cfg);
            int reportLen = receiver.BuildReport(reportBuffer);
            sender.ProcessReport(nowUs + 100, reportBuffer.AsSpan(0, reportLen));
        }
        return receiverGot;
    }

    public static void PumpUntil(StreamSender sender, StreamReceiver receiver, ProtocolConfig cfg, Func<bool> done, long startUs = 0, long stepUs = 2000, int maxIterations = 20000, Func<OutgoingPacket, bool>? drop = null, bool deliverReports = true)
    {
        byte[] report = ReportBuffer(cfg);
        long nowUs = startUs;
        for (int i = 0; i < maxIterations && !done(); i++)
        {
            PumpOnce(sender, receiver, cfg, nowUs, drop, deliverReports, report);
            nowUs += stepUs;
        }
        if (!done()) throw new Xunit.Sdk.XunitException($"PumpUntil did not complete after {maxIterations} iterations: sealed={sender.SealedBlocks} delivered={receiver.DeliveredBlocks} recovered={receiver.BlocksRecoveredWithFec} end={sender.EndAnnounced}/{receiver.EndKnown} ack={sender.PeerEndAcknowledged} harq={sender.HarqRepairPacketsSent} extra={sender.ExtraRepairRowsSent} q={sender.RepairQueueCount} prod={receiver.DeliveredAppBytes}");
    }

    public static async Task<byte[]> ReadToEndAsync(Stream stream, int timeoutMs = 15000)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        var ms = new MemoryStream();
        byte[] buffer = new byte[64 << 10];
        while (true)
        {
            int n = await stream.ReadAsync(buffer, cts.Token);
            if (n == 0) break;
            ms.Write(buffer, 0, n);
        }
        return ms.ToArray();
    }
}
