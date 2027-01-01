using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

/// <summary>Focused G5 protocol-equivalence coverage: GF(256)/Cauchy recovery, adaptive parity, HARQ late accounting.</summary>
public sealed class G5EquivalenceTests
{
    [Fact]
    public void Gf256MultiplyInverseAndCauchyBlockRecovery()
    {
        for (int a = 1; a < 256; a++)
        {
            byte inverse = G0Gf256.Inverse((byte)a);
            Assert.Equal(1, G0Gf256.Multiply((byte)a, inverse));
        }
        var encoder = new OwnFecBlock(8, 4, 128);
        byte[][] symbols = new byte[8][];
        for (int i = 0; i < 8; i++)
        {
            symbols[i] = TestSupport.MakePattern(200 + i, 128);
            encoder.SetSymbol(i, symbols[i]);
        }
        encoder.EncodeBatch();
        encoder.EncodeRowMajor();
        var decoder = new OwnFecBlock(8, 4, 128);
        bool[] present = new bool[8];
        foreach (int i in new[] { 0, 1, 3, 4, 6 }) { decoder.SetSymbol(i, symbols[i]); present[i] = true; }
        int[] parityRows = { 0, 1, 2 };
        foreach (int row in parityRows)
            encoder.Parity.AsSpan(row * encoder.Stride, 128).CopyTo(decoder.Parity.AsSpan(row * decoder.Stride, 128));
        RecoveryPlan? plan = decoder.TryCreateRecoveryPlan(present, parityRows);
        Assert.NotNull(plan);
        Assert.True(decoder.Recover(plan!));
        foreach (int i in new[] { 2, 5, 7 })
            Assert.Equal(symbols[i], decoder.Data.AsSpan(i * decoder.Stride, 128).ToArray());
        // Insufficient parity cannot create a plan or recover.
        var tooFew = new OwnFecBlock(8, 4, 128);
        bool[] presentFew = { true, true, true, true, true, false, false, false };
        Assert.Null(tooFew.TryCreateRecoveryPlan(presentFew, new[] { 0, 1 }));
    }

    [Fact]
    public void AdaptiveParityDropsToZeroAtLosslessAndRaisesUnderLoss()
    {
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2);
        cfg = CloneAdaptive(cfg);
        byte[] payload = TestSupport.MakePattern(31, 400_000);
        var (sender0, receiver0, sendRing0, recvRing0, _, _) = TestSupport.CreateDirectPair(cfg);
        sendRing0.Write(payload);
        sendRing0.CompleteWriting();
        TestSupport.PumpUntil(sender0, receiver0, cfg, () => sender0.IsFullyDelivered && receiver0.OutputCompleted, maxIterations: 40000);
        Assert.Equal(0, sender0.CurrentBaseParityRows);
        Assert.True(sender0.BlocksSealedWithZeroParity > 0);
        Assert.Equal(payload, Drain(recvRing0));
        // Now seed the adaptive estimator at 5% loss and remove packets deterministically.
        var cfgLoss = CloneAdaptive(cfg);
        var (sender, receiver, sendRing, recvRing, _, _) = TestSupport.CreateDirectPair(cfgLoss);
        sendRing.Write(payload);
        sendRing.CompleteWriting();
        int packetNo = 0;
        for (int i = 0; i < 60000 && !(sender.IsFullyDelivered && receiver.OutputCompleted); i++)
        {
            TestSupport.PumpOnce(sender, receiver, cfgLoss, (long)i * 3000, drop: p => { packetNo++; return p.Kind == StreamCorePacketKind.Data && packetNo % 20 == 0; });
        }
        Assert.True(sender.IsFullyDelivered);
        Assert.True(receiver.OutputCompleted);
        Assert.True(sender.CurrentBaseParityRows > 0, $"adaptive rows= {sender.CurrentBaseParityRows}");
        Assert.True(receiver.BlocksRecoveredWithFec > 0 || sender.HarqRepairPacketsSent > 0);
        Assert.True(sender.BlocksSealedWithZeroParity == 0);
        Assert.Equal(0, receiver.InvalidPackets + receiver.DuplicatePackets);
        Assert.Equal(payload, Drain(recvRing));
    }

    [Fact]
    public void RecoveryPlanReusedAcrossBlocksWithSimdInverseCombine()
    {
        const int k = 64, r = 4, symbolBytes = 1400;
        int[] missing = { 3, 17, 40 };
        var reference = new OwnFecBlock(k, r, symbolBytes);
        RecoveryPlan? plan = null;
        for (int iteration = 0; iteration < 4; iteration++)
        {
            byte[][] symbols = new byte[k][];
            var encoder = new OwnFecBlock(k, r, symbolBytes);
            for (int i = 0; i < k; i++)
            {
                symbols[i] = TestSupport.MakePattern(300 + iteration * 100 + i, symbolBytes);
                encoder.SetSymbol(i, symbols[i]);
            }
            encoder.EncodeBatch();
            var decoder = new OwnFecBlock(k, r, symbolBytes);
            bool[] present = new bool[k];
            Array.Fill(present, true);
            foreach (int index in missing)
            {
                present[index] = false;
                decoder.SetSymbol(index, Array.Empty<byte>());
            }
            int[] parityRows = { 0, 1, 2 };
            for (int i = 0; i < k; i++)
                if (present[i]) decoder.SetSymbol(i, symbols[i]);
            foreach (int row in parityRows)
                encoder.Parity.AsSpan(row * encoder.Stride, encoder.Stride).CopyTo(decoder.Parity.AsSpan(row * decoder.Stride, decoder.Stride));
            plan ??= decoder.TryCreateRecoveryPlan(present, parityRows);
            Assert.NotNull(plan);
            Assert.True(decoder.Recover(plan!));
            foreach (int index in missing)
                Assert.Equal(symbols[index], decoder.Data.AsSpan(index * decoder.Stride, symbolBytes).ToArray());
            Assert.True(G0Gf256.Acceleration.Length > 0);
        }
    }

    [Fact]
    public void ReceiverReusesCanonicalRecoveryPlanWhenParityCoverageVaries()
    {
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2);
        var (sender, receiver, sendRing, recvRing, _, _) = TestSupport.CreateDirectPair(cfg);
        byte[] payload = TestSupport.MakePattern(51, 120_000);
        sendRing.Write(payload);
        sendRing.CompleteWriting();
        TestSupport.PumpUntil(sender, receiver, cfg, () => sender.IsFullyDelivered && receiver.OutputCompleted, maxIterations: 40000,
            drop: p => (p.Kind == StreamCorePacketKind.Data && p.SymbolIndex == 1)
                || (p.Kind == StreamCorePacketKind.Parity && p.SymbolIndex == 3 && (p.BlockId % 2 == 0)));
        Assert.Equal(payload, Drain(recvRing));
        Assert.True(receiver.BlocksRecoveredWithFec > 50, $"recovered={receiver.BlocksRecoveredWithFec}");
        Assert.True(receiver.PlanCacheHits > 50, $"hits={receiver.PlanCacheHits} misses={receiver.PlanCacheMisses}");
        Assert.InRange(receiver.PlanCacheMisses, 1, 3);
        Assert.Equal(0, receiver.InvalidPackets + receiver.DuplicatePackets);
    }

    [Fact]
    public void HarqRepairArrivingAfterDeliveryIsRedundantNotDuplicate()
    {
        var cfg = TestSupport.DirectConfig(symbolBytes: 100, symbolCount: 8, baseRows: 4, extraRows: 2, flowWindowBytes: 1 << 20);
        StreamCoreSessionId session = StreamCoreSessionId.CreateRandom();
        var (sender, receiver, sendRing, recvRing, senderCtx, _) = TestSupport.CreateDirectPair(cfg, session);
        byte[] payload = TestSupport.MakePattern(77, 800);
        sendRing.Write(payload);
        sendRing.CompleteWriting();
        TestSupport.PumpUntil(sender, receiver, cfg, () => receiver.DeliveredAppBytes == 800);
        Assert.Equal(1, receiver.DeliveredBlocks);
        Assert.Equal(0, receiver.DuplicatePackets);
        long beforeRedundant = receiver.HarqRedundantRepairs;
        byte[] packet = new byte[StreamCoreWire.HeaderBytes + cfg.SymbolBytes];
        WireFormat.WriteHeader(packet, StreamCorePacketKind.RepairData, senderCtx, 0, (ushort)cfg.SymbolBytes, 999, 0, 800, 0, 8, 4);
        // Fill payload with deliberately different bytes; delivered data must not change.
        packet.AsSpan(StreamCoreWire.HeaderBytes).Fill(0x5A);
        receiver.OnPacket(packet, 500_000);
        Assert.Equal(beforeRedundant + 1, receiver.HarqRedundantRepairs);
        Assert.Equal(0, receiver.DuplicatePackets);
        Assert.Equal(1, receiver.DeliveredBlocks);
        Assert.Equal(payload, Drain(recvRing));
    }

    private static ProtocolConfig CloneAdaptive(ProtocolConfig baseline) => new()
    {
        K = baseline.K, SymbolBytes = baseline.SymbolBytes, BaseParityRows = baseline.BaseParityRows, MaxExtraRepairRows = baseline.MaxExtraRepairRows,
        AdaptiveParity = true, AdaptiveMaxBaseParityRows = 20, AdaptiveInitialLossEstimate = 0.05, AdaptiveLossEwmaAlpha = 0.10,
        AdaptiveMinDeltaPackets = 64, AdaptiveZeroLossBelow = 0.005, AdaptiveLowLossBelow = 0.02, AdaptiveMidLossBelow = 0.06,
        AdaptiveHighLossBelow = 0.12, AdaptiveZeroLossPacingMargin = 0.004,
        WindowBlocks = baseline.WindowBlocks, FlowWindowBytes = baseline.FlowWindowBytes, PrequeuePackets = Math.Max(192, 96),
        BurstPackets = 128, ReportIntervalMs = 5, MaxReportEntries = 32, InitialRateMbps = 10000, FloorMbps = 100,
        TailFlushMs = baseline.TailFlushMs, KeepAliveIntervalMs = 1000, WarmupDurationMs = 0,
        MaxSendBufferBytes = baseline.MaxSendBufferBytes, MaxReceiveBufferBytes = baseline.MaxReceiveBufferBytes, CloseTimeoutMs = 800,
    };

    private static byte[] Drain(ByteRingBuffer ring)
    {
        var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        while (true)
        {
            int n = ring.Read(buf);
            if (n == 0) break;
            ms.Write(buf, 0, n);
        }
        return ms.ToArray();
    }
}
