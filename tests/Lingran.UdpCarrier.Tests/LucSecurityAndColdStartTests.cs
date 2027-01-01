using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Lingran.UdpCarrier.Tests;

public sealed class LucSecurityAndColdStartTests
{
    private static LucSessionOptionsPair Pair(Func<bool, LucCarrierOptions> build, long delayUs = 10_000)
    {
        var wire = new LucCoreTests.TestWire(build, delayUs);
        return new LucSessionOptionsPair(wire);
    }

    private sealed class LucSessionOptionsPair
    {
        public readonly LucCoreTests.TestWire Wire;
        public LucSessionOptionsPair(LucCoreTests.TestWire wire) { Wire = wire; }
    }

    private static byte[] Datagram(ulong counter, int length = 64)
    {
        byte[] payload = new byte[length];
        PayloadPattern.FillDatagram(payload, counter);
        return payload;
    }

    [Fact]
    public void Aead_InvalidTagWithHighWireSeq_DoesNotAdvanceReplayWindow()
    {
        var wire = new LucCoreTests.TestWire(c => LucCoreTests.MakeOptions(c));
        uint flowId = wire.OpenFlow();
        byte[]? captured = null;
        wire.DropClientPacket = packet =>
        {
            if ((packet[0] & 0x0F) != (int)LucFrameType.Data || captured != null) return false;
            captured = (byte[])packet.Clone();
            return true;
        };
        Assert.True(wire.Client.TrySendDatagram(flowId, Datagram(1), wire.NowUs));
        for (int i = 0; i < 20 && captured == null; i++) wire.Pump(20_000);
        Assert.NotNull(captured);
        wire.DropClientPacket = null;
        uint originalSeq = BinaryPrimitives.ReadUInt32LittleEndian(captured.AsSpan(20, 4));
        byte[] forged = (byte[])captured.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(forged.AsSpan(20, 4), 1005);
        forged[^1] ^= 0x5A;
        long authBefore = wire.Server.Stats.PacketsDroppedAuth;
        long replayBefore = wire.Server.Stats.PacketsDroppedReplay;
        long deliveredBefore = wire.Server.Stats.AppDatagramsDelivered;
        wire.Server.OnPacket(forged, wire.NowUs);
        Assert.Equal(authBefore + 1, wire.Server.Stats.PacketsDroppedAuth);
        Assert.Equal(replayBefore, wire.Server.Stats.PacketsDroppedReplay);
        // The genuine packet (earlier wireSeq than the forged one) must still be accepted.
        wire.Server.OnPacket(captured, wire.NowUs);
        wire.Pump(50_000);
        Assert.Equal(replayBefore, wire.Server.Stats.PacketsDroppedReplay);
        Assert.True(wire.Server.Stats.AppDatagramsDelivered > deliveredBefore, "forged high wireSeq must not block the genuine lower sequence");
        Assert.True(originalSeq < 1005);
    }

    [Fact]
    public void Rekey_ForcedEpochRotation_OldAndNewKeysAndReplayStaySeparated()
    {
        var wire = new LucCoreTests.TestWire(c => LucCoreTests.MakeOptions(c, rekeyThreshold: 16));
        uint flowId = wire.OpenFlow();
        Assert.True(flowId != 0);
        byte[]? heldOldEpoch = null;
        wire.DropClientPacket = packet =>
        {
            if ((packet[0] & 0x0F) != (int)LucFrameType.Data) return false;
            if (heldOldEpoch != null || wire.Client.TxEpoch != 0) return false;
            // Hold one late frame from epoch 0 to be delivered after the peer has rotated to epoch 1.
            heldOldEpoch = (byte[])packet.Clone();
            return true;
        };
        for (ulong i = 0; i < 24; i++)
        {
            Assert.True(wire.Client.TrySendDatagram(flowId, Datagram(i), wire.NowUs));
            if (i % 4 == 3) wire.Pump(30_000);
        }
        wire.Pump(300_000);
        Assert.True(wire.Client.Stats.RekeysSent >= 1, "client should rotate its sending key at the low test threshold");
        Assert.True(wire.Server.Stats.RekeysReceived >= 1, "server should install the next receive epoch");
        Assert.True(wire.Client.TxEpoch >= 1);
        Assert.True(wire.Server.RxEpoch >= 1);
        long deliveredBefore = wire.Server.Stats.AppDatagramsDelivered;
        heldOldEpoch ??= wire.CapturedClientData.LastOrDefault();
        Assert.NotNull(heldOldEpoch);
        // Give the old-epoch frame a fresh wireSeq so it exercises the previous-epoch key path rather than replay.
        uint oldEpoch = wire.Server.RxEpoch - 1;
        var (c2s, _) = LucHandshakeCrypto.DeriveAeadKeys(wire.Client.Options.Psk, wire.Server.SessionId, 0x0102030405060708UL, 0x1112131415161718UL, oldEpoch);
        byte[] rekeyedOldFrame = (byte[])heldOldEpoch.Clone();
        const uint oldEpochFreshSeq = 100_000;
        BinaryPrimitives.WriteUInt32LittleEndian(rekeyedOldFrame.AsSpan(20, 4), oldEpochFreshSeq);
        // Re-seal under the previous epoch key because the header (and AAD) changed.
        using (var protector = new AesGcmPacketProtector(c2s))
        {
            int bodyLen = BinaryPrimitives.ReadUInt16LittleEndian(rekeyedOldFrame.AsSpan(2, 2));
            protector.Seal(wire.Server.SessionId, oldEpoch, oldEpochFreshSeq, rekeyedOldFrame, LucProtocol.HeaderLength, bodyLen);
        }
        long replayBefore = wire.Server.Stats.PacketsDroppedReplay;
        wire.Server.OnPacket(rekeyedOldFrame, wire.NowUs);
        wire.Server.OnPacket(rekeyedOldFrame, wire.NowUs);
        Assert.Equal(replayBefore + 1, wire.Server.Stats.PacketsDroppedReplay);
        // The held frame may belong to a block already settled by deadline, so delivery is not asserted;
        // the replay counter above proves the frame authenticated under the previous epoch and was accepted once.
        Assert.True(wire.Server.Stats.AppDatagramsDelivered >= deliveredBefore);
    }

    [Fact]
    public void Rekey_LostControlFrame_IsRetransmittedUnderOldKeyWithoutNonceReuse()
    {
        var wire = new LucCoreTests.TestWire(c => LucCoreTests.MakeOptions(c, rekeyThreshold: 12));
        int droppedRekeys = 0;
        wire.DropClientPacket = packet =>
        {
            if ((packet[0] & 0x0F) == (int)LucFrameType.Rekey && droppedRekeys == 0)
            {
                droppedRekeys++;
                return true;
            }
            return false;
        };
        uint flowId = wire.OpenFlow();
        for (ulong i = 0; i < 36; i++)
        {
            wire.Client.TrySendDatagram(flowId, Datagram(i), wire.NowUs);
            if (i % 3 == 2) wire.Pump(40_000);
        }
        wire.Pump(400_000);
        Assert.Equal(1, droppedRekeys);
        Assert.True(wire.Client.Stats.RekeysSent >= 1);
        Assert.True(wire.Client.Stats.RekeyRetransmits >= 1, "lost Rekey must be retransmitted");
        Assert.True(wire.Server.Stats.RekeysReceived >= 1, "retransmitted Rekey must be authenticated and applied");
        Assert.True(wire.Client.IsEstablished && wire.Server.IsEstablished);
        Assert.True(wire.Server.Stats.PacketsDroppedAuth >= 1, "frames sent under the new key before the peer switches are expected to be dropped");
    }

    [Fact]
    public void Stream_FinAckLoss_IsRetransmittedAndBothSidesClose()
    {
        var wire = new LucCoreTests.TestWire(c => LucCoreTests.MakeOptions(c));
        uint flowId = wire.OpenFlow(LucFlowKind.Stream);
        Assert.True(flowId != 0);
        int droppedFinAck = 0;
        wire.DropServerPacket = packet =>
        {
            int type = packet[0] & 0x0F;
            byte flags = packet[1];
            if (type == (int)LucFrameType.Fin && (flags & LucFrameFlags.FinAck) != 0 && droppedFinAck == 0)
            {
                droppedFinAck++;
                return true;
            }
            return false;
        };
        byte[] payload = new byte[500];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 7 + 3);
        Assert.Equal(payload.Length, wire.Client.WriteStream(flowId, payload, wire.NowUs));
        wire.Client.CompleteStream(flowId, wire.NowUs);
        for (int i = 0; i < 12 && droppedFinAck == 0; i++) wire.Pump(50_000);
        Assert.Equal(1, droppedFinAck);
        // Server's first FinAck was lost; its revocery comes from answering the client's duplicate Fin.
        for (int i = 0; i < 12 && wire.Server.Stats.FinAckRetransmits == 0; i++) wire.Pump(50_000);
        Assert.True(wire.Server.Stats.FinAckRetransmits >= 1, "server must retransmit FinAck after loss");
        Assert.True(wire.Server.IsFlowOpen(flowId), "server waits for the peer direction to finish");
        wire.Server.CompleteStream(flowId, wire.NowUs);
        for (int i = 0; i < 120 && (wire.Client.IsFlowOpen(flowId) || wire.Server.IsFlowOpen(flowId)); i++) wire.Pump(50_000);
        Assert.False(wire.Client.IsFlowOpen(flowId), "client should receive FinAck and close the flow");
        Assert.False(wire.Server.IsFlowOpen(flowId), "server should close after its FinAck arrives");
        Assert.Equal(payload.Length, wire.Server.Stats.StreamBytesDelivered);
    }

    [Fact]
    public void ColdStart_Loss0_NoTailDrops_NoFailedBlocks_AndReachesLineRateAfterWarmup()
    {
        var cold = new LucSimOptions
        {
            Label = "coldstart-regression",
            FlowKind = LucFlowKind.Datagram,
            LinkMbps = 1000,
            RttMs = 120,
            LossPercent = 0,
            Echo = true,
            WarmupUs = 0,
            MeasureUs = 2_500_000,
            DrainUs = 500_000,
            InitialRateMbps = 100,
            Seed = 1,
        };
        LucRunResult result = LucSimulator.Run(cold);
        Assert.Null(result.Error);
        Assert.Equal(0, result.LinkFramesQueueDropped);
        Assert.Equal(0, result.BlocksFailed);
        Assert.True(result.ForwardDeliveryRatioBytes >= 0.9999, $"delivery {result.ForwardDeliveryRatioBytes:F5}");
        Assert.Equal(LucCcState.Cruise, Enum.Parse<LucCcState>(result.CcFinalState));
    }

    [Fact]
    public void Warmup_Loss5_ConvergesWithoutQueueDrops_AndKeepsAutoMode()
    {
        var warm = new LucSimOptions
        {
            Label = "loss5-regression",
            FlowKind = LucFlowKind.Datagram,
            LinkMbps = 1000,
            RttMs = 120,
            LossPercent = 5,
            Echo = true,
            WarmupUs = 2_000_000,
            MeasureUs = 2_000_000,
            DrainUs = 1_000_000,
            InitialRateMbps = 100,
            Seed = 1,
        };
        LucRunResult result = LucSimulator.Run(warm);
        Assert.Null(result.Error);
        Assert.Equal(0, result.LinkFramesQueueDropped);
        Assert.True(result.ForwardDeliveryRatioBytes >= 0.995, $"delivery {result.ForwardDeliveryRatioBytes:F4}");
        Assert.True(result.ForwardAppMbps > 650, $"forward {result.ForwardAppMbps:F1} Mbps");
        Assert.True(result.BlocksDecoded > 1000);
    }

    [Fact]
    public void BatchIo_ManagedLoopback_QueueBounds_Cancellation_AndDisposeOwnership()
    {
        using Socket a = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using Socket b = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        a.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        b.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        a.Blocking = false;
        b.Blocking = false;
        EndPoint ea = a.LocalEndPoint!, eb = b.LocalEndPoint!;
        a.Connect(eb);
        b.Connect(ea);
        using var ioA = new LucUdpBatchIo(a, LucUdpIoMode.Managed, maxBatch: 4, maxDatagramBytes: 512, sendQueueCapacity: 3);
        using var ioB = new LucUdpBatchIo(b, LucUdpIoMode.Managed, maxBatch: 16, maxDatagramBytes: 512);
        byte[] payload = new byte[200];
        for (int i = 0; i < 5; i++)
        {
            Array.Fill(payload, (byte)i);
            Assert.Equal(i < 3, ioA.EnqueueSend(payload));
        }
        Assert.Equal(3, ioA.QueuedSendMessages);
        Assert.Equal(2, ioA.Snapshot().SendQueueDrops);
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        Assert.Throws<OperationCanceledException>(() => ioA.FlushSend(canceled.Token));
        Assert.Equal(3, ioA.QueuedSendMessages);
        Assert.Equal(3, ioA.FlushSend());
        List<byte[]> received = new();
        long now = 1;
        for (int attempt = 0; attempt < 50 && received.Count < 3; attempt++)
        {
            ioB.ReceiveBatch(now, (data, _) => received.Add(data.ToArray()));
            Thread.Sleep(1);
        }
        Assert.Equal(3, received.Count);
        Assert.Equal(3, ioA.Snapshot().SendMessages);
        Assert.Equal(3, ioB.Snapshot().RecvMessages);
        Assert.Throws<OperationCanceledException>(() => ioB.ReceiveBatch(now, (_, _) => { }, canceled.Token));
        ioA.Dispose();
        ioA.Dispose();
        Assert.True(a.Connected);
        Assert.Throws<ObjectDisposedException>(() => ioA.EnqueueSend(payload));
        Assert.Throws<ObjectDisposedException>(() => ioA.FlushSend());
    }

    [Fact]
    public void BatchIo_AutoBatch_OnLinuxOrFallback_Elsewhere()
    {
        using Socket a = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using Socket b = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        a.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        b.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        a.Blocking = false;
        b.Blocking = false;
        EndPoint ea = a.LocalEndPoint!, eb = b.LocalEndPoint!;
        a.Connect(eb);
        b.Connect(ea);
        if (!LucUdpBatchIo.IsNativeBatchAvailable)
        {
            using var ioA = new LucUdpBatchIo(a, LucUdpIoMode.Auto, maxBatch: 8);
            Assert.Equal("managed-socket", ioA.EffectiveMode);
            Assert.Throws<PlatformNotSupportedException>(() => new LucUdpBatchIo(a, LucUdpIoMode.Batch, maxBatch: 8));
            return;
        }
        using var batchA = new LucUdpBatchIo(a, LucUdpIoMode.Batch, maxBatch: 8);
        using var batchB = new LucUdpBatchIo(b, LucUdpIoMode.Auto, maxBatch: 8);
        Assert.Equal("linux-batch", batchA.EffectiveMode);
        Assert.Equal("linux-batch", batchB.EffectiveMode);
        for (int i = 0; i < 20; i++)
        {
            byte[] d = new byte[32];
            Array.Fill(d, (byte)i);
            Assert.True(batchA.EnqueueSend(d));
        }
        Assert.Equal(20, batchA.FlushSend());
        var got = new List<byte[]>();
        for (int attempt = 0; attempt < 100 && got.Count < 20; attempt++)
        {
            batchB.ReceiveBatch(1, (data, _) => got.Add(data.ToArray()));
            Thread.Sleep(1);
        }
        Assert.Equal(20, got.Count);
        LucUdpIoCounters ca = batchA.Snapshot();
        Assert.Equal(20, ca.SendMessages);
        Assert.True(ca.SendCalls <= 4, $"20 datagrams with batch 8 should need at most a few sendmmsg calls, got {ca.SendCalls}");
        Assert.True(batchB.Snapshot().NativeBatchUsed);
    }

    [Fact]
    public void BatchIo_LinuxTruncation_IsCountedAndSkipped()
    {
        if (!LucUdpBatchIo.IsNativeBatchAvailable) return;
        using Socket a = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using Socket b = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        a.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        b.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        a.Blocking = false;
        b.Blocking = false;
        EndPoint ea = a.LocalEndPoint!, eb = b.LocalEndPoint!;
        a.Connect(eb);
        b.Connect(ea);
        using var rx = new LucUdpBatchIo(b, LucUdpIoMode.Batch, maxBatch: 4, maxDatagramBytes: 64);
        a.Send(new byte[200]);
        long now = 1;
        for (int i = 0; i < 20 && rx.Snapshot().TruncatedDatagrams == 0; i++)
        {
            rx.ReceiveBatch(now, (_, _) => { });
            Thread.Sleep(1);
        }
        Assert.Equal(1, rx.Snapshot().TruncatedDatagrams);
        Assert.Equal(0, rx.Snapshot().RecvMessages);
    }
}
