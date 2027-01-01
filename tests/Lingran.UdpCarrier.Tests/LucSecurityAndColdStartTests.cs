using System.Buffers.Binary;
using System.Diagnostics;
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
        Assert.True(wire.Server.Stats.RekeyAcksSent >= 1, "receiver must acknowledge the installed epoch");
        Assert.True(wire.Client.Stats.RekeyAcksReceived >= 1, "sender must observe RekeyAck and release the old key");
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

    [Fact]
    public void Defaults_CoreSimulatorAndLoopback_AgreeOnConservativeStartup()
    {
        var core = new LucCarrierOptions { Psk = new byte[16] };
        core.Validate();
        Assert.Equal(100, core.InitialRateMbps);
        Assert.Equal(1.12, core.StartupGain);
        var sim = new LucSimOptions();
        Assert.Equal(100, sim.InitialRateMbps);
        Assert.Equal(1.12, sim.StartupGain);
        var loop = new LucLoopbackOptions();
        Assert.Equal(100, loop.InitialRateMbps);
        Assert.Equal(1.12, loop.StartupGain);
    }

    [Fact]
    public void IdleTimeout_ForgedPackets_CannotRefresh_ButGenuineAuthenticatedFramesDo()
    {
        var wire = new LucCoreTests.TestWire(c => LucCoreTests.MakeOptions(c, idleTimeoutUs: 200_000, pingIntervalUs: 60_000_000));
        uint flowId = wire.OpenFlow();
        Assert.NotEqual(0U, flowId);
        long deliveredBefore = wire.Server.Stats.AppDatagramsDelivered;
        for (int i = 0; i < 40 && wire.Server.Stats.AppDatagramsDelivered == deliveredBefore; i++)
        {
            wire.Client.TrySendDatagram(flowId, Datagram(1), wire.NowUs);
            wire.Pump(20_000);
        }
        Assert.True(wire.Server.Stats.AppDatagramsDelivered > deliveredBefore);
        long baseUs = wire.NowUs;
        byte[] forgedBadTag = new byte[LucProtocol.HeaderLength + 16 + LucProtocol.AeadTagLength];
        LucFrameHeader.WriteHeader(forgedBadTag, LucFrameType.Data, 0, 16, wire.Server.SessionId, flowId, 0, 0, 0xF0000000U);
        byte[] forgedWrongSession = (byte[])forgedBadTag.Clone();
        LucFrameHeader.WriteHeader(forgedWrongSession, LucFrameType.Data, 0, 16, wire.Server.SessionId ^ 0x00FFFFFFU, flowId, 0, 0, 0xF0000001U);
        long authBefore = wire.Server.Stats.PacketsDroppedAuth;
        long sessionBefore = wire.Server.Stats.PacketsDroppedSession;
        for (long t = 50_000; t <= 450_000; t += 50_000)
        {
            wire.Server.OnPacket(forgedBadTag, baseUs + t);
            wire.Server.OnPacket(forgedWrongSession, baseUs + t);
            wire.Server.Tick(baseUs + t);
        }
        Assert.True(wire.Server.Stats.PacketsDroppedAuth > authBefore);
        Assert.True(wire.Server.Stats.PacketsDroppedSession > sessionBefore);
        Assert.Equal(1, wire.Server.Stats.IdleTimeouts);
        Assert.True(wire.Server.IsDead && !wire.Server.IsEstablished);
        Assert.Contains("idle timeout", wire.Server.FailureReason);

        var live = new LucCoreTests.TestWire(c => LucCoreTests.MakeOptions(c, idleTimeoutUs: 200_000, pingIntervalUs: 60_000_000));
        uint liveFlow = live.OpenFlow();
        Assert.NotEqual(0U, liveFlow);
        for (int i = 0; i < 14; i++)
        {
            live.Client.TrySendDatagram(liveFlow, Datagram((ulong)(100 + i)), live.NowUs);
            live.Pump(80_000);
            Assert.False(live.Server.IsDead, $"server died at step {i}: {live.Server.FailureReason}");
            Assert.True(live.Server.IsEstablished);
        }
        Assert.Equal(0, live.Server.Stats.IdleTimeouts);
        Assert.True(live.Server.Stats.AppDatagramsDelivered >= 12);
    }

    [Fact]
    public void Rekey_LostForMoreThanTwoSeconds_RetransmitsUntilAckAndRecovers()
    {
        var wire = new LucCoreTests.TestWire(c => LucCoreTests.MakeOptions(c, rekeyThreshold: 16));
        uint flowId = wire.OpenFlow();
        Assert.NotEqual(0U, flowId);
        long firstRekeyDropUs = -1;
        int droppedRekeys = 0;
        wire.DropClientPacket = packet =>
        {
            if ((packet[0] & 0x0F) != (int)LucFrameType.Rekey || (packet[1] & LucFrameFlags.RekeyAck) != 0) return false;
            if (firstRekeyDropUs < 0) firstRekeyDropUs = wire.NowUs;
            if (wire.NowUs < firstRekeyDropUs + 3_200_000)
            {
                droppedRekeys++;
                return true;
            }
            return false;
        };
        for (ulong i = 0; i < 60 && wire.Client.TxEpoch == 0; i++)
        {
            wire.Client.TrySendDatagram(flowId, Datagram(1000 + i), wire.NowUs);
            wire.Pump(20_000);
        }
        Assert.Equal(1U, wire.Client.TxEpoch);
        Assert.True(droppedRekeys >= 1);
        wire.Pump(2_500_000);
        Assert.True(droppedRekeys >= 100, $"dropped {droppedRekeys} Rekey frames");
        Assert.True(wire.Client.Stats.RekeyRetransmits >= 100, $"retransmits {wire.Client.Stats.RekeyRetransmits}");
        Assert.Equal(0U, wire.Server.RxEpoch);
        Assert.True(wire.Client.IsEstablished && wire.Server.IsEstablished);
        Assert.Equal(0, wire.Client.Stats.RekeyAcksReceived);
        wire.Pump(1_200_000);
        Assert.True(wire.Server.RxEpoch >= 1);
        Assert.True(wire.Client.Stats.RekeyAcksReceived >= 1, "sender must observe RekeyAck and release the old key");
        Assert.True(wire.Client.IsEstablished && wire.Server.IsEstablished);
        long deliveredBefore = wire.Server.Stats.AppDatagramsDelivered;
        for (int i = 0; i < 60 && wire.Server.Stats.AppDatagramsDelivered == deliveredBefore; i++)
        {
            wire.Client.TrySendDatagram(flowId, Datagram(9000 + (ulong)i), wire.NowUs);
            wire.Pump(20_000);
        }
        Assert.True(wire.Server.Stats.AppDatagramsDelivered > deliveredBefore, "datagrams must flow again after recovered rotation");
    }

    [Fact]
    public void Rekey_AckLostBeyondRxGrace_RetransmittedRekeyRefreshesGraceAndRecovers()
    {
        var wire = new LucCoreTests.TestWire(c => LucCoreTests.MakeOptions(c, rekeyThreshold: 16));
        uint flowId = wire.OpenFlow();
        Assert.NotEqual(0U, flowId);
        long ackDropUntilUs = -1;
        int droppedAcks = 0;
        wire.DropServerPacket = packet =>
        {
            if ((packet[0] & 0x0F) != (int)LucFrameType.Rekey || (packet[1] & LucFrameFlags.RekeyAck) == 0) return false;
            if (ackDropUntilUs < 0) ackDropUntilUs = wire.NowUs + 4_500_000;
            if (wire.NowUs < ackDropUntilUs)
            {
                droppedAcks++;
                return true;
            }
            return false;
        };
        for (ulong i = 0; i < 60 && wire.Client.TxEpoch == 0; i++)
        {
            wire.Client.TrySendDatagram(flowId, Datagram(2000 + i), wire.NowUs);
            wire.Pump(20_000);
        }
        Assert.Equal(1U, wire.Client.TxEpoch);
        Assert.True(droppedAcks >= 1);
        wire.Pump(2_500_000);
        Assert.True(wire.Server.RxEpoch >= 1);
        Assert.Equal(0, wire.Client.Stats.RekeyAcksReceived);
        Assert.True(wire.Client.Stats.RekeyRetransmits >= 100);
        wire.Pump(2_500_000);
        Assert.True(droppedAcks >= 200, $"dropped {droppedAcks} RekeyAck frames");
        Assert.True(wire.Client.Stats.RekeyAcksReceived >= 1, "a later RekeyAck must be accepted after the drop window");
        Assert.True(wire.Server.Stats.RekeyAcksSent >= 1);
        Assert.True(wire.Client.IsEstablished && wire.Server.IsEstablished);
        long deliveredBefore = wire.Server.Stats.AppDatagramsDelivered;
        for (int i = 0; i < 60 && wire.Server.Stats.AppDatagramsDelivered == deliveredBefore; i++)
        {
            wire.Client.TrySendDatagram(flowId, Datagram(8000 + (ulong)i), wire.NowUs);
            wire.Pump(20_000);
        }
        Assert.True(wire.Server.Stats.AppDatagramsDelivered > deliveredBefore);
    }

    [Fact]
    public void EpochCeilings_FailClosed_InsteadOfWrapping()
    {
        var wire = new LucCoreTests.TestWire(c => LucCoreTests.MakeOptions(c));
        uint flowId = wire.OpenFlow();
        Assert.NotEqual(0U, flowId);
        wire.Server.ForceEpochStateForTest(0, uint.MaxValue);
        (byte[] c2s, _) = LucHandshakeCrypto.DeriveAeadKeys(wire.Server.Options.Psk, wire.Server.SessionId, 0x0102030405060708UL, 0x1112131415161718UL, uint.MaxValue);
        const int bodyLen = 4;
        int total = LucProtocol.HeaderLength + bodyLen + LucProtocol.AeadTagLength;
        byte[] packet = new byte[total];
        const uint testWireSeq = 77;
        LucFrameHeader.WriteHeader(packet, LucFrameType.Rekey, 0, bodyLen, wire.Server.SessionId, 0, 0, 0, testWireSeq);
        LucWire.WriteU32(packet.AsSpan(LucProtocol.HeaderLength, bodyLen), 0, 0);
        using (var protector = new AesGcmPacketProtector(c2s))
            protector.Seal(wire.Server.SessionId, uint.MaxValue, testWireSeq, packet, LucProtocol.HeaderLength, bodyLen);
        long malformedBefore = wire.Server.Stats.PacketsMalformed;
        long rekeysBefore = wire.Server.Stats.RekeysReceived;
        wire.Server.OnPacket(packet, wire.NowUs);
        Assert.Equal(uint.MaxValue, wire.Server.RxEpoch);
        Assert.Equal(malformedBefore + 1, wire.Server.Stats.PacketsMalformed);
        Assert.Equal(rekeysBefore, wire.Server.Stats.RekeysReceived);

        var txWire = new LucCoreTests.TestWire(c => LucCoreTests.MakeOptions(c, rekeyThreshold: 8));
        uint txFlow = txWire.OpenFlow();
        txWire.Client.ForceEpochStateForTest(uint.MaxValue, 0, txWireSeq: 100, txEpochStartWireSeq: 92);
        txWire.Client.TrySendDatagram(txFlow, Datagram(1), txWire.NowUs);
        txWire.Client.Tick(txWire.NowUs + 10_000);
        Assert.True(txWire.Client.IsDead);
        Assert.Contains("rekey epoch exhausted", txWire.Client.FailureReason);
    }

    [Fact]
    public void BatchIo_BlockingSocket_IsRejectedBeforeAnyIo()
    {
        using Socket a = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using Socket b = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        a.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        b.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        EndPoint ea = a.LocalEndPoint!, eb = b.LocalEndPoint!;
        a.Connect(eb);
        b.Connect(ea);
        Assert.True(a.Blocking);
        ArgumentException ex = Assert.Throws<ArgumentException>(() => new LucUdpBatchIo(a, LucUdpIoMode.Managed, maxBatch: 4));
        Assert.Contains("non-blocking", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(a.Blocking, "constructor must reject, not silently mutate, a blocking socket");
        a.Send(new byte[] { 1, 2, 3 });
        byte[] buf = new byte[16];
        b.ReceiveTimeout = 1000;
        Assert.Equal(3, b.Receive(buf));
    }

    [Theory]
    [InlineData(SocketError.Interrupted)]
    [InlineData(SocketError.ConnectionReset)]
    public void BatchIo_ManagedRetries_AreBoundedAndCancellationAware(SocketError injected)
    {
        using Socket a = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using Socket b = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        a.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        b.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        EndPoint ea = a.LocalEndPoint!, eb = b.LocalEndPoint!;
        a.Connect(eb);
        b.Connect(ea);
        a.Blocking = false;
        b.Blocking = false;
        int sendAttempts = 0;
        using (var io = new LucUdpBatchIo(a, LucUdpIoMode.Managed, 4, 512, 16,
            (buffer, offset, count, flags) => { sendAttempts++; throw new SocketException((int)injected); },
            (buffer, offset, count, flags) => { throw new NotSupportedException(); }))
        {
            for (int i = 0; i < 9; i++) Assert.True(io.EnqueueSend(new byte[10]));
            Assert.Throws<IOException>(() => io.FlushSend());
            Assert.Equal(9, sendAttempts);
            // ConnectionReset advances/drops one datagram per caught error; Interrupted keeps all queued.
            Assert.Equal(injected == SocketError.ConnectionReset ? 1 : 9, io.QueuedSendMessages);
        }
        int cancelSendAttempts = 0;
        using (var cts = new CancellationTokenSource())
        using (var io = new LucUdpBatchIo(a, LucUdpIoMode.Managed, 4, 512, 8,
            (buffer, offset, count, flags) => { if (++cancelSendAttempts == 3) cts.Cancel(); throw new SocketException((int)injected); },
            (buffer, offset, count, flags) => { throw new NotSupportedException(); }))
        {
            for (int i = 0; i < 3; i++) Assert.True(io.EnqueueSend(new byte[10]));
            Assert.Throws<OperationCanceledException>(() => io.FlushSend(cts.Token));
            Assert.Equal(3, cancelSendAttempts);
        }
        int recvAttempts = 0;
        using (var io = new LucUdpBatchIo(b, LucUdpIoMode.Managed, 4, 512, 4,
            (buffer, offset, count, flags) => { throw new NotSupportedException(); },
            (buffer, offset, count, flags) => { recvAttempts++; throw new SocketException((int)injected); }))
        {
            Assert.Throws<IOException>(() => io.ReceiveBatch(1, (_, _) => { }));
            Assert.Equal(9, recvAttempts);
        }
        int cancelRecvAttempts = 0;
        using (var cts = new CancellationTokenSource())
        using (var io = new LucUdpBatchIo(b, LucUdpIoMode.Managed, 4, 512, 4,
            (buffer, offset, count, flags) => { throw new NotSupportedException(); },
            (buffer, offset, count, flags) => { if (++cancelRecvAttempts == 3) cts.Cancel(); throw new SocketException((int)injected); }))
        {
            Assert.Throws<OperationCanceledException>(() => io.ReceiveBatch(1, (_, _) => { }, cts.Token));
            Assert.Equal(3, cancelRecvAttempts);
        }
    }

    [Fact]
    public void BatchIo_ManagedSteadyState_DoesNotAllocatePerSendReceive()
    {
        using Socket a = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using Socket b = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        a.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        b.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        a.Blocking = false;
        b.Blocking = false;
        a.Connect(b.LocalEndPoint!);
        b.Connect(a.LocalEndPoint!);
        using var ioA = new LucUdpBatchIo(a, LucUdpIoMode.Managed, maxBatch: 8, maxDatagramBytes: 512);
        using var ioB = new LucUdpBatchIo(b, LucUdpIoMode.Managed, maxBatch: 16, maxDatagramBytes: 512);
        byte[] payload = new byte[200];
        int received = 0;
        LucDatagramHandler handler = (data, _) => { if (data.Length == 200) received++; };
        // No xUnit assert calls inside Round: xUnit's own Assert helpers allocate, which would
        // be attributed to the I/O path being measured.
        bool Round()
        {
            for (int i = 0; i < 8; i++)
            {
                payload[0] = (byte)i;
                if (!ioA.EnqueueSend(payload)) return false;
            }
            long deadline = Stopwatch.GetTimestamp() + Stopwatch.Frequency;
            int sent = 0;
            received = 0;
            while ((sent < 8 || received < 8) && Stopwatch.GetTimestamp() < deadline)
            {
                sent += ioA.FlushSend();
                received += ioB.ReceiveBatch(1, handler);
            }
            return sent == 8 && received == 8 && ioB.ReceiveBatch(1, handler) == 0;
        }
        for (int i = 0; i < 64; i++) Assert.True(Round());
        long before = GC.GetAllocatedBytesForCurrentThread();
        bool ok = true;
        for (int i = 0; i < 128; i++) ok &= Round();
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(ok, "every measured round must deliver all 8 datagrams and finish with an empty poll");
        // 1024 datagrams each way plus empty polls. Method-group conversions of Socket.Send /
        // Socket.Receive inside the hot loops used to allocate one delegate per call (>128 KiB
        // here); steady-state managed I/O must not allocate per datagram.
        Assert.True(allocated < 16 * 1024, $"managed batch I/O allocated {allocated} bytes for 1024 datagrams each way");
    }
}
