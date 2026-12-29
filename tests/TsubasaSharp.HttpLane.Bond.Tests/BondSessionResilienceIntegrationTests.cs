using TsubasaSharp.Session;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.HttpLane.Bond.Tests;

public sealed class BondSessionResilienceIntegrationTests
{
    [Fact]
    public async Task GapExpiry_SkipsLostPacket_RetransmitsUnitInNewPacket_ByteExact()
    {
        var clock = new ManualTimeProvider();
        var options = new BondCarrierOptions
        {
            LaneCount = 2,
            // The whole 64 KiB transfer queues behind the held packet, so the test window must hold all of it.
            InboundWindowPackets = 4096,
            InboundWindowBytes = 256 * 1024,
            GapExpiryMs = 500,
            RetireFailedLanes = false,
        };
        BondSessionHarness harness = await BondSessionHarness.CreateAsync(2, options, clock);
        try
        {
            (Ts1Flow clientFlow, Ts1Flow serverFlow) = await harness.OpenReliableFlowAsync();
            TestChildCarrier heldLane = harness.ClientChildren[0];
            heldLane.HoldNextDataDelivery();
            byte[] payload = TestPackets.Pattern(64 * 1024, salt: 141);
            Task write = BondSessionHarness.WriteAllAsync(clientFlow, payload);
            await heldLane.WaitForHeldDeliveryAsync().WaitAsync(TestWait.Timeout);
            byte[] heldBytes = heldLane.HeldDelivery!;
            DecodedPacket original = PacketCodec.Decode(heldBytes, harness.ClientBond.Mps);
            Assert.True(original.IsOk);
            DataReliableRecord[] originalUnits = original.Records.OfType<DataReliableRecord>().ToArray();
            Assert.NotEmpty(originalUnits);
            var originalKeys = originalUnits.Select(unit => (unit.FlowId, unit.UnitSeq)).ToHashSet();

            try
            {
                await TestWait.UntilAsync(
                    () => harness.ServerBond.ReorderedInboundPackets > 0 && harness.ServerBond.InboundBufferedPackets > 0,
                    "later packet is buffered behind the held packet");
            }
            catch (TimeoutException exception)
            {
                throw new TimeoutException(
                    $"{exception.Message}; heldSeq={original.PacketSeq}, buffered={harness.ServerBond.InboundBufferedPackets}, " +
                    $"reordered={harness.ServerBond.ReorderedInboundPackets}, maxBuffered={harness.ServerBond.MaxInboundBufferedPackets}, " +
                    $"clientSent=[{string.Join(",", harness.ClientChildren.Select(lane => lane.SentPackets.Count))}], " +
                    $"clientTx={harness.Client.GetCounter("tx_packets")}, clientDataSent={harness.Client.GetCounter("data_units_sent")}, " +
                    $"serverRx={harness.Server.GetCounter("rx_packets")}, serverReports={harness.Server.GetCounter("reports_sent")}, " +
                    $"clockArmed={clock.ArmedCount}, writeStatus={write.Status}");
            }
            Assert.Equal(0, harness.ServerBond.ExpiredGaps);
            Assert.True(clock.ArmedCount > 0, "a bounded gap timer is armed on the server bond");
            Assert.True(clock.FireNext(), "the manual server clock has an armed gap timer");
            await TestWait.UntilAsync(
                () => harness.ServerBond.ExpiredGaps >= 1
                    && harness.ServerBond.SkippedGapPackets >= 1
                    && harness.ServerBond.InboundBufferedPackets == 0,
                "the timer skips only the absent sequence and drains real buffered packets");

            heldLane.ReleaseHeldDelivery();
            await TestWait.UntilAsync(
                () => harness.ServerBond.LateDuplicatePackets >= 1,
                "the late original is ignored after its sequence was skipped");
            byte[] received = await BondSessionHarness.ReadExactAsync(serverFlow, payload.Length);
            await write.WaitAsync(TestWait.Timeout);
            Assert.Equal(payload, received);
            await TestWait.UntilAsync(
                () => harness.Client.GetCounter("data_units_retransmitted") > 0,
                "TS1 retransmits a reliable unit into a newly encoded packet");
            Assert.Equal(0, harness.ServerBond.RetiredLaneCount);

            // The original encoded packet was sent exactly once and never replayed by the bond.
            byte[][] allSent = harness.ClientChildren.SelectMany(lane => lane.SentPackets).ToArray();
            Assert.Equal(1, allSent.Count(packet => packet.AsSpan().SequenceEqual(heldBytes)));
            DecodedPacket[] repacked = allSent
                .Where(packet => !packet.AsSpan().SequenceEqual(heldBytes))
                .Select(packet => PacketCodec.Decode(packet, harness.ClientBond.Mps))
                .Where(decoded => decoded.IsOk && decoded.PacketSeq != original.PacketSeq)
                .Where(decoded => decoded.Records.OfType<DataReliableRecord>()
                    .Any(record => originalKeys.Contains((record.FlowId, record.UnitSeq))))
                .ToArray();
            Assert.NotEmpty(repacked);
            Assert.All(repacked, decoded => Assert.NotEqual(original.PacketSeq, decoded.PacketSeq));
            Assert.Contains(repacked, decoded => decoded.Records.OfType<DataReliableRecord>()
                .Any(record => record.Retransmit && originalKeys.Contains((record.FlowId, record.UnitSeq))));

            await BondSessionHarness.CloseFlowGracefullyAsync(clientFlow, serverFlow);
            Assert.All(harness.ClientFactories, factory => Assert.Equal(1, factory.ConnectCalls));
            Assert.Equal(2, harness.ClientFactories.Sum(factory => factory.ConnectCalls));
            Assert.Equal(0, harness.Client.GetCounter("carrier_closed"));
            Assert.Equal(0, harness.Server.GetCounter("carrier_closed"));
        }
        finally
        {
            await harness.DisposeAsync();
        }

        Assert.All(harness.ClientChildren, lane => Assert.Equal(1, lane.DisposeCalls));
        Assert.All(harness.ServerChildren, lane => Assert.Equal(1, lane.DisposeCalls));
    }

    [Fact]
    public async Task RetireFailedLane_KeepsFlowAndBothDirectionsOnRemainingLane_ThenLastLaneCloses()
    {
        var options = new BondCarrierOptions
        {
            LaneCount = 2,
            InboundWindowPackets = 64,
            InboundWindowBytes = 1024 * 1024,
            GapExpiryMs = 100,
            RetireFailedLanes = true,
        };
        BondSessionHarness harness = await BondSessionHarness.CreateAsync(2, options);
        try
        {
            (Ts1Flow clientFlow, Ts1Flow serverFlow) = await harness.OpenReliableFlowAsync();
            byte[] warmup = TestPackets.Pattern(24 * 1024, salt: 151);
            Task warmupWrite = BondSessionHarness.WriteAllAsync(clientFlow, warmup);
            Assert.Equal(warmup, await BondSessionHarness.ReadExactAsync(serverFlow, warmup.Length));
            await warmupWrite.WaitAsync(TestWait.Timeout);

            harness.ClientChildren[0].SimulateClose(Ts1CarrierCloseReason.TransportFailure, "synthetic lane failure");
            harness.ServerChildren[0].SimulateClose(Ts1CarrierCloseReason.TransportFailure, "synthetic lane failure");
            await TestWait.UntilAsync(
                () => harness.ClientBond.RetiredLaneCount == 1 && harness.ServerBond.RetiredLaneCount == 1,
                "each bond retires only its failed lane");
            await TestWait.UntilAsync(
                () => harness.ClientChildren[0].AbortCalls == 1
                    && harness.ClientChildren[0].DisposeCalls == 1
                    && harness.ServerChildren[0].AbortCalls == 1
                    && harness.ServerChildren[0].DisposeCalls == 1,
                "the retired child is aborted and disposed once");
            Assert.False(harness.Client.IsClosed);
            Assert.False(harness.Server.IsClosed);
            Assert.Equal(0, harness.Client.GetCounter("carrier_closed"));
            Assert.Equal(0, harness.Server.GetCounter("carrier_closed"));
            Assert.Equal(0, harness.ClientChildren[1].DisposeCalls);
            Assert.Equal(0, harness.ServerChildren[1].DisposeCalls);

            byte[] afterFailure = TestPackets.Pattern(96 * 1024, salt: 157);
            Task write = BondSessionHarness.WriteAllAsync(clientFlow, afterFailure);
            Assert.Equal(afterFailure, await BondSessionHarness.ReadExactAsync(serverFlow, afterFailure.Length));
            await write.WaitAsync(TestWait.Timeout);

            byte[] reverse = TestPackets.Pattern(48 * 1024, salt: 163);
            Task reverseWrite = BondSessionHarness.WriteAllAsync(serverFlow, reverse);
            Assert.Equal(reverse, await BondSessionHarness.ReadExactAsync(clientFlow, reverse.Length));
            await reverseWrite.WaitAsync(TestWait.Timeout);
            Assert.False(harness.Client.IsClosed);
            Assert.False(harness.Server.IsClosed);
            Assert.All(harness.ClientFactories, factory => Assert.Equal(1, factory.ConnectCalls));
            Assert.Equal(2, harness.ClientFactories.Sum(factory => factory.ConnectCalls));
            Assert.Equal(1, harness.ClientChildren[1].AttachCalls);
            Assert.Equal(1, harness.ServerChildren[1].AttachCalls);
            Assert.Equal(1, harness.ClientBond.RetiredLaneCount);
            Assert.Equal(1, harness.ServerBond.RetiredLaneCount);

            harness.ClientChildren[1].SimulateClose(Ts1CarrierCloseReason.TransportFailure, "synthetic final lane failure");
            harness.ServerChildren[1].SimulateClose(Ts1CarrierCloseReason.TransportFailure, "synthetic final lane failure");
            await TestWait.UntilAsync(
                () => harness.Client.IsClosed
                    && harness.Server.IsClosed
                    && harness.Client.GetCounter("carrier_closed") > 0
                    && harness.Server.GetCounter("carrier_closed") > 0,
                "the last lane closes each TS1 session");
            await clientFlow.WaitUntilClosedAsync().WaitAsync(TestWait.Timeout);
            await serverFlow.WaitUntilClosedAsync().WaitAsync(TestWait.Timeout);
            Assert.False(clientFlow.ClosedNormally);
            Assert.False(serverFlow.ClosedNormally);
            Assert.Equal(Ts1CarrierSendResult.Closed, await harness.ClientBond.SendPacketAsync(TestPackets.Synthetic(0)));
            await TestWait.UntilAsync(
                () => harness.ClientChildren[1].DisposeCalls == 1 && harness.ServerChildren[1].DisposeCalls == 1,
                "last-lane failure disposes the remaining children");
            Assert.Equal(1, harness.ClientBond.RetiredLaneCount);
            Assert.Equal(1, harness.ServerBond.RetiredLaneCount);
            Assert.All(harness.ClientFactories, factory => Assert.Equal(1, factory.ConnectCalls));
        }
        finally
        {
            await harness.DisposeAsync();
        }

        Assert.All(harness.ClientChildren, lane => Assert.Equal(1, lane.DisposeCalls));
        Assert.All(harness.ServerChildren, lane => Assert.Equal(1, lane.DisposeCalls));
    }
}
