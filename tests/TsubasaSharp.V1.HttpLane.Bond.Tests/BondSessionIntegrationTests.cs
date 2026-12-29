using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.V1.HttpLane.Bond.Tests;

public sealed class BondSessionIntegrationTests
{
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(8)]
    public async Task BondSession_OpenAccept_ReliableBytes_Reports_AndClose(int laneCount)
    {
        BondSessionHarness harness = await BondSessionHarness.CreateAsync(laneCount);
        try
        {
            (Ts1Flow clientFlow, Ts1Flow serverFlow) = await harness.OpenReliableFlowAsync();
            byte[] payload = TestPackets.Pattern(96 * 1024, salt: 31 + laneCount);
            Task write = BondSessionHarness.WriteAllAsync(clientFlow, payload);
            byte[] received = await BondSessionHarness.ReadExactAsync(serverFlow, payload.Length);
            await write.WaitAsync(TestWait.Timeout);
            Assert.Equal(payload, received);
            Assert.True(await clientFlow.WriteAsync(new byte[] { 0xA5, 0x5A }) == 2);
            Assert.Equal(new byte[] { 0xA5, 0x5A }, await BondSessionHarness.ReadExactAsync(serverFlow, 2));

            await TestWait.UntilAsync(
                () => harness.Server.GetCounter("reports_sent") > 0 && harness.Client.GetCounter("reports_applied") > 0,
                "TS1 reports traverse the bond and are applied");
            await BondSessionHarness.CloseFlowGracefullyAsync(clientFlow, serverFlow);
            Assert.True(harness.Client.GetCounter("tx_packets") > 0);
            Assert.True(harness.Server.GetCounter("rx_packets") > 0);
            Assert.All(harness.ClientChildren, lane => Assert.True(lane.SendCount > 0));
            Assert.True(harness.ServerChildren.Sum(lane => lane.SendCount) > 0);
            Assert.All(harness.ClientFactories, factory => Assert.Equal(1, factory.ConnectCalls));
            Assert.Equal(laneCount, harness.ClientFactories.Sum(factory => factory.ConnectCalls));
            Assert.All(harness.ClientChildren, lane => Assert.Equal(1, lane.AttachCalls));
            Assert.All(harness.ServerChildren, lane => Assert.Equal(1, lane.AttachCalls));
        }
        finally
        {
            await harness.DisposeAsync();
        }

        Assert.All(harness.ClientChildren, lane => Assert.Equal(1, lane.DisposeCalls));
        Assert.All(harness.ServerChildren, lane => Assert.Equal(1, lane.DisposeCalls));
        Assert.All(harness.ClientFactories, factory => Assert.Equal(1, factory.ConnectCalls));
    }

    [Fact]
    public async Task BondSession_FourLanes_ReorderedCrossLanePackets_ReassembleBeforeSession()
    {
        BondSessionHarness harness = await BondSessionHarness.CreateAsync(4);
        try
        {
            (Ts1Flow clientFlow, Ts1Flow serverFlow) = await harness.OpenReliableFlowAsync();
            TestChildCarrier heldLane = harness.ClientChildren[0];
            heldLane.HoldNextDelivery();
            long reorderedBefore = harness.ServerBond.ReorderedInboundPackets;
            // One lane is held; keep the payload below the 64-packet inbound window so this
            // test observes bounded reordering rather than deliberately overflowing it.
            byte[] payload = TestPackets.Pattern(24 * 1024, salt: 91);
            Task write = BondSessionHarness.WriteAllAsync(clientFlow, payload);
            await heldLane.WaitForHeldDeliveryAsync().WaitAsync(TestWait.Timeout);
            await TestWait.UntilAsync(
                () => harness.ServerBond.ReorderedInboundPackets > reorderedBefore
                    && harness.ServerBond.InboundBufferedPackets > 0,
                $"later packets from other lanes buffered behind the held packet (baseline reorder={reorderedBefore})");
            Assert.True(harness.ServerBond.InboundBufferedPackets > 0,
                $"reorder before={reorderedBefore}, now={harness.ServerBond.ReorderedInboundPackets}, buffered={harness.ServerBond.InboundBufferedPackets}");
            Assert.True(harness.ServerBond.MaxInboundBufferedPackets >= 1);

            heldLane.ReleaseHeldDelivery();
            byte[] received = await BondSessionHarness.ReadExactAsync(serverFlow, payload.Length);
            await write.WaitAsync(TestWait.Timeout);
            Assert.Equal(payload, received);
            await TestWait.UntilAsync(
                () => harness.Server.GetCounter("reports_sent") > 0 && harness.Client.GetCounter("reports_applied") > 0,
                "reports complete after reordered delivery");
            await BondSessionHarness.CloseFlowGracefullyAsync(clientFlow, serverFlow);
            Assert.Equal(0, harness.ServerBond.InboundBufferedPackets);
            Assert.True(harness.ServerBond.ReorderedInboundPackets > reorderedBefore);
            Assert.Equal(8, harness.ClientChildren.Concat(harness.ServerChildren).Sum(lane => lane.AttachCalls));
            Assert.All(harness.ClientFactories, factory => Assert.Equal(1, factory.ConnectCalls));
        }
        finally
        {
            await harness.DisposeAsync();
        }

        Assert.All(harness.ClientChildren, lane => Assert.Equal(1, lane.DisposeCalls));
        Assert.All(harness.ServerChildren, lane => Assert.Equal(1, lane.DisposeCalls));
    }

    [Fact]
    public async Task BondSession_OneLaneDeath_FailsWholeSession_AndDoesNotReconnect()
    {
        BondSessionHarness harness = await BondSessionHarness.CreateAsync(2);
        try
        {
            (Ts1Flow clientFlow, Ts1Flow serverFlow) = await harness.OpenReliableFlowAsync();
            byte[] payload = TestPackets.Pattern(32 * 1024, salt: 12);
            Task write = BondSessionHarness.WriteAllAsync(clientFlow, payload);
            byte[] received = await BondSessionHarness.ReadExactAsync(serverFlow, payload.Length);
            await write.WaitAsync(TestWait.Timeout);
            Assert.Equal(payload, received);

            harness.ClientChildren[1].SimulateClose(
                Ts1CarrierCloseReason.TransportFailure, "injected client lane death");
            await TestWait.UntilAsync(
                () => harness.Client.GetCounter("carrier_closed") > 0 && harness.Client.IsClosed,
                "whole TS1 session closes when one bonded lane dies");
            await clientFlow.WaitUntilClosedAsync().WaitAsync(TestWait.Timeout);
            Assert.False(clientFlow.ClosedNormally);
            Assert.Equal(0, harness.ClientBond.GetTxAllowanceBytes());
            await TestWait.UntilAsync(
                () => harness.ClientChildren.All(lane => lane.DisposeCalls == 1),
                "every client lane disposed after one lane dies");
            Assert.All(harness.ClientFactories, factory => Assert.Equal(1, factory.ConnectCalls));
            Assert.Equal(Ts1CarrierSendResult.Closed, await harness.ClientBond.SendPacketAsync(TestPackets.Synthetic(0)));
        }
        finally
        {
            await harness.DisposeAsync();
        }

        Assert.All(harness.ClientChildren, lane => Assert.Equal(1, lane.DisposeCalls));
        Assert.All(harness.ServerChildren, lane => Assert.Equal(1, lane.DisposeCalls));
    }

}
