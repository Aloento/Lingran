using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.HttpLane.Bond.Tests;

/// <summary>Bounded concurrency regressions for retirement and idempotent teardown; no real transport is involved.</summary>
public sealed class BondCarrierConcurrencyTests
{
    private static BondCarrierOptions RetiringEight() => new()
    {
        LaneCount = 8,
        InboundWindowPackets = 64,
        InboundWindowBytes = 16 * 1024,
        GapExpiryMs = 60_000,
        RetireFailedLanes = true,
    };

    [Fact]
    public async Task ConcurrentTransportClosures_SendsDeliveriesAndDispose_AreIdempotentAndBounded()
    {
        for (int iteration = 0; iteration < 30; iteration++)
        {
            TestChildCarrier[] lanes = Enumerable.Range(0, 8)
                .Select(_ => new TestChildCarrier(mps: 256) { AutoRelease = true }).ToArray();
            await using var bond = new BondCarrierConnection(lanes, RetiringEight());
            var observer = new RecordingObserver();
            bond.Attach(observer);
            using var start = new ManualResetEventSlim(false);

            Task[] closures = Enumerable.Range(0, lanes.Length).Select(index => Task.Run(() =>
            {
                start.Wait();
                lanes[index].SimulateClose(Ts1CarrierCloseReason.TransportFailure, "concurrent synthetic lane loss");
            })).ToArray();
            Task[] disposals = Enumerable.Range(0, 2).Select(_ => Task.Run(async () =>
            {
                start.Wait();
                await bond.DisposeAsync().ConfigureAwait(false);
            })).ToArray();
            Task[] sends = Enumerable.Range(0, 8).Select(index => Task.Run(async () =>
            {
                start.Wait();
                try
                {
                    Ts1CarrierSendResult result = await bond.SendPacketAsync(
                        TestPackets.Synthetic((uint)index, fill: (byte)index, length: 64)).ConfigureAwait(false);
                    Assert.True(result is Ts1CarrierSendResult.Accepted or Ts1CarrierSendResult.Closed);
                }
                catch (InvalidOperationException error) when (error.Message.Contains("no lane allowance", StringComparison.Ordinal))
                {
                    // A terminal bond racing these senders may expose no selectable lane; that is not a protocol fault.
                }
            })).ToArray();
            Task[] deliveries = Enumerable.Range(0, 4).Select(range => Task.Run(() =>
            {
                start.Wait();
                for (int offset = 0; offset < 8; offset++)
                {
                    int sequence = range * 8 + offset;
                    lanes[(sequence + range) % lanes.Length].DeliverToObserver(
                        TestPackets.Synthetic((uint)sequence, fill: (byte)sequence, length: 16));
                }
            })).ToArray();

            start.Set();
            Task all = Task.WhenAll(closures.Concat(disposals).Concat(sends).Concat(deliveries));
            await all.WaitAsync(TestWait.Timeout);
            await TestWait.UntilAsync(() => observer.Closures.Length == 1, "exactly one bond closure under concurrent retire/dispose");
            Assert.True(observer.Closures[0].Reason is Ts1CarrierCloseReason.LocalClose or Ts1CarrierCloseReason.TransportFailure);
            Assert.All(lanes, lane =>
            {
                Assert.Equal(1, lane.AbortCalls);
                Assert.Equal(1, lane.DisposeCalls);
            });
            Assert.Equal(0, observer.PacketsAfterClose);
            Assert.Equal(0, bond.InboundBufferedPackets);
            Assert.Equal(0L, bond.InboundBufferedBytes);
            Assert.All(observer.Packets, packet => Assert.Equal(16, packet.Length));

            // Repeated disposal after the race must neither throw nor touch a child a second time.
            await bond.DisposeAsync();
            Assert.All(lanes, lane =>
            {
                Assert.Equal(1, lane.AbortCalls);
                Assert.Equal(1, lane.DisposeCalls);
            });
            Assert.Single(observer.Closures);
            Assert.Equal(0, observer.PacketsAfterClose);
        }
    }

    [Fact]
    public async Task ConcurrentRetireAndDispose_WakesEveryAllowanceWaiterAndDisposesEachLaneOnce()
    {
        for (int iteration = 0; iteration < 30; iteration++)
        {
            TestChildCarrier[] lanes = Enumerable.Range(0, 8)
                .Select(_ => new TestChildCarrier(mps: 256)).ToArray();
            await using var bond = new BondCarrierConnection(lanes, RetiringEight());
            var observer = new RecordingObserver();
            bond.Attach(observer);
            for (int index = 0; index < lanes.Length; index++)
            {
                Assert.Equal(Ts1CarrierSendResult.Accepted,
                    await bond.SendPacketAsync(TestPackets.Synthetic((uint)index, length: 64)));
            }
            Assert.All(lanes, lane => Assert.Equal(1, lane.SendCount));
            Assert.Equal(0, bond.GetTxAllowanceBytes());

            using var start = new ManualResetEventSlim(false);
            Task[] waiters = Enumerable.Range(0, 8).Select(_ => Task.Run(async () =>
            {
                start.Wait();
                await bond.WaitForTxAllowanceAsync().ConfigureAwait(false);
            })).ToArray();
            Task[] closures = Enumerable.Range(0, 7).Select(index => Task.Run(() =>
            {
                start.Wait();
                lanes[index].SimulateClose(Ts1CarrierCloseReason.TransportFailure, "concurrent synthetic lane loss");
            })).ToArray();
            Task[] disposals = Enumerable.Range(0, 2).Select(_ => Task.Run(async () =>
            {
                start.Wait();
                await bond.DisposeAsync().ConfigureAwait(false);
            })).ToArray();

            start.Set();
            await Task.WhenAll(waiters.Concat(closures).Concat(disposals)).WaitAsync(TestWait.Timeout);
            await TestWait.UntilAsync(() => observer.Closures.Length == 1, "terminal closure delivered once");
            Assert.True(observer.Closures[0].Reason is Ts1CarrierCloseReason.LocalClose or Ts1CarrierCloseReason.TransportFailure);
            Assert.All(waiters, waiter => Assert.Equal(TaskStatus.RanToCompletion, waiter.Status));
            Assert.All(lanes, lane =>
            {
                Assert.Equal(1, lane.AbortCalls);
                Assert.Equal(1, lane.DisposeCalls);
            });
            Assert.Equal(0, observer.PacketsAfterClose);
            Assert.Equal(0, bond.InboundBufferedPackets);
            Assert.Equal(Ts1CarrierSendResult.Closed, await bond.SendPacketAsync(TestPackets.Synthetic(99, length: 64)));
            Assert.Single(observer.Closures);
        }
    }
}
