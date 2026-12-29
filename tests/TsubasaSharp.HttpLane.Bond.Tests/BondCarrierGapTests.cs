using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.HttpLane.Bond.Tests;

public sealed class BondCarrierGapTests
{
    [Fact]
    public void Options_DefaultsAndBounds_AreExplicitAndBounded()
    {
        var defaults = new BondCarrierOptions { LaneCount = 1 };
        Assert.Equal(8192, defaults.InboundWindowPackets);
        Assert.Equal(16L * 1024 * 1024, defaults.InboundWindowBytes);
        Assert.Equal(0, defaults.GapExpiryMs);
        Assert.False(defaults.RetireFailedLanes);

        var invalid = new (BondCarrierOptions Options, string Name)[]
        {
            (defaults with { InboundWindowPackets = 0 }, nameof(BondCarrierOptions.InboundWindowPackets)),
            (defaults with { InboundWindowPackets = 65537 }, nameof(BondCarrierOptions.InboundWindowPackets)),
            (defaults with { InboundWindowBytes = 0 }, nameof(BondCarrierOptions.InboundWindowBytes)),
            (defaults with { InboundWindowBytes = -1 }, nameof(BondCarrierOptions.InboundWindowBytes)),
            (defaults with { InboundWindowBytes = BondCarrierOptions.MaxInboundWindowBytes + 1 }, nameof(BondCarrierOptions.InboundWindowBytes)),
            (defaults with { GapExpiryMs = -1 }, nameof(BondCarrierOptions.GapExpiryMs)),
            (defaults with { GapExpiryMs = BondCarrierOptions.MaxGapExpiryMs + 1 }, nameof(BondCarrierOptions.GapExpiryMs)),
            (defaults with { RetireFailedLanes = true, GapExpiryMs = 0 }, nameof(BondCarrierOptions.RetireFailedLanes)),
        };
        foreach ((BondCarrierOptions options, string name) in invalid)
        {
            var lane = new TestChildCarrier();
            ArgumentOutOfRangeException error = Assert.Throws<ArgumentOutOfRangeException>(
                () => new BondCarrierConnection(new ITs1CarrierConnection[] { lane }, options));
            Assert.Equal(name, error.ParamName);
        }

        var laneAtMax = new TestChildCarrier();
        var maximum = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneAtMax },
            new BondCarrierOptions
            {
                LaneCount = 1,
                InboundWindowPackets = BondCarrierOptions.MaxInboundWindowPackets,
                InboundWindowBytes = BondCarrierOptions.MaxInboundWindowBytes,
                GapExpiryMs = BondCarrierOptions.MaxGapExpiryMs,
                RetireFailedLanes = true,
            });
        Assert.NotNull(maximum);
        Assert.Equal(0, maximum.RetiredLaneCount);
    }

    [Fact]
    public async Task GapExpiry_SkipsOnlyMissingSequences_DeliversLaterRealPacketsInOrder_AndIgnoresRecentLateCopies()
    {
        var clock = new ManualTimeProvider();
        var laneA = new TestChildCarrier(mps: 64);
        var laneB = new TestChildCarrier(mps: 64);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 8, GapExpiryMs = 40 }, clock);
        var observer = new RecordingObserver();
        bond.Attach(observer);
        byte[][] packets = Enumerable.Range(0, 6)
            .Select(i => TestPackets.Synthetic((uint)i, fill: (byte)(0x30 + i))).ToArray();

        Assert.True(laneA.DeliverToObserver(packets[0]));
        await TestWait.UntilAsync(() => observer.Packets.Length == 1, "in-order packet zero drains");
        Assert.Equal(0L, bond.InboundBufferedBytes);
        Assert.True(laneA.DeliverToObserver(packets[2]));
        Assert.True(laneB.DeliverToObserver(packets[4]));
        Assert.Equal(1, clock.ArmedCount);
        Assert.Equal(2, bond.InboundBufferedPackets);
        Assert.Equal(32L, bond.InboundBufferedBytes);
        Assert.Single(observer.Packets);
        Assert.Equal(0, bond.ExpiredGaps);

        Assert.True(clock.FireNext());
        await TestWait.UntilAsync(() => observer.Packets.Length == 2, "oldest gap expiry delivers buffered packet two");
        Assert.Equal(packets[2], observer.Packets[1]);
        Assert.Equal(1, clock.ArmedCount);
        Assert.Equal(1, bond.ExpiredGaps);
        Assert.Equal(1, bond.SkippedGapPackets);
        Assert.Equal(1, bond.InboundBufferedPackets);
        Assert.Equal(16L, bond.InboundBufferedBytes);
        Assert.Empty(observer.Closures);

        Assert.True(clock.FireNext());
        await TestWait.UntilAsync(() => observer.Packets.Length == 3, "next oldest gap expiry delivers packet four");
        Assert.Equal(packets[4], observer.Packets[2]);
        Assert.Equal(0, clock.ArmedCount);
        Assert.Equal(2, bond.ExpiredGaps);
        Assert.Equal(2, bond.SkippedGapPackets);
        Assert.Equal(0, bond.InboundBufferedPackets);
        Assert.Equal(0L, bond.InboundBufferedBytes);
        Assert.Equal(2, bond.ReorderedInboundPackets);
        Assert.Equal(1, laneA.AttachCalls);
        Assert.Equal(0, bond.RetiredLaneCount);

        // Copies of sequences 1 and 3 arrive after their bounded gap decisions. They are ignored, not fabricated or delivered.
        Assert.True(laneA.DeliverToObserver(packets[1]));
        Assert.True(laneB.DeliverToObserver(packets[3]));
        await TestWait.UntilAsync(() => bond.LateDuplicatePackets == 2, "late copies are counted");
        Assert.Equal(3, observer.Packets.Length);
        Assert.Empty(observer.Closures);
        Assert.True(laneA.DeliverToObserver(packets[5]));
        await TestWait.UntilAsync(() => observer.Packets.Length == 4, "stream continues at the next real packet");
        Assert.Equal(packets[5], observer.Packets[3]);
        Assert.Equal(new[] { packets[0], packets[2], packets[4], packets[5] }, observer.Packets);
        Assert.Equal(0, observer.PacketsAfterClose);
    }

    [Fact]
    public async Task GapExpiry_InOrderArrivalResolvesGap_DisarmsTimer_AndLateCopyIsIgnored()
    {
        var clock = new ManualTimeProvider();
        var laneA = new TestChildCarrier(mps: 64);
        var laneB = new TestChildCarrier(mps: 64);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 8, GapExpiryMs = 40 }, clock);
        var observer = new RecordingObserver();
        bond.Attach(observer);
        byte[][] packets = Enumerable.Range(0, 3)
            .Select(i => TestPackets.Synthetic((uint)i, fill: (byte)(0x60 + i))).ToArray();

        Assert.True(laneA.DeliverToObserver(packets[0]));
        await TestWait.UntilAsync(() => observer.Packets.Length == 1, "packet zero delivered");
        Assert.True(laneA.DeliverToObserver(packets[2]));
        Assert.Equal(1, clock.ArmedCount);
        Assert.True(laneB.DeliverToObserver(packets[1]));
        await TestWait.UntilAsync(() => observer.Packets.Length == 3, "missing packet resolves the gap");
        Assert.Equal(new[] { packets[0], packets[1], packets[2] }, observer.Packets);
        Assert.Equal(0, clock.ArmedCount);
        Assert.Equal(0L, bond.InboundBufferedBytes);
        Assert.Equal(0, bond.ExpiredGaps);
        Assert.Equal(0L, bond.SkippedGapPackets);
        Assert.False(clock.FireNext());

        Assert.True(laneA.DeliverToObserver(packets[2]));
        await TestWait.UntilAsync(() => bond.LateDuplicatePackets == 1, "late duplicate of delivered packet is ignored");
        Assert.Equal(3, observer.Packets.Length);
        Assert.Empty(observer.Closures);
        Assert.Equal(0L, bond.InboundBufferedBytes);
    }

    [Fact]
    public async Task GapExpiry_BufferCountAndReadyBackpressure_FailClosedAndDisposeTimer()
    {
        var clock = new ManualTimeProvider();
        var laneA = new TestChildCarrier(mps: 64);
        var laneB = new TestChildCarrier(mps: 64);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 2, GapExpiryMs = 40, InboundWindowBytes = 1024 }, clock);
        var observer = new BlockingObserver();
        bond.Attach(observer);
        byte[][] packets = Enumerable.Range(0, 4)
            .Select(i => TestPackets.Synthetic((uint)i, fill: (byte)(0x70 + i))).ToArray();

        // Attach is asynchronous only after a ready packet exists. Deliver packet zero on the pool so its observer
        // callback can deliberately block there while the test fills the remaining ready queue.
        Task<bool> firstDelivery = Task.Run(() => laneA.DeliverToObserver(packets[0]));
        await observer.Entered.Task.WaitAsync(TestWait.Timeout);
        try
        {
            // The first packet is in the observer callback (dequeued and no longer retained by the bond).
            Assert.Equal(0L, bond.InboundBufferedBytes);
            Assert.True(laneB.DeliverToObserver(packets[1]));
            Assert.Equal(1, bond.InboundBufferedPackets);
            Assert.True(laneA.DeliverToObserver(packets[2]));
            Assert.Equal(2, bond.InboundBufferedPackets);
            Assert.Equal(32L, bond.InboundBufferedBytes);
            // The ready queue already holds the whole packet window. One more real packet must fail closed, not grow.
            Assert.True(laneB.DeliverToObserver(packets[3]));
        }
        finally
        {
            observer.Release.TrySetResult(true);
        }

        Assert.True(await firstDelivery.WaitAsync(TestWait.Timeout));
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "ready-queue backpressure closes bond");
        Assert.Equal(Ts1CarrierCloseReason.ProtocolError, observer.Closures[0].Reason);
        Assert.Contains("buffer limit", observer.Closures[0].Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, observer.Received);
        Assert.Equal(0, bond.InboundBufferedPackets);
        Assert.Equal(0L, bond.InboundBufferedBytes);
        Assert.Equal(0, clock.ArmedCount);
        await TestWait.UntilAsync(() => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "backpressure fault disposes lanes");
        Assert.Equal(0, observer.PacketsAfterClose);
    }

    [Fact]
    public async Task GapExpiry_ByteBudgetIsBoundedAndReleasedOnDelivery()
    {
        var clock = new ManualTimeProvider();
        var laneA = new TestChildCarrier(mps: 64);
        var laneB = new TestChildCarrier(mps: 64);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions
            {
                LaneCount = 2,
                InboundWindowPackets = 100,
                InboundWindowBytes = 48,
                GapExpiryMs = 40,
            }, clock);
        var observer = new RecordingObserver();
        bond.Attach(observer);
        Assert.True(laneA.DeliverToObserver(TestPackets.Synthetic(1)));
        Assert.True(laneB.DeliverToObserver(TestPackets.Synthetic(2)));
        Assert.True(laneA.DeliverToObserver(TestPackets.Synthetic(3)));
        Assert.Equal(3, bond.InboundBufferedPackets);
        Assert.Equal(48L, bond.InboundBufferedBytes);
        Assert.Equal(48L, bond.MaxInboundBufferedBytes);
        Assert.Equal(1, clock.ArmedCount);

        // Byte budget is full even though only 3 of 100 packet slots are used.
        Assert.True(laneB.DeliverToObserver(TestPackets.Synthetic(4)));
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "byte budget overflow closes bond");
        Assert.Equal(Ts1CarrierCloseReason.ProtocolError, observer.Closures[0].Reason);
        Assert.Contains("buffer limit", observer.Closures[0].Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(observer.Packets);
        Assert.Equal(0L, bond.InboundBufferedBytes);
        Assert.Equal(0, clock.ArmedCount);
        await TestWait.UntilAsync(() => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "byte fault disposes lanes");
    }

    [Fact]
    public async Task GapExpiry_OutOfWindowAndMalformedRemainTerminalFaults()
    {
        var clock = new ManualTimeProvider();
        var laneA = new TestChildCarrier(mps: 64);
        var laneB = new TestChildCarrier(mps: 64);
        await using (var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions
                { LaneCount = 2, InboundWindowPackets = 4, GapExpiryMs = 40, RetireFailedLanes = true }, clock))
        {
            var observer = new RecordingObserver();
            bond.Attach(observer);
            // Ahead of the allowed packet window: never buffered or skipped by the timer.
            Assert.True(laneA.DeliverToObserver(TestPackets.Synthetic(5)));
            await TestWait.UntilAsync(() => observer.Closures.Length == 1, "out-of-window ahead remains terminal");
            Assert.Equal(Ts1CarrierCloseReason.ProtocolError, observer.Closures[0].Reason);
            Assert.Contains("reorder window", observer.Closures[0].Detail, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(0, bond.RetiredLaneCount);
            Assert.Equal(0, clock.ArmedCount);
            Assert.Empty(observer.Packets);
            await TestWait.UntilAsync(() => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "out-of-window fault disposes all lanes");
        }

        var clock2 = new ManualTimeProvider();
        var laneC = new TestChildCarrier(mps: 64);
        var laneD = new TestChildCarrier(mps: 64);
        await using (var malformedBond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneC, laneD },
            new BondCarrierOptions { LaneCount = 2, GapExpiryMs = 40, RetireFailedLanes = true }, clock2))
        {
            var observer = new RecordingObserver();
            malformedBond.Attach(observer);
            byte[] malformed = TestPackets.Synthetic(0);
            malformed[0] = 0x7F;
            Assert.True(laneC.DeliverToObserver(malformed));
            await TestWait.UntilAsync(() => observer.Closures.Length == 1, "malformed packet remains terminal with gap mode on");
            Assert.Equal(Ts1CarrierCloseReason.ProtocolError, observer.Closures[0].Reason);
            Assert.Equal(0, malformedBond.RetiredLaneCount);
            Assert.Equal(0, clock2.ArmedCount);
            await TestWait.UntilAsync(() => laneC.DisposeCalls == 1 && laneD.DisposeCalls == 1, "malformed fault disposes all lanes");
        }
    }

    [Fact]
    public async Task GapExpiry_TooOldLateSequence_IsStillTerminal()
    {
        var clock = new ManualTimeProvider();
        var laneA = new TestChildCarrier(mps: 64);
        var laneB = new TestChildCarrier(mps: 64);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 2, GapExpiryMs = 40 }, clock);
        var observer = new RecordingObserver();
        bond.Attach(observer);
        byte[][] packets = Enumerable.Range(0, 3)
            .Select(i => TestPackets.Synthetic((uint)i)).ToArray();
        Assert.True(laneA.DeliverToObserver(packets[0]));
        await TestWait.UntilAsync(() => observer.Packets.Length == 1, "packet zero delivered");
        Assert.True(laneB.DeliverToObserver(packets[2]));
        Assert.True(clock.FireNext());
        await TestWait.UntilAsync(() => observer.Packets.Length == 2, "gap expiry skips sequence one and delivers two");
        // Next expected is three. Sequence zero is now three behind, outside this window of two.
        Assert.True(laneA.DeliverToObserver(packets[0]));
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "too-old late packet is terminal");
        Assert.Equal(Ts1CarrierCloseReason.ProtocolError, observer.Closures[0].Reason);
        Assert.Equal(2, observer.Packets.Length);
        Assert.Equal(0L, bond.LateDuplicatePackets);
        await TestWait.UntilAsync(() => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "too-old fault disposes lanes");
    }

    [Fact]
    public async Task GapExpiry_DisposeCancelsArmedTimerAndClearsBuffersPromptly()
    {
        var clock = new ManualTimeProvider();
        var laneA = new TestChildCarrier(mps: 64);
        var laneB = new TestChildCarrier(mps: 64);
        var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 8, GapExpiryMs = 60000 }, clock);
        var observer = new RecordingObserver();
        bond.Attach(observer);
        Assert.True(laneA.DeliverToObserver(TestPackets.Synthetic(1)));
        Assert.Equal(1, clock.ArmedCount);
        Assert.Equal(1, bond.InboundBufferedPackets);

        await bond.DisposeAsync().AsTask().WaitAsync(TestWait.Timeout);
        Assert.Equal(0, clock.ArmedCount);
        Assert.Equal(0, bond.InboundBufferedPackets);
        Assert.Equal(0L, bond.InboundBufferedBytes);
        Assert.False(clock.FireNext());
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "dispose delivers local closure once");
        Assert.Equal(Ts1CarrierCloseReason.LocalClose, observer.Closures[0].Reason);
        Assert.Empty(observer.Packets);
        Assert.Equal(0, observer.PacketsAfterClose);
        Assert.Equal(1, laneA.DisposeCalls);
        Assert.Equal(1, laneB.DisposeCalls);
    }

    [Fact]
    public async Task GapExpiry_WithPendingPackets_ContinuesAfterSingleLaneRetirement_AndSkipsOnlyAbsentSequences()
    {
        var clock = new ManualTimeProvider();
        var laneA = new TestChildCarrier(mps: 64);
        var laneB = new TestChildCarrier(mps: 64);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions
            {
                LaneCount = 2,
                InboundWindowPackets = 8,
                GapExpiryMs = 40,
                RetireFailedLanes = true,
            }, clock);
        var observer = new RecordingObserver();
        bond.Attach(observer);
        byte[][] packets = Enumerable.Range(0, 7)
            .Select(i => TestPackets.Synthetic((uint)i, fill: (byte)(0x40 + i))).ToArray();

        // Sequence 0 drains; the real packets 2 and 4 span both lanes and share one pending gap timer.
        Assert.True(laneA.DeliverToObserver(packets[0]));
        await TestWait.UntilAsync(() => observer.Packets.Length == 1, "packet zero drains before the gap");
        Assert.True(laneA.DeliverToObserver(packets[2]));
        Assert.True(laneB.DeliverToObserver(packets[4]));
        Assert.Equal(1, clock.ArmedCount);
        Assert.Equal(2, bond.InboundBufferedPackets);
        Assert.Equal(32L, bond.InboundBufferedBytes);

        // Retiring the lane that carried packet 2 must not discard packets already buffered in the bond,
        // disarm the pending timer, or emit a closure while the survivor is healthy.
        laneA.SimulateClose(Ts1CarrierCloseReason.TransportFailure, "synthetic pending-gap lane loss");
        Assert.Equal(1, bond.RetiredLaneCount);
        Assert.Equal(1, bond.GetStatus().HealthyLaneCount);
        Assert.Equal(2, bond.GetStatus().InboundBufferedPackets);
        Assert.Equal(1, clock.ArmedCount);
        Assert.Equal(2, bond.InboundBufferedPackets);
        Assert.Equal(32L, bond.InboundBufferedBytes);
        Assert.Empty(observer.Closures);
        await TestWait.UntilAsync(
            () => laneA.AbortCalls == 1 && laneA.DisposeCalls == 1, "retired lane cleans up while gap stays pending");
        Assert.Equal(0, laneB.DisposeCalls);

        // Expiry skips only absent sequence 1; real packets 2 and 4 are delivered in order.
        Assert.True(clock.FireNext());
        await TestWait.UntilAsync(() => observer.Packets.Length == 2, "packet two delivered after first expiry");
        Assert.Equal(packets[2], observer.Packets[1]);
        Assert.Equal(1, clock.ArmedCount);
        Assert.Equal(1, bond.ExpiredGaps);
        Assert.Equal(1, bond.SkippedGapPackets);
        Assert.Equal(1, bond.InboundBufferedPackets);
        Assert.Equal(16L, bond.InboundBufferedBytes);
        Assert.Empty(observer.Closures);

        // New real traffic on the survivor fills the pending window and drains contiguously after expiry.
        Assert.True(laneB.DeliverToObserver(packets[5]));
        Assert.Equal(1, clock.ArmedCount);
        Assert.Equal(2, bond.InboundBufferedPackets);
        Assert.True(clock.FireNext());
        await TestWait.UntilAsync(() => observer.Packets.Length == 4, "packets four and five drain after second expiry");
        Assert.Equal(packets[4], observer.Packets[2]);
        Assert.Equal(packets[5], observer.Packets[3]);
        Assert.Equal(2, bond.ExpiredGaps);
        Assert.Equal(2, bond.SkippedGapPackets);
        Assert.Equal(0, clock.ArmedCount);
        Assert.Equal(0, bond.InboundBufferedPackets);
        Assert.Equal(0L, bond.InboundBufferedBytes);
        Assert.Equal(1, bond.RetiredLaneCount);
        Assert.Empty(observer.Closures);

        // Late real copies from the survivor are ignored within the bounded recent window;
        // an in-flight callback from the retired lane is ignored entirely and cannot consume a sequence.
        Assert.True(laneB.DeliverToObserver(packets[1]));
        Assert.True(laneB.DeliverToObserver(packets[3]));
        await TestWait.UntilAsync(() => bond.LateDuplicatePackets == 2, "late copies after retired-gap recovery are ignored");
        laneA.DeliverLateRawPacketToObserver(packets[1]);
        laneA.DeliverLateRawPacketToObserver(new byte[] { 1, 2 });
        Assert.Equal(4, observer.Packets.Length);
        Assert.Empty(observer.Closures);

        Assert.True(laneB.DeliverToObserver(packets[6]));
        await TestWait.UntilAsync(() => observer.Packets.Length == 5, "survivor continues with next real sequence");
        Assert.Equal(packets[6], observer.Packets[4]);
        Assert.Equal(new[] { packets[0], packets[2], packets[4], packets[5], packets[6] }, observer.Packets);
        Assert.Equal(64, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(TestPackets.Synthetic(7, length: 64)));
        Assert.Equal(1, laneB.SendCount);
        Assert.Equal(0, laneA.SendCount);
        Assert.Empty(observer.Closures);

        await bond.DisposeAsync().AsTask().WaitAsync(TestWait.Timeout);
        Assert.Equal(0, clock.ArmedCount);
        Assert.Equal(1, laneA.DisposeCalls);
        Assert.Equal(1, laneB.DisposeCalls);
        Assert.Equal(0, bond.GetStatus().HealthyLaneCount);
        Assert.Equal(1, bond.GetStatus().RetiredLaneCount);
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "dispose closes the surviving bond once");
        Assert.Equal(Ts1CarrierCloseReason.LocalClose, observer.Closures[0].Reason);
        Assert.Equal(0, observer.PacketsAfterClose);
    }

    private sealed class BlockingObserver : ITs1CarrierObserver
    {
        public TaskCompletionSource<bool> Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource<bool> Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly object _gate = new();
        private readonly List<Ts1CarrierClosure> _closures = new();
        private int _received;
        private int _packetsAfterClose;
        private bool _closed;

        public int Received { get { lock (_gate) return _received; } }
        public int PacketsAfterClose { get { lock (_gate) return _packetsAfterClose; } }
        public Ts1CarrierClosure[] Closures { get { lock (_gate) return _closures.ToArray(); } }

        public void OnPacket(ReadOnlyMemory<byte> packet)
        {
            Entered.TrySetResult(true);
            Release.Task.GetAwaiter().GetResult();
            lock (_gate)
            {
                if (_closed) _packetsAfterClose++;
                else _received++;
            }
        }

        public void OnClosed(Ts1CarrierClosure closure)
        {
            lock (_gate)
            {
                if (_closed) return;
                _closed = true;
                _closures.Add(closure);
            }
        }
    }
}
