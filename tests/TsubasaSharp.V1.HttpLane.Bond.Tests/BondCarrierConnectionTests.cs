using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.V1.HttpLane.Bond.Tests;

public sealed class BondCarrierConnectionTests
{
    [Fact]
    public async Task Send_RoundRobinsOnlyEligibleLanes_AndWaitIsEventDrivenCancelable()
    {
        const int mps = 256;
        var laneA = new TestChildCarrier(mps: mps);
        var laneB = new TestChildCarrier(mps: mps);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB }, new BondCarrierOptions { LaneCount = 2 });
        var observer = new RecordingObserver();
        bond.Attach(observer);
        byte[] packet = TestPackets.Synthetic(0, length: 64);

        Assert.Equal(mps, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(packet));
        Assert.Equal(1, laneA.SendCount);
        Assert.Equal(0, laneB.SendCount);
        Assert.Equal(mps, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(packet));
        Assert.Equal(1, laneB.SendCount);
        Assert.Equal(0, bond.GetTxAllowanceBytes());

        ValueTask wait = bond.WaitForTxAllowanceAsync();
        Assert.False(wait.IsCompleted);
        int probesAfterRegistering = laneA.GetAllowanceCalls + laneB.GetAllowanceCalls;
        await Task.Delay(75);
        Assert.Equal(probesAfterRegistering, laneA.GetAllowanceCalls + laneB.GetAllowanceCalls);
        laneA.SetAvailable(mps);
        await wait.AsTask().WaitAsync(TestWait.Timeout);
        Assert.Equal(mps, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(packet));
        Assert.Equal(2, laneA.SendCount);
        Assert.Equal(0, bond.GetTxAllowanceBytes());

        using var cancellation = new CancellationTokenSource();
        ValueTask canceledWait = bond.WaitForTxAllowanceAsync(cancellation.Token);
        Assert.False(canceledWait.IsCompleted);
        ValueTask liveWait = bond.WaitForTxAllowanceAsync();
        Assert.False(liveWait.IsCompleted);
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceledWait.AsTask());
        Assert.False(liveWait.IsCompleted);
        laneB.SetAvailable(mps);
        await liveWait.AsTask().WaitAsync(TestWait.Timeout);
        Assert.Equal(mps, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(packet));
        Assert.Equal(2, laneB.SendCount);
        Assert.Equal(0, bond.GetTxAllowanceBytes());
    }

    [Fact]
    public async Task Send_NoSingleLaneFitsWholePacket_ThrowsWithoutSplittingOrReserving()
    {
        var laneA = new TestChildCarrier(mps: 256, allowance: 128);
        var laneB = new TestChildCarrier(mps: 256, allowance: 128);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB }, new BondCarrierOptions { LaneCount = 2 });
        var observer = new RecordingObserver();
        bond.Attach(observer);

        Assert.Equal(128, bond.GetTxAllowanceBytes());
        await Assert.ThrowsAsync<InvalidOperationException>(
            async () => await bond.SendPacketAsync(TestPackets.Synthetic(0, length: 200)));
        Assert.Equal(0, laneA.SendCount);
        Assert.Equal(0, laneB.SendCount);
        Assert.Equal(128, bond.GetTxAllowanceBytes());
    }

    [Fact]
    public async Task ChildClosure_FailsClosed_DisposesEveryLane_AndNeverSendsAfterTerminal()
    {
        const int mps = 256;
        var lanes = Enumerable.Range(0, 4).Select(_ => new TestChildCarrier(mps: mps)).ToArray();
        var bond = new BondCarrierConnection(
            lanes.Cast<ITs1CarrierConnection>().ToArray(), new BondCarrierOptions { LaneCount = 4 });
        var observer = new RecordingObserver();
        bond.Attach(observer);
        byte[] packet = TestPackets.Synthetic(0, length: 64);
        for (int i = 0; i < lanes.Length; i++)
        {
            Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(packet));
        }
        Assert.All(lanes, lane => Assert.Equal(1, lane.SendCount));
        Assert.Equal(0, bond.GetTxAllowanceBytes());
        ValueTask wait = bond.WaitForTxAllowanceAsync();
        Assert.False(wait.IsCompleted);

        lanes[2].SimulateClose(Ts1CarrierCloseReason.TransportFailure, "injected lane closure");
        await wait.AsTask().WaitAsync(TestWait.Timeout);
        await TestWait.UntilAsync(() => lanes.All(l => l.DisposeCalls == 1), "bond disposes every lane after closure");
        Assert.All(lanes, lane => Assert.True(lane.AbortCalls >= 1));
        Assert.Equal(0, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Closed, await bond.SendPacketAsync(packet));
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "observer sees one terminal closure");
        Assert.Equal(Ts1CarrierCloseReason.TransportFailure, observer.Closures[0].Reason);
        Assert.Empty(observer.Packets);
        Assert.Equal(0, observer.PacketsAfterClose);
        Assert.Equal(4, lanes.Sum(l => l.SendCount));

        await bond.DisposeAsync().AsTask().WaitAsync(TestWait.Timeout);
        await bond.DisposeAsync().AsTask().WaitAsync(TestWait.Timeout);
        Assert.All(lanes, lane => Assert.Equal(1, lane.DisposeCalls));
        Assert.Single(observer.Closures);
    }

    [Fact]
    public async Task ChildException_OnAllowanceRead_FailsClosed_WithoutThrowingFromGet()
    {
        var laneA = new TestChildCarrier();
        var laneB = new TestChildCarrier();
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB }, new BondCarrierOptions { LaneCount = 2 });
        var observer = new RecordingObserver();
        bond.Attach(observer);
        laneA.ThrowOnGetAllowance = true;

        Assert.Equal(0, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Closed, await bond.SendPacketAsync(TestPackets.Synthetic(0)));
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "observer sees child exception closure");
        Assert.Equal(Ts1CarrierCloseReason.TransportFailure, observer.Closures[0].Reason);
        await TestWait.UntilAsync(() => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "all lanes disposed after child exception");
        Assert.Equal(0, observer.PacketsAfterClose);
    }

    [Fact]
    public async Task SendCancellation_FailsClosed_AndReleasesLaneReservations()
    {
        const int mps = 256;
        var laneA = new TestChildCarrier(mps: mps) { SendGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously) };
        var laneB = new TestChildCarrier(mps: mps);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB }, new BondCarrierOptions { LaneCount = 2 });
        var observer = new RecordingObserver();
        bond.Attach(observer);
        byte[] packet = TestPackets.Synthetic(0, length: 64);
        using var cancellation = new CancellationTokenSource();
        Task<Ts1CarrierSendResult> blockedSend = bond.SendPacketAsync(packet, cancellation.Token).AsTask();
        await laneA.SendStarted.Task.WaitAsync(TestWait.Timeout);
        Assert.Equal(0, laneA.SendCount);
        Assert.Equal(mps, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(packet));
        Assert.Equal(1, laneB.SendCount);
        Assert.Equal(0, bond.GetTxAllowanceBytes());

        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => blockedSend);
        await TestWait.UntilAsync(() => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "cancellation disposes every lane");
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "cancellation closes the bond observer");
        Assert.Equal(Ts1CarrierCloseReason.TransportFailure, observer.Closures[0].Reason);
        Assert.Equal(0, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Closed, await bond.SendPacketAsync(packet));
        Assert.Equal(0, observer.PacketsAfterClose);
    }

    [Fact]
    public async Task Inbound_ReordersAcrossLanesOnce_BeforeAndAfterAttach()
    {
        var laneA = new TestChildCarrier();
        var laneB = new TestChildCarrier();
        var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 8 });
        byte[][] packets = Enumerable.Range(0, 4)
            .Select(i => TestPackets.Synthetic((uint)i, fill: (byte)(0x20 + i)))
            .ToArray();

        Assert.True(laneA.DeliverToObserver(packets[2]));
        Assert.True(laneB.DeliverToObserver(packets[0]));
        Assert.True(laneB.DeliverToObserver(packets[3]));
        Assert.Equal(3, bond.InboundBufferedPackets);
        Assert.Equal(2, bond.ReorderedInboundPackets);
        var observer = new RecordingObserver();
        bond.Attach(observer);
        await TestWait.UntilAsync(() => observer.Packets.Length == 1, "ready prefix delivered before attach buffer drains");
        Assert.Equal(packets[0], observer.Packets[0]);
        Assert.Equal(2, bond.InboundBufferedPackets);

        Assert.True(laneA.DeliverToObserver(packets[1]));
        await TestWait.UntilAsync(() => observer.Packets.Length == 4, "contiguous suffix delivered exactly once");
        for (int i = 0; i < packets.Length; i++) Assert.Equal(packets[i], observer.Packets[i]);
        Assert.Equal(0, bond.InboundBufferedPackets);
        Assert.True(bond.MaxInboundBufferedPackets >= 3);
        Assert.Equal(2, bond.ReorderedInboundPackets);
        Assert.Throws<InvalidOperationException>(() => bond.Attach(new RecordingObserver()));
        await bond.DisposeAsync();
        Assert.All(new[] { laneA, laneB }, lane => Assert.Equal(1, lane.DisposeCalls));
        Assert.Equal(0, observer.PacketsAfterClose);
    }

    [Fact]
    public async Task Inbound_BufferOverflow_FailsClosedWithProtocolError()
    {
        var laneA = new TestChildCarrier();
        var laneB = new TestChildCarrier();
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 3 });
        var observer = new RecordingObserver();
        bond.Attach(observer);
        Assert.True(laneA.DeliverToObserver(TestPackets.Synthetic(1)));
        Assert.True(laneB.DeliverToObserver(TestPackets.Synthetic(2)));
        Assert.True(laneA.DeliverToObserver(TestPackets.Synthetic(3)));
        Assert.Equal(3, bond.InboundBufferedPackets);
        Assert.True(laneB.DeliverToObserver(TestPackets.Synthetic(0)));

        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "overflow delivered protocol closure");
        Assert.Equal(Ts1CarrierCloseReason.ProtocolError, observer.Closures[0].Reason);
        Assert.Contains("buffer limit", observer.Closures[0].Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(observer.Packets);
        Assert.Equal(0, bond.InboundBufferedPackets);
        await TestWait.UntilAsync(() => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "overflow disposes children");
        Assert.Equal(Ts1CarrierSendResult.Closed, await bond.SendPacketAsync(TestPackets.Synthetic(4)));
        Assert.Single(observer.Closures);
        Assert.Equal(0, observer.PacketsAfterClose);
    }

    [Fact]
    public async Task Inbound_OutOfWindowAndDuplicate_FailClosedWithProtocolError()
    {
        var laneA = new TestChildCarrier();
        var laneB = new TestChildCarrier();
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 2 });
        var observer = new RecordingObserver();
        bond.Attach(observer);
        Assert.True(laneA.DeliverToObserver(TestPackets.Synthetic(3)));
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "out-of-window closure");
        Assert.Equal(Ts1CarrierCloseReason.ProtocolError, observer.Closures[0].Reason);
        Assert.Contains("reorder window", observer.Closures[0].Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(observer.Packets);
        await TestWait.UntilAsync(() => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "children disposed");
    }

    [Fact]
    public async Task Inbound_DuplicateAfterDelivery_ClosesAfterAlreadyDeliveredPackets()
    {
        var laneA = new TestChildCarrier();
        var laneB = new TestChildCarrier();
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 4 });
        var observer = new RecordingObserver();
        bond.Attach(observer);
        byte[] first = TestPackets.Synthetic(0);
        Assert.True(laneA.DeliverToObserver(first));
        await TestWait.UntilAsync(() => observer.Packets.Length == 1, "first packet delivered");
        Assert.True(laneB.DeliverToObserver(first));
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "duplicate closure");
        Assert.Equal(Ts1CarrierCloseReason.ProtocolError, observer.Closures[0].Reason);
        Assert.Contains("duplicate", observer.Closures[0].Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Single(observer.Packets);
        Assert.Equal(first, observer.Packets[0]);
        Assert.Equal(0, observer.PacketsAfterClose);
        await TestWait.UntilAsync(() => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "children disposed");
    }

    [Fact]
    public async Task Inbound_LaneClosureBeforeAttach_DeliversReadyThenTerminalOnce()
    {
        var laneA = new TestChildCarrier();
        var laneB = new TestChildCarrier();
        var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 8 });
        byte[] first = TestPackets.Synthetic(0);
        byte[] heldFuture = TestPackets.Synthetic(2);
        Assert.True(laneA.DeliverToObserver(first));
        Assert.True(laneB.DeliverToObserver(heldFuture));
        laneB.SimulateClose(Ts1CarrierCloseReason.TransportFailure, "lane failure before attach");
        Assert.Equal(1, bond.InboundBufferedPackets);
        var observer = new RecordingObserver();
        bond.Attach(observer);
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "terminal closure delivered after ready packet");
        Assert.Single(observer.Packets);
        Assert.Equal(first, observer.Packets[0]);
        Assert.Single(observer.Closures);
        Assert.Equal(Ts1CarrierCloseReason.TransportFailure, observer.Closures[0].Reason);
        Assert.Equal(0, observer.PacketsAfterClose);
        await TestWait.UntilAsync(() => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "all children disposed after close");
        Assert.Equal(0, bond.InboundBufferedPackets);
        await bond.DisposeAsync();
        Assert.Single(observer.Closures);
    }

    [Fact]
    public async Task Inbound_OversizePacketWithinWindow_FailsClosedWithProtocolError()
    {
        var laneA = new TestChildCarrier(mps: 128);
        var laneB = new TestChildCarrier(mps: 128);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 4 });
        var observer = new RecordingObserver();
        bond.Attach(observer);
        byte[] oversize = new byte[129];
        oversize[0] = Ts1Limits.ProtocolVersion;
        Assert.True(laneA.DeliverToObserver(oversize));

        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "oversize inbound closure");
        Assert.Equal(Ts1CarrierCloseReason.ProtocolError, observer.Closures[0].Reason);
        Assert.Contains("MPS", observer.Closures[0].Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(observer.Packets);
        Assert.Equal(0, bond.InboundBufferedPackets);
        await TestWait.UntilAsync(() => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "oversize disposes children");
    }

    [Fact]
    public async Task LaneReuse_AfterConcurrentReleaseAndImmediateResend_DoesNotLoseWakeup()
    {
        const int mps = 128;
        var lane = new TestChildCarrier(mps: mps);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { lane }, new BondCarrierOptions { LaneCount = 1 });
        var observer = new RecordingObserver();
        bond.Attach(observer);
        byte[] packet = TestPackets.Synthetic(0, length: 64);

        // Release on the thread pool, wake immediately, then resend while the old release observer may still be finishing.
        for (int i = 0; i < 200; i++)
        {
            Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(packet));
            Assert.Equal(0, bond.GetTxAllowanceBytes());
            Task release = Task.Run(() => lane.SetAvailable(mps));
            await bond.WaitForTxAllowanceAsync().AsTask().WaitAsync(TestWait.Timeout);
            await release;
        }

        Assert.Equal(200, lane.SendCount);
        Assert.Equal(mps, bond.GetTxAllowanceBytes());
    }

    [Fact]
    public async Task Constructor_ChildAttachThrows_AbortsAndDisposesEveryChildOnce()
    {
        var laneA = new TestChildCarrier(mps: 256);
        var laneB = new TestChildCarrier(mps: 256) { ThrowOnAttach = true };
        Assert.Throws<InvalidOperationException>(() => new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB }, new BondCarrierOptions { LaneCount = 2 }));

        await TestWait.UntilAsync(
            () => laneA.AbortCalls == 1 && laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1,
            "constructor attach failure tears down children");
        Assert.Equal(1, laneA.AttachCalls);
        Assert.Equal(1, laneB.AttachCalls);
        Assert.Equal(1, laneB.AbortCalls);
        laneA.SimulateClose();
        await Task.Delay(30);
        Assert.Equal(1, laneA.AbortCalls);
        Assert.Equal(1, laneA.DisposeCalls);
        Assert.Equal(1, laneB.DisposeCalls);
    }
}
