using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.HttpLane.Bond.Tests;

public sealed class BondCarrierRetirementTests
{
    private static BondCarrierOptions Retiring() => new()
    {
        LaneCount = 2,
        GapExpiryMs = 40,
        RetireFailedLanes = true,
    };

    [Fact]
    public async Task TransportClosure_RetiresOnlyFailedLane_KeepsBondUntilLastLane_AndNeverResendsEncodedPacket()
    {
        const int mps = 256;
        var laneA = new TestChildCarrier(mps: mps);
        var laneB = new TestChildCarrier(mps: mps);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB }, Retiring());
        var observer = new RecordingObserver();
        bond.Attach(observer);
        byte[] first = TestPackets.Synthetic(0, fill: 0x11, length: 64);
        byte[] second = TestPackets.Synthetic(1, fill: 0x22, length: 64);
        byte[] third = TestPackets.Synthetic(2, fill: 0x33, length: 64);

        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(first));
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(second));
        Assert.Equal(1, laneA.SendCount);
        Assert.Equal(1, laneB.SendCount);
        Assert.Equal(0, bond.GetTxAllowanceBytes());
        ValueTask waiter = bond.WaitForTxAllowanceAsync();
        Assert.False(waiter.IsCompleted);

        laneA.SimulateClose(Ts1CarrierCloseReason.TransportFailure, "synthetic lane loss");
        Assert.Equal(1, bond.RetiredLaneCount);
        await TestWait.UntilAsync(
            () => laneA.AbortCalls == 1 && laneA.DisposeCalls == 1, "only the retired lane is aborted and disposed");
        Assert.Empty(observer.Closures);
        Assert.Equal(0, bond.GetTxAllowanceBytes());
        await Task.Delay(25);
        Assert.False(waiter.IsCompleted);
        Assert.Equal(1, laneA.SendCount);
        Assert.DoesNotContain(laneB.SentPackets, packet => packet.SequenceEqual(first));

        laneB.SetAvailable(mps);
        await waiter.AsTask().WaitAsync(TestWait.Timeout);
        Assert.Equal(mps, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(third));
        Assert.Equal(2, laneB.SendCount);
        Assert.Equal(1, laneA.SendCount);
        Assert.DoesNotContain(laneB.SentPackets, packet => packet.SequenceEqual(first));
        Assert.Contains(laneB.SentPackets, packet => packet.SequenceEqual(second));
        Assert.Contains(laneB.SentPackets, packet => packet.SequenceEqual(third));
        Assert.Empty(observer.Closures);

        laneB.SimulateClose(Ts1CarrierCloseReason.TransportFailure, "last lane loss");
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "last lane failure closes the whole bond");
        Assert.Equal(Ts1CarrierCloseReason.TransportFailure, observer.Closures[0].Reason);
        Assert.Contains("lane 1 closed", observer.Closures[0].Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, bond.RetiredLaneCount);
        await TestWait.UntilAsync(() => laneB.DisposeCalls == 1, "last lane is disposed by bond teardown");
        Assert.Equal(Ts1CarrierSendResult.Closed, await bond.SendPacketAsync(first));
        Assert.Equal(1, laneA.DisposeCalls);
        Assert.Single(observer.Closures);
        Assert.Equal(0, observer.PacketsAfterClose);
    }

    [Fact]
    public async Task SendException_RetiresFailedLane_ReturnsAcceptedForPossibleLoss_WithoutResendingOnNextLane()
    {
        const int mps = 256;
        var laneA = new TestChildCarrier(mps: mps) { ThrowOnSend = true };
        var laneB = new TestChildCarrier(mps: mps);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB }, Retiring());
        var observer = new RecordingObserver();
        bond.Attach(observer);
        byte[] first = TestPackets.Synthetic(0, fill: 0x44, length: 64);
        byte[] second = TestPackets.Synthetic(1, fill: 0x55, length: 64);

        // The lane threw before enqueueing. The bond reports Accepted so TS1 can retransmit units, not the encoded packet.
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(first));
        Assert.Equal(1, bond.RetiredLaneCount);
        await TestWait.UntilAsync(
            () => laneA.AbortCalls == 1 && laneA.DisposeCalls == 1, "throwing lane retired and disposed");
        Assert.Empty(observer.Closures);
        Assert.Equal(0, laneA.SendCount);
        Assert.Empty(laneA.SentPackets);

        Assert.Equal(mps, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(second));
        Assert.Equal(1, laneB.SendCount);
        Assert.Single(laneB.SentPackets);
        Assert.Equal(second, laneB.SentPackets[0]);
        Assert.DoesNotContain(laneB.SentPackets, packet => packet.SequenceEqual(first));
        Assert.Empty(observer.Closures);
    }

    [Fact]
    public async Task AllowanceReadFailure_RetiresFailedLane_AndNextGetAndWaitUseRemainingLane()
    {
        const int mps = 256;
        var laneA = new TestChildCarrier(mps: mps) { ThrowOnGetAllowance = true };
        var laneB = new TestChildCarrier(mps: mps);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB }, Retiring());
        var observer = new RecordingObserver();
        bond.Attach(observer);

        Assert.Equal(0, bond.GetTxAllowanceBytes());
        Assert.Equal(1, bond.RetiredLaneCount);
        await TestWait.UntilAsync(
            () => laneA.AbortCalls == 1 && laneA.DisposeCalls == 1, "allowance-failing lane retired");
        Assert.Empty(observer.Closures);
        Assert.Equal(mps, bond.GetTxAllowanceBytes());
        await bond.WaitForTxAllowanceAsync().AsTask().WaitAsync(TestWait.Timeout);
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(TestPackets.Synthetic(0, length: 64)));
        Assert.Equal(1, laneB.SendCount);
        Assert.Empty(observer.Closures);
    }

    [Fact]
    public async Task AllowanceWaitObservationFailure_RetiresFailedLane_AndKeepsOtherLaneAvailable()
    {
        const int mps = 256;
        var laneA = new TestChildCarrier(mps: mps) { ThrowOnWait = true };
        var laneB = new TestChildCarrier(mps: mps);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB }, Retiring());
        var observer = new RecordingObserver();
        bond.Attach(observer);

        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(TestPackets.Synthetic(0, length: 64)));
        Assert.Equal(1, laneA.SendCount);
        await TestWait.UntilAsync(() => bond.RetiredLaneCount == 1, "allowance observation failure retires its lane");
        await TestWait.UntilAsync(
            () => laneA.AbortCalls == 1 && laneA.DisposeCalls == 1, "observation-failed lane disposed");
        Assert.Empty(observer.Closures);
        Assert.Equal(mps, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(TestPackets.Synthetic(1, length: 64)));
        Assert.Equal(1, laneB.SendCount);
        Assert.Empty(observer.Closures);
    }

    [Fact]
    public async Task TimeoutReason_AlsoRetiresOneLane_WhileBondHasAnotherHealthyLane()
    {
        var laneA = new TestChildCarrier(mps: 256);
        var laneB = new TestChildCarrier(mps: 256);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB }, Retiring());
        var observer = new RecordingObserver();
        bond.Attach(observer);
        laneA.SimulateClose(Ts1CarrierCloseReason.TimedOut, "synthetic lane timeout");
        Assert.Equal(1, bond.RetiredLaneCount);
        await TestWait.UntilAsync(() => laneA.DisposeCalls == 1, "timed-out lane disposed");
        Assert.Empty(observer.Closures);
        Assert.Equal(256, bond.GetTxAllowanceBytes());
        Assert.Equal(Ts1CarrierSendResult.Accepted, await bond.SendPacketAsync(TestPackets.Synthetic(0, length: 64)));
        Assert.Equal(1, laneB.SendCount);
        Assert.Empty(observer.Closures);
    }

    [Fact]
    public async Task RetiredLane_LateValidAndMalformedCallbacks_AreIgnored_WithoutConsumingTheNextSequence()
    {
        var laneA = new TestChildCarrier(mps: 256);
        var laneB = new TestChildCarrier(mps: 256);
        await using var bond = new BondCarrierConnection(new ITs1CarrierConnection[] { laneA, laneB }, Retiring());
        var observer = new RecordingObserver();
        bond.Attach(observer);
        laneA.SimulateClose(Ts1CarrierCloseReason.TransportFailure, "synthetic lane loss");
        await TestWait.UntilAsync(() => laneA.DisposeCalls == 1, "failed lane is retired and disposed");
        Assert.Equal(1, bond.RetiredLaneCount);

        // The callback was already in flight when the lane closed. Neither a valid body nor malformed bytes may
        // advance the survivor's sequence or terminate the bond.
        byte[] lateValid = TestPackets.Synthetic(0, fill: 0x77, length: 64);
        laneA.DeliverLateRawPacketToObserver(lateValid);
        laneA.DeliverLateRawPacketToObserver(new byte[] { 0x01, 0x02 });
        Assert.Empty(observer.Closures);
        Assert.Empty(observer.Packets);

        byte[] valid = TestPackets.Synthetic(0, fill: 0x66, length: 64);
        Assert.True(laneB.DeliverToObserver(valid));
        Assert.Single(observer.Packets);
        Assert.Equal(valid, observer.Packets[0]);
        Assert.Empty(observer.Closures);
        Assert.Equal(256, bond.GetTxAllowanceBytes());
    }

    [Theory]
    [InlineData(Ts1CarrierCloseReason.AuthenticationFailed)]
    [InlineData(Ts1CarrierCloseReason.ProtocolError)]
    [InlineData(Ts1CarrierCloseReason.PeerClose)]
    [InlineData(Ts1CarrierCloseReason.LocalClose)]
    [InlineData(Ts1CarrierCloseReason.Unknown)]
    public async Task AuthenticationProtocolAndOrdinaryClosures_RemainTerminalEvenWhenRetirementIsEnabled(
        Ts1CarrierCloseReason reason)
    {
        var laneA = new TestChildCarrier(mps: 256);
        var laneB = new TestChildCarrier(mps: 256);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB }, Retiring());
        var observer = new RecordingObserver();
        bond.Attach(observer);
        laneA.SimulateClose(reason, "synthetic terminal child closure");
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "terminal child closure reaches observer");
        Assert.Equal(reason, observer.Closures[0].Reason);
        Assert.Equal(0, bond.RetiredLaneCount);
        await TestWait.UntilAsync(
            () => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "terminal closure disposes every lane");
        Assert.Equal(Ts1CarrierSendResult.Closed, await bond.SendPacketAsync(TestPackets.Synthetic(0, length: 64)));
        Assert.Single(observer.Closures);
        Assert.Equal(0, observer.PacketsAfterClose);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(40)]
    public async Task RetirementDisabled_TransportClosureStillFailsWholeBond_EvenWithGapExpiryEnabled(int gapExpiryMs)
    {
        var laneA = new TestChildCarrier(mps: 256);
        var laneB = new TestChildCarrier(mps: 256);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB },
            new BondCarrierOptions { LaneCount = 2, GapExpiryMs = gapExpiryMs, RetireFailedLanes = false });
        var observer = new RecordingObserver();
        bond.Attach(observer);
        laneA.SimulateClose(Ts1CarrierCloseReason.TransportFailure, "lane failure with retirement disabled");
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "retirement-disabled closure fails bond");
        Assert.Equal(Ts1CarrierCloseReason.TransportFailure, observer.Closures[0].Reason);
        Assert.Equal(0, bond.RetiredLaneCount);
        await TestWait.UntilAsync(
            () => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "every lane disposed after terminal closure");
        Assert.Equal(Ts1CarrierSendResult.Closed, await bond.SendPacketAsync(TestPackets.Synthetic(0, length: 64)));
    }

    [Fact]
    public async Task CallerCancellationDuringSend_RemainsTerminalWithRetirementEnabled()
    {
        const int mps = 256;
        var laneA = new TestChildCarrier(mps: mps)
        {
            SendGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously),
        };
        var laneB = new TestChildCarrier(mps: mps);
        await using var bond = new BondCarrierConnection(
            new ITs1CarrierConnection[] { laneA, laneB }, Retiring());
        var observer = new RecordingObserver();
        bond.Attach(observer);
        using var cancellation = new CancellationTokenSource();
        Task<Ts1CarrierSendResult> send = bond.SendPacketAsync(
            TestPackets.Synthetic(0, length: 64), cancellation.Token).AsTask();
        await laneA.SendStarted.Task.WaitAsync(TestWait.Timeout);
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => send);
        await TestWait.UntilAsync(() => observer.Closures.Length == 1, "caller cancellation closes bond");
        Assert.Equal(Ts1CarrierCloseReason.TransportFailure, observer.Closures[0].Reason);
        Assert.Equal(0, bond.RetiredLaneCount);
        await TestWait.UntilAsync(
            () => laneA.DisposeCalls == 1 && laneB.DisposeCalls == 1, "caller cancellation disposes every lane");
        Assert.Equal(Ts1CarrierSendResult.Closed, await bond.SendPacketAsync(TestPackets.Synthetic(1, length: 64)));
        Assert.Single(observer.Closures);
    }
}
