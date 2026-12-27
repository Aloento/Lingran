using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

/// <summary>
/// Deterministic tests for the path scheduling seam, urgent-packet admission, bounded
/// pacing borrow, and wire-visible isolation from bulk stream data.
/// </summary>
public sealed class StreamSendSchedulerTests
{
    private static StreamPathView Path(
        long cwnd = 12000,
        long inflight = 0,
        int urgentInflight = 0,
        double rate = 1_000_000,
        double tokens = 5000,
        bool pacingActive = true,
        bool available = true,
        double rtt = 20,
        int id = 0) => new(
            id, available, rtt, rtt, rate, tokens, pacingActive, 1.0, cwnd, inflight,
            urgentInflight, 0, 100);

    [Fact]
    public void UrgentWorkBypassesFullWindowWithinInFlightCapAndBorrowsBoundedly()
    {
        var scheduler = new PriorityLatencyScheduler(new StreamSendSchedulerOptions
        {
            MaxUrgentInFlightPackets = 4,
            MaxConsecutivePriorityPackets = 2,
            UrgentPacingBorrowMilliseconds = 8,
        });
        StreamPathView fullWindow = Path(cwnd: 10000, inflight: 10000, rate: 200_000, tokens: 0);
        StreamSendDemand demand = new(true, false, true, 1200, 29);

        StreamSendDecision first = scheduler.Choose(demand, new[] { fullWindow });
        Assert.Equal(StreamSendClass.Urgent, first.Class);
        Assert.True(first.BypassCongestionWindow);
        Assert.Equal(1200, first.PacingBorrowAllowanceBytes);
        scheduler.OnSent(fullWindow, first.Class, 1200);
        scheduler.OnSent(fullWindow, first.Class, 1200);

        // Tokens can now fund bulk without borrowing, but the two-packet urgent burst has been
        // spent, so continuous urgent traffic yields one bulk packet.
        StreamPathView funded = fullWindow with { PacingTokens = 1200, InFlightBytes = 0 };
        StreamSendDecision fairTurn = scheduler.Choose(demand, new[] { funded });
        Assert.Equal(StreamSendClass.Bulk, fairTurn.Class);
        scheduler.OnSent(funded, fairTurn.Class, 1200);
        StreamSendDecision urgentAgain = scheduler.Choose(demand, new[] { funded });
        Assert.Equal(StreamSendClass.Urgent, urgentAgain.Class);

        // Four unacknowledged urgent packets fill the cap: even with headroom, the scheduler
        // falls through to bulk instead of allowing an unbounded urgent queue to bypass cwnd.
        StreamPathView capReached = Path(cwnd: 10000, inflight: 1000, urgentInflight: 4);
        StreamSendDecision bulk = scheduler.Choose(demand, new[] { capReached });
        Assert.Equal(StreamSendClass.Bulk, bulk.Class);
        Assert.False(bulk.BypassCongestionWindow);
        StreamSendDecision urgentBlocked = scheduler.Choose(new StreamSendDemand(true, false, false, 1200, 29), new[] { capReached });
        Assert.Equal(StreamSendClass.None, urgentBlocked.Class);

        // A path with no pace tokens cannot borrow for bulk or urgent work beyond the allowance.
        StreamPathView dry = Path(rate: 100_000, tokens: 0);
        StreamSendDecision blocked = scheduler.Choose(new StreamSendDemand(false, false, true, 1200, 29), new[] { dry });
        Assert.Equal(StreamSendClass.None, blocked.Class);
    }

    [Fact]
    public void PathSelectionPrefersAvailableHeadroomAndShortestStallFreeArrival()
    {
        var scheduler = new PriorityLatencyScheduler();
        StreamPathView slow = Path(id: 1, rtt: 80, rate: 100_000, tokens: 5000);
        StreamPathView fast = Path(id: 2, rtt: 10, rate: 100_000, tokens: 5000);
        StreamSendDecision chosen = scheduler.Choose(new StreamSendDemand(false, false, true, 1200, 29), new[] { slow, fast });
        Assert.Equal(StreamSendClass.Bulk, chosen.Class);
        Assert.Equal(2, chosen.PathId);

        // A path without enough tokens for the packet is not selected for bulk even if its RTT is lower.
        StreamPathView starvedFast = fast with { PacingTokens = 0 };
        StreamSendDecision fallback = scheduler.Choose(new StreamSendDemand(false, false, true, 1200, 29), new[] { slow, starvedFast });
        Assert.Equal(1, fallback.PathId);

        StreamSendDecision none = scheduler.Choose(new StreamSendDemand(false, false, true, 1200, 29), new[] { slow with { Available = false } });
        Assert.Equal(StreamSendClass.None, none.Class);
    }

    [Fact]
    public void PacingBorrowAllowsOneUrgentPacketThenRequiresRepayment()
    {
        var shaper = new PacingShaper(1200);
        shaper.Prime(0);
        Assert.True(shaper.TryReserve(0, 100_000, 2400));
        Assert.Equal(0, shaper.Tokens);
        Assert.False(shaper.TryReserveBorrowing(0, 100_000, 1200, 500));
        Assert.True(shaper.TryReserveBorrowing(0, 100_000, 1200, 1500));
        Assert.Equal(-1200, shaper.Tokens, 3);
        Assert.False(shaper.TryReserve(5, 100_000, 100));
        shaper.Refill(20, 100_000); // 2000 bytes arrive; 1200 repays the debt.
        Assert.Equal(800, shaper.Tokens, 3);
        Assert.True(shaper.TryReserve(20, 100_000, 700));
        Assert.Equal(100, shaper.Tokens, 3);
    }

    [Fact]
    public async Task DatagramBypassesFullWindowInItsOwnStripeAndStopsAtUrgentInFlightCap()
    {
        long now = 0;
        var sent = new List<byte[]>();
        var connection = new StreamConnection(new StreamConnectionOptions { NowMilliseconds = () => now }, packet => sent.Add(packet.ToArray()));
        StreamChannel bulk = connection.Open("bulk");
        await bulk.WriteAsync(new byte[64 * 1024]);
        Assert.True(sent.Count >= 8, "bulk writes should fill the initial congestion window");
        int originalCount = sent.Count;
        ulong originalLast = connection.LastSentPacketNumber;
        Assert.All(sent, packet => Assert.DoesNotContain(StreamPacket.Parse(packet).Frames, frame => frame is DatagramFrame));

        bulk.SendDatagram(new byte[] { 1, 2, 3 });
        Assert.Equal(originalCount + 1, sent.Count);
        var urgent = StreamPacket.Parse(sent[^1]);
        Assert.Equal(originalLast + 1, urgent.PacketNumber);
        Assert.Contains(urgent.Frames, frame => frame is DatagramFrame);
        Assert.Contains(urgent.Frames, frame => frame is MemberFrame);
        Assert.DoesNotContain(urgent.Frames, frame => frame is StreamDataFrame);
        var urgentFrames = urgent.Frames.ToList();
        Assert.Single(urgentFrames.OfType<DatagramFrame>());

        bulk.SendDatagram(new byte[] { 4 });
        bulk.SendDatagram(new byte[] { 5 });
        Assert.Equal(originalCount + 3, sent.Count);
        ulong lastAllowed = connection.LastSentPacketNumber;
        bulk.SendDatagram(new byte[] { 6 });
        Assert.Equal(lastAllowed, connection.LastSentPacketNumber);
        Assert.Equal(originalCount + 3, sent.Count);

        // The OPEN packet was the first urgent in flight. Settling it frees one urgent slot;
        // the queued fourth datagram is then admitted even though bulk still fills the cwnd.
        connection.ReceivePacket(StreamPacket.ReportOnly(new TallyFrame(1, 2, 2, Array.Empty<TallyStripe>())).Encode());
        Assert.True(connection.LastSentPacketNumber > lastAllowed, "settling an urgent packet should release the urgent in-flight cap");
        Assert.Contains(sent.Skip(originalCount + 3), packet => StreamPacket.Parse(packet).Frames.Any(frame => frame is DatagramFrame));
        Assert.True(connection.IsApplicationLimited || connection.CongestionWindow > 0);
    }

    [Fact]
    public void EstablishedHelperPullsTailOfBulkLineWhileMainWindowHasRoom()
    {
        var scheduler = new PriorityLatencyScheduler();
        StreamPathView main = Path(id: 0, rtt: 100, rate: 100_000, cwnd: 1_000_000, tokens: 5000) with { IsMainPath = true };
        StreamPathView helper = Path(id: 1, rtt: 20, rate: 500_000, cwnd: 1_000_000, tokens: 5000) with { IsHelpingPath = true };
        StreamSendDemand ordinary = new(false, false, true, 1200, 29);
        Assert.Equal(0, scheduler.Choose(ordinary, new[] { main, helper }).PathId);

        // The helper can finish the next flit far sooner than main can drain the queued tail.
        StreamSendDemand busy = ordinary with { PendingBulkBytes = 200_000 };
        StreamSendDecision pulled = scheduler.Choose(busy, new[] { main, helper });
        Assert.Equal(StreamSendClass.Bulk, pulled.Class);
        Assert.Equal(1, pulled.PathId);
        Assert.False(pulled.BypassCongestionWindow);

        // Merely being trial-eligible is not enough to take work away from main.
        StreamPathView trial = helper with { IsHelpingPath = false, IsTrialPath = true };
        Assert.Equal(0, scheduler.Choose(busy, new[] { main, trial }).PathId);

        // A short waited-for bulk reply, unlike ordinary bulk, may use the quickest route
        // even before that route has earned a helper role.
        StreamPathView fast = Path(id: 2, rtt: 10, rate: 500_000, cwnd: 1_000_000, tokens: 5000);
        StreamSendDemand prompt = ordinary with { PreferQuickestBulk = true };
        Assert.Equal(2, scheduler.Choose(prompt, new[] { main, fast }).PathId);
        Assert.Equal(0, scheduler.Choose(ordinary, new[] { main, fast }).PathId);
    }

    [Fact]
    public void TailRepairPassesUpToTwoWindowsThenBequeathsOneDataPass()
    {
        var scheduler = new PriorityLatencyScheduler();
        StreamPathView full = Path(id: 0, cwnd: 10_000, inflight: 10_000, rate: 1_000_000, tokens: 5_000, rtt: 20)
            with { IsMainPath = true };
        StreamSendDemand both = new(false, true, true, 1200, 29)
        {
            TailRepairReady = true,
        };
        StreamSendDecision tail = scheduler.Choose(both, new[] { full });
        Assert.Equal(StreamSendClass.TailRepair, tail.Class);
        Assert.True(tail.BypassCongestionWindow);
        Assert.Equal(0, tail.PacingBorrowAllowanceBytes);

        // More than two windows in flight is a hard ceiling even for final-flight repairs.
        StreamPathView beyond = full with { InFlightBytes = 19_980 };
        Assert.Equal(StreamSendClass.None, scheduler.Choose(both, new[] { beyond }).Class);
        Assert.Equal(StreamSendClass.None, scheduler.Choose(both with { TailRepairReady = false, RepairReady = false, BulkReady = true, BehindTail = true }, new[] { beyond }).Class);

        // BehindTail also admits one ordinary repair turn until a data member consumes the pass.
        StreamSendDemand pass = both with { TailRepairReady = false, RepairReady = false, BehindTail = true };
        StreamSendDecision passed = scheduler.Choose(pass, new[] { full });
        Assert.Equal(StreamSendClass.Bulk, passed.Class);
        Assert.True(passed.BypassCongestionWindow);
        StreamSendDemand withoutPass = pass with { BehindTail = false };
        Assert.Equal(StreamSendClass.None, scheduler.Choose(withoutPass, new[] { full }).Class);
        StreamSendDemand repairsOnly = pass with { BulkReady = false, RepairReady = true };
        StreamSendDecision repair = scheduler.Choose(repairsOnly, new[] { full });
        Assert.Equal(StreamSendClass.Repair, repair.Class);
        Assert.True(repair.BypassCongestionWindow);
    }

    [Fact]
    public void BlockedMainDoesNotLeakBulkOverflowToAnUntriedPath()
    {
        var scheduler = new PriorityLatencyScheduler();
        StreamPathView full = Path(id: 0, cwnd: 10_000, inflight: 10_000, rate: 100_000, tokens: 5_000, rtt: 100)
            with { IsMainPath = true };
        StreamPathView candidate = Path(id: 1, rate: 500_000, tokens: 5_000, rtt: 10)
            with { IsTrialPath = true };
        StreamSendDemand ordinary = new(false, false, true, 1200, 29);

        // A merely eligible route must not turn a blocked main window into an
        // implicit WIDEN decision.
        Assert.Equal(StreamSendClass.None, scheduler.Choose(ordinary, new[] { full, candidate }).Class);

        // Once a bounded trial is active, or the route is an established helper,
        // it may carry overflow from the blocked incumbent.
        StreamSendDecision active = scheduler.Choose(ordinary, new[] { full, candidate with { IsTrialActive = true, IsTrialMeasuring = true } });
        Assert.Equal(StreamSendClass.Bulk, active.Class);
        Assert.Equal(1, active.PathId);
        StreamSendDecision helper = scheduler.Choose(ordinary, new[] { full, candidate with { IsHelpingPath = true, IsTrialPath = false } });
        Assert.Equal(1, helper.PathId);

        // A short waited-for reply is allowed to pick any usable route even before
        // it has earned a role or a trial.
        StreamSendDecision prompt = scheduler.Choose(ordinary with { PreferQuickestBulk = true }, new[] { full, candidate });
        Assert.Equal(1, prompt.PathId);
    }
}
